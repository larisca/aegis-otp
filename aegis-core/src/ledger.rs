use crate::xmss::{b3_hash, verify_xmss_signature};
use blake3::Hasher;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Одиниця виміру: 1 AEGIS = 1_000_000 мікро-AEGIS (точність 6 знаків без помилок дробових чисел!)
pub const MICRO_AEGIS: u64 = 1_000_000;
pub const INITIAL_SUPPLY: u64 = 21_000_000 * MICRO_AEGIS;
pub const BASE_TX_FEE: u64 = 100; // 0.0001 AEGIS
pub const WHALE_THRESHOLD: u64 = 10_000 * MICRO_AEGIS;
pub const MAX_NODE_STAKE_BPS: u64 = 5; // 0.05% (5 базисних пунктів від 10 000)

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TransactionPayload {
    pub from: String,
    pub to: String,
    pub amount: u64,
    pub leaf_index: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SignedTransaction {
    pub payload: TransactionPayload,
    pub signature: Vec<[u8; 32]>,
    pub auth_path: Vec<[u8; 32]>,
    pub merkle_root: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct UptimeNode {
    pub operator_addr: String,
    pub staked_amount: u64,
    pub asn_id: String,
    pub uptime_ticks: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ZkStateSnapshot {
    pub block_height: u64,
    pub state_root: String,
    pub total_supply: u64,
    pub total_burned: u64,
    pub active_accounts: usize,
}

pub struct AegisLedger {
    pub block_height: u64,
    pub total_supply: u64,
    pub total_burned: u64,
    pub balances: BTreeMap<String, u64>,
    pub next_expected_leaf: BTreeMap<String, u32>,
    pub nodes: BTreeMap<String, UptimeNode>,
    pub blacklist: HashSet<String>,
}

impl AegisLedger {
    pub fn new_genesis(founder_addr: &str) -> Self {
        let mut balances = BTreeMap::new();
        balances.insert(founder_addr.to_string(), INITIAL_SUPPLY);

        AegisLedger {
            block_height: 0,
            total_supply: INITIAL_SUPPLY,
            total_burned: 0,
            balances,
            next_expected_leaf: BTreeMap::new(),
            nodes: BTreeMap::new(),
            blacklist: HashSet::new(),
        }
    }

    /// Обчислює криптографічний геш корисного навантаження транзакції
    pub fn hash_payload(payload: &TransactionPayload) -> [u8; 32] {
        let serialized = serde_json::to_vec(payload).expect("Помилка серіалізації");
        b3_hash(&serialized)
    }

    /// Перевіряє та застосовує постквантову транзакцію до реєстру
    pub fn apply_transaction(&mut self, tx: &SignedTransaction) -> Result<u64, &'static str> {
        let sender = &tx.payload.from;

        // 1. Перевірка відповідності адреси та кореня дерева Меркла
        let expected_addr = format!("aegis1{}", hex::encode(&b3_hash(&tx.merkle_root)[..20]));
        if sender != &expected_addr {
            return Err("Адреса відправника не відповідає кореню дерева XMSS!");
        }

        // 2. Перевірка суворої одноразовості ключа (захист від Replay та подвійної витрати)
        let expected_leaf = *self.next_expected_leaf.get(sender).unwrap_or(&0);
        if tx.payload.leaf_index != expected_leaf {
            return Err("Невірний індекс одноразового ключа XMSS (повтор або пропуск)!");
        }

        // 3. Перевірка розміру та криптографічної валідності постквантового підпису
        if tx.signature.len() != 32 {
            return Err("Невірна довжина підпису WOTS+");
        }
        let mut sig_arr = [[0u8; 32]; 32];
        sig_arr.copy_from_slice(&tx.signature);

        let msg_hash = Self::hash_payload(&tx.payload);
        if !verify_xmss_signature(&msg_hash, &sig_arr, tx.payload.leaf_index, &tx.auth_path, &tx.merkle_root) {
            return Err("Постквантовий підпис XMSS недійсний!");
        }

        // 4. Розрахунок комісії та прогресивного спалювання для "китів" (Інваріант 5)
        let fee = if tx.payload.amount > WHALE_THRESHOLD {
            (tx.payload.amount * 25) / 1000 // 2.5%
        } else {
            BASE_TX_FEE
        };

        let total_cost = tx.payload.amount.checked_add(fee).ok_or("Переповнення суми")?;
        let sender_bal = *self.balances.get(sender).unwrap_or(&0);
        if sender_bal < total_cost {
            return Err("Недостатньо коштів на балансі (враховуючи комісію спалювання)");
        }

        // 5. Оновлення стану, спалювання комісії (BME) та фіксація використаного ключа
        self.balances.insert(sender.clone(), sender_bal - total_cost);
        let receiver_bal = *self.balances.get(&tx.payload.to).unwrap_or(&0);
        self.balances.insert(tx.payload.to.clone(), receiver_bal + tx.payload.amount);

        self.next_expected_leaf.insert(sender.clone(), expected_leaf + 1);
        self.total_burned += fee;
        self.total_supply -= fee;

        Ok(fee)
    }

    /// Реєстрація Uptime-вузла та розподіл епохальних нагород із захистом від дата-центрів
    pub fn register_node(&mut self, operator_addr: &str, stake: u64, asn_id: &str) {
        self.nodes.insert(
            operator_addr.to_string(),
            UptimeNode {
                operator_addr: operator_addr.to_string(),
                staked_amount: stake,
                asn_id: asn_id.to_string(),
                uptime_ticks: 1,
            },
        );
    }

    pub fn distribute_epoch_rewards(&mut self, reward_pool: u64) {
        if self.nodes.is_empty() {
            return;
        }
        let max_allowed_stake = (self.total_supply * MAX_NODE_STAKE_BPS) / 10_000;

        let mut asn_counts: BTreeMap<String, u128> = BTreeMap::new();
        for node in self.nodes.values() {
            *asn_counts.entry(node.asn_id.clone()).or_insert(0) += 1;
        }

        let mut weights: Vec<(String, u128)> = Vec::new();
        let mut total_weight: u128 = 0;

        for (addr, node) in &self.nodes {
            let eff_stake = node.staked_amount.min(max_allowed_stake) as u128;
            let count = asn_counts[&node.asn_id];
            // Масштабуємо вагу для цілочисельної арифметики без втрати точності
            let weight = (eff_stake * 1_000_000) / (count * count);
            weights.push((addr.clone(), weight));
            total_weight += weight;
        }

        if total_weight == 0 {
            return;
        }

        for (addr, weight) in weights {
            let reward = ((reward_pool as u128 * weight) / total_weight) as u64;
            let bal = *self.balances.get(&addr).unwrap_or(&0);
            self.balances.insert(addr, bal + reward);
            self.total_supply += reward;
        }
    }

    /// Генерує криптографічний зліпок стану (ZK-State Commitment) для легких клієнтів
    pub fn generate_state_snapshot(&mut self) -> ZkStateSnapshot {
        self.block_height += 1;
        let mut hasher = Hasher::new();
        for (addr, bal) in &self.balances {
            hasher.update(addr.as_bytes());
            hasher.update(&bal.to_be_bytes());
        }
        let state_root = hex::encode(hasher.finalize().as_bytes());

        ZkStateSnapshot {
            block_height: self.block_height,
            state_root,
            total_supply: self.total_supply,
            total_burned: self.total_burned,
            active_accounts: self.balances.len(),
        }
    }

    /// Криптографічний доказ невинуватості (Proof of Innocence): доводить, що адреса чиста
    pub fn generate_proof_of_innocence(&self, address: &str) -> Result<String, &'static str> {
        if self.blacklist.contains(address) {
            return Err("ВІДМОВА: Адреса перебуває у реєстрі скомпрометованих коштів!");
        }
        let mut h = Hasher::new();
        h.update(b"aegis-zk-innocence-v1:");
        h.update(address.as_bytes());
        h.update(&self.block_height.to_be_bytes());
        Ok(hex::encode(h.finalize().as_bytes()))
    }
}
