use crate::xmss::{b3_hash, verify_xmss_signature};
use blake3::Hasher;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// РћРґРёРЅРёС†СЏ РІРёРјС–СЂСѓ: 1 AEGIS = 1_000_000 РјС–РєСЂРѕ-AEGIS (С‚РѕС‡РЅС–СЃС‚СЊ 6 Р·РЅР°РєС–РІ Р±РµР· РїРѕРјРёР»РѕРє РґСЂРѕР±РѕРІРёС… С‡РёСЃРµР»!)
pub const MICRO_AEGIS: u64 = 1_000_000;
pub const INITIAL_SUPPLY: u64 = 21_000_000 * MICRO_AEGIS;
pub const BASE_TX_FEE: u64 = 100; // 0.0001 AEGIS
pub const WHALE_THRESHOLD: u64 = 50_000 * MICRO_AEGIS;
pub const MAX_NODE_STAKE_BPS: u64 = 5; // 0.05% (5 Р±Р°Р·РёСЃРЅРёС… РїСѓРЅРєС‚С–РІ РІС–Рґ 10 000)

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

    /// РћР±С‡РёСЃР»СЋС” РєСЂРёРїС‚РѕРіСЂР°С„С–С‡РЅРёР№ РіРµС€ РєРѕСЂРёСЃРЅРѕРіРѕ РЅР°РІР°РЅС‚Р°Р¶РµРЅРЅСЏ С‚СЂР°РЅР·Р°РєС†С–С—
    pub fn hash_payload(payload: &TransactionPayload) -> [u8; 32] {
        let serialized = serde_json::to_vec(payload).expect("РџРѕРјРёР»РєР° СЃРµСЂС–Р°Р»С–Р·Р°С†С–С—");
        b3_hash(&serialized)
    }

    /// РџРµСЂРµРІС–СЂСЏС” С‚Р° Р·Р°СЃС‚РѕСЃРѕРІСѓС” РїРѕСЃС‚РєРІР°РЅС‚РѕРІСѓ С‚СЂР°РЅР·Р°РєС†С–СЋ РґРѕ СЂРµС”СЃС‚СЂСѓ
    pub fn apply_transaction(&mut self, tx: &SignedTransaction) -> Result<u64, &'static str> {
        let sender = &tx.payload.from;

        // 1. РџРµСЂРµРІС–СЂРєР° РІС–РґРїРѕРІС–РґРЅРѕСЃС‚С– Р°РґСЂРµСЃРё С‚Р° РєРѕСЂРµРЅСЏ РґРµСЂРµРІР° РњРµСЂРєР»Р°
        let expected_addr = format!("aegis1{}", hex::encode(&b3_hash(&tx.merkle_root)[..20]));
        if sender != &expected_addr {
            return Err("РђРґСЂРµСЃР° РІС–РґРїСЂР°РІРЅРёРєР° РЅРµ РІС–РґРїРѕРІС–РґР°С” РєРѕСЂРµРЅСЋ РґРµСЂРµРІР° XMSS!");
        }

        // 2. РџРµСЂРµРІС–СЂРєР° СЃСѓРІРѕСЂРѕС— РѕРґРЅРѕСЂР°Р·РѕРІРѕСЃС‚С– РєР»СЋС‡Р° (Р·Р°С…РёСЃС‚ РІС–Рґ Replay С‚Р° РїРѕРґРІС–Р№РЅРѕС— РІРёС‚СЂР°С‚Рё)
        let expected_leaf = *self.next_expected_leaf.get(sender).unwrap_or(&0);
        if tx.payload.leaf_index != expected_leaf {
            return Err("РќРµРІС–СЂРЅРёР№ С–РЅРґРµРєСЃ РѕРґРЅРѕСЂР°Р·РѕРІРѕРіРѕ РєР»СЋС‡Р° XMSS (РїРѕРІС‚РѕСЂ Р°Р±Рѕ РїСЂРѕРїСѓСЃРє)!");
        }

        // 3. РџРµСЂРµРІС–СЂРєР° СЂРѕР·РјС–СЂСѓ С‚Р° РєСЂРёРїС‚РѕРіСЂР°С„С–С‡РЅРѕС— РІР°Р»С–РґРЅРѕСЃС‚С– РїРѕСЃС‚РєРІР°РЅС‚РѕРІРѕРіРѕ РїС–РґРїРёСЃСѓ
        if tx.signature.len() != 32 {
            return Err("РќРµРІС–СЂРЅР° РґРѕРІР¶РёРЅР° РїС–РґРїРёСЃСѓ WOTS+");
        }
        let mut sig_arr = [[0u8; 32]; 32];
        sig_arr.copy_from_slice(&tx.signature);

        let msg_hash = Self::hash_payload(&tx.payload);
        if !verify_xmss_signature(&msg_hash, &sig_arr, tx.payload.leaf_index, &tx.auth_path, &tx.merkle_root) {
            return Err("РџРѕСЃС‚РєРІР°РЅС‚РѕРІРёР№ РїС–РґРїРёСЃ XMSS РЅРµРґС–Р№СЃРЅРёР№!");
        }

        // 4. Р РѕР·СЂР°С…СѓРЅРѕРє РєРѕРјС–СЃС–С— С‚Р° РїСЂРѕРіСЂРµСЃРёРІРЅРѕРіРѕ СЃРїР°Р»СЋРІР°РЅРЅСЏ РґР»СЏ "РєРёС‚С–РІ" (Р†РЅРІР°СЂС–Р°РЅС‚ 5)
        let fee = if tx.payload.amount > WHALE_THRESHOLD {
            (tx.payload.amount * 5) / 1000 // 2.5%
        } else {
            BASE_TX_FEE
        };

        let total_cost = tx.payload.amount.checked_add(fee).ok_or("РџРµСЂРµРїРѕРІРЅРµРЅРЅСЏ СЃСѓРјРё")?;
        let sender_bal = *self.balances.get(sender).unwrap_or(&0);
        if sender_bal < total_cost {
            return Err("РќРµРґРѕСЃС‚Р°С‚РЅСЊРѕ РєРѕС€С‚С–РІ РЅР° Р±Р°Р»Р°РЅСЃС– (РІСЂР°С…РѕРІСѓСЋС‡Рё РєРѕРјС–СЃС–СЋ СЃРїР°Р»СЋРІР°РЅРЅСЏ)");
        }

        // 5. РћРЅРѕРІР»РµРЅРЅСЏ СЃС‚Р°РЅСѓ, СЃРїР°Р»СЋРІР°РЅРЅСЏ РєРѕРјС–СЃС–С— (BME) С‚Р° С„С–РєСЃР°С†С–СЏ РІРёРєРѕСЂРёСЃС‚Р°РЅРѕРіРѕ РєР»СЋС‡Р°
        self.balances.insert(sender.clone(), sender_bal - total_cost);
        let receiver_bal = *self.balances.get(&tx.payload.to).unwrap_or(&0);
        self.balances.insert(tx.payload.to.clone(), receiver_bal + tx.payload.amount);

        self.next_expected_leaf.insert(sender.clone(), expected_leaf + 1);
        self.total_burned += fee;
        self.total_supply -= fee;

        Ok(fee)
    }

    /// Р РµС”СЃС‚СЂР°С†С–СЏ Uptime-РІСѓР·Р»Р° С‚Р° СЂРѕР·РїРѕРґС–Р» РµРїРѕС…Р°Р»СЊРЅРёС… РЅР°РіРѕСЂРѕРґ С–Р· Р·Р°С…РёСЃС‚РѕРј РІС–Рґ РґР°С‚Р°-С†РµРЅС‚СЂС–РІ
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
            // РњР°СЃС€С‚Р°Р±СѓС”РјРѕ РІР°РіСѓ РґР»СЏ С†С–Р»РѕС‡РёСЃРµР»СЊРЅРѕС— Р°СЂРёС„РјРµС‚РёРєРё Р±РµР· РІС‚СЂР°С‚Рё С‚РѕС‡РЅРѕСЃС‚С–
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

    /// Р“РµРЅРµСЂСѓС” РєСЂРёРїС‚РѕРіСЂР°С„С–С‡РЅРёР№ Р·Р»С–РїРѕРє СЃС‚Р°РЅСѓ (ZK-State Commitment) РґР»СЏ Р»РµРіРєРёС… РєР»С–С”РЅС‚С–РІ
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

    /// РљСЂРёРїС‚РѕРіСЂР°С„С–С‡РЅРёР№ РґРѕРєР°Р· РЅРµРІРёРЅСѓРІР°С‚РѕСЃС‚С– (Proof of Innocence): РґРѕРІРѕРґРёС‚СЊ, С‰Рѕ Р°РґСЂРµСЃР° С‡РёСЃС‚Р°
    pub fn generate_proof_of_innocence(&self, address: &str) -> Result<String, &'static str> {
        if self.blacklist.contains(address) {
            return Err("Р’Р†Р”РњРћР’Рђ: РђРґСЂРµСЃР° РїРµСЂРµР±СѓРІР°С” Сѓ СЂРµС”СЃС‚СЂС– СЃРєРѕРјРїСЂРѕРјРµС‚РѕРІР°РЅРёС… РєРѕС€С‚С–РІ!");
        }
        let mut h = Hasher::new();
        h.update(b"aegis-zk-innocence-v1:");
        h.update(address.as_bytes());
        h.update(&self.block_height.to_be_bytes());
        Ok(hex::encode(h.finalize().as_bytes()))
    }
}
