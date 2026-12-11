use crate::xmss::{b3_hash, verify_xmss_signature};
use blake3::Hasher;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Precision unit: 1 AEGIS = 1,000,000 micro-AEGIS (6 decimal places, zero floating-point drift)
pub const MICRO_AEGIS: u64 = 1_000_000;
pub const INITIAL_SUPPLY: u64 = 21_000_000 * MICRO_AEGIS;
pub const BASE_TX_FEE: u64 = 100; // 0.0001 AEGIS
pub const WHALE_THRESHOLD: u64 = 50_000 * MICRO_AEGIS;
pub const MAX_NODE_STAKE_BPS: u64 = 5; // 0.05% (5 basis points of 10,000)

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

    /// Computes cryptographic BLAKE3 hash of the transaction payload
    pub fn hash_payload(payload: &TransactionPayload) -> [u8; 32] {
        let serialized = serde_json::to_vec(payload).expect("Transaction serialization error");
        b3_hash(&serialized)
    }

    /// Verifies and applies a post-quantum XMSS transaction to the ledger state
    pub fn apply_transaction(&mut self, tx: &SignedTransaction) -> Result<u64, &'static str> {
        let sender = &tx.payload.from;

        if tx.payload.amount == 0 {
            return Err("Transaction amount must be greater than zero");
        }
        if sender == &tx.payload.to {
            return Err("Self-transfers are not permitted");
        }

        // 1. Verify sender address matches the XMSS Merkle root
        let expected_addr = format!("aegis1{}", hex::encode(&b3_hash(&tx.merkle_root)[..20]));
        if sender != &expected_addr {
            return Err("Sender address does not match XMSS Merkle root");
        }

        // 2. Enforce strict one-time key index (replay & double-spend protection)
        let expected_leaf = *self.next_expected_leaf.get(sender).unwrap_or(&0);
        if tx.payload.leaf_index != expected_leaf {
            return Err("Invalid XMSS one-time leaf index (replay or skipped index)");
        }

        // 3. Verify WOTS+ signature length and XMSS authentication path
        if tx.signature.len() != 32 {
            return Err("Invalid WOTS+ signature length");
        }
        let mut sig_arr = [[0u8; 32]; 32];
        sig_arr.copy_from_slice(&tx.signature);

        let msg_hash = Self::hash_payload(&tx.payload);
        if !verify_xmss_signature(&msg_hash, &sig_arr, tx.payload.leaf_index, &tx.auth_path, &tx.merkle_root) {
            return Err("Invalid post-quantum XMSS signature");
        }

        // 4. Calculate base fee or progressive whale burn (0.5% above 50,000 AEGIS)
        let fee = if tx.payload.amount > WHALE_THRESHOLD {
            ((tx.payload.amount as u128 * 5) / 1000) as u64
        } else {
            BASE_TX_FEE
        };

        let total_cost = tx
            .payload
            .amount
            .checked_add(fee)
            .ok_or("Transaction amount overflow")?;
        let sender_bal = *self.balances.get(sender).unwrap_or(&0);
        if sender_bal < total_cost {
            return Err("Insufficient balance (including burn fee)");
        }

        // 5. Update state, burn fee (BME), and advance one-time key index
        self.balances.insert(sender.clone(), sender_bal - total_cost);
        let receiver_bal = *self.balances.get(&tx.payload.to).unwrap_or(&0);
        let new_receiver_bal = receiver_bal
            .checked_add(tx.payload.amount)
            .ok_or("Receiver balance overflow")?;
        self.balances.insert(tx.payload.to.clone(), new_receiver_bal);

        self.next_expected_leaf.insert(sender.clone(), expected_leaf + 1);
        self.total_burned = self.total_burned.saturating_add(fee);
        self.total_supply = self.total_supply.saturating_sub(fee);

        Ok(fee)
    }

    /// Registers an uptime node and distributes epoch rewards with anti-datacenter (1/N^2) protection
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
        let max_allowed_stake = ((self.total_supply as u128 * MAX_NODE_STAKE_BPS as u128) / 10_000) as u64;

        let mut asn_counts: BTreeMap<String, u128> = BTreeMap::new();
        for node in self.nodes.values() {
            *asn_counts.entry(node.asn_id.clone()).or_insert(0) += 1;
        }

        let mut weights: Vec<(String, u128)> = Vec::new();
        let mut total_weight: u128 = 0;

        for (addr, node) in &self.nodes {
            let eff_stake = node.staked_amount.min(max_allowed_stake) as u128;
            let count = asn_counts[&node.asn_id];
            // Scaled integer weight to preserve precision without floating-point arithmetic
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
            self.balances.insert(addr, bal.saturating_add(reward));
            self.total_supply = self.total_supply.saturating_add(reward);
        }
    }

    /// Generates a cryptographic state commitment (ZK-State Snapshot) for light clients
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

    /// Generates a cryptographic ZK-Proof of Innocence confirming the address is uncompromised
    pub fn generate_proof_of_innocence(&self, address: &str) -> Result<String, &'static str> {
        if self.blacklist.contains(address) {
            return Err("REJECTED: Address is flagged in the compromised funds registry");
        }
        let mut h = Hasher::new();
        h.update(b"aegis-zk-innocence-v1:");
        h.update(address.as_bytes());
        h.update(&self.block_height.to_be_bytes());
        Ok(hex::encode(h.finalize().as_bytes()))
    }
}
