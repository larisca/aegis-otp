
use crate::xmss::{b3_hash, verify_xmss_signature};
use blake3::Hasher;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

pub const MICRO_AEGIS: u64 = 1_000_000;
pub const INITIAL_SUPPLY: u64 = 21_000_000 * MICRO_AEGIS;
pub const BASE_TX_FEE: u64 = 100;
pub const WHALE_THRESHOLD: u64 = 50_000 * MICRO_AEGIS;
pub const MAX_NODE_STAKE_BPS: u64 = 5;
pub const MAX_FREE_NODES_PER_ASN: u128 = 4;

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


#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UptimeNode {
    pub operator_addr: String,
    pub staked_amount: u64,
    pub asn_id: String,
    pub uptime_ticks: u64,
    pub is_genesis_grant: bool,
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
            block_height: 0, total_supply: INITIAL_SUPPLY, total_burned: 0,
            balances, next_expected_leaf: BTreeMap::new(),
            nodes: BTreeMap::new(), blacklist: HashSet::new(),
        }
    }

    pub fn hash_payload(payload: &TransactionPayload) -> [u8; 32] {
        b3_hash(&serde_json::to_vec(payload).expect("Serialization error"))
    }


    pub fn apply_transaction(&mut self, tx: &SignedTransaction) -> Result<u64, &'static str> {
        let sender = &tx.payload.from;
        if tx.payload.amount == 0 { return Err("Amount must be > 0"); }
        if sender == &tx.payload.to { return Err("Self-transfer forbidden"); }
        let root_hex = hex::encode(b3_hash(&tx.merkle_root));
        if sender != &format!("aegis1{}", &root_hex[0..40]) { return Err("Address mismatch"); }
        let exp_leaf = *self.next_expected_leaf.get(sender).unwrap_or(&0);
        if tx.payload.leaf_index != exp_leaf { return Err("Invalid XMSS leaf index"); }
        if tx.signature.len() != 32 { return Err("Invalid signature length"); }
        let mut sig = [[0u8; 32]; 32];
        sig.copy_from_slice(&tx.signature);
        if !verify_xmss_signature(&Self::hash_payload(&tx.payload), &sig, tx.payload.leaf_index, &tx.auth_path, &tx.merkle_root) { return Err("Invalid XMSS signature"); }
        let fee = if tx.payload.amount > WHALE_THRESHOLD { ((tx.payload.amount as u128 * 5) / 1000) as u64 } else { BASE_TX_FEE };
        let cost = tx.payload.amount.checked_add(fee).ok_or("Overflow")?;
        let s_bal = *self.balances.get(sender).unwrap_or(&0);
        if s_bal < cost { return Err("Insufficient balance"); }
        self.balances.insert(sender.clone(), s_bal - cost);
        let r_bal = *self.balances.get(&tx.payload.to).unwrap_or(&0);
        self.balances.insert(tx.payload.to.clone(), r_bal.checked_add(tx.payload.amount).ok_or("Overflow")?);
        self.next_expected_leaf.insert(sender.clone(), exp_leaf + 1);
        self.total_burned = self.total_burned.saturating_add(fee);
        self.total_supply = self.total_supply.saturating_sub(fee);
        Ok(fee)
    }


    pub fn register_node(&mut self, operator_addr: &str, stake: u64, asn_id: &str) {
        self.nodes.insert(operator_addr.to_string(), UptimeNode {
            operator_addr: operator_addr.to_string(), staked_amount: stake,
            asn_id: asn_id.to_string(), uptime_ticks: 1, is_genesis_grant: false,
        });
    }

    pub fn distribute_epoch_rewards(&mut self, reward_pool: u64) {
        if self.nodes.is_empty() { return; }
        let max_stake = ((self.total_supply as u128 * MAX_NODE_STAKE_BPS as u128) / 10_000) as u64;
        let mut asn_counts: BTreeMap<String, u128> = BTreeMap::new();
        for n in self.nodes.values() { *asn_counts.entry(n.asn_id.clone()).or_insert(0) += 1; }
        let mut weights = Vec::new();
        let mut total_w: u128 = 0;
        for (addr, n) in &self.nodes {
            let eff = n.staked_amount.min(max_stake) as u128;
            let c = asn_counts[&n.asn_id];
            let pen = if c <= MAX_FREE_NODES_PER_ASN { 1 } else { (c - 3) * (c - 3) };
            let boost = if n.is_genesis_grant { 14 } else { 10 };
            let w = (eff * 1_000_000 * boost) / (10 * pen);
            weights.push((addr.clone(), w));
            total_w += w;
        }
        if total_w == 0 { return; }
        for (addr, w) in weights {
            let rew = ((reward_pool as u128 * w) / total_w) as u64;
            let bal = *self.balances.get(&addr).unwrap_or(&0);
            self.balances.insert(addr, bal.saturating_add(rew));
            self.total_supply = self.total_supply.saturating_add(rew);
        }
    }


    pub fn generate_state_snapshot(&mut self) -> ZkStateSnapshot {
        self.block_height += 1;
        let mut h = Hasher::new();
        for (addr, bal) in &self.balances { h.update(addr.as_bytes()); h.update(&bal.to_be_bytes()); }
        ZkStateSnapshot {
            block_height: self.block_height, state_root: hex::encode(h.finalize().as_bytes()),
            total_supply: self.total_supply, total_burned: self.total_burned, active_accounts: self.balances.len(),
        }
    }

    pub fn generate_proof_of_innocence(&self, address: &str) -> Result<String, &'static str> {
        if self.blacklist.contains(address) { return Err("Address is blacklisted"); }
        let mut h = Hasher::new();
        h.update(b"aegis-zk-innocence-v1:"); h.update(address.as_bytes()); h.update(&self.block_height.to_be_bytes());
        Ok(hex::encode(h.finalize().as_bytes()))
    }
}

