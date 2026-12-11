
use crate::xmss::b3_hash;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

pub const MICRO_AEGIS: u64 = 1_000_000;
pub const MAX_GENESIS_GRANTS: usize = 150;
pub const GENESIS_GRANT_AMOUNT: u64 = 1_000 * MICRO_AEGIS;
pub const GENESIS_UPTIME_QUALIFICATION_SECS: u64 = 72 * 3600;
pub const REWARD_CLIFF_SECS: u64 = 120 * 86400;
pub const PRINCIPAL_CLIFF_SECS: u64 = 180 * 86400;
pub const PRINCIPAL_VESTING_END_SECS: u64 = 365 * 86400;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GenesisGrantRecord {
    pub operator_addr: String,
    pub ip_hash: String,
    pub registered_at_sec: u64,
    pub active_uptime_sec: u64,
    pub activated_at_sec: Option<u64>,
    pub principal_granted: u64,
    pub rewards_earned: u64,
    pub claimed_amount: u64,
}


#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VestingStatus {
    pub operator_addr: String,
    pub is_activated: bool,
    pub uptime_hours: u64,
    pub required_hours: u64,
    pub total_locked_micro: u64,
    pub unlocked_available_micro: u64,
    pub rewards_earned_micro: u64,
}

#[derive(Default)]
pub struct GenesisGrantPool {
    pub grants: BTreeMap<String, GenesisGrantRecord>,
    pub used_ips: HashSet<String>,
}

impl GenesisGrantPool {
    pub fn register(&mut self, operator_addr: &str, node_ip: &str, now_sec: u64) -> Result<usize, &'static str> {
        if self.grants.len() >= MAX_GENESIS_GRANTS { return Err("Genesis Wave 1 (150 spots) is full"); }
        if self.grants.contains_key(operator_addr) { return Err("Address already registered"); }
        let ip_hash = hex::encode(b3_hash(node_ip.trim().as_bytes()));
        if self.used_ips.contains(&ip_hash) { return Err("IP already linked to a grant node"); }
        self.used_ips.insert(ip_hash.clone());
        self.grants.insert(operator_addr.to_string(), GenesisGrantRecord {
            operator_addr: operator_addr.to_string(), ip_hash, registered_at_sec: now_sec,
            active_uptime_sec: 0, activated_at_sec: None, principal_granted: 0, rewards_earned: 0, claimed_amount: 0,
        });
        Ok(MAX_GENESIS_GRANTS - self.grants.len())
    }


    pub fn tick_uptime(&mut self, operator_addr: &str, delta_sec: u64, now_sec: u64) -> bool {
        if let Some(g) = self.grants.get_mut(operator_addr) {
            g.active_uptime_sec = g.active_uptime_sec.saturating_add(delta_sec);
            if g.activated_at_sec.is_none() && g.active_uptime_sec >= GENESIS_UPTIME_QUALIFICATION_SECS {
                g.activated_at_sec = Some(now_sec);
                g.principal_granted = GENESIS_GRANT_AMOUNT;
                return true;
            }
        }
        false
    }

    pub fn vesting_status(&self, operator_addr: &str, now_sec: u64) -> Option<VestingStatus> {
        let g = self.grants.get(operator_addr)?;
        let uptime_hours = g.active_uptime_sec / 3600;
        let Some(activated_at) = g.activated_at_sec else {
            return Some(VestingStatus {
                operator_addr: operator_addr.to_string(), is_activated: false,
                uptime_hours, required_hours: 72, total_locked_micro: 0,
                unlocked_available_micro: 0, rewards_earned_micro: 0,
            });
        };
        let elapsed = now_sec.saturating_sub(activated_at);
        let unl_rew = if elapsed >= REWARD_CLIFF_SECS { g.rewards_earned } else { 0 };
        let unl_prin = if elapsed < PRINCIPAL_CLIFF_SECS { 0 }
            else if elapsed >= PRINCIPAL_VESTING_END_SECS { g.principal_granted }
            else {
                let v_el = (elapsed - PRINCIPAL_CLIFF_SECS) as u128;
                let v_dur = (PRINCIPAL_VESTING_END_SECS - PRINCIPAL_CLIFF_SECS) as u128;
                ((g.principal_granted as u128 * v_el) / v_dur) as u64
            };
        let total_vested = unl_rew.saturating_add(unl_prin);
        let available = total_vested.saturating_sub(g.claimed_amount);
        let locked = g.principal_granted.saturating_add(g.rewards_earned).saturating_sub(total_vested);
        Some(VestingStatus {
            operator_addr: operator_addr.to_string(), is_activated: true,
            uptime_hours, required_hours: 72, total_locked_micro: locked,
            unlocked_available_micro: available, rewards_earned_micro: g.rewards_earned,
        })
    }

    pub fn remaining_spots(&self) -> usize {
        MAX_GENESIS_GRANTS.saturating_sub(self.grants.len())
    }
}

