use crate::ledger::{MAX_NODE_STAKE_BPS, MICRO_AEGIS};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const MIN_STAKE_MICRO: u64 = 1_000 * MICRO_AEGIS;
pub const BASE_APY_BPS: u64 = 1_000;        // 10.00% річних для чесного VPS / ноди
pub const RESIDENTIAL_BONUS_BPS: u64 = 150; // +1.50% бонус для домашнього інтернету

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NodeStakeInfo {
    pub node_id: String,
    pub owner_address: String,
    pub ip_address: String,
    pub is_residential: bool,
    pub staked_micro: u64,
    pub uptime_seconds: u64,
    pub earned_rewards_micro: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct VestingSchedule {
    pub address: String,
    pub total_locked_micro: u64,
    pub unlocked_immediately_micro: u64,
    pub duration_months: u64,
    pub start_timestamp: u64,
}

impl VestingSchedule {
    pub fn available_amount(&self, current_timestamp: u64) -> u64 {
        if current_timestamp <= self.start_timestamp {
            return self.unlocked_immediately_micro;
        }
        let elapsed_secs = current_timestamp - self.start_timestamp;
        let month_secs = 30 * 24 * 3600;
        let elapsed_months = (elapsed_secs / month_secs).min(self.duration_months);

        let linear_pool = self.total_locked_micro.saturating_sub(self.unlocked_immediately_micro);
        let vested_linear = if self.duration_months > 0 {
            (linear_pool * elapsed_months) / self.duration_months
        } else {
            linear_pool
        };

        self.unlocked_immediately_micro + vested_linear
    }
}

pub struct StakingEngine {
    pub nodes: HashMap<String, NodeStakeInfo>,
    pub vestings: HashMap<String, VestingSchedule>,
    pub total_supply_micro: u64,
}

impl StakingEngine {
    pub fn new(total_supply_micro: u64) -> Self {
        Self {
            nodes: HashMap::new(),
            vestings: HashMap::new(),
            total_supply_micro,
        }
    }

    pub fn extract_subnet_24(ip: &str) -> String {
        let parts: Vec<&str> = ip.split('.').collect();
        if parts.len() >= 3 {
            format!("{}.{}.{}", parts[0], parts[1], parts[2])
        } else {
            ip.to_string()
        }
    }

    pub fn register_node(
        &mut self,
        node_id: &str,
        owner_address: &str,
        ip_address: &str,
        is_residential: bool,
        staked_micro: u64,
    ) -> Result<(), &'static str> {
        if staked_micro < MIN_STAKE_MICRO {
            return Err("інімальний стейк для запуску ноди — 1,000 AEGIS");
        }
        self.nodes.insert(
            node_id.to_string(),
            NodeStakeInfo {
                node_id: node_id.to_string(),
                owner_address: owner_address.to_string(),
                ip_address: ip_address.to_string(),
                is_residential,
                staked_micro,
                uptime_seconds: 0,
                earned_rewards_micro: 0,
            },
        );
        Ok(())
    }

    pub fn distribute_epoch_rewards(&mut self, epoch_seconds: u64) {
        let max_cap_micro = (self.total_supply_micro * MAX_NODE_STAKE_BPS) / 10_000;

        let mut subnet_counts: HashMap<String, u64> = HashMap::new();
        for node in self.nodes.values() {
            let subnet = Self::extract_subnet_24(&node.ip_address);
            *subnet_counts.entry(subnet).or_insert(0) += 1;
        }

        let year_secs: u128 = 365 * 24 * 3600;

        for node in self.nodes.values_mut() {
            let subnet = Self::extract_subnet_24(&node.ip_address);
            let count_in_subnet = *subnet_counts.get(&subnet).unwrap_or(&1);

            // о 4 нод в одній підмережі /24 (чесні орендарі VPS) отримують 100% нагороди!
            // Штраф діє лише починаючи з 5-ї ноди в одній підмережі (промислова ферма)
            let penalty_divisor: u128 = if count_in_subnet <= 4 {
                1
            } else {
                let excess = (count_in_subnet - 3) as u128;
                excess * excess
            };

            let effective_stake = node.staked_micro.min(max_cap_micro) as u128;
            let mut apy_bps = BASE_APY_BPS as u128;
            if node.is_residential {
                apy_bps += RESIDENTIAL_BONUS_BPS as u128;
            }

            let reward = (effective_stake * apy_bps * (epoch_seconds as u128))
                / (10_000 * year_secs * penalty_divisor);

            node.uptime_seconds += epoch_seconds;
            node.earned_rewards_micro += reward as u64;
        }
    }
}
