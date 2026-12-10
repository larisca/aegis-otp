use crate::ledger::{BASE_TX_FEE, MAX_NODE_STAKE_BPS, MICRO_AEGIS, WHALE_THRESHOLD};

pub fn run_five_year_simulation() {
    println!("=================================================================================");
    println!("   AEGIS-OTP: CALIBRATED 5-YEAR SIMULATION (0.5% WHALE BURN | 50k THRESHOLD)     ");
    println!("=================================================================================\n");

    let total_genesis = 21_000_000u64;
    let founder_fund = (total_genesis * 15) / 100;     // 3,150,000 AEGIS
    let dex_liquidity = (total_genesis * 25) / 100;    // 5,250,000 AEGIS
    let rewards_pool = (total_genesis * 50) / 100;     // 10,500,000 AEGIS
    let ecosystem_grants = (total_genesis * 10) / 100; // 2,100,000 AEGIS

    println!("1. GENESIS ALLOCATION (21,000,000 AEGIS):");
    println!("   * Founder & Dev Fund (15%):      {:>10} AEGIS (vested 87,500/mo over 3 years)", founder_fund);
    println!("   * DEX wAEGIS Liquidity (25%):    {:>10} AEGIS", dex_liquidity);
    println!("   * Node Uptime Rewards (50%):     {:>10} AEGIS (10+ year reserve)", rewards_pool);
    println!("   * Community & Grants (10%):      {:>10} AEGIS\n", ecosystem_grants);

    let scenarios = [
        ("Scenario A: Quiet Start (10k normal + 5 whale tx/day)", 10_000u128, 5u128),
        ("Scenario B: Mature Network (100k normal + 20 whale tx/day)", 100_000u128, 20u128),
        ("Scenario C: High Demand (500k normal + 50 whale tx/day)", 500_000u128, 50u128),
    ];

    let avg_whale_tx_micro = 75_000 * MICRO_AEGIS as u128; // Average whale tx = 75,000 AEGIS
    let target_apy_bps = 1000u128; // 10.00% base APY

    println!("2. 5-YEAR SUPPLY & BURN PROJECTION (60 MONTHS):");
    for (name, daily_normal_tx, daily_whale_tx) in scenarios {
        let mut supply_micro = (total_genesis as u128) * (MICRO_AEGIS as u128);
        let mut total_burned_micro = 0u128;
        let mut total_minted_micro = 0u128;
        let active_staked_micro = 500u128 * 5_000u128 * (MICRO_AEGIS as u128);

        for _month in 1..=60 {
            let normal_burn = daily_normal_tx * 30 * (BASE_TX_FEE as u128);
            let whale_burn = daily_whale_tx * 30 * ((avg_whale_tx_micro * 5) / 1000); // 0.5% burn
            let monthly_burn = normal_burn + whale_burn;
            let monthly_reward = (active_staked_micro * target_apy_bps) / (10_000 * 12);

            total_burned_micro += monthly_burn;
            total_minted_micro += monthly_reward;

            if supply_micro + monthly_reward > monthly_burn {
                supply_micro = supply_micro + monthly_reward - monthly_burn;
            }
        }

        println!("   > {name}");
        println!("     - Burned over 5 yrs:  {:>14.2} AEGIS", total_burned_micro as f64 / MICRO_AEGIS as f64);
        println!("     - Paid to Nodes:      {:>14.2} AEGIS", total_minted_micro as f64 / MICRO_AEGIS as f64);
        println!("     - Final Supply:       {:>14.2} AEGIS (Start: 21,000,000.00)\n", supply_micro as f64 / MICRO_AEGIS as f64);
    }

    println!("3. OPTIMAL STAKING & ANTI-FARM PROTECTION (1 YEAR):");
    let max_cap = (total_genesis * MAX_NODE_STAKE_BPS) / 10_000;
    println!("   * Min Entry: 1,000 AEGIS | Hard Stake Cap (0.05%): {} AEGIS", max_cap);

    let nodes = [
        ("Home Node Starter (1 Home IP)", 1_000u64, 1u64),
        ("Home Node Optimal (1 Home IP)", 10_500u64, 1u64),
        ("Cloud Whale (50,000 AEGIS on 1 server)", 50_000u64, 1u64),
        ("Data Center Farm (5 nodes x 10,500)", 10_500u64, 5u64),
    ];

    for (label, raw_stake, same_asn) in nodes {
        let eff_stake = raw_stake.min(max_cap) as f64;
        let penalty = 1.0 / ((same_asn * same_asn) as f64);
        let reward = eff_stake * 0.10 * penalty;
        let real_apy = (reward / (raw_stake as f64)) * 100.0;

        println!(
            "   * {:<40} | Stake: {:>6} -> Eff: {:>6.0} | Yield/yr: {:>7.2} | Real APY: {:>5.2}%",
            label, raw_stake, eff_stake, reward, real_apy
        );
    }
    println!("\n[RESULT]: Whale threshold = {} AEGIS (0.5% burn). Optimal user stake = 1,000 - 10,500 AEGIS on 1 Home IP.", WHALE_THRESHOLD / MICRO_AEGIS);
}
