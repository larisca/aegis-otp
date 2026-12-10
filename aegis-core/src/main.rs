use aegis_core::bridge::{AegisDexBridge, BRIDGE_VAULT_ADDRESS};
use aegis_core::ledger::{AegisLedger, SignedTransaction, TransactionPayload, MICRO_AEGIS};
use aegis_core::node::run_p2p_node;
use aegis_core::sim::run_five_year_simulation;
use aegis_core::xmss::{AegisWallet, WotsKeypair};
use serde_json::{json, Value};
use std::env;
use tokio::time::{sleep, Duration};

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() > 1 && args[1] == "sim-economy" {
        run_five_year_simulation();
    } else if args.len() > 1 && args[1] == "node" {
        let port: u16 = args.get(2).and_then(|p| p.parse().ok()).unwrap_or(9001);
        let founder = args
            .get(3)
            .cloned()
            .unwrap_or_else(|| "aegis1628df388bd2867ee931fba13a9e3974f47707224".to_string());
        run_p2p_node(port, founder).await;
    } else if args.len() > 1 && args[1] == "test-bridge" {
        let mut user = AegisWallet::generate_new();
        let mut ledger = AegisLedger::new_genesis(&user.address);
        let mut bridge = AegisDexBridge::new(b"aegis-oracle-master-secret-key");

        let leaf_idx = user.next_leaf_index;
        user.next_leaf_index += 1;
        let payload = TransactionPayload {
            from: user.address.clone(),
            to: BRIDGE_VAULT_ADDRESS.to_string(),
            amount: 5_000 * MICRO_AEGIS,
            leaf_index: leaf_idx,
        };
        let tx_hash = hex::encode(AegisLedger::hash_payload(&payload));
        let kp = WotsKeypair::derive(&user.master_seed, leaf_idx);
        let signed_tx = SignedTransaction {
            payload: payload.clone(),
            signature: kp.sign(&AegisLedger::hash_payload(&payload)).to_vec(),
            auth_path: user.get_auth_path(leaf_idx as usize),
            merkle_root: user.merkle_root,
        };

        ledger.apply_transaction(&signed_tx).unwrap();
        let voucher = bridge
            .issue_mint_voucher(&ledger, &user.address, &tx_hash, 5_000 * MICRO_AEGIS, "0x71C7656EC7ab88b098defB751B7401B5f6d8976F")
            .unwrap();
        println!("{}", serde_json::to_string_pretty(&voucher).unwrap());
    } else if args.len() > 1 && args[1] == "live-net" {
        let mut founder = AegisWallet::generate_new();
        let genesis_addr = founder.address.clone();
        let url1 = "http://127.0.0.1:9001";
        let url2 = "http://127.0.0.1:9002";

        let addr1 = genesis_addr.clone();
        tokio::spawn(async move { run_p2p_node(9001, addr1).await });
        let addr2 = genesis_addr.clone();
        tokio::spawn(async move { run_p2p_node(9002, addr2).await });

        sleep(Duration::from_millis(500)).await;
        let client = reqwest::Client::new();
        client.post(format!("{url1}/p2p/connect")).json(&json!({ "peer_url": url2 })).send().await.unwrap();

        let receiver = "aegis1999888777666555444333222111000aaabbb";
        let leaf_idx = founder.next_leaf_index;
        founder.next_leaf_index += 1;
        let payload = TransactionPayload {
            from: founder.address.clone(),
            to: receiver.to_string(),
            amount: 60_000 * MICRO_AEGIS,
            leaf_index: leaf_idx,
        };
        let msg_hash = AegisLedger::hash_payload(&payload);
        let kp = WotsKeypair::derive(&founder.master_seed, leaf_idx);
        let signed_tx = SignedTransaction {
            payload,
            signature: kp.sign(&msg_hash).to_vec(),
            auth_path: founder.get_auth_path(leaf_idx as usize),
            merkle_root: founder.merkle_root,
        };

        let res: Value = client.post(format!("{url1}/p2p/tx")).json(&signed_tx).send().await.unwrap().json().await.unwrap();
        println!("Node :9001 response: {res}");
        sleep(Duration::from_millis(200)).await;
        let rpc_res: Value = client.post(format!("{url2}/rpc")).json(&json!({ "method": "getBalance", "params": { "address": receiver } })).send().await.unwrap().json().await.unwrap();
        println!("JSON-RPC :9002 balance: {}", rpc_res["result"]);
    } else {
        println!("Aegis-OTP Rust Production Core Commands:");
        println!("  cargo run -- sim-economy                    -> 5-year tokenomics & staking simulation");
        println!("  cargo run -- node <port> <genesis_addr>     -> Start P2P & JSON-RPC node");
        println!("  cargo run -- live-net                       -> Run 2-node live Gossip & RPC test");
        println!("  cargo run -- test-bridge                    -> Run wAEGIS DEX bridge oracle test");
    }
}
