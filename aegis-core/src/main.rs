use aegis_core::ledger::{AegisLedger, SignedTransaction, TransactionPayload, MICRO_AEGIS};
use aegis_core::node::run_p2p_node;
use aegis_core::xmss::{AegisWallet, WotsKeypair};
use serde_json::{json, Value};
use std::env;
use tokio::time::{sleep, Duration};

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() > 1 && args[1] == "node" {
        let port: u16 = args.get(2).and_then(|p| p.parse().ok()).unwrap_or(9001);
        let founder = args
            .get(3)
            .cloned()
            .unwrap_or_else(|| "aegis1628df388bd2867ee931fba13a9e3974f47707224".to_string());
        run_p2p_node(port, founder).await;
    } else if args.len() > 1 && args[1] == "live-net" {
        println!("=== LIVE RUST P2P NETWORK TEST (2 NODES + GOSSIP + JSON-RPC) ===");
        let mut founder = AegisWallet::generate_new();
        let genesis_addr = founder.address.clone();

        let p1: u16 = 9001;
        let p2: u16 = 9002;
        let url1 = format!("http://127.0.0.1:{p1}");
        let url2 = format!("http://127.0.0.1:{p2}");

        let addr1 = genesis_addr.clone();
        tokio::spawn(async move { run_p2p_node(p1, addr1).await });

        let addr2 = genesis_addr.clone();
        tokio::spawn(async move { run_p2p_node(p2, addr2).await });

        sleep(Duration::from_millis(500)).await;
        let client = reqwest::Client::new();

        // 1. 'єднуємо вузли 9001 і 9002 у єдину P2P-мережу
        client
            .post(format!("{url1}/p2p/connect"))
            .json(&json!({ "peer_url": url2 }))
            .send()
            .await
            .unwrap();
        println!("[1/4] узли :{p1} та :{p2} об'єднано у P2P-мережу.");

        // 2. ідписуємо постквантову транзакцію XMSS на 15,000 AEGIS (активує спалювання 2.5%)
        let receiver = "aegis1999888777666555444333222111000aaabbb";
        let leaf_idx = founder.next_leaf_index;
        founder.next_leaf_index += 1;

        let payload = TransactionPayload {
            from: founder.address.clone(),
            to: receiver.to_string(),
            amount: 15_000 * MICRO_AEGIS,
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

        // 3. ідправляємо транзакцію ТЬ на узол :9001
        let res: Value = client
            .post(format!("{url1}/p2p/tx"))
            .json(&signed_tx)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        println!("[2/4] ідповідь узла :{p1}: {res}");

        sleep(Duration::from_millis(200)).await;

        // 4. еревіряємо через JSON-RPC на узлі :9002, чи дійшли монети по Gossip!
        let rpc_res: Value = client
            .post(format!("{url2}/rpc"))
            .json(&json!({
                "method": "getBalance",
                "params": { "address": receiver }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        println!("[3/4] JSON-RPC аланс отримувача на узлі :{p2}: {}", rpc_res["result"]);

        // 5. тримуємо ZK-State зліпок стану з узла :9002
        let snap_res: Value = client
            .post(format!("{url2}/rpc"))
            .json(&json!({ "method": "getStateSnapshot" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        println!("[4/4] ZK-State Snapshot мережі: {}", snap_res["result"]);
    } else {
        println!("оманди Aegis Rust Node:");
        println!("  cargo run -- node <порт> <генезис_адреса>   -> апустити окремий P2P вузол");
        println!("  cargo run -- live-net                       -> апустити автотест мережі з 2 вузлів");
    }
}
