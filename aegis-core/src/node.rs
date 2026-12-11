use crate::ledger::{AegisLedger, SignedTransaction, MICRO_AEGIS};
use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::time::{sleep, Duration};
use tower_http::cors::CorsLayer;

pub struct SharedNodeState {
    pub port: u16,
    pub ledger: AegisLedger,
    pub peers: HashSet<String>,
    pub seen_tx_hashes: HashSet<String>,
    pub uptime_ticks: u64,
}

#[derive(Deserialize)]
pub struct PeerConnectReq {
    pub peer_url: String,
}

#[derive(Deserialize)]
pub struct JsonRpcReq {
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Serialize)]
pub struct NodeStatusRes {
    pub port: u16,
    pub block_height: u64,
    pub total_supply_aegis: f64,
    pub total_burned_aegis: f64,
    pub peers_count: usize,
    pub uptime_ticks: u64,
}

/// Starts the production P2P and JSON-RPC Aegis node on 0.0.0.0:{port}
pub async fn run_p2p_node(port: u16, genesis_founder: String) {
    let state = Arc::new(RwLock::new(SharedNodeState {
        port,
        ledger: AegisLedger::new_genesis(&genesis_founder),
        peers: HashSet::new(),
        seen_tx_hashes: HashSet::new(),
        uptime_ticks: 0,
    }));

    // Background thread tracking node uptime ticks
    let uptime_state = state.clone();
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(5)).await;
            let mut st = uptime_state.write().await;
            st.uptime_ticks += 1;
        }
    });

    let app = Router::new()
        .route("/p2p/status", get(handle_status))
        .route("/p2p/connect", post(handle_connect))
        .route("/p2p/tx", post(handle_gossip_tx))
        .route("/rpc", post(handle_json_rpc))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let addr = format!("0.0.0.0:{port}");
    println!("[AEGIS RUST NODE] Listening on http://{addr}");
    println!("   Genesis address (21,000,000 AEGIS): {genesis_founder}");

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("Failed to bind port: address already in use");
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("[AEGIS RUST NODE] Server error: {e}");
    }
}

async fn handle_status(State(state): State<Arc<RwLock<SharedNodeState>>>) -> Json<NodeStatusRes> {
    let st = state.read().await;
    Json(NodeStatusRes {
        port: st.port,
        block_height: st.ledger.block_height,
        total_supply_aegis: st.ledger.total_supply as f64 / MICRO_AEGIS as f64,
        total_burned_aegis: st.ledger.total_burned as f64 / MICRO_AEGIS as f64,
        peers_count: st.peers.len(),
        uptime_ticks: st.uptime_ticks,
    })
}

async fn handle_connect(
    State(state): State<Arc<RwLock<SharedNodeState>>>,
    Json(req): Json<PeerConnectReq>,
) -> Json<Value> {
    let mut st = state.write().await;
    let peer = req.peer_url.trim_end_matches('/').to_string();
    if !peer.is_empty() && !peer.ends_with(&format!(":{}", st.port)) {
        st.peers.insert(peer);
    }
    Json(json!({ "status": "connected", "peers": st.peers }))
}

async fn handle_gossip_tx(
    State(state): State<Arc<RwLock<SharedNodeState>>>,
    Json(tx): Json<SignedTransaction>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let tx_hash = hex::encode(AegisLedger::hash_payload(&tx.payload));

    let peers_to_notify: Vec<String>;
    let burned_fee: u64;

    {
        let mut st = state.write().await;
        if st.seen_tx_hashes.contains(&tx_hash) {
            return Ok(Json(json!({ "status": "already_processed", "tx_hash": tx_hash })));
        }

        // Post-quantum XMSS signature verification & ledger state transition
        burned_fee = st
            .ledger
            .apply_transaction(&tx)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

        st.seen_tx_hashes.insert(tx_hash.clone());
        peers_to_notify = st.peers.iter().cloned().collect();

        println!(
            "[NODE :{}] Confirmed {} AEGIS | Burned fee: {} micro-AEGIS",
            st.port,
            tx.payload.amount / MICRO_AEGIS,
            burned_fee
        );
    }

    // Asynchronous Gossip broadcast to all connected peers
    let client = reqwest::Client::new();
    for peer in peers_to_notify {
        let tx_clone = tx.clone();
        let client_clone = client.clone();
        tokio::spawn(async move {
            let _ = client_clone
                .post(format!("{peer}/p2p/tx"))
                .json(&tx_clone)
                .send()
                .await;
        });
    }

    Ok(Json(json!({
        "status": "confirmed",
        "tx_hash": tx_hash,
        "burned_micro_aegis": burned_fee
    })))
}

async fn handle_json_rpc(
    State(state): State<Arc<RwLock<SharedNodeState>>>,
    Json(req): Json<JsonRpcReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    match req.method.as_str() {
        "getBalance" => {
            let addr = req.params["address"].as_str().unwrap_or("");
            let st = state.read().await;
            let bal_micro = *st.ledger.balances.get(addr).unwrap_or(&0);
            Ok(Json(json!({
                "jsonrpc": "2.0",
                "result": {
                    "micro_aegis": bal_micro,
                    "aegis": bal_micro as f64 / MICRO_AEGIS as f64
                }
            })))
        }
        "getStateSnapshot" => {
            let mut st = state.write().await;
            let snapshot = st.ledger.generate_state_snapshot();
            Ok(Json(json!({ "jsonrpc": "2.0", "result": snapshot })))
        }
        "getProofOfInnocence" => {
            let addr = req.params["address"].as_str().unwrap_or("");
            let st = state.read().await;
            let proof = st
                .ledger
                .generate_proof_of_innocence(addr)
                .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
            Ok(Json(json!({ "jsonrpc": "2.0", "result": proof })))
        }
        _ => Err((StatusCode::NOT_FOUND, "Unknown JSON-RPC method".to_string())),
    }
}
