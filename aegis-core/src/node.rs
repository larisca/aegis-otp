
use crate::grants::GenesisGrantPool;
use crate::ledger::{AegisLedger, SignedTransaction, MICRO_AEGIS};
use crate::xmss::{b3_hash, verify_xmss_signature};
use axum::{extract::State, http::StatusCode, routing::{get, post}, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use tokio::time::{sleep, Duration};
use tower_http::cors::CorsLayer;

pub struct SharedNodeState {
    pub port: u16,
    pub ledger: AegisLedger,
    pub grant_pool: GenesisGrantPool,
    pub peers: HashSet<String>,
    pub seen_tx_hashes: HashSet<String>,
    pub uptime_ticks: u64,
}


#[derive(Deserialize)]
pub struct PeerConnectReq { pub peer_url: String }

#[derive(Deserialize)]
pub struct GrantRegReq { pub operator_addr: String, pub node_ip: String }

#[derive(Deserialize)]
pub struct VestingReq { pub operator_addr: String }

#[derive(Deserialize)]
pub struct JsonRpcReq { pub method: String, #[serde(default)] pub params: Value }

#[derive(Serialize)]
pub struct NodeStatusRes {
    pub port: u16,
    pub block_height: u64,
    pub total_supply_aegis: f64,
    pub total_burned_aegis: f64,
    pub staked_nodes_count: usize,
    pub genesis_spots_remaining: usize,
    pub peers_count: usize,
    pub uptime_ticks: u64,
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}


pub async fn run_p2p_node(port: u16, genesis_founder: String) {
    let state = Arc::new(RwLock::new(SharedNodeState {
        port, ledger: AegisLedger::new_genesis(&genesis_founder),
        grant_pool: GenesisGrantPool::default(),
        peers: HashSet::new(), seen_tx_hashes: HashSet::new(), uptime_ticks: 0,
    }));

    let up_state = state.clone();
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(5)).await;
            let mut st = up_state.write().await;
            st.uptime_ticks += 1;
            let now = now_unix();
            let addrs: Vec<String> = st.grant_pool.grants.keys().cloned().collect();
            for addr in addrs {
                if st.grant_pool.tick_uptime(&addr, 5, now) {
                    if let Some(g) = st.grant_pool.grants.get(&addr) {
                        let asn = format!("GRANT-{}", &g.ip_hash[0..8]);
                        st.ledger.register_node(&addr, 1_000 * MICRO_AEGIS, &asn);
                        if let Some(n) = st.ledger.nodes.get_mut(&addr) { n.is_genesis_grant = true; }
                    }
                }
            }
        }
    });

    let app = Router::new()
        .route("/p2p/status", get(handle_status))
        .route("/p2p/connect", post(handle_connect))
        .route("/p2p/tx", post(handle_gossip_tx))
        .route("/grants/status", get(handle_grants_status))
        .route("/grants/register", post(handle_grants_register))
        .route("/grants/vesting", post(handle_grants_vesting))
        .route("/rpc", post(handle_json_rpc))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let addr = format!("0.0.0.0:{port}");
    println!("[AEGIS RUST NODE] Listening on http://{addr}");
    println!("   Genesis address (21,000,000 AEGIS): {genesis_founder}");
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("Failed to bind port");
    let _ = axum::serve(listener, app).await;
}


async fn handle_status(State(state): State<Arc<RwLock<SharedNodeState>>>) -> Json<NodeStatusRes> {
    let st = state.read().await;
    Json(NodeStatusRes {
        port: st.port, block_height: st.ledger.block_height,
        total_supply_aegis: st.ledger.total_supply as f64 / MICRO_AEGIS as f64,
        total_burned_aegis: st.ledger.total_burned as f64 / MICRO_AEGIS as f64,
        staked_nodes_count: st.ledger.nodes.len(),
        genesis_spots_remaining: st.grant_pool.remaining_spots(),
        peers_count: st.peers.len(), uptime_ticks: st.uptime_ticks,
    })
}

async fn handle_grants_status(State(state): State<Arc<RwLock<SharedNodeState>>>) -> Json<Value> {
    let st = state.read().await;
    Json(json!({
        "program": "Genesis Validator Program - Wave 1",
        "total_spots": 150,
        "remaining_spots": st.grant_pool.remaining_spots(),
        "grant_amount_aegis": 1000,
        "qualification_hours": 72,
        "year1_apy_percent": 14.0,
        "rewards_cliff_days": 120,
        "principal_cliff_days": 180,
        "principal_full_unlock_days": 365
    }))
}

async fn handle_grants_register(State(state): State<Arc<RwLock<SharedNodeState>>>, Json(req): Json<GrantRegReq>) -> Result<Json<Value>, (StatusCode, String)> {
    let mut st = state.write().await;
    let rem = st.grant_pool.register(&req.operator_addr, &req.node_ip, now_unix()).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(json!({ "status": "registered_for_72h_trial", "remaining_spots": rem })))
}

async fn handle_grants_vesting(State(state): State<Arc<RwLock<SharedNodeState>>>, Json(req): Json<VestingReq>) -> Result<Json<Value>, (StatusCode, String)> {
    let st = state.read().await;
    let info = st.grant_pool.vesting_status(&req.operator_addr, now_unix()).ok_or((StatusCode::NOT_FOUND, "Grant not found".to_string()))?;
    Ok(Json(json!(info)))
}


async fn handle_json_rpc(State(state): State<Arc<RwLock<SharedNodeState>>>, Json(req): Json<JsonRpcReq>) -> Result<Json<Value>, (StatusCode, String)> {
    match req.method.as_str() {
        "getBalance" => {
            let addr = req.params["address"].as_str().unwrap_or("");
            let st = state.read().await;
            let bal = *st.ledger.balances.get(addr).unwrap_or(&0);
            let leaf = *st.ledger.next_expected_leaf.get(addr).unwrap_or(&0);
            Ok(Json(json!({ "jsonrpc": "2.0", "result": { "micro_aegis": bal, "aegis": bal as f64 / MICRO_AEGIS as f64, "next_leaf_index": leaf } })))
        }
        "getStateSnapshot" => {
            let mut st = state.write().await;
            Ok(Json(json!({ "jsonrpc": "2.0", "result": st.ledger.generate_state_snapshot() })))
        }
        "stakeNode" => {
            let tx: SignedTransaction = serde_json::from_value(req.params["signed_tx"].clone()).map_err(|_| (StatusCode::BAD_REQUEST, "Invalid signed_tx".to_string()))?;
            let asn = req.params["asn_id"].as_str().unwrap_or("AS-FOUNDATION").to_string();
            let mut st = state.write().await;
            let op = &tx.payload.from;
            let root_hex = hex::encode(b3_hash(&tx.merkle_root));
            if op != &format!("aegis1{}", &root_hex[0..40]) || tx.signature.len() != 32 { return Err((StatusCode::UNAUTHORIZED, "Invalid XMSS key".to_string())); }
            let mut sig = [[0u8; 32]; 32]; sig.copy_from_slice(&tx.signature);
            if !verify_xmss_signature(&AegisLedger::hash_payload(&tx.payload), &sig, tx.payload.leaf_index, &tx.auth_path, &tx.merkle_root) { return Err((StatusCode::UNAUTHORIZED, "Invalid signature".to_string())); }
            let bal = *st.ledger.balances.get(op).unwrap_or(&0);
            if tx.payload.amount < 1_000 * MICRO_AEGIS || bal < tx.payload.amount { return Err((StatusCode::BAD_REQUEST, "Min stake 1,000 AEGIS".to_string())); }
            st.ledger.register_node(op, tx.payload.amount, &asn);
            Ok(Json(json!({ "jsonrpc": "2.0", "result": { "status": "staked", "operator": op, "staked_aegis": tx.payload.amount as f64 / MICRO_AEGIS as f64, "total_staked_nodes": st.ledger.nodes.len() } })))
        }
        _ => Err((StatusCode::NOT_FOUND, "Unknown method".to_string())),
    }
}


async fn handle_gossip_tx(State(state): State<Arc<RwLock<SharedNodeState>>>, Json(tx): Json<SignedTransaction>) -> Result<Json<Value>, (StatusCode, String)> {
    let tx_hash = hex::encode(AegisLedger::hash_payload(&tx.payload));
    let peers: Vec<String>;
    let burned: u64;
    {
        let mut st = state.write().await;
        if st.seen_tx_hashes.contains(&tx_hash) { return Ok(Json(json!({ "status": "already_processed", "tx_hash": tx_hash }))); }
        burned = st.ledger.apply_transaction(&tx).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        st.seen_tx_hashes.insert(tx_hash.clone());
        peers = st.peers.iter().cloned().collect();
    }
    let client = reqwest::Client::new();
    for p in peers {
        let t = tx.clone(); let c = client.clone();
        tokio::spawn(async move { let _ = c.post(format!("{p}/p2p/tx")).json(&t).send().await; });
    }
    Ok(Json(json!({ "status": "confirmed", "tx_hash": tx_hash, "burned_micro_aegis": burned })))
}

async fn handle_connect(State(state): State<Arc<RwLock<SharedNodeState>>>, Json(req): Json<PeerConnectReq>) -> Json<Value> {
    let mut st = state.write().await;
    let peer = req.peer_url.trim_end_matches('/').to_string();
    if !peer.is_empty() { st.peers.insert(peer); }
    Json(json!({ "status": "connected", "peers": st.peers }))
}
