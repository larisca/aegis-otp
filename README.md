# 🛡️ Aegis-OTP (Rust Production Core)
**Post-Quantum & Information-Theoretic Decentralized Network for Value and Data Exchange.**

* **Official Whitepaper:** [`WHITEPAPER.md`](WHITEPAPER.md)
* **Formal TLA+ Specification:** [`aegis-core/AegisProtocol.tla`](aegis-core/AegisProtocol.tla)
* **Genesis Block (Block #0):** [`genesis.json`](genesis.json)
* **DEX Wrapped Token Contract:** [`wAEGIS.sol`](wAEGIS.sol)

## Build & Run (Rust Engine)
Navigate to `aegis-core/` and execute:
```bash
# Run automated cryptographic invariant & security tests
cargo test

# Run live 2-node P2P Gossip & JSON-RPC network simulation
cargo run -- live-net

# Run cross-chain wAEGIS DEX bridge oracle test
cargo run -- test-bridge

# Start a standalone P2P & JSON-RPC node
cargo run -- node 9001 aegis1628df388bd2867ee931fba13a9e3974f47707224
```
