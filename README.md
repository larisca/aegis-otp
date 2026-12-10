# 🛡️ Aegis-OTP
**Post-Quantum & Anti-AI Decentralized Network with Information-Theoretic Ghost Channels.**

* **Technical Specification:** see `SPECIFICATION.md` (optional)
* **Official Whitepaper:** see `WHITEPAPER.md`
* **Genesis Block (Block #0):** `genesis.json`
* **DEX Wrapped Token Contract:** `wAEGIS.sol`

## Quick Start (Local Testnet & Wallet)
1. Install dependencies:
   ```bash
   pip install fastapi uvicorn websockets mnemonic argon2-cffi blake3 httpx
   ```
2. Launch the Post-Quantum Web Wallet & Ghost Channel:
   ```bash
   python -m uvicorn server:app --reload
   ```
3. Run Security Invariant & Economic Audits:
   ```bash
   python security_audit.py
   python economy_audit.py
   ```
