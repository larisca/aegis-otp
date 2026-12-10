use crate::ledger::{AegisLedger, MICRO_AEGIS};
use crate::xmss::b3_hash;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const BRIDGE_VAULT_ADDRESS: &str = "aegis1bridge000000000000000000000000000vault";

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BridgeMintVoucher {
    pub aegis_tx_hash: String,
    pub evm_recipient: String,
    pub amount_waegis: u64,
    pub innocence_proof: String,
    pub oracle_signature: String,
}

pub struct AegisDexBridge {
    pub oracle_secret: [u8; 32],
    pub processed_deposits: HashSet<String>,
    pub total_locked_micro_aegis: u64,
}

impl AegisDexBridge {
    pub fn new(oracle_seed: &[u8]) -> Self {
        AegisDexBridge {
            oracle_secret: b3_hash(oracle_seed),
            processed_deposits: HashSet::new(),
            total_locked_micro_aegis: 0,
        }
    }

    /// Перевіряє блокування коштів у реєстрі Aegis та випускає криптографічний ваучер
    /// для карбування токенів wAEGIS у мережах Ethereum / Base / Arbitrum (DEX).
    pub fn issue_mint_voucher(
        &mut self,
        ledger: &AegisLedger,
        sender_aegis_addr: &str,
        tx_hash: &str,
        amount_micro_aegis: u64,
        evm_recipient: &str,
    ) -> Result<BridgeMintVoucher, &'static str> {
        if !evm_recipient.starts_with("0x") || evm_recipient.len() != 42 {
            return Err("Невірний формат EVM-адреси отримувача (очікується 0x...)");
        }

        if self.processed_deposits.contains(tx_hash) {
            return Err("АТАКА ПОВТОРУ МОСТУ: Ваучер для цієї транзакції вже випущено!");
        }

        let vault_bal = *ledger.balances.get(BRIDGE_VAULT_ADDRESS).unwrap_or(&0);
        if vault_bal < self.total_locked_micro_aegis + amount_micro_aegis {
            return Err("У сховищі мосту недостатньо заблокованих монет AEGIS!");
        }

        // Обов'язкова перевірка чистоти коштів (ZK-Proof of Innocence) перед виходом на DEX
        let innocence_proof = ledger.generate_proof_of_innocence(sender_aegis_addr)?;

        // Формуємо криптографічний підпис Оракула для смарт-контракту wAEGIS.sol
        let sign_data = format!(
            "MINT_WAEGIS:{}:{}:{}:{}",
            tx_hash, evm_recipient, amount_micro_aegis, innocence_proof
        );
        let mut sig_input = Vec::new();
        sig_input.extend_from_slice(&self.oracle_secret);
        sig_input.extend_from_slice(sign_data.as_bytes());
        let oracle_signature = hex::encode(b3_hash(&sig_input));

        self.processed_deposits.insert(tx_hash.to_string());
        self.total_locked_micro_aegis += amount_micro_aegis;

        Ok(BridgeMintVoucher {
            aegis_tx_hash: tx_hash.to_string(),
            evm_recipient: evm_recipient.to_string(),
            amount_waegis: amount_micro_aegis / MICRO_AEGIS,
            innocence_proof,
            oracle_signature,
        })
    }
}
