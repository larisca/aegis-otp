use aegis_core::ledger::{
    AegisLedger, SignedTransaction, TransactionPayload, MICRO_AEGIS,
};
use aegis_core::xmss::{AegisWallet, WotsKeypair};

fn main() {
    println!("=== AEGIS-CORE (RUST ENGINE) — ФАЗА 3: LEDGER & TOKENOMICS ===");

    // 1. Створюємо гаманець засновника та ініціалізуємо Генезис-реєстр (21 млн AEGIS)
    let mut founder = AegisWallet::generate_new();
    let mut ledger = AegisLedger::new_genesis(&founder.address);
    println!("[1/4] Генезис-реєстр створено. Емісія: {} AEGIS", ledger.total_supply / MICRO_AEGIS);

    // 2. Підписуємо великий переказ на 20,000 AEGIS (перевірка анти-китового податку 2.5%)
    let receiver = "aegis1999888777666555444333222111000aaabbb";
    let leaf_idx = founder.next_leaf_index;
    founder.next_leaf_index += 1;

    let payload = TransactionPayload {
        from: founder.address.clone(),
        to: receiver.to_string(),
        amount: 20_000 * MICRO_AEGIS,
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

    let burned_fee = ledger.apply_transaction(&signed_tx).expect("Помилка транзакції");
    println!(
        "[2/4] Переказ 20,000 AEGIS підтверджено! Спалено комісію кита (2.5%): {} AEGIS",
        burned_fee / MICRO_AEGIS
    );

    // 3. Тест захисту від ферм дата-центрів (ASN Diversity)
    ledger.register_node("aegis1home_node_ua", 5_000 * MICRO_AEGIS, "ASN_HOME_KYIV");
    ledger.register_node("aegis1farm_node_1", 50_000 * MICRO_AEGIS, "ASN_DATACENTER_X");
    ledger.register_node("aegis1farm_node_2", 50_000 * MICRO_AEGIS, "ASN_DATACENTER_X");
    ledger.distribute_epoch_rewards(1_000 * MICRO_AEGIS);
    println!(
        "[3/4] Нагороди розподілено | Домашній вузол отримав: {} мікро-AEGIS | Вузол ферми: {} мікро-AEGIS",
        ledger.balances["aegis1home_node_ua"],
        ledger.balances["aegis1farm_node_1"]
    );

    // 4. Стиснення стану (ZK-State Snapshot) та Proof of Innocence
    let snapshot = ledger.generate_state_snapshot();
    let poi = ledger.generate_proof_of_innocence(receiver).unwrap();
    println!("[4/4] ZK-State Root (Блок #{}): {}", snapshot.block_height, snapshot.state_root);
    println!("[OK] Proof of Innocence для отримувача: {}...", &poi[..24]);
}
