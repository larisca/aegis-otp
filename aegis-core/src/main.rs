mod kem_stream;
mod otp_mac;
mod xmss;

use kem_stream::{handshake_and_expand_pad, recover_secret_3_shares, split_secret_2_of_3};
use otp_mac::{encrypt_and_sign, verify_and_decrypt};
use xmss::{b3_hash, verify_xmss_signature, AegisWallet, WotsKeypair};

fn main() {
    println!("=== AEGIS-CORE (RUST PRODUCTION ENGINE) v0.2 ===");

    // 1. Постквантовий обмін ключами ML-KEM-1024 + миттєва генерація блокнота в RAM
    let (mut alice_pad, mut bob_pad) = handshake_and_expand_pad(8192);
    let (packet, _) = encrypt_and_sign(b"ML-KEM-1024 + Shannon OTP Active!", &mut alice_pad, 0, 1).unwrap();
    let decrypted = verify_and_decrypt(&packet, &mut bob_pad).unwrap();
    println!("[1/3] Post-Quantum Ghost Channel: {}", String::from_utf8_lossy(&decrypted));

    // 2. Постквантовий гаманець XMSS + Argon2id + BLAKE3
    let mut wallet = AegisWallet::generate_new();
    let words_count = wallet.mnemonic_phrase.split_whitespace().count();
    println!("[2/3] Гаманець ({words_count} слів) | Адреса: {}", wallet.address);

    // 3. Розподіл кореневого ключа на 3 незалежні фрагменти (Secret Sharing)
    let (s1, s2, s3) = split_secret_2_of_3(&wallet.master_seed);
    let restored = recover_secret_3_shares(&s1, &s2, &s3);
    assert_eq!(wallet.master_seed, restored);
    println!("[3/3] Схема розподілу ключа на 3 носії перевірена: OK");

    // 4. Підпис та перевірка транзакції одноразовим ключем
    let tx_hash = b3_hash(b"transfer:250_AEGIS:to_aegis1recipient");
    let leaf_idx = wallet.next_leaf_index;
    wallet.next_leaf_index += 1;

    let keypair = WotsKeypair::derive(&wallet.master_seed, leaf_idx);
    let signature = keypair.sign(&tx_hash);
    let auth_path = wallet.get_auth_path(leaf_idx as usize);

    assert!(verify_xmss_signature(&tx_hash, &signature, leaf_idx, &auth_path, &wallet.merkle_root));
    println!("[OK] Постквантовий підпис XMSS #{leaf_idx} верифіковано без жодного попередження!");
}
