use aegis_core::kem_stream::{handshake_and_expand_pad, recover_secret_3_shares, split_secret_2_of_3};
use aegis_core::otp_mac::{encrypt_and_sign, verify_and_decrypt};
use aegis_core::xmss::{b3_hash, verify_xmss_signature, AegisWallet, WotsKeypair, MAX_LEAVES};

#[test]
fn test_invariant_1_no_pad_reuse_and_replay_protection() {
    let (mut alice_pad, mut bob_pad) = handshake_and_expand_pad(2048);
    let (packet, _) = encrypt_and_sign(b"Top Secret Transfer", &mut alice_pad, 0, 1).unwrap();

    // Перше розшифрування проходить успішно
    let msg = verify_and_decrypt(&packet, &mut bob_pad).unwrap();
    assert_eq!(msg, b"Top Secret Transfer");

    // Атака повтору (Replay Attack): повторна подача того самого пакета має бути заблокована
    let replay_attempt = verify_and_decrypt(&packet, &mut bob_pad);
    assert!(replay_attempt.is_err(), "Атака повтору не була заблокована!");
}

#[test]
fn test_invariant_3_carter_wegman_bit_flip_detection() {
    let (mut alice_pad, mut bob_pad) = handshake_and_expand_pad(2048);
    let (mut packet, _) = encrypt_and_sign(b"1000 AEGIS", &mut alice_pad, 0, 1).unwrap();

    // Зловмисник змінює ОДИН біт у середині зашифрованого пакета
    let last_idx = packet.len() - 1;
    packet[last_idx] ^= 0x01;

    let result = verify_and_decrypt(&packet, &mut bob_pad);
    assert!(result.is_err(), "Підміна біта пройшла перевірку цілісності!");
}

#[test]
fn test_invariant_3_bidirectional_cursor_collision_prevention() {
    // Блокнот на 2176 байт = рівно на 4 пакети по 544 байти
    let (mut pad, _) = handshake_and_expand_pad(544 * 4);
    let mut pad_copy = pad.clone();

    let mut off_alice = 0usize;
    let mut off_bob = 544 * 4;

    // Аліса йде зліва направо (2 пакети), Боб — справа наліво (2 пакети)
    let (p1, next_a1) = encrypt_and_sign(b"A1", &mut pad, off_alice, 1).unwrap();
    off_alice = next_a1;
    let (p2, next_b1) = encrypt_and_sign(b"B1", &mut pad, off_bob, -1).unwrap();
    off_bob = next_b1;
    let (p3, next_a2) = encrypt_and_sign(b"A2", &mut pad, off_alice, 1).unwrap();
    off_alice = next_a2;
    let (p4, next_b2) = encrypt_and_sign(b"B2", &mut pad, off_bob, -1).unwrap();
    off_bob = next_b2;

    assert_eq!(off_alice, off_bob);
    assert_eq!(verify_and_decrypt(&p1, &mut pad_copy).unwrap(), b"A1");
    assert_eq!(verify_and_decrypt(&p2, &mut pad_copy).unwrap(), b"B1");
    assert_eq!(verify_and_decrypt(&p3, &mut pad_copy).unwrap(), b"A2");
    assert_eq!(verify_and_decrypt(&p4, &mut pad_copy).unwrap(), b"B2");

    // 5-й пакет має бути заблокований (блокнот вичерпано, перетин курсорів неможливий)
    assert!(encrypt_and_sign(b"Overflow", &mut pad, off_alice, 1).is_err());
}

#[test]
fn test_invariant_2_xmss_all_leaves_and_forgery_rejection() {
    let wallet = AegisWallet::generate_new();
    let msg_hash = b3_hash(b"tx_payload_data");

    // Перевіряємо всі 64 одноразові ключі дерева Меркла
    for leaf_idx in 0..MAX_LEAVES as u32 {
        let kp = WotsKeypair::derive(&wallet.master_seed, leaf_idx);
        let sig = kp.sign(&msg_hash);
        let path = wallet.get_auth_path(leaf_idx as usize);

        assert!(verify_xmss_signature(&msg_hash, &sig, leaf_idx, &path, &wallet.merkle_root));

        // Спроба підробити інше повідомлення тим самим підписом має провалитися
        let fake_hash = b3_hash(b"hacked_payload");
        assert!(!verify_xmss_signature(&fake_hash, &sig, leaf_idx, &path, &wallet.merkle_root));
    }
}

#[test]
fn test_secret_sharing_recovery() {
    let wallet = AegisWallet::generate_new();
    let (s1, s2, s3) = split_secret_2_of_3(&wallet.master_seed);
    assert_eq!(recover_secret_3_shares(&s1, &s2, &s3), wallet.master_seed);
}
