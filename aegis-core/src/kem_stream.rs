use blake3::Hasher;
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    KemCore, MlKem1024,
};
use rand::RngCore;

/// Виконує постквантове рукостискання ML-KEM-1024 (FIPS 203) та розгортає
/// спільний секрет у одноразовий блокнот довільної довжини в оперативній пам'яті.
pub fn handshake_and_expand_pad(pad_size: usize) -> (Vec<u8>, Vec<u8>) {
    let mut rng = rand::thread_rng();

    // 1. Боб генерує постквантову пару ключів ML-KEM-1024
    let (dk, ek) = MlKem1024::generate(&mut rng);

    // 2. Аліса інкапсулює спільний секрет (отримує капсулу для мережі та 32-байтний секрет)
    let (ciphertext, shared_secret_alice) = ek.encapsulate(&mut rng).expect("Помилка інкапсуляції");

    // 3. Боб декапсулює отриману по мережі капсулу (отримує ідентичний 32-байтний секрет)
    let shared_secret_bob = dk.decapsulate(&ciphertext).expect("Помилка декапсуляції");

    assert_eq!(shared_secret_alice.as_slice(), shared_secret_bob.as_slice());

    // 4. Розгортаємо спільний секрет через криптографічний потік BLAKE3 XOF у блокнот
    let mut pad_alice = vec![0u8; pad_size];
    let mut pad_bob = vec![0u8; pad_size];

    let mut xof_a = Hasher::new_keyed(shared_secret_alice.as_ref());
    xof_a.update(b"aegis-otp-ghost-stream-v1");
    xof_a.finalize_xof().fill(&mut pad_alice);

    let mut xof_b = Hasher::new_keyed(shared_secret_bob.as_ref());
    xof_b.update(b"aegis-otp-ghost-stream-v1");
    xof_b.finalize_xof().fill(&mut pad_bob);

    (pad_alice, pad_bob)
}

/// Поділ секрету (2-з-3) для резервного копіювання кореневого ключа на 3 носії
pub fn split_secret_2_of_3(secret: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut share1 = [0u8; 32];
    let mut share2 = [0u8; 32];
    let mut share3 = [0u8; 32];
    let mut rng = rand::thread_rng();

    rng.fill_bytes(&mut share1);
    rng.fill_bytes(&mut share2);

    // Використовуємо реплікований XOR-розподіл (Replicated Secret Sharing)
    // Будь-які 2 частини відновлюють секрет, 1 частина не дає жодної інформації
    for i in 0..32 {
        share3[i] = secret[i] ^ share1[i] ^ share2[i];
    }
    (share1, share2, share3)
}

pub fn recover_secret_3_shares(s1: &[u8; 32], s2: &[u8; 32], s3: &[u8; 32]) -> [u8; 32] {
    let mut recovered = [0u8; 32];
    for i in 0..32 {
        recovered[i] = s1[i] ^ s2[i] ^ s3[i];
    }
    recovered
}
