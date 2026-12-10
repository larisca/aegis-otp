use argon2::Argon2;
use bip39::{Language, Mnemonic};
use blake3::Hasher;
use rand::RngCore;

pub const TREE_HEIGHT: usize = 6; // 2^6 = 64 одноразові ключі на базовому шарі (масштабується до 2^20+)
pub const MAX_LEAVES: usize = 1 << TREE_HEIGHT;

/// Швидкий криптографічний геш BLAKE3 (32 байти)
pub fn b3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Одноразовий підпис Вінтерніца (WOTS+) на базі BLAKE3
pub struct WotsKeypair {
    pub secret_keys: [[u8; 32]; 32],
    pub public_key: [u8; 32],
}

impl WotsKeypair {
    /// Детерміновано виводить одноразову пару ключів із Master Seed та індексу листа
    pub fn derive(master_seed: &[u8; 32], leaf_index: u32) -> Self {
        let mut secret_keys = [[0u8; 32]; 32];
        let mut pk_hasher = Hasher::new();

        for i in 0..32u8 {
            let mut h = Hasher::new();
            h.update(master_seed);
            h.update(&leaf_index.to_be_bytes());
            h.update(&[i]);
            let sk = *h.finalize().as_bytes();
            secret_keys[i as usize] = sk;

            // Проганяємо ланцюжок 15 разів для отримання відкритого ключа сегмента
            let mut pk_part = sk;
            for _ in 0..15 {
                pk_part = b3_hash(&pk_part);
            }
            pk_hasher.update(&pk_part);
        }

        WotsKeypair {
            secret_keys,
            public_key: *pk_hasher.finalize().as_bytes(),
        }
    }

    /// Підписує 32-байтний геш транзакції (використовується лише 1 раз!)
    pub fn sign(&self, msg_hash: &[u8; 32]) -> [[u8; 32]; 32] {
        let mut sig = [[0u8; 32]; 32];
        for i in 0..32 {
            let steps = (msg_hash[i] & 0x0F) as usize;
            let mut val = self.secret_keys[i];
            for _ in 0..steps {
                val = b3_hash(&val);
            }
            sig[i] = val;
        }
        sig
    }
}

/// Промисловий постквантовий гаманець Aegis (XMSS + Argon2id)
pub struct AegisWallet {
    pub mnemonic_phrase: String,
    pub master_seed: [u8; 32],
    pub merkle_root: [u8; 32],
    pub address: String,
    pub next_leaf_index: u32,
    tree_nodes: Vec<Vec<[u8; 32]>>,
}

impl AegisWallet {
    /// Генерує новий гаманець із 24-слівною сід-фразою (256 біт ентропії)
    pub fn generate_new() -> Self {
        let mut entropy = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut entropy);
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
            .expect("Помилка генерації ентропії BIP39");
        Self::from_mnemonic(&mnemonic.to_string()).expect("Помилка ініціалізації")
    }

    /// Відновлює гаманець і все дерево ключів із 24 слів за допомогою Argon2id
    pub fn from_mnemonic(phrase: &str) -> Result<Self, &'static str> {
        let mnemonic = Mnemonic::parse_in(Language::English, phrase.trim())
            .map_err(|_| "Невірна сід-фраза BIP39 (перевірте 24 слова)")?;

        let mut master_seed = [0u8; 32];
        Argon2::default()
            .hash_password_into(mnemonic.to_string().as_bytes(), b"aegis-otp-xmss-salt-v1", &mut master_seed)
            .map_err(|_| "Помилка Argon2id")?;

        // Будуємо листи дерева Меркла
        let mut leaves = Vec::with_capacity(MAX_LEAVES);
        for idx in 0..MAX_LEAVES as u32 {
            leaves.push(WotsKeypair::derive(&master_seed, idx).public_key);
        }

        let mut tree_nodes = vec![leaves];
        while tree_nodes.last().unwrap().len() > 1 {
            let current = tree_nodes.last().unwrap();
            let mut next_level = Vec::with_capacity(current.len() / 2);
            for pair in current.chunks(2) {
                let mut h = Hasher::new();
                h.update(&pair[0]);
                h.update(&pair[1]);
                next_level.push(*h.finalize().as_bytes());
            }
            tree_nodes.push(next_level);
        }

        let merkle_root = tree_nodes.last().unwrap()[0];
        let addr_hash = b3_hash(&merkle_root);
        let address = format!("aegis1{}", hex::encode(&addr_hash[..20]));

        Ok(AegisWallet {
            mnemonic_phrase: mnemonic.to_string(),
            master_seed,
            merkle_root,
            address,
            next_leaf_index: 0,
            tree_nodes,
        })
    }

    /// Повертає шлях автентифікації у дереві Меркла для перевірки підпису
    pub fn get_auth_path(&self, leaf_index: usize) -> Vec<[u8; 32]> {
        let mut path = Vec::with_capacity(TREE_HEIGHT);
        let mut idx = leaf_index;
        for level in 0..TREE_HEIGHT {
            let sibling_idx = idx ^ 1;
            path.push(self.tree_nodes[level][sibling_idx]);
            idx /= 2;
        }
        path
    }
}

/// Незалежна перевірка постквантового підпису вузлами мережі (без доступу до приватного ключа!)
pub fn verify_xmss_signature(
    msg_hash: &[u8; 32],
    signature: &[[u8; 32]; 32],
    leaf_index: u32,
    auth_path: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    let mut pk_hasher = Hasher::new();
    for i in 0..32 {
        let rem_steps = 15 - (msg_hash[i] & 0x0F) as usize;
        let mut val = signature[i];
        for _ in 0..rem_steps {
            val = b3_hash(&val);
        }
        pk_hasher.update(&val);
    }

    let mut current_hash = *pk_hasher.finalize().as_bytes();
    let mut idx = leaf_index as usize;

    for sibling in auth_path {
        let mut h = Hasher::new();
        if idx % 2 == 0 {
            h.update(&current_hash);
            h.update(sibling);
        } else {
            h.update(sibling);
            h.update(&current_hash);
        }
        current_hash = *h.finalize().as_bytes();
        idx /= 2;
    }

    &current_hash == expected_root
}
