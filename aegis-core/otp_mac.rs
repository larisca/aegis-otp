use rand::RngCore;

/// Просте число Мерсенна 2^127 - 1 для скінченного поля Картера-Вегмана
const MERSENNE_PRIME: u128 = (1u128 << 127) - 1;
pub const PACKET_BLOCK_SIZE: usize = 512;

/// Генерує криптографічно стійкий одноразовий блокнот в оперативній пам'яті
pub fn generate_pad_bytes(size: usize) -> Vec<u8> {
    let mut pad = vec![0u8; size];
    rand::thread_rng().fill_bytes(&mut pad);
    pad
}

/// Інформаційно-теоретичний підпис цілісності Картера-Вегмана (16 байт)
pub fn carter_wegman_mac(data: &[u8], key_r: u128, key_s: u128) -> [u8; 16] {
    let mut acc: u128 = 0;
    for chunk in data.chunks(15) {
        let mut buf = [0u8; 16];
        buf[16 - chunk.len()..].copy_from_slice(chunk);
        let block = u128::from_be_bytes(buf);
        // Використовуємо u128 для безпечного множення за модулем
        acc = (acc.wrapping_add(block)).wrapping_mul(key_r) % MERSENNE_PRIME;
    }
    let tag = acc.wrapping_add(key_s);
    tag.to_be_bytes()
}

/// Шифрує повідомлення (XOR), додає підпис Картера-Вегмана та ЗАТИРАЄ використані байти нулями
pub fn encrypt_and_sign(
    message: &[u8],
    pad: &mut [u8],
    offset: usize,
    direction: i8,
) -> Result<(Vec<u8>, usize), &'static str> {
    if message.len() > PACKET_BLOCK_SIZE - 2 {
        return Err("Повідомлення перевищує розмір блоку 510 байт");
    }

    // Падінг (вирівнювання довжини до 512 байт)
    let mut payload = vec![0u8; PACKET_BLOCK_SIZE];
    let len_bytes = (message.len() as u16).to_be_bytes();
    payload[0..2].copy_from_slice(&len_bytes);
    payload[2..2 + message.len()].copy_from_slice(message);
    rand::thread_rng().fill_bytes(&mut payload[2 + message.len()..]);

    let total_needed = PACKET_BLOCK_SIZE + 32;
    let start_pos = if direction == 1 {
        offset
    } else {
        offset.checked_sub(total_needed).ok_or("Вихід за межі блокнота зліва")?
    };

    if start_pos + total_needed > pad.len() {
        return Err("Недостатньо чистих байтів у блокноті");
    }

    let slice = &mut pad[start_pos..start_pos + total_needed];
    if slice.iter().all(|&b| b == 0) {
        return Err("ПОМИЛКА БЕЗПЕКИ: Спроба повторного використання ключа!");
    }

    // Витягуємо одноразові ключі
    let mut ciphertext = vec![0u8; PACKET_BLOCK_SIZE];
    for i in 0..PACKET_BLOCK_SIZE {
        ciphertext[i] = payload[i] ^ slice[i];
    }

    let mut r_bytes = [0u8; 16];
    let mut s_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&slice[PACKET_BLOCK_SIZE..PACKET_BLOCK_SIZE + 16]);
    s_bytes.copy_from_slice(&slice[PACKET_BLOCK_SIZE + 16..total_needed]);

    let key_r = u128::from_be_bytes(r_bytes) % MERSENNE_PRIME;
    let key_s = u128::from_be_bytes(s_bytes);

    // ІНВАРІАНТ 1: Миттєво затираємо використану частину блокнота нулями
    slice.fill(0);

    let mac_tag = carter_wegman_mac(&ciphertext, key_r, key_s);

    // Збираємо пакет: [start_pos (8)] + [MAC (16)] + [Ciphertext (512)]
    let mut packet = Vec::with_capacity(8 + 16 + PACKET_BLOCK_SIZE);
    packet.extend_from_slice(&(start_pos as u64).to_be_bytes());
    packet.extend_from_slice(&mac_tag);
    packet.extend_from_slice(&ciphertext);

    let next_offset = if direction == 1 {
        offset + total_needed
    } else {
        start_pos
    };

    Ok((packet, next_offset))
}

/// Перевіряє підпис Картера-Вегмана та розшифровує пакет із затиранням ключа
pub fn verify_and_decrypt(packet: &[u8], pad: &mut [u8]) -> Result<Vec<u8>, &'static str> {
    if packet.len() != 8 + 16 + PACKET_BLOCK_SIZE {
        return Err("Невірний розмір пакета");
    }

    let mut pos_bytes = [0u8; 8];
    pos_bytes.copy_from_slice(&packet[0..8]);
    let start_pos = u64::from_be_bytes(pos_bytes) as usize;

    let received_mac = &packet[8..24];
    let ciphertext = &packet[24..];
    let total_needed = PACKET_BLOCK_SIZE + 32;

    if start_pos + total_needed > pad.len() {
        return Err("Невірний зсув блокнота");
    }

    let slice = &mut pad[start_pos..start_pos + total_needed];
    if slice.iter().all(|&b| b == 0) {
        return Err("АТАКА ПОВТОРУ: Цей ключ вже знищено!");
    }

    let mut r_bytes = [0u8; 16];
    let mut s_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&slice[PACKET_BLOCK_SIZE..PACKET_BLOCK_SIZE + 16]);
    s_bytes.copy_from_slice(&slice[PACKET_BLOCK_SIZE + 16..total_needed]);

    let key_r = u128::from_be_bytes(r_bytes) % MERSENNE_PRIME;
    let key_s = u128::from_be_bytes(s_bytes);

    let expected_mac = carter_wegman_mac(ciphertext, key_r, key_s);

    // Затираємо ключ незалежно від результату перевірки
    let mut otp_key = vec![0u8; PACKET_BLOCK_SIZE];
    otp_key.copy_from_slice(&slice[..PACKET_BLOCK_SIZE]);
    slice.fill(0);

    // Constant-time порівняння підписів
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= received_mac[i] ^ expected_mac[i];
    }
    if diff != 0 {
        return Err("ТРИВОГА: Підпис Картера-Вегмана недійсний!");
    }

    let mut payload = vec![0u8; PACKET_BLOCK_SIZE];
    for i in 0..PACKET_BLOCK_SIZE {
        payload[i] = ciphertext[i] ^ otp_key[i];
    }

    let real_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    if real_len > PACKET_BLOCK_SIZE - 2 {
        return Err("Пошкоджена довжина повідомлення");
    }

    Ok(payload[2..2 + real_len].to_vec())
}
