import os
import secrets

PRIME = (1 << 127) - 1  # Просте число Мерсенна 2^127 - 1
PACKET_BLOCK_SIZE = 512  # Фіксований розмір пакета для маскування довжини

def generate_pad(size_bytes: int, filename: str):
  with open(filename, "wb") as f:
    f.write(os.urandom(size_bytes))

def carter_wegman_mac(data: bytes, key_r: int, key_s: int) -> bytes:
  acc = 0
  for i in range(0, len(data), 15):
    block = int.from_bytes(data[i : i + 15], "big")
    acc = ((acc + block) * key_r) % PRIME
  tag = (acc + key_s) % (1 << 128)
  return tag.to_bytes(16, "big")

def encrypt_and_sign(
    message: bytes, pad_file: str, offset: int, direction: int
) -> tuple[bytes, int]:
  """direction = 1 (Аліса: зліва направо), direction = -1 (Боб: справа наліво)"""
  # Доповнюємо повідомлення до фіксованого розміру (захист від аналізу трафіку)
  msg_len_bytes = len(message).to_bytes(2, "big")
  padded_msg = msg_len_bytes + message
  if len(padded_msg) > PACKET_BLOCK_SIZE:
    raise ValueError(
        f"Повідомлення завелике (макс {PACKET_BLOCK_SIZE - 2} байт для MVP)"
    )

  padding = os.urandom(PACKET_BLOCK_SIZE - len(padded_msg))
  payload = padded_msg + padding  # Рівно 512 байт

  total_needed = PACKET_BLOCK_SIZE + 32  # 512 байт ключ + 32 байти на MAC

  # Визначаємо початкову позицію читання залежно від напрямку
  start_pos = offset if direction == 1 else offset - total_needed

  with open(pad_file, "r+b") as f:
    f.seek(0, os.SEEK_END)
    file_size = f.tell()
    if start_pos < 0 or start_pos + total_needed > file_size:
      raise ValueError("Блокнот вичерпано або зіткнення курсорів!")

    f.seek(start_pos)
    pad_chunk = f.read(total_needed)
    if pad_chunk == b"\x00" * total_needed:
      raise ValueError("ПОМИЛКА БЕЗПЕКИ: Спроба повторного використання ключа!")

    otp_key = pad_chunk[:PACKET_BLOCK_SIZE]
    key_r = (
        int.from_bytes(
            pad_chunk[PACKET_BLOCK_SIZE : PACKET_BLOCK_SIZE + 16], "big"
        )
        % PRIME
    )
    key_s = int.from_bytes(
        pad_chunk[PACKET_BLOCK_SIZE + 16 : total_needed], "big"
    )

    # ІНВАРІАНТ 1: Миттєво знищуємо використані байти нулями
    f.seek(start_pos)
    f.write(b"\x00" * total_needed)

  ciphertext = bytes(p ^ k for p, k in zip(payload, otp_key))
  mac_tag = carter_wegman_mac(ciphertext, key_r, key_s)

  # Пакет: [start_pos (8 байт)] + [MAC (16 байт)] + [Шифротекст (512 байт)] = 536 байт
  packet = start_pos.to_bytes(8, "big") + mac_tag + ciphertext
  next_offset = (
      offset + total_needed if direction == 1 else offset - total_needed
  )
  return packet, next_offset

def verify_and_decrypt(packet: bytes, pad_file: str) -> bytes:
  if len(packet) != 8 + 16 + PACKET_BLOCK_SIZE:
    raise ValueError("Невірний розмір пакета!")

  start_pos = int.from_bytes(packet[:8], "big")
  received_mac = packet[8:24]
  ciphertext = packet[24:]
  total_needed = PACKET_BLOCK_SIZE + 32

  with open(pad_file, "r+b") as f:
    f.seek(start_pos)
    pad_chunk = f.read(total_needed)
    if len(pad_chunk) < total_needed or pad_chunk == b"\x00" * total_needed:
      raise ValueError("АТАКА ПОВТОРУ: Цей відрізок блокнота вже знищено!")

    otp_key = pad_chunk[:PACKET_BLOCK_SIZE]
    key_r = (
        int.from_bytes(
            pad_chunk[PACKET_BLOCK_SIZE : PACKET_BLOCK_SIZE + 16], "big"
        )
        % PRIME
    )
    key_s = int.from_bytes(
        pad_chunk[PACKET_BLOCK_SIZE + 16 : total_needed], "big"
    )

    # Знищуємо використаний ключ у отримувача
    f.seek(start_pos)
    f.write(b"\x00" * total_needed)

  # ІНВАРІАНТ 2: Перевірка Картера-Вегмана ДО розшифрування
  expected_mac = carter_wegman_mac(ciphertext, key_r, key_s)
  if not secrets.compare_digest(received_mac, expected_mac):
    raise ValueError("ТРИВОГА: Підпис недійсний! Пакет змінено в дорозі.")

  payload = bytes(c ^ k for c, k in zip(ciphertext, otp_key))
  real_len = int.from_bytes(payload[:2], "big")
  return payload[2 : 2 + real_len]
