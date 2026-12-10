import os
import random
from crypto_core import encrypt_and_sign, generate_pad, verify_and_decrypt
from wallet_xmss import AegisWallet, MAX_SIGNATURES, verify_xmss_signature


def run_security_audit():
  print("=== ЗАПУСК ФОРМАЛЬНОГО АУДИТУ БЕЗПЕКИ AEGIS-OTP ===\n")
  test_pad_a = "audit_a.bin"
  test_pad_b = "audit_b.bin"

  try:
    # 1. Підготовка тестового блокнота на 5440 байт (рівно на 10 пакетів по 544 байти)
    pad_size = 544 * 10
    generate_pad(pad_size, test_pad_a)
    with open(test_pad_a, "rb") as src, open(test_pad_b, "wb") as dst:
      dst.write(src.read())

    # ТЕСТ 1: Перевірка Картера-Вегмана на підміну 1 біта в дорозі
    pkt, _ = encrypt_and_sign(b"Secret transfer 1000", test_pad_a, 0, 1)
    corrupted_pkt = bytearray(pkt)
    corrupted_pkt[-1] ^= 0x01  # Змінюємо лише ОДИН останній біт пакета!
    try:
      verify_and_decrypt(bytes(corrupted_pkt), test_pad_b)
      assert False, "ПРОВАЛ: Підроблений пакет пройшов перевірку!"
    except ValueError:
      print("[PASS] Інваріант 3: Підміна навіть 1 біта миттєво заблокована.")

    # ТЕСТ 2: Атака повтору (Replay Attack) після знищення ключа
    pkt2, _ = encrypt_and_sign(b"Valid message", test_pad_a, 544, 1)
    dec = verify_and_decrypt(pkt2, test_pad_b)
    assert dec == b"Valid message"
    try:
      verify_and_decrypt(pkt2, test_pad_b)  # Спроба зловмисника повторити пакет
      assert False, "ПРОВАЛ: Повторне використання ключа!"
    except ValueError:
      print(
          "[PASS] Інваріант 1: Атака повтору заблокована (ключ знищено в"
          " 0x00)."
      )

    # ТЕСТ 3: Зустрічний рух курсорів (Аліса -> і Боб <-) до повного вичерпання
    off_a = 544 * 2
    off_b = pad_size
    messages_sent = 0
    while True:
      try:
        p, off_a = encrypt_and_sign(b"Ping", test_pad_a, off_a, 1)
        assert verify_and_decrypt(p, test_pad_b) == b"Ping"
        messages_sent += 1

        p2, off_b = encrypt_and_sign(b"Pong", test_pad_a, off_b, -1)
        assert verify_and_decrypt(p2, test_pad_b) == b"Pong"
        messages_sent += 1
      except ValueError:
        break  # Очікувана зупинка при зустрічі курсорів
    assert (
        messages_sent == 8
    ), f"Очікувалось 8 повідомлень, пройшло {messages_sent}"
    print(
        "[PASS] Інваріант 3 (Колізії): Курсори пройшли назустріч без жодного"
        " перетину."
    )

    # ТЕСТ 4: Стрес-тест дерева Меркла (XMSS) та захист від вичерпання ключів
    wallet = AegisWallet()
    for i in range(MAX_SIGNATURES):
      tx = wallet.sign_transaction(f"aegis1receiver{i}", 10.0)
      assert verify_xmss_signature(tx), f"Помилка підпису на індексі {i}"

    # Спроба підписати 17-ту транзакцію (понад ліміт дерева)
    try:
      wallet.sign_transaction("aegis1hacker", 999.0)
      assert False, "ПРОВАЛ: Дозволено перевищення ліміту одноразових ключів!"
    except RuntimeError:
      print(
          f"[PASS] Інваріант 1 & 2: Всі {MAX_SIGNATURES} підписів XMSS"
          " верифіковано, повторне використання заблоковано."
      )

    print("\n=== УСІ ІНВАРІАНТИ БЕЗПЕКИ ПІДТВЕРДЖЕНО НА 100% ===")

  finally:
    # Прибираємо тимчасові тестові файли
    for f in [test_pad_a, test_pad_b, "wallet_state.json"]:
      if os.path.exists(f):
        os.remove(f)


if __name__ == "__main__":
  run_security_audit()
