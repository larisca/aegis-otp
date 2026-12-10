import httpx
from wallet_xmss import load_or_create_wallet

wallet = load_or_create_wallet()
receiver = "aegis1999888777666555444333222111000aaabbb"

u1 = "http://127.0.0.1" + ":8001"
u2 = "http://127.0.0.1" + ":8002"

# 1. З'єднуємо вузли 8001 і 8002 у єдину P2P-мережу
httpx.post(u1 + "/p2p/connect", json={"peer_url": u2})
httpx.post(u2 + "/p2p/connect", json={"peer_url": u1})
print("[OK] Вузли :8001 та :8002 об'єднано в P2P-мережу.")

# 2. Підписуємо транзакцію на 15,000 AEGIS (активує анти-китовий податок 2.5%!)
tx = wallet.sign_transaction(receiver, amount=15000.0)
print(f"[OK] Підписано одноразовим ключем #{tx['leaf_index']} гаманця {wallet.address}")

# 3. Відправляємо транзакцію ТІЛЬКИ на Вузол :8001
res = httpx.post(u1 + "/p2p/tx", json={"signed_tx": tx})
print("[ВУЗОЛ :8001 Відповідь]:", res.json())

# 4. Перевіряємо через стандартний біржовий JSON-RPC на Вузлі :8002, чи дійшли монети!
rpc_res = httpx.post(u2 + "/rpc", json={"method": "getBalance", "params": {"address": receiver}})
print("[ВУЗОЛ :8002 JSON-RPC Баланс отримувача]:", rpc_res.json()["result"], "AEGIS")
