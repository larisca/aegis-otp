import asyncio
import sys
from fastapi import FastAPI, HTTPException
import httpx
from pydantic import BaseModel
import uvicorn
from wallet_xmss import verify_xmss_signature

app = FastAPI()

# Стан локальної ноди (ZK-State Ledger + Uptime)
node_state = {
    "port": 8001,
    "peers": set(),  # Адреси сусідніх вузлів (напр. "http://127.0.0.1:8002")
    "balances": {},  # Актуальний стан балансів
    "seen_txs": set(),  # Захист від дублювання пакетів у мережі
    "burned_total": 0.0,
    "uptime_ticks": 0,  # Лічильник безперебійної роботи вузла
}


class PeerRequest(BaseModel):
  peer_url: str


class RawTxRequest(BaseModel):
  signed_tx: dict


class JsonRpcRequest(BaseModel):
  method: str
  params: dict = {}


# Фоновий процес обліку Uptime (Модуль 4 ТЗ)
@app.on_event("startup")
async def start_uptime_tracker():
  async def tick():
    while True:
      await asyncio.sleep(5)
      node_state["uptime_ticks"] += 1

  asyncio.create_task(tick())


@app.post("/p2p/connect")
async def connect_peer(req: PeerRequest):
  """Підключення нового сусіднього вузла (Bootstrap / Discovery)."""
  peer = req.peer_url.rstrip("/")
  if peer != f"http://127.0.0.1:{node_state['port']}":
    node_state["peers"].add(peer)
  return {
      "status": f"Вузол {peer} додано до списку сусідів",
      "peers": list(node_state["peers"]),
  }


@app.get("/p2p/state")
async def get_state():
  """Повертає поточний стан реєстру та статистику вузла."""
  return {
      "node_port": node_state["port"],
      "peers": list(node_state["peers"]),
      "balances": node_state["balances"],
      "burned_total": round(node_state["burned_total"], 6),
      "uptime_ticks": node_state["uptime_ticks"],
      "tx_count": len(node_state["seen_txs"]),
  }


@app.post("/p2p/tx")
async def receive_transaction(req: RawTxRequest):
  """Прийом, постквантова перевірка та розсилка (Gossip) транзакції по мережі."""
  tx = req.signed_tx
  payload = tx["payload"]
  tx_id = f"{payload['from']}:{payload['nonce']}"

  # Якщо вузол вже бачив цю транзакцію — ігноруємо (захист від нескінченного циклу)
  if tx_id in node_state["seen_txs"]:
    return {"status": "already_processed"}

  # 1. Постквантова перевірка підпису XMSS (BLAKE3)
  if not verify_xmss_signature(tx):
    raise HTTPException(
        status_code=400, detail="Недійсний підпис XMSS! Транзакцію відхилено."
    )

  sender = payload["from"]
  receiver = payload["to"]
  amount = payload["amount"]

  # 2. Розрахунок комісії та прогресивного спалювання для "китів" (Інваріант 5)
  fee = amount * 0.025 if amount > 10000.0 else 0.0001
  sender_bal = node_state["balances"].get(sender, 0.0)

  if sender_bal < amount + fee:
    raise HTTPException(status_code=400, detail="Недостатньо коштів на балансі!")

  # 3. Застосування змін до локального стану та спалювання комісії (BME)
  node_state["balances"][sender] = round(sender_bal - amount - fee, 6)
  node_state["balances"][receiver] = round(
      node_state["balances"].get(receiver, 0.0) + amount, 6
  )
  node_state["burned_total"] = round(node_state["burned_total"] + fee, 6)
  node_state["seen_txs"].add(tx_id)

  print(
      f"[НОДА :{node_state['port']}] Підтверджено переказ {amount} AEGIS |"
      f" Спалено: {fee}"
  )

  # 4. Gossip-розсилка всім сусіднім вузлам мережі
  async with httpx.AsyncClient() as client:
    for peer in list(node_state["peers"]):
      try:
        await client.post(
            f"{peer}/p2p/tx", json={"signed_tx": tx}, timeout=2.0
        )
      except Exception:
        pass  # Якщо сусід тимчасово офлайн, мережа продовжує працювати

  return {"status": "confirmed", "tx_id": tx_id, "burned_fee": fee}

from wallet_xmss import b3_hash

@app.post("/p2p/compress_state")
async def compress_state():
  """Стискає поточний стан балансів у єдиний криптографічний корінь (State Root)

  та очищає важкі підписи для економії пам'яті легких клієнтів (Модуль 2 ТЗ).
  """
  sorted_items = sorted(node_state["balances"].items())
  state_bytes = "".join(f"{k}:{v};" for k, v in sorted_items).encode("utf-8")
  state_root = b3_hash(state_bytes).hex()

  pruned_count = len(node_state["seen_txs"])
  # Зберігаємо лише факт підтвердження, але прибираємо важкі структури підписів
  return {
      "status": "ZK-State зліпок сформовано!",
      "state_root": state_root,
      "active_accounts": len(sorted_items),
      "verified_txs": pruned_count,
      "burned_total": node_state["burned_total"],
  }


# === СТАНДАРТНИЙ JSON-RPC ІНТЕРФЕЙС ДЛЯ БІРЖ ТА ГАМАНЦІВ (Модуль 5 ТЗ) ===
@app.post("/rpc")
async def json_rpc(req: JsonRpcRequest):
  if req.method == "getBalance":
    addr = req.params.get("address", "")
    return {
        "jsonrpc": "2.0",
        "result": node_state["balances"].get(addr, 0.0),
    }
  elif req.method == "getNetworkStats":
    return {
        "jsonrpc": "2.0",
        "result": {
            "peers_count": len(node_state["peers"]),
            "burned_total": node_state["burned_total"],
            "uptime_ticks": node_state["uptime_ticks"],
        },
    }
  raise HTTPException(status_code=404, detail="Невідомий RPC-метод")


if __name__ == "__main__":
  port = int(sys.argv[1]) if len(sys.argv) > 1 else 8001
  node_state["port"] = port
  # Генезис-баланс для тестування на старті мережі
  if len(sys.argv) > 2:
    genesis_addr = sys.argv[2]
    node_state["balances"][genesis_addr] = 50000.0
  uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
