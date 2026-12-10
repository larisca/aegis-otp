import os
from crypto_core import encrypt_and_sign, generate_pad, verify_and_decrypt
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from wallet_xmss import MAX_SIGNATURES, load_or_create_wallet, verify_xmss_signature

app = FastAPI()

# --- 1. Стан Ghost-каналу (OTP) ---
PAD_SIZE = 1024 * 100
state = {
    "alice": {"pad": "alice_pad.bin", "offset": 0, "dir": 1},
    "bob": {"pad": "bob_pad.bin", "offset": PAD_SIZE, "dir": -1},
}
active_connections: dict[str, WebSocket] = {}


def init_pads():
  generate_pad(PAD_SIZE, "alice_pad.bin")
  with open("alice_pad.bin", "rb") as src, open("bob_pad.bin", "wb") as dst:
    dst.write(src.read())
  state["alice"]["offset"] = 0
  state["bob"]["offset"] = PAD_SIZE


init_pads()

# --- 2. Стан Гаманця та Реєстру (Layer 1) ---
current_wallet = load_or_create_wallet()
ledger = {
    "balances": {
        current_wallet.address: 1000.0  # Генезис-баланс для тестування
    },
    "burned_total": 0.0,  # Лічильник спалених монет (BME)
    "transactions": [],
}


class MsgRequest(BaseModel):
  sender: str
  text: str


class DecryptRequest(BaseModel):
  receiver: str
  packet_hex: str


class RestoreWalletRequest(BaseModel):
  mnemonic: str


class SendTxRequest(BaseModel):
  to_address: str
  amount: float


@app.get("/")
async def get_ui():
  with open("index.html", "r", encoding="utf-8") as f:
    return HTMLResponse(f.read())

@app.get("/")
async def get_ui():
  with open("index.html", "r", encoding="utf-8") as f:
    return HTMLResponse(f.read())


@app.get("/app.js")
async def get_js():
  with open("app.js", "r", encoding="utf-8") as f:
    return HTMLResponse(f.read(), media_type="application/javascript")


# === API для Гаманця та Реєстру ===


# === API для Гаманця та Реєстру ===
@app.get("/wallet/info")
async def wallet_info():
  bal = ledger["balances"].get(current_wallet.address, 0.0)
  return {
      "address": current_wallet.address,
      "mnemonic": current_wallet.mnemonic,
      "balance": round(bal, 6),
      "used_keys": current_wallet.used_index,
      "max_keys": MAX_SIGNATURES,
      "burned_total": round(ledger["burned_total"], 6),
      "transactions": ledger["transactions"][-10:][::-1],
  }


@app.post("/wallet/new")
async def wallet_new():
  global current_wallet
  if os.path.exists("wallet_state.json"):
    os.remove("wallet_state.json")
  current_wallet = load_or_create_wallet()
  ledger["balances"][current_wallet.address] = 1000.0
  return {"status": "Створено новий постквантовий гаманець!"}


@app.post("/wallet/restore")
async def wallet_restore(req: RestoreWalletRequest):
  global current_wallet
  try:
    current_wallet = load_or_create_wallet(mnemonic_phrase=req.mnemonic)
    if current_wallet.address not in ledger["balances"]:
      ledger["balances"][current_wallet.address] = 1000.0
    return {"status": "Гаманець успішно відновлено!"}
  except Exception as e:
    raise HTTPException(status_code=400, detail=str(e))


@app.post("/wallet/send")
async def wallet_send(req: SendTxRequest):
  fee = 0.0001  # Обов'язкова мікрокомісія Layer 1 (ТЗ Модуль 4)
  sender = current_wallet.address
  bal = ledger["balances"].get(sender, 0.0)

  if req.amount <= 0:
    raise HTTPException(status_code=400, detail="Сума має бути більшою за 0")
  if bal < req.amount + fee:
    raise HTTPException(
        status_code=400, detail="Недостатньо монет для переказу та мікрокомісії"
    )

  try:
    # Підписуємо транзакцію черговим одноразовим ключем XMSS
    signed_tx = current_wallet.sign_transaction(req.to_address, req.amount, fee)

    # Перевірка підпису мережею
    if not verify_xmss_signature(signed_tx):
      raise HTTPException(
          status_code=400, detail="Помилка перевірки постквантового підпису!"
      )

    # Оновлюємо баланси та СПАЛЮЄМО мікрокомісію (Інваріант BME)
    ledger["balances"][sender] = round(bal - req.amount - fee, 6)
    ledger["balances"][req.to_address] = round(
        ledger["balances"].get(req.to_address, 0.0) + req.amount, 6
    )
    ledger["burned_total"] = round(ledger["burned_total"] + fee, 6)

    ledger["transactions"].append({
        "leaf_index": signed_tx["leaf_index"],
        "from": sender[:14] + "...",
        "to": req.to_address[:14] + "...",
        "amount": req.amount,
        "burned_fee": fee,
    })
    return {
        "status": "Транзакцію підтверджено та підписано одноразовим ключем!",
        "leaf_index": signed_tx["leaf_index"],
    }
  except Exception as e:
    raise HTTPException(status_code=400, detail=str(e))


# === API для Ghost-каналу (OTP) ===
@app.post("/reset")
async def reset_pads():
  init_pads()
  return {"status": "Новий блокнот згенеровано!", "remaining": PAD_SIZE}


@app.get("/status")
async def get_status():
  used_alice = state["alice"]["offset"]
  used_bob = PAD_SIZE - state["bob"]["offset"]
  remaining = PAD_SIZE - used_alice - used_bob
  return {"remaining": max(0, remaining), "total": PAD_SIZE}


@app.websocket("/ws/{role}")
async def websocket_endpoint(websocket: WebSocket, role: str):
  await websocket.accept()
  active_connections[role] = websocket
  try:
    while True:
      encrypted_packet = await websocket.receive_bytes()
      target = "bob" if role == "alice" else "alice"
      if target in active_connections:
        await active_connections[target].send_bytes(encrypted_packet)
  except WebSocketDisconnect:
    active_connections.pop(role, None)


@app.post("/encrypt")
async def api_encrypt(req: MsgRequest):
  user = state[req.sender]
  packet, next_off = encrypt_and_sign(
      req.text.encode("utf-8"), user["pad"], user["offset"], user["dir"]
  )
  user["offset"] = next_off
  return {"packet_hex": packet.hex()}


@app.post("/decrypt")
async def api_decrypt(req: DecryptRequest):
  user = state[req.receiver]
  packet = bytes.fromhex(req.packet_hex)
  plaintext = verify_and_decrypt(packet, user["pad"])
  return {"text": plaintext.decode("utf-8")}
