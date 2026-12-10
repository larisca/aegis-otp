import json
import os
from argon2.low_level import Type, hash_secret_raw
import blake3
from mnemonic import Mnemonic

TREE_HEIGHT = 4
MAX_SIGNATURES = 1 << TREE_HEIGHT
WOTS_LEN = 32
WOTS_W = 256
STATE_FILE = "wallet_state.json"


def b3_hash(data: bytes) -> bytes:
  return blake3.blake3(data).digest()


def chain_hash(val: bytes, steps: int, pub_seed: bytes) -> bytes:
  res = val
  for _ in range(steps):
    res = b3_hash(pub_seed + res)
  return res


class AegisWallet:

  def __init__(self, mnemonic_phrase: str = None, passphrase: str = ""):
    mnemo = Mnemonic("english")
    if mnemonic_phrase is None:
      self.mnemonic = mnemo.generate(strength=256)
    else:
      mnemonic_phrase = " ".join(mnemonic_phrase.strip().split())
      if not mnemo.check(mnemonic_phrase):
        raise ValueError("Невірна сід-фраза! Перевірте всі 24 слова.")
      self.mnemonic = mnemonic_phrase

    salt = b"Aegis-OTP-PostQuantum-Seed-v1"
    self.master_seed = hash_secret_raw(
        secret=self.mnemonic.encode("utf-8"),
        salt=salt + passphrase.encode("utf-8"),
        time_cost=2,
        memory_cost=65536,
        parallelism=2,
        hash_len=32,
        type=Type.ID,
    )
    self.pub_seed = b3_hash(b"PUB_SEED" + self.master_seed)
    self.used_index = 0

    self.leaves = []
    self.tree = []
    self._build_merkle_tree()
    self.address = "aegis1" + self.root.hex()[:40]

  def _get_wots_sk(self, index: int) -> list[bytes]:
    sk = []
    for i in range(WOTS_LEN):
      seed_material = (
          self.master_seed + index.to_bytes(4, "big") + i.to_bytes(2, "big")
      )
      sk.append(b3_hash(seed_material))
    return sk

  def _get_wots_pk_hash(self, index: int) -> bytes:
    sk = self._get_wots_sk(index)
    pk_parts = [chain_hash(s, WOTS_W - 1, self.pub_seed) for s in sk]
    return b3_hash(b"".join(pk_parts))

  def _build_merkle_tree(self):
    self.leaves = [self._get_wots_pk_hash(i) for i in range(MAX_SIGNATURES)]
    self.tree = [self.leaves]
    current_level = self.leaves
    while len(current_level) > 1:
      next_level = []
      for i in range(0, len(current_level), 2):
        combined = b3_hash(current_level[i] + current_level[i + 1])
        next_level.append(combined)
      self.tree.append(next_level)
      current_level = next_level
    self.root = self.tree[-1][0]

  def sign_transaction(
      self, to_address: str, amount: float, fee: float = 0.0001
  ) -> dict:
    if self.used_index >= MAX_SIGNATURES:
      raise RuntimeError(
          "Усі одноразові ключі дерева вичерпано! Потрібне оновлення дерева."
      )

    idx = self.used_index
    tx_payload = {
        "from": self.address,
        "to": to_address,
        "amount": round(amount, 6),
        "fee": round(fee, 6),
        "nonce": idx,
    }
    tx_data_str = json.dumps(tx_payload, sort_keys=True)
    msg_hash = b3_hash(tx_data_str.encode("utf-8"))
    sk = self._get_wots_sk(idx)

    wots_sig = []
    for i in range(WOTS_LEN):
      steps = msg_hash[i]
      wots_sig.append(chain_hash(sk[i], steps, self.pub_seed).hex())

    auth_path = []
    curr_idx = idx
    for level in range(TREE_HEIGHT):
      sibling_idx = curr_idx ^ 1
      auth_path.append(self.tree[level][sibling_idx].hex())
      curr_idx //= 2

    # ІНВАРІАНТ 1: Одноразовий ключ використано назавжди
    self.used_index += 1
    save_wallet_state(self)

    return {
        "payload": tx_payload,
        "pub_seed": self.pub_seed.hex(),
        "leaf_index": idx,
        "wots_signature": wots_sig,
        "auth_path": auth_path,
    }


def verify_xmss_signature(signed_tx: dict) -> bool:
  tx_data_str = json.dumps(signed_tx["payload"], sort_keys=True)
  msg_hash = b3_hash(tx_data_str.encode("utf-8"))
  pub_seed = bytes.fromhex(signed_tx["pub_seed"])
  wots_sig = [bytes.fromhex(h) for h in signed_tx["wots_signature"]]

  recovered_pk_parts = []
  for i in range(WOTS_LEN):
    remaining_steps = (WOTS_W - 1) - msg_hash[i]
    recovered_pk_parts.append(chain_hash(wots_sig[i], remaining_steps, pub_seed))

  current_node = b3_hash(b"".join(recovered_pk_parts))

  idx = signed_tx["leaf_index"]
  for sibling_hex in signed_tx["auth_path"]:
    sibling = bytes.fromhex(sibling_hex)
    if idx % 2 == 0:
      current_node = b3_hash(current_node + sibling)
    else:
      current_node = b3_hash(sibling + current_node)
    idx //= 2

  expected_address = "aegis1" + current_node.hex()[:40]
  return expected_address == signed_tx["payload"]["from"]


def save_wallet_state(wallet: AegisWallet):
  data = {
      "mnemonic": wallet.mnemonic,
      "used_index": wallet.used_index,
      "address": wallet.address,
  }
  with open(STATE_FILE, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)


def load_or_create_wallet(mnemonic_phrase: str = None) -> AegisWallet:
  if mnemonic_phrase is None and os.path.exists(STATE_FILE):
    with open(STATE_FILE, "r", encoding="utf-8") as f:
      data = json.load(f)
    w = AegisWallet(mnemonic_phrase=data["mnemonic"])
    w.used_index = data.get("used_index", 0)
    return w
  w = AegisWallet(mnemonic_phrase=mnemonic_phrase)
  save_wallet_state(w)
  return w
