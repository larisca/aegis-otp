from datetime import datetime, timezone
import json
from wallet_xmss import b3_hash

def build_genesis_block(
    founder_address: str, testnet_pool_address: str, network_pool_address: str
):
  """Формує Блок №0 (Genesis Block) згідно з Інваріантом 5 нашого ТЗ."""
  total_supply = 21_000_000.0

  # Прозорий розподіл початкової емісії:
  # 5% (1,050,000 AEGIS) - засновнику на розробку протоколу
  # 10% (2,100,000 AEGIS) - пул нагород для ранніх тестувальників (Incentivized Testnet)
  # 85% (17,850,000 AEGIS) - резерв мережі для пулів ліквідності та розвитку екосистеми
  allocations = {
      founder_address: 1_050_000.0,
      testnet_pool_address: 2_100_000.0,
      network_pool_address: 17_850_000.0,
  }

  assert (
      sum(allocations.values()) == total_supply
  ), "Помилка балансу генезис-блоку!"

  genesis_data = {
      "network_name": "Aegis-OTP Mainnet",
      "chain_id": "aegis-mainnet-1",
      "block_height": 0,
      "timestamp": datetime.now(timezone.utc).isoformat(),
      "consensus": "ZK-State Ledger + Uptime Diversity (BFT)",
      "signature_scheme": "XMSS-BLAKE3 + Carter-Wegman-OTP",
      "total_supply": total_supply,
      "allocations": allocations,
  }

  # Обчислюємо незмінний криптографічний відбиток Блоку №0
  raw_bytes = json.dumps(genesis_data, sort_keys=True).encode("utf-8")
  genesis_hash = b3_hash(raw_bytes).hex()
  genesis_data["genesis_hash"] = genesis_hash

  with open("genesis.json", "w", encoding="utf-8") as f:
    json.dump(genesis_data, f, indent=2)

  print("=== ГЕНЕЗИС-БЛОК (БЛОК №0) УСПІШНО СФОРМОВАНО ===")
  print(f"Мережа:        {genesis_data['network_name']}")
  print(f"Загальна сума: {total_supply:,.2f} AEGIS")
  print(f"Genesis Hash:  {genesis_hash}")
  print("Файл 'genesis.json' збережено в корені проєкту.")

if __name__ == "__main__":
  # Використовуємо тестові адреси (перед реальним запуском заміниш на свіжі офлайн-адреси)
  FOUNDER = "aegis1628df388bd2867ee931fba13a9e3974f47707224"
  TESTNET = "aegis1testnet000000000000000000000000000001"
  ECOSYSTEM = "aegis1ecosystem0000000000000000000000000002"
  build_genesis_block(FOUNDER, TESTNET, ECOSYSTEM)
