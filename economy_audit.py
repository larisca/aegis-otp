import random

# === КОНСТАНТИ ТОКЕНОМІКИ AEGIS (ЗГІДНО З ТЗ v2.3) ===
INITIAL_SUPPLY = 21_000_000.0  # Початкова емісія
BASE_TX_FEE = 0.0001  # Мікрокомісія Layer 1
GHOST_CHANNEL_OPEN_FEE = 0.05  # Плата (спалювання) за відкриття OTP-каналу
GHOST_DAILY_LIMIT = 5000.0  # Антисанкційний добовий ліміт на приватний канал
WHALE_THRESHOLD = 10_000.0  # Поріг великої транзакції ("Кит")
WHALE_BURN_RATE = 0.025  # 2.5% прогресивне спалювання для китів
MAX_NODE_STAKE_PCT = 0.0005  # Hard Stake Cap: макс 0.05% емісії на 1 вузол
DAILY_REWARD_POOL = 500.0  # Фіксований добовий бюджет нагород вузлам


def simulate_network(days: int = 365):
  supply = INITIAL_SUPPLY
  total_burned = 0.0
  total_minted = 0.0
  blocked_whale_ghost_txs = 0

  # Створюємо 200 чесних домашніх вузлів (унікальні провайдери/ASN)
  honest_nodes = [
      {"id": f"home_{i}", "stake": 2000.0, "asn": f"ASN_{i}", "earned": 0.0}
      for i in range(200)
  ]
  # Атака ШІ-ферми: 500 віртуальних вузлів в ОДНОМУ дата-центрі (один ASN)
  sybil_nodes = [
      {
          "id": f"farm_{i}",
          "stake": 10000.0,
          "asn": "ASN_DATACENTER_666",
          "earned": 0.0,
      }
      for i in range(500)
  ]
  all_nodes = honest_nodes + sybil_nodes

  for day in range(1, days + 1):
    daily_burn = 0.0

    # 1. Звичайні користувачі (росте популярність мережі: від 500 до 5000 tx/день)
    active_users = 500 + day * 12
    for _ in range(active_users):
      # Публічний мікропереказ
      daily_burn += BASE_TX_FEE
      # Кожен 10-й відкриває приватний Ghost-канал (спалює монети)
      if random.random() < 0.10:
        daily_burn += GHOST_CHANNEL_OPEN_FEE

    # 2. Дії "Китів" та спроби обійти ліміти (5 великих гравців щодня)
    for _ in range(5):
      whale_amount = random.uniform(20_000.0, 250_000.0)
      # Спроба прогнати мільйони через анонімний Ghost-канал
      if whale_amount > GHOST_DAILY_LIMIT:
        blocked_whale_ghost_txs += (
            1  # Інваріант 5: Протокол блокує тіньовий переказ!
        )
        # Змушені йти через публічний Layer 1 з прогресивним спалюванням 2.5%
        daily_burn += whale_amount * WHALE_BURN_RATE

    # 3. Розподіл нагород Uptime-вузлам (Захист IP/ASN Diversity + Stake Cap)
    max_allowed_stake = supply * MAX_NODE_STAKE_PCT
    asn_counts = {}
    for n in all_nodes:
      asn_counts[n["asn"]] = asn_counts.get(n["asn"], 0) + 1

    weights = []
    for n in all_nodes:
      effective_stake = min(n["stake"], max_allowed_stake)  # Обрізаємо надлишок
      # Штраф за скупчення в одному дата-центрі (1 / кількість_вузлів_в_ASN^2)
      diversity_penalty = 1.0 / (asn_counts[n["asn"]] ** 2)
      weights.append(effective_stake * diversity_penalty)

    total_weight = sum(weights)
    for n, w in zip(all_nodes, weights):
      reward = DAILY_REWARD_POOL * (w / total_weight)
      n["earned"] += reward

    # 4. Баланс Burn-and-Mint Equilibrium (BME)
    supply = supply - daily_burn + DAILY_REWARD_POOL
    total_burned += daily_burn
    total_minted += DAILY_REWARD_POOL

  # Підсумковий звіт аудиту
  avg_honest = sum(n["earned"] for n in honest_nodes) / len(honest_nodes)
  avg_sybil = sum(n["earned"] for n in sybil_nodes) / len(sybil_nodes)

  print(f"=== ЗВІТ ЕКОНОМІЧНОГО АУДИТУ AEGIS-OTP ({days} ДНІВ) ===")
  print(f"Початкова емісія:          {INITIAL_SUPPLY:,.2f} AEGIS")
  print(f"Кінцева емісія:            {supply:,.2f} AEGIS")
  print(f"Всього спалено (BME Burn): {total_burned:,.2f} AEGIS")
  print(f"Всього виплачено вузлам:   {total_minted:,.2f} AEGIS")
  print(
      "Заблоковано спроб 'китів' сховати великі суми в Ghost-каналах:"
      f" {blocked_whale_ghost_txs}"
  )
  print("-" * 55)
  print(f"Середній дохід 1 чесного домашнього вузла: {avg_honest:.2f} AEGIS")
  print(
      f"Середній дохід 1 вузла ШІ-ферми (в ДЦ):    {avg_sybil:.6f} AEGIS"
      " (Атаку придушено!)"
  )


if __name__ == "__main__":
  simulate_network(365)
