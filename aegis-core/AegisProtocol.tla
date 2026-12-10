--------------------------- MODULE AegisProtocol ---------------------------
EXTENDS Naturals, Sequences

CONSTANTS MaxLeaves, DailyGhostLimit, WhaleThreshold

VARIABLES 
    usedLeaves,       \* Множина використаних одноразових ключів XMSS
    aliceOffset,      \* Курсор Аліси (зліва направо)
    bobOffset,        \* Курсор Боба (справа наліво)
    ghostDailyVolume, \* Поточний обсяг переказів у приватному каналі за добу
    burnedSupply      \* Загальна кількість спалених монет (BME)

TypeInvariant ==
    /\ usedLeaves \subseteq (0..MaxLeaves-1)
    /\ aliceOffset <= bobOffset
    /\ ghostDailyVolume <= DailyGhostLimit

Init ==
    /\ usedLeaves = {}
    /\ aliceOffset = 0
    /\ bobOffset = 100
    /\ ghostDailyVolume = 0
    /\ burnedSupply = 0

\* Дія 1: Публічна транзакція Layer 1 (одноразовий ключ спалюється назавжди)
SendLayer1Tx(leaf, amount) ==
    /\ leaf \in (0..MaxLeaves-1)
    /\ leaf \notin usedLeaves  \* Інваріант 1: заборона повторного підпису
    /\ usedLeaves' = usedLeaves \cup {leaf}
    /\ burnedSupply' = burnedSupply + (IF amount > WhaleThreshold THEN (amount * 25) \div 1000 ELSE 1)
    /\ UNCHANGED <<aliceOffset, bobOffset, ghostDailyVolume>>

\* Дія 2: Приватний переказ у Ghost-каналі (Інваріант 3 та Інваріант 5)
SendGhostTx(amount, step) ==
    /\ aliceOffset + step <= bobOffset       \* Заборона перетину курсорів блокнота
    /\ ghostDailyVolume + amount <= DailyGhostLimit \* Антисанкційний ліміт
    /\ aliceOffset' = aliceOffset + step
    /\ ghostDailyVolume' = ghostDailyVolume + amount
    /\ UNCHANGED <<usedLeaves, bobOffset, burnedSupply>>

Next ==
    \/ \E l \in 0..MaxLeaves-1, amt \in 1..50000 : SendLayer1Tx(l, amt)
    \/ \E amt \in 1..5000 : SendGhostTx(amt, 10)

Spec == Init /\ [][Next]_<<usedLeaves, aliceOffset, bobOffset, ghostDailyVolume, burnedSupply>>

\* Головна теорема безпеки: Інваріант типів і меж виконується ЗАВЖДИ
THEOREM Spec => []TypeInvariant
=============================================================================
