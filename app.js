function switchTab(tab) {
    document.getElementById('tab-wallet').style.display = tab === 'wallet' ? 'block' : 'none';
    document.getElementById('tab-ghost').style.display = tab === 'ghost' ? 'block' : 'none';
    document.querySelectorAll('.tab-btn').forEach((b, i) => {
        b.classList.toggle('active', (tab === 'wallet' && i === 0) || (tab === 'ghost' && i === 1));
    });
    if (tab === 'wallet') loadWallet();
}

async function loadWallet() {
    const res = await fetch('/wallet/info');
    const d = await res.json();
    document.getElementById('wAddress').innerText = d.address;
    document.getElementById('wBalance').innerText = d.balance + ' AEGIS';
    document.getElementById('wKeys').innerText = `${d.used_keys} / ${d.max_keys} використано`;
    document.getElementById('wBurned').innerText = d.burned_total + ' AEGIS';
    document.getElementById('wMnemonic').innerText = d.mnemonic;
    
    const tbody = document.getElementById('txTable');
    tbody.innerHTML = d.transactions.map(t => 
        `<tr><td>#${t.leaf_index}</td><td>${t.from}</td><td>${t.to}</td><td><b>${t.amount} AEGIS</b></td><td style="color:#f85149;">-${t.burned_fee}</td></tr>`
    ).join('');
}

async function sendTx() {
    const to_address = document.getElementById('toAddr').value.trim();
    const amount = parseFloat(document.getElementById('txAmount').value);
    const res = await fetch('/wallet/send', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ to_address, amount })
    });
    const d = await res.json();
    if (!res.ok) alert("Помилка: " + d.detail);
    loadWallet();
}

async function newWallet() {
    if (!confirm("Створити новий гаманець? Поточний стан буде перезаписано.")) return;
    await fetch('/wallet/new', { method: 'POST' });
    loadWallet();
}

async function restoreWallet() {
    const mnemonic = document.getElementById('restoreInput').value;
    const res = await fetch('/wallet/restore', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ mnemonic })
    });
    const d = await res.json();
    if (!res.ok) alert("Помилка: " + d.detail);
    else { document.getElementById('restoreInput').value = ''; loadWallet(); }
}

let ws;
function connectWS() {
    if (ws) ws.close();
    const role = document.getElementById('role').value;
    ws = new WebSocket(`ws://${location.host}/ws/${role}`);
    ws.binaryType = "arraybuffer";
    ws.onmessage = async (event) => {
        const hex = Array.from(new Uint8Array(event.data)).map(b => b.toString(16).padStart(2, '0')).join('');
        addLog(`📡 Перехоплено з мережі (536 байт шуму):`, hex.slice(0, 80) + "...");
        const res = await fetch('/decrypt', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ receiver: role, packet_hex: hex })
        });
        const data = await res.json();
        addLog(data.text ? `🔓 Розшифровано (Картер-Вегман ОК): <b>${data.text}</b>` : `🚨 ПОМИЛКА: ${data.detail}`);
        updateStatus();
    };
    updateStatus();
}

async function sendMessage() {
    const role = document.getElementById('role').value;
    const input = document.getElementById('msgInput');
    const text = input.value.trim();
    if (!text) return;
    input.value = '';
    const res = await fetch('/encrypt', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ sender: role, text: text })
    });
    const data = await res.json();
    if (data.packet_hex) {
        const bytes = new Uint8Array(data.packet_hex.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));
        ws.send(bytes);
        addLog(`📤 Ви (${role}) відправили: <b>${text}</b>`);
        updateStatus();
    }
}

async function resetPad() {
    await fetch('/reset', { method: 'POST' });
    document.getElementById('chat').innerHTML = '';
    updateStatus();
}

async function updateStatus() {
    const res = await fetch('/status');
    const data = await res.json();
    document.getElementById('remText').innerText = `${data.remaining} / ${data.total}`;
    document.getElementById('remBar').style.width = `${(data.remaining / data.total) * 100}%`;
}

function addLog(title, noise = "") {
    const chat = document.getElementById('chat');
    chat.innerHTML += `<div class="msg">${title}${noise ? `<div class="noise">${noise}</div>` : ''}</div>`;
    chat.scrollTop = chat.scrollHeight;
}

loadWallet();
connectWS();
