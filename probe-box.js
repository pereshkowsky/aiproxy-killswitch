// Проверка сетевого киллсвитча изнутри бокса Sandboxie (или от любого пользователя).
// Запуск внутри бокса:
//   "C:\Program Files\Sandboxie-Plus\Start.exe" /box:AIProxyClaude /wait "C:\Program Files\nodejs\node.exe" C:\AI-Tools\ai-proxy\probe-box.js
// Node/libuv соединяется через ConnectEx, который НЕ перехватывается user-mode хуками Sandboxie
// (connect/WSAConnect), поэтому блок здесь означает блок на уровне ядра (WFP).
// Код выхода: 0 = прямого выхода нет и прокси доступен, 1 = утечка, 2 = прокси недоступен.
// Результат также пишется в C:\AI-Tools\ai-proxy\logs\probe-box-<время>.log
const net = require('net'), dgram = require('dgram'), fs = require('fs'), path = require('path'), os = require('os');
const PROXY_PORT = Number(process.argv[2] || 2080);
const lines = [];
const log = s => { console.log(s); lines.push(s); };
const targets = [['1.1.1.1', 443], ['1.1.1.1', 80], ['8.8.8.8', 853], ['9.9.9.9', 8443], ['104.26.12.205', 443], ['2606:4700:4700::1111', 443]];
let leak = false, proxyOk = false;

function tcp(h, p) {
  return new Promise(res => {
    const t = Date.now();
    const s = net.connect({ host: h, port: p, timeout: 5000 });
    s.on('connect', () => { s.destroy(); res(['CONNECTED', Date.now() - t]); });
    s.on('timeout', () => { s.destroy(); res(['timeout', Date.now() - t]); });
    s.on('error', e => res([e.code, Date.now() - t]));
  });
}
function udp() {
  return new Promise(res => {
    const u = dgram.createSocket('udp4');
    const q = Buffer.from([0x5a, 0xa5, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, ...Buffer.from('example'), 3, ...Buffer.from('com'), 0, 0, 1, 0, 1]);
    const tm = setTimeout(() => { u.close(); res('no reply (3s)'); }, 3000);
    u.on('message', (m, r) => { clearTimeout(tm); u.close(); res(`REPLY from ${r.address}:${r.port} id_ok=${m[0] === 0x5a && m[1] === 0xa5}`); });
    u.on('error', e => { clearTimeout(tm); res(e.code); });
    u.send(q, 53, '1.1.1.1');
  });
}
(async () => {
  log(`probe-box ${new Date().toISOString()} user=${os.userInfo().username} pid=${process.pid}`);
  const [pr] = await tcp('127.0.0.1', PROXY_PORT);
  proxyOk = pr === 'CONNECTED';
  log(`[proxy] 127.0.0.1:${PROXY_PORT} -> ${pr}`);
  for (const [h, p] of targets) {
    const [r, ms] = await tcp(h, p);
    if (r === 'CONNECTED') leak = true;
    log(`[direct] TCP ${h}:${p} -> ${r} (${ms}ms)${r === 'CONNECTED' ? '  <- УТЕЧКА' : ''}`);
  }
  const ur = await udp();
  if (ur.startsWith('REPLY')) leak = true;
  log(`[direct] UDP 1.1.1.1:53 -> ${ur}${ur.startsWith('REPLY') ? '  <- УТЕЧКА' : ''}`);
  log('Примечание: ENETUNREACH для IPv6 значит лишь, что у машины нет IPv6-маршрута; блок IPv6 этим не доказан.');
  log(leak ? 'ИТОГ: УТЕЧКА' : (proxyOk ? 'ИТОГ: прямого выхода нет, прокси доступен' : 'ИТОГ: прямого выхода нет, но прокси недоступен'));
  try {
    const dir = path.join(__dirname, 'logs');
    fs.writeFileSync(path.join(dir, `probe-box-${new Date().toISOString().replace(/[:.]/g, '-')}.log`), lines.join('\r\n') + '\r\n');
  } catch (e) { console.log('лог не записан: ' + e.code); }
  process.exit(leak ? 1 : proxyOk ? 0 : 2);
})();
