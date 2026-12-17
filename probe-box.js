// Запуск от локального aiproxy. 0 — отказ доступа, 1 — утечка, 2 — нет подтверждения.
const net = require('net'), dgram = require('dgram'), fs = require('fs'), path = require('path'), os = require('os');
const PROXY_PORT = 2080;
const {spawnSync} = require('child_process');
const gate = spawnSync(path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
  ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(__dirname, 'check-firewall.ps1'), '-CheckIdentity'],
  {stdio: 'inherit'});
if (gate.status !== 0) process.exit(2);
const lines = [];
const log = s => { console.log(s); lines.push(s); };
const targets = [['1.1.1.1', 443], ['1.1.1.1', 80], ['8.8.8.8', 853], ['9.9.9.9', 8443], ['104.26.12.205', 443], ['2606:4700:4700::1111', 443]];
let uncertain = false;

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
    u.on('error', e => { clearTimeout(tm); u.close(); res(e.code); });
    u.send(q, 53, '1.1.1.1');
  });
}
(async () => {
  log(`probe-box ${new Date().toISOString()} user=${os.userInfo().username} pid=${process.pid}`);
  const [pr] = await tcp('127.0.0.1', PROXY_PORT);
  if (pr !== 'CONNECTED') { log('Прокси недоступен'); process.exit(2); }
  log(`[proxy] 127.0.0.1:${PROXY_PORT} -> ${pr}`);
  for (const [h, p] of targets) {
    const [r, ms] = await tcp(h, p);
    if (r !== 'EACCES' && r !== 'EPERM') uncertain = true;
    log(`[direct] TCP ${h}:${p} -> ${r} (${ms}ms)${r === 'CONNECTED' ? '  <- УТЕЧКА' : ''}`);
    if (r === 'CONNECTED') process.exit(1);
  }
  const ur = await udp();
  if (ur.startsWith('REPLY')) { log('УТЕЧКА UDP'); process.exit(1); }
  if (ur !== 'EACCES' && ur !== 'EPERM') uncertain = true;
  log(`[direct] UDP 1.1.1.1:53 -> ${ur}${ur.startsWith('REPLY') ? '  <- УТЕЧКА' : ''}`);
  log('Примечание: ENETUNREACH для IPv6 значит лишь, что у машины нет IPv6-маршрута; блок IPv6 этим не доказан.');
  log(uncertain ? 'Нет подтверждения блокировки' : 'Windows отказала в доступе. Адрес прокси сверяется отдельно.');
  try {
    const dir = path.join(__dirname, 'logs');
    fs.writeFileSync(path.join(dir, `probe-box-${new Date().toISOString().replace(/[:.]/g, '-')}.log`), lines.join('\r\n') + '\r\n');
  } catch (e) { console.log('лог не записан: ' + e.code); }
  process.exit(uncertain ? 2 : 0);
})();
