// Drive the real visible Chrome through the WordPress admin: login, plugin page,
// connector settings, and (optionally) paste a pairing token from a 0600 file.
// Secrets are read from env / files and never printed.
//
// Env: CDP_PORT(9223), WP_USER, WP_PASS, TOKEN_FILE (optional), SHOT_DIR
import fs from 'node:fs';

const port = process.env.CDP_PORT || 9223;
const base = process.env.WP_BASE || 'http://127.0.0.1:18090';
const shotDir = process.env.SHOT_DIR || '/tmp';

const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
const page = targets.find((t) => t.type === 'page' && t.url.startsWith('http')) || targets.find((t) => t.type === 'page');
const ws = new WebSocket(page.webSocketDebuggerUrl);
let nextId = 1;
const pending = new Map();
const loadWaiters = [];

await new Promise((res, rej) => { ws.addEventListener('open', res, { once: true }); ws.addEventListener('error', rej, { once: true }); });
ws.addEventListener('message', (ev) => {
  const m = JSON.parse(ev.data);
  if (m.id && pending.has(m.id)) {
    const { resolve, reject } = pending.get(m.id); pending.delete(m.id);
    m.error ? reject(new Error(JSON.stringify(m.error))) : resolve(m.result);
  } else if (m.method === 'Page.loadEventFired') {
    while (loadWaiters.length) loadWaiters.shift()();
  }
});
const send = (method, params = {}) => new Promise((resolve, reject) => {
  const id = nextId++; pending.set(id, { resolve, reject });
  ws.send(JSON.stringify({ id, method, params }));
});
const waitLoad = (ms = 15000) => new Promise((resolve) => {
  const t = setTimeout(resolve, ms);
  loadWaiters.push(() => { clearTimeout(t); resolve(); });
});
const evaluate = async (expression) => {
  const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error('eval failed: ' + JSON.stringify(r.exceptionDetails.text || r.exceptionDetails));
  return r.result?.value;
};
const shot = async (name) => {
  const s = await send('Page.captureScreenshot', { format: 'png', fromSurface: true });
  const p = `${shotDir}/${name}`; fs.writeFileSync(p, Buffer.from(s.data, 'base64'));
  console.log('shot', p);
};
const goto = async (url) => { const l = waitLoad(); await send('Page.navigate', { url }); await l; };

await send('Page.enable');
await send('Runtime.enable');
await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });

const user = process.env.WP_USER;
const pass = process.env.WP_PASS;
if (!user || !pass) { console.error('WP_USER/WP_PASS required'); process.exit(2); }

// 1) Login
await goto(`${base}/wp-login.php`);
await evaluate(`document.getElementById('user_login').value=${JSON.stringify(user)};document.getElementById('user_pass').value=${JSON.stringify(pass)};document.getElementById('wp-submit').click();true`);
await waitLoad();
const loggedIn = await evaluate(`!!document.getElementById('wpadminbar') || location.pathname.indexOf('wp-admin')===0`);
console.log('logged_in', loggedIn);
if (!loggedIn) { await shot('admin-login-failed.png'); console.error('login failed'); process.exit(3); }

// 2) Plugins page
await goto(`${base}/wp-admin/plugins.php`);
const connStatus = await evaluate(`(()=>{const r=[...document.querySelectorAll('tr[data-plugin]')].map(tr=>({id:tr.getAttribute('data-plugin'),active:tr.className.includes('active')}));return r.find(x=>x.id&&x.id.includes('rpscan-connector'))||null;})()`);
console.log('connector_row', JSON.stringify(connStatus));
await shot('08-connector-plugins.png');

// 3) Settings page before
await goto(`${base}/wp-admin/options-general.php?page=rpscan-connector`);
await shot('10a-connector-settings-before.png');

// 4) Optionally paste token and save
if (process.env.TOKEN_FILE && fs.existsSync(process.env.TOKEN_FILE)) {
  const token = fs.readFileSync(process.env.TOKEN_FILE, 'utf8').trim();
  console.log('token_length', token.length);
  const l = waitLoad();
  await evaluate(`(()=>{document.getElementById('rpscan_token').value=${JSON.stringify(token)};const c=document.getElementById('rpscan_allow_insecure_local');if(c)c.checked=true;document.querySelector('form input[type=submit]').click();return true;})()`);
  await l;
  await waitLoad(3000);
  const notice = await evaluate(`(document.querySelector('.notice')||{}).innerText||''`);
  console.log('notice', JSON.stringify(notice.trim()));
  await shot('10b-connector-settings-paired.png');
}

ws.close();
