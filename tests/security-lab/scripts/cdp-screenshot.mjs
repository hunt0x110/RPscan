// Capture a screenshot of the real, visible Chrome tab over the DevTools
// Protocol (no headless). Requires Chrome started with
//   --remote-debugging-port=9223 --user-data-dir=/tmp/rpscan-chrome-cdp
// Usage: node cdp-screenshot.mjs <url> <out.png>
import fs from 'node:fs';

const port = process.env.CDP_PORT || 9223;
const [, , url, out] = process.argv;
if (!url || !out) {
  console.error('usage: node cdp-screenshot.mjs <url> <out.png>');
  process.exit(2);
}

const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
const page = targets.find((t) => t.type === 'page' && t.url.startsWith('http')) || targets.find((t) => t.type === 'page');
if (!page) throw new Error('no page target');

const ws = new WebSocket(page.webSocketDebuggerUrl);
let nextId = 1;
const pending = new Map();
const events = [];

const send = (method, params = {}) =>
  new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });

await new Promise((res, rej) => {
  ws.addEventListener('open', res, { once: true });
  ws.addEventListener('error', rej, { once: true });
});

ws.addEventListener('message', (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) {
    const { resolve, reject } = pending.get(msg.id);
    pending.delete(msg.id);
    msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
  } else if (msg.method) {
    events.push(msg.method);
  }
});

await send('Page.enable');
await send('Emulation.setDeviceMetricsOverride', {
  width: 1280, height: 900, deviceScaleFactor: 1, mobile: false,
});
const loaded = new Promise((resolve) => {
  const timer = setTimeout(resolve, 4000);
  const check = setInterval(() => {
    if (events.includes('Page.loadEventFired')) { clearInterval(check); clearTimeout(timer); resolve(); }
  }, 100);
});
await send('Page.navigate', { url });
await loaded;

const shot = await send('Page.captureScreenshot', { format: 'png', fromSurface: true });
fs.writeFileSync(out, Buffer.from(shot.data, 'base64'));
console.log(`captured ${url} -> ${out} (${fs.statSync(out).size} bytes)`);
ws.close();
