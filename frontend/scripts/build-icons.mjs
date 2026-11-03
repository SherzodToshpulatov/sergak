// Brend fayllarini frontend/brand/ dagi SVG manbalardan generatsiya qiladi:
//   public/favicon.svg, favicon.ico (16+32), apple-touch-icon.png (180, fon bilan),
//   icon-192.png, icon-512.png, icon-maskable-512.png (xavfsiz zona 80%), og-image.png.
// Build'ning qismi emas: natijalar repo'da, belgi o'zgarganda qo'lda ishga tushiriladi:
//   node scripts/build-icons.mjs          (frontend/ ichida; npm ci kerak — shriftlar)
// Talab: Node >= 22 (global WebSocket) va google-chrome (yoki CHROME=<yo'l>).
// Chrome headless DevTools protokoli orqali boshqariladi — dependency qo'shilmaydi.
import { spawn } from 'node:child_process';
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { buildIco, checkIcons, pngInfo } from './icons-lib.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const BRAND = join(ROOT, 'brand');
const PUBLIC = join(ROOT, 'public');
const CHROME = process.env.CHROME || 'google-chrome';

// mark.svg — yagona manba; variantlar sahifa DOM'ida yasaladi (fayl o'zgarmaydi).
const VARIANTS = {
  // yumaloq kvadrat, burchaklar shaffof
  rounded: '',
  // 16px: skan chizig'i kulrang dog'ga aylanadi — faqat "S"
  noScan: `document.getElementById('scan').remove();`,
  // to'liq kvadrat fon (iOS o'zi yumaloqlaydi; shaffof joy qora bo'lardi)
  square: `document.getElementById('bg').setAttribute('rx', '0');`,
  // maskable: to'liq fon, belgi 80% xavfsiz zonada (markazdan 0.8 masshtab)
  maskable: `document.getElementById('bg').setAttribute('rx', '0');
    document.getElementById('glyph').setAttribute('transform', 'translate(16 16) scale(0.8) translate(-16 -16)');`,
};

const OUTPUTS = [
  // [fayl, manba, variant, kenglik, balandlik, shaffof fon]
  ['ico-16.png', 'mark.svg', 'noScan', 16, 16, true],
  ['ico-32.png', 'mark.svg', 'rounded', 32, 32, true],
  ['apple-touch-icon.png', 'mark.svg', 'square', 180, 180, false],
  ['icon-192.png', 'mark.svg', 'rounded', 192, 192, true],
  ['icon-512.png', 'mark.svg', 'rounded', 512, 512, true],
  ['icon-maskable-512.png', 'mark.svg', 'maskable', 512, 512, false],
  ['og-image.png', 'og-image.svg', null, 1200, 630, false],
];

// ---------- Chrome DevTools protokoli ----------

async function launchChrome() {
  const profile = mkdtempSync(join(tmpdir(), 'sergak-icons-'));
  const proc = spawn(CHROME, [
    '--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run',
    '--no-default-browser-check', '--allow-file-access-from-files',
    '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'pipe'] });
  const wsBrowser = await new Promise((resolve, reject) => {
    let err = '';
    proc.on('error', (e) => reject(new Error(`${CHROME} ishga tushmadi: ${e.message} (CHROME=<yo'l> bering)`)));
    proc.stderr.on('data', (d) => {
      err += d;
      const m = err.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) resolve(m[1]);
    });
    proc.on('exit', (code) => reject(new Error(`chrome chiqdi (${code}): ${err.slice(-500)}`)));
  });
  const port = new URL(wsBrowser).port;
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const page = targets.find((t) => t.type === 'page');
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((r, j) => { ws.onopen = r; ws.onerror = () => j(new Error('CDP ulanmadi')); });
  let id = 0;
  const pending = new Map();
  const listeners = new Map();
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(`${msg.error.message}`));
      else resolve(msg.result);
    } else if (msg.method && listeners.has(msg.method)) {
      listeners.get(msg.method).forEach((f) => f(msg.params));
    }
  };
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    pending.set(++id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
  const once = (method) => new Promise((resolve) => {
    const arr = listeners.get(method) || [];
    const f = (p) => { listeners.set(method, arr.filter((x) => x !== f)); resolve(p); };
    listeners.set(method, [...arr, f]);
  });
  const close = () => { ws.close(); proc.kill(); rmSync(profile, { recursive: true, force: true }); };
  return { send, once, close };
}

async function evaluate(cdp, expression) {
  const r = await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(`${expression}: ${r.exceptionDetails.exception?.description || r.exceptionDetails.text}`);
  return r.result.value;
}

async function render(cdp, [, source, variant, width, height, transparent]) {
  await cdp.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
  await cdp.send('Emulation.setDefaultBackgroundColorOverride',
    transparent ? { color: { r: 0, g: 0, b: 0, a: 0 } } : {});
  const loaded = cdp.once('Page.loadEventFired');
  await cdp.send('Page.navigate', { url: pathToFileURL(join(BRAND, source)).href });
  await loaded;
  if (variant) await evaluate(cdp, `(() => { ${VARIANTS[variant]} })()`);
  if (source === 'og-image.svg') {
    // Shriftlar haqiqatan yuklanganini tekshirish: aks holda tizim shrifti bilan chiqardi.
    const faces = await evaluate(cdp, `document.fonts.ready.then(() =>
      [...document.fonts].map((f) => f.family.replace(/"/g, '') + ':' + f.status))`);
    const bad = faces.filter((f) => !f.endsWith(':loaded'));
    if (faces.length !== 2 || bad.length) throw new Error(`og-image shriftlari yuklanmadi: ${faces.join(', ')}`);
  }
  await evaluate(cdp, 'new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))');
  const { data } = await cdp.send('Page.captureScreenshot', {
    format: 'png', clip: { x: 0, y: 0, width, height, scale: 1 }, captureBeyondViewport: false,
  });
  return Buffer.from(data, 'base64');
}

// ---------- Asosiy ----------

const cdp = await launchChrome();
const out = {};
try {
  await cdp.send('Page.enable');
  for (const spec of OUTPUTS) {
    out[spec[0]] = await render(cdp, spec);
    const { width, height, colorType } = pngInfo(out[spec[0]]);
    console.log(`${spec[0]}: ${width}x${height} colorType=${colorType}`);
  }
} finally {
  cdp.close();
}

copyFileSync(join(BRAND, 'mark.svg'), join(PUBLIC, 'favicon.svg'));
writeFileSync(join(PUBLIC, 'favicon.ico'), buildIco([out['ico-16.png'], out['ico-32.png']]));
for (const [name, buf] of Object.entries(out)) {
  if (!name.startsWith('ico-')) writeFileSync(join(PUBLIC, name), buf);
}
const problems = checkIcons(PUBLIC);
if (problems.length) {
  console.error(`xato:\n  ${problems.join('\n  ')}`);
  process.exit(1);
}
// manifest.webmanifest — statik fayl (public/), skript uni yozmaydi, faqat tekshiradi.
console.log('public/: tayyor');
