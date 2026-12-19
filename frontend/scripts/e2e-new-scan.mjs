// Brauzer sinovi: hisobot ochiq turganda yangi skan ("Boshqa saytni skan qilish",
// hisobot ostidagi forma, yuqori paneldagi "Skan", "orqaga", jarayon, xato holatlari, chop etish).
//
//   VITE_API_BASE_URL=https://api.sergak.dev npm run build
//   node scripts/e2e-new-scan.mjs [skrinshot-katalogi]
//
// Tashqi so'rov yo'q (README, "Brauzerda sinov"): dist/ lokal serverda vercel.json header'lari
// bilan; Chrome vaqtinchalik profil va --host-resolver-rules bilan (127.0.0.1 dan boshqa host
// resolve qilinmaydi); api.sergak.dev so'rovlari DevTools Fetch bilan DNS'gacha ushlanib,
// tests/fixtures/api/ dan javob beriladi.
import http from 'node:http';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { extname, join, normalize } from 'node:path';

const ROOT = new URL('..', import.meta.url).pathname;
const DIST = join(ROOT, 'dist');
const SHOTS = process.argv[2] || null;
const API = 'https://api.sergak.dev';
const vercel = JSON.parse(readFileSync(join(ROOT, 'vercel.json'), 'utf8'));
const profile = JSON.parse(readFileSync(join(ROOT, 'src/generated/profile.json'), 'utf8'));
const done = JSON.parse(readFileSync(join(ROOT, 'tests/fixtures/api/scan-done.json'), 'utf8'));
if (!existsSync(join(DIST, 'index.html'))) {
  console.error('dist/ yo‘q: avval VITE_API_BASE_URL=https://api.sergak.dev npm run build');
  process.exit(2);
}

// ---------- dist/ — Vercel kabi: avval fayl, keyin rewrite; header'lar ----------
const headers = Object.fromEntries(vercel.headers.flatMap((h) => h.headers.map((x) => [x.key, x.value])));
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2',
  '.woff': 'font/woff', '.json': 'application/json', '.webmanifest': 'application/manifest+json' };
const server = http.createServer((req, res) => {
  const p = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname)).replace(/^(\.\.[/\\])+/, '');
  let f = join(DIST, p);
  if (existsSync(f) && statSync(f).isDirectory()) f = join(f, 'index.html');
  let status = 200;
  if (!existsSync(f)) {
    const rw = vercel.rewrites.find((r) => new RegExp(`^${r.source}$`).test(p));
    if (rw) f = join(DIST, rw.destination); else status = 404;
  }
  res.writeHead(status, { ...headers, 'Content-Type': TYPES[extname(f)] || 'application/octet-stream' });
  res.end(status === 404 ? 'not found' : readFileSync(f));
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const ORIGIN = `http://127.0.0.1:${server.address().port}`;

// ---------- soxta API ----------
const uuid = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const api = { posts: [], gets: {}, running: new Set(), failed: new Set(), seq: 0 };
function apiReply(method, path, body) {
  if (method === 'OPTIONS') return [204, null];
  if (path === '/health') {
    return [200, { status: 'ok', api_version: `${profile.api_compat}.0`, schema_version: profile.schema_version,
      rules_version: profile.rules_version }];
  }
  if (method === 'POST' && path === '/scan') {
    const { url } = JSON.parse(body || '{}');
    api.posts.push(url);
    const id = uuid(++api.seq);
    if (/sekin/.test(url)) api.running.add(id);
    if (/javobsiz/.test(url)) api.failed.add(id);
    api[id] = url;
    return [202, { scan_id: id, status: 'queued', reused: false }];
  }
  const m = path.match(/^\/scan\/([0-9a-f-]+)$/);
  if (m) {
    const id = m[1];
    api.gets[id] = (api.gets[id] || 0) + 1;
    if (!api[id]) return [404, { detail: 'not found' }];
    if (api.running.has(id)) return [200, { scan_id: id, status: 'running', url: api[id] }];
    if (api.failed.has(id)) return [200, { scan_id: id, status: 'failed', url: api[id], error: 'connect timeout' }];
    return [200, { ...done, scan_id: id, requested_url: api[id] }];
  }
  return [404, { detail: 'not found' }];
}

// ---------- Chrome (CDP) ----------
const profileDir = mkdtempSync(join(tmpdir(), 'sergak-e2e-'));
const port = 9400 + Math.floor(Math.random() * 400);
const chrome = spawn('google-chrome', ['--headless=new', '--disable-gpu', '--no-sandbox', '--hide-scrollbars',
  '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', `--user-data-dir=${profileDir}`,
  `--remote-debugging-port=${port}`, 'about:blank'], { stdio: 'ignore' });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let target;
for (let i = 0; i < 75 && !target; i++) {
  await sleep(200);
  try { target = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((t) => t.type === 'page'); } catch { /* hali yo'q */ }
}
if (!target) { console.error('Chrome ishga tushmadi'); process.exit(2); }
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener('open', r));
let seq = 0;
const pending = new Map();
const problems = [];
ws.addEventListener('message', async (e) => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); return; }
  if (m.method === 'Fetch.requestPaused') {
    const { request, requestId } = m.params;
    const u = new URL(request.url);
    const [status, body] = apiReply(request.method, u.pathname, request.postData);
    const h = [['Access-Control-Allow-Origin', ORIGIN], ['Access-Control-Allow-Methods', 'GET, POST, OPTIONS'],
      ['Access-Control-Allow-Headers', 'Content-Type'], ['Content-Type', 'application/json']];
    send('Fetch.fulfillRequest', { requestId, responseCode: status, responseHeaders: h.map(([name, value]) => ({ name, value })),
      body: Buffer.from(body === null ? '' : JSON.stringify(body)).toString('base64') });
  }
  if (m.method === 'Runtime.exceptionThrown') problems.push(`exception: ${m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text}`);
  if (m.method === 'Log.entryAdded' && m.params.entry.level === 'error' && !/status of 404/.test(m.params.entry.text)) {
    problems.push(`${m.params.entry.source}: ${m.params.entry.text}`);
  }
});
const send = (method, params = {}) => new Promise((r) => { const i = ++seq; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
for (const d of ['Page', 'Runtime', 'Log']) await send(`${d}.enable`);
await send('Fetch.enable', { patterns: [{ urlPattern: `${API}/*` }] });
await send('Emulation.setFocusEmulationEnabled', { enabled: true });
await send('Page.addScriptToEvaluateOnNewDocument', { source:
  "document.addEventListener('securitypolicyviolation', (e) => console.error('CSP ' + e.violatedDirective + ' ' + e.blockedURI));" });

const js = async (expr) => {
  const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.result.exceptionDetails) throw new Error(`${expr}\n${r.result.exceptionDetails.exception?.description}`);
  return r.result.result.value;
};
async function until(expr, what, ms = 8000) {
  for (let t = 0; t < ms; t += 100) { if (await js(expr)) return; await sleep(100); }
  throw new Error(`kutildi, bo'lmadi: ${what}`);
}
const viewport = (w, h) => send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: w < 600 });
async function shot(name, selector) {
  if (!SHOTS) return;
  if (selector) await js(`document.querySelector(${JSON.stringify(selector)})?.scrollIntoView({block: 'start'}); window.scrollBy(0, -72); true`);
  await sleep(250);
  const r = await send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(SHOTS, `${name}.png`), Buffer.from(r.result.data, 'base64'));
}
if (SHOTS) mkdirSync(SHOTS, { recursive: true });

const type = (sel, v) => js(`(() => { const i = document.querySelector(${JSON.stringify(sel)});
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(i, ${JSON.stringify(v)});
  i.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
const click = (sel) => js(`(() => { const b = document.querySelector(${JSON.stringify(sel)}); b.click(); return true; })()`);
const clickText = (sel, text) => js(`(() => { const b = [...document.querySelectorAll(${JSON.stringify(sel)})]
  .find((x) => x.textContent.trim() === ${JSON.stringify(text)}); b.click(); return true; })()`);
const path = () => js('location.pathname');
const hasReport = () => js("!!document.querySelector('article.report')");
const formState = () => js(`(() => { const i = document.querySelector('.hero .scan-form input');
  return i ? { value: i.value, focused: document.activeElement === i } : null; })()`);

let passed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log(`  ✓ ${name}`); } catch (e) { console.log(`  ✗ ${name}\n    ${e.message}`); process.exitCode = 1; }
}
const eq = (a, b, what) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(`${what}: ${JSON.stringify(a)} != ${JSON.stringify(b)}`); };

async function scanFromHome(host) {
  await type('.hero .scan-form input', host);
  await click('.hero .scan-form button[type=submit]');
  await until("location.pathname.startsWith('/skan/') && !!document.querySelector('article.report')", `hisobot (${host})`);
}

for (const [label, w, h] of [['desktop', 1440, 1000], ['mobil', 390, 844]]) {
  console.log(`\n${label} (${w}px)`);
  await viewport(w, h);
  await send('Page.navigate', { url: `${ORIGIN}/` });
  await until("!!document.querySelector('.hero .scan-form input')", 'bosh sahifa');
  const posts0 = api.posts.length;
  let first;

  await check('skan tugagach "Boshqa saytni skan qilish" — amallar qatorida birinchi, Ikkinchi tur', async () => {
    await scanFromHome(`birinchi-${label}.example`);
    first = await path();
    eq(api.posts.slice(posts0), [`birinchi-${label}.example`], 'POST /scan');
    const btn = await js("(() => { const b = document.querySelector('.report-actions button'); return [b.textContent, b.className]; })()");
    eq(btn, ['Boshqa saytni skan qilish', 'btn btn-ghost new-scan-btn'], 'birinchi tugma');
    await shot(`${label}-1-hisobot-tepa`);
  });

  await check('bosilganda: hisobot yopiladi, / , maydon bo‘sh va fokusda', async () => {
    await click('.new-scan-btn');
    await until("location.pathname === '/' && !!document.querySelector('.hero .scan-form input')", '/');
    eq(await hasReport(), false, 'hisobot');
    eq(await formState(), { value: '', focused: true }, 'maydon');
    await shot(`${label}-2-yangi-skan-forma`);
  });

  await check('"orqaga" oldingi hisobotni qaytaradi (qayta so‘rovsiz)', async () => {
    const gets = api.gets[first.split('/').pop()];
    await js('history.back(), true');
    await until(`location.pathname === ${JSON.stringify(first)} && !!document.querySelector('article.report')`, 'oldingi hisobot');
    eq(api.gets[first.split('/').pop()], gets, 'GET /scan/<id> soni');
  });

  await check('hisobot ostidagi forma: noto‘g‘ri manzil — o‘sha xato matni, POST yo‘q', async () => {
    const n = api.posts.length;
    await type('.report-next .scan-form input', 'example,uz');
    await click('.report-next .scan-form button[type=submit]');
    await until("!!document.querySelector('.report-next .field-msg')", 'maydon xatosi');
    eq(await js("document.querySelector('.report-next .field-msg').textContent"), 'Domenni nuqta bilan yozing, masalan example.uz', 'xato');
    eq(api.posts.length, n, 'POST soni');
    await shot(`${label}-3-hisobot-ostidagi-forma`, '.report-next');
  });

  await check('hisobot ostidagi forma POST /scan yuboradi; yangi hisobot; "orqaga" — oldingisi', async () => {
    await type('.report-next .scan-form input', `ikkinchi-${label}.example`);
    await click('.report-next .scan-form button[type=submit]');
    await until(`location.pathname.startsWith('/skan/') && location.pathname !== ${JSON.stringify(first)} && !!document.querySelector('article.report')`, 'yangi hisobot');
    eq(api.posts.at(-1), `ikkinchi-${label}.example`, 'POST /scan url');
    eq(await js("document.querySelector('.report-next .scan-form input').value"), '', 'pastki forma bo‘sh');
    await js('history.back(), true');
    await until(`location.pathname === ${JSON.stringify(first)} && !!document.querySelector('article.report')`, 'oldingi hisobot');
    await js('history.forward(), true');
    await until(`location.pathname !== ${JSON.stringify(first)} && !!document.querySelector('article.report')`, 'oldinga');
  });

  await check('yuqori paneldagi "Skan" hisobot ochiq turganda: /, bo‘sh, fokusda; "orqaga" — hisobot', async () => {
    const here = await path();
    if (label === 'mobil') {
      await click('.menu-btn');
      await until("!!document.querySelector('.mobile-menu a')", 'mobil menyu');
      await clickText('.mobile-menu a', 'Skan');
      await until("!document.querySelector('.mobile-menu')", 'menyu yopildi');
    } else {
      await clickText('.top-nav a', 'Skan');
    }
    await until("location.pathname === '/' && !!document.querySelector('.hero .scan-form input')", '/');
    eq(await formState(), { value: '', focused: true }, 'maydon');
    await js('history.back(), true');
    await until(`location.pathname === ${JSON.stringify(here)} && !!document.querySelector('article.report')`, 'hisobot');
  });

  await check('jarayon ekranida "Boshqa saytni skan qilish": /, bo‘sh, fokusda; skan natijasi kelmaydi', async () => {
    await click('.new-scan-btn');
    await until("!!document.querySelector('.hero .scan-form input')", '/');
    await type('.hero .scan-form input', `sekin-${label}.example`);
    await click('.hero .scan-form button[type=submit]');
    await until("!!document.querySelector('.progress')", 'jarayon');
    await shot(`${label}-4-jarayon`);
    await clickText('.progress-actions button', 'Boshqa saytni skan qilish');
    await until("!document.querySelector('.progress') && !!document.querySelector('.hero .scan-form input')", 'forma');
    eq(await formState(), { value: '', focused: true }, 'maydon');
    const id = uuid(api.seq);
    api.running.delete(id);                     // skan endi tugaydi — natija ko'rsatilmasligi kerak
    await sleep(3500);
    eq([await path(), await hasReport()], ['/', false], 'bekor qilingan skan');
  });

  await check('"Sayt javob bermadi": faqat "Qayta urinish", takroriy tugma yo‘q', async () => {
    await type('.hero .scan-form input', `javobsiz-${label}.example`);
    await click('.hero .scan-form button[type=submit]');
    await until("!!document.querySelector('.hero-error .notice-title')", 'xato');
    eq(await js("document.querySelector('.hero-error .notice-title').textContent"), 'Sayt javob bermadi', 'sarlavha');
    eq(await js("[...document.querySelectorAll('main button')].map((b) => b.textContent).filter((t) => /Qayta urinish|Boshqa saytni|Yangi skan/.test(t))"),
      ['Qayta urinish'], 'tugmalar');
  });

  await check('"Skan topilmadi": faqat "Yangi skan boshlash" → /, bo‘sh, fokusda', async () => {
    await send('Page.navigate', { url: `${ORIGIN}/skan/${uuid(999)}` });
    await until("!!document.querySelector('.hero-error .notice-title')", '404');
    eq(await js("document.querySelector('.hero-error .notice-title').textContent"), 'Skan topilmadi', 'sarlavha');
    eq(await js("[...document.querySelectorAll('main button')].map((b) => b.textContent).filter((t) => /Qayta urinish|Boshqa saytni|Yangi skan/.test(t))"),
      ['Yangi skan boshlash'], 'tugmalar');
    await clickText('.hero-error button', 'Yangi skan boshlash');
    await until("location.pathname === '/' && !document.querySelector('.hero-error')", '/');
    eq(await formState(), { value: '', focused: true }, 'maydon');
  });

  await check('chop etish: tugma va forma yashirin', async () => {
    await send('Page.navigate', { url: `${ORIGIN}${first}` });
    await until("!!document.querySelector('article.report') && !!document.querySelector('.report-next')", 'hisobot');
    await send('Emulation.setEmulatedMedia', { media: 'print' });
    const vis = await js(`['.new-scan-btn', '.report-next', '.report-next form', '.report-actions']
      .map((s) => getComputedStyle(document.querySelector(s)).display)`);
    await send('Emulation.setEmulatedMedia', { media: '' });
    eq(vis, ['none', 'none', 'none', 'none'], 'display');
  });
}

console.log(`\n${passed} ta tekshiruv o'tdi${problems.length ? `; konsol/CSP xatolari:\n  ${problems.join('\n  ')}` : '; konsol va CSP xatosi yo‘q'}`);
if (problems.length) process.exitCode = 1;
ws.close();
chrome.kill();
server.close();
rmSync(profileDir, { recursive: true, force: true });
