// ============================================================
// sergak-api mijozi (shartnoma: frontend/README.md).
//   POST /scan {url}      -> 202 {scan_id, status, reused}  (200 — cooldown, reused)
//   GET  /scan/{id}       -> (sahifa /skan/<id> ham) {status: queued|running|done|failed, url, requested_url,
//                             created_at, rules_version, report, error}
//                            (rules_version — skanning o'zidan; report.rules_version bilan bir xil;
//                             url — asosiy o'lchov https://<host>/, requested_url — kiritilgan)
//   GET  /stats?pool=...  -> hovuz statistikasi
//   GET  /health          -> {api_version, schema_version, rules_version, ...}
//
// API manzili: VITE_API_BASE_URL (production'da majburiy — brauzer API'ga to'g'ridan-
// to'g'ri murojaat qiladi; proksi ishlatilmaydi, aks holda API IP limiti proksining
// IP'sini ko'radi). Dev'da standart — /api (Vite proxy).
//
// Xatolar:
//   - API JSON xato qaytardi (429, 422, 503 ...) — ApiError, foydalanuvchiga
//     ko'rsatiladi. JSON 503 — server ishlayapti, lekin navbat (Redis) yo'q.
//   - API'ga yetib bo'lmadi (tarmoq xatosi, router 502/503/504, JSON emas, javob
//     REQUEST_TIMEOUT_MS ichida kelmadi):
//       production — server uxlab yotgan bo'lishi mumkin (Heroku): holat "waking"
//         ("Server uyg'onmoqda"), WAKE_DEADLINE_MS gacha avtomatik qayta urinish,
//         keyin ApiError(MSG_UNREACHABLE);
//       dev — demo rejim (namunaviy ma'lumot). Mock moduli faqat dev'da dinamik
//         yuklanadi: production build'da u umuman bo'lmaydi.
//   - Javob WAKE_NOTICE_MS dan kechiksa ham holat "waking" (javob kelguncha).
// ============================================================

export const MSG_UNAVAILABLE = 'Server vaqtincha ishlamayapti, keyinroq urinib ko‘ring';
export const MSG_UNREACHABLE = 'Server bilan aloqa yo‘q. Internet aloqasini tekshiring yoki keyinroq urinib ko‘ring.';
export const MSG_NO_BASE = 'Frontend sozlanmagan: VITE_API_BASE_URL berilmagan (API manzili).';

// Vaqtlar (ms). Testlarda kichraytiriladi.
export const TIMING = {
  WAKE_NOTICE_MS: 4000,       // javob shundan kechiksa — "Server uyg'onmoqda"
  REQUEST_TIMEOUT_MS: 35000,  // Heroku router so'rovni 30 s ushlab turadi
  WAKE_DEADLINE_MS: 120000,   // jami qayta urinish vaqti
  RETRY_BASE_MS: 2000,        // 2, 4, 8, 10, 10 ... s
  RETRY_MAX_MS: 10000,
  OPEN_DEADLINE_MS: 120000,   // /skan/<id>: tugamagan skanni kutish (backoff bilan)
  OPEN_POLL_MAX_MS: 10000,    // 1.5, 3, 6, 10, 10 ... s
};

// Har chaqiruvda o'qiladi (testlarda vi.stubEnv bilan o'zgartiriladi)
export function apiBase() {
  const b = (import.meta.env.VITE_API_BASE_URL || '').trim();
  if (b) return b.replace(/\/+$/, '');
  return import.meta.env.DEV ? '/api' : null;
}

// ---------- Holat: demo (faqat dev) va aloqa ----------

let demoMode = false;
const demoListeners = new Set();

export function onDemoModeChange(fn) {
  demoListeners.add(fn);
  fn(demoMode);
  return () => demoListeners.delete(fn);
}

export function isDemoMode() {
  return demoMode;
}

function enterDemo() {
  if (!demoMode) {
    demoMode = true;
    demoListeners.forEach((fn) => fn(true));
  }
}

// 'ok' | 'waking' | 'down'
let connection = 'ok';
const connListeners = new Set();

export function onConnectionChange(fn) {
  connListeners.add(fn);
  fn(connection);
  return () => connListeners.delete(fn);
}

export function connectionState() {
  return connection;
}

function setConnection(state) {
  if (state !== connection) {
    connection = state;
    connListeners.forEach((fn) => fn(state));
  }
}

// Faqat testlar uchun
export function _resetState() {
  demoMode = false;
  connection = 'ok';
}

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

class Unreachable extends Error {}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function requestOnce(base, path, options) {
  const ctrl = new AbortController();
  const notice = setTimeout(() => setConnection('waking'), TIMING.WAKE_NOTICE_MS);
  const abort = setTimeout(() => ctrl.abort(), TIMING.REQUEST_TIMEOUT_MS);
  let res;
  try {
    res = await fetch(`${base}${path}`, {
      headers: { 'Content-Type': 'application/json' },
      ...options,
      signal: ctrl.signal,
    });
  } catch {
    throw new Unreachable();
  } finally {
    clearTimeout(notice);
    clearTimeout(abort);
  }
  // Router/proksi xatolari (Heroku H10/H12/H20 — 503 HTML, Vite proxy 502) JSON emas:
  // bu "API yo'q" degani. API'ning o'z javoblari doim JSON.
  const ct = res.headers.get('content-type') || '';
  if (!ct.includes('json')) throw new Unreachable();
  setConnection('ok');

  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 503) throw new ApiError(503, MSG_UNAVAILABLE);
    const msg = body.detail || body.message || `So‘rov bajarilmadi (${res.status})`;
    throw new ApiError(res.status, typeof msg === 'string' ? msg : JSON.stringify(msg));
  }
  return body;
}

// production: yetib bo'lmasa — "waking" va qayta urinish (dev'da — darhol Unreachable,
// chaqiruvchi demo'ga o'tadi). POST /scan qayta yuborilsa ham takroriy skan
// yaratilmaydi: API shu host bo'yicha cooldown'da mavjud skanni qaytaradi.
async function request(path, options = {}) {
  const base = apiBase();
  if (base === null) throw new ApiError(0, MSG_NO_BASE);
  if (import.meta.env.DEV) return requestOnce(base, path, options);
  const deadline = Date.now() + TIMING.WAKE_DEADLINE_MS;
  for (let attempt = 0; ; attempt++) {
    try {
      return await requestOnce(base, path, options);
    } catch (e) {
      if (!(e instanceof Unreachable)) throw e;
      if (Date.now() >= deadline) {
        setConnection('down');
        throw e;
      }
      setConnection('waking');
      await sleep(Math.min(TIMING.RETRY_MAX_MS, TIMING.RETRY_BASE_MS * 2 ** attempt));
    }
  }
}

// API'ga yetib bo'lmadi: dev'da — demo (mock dinamik yuklanadi), production'da — aniq xato.
// `import.meta.env.DEV` build vaqtida o'rniga qo'yiladi: production'da shoxcha va
// ./mock importi bundle'dan butunlay olib tashlanadi.
async function unreachable(e, demo) {
  if (!(e instanceof Unreachable)) throw e;
  if (import.meta.env.DEV) {
    enterDemo();
    return demo(await import('./mock'));
  }
  throw new ApiError(0, MSG_UNREACHABLE);
}

// ---------- Versiya mosligi ----------

// /health javobini frontend kutgan versiyalar bilan solishtiradi; muammolar ro'yxati.
export function compatProblems(health, expected) {
  const problems = [];
  const mm = (v) => String(v ?? '').split('.').slice(0, 2).join('.');
  if (mm(health.api_version) !== expected.api) {
    problems.push(`sergak-api versiyasi ${health.api_version ?? 'noma’lum'}, frontend ${expected.api}.x kutadi`);
  }
  if (health.schema_version !== expected.schema) {
    problems.push(`hisobot sxemasi ${health.schema_version ?? 'noma’lum'}, frontend ${expected.schema} kutadi`);
  }
  if (health.rules_version !== expected.rules) {
    problems.push(`qoidalar versiyasi ${health.rules_version ?? 'noma’lum'}, frontend ${expected.rules} kutadi`);
  }
  return problems;
}

// Ishga tushganda bir marta. null — tekshirib bo'lmadi (dev'da API yo'q);
// aks holda {health, problems}. Production'da yetib bo'lmasa — ApiError.
export async function checkApi(expected) {
  let health;
  try {
    health = await request('/health');
  } catch (e) {
    if (e instanceof Unreachable) {
      if (import.meta.env.DEV) return null;
      throw new ApiError(0, MSG_UNREACHABLE);
    }
    throw e;
  }
  return { health, problems: compatProblems(health, expected) };
}

// ---------- Statistika ----------

export async function getStats(pool = 'research') {
  try {
    return await request(`/stats?pool=${pool}&by_sector=1`);
  } catch (e) {
    return unreachable(e, async (mock) => {
      await sleep(250);
      return mock.mockStats(pool);
    });
  }
}

// ---------- Skan ----------
// onStatus(status) — queued | running; natija: Report.to_dict() (sxema 4:
// rules_version hisobot ichida). Sxema 0–2 hisobotda u yo'q — null (noma'lum),
// taxmin qilinmaydi. onMeta({scan_id, reused, created_at, url, requested_url}) —
// skan tugaganda bir marta: reused natija boshqa skanniki bo'lishi mumkin.

export const POLL_MS = 1500;
// ~6 daqiqa: worker bitta IP'dagi host'larni ketma-ket skanlaydi va vaqtinchalik
// xatodan keyin 60 s kutib bir marta qayta urinadi.
const POLL_LIMIT = 240;

export async function runScan(url, onStatus, { pollMs = POLL_MS, onMeta } = {}) {
  let scanId;
  let reused = false;
  try {
    const r = await request('/scan', { method: 'POST', body: JSON.stringify({ url }) });
    scanId = r.scan_id;
    reused = Boolean(r.reused);
  } catch (e) {
    return unreachable(e, (mock) => demoScan(mock, url, onStatus));
  }
  return pollScan(scanId, onStatus, { pollMs, onMeta, reused });
}

// Havola orqali (/skan/<scan_id>): mavjud skan GET /scan/{id} bilan ochiladi (hali
// tugamagan bo'lsa — kutiladi). Research skanlari, noma'lum va yaroqsiz id uchun
// API 404 qaytaradi — ApiError(404, MSG_SCAN_NOT_FOUND). Demo natija ko'rsatilmaydi.
export const MSG_SCAN_NOT_FOUND = 'Skan topilmadi: havola noto‘g‘ri yoki bu natija ochiq '
  + 'emas. Tadqiqot (research) skanlari alohida ko‘rsatilmaydi — ular faqat umumiy '
  + 'statistikaga kiradi.';
export const MSG_SCAN_PENDING = 'Skan hali tugamadi. Birozdan keyin sahifani yangilang — '
  + 'natija shu havolada chiqadi.';
const SCAN_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export function isScanId(id) {
  return SCAN_ID_RE.test(String(id || ''));
}

// Kutish: OPEN_DEADLINE_MS gacha, oraliq pollMs dan ikki baravardan OPEN_POLL_MAX_MS gacha
// oshadi; tugamasa — ApiError(408, MSG_SCAN_PENDING).
export async function openScan(scanId, onStatus, { pollMs = POLL_MS, onMeta } = {}) {
  if (!isScanId(scanId)) throw new ApiError(404, MSG_SCAN_NOT_FOUND);
  const deadline = Date.now() + TIMING.OPEN_DEADLINE_MS;
  let wait = pollMs;
  return pollScan(scanId, onStatus, {
    onMeta,
    reused: false,
    next: () => {
      const left = deadline - Date.now();
      if (left <= 0) return null;
      const ms = Math.min(wait, left);
      wait = Math.min(wait * 2, TIMING.OPEN_POLL_MAX_MS);
      return ms;
    },
    pending: MSG_SCAN_PENDING,
  });
}

// next() — keyingi so'rovgacha kutish (ms) yoki null (vaqt tugadi). Standart:
// doimiy pollMs, POLL_LIMIT marta.
async function pollScan(scanId, onStatus, { pollMs, onMeta, reused, next, pending }) {
  let n = 0;
  const nextWait = next || (() => (++n < POLL_LIMIT ? pollMs : null));
  for (;;) {
    let s;
    try {
      s = await request(`/scan/${scanId}`);
    } catch (e) {
      // Skan boshlangan: o'rtada demo natija ko'rsatilmaydi
      if (e instanceof Unreachable) throw new ApiError(0, MSG_UNREACHABLE);
      if (e instanceof ApiError && e.status === 404) throw new ApiError(404, MSG_SCAN_NOT_FOUND);
      throw e;
    }
    if (s.status === 'done') {
      onMeta?.({ scan_id: scanId, reused, created_at: s.created_at, url: s.url,
                 requested_url: s.requested_url ?? null });
      return { rules_version: null, ...s.report };
    }
    if (s.status === 'failed') {
      const e = new ApiError(500, s.error || 'Skan muvaffaqiyatsiz tugadi');
      e.failed = true;                    // skan yakunlandi, sayt javob bermadi
      throw e;
    }
    onStatus?.(s.status);
    const ms = nextWait();
    if (ms === null) break;
    await sleep(ms);
  }
  throw new ApiError(408, pending || 'Skan juda uzoq davom etdi. Keyinroq natijani qayta so‘rang.');
}

async function demoScan(mock, url, onStatus) {
  onStatus?.('queued');
  await sleep(700);
  onStatus?.('running');
  await sleep(1600);
  return mock.mockScanReport(url);
}
