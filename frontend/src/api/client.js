// ============================================================
// sergak-api mijozi (shartnoma: frontend/README.md).
//   POST /scan {url}      -> 202 {scan_id, status, reused}  (200 — cooldown, reused)
//   GET  /scan/{id}       -> {status: queued|running|done|failed, url, requested_url,
//                             created_at, rules_version, report, error}
//                            (rules_version — skanning o'zidan; report.rules_version bilan bir xil;
//                             url — asosiy o'lchov https://<host>/, requested_url — kiritilgan)
//   GET  /stats?pool=...  -> hovuz statistikasi
//
// Xatolar:
//   - API JSON xato qaytardi (429, 422, 503 ...) — ApiError, foydalanuvchiga
//     ko'rsatiladi; demo'ga o'tilmaydi. JSON 503 — server ishlayapti, lekin
//     navbat (Redis) yo'q.
//   - API'ga yetib bo'lmadi (tarmoq xatosi, proksi 502/503/504, JSON emas):
//     dev'da (yoki VITE_DEMO=true) — demo rejim; production'da — ApiError.
// ============================================================

import { mockStats, mockScanReport } from './mock';

// Dev'da Vite proxy /api -> backend; prod'da to'liq manzil berilishi mumkin
const BASE = import.meta.env.VITE_API_BASE || '/api';

export const MSG_UNAVAILABLE = 'Server vaqtincha ishlamayapti, keyinroq urinib ko‘ring';
export const MSG_UNREACHABLE = 'Server bilan aloqa yo‘q. Internet aloqasini tekshiring yoki keyinroq urinib ko‘ring.';

// Har chaqiruvda o'qiladi (testlarda vi.stubEnv bilan o'zgartiriladi)
export function demoAllowed() {
  return Boolean(import.meta.env.DEV) || import.meta.env.VITE_DEMO === 'true';
}

let demoMode = false;
const listeners = new Set();

export function onDemoModeChange(fn) {
  listeners.add(fn);
  fn(demoMode);
  return () => listeners.delete(fn);
}

export function isDemoMode() {
  return demoMode;
}

function enterDemo() {
  if (!demoMode) {
    demoMode = true;
    listeners.forEach((fn) => fn(true));
  }
}

// Faqat testlar uchun
export function _resetDemoMode() {
  demoMode = false;
}

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

class Unreachable extends Error {}

async function request(path, options = {}) {
  let res;
  try {
    res = await fetch(`${BASE}${path}`, {
      headers: { 'Content-Type': 'application/json' },
      ...options,
    });
  } catch {
    throw new Unreachable();
  }
  // Vite proxy backend o'chiq bo'lsa 502/504 (HTML yoki bo'sh) qaytaradi —
  // JSON bo'lmagan javob "API yo'q" degani. API'ning o'z xatolari doim JSON.
  const ct = res.headers.get('content-type') || '';
  if (!ct.includes('json')) throw new Unreachable();

  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 503) throw new ApiError(503, MSG_UNAVAILABLE);
    const msg = body.detail || body.message || `So‘rov bajarilmadi (${res.status})`;
    throw new ApiError(res.status, typeof msg === 'string' ? msg : JSON.stringify(msg));
  }
  return body;
}

// API'ga yetib bo'lmadi: demo ruxsat etilgan bo'lsa — fallback, aks holda aniq xato
async function unreachable(e, fallback) {
  if (!(e instanceof Unreachable)) throw e;
  if (!demoAllowed()) throw new ApiError(0, MSG_UNREACHABLE);
  enterDemo();
  return fallback();
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- Statistika ----------

export async function getStats(pool = 'research') {
  try {
    return await request(`/stats?pool=${pool}&by_sector=1`);
  } catch (e) {
    return unreachable(e, async () => {
      await sleep(250);
      return mockStats(pool);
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
    return unreachable(e, () => demoScan(url, onStatus));
  }

  for (let i = 0; i < POLL_LIMIT; i++) {
    let s;
    try {
      s = await request(`/scan/${scanId}`);
    } catch (e) {
      // Skan boshlangan: o'rtada demo natija ko'rsatilmaydi
      if (e instanceof Unreachable) throw new ApiError(0, MSG_UNREACHABLE);
      throw e;
    }
    if (s.status === 'done') {
      onMeta?.({ scan_id: scanId, reused, created_at: s.created_at, url: s.url,
                 requested_url: s.requested_url ?? null });
      return { rules_version: null, ...s.report };
    }
    if (s.status === 'failed') {
      throw new ApiError(500, s.error || 'Skan muvaffaqiyatsiz tugadi');
    }
    onStatus?.(s.status);
    await sleep(pollMs);
  }
  throw new ApiError(408, 'Skan juda uzoq davom etdi. Keyinroq natijani qayta so‘rang.');
}

async function demoScan(url, onStatus) {
  onStatus?.('queued');
  await sleep(700);
  onStatus?.('running');
  await sleep(1600);
  return mockScanReport(url);
}
