// client.js: qachon demo rejim (faqat dev), qachon ApiError, "Server uyg'onmoqda" va
// qayta urinish (fetch mock — tarmoqsiz).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ApiError, MSG_NO_BASE, MSG_UNAVAILABLE, MSG_UNREACHABLE, TIMING, _resetState, apiBase,
  checkApi, compatProblems, connectionState, getStats, isDemoMode, onConnectionChange, runScan,
} from '../src/api/client';

const BASE = 'https://api.sinov.example';
const FAST = { WAKE_NOTICE_MS: 20, REQUEST_TIMEOUT_MS: 60, WAKE_DEADLINE_MS: 150,
               RETRY_BASE_MS: 5, RETRY_MAX_MS: 10 };
const SAVED = { ...TIMING };

const json = (status, body, headers = {}) => new Response(JSON.stringify(body), {
  status, headers: { 'content-type': 'application/json', ...headers },
});
const html = (status) => new Response('<html>Bad Gateway</html>', {
  status, headers: { 'content-type': 'text/html' },
});

function fetchSeq(...responses) {
  const f = vi.fn();
  for (const r of responses) {
    if (r instanceof Error) f.mockRejectedValueOnce(r);
    else if (typeof r === 'function') f.mockImplementationOnce(r);
    else f.mockResolvedValueOnce(r);
  }
  f.mockRejectedValue(new TypeError('Failed to fetch'));   // keyingi urinishlar
  vi.stubGlobal('fetch', f);
  return f;
}

function mode(m) {
  vi.stubEnv('DEV', m === 'dev');
  vi.stubEnv('VITE_API_BASE_URL', m === 'dev' ? '' : BASE);
}

function trackConnection() {
  const seen = [];
  onConnectionChange((s) => seen.push(s));
  return seen;
}

beforeEach(() => {
  _resetState();
  Object.assign(TIMING, FAST);
  vi.useFakeTimers({ shouldAdvanceTime: true, advanceTimeDelta: 5 });
});
afterEach(() => {
  Object.assign(TIMING, SAVED);
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

describe('dev rejim', () => {
  beforeEach(() => mode('dev'));

  it('tarmoq xatosi -> demo', async () => {
    fetchSeq(new TypeError('Failed to fetch'));
    const s = await getStats('research');
    expect(isDemoMode()).toBe(true);
    expect(s.pool).toBe('research');
  });

  it('proksi 502 (JSON emas) -> demo', async () => {
    fetchSeq(html(502));
    await getStats('research');
    expect(isDemoMode()).toBe(true);
  });

  it('POST /scan tarmoq xatosi -> demo skan', async () => {
    fetchSeq(new TypeError('Failed to fetch'));
    const r = await runScan('https://a.example');
    expect(isDemoMode()).toBe(true);
    expect(r.scores['sergak-v2']).toBeDefined();
  });

  it('429 -> ApiError, demo yo‘q', async () => {
    fetchSeq(json(429, { detail: 'soatlik skanlar limiti tugadi' }, { 'retry-after': '60' }));
    const e = await runScan('https://a.example').catch((x) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect(e.status).toBe(429);
    expect(isDemoMode()).toBe(false);
  });

  it('JSON 503 -> ApiError (server xabari), demo yo‘q', async () => {
    fetchSeq(json(503, { detail: 'navbat mavjud emas' }));
    const e = await runScan('https://a.example').catch((x) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect(e.status).toBe(503);
    expect(e.message).toBe(MSG_UNAVAILABLE);
    expect(isDemoMode()).toBe(false);
  });

  it('422 ro‘yxatli detail -> matn', async () => {
    fetchSeq(json(422, { detail: [{ loc: ['body', 'x'], msg: 'extra' }] }));
    const e = await runScan('https://a.example').catch((x) => x);
    expect(e.status).toBe(422);
    expect(typeof e.message).toBe('string');
  });
});

describe('production rejim', () => {
  beforeEach(() => mode('prod'));

  it('API to‘g‘ridan-to‘g‘ri: VITE_API_BASE_URL (oxiridagi / olib tashlanadi)', async () => {
    vi.stubEnv('VITE_API_BASE_URL', `${BASE}/`);
    const f = fetchSeq(json(200, { pool: 'research' }));
    await getStats('research');
    expect(f.mock.calls[0][0]).toBe(`${BASE}/stats?pool=research&by_sector=1`);
  });

  it('VITE_API_BASE_URL berilmagan -> aniq xato, so‘rov yuborilmaydi (/api proksi yo‘q)', async () => {
    vi.stubEnv('VITE_API_BASE_URL', '');
    expect(apiBase()).toBeNull();
    const f = fetchSeq();
    const e = await getStats('research').catch((x) => x);
    expect(e.message).toBe(MSG_NO_BASE);
    expect(f).not.toHaveBeenCalled();
  });

  it('tarmoq xatosi davom etsa -> qayta urinishlar, keyin ApiError; demo yo‘q', async () => {
    const seen = trackConnection();
    const f = fetchSeq(new TypeError('Failed to fetch'));
    const e = await getStats('research').catch((x) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect(e.message).toBe(MSG_UNREACHABLE);
    expect(f.mock.calls.length).toBeGreaterThan(2);
    expect(seen).toEqual(['ok', 'waking', 'down']);
    expect(isDemoMode()).toBe(false);
  });

  it('server uyg‘onmoqda: tarmoq xatosi, router 503 (HTML) -> qayta urinish -> javob', async () => {
    const seen = trackConnection();
    const f = fetchSeq(new TypeError('Failed to fetch'), html(503), json(200, { pool: 'research' }));
    const s = await getStats('research');
    expect(s.pool).toBe('research');
    expect(f).toHaveBeenCalledTimes(3);
    expect(seen).toEqual(['ok', 'waking', 'ok']);
    expect(connectionState()).toBe('ok');
  });

  it('javob kechiksa -> "waking", javob kelgach "ok" (qayta yuborilmaydi)', async () => {
    const seen = trackConnection();
    const f = fetchSeq(() => new Promise((r) => setTimeout(() => r(json(200, { pool: 'public' })), 40)));
    await getStats('public');
    expect(f).toHaveBeenCalledTimes(1);
    expect(seen).toEqual(['ok', 'waking', 'ok']);
  });

  it('javob REQUEST_TIMEOUT_MS ichida kelmasa -> bekor qilinadi va qayta urinish', async () => {
    const hang = (_url, opts) => new Promise((_, rej) => {
      opts.signal.addEventListener('abort', () => rej(new DOMException('aborted', 'AbortError')));
    });
    const f = fetchSeq(hang, json(200, { pool: 'public' }));
    const s = await getStats('public');
    expect(s.pool).toBe('public');
    expect(f).toHaveBeenCalledTimes(2);
  });

  it('JSON 503 (navbat yo‘q) -> server xabari, qayta urinilmaydi', async () => {
    const f = fetchSeq(json(503, { detail: 'navbat mavjud emas' }));
    const e = await getStats('research').catch((x) => x);
    expect(e.message).toBe(MSG_UNAVAILABLE);
    expect(f).toHaveBeenCalledTimes(1);
    expect(isDemoMode()).toBe(false);
  });

  it('VITE_DEMO=true ham demo yoqmaydi (mock production’da yo‘q)', async () => {
    vi.stubEnv('VITE_DEMO', 'true');
    fetchSeq(new TypeError('Failed to fetch'));
    const e = await getStats('research').catch((x) => x);
    expect(e.message).toBe(MSG_UNREACHABLE);
    expect(isDemoMode()).toBe(false);
  });

  it('POST /scan uyg‘onish paytida qayta yuboriladi (API cooldown takroriy skan yaratmaydi)', async () => {
    const report = { valid: true, rules_version: 'rules-v2.2', scores: {} };
    const f = fetchSeq(
      new TypeError('Failed to fetch'),
      json(200, { scan_id: 'abc', status: 'done', reused: true }),
      json(200, { scan_id: 'abc', status: 'done', rules_version: 'rules-v2.2', report }),
    );
    const r = await runScan('https://a.example', undefined, { pollMs: 1 });
    expect(r.valid).toBe(true);
    expect(f.mock.calls.slice(0, 2).map((c) => c[1].method)).toEqual(['POST', 'POST']);
  });
});

describe('/health: versiya va sxema mosligi', () => {
  const expected = { api: '0.1', schema: 4, rules: 'rules-v2.2' };
  const health = { status: 'ok', api_version: '0.1.3', schema_version: 4,
                   rules_version: 'rules-v2.2', passive: true };

  it('mos (patch farqi muhim emas) -> muammo yo‘q', () => {
    expect(compatProblems(health, expected)).toEqual([]);
  });

  it.each([
    [{ api_version: '0.2.0' }, 'sergak-api versiyasi 0.2.0, frontend 0.1.x kutadi'],
    [{ schema_version: 5 }, 'hisobot sxemasi 5, frontend 4 kutadi'],
    [{ rules_version: 'rules-v2.3' }, 'qoidalar versiyasi rules-v2.3, frontend rules-v2.2 kutadi'],
    [{ api_version: undefined }, 'sergak-api versiyasi noma’lum, frontend 0.1.x kutadi'],
  ])('%o -> aniq ogohlantirish', (diff, msg) => {
    expect(compatProblems({ ...health, ...diff }, expected)).toEqual([msg]);
  });

  it('checkApi: /health so‘raladi', async () => {
    mode('prod');
    const f = fetchSeq(json(200, { ...health, schema_version: 3 }));
    const r = await checkApi(expected);
    expect(f.mock.calls[0][0]).toBe(`${BASE}/health`);
    expect(r.problems).toEqual(['hisobot sxemasi 3, frontend 4 kutadi']);
  });

  it('checkApi dev’da API yo‘q -> null (demo banneri boshqa so‘rovlardan)', async () => {
    mode('dev');
    fetchSeq(new TypeError('Failed to fetch'));
    expect(await checkApi(expected)).toBeNull();
  });
});

describe('POST /scan + polling', () => {
  beforeEach(() => mode('prod'));
  const report = { valid: true, rules_version: 'rules-v2.0', scores: { 'sergak-v2': {}, 'sergak-v1': {} } };

  it('queued -> running -> done', async () => {
    const f = fetchSeq(
      json(202, { scan_id: 'abc', status: 'queued', reused: false }),
      json(200, { scan_id: 'abc', status: 'queued' }),
      json(200, { scan_id: 'abc', status: 'running' }),
      json(200, { scan_id: 'abc', status: 'done', rules_version: 'rules-v2.0', report }),
    );
    const seen = [];
    const r = await runScan('https://a.example', (s) => seen.push(s), { pollMs: 1 });
    expect(seen).toEqual(['queued', 'running']);
    expect(r).toEqual(report);                 // rules_version — hisobotning o'zidan
    expect(f.mock.calls[0][0]).toBe(`${BASE}/scan`);
    expect(JSON.parse(f.mock.calls[0][1].body)).toEqual({ url: 'https://a.example' });
    expect(f.mock.calls[1][0]).toBe(`${BASE}/scan/abc`);
  });

  it('cooldown (200, reused) -> mavjud natija', async () => {
    fetchSeq(
      json(200, { scan_id: 'old', status: 'done', reused: true }),
      json(200, { scan_id: 'old', status: 'done', rules_version: 'rules-v2.0', report }),
    );
    const r = await runScan('https://a.example', undefined, { pollMs: 1 });
    expect(r.valid).toBe(true);
  });

  it('onMeta: reused, created_at, url, requested_url (bir marta, done bo‘lganda)', async () => {
    fetchSeq(
      json(200, { scan_id: 'old', status: 'done', reused: true }),
      json(200, { scan_id: 'old', status: 'done', rules_version: 'rules-v2.1', report,
                  created_at: '2026-10-26T10:00:00+00:00', url: 'http://a.example/',
                  requested_url: 'https://a.example/x' }),
    );
    const metas = [];
    await runScan('a.example', undefined, { pollMs: 1, onMeta: (m) => metas.push(m) });
    expect(metas).toEqual([{ scan_id: 'old', reused: true, created_at: '2026-10-26T10:00:00+00:00',
                             url: 'http://a.example/', requested_url: 'https://a.example/x' }]);
  });

  it('sxemasiz manzil o‘zgartirilmay yuboriladi', async () => {
    const f = fetchSeq(
      json(202, { scan_id: 'abc', status: 'queued', reused: false }),
      json(200, { scan_id: 'abc', status: 'done', rules_version: 'rules-v2.1', report }),
    );
    const metas = [];
    await runScan('a.example', undefined, { pollMs: 1, onMeta: (m) => metas.push(m) });
    expect(JSON.parse(f.mock.calls[0][1].body)).toEqual({ url: 'a.example' });
    expect(metas[0].reused).toBe(false);
    expect(metas[0].requested_url).toBeNull();           // eski API javobi — null
  });

  it('sxema 2 hisobot (rules_version yo‘q) -> null, taxmin qilinmaydi', async () => {
    const { rules_version: _, ...old } = report;
    fetchSeq(
      json(200, { scan_id: 'old', status: 'done', reused: true }),
      json(200, { scan_id: 'old', status: 'done', rules_version: null, report: old }),
    );
    const r = await runScan('https://a.example', undefined, { pollMs: 1 });
    expect(r.rules_version).toBeNull();
  });

  it('failed -> ApiError(error)', async () => {
    fetchSeq(
      json(202, { scan_id: 'abc', status: 'queued' }),
      json(200, { scan_id: 'abc', status: 'failed', error: 'port_policy: 8080' }),
    );
    const e = await runScan('https://a.example', undefined, { pollMs: 1 }).catch((x) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect(e.message).toBe('port_policy: 8080');
  });

  it('polling paytida aloqa uzildi -> ApiError, demo yo‘q (dev’da ham)', async () => {
    mode('dev');
    fetchSeq(json(202, { scan_id: 'abc', status: 'queued' }), new TypeError('Failed to fetch'));
    const e = await runScan('https://a.example', undefined, { pollMs: 1 }).catch((x) => x);
    expect(e.message).toBe(MSG_UNREACHABLE);
    expect(isDemoMode()).toBe(false);
  });
});
