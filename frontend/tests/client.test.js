// client.js: qachon demo rejim, qachon ApiError (fetch mock — tarmoqsiz).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ApiError, MSG_UNAVAILABLE, MSG_UNREACHABLE, _resetDemoMode, getStats, isDemoMode, runScan,
} from '../src/api/client';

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
    else f.mockResolvedValueOnce(r);
  }
  vi.stubGlobal('fetch', f);
  return f;
}

function mode(m) {
  vi.stubEnv('DEV', m === 'dev');
  vi.stubEnv('VITE_DEMO', m === 'prod+demo' ? 'true' : '');
}

beforeEach(() => {
  _resetDemoMode();
  vi.useFakeTimers({ shouldAdvanceTime: true, advanceTimeDelta: 50 });
});
afterEach(() => {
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
  it('tarmoq xatosi -> ApiError, demo yo‘q', async () => {
    mode('prod');
    fetchSeq(new TypeError('Failed to fetch'));
    const e = await getStats('research').catch((x) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect(e.message).toBe(MSG_UNREACHABLE);
    expect(isDemoMode()).toBe(false);
  });

  it('proksi 502 -> ApiError, demo yo‘q', async () => {
    mode('prod');
    fetchSeq(html(502));
    const e = await runScan('https://a.example').catch((x) => x);
    expect(e.message).toBe(MSG_UNREACHABLE);
    expect(isDemoMode()).toBe(false);
  });

  it('JSON 503 -> server xabari', async () => {
    mode('prod');
    fetchSeq(json(503, { detail: 'navbat mavjud emas' }));
    const e = await getStats('research').catch((x) => x);
    expect(e.message).toBe(MSG_UNAVAILABLE);
    expect(isDemoMode()).toBe(false);
  });

  it('VITE_DEMO=true -> demo ruxsat etilgan', async () => {
    mode('prod+demo');
    fetchSeq(new TypeError('Failed to fetch'));
    await getStats('research');
    expect(isDemoMode()).toBe(true);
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
    expect(f.mock.calls[0][0]).toBe('/api/scan');
    expect(JSON.parse(f.mock.calls[0][1].body)).toEqual({ url: 'https://a.example' });
    expect(f.mock.calls[1][0]).toBe('/api/scan/abc');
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
