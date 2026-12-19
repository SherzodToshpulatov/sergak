// Skan natijasini saqlash: JSON (Blob), chop etish (PDF) ko'rinishi, /skan/<scan_id>
// havolasi — tarmoqsiz (fetch mock), DOM'siz (statik render).
import fs from 'node:fs';
import { renderToStaticMarkup } from 'react-dom/server';
import { StaticRouter } from 'react-router-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../src/App';
import {
  ApiError, MSG_SCAN_NOT_FOUND, MSG_SCAN_PENDING, TIMING, _resetState, isScanId, openScan,
} from '../src/api/client';
import { Report } from '../src/pages/Scan';
import {
  PRINT_NOTE, copyText, downloadReport, formatScanTime, printMeta, printNote, reportFileName, reportJson,
  scanLink, scanPath,
} from '../src/report-export';
import { formatDate } from '../src/model';
import good from './fixtures/reports/corpus-good.json';
import zero from './fixtures/reports/corpus-zero.json';
import cname from './fixtures/reports/corpus-spf-cname-dmarc-enforced.json';

const ID = '3f2b6a1c-9d4e-4f6a-8b2c-1a2b3c4d5e6f';
const META = { scan_id: ID, reused: false, created_at: good.evidence.collected_at,
               url: 'https://site.example/', requested_url: 'site.example' };
const esc = (t) => t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#x27;');            // React statik render
const ymd = (iso) => {
  const d = new Date(iso);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
};

describe('JSON yuklab olish', () => {
  it('fayl nomi: sergak-<host>-<YYYY-MM-DD>.json (skan sanasi)', () => {
    expect(reportFileName(good)).toBe(`sergak-site.example-${ymd(good.evidence.collected_at)}.json`);
    expect(reportFileName(cname)).toMatch(/^sergak-app\.site\.example-\d{4}-\d{2}-\d{2}\.json$/);
  });

  it('host yoki sana yo‘q — xavfsiz nom, bugungi sana', () => {
    const now = new Date(2026, 10, 2, 12, 0);
    expect(reportFileName({}, now)).toBe('sergak-hisobot-2026-11-02.json');
    expect(reportFileName({ evidence: { url: 'yaroqsiz', collected_at: 'x' } }, now))
      .toBe('sergak-hisobot-2026-11-02.json');
  });

  it.each([
    ['https://Site.Example:8443/a?b', 'site.example_8443'],                 // port
    ['https://[2001:db8::1]/', '_2001_db8__1_'],                           // IPv6
    ['https://[2001:db8::1]:8443/', '_2001_db8__1__8443'],
    ['https://xn--80ak6aa92e.example/', 'xn--80ak6aa92e.example'],         // IDN (punycode)
    ['https://bad..host.example/', 'bad..host.example'],
  ])('host %s -> %s ([a-z0-9.-] dan boshqasi "_")', (url, host) => {
    const name = reportFileName({ evidence: { final_url: url } }, new Date(2026, 10, 2));
    expect(name).toBe(`sergak-${host}-2026-11-02.json`);
    expect(name).toMatch(/^sergak-[a-z0-9._-]+-\d{4}-\d{2}-\d{2}\.json$/);
  });

  it('mazmun — Report.to_dict o‘zgarishsiz (schema_version bilan)', () => {
    const back = JSON.parse(reportJson(good));
    expect(back).toEqual(good);
    expect(back.schema_version).toBe(4);
    expect(back.rules_version).toBe(good.rules_version);
  });

  it('Blob va <a download> orqali; URL keyin bekor qilinadi', async () => {
    vi.useFakeTimers();
    const clicked = [];
    const body = { children: [], appendChild(a) { this.children.push(a); },
                   removeChild(a) { this.children = this.children.filter((x) => x !== a); } };
    const doc = { body, createElement: (tag) => ({ tag, click() { clicked.push({ ...this }); } }) };
    let blob;
    const url = { createObjectURL: vi.fn((b) => { blob = b; return 'blob:x'; }), revokeObjectURL: vi.fn() };
    const name = downloadReport(good, { doc, url });
    expect(name).toBe(reportFileName(good));
    expect(clicked).toHaveLength(1);
    expect(clicked[0]).toMatchObject({ tag: 'a', href: 'blob:x', download: name });
    expect(body.children).toEqual([]);                           // DOM'da qolmaydi
    expect(blob.type).toBe('application/json');
    expect(JSON.parse(await blob.text())).toEqual(good);
    vi.runAllTimers();
    expect(url.revokeObjectURL).toHaveBeenCalledWith('blob:x');
    vi.useRealTimers();
  });
});

describe('havola: /skan/<scan_id>', () => {
  it('yo‘l va to‘liq havola', () => {
    expect(scanPath(ID)).toBe(`/skan/${ID}`);
    expect(scanLink(ID, 'https://sergak.dev')).toBe(`https://sergak.dev/skan/${ID}`);
  });

  it('clipboard: muvaffaqiyat, rad etish, yo‘qligi', async () => {
    const ok = { writeText: vi.fn().mockResolvedValue(undefined) };
    expect(await copyText('x', ok)).toBe(true);
    expect(ok.writeText).toHaveBeenCalledWith('x');
    expect(await copyText('x', { writeText: vi.fn().mockRejectedValue(new Error('no')) })).toBe(false);
    expect(await copyText('x', undefined)).toBe(false);
  });

  it('marshrut /skan/<id> skan sahifasini ochadi (bosh sahifaga yo‘naltirmaydi)', () => {
    const html = renderToStaticMarkup(<StaticRouter location={`/skan/${ID}`}><App /></StaticRouter>);
    expect(html).toContain('Saytingizning himoyasi ishlaydimi yoki faqat ko‘rinadimi?</h1>');
    expect(html).toContain('placeholder="example.uz"');
  });
});

describe('openScan: GET /scan/{id}', () => {
  const BASE = 'https://api.sinov.example';
  const SAVED = { ...TIMING };
  const json = (status, body) => new Response(JSON.stringify(body), {
    status, headers: { 'content-type': 'application/json' },
  });
  beforeEach(() => {
    _resetState();
    vi.stubEnv('DEV', false);
    vi.stubEnv('VITE_API_BASE_URL', BASE);
    Object.assign(TIMING, { WAKE_NOTICE_MS: 20, REQUEST_TIMEOUT_MS: 60, WAKE_DEADLINE_MS: 50,
                            RETRY_BASE_MS: 5, RETRY_MAX_MS: 10 });
  });
  afterEach(() => {
    Object.assign(TIMING, SAVED);
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  });

  it('tugagan skan: hisobot va meta (havola orqali — reused emas)', async () => {
    const f = vi.fn()
      .mockResolvedValueOnce(json(200, { status: 'running' }))
      .mockResolvedValueOnce(json(200, { status: 'done', url: 'https://site.example/',
        requested_url: 'site.example', created_at: META.created_at, report: good }));
    vi.stubGlobal('fetch', f);
    const statuses = [];
    let meta;
    const r = await openScan(ID, (s) => statuses.push(s), { pollMs: 1, onMeta: (m) => { meta = m; } });
    expect(f.mock.calls.map((c) => c[0])).toEqual([`${BASE}/scan/${ID}`, `${BASE}/scan/${ID}`]);
    expect(f.mock.calls[0][1].method).toBeUndefined();             // faqat GET
    expect(statuses).toEqual(['running']);
    expect(r).toEqual(good);
    expect(meta).toEqual(META);
  });

  it('research skani (API 404) — tushunarli xabar', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(json(404, { detail: 'skan topilmadi' })));
    const e = await openScan(ID).catch((x) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect(e.status).toBe(404);
    expect(e.message).toBe(MSG_SCAN_NOT_FOUND);
    expect(e.message).toContain('Tadqiqot (research) skanlari');
  });

  it('yaroqsiz id — so‘rov yuborilmaydi', async () => {
    const f = vi.fn();
    vi.stubGlobal('fetch', f);
    for (const bad of ['abc', '../stats', `${ID}x`, ID.toUpperCase()]) {
      expect(isScanId(bad)).toBe(false);
      await expect(openScan(bad)).rejects.toMatchObject({ status: 404, message: MSG_SCAN_NOT_FOUND });
    }
    expect(f).not.toHaveBeenCalled();
  });

  it('tugamagan skan: backoff bilan kutadi, muddat tugasa — "skan hali tugamadi"', async () => {
    Object.assign(TIMING, { OPEN_DEADLINE_MS: 2000, OPEN_POLL_MAX_MS: 800 });
    vi.useFakeTimers();
    const times = [];
    const f = vi.fn(async () => { times.push(Date.now()); return json(200, { status: 'running' }); });
    vi.stubGlobal('fetch', f);
    const start = Date.now();
    const p = openScan(ID, undefined, { pollMs: 100 }).catch((e) => e);
    await vi.advanceTimersByTimeAsync(5000);
    const e = await p;
    vi.useRealTimers();
    expect(e).toBeInstanceOf(ApiError);
    expect(e.status).toBe(408);
    expect(e.message).toBe(MSG_SCAN_PENDING);
    expect(e.message).toContain('Skan hali tugamadi');
    const gaps = times.slice(1).map((t, i) => t - times[i]);
    expect(gaps.slice(0, 4)).toEqual([100, 200, 400, 800]);              // ikki baravar
    expect(Math.max(...gaps)).toBeLessThanOrEqual(800);                  // yuqori chegara
    expect(times.at(-1) - start).toBeLessThanOrEqual(2000);              // muddat ichida
    expect(f.mock.calls.length).toBeLessThan(10);
  });

  it('standart muddat 2 daqiqa', () => {
    expect(SAVED.OPEN_DEADLINE_MS).toBe(120000);
    expect(SAVED.OPEN_POLL_MAX_MS).toBeLessThanOrEqual(10000);
  });

  it('kutish o‘rtasida tugasa — natija', async () => {
    Object.assign(TIMING, { OPEN_DEADLINE_MS: 2000, OPEN_POLL_MAX_MS: 800 });
    vi.stubGlobal('fetch', vi.fn()
      .mockResolvedValueOnce(json(200, { status: 'queued' }))
      .mockResolvedValueOnce(json(200, { status: 'running' }))
      .mockResolvedValueOnce(json(200, { status: 'done', report: good })));
    expect(await openScan(ID, undefined, { pollMs: 1 })).toEqual(good);
  });

  it('muvaffaqiyatsiz skan — API xatosi', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(json(200, { status: 'failed', error: 'DNS xatosi' })));
    await expect(openScan(ID)).rejects.toMatchObject({ status: 500, message: 'DNS xatosi' });
  });
});

describe('PDF: chop etish ko‘rinishi', () => {
  const html = renderToStaticMarkup(<Report report={good} meta={META} input="site.example" />);

  it('boshida: manzillar, vaqt (uz-UZ), vantage, versiyalar, scan_id', () => {
    const m = Object.fromEntries(printMeta(good, META, 'site.example').map(([k, v]) => [k, v]));
    expect(m['Kiritilgan manzil']).toBe(good.evidence.requested_url || 'site.example');
    expect(m['Baholangan manzil']).toBe(good.evidence.final_url);
    expect(m['Skan vaqti']).toBe(formatScanTime(good.evidence.collected_at));
    expect(m['Skan vaqti']).toMatch(/^\d{2}\.\d{2}\.\d{4}, \d{2}:\d{2} \(UTC[+−]\d{2}:\d{2}\)$/);
    expect(m['Skan vaqti'].startsWith(formatDate(good.evidence.collected_at, { time: true }))).toBe(true);
    expect(m['Skan joyi (vantage)']).toBe(good.evidence.vantage);
    expect(m.Versiyalar).toContain(`dvigatel ${good.engine_version}`);
    expect(m.Versiyalar).toContain(`qoidalar ${good.rules_version}`);
    expect(m.scan_id).toBe(ID);
    for (const [k, v] of printMeta(good, META, 'site.example')) {
      expect(html).toContain(`<dt>${k}</dt>`);
      expect(html).toContain(esc(v));
    }
    expect(html.indexOf('print-head')).toBeLessThan(html.indexOf('report-head'));
    expect(html.indexOf('report-head')).toBeLessThan(html.indexOf('print-note'));
  });

  it('oxirida izoh', () => {
    expect(PRINT_NOTE).toBe('Passiv skan; natija ko‘rsatilgan vaqtdagi holatni aks ettiradi. sergak.dev');
    // Figma A4: izohda versiyalar va skan raqami
    const note = `Passiv skan; natija ko‘rsatilgan vaqtdagi holatni aks ettiradi. sergak ${good.engine_version}, ${good.rules_version}, skan ${ID}. sergak.dev`;
    expect(printNote(good, META)).toBe(note);
    expect(html.trimEnd().endsWith(`<p class="print-only print-note">${note}</p></article>`)).toBe(true);
    expect(printNote(good, null)).not.toContain('skan ');
  });

  it('barcha check tafsilotlari DOM‘da (ekranda yopiq, chop etishda ochiq)', () => {
    const z = renderToStaticMarkup(<Report report={zero} meta={META} input="x" />);
    for (const f of zero.findings) {
      for (const issue of f.issues || []) expect(z).toContain(`<div class="issue">${esc(issue)}</div>`);
    }
    expect(z).toContain('finding-detail collapsed');
  });

  it('tugmalar: JSON, PDF, havola (scan_id bo‘lsa); chop etishda yashirin', () => {
    expect(html).toContain('JSON yuklab olish');
    expect(html).toContain('PDF sifatida saqlash');
    expect(html).toContain('Havolani nusxalash');
    expect(html).toMatch(/class="report-actions no-print"/);
    const demo = renderToStaticMarkup(<Report report={good} meta={null} input="site.example" />);
    expect(demo).not.toContain('Havolani nusxalash');                // demo: scan_id yo'q
    expect(demo).toContain('— (demo)');
  });

  it('print CSS: yuqori/pastki panel, tugmalar, formalar yashirin; check‘lar ochiq; bo‘linishlar', () => {
    const css = fs.readFileSync(new URL('../src/index.css', import.meta.url), 'utf8');
    const print = css.slice(css.indexOf('@media print'));
    expect(print).toMatch(/\.topbar, \.footer, \.skip-link, \.no-print, \.banner, \.error-box, button\.btn, form, \.caret \{ display: none !important; \}/);
    expect(print).toContain('.finding .finding-detail.collapsed { display: flex; }');   // aktiv: ochiq
    expect(print).toMatch(/@page \{ size: A4;/);
    // A4 1-bet (Figma): ixcham nazorat jadvali — tasma, izoh va ochiladigan tafsilot yashirin
    expect(print).toMatch(/\.big-note, \.report-strip, \.strip-legend \{ display: none; \}/);
    expect(print).toMatch(/\.ctl-weight, \.ctl \.ctl-detail, \.ctl \.ctl-detail\.collapsed \{ display: none; \}/);
    expect(print).toMatch(/\.report > \.layers-sec \{ order: 2; \}\s*\.report > \.fix-sec \{ order: 3; \}/);
    expect(print).toContain('.print-only { display: block; }');
    // nazorat qatorlari va tafsilot bloklari bo'linmaydi
    const avoid = print.match(/([^{}]+)\{ break-inside: avoid; page-break-inside: avoid; \}/g).join(' ');
    for (const sel of ['.ctl,', '.ctl-main,', '.ctl-detail,', '.finding,', '.finding-detail,', '.fix-row,', '.print-detail,', ' tr ']) {
      expect(avoid, sel).toContain(sel);
    }
    expect(print).toContain(':root { color-scheme: light; }');
    expect(print).toMatch(/h1, h2, h3 \{ break-after: avoid/);
    expect(css).not.toMatch(/url\(\s*['"]?https?:/);                // tashqi resurs yo'q (CSP)
  });
});
