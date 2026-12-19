// Holat yorliqlari, sochilma nuqtalarini guruhlash, skan boshlanishi va
// mavjud/boshqa host natijasi haqida ogohlantirish (rules-v2.1, QA tuzatishlari).
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { StatCard, StatusChip } from '../src/components/ui';
import {
  STATUS, THEATER_ZONE_LABEL, breakdownEmptyText, formatDate, groupPoints, hostKey, pageFlag,
  resultNotice, scanStart, statusKey,
} from '../src/model';
import hostUnreachable from './fixtures/reports/corpus-http-host-unreachable.json';
import refused from './fixtures/reports/corpus-http-refused.json';
import noRedirect from './fixtures/reports/corpus-https-no-redirect.json';
import probeRedirect from './fixtures/reports/corpus-http-probe-redirect.json';
import noHttps from './fixtures/reports/corpus-no-https.json';
import downgrade from './fixtures/reports/corpus-https-downgrade.json';
import expired from './fixtures/reports/expired.sinov.example.json';

describe('holat yorliqlari: ishlaydi / qisman / ishlamaydi', () => {
  it.each([
    ['ok', 1, 'ishlaydi'], ['misconfigured', 0.5, 'qisman'], ['misconfigured', 0, 'ishlamaydi'],
    ['missing', 0, 'yo‘q'], ['not_applicable', 0, 'taalluqli emas'], ['not_measured', 0, 'o‘lchanmadi'],
  ])('%s q=%s -> %s', (status, q, label) => {
    expect(STATUS[statusKey(status, q)].label).toBe(label);
    expect(renderToStaticMarkup(<StatusChip status={status} q={q} />)).toContain(label);
  });

  it('"nominal" yorlig‘i endi yo‘q', () => {
    expect(Object.values(STATUS).map((s) => s.label)).not.toContain('nominal');
  });
});

describe('soxta xavfsizlik kartasi', () => {
  it('nomi chegaralar bilan', () => {
    expect(THEATER_ZONE_LABEL).toBe('Soxta xavfsizlik zonasidagi saytlar (P ≥ 50, T ≥ 0.3)');
  });

  it('accent berilmasa (0%) rang qo‘llanmaydi', () => {
    expect(renderToStaticMarkup(<StatCard value="0%" label="x" />)).not.toContain('color');
    expect(renderToStaticMarkup(<StatCard value="5%" label="x" accent="var(--nominal-asosiy)" />))
      .toContain('color:var(--nominal-asosiy)');
  });
});

describe('groupPoints: bir xil P/E — bitta nuqta, soni bilan', () => {
  it('QA holati: 5 sayt, 4 tasi 28/16', () => {
    const sites = ['a', 'b', 'c', 'd'].map((x) => ({ site: x, P: 28, E: 16, T: 0.43, is_theater: false }))
      .concat({ site: 'e', P: 28, E: 22, T: 0.21, is_theater: false });
    const g = groupPoints(sites);
    expect(g.map((p) => [p.P, p.E, p.n, p.label])).toEqual([[28, 16, 4, '×4'], [28, 22, 1, '']]);
    expect(g[0].sites.map((s) => s.site)).toEqual(['a', 'b', 'c', 'd']);
  });

  it('biri soxta xavfsizlik bo‘lsa — guruh ham', () => {
    const g = groupPoints([{ site: 'a', P: 60, E: 30, is_theater: true }, { site: 'b', P: 60, E: 30, is_theater: false }]);
    expect(g[0].is_theater).toBe(true);
  });
});

describe('skan tuzilmasi: asosiy o‘lchov, HTTP tekshiruvi, kiritilgan manzil', () => {
  it('HTTP rad etilgan: asosiy https, tekshiruv sababi bilan', () => {
    const s = scanStart(refused);
    expect(s.main).toBe('https://site.example/');
    expect(s.probe).toBe('HTTP tekshiruvi: http://site.example/ javob bermadi (rad etildi)');
    expect(s.httpsError).toBeNull();
    expect(s.requested).toBe('site.example');
  });

  it('HTTPS bor, HTTP yo‘naltirmaydi', () => {
    expect(scanStart(noRedirect).probe)
      .toBe('HTTP tekshiruvi: http://site.example/ kontent beradi (HTTP 200) — HTTPS\'ga yo‘naltirmaydi');
  });

  it('HTTP tekshiruvi HTTPS\'ga yo‘naltiradi', () => {
    expect(scanStart(probeRedirect).probe)
      .toBe('HTTP tekshiruvi: http://site.example/ → https://site.example/ — HTTPS\'ga yo‘naltiradi');
  });

  it('HTTPS yo‘q: asosiy o‘lchov HTTP javobidan', () => {
    const s = scanStart(noHttps);
    expect(s.main).toBe('http://site.example/');
    expect(s.httpsError).toBe('HTTPS ishlamaydi (rad etildi) — asosiy o‘lchov HTTP javobidan');
  });

  it('HTTPS\'dan HTTP\'ga yo‘naltirish aniq aytiladi', () => {
    const s = scanStart(downgrade);
    expect(s.main).toBe('https://site.example/');
    expect(s.httpsError).toBe('HTTPS\'dan HTTP\'ga yo‘naltiradi — sahifa http://site.example/ bo‘yicha baholandi');
  });

  it('eski hisobot (sxema 0–3): faqat asosiy manzil', () => {
    const s = scanStart(expired);
    expect(s.main).toBe(expired.evidence.url);
    expect([s.probe, s.httpsError, s.requested]).toEqual([null, null, null]);
  });
});

describe('sana/vaqt uz-UZ ko‘rinishida, mahalliy vaqt zonasida', () => {
  const local = new Date(2026, 9, 26, 17, 39, 5).toISOString();     // mahalliy 17:39
  it.each([
    [local, {}, '26.10.2026'],
    [local, { time: true }, '26.10.2026, 17:39'],
    [new Date(2026, 0, 5, 9, 7).toISOString(), { time: true }, '05.01.2026, 09:07'],
    [null, {}, '—'], ['yaroqsiz', {}, '—'],
  ])('%s %o -> %s', (iso, opts, want) => {
    expect(formatDate(iso, opts)).toBe(want);
  });

  it('mavjud natija ogohlantirishida ham shu format', () => {
    const n = resultNotice('a.uz', { evidence: { final_url: 'https://a.uz/' } },
      { reused: true, created_at: local });
    expect(n).toContain('skan 26.10.2026, 17:39 qilingan');
  });
});

describe('resultNotice', () => {
  const report = (final) => ({ evidence: { url: 'http://badssl.com/', final_url: final } });

  it.each([
    ['badssl.com', 'https://badssl.com/'], ['https://www.badssl.com/x', 'https://badssl.com/'],
    ['BADSSL.com', 'http://www.badssl.com/'],
  ])('yangi skan, o‘sha host (%s) — ogohlantirish yo‘q', (input, final) => {
    expect(resultNotice(input, report(final), { reused: false })).toBeNull();
  });

  it('mavjud natija — aniq aytiladi', () => {
    const n = resultNotice('badssl.com', report('https://badssl.com/'),
      { reused: true, created_at: '2026-10-26T10:00:00+00:00', requested_url: 'https://badssl.com' });
    expect(n).toContain('mavjud natija');
    expect(n).toContain('kiritilgan manzil: https://badssl.com');
  });

  it('mavjud natija boshqa final_url bilan — ikkalasi ham', () => {
    const n = resultNotice('badssl.com', report('https://incomplete-chain.badssl.com/'), { reused: true });
    expect(n).toContain('mavjud natija');
    expect(n).toContain('Yakuniy manzil boshqa: https://incomplete-chain.badssl.com/');
  });

  it('hostKey: www va registr e‘tiborsiz', () => {
    expect(hostKey('https://WWW.Badssl.com./x')).toBe('badssl.com');
    expect(hostKey('badssl.com/yo‘l')).toBe('badssl.com');
  });
});

describe('QA-3 matnlari', () => {
  it('P = 0: hech qanday nazorat yo‘q', () => {
    expect(breakdownEmptyText({ P: 0 })).toBe('Hech qanday nazorat o‘rnatilmagan — himoya ham, soxta xavfsizlik ham yo‘q.');
    expect(breakdownEmptyText({ P: 40 })).toBe('Mavjud nazoratlarning hammasi to‘liq ishlaydi — soxta xavfsizlik yo‘q.');
  });

  it.each([
    [{ evidence: { final_url: 'http://a.uz/' }, http_tls_verified: true }, false, 'sahifa HTTP orqali (shifrlanmagan)'],
    [{ evidence: { final_url: 'https://a.uz/' }, http_tls_verified: true }, true, 'sertifikat tekshirildi'],
    [{ evidence: { final_url: 'https://a.uz/' }, http_tls_verified: false }, false, 'Sertifikat tekshiruvdan o‘tmadi'],
  ])('sahifa chipi %#', (report, ok, label) => {
    expect(pageFlag(report)).toEqual({ ok, label });
  });

  it('HTTP tekshiruvi host unreachable (rules-v2.2)', () => {
    expect(scanStart(hostUnreachable).probe)
      .toBe('HTTP tekshiruvi: http://site.example/ — HTTP xizmati yetib bo‘lmaydi (host unreachable)');
  });
});
