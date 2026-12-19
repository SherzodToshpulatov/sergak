// Holatlar va xabarlar (Figma "Mobil va holatlar"): har bir holat mavjud mantiqqa ulangan —
// skan xatolari, hisobot ogohlantirishlari, lokal fayl xatolari, bo'sh statistika/reyting.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { StaticRouter } from 'react-router-dom/server';
import { ApiError } from '../src/api/client';
import { Report } from '../src/components/Report';
import { StateNotice } from '../src/components/ui';
import { ReportError, parseReport, readReportFile } from '../src/local-report';
import { STATE, incompleteTitle, scanErrorState, tlsUnverified } from '../src/messages';
import { EmptyStats, isEmptyStats } from '../src/pages/Dashboard';

const fixture = (name) => JSON.parse(readFileSync(join(__dirname, 'fixtures', 'reports', name), 'utf8'));
const src = (p) => readFileSync(join(__dirname, '..', 'src', p), 'utf8');
const html = (el) => renderToStaticMarkup(<StaticRouter location="/">{el}</StaticRouter>);

describe('Figma matnlari', () => {
  it('sarlavha va matnlar dizayndagidek', () => {
    expect(STATE.waking.title).toBe('Server uyg‘onmoqda');
    expect(STATE.reused.title).toBe('Bu sayt yaqinda tekshirilgan');
    expect(STATE.tls.title).toBe('Sertifikat tasdiqlanmadi');
    expect(STATE.failed).toMatchObject({ title: 'Sayt javob bermadi', action: 'Qayta urinish' });
    expect(STATE.rateLimit.title).toBe('Skanlar limiti tugadi');
    expect(STATE.notFound).toMatchObject({ title: 'Skan topilmadi', action: 'Yangi skan boshlash' });
    expect(STATE.invalidFile.title).toBe('Bu fayl Sergak hisoboti emas');
    expect(STATE.newerSchema.title).toBe('Hisobot yangiroq versiyada yaratilgan');
    expect(STATE.badAddress).toBe('Manzilni sxema va domen bilan kiriting, masalan example.uz');
    expect(STATE.emptyStats).toMatchObject({ title: 'Hali natija yo‘q', action: 'Ochiq skanlarni ko‘rish' });
    expect(STATE.emptyRank).toMatchObject({ title: 'Bu filtrlarga mos sayt yo‘q', action: 'Filtrlarni tozalash' });
  });

  it('ohang: info / warn / error', () => {
    for (const k of ['waking', 'reused']) expect(STATE[k].tone).toBe('info');
    for (const k of ['incomplete', 'tls', 'newerSchema']) expect(STATE[k].tone).toBe('warn');
    for (const k of ['failed', 'rateLimit', 'notFound', 'invalidFile']) expect(STATE[k].tone).toBe('error');
  });

  it('messages.js API mijozini import qilmaydi (/hisobot tarmoqsiz)', () => {
    expect(src('messages.js')).not.toMatch(/from '\.\/api\//);
  });
});

describe('skan xatolari -> holat', () => {
  it('429, 404, 408, aloqa yo‘q, skan yakunlanmadi, boshqa', () => {
    expect(scanErrorState(new ApiError(429, 'soatlik limit')).key).toBe('rateLimit');
    expect(scanErrorState(new ApiError(404, 'x')).key).toBe('notFound');
    expect(scanErrorState(new ApiError(408, 'Skan hali tugamadi.'))).toMatchObject({ key: 'pending', text: 'Skan hali tugamadi.' });
    expect(scanErrorState(new ApiError(0, 'Server bilan aloqa yo‘q. Internet aloqasini tekshiring.'))).toMatchObject({
      key: 'unreachable', title: 'Server bilan aloqa yo‘q', text: 'Internet aloqasini tekshiring.',
    });
    const failed = new ApiError(500, 'connect timeout');
    failed.failed = true;
    expect(scanErrorState(failed)).toMatchObject({ key: 'failed', title: 'Sayt javob bermadi', detail: 'connect timeout' });
    expect(scanErrorState(new ApiError(503, 'Server vaqtincha ishlamayapti'))).toMatchObject({ key: 'apiError', text: 'Server vaqtincha ishlamayapti' });
  });

  it('client: status=failed -> e.failed (Sayt javob bermadi)', () => {
    expect(src('api/client.js')).toMatch(/s\.status === 'failed'[\s\S]{0,160}e\.failed = true/);
  });

  it('Scan sahifasi: xato holati tugma bilan, maydon xatosi — maydon ostida', () => {
    const scan = src('pages/Scan.jsx');
    expect(scan).toContain("setError({ state: scanErrorState(e), source: 'start' })");
    expect(scan).toContain("setError({ state: scanErrorState(e), source: 'open' })");
    expect(scan).toContain('STATE.badAddress');
    expect(scan).toMatch(/error\.state\.key === 'notFound' \? onNew/);
  });

  it('StateNotice: tugma faqat ishlov berilganda', () => {
    const withBtn = html(<StateNotice state={STATE.failed} onAction={() => {}} />);
    expect(withBtn).toContain('<div class="notice-title">Sayt javob bermadi</div>');
    expect(withBtn).toContain('>Qayta urinish</button>');
    expect(withBtn).toContain('role="alert"');
    expect(html(<StateNotice state={STATE.rateLimit} />)).not.toContain('<button');
    expect(html(<StateNotice state={STATE.notFound} actionTo="/" />)).toMatch(/<a [^>]*href="\/"[^>]*>Yangi skan boshlash<\/a>/);
  });
});

describe('hisobot ogohlantirishlari', () => {
  const incomplete = fixture('corpus-hsts-not-measured.json');

  it('to‘liq emas: "N nazoratdan M tasi o‘lchanmadi" + Qayta skan qilish', () => {
    expect(incomplete.complete).toBe(false);
    const nm = incomplete.scores['sergak-v2'].not_measured.length;
    const out = html(<Report report={incomplete} input="x.example" meta={{ scan_id: 'a' }} onRescan={() => {}} />);
    expect(out).toContain(`<div class="notice-title">14 nazoratdan ${nm} tasi o‘lchanmadi</div>`);
    expect(out).toContain('Natijani boshqa saytlar bilan solishtirmang.');
    expect(out).toContain('>Qayta skan qilish</button>');
    // lokal fayl (onRescan yo'q) — tugma yo'q
    expect(html(<Report report={incomplete} input="x.example" meta={null} />)).not.toContain('Qayta skan qilish');
    expect(incompleteTitle(14, 0)).toBe('Skan to‘liq emas');
  });

  it('sertifikat tasdiqlanmadi — faqat HTTPS sahifada', () => {
    const r = { http_tls_verified: false, evidence: { final_url: 'https://a.example/' } };
    expect(tlsUnverified(r)).toBe(true);
    expect(tlsUnverified({ ...r, evidence: { final_url: 'http://a.example/' } })).toBe(false);
    expect(tlsUnverified({ ...r, http_tls_verified: true })).toBe(false);
    const good = fixture('corpus-good.json');
    expect(html(<Report report={good} input="x" meta={null} />)).not.toContain('Sertifikat tasdiqlanmadi');
    const bad = { ...good, http_tls_verified: false };
    expect(html(<Report report={bad} input="x" meta={null} />)).toContain('Sertifikat tasdiqlanmadi');
  });

  it('yaqinda skan qilingan: "Bu sayt yaqinda tekshirilgan"', () => {
    const good = fixture('corpus-good.json');
    const host = new URL(good.evidence.final_url || good.evidence.url).host;
    const out = html(<Report report={good} input={host} meta={{ reused: true, created_at: '2026-12-01T10:00:00Z' }} />);
    expect(out).toContain('<div class="notice-title">Bu sayt yaqinda tekshirilgan</div>');
    expect(out).toContain('Mavjud natija ochildi.');
    expect(html(<Report report={good} input={host} meta={null} />)).not.toContain('yaqinda tekshirilgan');
  });
});

describe('lokal fayl xatolari', () => {
  it('Sergak hisoboti emas -> invalid; o‘qib bo‘lmadi / katta -> io', async () => {
    for (const t of ['nope', '[]', '{"a":1}']) {
      expect(() => parseReport(t)).toThrow(ReportError);
      try { parseReport(t); } catch (e) { expect(e.code).toBe('invalid'); }
    }
    await expect(readReportFile(null)).rejects.toMatchObject({ code: 'io' });
    await expect(readReportFile({ size: 1e9 })).rejects.toMatchObject({ code: 'io' });
  });

  it('LocalReport: code bo‘yicha sarlavha, tanilmagan sxema — "yangiroq versiya"', () => {
    const page = src('pages/LocalReport.jsx');
    expect(page).toContain("e.code === 'io' ? STATE.fileUnreadable : STATE.invalidFile");
    expect(page).toContain('title={STATE.newerSchema.title}');
  });
});

describe('bo‘sh statistika va reyting', () => {
  it('isEmptyStats', () => {
    expect(isEmptyStats(null)).toBe(false);
    expect(isEmptyStats({ n_sites: 0 })).toBe(true);
    expect(isEmptyStats({ n_sites: 3 })).toBe(false);
    expect(isEmptyStats({ n_sites: 0, summary: { suppressed: true } })).toBe(false);
  });

  it('tadqiqot bo‘sh -> "Ochiq skanlarni ko‘rish"; ochiq skanlar bo‘sh -> skan sahifasi', () => {
    const r = html(<EmptyStats pool="research" onPublic={() => {}} />);
    expect(r).toContain('Hali natija yo‘q');
    expect(r).toContain('>Ochiq skanlarni ko‘rish</button>');
    expect(html(<EmptyStats pool="public" onPublic={() => {}} />)).toMatch(/href="\/"[^>]*>Saytni skan qilish<\/a>/);
  });

  it('reyting: filtr natijasi bo‘sh -> Filtrlarni tozalash', () => {
    const rank = src('pages/Ranking.jsx');
    expect(rank).toContain('STATE.emptyRank.title');
    expect(rank).toContain('onClick={clear}>{STATE.emptyRank.action}');
  });
});
