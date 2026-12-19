// /hisobot — lokal hisobot ko'ruvchi: fayl faqat brauzerda o'qiladi (tarmoq so'rovi yo'q),
// passiv va aktiv hisobot ko'rsatiladi, fayldagi har qanday qiymat faqat matn (XSS va
// bidi payload'li fixture), yaroqsiz fayl va tanilmagan sxema — tushunarli xato.
import { readFileSync } from 'node:fs';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  CLIP, MAX_FILE_BYTES, MSG_NOT_SENT, ReportError, clip, isLocalRoute, parseReport,
  readReportFile, sanitize, visible,
} from '../src/local-report';
import LocalReport, { ActiveFinding, ConfidenceChip, LocalReportView, LongText } from '../src/pages/LocalReport';
import { CONTROLS, SCHEMA_VERSION } from '../src/model';
import { Report } from '../src/pages/Scan';
import { downloadReport, reportJson } from '../src/report-export';
import activeDoc from './fixtures/local/active.json';
import hostileDoc from './fixtures/local/active-hostile.json';
import passiveDoc from './fixtures/reports/expired.sinov.example.json';

const text = (doc) => JSON.stringify(doc);
const view = (parsed, name = 'hisobot.json') => renderToStaticMarkup(<LocalReportView name={name} {...parsed} />);
const src = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');
const code = (path) => src(path).split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');

afterEach(() => vi.unstubAllGlobals());

describe('tarmoq: fayl serverga yuborilmaydi', () => {
  it('o‘qish, tekshirish va ko‘rsatish — birorta tarmoq chaqiruvisiz', async () => {
    const net = {
      fetch: vi.fn(), XMLHttpRequest: vi.fn(), WebSocket: vi.fn(), EventSource: vi.fn(),
    };
    for (const [k, v] of Object.entries(net)) vi.stubGlobal(k, v);
    const beacon = vi.fn();
    vi.stubGlobal('navigator', { sendBeacon: beacon });

    for (const doc of [passiveDoc, activeDoc, hostileDoc]) {
      const parsed = await readReportFile(new Blob([text(doc)], { type: 'application/json' }));
      expect(view(parsed)).toContain('serverga yuborilmagan');
    }
    renderToStaticMarkup(<LocalReport />);
    await expect(readReportFile(new Blob(['{buzuq']))).rejects.toThrow(ReportError);

    for (const fn of [...Object.values(net), beacon]) expect(fn).not.toHaveBeenCalled();
  });

  it('manba: ko‘ruvchi API mijozini import qilmaydi, tarmoq API’larini chaqirmaydi', () => {
    for (const path of ['../src/local-report.js', '../src/pages/LocalReport.jsx']) {
      const s = code(path);
      expect(s).not.toMatch(/api\/client|fetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource/);
    }
  });

  it('sahifada aniq yozilgan: fayl serverga yuborilmaydi', () => {
    expect(MSG_NOT_SENT).toMatch(/^Fayl serverga yuborilmaydi/);
    const html = renderToStaticMarkup(<LocalReport />);
    expect(html).toContain('Fayl serverga yuborilmaydi');
    expect(html).toContain('type="file"');
    expect(html).not.toMatch(/<form|action=|method=/);       // yuboradigan forma yo'q
  });

  it('/hisobot — API’siz yo‘l (App /health so‘ramaydi, aloqa bannerlari yo‘q)', () => {
    expect(['/hisobot', '/hisobot/'].map(isLocalRoute)).toEqual([true, true]);
    expect(['/', '/skan', '/reyting', '/hisobotlar', ''].map(isLocalRoute)).toEqual([false, false, false, false, false]);
    const app = code('../src/App.jsx');
    expect(app).toMatch(/if \(local \|\| checked\.current\) return;/);
    expect(app).toContain('{!local && <div className="page-banners"><StatusBanners');
    expect(code('../src/components/TopBar.jsx')).toContain("{ to: '/hisobot', label: 'Hisobotni ochish' }");
    expect(app).toContain('<Route path="/hisobot" element={<LocalReport />} />');
  });
});

describe('passiv hisobot — mavjud Scan sahifasi komponentlari bilan', () => {
  it('P/E/T, bayroqlar va topilmalar', () => {
    const parsed = parseReport(text(passiveDoc));
    expect(parsed.kind).toBe('passive');
    expect(parsed.warnings).toEqual([]);
    const html = view(parsed);
    expect(html).toContain('passiv skan hisoboti');
    expect(html).toContain('Soxta xavfsizlik indeksi, T');
    expect(html).toContain('Avval nimani tuzatish kerak');
    expect(html).toContain('class="strip"');
    expect(html).toContain(passiveDoc.rules_version);
    expect(html).not.toContain('Yakuniy manzil boshqa');       // bo'sh "kiritilgan manzil" ogohlantirishi yo'q
  });

  it('manba: Scan.jsx dagi Report qayta ishlatiladi (nusxa emas)', () => {
    expect(code('../src/pages/LocalReport.jsx')).toMatch(/import \{ Report \} from '\.\/Scan'/);
  });

  it('eski sxema (maydon yo‘q = 0) ham ochiladi; yangi sxema — ogohlantirish bilan', () => {
    const { schema_version: _, ...old } = passiveDoc;
    expect(parseReport(text(old)).warnings).toEqual([]);
    const newer = parseReport(text({ ...passiveDoc, schema_version: SCHEMA_VERSION + 1 }));
    expect(newer.warnings[0]).toContain(`Hisobot sxemasi ${SCHEMA_VERSION + 1}`);
    expect(view(newer)).toContain('warn-box');
  });
});

describe('aktiv hisobot', () => {
  const parsed = parseReport(text(activeDoc));
  const html = view(parsed);

  it('kelib chiqishi: plugin_version, rules_version, active_rules_version, target', () => {
    expect(parsed.kind).toBe('active');
    for (const [k, v] of [
      ['plugin_version', activeDoc.plugin_version], ['rules_version', activeDoc.rules_version],
      ['active_rules_version', activeDoc.active_rules_version],
      ['target.requested', activeDoc.target.requested], ['target.host', activeDoc.target.host],
      ['target.port', String(activeDoc.target.port)],
    ]) {
      expect(html).toContain(`<dt class="mono">${k}</dt><dd class="mono"><span class="break">${v}</span></dd>`);
    }
  });

  it('scope va T_cov(page): qiymat yoki "hisoblanmadi" sababi bilan, c_k jadvali', () => {
    expect(html).toContain(`<dt class="mono">scope</dt><dd class="mono"><span class="break">${activeDoc.active.scope.hosts.join(', ')}</span>`);
    expect(activeDoc.coverage.t_cov_page).toBeNull();
    expect(html).toContain('hisoblanmadi');
    expect(html).toContain('E = 0: aniqlanmagan');
    expect(html).toContain('Content-Security-Policy<span class="visually-hidden"> (csp)</span>');
    expect(html).toContain('<td class="num">4 / 4</td>');
    const withValue = parseReport(text({ ...activeDoc, coverage: { ...activeDoc.coverage, t_cov_page: 0.25, E: 40, E_act: 30, reason: null } }));
    expect(view(withValue)).toContain('<dd class="t-raqam-katta num-t-hot">0,25</dd>');
    expect(view(withValue)).toContain('Qamrov indeksi, T_cov(page)');
    expect(view(withValue)).toContain('Bosh sahifadagi himoyaning 25 foizi boshqa sahifalarda yo‘qoladi');
  });

  it('A0, A1 topilmalari va A2 signallari ishonch darajasi bilan', () => {
    expect(html).toContain('Izchillik tekshiruvlari (A0)');
    expect(html).toContain('Konfiguratsiya nuqsonlari (A1)');
    expect(html).toContain('Zaiflik signallari (A2): 2 ta signal');
    expect(html).toContain('Signal — isbot emas');
    for (const f of [...activeDoc.findings, ...activeDoc.a1_findings, ...activeDoc.a2_findings]) {
      expect(html).toContain(f.name.replace(/'/g, '&#x27;'));
    }
    expect(html).toContain('ishonch: yuqori');           // A2.1 reflected XSS
    expect(html).toContain('ishonch: o‘rta');            // A2.5 command injection
    expect(html).toContain('kontekst: html_text');
    expect(html).toContain('<span class="chip chip-theater">signal</span>');
    expect(html).toContain('<span class="chip chip-ok">signal yo‘q</span>');
  });

  it('ishonch belgisi: noma’lum qiymat ham faqat matn', () => {
    expect(renderToStaticMarkup(<ConfidenceChip value="high" />)).toBe('<span class="chip chip-theater">ishonch: yuqori</span>');
    expect(renderToStaticMarkup(<ConfidenceChip value="<b>x</b>" />)).toContain('ishonch: &lt;b&gt;x&lt;/b&gt;');
    expect(renderToStaticMarkup(<ConfidenceChip value={null} />)).toContain('ishonch: —');
  });

  it('eski plagin hisoboti (a1/a2 yo‘q) ham ochiladi; aktiv skanni ishga tushirish yo‘q', () => {
    const { a1_findings: _a, a2_findings: _b, ...old } = activeDoc;
    const p = parseReport(text(old));
    expect([p.report.a1, p.report.a2]).toEqual([[], []]);
    expect(view(p)).not.toContain('Zaiflik signallari (A2)');
    expect(renderToStaticMarkup(<LocalReport />)).not.toMatch(/Skanni boshlash|--active-vuln|i-understand/);
  });
});

// React matn va atribut qiymatlarida < > & " ' ni kodlaydi: markup'dagi har bir haqiqiy
// teg — komponent yozgan teg. Shuning uchun teg va atributlar ro'yxati qat'iy tekshiriladi.
const TAGS = new Set(['div', 'span', 'dl', 'dt', 'dd', 'button', 'table', 'thead', 'tbody', 'tr',
  'th', 'td', 'h2', 'code', 'strong', 'p', 'img', 'i', 'b',
  // hisobot sahifasi (components/Report.jsx) — semantik teglar, URL atributi yo'q
  'article', 'section', 'h1', 'ol', 'pre',
  // himoya tasmasi (ProtectionStrip): komponentning o'z SVG'si, qiymatlari pastda qat'iy tekshiriladi
  'figure', 'figcaption', 'ul', 'li', 'svg', 'defs', 'pattern', 'rect',
  // xabar belgisi (ui.jsx NoticeIcon): faqat qat'iy geometriya
  'path', 'circle']);
const ATTRS = new Set(['class', 'style', 'type', 'role', 'disabled', 'aria-expanded', 'aria-hidden',
  'aria-label', 'title', 'src', 'alt', 'width', 'height',
  'id', 'fill', 'x', 'patternunits', 'patterntransform', 'focusable', 'preserveaspectratio', 'data-id',
  'aria-labelledby', 'aria-controls', 'aria-current', 'viewbox', 'd', 'cx', 'cy', 'r']);
// SVG atributlari faqat komponent yozadigan qiymatlar bilan (hisobotdan qiymat kirmaydi)
const ATTR_VALUE = {
  // komponent yozadigan id'lar: shtrix pattern, qatlam sarlavhasi, React useId (tafsilot)
  id: /^(hatch[a-zA-Z0-9]+|qatlam-(browser|transport|email)|tuzatish|:[rR][0-9a-zA-Z]+:)$/,
  'aria-labelledby': /^(qatlam-(browser|transport|email)|tuzatish)$/,
  'aria-controls': /^:[rR][0-9a-zA-Z]+:$/,
  fill: /^url\(#hatch[a-zA-Z0-9]+\)$/,
  x: /^[0-9.]+%$/,
  width: /^([0-9.]+%?)$/,
  height: /^([0-9.]+%?)$/,
  patternunits: /^userSpaceOnUse$/,
  patterntransform: /^rotate\(45\)$/,
  focusable: /^false$/,
  preserveaspectratio: /^none$/,
  viewbox: /^0 0 24 24$/,
  d: /^[MLlHhVvZz0-9 .,-]+$/,                 // faqat chiziq buyruqlari: URL yoki skript yo'q
  cx: /^12$/,
  cy: /^12$/,
  r: /^9$/,
  'data-id': new RegExp(`^(${Object.keys(CONTROLS).join('|')})$`),
};

function tags(html) {
  return [...html.matchAll(/<([a-zA-Z][\w-]*)((?:\s+[\w-]+(?:="[^"]*")?)*)\s*\/?>/g)].map((m) => ({
    name: m[1].toLowerCase(),
    attrs: [...m[2].matchAll(/([\w-]+)(?:="([^"]*)")?/g)].map((a) => [a[1].toLowerCase(), a[2] ?? '']),
  }));
}

function expectInert(html) {
  expect(html.replace(/<\/?[a-zA-Z][^<>]*>/g, '')).not.toMatch(/[<>]/);   // teglardan tashqarida < > yo'q
  // qat'iy tahlil har bir ochiluvchi tegni ko'rdi (o'tkazib yuborilgan teg yo'q)
  expect(tags(html).length).toBe((html.match(/<[a-zA-Z]/g) || []).length);
  for (const t of tags(html)) {
    expect(TAGS.has(t.name), `teg <${t.name}>`).toBe(true);
    for (const [k, v] of t.attrs) {
      expect(ATTRS.has(k), `atribut ${k} (<${t.name}>)`).toBe(true);
      if (k === 'src') expect(v).toBe('/favicon.svg');                    // faqat o'z belgimiz
      if (ATTR_VALUE[k]) expect(v, `${k}="${v}" (<${t.name}>)`).toMatch(ATTR_VALUE[k]);
    }
  }
  expect(html).not.toMatch(/<(script|a|iframe|style|link|object|embed|form|base|meta|image|use|foreignObject|animate|set)[\s>]/i);
}

describe('ishonchsiz fayl: XSS va bidi payload’lar faqat matn', () => {
  it('tekshiruvning o‘zi ishlaydi: begona teg, atribut va havola ushlanadi', () => {
    for (const bad of ['<a href="https://x/">x</a>', '<script>1</script>', '<div onclick="x()">x</div>',
      '<img src="https://evil.example/x.png">', '<div>a < b</div>', '<iframe></iframe>']) {
      expect(() => expectInert(bad), bad).toThrow();
    }
    expect(() => expectInert('<div class="x"><span>&lt;script&gt;</span></div>')).not.toThrow();
  });

  const parsed = parseReport(JSON.stringify(hostileDoc));
  const html = view(parsed, '<img src=x onerror=alert(1)>.json');

  it('fixture haqiqatan payload’larni o‘z ichiga oladi', () => {
    const raw = JSON.stringify(hostileDoc);
    expect(raw).toContain('<script>window.__pwned=1</script>');
    expect(raw).toContain('javascript:');
    expect(raw).toContain('onerror=');
    expect(raw).toContain(String.fromCharCode(0x202E));              // haqiqiy bidi belgisi
    expect(hostileDoc.a2_findings[0].observed[0].length).toBeGreaterThan(600);
  });

  it('skript ishlamaydi: payload’lar kodlangan matn, begona teg/atribut/havola yo‘q', () => {
    expectInert(html);
    expect(html).toContain('&lt;script&gt;window.__pwned=1&lt;/script&gt;');
    expect(html).toContain('&lt;img src=x onerror=window.__pwned=1&gt;');
    expect(html).toContain('&lt;iframe src=&quot;https://evil.example/&quot;&gt;');
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;.json');       // fayl nomi ham matn
    expect(globalThis.__pwned).toBeUndefined();
  });

  it('URL’lar bosiladigan havola emas (javascript: ham) — oddiy matn', () => {
    expect(html).not.toMatch(/<a[\s>]/);
    expect(html).toContain('javascript:window.__pwned=1//');
    expect(html).toContain('https://evil.example/?q=');
    expect(html).toContain('&lt;a href=&quot;javascript:alert(1)&quot;&gt;bosing&lt;/a&gt;');
  });

  it('manba: dangerouslySetInnerHTML, innerHTML, <a>/href, eval yo‘q', () => {
    for (const path of ['../src/local-report.js', '../src/pages/LocalReport.jsx']) {
      expect(code(path)).not.toMatch(/dangerouslySetInnerHTML|innerHTML|<a[\s>]|href|eval\(|new Function|document\.write/);
    }
  });

  it('boshqaruv va bidi belgilari ko‘rinadigan shaklda (\\u202E ...)', () => {
    expect(html).not.toMatch(/[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]/);
    expect(html).toContain('kontekst: html_text\\u202Egpj.exe');
    expect(html).toContain('bidi \\u202Etxet\\u202C nol \\u0000 zwsp \\u200B bom \\uFEFF');
  });

  it('visible/sanitize: satr va kalitlar; \\n va \\t saqlanadi; oddiy matn o‘zgarmaydi', () => {
    expect(visible('a\u202Eb\u2066c\u200Fd\u0007e\u00ADf')).toBe('a\\u202Eb\\u2066c\\u200Fd\\u0007e\\u00ADf');
    expect(visible('qator\n\ttab — o‘zbekcha ‘matn’ 日本 😀')).toBe('qator\n\ttab — o‘zbekcha ‘matn’ 日本 😀');
    expect(sanitize({ 'k\u202E': ['v\u0000', 1, null, { x: true }] })).toEqual({ 'k\\u202E': ['v\\u0000', 1, null, { x: true }] });
  });

  it('uzun qiymat qisqartiriladi; "to‘liq ko‘rsatish" bilan ochiladi', () => {
    const long = parsed.report.a2[0].observed[0];
    expect(long.length).toBeGreaterThan(600);
    expect(html).not.toContain('A'.repeat(CLIP + 1));
    expect(html).toContain(`to‘liq ko‘rsatish (${Array.from(long).length} belgi)`);

    const shut = renderToStaticMarkup(<LongText value={long} />);
    expect(shut).toContain(`${'A'.repeat(CLIP - 'javob parchasi: '.length)}…`);
    expect(shut).toContain('aria-expanded="false"');
    expect(shut).not.toContain('&lt;script&gt;');                 // oxiridagi payload yashirin
    const open = renderToStaticMarkup(<LongText value={long} defaultOpen />);
    expect(open).toContain(`${'A'.repeat(600)}&lt;script&gt;window.__pwned=1&lt;/script&gt;`);
    expect(open).toContain('qisqartirish');
    expectInert(open);
    expect(renderToStaticMarkup(<LongText value="qisqa" />)).toBe('<span class="break">qisqa</span>');
  });

  it('clip: kod nuqtalari bo‘yicha (surrogat jufti bo‘linmaydi)', () => {
    expect(clip('😀'.repeat(5), 3)).toEqual({ text: '😀😀😀', clipped: true, length: 5 });
    expect(clip('abc', 3)).toEqual({ text: 'abc', clipped: false, length: 3 });
    expect(clip(null).text).toBe('');
  });

  it('ochilgan topilma (tafsilot) ham inert', () => {
    const open = renderToStaticMarkup(<ActiveFinding f={parsed.report.a2[0]} kind="a2" defaultOpen />);
    expectInert(open);
    expect(open).toContain('parametr: ');
    expect(open).toContain('q&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;');
  });

  it('passiv hisobotdagi payload’lar ham matn (mavjud Report komponenti)', () => {
    const doc = JSON.parse(JSON.stringify(passiveDoc));
    doc.evidence.final_url = 'https://evil.example/"><script>window.__pwned=1</script>';
    doc.findings[0].observed = ['<img src=x onerror=window.__pwned=1>', 'a\u202Eb'];
    doc.findings[0].issues = [{ obyekt: '<script>' }];                 // satr emas — matnga aylanadi
    doc.findings[0].recommendation = '<a href="javascript:alert(1)">x</a>';
    doc.rules_version = '<svg onload=alert(1)>';
    const out = view(parseReport(JSON.stringify(doc)));
    expectInert(out);
    expect(out).toContain('&lt;script&gt;window.__pwned=1&lt;/script&gt;');
    expect(out).toContain('a\\u202Eb');
    expect(globalThis.__pwned).toBeUndefined();
  });
});

describe('yaroqsiz fayl va tanilmagan sxema — tushunarli xato', () => {
  const fail = (doc) => {
    try {
      parseReport(typeof doc === 'string' ? doc : JSON.stringify(doc));
    } catch (e) {
      expect(e).toBeInstanceOf(ReportError);
      return e.message;
    }
    throw new Error('xato kutilgan edi');
  };

  it.each([
    ['JSON emas', '<html>404</html>', /^Fayl JSON emas/],
    ['bo‘sh fayl', '', /^Fayl JSON emas/],
    ['massiv', '[1, 2]', /JSON obyekt emas/],
    ['null', 'null', /JSON obyekt emas/],
    ['begona JSON', { name: 'package', version: '1.0.0' }, /^Bu Sergak hisoboti emas/],
    ['API javobi (hisobot emas)', { status: 'done', report: {} }, /^Bu Sergak hisoboti emas/],
  ])('%s', (_, doc, re) => expect(fail(doc)).toMatch(re));

  it.each([['satr', '4'], ['manfiy', -1], ['kasr', 4.5], ['null', null]])(
    'passiv: schema_version tanilmadi (%s)', (_, v) => {
      const doc = { ...passiveDoc, schema_version: v };
      const msg = v === null ? null : fail(doc);
      if (v === null) expect(parseReport(JSON.stringify(doc)).kind).toBe('passive');   // null = maydon yo'q (sxema 0)
      else expect(msg).toMatch(/^Sxema versiyasi tanilmadi: schema_version = /);
    });

  it('passiv: ballar yoki topilmalar yo‘q/buzuq', () => {
    expect(fail({ ...passiveDoc, scores: {} })).toMatch(/scores\["sergak-v2"\]/);
    expect(fail({ ...passiveDoc, scores: { 'sergak-v2': { P: 'ko‘p', E: 1 } } })).toMatch(/scores\["sergak-v2"\]/);
    expect(fail({ ...passiveDoc, findings: 'yo‘q' })).toMatch(/findings ro‘yxat emas/);
    expect(fail({ ...passiveDoc, findings: [{ status: 'ok' }] })).toMatch(/check_id yo‘q/);
  });

  it('aktiv: versiya maydonlari yo‘q yoki topilmalar buzuq', () => {
    expect(fail({ ...activeDoc, plugin_version: undefined })).toMatch(/plugin_version yo‘q/);
    expect(fail({ ...activeDoc, active_rules_version: 5 })).toMatch(/active_rules_version yo‘q/);
    expect(fail({ ...activeDoc, findings: null })).toMatch(/findings ro‘yxat emas/);
    expect(fail({ ...activeDoc, a2_findings: [null] })).toMatch(/a2_findings ichida check_id yo‘q/);
  });

  it('aktiv: tanilmagan qoidalar versiyasi yoki kutilmagan schema_version — ogohlantirish, rad emas', () => {
    expect(parseReport(text({ ...activeDoc, active_rules_version: 'boshqa-v9' })).warnings[0])
      .toContain('Aktiv qoidalar versiyasi tanilmadi (boshqa-v9)');
    expect(parseReport(text({ ...activeDoc, schema_version: 1 })).warnings[0]).toContain('schema_version = 1');
    expect(parseReport(text(activeDoc)).warnings).toEqual([]);
  });

  it('buzuq turlar render’ni yiqitmaydi (me’yorlashtiriladi)', () => {
    const doc = JSON.parse(JSON.stringify(activeDoc));
    Object.assign(doc, { target: 'x', coverage: [], active: null, complete: 'ha', stop_reason: { a: 1 } });
    doc.a2_findings[0] = { check_id: 'a2_x', status: 7, quality: 'q', observed: 'bitta', issues: [{ a: 1 }, 2],
      confidence: { x: 1 }, reflections: ['satr', { url: 5, parameter: null }] };
    const out = view(parseReport(JSON.stringify(doc)));
    expectInert(out);
    expect(out).toContain('Hisobotda qamrov (coverage) ma’lumoti yo‘q');
  });

  it('juda katta fayl o‘qilmaydi', async () => {
    const big = { size: MAX_FILE_BYTES + 1, text: vi.fn() };
    await expect(readReportFile(big)).rejects.toThrow(/Fayl juda katta/);
    expect(big.text).not.toHaveBeenCalled();
    await expect(readReportFile(null)).rejects.toThrow('Fayl tanlanmadi.');
    await expect(readReportFile({ size: 1, text: () => Promise.reject(new Error('x')) })).rejects.toThrow('Faylni o‘qib bo‘lmadi.');
  });
});

// "JSON yuklab olish": ko'rinadigan qilish (\\u202E) faqat render'da; yuklab olinadigan
// ma'lumot — asl: /hisobot da fayl baytma-bayt, /skan da API'dan kelgan obyekt.
describe('yuklab olish asl ma’lumotni beradi, sahifa esa \\uXXXX ko‘rsatadi', () => {
  const C = (n) => String.fromCharCode(n);
  const RLO = C(0x202E);
  const NASTY = `a${RLO}b${C(0x2066)}c${C(0x200B)}d${C(0x7)}e${C(0xFEFF)}f`;
  const SHOWN = 'a\\u202Eb\\u2066c\\u200Bd\\u0007e\\uFEFFf';
  const RAW_INVISIBLE = new RegExp(`[${RLO}${C(0x2066)}${C(0x200B)}${C(0x7)}${C(0xFEFF)}]`);

  function nasty(doc) {
    const d = JSON.parse(JSON.stringify(doc));
    d.evidence.final_url = `https://example.uz/${NASTY}`;
    d.findings[0].observed = [NASTY];
    d.findings[0].issues = [`muammo ${NASTY}`];
    d.rules_version = `rules-${NASTY}`;
    return d;
  }

  function capture() {
    let blob;
    const body = { appendChild() {}, removeChild() {} };
    const doc = { body, createElement: () => ({ click() {} }) };
    const url = { createObjectURL: (b) => { blob = b; return 'blob:x'; }, revokeObjectURL() {} };
    return { deps: { doc, url }, bytes: async () => new Uint8Array(await blob.arrayBuffer()) };
  }

  it('/hisobot: yuklab olingan fayl kirish fayliga baytma-bayt teng', async () => {
    // BOM, g'ayrioddiy formatlash, oxirida qator yo'q, satr ichida haqiqiy boshqaruv belgilari:
    // JSON.stringify bilan qayta yozilsa, bularning hech biri saqlanmas edi.
    const json = JSON.stringify(nasty(passiveDoc)).replace('{', '{ \t\n  ');
    const input = new Uint8Array([0xEF, 0xBB, 0xBF, ...new TextEncoder().encode(json)]);
    expect(json).toMatch(RAW_INVISIBLE);

    const parsed = await readReportFile(new Blob([input]));
    expect(parsed.kind).toBe('passive');
    expect(parsed.bytes).toEqual(input);

    const html = view(parsed);
    expect(html).toContain(SHOWN);                               // sahifada — ko'rinadigan shakl
    expect(html).toContain(`rules-${SHOWN}`);
    expect(html).not.toMatch(RAW_INVISIBLE);
    expect(html).toContain('JSON yuklab olish');

    expect(parsed.bytes).toEqual(input);                         // render baytlarni o'zgartirmadi
    expect(parsed.report.findings[0].observed).toEqual([NASTY]); // obyekt ham asl qiymatda
    const c = capture();
    downloadReport(parsed.report, { ...c.deps, body: parsed.bytes });
    const out = await c.bytes();
    expect(out.length).toBe(input.length);
    expect(Buffer.from(out).equals(Buffer.from(input))).toBe(true);
  });

  it('/hisobot aktiv: render paytida ko‘rinadigan, obyekt asl qiymatda', async () => {
    const d = JSON.parse(JSON.stringify(activeDoc));
    d.target.host = NASTY;
    d.a2_findings[0].reflections[0].parameter = NASTY;
    const parsed = await readReportFile(new Blob([JSON.stringify(d)]));
    const html = view(parsed, `${NASTY}.json`);
    expect(html).toContain(`${SHOWN}.json`);
    expect(html).toContain(`parametr: <span class="break">${SHOWN}</span>`);
    expect(html).not.toMatch(RAW_INVISIBLE);
    expect(parsed.report.target.host).toBe(NASTY);
  });

  it('/skan: sahifada \\u202E, yuklab olishda API’dan kelgan asl obyekt', async () => {
    const api = nasty(passiveDoc);                               // GET /scan/{id} -> report
    const before = JSON.stringify(api);
    const html = renderToStaticMarkup(
      <Report report={api} input={`example.uz/${NASTY}`} meta={{ scan_id: 'x', reused: true, requested_url: NASTY }} />,
    );
    expect(html).toContain(SHOWN);
    expect(html).toContain(`kiritilgan manzil: ${SHOWN}`);       // meta ham faqat ko'rsatishda
    expect(html).not.toMatch(RAW_INVISIBLE);
    expect(JSON.stringify(api)).toBe(before);                    // render obyektni o'zgartirmadi

    const c = capture();
    downloadReport(api, c.deps);
    const out = new TextDecoder('utf-8', { ignoreBOM: true }).decode(await c.bytes());
    expect(out).toBe(reportJson(JSON.parse(before)));
    expect(JSON.parse(out)).toEqual(JSON.parse(before));
    expect(JSON.parse(out).findings[0].observed).toEqual([NASTY]);   // \\uXXXX matni emas
    expect(out).not.toContain('\\\\u202E');
  });

  it('manba: tugma asl obyekt va asl baytlarni oladi; tahlil ma’lumotni tozalamaydi', () => {
    const scan = code('../src/components/Report.jsx');
    expect(scan).toContain('<ReportActions report={original} meta={rawMeta} source={source} extra={action} />');
    expect(scan).toContain('downloadReport(report, { body: source })');
    expect(code('../src/pages/LocalReport.jsx')).toContain('source={bytes}');
    expect(code('../src/local-report.js')).not.toMatch(/sanitize\(/);
  });
});
