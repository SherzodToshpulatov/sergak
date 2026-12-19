// Sahifalar: metodikadagi og'irliklar profile.json dan, "Avval nimani tuzatish kerak"
// ro'yxati, xulosa jumlasi va anonim saytlar hech qachon alohida chiqmasligi.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { StaticRouter } from 'react-router-dom/server';
import Methodology from '../src/pages/Methodology';
import { fixList, fmtNum, nominalWeights, openSites, summarySentence } from '../src/model';

const DIR = join(__dirname, 'fixtures', 'reports');
const REPORTS = readdirSync(DIR).filter((f) => f.endsWith('.json'))
  .map((f) => [f, JSON.parse(readFileSync(join(DIR, f), 'utf8'))]);
const src = (p) => readFileSync(join(__dirname, '..', 'src', p), 'utf8');

describe('metodika: og‘irliklar profile.json dan', () => {
  const w = nominalWeights();
  const pct = (layer, id) => fmtNum(w[layer].controls.find((c) => c.id === id).weight);

  it('qatlam ulushlari 40 / 40 / 20, jami 100', () => {
    expect(w.browser.share).toBeCloseTo(40);
    expect(w.transport.share).toBeCloseTo(40);
    expect(w.email.share).toBeCloseTo(20);
    const all = Object.values(w).flatMap((l) => l.controls.map((c) => c.weight));
    expect(all.reduce((a, b) => a + b, 0)).toBeCloseTo(100);
  });

  it('CSP 12,5 · TLS sertifikati 12,0 · DMARC 13,3', () => {
    expect(pct('browser', 'csp')).toBe('12,5');
    expect(pct('transport', 'tls_cert')).toBe('12,0');
    expect(pct('email', 'dmarc')).toBe('13,3');
  });

  it('sahifa shu sonlarni ko‘rsatadi, frontendda qo‘lda yozilmagan', () => {
    const html = renderToStaticMarkup(<StaticRouter location="/metodika"><Methodology /></StaticRouter>);
    for (const v of ['12,5%', '12,0%', '13,3%']) expect(html).toContain(v);
    expect(src('pages/Methodology.jsx')).not.toMatch(/12[.,]5|13[.,]3/);
  });
});

describe('xulosa jumlasi', () => {
  it('T foizda, chegaralarda alohida matn', () => {
    expect(summarySentence({ P: 90, E: 40, T: 0.556 })).toBe('Himoyaning 56 foizi faqat nomida bor');
    expect(summarySentence({ P: 90, E: 90, T: 0 })).toBe('Mavjud himoyaning hammasi ishlaydi');
    expect(summarySentence({ P: 0, E: 0, T: null })).toBe('Saytda o‘lchanadigan himoya nazorati topilmadi');
  });
});

describe('Avval nimani tuzatish kerak', () => {
  for (const [file, report] of REPORTS) {
    const v2 = report.scores['sergak-v2'];
    if (!v2 || v2.E === null || v2.E === undefined) continue;
    it(`${file}: kamayish tartibida, yig‘indi 100 − E`, () => {
      const list = fixList(report.findings, v2);
      for (let i = 1; i < list.length; i += 1) expect(list[i - 1].gain).toBeGreaterThanOrEqual(list[i].gain);
      const total = list.reduce((a, x) => a + x.gain, 0);
      // shtrix (P − E) + yo'q nazoratlar (100 − P) = 100 − E; scores 1 xonagacha yaxlitlangan
      expect(Math.abs(total - (100 - v2.E))).toBeLessThanOrEqual(0.2);
    });
  }
});

describe('anonim saytlar alohida chiqmaydi', () => {
  it('openSites anonymized: true ni olib tashlaydi', () => {
    const sites = [{ host: 'a', anonymized: false }, { host: 'b', anonymized: true }, { host: 'c' }, null];
    expect(openSites(sites).map((s) => s.host)).toEqual(['a', 'c']);
    expect(openSites(undefined)).toEqual([]);
  });

  it('sochilma diagramma va reyting faqat openSites orqali', () => {
    expect(src('pages/Dashboard.jsx')).toMatch(/groupPoints\(openSites\(sites\)/);
    expect(src('pages/Ranking.jsx')).toMatch(/withRanks\(openSites\(data\.sites\)\)/);
  });
});
