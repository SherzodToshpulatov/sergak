// Himoya tasmasi: kengliklar profile.json og'irliklaridan; rangli qism yig'indisi
// E ga, rangli + shtrix P ga teng (report.scores bilan, saqlangan haqiqiy va
// sintetik hisobotlarda). Bo'lak bo'yicha shtrix = breakdown hissasi.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import ProtectionStrip from '../src/components/ProtectionStrip';
import { CONTROLS, LAYER_WEIGHTS, stripModel } from '../src/model';

const DIR = join(__dirname, 'fixtures', 'reports');
const REPORTS = readdirSync(DIR).filter((f) => f.endsWith('.json'))
  .map((f) => [f, JSON.parse(readFileSync(join(DIR, f), 'utf8'))]);
// scores 1 xonagacha yaxlitlangan
const TOL = 0.051;
const near = (got, want, what) => expect(Math.abs(got - want), `${what}: ${got} != ${want}`).toBeLessThanOrEqual(TOL);
const sum = (xs) => xs.reduce((a, b) => a + b, 0);

describe('stripModel — report.scores bilan', () => {
  it('fixture’lar yetarli (review/ va korpus)', () => {
    expect(REPORTS.length).toBeGreaterThanOrEqual(10);
  });

  for (const [file, report] of REPORTS) {
    const v2 = report.scores['sergak-v2'];
    const m = stripModel(report.findings);

    it(`${file}: Σ rangli = E, Σ (rangli + shtrix) = P`, () => {
      near(m.E, v2.E, 'E');
      near(m.P, v2.P, 'P');
      const segs = m.layers.flatMap((l) => l.segments);
      near(sum(segs.map((s) => s.solid)), v2.E, 'E (bo‘laklardan)');
      near(sum(segs.map((s) => s.solid + s.hatch)), v2.P, 'P (bo‘laklardan)');
    });

    it(`${file}: qatlam ichida ham E va P mos; kengliklar yig'indisi 100`, () => {
      if (!m.layers.length) return expect(v2.P).toBe(0);
      near(sum(m.layers.map((l) => l.share)), 100, 'qatlam ulushlari');
      near(sum(m.layers.flatMap((l) => l.segments.map((s) => s.width))), 100, 'kengliklar');
      for (const l of m.layers) {
        const want = v2.layers?.[l.layer];
        if (!want) continue;
        const k = 100 / l.share;
        near(sum(l.segments.map((s) => s.solid)) * k, want.E, `${l.layer}.E`);
        near(sum(l.segments.map((s) => s.solid + s.hatch)) * k, want.P, `${l.layer}.P`);
      }
    });

    it(`${file}: shtrix = breakdown hissasi; taalluqli emas / o'lchanmadi — kengliksiz teg`, () => {
      for (const s of m.layers.flatMap((l) => l.segments)) {
        near(s.hatch, v2.breakdown?.[s.id] ?? 0, `breakdown.${s.id}`);
        if (!s.present) expect([s.solid, s.hatch]).toEqual([0, 0]);
      }
      const inStrip = new Set(m.layers.flatMap((l) => l.segments.map((s) => s.id)));
      for (const f of report.findings) {
        if (!CONTROLS[f.check_id]) continue;
        const excluded = ['not_applicable', 'not_measured'].includes(f.status);
        expect(inStrip.has(f.check_id), f.check_id).toBe(!excluded);
        expect(m.excluded.some((x) => x.id === f.check_id), f.check_id).toBe(excluded);
      }
    });
  }
});

describe('stripModel — og‘irliklar', () => {
  const all = Object.keys(CONTROLS).map((id) => ({ check_id: id, status: 'ok', quality: 1 }));

  it('hammasi taalluqli: kenglik = qatlam ulushi × nazorat ulushi (CSP 12,5%, TLS sertifikati 12%, DMARC 13,3%)', () => {
    const m = stripModel(all);
    const w = Object.fromEntries(m.layers.flatMap((l) => l.segments.map((s) => [s.id, s.width])));
    const lw = sum(Object.values(LAYER_WEIGHTS));
    for (const [id, c] of Object.entries(CONTROLS)) {
      const layerTotal = sum(Object.values(CONTROLS).filter((x) => x.layer === c.layer).map((x) => x.weight));
      near(w[id], (100 * LAYER_WEIGHTS[c.layer] / lw) * (c.weight / layerTotal), id);
    }
    near(m.E, 100, 'E');
    near(m.P, 100, 'P');
  });

  it('qatlam butunlay taalluqli emas — qolganlari qayta taqsimlanadi', () => {
    const m = stripModel(all.map((f) => (CONTROLS[f.check_id].layer === 'email' ? { ...f, status: 'not_applicable' } : f)));
    expect(m.layers.map((l) => l.layer)).toEqual(['browser', 'transport']);
    near(sum(m.layers.map((l) => l.share)), 100, 'ulushlar');
    expect(m.excluded.map((x) => x.id)).toEqual(['dmarc', 'spf']);
  });

  it('bo‘sh findings — bo‘sh tasma', () => {
    expect(stripModel([])).toMatchObject({ layers: [], excluded: [], E: 0, P: 0 });
  });
});

describe('<ProtectionStrip>', () => {
  const findings = [
    { check_id: 'csp', status: 'misconfigured', quality: 0 },
    { check_id: 'clickjacking', status: 'ok', quality: 1 },
    { check_id: 'cookies', status: 'not_applicable', quality: 0 },
    { check_id: 'xcto', status: 'misconfigured', quality: 0.5 },
    { check_id: 'referrer', status: 'missing', quality: 0 },
    { check_id: 'hsts', status: 'not_measured', quality: 0 },
    { check_id: 'tls_cert', status: 'ok', quality: 1 },
  ];
  const html = renderToStaticMarkup(<ProtectionStrip findings={findings} layerScores={{ browser: { P: 87.5, E: 46.9 } }} />);

  it('shtrix — SVG pattern; yo‘q — uzuq chiziqli bo‘lak', () => {
    expect(html).toMatch(/<pattern id="hatch[a-zA-Z0-9]+"/);
    expect(html).toMatch(/fill="url\(#hatch[a-zA-Z0-9]+\)"/);
    expect(html).toContain('seg-missing');
  });

  it('teglar: "Nazorat: holat" — tiresiz; ikki xil rang', () => {
    expect(html).toContain('Cookie bayroqlari: taalluqli emas');
    expect(html).toContain('Strict-Transport-Security: o‘lchanmadi');
    expect(html).toMatch(/tag tag-not_applicable/);
    expect(html).toMatch(/tag tag-not_measured/);
    expect(html).not.toMatch(/(bayroqlari|Security) — /);
  });

  it('ekran o‘quvchisi uchun matn; qatlam soni vergul bilan', () => {
    expect(html).toContain('87,5 dan 46,9 ishlaydi');
    expect(html).toContain('X-Content-Type-Options: qisman');
    expect(html).toContain('Referrer-Policy: yo‘q');
  });

  it('dangerouslySetInnerHTML ishlatilmaydi', () => {
    const src = readFileSync(join(__dirname, '..', 'src', 'components', 'ProtectionStrip.jsx'), 'utf8');
    expect(src).not.toMatch(/dangerouslySetInnerHTML/);
  });
});

describe('mobil tasma balandligi (design/SPEC.md)', () => {
  const css = readFileSync(join(__dirname, '..', 'src', 'index.css'), 'utf8');
  const mobile = css.slice(css.indexOf('/* Figma "Himoya tasmasi (mobil)"'));

  it('desktop 96, mobil 56, mobilda email qatlami 28', () => {
    expect(css).toMatch(/\.strip-segs \{ display: flex; gap: 2px; height: 96px; \}/);
    expect(mobile).toMatch(/\.strip-segs \{ height: 56px; \}/);
    expect(mobile).toMatch(/\.strip-layer-email \.strip-segs \{ height: 28px; \}/);
  });

  it('qatlam klassi har bir qatlamda', () => {
    const r = REPORTS.find(([, d]) => d.findings.some((f) => CONTROLS[f.check_id]?.layer === 'email'))[1];
    const html = renderToStaticMarkup(<ProtectionStrip findings={r.findings} />);
    for (const l of ['browser', 'transport', 'email']) expect(html).toContain(`class="strip-layer strip-layer-${l}"`);
  });
});

