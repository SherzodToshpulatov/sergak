// Hisobot ochiq turganda yangi skan: navigatsiya qoidalari (scan-nav.js), bitta forma
// komponenti, "Boshqa saytni skan qilish" amallar qatorida birinchi, chop etishda yashirin.
// Brauzerdagi xatti-harakat (bosish, fokus, "orqaga", POST /scan) — scripts/e2e-new-scan.mjs.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { StaticRouter } from 'react-router-dom/server';
import { Report } from '../src/components/Report';
import { ScanForm } from '../src/pages/Scan';
import { homeView, newScanTarget, resultNav } from '../src/scan-nav';
import { STATE } from '../src/messages';

const src = (p) => readFileSync(join(__dirname, '..', 'src', p), 'utf8');
const good = JSON.parse(readFileSync(join(__dirname, 'fixtures', 'reports', 'corpus-good.json'), 'utf8'));
const html = (el, at = '/') => renderToStaticMarkup(<StaticRouter location={at}>{el}</StaticRouter>);
const ID = '3f2b6a1c-9d4e-4f6a-8b2c-1a2b3c4d5e6f';

describe('scan-nav: yangi skan va "orqaga"', () => {
  it('hisobotdan (/skan/<id> yoki {report}) — push: orqaga hisobotga qaytaradi', () => {
    expect(newScanTarget({ pathname: `/skan/${ID}`, state: null })).toMatchObject({ to: '/', replace: false });
    expect(newScanTarget({ pathname: '/', state: { report: 'local:1' } })).toMatchObject({ to: '/', replace: false });
    expect(newScanTarget({ pathname: '/statistika' }).replace).toBe(false);
  });

  it('bosh sahifa, jarayon, xato holatidagi / dan — replace; har doim newScan (bo‘sh, fokus)', () => {
    for (const state of [null, { newScan: 1 }, { scanning: 1 }]) {
      const t = newScanTarget({ pathname: '/', state });
      expect(t.replace).toBe(true);
      expect(t.state.newScan).toBeTruthy();
    }
  });

  it('/ yozuvi: scanning — start() boshqaradi; keshdagi hisobot; aks holda forma', () => {
    const cache = new Map([['local:1', {}]]);
    expect(homeView({ scanning: 1 }, cache)).toEqual({ kind: 'scanning' });
    expect(homeView({ report: 'local:1' }, cache)).toEqual({ kind: 'report', key: 'local:1' });
    expect(homeView({ report: 'local:9' }, cache)).toEqual({ kind: 'home', focus: false });   // sahifa yangilangan
    expect(homeView({ newScan: 5 }, cache)).toEqual({ kind: 'home', focus: true });
    expect(homeView(null, cache)).toEqual({ kind: 'home', focus: false });
  });

  it('natija: hisobotdan boshlangan bo‘lsa {scanning} yozuvi o‘rniga, bosh sahifadan — yangi yozuv', () => {
    expect(resultNav({ scanning: 1 }, ID)).toEqual({ to: `/skan/${ID}`, replace: true });
    expect(resultNav(null, ID)).toEqual({ to: `/skan/${ID}`, replace: false });
    expect(resultNav({ scanning: 1 }, null, 'local:2')).toEqual({ to: '/', replace: true, state: { report: 'local:2' } });
  });
});

describe('forma: bosh sahifa va hisobot ostida — bitta komponent', () => {
  it('Home va hisobot ostidagi forma ScanForm’dan; boshqa <form> yo‘q', () => {
    const scan = src('pages/Scan.jsx');
    expect(scan.match(/<form\b/g)).toHaveLength(1);
    expect(scan).toContain('<ScanForm url={url} setUrl={setUrl} error={error} onSubmit={onSubmit} focusKey={focusKey} />');
    expect(scan).toContain('<ScanForm url={url} setUrl={setUrl} error={error?.field ? error : null} onSubmit={start} compact />');
  });

  it('compact: bir xil maydon, tugma, xato matni; chop etishda yashirin (no-print)', () => {
    const out = html(<ScanForm url="example,uz" setUrl={() => {}} onSubmit={() => {}} compact
                               error={{ field: true, text: STATE.badAddress }} />);
    expect(out).toMatch(/<form class="scan-form no-print scan-form-compact"/);
    expect(out).toContain('aria-invalid="true"');
    expect(out).toContain(`role="alert">${STATE.badAddress}</div>`);
    expect(out).toContain('>Skanni boshlash</button>');
    const ids = [...out.matchAll(/id="(manzil-[^"]+)"/g)].map((m) => m[1]);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

describe('hisobot: "Boshqa saytni skan qilish"', () => {
  const action = <button type="button" className="btn btn-ghost new-scan-btn">Boshqa saytni skan qilish</button>;

  it('amallar qatorida birinchi tugma, Ikkinchi tur (btn-ghost)', () => {
    const out = html(<Report report={good} input="x" meta={{ scan_id: ID }} action={action} />);
    const row = out.slice(out.indexOf('class="report-actions no-print"'));
    const first = row.match(/<button[^>]*>([^<]*)<\/button>/);
    expect(first[0]).toContain('class="btn btn-ghost new-scan-btn"');
    expect(first[1]).toBe('Boshqa saytni skan qilish');
  });

  it('Scan: hisobot, jarayon va "Skan topilmadi" bitta newScan() orqali; xato holatlarida qo‘shimcha tugma yo‘q', () => {
    const scan = src('pages/Scan.jsx');
    expect(scan).toContain('scanId={meta?.scan_id || scanId} onCancel={newScan}');
    expect(scan).toContain('onNew={newScan}');
    expect(scan).toContain('onClick={newScan}>Boshqa saytni skan qilish</button>');
    // Home (xato holatlari) faqat StateNotice tugmasi bilan — "Boshqa saytni skan qilish" qo'shilmaydi
    const home = scan.slice(scan.indexOf('function Home('), scan.indexOf('export default function Scan'));
    expect(home).not.toContain('Boshqa saytni skan qilish');
  });

  it('yuqori panel: "Skan" va logotip newScanTarget bilan; menyu har o‘tishda yopiladi', () => {
    const top = src('components/TopBar.jsx');
    expect(top).toContain('const scan = newScanTarget(location);');
    expect(top).toMatch(/<Link to="\/" state=\{scan\.state\} replace=\{scan\.replace\}/);
    expect(top).toContain('[location.key]');
  });
});

describe('chop etish', () => {
  it('tugma va forma yashirin', () => {
    const css = readFileSync(join(__dirname, '..', 'src', 'index.css'), 'utf8');
    const print = css.slice(css.indexOf('@media print'));
    expect(print).toContain('.new-scan-btn, .report-next, .scan-form, .hero-note { display: none !important; }');
    expect(print).toMatch(/\.no-print, [^{]*form,[^{]*\{ display: none !important; \}/);
  });
});
