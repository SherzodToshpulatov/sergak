// Marshrutlar va yuqori panel: / — skan, /statistika — boshqaruv paneli, /metodika — yangi;
// /skan/:id saqlanadi; eski havolalar yo'naltiriladi.
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { StaticRouter } from 'react-router-dom/server';
import App from '../src/App';
import TopBar, { NAV } from '../src/components/TopBar';

const page = (location) => renderToStaticMarkup(<StaticRouter location={location}><App /></StaticRouter>);
const bar = (location) => renderToStaticMarkup(<StaticRouter location={location}><TopBar /></StaticRouter>);
const current = (html) => [...html.matchAll(/<a[^>]*aria-current="page"[^>]*>([^<]+)<\/a>/g)].map((m) => m[1]);
const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');

describe('marshrutlar', () => {
  it('yuqori panelda beshta havola, tartib Figma bo‘yicha', () => {
    expect(NAV.map((n) => [n.to, n.label])).toEqual([
      ['/', 'Skan'], ['/statistika', 'Statistika'], ['/reyting', 'Reyting'],
      ['/hisobot', 'Hisobotni ochish'], ['/metodika', 'Metodika'],
    ]);
  });

  it.each([
    ['/', 'Skan', /class="input"/],
    ['/skan/0f1e2d3c-0000-4000-8000-000000000000', 'Skan', /class="input"/],
    ['/statistika', 'Statistika', /Boshqaruv paneli|Qaysi himoya/],
    ['/reyting', 'Reyting', /reyting/i],
    ['/hisobot', 'Hisobotni ochish', /JSON/],
    ['/metodika', 'Metodika', /Sergak qanday o‘lchaydi/],
  ])('%s → %s faol, sahifa ochiladi', (loc, active, content) => {
    const html = page(loc);
    expect(current(html)).toEqual([active]);
    expect(html).toMatch(content);
  });

  it('eski havolalar yo‘naltiriladi', () => {
    expect(app).toContain('<Route path="/skan" element={<Navigate to="/" replace />} />');
    expect(app).toContain('<Route path="/tarix" element={<Navigate to="/reyting" replace />} />');
    expect(app).toContain('<Route path="*" element={<Navigate to="/" replace />} />');
    expect(app).toContain('<Route path="/skan/:scanId" element={<Scan />} />');
  });
});

describe('yuqori panel', () => {
  const html = bar('/reyting');

  it('mavzu tugmasi (desktop) va menyu tugmasi (mobil) — nomlangan, holati bilan', () => {
    expect(html).toMatch(/<button type="button" class="icon-btn theme-btn" aria-pressed="false" aria-label="Tungi mavzu"/);
    expect(html).toMatch(/<button type="button" class="icon-btn menu-btn" aria-expanded="false" aria-controls="mobil-menyu" aria-label="Menyu"/);
  });

  it('menyu yopiq holatda DOM’da emas; o‘tish havolasi va pastki panel bor', () => {
    expect(html).not.toContain('id="mobil-menyu"');
    const full = page('/reyting');
    expect(full).toContain('class="skip-link" href="#asosiy"');
    expect(full).toMatch(/<footer class="footer">/);
    expect(full).toContain('Model sergak-v2, qoidalar rules-v');
  });

  it('oshkor qilish: pastki panel va metodika /scanner#oshkor-qilish ga; metodikada to‘liq bo‘lim yo‘q', () => {
    expect(page('/reyting')).toContain('<a href="/scanner#oshkor-qilish">Mas’uliyatli oshkor qilish tartibi</a>');
    const m = page('/metodika');
    const tail = m.slice(m.indexOf('id="aytmaydi"'));
    expect(tail).toMatch(/<p class="band band-page meth-scanner">Mas’uliyatli oshkor qilish tartibi, shuningdek skaner saytga qanday so‘rovlar yuborishi va\s+tadqiqotdan chiqish tartibi <a href="\/scanner#oshkor-qilish">sergak\.dev\/scanner<\/a> sahifasida\s+e’lon qilingan\.<\/p>/);
    // siyosat matni faqat /scanner da: metodikada 30 kun, security.txt va h.k. yo'q
    for (const t of ['30 kun', 'security.txt', 'shaxsan xabar']) expect(m).not.toContain(t);
    expect(m.match(/href="\/scanner#oshkor-qilish"/g)).toHaveLength(2);    // footer + xatboshi
    expect(m).not.toContain('id="oshkor-qilish"');
    expect(m).not.toMatch(/Mas’uliyatli oshkor qilish<\/h2>/);
  });
});
