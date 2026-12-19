// Brend belgisi: public/ dagi favicon/ikonka/og-image fayllari (o'lchamlar PNG va ICO
// header'idan), manifest, index.html teglari. Fayllar scripts/build-icons.mjs bilan
// generatsiya qilinib, repo'da saqlanadi; build'dan keyin dist/ CI'da xuddi shu
// checkIcons bilan tekshiriladi.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { renderToStaticMarkup } from 'react-dom/server';
import { StaticRouter } from 'react-router-dom/server';
import { describe, expect, it } from 'vitest';
import App from '../src/App';
import { Report } from '../src/pages/Scan';
import good from './fixtures/reports/corpus-good.json';
import { checkIcons, ICO_SIZES, icoEntries, pngInfo, PNG_SIZES } from '../scripts/icons-lib.mjs';

const at = (p) => new URL(`../${p}`, import.meta.url);
const read = (p) => readFileSync(at(p));
const html = read('index.html').toString('utf8');
const manifest = JSON.parse(read('public/manifest.webmanifest').toString('utf8'));
const css = read('src/index.css').toString('utf8');
const token = (name, from = css) => from.match(new RegExp(`--${name}:\\s*(#[0-9a-f]{6})`))[1];
const darkToken = (name) => token(name, css.slice(css.indexOf(":root[data-theme='dark']")));

// <tag ...> lar atributlari bilan
const tags = (name) => [...html.matchAll(new RegExp(`<${name}\\b([^>]*)>`, 'g'))].map(([, a]) => (
  Object.fromEntries([...a.matchAll(/([\w:-]+)="([^"]*)"/g)].map(([, k, v]) => [k, v]))));
const meta = (key) => tags('meta').filter((m) => m.property === key || m.name === key);
const link = (rel) => tags('link').filter((l) => l.rel === rel);

describe('public/ brend fayllari', () => {
  it('checkIcons: hammasi joyida, xato yo‘q', () => {
    expect(checkIcons(at('public').pathname)).toEqual([]);
  });

  it('PNG o‘lchamlari header’dan', () => {
    for (const [name, [w, h]] of Object.entries(PNG_SIZES)) {
      const { width, height } = pngInfo(read(`public/${name}`));
      expect([name, width, height]).toEqual([name, w, h]);
    }
  });

  it('apple-touch-icon va maskable — shaffof emas (RGB, alfa yo‘q)', () => {
    expect(pngInfo(read('public/apple-touch-icon.png')).colorType).toBe(2);
    expect(pngInfo(read('public/icon-maskable-512.png')).colorType).toBe(2);
  });

  it('favicon.ico: 2 kadr, 16x16 va 32x32, ichida mos PNG', () => {
    const ico = read('public/favicon.ico');
    expect(ico.readUInt16LE(2)).toBe(1);                // tur: ikonka
    expect(ico.readUInt16LE(4)).toBe(2);                // kadrlar soni
    const entries = icoEntries(ico);
    expect(entries.map((e) => [e.width, e.height])).toEqual(ICO_SIZES.map((s) => [s, s]));
    for (const e of entries) {
      expect(e.offset + e.size).toBeLessThanOrEqual(ico.length);
      const p = pngInfo(e.data);
      expect([p.width, p.height]).toEqual([e.width, e.height]);
    }
  });

  it('favicon.svg — brand/mark.svg nusxasi; matn/shrift va tashqi havola yo‘q', () => {
    const svg = read('public/favicon.svg').toString('utf8');
    expect(svg).toBe(read('brand/mark.svg').toString('utf8'));
    expect(svg).toMatch(/viewBox="0 0 32 32"/);
    expect(svg).not.toMatch(/<text|font-family|<image|href=|@import|url\(/);
    expect(svg).toContain(`fill="${token('urgu-asosiy')}"`);
  });

  it('vite.svg yo‘q', () => {
    expect(existsSync(at('public/vite.svg'))).toBe(false);
    expect(html).not.toMatch(/vite\.svg/);
    const src = readdirSync(at('src'), { recursive: true })
      .filter((f) => /\.(jsx?|css)$/.test(f))
      .map((f) => read(`src/${f}`).toString('utf8'));
    for (const s of src) expect(s).not.toMatch(/vite\.svg/);
  });
});

describe('manifest.webmanifest', () => {
  it('maydonlar', () => {
    expect(manifest).toMatchObject({ name: 'Sergak', short_name: 'Sergak', lang: 'uz', start_url: '/' });
  });

  it('ranglar token’lardan', () => {
    expect(manifest.theme_color).toBe(token('urgu-asosiy'));
    expect(manifest.background_color).toBe(token('fon-sahifa'));
  });

  it('ikonkalar mavjud fayllarga ishora qiladi, sizes fayl bilan mos; maskable bor', () => {
    expect(manifest.icons.length).toBeGreaterThan(0);
    for (const icon of manifest.icons) {
      expect(icon.src).toMatch(/^\/[\w.-]+\.png$/);
      expect(icon.type).toBe('image/png');
      const { width, height } = pngInfo(read(`public${icon.src}`));
      expect(icon.sizes).toBe(`${width}x${height}`);
    }
    expect(manifest.icons.filter((i) => i.purpose === 'maskable').map((i) => i.src)).toEqual(['/icon-maskable-512.png']);
    expect(manifest.icons.map((i) => i.sizes)).toEqual(expect.arrayContaining(['192x192', '512x512']));
  });
});

describe('index.html', () => {
  it('<html lang="uz">', () => {
    expect(html).toMatch(/<html lang="uz">/);
  });

  it('ikonka va manifest havolalari', () => {
    expect(link('icon')).toEqual([
      { rel: 'icon', href: '/favicon.svg', type: 'image/svg+xml' },
      { rel: 'icon', href: '/favicon.ico', sizes: '32x32' },
    ]);
    expect(link('apple-touch-icon')).toEqual([{ rel: 'apple-touch-icon', href: '/apple-touch-icon.png' }]);
    expect(link('manifest')).toEqual([{ rel: 'manifest', href: '/manifest.webmanifest' }]);
    for (const l of tags('link')) expect(existsSync(at(`public${l.href}`))).toBe(true);
    expect(html).not.toMatch(/href="data:/);
  });

  it('theme-color: yorug‘ va qorong‘i, token’lardan', () => {
    expect(meta('theme-color').map((m) => [m.media, m.content])).toEqual([
      ['(prefers-color-scheme: light)', token('urgu-asosiy')],
      ['(prefers-color-scheme: dark)', darkToken('fon-sahifa')],
    ]);
  });

  it('Open Graph / Twitter', () => {
    const one = (k) => { const m = meta(k); expect(m, k).toHaveLength(1); return m[0].content; };
    expect(one('og:type')).toBe('website');
    expect(one('og:title')).toMatch(/^Sergak/);
    expect(one('og:description')).toBe('Veb-saytlar xavfsizlik sozlamalarini passiv tekshirish');
    expect(one('og:url')).toBe('https://www.sergak.dev/');
    expect(one('og:image')).toBe('https://www.sergak.dev/og-image.png');
    expect([one('og:image:width'), one('og:image:height')]).toEqual(['1200', '630']);
    expect(one('twitter:card')).toBe('summary_large_image');
    expect(one('twitter:image')).toBe(one('og:image'));
  });

  it('meta’da skan ma’lumoti yo‘q (umumiy sahifa, /skan/<id> ham)', () => {
    for (const m of tags('meta')) expect(m.content || '').not.toMatch(/\/skan\/|scan_id|[0-9a-f]{8}-[0-9a-f]{4}-/);
  });
});

// Belgi bezak: yonida "Sergak" matni bor — alt="" (ekran o'quvchi takrorlamaydi)
describe('belgi interfeysda', () => {
  const MARK = '<img class="brand-mark" src="/favicon.svg" alt=""';

  it('yuqori panel: "Sergak" yonida belgi', () => {
    const page = renderToStaticMarkup(<StaticRouter location="/"><App /></StaticRouter>);
    expect(page).toMatch(/<span class="logo"><img class="logo-mark" src="\/favicon.svg" alt=""[^>]*\/><span>Ser<span class="logo-accent">gak<\/span><\/span>/);
  });

  it('chop etish (PDF) boshida belgi', () => {
    const page = renderToStaticMarkup(<Report report={good} meta={{ scan_id: null }} input="site.example" />);
    expect(page).toMatch(/<span class="print-brand"><img class="logo-mark" src="\/favicon.svg" alt=""[^>]*\/><span>Sergak<\/span><\/span><span class="print-kind">Passiv skan hisoboti<\/span>/);
  });
});
