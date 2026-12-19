// /scanner shaffoflik sahifasi: statik fayl (public/scanner/), React ilovasi va build'ga
// bog'liq emas — skript yo'q, faqat /scanner/ ichidagi resurslar, mavjud CSP'ga mos.
import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const dir = new URL('../public/scanner/', import.meta.url);
const html = readFileSync(new URL('index.html', dir), 'utf8');
const css = readFileSync(new URL('scanner.css', dir), 'utf8');
const vercel = JSON.parse(readFileSync(new URL('../vercel.json', import.meta.url), 'utf8'));
const viteConfig = readFileSync(new URL('../vite.config.js', import.meta.url), 'utf8');

const attrs = (name) => [...html.matchAll(new RegExp(`\\s${name}="([^"]*)"`, 'g'))].map((m) => m[1]);
const cssUrls = [...css.matchAll(/url\(\s*['"]?([^'")]+)['"]?\s*\)/g)].map((m) => m[1]);

describe('/scanner statik sahifasi', () => {
  it('skript, inline uslub va hodisa atributlari yo‘q (CSP: script-src/style-src self)', () => {
    expect(html).not.toMatch(/<script/i);
    expect(html).not.toMatch(/<style/i);
    expect(html).not.toMatch(/\sstyle=/i);
    expect(html).not.toMatch(/\son[a-z]+=/i);
    expect(html).not.toMatch(/<(iframe|object|embed|form|img)\b/i);
    expect(html).not.toMatch(/id="root"/);
    expect(css).not.toMatch(/@import/);
  });

  it('faqat /scanner/ ichidagi resurslarga bog‘lanadi', () => {
    expect(attrs('src')).toEqual([]);
    const links = [...html.matchAll(/<link\b[^>]*>/g)].map((m) => m[0]);
    expect(links).toEqual(['<link rel="stylesheet" href="/scanner/scanner.css">']);
    expect(cssUrls.length).toBe(3);
    for (const u of cssUrls) {
      expect(u).toMatch(/^\/scanner\/fonts\/[a-z0-9-]+\.woff2$/);
      expect(existsSync(new URL(u.replace('/scanner/', ''), dir))).toBe(true);
    }
    expect(existsSync(new URL('fonts/LICENSE.txt', dir))).toBe(true);     // OFL
  });

  it('tashqi havolalar: faqat email va GitHub', () => {
    const external = attrs('href').filter((h) => !h.startsWith('/scanner/'));
    expect(new Set(external)).toEqual(new Set([
      'mailto:contact@sergak.dev', 'https://github.com/SherzodToshpulatov/sergak']));
    expect(html).not.toMatch(/gmail\.com/i);
  });

  it('mazmun: loyiha, trafik, User-Agent, chiqish, inglizcha xulosa', () => {
    expect(html).toMatch(/<html lang="uz">/);
    for (const text of ['TATU', 'tijoriy emas', 'Passiv skan', 'Aktiv skan', 'Skandan chiqish',
      'contact@sergak.dev', 'Sergak/&lt;versiya&gt; (passiv xavfsizlik auditi)',
      'Sergak-Active/&lt;versiya&gt; (+https://sergak.dev/scanner)',
      'Summary for server administrators', 'Opt out']) {
      expect(html).toContain(text);
    }
    // sahifadagi chegaralar plagin kodidagi qiymatlar bilan bir xil
    const transport = readFileSync(
      new URL('../../sergak-active/sergak_active/transport.py', import.meta.url), 'utf8');
    expect(transport).toMatch(/DEFAULT_RATE, MAX_RATE = 2\.0, 5\.0/);
    expect(transport).toMatch(/DEFAULT_BUDGET, MAX_BUDGET = 150, 500/);
    expect(transport).toContain('(+https://sergak.dev/scanner)');
    expect(html).toMatch(/ko'pi bilan 2 ta/);
    // va'da qilingan so'rov turlari transport ruxsat bergan usullar bilan aynan bir xil
    const allowed = transport.match(/ALLOWED_METHODS = frozenset\(\{([^}]*)\}\)/)[1]
      .match(/[A-Z]+/g).sort();
    expect(allowed).toEqual(['GET', 'HEAD', 'OPTIONS']);
    const uz = html.slice(html.indexOf('<dt>Aktiv skan</dt>'), html.indexOf('</dl>'));
    const en = html.slice(html.indexOf('<strong>Active scans</strong>'));
    for (const block of [uz, en]) {
      for (const method of allowed) expect(block).toContain(`<code>${method}</code>`);
      expect(block).toContain('<code>Origin</code>');
    }
    expect(uz).toMatch(/Faqat tanasiz/);
    expect(uz).toMatch(/hech qachon chaqirilmaydi/);
    expect(en).toMatch(/Bodiless/);
    expect(en).toMatch(/never invoked/);
    // A1.3: sayt egasi jurnalida /.git/HEAD, /.env so'rovlarini ko'radi — sahifa buni aytadi
    for (const block of [uz, en]) {
      expect(block).toContain('<code>.git</code>');
      expect(block).toContain('<code>.env</code>');
    }
    expect(uz).toMatch(/ochiq-qolgan xizmat fayllari/);
    expect(uz).toMatch(/mazmuni hech qachon saqlanmaydi/);
    expect(uz).toMatch(/zararsiz noyob belgi bilan reflection/);
    expect(uz).toMatch(/belgi\s+bajarilmaydi va hech narsa o.zgartirmaydi/);
    expect(en).toMatch(/contents\s+are never stored/);
    expect(en).toMatch(/harmless unique token that is never executed/);
    // sahifada tilga olingan fayllar plaginning qat'iy ro'yxatida bor
    const rules = readFileSync(
      new URL('../../sergak-active/sergak_active/rules/__init__.py', import.meta.url), 'utf8');
    expect(rules).toContain('"/.git/HEAD"');
    expect(rules).toContain('"/.env"');
    expect(rules).toMatch(/MAX_EXPOSED_PATHS = 15/);
    expect(html).toMatch(/150 ta\s+so'rov/);
  });

  it('build’ga bog‘liq emas: Vite public/ ni aynan ko‘chiradi, vercel.json o‘zgarmagan', () => {
    expect(viteConfig).not.toMatch(/publicDir|copyPublicDir/);     // standart: public/ -> dist/
    expect(Object.keys(vercel).sort()).toEqual(['headers', 'rewrites']);
    const csp = vercel.headers[0].headers.find((h) => h.key === 'Content-Security-Policy').value;
    expect(csp).toContain("style-src 'self'");
    expect(csp).toContain("font-src 'self'");
    expect(csp).toContain("script-src 'self'");
  });

  it('oshkor qilish bo‘limi (#oshkor-qilish): "Skandan chiqish" dan oldin, anonimlashtirish va havola', () => {
    const at = html.indexOf('<section id="oshkor-qilish">');
    expect(at).toBeGreaterThan(0);
    expect(html.match(/id="oshkor-qilish"/g)).toHaveLength(1);
    expect(at).toBeLessThan(html.indexOf('<h2>Skandan chiqish</h2>'));
    const sec = html.slice(at, html.indexOf('</section>', at)).replace(/\s+/g, ' ');
    for (const text of [
      'sukut bo\'yicha anonimlashtiriladi',
      'faqat jamlangan ko\'rsatkichlarda (medianalar, ulushlar)',
      'alohida nuqta yoki qator sifatida chiqmaydi',
      'Sayt nomi faqat natijasi ochiq deb belgilangan saytlar uchun ko\'rsatiladi.',
      'sergak.dev orqali qilingan skan natijasini uning havolasini bilgan kishi ko\'ra oladi.']) {
      expect(sec).toContain(text);
    }
  });
});
