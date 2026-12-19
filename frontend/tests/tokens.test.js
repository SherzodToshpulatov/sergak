import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { PAIRS } from './contrast-pairs';
import {
  THEME_KEY, applyTheme, effectiveTheme, initTheme, readStoredTheme, storeTheme, toggleTheme,
} from '../src/theme';

const css = readFileSync(new URL('../src/index.css', import.meta.url), 'utf8');

// Selektordan keyingi birinchi { ... } blokidagi rang tokenlari
function block(selector) {
  const at = css.indexOf(selector);
  expect(at, selector).toBeGreaterThan(-1);
  const body = css.slice(css.indexOf('{', at) + 1, css.indexOf('}', at));
  return Object.fromEntries([...body.matchAll(/--([\w-]+):\s*(#[0-9a-f]{6})\s*;/g)].map(([, k, v]) => [k, v]));
}

const light = block(':root {');
const darkSystem = block(":root:not([data-theme='light'])");
const darkChosen = block(":root[data-theme='dark']");

// WCAG 2.x nisbiy yorqinlik va kontrast
const lum = (hex) => {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const contrast = (a, b) => {
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
};

// Juftliklar ro'yxati (ishlatilish joyi bilan) — tests/contrast-pairs.js
describe('dizayn tokenlari (index.css)', () => {
  it('kunduzgi va tungi kolleksiyalarda nomlar bir xil', () => {
    expect(Object.keys(light).length).toBeGreaterThanOrEqual(16);
    expect(Object.keys(darkSystem).sort()).toEqual(Object.keys(light).sort());
  });

  it('tizim (prefers-color-scheme) va tanlangan tungi bloklar aynan bir xil', () => {
    expect(darkChosen).toEqual(darkSystem);
  });

  it('tungi bloklar faqat @media screen ichida — chop etish har doim kunduzgi', () => {
    for (const sel of [":root:not([data-theme='light'])", ":root[data-theme='dark']"]) {
      const before = css.slice(0, css.indexOf(sel));
      expect(before.lastIndexOf('@media screen')).toBeGreaterThan(before.lastIndexOf('}\n}'));
    }
  });

  it('eski tokenlar qolmagan', () => {
    expect(css).not.toMatch(/var\(--(teal|theater|ink|paper|surface|line|st-|warn|ok|fail)\b/);
  });

  for (const [name, palette] of [['kunduzgi', light], ['tungi', darkSystem]]) {
    it(`WCAG AA kontrast — ${name}`, () => {
      for (const [fg, bg, min] of PAIRS) {
        expect(contrast(palette[fg], palette[bg]), `${fg} / ${bg}`).toBeGreaterThanOrEqual(min);
      }
    });
  }

  it('tungi qiymatlar design/SPEC.md jadvalidan', () => {
    expect(darkSystem).toMatchObject({
      'urgu-bosilgan': '#7acde2', 'urgu-yumshoq': '#143643',
      'ogohlantirish-fon': '#35290f', 'ogohlantirish-matn': '#f0c869', 'chiziq-kuchli': '#5b7387',
    });
  });

  it('tasma: urg‘u va nominal rang farqi yetarli emas — shuning uchun shtrix', () => {
    // rang ko'rmaydiganlar uchun farq shakl (shtrix) bilan beriladi, rang bilan emas
    for (const p of [light, darkSystem]) expect(contrast(p['urgu-asosiy'], p['nominal-asosiy'])).toBeLessThan(3);
  });

  it('fokus halqasi: matn/asosiy (SPEC: tugma fokusi 3px)', () => {
    expect(css).toMatch(/--fokus: var\(--matn-asosiy\);/);
    expect(css).toMatch(/\.btn:focus-visible \{ outline: 3px solid var\(--fokus\);/);
  });
});

// localStorage va <html> o'rnini bosuvchi soddalar
const memStore = (init = {}) => {
  const m = new Map(Object.entries(init));
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k), m };
};
const brokenStore = { getItem() { throw new Error('denied'); }, setItem() { throw new Error('denied'); }, removeItem() { throw new Error('denied'); } };
const fakeRoot = () => {
  const a = {};
  return { getAttribute: (k) => a[k] ?? null, setAttribute: (k, v) => { a[k] = v; }, removeAttribute: (k) => { delete a[k]; }, a };
};
const win = (dark) => ({ matchMedia: () => ({ matches: dark }) });

describe('mavzu (src/theme.js)', () => {
  it('standart: tanlov yo‘q — data-theme qo‘yilmaydi (CSS tizimga ergashadi)', () => {
    const root = fakeRoot();
    initTheme(memStore(), root);
    expect(root.a).toEqual({});
    expect(effectiveTheme(root, win(true))).toBe('dark');
    expect(effectiveTheme(root, win(false))).toBe('light');
  });

  it('saqlangan tanlov ishga tushishda qo‘llanadi; noma’lum qiymat e’tiborsiz', () => {
    const root = fakeRoot();
    initTheme(memStore({ [THEME_KEY]: 'dark' }), root);
    expect(root.a['data-theme']).toBe('dark');
    expect(readStoredTheme(memStore({ [THEME_KEY]: '<script>' }))).toBeNull();
  });

  it('almashtirgich ko‘rinib turganining teskarisini saqlaydi', () => {
    const store = memStore();
    const root = fakeRoot();
    expect(toggleTheme(store, root, win(true))).toBe('light');
    expect(store.m.get(THEME_KEY)).toBe('light');
    expect(root.a['data-theme']).toBe('light');
    expect(toggleTheme(store, root, win(true))).toBe('dark');
    expect(store.m.get(THEME_KEY)).toBe('dark');
  });

  it('localStorage xato bersa — yiqilmaydi, tanlov sahifada amal qiladi', () => {
    const root = fakeRoot();
    expect(readStoredTheme(brokenStore)).toBeNull();
    expect(() => storeTheme('dark', brokenStore)).not.toThrow();
    expect(() => initTheme(brokenStore, root)).not.toThrow();
    expect(toggleTheme(brokenStore, root, win(false))).toBe('dark');
    expect(root.a['data-theme']).toBe('dark');
  });

  it('applyTheme(null) tanlovni olib tashlaydi', () => {
    const root = fakeRoot();
    applyTheme('dark', root);
    applyTheme(null, root);
    expect(root.a).toEqual({});
  });
});

// public/theme.js — birinchi bo'yalishdan oldin (index.html <head> boshida, sinxron)
describe('public/theme.js', () => {
  const code = readFileSync(new URL('../public/theme.js', import.meta.url), 'utf8');
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');

  function run(getItem) {
    const attrs = {};
    const ctx = {
      window: { localStorage: { getItem } },
      document: { documentElement: { setAttribute: (k, v) => { attrs[k] = v; } } },
    };
    vm.runInNewContext(code, ctx);
    return attrs['data-theme'] ?? null;
  }

  it('faqat light | dark; boshqa qiymat va xato e’tiborsiz', () => {
    expect(run(() => 'dark')).toBe('dark');
    expect(run(() => 'light')).toBe('light');
    for (const v of [null, '', 'Dark', 'blue', 'dark ', '<x>']) expect(run(() => v)).toBe(null);
    expect(run(() => { throw new Error('SecurityError'); })).toBe(null);
  });

  it('kalit THEME_KEY bilan bir xil', () => {
    expect(code).toContain(`getItem('${THEME_KEY}')`);
  });

  it('<head> boshida, defer/async’siz, tashqi fayl (inline skript yo‘q)', () => {
    const head = html.slice(html.indexOf('<head>'), html.indexOf('</head>'));
    const first = head.match(/<script[^>]*>/)[0];
    expect(first).toBe('<script src="/theme.js">');
    expect(head.indexOf(first)).toBeLessThan(head.indexOf('<meta name="viewport"'));
    expect(html).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/);   // inline skript yo'q
  });
});
