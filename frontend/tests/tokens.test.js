import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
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

// [oldingi fon, orqa fon, minimal nisbat]: matn — 4.5, UI chegaralari/belgilar — 3
const PAIRS = [
  ['matn-asosiy', 'fon-sahifa', 4.5], ['matn-asosiy', 'fon-sirt', 4.5], ['matn-asosiy', 'fon-sirt-2', 4.5],
  ['matn-ikkinchi', 'fon-sahifa', 4.5], ['matn-ikkinchi', 'fon-sirt', 4.5], ['matn-ikkinchi', 'fon-sirt-2', 4.5],
  ['matn-yordamchi', 'fon-sahifa', 4.5], ['matn-yordamchi', 'fon-sirt', 4.5],
  ['urgu-asosiy', 'fon-sahifa', 4.5], ['urgu-asosiy', 'fon-sirt', 4.5],
  ['urgu-ustida', 'urgu-asosiy', 4.5], ['urgu-bosilgan', 'urgu-yumshoq', 4.5], ['matn-asosiy', 'urgu-yumshoq', 4.5],
  ['nominal-asosiy', 'fon-sirt', 4.5], ['nominal-asosiy', 'nominal-yumshoq', 4.5], ['matn-asosiy', 'nominal-yumshoq', 4.5],
  ['ogohlantirish-matn', 'ogohlantirish-fon', 4.5],
  ['chiziq-kuchli', 'fon-sirt', 3], ['chiziq-kuchli', 'fon-sahifa', 3], // "yo'q" uzuq chizig'i, maydon chegarasi
  ['urgu-asosiy', 'nominal-asosiy', 1], // tasma: rang farqi yetarli emas — shuning uchun shtrix (pastda)
];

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
