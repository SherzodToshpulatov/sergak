// Vercel deploy: vercel.json faqat SPA rewrite (API'ga proksi yo'q), build vaqtida
// VITE_API_BASE_URL tekshiruvi, holat bannerlari ("Server uyg'onmoqda", versiya mosligi).
import { readFileSync } from 'node:fs';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { MSG_DOWN, MSG_WAKING, StatusBanners } from '../src/App';
import { checkApiBase } from '../vite.config.js';

const vercel = JSON.parse(readFileSync(new URL('../vercel.json', import.meta.url), 'utf8'));

describe('vercel.json', () => {
  it('faqat bitta rewrite: hamma yo‘l -> /index.html', () => {
    expect(vercel).toEqual({ rewrites: [{ source: '/(.*)', destination: '/index.html' }] });
  });

  it('tashqi manzilga (API’ga) proksi yo‘q', () => {
    expect(JSON.stringify(vercel)).not.toMatch(/https?:\/\//);
    for (const k of ['routes', 'redirects', 'headers', 'functions']) expect(vercel[k]).toBeUndefined();
  });
});

describe('build: VITE_API_BASE_URL', () => {
  it('Vercel build’da majburiy', () => {
    expect(() => checkApiBase({}, { required: true })).toThrow('VITE_API_BASE_URL berilmagan');
    expect(() => checkApiBase({}, { required: false })).not.toThrow();
  });

  it.each(['/api', 'sergak.herokuapp.com', 'http://sergak.herokuapp.com'])('%s -> xato', (v) => {
    expect(() => checkApiBase({ VITE_API_BASE_URL: v }, { required: true })).toThrow();
  });

  it.each(['https://sergak-api.herokuapp.com', 'http://localhost:8000'])('%s -> to‘g‘ri', (v) => {
    expect(() => checkApiBase({ VITE_API_BASE_URL: v }, { required: true })).not.toThrow();
  });
});

describe('holat bannerlari', () => {
  const render = (p) => renderToStaticMarkup(<StatusBanners connection="ok" {...p} />);

  it('uyg‘onmoqda / aloqa yo‘q', () => {
    expect(render({ connection: 'waking' })).toContain(MSG_WAKING);
    expect(render({ connection: 'down' })).toContain(MSG_DOWN);
    expect(render({})).toBe('');
  });

  it('versiya mos emas -> ogohlantirish ro‘yxat bilan', () => {
    const html = render({ compat: { problems: ['hisobot sxemasi 5, frontend 4 kutadi'] } });
    expect(html).toContain('Frontend va API versiyalari mos emas');
    expect(html).toContain('hisobot sxemasi 5, frontend 4 kutadi');
    expect(render({ compat: { problems: [] } })).toBe('');
  });
});
