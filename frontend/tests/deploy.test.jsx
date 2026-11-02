// Vercel deploy: vercel.json — SPA rewrite (API'ga proksi yo'q) va xavfsizlik header'lari,
// build vaqtida VITE_API_BASE_URL tekshiruvi va CSP meta (aniq API origin), holat
// bannerlari ("Server uyg'onmoqda", versiya mosligi).
import { readFileSync } from 'node:fs';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { MSG_DOWN, MSG_WAKING, StatusBanners } from '../src/App';
import viteConfig, { HEADER_CONNECT, buildCsp, checkApiBase, metaCsp } from '../vite.config.js';

const vercel = JSON.parse(readFileSync(new URL('../vercel.json', import.meta.url), 'utf8'));

const headers = Object.fromEntries(
  (vercel.headers || []).flatMap((h) => h.headers.map(({ key, value }) => [key, value])),
);
const directives = (csp) => Object.fromEntries(csp.split(';').map((d) => {
  const [name, ...v] = d.trim().split(/\s+/);
  return [name, v.join(' ')];
}));

describe('vercel.json', () => {
  it('bitta rewrite: hamma yo‘l -> /index.html', () => {
    expect(vercel.rewrites).toEqual([{ source: '/(.*)', destination: '/index.html' }]);
  });

  it('tashqi manzilga (API’ga) proksi yo‘q', () => {
    expect(JSON.stringify(vercel)).not.toMatch(/https?:\/\//);
    for (const k of ['routes', 'redirects', 'functions']) expect(vercel[k]).toBeUndefined();
    expect(Object.keys(vercel).sort()).toEqual(['headers', 'rewrites']);
  });

  it('header’lar barcha yo‘llarga', () => {
    expect(vercel.headers.map((h) => h.source)).toEqual(['/(.*)']);
  });

  it('xavfsizlik header’lari aniq qiymatlar bilan', () => {
    expect(headers).toEqual({
      'Content-Security-Policy': buildCsp({ connect: HEADER_CONNECT, header: true }),
      'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
      'Cross-Origin-Opener-Policy': 'same-origin',
    });
  });

  it('CSP: talab qilingan direktivalar', () => {
    const d = directives(headers['Content-Security-Policy']);
    expect(d['script-src']).toBe("'self'");
    expect(d['object-src']).toBe("'none'");
    expect(d['base-uri']).toBe("'self'");
    expect(d['frame-ancestors']).toBe("'none'");
    expect(d['connect-src']).toBe("'self' https:");
    for (const v of Object.values(d)) {
      expect(v).not.toMatch(/unsafe-inline|unsafe-eval|\*/);
    }
  });
});

describe('CSP meta (build vaqtida, VITE_API_BASE_URL dan)', () => {
  it('connect-src — aniq API origin (yo‘l olib tashlanadi)', () => {
    const d = directives(metaCsp({ VITE_API_BASE_URL: 'https://sergak-api.herokuapp.com/v1/' }));
    expect(d['connect-src']).toBe("'self' https://sergak-api.herokuapp.com");
    expect(d['frame-ancestors']).toBeUndefined();         // meta'da ishlamaydi — header'da
  });

  it('API manzili berilmasa — faqat self', () => {
    expect(directives(metaCsp({}))['connect-src']).toBe("'self'");
  });

  it('header bilan bir xil siyosat (connect-src va frame-ancestors dan tashqari)', () => {
    const meta = directives(metaCsp({ VITE_API_BASE_URL: 'https://a.example' }));
    const header = directives(headers['Content-Security-Policy']);
    for (const k of ['connect-src', 'frame-ancestors']) {
      delete meta[k];
      delete header[k];
    }
    expect(meta).toEqual(header);
  });

  it('plagin faqat build’da, <head> boshida', () => {
    const cfg = viteConfig({ command: 'build', mode: 'test' });
    const plugin = cfg.plugins.flat().find((p) => p?.name === 'sergak-csp-meta');
    expect(plugin.apply).toBe('build');
    const { tags } = plugin.transformIndexHtml('<html></html>');
    expect(tags[0]).toMatchObject({ tag: 'meta', injectTo: 'head-prepend' });
    expect(tags[0].attrs['http-equiv']).toBe('Content-Security-Policy');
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
