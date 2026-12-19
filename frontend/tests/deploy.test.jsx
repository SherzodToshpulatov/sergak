// Vercel deploy: vercel.json — SPA rewrite (API'ga proksi yo'q) va xavfsizlik header'lari
// (CSP'da aniq API origin), build vaqtida VITE_API_BASE_URL va vercel.json CSP mosligi,
// holat bannerlari ("Server uyg'onmoqda", versiya mosligi).
import { readFileSync } from 'node:fs';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { MSG_DOWN, MSG_WAKING, StatusBanners } from '../src/App';
import viteConfig, { buildCsp, checkApiBase, checkVercelCsp, vercelConnectOrigins } from '../vite.config.js';

const vercel = JSON.parse(readFileSync(new URL('../vercel.json', import.meta.url), 'utf8'));

const headers = Object.fromEntries(
  (vercel.headers || []).flatMap((h) => h.headers.map(({ key, value }) => [key, value])),
);
const API_ORIGIN = vercelConnectOrigins(vercel)[0];
const directives = (csp) => Object.fromEntries(csp.split(';').map((d) => {
  const [name, ...v] = d.trim().split(/\s+/);
  return [name, v.join(' ')];
}));

describe('vercel.json', () => {
  it('bitta rewrite: /assets/ dan tashqari hamma yo‘l -> /index.html', () => {
    expect(vercel.rewrites).toEqual([{ source: '/((?!assets/).*)', destination: '/index.html' }]);
  });

  it('tashqi manzilga (API’ga) proksi yo‘q', () => {
    for (const r of vercel.rewrites) expect(r.destination).toBe('/index.html');
    for (const k of ['routes', 'redirects', 'functions']) expect(vercel[k]).toBeUndefined();
    expect(Object.keys(vercel).sort()).toEqual(['headers', 'rewrites']);
  });

  it('header’lar barcha yo‘llarga', () => {
    expect(vercel.headers.map((h) => h.source)).toEqual(['/(.*)']);
  });

  it('xavfsizlik header’lari aniq qiymatlar bilan', () => {
    expect(headers).toEqual({
      'Content-Security-Policy': buildCsp(API_ORIGIN),
      'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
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
    expect(d['connect-src']).toBe(`'self' ${API_ORIGIN}`);
    expect(API_ORIGIN).toMatch(/^https:\/\/[^/]+$/);         // aniq origin, wildcard/sxema emas
    for (const v of Object.values(d)) {
      expect(v).not.toMatch(/unsafe-inline|unsafe-eval|\*/);
    }
  });
});

describe('build: vercel.json CSP origin == VITE_API_BASE_URL origin', () => {
  it('mos -> build davom etadi (yo‘l va oxiridagi / hisobga olinmaydi)', () => {
    expect(() => checkVercelCsp({ VITE_API_BASE_URL: `${API_ORIGIN}/` }, vercel)).not.toThrow();
  });

  it('farq -> build yiqiladi', () => {
    expect(() => checkVercelCsp({ VITE_API_BASE_URL: 'https://boshqa-api.herokuapp.com' }, vercel))
      .toThrow('bir xil emas');
  });

  it('vercel.json da bir nechta yoki hech qanday origin -> xato', () => {
    const mk = (connect) => ({ headers: [{ source: '/(.*)', headers: [
      { key: 'Content-Security-Policy', value: `default-src 'self'; connect-src ${connect}` }] }] });
    const env = { VITE_API_BASE_URL: 'https://a.example' };
    expect(() => checkVercelCsp(env, mk("'self' https://a.example https:"))).toThrow();
    expect(() => checkVercelCsp(env, mk("'self'"))).toThrow();
    expect(() => checkVercelCsp(env, mk("'self' https://a.example"))).not.toThrow();
  });

  it('API manzili berilmagan build (CI) -> solishtirilmaydi', () => {
    expect(() => checkVercelCsp({}, vercel)).not.toThrow();
  });

  it('CSP <meta> yo‘q: index.html va Vite plaginlarida', () => {
    expect(readFileSync(new URL('../index.html', import.meta.url), 'utf8'))
      .not.toMatch(/Content-Security-Policy/i);
    const cfg = viteConfig({ command: 'serve', mode: 'test' });
    expect(cfg.plugins.flat().map((p) => p?.name)).not.toContain('sergak-csp-meta');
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
    // Figma "Holatlar va xabarlar": sarlavha + matn
    const waking = render({ connection: 'waking' });
    expect(MSG_WAKING).toBe('Server uyg‘onmoqda. Birinchi so‘rovga 30 soniyagacha javob berishi mumkin. Avtomatik qayta urinilmoqda.');
    expect(waking).toContain('<div class="notice-title">Server uyg‘onmoqda</div>');
    expect(waking).toContain('Birinchi so‘rovga 30 soniyagacha javob berishi mumkin. Avtomatik qayta urinilmoqda.');
    expect(waking).toContain('role="status"');
    const down = render({ connection: 'down' });
    expect(MSG_DOWN).toMatch(/^Server bilan aloqa yo‘q\./);
    expect(down).toContain('<div class="notice-title">Server bilan aloqa yo‘q</div>');
    expect(down).toContain('role="alert"');
    expect(render({})).toBe('');
  });

  it('versiya mos emas -> ogohlantirish ro‘yxat bilan', () => {
    const html = render({ compat: { problems: ['hisobot sxemasi 5, frontend 4 kutadi'] } });
    expect(html).toContain('Frontend va API versiyalari mos emas');
    expect(html).toContain('hisobot sxemasi 5, frontend 4 kutadi');
    expect(render({ compat: { problems: [] } })).toBe('');
  });
});


// Vercel marshrutlash tartibi: avval statik fayl (filesystem), topilmasa — rewrites
// (source — path-to-regexp; "/(.*)" = istalgan yo'l). vercel CLI'siz simulyatsiya.
function vercelRoute(path, cfg, files) {
  const p = path.split('?')[0];
  if (files.has(p)) return p;
  for (const r of cfg.rewrites || []) {
    const re = new RegExp(`^${r.source.replace(/\(\.\*\)/g, '(.*)')}$`);
    if (re.test(p)) return r.destination;
  }
  return null;                                                    // 404
}

describe('to‘g‘ridan-to‘g‘ri kirish: /skan/<uuid> (yangi tab, refresh)', () => {
  const files = new Set(['/index.html', '/assets/index-abc.js', '/assets/index-abc.css']);
  const id = '3f2b6a1c-9d4e-4f6a-8b2c-1a2b3c4d5e6f';

  it.each([`/skan/${id}`, `/skan/${id}?x=1`, '/skan', '/reyting', '/'])('%s -> /index.html', (path) => {
    expect(vercelRoute(path, vercel, files)).toBe('/index.html');
  });

  it('statik fayllar rewrite qilinmaydi', () => {
    expect(vercelRoute('/assets/index-abc.js', vercel, files)).toBe('/assets/index-abc.js');
  });

  it('mavjud bo‘lmagan asset 404 (index.html emas): eski deploy chunk’i MIME xatosi bermaydi', () => {
    for (const p of ['/assets/yoq.js', '/assets/index-eski.css', '/assets/a/b.js']) {
      expect(vercelRoute(p, vercel, files), p).toBe(null);
    }
  });

  it.each(['/statistika', '/reyting', '/hisobot', '/metodika', '/tarix', '/eski-havola', '/assets', '/assetsx/y'])(
    '%s -> /index.html (yangi marshrutlar va eski havolalar)', (path) => {
      expect(vercelRoute(path, vercel, files)).toBe('/index.html');
    },
  );

  it('header\'lar (CSP) /skan/<uuid> ga ham qo‘llanadi', () => {
    for (const h of vercel.headers) {
      expect(new RegExp(`^${h.source.replace(/\(\.\*\)/g, '(.*)')}$`).test(`/skan/${id}`)).toBe(true);
    }
  });

  it('asset yo‘llari absolyut (/assets/...): ichki yo‘lda refresh ham ishlaydi', () => {
    const c = typeof viteConfig === 'function' ? viteConfig({ command: 'serve', mode: 'test' }) : viteConfig;
    expect(c.base ?? '/').toBe('/');
    const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    expect(html).not.toMatch(/(src|href)="\.\//);                 // nisbiy yo'l yo'q
  });
});
