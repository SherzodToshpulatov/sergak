import { readFileSync } from 'node:fs';
import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

// Dev: /api/* -> sergak-api (prefiks olib tashlanadi: /api/scan -> /scan).
// Production: brauzer API'ga to'g'ridan-to'g'ri (VITE_API_BASE_URL, to'liq https manzil);
// Vercel rewrites/proksi ishlatilmaydi — aks holda API barcha foydalanuvchilarni
// proksining IP'si bilan ko'radi va IP limiti buziladi.
export function checkApiBase(env, { required }) {
  const base = (env.VITE_API_BASE_URL || '').trim();
  if (!base) {
    if (required) throw new Error('VITE_API_BASE_URL berilmagan (Heroku API manzili, masalan https://<app>.herokuapp.com)');
    return;
  }
  let u;
  try {
    u = new URL(base);
  } catch {
    throw new Error(`VITE_API_BASE_URL to'liq manzil emas: ${base}`);
  }
  if (u.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(u.hostname)) {
    throw new Error(`VITE_API_BASE_URL faqat https: ${base}`);
  }
}

// ---------- Content-Security-Policy ----------
// CSP faqat vercel.json header'ida, API origin'i unda aniq yozilgan
// (connect-src 'self' <API origin>). Vercel vercel.json ni build'dan oldin o'qiydi va
// muhit o'zgaruvchilarini qo'llamaydi, shuning uchun build vercel.json dagi origin
// VITE_API_BASE_URL bilan bir xilligini tekshiradi: farq bo'lsa — build yiqiladi.
// Shriftlar @fontsource orqali bundle'da (o'z domenidan), Google Fonts ishlatilmaydi.
export const VERCEL_JSON = new URL('./vercel.json', import.meta.url);

export function buildCsp(apiOrigin) {
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "font-src 'self'",
    "img-src 'self' data:",
    `connect-src 'self' ${apiOrigin}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
}

// vercel.json CSP'sidagi connect-src origin'lari ('self' dan tashqari)
export function vercelConnectOrigins(vercel) {
  const csp = (vercel.headers || []).flatMap((h) => h.headers)
    .find((h) => h.key.toLowerCase() === 'content-security-policy')?.value;
  if (!csp) throw new Error('vercel.json: Content-Security-Policy header\'i yo\'q');
  const d = csp.split(';').map((x) => x.trim()).find((x) => x.startsWith('connect-src '));
  if (!d) throw new Error('vercel.json: CSP da connect-src yo\'q');
  return d.split(/\s+/).slice(1).filter((t) => t !== "'self'");
}

export function checkVercelCsp(env, vercel) {
  const base = (env.VITE_API_BASE_URL || '').trim();
  if (!base) return;                     // API manzili yo'q (CI build) — solishtiriladigan narsa yo'q
  const want = new URL(base).origin;
  const got = vercelConnectOrigins(vercel);
  if (got.length !== 1 || got[0] !== want) {
    throw new Error(`vercel.json CSP connect-src (${got.join(' ') || "faqat 'self'"}) `
      + `VITE_API_BASE_URL origin'i (${want}) bilan bir xil emas — vercel.json ni yangilang`);
  }
}

export default defineConfig(({ command, mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  if (command === 'build') {
    checkApiBase(env, { required: Boolean(process.env.VERCEL) });
    checkVercelCsp(env, JSON.parse(readFileSync(VERCEL_JSON, 'utf8')));
  }
  return {
    plugins: [react()],
    server: {
      port: 5173,
      proxy: {
        '/api': {
          target: env.VITE_API_PROXY || 'http://localhost:8000',
          changeOrigin: true,
          rewrite: (p) => p.replace(/^\/api/, ''),
        },
      },
    },
    build: {
      rollupOptions: {
        output: { manualChunks: { recharts: ['recharts'] } },
      },
    },
  };
});
