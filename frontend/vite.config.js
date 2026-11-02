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
// vercel.json Vercel tomonidan build'dan OLDIN o'qiladi va muhit o'zgaruvchilarini
// qo'llab-quvvatlamaydi. Shuning uchun ikki qatlam (brauzer ikkalasini ham bajaradi —
// natija ularning kesishmasi):
//   1) vercel.json header'i — to'liq siyosat, connect-src 'self' https: (HEADER_CONNECT),
//      frame-ancestors 'none' (meta'da ishlamaydi);
//   2) build'da index.html ga <meta> — o'sha siyosat, connect-src esa aniq API origin'i
//      (VITE_API_BASE_URL dan).
// tests/deploy.test.jsx vercel.json dagi CSP buildCsp() bilan bir xilligini tekshiradi.
// Shriftlar @fontsource orqali bundle'da (o'z domenidan), Google Fonts ishlatilmaydi.
export const HEADER_CONNECT = "'self' https:";

export function apiOrigin(env) {
  const b = (env.VITE_API_BASE_URL || '').trim();
  return b ? new URL(b).origin : null;
}

export function buildCsp({ connect, header }) {
  const d = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "font-src 'self'",
    "img-src 'self' data:",
    `connect-src ${connect}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ];
  if (header) d.push("frame-ancestors 'none'");
  return d.join('; ');
}

export function metaCsp(env) {
  const origin = apiOrigin(env);
  return buildCsp({ connect: origin ? `'self' ${origin}` : "'self'", header: false });
}

function cspMetaPlugin(env) {
  return {
    name: 'sergak-csp-meta',
    apply: 'build',                     // dev server'da yo'q (HMR inline skript va WebSocket)
    transformIndexHtml(html) {
      return {
        html,
        tags: [{ tag: 'meta', injectTo: 'head-prepend',
                 attrs: { 'http-equiv': 'Content-Security-Policy', content: metaCsp(env) } }],
      };
    },
  };
}

export default defineConfig(({ command, mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  if (command === 'build') checkApiBase(env, { required: Boolean(process.env.VERCEL) });
  return {
    plugins: [react(), cspMetaPlugin(env)],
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
