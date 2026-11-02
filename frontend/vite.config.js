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

export default defineConfig(({ command, mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  if (command === 'build') checkApiBase(env, { required: Boolean(process.env.VERCEL) });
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
