import { useEffect, useRef, useState } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import Dashboard from './pages/Dashboard';
import Scan from './pages/Scan';
import Ranking from './pages/Ranking';
import LocalReport from './pages/LocalReport';
import Methodology from './pages/Methodology';
import TopBar, { Footer } from './components/TopBar';
import { isLocalRoute } from './local-report';
import { MSG_UNREACHABLE, checkApi, onConnectionChange, onDemoModeChange } from './api/client';
import { API_COMPAT, RULES_VERSION, SCHEMA_VERSION } from './model';
import { STATE } from './messages';
import { Notice } from './components/ui';

export const EXPECTED = { api: API_COMPAT, schema: SCHEMA_VERSION, rules: RULES_VERSION };

export const MSG_WAKING = `${STATE.waking.title}. ${STATE.waking.text}`;
export const MSG_DOWN = `${STATE.down.title}. ${STATE.down.text}`;

// Holat qatori: aloqa ("Server uyg'onmoqda" / yo'q) va API versiyasi mosligi.
export function StatusBanners({ connection, compat, demo }) {
  return (
    <>
      {import.meta.env.DEV && demo && (
        <div className="banner">
          Demo rejim — sergak-api ulanmagan, namunaviy ma’lumotlar ko‘rsatilmoqda
          (research natijasi emas).
        </div>
      )}
      {connection === 'waking' && (
        <Notice tone="info" role="status" title={STATE.waking.title} className="page-notice">{STATE.waking.text}</Notice>
      )}
      {connection === 'down' && (
        <Notice tone="error" role="alert" title={STATE.down.title} className="page-notice">{STATE.down.text}</Notice>
      )}
      {compat?.error && <Notice tone="error" role="alert" className="page-notice">{compat.error}</Notice>}
      {compat?.problems?.length > 0 && (
        <Notice tone="warn" role="alert" title="Frontend va API versiyalari mos emas" className="page-notice">
          Natijalar noto‘g‘ri ko‘rsatilishi mumkin:
          <ul>{compat.problems.map((p) => <li key={p}>{p}</li>)}</ul>
          Ikkala tomon bir xil relizdan deploy qilinganini tekshiring.
        </Notice>
      )}
    </>
  );
}

export default function App() {
  const [demo, setDemo] = useState(false);
  const [connection, setConnection] = useState('ok');
  const [compat, setCompat] = useState(null);
  useEffect(() => onDemoModeChange(setDemo), []);
  useEffect(() => onConnectionChange(setConnection), []);
  // /hisobot — API'siz sahifa (fayl faqat brauzerda o'qiladi): unda /health so'ralmaydi
  // va aloqa bannerlari chiqmaydi. Tekshiruv API kerak bo'lgan birinchi sahifada, bir marta.
  const local = isLocalRoute(useLocation().pathname);
  const mounted = useRef(true);
  const checked = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  useEffect(() => {
    if (local || checked.current) return;
    checked.current = true;
    // API versiyasi va sxemasi (shu so'rov uxlayotgan serverni ham uyg'otadi).
    checkApi(EXPECTED)
      .then((r) => mounted.current && setCompat(r && { problems: r.problems }))
      // Aloqa yo'qligi — alohida banner (connection = 'down'); qolganlari shu yerda.
      .catch((e) => mounted.current && e.message !== MSG_UNREACHABLE && setCompat({ error: e.message }));
  }, [local]);

  return (
    <div className="app">
      <a className="skip-link" href="#asosiy">Asosiy mazmunga o‘tish</a>
      <TopBar />
      <main className="main" id="asosiy" tabIndex={-1}>
        {!local && <div className="page-banners"><StatusBanners connection={connection} compat={compat} demo={demo} /></div>}
        <Routes>
          <Route path="/" element={<Scan />} />
          <Route path="/skan/:scanId" element={<Scan />} />
          <Route path="/statistika" element={<Dashboard />} />
          <Route path="/reyting" element={<Ranking />} />
          <Route path="/hisobot" element={<LocalReport />} />
          <Route path="/metodika" element={<Methodology />} />
          {/* Eski havolalar */}
          <Route path="/skan" element={<Navigate to="/" replace />} />
          <Route path="/tarix" element={<Navigate to="/reyting" replace />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
      <Footer />
    </div>
  );
}
