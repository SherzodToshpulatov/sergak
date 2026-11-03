import { useEffect, useState } from 'react';
import { NavLink, Navigate, Route, Routes } from 'react-router-dom';
import Dashboard from './pages/Dashboard';
import Scan from './pages/Scan';
import Ranking from './pages/Ranking';
import { MSG_UNREACHABLE, checkApi, onConnectionChange, onDemoModeChange } from './api/client';
import { API_COMPAT, RULES_VERSION, SCHEMA_VERSION } from './model';

export const EXPECTED = { api: API_COMPAT, schema: SCHEMA_VERSION, rules: RULES_VERSION };

export const MSG_WAKING = 'Server uyg‘onmoqda… Uzoq ishlatilmagan server birinchi so‘rovga '
  + '30 soniyagacha javob berishi mumkin — avtomatik qayta urinilmoqda.';
export const MSG_DOWN = 'Server bilan aloqa yo‘q. Keyinroq sahifani yangilab ko‘ring.';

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
      {connection === 'waking' && <div className="banner" role="status">{MSG_WAKING}</div>}
      {connection === 'down' && <div className="error-box banner-gap" role="alert">{MSG_DOWN}</div>}
      {compat?.error && <div className="error-box banner-gap" role="alert">{compat.error}</div>}
      {compat?.problems?.length > 0 && (
        <div className="warn-box banner-gap" role="alert">
          <strong>Frontend va API versiyalari mos emas</strong> — natijalar noto‘g‘ri
          ko‘rsatilishi mumkin:
          <ul>{compat.problems.map((p) => <li key={p}>{p}</li>)}</ul>
          Ikkala tomon bir xil relizdan deploy qilinganini tekshiring.
        </div>
      )}
    </>
  );
}

const NAV = [
  { to: '/', label: 'Boshqaruv paneli', glyph: '::' },
  { to: '/skan', label: 'Yangi skan', glyph: '>_' },
  { to: '/reyting', label: 'Saytlar reytingi', glyph: '##' },
];

export default function App() {
  const [demo, setDemo] = useState(false);
  const [connection, setConnection] = useState('ok');
  const [compat, setCompat] = useState(null);
  useEffect(() => onDemoModeChange(setDemo), []);
  useEffect(() => onConnectionChange(setConnection), []);
  useEffect(() => {
    let alive = true;
    // Ishga tushganda: API versiyasi va sxemasi (shu so'rov uxlayotgan serverni ham uyg'otadi).
    checkApi(EXPECTED)
      .then((r) => alive && setCompat(r && { problems: r.problems }))
      // Aloqa yo'qligi — alohida banner (connection = 'down'); qolganlari shu yerda.
      .catch((e) => alive && e.message !== MSG_UNREACHABLE && setCompat({ error: e.message }));
    return () => { alive = false; };
  }, []);

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-name">
            <img className="brand-mark" src="/favicon.svg" alt="" width="24" height="24" />
            <span>Ser<span className="slash">gak</span></span>
          </div>
          <div className="brand-sub">veb-ilovalar xavfsizligi auditi</div>
        </div>
        <nav className="nav" aria-label="Asosiy navigatsiya">
          {NAV.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === '/'}
              className={({ isActive }) => `nav-link${isActive ? ' active' : ''}`}
            >
              <span className="glyph">{item.glyph}</span>
              {item.label}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">
          model: sergak-v2<br />
          qoidalar: {RULES_VERSION}<br />
          rejim: passiv audit<br />
          TATU · Kiberxavfsizlik
        </div>
      </aside>

      <main className="main">
        <StatusBanners connection={connection} compat={compat} demo={demo} />
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/skan/:scanId?" element={<Scan />} />
          <Route path="/reyting" element={<Ranking />} />
          <Route path="/tarix" element={<Navigate to="/reyting" replace />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </div>
  );
}
