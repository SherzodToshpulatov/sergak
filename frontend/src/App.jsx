import { useEffect, useState } from 'react';
import { NavLink, Navigate, Route, Routes } from 'react-router-dom';
import Dashboard from './pages/Dashboard';
import Scan from './pages/Scan';
import Ranking from './pages/Ranking';
import { onDemoModeChange } from './api/client';
import { RULES_VERSION } from './model';

const NAV = [
  { to: '/', label: 'Boshqaruv paneli', glyph: '::' },
  { to: '/skan', label: 'Yangi skan', glyph: '>_' },
  { to: '/reyting', label: 'Saytlar reytingi', glyph: '##' },
];

export default function App() {
  const [demo, setDemo] = useState(false);
  useEffect(() => onDemoModeChange(setDemo), []);

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-name">Ser<span className="slash">gak</span></div>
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
        {demo && (
          <div className="banner">
            Demo rejim — sergak-api ulanmagan, namunaviy ma’lumotlar ko‘rsatilmoqda
            (research natijasi emas).
          </div>
        )}
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/skan" element={<Scan />} />
          <Route path="/reyting" element={<Ranking />} />
          <Route path="/tarix" element={<Navigate to="/reyting" replace />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </div>
  );
}
