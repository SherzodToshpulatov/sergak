// Yuqori panel (Figma "Yuqori panel" / "Yuqori panel mobil") va pastki panel.
// Desktop: logotip, beshta havola, o'ngda mavzu almashtirgichi (quyosh belgisi).
// Mobil: menyu tugmasi; ochilgan menyu oxirida "Tungi mavzu" kaliti.

import { useEffect, useRef, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { RULES_VERSION } from '../model';
import { newScanTarget } from '../scan-nav';
import { effectiveTheme, toggleTheme } from '../theme';

export const NAV = [
  { to: '/', label: 'Skan', match: (p) => p === '/' || p.startsWith('/skan') },
  { to: '/statistika', label: 'Statistika' },
  { to: '/reyting', label: 'Reyting' },
  { to: '/hisobot', label: 'Hisobotni ochish' },
  { to: '/metodika', label: 'Metodika' },
];

const isActive = (item, pathname) => (item.match ? item.match(pathname) : pathname === item.to || pathname.startsWith(`${item.to}/`));

// Ko'rinib turgan mavzu; tizim sozlamasi o'zgarsa (tanlov bo'lmasa) yangilanadi.
export function useTheme() {
  const [theme, setTheme] = useState(() => effectiveTheme());
  useEffect(() => {
    const mq = globalThis.window?.matchMedia?.('(prefers-color-scheme: dark)');
    if (!mq?.addEventListener) return undefined;
    const on = () => setTheme(effectiveTheme());
    mq.addEventListener('change', on);
    return () => mq.removeEventListener('change', on);
  }, []);
  return [theme, () => setTheme(toggleTheme())];
}

export function Logo() {
  return (
    <span className="logo">
      <img className="logo-mark" src="/favicon.svg" alt="" width="24" height="24" />
      <span>Ser<span className="logo-accent">gak</span></span>
    </span>
  );
}

function SunIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" focusable="false" className="icon">
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8" />
    </svg>
  );
}

function MenuIcon({ open }) {
  return (
    <svg width="20" height="20" viewBox="0 0 24 24" aria-hidden="true" focusable="false" className="icon">
      {open ? <path d="M6 6l12 12M18 6L6 18" /> : <path d="M4 7h16M4 12h16M4 17h16" />}
    </svg>
  );
}

export default function TopBar() {
  const location = useLocation();
  const { pathname } = location;
  const [theme, toggle] = useTheme();
  const [open, setOpen] = useState(false);
  const btn = useRef(null);
  const dark = theme === 'dark';

  useEffect(() => { setOpen(false); }, [location.key]);     // har o'tishda (/ -> / ham)
  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e) => {
      if (e.key === 'Escape') { setOpen(false); btn.current?.focus(); }
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open]);

  // "Skan" va logotip: hisobot ochiq bo'lsa ham / ga, bo'sh va fokusdagi forma (scan-nav.js)
  const scan = newScanTarget(location);
  const links = NAV.map((item) => {
    const active = isActive(item, pathname);
    const extra = item.to === '/' ? { state: scan.state, replace: scan.replace } : {};
    return (
      <li key={item.to}>
        <Link to={item.to} {...extra} className={`top-link${active ? ' active' : ''}`} aria-current={active ? 'page' : undefined}>
          {item.label}
        </Link>
      </li>
    );
  });

  return (
    <header className="topbar">
      <div className="topbar-in">
        <Link to="/" state={scan.state} replace={scan.replace} className="logo-link" aria-label="Sergak — bosh sahifa"><Logo /></Link>
        <nav className="top-nav" aria-label="Asosiy navigatsiya">
          <ul>{links}</ul>
        </nav>
        <button type="button" className="icon-btn theme-btn" onClick={toggle} aria-pressed={dark}
                aria-label="Tungi mavzu" title={dark ? 'Kunduzgi mavzuga o‘tish' : 'Tungi mavzuga o‘tish'}>
          <SunIcon />
        </button>
        <button type="button" ref={btn} className="icon-btn menu-btn" aria-expanded={open} aria-controls="mobil-menyu"
                aria-label="Menyu" onClick={() => setOpen((v) => !v)}>
          <MenuIcon open={open} />
        </button>
      </div>
      {open && (
        <nav id="mobil-menyu" className="mobile-menu" aria-label="Asosiy navigatsiya (mobil)">
          <ul>
            {links}
            <li>
              <button type="button" role="switch" aria-checked={dark} className="menu-switch" onClick={toggle}>
                <span>Tungi mavzu</span>
                <span className="switch" aria-hidden="true"><i /></span>
              </button>
            </li>
          </ul>
        </nav>
      )}
    </header>
  );
}

export function Footer() {
  return (
    <footer className="footer">
      <div className="footer-in">
        <div>
          <div className="footer-title">Sergak, TATU Kiberxavfsizlik kafedrasi</div>
          <div>Passiv skan saytga hujum yubormaydi. Natija faqat skan vaqtidagi holatni ko‘rsatadi.</div>
        </div>
        <div className="footer-right">
          <div>Model sergak-v2, qoidalar {RULES_VERSION}</div>
          <a href="/scanner#oshkor-qilish">Mas’uliyatli oshkor qilish tartibi</a>
        </div>
      </div>
    </footer>
  );
}
