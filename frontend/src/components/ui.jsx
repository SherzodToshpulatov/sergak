// Umumiy komponentlar — sergak-v2

import { Link } from 'react-router-dom';
import { STATUS, statusKey } from '../model';

export { formatDate } from '../model';

export function StatCard({ value, label, note, accent }) {
  return (
    <div className="card">
      <div className="stat-value" style={accent ? { color: accent } : undefined}>{value}</div>
      <div className="stat-label">{label}</div>
      {note && <div className="stat-note">{note}</div>}
    </div>
  );
}

export function StatusChip({ status, q }) {
  const s = STATUS[statusKey(status, q)] || { label: status, tone: 'info' };
  return <span className={`chip chip-${s.tone}`}>{s.label}</span>;
}

// q qiymati: 0 / 0.5 / 1 — uch katakli shkala
export function QualityPips({ q, status }) {
  if (status !== 'ok' && status !== 'misconfigured') {
    return <span className="pips pips-empty" aria-label="q aniqlanmagan">—</span>;
  }
  const filled = q >= 1 ? 2 : q > 0 ? 1 : 0;
  return (
    <span className="pips" title={`q = ${q}`} aria-label={`samaradorlik q = ${q}`}>
      <i className={filled >= 1 ? 'on' : ''} />
      <i className={filled >= 2 ? 'on' : ''} />
      <b className="mono">{q.toFixed(q % 1 ? 1 : 0)}</b>
    </span>
  );
}

export function TheaterPill() {
  return <span className="pill theater">soxta xavfsizlik</span>;
}

export function AnonPill() {
  return <span className="pill anon">anonim</span>;
}

export function Loading({ children }) {
  return <div className="progress-line"><span className="spinner" /> {children}</div>;
}

export function ErrorBox({ children }) {
  return <div className="error-box" role="alert">{children}</div>;
}

// ------------------------------------------------------------
// Xabar (Figma "Xabar": Ma'lumot / Ogohlantirish / Xato): belgi, sarlavha, matn,
// ixtiyoriy amal. role: status (ma'lumot) yoki alert (xato) — chaqiruvchi tanlaydi.
// ------------------------------------------------------------

function NoticeIcon({ tone }) {
  return (
    <svg className="notice-icon icon" width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      {tone === 'warn' && <><path d="M12 3.5 2.8 19.5h18.4z" /><path d="M12 10v4.5M12 17v.01" /></>}
      {tone === 'error' && <><circle cx="12" cy="12" r="9" /><path d="M9 9l6 6M15 9l-6 6" /></>}
      {tone === 'info' && <><circle cx="12" cy="12" r="9" /><path d="M12 11v6M12 7.5v.01" /></>}
    </svg>
  );
}

export function Notice({ tone = 'info', title, children, action, role, className = '' }) {
  return (
    <div className={`notice notice-${tone} ${className}`} role={role}>
      <NoticeIcon tone={tone} />
      <div className="notice-body">
        {title && <div className="notice-title">{title}</div>}
        {children && <div className="notice-text">{children}</div>}
      </div>
      {action && <div className="notice-action">{action}</div>}
    </div>
  );
}

// Holat xabari (src/messages.js): Notice va uning ostida (bo'lsa) tugma — Figma
// "Holatlar va xabarlar". Tugma — onAction (button) yoki actionTo (havola).
export function StateNotice({ state, title, children, onAction, actionTo, role, className = '' }) {
  const text = children ?? state.text;
  const label = (onAction || actionTo) && state.action;
  return (
    <div className={`state-notice ${className}`}>
      <Notice tone={state.tone} title={title ?? state.title} role={role ?? (state.tone === 'info' ? 'status' : 'alert')}>
        {text}
      </Notice>
      {label && (actionTo
        ? <Link className="btn btn-ghost no-print" to={actionTo}>{label}</Link>
        : <button type="button" className="btn btn-ghost" onClick={onAction}>{label}</button>)}
    </div>
  );
}

// Holat belgisi (Figma "Holat"): kichik namuna + yorliq, rang va shakl bilan.
export function StatusMark({ status, q }) {
  const key = statusKey(status, q);
  const s = STATUS[key] || { label: status };
  const label = s.label.charAt(0).toUpperCase() + s.label.slice(1);
  return (
    <span className={`st st-${key}`}>
      <span className={`mark mark-${key}`} aria-hidden="true" />
      {label}
    </span>
  );
}
