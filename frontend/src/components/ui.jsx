// Umumiy komponentlar — sergak-v2

import { STATUS, fmtT, THEATER_MIN_P, THEATER_MIN_T } from '../model';

export function StatCard({ value, label, note, accent }) {
  return (
    <div className="card">
      <div className="stat-value" style={accent ? { color: accent } : undefined}>{value}</div>
      <div className="stat-label">{label}</div>
      {note && <div className="stat-note">{note}</div>}
    </div>
  );
}

export function StatusChip({ status }) {
  const s = STATUS[status] || { label: status, tone: 'info' };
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

// ------------------------------------------------------------
// Imzo element: P (nominal qamrov) va E (samarali himoya).
// Orasidagi shtrixli oraliq — P−E, ya'ni "ko'rinadigan, lekin
// ishlamaydigan" himoya. T = (P−E)/P.
// ------------------------------------------------------------

export function TheaterGauge({ P, E, T, compact }) {
  const gap = Math.max(0, P - E);
  return (
    <div className={`theater-gauge${compact ? ' compact' : ''}`}>
      <div className="gauge-row">
        <div className="gauge-label"><b>P</b>{!compact && ' · nominal qamrov'}</div>
        <div className="gauge-track">
          <div className="gauge-fill nominal" style={{ width: `${P}%` }} />
        </div>
        <div className="gauge-value">{P.toFixed(0)}</div>
      </div>
      <div className="gauge-row">
        <div className="gauge-label"><b>E</b>{!compact && ' · samarali himoya'}</div>
        <div className="gauge-track">
          <div className="gauge-fill functional" style={{ width: `${E}%` }} />
          {gap > 0.5 && (
            <div
              className="gap-band-inline"
              style={{ left: `${E}%`, width: `${gap}%` }}
              title={`P − E = ${gap.toFixed(1)}`}
            />
          )}
        </div>
        <div className="gauge-value">{E.toFixed(0)}</div>
      </div>
      {!compact && (
        <div className="gauge-foot">
          <span className="gap-swatch" aria-hidden="true" />
          <span>
            P − E = <b className="mono">{gap.toFixed(1)}</b> · soxta xavfsizlik indeksi{' '}
            <b className="mono">T = {fmtT(T)}</b>
          </span>
        </div>
      )}
    </div>
  );
}

export function ThresholdNote() {
  return (
    <span className="stat-note">
      Chegara: P ≥ {THEATER_MIN_P} va T ≥ {THEATER_MIN_T} (dastlabki qiymat, kalibrlanadi)
    </span>
  );
}

export function formatDate(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleDateString('uz-UZ', {
    day: '2-digit', month: '2-digit', year: 'numeric',
  });
}

export function Loading({ children }) {
  return <div className="progress-line"><span className="spinner" /> {children}</div>;
}

export function ErrorBox({ children }) {
  return <div className="error-box" role="alert">{children}</div>;
}
