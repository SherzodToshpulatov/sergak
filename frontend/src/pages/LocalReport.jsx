// /hisobot — lokal hisobot ko'ruvchi. CLI chiqargan JSON (passiv yoki aktiv) faqat
// brauzerda o'qiladi (src/local-report.js); bu sahifa tarmoqqa chiqmaydi va aktiv
// skanni ishga tushirmaydi — faqat tayyor faylni ko'rsatadi.
//
// Fayl ishonchsiz: har bir qiymat React matn tuguni sifatida chiqadi. Bu faylda
// dangerouslySetInnerHTML, <a>/href va boshqa "bosiladigan" URL yo'q (testda tekshiriladi).
import { Component, useRef, useState } from 'react';
import { ErrorBox, QualityPips, StatusChip } from '../components/ui';
import { CLIP, MSG_NOT_SENT, ReportError, clip, readReportFile } from '../local-report';
import { sanitize, visible } from '../visible';
import { Report } from './Scan';

const CONFIDENCE = {
  high: { label: 'ishonch: yuqori', tone: 'theater' },
  medium: { label: 'ishonch: o‘rta', tone: 'unknown' },
  low: { label: 'ishonch: past', tone: 'info' },
};

export const MSG_RENDER_FAILED = 'Hisobotni ko‘rsatib bo‘lmadi: fayl tuzilmasi kutilganidan '
  + 'farq qiladi (buzilgan yoki boshqa versiyadagi hisobot).';

export default function LocalReport() {
  const picker = useRef(null);
  const [over, setOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [loaded, setLoaded] = useState(null);       // {name, kind, report, warnings}

  async function open(file) {
    if (!file) return;
    setBusy(true);
    setError('');
    setLoaded(null);
    try {
      setLoaded({ name: file.name || 'hisobot.json', ...(await readReportFile(file)) });
    } catch (e) {
      setError(e instanceof ReportError ? visible(e.message) : MSG_RENDER_FAILED);
    } finally {
      setBusy(false);
      if (picker.current) picker.current.value = '';     // shu faylni qayta tanlash mumkin
    }
  }

  return (
    <>
      <div className="page-head">
        <div className="eyebrow">LOKAL KO‘RUVCHI</div>
        <h1 className="page-title">Hisobotni ochish</h1>
        <p className="page-desc">
          <code className="mono">sergak passive --json</code> yoki{' '}
          <code className="mono">sergak active --json</code> chiqargan faylni tanlang.{' '}
          <strong>{MSG_NOT_SENT}</strong>
        </p>
      </div>

      <div
        className={`card dropzone no-print${over ? ' over' : ''}`}
        onDragOver={(e) => { e.preventDefault(); setOver(true); }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => { e.preventDefault(); setOver(false); open(e.dataTransfer?.files?.[0]); }}
      >
        <input
          ref={picker}
          id="report-file"
          className="visually-hidden"
          type="file"
          accept=".json,application/json"
          onChange={(e) => open(e.target.files?.[0])}
        />
        <label className="btn btn-primary" htmlFor="report-file">JSON faylni tanlash</label>
        <span className="small muted">yoki faylni shu yerga sudrab tashlang</span>
        {busy && <span className="small muted" role="status">O‘qilmoqda…</span>}
      </div>
      {error && <div className="banner-gap"><ErrorBox>{error}</ErrorBox></div>}

      {loaded && <LocalReportView {...loaded} />}
    </>
  );
}

// Boshqaruv/bidi belgilari shu yerda — render paytida — ko'rinadigan qilinadi; `report`
// va `bytes` (asl fayl) o'zgarmaydi: "JSON yuklab olish" faylni baytma-bayt qaytaradi.
export function LocalReportView({ name, kind, report, warnings, bytes }) {
  const ev = kind === 'active' ? null : report.evidence;
  return (
    <RenderGuard key={name}>
      <div className="local-file small muted">
        Fayl: <span className="mono break">{visible(name)}</span> ·{' '}
        {kind === 'active' ? 'aktiv skan hisoboti' : 'passiv skan hisoboti'} · faqat shu brauzerda
      </div>
      {warnings.map((w) => <div key={w} className="warn-box" role="status">{visible(w)}</div>)}
      {kind === 'active'
        ? <ActiveReport report={sanitize(report)} />
        : (
          <Report
            report={report}
            input={ev.requested_url || ev.final_url || ev.url || ''}
            meta={null}
            source={bytes}
          />
        )}
    </RenderGuard>
  );
}

// Tekshiruvdan o'tgan, lekin kutilmagan shakldagi fayl sahifani yiqitmasin.
class RenderGuard extends Component {
  constructor(props) {
    super(props);
    this.state = { failed: false };
  }

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    return this.state.failed ? <ErrorBox>{MSG_RENDER_FAILED}</ErrorBox> : this.props.children;
  }
}

// Uzun qiymat (payload, javob parchasi, URL): qisqartirilgan, "to'liq ko'rsatish" bilan.
export function LongText({ value, limit = CLIP, defaultOpen = false, className = 'break' }) {
  const [open, setOpen] = useState(defaultOpen);
  const full = String(value ?? '');
  const short = clip(full, limit);
  if (!short.clipped) return <span className={className}>{full}</span>;
  return (
    <span className={className}>
      {open ? full : `${short.text}…`}{' '}
      <button className="link-btn no-print" type="button" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
        {open ? 'qisqartirish' : `to‘liq ko‘rsatish (${short.length} belgi)`}
      </button>
    </span>
  );
}

export function ConfidenceChip({ value }) {
  if (!value) return <span className="chip chip-info">ishonch: —</span>;
  const c = CONFIDENCE[value] || { label: `ishonch: ${value}`, tone: 'info' };
  return <span className={`chip chip-${c.tone}`}>{c.label}</span>;
}

function Flag({ ok, label }) {
  return (
    <span className={`flag ${ok ? 'flag-ok' : 'flag-no'}`}>
      <span aria-hidden="true">{ok ? '✓' : '✕'}</span> {label}
    </span>
  );
}

const g = (x) => (x == null ? '—' : String(x));

export function ActiveReport({ report }) {
  const { target, scope, budget, coverage: cov } = report;
  const signals = report.a2.filter((f) => f.status === 'misconfigured').length;
  const origin = [
    ['plugin_version', report.plugin_version],
    ['rules_version', report.rules_version || '—'],
    ['active_rules_version', report.active_rules_version],
    ['target.requested', target.requested || '—'],
    ['target.host', target.host || '—'],
    ['target.port', target.port || '—'],
    ['scope', [...scope.hosts, ...scope.wildcards].join(', ') || '—'],
    ...(scope.allow_private ? [['allow_private', 'ha (lokal sinov stendi)']] : []),
    ...(budget ? [['so‘rovlar', `${budget.used} / ${budget.limit} · ${budget.rate} so‘rov/s · ${report.probes} ta probe`]] : []),
  ];

  return (
    <>
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="report-head">
          <div style={{ minWidth: 0 }}>
            <div className="mono report-url break">{target.requested || target.host || '—'}</div>
            <div className="small muted">aktiv skan (sergak-active) · kelib chiqishi</div>
            <dl className="kv">
              {origin.map(([k, v]) => (
                <div key={k}><dt className="mono">{k}</dt><dd className="mono"><LongText value={v} /></dd></div>
              ))}
            </dl>
            <div className="flags">
              <Flag ok={report.complete} label="complete" />
              {report.stop_reason && <span className="pill">to‘xtash sababi: <LongText value={report.stop_reason} /></span>}
            </div>
          </div>
          <div className="t-big">
            <div className="t-num mono">{cov?.value == null ? '—' : cov.value.toFixed(2)}</div>
            <div className="t-cap">{cov?.label || 'T_cov(page)'}</div>
          </div>
        </div>
        {!report.complete && (
          <div className="warn-box">Skan to‘liq emas: ba’zi tekshiruvlar o‘lchanmagan bo‘lishi mumkin.</div>
        )}
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <h2 className="card-title">T_cov(page) — sahifa nazoratlari qamrovi</h2>
        {!cov ? <div className="small muted">hisobotda coverage yo‘q</div> : (
          <>
            <div className="mono small">
              {cov.value == null
                ? <>hisoblanmadi{cov.reason && <> (<LongText value={cov.reason} />)</>}</>
                : <>{cov.label} = {cov.value.toFixed(2)}</>}
              {' '}· E = {g(cov.E)} · E_act = {g(cov.E_act)} · {cov.variants} ta variant
            </div>
            {cov.c.length > 0 && (
              <div className="table-wrap">
                <table className="table">
                  <thead><tr><th>nazorat</th><th>c_k</th><th>izchil / o‘lchangan</th></tr></thead>
                  <tbody>
                    {cov.c.map((r) => (
                      <tr key={r.id}>
                        <td className="mono">{r.id}</td>
                        <td className="mono">{r.c}</td>
                        <td className="mono">{r.consistent} / {r.measured}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <div className="stat-note">
              Ko‘lam: faqat sahifa nazoratlari (TLS/DNS kirmaydi). Bu passiv T emas; A1 va A2
              topilmalari T_cov ga ham, P/E/T ga ham kirmaydi.
            </div>
          </>
        )}
      </div>

      <div className="card">
        <Group title="A0 · izchillik" items={report.a0} kind="a0" />
        <Group title="A1 · konfiguratsiya nuqsonlari" items={report.a1} kind="a1" />
        <Group
          title={`A2 · zaiflik signallari (${signals} ta signal)`}
          items={report.a2}
          kind="a2"
          note="Signal — isbot emas: har bir signal ishonch darajasi bilan beriladi va qo‘lda tasdiqlanishi kerak."
        />
      </div>
    </>
  );
}

function Group({ title, items, kind, note }) {
  if (!items.length) return null;
  return (
    <div>
      <div className="section-tag">{title}</div>
      {note && <div className="small muted" style={{ margin: '0 4px 6px' }}>{note}</div>}
      {items.map((f, i) => <ActiveFinding key={`${f.check_id}:${i}`} f={f} kind={kind} />)}
    </div>
  );
}

function Verdict({ f, kind }) {
  if (kind !== 'a0' && f.status === 'misconfigured') {
    return <span className="chip chip-theater">{kind === 'a2' ? 'signal' : 'nuqson'}</span>;
  }
  if (kind !== 'a0' && f.status === 'ok') {
    return <span className="chip chip-ok">{kind === 'a2' ? 'signal yo‘q' : 'toza'}</span>;
  }
  return <StatusChip status={f.status} q={f.quality} />;
}

export function ActiveFinding({ f, kind, defaultOpen = false }) {
  const [open, setOpen] = useState(defaultOpen);
  const needsFix = !['ok', 'not_applicable', 'not_measured'].includes(f.status);
  const hits = f.hits || [];
  const hasDetail = f.observed.length || f.issues.length || f.recommendation || f.cwe || hits.length;

  return (
    <div className={`finding${needsFix ? ' needs-fix' : ''}`}>
      <button
        className="finding-main"
        type="button"
        onClick={() => hasDetail && setOpen((v) => !v)}
        aria-expanded={open}
        disabled={!hasDetail}
      >
        <Verdict f={f} kind={kind} />
        <span className="finding-name mono">{clip(f.name || f.check_id, 80).text}</span>
        <span className="finding-obs mono">{f.observed.length ? clip(f.observed[0]).text : '—'}</span>
        {kind === 'a2'
          ? (needsFix ? <ConfidenceChip value={f.confidence} /> : <span />)
          : kind === 'a0' ? <QualityPips q={f.quality} status={f.status} /> : <span />}
        {hasDetail ? <span className="caret" aria-hidden="true">{open ? '▾' : '▸'}</span> : <span />}
      </button>
      {hasDetail ? (
        <div className={`finding-detail${open ? '' : ' collapsed'}`}>
          {hits.map((h, k) => (
            <div key={k} className="hit">
              <ConfidenceChip value={h.confidence} />
              <span className="mono">parametr: <LongText value={h.parameter} /></span>
              <span className="mono muted"><LongText value={h.detail} /></span>
              <span className="mono hit-url"><LongText value={h.url} /></span>
            </div>
          ))}
          {f.observed.map((o, k) => <div key={`o${k}`} className="mono muted"><LongText value={o} /></div>)}
          {f.issues.map((i, k) => <div key={`i${k}`} className="issue"><LongText value={i} /></div>)}
          {f.recommendation && needsFix && (
            <div className="rec">
              <span className="muted">Tavsiya:</span>{' '}
              <code className="mono"><LongText value={f.recommendation} limit={400} /></code>
            </div>
          )}
          {(f.cwe || f.owasp) && (
            <div className="small muted mono">{[f.check_id, f.cwe, f.owasp].filter(Boolean).join(' · ')}</div>
          )}
        </div>
      ) : null}
    </div>
  );
}
