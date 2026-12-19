// /hisobot — lokal hisobot ko'ruvchi. CLI chiqargan JSON (passiv yoki aktiv) faqat
// brauzerda o'qiladi (src/local-report.js); bu sahifa tarmoqqa chiqmaydi va aktiv
// skanni ishga tushirmaydi — faqat tayyor faylni ko'rsatadi.
//
// Fayl ishonchsiz: har bir qiymat React matn tuguni sifatida chiqadi. Bu faylda
// dangerouslySetInnerHTML, <a>/href va boshqa "bosiladigan" URL yo'q (testda tekshiriladi).
import { Component, useRef, useState } from 'react';
import { ErrorBox, Notice, QualityPips, StateNotice, StatusChip } from '../components/ui';
import { STATE } from '../messages';
import { CONTROLS, fmtNum } from '../model';
import { HatchDefs } from '../components/ProtectionStrip';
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
  const [error, setError] = useState(null);       // { state, text }
  const [loaded, setLoaded] = useState(null);       // {name, kind, report, warnings}

  async function open(file) {
    if (!file) return;
    setBusy(true);
    setError(null);
    setLoaded(null);
    try {
      setLoaded({ name: file.name || 'hisobot.json', ...(await readReportFile(file)) });
    } catch (e) {
      setError(e instanceof ReportError
        ? { state: e.code === 'io' ? STATE.fileUnreadable : STATE.invalidFile, text: visible(e.message) }
        : { state: STATE.invalidFile, text: MSG_RENDER_FAILED });
    } finally {
      setBusy(false);
      if (picker.current) picker.current.value = '';     // shu faylni qayta tanlash mumkin
    }
  }

  const reset = () => { setLoaded(null); setError(null); };

  if (loaded) return <LocalReportView {...loaded} onReset={reset} />;

  return (
    <section className="band band-page local">
      <h1 className="t-sarlavha-sahifa">Hisobotni ochish</h1>
      <p className="sec-desc">Terminaldagi Sergak chiqargan JSON faylni shu yerda ko‘ring. {MSG_NOT_SENT}</p>

      <div
        className={`dropzone no-print${over ? ' over' : ''}`}
        onDragOver={(e) => { e.preventDefault(); setOver(true); }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => { e.preventDefault(); setOver(false); open(e.dataTransfer?.files?.[0]); }}
      >
        <svg className="icon drop-icon" width="28" height="28" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
          <path d="M12 15V4M7.5 8.5 12 4l4.5 4.5M4 14v5h16v-5" />
        </svg>
        <div className="drop-title">JSON faylni shu yerga tashlang</div>
        <input
          ref={picker}
          id="report-file"
          className="visually-hidden"
          type="file"
          accept=".json,application/json"
          onChange={(e) => open(e.target.files?.[0])}
        />
        <label className="btn btn-primary" htmlFor="report-file">JSON faylni tanlash</label>
        {busy && <span className="small muted" role="status">O‘qilmoqda…</span>}
      </div>
      {error && <StateNotice state={error.state} className="local-error">{error.text}</StateNotice>}

      <div className="howto">
        <div>
          <h2>Passiv hisobot</h2>
          <pre className="sent mono">sergak passive https://example.uz --json</pre>
          <p>sergak.dev dagi skan bilan bir xil tekshiruv.</p>
        </div>
        <div>
          <h2>Aktiv hisobot</h2>
          <pre className="sent mono">sergak active https://example.uz --json</pre>
          <p>Faqat tekshirishga ruxsatingiz bor saytda ishlating. Aktiv skan sergak.dev serverida ishlamaydi.</p>
        </div>
      </div>
    </section>
  );
}

// Boshqaruv/bidi belgilari shu yerda — render paytida — ko'rinadigan qilinadi; `report`
// va `bytes` (asl fayl) o'zgarmaydi: "JSON yuklab olish" faylni baytma-bayt qaytaradi.
export function LocalReportView({ name, kind, report, warnings, bytes, onReset }) {
  const ev = kind === 'active' ? null : report.evidence;
  const origin = (
    <div className="local-file">
      Lokal fayldan ochildi: <span className="mono break">{visible(name)}</span> ·{' '}
      {kind === 'active' ? 'aktiv skan hisoboti' : 'passiv skan hisoboti'} · serverga yuborilmagan
    </div>
  );
  const again = onReset && (
    <button type="button" className="btn btn-ghost no-print" onClick={onReset}>Boshqa faylni ochish</button>
  );
  // Tanilmagan sxema / qoidalar versiyasi: Figma "Notanish sxema" — sarlavha va aniq sabab
  const notes = warnings.map((w) => (
    <Notice key={w} tone="warn" role="status" title={STATE.newerSchema.title} className="warn-box">
      {STATE.newerSchema.text} {visible(w)}
    </Notice>
  ));
  return (
    <RenderGuard key={name}>
      {kind === 'active'
        ? <ActiveReport report={sanitize(report)} origin={origin} action={again} notices={notes} />
        : (
          <Report
            report={report}
            input={ev.requested_url || ev.final_url || ev.url || ''}
            meta={null}
            source={bytes}
            origin={origin}
            action={again}
            notices={notes}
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
    return this.state.failed
      ? <div className="page"><ErrorBox>{MSG_RENDER_FAILED}</ErrorBox></div>
      : this.props.children;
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

const g = (x) => (x == null ? '—' : String(x));

function activeSummary(cov) {
  if (!cov || cov.value == null) return 'Sayt bo‘ylab himoya qamrovini hisoblab bo‘lmadi';
  const pct = Math.round(cov.value * 100);
  if (pct <= 0) return 'Bosh sahifadagi himoya boshqa sahifalarda ham saqlanadi';
  return `Bosh sahifadagi himoyaning ${pct} foizi boshqa sahifalarda yo‘qoladi`;
}

export function ActiveReport({ report, origin, action, notices }) {
  const { target, scope, budget, coverage: cov } = report;
  const signals = report.a2.filter((f) => f.status === 'misconfigured').length;
  const origin2 = [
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
    <article className="report active-report">
      <HatchDefs id="hatchActive" />
      <section className="band band-surface">
        <div className="report-head">
          <div className="report-id">
            <div className="t-kod-katta report-host break">{target.host || target.requested || '—'}</div>
            <div className="report-meta">{origin}</div>
          </div>
          {action}
        </div>
        <div className="report-notices">
          {notices}
          {!report.complete && (
            <Notice tone="warn" title="To‘liq bo‘lmagan skan" className="warn-box">
              Ba’zi tekshiruvlar o‘lchanmagan bo‘lishi mumkin.
              {report.stop_reason && <> To‘xtash sababi: <LongText value={report.stop_reason} /></>}
            </Notice>
          )}
        </div>
        <h1 className="t-sarlavha-katta report-title">{activeSummary(cov)}</h1>
        <dl className="big-numbers">
          <div>
            <dd className="t-raqam-katta">{cov?.E == null ? '—' : fmtNum(cov.E)}</dd>
            <dt className="big-label">Bosh sahifada himoya, E</dt>
            <dd className="big-note">Faqat bosh sahifani ko‘radigan skaner shu sonni beradi.</dd>
          </div>
          <div>
            <dd className="t-raqam-katta num-e">{cov?.E_act == null ? '—' : fmtNum(cov.E_act)}</dd>
            <dt className="big-label">Sayt bo‘ylab himoya</dt>
            <dd className="big-note">Boshqa sahifalardagi izchillik hisobga olingan E.</dd>
          </div>
          <div>
            <dd className={`t-raqam-katta${cov?.value > 0 ? ' num-t-hot' : ''}`}>{cov?.value == null ? '—' : fmtNum(cov.value, 2)}</dd>
            <dt className="big-label">Qamrov indeksi, {cov?.label || 'T_cov(page)'}</dt>
            <dd className="big-note">
              Bosh sahifada ishlaydigan himoyaning sayt bo‘ylab saqlanmagan ulushi. P, E, T ga qo‘shilmaydi.
              {cov?.value == null && cov && <> Qiymat hisoblanmadi{cov.reason && <>: <LongText value={cov.reason} /></>}.</>}
            </dd>
          </div>
        </dl>
      </section>

      <section className="band band-page">
        <h2 className="t-sarlavha-bolim">Himoya qayerda yo‘qoladi</h2>
        <p className="sec-desc">
          Har bir nazorat {cov?.variants ? `${cov.variants} ta sahifa varianti` : 'sahifa variantlari'} bo‘yicha bosh
          sahifa bilan solishtiriladi. Shtrix: bosh sahifada ishlaydi, boshqa sahifada saqlanmagan.
          Ko‘lam: faqat sahifa nazoratlari (TLS/DNS kirmaydi).
        </p>
        {!cov ? <p className="muted">Hisobotda qamrov (coverage) ma’lumoti yo‘q.</p> : !cov.c.length ? <p className="muted">Qamrov jadvali bo‘sh.</p> : (
          <table className="table cov-table">
            <thead><tr><th>Nazorat</th><th>Sahifalar</th><th className="num">c_k</th><th className="num">Saqlangan</th></tr></thead>
            <tbody>
              {cov.c.map((r) => {
                const lost = Math.max(0, r.measured - r.consistent);
                return (
                  <tr key={r.id}>
                    <td>{CONTROLS[r.id]?.label || r.id}<span className="visually-hidden"> ({r.id})</span></td>
                    <td className="cov-td" aria-hidden="true"><div className="cov-cells">
                      {Array.from({ length: r.measured }, (_, i) => (
                        <span key={i} className={i < r.consistent ? 'cell-ok' : 'cell-lost'}>
                          {i >= r.consistent && (
                            <svg width="100%" height="100%" preserveAspectRatio="none" focusable="false">
                              <rect width="100%" height="100%" fill="url(#hatchActive)" />
                            </svg>
                          )}
                        </span>
                      ))}
                    </div></td>
                    <td className="num mono">{r.c}</td>
                    <td className={`num${lost ? ' hot' : ''}`}>{r.consistent} / {r.measured}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
        <p className="pc-foot">A1 va A2 topilmalari qamrov indeksiga ham, P/E/T ga ham kirmaydi.</p>

        <Group title="Izchillik tekshiruvlari (A0)" items={report.a0} kind="a0" />
        <Group title="Konfiguratsiya nuqsonlari (A1)" items={report.a1} kind="a1" />
        <Group
          title={`Zaiflik signallari (A2): ${signals} ta signal`}
          items={report.a2}
          kind="a2"
          note="Signal — isbot emas: har bir signal ishonch darajasi bilan beriladi va qo‘lda tasdiqlanishi kerak."
        />
      </section>

      <section className="band band-surface">
        <h2 className="t-sarlavha-bolim">Tekshiruv doirasi va versiyalar</h2>
        <dl className="kv facts-grid">
          {origin2.map(([k, v]) => (
            <div key={k}><dt className="mono">{k}</dt><dd className="mono"><LongText value={v} /></dd></div>
          ))}
        </dl>
      </section>
    </article>
  );
}

function Group({ title, items, kind, note }) {
  if (!items.length) return null;
  return (
    <div className="active-group">
      <h2 className="t-sarlavha-bolim">{title}</h2>
      {note && <p className="sec-desc">{note}</p>}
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
