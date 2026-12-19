import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { openScan, runScan } from '../api/client';
import {
  PRINT_NOTE, copyText, downloadReport, printMeta, scanLink, scanPath,
} from '../report-export';
import {
  CONTROLS, HYGIENE, LAYERS, LAYER_ORDER, controlLabel, layersFromReport, fmtT,
  breakdownEmptyText, pageFlag, resultNotice, scanStart, fmtNum,
} from '../model';
import ProtectionStrip from '../components/ProtectionStrip';
import {
  TheaterGauge, StatusChip, QualityPips, TheaterPill, ThresholdNote, ErrorBox,
} from '../components/ui';
import { sanitize, visible } from '../visible';

const STATUS_TEXT = {
  queued: 'Navbatda… skan tez orada boshlanadi',
  running: 'Skan ketmoqda: HTTP, TLS va DNS dalillari yig‘ilmoqda…',
};

export default function Scan() {
  const { scanId } = useParams();
  const navigate = useNavigate();
  const shown = useRef(null);           // ko'rsatilayotgan skan id (qayta yuklamaslik uchun)
  const [url, setUrl] = useState('');
  const [phase, setPhase] = useState('idle'); // idle | running | done
  const [status, setStatus] = useState('');
  const [report, setReport] = useState(null);
  const [meta, setMeta] = useState(null);
  const [input, setInput] = useState('');
  const [error, setError] = useState('');

  // /skan/<scan_id>: natija havola orqali ochiladi; /skan — bo'sh forma.
  useEffect(() => {
    if (!scanId) {
      if (shown.current) {
        shown.current = null;
        setReport(null);
        setMeta(null);
        setError('');
        setPhase('idle');
      }
      return undefined;
    }
    if (shown.current === scanId) return undefined;
    shown.current = scanId;
    let alive = true;
    setError('');
    setReport(null);
    setMeta(null);
    setStatus('queued');
    setPhase('running');
    openScan(scanId, (st) => alive && setStatus(st), {
      onMeta: (m) => {
        if (!alive) return;
        setMeta(m);
        setInput(m.requested_url || m.url || '');
      },
    }).then((r) => {
      if (!alive) return;
      setReport(r);
      setPhase('done');
    }).catch((e) => {
      if (!alive) return;
      setError(e.message);
      setPhase('idle');
    });
    return () => {
      alive = false;
      if (shown.current === scanId) shown.current = null;
    };
  }, [scanId]);

  async function start() {
    // Kiritilgan manzil o'zgartirilmay yuboriladi: sxemasiz ham qabul qilinadi,
    // asosiy o'lchov https://<host>/, HTTP alohida tekshiriladi (backend, rules-v2.1).
    const target = url.trim();
    if (!/^(https?:\/\/)?[^\s/.]+\.[^\s]+$/i.test(target)) {
      setError('Sayt manzilini kiriting, masalan: example.uz');
      return;
    }
    setInput(target);
    setError('');
    setReport(null);
    setMeta(null);
    setStatus('queued');
    setPhase('running');
    try {
      let id = null;
      const r = await runScan(target, setStatus, {
        onMeta: (m) => { id = m.scan_id; setMeta(m); },
      });
      setReport(r);
      setPhase('done');
      if (id) {                           // manzil satri ulashiladigan havolaga
        shown.current = id;
        navigate(scanPath(id));
      }
    } catch (e) {
      setError(e.status === 429
        ? 'So‘rovlar limiti tugadi. Birozdan keyin qayta urinib ko‘ring.'
        : e.message);
      setPhase('idle');
    }
  }

  return (
    <>
      <div className="page-head">
        <div className="eyebrow">PASSIV AUDIT</div>
        <h1 className="page-title">Yangi skan</h1>
        <p className="page-desc">
          Saytga hech qanday hujum yuborilmaydi: oddiy HTTP so‘rovlari, TLS ulanishi va
          ochiq DNS yozuvlari tahlil qilinadi. Yaqinda skan qilingan sayt uchun mavjud
          natija qaytariladi.
        </p>
      </div>

      <div className="card no-print" style={{ marginBottom: 16 }}>
        <form
          className="scan-form"
          onSubmit={(e) => { e.preventDefault(); if (phase !== 'running') start(); }}
        >
          <input
            className="input"
            inputMode="url"
            placeholder="example.uz"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            aria-label="Skan qilinadigan sayt manzili"
            disabled={phase === 'running'}
          />
          <button className="btn btn-primary" type="submit" disabled={phase === 'running'}>
            {phase === 'running' ? 'Skan ketmoqda…' : 'Skanni boshlash'}
          </button>
        </form>
        {error && <div style={{ marginTop: 10 }}><ErrorBox>{error}</ErrorBox></div>}
        {phase === 'running' && (
          <div className="progress-line" style={{ marginTop: 12 }}>
            <span className="spinner" /> {STATUS_TEXT[status] || 'Kutilmoqda…'}
          </div>
        )}
      </div>

      {report && <Report report={report} input={input} meta={meta} />}
    </>
  );
}

// report — asl obyekt (o'zgartirilmagan); source — asl fayl baytlari (/hisobot).
export function ReportActions({ report, meta, source }) {
  const [copied, setCopied] = useState(null);   // null | 'ok' | havola matni (nusxalanmadi)
  const link = meta?.scan_id ? scanLink(meta.scan_id) : null;
  return (
    <div className="report-actions no-print" role="group" aria-label="Natijani saqlash">
      <button className="btn btn-ghost" type="button" onClick={() => downloadReport(report, { body: source })}>
        JSON yuklab olish
      </button>
      <button className="btn btn-ghost" type="button" onClick={() => window.print()}>
        PDF sifatida saqlash
      </button>
      {link && (
        <button
          className="btn btn-ghost"
          type="button"
          onClick={async () => setCopied((await copyText(link)) ? 'ok' : link)}
        >
          Havolani nusxalash
        </button>
      )}
      {copied === 'ok' && <span className="small muted" role="status">Havola nusxalandi</span>}
      {copied && copied !== 'ok' && (
        <span className="small" role="status">
          Nusxalab bo‘lmadi — havola: <span className="mono">{copied}</span>
        </span>
      )}
    </div>
  );
}

export function PrintHeader({ report, meta, input }) {
  return (
    <div className="print-only print-head">
      <div className="print-brand">
        <img className="brand-mark" src="/favicon.svg" alt="" width="22" height="22" />
        <span>Sergak · passiv xavfsizlik auditi hisoboti</span>
      </div>
      <dl className="print-meta">
        {printMeta(report, meta, input).map(([k, v, mono]) => (
          <div key={k}><dt>{k}</dt><dd className={mono ? 'mono' : undefined}>{v}</dd></div>
        ))}
      </dl>
    </div>
  );
}

// Ko'rsatish uchun nusxa `sanitize()` dan o'tadi (boshqaruv/bidi belgilari -> \uXXXX);
// yuklab olishga asl obyekt (yoki source — asl fayl baytlari) boradi.
export function Report({ report: original, input: rawInput, meta: rawMeta, source }) {
  const report = useMemo(() => sanitize(original), [original]);
  const meta = useMemo(() => sanitize(rawMeta), [rawMeta]);
  const input = visible(rawInput ?? '');
  const v2 = report.scores['sergak-v2'];
  const v1 = report.scores['sergak-v1'];
  const layers = layersFromReport(report);
  const findings = report.findings || [];
  const byLayer = LAYER_ORDER.map((l) => ({
    layer: l,
    items: findings.filter((f) => CONTROLS[f.check_id]?.layer === l),
  })).filter((g) => g.items.length);
  const hygiene = findings.filter((f) => HYGIENE[f.check_id]);
  const gap = Math.max(0, v2.P - v2.E);
  const start = scanStart(report);
  const notice = resultNotice(input, report, meta);

  return (
    <>
      <ReportActions report={original} meta={rawMeta} source={source} />
      <PrintHeader report={report} meta={meta} input={input} />
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="report-head">
          <div style={{ minWidth: 0 }}>
            <div className="mono report-url">{report.evidence?.final_url || report.evidence?.url}</div>
            <div className="small muted report-start">
              <div>
                asosiy o‘lchov: <span className="mono">{start.main}</span>
                {start.collectedAt && <> · {start.collectedAt}</>}
                {start.requested && <> · kiritilgan manzil: <span className="mono">{start.requested}</span></>}
              </div>
              {start.httpsError && <div>{start.httpsError}</div>}
              {start.probe && <div className="mono">{start.probe}</div>}
            </div>
            <div className="flags">
              <Flag ok={report.valid} label="valid" />
              <Flag ok={report.complete} label="complete" />
              <Flag {...pageFlag(report)} />
              <span className="pill">{report.rules_version || 'qoidalar: noma’lum'} · engine {report.engine_version}</span>
            </div>
          </div>
          <div className="t-big">
            <div className="t-num mono" style={{ color: v2.is_theater ? 'var(--nominal-asosiy)' : 'var(--matn-asosiy)' }}>
              {fmtT(v2.T)}
            </div>
            <div className="t-cap">soxta xavfsizlik indeksi T</div>
            {v2.is_theater && <TheaterPill />}
          </div>
        </div>

        {notice && <div className="warn-box" role="status">{notice}</div>}
        {!report.valid && (
          <div className="warn-box">Hisobot yaroqsiz: natijalar statistikaga kiritilmaydi.</div>
        )}
        {report.valid && !report.complete && (
          <div className="warn-box">
            Ba’zi nazoratlar o‘lchanmadi ({(v2.not_measured || []).map((id) => controlLabel(id)).join(', ')}).
            Ular xavfsizlik nuqsoni sifatida baholanmaydi va maxrajga kirmaydi — P, E va T
            to‘liq o‘lchovda o‘zgarishi mumkin.
          </div>
        )}

        <ProtectionStrip findings={findings} layerScores={layers}
          caption={`Himoya tasmasi: P ${fmtNum(v2.P)}, E ${fmtNum(v2.E)}, T ${fmtNum(v2.T, 2)}`} />
        <div style={{ marginTop: 6 }}><ThresholdNote /></div>
      </div>

      <div className="grid grid-2" style={{ marginBottom: 16 }}>
        <div className="card">
          <h2 className="card-title">Qatlamlar</h2>
          <div className="layer-stack">
            {LAYER_ORDER.map((l) => (
              <div key={l} className="layer-block">
                <div className="layer-head">
                  <span className="layer-tag">{LAYERS[l].short}</span>
                  <span>{LAYERS[l].label}</span>
                  <span className="mono muted small" style={{ marginLeft: 'auto' }}>
                    T = {fmtT(layers[l]?.T)}
                  </span>
                </div>
                {layers[l]
                  ? <TheaterGauge P={layers[l].P} E={layers[l].E} T={layers[l].T} compact />
                  : <div className="small muted">taalluqli yoki o‘lchangan nazorat yo‘q</div>}
              </div>
            ))}
          </div>
        </div>

        <div className="card">
          <h2 className="card-title">P − E qayerdan kelyapti</h2>
          {Object.keys(v2.breakdown || {}).length === 0 ? (
            <div className="small muted">{breakdownEmptyText(v2)}</div>
          ) : (
            <>
              {Object.entries(v2.breakdown).map(([id, v]) => (
                <div key={id} className="contrib-row">
                  <span className="mono small">{controlLabel(id)}</span>
                  <div className="contrib-track">
                    <div className="contrib-fill" style={{ width: `${gap ? (v / gap) * 100 : 0}%` }} />
                  </div>
                  <span className="mono small">{v.toFixed(1)}</span>
                </div>
              ))}
              <div className="stat-note">
                Hissalar yig‘indisi P − E = {gap.toFixed(1)} ga teng. Eng katta hissa — birinchi tuzatiladigan joy.
              </div>
            </>
          )}

          {v1 && (
            <div className="v1-box">
              <div className="small" style={{ fontWeight: 600 }}>sergak-v1 · taqqoslash uchun</div>
              <div className="mono small muted">
                Sₙ = {v1.sn} / 100 · n = {v1.n}
                {v1.misconfigured?.length ? ` (${v1.misconfigured.join(', ')})` : ''}
              </div>
              <div className="stat-note">
                Chop etilgan formula mavjudlikni o‘lchaydi: noto‘g‘ri sozlangan header ham ball oladi.
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        {byLayer.map((g) => (
          <div key={g.layer}>
            <div className="section-tag">{LAYERS[g.layer].label} qatlami</div>
            {g.items.map((f) => <FindingRow key={f.check_id} f={f} />)}
          </div>
        ))}
        {hygiene.length > 0 && (
          <div>
            <div className="section-tag">Gigiyena · og‘irliksiz</div>
            {hygiene.map((f) => <FindingRow key={f.check_id} f={f} hygiene />)}
          </div>
        )}
      </div>
      <p className="print-only print-note">{PRINT_NOTE}</p>
    </>
  );
}

function Flag({ ok, label }) {
  return (
    <span className={`flag ${ok ? 'flag-ok' : 'flag-no'}`}>
      <span aria-hidden="true">{ok ? '✓' : '✕'}</span> {label}
    </span>
  );
}

function FindingRow({ f, hygiene }) {
  const [open, setOpen] = useState(false);
  const needsFix = hygiene ? f.status === 'misconfigured' : !['ok', 'not_applicable', 'not_measured'].includes(f.status);
  const hasDetail = f.issues?.length || f.recommendation || f.cwe;

  return (
    <div className={`finding${needsFix ? ' needs-fix' : ''}`}>
      <button
        className="finding-main"
        onClick={() => hasDetail && setOpen((v) => !v)}
        aria-expanded={open}
        disabled={!hasDetail}
      >
        {hygiene
          ? <span className={`chip chip-${f.status === 'misconfigured' ? 'theater' : 'ok'}`}>
              {f.status === 'misconfigured' ? 'muammo' : 'toza'}
            </span>
          : <StatusChip status={f.status} q={f.quality} />}
        <span className="finding-name mono">{controlLabel(f.check_id, f.name)}</span>
        <span className="finding-obs mono">{f.observed?.join(' · ') || '—'}</span>
        {hygiene ? <span /> : <QualityPips q={f.quality} status={f.status} />}
        {hasDetail ? <span className="caret" aria-hidden="true">{open ? '▾' : '▸'}</span> : <span />}
      </button>
      {hasDetail && (
        // Yopiq bo'lsa ham DOM'da: ekranda yashirin, chop etishda hammasi ochiq.
        <div className={`finding-detail${open ? '' : ' collapsed'}`}>
          {f.issues?.map((i, k) => <div key={k} className="issue">{i}</div>)}
          {f.recommendation && needsFix && (
            <div className="rec"><span className="muted">Tavsiya:</span> <code className="mono">{f.recommendation}</code></div>
          )}
          {(f.cwe || f.owasp) && (
            <div className="small muted mono">{[f.cwe, f.owasp].filter(Boolean).join(' · ')}</div>
          )}
        </div>
      )}
    </div>
  );
}
