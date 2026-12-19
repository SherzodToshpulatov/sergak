import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { openScan, runScan } from '../api/client';
import { copyText, scanLink, scanPath } from '../report-export';
import { CONTROLS, LAYERS } from '../model';
import ProtectionStrip, { Swatch, HatchDefs } from '../components/ProtectionStrip';
import { Report } from '../components/Report';
import { StateNotice } from '../components/ui';
import { STATE, scanErrorState } from '../messages';

export { PrintHeader, Report, ReportActions } from '../components/Report';

// Bosh sahifadagi sxematik namuna: holatlar tasmani tushuntirish uchun tanlangan,
// hech qaysi saytning natijasi emas — shuning uchun qatlam sonlari ko'rsatilmaydi.
const EXAMPLE = {
  csp: ['misconfigured', 0], clickjacking: ['ok', 1], cookies: ['misconfigured', 0.5], xcto: ['ok', 1],
  referrer: ['ok', 1], permissions: ['missing', 0], coop: ['missing', 0],
  tls_cert: ['ok', 1], tls_protocol: ['ok', 1], hsts: ['misconfigured', 0.5], https_redirect: ['ok', 1], caa: ['missing', 0],
  dmarc: ['misconfigured', 0], spf: ['ok', 1],
};
const EXAMPLE_FINDINGS = Object.keys(CONTROLS).map((id) => ({
  check_id: id, status: EXAMPLE[id]?.[0] || 'ok', quality: EXAMPLE[id]?.[1] ?? 1,
}));

const STEPS = [
  { key: 'queued', label: 'Navbatda' },
  { key: 'running', label: 'Bajarilmoqda' },
  { key: 'done', label: 'Tayyor' },
];

const clock = (d) => d.toTimeString().slice(0, 8);

function hostOf(input) {
  const t = String(input || '').trim();
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? t : `http://${t}`).host || t;
  } catch {
    return t;
  }
}

// Skan jarayoni (Figma "2. Skan jarayoni")
function Progress({ input, status, startedAt, runningSince, scanId, onCancel }) {
  const [now, setNow] = useState(() => Date.now());
  const [copied, setCopied] = useState(null);
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  const step = status === 'running' ? 1 : 0;
  const secs = runningSince ? Math.max(0, Math.round((now - runningSince) / 1000)) : 0;
  const notes = [
    startedAt ? `Boshlandi: ${clock(startedAt)}` : '',
    step === 1 ? `${secs} soniyadan beri` : 'Ishchi bo‘shashini kutmoqda',
    'Hisobot shu sahifada ochiladi',
  ];
  const link = scanId ? scanLink(scanId) : null;
  return (
    <section className="progress band band-page" aria-labelledby="jarayon">
      <h1 id="jarayon" className="t-sarlavha-sahifa break">{input ? `${hostOf(input)} tekshirilmoqda` : 'Skan natijasi kutilmoqda'}</h1>
      <p className="sec-desc">
        Odatda bir daqiqagacha davom etadi.
        {link && ' Sahifani yopsangiz ham natija shu havolada qoladi.'}
      </p>
      <ol className="steps" aria-label="Skan bosqichlari">
        {STEPS.map((s, i) => (
          <li key={s.key} className={`step${i < step ? ' done' : ''}${i === step ? ' current' : ''}`}
              aria-current={i === step ? 'step' : undefined}>
            <span className="step-label">{s.label}</span>
            <span className="step-note">{notes[i]}</span>
          </li>
        ))}
      </ol>
      <div className="progress-strip">
        <ProtectionStrip findings={EXAMPLE_FINDINGS} pending legend={false} />
        <p className="small muted">Bo‘laklar o‘lchov tugagach to‘ladi.</p>
      </div>
      <div className="progress-actions">
        {link && (
          <button type="button" className="btn btn-ghost"
                  onClick={async () => setCopied((await copyText(link)) ? 'ok' : link)}>
            Havolani nusxalash
          </button>
        )}
        <button type="button" className="btn btn-text" onClick={onCancel}>Boshqa saytni skan qilish</button>
        {copied === 'ok' && <span className="small muted" role="status">Havola nusxalandi</span>}
        {copied && copied !== 'ok' && (
          <span className="small" role="status">Nusxalab bo‘lmadi — havola: <span className="mono break">{copied}</span></span>
        )}
      </div>
    </section>
  );
}

const STATE_CARDS = [
  { kind: 'ok', q: 1, title: 'Ishlaydi', code: 'X-Content-Type-Options: nosniff', text: 'Sozlama bor va brauzer uni bajaradi.' },
  { kind: 'broken', q: 0, title: 'Ishlamaydi', code: "Content-Security-Policy:\nscript-src * 'unsafe-inline'", text: 'Sarlavha yuborilgan, lekin begona skriptni to‘xtatmaydi.' },
  { kind: 'missing', title: 'Yo‘q', code: 'Permissions-Policy', text: 'Sayt bu sozlamani umuman yubormaydi.' },
];

function Home({ url, setUrl, error, onSubmit, onRetry, onNew }) {
  const hatchId = 'hatchHome';
  return (
    <>
      <section className="hero band band-surface">
        <h1 className="t-sarlavha-katta hero-title">Saytingizning himoyasi ishlaydimi yoki faqat ko‘rinadimi?</h1>
        <p className="hero-desc">
          Sergak har bir xavfsizlik sozlamasiga ikki savol beradi: u bormi va amalda ishlaydimi.
          Ikkalasi orasidagi farq soxta xavfsizlikdir.
        </p>
        <form className="scan-form" noValidate onSubmit={(e) => { e.preventDefault(); onSubmit(); }}>
          <div className={`field${error?.field ? ' field-error' : ''}`}>
            <input
              className="input"
              inputMode="url"
              autoComplete="url"
              spellCheck="false"
              placeholder="example.uz"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              aria-label="Skan qilinadigan sayt manzili"
              aria-invalid={error?.field ? true : undefined}
              aria-describedby={error?.field ? 'manzil-xato' : 'manzil-izoh'}
            />
            {error?.field && <div id="manzil-xato" className="field-msg" role="alert">{error.text}</div>}
          </div>
          <button className="btn btn-primary btn-lg" type="submit">Skanni boshlash</button>
        </form>
        <p id="manzil-izoh" className="hero-note">
          Oddiy HTTP so‘rovlari, TLS ulanishi va ochiq DNS yozuvlari tekshiriladi. Saytga hujum yuborilmaydi.
        </p>
        {error?.state && (
          <div className="hero-error">
            <StateNotice state={error.state} onAction={error.state.key === 'notFound' ? onNew : error.state.action ? onRetry : undefined}>
              {error.state.text}
              {error.state.detail && <> <span className="notice-detail">Sabab: <span className="break">{error.state.detail}</span></span></>}
            </StateNotice>
          </div>
        )}
      </section>

      <section className="band band-page example" aria-labelledby="namuna">
        <div className="example-head">
          <div>
            <h2 id="namuna" className="t-sarlavha-bolim">Natija shunday ko‘rinadi</h2>
            <p className="sec-desc">
              Sxematik namuna: har bir bo‘lak bitta nazorat, kengligi uning og‘irligi. Holatlar
              tushuntirish uchun tanlangan — bu biror saytning natijasi emas.
            </p>
          </div>
          <Link className="btn btn-ghost" to="/metodika">Metodikani o‘qish</Link>
        </div>
        <ProtectionStrip findings={EXAMPLE_FINDINGS} caption="Sxematik himoya tasmasi" />
        <HatchDefs id={hatchId} />
        <ul className="state-cards">
          {STATE_CARDS.map((c) => (
            <li key={c.kind} className="state-card">
              <span className={`st st-${c.kind}`}>
                <Swatch kind={c.kind === 'missing' ? 'missing' : 'present'} q={c.q} hatchId={hatchId} />
                {c.title}
              </span>
              <pre className="mono state-code">{c.code}</pre>
              <p>{c.text}</p>
            </li>
          ))}
        </ul>
      </section>
    </>
  );
}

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
  const [error, setError] = useState(null);   // { field: true, text } | { state } (src/messages.js)
  const [attempt, setAttempt] = useState(0);  // /skan/<id> ni qayta ochish
  const [startedAt, setStartedAt] = useState(null);
  const [runningSince, setRunningSince] = useState(null);
  const run = useRef(0);                        // eskirgan skan natijasi e'tiborsiz qoldiriladi

  // /skan/<scan_id>: natija havola orqali ochiladi; /skan — bo'sh forma.
  useEffect(() => {
    if (!scanId) {
      if (shown.current) {
        shown.current = null;
        setReport(null);
        setMeta(null);
        setError(null);
        setPhase('idle');
      }
      return undefined;
    }
    if (shown.current === scanId) return undefined;
    shown.current = scanId;
    let alive = true;
    setError(null);
    setReport(null);
    setMeta(null);
    setStatus('queued');
    setPhase('running');
    setStartedAt(new Date());
    setRunningSince(null);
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
      setError({ state: scanErrorState(e), source: 'open' });
      setPhase('idle');
    });
    return () => {
      alive = false;
      if (shown.current === scanId) shown.current = null;
    };
  }, [scanId, attempt]);

  async function start(override) {
    // Kiritilgan manzil o'zgartirilmay yuboriladi: sxemasiz ham qabul qilinadi,
    // asosiy o'lchov https://<host>/, HTTP alohida tekshiriladi (backend, rules-v2.1).
    const target = (typeof override === 'string' ? override : url).trim();
    if (!/^(https?:\/\/)?[^\s/.]+\.[^\s]+$/i.test(target)) {
      setError({ field: true, text: target ? STATE.badAddress : STATE.noAddress });
      return;
    }
    setInput(target);
    setError(null);
    setReport(null);
    setMeta(null);
    setStatus('queued');
    setPhase('running');
    setStartedAt(new Date());
    setRunningSince(null);
    const me = ++run.current;
    try {
      let id = null;
      const r = await runScan(target, (st) => me === run.current && setStatus(st), {
        onMeta: (m) => { if (me !== run.current) return; id = m.scan_id; setMeta(m); },
      });
      if (me !== run.current) return;
      setReport(r);
      setPhase('done');
      if (id) {                           // manzil satri ulashiladigan havolaga
        shown.current = id;
        navigate(scanPath(id));
      }
    } catch (e) {
      if (me !== run.current) return;
      setError({ state: scanErrorState(e), source: 'start' });
      setPhase('idle');
    }
  }

  useEffect(() => {
    if (status === 'running' && !runningSince) setRunningSince(Date.now());
  }, [status, runningSince]);

  function retry() {
    if (error?.source === 'open' && scanId) {
      shown.current = null;
      setAttempt((a) => a + 1);
    } else {
      start();
    }
  }

  function startNew() {
    setError(null);
    shown.current = null;
    if (scanId) navigate('/');
  }

  function cancel() {
    run.current += 1;
    shown.current = null;
    setPhase('idle');
    setReport(null);
    setMeta(null);
    setError(null);
    if (scanId) navigate('/');
  }

  if (phase === 'running') {
    return (
      <Progress input={input} status={status} startedAt={startedAt} runningSince={runningSince}
                scanId={meta?.scan_id || scanId} onCancel={cancel} />
    );
  }
  if (report) {
    const again = meta?.scan_id ? () => { setUrl(input); start(input); } : undefined;
    return <Report report={report} input={input} meta={meta} onRescan={again} />;
  }
  return <Home url={url} setUrl={setUrl} error={error} onSubmit={start} onRetry={retry} onNew={startNew} />;
}
