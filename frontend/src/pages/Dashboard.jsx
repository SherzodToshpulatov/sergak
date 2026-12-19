import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ScatterChart, Scatter, XAxis, YAxis, CartesianGrid, Tooltip,
  ResponsiveContainer, ReferenceLine, Cell, Customized,
} from 'recharts';
import { getStats } from '../api/client';
import {
  ANON_NOTE, CONTROLS, LAYERS, LAYER_ORDER, OTHER_RULES_NOTE, THEATER_MIN_P,
  THEATER_MIN_T, fmtNum, fmtT, groupPoints, openSites,
} from '../model';
import { Loading, ErrorBox } from '../components/ui';
import { STATE } from '../messages';
import { HatchDefs } from '../components/ProtectionStrip';

const chartFont = { fontFamily: 'IBM Plex Sans', fontSize: 12, fill: 'var(--matn-ikkinchi)' };
const pct = (x) => (x === null || x === undefined ? '—' : `${Math.round(x * 100)}%`);
const int = (x) => (x === null || x === undefined ? '—' : String(Math.round(x)));
const hotT = (t) => t !== null && t !== undefined && t >= THEATER_MIN_T;

export default function Dashboard() {
  const [pool, setPool] = useState('research');
  const [data, setData] = useState(null);
  const [error, setError] = useState('');

  const empty = isEmptyStats(data);

  useEffect(() => {
    setData(null);
    setError('');
    getStats(pool).then(setData).catch((e) => setError(e.message));
  }, [pool]);

  return (
    <div className="stats">
      <section className="band band-surface">
        <div className="stats-head">
          <div>
            <h1 className="t-sarlavha-sahifa">Qaysi himoya faqat nomida bor</h1>
            {data && !empty && <p className="sec-desc">{summaryLine(data)}</p>}
          </div>
          <div className="segmented" role="tablist" aria-label="Ma’lumotlar hovuzi">
            {[['research', 'Tadqiqot'], ['public', 'Ochiq skanlar']].map(([k, l]) => (
              <button key={k} type="button" role="tab" aria-selected={pool === k}
                      className={pool === k ? 'active' : ''} onClick={() => setPool(k)}>{l}</button>
            ))}
          </div>
        </div>
        {error && <ErrorBox>{error}</ErrorBox>}
        {!data && !error && <Loading>Statistika yuklanmoqda…</Loading>}
        {empty && <EmptyStats pool={pool} onPublic={() => setPool('public')} />}
        {data && !empty && (
          <>
            {data.summary?.suppressed && <ErrorBox>{data.summary.reason}</ErrorBox>}
            <OtherRulesNote n={data.n_other_rules} version={data.rules_version} />
            <PerControl rows={data.per_control || []} />
          </>
        )}
      </section>
      {data && !empty && (
        <section className="band band-page stats-grid">
          <PEScatter sites={data.sites} pool={pool} nAnonymized={data.n_anonymized} />
          <div>
            <LayerTable rows={data.layers || []} />
            <SectorTable rows={data.by_sector || []} />
          </div>
        </section>
      )}
    </div>
  );
}

// To'plamda hali sayt yo'q (masalan, tadqiqot skanlari yuklanmagan).
export function isEmptyStats(d) {
  return Boolean(d) && !d.summary?.suppressed && !(d.n_sites > 0);
}

// Figma "Bo'sh statistika": tadqiqot bo'sh bo'lsa — ochiq skanlarga o'tish; ochiq skanlar
// bo'sh bo'lsa — skan sahifasiga havola.
export function EmptyStats({ pool, onPublic }) {
  const st = pool === 'research' ? STATE.emptyStats : STATE.emptyPublic;
  return (
    <div className="empty empty-stats" role="status">
      <h2 className="empty-title">{st.title}</h2>
      <p className="empty-text">{st.text}</p>
      {pool === 'research'
        ? <button type="button" className="btn btn-ghost" onClick={onPublic}>{st.action}</button>
        : <Link className="btn btn-ghost" to="/">{st.action}</Link>}
    </div>
  );
}

function summaryLine(d) {
  const parts = [`To‘plamda ${d.n_sites} sayt, ${d.n_complete} tasi to‘liq o‘lchangan.`];
  const share = d.summary?.theater_share;
  if (share !== null && share !== undefined) parts.push(`Saytlarning ${pct(share)} qismi soxta xavfsizlik zonasida.`);
  return parts.join(' ');
}

export function OtherRulesNote({ n, version }) {
  if (!(n > 0)) return null;
  return <p className="sec-desc">{OTHER_RULES_NOTE(n, version)}</p>;
}

// ------------------------------------------------------------
// Nazoratlar bo'yicha natijalar — og'irliksiz, asosiy topilma.
// "Faqat nomida" = mavjud nazoratlarning qancha qismi to'liq ishlamaydi (q < 1).
// ------------------------------------------------------------

function PerControl({ rows }) {
  return (
    <div className="pc">
      <HatchDefs id="hatchStats" />
      <div className="pc-row pc-header" aria-hidden="true">
        <span>Nazorat</span>
        <span className="pc-legend">
          <span className="st st-ok"><span className="mark mark-ok" />Ishlaydi</span>
          <span className="st st-broken"><span className="mark mark-broken" />Ishlamaydi</span>
          <span className="st st-missing"><span className="mark mark-missing" />Yo‘q</span>
          <span className="st st-not_applicable"><span className="mark mark-not_applicable" />Taalluqli emas</span>
        </span>
        <span className="pc-n">Saytlar soni</span>
        <span className="pc-share">Faqat nomida</span>
      </div>
      <table className="visually-hidden">
        <caption>Nazoratlar bo‘yicha saytlar soni</caption>
        <thead><tr><th>Nazorat</th><th>Ishlaydi</th><th>Qisman yoki ishlamaydi</th><th>Yo‘q</th><th>Taalluqli emas</th><th>O‘lchanmadi</th><th>Faqat nomida</th></tr></thead>
        <tbody>
          {rows.map((r) => {
            const present = r.ok + r.misconfigured;
            return (
              <tr key={r.check_id}>
                <td>{CONTROLS[r.check_id]?.label || r.check_id}</td><td>{r.ok}</td><td>{r.misconfigured}</td>
                <td>{r.missing}</td><td>{r.not_applicable}</td><td>{r.not_measured}</td>
                <td>{present ? pct(r.misconfigured / present) : '—'}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <div aria-hidden="true">
        {LAYER_ORDER.map((layer) => {
          const list = rows.filter((r) => r.layer === layer);
          if (!list.length) return null;
          return (
            <div key={layer} className="pc-layer">
              <div className="pc-layer-name">{LAYERS[layer].label}</div>
              {list.map((r) => <PerControlRow key={r.check_id} r={r} />)}
            </div>
          );
        })}
      </div>
      <p className="pc-foot">
        “Faqat nomida” ustuni: mavjud nazoratlarning qancha qismi to‘liq ishlamaydi. Shtrixga qisman ishlaydiganlar ham kiradi. Og‘irliklarga bog‘liq emas.
      </p>
    </div>
  );
}

function PerControlRow({ r }) {
  const present = r.ok + r.misconfigured;
  const share = present ? r.misconfigured / present : null;
  const seg = [['ok', r.ok], ['nominal', r.misconfigured], ['missing', r.missing], ['na', r.not_applicable + r.not_measured]];
  return (
    <div className="pc-row">
      <span className="pc-name">{CONTROLS[r.check_id]?.label || r.check_id}</span>
      <span className="pc-bar">
        {seg.map(([k, v]) => v > 0 && (
          <span key={k} className={`pc-seg pc-${k}`} style={{ flexGrow: v }}>
            {k === 'nominal' && (
              <svg width="100%" height="100%" preserveAspectRatio="none" focusable="false">
                <rect width="100%" height="100%" fill="url(#hatchStats)" />
              </svg>
            )}
          </span>
        ))}
      </span>
      <span className="pc-n">{r.ok} / {r.misconfigured} / {r.missing}</span>
      <span className={`pc-share${share >= 0.5 ? ' hot' : ''}`}>{share === null ? '—' : pct(share)}</span>
    </div>
  );
}

function LayerTable({ rows }) {
  return (
    <div className="mini-table">
      <h2 className="t-sarlavha-bolim">Qatlamlar</h2>
      <table className="table">
        <thead><tr><th>Median</th><th className="num">P</th><th className="num">E</th><th className="num">T</th></tr></thead>
        <tbody>
          {rows.map((l) => (
            <tr key={l.layer}>
              <td>{LAYERS[l.layer]?.label || l.layer}</td>
              <td className="num">{int(l.median_P)}</td>
              <td className="num">{int(l.median_E)}</td>
              <td className={`num${hotT(l.median_T) ? ' hot' : ''}`}>{fmtNum(l.median_T, 2)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ------------------------------------------------------------
// P va E: har bir nuqta — sayt. Diagonal E = P — to'liq samarali
// himoya; diagonaldan pastga masofa — soxta xavfsizlik.
// ------------------------------------------------------------

// Soxta xavfsizlik zonasi: P ≥ THEATER_MIN_P va E ≤ (1 − THEATER_MIN_T)·P
function Zone({ xAxisMap, yAxisMap }) {
  const x = Object.values(xAxisMap || {})[0]?.scale;
  const y = Object.values(yAxisMap || {})[0]?.scale;
  if (!x || !y) return null;
  const k = 1 - THEATER_MIN_T;
  const pts = [[THEATER_MIN_P, 0], [THEATER_MIN_P, THEATER_MIN_P * k], [100, 100 * k], [100, 0]]
    .map(([p, e]) => `${x(p)},${y(e)}`).join(' ');
  return (
    <g className="zone">
      <polygon points={pts} className="zone-fill" />
      <text x={x(97)} y={y(4)} textAnchor="end" className="zone-label">Soxta xavfsizlik zonasi</text>
    </g>
  );
}

function Dot({ cx, cy, payload }) {
  if (cx === undefined || cy === undefined) return null;
  return payload.is_theater
    ? <rect x={cx - 5} y={cy - 5} width={10} height={10} className="dot-hot" />
    : <circle cx={cx} cy={cy} r={5.5} className="dot-ok" />;
}

function PEScatter({ sites, pool, nAnonymized }) {
  // Faqat natijasi ochiq saytlar; anonimlashtirilganlar faqat jamlangan sonlarda.
  const pts = groupPoints(openSites(sites).filter((s) => s.complete !== false && s.P !== null));
  const stacked = pts.some((p) => p.n > 1);

  return (
    <div className="scatter">
      <h2 className="t-sarlavha-bolim">Saytlar bo‘yicha P va E</h2>
      {pool !== 'research' ? (
        <p className="sec-desc">Ochiq skanlar bo‘yicha alohida saytlar ko‘rsatilmaydi — faqat jamlangan sonlar.</p>
      ) : (
        <>
          <p className="sec-desc">Faqat natijasi ochiq saytlar. Qolganlari jamlangan sonlarga kiradi, alohida ko‘rsatilmaydi.</p>
          <div className="scatter-box" role="img"
               aria-label={`Sochilma diagramma: ${pts.reduce((a, p) => a + p.n, 0)} ta ochiq sayt, ulardan ${pts.filter((p) => p.is_theater).reduce((a, p) => a + p.n, 0)} tasi soxta xavfsizlik zonasida`}>
            <ResponsiveContainer width="100%" height={340}>
              <ScatterChart margin={{ top: 8, right: 12, bottom: 4, left: -6 }}>
                <CartesianGrid stroke="var(--chiziq-oddiy)" />
                <XAxis type="number" dataKey="P" domain={[0, 100]} ticks={[0, 25, 50, 75, 100]}
                  tick={chartFont} tickLine={false} axisLine={{ stroke: 'var(--chiziq-kuchli)' }} />
                <YAxis type="number" dataKey="E" domain={[0, 100]} ticks={[0, 25, 50, 75, 100]}
                  tick={chartFont} tickLine={false} axisLine={false}
                  label={{ value: 'Samarali himoya, E', position: 'insideTopLeft', offset: 14, dx: 40, style: chartFont }} />
                <Customized component={Zone} />
                <ReferenceLine segment={[{ x: 0, y: 0 }, { x: 100, y: 100 }]} stroke="var(--chiziq-kuchli)" strokeDasharray="4 4"
                  label={{ value: 'E = P', position: 'insideLeft', style: chartFont }} />
                <Tooltip cursor={false} content={<SiteTip />} />
                <Scatter data={pts} isAnimationActive={false} shape={<Dot />}>
                  {pts.map((p) => <Cell key={`${p.P}|${p.E}`} />)}
                </Scatter>
              </ScatterChart>
            </ResponsiveContainer>
            <div className="scatter-xlabel" aria-hidden="true">Nominal qamrov, P</div>
          </div>
          <div className="pc-legend scatter-legend">
            <span className="st"><svg width="10" height="10" aria-hidden="true"><circle cx="5" cy="5" r="5" className="dot-ok" /></svg>sayt</span>
            <span className="st st-broken"><svg width="10" height="10" aria-hidden="true"><rect width="10" height="10" className="dot-hot" /></svg>soxta xavfsizlik zonasida</span>
            {stacked && <span className="muted">bir nuqtada bir necha sayt bo‘lsa, soni maslahatda</span>}
          </div>
        </>
      )}
      {nAnonymized > 0 && <p className="pc-foot">{ANON_NOTE(nAnonymized)}</p>}
    </div>
  );
}

function SiteTip({ active, payload }) {
  if (!active || !payload?.length) return null;
  const g = payload[0].payload;
  return (
    <div className="tip">
      {g.n > 1 && <div className="muted">{g.n} ta sayt bir xil nuqtada</div>}
      {g.sites.map((s) => (
        <div key={s.site}>
          <span className="mono" style={{ fontWeight: 600 }}>{s.site}</span>
          {s.sector && <span className="muted"> · {s.sector}</span>}
        </div>
      ))}
      <div className="mono">P {g.P} · E {g.E} · T {fmtT(g.T)}</div>
      {g.is_theater && <div style={{ color: 'var(--nominal-asosiy)' }}>soxta xavfsizlik</div>}
    </div>
  );
}

function SectorTable({ rows }) {
  if (!rows.length) return null;
  return (
    <div className="mini-table">
      <h2 className="t-sarlavha-bolim">Sektorlar</h2>
      <table className="table">
        <thead><tr><th>Median</th><th className="num">P</th><th className="num">E</th><th className="num">T</th></tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.sector} title={r.suppressed ? r.reason : undefined}>
              <td>
                {r.sector}{r.n !== null && r.n !== undefined && `, ${r.n} sayt`}
                {r.suppressed && <span className="muted"> · yashirilgan</span>}
              </td>
              <td className="num">{int(r.median_P)}</td>
              <td className="num">{int(r.median_E)}</td>
              <td className={`num${hotT(r.median_T) ? ' hot' : ''}`}>{fmtNum(r.median_T, 2)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="pc-foot">
        Sektorlarda saytlar kam, shuning uchun bu sonlar faqat tavsif uchun.{' '}
        <Link to="/reyting">Saytlar reytingi</Link>
      </p>
    </div>
  );
}
