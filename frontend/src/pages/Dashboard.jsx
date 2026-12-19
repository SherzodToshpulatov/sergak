import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ScatterChart, Scatter, XAxis, YAxis, CartesianGrid, Tooltip,
  ResponsiveContainer, ReferenceLine, Cell, LabelList,
} from 'recharts';
import { getStats } from '../api/client';
import {
  ANON_NOTE, CONTROLS, LAYERS, LAYER_ORDER, LAYER_WEIGHTS, OTHER_RULES_NOTE, THEATER_MIN_P,
  THEATER_MIN_T, THEATER_ZONE_LABEL, fmtT, groupPoints,
} from '../model';
import {
  StatCard, TheaterGauge, ThresholdNote, Loading, ErrorBox,
} from '../components/ui';

const chartFont = { fontFamily: 'IBM Plex Mono', fontSize: 11, fill: 'var(--matn-ikkinchi)' };
const pct = (x) => (x === null || x === undefined ? '—' : `${Math.round(x * 100)}%`);

const LAYER_WEIGHTS_TEXT = LAYER_ORDER
  .map((l) => `${LAYERS[l].label.toLowerCase()} ${LAYER_WEIGHTS[l]}`).join(', ');

export default function Dashboard() {
  const [pool, setPool] = useState('research');
  const [data, setData] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    setData(null);
    setError('');
    getStats(pool).then(setData).catch((e) => setError(e.message));
  }, [pool]);

  return (
    <>
      <div className="page-head with-actions">
        <div>
          <div className="eyebrow">UMUMIY KO‘RINISH · sergak-v2</div>
          <h1 className="page-title">Boshqaruv paneli</h1>
          <p className="page-desc">
            Asosiy natija — har bir nazorat bo‘yicha: mavjudmi va amalda ishlaydimi.
            Sayt darajasidagi P, E va T ikkinchi darajali, reyting uchun.
          </p>
        </div>
        <div className="segmented" role="tablist" aria-label="Ma’lumotlar hovuzi">
          {[['research', 'Research'], ['public', 'Ochiq skanlar']].map(([k, l]) => (
            <button
              key={k}
              role="tab"
              aria-selected={pool === k}
              className={pool === k ? 'active' : ''}
              onClick={() => setPool(k)}
            >{l}</button>
          ))}
        </div>
      </div>

      {error && <ErrorBox>{error}</ErrorBox>}
      {!data && !error && <Loading>Statistika yuklanmoqda…</Loading>}
      {data && <DashboardBody data={data} pool={pool} />}
    </>
  );
}

export function OtherRulesNote({ n, version }) {
  if (!(n > 0)) return null;
  return <div className="stat-note" style={{ marginBottom: 12 }}>{OTHER_RULES_NOTE(n, version)}</div>;
}

function DashboardBody({ data, pool }) {
  const s = data.summary;
  return (
    <>
      {s.suppressed && <ErrorBox>{s.reason}</ErrorBox>}
      <OtherRulesNote n={data.n_other_rules} version={data.rules_version} />
      <div className="grid grid-4" style={{ marginBottom: 16 }}>
        <StatCard
          value={data.n_complete}
          label="To‘liq o‘lchangan saytlar"
          note={`jami ${data.n_sites}; ${data.n_valid - data.n_complete} tasi to‘liq emas`}
        />
        <StatCard value={s.median_P?.toFixed(0) ?? '—'} label="Median P · nominal qamrov" note="nazoratlarning “mavjud” ulushi" />
        <StatCard value={s.median_E?.toFixed(0) ?? '—'} label="Median E · samarali himoya" note="amalda ishlaydigan qismi" />
        <StatCard
          value={pct(s.theater_share)}
          label={THEATER_ZONE_LABEL}
          note={`median T = ${fmtT(s.median_T)}`}
          accent={s.theater_share > 0 ? 'var(--nominal-asosiy)' : undefined}
        />
      </div>

      <PerControl rows={data.per_control} />

      <div className="grid grid-3-2" style={{ marginTop: 16, marginBottom: 16 }}>
        <PEScatter sites={data.sites} pool={pool} nAnonymized={data.n_anonymized} />
        <div className="card">
          <h2 className="card-title">Qatlamlar kesimida (median)</h2>
          <div className="layer-stack">
            {data.layers.map((l) => (
              <div key={l.layer} className="layer-block">
                <div className="layer-head">
                  <span className="layer-tag">{LAYERS[l.layer]?.short}</span>
                  <span>{LAYERS[l.layer]?.label}</span>
                  <span className="mono muted small" style={{ marginLeft: 'auto' }}>T = {fmtT(l.median_T)}</span>
                </div>
                {l.median_P === null
                  ? <div className="small muted">ma’lumot yo‘q</div>
                  : <TheaterGauge P={l.median_P} E={l.median_E} T={l.median_T} compact />}
              </div>
            ))}
          </div>
          <div className="stat-note" style={{ marginTop: 10 }}>
            Qatlam og‘irliklari: {LAYER_WEIGHTS_TEXT}; sezgirlik tahlili bilan asoslanadi.
          </div>
        </div>
      </div>

      <SectorTable rows={data.by_sector} />
    </>
  );
}

// ------------------------------------------------------------
// Nazoratlar bo'yicha natijalar — og'irliksiz, dissertatsiyaning
// asosiy topilmasi. "qisman yoki ishlamaydi" = nazorat bor, lekin q < 1.
// ------------------------------------------------------------

function PerControl({ rows }) {
  const [asTable, setAsTable] = useState(false);

  return (
    <div className="card">
      <div className="card-head">
        <h2 className="card-title" style={{ margin: 0 }}>Nazoratlar bo‘yicha natijalar</h2>
        <div className="legend">
          <span><i className="sw sw-ok" /> ishlaydi</span>
          <span><i className="sw sw-nominal" /> qisman yoki ishlamaydi (bor, lekin q &lt; 1)</span>
          <span><i className="sw sw-missing" /> yo‘q</span>
          <span><i className="sw sw-na" /> taalluqli emas / o‘lchanmadi</span>
        </div>
        <button className="btn btn-ghost btn-sm" onClick={() => setAsTable((v) => !v)}>
          {asTable ? 'Diagramma' : 'Jadval'}
        </button>
      </div>

      {asTable ? <PerControlTable rows={rows} /> : (
        <div className="pc-grid">
          {LAYER_ORDER.map((layer) => {
            const list = rows.filter((r) => r.layer === layer);
            if (!list.length) return null;
            return (
              <div key={layer} className="pc-layer">
                <div className="section-tag">{LAYERS[layer].label} qatlami</div>
                {list.map((r) => <PerControlRow key={r.check_id} r={r} />)}
              </div>
            );
          })}
        </div>
      )}
      <div className="stat-note" style={{ marginTop: 10 }}>
        O‘ngdagi ustun — mavjud nazoratlarning qancha qismi amalda ishlamaydi:
        (qisman yoki ishlamaydi) / (mavjud). Bu ko‘rsatkich og‘irliklarga bog‘liq emas.
      </div>
    </div>
  );
}

function PerControlRow({ r }) {
  const seg = [
    ['ok', r.ok], ['nominal', r.misconfigured], ['missing', r.missing],
    ['na', r.not_applicable + r.not_measured],
  ];
  const present = r.ok + r.misconfigured;
  const nominalShare = present ? r.misconfigured / present : null;
  const tip = `ishlaydi ${r.ok} · nominal ${r.misconfigured} · yo‘q ${r.missing}` +
    (r.not_applicable ? ` · taalluqli emas ${r.not_applicable}` : '') +
    (r.not_measured ? ` · o‘lchanmadi ${r.not_measured}` : '') + ` (n = ${r.n})`;

  return (
    <div className="pc-row">
      <span className="pc-name mono">{CONTROLS[r.check_id]?.label || r.check_id}</span>
      <div className="pc-bar" title={tip} aria-label={tip}>
        {seg.map(([k, v]) => v > 0 && (
          <div key={k} className={`pc-seg pc-${k}`} style={{ flexGrow: v }}>
            {v / r.n >= 0.14 && k !== 'na' && <span>{v}</span>}
          </div>
        ))}
      </div>
      <span className={`pc-share mono${nominalShare >= 0.5 ? ' hot' : ''}`}>
        {nominalShare === null ? '—' : pct(nominalShare)}
      </span>
    </div>
  );
}

function PerControlTable({ rows }) {
  return (
    <div className="table-wrap"><table className="table">
      <thead>
        <tr>
          <th>Nazorat</th><th>Qatlam</th><th>Ishlaydi</th><th>Nominal</th>
          <th>Yo‘q</th><th>T/E emas</th><th>O‘lchanmadi</th><th>Nominal ulush</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => {
          const present = r.ok + r.misconfigured;
          return (
            <tr key={r.check_id}>
              <td className="mono">{CONTROLS[r.check_id]?.label || r.check_id}</td>
              <td className="muted">{LAYERS[r.layer]?.label}</td>
              <td className="mono">{r.ok}</td>
              <td className="mono">{r.misconfigured}</td>
              <td className="mono">{r.missing}</td>
              <td className="mono">{r.not_applicable}</td>
              <td className="mono">{r.not_measured}</td>
              <td className="mono">{present ? pct(r.misconfigured / present) : '—'}</td>
            </tr>
          );
        })}
      </tbody>
    </table></div>
  );
}

// ------------------------------------------------------------
// P va E: har bir nuqta — sayt. Diagonal E = P — to'liq samarali
// himoya; diagonaldan pastga masofa — soxta xavfsizlik.
// ------------------------------------------------------------

function PEScatter({ sites, pool, nAnonymized }) {
  const pts = groupPoints(sites.filter((s) => s.complete !== false && s.P !== null));
  const stacked = pts.some((p) => p.n > 1);
  const k = 1 - THEATER_MIN_T;

  // M2: ochiq skanlar hovuzi faqat jamlangan raqamlarni beradi
  if (pool !== 'research') {
    return (
      <div className="card">
        <h2 className="card-title">Saytlar: nominal qamrov (P) va samarali himoya (E)</h2>
        <div className="small muted">ochiq skanlar bo‘yicha alohida saytlar ko‘rsatilmaydi</div>
      </div>
    );
  }

  return (
    <div className="card">
      <h2 className="card-title">Saytlar: nominal qamrov (P) va samarali himoya (E)</h2>
      <ResponsiveContainer width="100%" height={300}>
        <ScatterChart margin={{ top: 8, right: 16, bottom: 22, left: -8 }}>
          <CartesianGrid stroke="var(--chiziq-oddiy)" strokeDasharray="3 3" />
          <XAxis
            type="number" dataKey="P" domain={[0, 100]} ticks={[0, 25, 50, 75, 100]}
            tick={chartFont} tickLine={false} axisLine={{ stroke: 'var(--chiziq-kuchli)' }}
            label={{ value: 'P — nominal qamrov', position: 'insideBottom', offset: -12, style: chartFont }}
          />
          <YAxis
            type="number" dataKey="E" domain={[0, 100]} ticks={[0, 25, 50, 75, 100]}
            tick={chartFont} tickLine={false} axisLine={false}
            label={{ value: 'E', angle: 0, position: 'insideTopLeft', offset: 12, style: chartFont }}
          />
          <ReferenceLine
            segment={[{ x: 0, y: 0 }, { x: 100, y: 100 }]}
            stroke="var(--matn-yordamchi)" strokeDasharray="4 4"
            label={{ value: 'E = P', position: 'insideTopRight', style: { ...chartFont, fill: 'var(--matn-yordamchi)' } }}
          />
          <ReferenceLine
            segment={[{ x: THEATER_MIN_P, y: THEATER_MIN_P * k }, { x: 100, y: 100 * k }]}
            stroke="var(--nominal-asosiy)" strokeDasharray="2 3"
          />
          <ReferenceLine
            segment={[{ x: THEATER_MIN_P, y: 0 }, { x: THEATER_MIN_P, y: THEATER_MIN_P * k }]}
            stroke="var(--nominal-asosiy)" strokeDasharray="2 3"
          />
          <Tooltip cursor={false} content={<SiteTip />} />
          <Scatter data={pts} isAnimationActive={false}>
            {pts.map((p) => (
              <Cell
                key={`${p.P}|${p.E}`}
                fill={p.is_theater ? 'var(--nominal-asosiy)' : 'var(--urgu-asosiy)'}
                stroke="var(--fon-sirt)" strokeWidth={2} r={6}
              />
            ))}
            {/* Cell'ning oq konturi label'ga ham o'tadi va matnni yopadi — o'chiriladi */}
            <LabelList dataKey="label" position="right" offset={8} stroke="none"
                       style={{ ...chartFont, fill: 'var(--matn-asosiy)', fontWeight: 600, stroke: 'none' }} />
          </Scatter>
        </ScatterChart>
      </ResponsiveContainer>
      <div className="legend" style={{ marginTop: 2 }}>
        <span><i className="sw dot-sw" style={{ background: 'var(--urgu-asosiy)' }} /> sayt</span>
        <span><i className="sw dot-sw" style={{ background: 'var(--nominal-asosiy)' }} /> soxta xavfsizlik zonasida</span>
        <span className="muted">qizil chiziq ostidagi soha — P ≥ {THEATER_MIN_P}, T ≥ {THEATER_MIN_T}</span>
        {stacked && <span className="muted">×n — P va E bir xil n ta sayt bitta nuqtada</span>}
      </div>
      {nAnonymized > 0 && (
        <div className="stat-note" style={{ marginTop: 8 }}>{ANON_NOTE(nAnonymized)}</div>
      )}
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
  return (
    <div className="card">
      <div className="card-head">
        <h2 className="card-title" style={{ margin: 0 }}>Sektorlar kesimida</h2>
        <ThresholdNote />
        <Link to="/reyting" className="small" style={{ marginLeft: 'auto' }}>Saytlar reytingi →</Link>
      </div>
      <div className="table-wrap"><table className="table">
        <thead>
          <tr><th>Sektor</th><th>n</th><th>Median P</th><th>Median E</th><th>Median T</th><th>Soxta xavfsizlik</th></tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.sector} title={r.suppressed ? r.reason : undefined}>
              <td>{r.sector}{r.suppressed && <span className="muted small"> · yashirilgan</span>}</td>
              <td className="mono">{r.n ?? '—'}</td>
              <td className="mono">{r.median_P?.toFixed(1) ?? '—'}</td>
              <td className="mono">{r.median_E?.toFixed(1) ?? '—'}</td>
              <td className="mono">{fmtT(r.median_T)}</td>
              <td>
                <span className="mono">{pct(r.theater_share)}</span>
                <span className="share-bar"><i style={{ width: r.theater_share === null ? 0 : pct(r.theater_share) }} /></span>
              </td>
            </tr>
          ))}
        </tbody>
      </table></div>
      <div className="stat-note" style={{ marginTop: 8 }}>
        Sektor ichidagi n kichik — median va ulushlar tavsifiy, xulosa uchun yetarli emas.
      </div>
    </div>
  );
}

