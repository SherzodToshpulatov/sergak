import { useEffect, useMemo, useState } from 'react';
import { getStats } from '../api/client';
import { ANON_NOTE, fmtT } from '../model';
import { TheaterPill, AnonPill, Loading, ErrorBox, formatDate } from '../components/ui';

// v1 reytingi — Sₙ bo'yicha; v2 reytingi — E (samarali himoya) bo'yicha.
// Δ > 0: sayt v2'da pastga tushdi, ya'ni eski formula uni yaxshiroq ko'rsatgan.
function withRanks(sites) {
  const rank = (arr, key) => {
    const sorted = [...arr].sort((a, b) => (b[key] ?? -1) - (a[key] ?? -1));
    const out = {};
    sorted.forEach((s, i) => {
      const prev = sorted[i - 1];
      out[s.site] = prev && prev[key] === s[key] ? out[prev.site] : i + 1;
    });
    return out;
  };
  const r1 = rank(sites, 'sn_v1');
  const r2 = rank(sites, 'E');
  return sites.map((s) => ({ ...s, rank_v1: r1[s.site], rank_v2: r2[s.site], delta: r2[s.site] - r1[s.site] }));
}

const COLS = [
  ['site', 'Sayt'], ['sector', 'Sektor'], ['P', 'P'], ['E', 'E'], ['T', 'T'],
  ['sn_v1', 'Sₙ (v1)'], ['rank_v2', 'v2 o‘rni'], ['delta', 'Δ o‘rin'],
];

// M2: reyting faqat research hovuzida; ochiq skanlar faqat jamlangan raqamlarni beradi.
// M1: research'da faqat ochiq (disclosure=open) saytlar; anonymized/AnonPill
// shartnomada qoladi, lekin research'da ishlatilmaydi.
export default function Ranking() {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [sector, setSector] = useState('all');
  const [onlyTheater, setOnlyTheater] = useState(false);
  const [query, setQuery] = useState('');
  const [sort, setSort] = useState({ key: 'rank_v2', dir: 1 });

  useEffect(() => {
    getStats('research').then(setData).catch((e) => setError(e.message));
  }, []);

  const rows = useMemo(() => (data ? withRanks(data.sites) : []), [data]);
  const sectors = useMemo(() => [...new Set(rows.map((r) => r.sector))], [rows]);

  const shown = useMemo(() => {
    const list = rows.filter((r) =>
      (sector === 'all' || r.sector === sector) &&
      (!onlyTheater || r.is_theater) &&
      (!query || r.site.toLowerCase().includes(query.toLowerCase())));
    return list.sort((a, b) => {
      const x = a[sort.key], y = b[sort.key];
      if (typeof x === 'string') return x.localeCompare(y) * sort.dir;
      return ((x ?? -Infinity) - (y ?? -Infinity)) * sort.dir;
    });
  }, [rows, sector, onlyTheater, query, sort]);

  function toggleSort(key) {
    setSort((s) => (s.key === key ? { key, dir: -s.dir } : { key, dir: ['P', 'E', 'T', 'sn_v1', 'delta'].includes(key) ? -1 : 1 }));
  }

  return (
    <>
      <div className="page-head with-actions">
        <div>
          <div className="eyebrow">REYTING · ikkinchi darajali natija</div>
          <h1 className="page-title">Saytlar reytingi</h1>
          <p className="page-desc">
            v2 reytingi samarali himoya (E) bo‘yicha. “Δ o‘rin” musbat bo‘lsa, sayt faqat eski
            formula (Sₙ) tufayli yuqori ko‘ringan.
          </p>
        </div>
      </div>

      {error && <ErrorBox>{error}</ErrorBox>}
      {!data && !error && <Loading>Reyting yuklanmoqda…</Loading>}

      {data && (
        <div className="card">
          <div className="filters">
            <input className="input" style={{ maxWidth: 240 }} placeholder="Sayt bo‘yicha qidirish"
              value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Qidiruv" />
            <select className="select" value={sector} onChange={(e) => setSector(e.target.value)} aria-label="Sektor">
              <option value="all">Barcha sektorlar</option>
              {sectors.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
            <label className="check">
              <input type="checkbox" checked={onlyTheater} onChange={(e) => setOnlyTheater(e.target.checked)} />
              faqat soxta xavfsizlik
            </label>
            <span className="small muted" style={{ marginLeft: 'auto' }}>{shown.length} ta sayt</span>
          </div>

          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  {COLS.map(([k, l]) => (
                    <th key={k} aria-sort={sort.key === k ? (sort.dir > 0 ? 'ascending' : 'descending') : 'none'}>
                      <button className="th-btn" onClick={() => toggleSort(k)}>
                        {l}{sort.key === k ? (sort.dir > 0 ? ' ↑' : ' ↓') : ''}
                      </button>
                    </th>
                  ))}
                  <th>Sana</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={r.site}>
                    <td>
                      <span className="mono">{r.site}</span>{' '}
                      {r.anonymized && <AnonPill />}{' '}
                      {r.is_theater && <TheaterPill />}
                      {r.complete === false && <span className="pill" title="ba’zi nazoratlar o‘lchanmadi">to‘liq emas</span>}
                    </td>
                    <td className="muted">{r.sector}</td>
                    <td className="mono">{r.P?.toFixed(1)}</td>
                    <td className="mono">{r.E?.toFixed(1)}</td>
                    <td className="mono" style={r.is_theater ? { color: 'var(--nominal-asosiy)', fontWeight: 600 } : undefined}>{fmtT(r.T)}</td>
                    <td className="mono muted">{r.sn_v1}</td>
                    <td className="mono">{r.rank_v2} <span className="muted small">/ v1: {r.rank_v1}</span></td>
                    <td className={`mono delta ${r.delta > 0 ? 'down' : r.delta < 0 ? 'up' : ''}`}>
                      {r.delta > 0 ? `▼ ${r.delta}` : r.delta < 0 ? `▲ ${-r.delta}` : '—'}
                    </td>
                    <td className="muted small">{formatDate(r.scanned_at)}</td>
                  </tr>
                ))}
                {shown.length === 0 && (
                  <tr><td colSpan={9} className="muted" style={{ textAlign: 'center', padding: 24 }}>
                    Filtrlar bo‘yicha sayt topilmadi — filtrlarni kengaytirib ko‘ring.
                  </td></tr>
                )}
              </tbody>
            </table>
          </div>
          {data.n_anonymized > 0 && (
            <div className="stat-note" style={{ marginTop: 8 }}>{ANON_NOTE(data.n_anonymized)}</div>
          )}
        </div>
      )}
    </>
  );
}
