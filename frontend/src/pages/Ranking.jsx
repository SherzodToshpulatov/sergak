import { useEffect, useMemo, useState } from 'react';
import { getStats } from '../api/client';
import { Link } from 'react-router-dom';
import { ANON_NOTE, THEATER_MIN_T, fmtNum, openSites } from '../model';
import { STATE } from '../messages';
import { Loading, ErrorBox, formatDate } from '../components/ui';
import { HatchDefs } from '../components/ProtectionStrip';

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

// [kalit, sarlavha, son ustunimi]; null kalit — saralanmaydi
const COLS = [
  ['rank_v2', 'O‘rin', false], ['site', 'Sayt', false], ['sector', 'Sektor', false], [null, 'Ishlaydi va faqat nomida', false],
  ['P', 'P', true], ['E', 'E', true], ['T', 'T', true], ['sn_v1', 'Eski ball', true], ['delta', 'Farq', true],
  ['scanned_at', 'Skan', true],
];
const int = (x) => (x === null || x === undefined ? '—' : String(Math.round(x)));
const signed = (d) => (d > 0 ? `+${d}` : d < 0 ? `−${-d}` : '0');

// M2: reyting faqat research hovuzida; ochiq skanlar faqat jamlangan raqamlarni beradi.
// M1: research'da faqat ochiq (disclosure=open) saytlar; anonimlashtirilgan sayt
// hech qachon qator sifatida chiqmaydi (openSites) — faqat jamlangan izohda.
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

  const rows = useMemo(() => (data ? withRanks(openSites(data.sites)) : []), [data]);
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
    setSort((s) => (s.key === key ? { key, dir: -s.dir } : { key, dir: ['P', 'E', 'T', 'sn_v1', 'delta', 'scanned_at'].includes(key) ? -1 : 1 }));
  }

  const clear = () => { setQuery(''); setSector('all'); setOnlyTheater(false); };

  return (
    <section className="band band-page ranking">
      <HatchDefs id="hatchRank" />
      <h1 className="t-sarlavha-sahifa">Saytlar reytingi</h1>
      <p className="sec-desc">
        Samarali himoya (E) bo‘yicha tartiblangan. Musbat farq sayt eski ball tufayli yuqoriroq ko‘ringanini bildiradi.
      </p>

      {error && <ErrorBox>{error}</ErrorBox>}
      {!data && !error && <Loading>Reyting yuklanmoqda…</Loading>}

      {data && (
        <>
          <div className="filters">
            <input className="input filter-input" placeholder="Sayt nomi" type="search"
              value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Sayt nomi bo‘yicha qidirish" />
            <select className="select" value={sector} onChange={(e) => setSector(e.target.value)} aria-label="Sektor">
              <option value="all">Barcha sektorlar</option>
              {sectors.map((x) => <option key={x} value={x}>{x}</option>)}
            </select>
            <label className="check">
              <input type="checkbox" checked={onlyTheater} onChange={(e) => setOnlyTheater(e.target.checked)} />
              Faqat soxta xavfsizlik zonasi
            </label>
            <span className="filters-count" role="status">{shown.length} ta sayt</span>
          </div>

          <div className="table-wrap">
            <table className="table rank-table">
              <thead>
                <tr>
                  {COLS.map(([k, l, num]) => (
                    <th key={l} className={num ? 'num' : undefined}
                        aria-sort={k && sort.key === k ? (sort.dir > 0 ? 'ascending' : 'descending') : undefined}>
                      {k ? (
                        <button type="button" className="th-btn" onClick={() => toggleSort(k)}>
                          {l}<span aria-hidden="true">{sort.key === k ? (sort.dir > 0 ? ' ↑' : ' ↓') : ''}</span>
                        </button>
                      ) : l}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={r.site}>
                    <td>{r.rank_v2}</td>
                    <td className="mono">
                      {r.site}
                      {r.complete === false && <span className="muted small"> · to‘liq emas</span>}
                    </td>
                    <td className="muted small">{r.sector}</td>
                    <td className="rank-bar-cell">
                      <span className="rank-bar" aria-label={`ishlaydi ${fmtNum(r.E)}, faqat nomida ${fmtNum(Math.max(0, (r.P ?? 0) - (r.E ?? 0)))}`}>
                        <i className="rb-ok" style={{ width: `${r.E ?? 0}%` }} />
                        <i className="rb-nominal" style={{ width: `${Math.max(0, (r.P ?? 0) - (r.E ?? 0))}%` }}>
                          <svg width="100%" height="100%" preserveAspectRatio="none" aria-hidden="true" focusable="false">
                            <rect width="100%" height="100%" fill="url(#hatchRank)" />
                          </svg>
                        </i>
                        <i className="rb-missing" style={{ width: `${Math.max(0, 100 - (r.P ?? 0))}%` }} />
                      </span>
                    </td>
                    <td className="num t-raqam-qator">{int(r.P)}</td>
                    <td className="num t-raqam-qator">{int(r.E)}</td>
                    <td className={`num${r.T !== null && r.T >= THEATER_MIN_T ? ' hot' : ''}`}>{fmtNum(r.T, 2)}</td>
                    <td className="num">{r.sn_v1 ?? '—'}</td>
                    <td className={`num${r.delta > 0 ? ' hot' : ''}`}>{signed(r.delta)}</td>
                    <td className="num muted small">{formatDate(r.scanned_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {shown.length === 0 && (
            <div className="empty">
              <div className="empty-title">{rows.length ? STATE.emptyRank.title : STATE.emptyStats.title}</div>
              {rows.length > 0
                ? <button type="button" className="btn btn-ghost" onClick={clear}>{STATE.emptyRank.action}</button>
                : <Link className="btn btn-ghost" to="/">{STATE.emptyPublic.action}</Link>}
            </div>
          )}
          <p className="pc-foot">
            Natijasi ochiq bo‘lmagan saytlar bu ro‘yxatga kirmaydi.
            {data.n_anonymized > 0 && ` ${ANON_NOTE(data.n_anonymized).replace(/^y/, 'Y')}.`}
          </p>
        </>
      )}
    </section>
  );
}
