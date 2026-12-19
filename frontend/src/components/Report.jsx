// Passiv skan hisoboti (Figma "3. Hisobot (passiv skan)", chop etish — "Chop etish (A4, 1-bet)").
// /skan/<id> va /hisobot (lokal fayl) ikkalasida ham shu komponent.
//
// Hisobot ishonchsiz kirish bo'lishi mumkin (/hisobot): barcha qiymatlar faqat matn
// (dangerouslySetInnerHTML yo'q), URL'lar havola emas, boshqaruv/bidi belgilari
// sanitize() orqali \uXXXX ko'rinishida. Yuklab olishga asl obyekt boradi.

import { useId, useMemo, useState } from 'react';
import {
  CONTROLS, HYGIENE, LAYERS, LAYER_ORDER, STATUS, THEATER_MIN_P, THEATER_MIN_T, controlLabel, fixList,
  fmtNum, layersFromReport, otherHostText, pageFlag, resultNotice, scanStart, sentHeaders, statusKey, stripModel, summarySentence,
} from '../model';
import {
  copyText, downloadReport, formatScanTime, printMeta, printNote, scanLink,
} from '../report-export';
import { sanitize, visible } from '../visible';
import { STATE, incompleteTitle, tlsUnverified } from '../messages';
import ProtectionStrip, { HatchDefs, Swatch } from './ProtectionStrip';
import { Notice, StateNotice, StatusMark } from './ui';

const FIX_SHOWN = 5;

// report — asl obyekt (o'zgartirilmagan); source — asl fayl baytlari (/hisobot).
export function ReportActions({ report, meta, source, extra }) {
  const [copied, setCopied] = useState(null); // null | 'ok' | havola matni (nusxalanmadi)
  const link = meta?.scan_id ? scanLink(meta.scan_id) : null;
  return (
    <div className="report-actions no-print" role="group" aria-label="Natijani saqlash">
      {extra}
      {link && (
        <button className="btn btn-text" type="button"
                onClick={async () => setCopied((await copyText(link)) ? 'ok' : link)}>
          Havolani nusxalash
        </button>
      )}
      <button className="btn btn-ghost" type="button" onClick={() => downloadReport(report, { body: source })}>
        JSON yuklab olish
      </button>
      <button className="btn btn-ghost" type="button" onClick={() => window.print()}>
        PDF sifatida saqlash
      </button>
      {copied === 'ok' && <span className="small muted" role="status">Havola nusxalandi</span>}
      {copied && copied !== 'ok' && (
        <span className="small" role="status">
          Nusxalab bo‘lmadi — havola: <span className="mono break">{copied}</span>
        </span>
      )}
    </div>
  );
}

export function PrintHeader() {
  return (
    <div className="print-only print-head">
      <span className="print-brand">
        <img className="logo-mark" src="/favicon.svg" alt="" width="22" height="22" />
        <span>Sergak</span>
      </span>
      <span className="print-kind">Passiv skan hisoboti</span>
    </div>
  );
}

function hostOf(url) {
  try {
    return new URL(url).host;
  } catch {
    return url || '—';
  }
}

// Bosh qatordagi izoh: vaqt, skan joyi, o'lchanganlar, ulanish.
function measureLine(report, v2, meta) {
  const ev = report.evidence || {};
  const controls = (report.findings || []).filter((f) => CONTROLS[f.check_id]);
  const nm = (v2.not_measured || []).length;
  const parts = [formatScanTime(ev.collected_at || meta?.created_at)];
  if (ev.vantage) parts.push(`skan joyi: ${ev.vantage}`);
  const measured = nm
    ? `${controls.length} nazoratdan ${nm} tasi o‘lchanmadi`
    : `${controls.length} nazoratning hammasi o‘lchandi`;
  const flag = pageFlag(report);
  // design/SPEC.md: ikki qator — vaqt; o'lchov to'liqligi
  return [`${parts.join(', ')}.`,
    `${measured}, ${flag.ok ? 'TLS tasdiqlangan' : flag.label.charAt(0).toLowerCase() + flag.label.slice(1)}.`];
}

function BigNumbers({ v2 }) {
  return (
    <dl className="big-numbers">
      <div>
        <dt className="visually-hidden">Nominal qamrov, P</dt>
        <dd className="t-raqam-katta">{fmtNum(v2.P)}</dd>
        <dd className="big-label">Nominal qamrov, P</dd>
        <dd className="big-note">Sozlamalarning qancha qismi mavjud, 100 dan.</dd>
      </div>
      <div>
        <dt className="visually-hidden">Samarali himoya, E</dt>
        <dd className="t-raqam-katta num-e">{fmtNum(v2.E)}</dd>
        <dd className="big-label">Samarali himoya, E</dd>
        <dd className="big-note">Qancha qismi amalda ishlaydi, 100 dan.</dd>
      </div>
      <div>
        <dt className="visually-hidden">Soxta xavfsizlik indeksi, T</dt>
        <dd className={`t-raqam-katta${v2.is_theater ? ' num-t-hot' : ''}`}>{fmtNum(v2.T, 2)}</dd>
        <dd className="big-label">Soxta xavfsizlik indeksi, T</dd>
        <dd className="big-note">
          P dagi ishlamaydigan ulush. P {THEATER_MIN_P} dan va T {fmtNum(THEATER_MIN_T, 2)} dan boshlab soxta
          xavfsizlik zonasi.
          {v2.is_theater && <> <strong className="hot">Bu sayt shu zonada.</strong></>}
        </dd>
      </div>
    </dl>
  );
}

function FixList({ findings, v2, hatchId }) {
  const [all, setAll] = useState(false);
  const items = fixList(findings, v2);
  if (!items.length) {
    return <p className="muted">Tuzatiladigan nazorat yo‘q: mavjud nazoratlar to‘liq ishlaydi va yo‘q nazorat topilmadi.</p>;
  }
  const max = items[0].gain || 1;
  return (
    <>
      <ol className="fix-list">
        {items.map((x, i) => (
          <li key={x.id} className={`fix-row${!all && i >= FIX_SHOWN ? ' fix-extra' : ''}`}>
            <span className="fix-n" aria-hidden="true">{i + 1}</span>
            <span className="fix-name">{x.label}</span>
            <span className="fix-rec">
              {x.kind === 'missing' ? 'O‘rnatilmagan. ' : ''}
              {x.recommendation && <>Tavsiya: <code className="mono break">{x.recommendation}</code></>}
            </span>
            <span className="fix-bar" aria-hidden="true">
              <span style={{ width: `${(100 * x.gain) / max}%` }}>
                <Swatch kind={x.kind === 'missing' ? 'missing' : 'present'} q={0} hatchId={hatchId} className="fix-swatch" />
              </span>
            </span>
            <span className="fix-gain t-raqam-qator">
              <span className="visually-hidden">tuzatilsa E oshadi: </span>+{fmtNum(x.gain)}
            </span>
          </li>
        ))}
      </ol>
      {items.length > FIX_SHOWN && (
        <button type="button" className="btn btn-text no-print" aria-expanded={all} onClick={() => setAll((v) => !v)}>
          {all ? 'Qisqartirish' : `Barchasini ko‘rsatish (${items.length})`}
        </button>
      )}
    </>
  );
}

function ControlRow({ f, report, seg, hatchId, hygiene }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const key = statusKey(f.status, f.quality);
  const sent = sentHeaders(report, f.check_id);
  const needsFix = hygiene ? f.status === 'misconfigured' : !['ok', 'not_applicable', 'not_measured'].includes(f.status);
  const ref = [f.cwe, f.owasp].filter(Boolean).join(', ');
  const q = f.status === 'ok' || f.status === 'misconfigured' ? `Sifat q = ${fmtNum(f.quality ?? 0, f.quality % 1 ? 1 : 0)}.` : '';
  const hasDetail = sent.length || f.observed?.length || f.issues?.length || f.recommendation || ref;

  return (
    <div className={`ctl${needsFix ? ' needs-fix' : ''}`}>
      <button type="button" className="ctl-main" aria-expanded={open} aria-controls={id}
              disabled={!hasDetail} onClick={() => setOpen((v) => !v)}>
        <span className="ctl-name">{controlLabel(f.check_id, f.name)}</span>
        {hygiene
          ? <span className={`st st-${f.status === 'misconfigured' ? 'broken' : 'ok'}`}>{f.status === 'misconfigured' ? 'Muammo' : 'Toza'}</span>
          : <StatusMark status={f.status} q={f.quality} />}
        <span className="ctl-bar" aria-hidden="true">
          {!hygiene && (['ok', 'misconfigured'].includes(f.status)
            ? <Swatch kind="present" q={f.quality || 0} hatchId={hatchId} className="ctl-swatch" />
            : <Swatch kind={f.status} className="ctl-swatch" />)}
        </span>
        <span className="ctl-obs mono">{f.observed?.length ? f.observed.join(', ') : statusNote(key)}</span>
        <span className="ctl-weight">{seg ? `og‘irlik ${fmtNum(seg.width)}%` : hygiene ? 'og‘irliksiz' : 'og‘irlik —'}</span>
        <span className="caret" aria-hidden="true">{hasDetail ? (open ? '⌃' : '⌄') : ''}</span>
      </button>
      {hasDetail && (
        // Yopiq bo'lsa ham DOM'da: ekranda yashirin, chop etishda alohida bo'limda ochiq.
        <div id={id} className={`ctl-detail finding-detail${open ? '' : ' collapsed'}`}>
          {sent.length > 0 && (
            <div className="detail-block">
              <div className="detail-label">Server yuborgan qiymat</div>
              <pre className="sent mono">{sent.join('\n')}</pre>
            </div>
          )}
          {!sent.length && f.observed?.length > 0 && (
            <div className="detail-block">
              <div className="detail-label">Kuzatilgan qiymat</div>
              <pre className="sent mono">{f.observed.join('\n')}</pre>
            </div>
          )}
          {(f.issues?.length > 0 || (f.recommendation && needsFix)) && (
            <div className="detail-cols">
              {f.issues?.length > 0 && (
                <div>
                  <div className="detail-label">Muammo</div>
                  {f.issues.map((x, k) => <div key={k} className="issue">{x}</div>)}
                </div>
              )}
              {f.recommendation && needsFix && (
                <div className="rec">
                  <div className="detail-label">Tavsiya</div>
                  <code className="mono break">{f.recommendation}</code>
                </div>
              )}
            </div>
          )}
          {(ref || q) && <div className="detail-ref">{[ref && `${ref}.`, q].filter(Boolean).join(' ')}</div>}
        </div>
      )}
    </div>
  );
}

function statusNote(key) {
  return { missing: 'yuborilmagan', not_applicable: 'taalluqli emas', not_measured: 'o‘lchanmadi' }[key] || '—';
}

function LayerSection({ layer, items, report, scores, segs, hatchId }) {
  const sc = scores[layer];
  return (
    <section className="layer-sec layer-block" aria-labelledby={`qatlam-${layer}`}>
      <div className="layer-sec-head">
        <h2 id={`qatlam-${layer}`} className="t-sarlavha-bolim">{LAYERS[layer].label} qatlami</h2>
        {sc && (
          <span className="layer-pet t-raqam-qator">
            P {fmtNum(sc.P)}&nbsp;&nbsp; E {fmtNum(sc.E)}&nbsp;&nbsp; T {fmtNum(sc.T, 2)}
          </span>
        )}
      </div>
      {items.map((f) => <ControlRow key={f.check_id} f={f} report={report} seg={segs[f.check_id]} hatchId={hatchId} />)}
    </section>
  );
}

// Ko'rsatish uchun nusxa `sanitize()` dan o'tadi (boshqaruv/bidi belgilari -> \uXXXX);
// yuklab olishga asl obyekt (yoki source — asl fayl baytlari) boradi.
export function Report({ report: original, input: rawInput, meta: rawMeta, source, notices, origin, action, onRescan }) {
  const report = useMemo(() => sanitize(original), [original]);
  const meta = useMemo(() => sanitize(rawMeta), [rawMeta]);
  const input = visible(rawInput ?? '');
  const hatchId = `hatch${useId().replace(/[^a-zA-Z0-9]/g, '')}`;
  const v2 = report.scores['sergak-v2'];
  const v1 = report.scores['sergak-v1'];
  const layers = layersFromReport(report);
  const findings = report.findings || [];
  const segs = Object.fromEntries(stripModel(findings).layers.flatMap((l) => l.segments.map((s) => [s.id, s])));
  const byLayer = LAYER_ORDER.map((l) => ({
    layer: l,
    items: findings.filter((f) => CONTROLS[f.check_id]?.layer === l),
  })).filter((g) => g.items.length);
  const hygiene = findings.filter((f) => HYGIENE[f.check_id]);
  const evaluated = report.evidence?.final_url || report.evidence?.url || '';
  const start = scanStart(report);
  const notice = resultNotice(input, report, meta) && { other: otherHostText(input, report) };
  const nControls = findings.filter((f) => CONTROLS[f.check_id]).length;
  const nm = (v2.not_measured || []).map((id) => controlLabel(id));
  const pm = printMeta(report, meta, input);

  return (
    <article className="report">
      <HatchDefs id={hatchId} />
      <PrintHeader />

      <section className="report-top band band-surface">
        <div className="report-head">
          <div className="report-id">
            <div className="t-kod-katta report-host break">{hostOf(evaluated)}</div>
            {measureLine(report, v2, meta).map((line) => <div key={line} className="report-meta screen-only">{line}</div>)}
            {origin && <div className="report-meta screen-only">{origin}</div>}
            <div className="report-meta print-only">
              Baholangan: <span className="break">{evaluated || '—'}</span>&nbsp;&nbsp; Skan: {formatScanTime(report.evidence?.collected_at || meta?.created_at)}
              {report.evidence?.vantage && <>, {report.evidence.vantage}</>}
            </div>
          </div>
          <ReportActions report={original} meta={rawMeta} source={source} extra={action} />
        </div>

        <div className="report-notices">
          {notices}
          {notice && (
            <StateNotice state={rawMeta?.reused ? STATE.reused : STATE.otherHost}>
              {rawMeta?.reused
                ? <>
                    {STATE.reused.text}
                    {meta?.requested_url && <> Bu natija uchun kiritilgan manzil: {meta.requested_url}.</>}
                    {notice.other && <> {notice.other}</>}
                  </>
                : notice.other}
            </StateNotice>
          )}
          {!report.valid && (
            <Notice tone="error" role="alert" title="Hisobot yaroqsiz">Natijalar statistikaga kiritilmaydi.</Notice>
          )}
          {report.valid && !report.complete && (
            <StateNotice state={STATE.incomplete} title={incompleteTitle(nControls, nm.length)} onAction={onRescan}>
              {nm.length > 0 && <>{nm.join(', ')} hisobga kirmadi (xavfsizlik nuqsoni sifatida baholanmaydi). </>}
              {STATE.incomplete.text}
            </StateNotice>
          )}
          {tlsUnverified(report) && <StateNotice state={STATE.tls} />}
        </div>

        <h1 className="t-sarlavha-katta report-title">{summarySentence(v2)}</h1>
        <BigNumbers v2={v2} />
        <div className="report-strip">
          <ProtectionStrip findings={findings} layerScores={layers}
            caption={`Himoya tasmasi: P ${fmtNum(v2.P)}, E ${fmtNum(v2.E)}, T ${fmtNum(v2.T, 2)}`} />
        </div>
      </section>

      <section className="band band-page fix-sec" aria-labelledby="tuzatish">
        <h2 id="tuzatish" className="t-sarlavha-bolim">Avval nimani tuzatish kerak</h2>
        <p className="sec-desc">O‘ngdagi son tuzatilgandan keyin E necha ballga oshishini ko‘rsatadi.</p>
        <FixList findings={findings} v2={v2} hatchId={hatchId} />
      </section>

      <div className="band band-page layers-sec">
        {byLayer.map((g) => (
          <LayerSection key={g.layer} layer={g.layer} items={g.items} report={report}
                        scores={layers} segs={segs} hatchId={hatchId} />
        ))}
      </div>

      <section className="band band-surface report-foot">
        <div>
          <h2 className="t-sarlavha-bolim">Ballga kirmaydigan kuzatuvlar</h2>
          {hygiene.length > 0
            ? hygiene.map((f) => <ControlRow key={f.check_id} f={f} report={report} hatchId={hatchId} hygiene />)
            : <p className="muted">Gigiyena tekshiruvlari bo‘yicha kuzatuv yo‘q.</p>}
          {v1 && (
            <p className="muted v1-note">
              Eski formula (sergak-v1) bu saytga Sₙ = {v1.sn} beradi. U faqat taqqoslash uchun
              ko‘rsatiladi va xulosaga ta’sir qilmaydi: noto‘g‘ri sozlangan sarlavha ham ball oladi.
            </p>
          )}
        </div>
        <div>
          <h2 className="t-sarlavha-bolim">O‘lchov ma’lumotlari</h2>
          <dl className="facts print-meta">
            {pm.map(([k, v, mono]) => (
              <div key={k}><dt>{k}</dt><dd className={mono ? 'mono break' : 'break'}>{v}</dd></div>
            ))}
            {start.httpsError && <div><dt>HTTPS</dt><dd className="break">{start.httpsError}</dd></div>}
            {start.probe && <div><dt>HTTP tekshiruvi</dt><dd className="mono break">{start.probe}</dd></div>}
          </dl>
        </div>
      </section>

      <section className="print-only print-details" aria-hidden="true">
        <h2>Nazoratlar tafsiloti</h2>
        {[...byLayer.flatMap((g) => g.items), ...hygiene].filter((f) => f.issues?.length || f.recommendation).map((f) => (
          <div key={f.check_id} className="print-detail">
            <strong>{controlLabel(f.check_id, f.name)}</strong> — {STATUS[statusKey(f.status, f.quality)]?.label || f.status}
            {f.issues?.map((x, k) => <div key={k}>Muammo: {x}</div>)}
            {f.recommendation && <div>Tavsiya: <span className="mono">{f.recommendation}</span></div>}
          </div>
        ))}
      </section>
      <p className="print-only print-note">{printNote(report, meta)}</p>
    </article>
  );
}
