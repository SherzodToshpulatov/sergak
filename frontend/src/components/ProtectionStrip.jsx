// Himoya tasmasi — asosiy komponent. Har bir bo'lak bitta nazorat; kengligi
// qatlam og'irligi × nazorat og'irligi (model.js stripModel, profile.json dan).
//   to'liq rang = q · shtrix (SVG pattern) = 1 − q, agar mavjud bo'lsa · uzuq chiziq = yo'q.
// Rang va shtrix shakl bilan ham farqlanadi (rang ko'rlar uchun), har bir bo'lak
// ekran o'quvchisi uchun matn ro'yxatida takrorlanadi. Qiymatlar faqat matn sifatida.

import { useId } from 'react';
import { LAYERS, STATUS, fmtNum, stripModel } from '../model';

// Qisqa yorliq ko'rsatiladigan minimal kenglik: desktop — butun tasmaga, mobil —
// qatlam ichida (mobilda har bir qatlam alohida, to'liq kenglikda).
const LABEL_MIN_DESKTOP = 3.5;
const LABEL_MIN_MOBILE = 9;

export function HatchDefs({ id }) {
  return (
    <svg className="strip-defs" width="0" height="0" aria-hidden="true" focusable="false">
      <defs>
        <pattern id={id} width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <rect className="hatch-bg" width="6" height="6" />
          <rect className="hatch-line" width="2.2" height="6" />
        </pattern>
      </defs>
    </svg>
  );
}

// Bitta to'rtburchak: q ulushi rangli, qolgani shtrix (mavjud bo'lsa); yo'q — uzuq chiziq.
export function Swatch({ kind, q = kind === 'ok' ? 1 : 0, hatchId, className = '' }) {
  if (kind === 'missing') return <span className={`swatch swatch-missing ${className}`} aria-hidden="true" />;
  if (kind === 'not_applicable' || kind === 'not_measured') {
    return <span className={`swatch swatch-${kind} ${className}`} aria-hidden="true" />;
  }
  const solid = `${(q * 100).toFixed(3)}%`;
  return (
    <svg className={`swatch ${className}`} aria-hidden="true" focusable="false" preserveAspectRatio="none">
      {q > 0 && <rect className="strip-solid" width={solid} height="100%" />}
      {q < 1 && <rect x={solid} width={`${((1 - q) * 100).toFixed(3)}%`} height="100%" fill={`url(#${hatchId})`} />}
    </svg>
  );
}

const pct = (x) => `${fmtNum(x)}%`;

function segmentText(s) {
  const st = STATUS[s.status]?.label || s.status;
  if (!s.present) return `${s.label}: ${st}, tasmadagi ulushi ${pct(s.width)}`;
  return `${s.label}: ${st}, tasmadagi ulushi ${pct(s.width)}, shundan ishlaydi ${pct(s.solid)}`;
}

// findings — sanitize() dan o'tgan; layerScores — backend scores['sergak-v2'].layers (ko'rsatish uchun)
// pending — skan davom etmoqda: bo'laklar bo'sh (uzuq chiziq), holat aytilmaydi.
export default function ProtectionStrip({ findings, layerScores = {}, legend = true, caption, pending = false }) {
  const hatchId = `hatch${useId().replace(/[^a-zA-Z0-9]/g, '')}`;
  const model = stripModel(findings);
  const nMeasured = model.excluded.filter((x) => x.status === 'not_measured').length;

  if (!model.layers.length) {
    return <p className="strip-empty">Tasma uchun taalluqli va o‘lchangan nazorat yo‘q.</p>;
  }

  return (
    <figure className={`strip${pending ? ' strip-pending' : ''}`} data-measured-missing={nMeasured || undefined}>
      <HatchDefs id={hatchId} />
      {caption && <figcaption className="visually-hidden">{caption}</figcaption>}
      <div className="strip-bar" aria-hidden="true">
        {model.layers.map((l) => {
          const sc = layerScores[l.layer];
          return (
            <div key={l.layer} className={`strip-layer strip-layer-${l.layer}`} style={{ flexGrow: l.share }}>
              <div className="strip-segs">
                {l.segments.map((s) => (
                  <div key={s.id} className={`strip-seg seg-${s.present && !pending ? 'present' : 'missing'}`}
                       style={{ flexGrow: s.inLayer }} data-id={s.id}>
                    {s.present && !pending && <Swatch kind="present" q={s.q} hatchId={hatchId} className="seg-fill" />}
                  </div>
                ))}
              </div>
              <div className="strip-labels">
                {l.segments.map((s) => (
                  <span key={s.id} style={{ flexGrow: s.inLayer }}
                        className={[s.width < LABEL_MIN_DESKTOP && 'lbl-hide-desk', s.inLayer < LABEL_MIN_MOBILE && 'lbl-hide-mob']
                          .filter(Boolean).join(' ') || undefined}>
                    {s.short}
                  </span>
                ))}
              </div>
              <div className="strip-cap">
                <b>{LAYERS[l.layer].label}</b>
                {sc && <span>{fmtNum(sc.P)} dan {fmtNum(sc.E)} ishlaydi</span>}
              </div>
            </div>
          );
        })}
      </div>

      {pending ? <p className="visually-hidden">Nazoratlar o‘lchanmoqda.</p> : (
      <ul className="visually-hidden">
        {model.layers.map((l) => (
          <li key={l.layer}>
            {LAYERS[l.layer].label} qatlami
            {layerScores[l.layer] && `: ${fmtNum(layerScores[l.layer].P)} dan ${fmtNum(layerScores[l.layer].E)} ishlaydi`}
            <ul>{l.segments.map((s) => <li key={s.id}>{segmentText(s)}</li>)}</ul>
          </li>
        ))}
      </ul>
      )}

      {!pending && model.excluded.length > 0 && (
        <ul className="strip-excluded" aria-label="Tasmaga kirmagan nazoratlar">
          {model.excluded.map((x) => (
            <li key={x.id} className={`tag tag-${x.status}`}>
              <Swatch kind={x.status} />
              {x.label}: {STATUS[x.status].label}
            </li>
          ))}
        </ul>
      )}

      {legend && (
        <div className="strip-legend" aria-hidden="true">
          <span className="st st-ok"><Swatch kind="present" q={1} hatchId={hatchId} />Ishlaydi</span>
          <span className="st st-broken"><Swatch kind="present" q={0} hatchId={hatchId} />Ishlamaydi</span>
          <span className="st st-missing"><Swatch kind="missing" />Yo‘q</span>
        </div>
      )}
    </figure>
  );
}
