// ============================================================
// sergak-v2 modeli — frontend tomonidagi ma'lumotnoma.
//
// Og'irliklar, qatlam og'irliklari va chegaralarning yagona manbai —
// sergak/scoring.py (SERGAK_V2). Ular scripts/export_profile.py orqali
// src/generated/profile.json ga eksport qilinadi (CI eskirganini tekshiradi).
// Bu faylda faqat o'zbekcha yorliqlar qo'lda yoziladi.
//
// Frontend ballarni O'ZI hisoblamaydi: P, E, T, is_theater va breakdown
// backend javobidan olinadi. Bu yerdagi hisob faqat:
//   1) demo (mock) ma'lumotlarni yaratishda;
//   2) javobda `layers` maydoni bo'lmasa, qatlam kesimini findings'dan
//      ko'rsatish uchun ishlatiladi.
// Algoritm sergak/scoring.py (_score_layer, score_effectiveness) takrori;
// tests/scoring.test.js uni review/ dagi haqiqiy hisobotlar bilan solishtiradi.
// ============================================================

import PROFILE from './generated/profile.json';

const V2 = PROFILE['sergak-v2'];
export const V1_PROFILE = PROFILE['sergak-v1'];
export const RULES_VERSION = PROFILE.rules_version;

export const LAYERS = {
  browser: { label: 'Brauzer', short: 'BRW' },
  transport: { label: 'Transport', short: 'TRN' },
  email: { label: 'Email', short: 'EML' },
};

export const LAYER_ORDER = Object.keys(V2.layers);

const LABELS = {
  csp: 'Content-Security-Policy',
  clickjacking: 'Clickjacking himoyasi',
  cookies: 'Cookie bayroqlari',
  xcto: 'X-Content-Type-Options',
  referrer: 'Referrer-Policy',
  permissions: 'Permissions-Policy',
  coop: 'Cross-Origin-Opener-Policy',
  tls_cert: 'TLS sertifikati',
  tls_protocol: 'TLS protokoli',
  hsts: 'Strict-Transport-Security',
  https_redirect: 'HTTPS’ga yo‘naltirish',
  caa: 'CAA yozuvi',
  dmarc: 'DMARC',
  spf: 'SPF',
};

// check_id -> { layer, weight, label } — og'irlik profile.json dan
export const CONTROLS = Object.fromEntries(
  Object.entries(V2.layers).flatMap(([layer, checks]) =>
    Object.entries(checks).map(([id, weight]) => [id, { layer, weight, label: LABELS[id] || id }]))
);

export const CONTROL_ORDER = Object.keys(CONTROLS);

// Gigiyena: og'irlik olmaydi, faqat salbiy topilma sifatida ko'rsatiladi
const HYGIENE_LABELS = {
  disclosure: 'Versiya oshkor qilinishi',
  xxp: 'X-XSS-Protection',
};
export const HYGIENE = Object.fromEntries(
  V2.hygiene.map((id) => [id, { label: HYGIENE_LABELS[id] || id }])
);

export const LAYER_WEIGHTS = V2.layer_weights;

// Dastlabki chegaralar (kalibrlanadi)
export const THEATER_MIN_P = V2.theater_min_p;
export const THEATER_MIN_T = V2.theater_min_t;

export const STATUS = {
  ok:             { label: 'ishlaydi',          tone: 'ok' },
  misconfigured:  { label: 'nominal',           tone: 'theater' },
  missing:        { label: 'yo‘q',              tone: 'fail' },
  not_applicable: { label: 'taalluqli emas',    tone: 'info' },
  not_measured:   { label: 'o‘lchanmadi',       tone: 'unknown' },
};

export function controlLabel(id, fallback) {
  return CONTROLS[id]?.label || HYGIENE[id]?.label || fallback || id;
}

export function isPresent(f) {
  return f.status === 'ok' || f.status === 'misconfigured';
}

// ------------------------------------------------------------
// Qatlam bo'yicha P/E/T (backend `_score_layer` bilan bir xil):
// NOT_APPLICABLE va NOT_MEASURED maxrajga kirmaydi.
// ------------------------------------------------------------

const EXCLUDED = ['not_applicable', 'not_measured'];
const theaterIndex = (P, E) => (P > 0 ? (P - E) / P : null);
const indexById = (findings) => Object.fromEntries(findings.map((f) => [f.check_id, f]));

// Yaxlitlanmagan: { P, E, contrib } yoki null (qatlam taalluqli emas)
function rawLayer(layer, byId) {
  const applicable = Object.entries(V2.layers[layer])
    .filter(([id]) => byId[id] && !EXCLUDED.includes(byId[id].status));
  const total = applicable.reduce((a, [, w]) => a + w, 0);
  if (!total) return null;
  let p = 0, e = 0;
  const contrib = {};
  for (const [id, w] of applicable) {
    const f = byId[id];
    const q = f.quality || 0;
    if (isPresent(f)) p += w;
    e += w * q;
    if (isPresent(f) && q < 1) contrib[id] = (100 * w * (1 - q)) / total;
  }
  return { P: (100 * p) / total, E: (100 * e) / total, contrib };
}

function sortedRounded(obj) {
  return Object.fromEntries(
    Object.entries(obj).sort((a, b) => b[1] - a[1]).map(([k, v]) => [k, round1(v)])
  );
}

function layerScore(r) {
  const t = theaterIndex(r.P, r.E);
  return {
    P: round1(r.P), E: round1(r.E), T: t === null ? null : round2(t),
    breakdown: sortedRounded(r.contrib),
  };
}

export function scoreLayer(layer, findings) {
  const r = rawLayer(layer, indexById(findings));
  return r && layerScore(r);
}

export function layersFromReport(report) {
  const v2 = report.scores?.['sergak-v2'] || {};
  if (v2.layers) return v2.layers;
  return Object.fromEntries(
    LAYER_ORDER.map((l) => [l, scoreLayer(l, report.findings || [])])
  );
}

// Faqat demo ma'lumotlar uchun: umumiy v2 ball (backend score_effectiveness takrori)
export function scoreV2(findings) {
  const byId = indexById(findings);
  const active = LAYER_ORDER.map((l) => [l, rawLayer(l, byId)]).filter(([, r]) => r);
  const lw = active.reduce((a, [l]) => a + LAYER_WEIGHTS[l], 0) || 1;
  const P = active.reduce((a, [l, r]) => a + LAYER_WEIGHTS[l] * r.P, 0) / lw;
  const E = active.reduce((a, [l, r]) => a + LAYER_WEIGHTS[l] * r.E, 0) / lw;
  const T = theaterIndex(P, E);

  // Umumiy hissa = qatlam ichidagi hissa × qatlam ulushi; yig'indisi P−E ga teng
  const breakdown = {};
  for (const [l, r] of active) {
    for (const [id, c] of Object.entries(r.contrib)) breakdown[id] = c * (LAYER_WEIGHTS[l] / lw);
  }

  return {
    profile: 'sergak-v2',
    P: round1(P),
    E: round1(E),
    T: T === null ? null : round2(T),
    is_theater: T !== null && P >= THEATER_MIN_P && T >= THEATER_MIN_T,
    layers: Object.fromEntries(active.map(([l, r]) => [l, layerScore(r)])),
    breakdown: sortedRounded(breakdown),
    not_applicable: CONTROL_ORDER.filter((id) => byId[id]?.status === 'not_applicable'),
    not_measured: CONTROL_ORDER.filter((id) => byId[id]?.status === 'not_measured'),
    hygiene_issues: V2.hygiene
      .filter((id) => byId[id]?.status === 'misconfigured')
      .map((id) => `${byId[id].name} — ${(byId[id].observed || []).join(', ')}`),
  };
}

// Python round() bilan bir xil: float'ning aniq o'nlik qiymati bo'yicha, teng
// masofada juftga (31.25 -> 31.2). Math.round(x*10)/10 bu holatda 31.3 beradi.
export function pyRound(x, digits) {
  if (!Number.isFinite(x)) return x;
  const [ip, fp] = Math.abs(x).toFixed(100).split('.'); // toFixed — aniq yoyilma
  const rest = fp.slice(digits);
  let n = BigInt(ip + fp.slice(0, digits));
  const tie = rest[0] === '5' && /^0*$/.test(rest.slice(1));
  if (rest[0] > '5' || (rest[0] === '5' && !tie) || (tie && n % 2n === 1n)) n += 1n;
  const v = Number(n) / 10 ** digits;
  return x < 0 ? -v : v;
}

export const round1 = (x) => pyRound(x, 1);
export const round2 = (x) => pyRound(x, 2);

// /stats: research'da anonimlashtirilgan saytlar faqat jamlangan raqamlarda (n_anonymized)
export const ANON_NOTE = (n) =>
  `yana ${n} ta sayt mas’uliyatli oshkor qilish tamoyiliga ko‘ra faqat jamlangan ko‘rsatkichlarda`;

// /stats faqat bitta qoidalar versiyasi bo'yicha hisoblanadi; boshqa versiyadagi
// (yoki versiyasi noma'lum — sxema 0–2) saytlar soni n_other_rules da.
export const OTHER_RULES_NOTE = (n, version) =>
  `yana ${n} ta sayt boshqa qoidalar versiyasi (yoki noma’lum) bilan baholangan — ` +
  `bu statistika faqat ${version} bo‘yicha, ular kiritilmadi`;

export function fmtT(t) {
  return t === null || t === undefined ? '—' : t.toFixed(2);
}

export function median(arr) {
  const a = arr.filter((x) => x !== null && x !== undefined).sort((x, y) => x - y);
  if (!a.length) return null;
  const m = Math.floor(a.length / 2);
  return a.length % 2 ? a[m] : (a[m - 1] + a[m]) / 2;
}
