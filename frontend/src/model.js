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
// /health bilan solishtiriladi: hisobot sxemasi va sergak-api major.minor
export const SCHEMA_VERSION = PROFILE.schema_version;
export const API_COMPAT = PROFILE.api_compat;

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

// Holat yorliqlari. misconfigured q bo'yicha ikkiga bo'linadi (CLI'dagi
// [ ZAIF ] / [ XATO ] bilan bir xil): 0 < q < 1 — qisman, q = 0 — ishlamaydi.
export const STATUS = {
  ok:             { label: 'ishlaydi',          tone: 'ok' },
  partial:        { label: 'qisman',            tone: 'theater' },
  broken:         { label: 'ishlamaydi',        tone: 'theater' },
  missing:        { label: 'yo‘q',              tone: 'fail' },
  not_applicable: { label: 'taalluqli emas',    tone: 'info' },
  not_measured:   { label: 'o‘lchanmadi',       tone: 'unknown' },
};

export function statusKey(status, q) {
  if (status !== 'misconfigured') return status;
  return q > 0 ? 'partial' : 'broken';
}

export const THEATER_ZONE_LABEL =
  `Soxta xavfsizlik zonasidagi saytlar (P ≥ ${V2.theater_min_p}, T ≥ ${V2.theater_min_t})`;

// Sochilma diagramma: P va E bir xil saytlar bitta nuqtada — soni bilan.
export function groupPoints(sites) {
  const groups = new Map();
  for (const s of sites) {
    const k = `${s.P}|${s.E}`;
    if (!groups.has(k)) groups.set(k, { P: s.P, E: s.E, T: s.T, is_theater: s.is_theater, sites: [] });
    groups.get(k).sites.push(s);
  }
  return [...groups.values()].map((g) => ({
    ...g, n: g.sites.length, label: g.sites.length > 1 ? `×${g.sites.length}` : '',
    is_theater: g.sites.some((s) => s.is_theater),
  }));
}

// Host: "www." siz, kichik harflarda (sergak.sitekey bilan bir xil ma'noda).
export function hostKey(urlOrHost) {
  let h = String(urlOrHost || '').trim();
  try {
    h = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(h) ? h : `http://${h}`).hostname;
  } catch {
    return h.toLowerCase();
  }
  h = h.toLowerCase().replace(/\.$/, '');
  return h.startsWith('www.') ? h.slice(4) : h;
}

// Sana/vaqt: uz-UZ ko'rinishi (26.10.2026, 17:39), foydalanuvchining mahalliy
// vaqt zonasida. Intl'ning uz-UZ formati brauzerga qarab farq qiladi
// (26/10/2026, 2026-10-26), shuning uchun qo'lda yig'iladi.
export function formatDate(iso, { time = false } = {}) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  const p = (n) => String(n).padStart(2, '0');
  const date = `${p(d.getDate())}.${p(d.getMonth() + 1)}.${d.getFullYear()}`;
  return time ? `${date}, ${p(d.getHours())}:${p(d.getMinutes())}` : date;
}

// "P − E qayerdan kelyapti" bo'sh bo'lganda: P = 0 — hech narsa yo'q (himoya ham
// yo'q); aks holda mavjud nazoratlar to'liq ishlaydi.
export function breakdownEmptyText(v2) {
  return v2?.P === 0
    ? 'Hech qanday nazorat o‘rnatilmagan — himoya ham, soxta xavfsizlik ham yo‘q.'
    : 'Mavjud nazoratlarning hammasi to‘liq ishlaydi — soxta xavfsizlik yo‘q.';
}

// Sahifa ulanishi chipi: yakuniy sahifa HTTP bo'lsa — shifrlanmagan; aks holda
// sertifikat tekshiruvi natijasi (http_tls_verified).
export function pageFlag(report) {
  const finalUrl = report?.evidence?.final_url || report?.evidence?.url || '';
  if (/^http:/i.test(finalUrl)) return { ok: false, label: 'sahifa HTTP orqali (shifrlanmagan)' };
  return report?.http_tls_verified
    ? { ok: true, label: 'sertifikat tekshirildi' }
    : { ok: false, label: 'Sertifikat tekshiruvdan o‘tmadi' };
}

const REASON_TEXT = { refused: 'rad etildi', timeout: 'timeout', tls_error: 'TLS handshake xatosi' };
const reason = (r) => REASON_TEXT[r] || r;

// Skan tuzilmasi (rules-v2.1): asosiy o'lchov (https://<host>/; HTTPS ishlamasa —
// HTTP javobi), alohida HTTP tekshiruvi (faqat https_redirect uchun) va kiritilgan
// manzil. Eski hisobotda (sxema 0–3) probe/httpsError/requested — null.
export function scanStart(report) {
  const ev = report?.evidence || {};
  const probe = ev.http_probe;
  let probeText = null;
  if (probe) {
    const chain = (probe.chain || []).join(' → ');
    probeText = {
      redirect_https: `HTTP tekshiruvi: ${chain} — HTTPS'ga yo‘naltiradi`,
      content: `HTTP tekshiruvi: ${probe.url} kontent beradi (HTTP ${probe.status_code}) — HTTPS'ga yo‘naltirmaydi`,
      refused: `HTTP tekshiruvi: ${probe.url} javob bermadi (${reason('refused')})`,
      timeout: `HTTP tekshiruvi: ${probe.url} javob bermadi (${reason('timeout')})`,
      host_unreachable: `HTTP tekshiruvi: ${probe.url} — HTTP xizmati yetib bo‘lmaydi (host unreachable)`,
    }[probe.result] || `HTTP tekshiruvi xatosi: ${probe.error}`;
  }
  const he = ev.https_error;
  const downgrade = probe && !he && /^http:/i.test(ev.final_url || '');
  return {
    main: ev.url,
    probe: probeText,
    httpsError: he ? `HTTPS ishlamaydi (${reason(he.result)}) — asosiy o‘lchov HTTP javobidan`
      : downgrade ? `HTTPS'dan HTTP'ga yo‘naltiradi — sahifa ${ev.final_url} bo‘yicha baholandi` : null,
    requested: ev.requested_url ?? null,
    collectedAt: ev.collected_at ? formatDate(ev.collected_at, { time: true }) : null,
  };
}

// Mavjud (reused) natija yoki yakuniy manzil kiritilgan host'dan farq qilsa —
// foydalanuvchiga aniq ogohlantirish matni; aks holda null.
export function resultNotice(input, report, meta) {
  const finalUrl = report?.evidence?.final_url || report?.evidence?.url;
  const otherHost = finalUrl && hostKey(input) !== hostKey(finalUrl);
  if (!meta?.reused && !otherHost) return null;
  const parts = [];
  if (meta?.reused) {
    parts.push(`Bu shu sayt bo‘yicha mavjud natija (skan ${meta.created_at ? formatDate(meta.created_at, { time: true }) : 'yaqinda'} qilingan`
      + `${meta.requested_url ? `, kiritilgan manzil: ${meta.requested_url}` : ''}).`);
  }
  if (otherHost) {
    parts.push(`Yakuniy manzil boshqa: ${finalUrl} — siz kiritgan ${input} emas; natija shu manzildagi sahifa bo‘yicha.`);
  }
  return parts.join(' ');
}

// Yakuniy manzil kiritilgan host'dan farq qilsa — izoh (aks holda null).
export function otherHostText(input, report) {
  const finalUrl = report?.evidence?.final_url || report?.evidence?.url;
  if (!finalUrl || hostKey(input) === hostKey(finalUrl)) return null;
  return `Yakuniy manzil boshqa: ${finalUrl} — siz kiritgan ${input} emas; natija shu manzildagi sahifa bo‘yicha.`;
}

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

// ------------------------------------------------------------
// Himoya tasmasi: har bir bo'lak — bitta nazorat.
//   kenglik = qatlam ulushi × nazoratning qatlam ichidagi ulushi × 100
//           = (lw / Σ lw faol) × (w / Σ w taalluqli) × 100
// Og'irliklar faqat profile.json dan (LAYER_WEIGHTS, CONTROLS); maxraj backend
// (_score_layer, score_effectiveness) bilan bir xil: taalluqli emas va o'lchanmagan
// nazoratlar kenglik olmaydi va alohida teg sifatida qaytadi.
//   rangli (solid)  = kenglik × q          — yig'indisi E
//   shtrix (hatch)  = kenglik × (1 − q)    — faqat mavjud nazorat; rangli + shtrix = P
//   yo'q (missing)  = uzuq chiziq, kenglik bor, rangli ham shtrix ham 0
// Yaxlitlanmagan qiymatlar; ko'rsatiladigan P/E/T backend javobidan olinadi.
// ------------------------------------------------------------

const SHORT_LABELS = {
  csp: 'CSP', clickjacking: 'Clickjacking', cookies: 'Cookie', xcto: 'XCTO', referrer: 'Referrer',
  permissions: 'Permissions', coop: 'COOP', tls_cert: 'Sertifikat', tls_protocol: 'TLS', hsts: 'HSTS',
  https_redirect: 'HTTPS’ga', caa: 'CAA', dmarc: 'DMARC', spf: 'SPF',
};

export function shortLabel(id) {
  return SHORT_LABELS[id] || controlLabel(id);
}

export function stripModel(findings) {
  const byId = indexById(findings || []);
  const layers = LAYER_ORDER.map((layer) => {
    const applicable = Object.entries(V2.layers[layer])
      .filter(([id]) => byId[id] && !EXCLUDED.includes(byId[id].status));
    return { layer, applicable, total: applicable.reduce((a, [, w]) => a + w, 0) };
  }).filter((l) => l.total > 0);
  const lw = layers.reduce((a, l) => a + LAYER_WEIGHTS[l.layer], 0);

  const out = layers.map(({ layer, applicable, total }) => {
    const share = (100 * LAYER_WEIGHTS[layer]) / lw;
    const segments = applicable.map(([id, w]) => {
      const f = byId[id];
      const present = isPresent(f);
      const q = present ? Math.min(1, Math.max(0, f.quality || 0)) : 0;
      const width = (share * w) / total;
      return {
        id, label: controlLabel(id, f.name), short: shortLabel(id),
        status: statusKey(f.status, q), q, present,
        width, // butun tasmaga nisbatan, %
        inLayer: (100 * w) / total, // qatlam ichida, %
        solid: width * q,
        hatch: present ? width * (1 - q) : 0,
      };
    });
    return { layer, share, segments };
  });

  const excluded = CONTROL_ORDER
    .filter((id) => byId[id] && EXCLUDED.includes(byId[id].status))
    .map((id) => ({ id, label: controlLabel(id, byId[id].name), status: byId[id].status }));

  const sum = (k) => out.reduce((a, l) => a + l.segments.reduce((b, s) => b + s[k], 0), 0);
  return { layers: out, excluded, E: sum('solid'), P: sum('solid') + sum('hatch') };
}

// O'nlik vergul bilan (Figma: 87,5; 0,37). null/undefined — "—".
export function fmtNum(x, digits = 1) {
  if (x === null || x === undefined || !Number.isFinite(x)) return '—';
  return x.toFixed(digits).replace('.', ',').replace(/^-/, '−');
}

// ------------------------------------------------------------
// Hisobot sahifasi
// ------------------------------------------------------------

// Xulosa jumlasi (sahifa sarlavhasi): T — P dagi ishlamaydigan ulush.
export function summarySentence(v2) {
  if (!v2 || !v2.P) return 'Saytda o‘lchanadigan himoya nazorati topilmadi';
  if (v2.T === null || v2.T === undefined) return 'Himoya qanchalik ishlashini aniqlab bo‘lmadi';
  const pct = Math.round(v2.T * 100);
  if (pct <= 0) return 'Barcha mavjud himoya ishlaydi';     // design/SPEC.md
  if (pct >= 100) return 'Himoyaning hammasi faqat nomida bor';
  return `Himoyaning ${pct} foizi faqat nomida bor`;
}

// "Avval nimani tuzatish kerak": har bir nazorat tuzatilsa E necha ballga oshadi.
//   mavjud, q < 1  -> breakdown (P − E ga hissa, backend javobidan; bo'lmasa tasmadan)
//   yo'q           -> tasmadagi kengligi (to'liq o'rnatilsa E shuncha oshadi)
// Kamayish tartibida; teng bo'lsa — nazoratlar tartibida.
export function fixList(findings, v2) {
  const strip = stripModel(findings);
  const byId = indexById(findings || []);
  const items = strip.layers.flatMap((l) => l.segments)
    .filter((s) => !s.present || s.q < 1)
    .map((s) => ({
      id: s.id, label: s.label, kind: s.present ? 'hatch' : 'missing',
      gain: s.present ? (v2?.breakdown?.[s.id] ?? s.hatch) : s.width,
      recommendation: byId[s.id]?.recommendation || '',
    }));
  const order = Object.fromEntries(CONTROL_ORDER.map((id, i) => [id, i]));
  return items.filter((x) => x.gain > 0).sort((a, b) => b.gain - a.gain || order[a.id] - order[b.id]);
}

// "Server yuborgan qiymat": nazoratga tegishli HTTP sarlavhalari (evidence.headers —
// [nom, qiymat] juftlari). Sarlavhaga bog'lanmagan nazorat (TLS, DNS) — bo'sh ro'yxat.
const SENT_HEADERS = {
  csp: ['content-security-policy'],
  clickjacking: ['x-frame-options', 'content-security-policy'],
  cookies: ['set-cookie'],
  xcto: ['x-content-type-options'],
  referrer: ['referrer-policy'],
  permissions: ['permissions-policy'],
  coop: ['cross-origin-opener-policy'],
  hsts: ['strict-transport-security'],
  disclosure: ['server', 'x-powered-by'],
  xxp: ['x-xss-protection'],
};

export function sentHeaders(report, checkId) {
  const names = SENT_HEADERS[checkId];
  const headers = report?.evidence?.headers;
  if (!names || !Array.isArray(headers)) return [];
  return headers
    .filter((h) => Array.isArray(h) && names.includes(String(h[0]).toLowerCase()))
    .map(([k, v]) => `${k}: ${v}`);
}

// Nazoratning tasmadagi og'irligi (%), hamma nazorat taalluqli deb — Metodika va
// hisobot qatorlaridagi "og'irlik 12,5%".
export function nominalWeights() {
  const lw = Object.values(LAYER_WEIGHTS).reduce((a, b) => a + b, 0);
  return Object.fromEntries(LAYER_ORDER.map((layer) => {
    const total = Object.values(V2.layers[layer]).reduce((a, b) => a + b, 0);
    return [layer, {
      share: (100 * LAYER_WEIGHTS[layer]) / lw,
      controls: Object.entries(V2.layers[layer]).map(([id, w]) => ({
        id, label: controlLabel(id), weight: (100 * LAYER_WEIGHTS[layer] * w) / (lw * total),
      })),
    }];
  }));
}

// Anonimlashtirilgan saytlar alohida nuqta yoki qator sifatida hech qachon chiqmaydi —
// API ularni research ro'yxatiga qo'shmaydi, frontend ham qo'shimcha ravishda olib tashlaydi.
export function openSites(sites) {
  return (Array.isArray(sites) ? sites : []).filter((s) => s && s.anonymized !== true);
}
