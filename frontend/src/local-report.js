// ============================================================
// Lokal hisobot ko'ruvchi (/hisobot) — mantiq qismi.
//
// CLI chiqargan JSON (`sergak passive --json` yoki `sergak active --json`) FAQAT
// brauzerda o'qiladi: File.text() -> JSON.parse -> tekshiruv. Bu modul tarmoqqa
// chiqmaydi (fetch/XHR/api mijozi import qilinmaydi) — tests/local-report.test.jsx.
//
// Fayl — ishonchsiz kirish (boshqa odam yuborgan hisobot ham ochilishi mumkin):
//   * shakl tekshiriladi, render'ni yiqitadigan turlar me'yorlashtiriladi;
//   * boshqaruv va bidi belgilari (U+202E ...) FAQAT render paytida ko'rinadigan
//     `\uXXXX` shakliga keladi (src/visible.js); bu yerda ma'lumot o'zgartirilmaydi va
//     asl baytlar saqlanadi — "JSON yuklab olish" faylni baytma-bayt qaytaradi;
//   * qiymatlar faqat React matn tuguni sifatida chiqadi (pages/LocalReport.jsx).
// ============================================================
import { SCHEMA_VERSION } from './model';
import { sanitize, visible } from './visible';

export { sanitize, visible };

export const MAX_FILE_BYTES = 5 * 1024 * 1024;
export const CLIP = 160;                       // uzun qiymat shu belgidan keyin qisqartiriladi
export const ACTIVE_RULES_RE = /^active-rules-v\d+$/;

export const MSG_NOT_SENT = 'Fayl serverga yuborilmaydi: u faqat shu brauzerda o‘qiladi '
  + 'va sahifa yopilganda unutiladi.';

// code: 'invalid' — fayl Sergak hisoboti emas yoki buzilgan; 'io' — faylni o'qib bo'lmadi
// (tanlanmadi, juda katta, o'qish xatosi). Sahifa sarlavhasi shunga qarab tanlanadi.
export class ReportError extends Error {
  constructor(message, code = 'invalid') {
    super(message);
    this.code = code;
  }
}

// Qisqartirish: kod nuqtalari bo'yicha (surrogat juftini bo'lmaydi).
export function clip(text, limit = CLIP) {
  const chars = Array.from(String(text ?? ''));
  if (chars.length <= limit) return { text: chars.join(''), clipped: false, length: chars.length };
  return { text: chars.slice(0, limit).join(''), clipped: true, length: chars.length };
}

const isObj = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const str = (v) => (v == null ? '' : typeof v === 'string' ? v : JSON.stringify(v));
const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
const strList = (v) => (Array.isArray(v) ? v.map(str) : []);

function finding(f, where) {
  if (!isObj(f) || typeof f.check_id !== 'string' || !f.check_id) {
    throw new ReportError(`Yaroqsiz hisobot: ${where} ichida check_id yo‘q yozuv bor.`);
  }
  return {
    ...f,
    name: str(f.name),
    status: str(f.status),
    quality: num(f.quality),
    observed: strList(f.observed),
    issues: strList(f.issues),
    recommendation: str(f.recommendation),
    cwe: str(f.cwe),
    owasp: str(f.owasp),
  };
}

function findings(list, where, { required = true } = {}) {
  if (list == null && !required) return [];
  if (!Array.isArray(list)) throw new ReportError(`Yaroqsiz hisobot: ${where} ro‘yxat emas.`);
  return list.map((f) => finding(f, where));
}

function passive(doc) {
  const version = doc.schema_version ?? 0;          // sxema 0 da maydon yo'q
  if (!Number.isInteger(version) || version < 0) {
    throw new ReportError(visible(`Sxema versiyasi tanilmadi: schema_version = ${JSON.stringify(doc.schema_version)}.`));
  }
  const v2 = isObj(doc.scores) ? doc.scores['sergak-v2'] : null;
  if (!isObj(v2) || !['P', 'E'].every((k) => typeof v2[k] === 'number' && Number.isFinite(v2[k]))) {
    throw new ReportError('Yaroqsiz passiv hisobot: scores["sergak-v2"] (P, E) topilmadi.');
  }
  const warnings = [];
  if (version > SCHEMA_VERSION) {
    warnings.push(`Hisobot sxemasi ${version}, bu sahifa ${SCHEMA_VERSION} gacha biladi — `
      + 'ba’zi maydonlar ko‘rsatilmasligi yoki noto‘g‘ri talqin qilinishi mumkin.');
  }
  const v1 = doc.scores['sergak-v1'];
  const report = {
    rules_version: null,
    ...doc,
    engine_version: str(doc.engine_version),
    valid: Boolean(doc.valid),
    complete: Boolean(doc.complete),
    evidence: isObj(doc.evidence) ? doc.evidence : {},
    findings: findings(doc.findings, 'findings'),
    scores: {
      ...doc.scores,
      'sergak-v2': {
        ...v2,
        T: typeof v2.T === 'number' && Number.isFinite(v2.T) ? v2.T : null,
        is_theater: Boolean(v2.is_theater),
        not_measured: strList(v2.not_measured),
        breakdown: Object.fromEntries(Object.entries(isObj(v2.breakdown) ? v2.breakdown : {})
          .filter(([, v]) => typeof v === 'number' && Number.isFinite(v))),
      },
      'sergak-v1': isObj(v1)
        ? { ...v1, sn: num(v1.sn), n: num(v1.n), misconfigured: strList(v1.misconfigured) }
        : undefined,
    },
  };
  return { kind: 'passive', report, warnings };
}

function active(doc) {
  for (const k of ['plugin_version', 'active_rules_version']) {
    if (typeof doc[k] !== 'string' || !doc[k]) {
      throw new ReportError(`Yaroqsiz aktiv hisobot: ${k} yo‘q.`);
    }
  }
  const warnings = [];
  if (!ACTIVE_RULES_RE.test(doc.active_rules_version)) {
    warnings.push(`Aktiv qoidalar versiyasi tanilmadi (${doc.active_rules_version}) — `
      + 'hisobot boshqa formatda bo‘lishi mumkin.');
  }
  if (doc.schema_version !== undefined) {
    warnings.push(`Aktiv hisobotda schema_version = ${JSON.stringify(doc.schema_version)}: `
      + 'bu sahifa sxemasiz (0.11.x) formatni biladi — ba’zi maydonlar ko‘rsatilmasligi mumkin.');
  }
  const target = isObj(doc.target) ? doc.target : {};
  const cov = isObj(doc.coverage) ? doc.coverage : null;
  const ev = isObj(doc.active) ? doc.active : {};
  const scope = isObj(ev.scope) ? ev.scope : {};
  const budget = isObj(ev.budget) ? ev.budget : null;
  const report = {
    plugin_version: doc.plugin_version,
    rules_version: str(doc.rules_version),
    active_rules_version: doc.active_rules_version,
    target: { requested: str(target.requested), host: str(target.host), port: str(target.port) },
    complete: Boolean(doc.complete),
    stop_reason: str(doc.stop_reason),
    scope: {
      hosts: strList(scope.hosts),
      wildcards: strList(scope.wildcards),
      allow_private: Boolean(scope.allow_private),
    },
    budget: budget && {
      used: num(budget.used), limit: num(budget.limit), rate: num(budget.rate), timeout: num(budget.timeout),
    },
    probes: Array.isArray(ev.probes) ? ev.probes.length : 0,
    coverage: cov && {
      label: str(cov.label) || 'T_cov(page)',
      value: typeof cov.t_cov_page === 'number' && Number.isFinite(cov.t_cov_page) ? cov.t_cov_page : null,
      E: typeof cov.E === 'number' ? cov.E : null,
      E_act: typeof cov.E_act === 'number' ? cov.E_act : null,
      reason: str(cov.reason),
      variants: num(cov.variants),
      c: Object.entries(isObj(cov.c) ? cov.c : {}).filter(([, v]) => isObj(v))
        .map(([id, v]) => ({ id, c: num(v.c), measured: num(v.measured), consistent: num(v.consistent) })),
    },
    a0: findings(doc.findings, 'findings'),
    a1: findings(doc.a1_findings, 'a1_findings', { required: false }),
    a2: findings(doc.a2_findings, 'a2_findings', { required: false }).map((f) => ({
      ...f,
      confidence: f.confidence == null ? null : str(f.confidence),
      hits: hits(f),
    })),
  };
  return { kind: 'active', report, warnings };
}

// A2 strukturaviy tafsiloti: {parameter, url, confidence, detail} — check turiga qarab.
const HIT_LISTS = [
  ['reflections', (h) => `kontekst: ${str(h.context)}`],
  ['injections', (h) => [`usul: ${strList(h.methods).join(', ') || '—'}`, h.db ? `DB: ${str(h.db)}` : '']
    .filter(Boolean).join(' · ')],
  ['redirects', (h) => `mexanizm: ${str(h.mechanism)}`],
  ['traversals', (h) => `imzo: ${str(h.signature)}`],
  ['commands', (h) => `variant: ${str(h.variant)}`],
];

function hits(f) {
  const out = [];
  for (const [key, detail] of HIT_LISTS) {
    if (!Array.isArray(f[key])) continue;
    for (const h of f[key].filter(isObj)) {
      out.push({
        parameter: str(h.parameter), url: str(h.url),
        confidence: h.confidence == null ? null : str(h.confidence), detail: detail(h),
      });
    }
  }
  return out;
}

// Matn -> {kind: 'passive' | 'active', report, warnings}; yaroqsiz bo'lsa — ReportError.
export function parseReport(text) {
  let raw;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new ReportError('Fayl JSON emas: uni o‘qib bo‘lmadi. `sergak passive --json` yoki '
      + '`sergak active --json` chiqargan faylni tanlang.');
  }
  if (!isObj(raw)) throw new ReportError('Yaroqsiz fayl: JSON obyekt emas — bu Sergak hisoboti emas.');
  const doc = raw;
  if ('scores' in doc) return passive(doc);
  if ('active_rules_version' in doc || 'plugin_version' in doc) return active(doc);
  throw new ReportError('Bu Sergak hisoboti emas: na passiv (scores, schema_version), '
    + 'na aktiv (plugin_version, active_rules_version) hisobot belgilari topildi.');
}

// File/Blob -> parseReport natijasi + bytes (asl fayl). Faqat brauzer xotirasida.
export async function readReportFile(file) {
  if (!file) throw new ReportError('Fayl tanlanmadi.', 'io');
  if (file.size > MAX_FILE_BYTES) {
    throw new ReportError(`Fayl juda katta (${(file.size / 1048576).toFixed(1)} MB): `
      + `chegara ${MAX_FILE_BYTES / 1048576} MB.`, 'io');
  }
  let bytes;
  try {
    bytes = new Uint8Array(await file.arrayBuffer());
  } catch {
    throw new ReportError('Faylni o‘qib bo‘lmadi.', 'io');
  }
  // bytes — asl fayl (yuklab olish uchun, o'zgarishsiz); matn faqat tahlil uchun.
  return { ...parseReport(new TextDecoder('utf-8').decode(bytes)), bytes };
}

// /hisobot — API'siz ishlaydigan sahifa: /health so'ralmaydi, aloqa bannerlari chiqmaydi.
export function isLocalRoute(pathname) {
  return /^\/hisobot(\/|$)/.test(String(pathname || ''));
}
