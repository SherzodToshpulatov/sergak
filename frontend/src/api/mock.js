// ============================================================
// Demo (mock) ma'lumotlar — sergak-v2 formatida.
// Backend ulanmaganda interfeysni to'liq ko'rsatish uchun.
// Ballar model.js dagi backend algoritmi takroridan olinadi, shuning
// uchun P/E/T, breakdown va statistika bir-biriga mos keladi.
//
// MUHIM: bu raqamlar namunaviy — research natijasi EMAS.
// ============================================================

import {
  CONTROLS, CONTROL_ORDER, LAYER_ORDER, RULES_VERSION, V1_PROFILE, scoreV2, median, round1, round2,
} from '../model';

// ---------- Nazorat holatlari uchun shablonlar ----------
// O — to'liq ishlaydi (q=1), W — zaif (q=0.5), B — nominal/ishlamaydi (q=0),
// M — yo'q, N — taalluqli emas, U — o'lchanmadi

const T = {
  csp: {
    O: { obs: ["script-src 'self' 'nonce-…' 'strict-dynamic'; object-src 'none'"] },
    W: { obs: ["script-src 'self' 'unsafe-eval'"], iss: ["'unsafe-eval' ruxsat etilgan: eval orqali XSS mumkin"] },
    B: { obs: ["default-src * 'unsafe-inline'"], iss: ["'unsafe-inline' va '*' — CSP XSS’dan amalda himoya qilmaydi"] },
  },
  clickjacking: {
    O: { obs: ["frame-ancestors 'self'"] },
    W: { obs: ['X-Frame-Options: SAMEORIGIN (faqat bosh sahifada)'], iss: ['himoya redirect zanjirining hamma bosqichida emas'] },
    B: { obs: ['X-Frame-Options: ALLOW-FROM https://a.example'], iss: ['ALLOW-FROM eskirgan: zamonaviy brauzerlar uni e’tiborsiz qoldiradi'] },
  },
  cookies: {
    O: { obs: ['SESSID=[yashirilgan]; Secure; HttpOnly; SameSite=Lax'] },
    W: { obs: ['SESSID=[yashirilgan]; Secure; SameSite=Lax'], iss: ['HttpOnly yo‘q: XSS orqali sessiyani o‘g‘irlash mumkin'] },
    B: { obs: ['PHPSESSID=[yashirilgan]; SameSite=None'], iss: ['SameSite=None, lekin Secure yo‘q: brauzer cookie’ni rad etadi yoki himoyasiz yuboradi'] },
  },
  xcto: {
    O: { obs: ['nosniff'] },
    B: { obs: ['sniff'], iss: ['yagona to‘g‘ri qiymat — nosniff'] },
  },
  referrer: {
    O: { obs: ['strict-origin-when-cross-origin'] },
    B: { obs: ['unsafe-url'], iss: ['to‘liq URL (so‘rov parametrlari bilan) uchinchi tomonga yuboriladi'] },
  },
  permissions: {
    O: { obs: ['camera=(), microphone=(), geolocation=()'] },
    W: { obs: ['camera=()'], iss: ['faqat bitta funksiya cheklangan'] },
    B: { obs: ["camera 'none'"], iss: ['Feature-Policy sintaksisi: brauzer header’ni tushunmaydi'] },
  },
  coop: {
    O: { obs: ['same-origin'] },
    B: { obs: ['unsafe-none'], iss: ['unsafe-none — standart xatti-harakat, himoya bermaydi'] },
  },
  tls_cert: {
    O: { obs: ['zanjir to‘liq, 212 kun qoldi'] },
    W: { obs: ['oraliq sertifikat yuborilmagan (AIA orqali tiklandi)'], iss: ['zanjir to‘liq emas: ba’zi mijozlarda xato beradi'] },
    B: { obs: ['muddati o‘tgan'], iss: ['sertifikat muddati o‘tgan'] },
  },
  tls_protocol: {
    O: { obs: ['TLS 1.3, TLS 1.2'] },
    W: { obs: ['TLS 1.2, TLS 1.1, TLS 1.0'], iss: ['eskirgan TLS 1.0/1.1 hali yoqilgan'] },
    B: { obs: ['SSLv3 qo‘llab-quvvatlanadi'], iss: ['SSLv3 — POODLE'] },
  },
  hsts: {
    O: { obs: ['max-age=31536000; includeSubDomains'] },
    W: { obs: ['max-age=2592000'], iss: ['max-age bir yildan kam'] },
    B: { obs: ['max-age=0'], iss: ['max-age=0: HSTS o‘chirilgan'] },
  },
  https_redirect: {
    O: { obs: ['http:// → 301 → https://'] },
    B: { obs: ['http:// sahifa 200 bilan ochiladi'], iss: ['HTTP so‘rovi HTTPS’ga yo‘naltirilmaydi'] },
  },
  caa: {
    O: { obs: ['0 issue "letsencrypt.org"'] },
  },
  dmarc: {
    O: { obs: ['v=DMARC1; p=reject; rua=mailto:…'] },
    W: { obs: ['v=DMARC1; p=quarantine; pct=50'], iss: ['siyosat xatlarning faqat 50% iga qo‘llanadi'] },
    B: { obs: ['v=DMARC1; p=none; pct=10; sp=reject'], iss: ['p=none: asosiy domen uchun siyosat qo‘llanmaydi'] },
  },
  spf: {
    O: { obs: ['v=spf1 include:_spf.… -all'] },
    W: { obs: ['v=spf1 a mx'], iss: ['"all" mexanizmi yo‘q: natija neytral'] },
    B: { obs: ['v=spf1 … (11 ta DNS so‘rovi)'], iss: ['DNS so‘rovlar limiti oshgan (RFC 7208): SPF permerror'] },
  },
};

const META = {
  csp: { rec: "script-src 'self' 'nonce-…' 'strict-dynamic'; object-src 'none'; base-uri 'none'", cwe: 'CWE-79' },
  clickjacking: { rec: "frame-ancestors 'self' (yoki X-Frame-Options: DENY)", cwe: 'CWE-1021' },
  cookies: { rec: 'Secure; HttpOnly; SameSite=Lax', cwe: 'CWE-614' },
  xcto: { rec: 'nosniff', cwe: 'CWE-693' },
  referrer: { rec: 'strict-origin-when-cross-origin', cwe: 'CWE-200' },
  permissions: { rec: 'camera=(), microphone=(), geolocation=()', cwe: 'CWE-693' },
  coop: { rec: 'same-origin', cwe: 'CWE-1021' },
  tls_cert: { rec: 'to‘liq zanjir, avtomatik yangilanish', cwe: 'CWE-295' },
  tls_protocol: { rec: 'faqat TLS 1.2 va 1.3', cwe: 'CWE-326' },
  hsts: { rec: 'max-age=31536000; includeSubDomains', cwe: 'CWE-319' },
  https_redirect: { rec: 'HTTP → HTTPS 301 yo‘naltirish', cwe: 'CWE-319' },
  caa: { rec: 'CAA yozuvida ruxsat etilgan CA’larni ko‘rsatish', cwe: 'CWE-295' },
  dmarc: { rec: 'v=DMARC1; p=reject (yoki p=quarantine; pct=100)', cwe: 'CWE-290' },
  spf: { rec: 'v=spf1 … -all', cwe: 'CWE-290' },
};

const Q = { O: 1, W: 0.5, B: 0 };

function finding(id, code) {
  const base = {
    check_id: id,
    name: CONTROLS[id].label,
    recommendation: META[id].rec,
    cwe: META[id].cwe,
    owasp: 'ASVS V14.4',
    observed: [],
    issues: [],
    quality: 0,
  };
  if (code === 'M') return { ...base, status: 'missing', issues: ['nazorat topilmadi'] };
  if (code === 'N') return { ...base, status: 'not_applicable', issues: ['saytga taalluqli emas (masalan, cookie yuborilmaydi)'] };
  if (code === 'U') return { ...base, status: 'not_measured', issues: ['o‘lchab bo‘lmadi: ulanish xatosi (xavfsizlik nuqsoni sifatida baholanmaydi)'] };
  const tpl = T[id][code] || T[id].O;
  return {
    ...base,
    status: Q[code] === 1 ? 'ok' : 'misconfigured',
    quality: Q[code],
    observed: tpl.obs || [],
    issues: tpl.iss || [],
  };
}

function hygiene(disclosure, xxp) {
  return [
    {
      check_id: 'disclosure', name: 'Versiya oshkor qilinishi', quality: 0,
      status: disclosure === 'B' ? 'misconfigured' : 'ok',
      observed: disclosure === 'B' ? ['Server: Apache/2.4.41 (Ubuntu)', 'X-Powered-By: PHP/7.4.3'] : [],
      issues: disclosure === 'B' ? ['dasturiy ta’minot versiyasi oshkor'] : [],
      recommendation: 'server_tokens off; X-Powered-By’ni o‘chirish', cwe: 'CWE-200', owasp: '',
    },
    {
      check_id: 'xxp', name: 'X-XSS-Protection', quality: 0,
      status: xxp === 'B' ? 'misconfigured' : xxp === 'M' ? 'missing' : 'ok',
      observed: xxp === 'B' ? ['X-XSS-Protection: 1'] : xxp === 'O' ? ['X-XSS-Protection: 0'] : [],
      issues: xxp === 'B' ? ['"1" mode=block’siz: eskirgan filtr yon ta’sirlar keltirib chiqaradi'] : [],
      recommendation: '0 yoki header’ni umuman yubormaslik', cwe: 'CWE-693', owasp: '',
    },
  ];
}

// sergak-v1 (Sₙ): og'irliklar va jarima profile.json dan
function scoreV1(byId, xfoCode, xxpCode) {
  const w = V1_PROFILE.weights;
  const st = {
    csp: byId.csp.status, hsts: byId.hsts.status, xcto: byId.xcto.status,
    xfo: xfoCode === 'M' ? 'missing' : xfoCode === 'O' ? 'ok' : 'misconfigured',
    xxp: xxpCode === 'M' ? 'missing' : xxpCode === 'O' ? 'ok' : 'misconfigured',
  };
  let pts = 0; const missing = [], mis = [];
  for (const [k, v] of Object.entries(w)) {
    if (st[k] === 'missing' || st[k] === 'not_measured') { missing.push(k); continue; }
    pts += v;
    if (st[k] === 'misconfigured') mis.push(k);
  }
  return {
    profile: 'sergak-v1', sn: pts - V1_PROFILE.misconfig_penalty * mis.length,
    present_points: pts, n: mis.length, missing, misconfigured: mis, not_measured: [],
  };
}

// ---------- Namunaviy saytlar ----------
// Nomlar to'qima (.example — RFC 2606 zaxira domeni): haqiqiy tashkilotlarga
// soxta ball yopishtirilmasin.
// tartib: csp clk cookie xcto ref perm coop | cert proto hsts redir caa | dmarc spf
const SITES = [
  ['tolov-a.example','Fintex',     false, 'OOOOOWO OOOOO OO', 'O', 'A'],
  ['tolov-b.example','Fintex',     false, 'WOOOOMM OOOOM OO', 'O', 'O'],
  ['bank-c.example', 'Fintex',     false, 'WOWOOMM OOWOM OO', 'B', 'A'],
  ['davlat-d.example','Davlat',     false, 'WOOOOMM OOOOO OO', 'O', 'A'],
  ['G1',            'Davlat',     true,  'BBWOBBM OOBOM BW', 'B', 'B'],
  ['G2',            'Davlat',     true,  'MMBMMMM OWMBM MO', 'B', 'A'],
  ['talim-e.example',"Ta'lim",     false, 'OONOOMM OOOOM WO', 'O', 'A'],
  ['T1',            "Ta'lim",     true,  'MMMMMMM BWMBM MM', 'B', 'A'],
  ['T2',            "Ta'lim",     true,  'MBNOMMM OWMOM MO', 'B', 'B'],
  ['E1',            'E-commerce', true,  'BBBOBBB OWBOM BO', 'B', 'B'],
  ['E2',            'E-commerce', true,  'MOBOMMM OWMOM MW', 'B', 'A'],
  ['E3',            'E-commerce', true,  'BOWBMMM OOWOM BO', 'O', 'B'],
  ['M1',            'Media',      true,  'BBBBBBM OOWOM BW', 'B', 'B'],
  ['M2',            'Media',      true,  'MOBMMMM UUMOM MO', 'B', 'A'],
  ['M3',            'Media',      true,  'WOWOMMM OOWOM WO', 'O', 'O'],
];

const DAY = 86400000;
const ENGINE_VERSION = '0.4.1';

function buildReport(host, codes, disc, xxp, idx = 0) {
  const flat = codes.replace(/\s+/g, '');
  const findings = CONTROL_ORDER.map((id, i) => finding(id, flat[i]));
  const byId = Object.fromEntries(findings.map((f) => [f.check_id, f]));
  const all = [...findings, ...hygiene(disc, xxp)];
  const notMeasured = findings.some((f) => f.status === 'not_measured');
  const collectedAt = new Date(Date.now() - (20 - idx) * DAY).toISOString();
  return {
    schema_version: 4,
    engine_version: ENGINE_VERSION,
    valid: true,
    complete: !notMeasured,
    http_tls_verified: !notMeasured,
    rules_version: RULES_VERSION,
    analyzer_version: ENGINE_VERSION,
    analyzed_at: collectedAt,
    reanalyzed: false,
    evidence: {
      collected_at: collectedAt,
      url: `https://${host}/`,               // rules-v2.1: asosiy o'lchov https://<host>/
      final_url: `https://${host}/`,
      redirect_chain: [`https://${host}/`],
      requested_url: host,
      http_probe: {
        url: `http://${host}/`, result: 'redirect_https',
        chain: [`http://${host}/`, `https://${host}/`], status_code: null, error: null,
      },
      https_error: null,
    },
    findings: all,
    scores: {
      'sergak-v2': scoreV2(all),
      'sergak-v1': scoreV1(byId, flat[1], xxp),
    },
  };
}

const REPORTS = SITES.map(([host, sector, anon, codes, disc, xxp], i) => ({
  site: host,
  anonymized: anon,
  sector,
  report: buildReport(anon ? `${host.toLowerCase()}.example` : host, codes, disc, xxp, i),
}));

// ---------- GET /stats ----------

export function mockStats(pool = 'research') {
  const rows = REPORTS.filter((r) => r.report.valid);
  const complete = rows.filter((r) => r.report.complete);

  const per_control = CONTROL_ORDER.map((id) => {
    // API kabi: faqat to'liq o'lchangan hisobotlar (n = n_complete)
    const c = { check_id: id, layer: CONTROLS[id].layer, n: complete.length,
      ok: 0, misconfigured: 0, missing: 0, not_applicable: 0, not_measured: 0 };
    for (const r of complete) {
      const f = r.report.findings.find((x) => x.check_id === id);
      c[f.status] += 1;
    }
    return c;
  });

  const v2 = (r) => r.report.scores['sergak-v2'];
  const r1 = (x) => (x === null ? null : round1(x));
  const r2 = (x) => (x === null ? null : round2(x));

  const layers = LAYER_ORDER.map((l) => ({
    layer: l,
    median_P: r1(median(complete.map((r) => v2(r).layers[l]?.P))),
    median_E: r1(median(complete.map((r) => v2(r).layers[l]?.E))),
    median_T: r2(median(complete.map((r) => v2(r).layers[l]?.T))),
  }));

  const sectors = [...new Set(rows.map((r) => r.sector))];
  const by_sector = sectors.map((s) => {
    const list = complete.filter((r) => r.sector === s);
    return {
      sector: s,
      n: list.length,
      median_P: r1(median(list.map((r) => v2(r).P))),
      median_E: r1(median(list.map((r) => v2(r).E))),
      median_T: r2(median(list.map((r) => v2(r).T))),
      theater_share: list.length ? round2(list.filter((r) => v2(r).is_theater).length / list.length) : null,
    };
  });

  // M1: research — faqat ochiq saytlar; anonimlashtirilganlar faqat jamlangan
  // raqamlarda. M2: public — alohida saytlar yo'q.
  const sites = pool !== 'research' ? [] : complete.filter((r) => !r.anonymized).map((r) => ({
    site: r.site,
    anonymized: r.anonymized,
    sector: r.sector,
    complete: r.report.complete,
    P: v2(r).P, E: v2(r).E, T: v2(r).T,
    is_theater: v2(r).is_theater,
    sn_v1: r.report.scores['sergak-v1'].sn,
    scanned_at: r.report.evidence.collected_at,
  }));

  return {
    pool,
    rules_version: RULES_VERSION,
    n_sites: REPORTS.length,
    n_valid: rows.length,
    n_complete: complete.length,
    n_anonymized: complete.filter((r) => r.anonymized).length,
    n_other_rules: 0,
    summary: {
      median_P: round1(median(complete.map((r) => v2(r).P))),
      median_E: round1(median(complete.map((r) => v2(r).E))),
      median_T: round2(median(complete.map((r) => v2(r).T))),
      theater_share: round2(complete.filter((r) => v2(r).is_theater).length / complete.length),
    },
    per_control,
    layers,
    by_sector,
    sites,
  };
}

// ---------- POST /scan + GET /scan/{id} ----------

export function mockScanReport(url) {
  const host = url.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  // Demo: "soxta xavfsizlik" holatini ko'rsatadigan namunaviy hisobot
  const report = buildReport(host, 'BOBOBWM OWBOM BW', 'B', 'B', 20);
  report.evidence.requested_url = url;
  return report;
}
