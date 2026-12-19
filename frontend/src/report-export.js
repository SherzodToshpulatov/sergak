// Skan natijasini saqlash va ulashish — faqat brauzerda, serverga yangi so'rovsiz:
//   JSON  — joriy hisobot (Report.to_dict(), schema_version bilan) Blob orqali;
//   PDF   — chop etish ko'rinishi (index.css, @media print) va window.print();
//   havola — /skan/<scan_id> (sahifa natijani GET /scan/{id} bilan ochadi).
// Tashqi resurs yo'q: CSP o'zgarmaydi (blob: URL — yuklab olish navigatsiyasi,
// connect-src emas).
import { formatDate } from './model';

export const PRINT_NOTE = 'Passiv skan; natija ko‘rsatilgan vaqtdagi holatni aks ettiradi. sergak.dev';

function evaluatedUrl(report) {
  return report?.evidence?.final_url || report?.evidence?.url || '';
}

function validDate(iso) {
  const d = iso ? new Date(iso) : null;
  return d && !Number.isNaN(d.getTime()) ? d : null;
}

// sergak-<host>-<YYYY-MM-DD>.json: host — baholangan manzilniki (port bilan), sana —
// skan sanasi (mahalliy vaqt zonasida; dalilda bo'lmasa — bugun). [a-z0-9.-] dan
// boshqa belgilar (IPv6 qavslari va ikki nuqtalari, port ikki nuqtasi) — '_'.
export function reportFileName(report, now = new Date()) {
  let host = '';
  try {
    host = new URL(evaluatedUrl(report)).host;
  } catch {
    host = '';
  }
  host = host.toLowerCase().replace(/[^a-z0-9.-]/g, '_') || 'hisobot';
  const d = validDate(report?.evidence?.collected_at) || now;
  const p = (n) => String(n).padStart(2, '0');
  return `sergak-${host}-${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}.json`;
}

export function reportJson(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}

// deps — testlar uchun (document, URL); brauzerda standart obyektlar.
// body — asl fayl baytlari (/hisobot): berilsa, o'zgarishsiz (baytma-bayt) qaytariladi;
// aks holda hisobot obyekti (/skan: API'dan kelgan asl obyekt) JSON'ga yoziladi.
export function downloadReport(report, { doc = globalThis.document, url = globalThis.URL, body } = {}) {
  const blob = new Blob([body ?? reportJson(report)], { type: 'application/json' });
  const href = url.createObjectURL(blob);
  const a = doc.createElement('a');
  a.href = href;
  a.download = reportFileName(report);
  a.rel = 'noopener';
  doc.body.appendChild(a);
  a.click();
  doc.body.removeChild(a);
  setTimeout(() => url.revokeObjectURL(href), 0);
  return a.download;
}

export function scanPath(scanId) {
  return `/skan/${encodeURIComponent(scanId)}`;
}

export function scanLink(scanId, origin = globalThis.location?.origin || '') {
  return `${origin}${scanPath(scanId)}`;
}

// true — nusxalandi; false — clipboard yo'q yoki rad etildi (chaqiruvchi havolani
// matn sifatida ko'rsatadi).
export async function copyText(text, clipboard = globalThis.navigator?.clipboard) {
  if (!clipboard?.writeText) return false;
  try {
    await clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

// Skan vaqti uz-UZ ko'rinishida (formatDate: KK.OO.YYYY, SS:DD) va UTC farqi bilan —
// chop etilgan hujjat boshqa vaqt zonasida o'qilishi mumkin.
export function formatScanTime(iso) {
  const d = validDate(iso);
  if (!d) return '—';
  const off = -d.getTimezoneOffset();
  const sign = off >= 0 ? '+' : '−';
  const p = (n) => String(n).padStart(2, '0');
  return `${formatDate(iso, { time: true })} (UTC${sign}${p(Math.floor(Math.abs(off) / 60))}:${p(Math.abs(off) % 60)})`;
}

// Chop etilgan hisobot boshidagi ma'lumotlar: [yorliq, qiymat, mono?].
export function printMeta(report, meta, input) {
  const ev = report?.evidence || {};
  const requested = ev.requested_url || meta?.requested_url || input || '—';
  const versions = [`dvigatel ${report?.engine_version || '—'}`,
    `qoidalar ${report?.rules_version || 'noma’lum'}`];
  if (report?.analyzer_version && report.analyzer_version !== report.engine_version) {
    versions.push(`baholovchi ${report.analyzer_version}`);
  }
  return [
    ['Kiritilgan manzil', requested, true],
    ['Baholangan manzil', evaluatedUrl(report) || '—', true],
    ['Skan vaqti', formatScanTime(ev.collected_at || meta?.created_at), false],
    ['Skan joyi (vantage)', ev.vantage || '—', false],
    ['Versiyalar', `${versions.join(' · ')} · sxema ${report?.schema_version ?? '—'}`, true],
    ['scan_id', meta?.scan_id || '— (demo)', true],
  ];
}

// Chop etilgan sahifa oxiridagi izoh (Figma A4): versiyalar va skan raqami bilan.
export function printNote(report, meta) {
  const ver = [`sergak ${report?.engine_version || '—'}`, report?.rules_version || 'qoidalar noma’lum'];
  if (meta?.scan_id) ver.push(`skan ${meta.scan_id}`);
  return `${PRINT_NOTE.replace(/ sergak\.dev$/, '')} ${ver.join(', ')}. sergak.dev`;
}
