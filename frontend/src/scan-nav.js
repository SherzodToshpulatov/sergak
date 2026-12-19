// Skan sahifasi navigatsiyasi: hisobot ochiq turganda yangi skan va "orqaga".
//
// / va /skan/:id — bitta <Scan /> (holat saqlanadi). Brauzer tarixi yozuvining
// location.state i nima ko'rsatilishini aytadi:
//   { newScan }   — bo'sh forma, manzil maydoni fokusda ("Boshqa saytni skan qilish",
//                   yuqori paneldagi "Skan", jarayon va "Skan topilmadi" tugmalari);
//   { report: k } — scan_id siz (demo) hisobot; k — xotiradagi kesh kaliti;
//   { scanning }  — hisobotdan boshlangan yangi skan (natija shu yozuv o'rniga keladi).
// /skan/<id> ning o'zi hisobot yozuvi; kesh orqali "orqaga" qayta so'rovsiz ochiladi.

import { scanPath } from './report-export';

// Yangi skan: hisobot yozuvidan — push ("orqaga" hisobotga qaytaradi); bosh sahifa,
// jarayon yoki xato holatidagi / dan — replace (tarixda bo'sh forma takrorlanmaydi).
export function newScanTarget(location) {
  const st = location?.state || {};
  const onReport = location?.pathname !== '/' || Boolean(st.report);
  return { to: '/', state: { newScan: Date.now() }, replace: !onReport };
}

// / dagi yozuv nima ko'rsatadi: 'scanning' (start() boshqaradi), kesh hisobot yoki forma.
export function homeView(state, cache) {
  const st = state || {};
  if (st.scanning) return { kind: 'scanning' };
  if (st.report && cache?.has(st.report)) return { kind: 'report', key: st.report };
  return { kind: 'home', focus: Boolean(st.newScan) };
}

// Yangi skan natijasi: hisobotdan boshlangan bo'lsa ({scanning} yozuvi) — uning o'rniga,
// bosh sahifadan — yangi yozuv (orqaga — forma).
export function resultNav(state, scanId, localKey) {
  const replace = Boolean(state?.scanning);
  return scanId
    ? { to: scanPath(scanId), replace }
    : { to: '/', replace, state: { report: localKey } };
}
