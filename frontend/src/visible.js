// Ishonchsiz matnni KO'RSATISH uchun: boshqaruv (C0/C1, \n va \t dan tashqari), bidi va
// ko'rinmas format belgilari (U+202E, U+2066, U+200B, ...) ko'rinadigan `\uXXXX` shakliga
// keladi — matn yo'nalishini almashtirib chalg'itib bo'lmaydi.
//
// Faqat render paytida qo'llanadi: ma'lumot obyekti (yuklab olinadigan hisobot) o'zgarmaydi.
const INVISIBLE = new RegExp(
  '[\\u0000-\\u0008\\u000B-\\u001F\\u007F-\\u009F\\u00AD\\u061C\\u200B-\\u200F'
  + '\\u2028-\\u202E\\u2060-\\u2069\\uFEFF]', 'g');

export function visible(text) {
  return String(text).replace(INVISIBLE,
    (ch) => `\\u${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}`);
}

// Chuqur nusxa: satrlar (kalitlar ham) `visible()` dan o'tadi; asl obyektga tegilmaydi.
export function sanitize(value) {
  if (typeof value === 'string') return visible(value);
  if (Array.isArray(value)) return value.map(sanitize);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [visible(k), sanitize(v)]));
  }
  return value;
}
