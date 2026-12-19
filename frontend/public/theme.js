/* Sergak: tanlangan mavzuni birinchi bo'yalishdan oldin qo'llash (miltillamasin).
   <head> boshida, defer/async'siz yuklanadi; tashqi fayl — CSP (script-src 'self')
   inline skriptga ruxsat bermaydi. Faqat 'light' | 'dark' qabul qilinadi, boshqa
   qiymat e'tiborsiz; tanlov yo'q bo'lsa — CSS prefers-color-scheme.
   Kalit src/theme.js dagi THEME_KEY bilan bir xil (testda tekshiriladi). */
(function () {
  try {
    var t = window.localStorage.getItem('sergak-theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch (e) {
    /* localStorage yopiq (masalan, cookie'lar bloklangan) — tizim sozlamasi */
  }
})();
