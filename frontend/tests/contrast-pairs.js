// WCAG AA kontrast juftliklari — index.css da haqiqatan ishlatilgan oldingi/orqa fon
// birikmalari. tokens.test.js ikkala mavzuda tekshiradi; jadval ham shu ro'yxatdan.
//   [oldingi, orqa, minimal nisbat, qayerda]
//   4.5 — matn (WCAG 1.4.3); 3 — grafik, chegara, belgi, fokus (WCAG 1.4.11)

export const TEXT = 4.5;
export const UI = 3;

export const PAIRS = [
  // matn
  ['matn-asosiy', 'fon-sahifa', TEXT, 'asosiy matn'],
  ['matn-asosiy', 'fon-sirt', TEXT, 'asosiy matn, maydon matni'],
  ['matn-asosiy', 'fon-sirt-2', TEXT, 'kod bloki, tanlagich'],
  ['matn-asosiy', 'urgu-yumshoq', TEXT, 'ma’lumot xabari sarlavhasi'],
  ['matn-asosiy', 'ogohlantirish-fon', TEXT, 'ogohlantirish sarlavhasi'],
  ['matn-asosiy', 'nominal-yumshoq', TEXT, 'xato xabari sarlavhasi'],
  ['matn-ikkinchi', 'fon-sahifa', TEXT, 'izohlar'],
  ['matn-ikkinchi', 'fon-sirt', TEXT, 'izohlar, panel havolalari'],
  ['matn-ikkinchi', 'fon-sirt-2', TEXT, '"taalluqli emas" tegi'],
  ['matn-ikkinchi', 'urgu-yumshoq', TEXT, 'ma’lumot xabari matni'],
  ['matn-ikkinchi', 'ogohlantirish-fon', TEXT, 'ogohlantirish matni'],
  ['matn-ikkinchi', 'nominal-yumshoq', TEXT, 'xato xabari matni'],
  ['matn-yordamchi', 'fon-sahifa', TEXT, 'tartib raqami'],
  ['matn-yordamchi', 'fon-sirt', TEXT, 'placeholder'],
  ['urgu-asosiy', 'fon-sahifa', TEXT, '"ishlaydi", havola, E'],
  ['urgu-asosiy', 'fon-sirt', TEXT, '"ishlaydi", havola, E'],
  ['urgu-asosiy', 'urgu-yumshoq', TEXT, 'matnli tugma (ustida)'],
  ['urgu-bosilgan', 'fon-sirt', TEXT, 'ikkinchi tugma matni'],
  ['urgu-bosilgan', 'urgu-yumshoq', TEXT, 'ikkinchi tugma (ustida)'],
  ['urgu-ustida', 'urgu-asosiy', TEXT, 'asosiy tugma'],
  ['urgu-ustida', 'urgu-bosilgan', TEXT, 'asosiy tugma (ustida)'],
  ['nominal-asosiy', 'fon-sahifa', TEXT, 'T ≥ 0,30, "ishlamaydi"'],
  ['nominal-asosiy', 'fon-sirt', TEXT, 'maydon xatosi izohi'],
  ['nominal-asosiy', 'nominal-yumshoq', TEXT, 'muammo matni'],
  ['ogohlantirish-matn', 'fon-sahifa', TEXT, '"o‘lchanmadi" holati'],
  ['ogohlantirish-matn', 'fon-sirt', TEXT, '"o‘lchanmadi" holati'],
  ['ogohlantirish-matn', 'ogohlantirish-fon', TEXT, '"o‘lchanmadi" tegi'],
  // grafik, chegara, belgi
  ['chiziq-kuchli', 'fon-sahifa', UI, '"yo‘q" uzuq chiziq'],
  ['chiziq-kuchli', 'fon-sirt', UI, 'maydon chegarasi, uzuq chiziq, almashtirgich'],
  ['urgu-asosiy', 'fon-sahifa', UI, 'tasma to‘liq qismi, nuqtalar'],
  ['urgu-asosiy', 'fon-sirt', UI, 'tasma, faol havola osti, maydon fokusi'],
  ['nominal-asosiy', 'nominal-yumshoq', UI, 'shtrix chizig‘i, xato belgisi'],
  ['nominal-asosiy', 'fon-sahifa', UI, 'zona chegarasi, kvadrat nuqta'],
  ['urgu-bosilgan', 'urgu-yumshoq', UI, 'ma’lumot belgisi'],
  ['ogohlantirish-matn', 'ogohlantirish-fon', UI, 'ogohlantirish belgisi, "o‘lchanmadi" namunasi'],
  ['matn-asosiy', 'fon-sahifa', UI, 'fokus halqasi'],
  ['matn-asosiy', 'fon-sirt', UI, 'fokus halqasi'],
];
