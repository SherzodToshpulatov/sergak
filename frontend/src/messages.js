// Holat xabarlari — Figma "Mobil va holatlar" → "Holatlar va xabarlar" matnlari.
// Har biri: ohang (info | warn | error), sarlavha, matn va (bo'lsa) tugma.
// Sonlar (nechta nazorat o'lchanmadi va h.k.) hisobotdan hisoblanadi.
// API mijozini import qilmaydi: /hisobot (tarmoqsiz sahifa) ham shu faylni ishlatadi.

export const STATE = {
  waking: {
    tone: 'info', title: 'Server uyg‘onmoqda',
    text: 'Birinchi so‘rovga 30 soniyagacha javob berishi mumkin. Avtomatik qayta urinilmoqda.',
  },
  down: { tone: 'error', title: 'Server bilan aloqa yo‘q', text: 'Keyinroq sahifani yangilab ko‘ring.' },
  reused: {
    tone: 'info', title: 'Bu sayt yaqinda tekshirilgan',
    text: 'Mavjud natija ochildi. Skan vaqti hisobot boshida ko‘rsatilgan.',
  },
  otherHost: { tone: 'info', title: 'Yakuniy manzil boshqa' },
  incomplete: { tone: 'warn', text: 'Natijani boshqa saytlar bilan solishtirmang.', action: 'Qayta skan qilish' },
  tls: {
    tone: 'warn', title: 'Sertifikat tasdiqlanmadi',
    text: 'Sarlavhalar tasdiqlanmagan ulanish orqali o‘qildi. Avval sertifikatni tuzating.',
  },
  failed: {
    tone: 'error', title: 'Sayt javob bermadi',
    text: 'Manzil to‘g‘riligini va sayt brauzerda ochilishini tekshiring, keyin qayta urinib ko‘ring.',
    action: 'Qayta urinish',
  },
  rateLimit: {
    tone: 'error', title: 'Skanlar limiti tugadi',
    text: 'Birozdan keyin qayta urinib ko‘ring. Avvalgi hisobotlar havolasi ishlayveradi.',
  },
  notFound: {
    tone: 'error', title: 'Skan topilmadi', text: 'Havola noto‘g‘ri yoki bu natija ochiq emas.',
    action: 'Yangi skan boshlash',
  },
  pending: { tone: 'warn', title: 'Skan hali tugamadi', action: 'Qayta urinish' },
  unreachable: { tone: 'error', title: 'Server bilan aloqa yo‘q', action: 'Qayta urinish' },
  apiError: { tone: 'error', title: 'Skan bajarilmadi', action: 'Qayta urinish' },
  invalidFile: {
    tone: 'error', title: 'Bu fayl Sergak hisoboti emas',
    text: 'sergak buyrug‘i --json bilan chiqargan faylni tanlang.',
  },
  fileUnreadable: { tone: 'error', title: 'Faylni ochib bo‘lmadi' },
  newerSchema: {
    tone: 'warn', title: 'Hisobot yangiroq versiyada yaratilgan',
    text: 'Tanilgan maydonlar ko‘rsatildi, qolganlari tushib qolgan bo‘lishi mumkin.',
  },
  badAddress: 'Domenni nuqta bilan yozing, masalan example.uz',     // design/SPEC.md
  noAddress: 'Sayt manzilini kiriting, masalan: example.uz',
  emptyStats: {
    title: 'Hali natija yo‘q',
    text: 'Tadqiqot skanlari yuklangach, nazoratlar taqsimoti shu yerda chiqadi. '
      + 'Hozircha ochiq skanlarni ko‘rishingiz mumkin.',
    action: 'Ochiq skanlarni ko‘rish',
  },
  emptyPublic: { title: 'Hali natija yo‘q', text: 'Ochiq skanlar hali yo‘q.', action: 'Saytni skan qilish' },
  emptyRank: { title: 'Bu filtrlarga mos sayt yo‘q', action: 'Filtrlarni tozalash' },
};

// Skan xatosi (ApiError) -> holat. 'failed' — skan serverda yakunlandi, lekin sayt javob bermadi.
export function scanErrorState(e) {
  const status = e?.status;
  const message = String(e?.message || '');
  if (status === 429) return { ...STATE.rateLimit, key: 'rateLimit' };
  if (status === 404) return { ...STATE.notFound, key: 'notFound' };
  if (status === 408) return { ...STATE.pending, key: 'pending', text: message };
  if (status === 0 && message.startsWith('Server bilan aloqa yo‘q')) {
    return { ...STATE.unreachable, key: 'unreachable', text: message.replace(/^Server bilan aloqa yo‘q\.\s*/, '') };
  }
  if (e?.failed) return { ...STATE.failed, key: 'failed', detail: message || null };
  return { ...STATE.apiError, key: 'apiError', text: message || 'Noma’lum xato.' };
}

// Hisobot ogohlantirishlari: to'liq emas (N tasi o'lchanmadi) va sertifikat.
export function incompleteTitle(total, n) {
  return n ? `${total} nazoratdan ${n} tasi o‘lchanmadi` : 'Skan to‘liq emas';
}

export function tlsUnverified(report) {
  const finalUrl = report?.evidence?.final_url || report?.evidence?.url || '';
  return /^https:/i.test(finalUrl) && report?.http_tls_verified === false;
}
