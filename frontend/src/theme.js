// Mavzu: standart — tizim sozlamasi (index.css dagi prefers-color-scheme, skriptsiz).
// Foydalanuvchi tanlasa — localStorage ga yoziladi va <html data-theme> orqali
// qo'llanadi. CSP inline skriptga ruxsat bermaydi: tanlov birinchi bo'yalishdan oldin
// tashqi public/theme.js (<head> boshida, sinxron) bilan, keyin yana asosiy modul
// ishga tushishi bilan (main.jsx, render'dan oldin) qo'llanadi. Chop etishda tungi
// tokenlar umuman ishlamaydi (ular faqat @media screen ichida).

export const THEME_KEY = 'sergak-theme';
const THEMES = ['light', 'dark'];

const storage = () => {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null; // masalan, cookie'lar bloklangan — localStorage'ga murojaatning o'zi xato
  }
};

export function readStoredTheme(store = storage()) {
  try {
    const v = store?.getItem(THEME_KEY);
    return THEMES.includes(v) ? v : null;
  } catch {
    return null;
  }
}

export function storeTheme(theme, store = storage()) {
  try {
    if (THEMES.includes(theme)) store?.setItem(THEME_KEY, theme);
    else store?.removeItem(THEME_KEY);
  } catch {
    // saqlab bo'lmadi — tanlov shu sahifa ochiq turgan vaqtgacha amal qiladi
  }
}

export function applyTheme(theme, root = globalThis.document?.documentElement) {
  if (!root) return;
  if (THEMES.includes(theme)) root.setAttribute('data-theme', theme);
  else root.removeAttribute('data-theme');
}

export function systemTheme(win = globalThis.window) {
  try {
    return win?.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  } catch {
    return 'light';
  }
}

// Hozir ko'rinib turgan mavzu: tanlangan bo'lsa — u, aks holda tizimniki.
export function effectiveTheme(root = globalThis.document?.documentElement, win = globalThis.window) {
  const t = root?.getAttribute('data-theme');
  return THEMES.includes(t) ? t : systemTheme(win);
}

export function initTheme(store = storage(), root = globalThis.document?.documentElement) {
  applyTheme(readStoredTheme(store), root);
}

// Almashtirgich: ko'rinib turganining teskarisini tanlaydi va saqlaydi.
export function toggleTheme(store = storage(), root = globalThis.document?.documentElement, win = globalThis.window) {
  const next = effectiveTheme(root, win) === 'dark' ? 'light' : 'dark';
  storeTheme(next, store);
  applyTheme(next, root);
  return next;
}
