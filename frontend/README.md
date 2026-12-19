# Sergak — frontend (sergak-v2)

**Sergak** — veb-ilovalar xavfsizligini baholash platformasi ("sergak" — hushyor,
doimo ogoh). Bu papka monorepodagi `frontend/` qismi: React + Vite + Recharts.

Frontend **sergak-v2** samaradorlik modeliga moslangan:

```
P = Σ wᵢ·mavjudᵢ / Σ wᵢ × 100     nominal qamrov
E = Σ wᵢ·qᵢ     / Σ wᵢ × 100     samarali himoya
T = (P − E) / P                   soxta xavfsizlik indeksi (0..1)
```

Uch qatlam: brauzer, transport, email. Qatlam og'irliklari: brauzer 1, transport 1,
email 0.5 (`sergak/scoring.py`, `SERGAK_V2`). NOT_APPLICABLE va NOT_MEASURED
maxrajga kirmaydi; qatlam butunlay taalluqli bo'lmasa, u umumiy ballga kirmaydi.
sergak-v1 (Sₙ) faqat taqqoslash uchun ko'rsatiladi.

**Ballarni frontend hisoblamaydi** — P, E, T, is_theater, breakdown va qatlamlar
backend javobidan olinadi. `src/model.js` dagi hisob faqat demo ma'lumotlar uchun
(va `layers` maydoni bo'lmagan eski javoblar uchun fallback).

## Sahifalar

| Yo'l       | Sahifa           | Nima ko'rsatadi |
|------------|------------------|-----------------|
| `/`        | Skan (bosh sahifa) | Manzil kiritiladi → `POST /scan` (sxemasiz ham, o'zgartirilmay) → jarayon (Navbatda / Bajarilmoqda / Tayyor) → hisobot. Hisobot: xulosa jumlasi ("Himoyaning N foizi faqat nomida bor"), P / E / T, **himoya tasmasi**, "Avval nimani tuzatish kerak" (`breakdown` bo'yicha; yo'q nazorat — tasmadagi kengligi), qatlamlar bo'yicha ochiladigan qatorlar (holat, server yuborgan qiymat, muammo, tavsiya, CWE), gigiyena, v1 taqqoslash, o'lchov ma'lumotlari. JSON / PDF / havola |
| `/skan/<scan_id>` | Skan natijasi | Shu skan `GET /scan/{id}` bilan ochiladi (tugamagan bo'lsa — 2 daqiqagacha kutiladi, oraliq 1.5 → 3 → 6 → 10 s; tugamasa "Skan hali tugamadi…"). To'g'ridan-to'g'ri kirish (yangi tab, refresh) — `vercel.json` SPA rewrite (`/(.*)` → `/index.html`; statik fayllar avval). Yangi skan tugaganda manzil satri shu havolaga o'tadi. Research skanlari, noma'lum va yaroqsiz id — API 404 (yaroqsiz id'da so'rov yuborilmaydi): "Skan topilmadi: havola noto'g'ri yoki bu natija ochiq emas…" |
| `/statistika` | Statistika | **Asosiy natija — nazoratlar bo'yicha** (og'irliksiz): ishlaydi / faqat nomida / yo'q / taalluqli emas, va "faqat nomida" ulushi. P–E sochilma diagrammasi (faqat research'dagi ochiq saytlar), qatlamlar medianasi, sektorlar jadvali. `research` / `public` hovuz tanlovi; `public` da alohida saytlar ko'rsatilmaydi |
| `/reyting` | Saytlar reytingi | Faqat research hovuzi, faqat ochiq saytlar: E bo'yicha v2 reytingi, ishlaydi / faqat nomida chizig'i, v1 bali va farq; qidiruv, sektor va "faqat soxta xavfsizlik zonasi" filtrlari |
| `/hisobot` | Hisobotni ochish | Lokal ko'ruvchi: `sergak passive --json` yoki `sergak active --json` fayli tanlanadi / sudrab tashlanadi va **faqat brauzerda** o'qiladi — fayl serverga yuborilmaydi, sahifa API'ga murojaat qilmaydi (`/health` ham so'ralmaydi). Passiv — `/` dagi `Report` komponenti; aktiv — "Himoya qayerda yo'qoladi" (`T_cov(page)`, `c_k`, sahifalar bo'yicha), A0, A1, A2 signallari ishonch darajasi bilan, tekshiruv doirasi va versiyalar. Aktiv skanni ishga tushirmaydi |
| `/metodika` | Metodika | P / E / T formulalari, holatlar, og'irliklar (`profile.json` dan hisoblanadi), cheklovlar; oshkor qilish tartibi — bitta qator, havola `/scanner#oshkor-qilish` ga |

Eski havolalar: `/skan` → `/`, `/tarix` → `/reyting`, noma'lum yo'l → `/`.

### Yangi skan (`src/scan-nav.js`)

Hisobot qayerda ochilmasin (`/skan/<id>` yoki demo natija `/` da), amallar qatorida birinchi
tugma — "Boshqa saytni skan qilish" (Ikkinchi tur): hisobot yopiladi, `/` ochiladi, manzil
maydoni bo'sh va fokusda; brauzerning "orqaga" tugmasi oldingi hisobotni qayta so'rovsiz
qaytaradi (xotiradagi kesh). Hisobot oxirida — bosh sahifadagi `ScanForm` ning o'zi (ixcham,
bir xil tekshiruv va xato matnlari). Yuqori paneldagi "Skan" va logotip ham xuddi shunday.
Jarayon ekranidagi "Boshqa saytni skan qilish" skanni bekor qiladi; xato holatlarida faqat
o'z tugmasi ("Qayta urinish" yoki "Yangi skan boshlash"). Chop etishda tugma va forma yo'q.

### Himoya tasmasi (`components/ProtectionStrip.jsx`)

Har bir nazorat — bitta bo'lak; kenglik = qatlam og'irligi × nazorat og'irligi (`profile.json`,
`model.js` dagi `stripModel`; frontendda og'irlik qayta yozilmaydi). Rangli qism = q, shtrix
(SVG pattern, rang ko'rmaydiganlar uchun ham farqlanadi) = 1 − q, uzuq chiziq = yo'q.
Taalluqli emas / o'lchanmadi — kenglik 0, tasmadan keyin teg ("Cookie bayroqlari: taalluqli
emas"; o'lchanmadi — ogohlantirish rangida). `tests/strip.test.jsx`: barcha fixture'larda
rangli qismlar yig'indisi = E, rangli + shtrix = P (`report.scores` bilan).

### Holatlar va xabarlar (`src/messages.js`)

Figma "Holatlar va xabarlar" matnlari bir joyda; `StateNotice` (ui.jsx) — xabar va ostidagi tugma.
Server uyg'onmoqda / aloqa yo'q (banner), yaqinda skan qilingan, to'liq emas ("14 nazoratdan
N tasi o'lchanmadi" + "Qayta skan qilish"), sertifikat tasdiqlanmadi (HTTPS sahifa,
`http_tls_verified: false`), sayt javob bermadi (skan `failed`) + "Qayta urinish", 429,
skan topilmadi (404) + "Yangi skan boshlash", noto'g'ri manzil (maydon ostida), yaroqsiz fayl,
tanilmagan sxema, bo'sh statistika (+ "Ochiq skanlarni ko'rish") va bo'sh reyting
(+ "Filtrlarni tozalash"). `messages.js` API mijozini import qilmaydi (`/hisobot` tarmoqsiz).

### Mavzu (`src/theme.js`)

Standart — tizim sozlamasi (`prefers-color-scheme`, faqat CSS). Foydalanuvchi tanlasa
(yuqori paneldagi quyosh belgisi, mobil menyuda "Tungi mavzu") — `localStorage`
(`sergak-theme`, try/catch ichida) va `<html data-theme>`; `main.jsx` ishga tushishi bilan
qo'llanadi. Inline skript yo'q (CSP). Tungi tokenlar faqat `@media screen` ichida —
chop etishda har doim kunduzgi ranglar.

### Lokal hisobot ko'ruvchi (`src/local-report.js`, `pages/LocalReport.jsx`)

Fayl — ishonchsiz kirish (boshqa odam yuborgan hisobot ham ochilishi mumkin):

- qiymatlar faqat matn: `dangerouslySetInnerHTML` yo'q, URL'lar (`javascript:` ham)
  havola emas;
- boshqaruv va bidi belgilari (U+202E, U+2066, U+200B, ...) `\uXXXX` shaklida ko'rsatiladi
  — faqat render paytida (`src/visible.js`, `/skan` da ham); "JSON yuklab olish" aslini
  beradi: `/hisobot` da faylni baytma-bayt, `/skan` da API'dan kelgan obyektni;
- uzun qiymatlar (payload, javob parchasi) 160 belgidan keyin qisqartiriladi —
  "to'liq ko'rsatish";
- JSON emas, Sergak hisoboti emas, `schema_version` tanilmadi, majburiy maydon yo'q —
  aniq xato; yangiroq passiv sxema yoki tanilmagan `active_rules_version` — ogohlantirish
  bilan ko'rsatiladi; fayl chegarasi 5 MB.

Aktiv hisobotda hozircha `schema_version` yo'q — u shakl bo'yicha taniladi
(`plugin_version` + `active_rules_version`).

### Natijani saqlash va ulashish (`src/report-export.js`)

Serverga yangi endpoint yo'q, tashqi resurs yo'q — CSP o'zgarmaydi.

| Tugma | Nima qiladi |
|---|---|
| JSON yuklab olish | Joriy hisobot (`Report.to_dict()`, `schema_version` bilan) Blob orqali; fayl `sergak-<host>-<YYYY-MM-DD>.json` (baholangan host port bilan, skan sanasi; `[a-z0-9.-]` dan boshqa belgilar — `_`, masalan `[2001:db8::1]:8443` → `_2001_db8__1__8443`) |
| PDF sifatida saqlash | `window.print()`; `index.css` dagi `@media print`: yon panel, tugmalar, forma, banner'lar yashiriladi, barcha check tafsilotlari ochiq, qator/qatlam bo'linmaydi (A4). Boshida: kiritilgan va baholangan manzil, skan vaqti (uz-UZ, UTC farqi bilan), vantage, dvigatel/qoidalar versiyasi, `scan_id`; oxirida: "Passiv skan; natija ko'rsatilgan vaqtdagi holatni aks ettiradi. sergak.dev" |
| Havolani nusxalash | `<origin>/skan/<scan_id>` (clipboard bo'lmasa — havola matn sifatida ko'rsatiladi); demo natijada `scan_id` yo'q — tugma ko'rsatilmaydi |

Mobil layout (`max-width`) faqat `screen` uchun: A4 kengligi (~720px) chop etishda
desktop ko'rinishida qoladi.

## `/scanner` — statik shaffoflik sahifasi

`public/scanner/` (`index.html`, `scanner.css`, `fonts/`) — skaner haqida sayt egalari uchun
sahifa; `sergak-active` ning `User-Agent` satri shunga havola qiladi. React ilovasiga va
build'ga bog'liq emas: skript yo'q, faqat `/scanner/` ichidagi fayllar (shriftlar ham shu
yerda — build'dagi xeshlangan fayllarga bog'lanmaydi), Vite `public/` ni `dist/` ga aynan
ko'chiradi. Mavjud CSP'ga mos (inline uslub yo'q). Test: `tests/scanner.test.js`.

Oshkor qilish tartibining yagona manbai — shu sahifadagi `#oshkor-qilish` bo'limi ("Skandan
chiqish" dan oldin): tadqiqot saytlari sukut bo'yicha anonim, faqat jamlangan ko'rsatkichlarda;
nomi faqat ochiq natijalarda; sergak.dev skan natijasini havolani bilgan kishi ko'radi.
Pastki paneldagi havola va `/metodika` dagi qator shu bo'limga olib boradi.

`vercel.json` o'zgarmagan: Vercel statik faylni rewrite'dan oldin beradi deb kutiladi.
**Deploy'dan keyin tekshiring:** `curl -s https://www.sergak.dev/scanner | grep -c "Shaffoflik sahifasi"`
— `1` chiqishi kerak. SPA (`<div id="root">`) ochilsa, `vercel.json` ga catch-all'dan oldin
`{ "source": "/scanner", "destination": "/scanner/index.html" }` rewrite qo'shiladi
(`tests/deploy.test.jsx` dagi ikki tekshiruv shunga moslanadi). `https://sergak.dev/scanner`
(www'siz — User-Agent'dagi manzil) ham shu sahifaga olib borishini tekshiring.

## Ishga tushirish

```bash
npm ci
npm run dev        # http://localhost:5173 (Vite proxy /api -> VITE_API_PROXY)
npm test           # vitest (tarmoqsiz)
npm run build      # dist/
```

`.env` — namuna `.env.example`:

| O'zgaruvchi | Qayerda | Ma'nosi |
|---|---|---|
| `VITE_API_PROXY` | dev | Vite `/api/*` ni shu manzilga uzatadi (prefiksni olib); standart `http://localhost:8000` |
| `VITE_API_BASE_URL` | prod (dev'da ixtiyoriy) | API'ning to'liq `https` manzili (masalan, `https://<app>.herokuapp.com`). Brauzer API'ga **to'g'ridan-to'g'ri** murojaat qiladi; proksi yo'q. Production build'da berilmasa — "Frontend sozlanmagan" xatosi, Vercel build'i (`VERCEL=1`) esa umuman yiqiladi (`vite.config.js`, `checkApiBase`) |

### Demo rejim, "Server uyg'onmoqda" va xatolar

Demo (mock) ma'lumotlar **faqat dev'da**: `src/api/mock.js` `import.meta.env.DEV`
shoxchasida dinamik yuklanadi, production build'da u bundle'ga umuman tushmaydi
(CI `dist/` ni tekshiradi). `VITE_DEMO` endi yo'q.

| Holat | dev (`npm run dev`) | production build |
|---|---|---|
| API'ga yetib bo'lmadi: tarmoq xatosi, router/proksi 502/503/504, JSON emas, 35 s ichida javob yo'q | demo rejim (banner) | "Server uyg'onmoqda…" banneri va avtomatik qayta urinish (2, 4, 8, 10 … s; jami ~2 daqiqa), keyin "Server bilan aloqa yo'q" |
| javob 4 s dan kechikmoqda | — | "Server uyg'onmoqda…" (javob kelgach yo'qoladi) |
| API JSON `503` (navbat/Redis ishlamayapti) | xato: "Server vaqtincha ishlamayapti, keyinroq urinib ko'ring" | xuddi shu (qayta urinilmaydi) |
| `429` (IP, domen yoki tizim bo'yicha soatlik limit) | xato: limit xabari | xuddi shu |
| boshqa JSON xato (`422`, `404` …) | `detail` matni | xuddi shu |
| skan boshlangandan keyin aloqa uzildi | xato (demo natija ko'rsatilmaydi) | qayta urinish, keyin xato |

`POST /scan` ham uyg'onish paytida qayta yuboriladi: API shu host bo'yicha
cooldown'da mavjud skanni qaytaradi, takroriy skan yaratilmaydi.

Demo ma'lumotlar namunaviy (`src/api/mock.js`, saytlar `.example` nomli) —
research natijasi emas.

### Versiya mosligi (`/health`)

Ishga tushganda frontend `GET /health` ni so'raydi (uxlayotgan serverni ham
uyg'otadi) va `src/generated/profile.json` dagi kutilgan qiymatlar bilan
solishtiradi: `api_version` (major.minor, `api_compat`), `schema_version`,
`rules_version`. Farq bo'lsa — "Frontend va API versiyalari mos emas" ogohlantirishi
farqlar ro'yxati bilan. Kutilgan qiymatlar `scripts/export_profile.py` bilan
yadro va `api/sergak_api/__init__.py` dan eksport qilinadi.

## sergak-api bilan shartnoma

Shartnoma API qatlamida (`api/sergak_api/stats_contract.py`, `app.py`) amalga
oshirilgan va ikki tomondan test qilinadi:
`api/tests/test_contract.py` (API shakli, frontend fixture'lari eskirmaganligi) va
`frontend/tests/contract.test.js` (mock.js shakli API fixture'lari bilan bir xilligi).

### `POST /scan` `{ "url": "https://example.uz" }`

| Javob | Ma'nosi |
|---|---|
| `202 {scan_id, status: "queued", reused: false}` | yangi skan navbatga qo'yildi |
| `200 {scan_id, status, reused: true}` | asosiy domen (PSL) bo'yicha cooldown: mavjud skan qaytarildi |
| `422 {detail}` | URL rad etildi (`detail` — matn yoki pydantic ro'yxati) |
| `429 {detail}` + `Retry-After` | IP bo'yicha soatlik limit |
| `503 {detail}` | navbat (Redis) mavjud emas — skan `failed` deb yozildi |

### `GET /scan/{id}`

```json
{ "scan_id": "…", "status": "queued|running|done|failed", "url": "https://<host>/", "requested_url": "…" | null,
  "created_at": "2026-10-19T08:00:00+00:00", "started_at": "…", "finished_at": "…",
  "error": null, "rules_version": "rules-v2.3.1" | null, "report": Report | null }
```

Frontend har 1.5 s da so'raydi (ko‘pi bilan ~6 daqiqa: IP lock va 60 s qayta urinish). Vaqtlar doim UTC belgisi
bilan. Faqat public hovuz; research skani va noto'g'ri id — `404`. `report` —
yadrodagi `Report.to_dict()` (schema_version 4; kalitlar — asosiy `README.md`,
"Hisobot formati"):

```json
{
  "schema_version": 4, "engine_version": "0.4.3",
  "valid": true, "complete": true, "http_tls_verified": true,
  "rules_version": "rules-v2.3.1", "analyzer_version": "0.4.3",
  "analyzed_at": "2026-10-19T08:00:00+00:00", "reanalyzed": false,
  "evidence": { "url": "…", "final_url": "…", "collected_at": "…", "…": "…" },
  "findings": [
    { "check_id": "csp", "name": "Content-Security-Policy",
      "status": "ok|misconfigured|missing|not_applicable|not_measured",
      "quality": 0.5, "observed": ["…"], "issues": ["…"],
      "recommendation": "…", "cwe": "CWE-79", "owasp": "…", "…": "…" }
  ],
  "scores": {
    "sergak-v2": { "profile": "sergak-v2", "P": 28.0, "E": 16.0, "T": 0.43,
                   "is_theater": false, "breakdown": { "tls_cert": 12.0 },
                   "not_applicable": ["cookies"], "not_measured": [],
                   "hygiene_issues": ["Texnologiya oshkor qilinishi — Server: nginx/1.10.3 (Ubuntu)"],
                   "layers": {
                     "browser":   { "P": 0.0,  "E": 0.0,  "T": null, "breakdown": {} },
                     "transport": { "P": 70.0, "E": 40.0, "T": 0.43, "breakdown": { "tls_cert": 30.0 } },
                     "email":     { "P": 0.0,  "E": 0.0,  "T": null, "breakdown": {} } } },
    "sergak-v1": { "profile": "sergak-v1", "sn": 0, "present_points": 0, "n": 0,
                   "missing": ["csp", "hsts", "xfo", "xcto", "xxp"], "misconfigured": [],
                   "not_measured": [] }
  }
}
```

(Misol — `review/expired.badssl.com.json`.) `layers` da faqat taalluqli qatlamlar bor. `runScan()` natijasi —
hisobotning o'zi; sxema 0–2 hisobotda `rules_version` yo'q — `null` (`/skan` da
"qoidalar: noma’lum"), `engine_version` dan taxmin qilinmaydi.

### `GET /stats?pool=research|public&by_sector=1[&rules_version=rules-vX.Y]`

```json
{
  "pool": "research", "rules_version": "rules-v2.3.1",
  "n_sites": 15, "n_valid": 15, "n_complete": 14, "n_anonymized": 9, "n_other_rules": 0,
  "summary":   { "median_P": 92.0, "median_E": 42.0, "median_T": 0.28, "theater_share": 0.29 },
  "per_control": [ { "check_id": "csp", "layer": "browser", "n": 14,
                     "ok": 2, "misconfigured": 7, "missing": 5,
                     "not_applicable": 0, "not_measured": 0 } ],
  "layers":    [ { "layer": "browser", "median_P": 86.0, "median_E": 30.0, "median_T": 0.38 } ],
  "by_sector": [ { "sector": "bank", "n": 6, "median_P": 92.5, "median_E": 87.3,
                   "median_T": 0.06, "theater_share": 0.0 } ],
  "sites":     [ { "site": "ochiq-sayt.example", "anonymized": false, "sector": "bank",
                   "complete": true, "P": 100.0, "E": 99.0, "T": 0.01,
                   "is_theater": false, "sn_v1": 95, "scanned_at": "…" } ],
  "groups": { "…": "sergak.analysis.stats natijasi (nazorat bo'yicha batafsil)" },
  "snapshot": { "batch_id": 1, "imported_at": "…", "…": "…" }
}
```

- **Hisoblash bazasi.** Har sayt uchun eng oxirgi `valid` va `complete` skan
  (`n_complete`). `per_control` sonlarda (ulush emas), `n = n_complete`;
  `n_sites` — tugagan skani bor saytlar, `n_valid` — oxirgi skani valid bo'lganlar.
- **Bitta qoidalar versiyasi.** Statistika faqat `rules_version` (standart —
  joriy) bilan baholangan skanlardan. Yaroqli skani faqat boshqa versiyada yoki
  versiyasi noma'lum (sxema 0–2) bo'lgan saytlar kiritilmaydi, soni —
  `n_other_rules`; `> 0` bo'lsa, Dashboard panelida izoh chiqadi.
- **`sites` (M1/M2).** Research'da — faqat `disclosure=open` saytlar.
  Anonimlashtirilganlar faqat jamlangan raqamlarga kiradi, ularning soni
  `n_anonymized` da. Public hovuzda `sites` doim `[]`. `anonymized` maydoni
  shartnomada qoladi, lekin hozir doim `false`.
- **Yashirish.** Guruhda anonimlashtirilgan saytlar 1…4 ta bo'lsa
  (`SERGAK_API_MIN_ANONYMIZED_PER_GROUP`, standart 5), qayta identifikatsiya xavfi
  sababli raqamlar qaytarilmaydi:
  - umumiy guruh — `summary` qiymatlari `null` + `suppressed: true, reason`;
    `per_control` va `layers` — `[]`;
  - sektor — `n` va medianalar `null` + `suppressed, reason`.
- Medianalar — backend ballaridan (`P`, `E` bir xonali, `T` ikki xonali yaxlitlash).
  Bo'sh guruhda `null`.

## Og'irliklar va profil

Og'irliklarning yagona manbai — `sergak/scoring.py`. `scripts/export_profile.py` ularni
`src/generated/profile.json` ga yozadi; `src/model.js` shu faylni import qiladi
(o'zbekcha yorliqlar `model.js` da qoladi). CI (`.github/workflows/frontend.yml`)
skriptni qayta ishga tushirib, `git diff --exit-code` bilan tekshiradi — yadroda
og'irlik o'zgarsa, faylni qayta eksport qilish kerak:

```bash
python scripts/export_profile.py
```

`model.js` dagi `scoreV2`/`scoreLayer` backend algoritmining takrori (yaxlitlash
ham Python `round()` kabi). `tests/scoring.test.js` ularni saqlangan hisobotlarda
(`review/` dagi badssl va sintetik korpus) backend natijasi bilan solishtiradi.

## Testlar

```bash
npm test
```

| Fayl | Nima tekshiriladi |
|---|---|
| `tests/scoring.test.js` | P/E/T, is_theater, breakdown, qatlamlar backend bilan ±0.1 ichida (amalda bir xil) |
| `tests/client.test.js` | demo faqat dev'da; production'da "uyg'onmoqda" holati, qayta urinish, timeout; JSON 503 va 429 — xato, demo emas; POST + polling oqimi; `/health` mosligi (fetch mock) |
| `tests/deploy.test.jsx` | `vercel.json`: SPA rewrite, proksi yo'q, xavfsizlik header'lari va CSP (aniq API origin); build'da vercel.json origin == `VITE_API_BASE_URL` origin; holat bannerlari |
| `tests/export.test.jsx` | JSON fayl nomi va mazmuni, Blob yuklab olish, havola va clipboard, `openScan` (404/research, yaroqsiz id), chop etish sarlavhasi va izohi, barcha tafsilotlar DOM'da, print CSS |
| `tests/local-report.test.jsx` | `/hisobot`: o'qish va ko'rsatishda tarmoq chaqiruvi yo'q (`fetch`, XHR, WebSocket, `sendBeacon`), manbada API mijozi yo'q; passiv va aktiv render (kelib chiqishi, scope, `T_cov`, A0/A1/A2, ishonch); XSS va bidi payload'li fixture — har bir teg/atribut ruxsat ro'yxatida, havola yo'q, `\u202E` ko'rinadi; qisqartirish va "to'liq ko'rsatish"; yaroqsiz fayl va sxema xatolari; yuklab olish: `/hisobot` — kirish fayliga baytma-bayt teng, `/skan` — asl obyekt, sahifada esa `\u202E` |
| `tests/contract.test.js` | `mock.js` shakli haqiqiy API javoblari bilan bir xil |
| `tests/tokens.test.js` | kunduzgi va tungi token nomlari bir xil, tungi bloklar faqat `@media screen` da, eski token yo'q, WCAG AA kontrast juftlari, `theme.js` (localStorage xatosiga chidamli) |
| `tests/strip.test.jsx` | tasma: Σ rangli = E, Σ rangli + shtrix = P, shtrix = breakdown, teglar, SVG pattern, ekran o'quvchi matni |
| `tests/routes.test.jsx` | yuqori panel tartibi, faol havola, eski havolalar yo'naltirilishi, mavzu va menyu tugmalari, skip-link va footer |
| `tests/pages.test.jsx` | metodika og'irliklari `profile.json` dan (CSP 12,5 · TLS 12,0 · DMARC 13,3), xulosa jumlasi, "Avval nimani tuzatish kerak" (kamayish tartibi, yig'indi 100 − E), anonim saytlar alohida chiqmasligi |
| `tests/states.test.jsx` | holat matnlari va ohanglari, skan xatosi → holat (429, 404, 408, aloqa, failed), hisobot ogohlantirishlari (to'liq emas, TLS, yaqinda skan), lokal fayl xatolari, bo'sh statistika va reyting |
| `tests/new-scan.test.jsx` | yangi skan: push/replace va "orqaga" qoidalari, bitta forma komponenti (bir xil xato matni), tugma amallar qatorida birinchi, xato holatlarida takror yo'q, chop etishda yashirin. Brauzerda (bosish, fokus, `POST /scan`, "orqaga", jarayon, "Sayt javob bermadi", 404) — `node scripts/e2e-new-scan.mjs [skrinshot-katalogi]` (build'dan keyin; tashqi so'rov yo'q) |
| `tests/brand.test.jsx` | brend fayllari: PNG o'lchamlari (IHDR), `favicon.ico` kadrlari (16, 32), manifest havolalari va ranglari (token'lar), `index.html` teglari (ikonka, theme-color, Open Graph/Twitter), `vite.svg` yo'q, header va chop etish boshida belgi |

### Brauzerda sinov va skrinshotlar: tashqi so'rov yo'q

Headless sinov, skrinshot (tab, header, chop etish) — **faqat soxta lokal API bilan**;
real `api.sergak.dev` yoki boshqa tashqi hostga so'rov yuborilmaydi:

- `dist/` ni `VITE_API_BASE_URL=https://api.sergak.dev npm run build` bilan quring (CSP
  `connect-src` shu origin'ni talab qiladi) va lokal statik server orqali `vercel.json`
  header'lari bilan bering (avval fayl, keyin `/index.html` rewrite).
- Chrome alohida vaqtinchalik profil (`--user-data-dir=$(mktemp -d)`) va
  `--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"` bilan: 127.0.0.1 dan
  boshqa har qanday host resolve qilinmaydi (`ERR_NAME_NOT_RESOLVED`).
- API javoblari — `tests/fixtures/api/` dan: DevTools protokoli `Fetch.enable`
  (`https://api.sergak.dev/*`) + `Fetch.fulfillRequest` (so'rov DNS'gacha ushlanadi;
  CORS preflight uchun `OPTIONS` -> 204 va `Access-Control-Allow-*`), yoki lokal HTTPS
  server + `MAP api.sergak.dev 127.0.0.1:<port>`.
- Headed oyna (tab skrinshoti) ham shu flag'lar bilan — sahifa ochilishi bilan `/health`
  so'raladi.

Fixture'lar (`tests/fixtures/`) — `python scripts/export_frontend_fixtures.py`:
`reports/` — `review/` dagi 3 ta badssl hisoboti (hostname'lar `.sinov.example`
ga almashtirilgan: url, final_url, redirect_chain, TLS CN/SAN/issuer, DNS
domenlari, observed/issues) va `tests/corpus` dan yadro bilan baholangan
sintetik hisobotlar; `api/` — xotiradagi sergak-api javoblari (shu
anonimlashtirilgan hisobotlardan). Almashtirishdan keyin dalil yadroda qayta
baholanadi va ballar, status/q asl hisobot bilan bir xilligi tekshiriladi
(skriptda va `tests/test_frontend_fixtures.py` da). Research domenlari bu yerga
tushmaydi; CI `scripts/review_privacy.py` bilan tekshiradi.

## Docker'siz dev

PostgreSQL va Redis lokal o'rnatilgan bo'lishi kerak:

```bash
sudo apt install redis-server postgresql
```

Production PostgreSQL'da ishlaydi, shuning uchun dev ham PostgreSQL bilan
(SQLite'da farqlar yashirinib qolishi mumkin).

```bash
# 1. Baza (bir marta)
sudo -u postgres psql -c "CREATE ROLE sergak LOGIN PASSWORD 'PAROL'"
sudo -u postgres psql -c "CREATE DATABASE sergak OWNER sergak"

# 2. Python muhiti (repozitoriy ildizida)
python3 -m venv .venv
.venv/bin/pip install -e . -e "./api[dev]"

# 3. Umumiy sozlamalar (har terminalda)
export SERGAK_API_ENV=dev          # dev vositalari faqat shunda va lokal bazada ishlaydi
export SERGAK_API_DATABASE_URL=postgresql+psycopg://sergak:PAROL@localhost:5432/sergak
export SERGAK_API_REDIS_URL=redis://localhost:6379
export SERGAK_API_IP_HASH_KEY=$(openssl rand -hex 32)   # har dev bazasi uchun bir marta yarating
export SERGAK_API_VANTAGE=Toshkent
export SERGAK_API_CORS_ORIGINS='["http://localhost:5173"]'

# 4. Migratsiya va API
.venv/bin/sergak-api migrate
.venv/bin/uvicorn --factory sergak_api.app:create_app --host 127.0.0.1 --port 8000

# 5. Worker (alohida terminal) — tashqi saytlarni haqiqatan skan qiladi
.venv/bin/arq sergak_api.worker.WorkerSettings

# 6. Frontend (alohida terminal)
cd frontend && npm ci && npm run dev
```

### Tarmoqsiz tekshiruv ma'lumotlari (faqat lokal dev bazaga)

Worker'ni ishga tushirmasdan (tashqi so'rovsiz) barcha sahifalarni haqiqiy API
bilan tekshirish. Bitta buyruq dev bazasini tozalab, qayta to'ldiradi:

```bash
scripts/dev_reset_db.sh          # baza nomini ko'rsatadi va to'xtaydi
scripts/dev_reset_db.sh --yes
```

Bosqichlar: `DROP SCHEMA public CASCADE; CREATE SCHEMA public` (baza egasining
huquqi yetadi — rol huquqlari o'zgartirilmaydi) → `sergak-api migrate` →
`review/*.badssl.com.json` research hovuziga (`import-research --disclosure open`,
keyin `import-research --reanalyze`: sxema 2 skanlar joyida joriy qoidalar bilan
qayta baholanadi, aks holda `/stats` ularni `n_other_rules` ga chiqaradi) →
`dev_seed_scan.py`
(`frontend/tests/fixtures/reports/incomplete-chain.sinov.example.json`, `/skan`
uchun). Skript faqat `SERGAK_API_ENV=dev`, lokal PostgreSQL va
`SERGAK_TEST_DATABASE_URL` dan farqli bazada ishlaydi (aks holda chiqish kodi 3,
bazaga ulanilmaydi; testlar — `api/tests/test_dev_reset_db.py`).

Keyin `/skan` da `http://incomplete-chain.sinov.example` kiritilsa, API domen
cooldown'i (60 daqiqa) bo'yicha yozilgan skanni qaytaradi (`200, reused`) — yangi
skan yaratilmaydi. Worker ishlamayotgan bo'lsa, cooldown o'tgandan keyin yuborilgan
so'rov `queued` holatida qoladi (tarmoqqa chiqilmaydi).

Himoyalar (`api/sergak_api/devmode.py`, testlar — `api/tests/test_dev_seed.py`):

- `dev_seed_scan.py` faqat `SERGAK_API_ENV=dev` va lokal baza (localhost/SQLite)
  bilan ishlaydi; standart `production` da chiqish kodi 3, bazaga hech narsa yozilmaydi.
- Dev skanlari `source="dev"` bilan belgilanadi va `/stats` ga (research ham,
  public ham) kirmaydi.
- Sinov/zaxira domenlari (badssl.com, `.example`, `.test` …) bo'lgan research
  partiyasi faqat `SERGAK_API_ENV=dev` va lokal bazaga import qilinadi; aks holda
  butun partiya rad etiladi.

## Brend belgisi va favicon

Belgi — "S" + skan chizig'i, `--teal` (`#0e7490`) yumaloq kvadratda; o'zimizniki
(DECISIONS 67). Manbalar `brand/` da, natijalar `public/` da (ikkalasi ham repo'da):

| Manba | Natija (`public/`) |
|---|---|
| `brand/mark.svg` (yagona manba) | `favicon.svg` (nusxa), `favicon.ico` (16 — chiziqsiz, 32), `icon-192.png`, `icon-512.png`, `apple-touch-icon.png` (180, to'liq fon), `icon-maskable-512.png` (to'liq fon, belgi 80% xavfsiz zonada) |
| `brand/og-image.svg` | `og-image.png` (1200×630; IBM Plex — `@fontsource` dagi lokal woff2, tizim shrifti emas) |
| — | `manifest.webmanifest` (qo'lda yoziladi) |

PNG/ICO'lar **build'da generatsiya qilinmaydi** — belgi yoki og-image o'zgarganda
qo'lda yangilanadi va natijalar commit qilinadi:

```bash
npm ci                          # og-image shriftlari node_modules/@fontsource dan
node scripts/build-icons.mjs    # Node >= 22; google-chrome kerak (yoki CHROME=<yo'l>)
```

Skript `google-chrome` ni headless rejimda DevTools protokoli orqali boshqaradi
(npm dependency yo'q), og-image shriftlari haqiqatan yuklanganini tekshiradi va
oxirida `scripts/icons-lib.mjs` (`checkIcons`) bilan natijani tekshiradi. CI
build'dan keyin `node scripts/e2e-new-scan.mjs — brauzer sinovi: yangi skan, "orqaga", chop etish (soxta lokal API)
scripts/icons-lib.mjs dist` ni ishga tushiradi.

## Tuzilma

```
src/
  model.js             — yorliqlar, holatlar, v2 formulasi (demo/fallback)
  generated/profile.json — og'irliklar (scripts/export_profile.py; qo'lda tahrirlanmaydi)
  api/client.js        — sergak-api mijozi (POST /scan + polling, openScan, /stats), demo/xato siyosati
  report-export.js     — JSON yuklab olish, chop etish ma'lumotlari, /skan/<scan_id> havolasi
  visible.js           — boshqaruv/bidi belgilarini ko'rsatish (faqat render; ma'lumot o'zgarmaydi)
  local-report.js      — /hisobot: faylni o'qish, tekshirish, visible()/clip (tarmoqsiz)
  api/mock.js          — namunaviy hisobotlar va statistika (API shaklida)
  scan-nav.js          — yangi skan va "orqaga": tarix yozuvlari (push/replace)
  theme.js             — mavzu: tizim sozlamasi yoki tanlov (localStorage, data-theme)
  components/TopBar.jsx         — yuqori panel, mobil menyu, footer
  components/ProtectionStrip.jsx — himoya tasmasi, shtrix pattern, Swatch
  components/Report.jsx         — passiv hisobot (/ va /hisobot), saqlash tugmalari
  components/ui.jsx    — Notice, StatusMark, StatusChip, QualityPips, ...
  pages/Scan.jsx  pages/Dashboard.jsx  pages/Ranking.jsx  pages/LocalReport.jsx  pages/Methodology.jsx
  index.css            — dizayn tokenlari (Figma "Rang" / "Rang tungi"), sahifalar, chop etish (A4)
tests/                 — vitest; fixtures/ (scripts/export_frontend_fixtures.py)
brand/                 — belgi va og-image manbalari (SVG)
scripts/build-icons.mjs  — public/ dagi favicon/ikonka/og-image (qo'lda; google-chrome)
scripts/icons-lib.mjs    — PNG/ICO header'lari, ICO yig'ish, checkIcons
public/                — favicon, ikonkalar, manifest, og-image (generatsiya natijasi)
```
