# uz100 — tahlil rejasi (analysis plan)

Bu hujjat **birinchi skandan oldin** [sampling.md](sampling.md) bilan birga commit
qilinadi. Tasdiqlovchi (confirmatory) tahlillar faqat §2 dagi H1 va H3; §2 dagi
oldindan belgilangan asosiy baholash maqsadi (B1) talqin qoidasi bilan beriladi. Qolgan
barcha tahlillar tavsifiy. Bu yerda yozilmagan har qanday tahlil natijalarda **"tadqiqot
xarakterida"** (exploratory) deb belgilanadi. Rejadan chetga chiqish §14 da sababi bilan
yoziladi.

## 1. Ma'lumot va tahlil to'plami

- **Asosiy to'plam:** faqat **tasodifiy tanlovning 100 sayti** (sampling.md §7), 1-to'lqindagi
  `complete = true` va `valid = true` hisobotlar (research hovuzi qoidasi). To'liq bo'lmagan
  va xato bilan tugagan skanlar asosiy tahlilga kirmaydi; ular sektorlar bo'yicha sanaladi.
- **Panel** (sampling.md §2) faqat O6 da (§8) ishlatiladi. O1–O5 va O7 ga panel sifatida
  kirmaydi. Tasodifiy tanlovga o'zi tushgan panel sayti asosiy to'plamda oddiy tanlov
  a'zosi sifatida qoladi.
- **Nazorat darajasida:** `NOT_APPLICABLE` va `NOT_MEASURED` shu nazoratning maxrajidan
  chiqariladi; ularning soni har jadvalda ko'rsatiladi.
- **Profil:** `sergak-v2` (P, E, T, `is_theater`: P ≥ 50 va T ≥ 0.3), qoidalar
  `rules-v2.4` (§10). Ikkala to'lqin bir xil qoidalar versiyasi bilan.
- **Ahamiyatlilik darajasi:** α = 0.05, ikki tomonlama. Ishonch oraliqlari 95%.
- **Bootstrap:** 10 000 qayta tanlash, seed `20261220`.
- **Dasturiy ta'minot:** Python, `scipy`, `numpy` — versiyalari natijalar bilan birga
  yoziladi. Tahlil muhiti alohida (API muhitiga o'rnatilmaydi).

## 2. Asosiy gipotezalar va baholash maqsadi

Barchasi asosiy to'plamda (§1), 1-to'lqin bo'yicha.

| # | Gipoteza | Test va qaror qoidasi |
|---|---|---|
| **H1** | Sektorlar orasida E farq qiladi | Kruskal–Wallis, E bo'yicha (§5). Effekt o'lchami ε². Holm tuzatilgan p < 0.05 bo'lsa tasdiqlanadi |
| **H3** | Xulosalar og'irliklarga barqaror | §6 dagi oldindan belgilangan mezon: barcha 34 variantda ρ ≥ 0.9 va `is_theater` xulosasi o'zgargan saytlar ≤ 10% |

- **Ko'p taqqoslash:** H1 va T bo'yicha sektor testi (ikkilamchi, §5) bitta oila sifatida
  Holm usuli bilan tuzatiladi. H3 p-qiymatga asoslanmaydi.

**B1 — oldindan belgilangan asosiy baholash maqsadi** (gipoteza emas, test qilinmaydi):
Observatory'da A yoki B guruhidagi baho (A+, A, A−, B+, B, B−) olgan saytlar orasida
`is_theater` ulushi (§7).

- Beriladi: ulush, Wilson 95% ishonch oralig'i va maxraj (A/B olgan saytlar soni).
- **Talqin toifalari** (ulush shkalasida, oldindan): < 5% — "kam uchraydi";
  5–20% — "sezilarli"; > 20% — "keng tarqalgan".
- Toifa Wilson oralig'i bo'yicha beriladi: oraliq to'liq bitta toifa ichida bo'lsa
  (masalan, pastki chegarasi > 20% bo'lsa — "keng tarqalgan") — shu toifa. Oraliq ikki
  (yoki uchala) toifani kesib o'tsa — kesib o'tgan toifalarning hammasi aytiladi, aniq
  toifa da'vo qilinmaydi.
- Maxraj 10 dan kam bo'lsa — faqat tavsifiy (ulush, oraliq, maxraj), talqin toifasi
  berilmaydi.
- §3–§11 dagi boshqa barcha ko'rsatkichlar va testlar **tavsifiy**: ular p-qiymat bilan
  berilishi mumkin, lekin tasdiqlovchi xulosa chiqarilmaydi.

## 3. Asosiy natija — og'irliksiz, nazorat bo'yicha (O1, tavsifiy)

`sergak/analysis/stats.py` bilan, har bir nazorat uchun alohida:

- n — baholangan saytlar soni;
- **o'rnatilganlik** = present / n;
- **samaradorlik** = ok / present;
- **soxta xavfsizlik ulushi** = (present va q < 1) / present, `q = 0.5`, `q = 0` va boshqa
  oraliq qiymatlar alohida;
- eng ko'p uchragan sabablar (top 5).

Har ulush uchun Wilson 95% ishonch oralig'i. Jami va sektorlar bo'yicha.

## 4. P, E, T taqsimotlari (O2, tavsifiy)

- Mediana, IQR, min/max; histogramma va ECDF (jami va sektorlar bo'yicha).
- `is_theater` ulushi, Wilson ishonch oralig'i bilan.
- P − E farqiga eng ko'p hissa qo'shgan nazoratlar (`breakdown`).

## 5. Sektorlarni solishtirish (O3)

- **Asosiy test (oldindan belgilangan):** Kruskal–Wallis.
  - E bo'yicha — **H1** (§2).
  - T bo'yicha — ikkilamchi; H1 bilan birga Holm tuzatishi.
  - Effekt o'lchami ε². Post-hoc: Dunn testi, juftliklar ichida Holm tuzatishi bilan
    (faqat tegishli omnibus test ahamiyatli bo'lsa talqin qilinadi).
- **Sezgirlik (ilovada):** bir omilli ANOVA (η²) va Tukey HSD, E va T bo'yicha. Xulosa
  Kruskal–Wallis'dan olinadi; ANOVA faqat natija test tanloviga bog'liq emasligini
  ko'rsatadi.
- `is_theater` ulushi sektorlar bo'yicha (tavsifiy): Fisher aniq testi (yoki χ², kutilgan
  chastotalar ≥ 5 bo'lsa).
- n < 10 bo'lgan sektor taqqoslashga kirmaydi (sampling.md §5).
- **Talqin:** sektor farqlari qisman freym turi va mashhurlik farqi bo'lishi mumkin (§12).

## 6. Og'irliklar sezgirligi (O4)

- 14 ta nazorat og'irligi va 3 ta qatlam og'irligi — har biri alohida **+20%** va **−20%**:
  jami 34 variant. Boshqa og'irliklar o'zgarmaydi; E formulasi o'z normallashtirishi
  bilan qayta hisoblanadi.
- Har variant uchun:
  - asosiy reyting bilan Spearman ρ (E bo'yicha va T bo'yicha);
  - `is_theater` xulosasi o'zgargan saytlar ulushi (chegaralar o'zgarmaydi);
  - eng katta |ΔE| va |ΔT|.
- **Qo'shimcha (tavsifiy):** barcha og'irliklar bir vaqtda mustaqil tekis tasodifiy ±20%,
  1 000 marta, seed `20261220`; ρ va xulosa o'zgarishi ulushining taqsimoti (mediana, 5- va
  95-protsentillar).
- **Mustahkamlik mezoni — H3** (oldindan): barcha 34 variantda ρ ≥ 0.9 va xulosasi
  o'zgargan saytlar ≤ 10% bo'lsa, natija og'irliklarga "barqaror" deb ta'riflanadi.
- **Qoida sezgirligi — legacy renegotiation (tavsifiy):** RFC 5746'siz serverlarda
  `tls_protocol` asosiy tahlilda q = 0.5; muqobil variant q = 0. Shu saytlar soni, ularning
  E va T o'zgarishi va `is_theater` xulosasi o'zgargan saytlar soni beriladi.

## 7. Observatory bilan moslik (O5)

Sₓ — MDN HTTP Observatory 1.7.2 (`scan.score`, `scan.grade`), xuddi shu to'lqinda.

- **B1** (§2, asosiy baholash maqsadi): Observatory'da A yoki B guruhidagi baho olgan
  saytlar orasida `is_theater` ulushi, Wilson 95% ishonch oralig'i va maxraj (A/B olgan
  saytlar soni). Talqin §2 dagi toifalar bo'yicha; maxraj < 10 bo'lsa — faqat tavsifiy.
- **Spearman ρ** (tavsifiy): E ↔ `score` va T ↔ `score`. Bootstrap 95% ishonch oralig'i bilan.
  Sektorlar bo'yicha ham hisoblanadi (tadqiqot xarakterida).
- **Soxta xavfsizlik saytlari** (tavsifiy): `is_theater` saytlarining Observatory baholari
  taqsimoti (A+ … F). Qolgan saytlar bilan `score` bo'yicha Mann–Whitney U testi.
- **Nazorat darajasidagi moslik** (tavsifiy; ikkilik: Sergak `ok` (q = 1) ↔ Observatory
  `pass = true`). Har juft uchun Cohen κ va kelishish ulushi:

  | Sergak | Observatory testi |
  |---|---|
  | `csp` | `content-security-policy` |
  | `clickjacking` | `x-frame-options` |
  | `cookies` | `cookies` |
  | `xcto` | `x-content-type-options` |
  | `referrer` | `referrer-policy` |
  | `coop` | `cross-origin-opener-policy` |
  | `hsts` | `strict-transport-security` |
  | `https_redirect` | `redirection` |

  Bir tomonda taalluqli emas yoki o'lchanmagan bo'lsa (masalan, cookie yo'q) — shu juft
  shu sayt uchun chiqariladi.
- **Oldindan kutilgan farqlar:** Observatory CSP'ni ball modifikatorlari bilan baholaydi,
  Sergak esa q bilan; Observatory'da Sergak'da yo'q testlar (CORS, SRI, CORP, COEP) va
  Sergak'da Observatory'da yo'q nazoratlar (TLS, CAA, DMARC, SPF, Permissions-Policy) bor.
  Shuning uchun to'liq moslik kutilmaydi.
- **Cheklov:** bu tahlil ikki vosita kelishishini ko'rsatadi, ikkalasi to'g'riligini
  isbotlamaydi.

## 8. Panel — oldingi 15 sayt (O6, tavsifiy)

**Guruh.** Panel asosiy 100 talik tanlovning ustida (sampling.md §2): uning 15 sayti
qo'shimcha skan qilinadi. Tasodifiy tanlovga o'zi tushgan panel sayti uchun o'sha skan
ishlatiladi. Panel faqat shu bo'limda tahlil qilinadi.

**Manba.** Eski qiymatlar **faqat xom fayllardan** olinadi (sampling.md §2): eski Sₙ —
`results.json` (2026-04-16), eski Sₓ — `article.odt` skrinshotlari (securityheaders.com,
2026-03-22/23). E'lon qilingan maqoladagi jadval ishlatilmaydi: u xom ma'lumot bilan mos
kelmaydi. Repozitoriyda panel saytlari faqat kod bilan.

**Yaroqlilik bayroqlari** (har sayt uchun, skandan oldin qat'iylashtirilgan; kod ↔ sayt
kaliti lokal):

| Bayroq | Saytlar soni | Mazmuni |
|---|---|---|
| Sₙ `not_measured` | 1 | Eski vosita TLS ulanishini o'rnata olmadi (server RFC 5746 xavfsiz qayta kelishuvini e'lon qilmaydi; "unsafe legacy renegotiation disabled") |
| Sₙ `questionable` | 2 | Bosh sahifa 403 qaytargan: blok sahifasi o'lchangan |
| Sₓ `invalid` | 1 | securityheaders.com sayti HTTP orqali skanerlangan |
| Juftlik `invalid` | 2 | Sₓ va Sₙ har xil sahifani o'lchagan (bittasida umumiy davlat portali sahifasi va sayt domeni; bittasida subyo'l va bosh sahifa) |
| `valid` | 10 | Qolganlari |

Bitta sayt ikki bayroqqa ega (Sₙ `questionable` va juftlik `invalid`), shuning uchun
yaroqsizlar soni 5 ta. Barcha juftliklar uchun umumiy cheklov: Sₓ va Sₙ o'rtasida 3–4 hafta.

**O'lchov birligi o'zgargan saytlar.** Ikki panel sayti eski o'lchovda yagona davlat
portalidagi sahifa orqali o'lchangan; ularning eski qiymatlari portal platformasining
sarlavhalari (ikkalasida bir xil).
- Davlat sektoridagi sayt: yangi o'lchov tashkilotning **o'z domenini** o'lchaydi.
- Ikkinchi sayt: yangi birlik sampling.md §1 dagi **yakuniy host** qoidasi bo'yicha
  belgilanadi. Yakuniy host portal bo'lib chiqsa, u G freymidagi portal birligi bilan bir
  xil skan (izoh bilan).
- Ikkala holatda o'zgarish "sayt o'zgarishi" emas, "o'lchov birligi o'zgarishi" deb talqin
  qilinadi va alohida ko'rsatiladi. Aniq moslashuv lokal panel faylida (sampling.md §2).

**Tahlil.**
- **Asosiy bo'ylama tahlil faqat `valid` saytlar bo'yicha.** Qolganlari bayrog'i bilan
  tavsifiy ilovada.
- Har sayt bo'yicha: eski Sₙ → yangi o'lchov (§10 dagi eski formula bilan ham, sergak-v2
  bilan ham); eski Sₓ (securityheaders.com, iqtibos) → yangi Sₓ (Observatory). Ikki xil
  mustaqil baholovchi bo'lgani uchun Sₓ harflarini to'g'ridan-to'g'ri taqqoslash faqat
  tavsifiy; xulosa chiqarilmaydi.
- Nazorat holatlarining o'tish jadvali (eski → yangi) besh eski nazorat bo'yicha
  (CSP, HSTS, XFO, XCTO, XXP).
- Juft test: eski formula bo'yicha ΔS va sergak-v2 bo'yicha ΔE uchun Wilcoxon signed-rank
  (n kichik — natija tavsifiy talqin qilinadi).
- **Metodika va sayt o'zgarishini ajratish:** eski xom bayroqlardan eski formula qayta
  hisoblanadi (§10); yangi xom sarlavhalardan esa ham eski formula, ham sergak-v2 hisoblanadi.
  Shunda eski → yangi farq ikkiga bo'linadi: bir xil formula ichidagi farq (sayt o'zgarishi)
  va formulalar orasidagi farq (metodika o'zgarishi).

## 9. Oldingi o'lchovning cheklovlari va yangi metodika ularni qanday yopadi

| Oldingi o'lchovdagi cheklov | Yangi o'lchovda |
|---|---|
| Sₙ va Sₓ har xil URL'ni o'lchagan (subyo'l, til sahifasi, umumiy portal) | Bitta birlik: `https://<host>/`, ikkala vosita ham shu URL'ni o'lchaydi (sampling.md §1) |
| Sₙ va Sₓ orasida 3–4 hafta | Observatory har saytda Sergak skanidan keyin, o'sha to'lqinda ishga tushadi |
| Sₓ HTTP orqali olingan holat bor | HTTPS majburiy: asosiy o'lchov `https://` zanjiri; HTTP faqat `https_redirect` tekshiruvi uchun. Observatory ham http va https ni alohida so'raydi va natijada ikkalasini qayd etadi |
| Sₓ — qo'lda skrinshot, vosita versiyasi noma'lum | Observatory 1.7.2, `algorithmVersion` 6, JSON avtomatik saqlanadi |
| 403 blok sahifasi sayt holati sifatida o'lchangan | Status ≥ 400 bo'lsa `valid = false`: hisobot belgi bilan saqlanadi, asosiy statistikaga kirmaydi. rules-v2.4: status < 400 bo'lsa ham hujjatlashtirilgan challenge belgisi bor javob `valid = false` (§10). **Qolgan cheklov:** belgisiz blok sahifasi (boshqa provayderlar, oddiy 200 sahifa) aniqlanmaydi |
| TLS qayta kelishuv xatosi tufayli sayt o'lchanmagan | rules-v2.4: bitta qayta urinish mijoz tomonidagi legacy ruxsati bilan; sarlavhalar o'lchanadi, kamchilik `tls_protocol` da (q = 0.5; sezgirlik: q = 0, §6) |
| Bir marta o'lchov | Ikki to'lqin, kamida 24 soat oraliqda (§11) |
| Faqat 5 sarlavha mavjudligi | sergak-v2: 14 nazorat, sifat q, qatlamlar, TLS va pochta (§10) |
| Panel tanlovi tasodifiy emas | Panel asosiy tanlovdan tashqarida; asosiy xulosalar faqat tasodifiy 100 sayt bo'yicha (§1) |

## 10. Metodika o'zgarishi: eski formula va sergak-v2

**Eski formula** (xom `results.json` dan tiklandi va 14 ta o'lchangan saytning hammasida
e'lon qilingan `score` bilan mos keldi; 15-sayt o'lchanmagan):

S_old = 30·CSP + 25·HSTS + 20·XFO + 15·XCTO + 10·XXP − 5·k

Bu yerda har nazorat — sarlavha **mavjudmi** (1/0), k — kamida bitta muammo topilgan
sarlavhalar soni (muammolar soni emas). Xom faylda uchragan muammo turlari:
`CSP: Wildcard source`, `CSP: unsafe-inline`, `CSP: unsafe-eval`, `XXP: Disabled`.

**Yangi o'lchovni eski formula bilan hisoblash.** Eski vositaning muammo qoidalari faqat
xom faylda uchragan to'rt tur bo'yicha qayta yoziladi. Eski vosita manba kodi hozircha
yo'q: bu cheklov sifatida yoziladi (manba topilsa, qoidalar u bilan tekshiriladi va
§14 ga yoziladi). "Mavjud" = sarlavha kamida bir marta yuborilgan (eski vosita kabi,
qiymatidan qat'i nazar).

**Asosiy farqlar:**

| Holat | Eski formula | sergak-v2 |
|---|---|---|
| X-XSS-Protection | Mavjudligi +10; `0` qiymati muammo (−5) | Og'irliksiz, faqat gigiyena: `0` va `1; mode=block` — ok, mode=block siz `1` — gigiyena muammosi. Zamonaviy tavsiya `0` jazolanmaydi |
| Faqat `frame-ancestors` dan iborat CSP | CSP mavjud: +30 | `csp` missing (skript cheklovi yo'q, XSS nazorati emas); `clickjacking` ok |
| Takroriy HSTS | Mavjud: +25 | Birinchi qiymat baholanadi (RFC 6797 §8.1). Qatorlar farqli bo'lsa q ≤ 0.5 (zid qiymatlar); rules-v2.4 da o'zgarmaydi |
| Sifat | Faqat mavjudlik va muammo uchun −5 | q ∈ [0, 1] har nazorat uchun, P va E alohida |
| Qamrov | 5 sarlavha | 14 nazorat: brauzer, transport (TLS, HSTS, yo'naltirish, CAA), pochta (SPF, DMARC) |
| Shkala | 0–100 ball (manfiy bo'lmagan) | P, E (0–100), T = (P − E)/P, `is_theater` |

**rules-v2.4 — 1-to'lqindan oldingi qoida o'zgarishlari** (muallif qarori, 2026-12-20).
Hammasi bitta `rules-v2.4` commit'ida, testlar bilan. Ikkala to'lqin shu versiyada.

*1. Takroriy va vergulli XFO / XCTO.* Sergak sarlavhalarni alohida qatorlar bilan saqlaydi
(`multi_items`). Server bitta vergulli qator yuborsa, rules-v2.3.1 XFO va XCTO ni noto'g'ri
"misconfigured" deb baholaydi. rules-v2.4 brauzer algoritmlariga moslashtiriladi:

- **XFO** — WHATWG HTML, "check a navigation response's adherence to `X-Frame-Options`"
  (manba fayl `whatwg/html`, commit `da2035843288`, 2026-12-18; so'zma-so'z tekshirildi).
  Algoritm: enforce rejimidagi CSP'da `frame-ancestors` bo'lsa, XFO e'tiborga olinmaydi;
  aks holda barcha qatorlar birlashtirilib vergul bo'yicha ajratiladi, kichik harfga
  o'tkazilib **to'plamga** yig'iladi; "If xFrameOptions's size is greater than 1, and
  xFrameOptions contains any of "deny", "allowall", or "sameorigin", then return false"
  (freymga olish rad etiladi); to'plamda bir nechta faqat yaroqsiz qiymat bo'lsa — sarlavha
  yo'qdek; bitta `deny` yoki `sameorigin` — odatdagidek; yolg'iz yaroqsiz qiymat — yo'qdek.

  | Qiymat (bir qatorda yoki bir necha qatorda) | Brauzer (spetsifikatsiya) | rules-v2.4 |
  |---|---|---|
  | `SAMEORIGIN, SAMEORIGIN` | same-origin freym ruxsat | ok, q = 1 |
  | `DENY` | freym rad etiladi | ok, q = 1 |
  | `SAMEORIGIN, DENY`; `SAMEORIGIN, INVALID`; `SAMEORIGIN,` | freym butunlay rad etiladi | q = 1 (himoya ishlaydi) + izoh: "zid yoki aralash qiymatlar — brauzer freymni butunlay bloklaydi" |
  | `INVALID, INVALID`; `ALLOWALL`; `ALLOW-FROM …` | sarlavha yo'qdek | q = 0 |

  Farq: rules-v2.3.1 da alohida qatorlardagi zid qiymatlar q = 0.5 olardi; spetsifikatsiya
  bo'yicha bunday javob freymga olinmaydi, shuning uchun himoya to'liq.
- **XCTO** — WHATWG Fetch §3.6 "determine nosniff": qiymatlar birlashtirilib ajratiladi va
  faqat **birinchi** qiymat tekshiriladi ("If values[0] is an ASCII case-insensitive match
  for "nosniff", then return true"). rules-v2.4: `nosniff, nosniff` va ikki `nosniff`
  qatori — ok; birinchi qiymat `nosniff` bo'lmasa — q = 0. Zid qiymatlar uchun q ≤ 0.5
  qoidasi XCTO da qo'llanmaydi (brauzer birinchisini ishlatadi).
- **HSTS** mantiqi o'zgarmaydi.

*2. RFC 5746'siz server (unsafe legacy renegotiation).* OpenSSL 3 mijozi sukut bo'yicha
bunday serverga ulanmaydi ("If neither option is set then initial connections to unpatched
servers will fail", OpenSSL `SSL_CTX_set_options`), shuning uchun rules-v2.3.1 da skan
to'xtaydi. Asosiy brauzerlar esa ulanadi:

- **Firefox/NSS:** `security.ssl.require_safe_negotiation` sukut qiymati `false`
  (`modules/libpref/init/StaticPrefList.yaml`), u NSS'ga `SSL_REQUIRE_SAFE_NEGOTIATION`
  sifatida beriladi (`security/manager/ssl/nsNSSComponent.cpp`); `mozilla-firefox/firefox`
  commit `51616b7d9603`, 2026-12-18.
- **Chromium/BoringSSL:** `net/socket/ssl_client_socket_impl.cc` (main, 2026-12-20 holati)
  har ulanishda `SSL_set_options(ssl_.get(), SSL_OP_LEGACY_SERVER_CONNECT)` chaqiradi;
  BoringSSL `ssl.h`: bu parametr "configures a client to permit connecting to legacy
  servers that do not implement renegotiation_info (RFC 5746)".

Demak foydalanuvchi ko'radigan sahifa mavjud. rules-v2.4: faqat shu xatoda (OpenSSL
"unsafe legacy renegotiation disabled") va faqat **bitta** qayta urinishda mijoz tomonida
`ssl.OP_LEGACY_SERVER_CONNECT` yoqiladi. Qayta urinish so'rovlar jurnaliga va dalilga
alohida belgi bilan yoziladi. Sarlavhalar odatdagidek baholanadi; `tls_protocol` q = 0.5,
izoh: "server RFC 5746 xavfsiz qayta kelishuvini qo'llamaydi (CVE-2009-3555 sinfi)".
Mijoz parametri faqat ulanishga ruxsat beradi; nishonga qo'shimcha yuk yoki xavf yo'q.
Sezgirlik: q = 0 (§6).

*3. 200 statusli challenge sahifasi* (ballga ta'sir qilmaydi, faqat `valid`). Faqat rasmiy
hujjatlashtirilgan belgilar:

- **Cloudflare:** `cf-mitigated: challenge` — "The header is set for all Challenge Page
  types"; "This header provides a reliable way to identify whether a response is a
  Challenge or not" (developers.cloudflare.com, challenge-pages/detect-response).
- **AWS WAF:** `x-amzn-waf-action: challenge` (HTTP 202) va `x-amzn-waf-action: captcha`
  (HTTP 405) (docs.aws.amazon.com, waf-captcha-and-challenge-actions).

Javobda shu belgilardan biri bo'lsa, status kodidan qat'i nazar `valid = false` va sabab
dalilga yoziladi. Boshqa provayderlar (Akamai, Imperva, Fastly, Vercel) uchun rasmiy
hujjatlashtirilgan belgi tekshirilmadi va qo'shilmaydi: belgisiz challenge yoki blok
sahifasi qolgan cheklov (§9).

## 11. Ikki to'lqin — takrorlanuvchanlik (O7, tavsifiy)

- Asosiy to'plam saytlaridan ikkala to'lqinda ham to'liq natijasi borlari bo'yicha: ΔE va
  ΔT taqsimoti, ichki sinf korrelyatsiyasi (ICC(2,1)) E va T uchun.
- `is_theater` mosligi: Cohen κ.
- Nazorat holati o'zgargan saytlar soni (nazoratlar bo'yicha).
- Asosiy natijalar 1-to'lqindan olinadi; 2-to'lqin faqat barqarorlikni o'lchaydi.

## 12. Talqin cheklovlari

- **Freymlar har xil turda** (sampling.md §12): F, G, T — to'liq rasmiy ro'yxatlar; E, M —
  Tranco, ya'ni mashhurlik bo'yicha ro'yxat. Sektorlar orasidagi farqlar (H1 ham) qisman
  mashhurlik farqi bo'lishi mumkin; maqolada sektor farqi sektorning o'ziga xos xususiyati
  deb emas, "shu freymlar bo'yicha" farq deb yoziladi.
- G sektorida yagona davlat portali bitta birlik: G natijasi portal ichidagi tashkilotlar
  sonini aks ettirmaydi. Portalga birlashtirilgan tashkilotlar soni alohida beriladi.
- Belgisiz blok yoki challenge sahifasi (§9, §10) aniqlanmaydi.
- Bitta vantage; passiv o'lchov faqat bosh sahifani ko'radi (ichki sahifalar, autentifikatsiya
  ortidagi qismlar o'lchanmaydi).
- Eski vosita manba kodi yo'q (§10).

## 13. Hisobot va nashr

- Repozitoriyga faqat anonim jadval va agregat natijalar kiradi (sampling.md §11).
- Ochiq nomlash qoidasi: ikkala to'lqinda ham E ≥ 80 va `is_theater` = yo'q.
- Har jadvalda n va chiqarilganlar soni ko'rsatiladi.
- Tasdiqlovchi (H1, H3), asosiy baholash maqsadi (B1) va tavsifiy natijalar maqolada
  alohida bo'limlarda beriladi.

## 14. Rejadan chetga chiqishlar

- **2026-12-21 (1-to'lqindan oldin): sertifikat xatosi bor skanlar** (`http_tls_verified =
  false`). Qoidalar o'zgarmaydi (`rules-v2.4`).
  - **(a) Asosiy tahlil — `rules-v2.4` ning hozirgi baholashi.** Skan `valid` bo'lib qoladi
    (`valid` faqat status ≥ 400 yoki challenge sahifasiga bog'liq). Sarlavhalar tekshiruvsiz
    ulanishda olingan javobdan odatdagidek o'lchanadi. `tls_cert` xato turi bo'yicha: q = 0 —
    muddati o'tgan, hali amal qilmaydi, bekor qilingan, xost mos kelmaydi, o'z-o'zidan
    imzolangan, ishonchsiz ildiz CA, AIA bilan ham qurilmaydigan zanjir; q = 0.5 — to'liq
    bo'lmagan zanjir, AIA orqali ishonchli ildizgacha quriladi. Brauzer sertifikat xatosini
    ko'radigan holatda HSTS q = 0 (RFC 6797 §8.1; `rules-v2.0` dan beri). AIA'ni tekshirib
    bo'lmasa, `tls_cert` va HSTS `NOT_MEASURED` — skan `complete = false`, asosiy to'plamga
    kirmaydi (§1) va sanaladi. `valid` va `complete` bo'lgan skanlar asosiy to'plamda qoladi:
    sertifikat xatosi o'lchash xatosi emas, saytning haqiqiy holati.
  - **(b) Sezgirlik — RFC 6797 talqinisiz:** shu skanlarda HSTS faqat sarlavha qiymati
    bo'yicha qayta hisoblanadi (tahlil darajasida, qoidalar o'zgarmaydi); natija asosiy
    xulosaning shu talqinga qanchalik bog'liqligini ko'rsatadi.
  - **(c) Sezgirlik — shu skanlarsiz:** O1–O3 `http_tls_verified = false` skanlarsiz qayta
    hisoblanadi.
  - Hisobotda shu skanlar soni sektorlar va xato turi (`verify_code`) bo'yicha. Xulosa (a)
    bo'yicha; (b) va (c) asosiy natijadan farqi bilan ko'rsatiladi.
- **2026-12-21 (1-to'lqindan oldin): panelning yangi o'lchovi yaroqliligi** (§8).
  - Yangi skani `valid = false` bo'lgan panel sayti bo'ylama asosiy tahlilga kirmaydi; u
    yaroqsizlar qatorida `new_invalid` bayrog'i va sababi bilan tavsifiy ilovada. P03
    preflight'da challenge sahifasini qaytardi; 1-to'lqin skanida ham shunday bo'lsa, P03
    `new_invalid: challenge` bilan shu qatorga tushadi.
  - P12: eski Sₙ `not_measured` edi (server RFC 5746 ni qo'llamagan); yangi preflight'da
    server uni qo'llaydi (legacy TLS yo'q). O'tish jadvalida alohida qator: "eski
    o'lchanmagan → yangi o'lchandi (server TLS sozlamasi o'zgargan)" — sayt o'zgarishi,
    metodika emas. Eski `not_measured` bayrog'i saqlanadi, shuning uchun P12 juft
    taqqoslashga (ΔS, ΔE) kirmaydi.
