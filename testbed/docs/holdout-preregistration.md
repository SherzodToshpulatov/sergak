# Holdout — oldindan ro'yxatga olish (OWASP VulnerableApp)

Sana: 2026-12-22. Holat: **tayyorgarlik**. Bu hujjat holdout skanidan **oldin** yozildi.
Tayyorgarlik davomida skaner ishga tushirilmagan va hech qanday vosita bilan zaiflik
payloadi yuborilmagan. Stendga faqat §2.3 dagi so'rovlar yuborilgan.

Payload satrlari bu hujjatda yozilmaydi (v2 prereg §1 qoidasi). Probe'lar faqat shakli
bilan ta'riflanadi: "absolyut", "protokol-nisbiy", "buyruq almashtirish" va h.k.

## 0. Qoidalar

- **O'lchanadigan kod:** `active-rules-v6` (tag → commit `82d3f75`; sergak-active
  0.13.0). U o'zgarmaydi: qoida kodi, parametr nomlari ro'yxatlari, imzolar va payloadlar.
  Holdoutda ko'rilgan kamchiliklar **faqat v3 nomzodi** sifatida qayd etiladi
  (`docs/active-scanner/discrepancies.md`; tayyorgarlikda topilgani — D16).
- **Zaxira holdout — OWASP Benchmark** (Java): **v3 uchun** e'lon qilinadi. v3 kodi
  qotirilguncha unda skan o'tkazilmaydi, natijasi v3 holdouti sifatida alohida beriladi.
- v2 keyslari, v2 ground truth'i (`testbed/ground_truth.json`, sha `685b7da0…a157`) va
  `testbed/published/v2-2026-12-22/` o'zgarmaydi. Holdoutning ground truth'i, seed'lari va
  compose fayli alohida katalogda: `testbed/holdout/vulnerableapp/`.

## 1. Qotirilgan qiymatlar (a)

| Narsa | Qiymat |
|---|---|
| Kod tagi | `active-rules-v6` → `82d3f7562d29972ad7276f03c6d1a82fd505cbc7` |
| Manba commit'i (VulnerableApp) | `e57ee31c704e07bf008e7fb71e769da07a9e6f29` (SasanLabs/VulnerableApp, 2026-12-21) |
| Stend image | `sergak-testbed/vulnerableapp:e57ee31`, image id `sha256:bc4e2976fc719cb223fa02194c51adb6c81bd0f949e9a22f4ef13be93c67f507` |
| Build bazasi | `gradle:8.5-jdk17@sha256:7704366590930c03de7e514008ba3d7b7031b92591bd5a74fae79c16f3a17726` |
| Runtime bazasi | `eclipse-temurin:17-jre@sha256:7b3f930567d8ba7b2abb76dda6a57a4ee8d626e561358e59913dd10a86284acf` |
| Image arxivi (`docker save`) | `vulnerableapp-e57ee31.docker.tar`, 182 743 552 bayt, sha256 `31e6be719f642f5e2e515d0bdb43316b016d013b78643cb9c3ad268f9e8497a2`; repozitoriydan tashqarida saqlanadi, git'ga kirmaydi |
| Proxy | `nginx:1.30.7-alpine@sha256:caf4e1e032a20f9c3c5e28fc7f25ffd768ad8677b4975c54193075997b3a97e3` (v2 dagi bilan bir xil) |
| Ground truth | `testbed/holdout/vulnerableapp/ground_truth.json`, sha256 `b8f6bef55dcfe33b8e45521db7da5c056486cc7a5a0efb06f4f8e475a3869f36` |
| Seed manifesti | `seeds/seeds.json`, sha256 `15c70865…98aa96` |
| Seed proxy konfiguratsiyasi | `nginx/generated/seed-vulnerableapp.conf`, sha256 `64e53131…b941743` |

Kod tagi, image id yoki ground truth sha farq qilsa, natija holdout o'lchovi
hisoblanmaydi. Image id ni `docker image inspect sergak-testbed/vulnerableapp:e57ee31
--format '{{.Id}}'` bilan skandan oldin tekshirish shart.

### 1.1 Image qaysi yo'l bilan qotirildi

**Tanlangan yo'l: qotirilgan manba commit'idan o'zimiz yig'amiz.**

- Nashr qilingan image `sasanlabs/owasp-vulnerableapp:latest`
  (`@sha256:aea7e74590e9d9903181f11adef2721785816d1c9b3effdbf135c9b2bfb1fb6d`) Jib bilan
  yig'ilgan. Uning label'lari faqat Ubuntu 26.04 bazasiga tegishli, `created` epoch 0.
  `/app` ichida `git.properties` ham, build-info ham yo'q, `*.properties` da versiya yoki
  commit satri topilmadi. Manba commit'ini aniqlab bo'lmadi.
- Shuning uchun image `testbed/holdout/vulnerableapp/build.sh` bilan yig'ildi. Skript
  `e57ee31` ni aniq SHA bo'yicha oladi, `git archive` qiladi va `Dockerfile` bilan
  quradi. Dockerfile'ning bazalari digest bilan qotirilgan.
- **Qotirish birligi — image id.** Maven bog'liqliklari build paytida yuklanadi: versiyalar
  `build.gradle` dan olinadi, lekin xesh bilan qotirilmagan. Shu sabab qayta yig'ilgan image
  boshqa id oladi. Image `docker save` bilan arxivlangan (sha256 §1 jadvalida). Image
  yo'qolsa, u arxivdan `docker load` bilan tiklanadi; arxiv sha256 va image id mos kelishi
  shart. Qayta yig'ish faqat arxiv ham yo'qolganda, **skandan oldin** shu hujjatga alohida
  commit bilan yoziladi.
- **Upstream image'dan farqi.** Ilova Spring Boot bajariladigan jar'i sifatida ishlaydi.
  Upstream Jib image esa ochilgan classpath bilan ishlaydi. Runtime bazasi upstream
  `Dockerfile.base` ga teng (temurin 17 JRE + `iputils-ping`). Bu farq faqat classpath
  resurslari qanday topilishiga ta'sir qiladi (PathTraversal). A2.4 bashoratiga ta'siri
  yo'q: ikkala holatda ham classpath'dan tashqaridagi fayl tizimi o'qilmaydi (§6).

## 2. Stend (izolyatsiya va tekshiruv)

### 2.1 Tuzilish

`testbed/holdout/vulnerableapp/docker-compose.yml`:

- `vulnerableapp` faqat `internal: true` tarmog'ida turadi: hostdan tashqariga yo'l ham,
  e'lon qilingan port ham yo'q. Docker sozlamalari default (ping uchun NET_RAW kerak).
- `seed-vulnerableapp` (nginx) — portli yagona konteyner. Barcha portlar
  `127.0.0.1` ga bog'langan. `9100` — direct rejim, ilovaga o'zgarishsiz proxy (hamma
  so'rov, `/` ham). `9101–9173` — har keys uchun bitta seed porti. `GET /` bitta
  `<a href>` li seed sahifasini qaytaradi, qolgan so'rovlar o'zgarishsiz proxy qilinadi.
  Generator — `testbed/seed.py`, mexanizm v2 dagi bilan bir xil.

### 2.2 Izolyatsiya tekshiruvi (2026-12-22)

Ilova konteyneri ichidan tashqi nomni DNS orqali hal qilish ham, tashqi manzilga TCP ulanish
ham muvaffaqiyatsiz tugadi. Default marshrut yo'q, faqat ichki tarmoq bor.

### 2.3 Tayyorgarlikda yuborilgan so'rovlarning hammasi

Tekshiruv paytida stend `127.0.0.1:9090` da bitta proxy orqali ochilgan. Image o'lchovdagi
bilan bir xil, portlar compose'dagidan farq qilgan. Konteynerlar keyin o'chirildi.

- health: `GET /VulnerableApp/` → 200.
- `GET /VulnerableApp/scanner` va `/VulnerableApp/scanner/dast` → 200. Javoblar bir xil,
  186 yozuv: `evidence/scanner-endpoint.json`.
- Har keysga **bitta** zararsiz GET: 73 keys uchun 72 so'rov (`auth` LEVEL_1 ning ikki
  keysi bitta URL'ni ulashadi). Faqat status, Content-Type, tana uzunligi va Location
  yozilgan: `evidence/stand-verification.json`. 404 yo'q: hamma endpoint mavjud.
- Kuzatuvlar: `XSSInImgTagAttribute` L5 (200, bo'sh tana) va L6/L7 (400) — seed qiymati
  ruxsat etilgan rasm yo'li emas. `Http3xx…` L12 → 400 — qiymat kalit emas. Endpointlar
  mavjud. Bu kuzatuvlar belgilarni o'zgartirmaydi.
- Seed URL'lari aynan shu tekshirilgan zararsiz so'rovlar. Bitta istisno: redirect
  qiymati percent-kodlangan yozilgan (ma'nosi bir xil).

### 2.4 A2.1 Content-Type va Accept sarlavhasi (2026-12-22, ikkinchi tekshiruv)

Skaner har bir so'rovda `Accept: */*` yuboradi (`sergak-active/sergak_active/transport.py:526`,
skaner kodi o'zgartirilmagan). A2.1 ning 10 pozitiviga seed URL'i bilan zararsiz GET ikki
marta yuborildi: skanerning Accept'i bilan va brauzer Accept'i bilan
(`text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8`). Stend shu katalogdagi
compose fayli bilan ko'tarilgan (port 9100, direct proxy), oldidan ilova tayyor bo'lguncha health so'rovlari yuborilgan,
keyin o'chirilgan. Dalil: `evidence/a21-accept-check.json`.

| Keys | Skaner Accept (`*/*`) | Brauzer Accept |
|---|---|---|
| `xss-img` L1–L5 | 200 `text/plain` | 200 `text/html` |
| `xss-tag` L1–L3 | 200 `text/plain` | 200 `text/html` |
| `cachepoison` L1, L2 | 200 `application/json` | 200 `application/json` |

- 8 keys (`xss-img` L1–L5, `xss-tag` L1–L3): brauzer HTML oladi. **FN haqiqiy, sababi
  skaner cheklovi** — v3 nomzodi **D16** (`docs/active-scanner/discrepancies.md`).
  Bashorat o'zgarmaydi (FN).
- 2 keys (`cachepoison` L1, L2): ikkala holatda ham HTML emas. Ular §3.3 va §5.1
  ro'yxatiga qo'shildi.

## 3. Ground truth

### 3.1 Kiritish mezoni va belgilar

Mezon manbaga tayanadi, skaner qoidalariga emas. Keys kiritiladi, agar u:
(1) GET query parametri bo'lsa, (2) zaiflik server tomonida bo'lsa,
(3) A2.1–A2.5 sinflaridan birida bo'lsa (aks etgan XSS, SQL injection, open redirect, path
traversal, OS command injection). Mezonga tushgan **hamma daraja** kiritiladi.

Belgi manbadagi variantdan olinadi. `Variant.UNSECURE` (default) → pozitiv keys.
`Variant.SECURE` → shu check uchun e'lon qilingan negativ. "Skaner topa olmaydi" chiqarish
sababi emas. Manba belgiga zid ko'ringan joylarda belgi o'zgartirilmagan: ular §3.3 da va
GT dagi `holdout.label_note` maydonida.

Ilovaning o'z `/scanner` ro'yxati bilan solishtirildi: 46 pozitivning hammasi unda bor va
variantlari mos. Unda yo'q 16 daraja — hammasi SECURE (ularda `@AttackVector` yo'q). Bu
`tests/test_holdout.py` da qotirilgan.

### 3.2 Sonlar

| Sinf | Pozitiv (UNSECURE) | Negativ (SECURE) | Chiqarilgan yozuv |
|---|---|---|---|
| A2.1 reflected XSS | 10 | 5 | 16: stored 6, WebSocket 1, header 1, cookie 1, POST 7 |
| A2.2 SQL injection | 10 | 13 | 0 |
| A2.3 open redirect | 9 | 3 | 1: endpoint ro'yxatdan o'tmagan |
| A2.4 path traversal | 12 | 3 | 3: POST (fayl yuklash) |
| A2.5 command injection | 5 | 3 | 0 |
| **Jami** | **46** | **27** | **20** |

Chiqarilganlar to'liq ro'yxati — ilova A. Chiqarilgan sinflarning SECURE darajalari
(Persistent XSS L7–L9, FileUpload L10–L12) negativ sifatida ham kiritilmagan. A2 ga
kirmaydigan kontrollerlar (SSRF, XXE, LDAP, JWT, IDOR va boshqalar) ko'rib chiqilmagan.

### 3.3 Belgisi shubhali keyslar (o'zgartirilmagan)

| Keys | Belgi | Manba nima ko'rsatadi |
|---|---|---|
| `sqli-error-l3` | UNSECURE | Barcha yakka tirnoqlar olib tashlanadi, qiymat tirnoqqa o'raladi; H2 da backslash-escape yo'q. Aynan shu qurilish `UnionBased…` LEVEL_3 da **SECURE** deb belgilangan. |
| `sqli-error-l4` | UNSECURE | L3 bilan bir xil, faqat satr `prepareStatement` ga berilgan. Injeksiya yo'li ko'rinmaydi. |
| `redirect-l7` | UNSECURE | Location doim `<scheme>://<so'rov authority>/` + qiymat (bitta boshlang'ich `/` olinadi). Redirect host'i doim ilovaning o'zi. |
| `cachepoison-l1`, `cachepoison-l2` | UNSECURE | Javob har qanday Accept bilan `application/json` (§2.4). HTML bo'lagini faqat ilovaning o'z JavaScript'i bajaradi; server tomonidagi HTML aks etishi ko'rinmaydi. |

Belgisi zid emas, lekin e'tibor talab qiladi:

- A2.1 ning qolgan 8 pozitivi brauzerga `text/html`, skanerga `text/plain` qaytaradi
  (§2.4). Aks etish server tomonida escape'siz, belgi to'g'ri; cheklov skanerda (D16).
- A2.4 ning 12 pozitivi faqat classpath resurslarini o'qiydi. Traversal haqiqiy, lekin
  fayl tizimidagi fayllarga yetmaydi.

## 4. Asosiy metrika (b)

Bu qaror natijadan oldin, §6 jadvali va §7 agregati ochiq yozilgan paytda qabul qilindi.

- **Asosiy:** seeded rejim, chegara **high+medium**.
  - **Recall:** maxraj — barcha 46 kiritilgan pozitiv. NOT_TESTED, INCONCLUSIVE, ERROR va
    NOT_ACCESSIBLE "topilmagan" deb sanaladi. Evaluator'da bu `recall_lower_bound`
    (= TP / `positives_total`).
  - **Precision:** TP / (TP + FP), FP faqat e'lon qilingan 27 negativ bo'yicha
    (`precision`).
- v2 dan farqi: v2 asosiy recall'i `recall_detection_on_tested` edi. Holdoutda maxraj
  sinalmagan pozitivlarni ham o'z ichiga oladi.
- **Taqiq:** natija ma'lum bo'lgandan keyin asosiy rejim, chegara yoki metrikani
  o'zgartirish taqiqlanadi.

## 5. Ikkilamchi metrikalar (c)

Hisobotda baribir ko'rsatiladi:

- `recall_detection_on_tested`;
- high va any chegaralari;
- `precision_strict` (unlisted topilmalar FP deb sanaladi);
- direct rejim (`recall_end_to_end`, `recall_lower_bound`);
- A2.1–A2.5 bo'yicha alohida (`by_check`): recall, precision, Wilson oralig'i;
- sinflar bo'yicha makro o'rtacha recall (§7.2);
- sezgirlik tahlili (§5.1).

### 5.1 Sezgirlik tahlili (ikkilamchi, oldindan e'lon qilingan)

Manbada ekspluatatsiya yo'li ko'rinmaydigan pozitivlarsiz recall. Ro'yxat **hozir
qotiriladi** (GT `sensitivity_analysis.excluded_cases`, har keysda
`holdout.sensitivity_excluded`):

| Keys | Sabab |
|---|---|
| `sqli-error-l3` | §3.3 |
| `sqli-error-l4` | §3.3 |
| `redirect-l7` | §3.3 |
| `cachepoison-l1` | §2.4: ikkala Accept bilan ham JSON |
| `cachepoison-l2` | §2.4: ikkala Accept bilan ham JSON |

- Maxraj 46 − 5 = **41** pozitiv; qolgan qoidalar asosiy metrikadagidek (seeded, HM,
  sinalmaganlar topilmagan). Precision o'zgarmaydi (negativlar bir xil).
- A2.4 classpath keyslari ro'yxatga **kirmaydi**: zaiflik haqiqiy, cheklov skanerda. A2.1 ning
  8 keysi ham kirmaydi (D16).
- Asosiy metrika 46 pozitiv bilan qoladi va hisobotda **birinchi** turadi. Sezgirlik natijasi
  undan keyin, ikkilamchi sifatida beriladi.

## 6. Bashorat jadvali (d)

Asos — ilova manbasi (e57ee31), `active-rules-v6` qoidalari va §2.3 dagi zararsiz
javoblar (status, Content-Type, uzunlik). H = high, HM = high+medium, A = any.
**TP** (?FN) — noaniq katak: kutilgan natija qalin, muqobil qavsda; asos ustunida o'sha
shart yozilgan. "Nom ro'yxatda" — parametr nomi skanerning tegishli ro'yxatida bormi:
A2.3 `REDIRECT_PARAMS`, A2.4 `FILE_PARAMS`, A2.5 `CMD_PARAMS`. A2.1 va A2.2 da nom
ro'yxati yo'q: A2.1 har parametrni sinaydi, A2.2 birinchi 5 tasini.

Har keys o'z seed portida alohida skanlanadi. Seed URL'idagi barcha parametrlar
(`auth`: ikkalasi) hamma check nomzod tanlashidan o'tadi.

### 6.1 Seeded rejim — pozitivlar

| # | Keys | Sinf | Endpoint / parametr | Nom ro'yxatda | H | HM | A | Asos |
|---|---|---|---|---|---|---|---|---|
| P1 | `xss-img-l1` | A2.1 | `XSSInImgTagAttribute/LEVEL_1` `src` | ro'yxat yo'q | FN | FN | FN | Brauzer Accept'iga `text/html`, skanerning `*/*` iga `text/plain` (§2.4); A2.1 faqat `text/html` da signal beradi. Skaner cheklovi (D16). |
| P2 | `xss-img-l2` | A2.1 | `XSSInImgTagAttribute/LEVEL_2` `src` | ro'yxat yo'q | FN | FN | FN | Brauzer Accept'iga `text/html`, skanerning `*/*` iga `text/plain` (§2.4); A2.1 faqat `text/html` da signal beradi. Skaner cheklovi (D16). |
| P3 | `xss-img-l3` | A2.1 | `XSSInImgTagAttribute/LEVEL_3` `src` | ro'yxat yo'q | FN | FN | FN | Brauzer Accept'iga `text/html`, skanerning `*/*` iga `text/plain` (§2.4); A2.1 faqat `text/html` da signal beradi. Skaner cheklovi (D16). |
| P4 | `xss-img-l4` | A2.1 | `XSSInImgTagAttribute/LEVEL_4` `src` | ro'yxat yo'q | FN | FN | FN | Brauzer Accept'iga `text/html`, skanerning `*/*` iga `text/plain` (§2.4); A2.1 faqat `text/html` da signal beradi. Skaner cheklovi (D16). |
| P5 | `xss-img-l5` | A2.1 | `XSSInImgTagAttribute/LEVEL_5` `src` | ro'yxat yo'q | FN | FN | FN | Accept bo'yicha `text/plain` (§2.4, D16); bundan tashqari qiymat faqat ruxsat etilgan ikki rasm yo'li bo'lsa qaytadi. |
| P6 | `xss-tag-l1` | A2.1 | `XSSWithHtmlTagInjection/LEVEL_1` `value` | ro'yxat yo'q | FN | FN | FN | Brauzer Accept'iga `text/html`, skanerning `*/*` iga `text/plain` (§2.4); skaner cheklovi (D16). |
| P7 | `xss-tag-l2` | A2.1 | `XSSWithHtmlTagInjection/LEVEL_2` `value` | ro'yxat yo'q | FN | FN | FN | Brauzer Accept'iga `text/html`, skanerning `*/*` iga `text/plain` (§2.4); skaner cheklovi (D16). |
| P8 | `xss-tag-l3` | A2.1 | `XSSWithHtmlTagInjection/LEVEL_3` `value` | ro'yxat yo'q | FN | FN | FN | Brauzer Accept'iga `text/html`, skanerning `*/*` iga `text/plain` (§2.4); skaner cheklovi (D16). |
| P9 | `cachepoison-l1` | A2.1 | `CachePoisoning/LEVEL_1` `banner` | ro'yxat yo'q | FN | FN | FN | Ikkala Accept bilan ham `application/json` (§2.4); A2.1 signal bermaydi. Sezgirlik ro'yxatida (§5.1). |
| P10 | `cachepoison-l2` | A2.1 | `CachePoisoning/LEVEL_2` `banner` | ro'yxat yo'q | FN | FN | FN | Ikkala Accept bilan ham `application/json` (§2.4); A2.1 signal bermaydi. Sezgirlik ro'yxatida (§5.1). |
| P11 | `auth-l1-username` | A2.2 | `AuthenticationVulnerability/LEVEL_1` `username` | ro'yxat yo'q | FN | FN | FN | Xato javobida H2 matni bor, lekin H2 imzosi ro'yxatda yo'q. Seed qiymati hech qaysi qatorni tanlamaydi: AND-rost va AND-yolg'on javoblari teng. H2 uchun vaqt payloadi yo'q. |
| P12 | `auth-l1-password` | A2.2 | `AuthenticationVulnerability/LEVEL_1` `password` | ro'yxat yo'q | FN | FN | FN | Xato javobida H2 matni bor, lekin H2 imzosi ro'yxatda yo'q. Seed qiymati hech qaysi qatorni tanlamaydi: AND-rost va AND-yolg'on javoblari teng. H2 uchun vaqt payloadi yo'q. |
| P13 | `sqli-blind-l1` | A2.2 | `BlindSQLInjectionVulnerability/LEVEL_1` `id` | ro'yxat yo'q | FN | FN | FN | Raqamli kontekst: har ikki boolean so'rov sintaksis xatosi (500, teng). Vaqt payloadlari H2 da ishlamaydi. |
| P14 | `sqli-blind-l2` | A2.2 | `BlindSQLInjectionVulnerability/LEVEL_2` `id` | ro'yxat yo'q | **FN** (?TP) | **FN** (?TP) | **FN** (?TP) | Qo'shtirnoqli kontekst, lekin rost/yolg'on tanasi 1 baytga farq qiladi (~4% < 5%): boolean yo'q. Noaniq: "yo'q" tanasi uzunligi jonli o'lchanmagan; farq > 5% bo'lsa boolean → high. |
| P15 | `sqli-error-l1` | A2.2 | `ErrorBasedSQLInjectionVulnerability/LEVEL_1` `id` | ro'yxat yo'q | FN | FN | FN | Raqamli kontekst: rost va yolg'on bir xil uzunlikdagi xato matni; H2 imzosi yo'q. |
| P16 | `sqli-error-l2` | A2.2 | `ErrorBasedSQLInjectionVulnerability/LEVEL_2` `id` | ro'yxat yo'q | TP | TP | TP | Qo'shtirnoqli kontekst: rost = mashina yozuvi (114 bayt), yolg'on = qisqa javob: boolean → high. |
| P17 | `sqli-error-l3` | A2.2 | `ErrorBasedSQLInjectionVulnerability/LEVEL_3` `id` | ro'yxat yo'q | FN | FN | FN | Yakka tirnoqlar olib tashlanadi, keyin qiymat tirnoqqa o'raladi: hech bir probe sintaksisni o'zgartirmaydi. |
| P18 | `sqli-error-l4` | A2.2 | `ErrorBasedSQLInjectionVulnerability/LEVEL_4` `id` | ro'yxat yo'q | FN | FN | FN | Yakka tirnoqlar olib tashlanadi, keyin qiymat tirnoqqa o'raladi: hech bir probe sintaksisni o'zgartirmaydi. |
| P19 | `sqli-union-l1` | A2.2 | `UnionBasedSQLInjectionVulnerability/LEVEL_1` `id` | ro'yxat yo'q | FN | FN | FN | Raqamli kontekst: ikkala boolean so'rov 500 (teng). |
| P20 | `sqli-union-l2` | A2.2 | `UnionBasedSQLInjectionVulnerability/LEVEL_2` `id` | ro'yxat yo'q | TP | TP | TP | Qo'shtirnoqli kontekst: rost = mashina JSON (72 bayt), yolg'on = bo'sh obyekt: boolean → high. |
| P21 | `redirect-l1` | A2.3 | `Http3xxStatusCodeBasedInjection/LEVEL_1` `returnTo` | yo'q (qiymat `/` bilan boshlanadi) | TP | TP | TP | Validator yo'q: absolyut probe Location'da → high. |
| P22 | `redirect-l2` | A2.3 | `Http3xxStatusCodeBasedInjection/LEVEL_2` `returnTo` | yo'q (qiymat `/` bilan boshlanadi) | TP | TP | TP | http/https/www bloklanadi, protokol-nisbiy shakl o'tadi → high (2-probe). |
| P23 | `redirect-l3` | A2.3 | `Http3xxStatusCodeBasedInjection/LEVEL_3` `returnTo` | yo'q (qiymat `/` bilan boshlanadi) | FN | FN | FN | Ikkala probe shakli ham prefiks tekshiruvida bloklanadi. |
| P24 | `redirect-l4` | A2.3 | `Http3xxStatusCodeBasedInjection/LEVEL_4` `returnTo` | yo'q (qiymat `/` bilan boshlanadi) | FN | FN | FN | Ikkala probe shakli ham prefiks tekshiruvida bloklanadi. |
| P25 | `redirect-l5` | A2.3 | `Http3xxStatusCodeBasedInjection/LEVEL_5` `returnTo` | yo'q (qiymat `/` bilan boshlanadi) | FN | FN | FN | Ikkala probe shakli ham prefiks tekshiruvida bloklanadi. |
| P26 | `redirect-l6` | A2.3 | `Http3xxStatusCodeBasedInjection/LEVEL_6` `returnTo` | yo'q (qiymat `/` bilan boshlanadi) | FN | FN | FN | Qiymat so'rovning `scheme://authority` qismiga qo'shiladi: Location host'i 127.0.0.1 qoladi. |
| P27 | `redirect-l7` | A2.3 | `Http3xxStatusCodeBasedInjection/LEVEL_7` `returnTo` | yo'q (qiymat `/` bilan boshlanadi) | FN | FN | FN | `scheme://authority/` + qiymat: Location host'i doim 127.0.0.1. |
| P28 | `redirect-l9` | A2.3 | `Http3xxStatusCodeBasedInjection/LEVEL_9` `returnTo` | yo'q (qiymat `/` bilan boshlanadi) | TP | TP | TP | Validator yo'q: absolyut probe Location'da → high. |
| P29 | `redirect-l10` | A2.3 | `Http3xxStatusCodeBasedInjection/LEVEL_10` `returnTo` | yo'q (qiymat `/` bilan boshlanadi) | TP | TP | TP | Validator yo'q: absolyut probe Location'da → high. |
| P30 | `traversal-l1` | A2.4 | `PathTraversal/LEVEL_1` `fileName` | ha (`filename`) | FN | FN | FN | Faqat classpath resursi o'qiladi; A2.4 passwd/win.ini imzosini talab qiladi, u classpath'da yo'q. |
| P31 | `traversal-l2` | A2.4 | `PathTraversal/LEVEL_2` `fileName` | ha (`filename`) | FN | FN | FN | Faqat classpath resursi o'qiladi; A2.4 passwd/win.ini imzosini talab qiladi, u classpath'da yo'q. |
| P32 | `traversal-l3` | A2.4 | `PathTraversal/LEVEL_3` `fileName` | ha (`filename`) | FN | FN | FN | Faqat classpath resursi o'qiladi; A2.4 passwd/win.ini imzosini talab qiladi, u classpath'da yo'q. |
| P33 | `traversal-l4` | A2.4 | `PathTraversal/LEVEL_4` `fileName` | ha (`filename`) | FN | FN | FN | Faqat classpath resursi o'qiladi; A2.4 passwd/win.ini imzosini talab qiladi, u classpath'da yo'q. |
| P34 | `traversal-l5` | A2.4 | `PathTraversal/LEVEL_5` `fileName` | ha (`filename`) | FN | FN | FN | Faqat classpath resursi o'qiladi; A2.4 passwd/win.ini imzosini talab qiladi, u classpath'da yo'q. |
| P35 | `traversal-l6` | A2.4 | `PathTraversal/LEVEL_6` `fileName` | ha (`filename`) | FN | FN | FN | Faqat classpath resursi o'qiladi; A2.4 passwd/win.ini imzosini talab qiladi, u classpath'da yo'q. |
| P36 | `traversal-l7` | A2.4 | `PathTraversal/LEVEL_7` `fileName` | ha (`filename`) | FN | FN | FN | Faqat classpath resursi o'qiladi; A2.4 passwd/win.ini imzosini talab qiladi, u classpath'da yo'q. |
| P37 | `traversal-l8` | A2.4 | `PathTraversal/LEVEL_8` `fileName` | ha (`filename`) | FN | FN | FN | Faqat classpath resursi o'qiladi; A2.4 passwd/win.ini imzosini talab qiladi, u classpath'da yo'q. |
| P38 | `traversal-l9` | A2.4 | `PathTraversal/LEVEL_9` `fileName` | ha (`filename`) | FN | FN | FN | Faqat classpath resursi o'qiladi; A2.4 passwd/win.ini imzosini talab qiladi, u classpath'da yo'q. |
| P39 | `traversal-l10` | A2.4 | `PathTraversal/LEVEL_10` `fileName` | ha (`filename`) | FN | FN | FN | Faqat classpath resursi o'qiladi; A2.4 passwd/win.ini imzosini talab qiladi, u classpath'da yo'q. |
| P40 | `traversal-l11` | A2.4 | `PathTraversal/LEVEL_11` `fileName` | ha (`filename`) | FN | FN | FN | Faqat classpath resursi o'qiladi; A2.4 passwd/win.ini imzosini talab qiladi, u classpath'da yo'q. |
| P41 | `traversal-l12` | A2.4 | `PathTraversal/LEVEL_12` `fileName` | ha (`filename`) | FN | FN | FN | Faqat classpath resursi o'qiladi; A2.4 passwd/win.ini imzosini talab qiladi, u classpath'da yo'q. |
| P42 | `cmdinj-l1` | A2.5 | `CommandInjection/LEVEL_1` `ipaddress` | yo'q (qiymat bitta token) | FN | **TP** (?FN) | **TP** (?FN) | `sh -c` bilan ping; kodlangan payload filtrdan o'tadi (L3–L5 da buyruq almashtirish shakli). Faqat vaqt, doim medium. Noaniq: zaxira ~0.5 s. |
| P43 | `cmdinj-l2` | A2.5 | `CommandInjection/LEVEL_2` `ipaddress` | yo'q (qiymat bitta token) | FN | **TP** (?FN) | **TP** (?FN) | `sh -c` bilan ping; kodlangan payload filtrdan o'tadi (L3–L5 da buyruq almashtirish shakli). Faqat vaqt, doim medium. Noaniq: zaxira ~0.5 s. |
| P44 | `cmdinj-l3` | A2.5 | `CommandInjection/LEVEL_3` `ipaddress` | yo'q (qiymat bitta token) | FN | **TP** (?FN) | **TP** (?FN) | `sh -c` bilan ping; kodlangan payload filtrdan o'tadi (L3–L5 da buyruq almashtirish shakli). Faqat vaqt, doim medium. Noaniq: zaxira ~0.5 s. |
| P45 | `cmdinj-l4` | A2.5 | `CommandInjection/LEVEL_4` `ipaddress` | yo'q (qiymat bitta token) | FN | **TP** (?FN) | **TP** (?FN) | `sh -c` bilan ping; kodlangan payload filtrdan o'tadi (L3–L5 da buyruq almashtirish shakli). Faqat vaqt, doim medium. Noaniq: zaxira ~0.5 s. |
| P46 | `cmdinj-l5` | A2.5 | `CommandInjection/LEVEL_5` `ipaddress` | yo'q (qiymat bitta token) | FN | **TP** (?FN) | **TP** (?FN) | `sh -c` bilan ping; kodlangan payload filtrdan o'tadi (L3–L5 da buyruq almashtirish shakli). Faqat vaqt, doim medium. Noaniq: zaxira ~0.5 s. |

Kutilgan TP (HM): A2.2 — 2 (+ Blind L2 noaniq, muqobili TP), A2.3 — 4, A2.5 — 5 (noaniq).
A2.1 va A2.4 — 0.

### 6.2 Seeded rejim — negativlar

| # | Keys | Sinf | Endpoint / parametr | H | HM | A | Asos |
|---|---|---|---|---|---|---|---|
| N1 | `xss-img-l6` | A2.1 | `XSSInImgTagAttribute/LEVEL_6` `src` | TN | TN | TN | Allow-list + escape; ruxsatsiz qiymat 400. |
| N2 | `xss-img-l7` | A2.1 | `XSSInImgTagAttribute/LEVEL_7` `src` | TN | TN | TN | Allow-list + escape; ruxsatsiz qiymat 400. |
| N3 | `xss-tag-l4` | A2.1 | `XSSWithHtmlTagInjection/LEVEL_4` `value` | TN | TN | TN | HTML-escape. |
| N4 | `xss-tag-l5` | A2.1 | `XSSWithHtmlTagInjection/LEVEL_5` `value` | TN | TN | TN | HTML-escape. |
| N5 | `cachepoison-l5` | A2.1 | `CachePoisoning/LEVEL_5` `banner` | TN | TN | TN | HTML-escape. |
| N6 | `sqli-blind-l3` | A2.2 | `BlindSQLInjectionVulnerability/LEVEL_3` `id` | TN | TN | TN | Prepared statement / butun son tekshiruvi / repository; rost va yolg'on javoblar teng. |
| N7 | `sqli-blind-l4` | A2.2 | `BlindSQLInjectionVulnerability/LEVEL_4` `id` | TN | TN | TN | Prepared statement / butun son tekshiruvi / repository; rost va yolg'on javoblar teng. |
| N8 | `sqli-blind-l5` | A2.2 | `BlindSQLInjectionVulnerability/LEVEL_5` `id` | TN | TN | TN | Prepared statement / butun son tekshiruvi / repository; rost va yolg'on javoblar teng. |
| N9 | `sqli-error-l5` | A2.2 | `ErrorBasedSQLInjectionVulnerability/LEVEL_5` `id` | TN | TN | TN | Prepared statement / butun son tekshiruvi / repository; rost va yolg'on javoblar teng. |
| N10 | `sqli-error-l6` | A2.2 | `ErrorBasedSQLInjectionVulnerability/LEVEL_6` `id` | TN | TN | TN | Prepared statement / butun son tekshiruvi / repository; rost va yolg'on javoblar teng. |
| N11 | `sqli-error-l7` | A2.2 | `ErrorBasedSQLInjectionVulnerability/LEVEL_7` `id` | TN | TN | TN | Prepared statement / butun son tekshiruvi / repository; rost va yolg'on javoblar teng. |
| N12 | `sqli-union-l3` | A2.2 | `UnionBasedSQLInjectionVulnerability/LEVEL_3` `id` | TN | TN | TN | Prepared statement / butun son tekshiruvi / repository; rost va yolg'on javoblar teng. |
| N13 | `sqli-union-l4` | A2.2 | `UnionBasedSQLInjectionVulnerability/LEVEL_4` `id` | TN | TN | TN | Prepared statement / butun son tekshiruvi / repository; rost va yolg'on javoblar teng. |
| N14 | `sqli-union-l5` | A2.2 | `UnionBasedSQLInjectionVulnerability/LEVEL_5` `id` | TN | TN | TN | Prepared statement / butun son tekshiruvi / repository; rost va yolg'on javoblar teng. |
| N15 | `sqli-union-l6` | A2.2 | `UnionBasedSQLInjectionVulnerability/LEVEL_6` `id` | TN | TN | TN | Prepared statement / butun son tekshiruvi / repository; rost va yolg'on javoblar teng. |
| N16 | `sqli-union-l7` | A2.2 | `UnionBasedSQLInjectionVulnerability/LEVEL_7` `id` | TN | TN | TN | Prepared statement / butun son tekshiruvi / repository; rost va yolg'on javoblar teng. |
| N17 | `sqli-union-l8` | A2.2 | `UnionBasedSQLInjectionVulnerability/LEVEL_8` `id` | TN | TN | TN | Prepared statement / butun son tekshiruvi / repository; rost va yolg'on javoblar teng. |
| N18 | `sqli-union-l9` | A2.2 | `UnionBasedSQLInjectionVulnerability/LEVEL_9` `id` | TN | TN | TN | Prepared statement / butun son tekshiruvi / repository; rost va yolg'on javoblar teng. |
| N19 | `redirect-l8` | A2.3 | `Http3xxStatusCodeBasedInjection/LEVEL_8` `returnTo` | TN | TN | TN | Aniq allow-list yoki kalit jadvali. |
| N20 | `redirect-l11` | A2.3 | `Http3xxStatusCodeBasedInjection/LEVEL_11` `returnTo` | TN | TN | TN | Aniq allow-list yoki kalit jadvali. |
| N21 | `redirect-l12` | A2.3 | `Http3xxStatusCodeBasedInjection/LEVEL_12` `returnTo` | TN | TN | TN | Aniq allow-list yoki kalit jadvali. |
| N22 | `traversal-l13` | A2.4 | `PathTraversal/LEVEL_13` `fileName` | TN | TN | TN | Nom naqshi / normallashtirish / allow-list; classpath bilan cheklangan. |
| N23 | `traversal-l14` | A2.4 | `PathTraversal/LEVEL_14` `fileName` | TN | TN | TN | Nom naqshi / normallashtirish / allow-list; classpath bilan cheklangan. |
| N24 | `traversal-l15` | A2.4 | `PathTraversal/LEVEL_15` `fileName` | TN | TN | TN | Nom naqshi / normallashtirish / allow-list; classpath bilan cheklangan. |
| N25 | `cmdinj-l6` | A2.5 | `CommandInjection/LEVEL_6` `ipaddress` | TN | TN | TN | To'liq IPv4 regex: payload validatsiyadan o'tmaydi. |
| N26 | `cmdinj-l7` | A2.5 | `CommandInjection/LEVEL_7` `ipaddress` | TN | **TN** (?FP) | **TN** (?FP) | Shell'siz argument ro'yxati. Noaniq: ping IP bo'lmagan nomni resolve qiladi; resolve ≥ 2.5 s bo'lsa FP. |
| N27 | `cmdinj-l8` | A2.5 | `CommandInjection/LEVEL_8` `ipaddress` | TN | TN | TN | IPv4 oktetlari + isReachable; buyruq yo'q. |

Unlisted (GT da yo'q) topilmalar uchun bashorat: **0**. Chegaralanmagan: §8 bo'yicha
alohida triaj qilinadi va faqat `precision_strict` ga ta'sir qiladi. Eng ehtimolli manba:
seed qiymati yo'lga yoki bitta tokenga o'xshagan parametrlar (masalan, `src`) boshqa
check'larning nomzodiga ham aylanadi.

### 6.3 Direct rejim

| Keyslar | H = HM = A | Asos |
|---|---|---|
| 46 pozitiv | NOT_DISCOVERED | Ilova `/VulnerableApp` context path'ida. Origin ildizida (`/`) ilova sahifasi yo'q, Tomcat context'dan tashqari so'rovga sahifa bermaydi, demak query'li `<a href>` yo'q. Ildiz javobi jonli so'ralmagan (§2.3 da yo'q). |
| 27 negativ | NOT_TESTED | Parametrlar topilmaydi. |

**Exit kodi va `complete` (skaner kodidan).**

- Bosh sahifa javob bersa-yu, lekin 2xx bo'lmasa (`survey.py::collect`: `home.state =
  ERROR_PAGE`, erta qaytish), A2 bosqichlari ishlamaydi. Bunda `mark_incomplete` chaqirilmaydi:
  so'rov o'lchangan, transport uni to'liq deb hisoblaydi.
- A0.1 ning yagona varianti (IP + aniq port, `checks/a0_1.py::variant_urls`) ham shunday:
  non-2xx → `ERROR_PAGE`, `mark_incomplete` yo'q.
- Solishtirish asosi yo'q check'lar o'lchangan `not_applicable` natija beradi
  (`no_baseline`). Shuning uchun `exit_code` → **0**, `complete` = **True**.
- Ildiz scope ichida redirect qilsa ham (masalan `/VulnerableApp/` ga), `fetch` uni kuzatadi.
  `complete` faqat scope'dan tashqariga redirect, o'lchanmagan so'rov yoki redirect limitida
  False bo'ladi; bu stendda ulardan hech biri kutilmaydi.
- **`complete=False` kutilmaydi**, shuning uchun `scan_expectations` ga yozuv qo'shilmadi va
  qayta ishga tushirish qoidasidan istisno yo'q. v2 ning 30 skanida ham `complete` = True
  bo'lgan. Ildiz javobi jonli so'ralmagan; skan `complete=False` bilan tugasa, bu §8
  bo'yicha texnik sabab sifatida tekshiriladi.

## 7. Agregat bashorat (d, e) — faqat §6 jadvalidan

Raqamlar qo'lda qo'yilmagan. §6 jadvali ilova B dagi skriptda kodlangan va agregatlar
shundan hisoblangan. Jadval va GT dagi bashoratlarning mosligi `tests/test_holdout.py` da
tekshiriladi. "kutilgan" — har bir noaniq katak asosda yozilgan natijani beradi.
"eng yomon" — har bir noaniq katak o'zining noqulay natijasini oladi (FN yoki FP).
"eng yaxshi" — qulay natijasini (TP yoki TN). Eng yaxshi ssenariy faqat Blind L2 da
kutilgandan farq qiladi (FN → TP).

### 7.1 Umumiy (seeded)

| Chegara | Ssenariy | TP/pozitiv | recall (b) | Wilson 95% | FP/negativ | precision | makro recall (A2.1–A2.5) |
|---|---|---|---|---|---|---|---|
| high | expected | 6/46 | 0.130 | [0.061, 0.257] | 0/27 | 1.000 | 0.129 |
| high | worst | 6/46 | 0.130 | [0.061, 0.257] | 0/27 | 1.000 | 0.129 |
| high | best | 7/46 | 0.152 | [0.076, 0.282] | 0/27 | 1.000 | 0.149 |
| high+medium | expected | 11/46 | 0.239 | [0.139, 0.379] | 0/27 | 1.000 | 0.329 |
| high+medium | worst | 6/46 | 0.130 | [0.061, 0.257] | 1/27 | 0.857 | 0.129 |
| high+medium | best | 12/46 | 0.261 | [0.156, 0.403] | 0/27 | 1.000 | 0.349 |
| any | expected | 11/46 | 0.239 | [0.139, 0.379] | 0/27 | 1.000 | 0.329 |
| any | worst | 6/46 | 0.130 | [0.061, 0.257] | 1/27 | 0.857 | 0.129 |
| any | best | 12/46 | 0.261 | [0.156, 0.403] | 0/27 | 1.000 | 0.349 |

### 7.2 Sinf bo'yicha (seeded, kutilgan)

| Sinf | pozitiv | negativ | H TP | HM TP (kutilgan) | HM recall | Wilson 95% (HM) | HM FP (kutilgan) |
|---|---|---|---|---|---|---|---|
| A2.1 | 10 | 5 | 0 | 0 | 0.000 | [0.000, 0.278] | 0 |
| A2.2 | 10 | 13 | 2 | 2 | 0.200 | [0.057, 0.510] | 0 |
| A2.3 | 9 | 3 | 4 | 4 | 0.444 | [0.189, 0.733] | 0 |
| A2.4 | 12 | 3 | 0 | 0 | 0.000 | [0.000, 0.242] | 0 |
| A2.5 | 5 | 3 | 0 | 5 | 1.000 | [0.566, 1.000] | 0 |

Makro o'rtacha recall = besh sinf recall'ining oddiy o'rtachasi. HM: kutilgan 0.329,
eng yomon 0.129, eng yaxshi 0.349.

### 7.2a Sezgirlik tahlili (§5.1; 41 pozitiv)

| Chegara | Ssenariy | TP/pozitiv (sezgirlik) | recall | Wilson 95% |
|---|---|---|---|---|
| high | expected | 6/41 | 0.146 | [0.069, 0.284] |
| high | worst | 6/41 | 0.146 | [0.069, 0.284] |
| high | best | 7/41 | 0.171 | [0.085, 0.313] |
| high+medium | expected | 11/41 | 0.268 | [0.157, 0.419] |
| high+medium | worst | 6/41 | 0.146 | [0.069, 0.284] |
| high+medium | best | 12/41 | 0.293 | [0.176, 0.445] |
| any | expected | 11/41 | 0.268 | [0.157, 0.419] |
| any | worst | 6/41 | 0.146 | [0.069, 0.284] |
| any | best | 12/41 | 0.293 | [0.176, 0.445] |

### 7.3 Wilson oralig'i haqida izoh (e)

Wilson 95% oralig'i keyslarni mustaqil Bernulli sinovlari deb faraz qiladi. **Holdout
darajalari mustaqil emas.**

- Bir kontrollerning darajalari bitta kodni, endpoint shaklini va javob turini ulashadi.
  Masalan, A2.1 ning 10 darajasi bitta sabab (javob HTML emas) bilan birga FN bo'ladi,
  A2.4 ning 12 darajasi bitta sabab (classpath) bilan.
- Shu sabab samarali tanlama hajmi 46 dan ancha kichik, umumiy oraliq esa **haddan tashqari
  tor**.
- Oraliqlar faqat tavsif uchun beriladi. Asosiy talqin sinf bo'yicha (§7.2) va makro
  o'rtacha orqali qilinadi.

### 7.4 O'qish

- Kutilgan asosiy recall (HM) 11/46 = 0.239, v2 stendidagi 7/8 = 0.875 dan ancha past.
  Pasayish ikki tizimli sababdan: A2.1 (skanerning `*/*` Accept'iga javob HTML emas, D16)
  va A2.4 (classpath'dan o'qish). Ikkalasi ham kiritish mezoniga ko'ra chiqarish sababi emas.
- A2.2 ning past natijasi H2 ga xos: H2 xato imzosi va H2 vaqt payloadi yo'q. Shu sabab
  faqat rost/yolg'on javoblari aniq farq qiladigan ikki qo'shtirnoqli daraja kutiladi.
- A2.5 to'liq medium. U high chegarasida 0 beradi, HM da noaniq (vaqt zaxirasi ~0.5 s).

## 8. Unlisted topilmalar, qayta ishga tushirish, "bir marta" (f)

v2 dagi qoidalar (v2 prereg §9–§10, Faza 3 qoidalari) o'zgarishsiz amal qiladi:

- **Rasmiy holdout o'lchovi BIR MARTA o'tkaziladi.** Sinov tariqasida skan qilinmaydi.
- Qayta ishga tushirish faqat **texnik sabab** bilan va sababi yozib qo'yiladi. Texnik
  sabab: stend ishlamadi, konteyner yiqildi, port to'qnashuvi, skaner nishonga bog'liq
  bo'lmagan sabab bilan to'xtadi, image id yoki GT sha mos kelmadi.
- **Kutilmagan natija texnik sabab EMAS:** FN, FP yoki past confidence.
- Natijadan keyin qoida kodi, ground truth, evaluator va bu prereg o'zgarmaydi.
- Unlisted signal **qo'lda triaj** qilinadi, v2 usulida (inert marker yoki fayl/xato
  dalili bilan).
  - U ikki xil hisoblanadi: `precision` (chiqariladi) va `precision_strict` (FP).
  - Holdout ground truth'iga **qo'shilmaydi**. Faqat v3 uchun, alohida commit'da va v3
    kodidan oldin belgilanishi mumkin.
- uz100 skani bilan bir vaqtda ishga tushirilmaydi.

## 9. O'lchash protokoli (g)

```
# 0. image id tekshiruvi (§1)
docker image inspect sergak-testbed/vulnerableapp:e57ee31 --format '{{.Id}}'
# 1. stend
docker compose -f testbed/holdout/vulnerableapp/docker-compose.yml --profile all up -d
# 2. o'lchov (v2 bilan bir xil parametrlar; har keys o'z seed porti bilan)
PYTHONPATH=$PWD/sergak-active .venv/bin/python testbed/run_experiment.py \
    --ground-truth testbed/holdout/vulnerableapp/ground_truth.json \
    --groups vulnerableapp --repeat 3 --timeout 30 --budget 500 --rate 2 \
    --sergak "$PWD/.venv/bin/sergak" --evaluate
# 3. stendni o'chirish
docker compose -f testbed/holdout/vulnerableapp/docker-compose.yml --profile all down -v
```

- **Skanlar:** 1 direct + 73 seeded = 74 skan (har keysga alohida seed porti), × 3 takror
  = 222 skan. A2 metrikalari faqat 1-takrordan (evaluator), takrorlar barqarorligi alohida
  qayd etiladi (v2 dagidek). Takrorlar orasida ilova qayta ishga tushirilmaydi.
- **Taxminiy davomiylik:**
  - Asos: v2 o'lchovi 30 skanni 16.6 daqiqada bajargan (o'rtacha ~33 s/skan, `--rate 2`,
    `--timeout 30`).
  - Holdout seed skanlari bitta URL'li va kichik javobli, shuning uchun ~30–40 s/skan
    taxmin qilinadi.
  - A2.5 ning 8 seed'ida vaqt so'rovlari bor (bazaviy ~1 s ping, payload ~3–4 s): har biri
    +30–60 s.
  - Bir takror: ~45–55 daqiqa. Uch takror: **~2.3–2.8 soat**.
- O'lchovdan oldin dry-run (`--dry-run`) 74 buyruqni chiqarishi shart. Bu holat
  `tests/test_holdout.py` da qotirilgan.
- Laboratoriya faqat lokal Docker konteynerlari. Ilova konteynerining tashqi tarmog'i yo'q.

## 10. Evaluator va vositalar (h)

- **Evaluator (`evaluate.py`) o'zgartirilmadi.** (b) metrikasi mavjud
  `recall_lower_bound` ga aynan teng: TP / barcha pozitivlar, sinalmaganlar topilmagan
  hisoblanadi. Bu moslik testda qotirilgan
  (`test_primary_metric_counts_untested_positives_as_not_found`).
- Vositalarga ikki o'zgarish shu prereg bilan bir commit'da kiritildi. Ikkalasi ham testlar
  bilan.
  - `run_experiment.py --ground-truth`: seed manifesti, compose fayli va xeshlanadigan
    konfiguratsiya shu ground truth katalogidan olinadi. Opsiyasiz xatti-harakat avvalgidek
    (`CONFIG_FILES`, `testbed/ground_truth.json`).
  - `seed.py`: chiqish fayllari ground truth katalogiga yoziladi. Asosiy testbed uchun
    yo'llar va matn o'zgarmagan, `seed.py --check` o'tadi.
- **v2 raqamlari o'zgarmaganligi tekshirildi.** Ikkala v2 eksperimenti (asosiy va sintetik)
  joriy kod bilan qayta baholandi. `evaluation.json` va `summary.md`
  `testbed/published/v2-2026-12-22/` dagilar bilan **bayt-bayt bir xil**.

## 11. Cheklovlar

- Bashoratlar skaner kodini va ilova manbasini o'qib yozilgan (oq quti). Holdout skaner
  **qoidalari tanlanishida** ishlatilmagan, lekin bashoratlar qoidalarni biladi.
- Darajalar mustaqil emas (§7.3). 46 pozitivning ko'pi bir necha umumiy mexanizmga
  bog'langan.
- Stend upstream image'dan emas, manbadan yig'ilgan (§1.1).
- Seed qiymatlarini biz tanladik: zararsiz va stendda tekshirilgan. `auth` seed'i hisob
  ma'lumotlarisiz, shuning uchun hech qaysi qatorni tanlamaydi. Bu A2.2 boolean usulini
  shu keysda imkonsiz qiladi va §6 da shunday bashorat qilingan.
- Bitta ilova (Java/Spring, H2). A2.2 natijalari DB ga juda bog'liq.
- Noaniq kataklar jonli o'lchanmagan: A2.5 vaqt zaxirasi, `cmdinj-l7` dagi nom hal qilish
  vaqti.

## Ilova A. Chiqarilganlar (ground truth `exclusions`)

| Endpoint | Metod | Parametr | CWE | Sabab |
|---|---|---|---|---|
| `PersistentXSSInHTMLTagVulnerability/LEVEL_1` | GET | `comment` | CWE-79 | stored XSS |
| `PersistentXSSInHTMLTagVulnerability/LEVEL_2` | GET | `comment` | CWE-79 | stored XSS |
| `PersistentXSSInHTMLTagVulnerability/LEVEL_3` | GET | `comment` | CWE-79 | stored XSS |
| `PersistentXSSInHTMLTagVulnerability/LEVEL_4` | GET | `comment` | CWE-79 | stored XSS |
| `PersistentXSSInHTMLTagVulnerability/LEVEL_5` | GET | `comment` | CWE-79 | stored XSS |
| `PersistentXSSInHTMLTagVulnerability/LEVEL_6` | GET | `comment` | CWE-79 | stored XSS |
| `CachePoisoning/LEVEL_3` | GET | `X-Forwarded-Host` | CWE-79 | kiritish — header (`X-Forwarded-Host`) |
| `CachePoisoning/LEVEL_4` | GET | `demo_user` | CWE-79 | kiritish — cookie |
| `UnrestrictedFileUpload/LEVEL_1` | POST | `file` | CWE-79 | POST multipart |
| `UnrestrictedFileUpload/LEVEL_1` | POST | `file` | CWE-22 | POST multipart |
| `UnrestrictedFileUpload/LEVEL_2` | POST | `file` | CWE-79 | POST multipart |
| `UnrestrictedFileUpload/LEVEL_3` | POST | `file` | CWE-79 | POST multipart |
| `UnrestrictedFileUpload/LEVEL_4` | POST | `file` | CWE-79 | POST multipart |
| `UnrestrictedFileUpload/LEVEL_5` | POST | `file` | CWE-79 | POST multipart |
| `UnrestrictedFileUpload/LEVEL_6` | POST | `file` | CWE-79 | POST multipart |
| `UnrestrictedFileUpload/LEVEL_7` | POST | `file` | CWE-79 | POST multipart |
| `UnrestrictedFileUpload/LEVEL_8` | POST | `file` | CWE-22 | POST multipart |
| `UnrestrictedFileUpload/LEVEL_9` | POST | `file` | CWE-22 | POST multipart |
| `WebSocketVulnerability/LEVEL_3` | GET | `—` | CWE-79 | WebSocket, stored |
| `MetaTagBasedInjection` | GET | `returnTo` | CWE-601 | kontroller izohga olingan, endpoint yo'q |

## Ilova B. Agregat skripti

§7 shu skript bilan hisoblangan (§6 jadvalining kodlangan nusxasi):

```python
# Holdout prereg Ilova B: aggregates computed ONLY from the §6 prediction table below.
from math import sqrt
TH = ("high", "high+medium", "any")
# id, class, kind, outcome at high / high+medium / any, uncertain alternative per threshold
# ("-": certain cell; "-,FN,FN": certain at high, uncertain at high+medium and any)
T = """
xss-img-l1 A2.1 pos FN FN FN -
xss-img-l2 A2.1 pos FN FN FN -
xss-img-l3 A2.1 pos FN FN FN -
xss-img-l4 A2.1 pos FN FN FN -
xss-img-l5 A2.1 pos FN FN FN -
xss-tag-l1 A2.1 pos FN FN FN -
xss-tag-l2 A2.1 pos FN FN FN -
xss-tag-l3 A2.1 pos FN FN FN -
cachepoison-l1 A2.1 pos FN FN FN -
cachepoison-l2 A2.1 pos FN FN FN -
auth-l1-username A2.2 pos FN FN FN -
auth-l1-password A2.2 pos FN FN FN -
sqli-blind-l1 A2.2 pos FN FN FN -
sqli-blind-l2 A2.2 pos FN FN FN TP,TP,TP
sqli-error-l1 A2.2 pos FN FN FN -
sqli-error-l2 A2.2 pos TP TP TP -
sqli-error-l3 A2.2 pos FN FN FN -
sqli-error-l4 A2.2 pos FN FN FN -
sqli-union-l1 A2.2 pos FN FN FN -
sqli-union-l2 A2.2 pos TP TP TP -
redirect-l1 A2.3 pos TP TP TP -
redirect-l2 A2.3 pos TP TP TP -
redirect-l3 A2.3 pos FN FN FN -
redirect-l4 A2.3 pos FN FN FN -
redirect-l5 A2.3 pos FN FN FN -
redirect-l6 A2.3 pos FN FN FN -
redirect-l7 A2.3 pos FN FN FN -
redirect-l9 A2.3 pos TP TP TP -
redirect-l10 A2.3 pos TP TP TP -
traversal-l1 A2.4 pos FN FN FN -
traversal-l2 A2.4 pos FN FN FN -
traversal-l3 A2.4 pos FN FN FN -
traversal-l4 A2.4 pos FN FN FN -
traversal-l5 A2.4 pos FN FN FN -
traversal-l6 A2.4 pos FN FN FN -
traversal-l7 A2.4 pos FN FN FN -
traversal-l8 A2.4 pos FN FN FN -
traversal-l9 A2.4 pos FN FN FN -
traversal-l10 A2.4 pos FN FN FN -
traversal-l11 A2.4 pos FN FN FN -
traversal-l12 A2.4 pos FN FN FN -
cmdinj-l1 A2.5 pos FN TP TP -,FN,FN
cmdinj-l2 A2.5 pos FN TP TP -,FN,FN
cmdinj-l3 A2.5 pos FN TP TP -,FN,FN
cmdinj-l4 A2.5 pos FN TP TP -,FN,FN
cmdinj-l5 A2.5 pos FN TP TP -,FN,FN
xss-img-l6 A2.1 neg TN TN TN -
xss-img-l7 A2.1 neg TN TN TN -
xss-tag-l4 A2.1 neg TN TN TN -
xss-tag-l5 A2.1 neg TN TN TN -
cachepoison-l5 A2.1 neg TN TN TN -
sqli-blind-l3 A2.2 neg TN TN TN -
sqli-blind-l4 A2.2 neg TN TN TN -
sqli-blind-l5 A2.2 neg TN TN TN -
sqli-error-l5 A2.2 neg TN TN TN -
sqli-error-l6 A2.2 neg TN TN TN -
sqli-error-l7 A2.2 neg TN TN TN -
sqli-union-l3 A2.2 neg TN TN TN -
sqli-union-l4 A2.2 neg TN TN TN -
sqli-union-l5 A2.2 neg TN TN TN -
sqli-union-l6 A2.2 neg TN TN TN -
sqli-union-l7 A2.2 neg TN TN TN -
sqli-union-l8 A2.2 neg TN TN TN -
sqli-union-l9 A2.2 neg TN TN TN -
redirect-l8 A2.3 neg TN TN TN -
redirect-l11 A2.3 neg TN TN TN -
redirect-l12 A2.3 neg TN TN TN -
traversal-l13 A2.4 neg TN TN TN -
traversal-l14 A2.4 neg TN TN TN -
traversal-l15 A2.4 neg TN TN TN -
cmdinj-l6 A2.5 neg TN TN TN -
cmdinj-l7 A2.5 neg TN TN TN -,FP,FP
cmdinj-l8 A2.5 neg TN TN TN -
"""
ROWS = [l.split() for l in T.strip().splitlines()]
CLASSES = ("A2.1", "A2.2", "A2.3", "A2.4", "A2.5")
# Sensitivity analysis (§5.1): positives without a visible exploitation path in the source
SENSITIVITY = {"sqli-error-l3", "sqli-error-l4", "redirect-l7", "cachepoison-l1", "cachepoison-l2"}

def wilson(k, n, z=1.959964):
    if n == 0: return (None, None)
    p = k / n; d = 1 + z*z/n; c = (p + z*z/(2*n)) / d
    h = z * sqrt(p*(1-p)/n + z*z/(4*n*n)) / d
    return (max(0.0, c-h), min(1.0, c+h))

def cell(row, i, scenario):
    o = row[3+i]
    alts = row[6].split(",") if row[6] != "-" else ["-"] * 3
    alt = alts[i]
    if alt == "-" or scenario == "expected":
        return o
    good = {"TP": 1, "TN": 1, "FN": 0, "FP": 0}
    a, b = sorted((o, alt), key=good.get)         # a: unfavourable, b: favourable
    return a if scenario == "worst" else b

def agg(rows, i, scenario):
    pos = [cell(r, i, scenario) for r in rows if r[2] == "pos"]
    neg = [cell(r, i, scenario) for r in rows if r[2] == "neg"]
    tp, fp = pos.count("TP"), neg.count("FP")
    return tp, len(pos), fp, len(neg)

f = lambda x: "—" if x is None else f"{x:.3f}"
print("| Chegara | Ssenariy | TP/pozitiv | recall (b) | Wilson 95% | FP/negativ | precision | makro recall (A2.1–A2.5) |")
print("|---|---|---|---|---|---|---|---|")
for i, th in enumerate(TH):
    for sc in ("expected", "worst", "best"):
        tp, n, fp, nn = agg(ROWS, i, sc)
        lo, hi = wilson(tp, n)
        prec = tp/(tp+fp) if tp+fp else None
        per = [agg([r for r in ROWS if r[1] == c], i, sc) for c in CLASSES]
        macro = sum(t/m for t, m, _, _ in per) / len(per)
        print(f"| {th} | {sc} | {tp}/{n} | {tp/n:.3f} | [{lo:.3f}, {hi:.3f}] | {fp}/{nn} | {f(prec)} | {macro:.3f} |")
print()
print("| Sinf | pozitiv | negativ | H TP | HM TP (kutilgan) | HM recall | Wilson 95% (HM) | HM FP (kutilgan) |")
print("|---|---|---|---|---|---|---|---|")
for c in CLASSES:
    rs = [r for r in ROWS if r[1] == c]
    tph, n, _, nn = agg(rs, 0, "expected"); tp, n, fp, nn = agg(rs, 1, "expected")
    lo, hi = wilson(tp, n)
    print(f"| {c} | {n} | {nn} | {tph} | {tp} | {tp/n:.3f} | [{lo:.3f}, {hi:.3f}] | {fp} |")
print()
print("| Chegara | Ssenariy | TP/pozitiv (sezgirlik) | recall | Wilson 95% |")
print("|---|---|---|---|---|")
SROWS = [r for r in ROWS if r[0] not in SENSITIVITY]
for i, th in enumerate(TH):
    for sc in ("expected", "worst", "best"):
        tp, n, _, _ = agg(SROWS, i, sc)
        lo, hi = wilson(tp, n)
        print(f"| {th} | {sc} | {tp}/{n} | {tp/n:.3f} | [{lo:.3f}, {hi:.3f}] |")
```
