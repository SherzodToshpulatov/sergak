# A2 v2 — oldindan ro'yxatga olish (pre-registration)

Sana: 2026-12-21. Holat: **Faza 0**. Bu hujjat v2 qoida o'zgarishlaridan **oldin** yozildi
va `a2-v2-prereg-2026-12` tagi bilan qotirildi. Bu commit'da detektsiya va qoida kodi,
transport, scope va consent o'zgarmagan. Faqat ground truth'ga ikki negativ, bitta
evaluator testi va shu hujjat qo'shilgan.

Hujjat o'zi to'liq: kerakli ta'riflar (discrepancies D2, D4; v1 post-hoc xulosalari)
ichiga ko'chirilgan, commit qilinmagan fayllarga havola yo'q.

## 1. Payload satrlari haqida qoida

Bu hujjatda **payload satrlari yozilmaydi**. Har bir v2 o'zgarishi parametr darajasida
ta'riflanadi: qaysi check, qaysi fayl va funksiya, qanday qoida, qanday son. Aniq satrlar
Faza 2 commit'ida kodda paydo bo'ladi. Faza 2 diff'i shu hujjatdagi parametrlarga
mosligi bo'yicha tekshiriladi: har bir o'zgargan satr §4 dagi bandlardan biriga mos
kelishi shart, mos kelmaydigan o'zgarish v2 o'lchovidan oldin alohida qayd etiladi.
Prereg tagi Faza 2 commit'idan **oldin** turadi, shuning uchun tartibni `git log` bilan
tekshirish mumkin.

## 2. Muzlatilgan v1

| | |
|---|---|
| Tag | `a2-v1-baseline-2026-12` |
| Commit | `70e86d12c834196dcccfef65eb69ed85eb349546` |
| Skaner | sergak-active 0.12.0, `active-rules-v5`, yadro `rules-v2.3.1` |
| Ground truth (v1) | `testbed_version` 1.1.0, sha256 `07b7d1f298ef18ffbd253724e95fbb1c072a9c281a34f7991221d784ed2bcb3f` |
| Ground truth (v2 uchun) | `testbed_version` 1.2.0, sha256 `685b7da0c171708acf91d49bcd2d03104fe6ea02c38498039ef371810ee8a157` |
| Tajriba | `exp-20261220T075830Z-221a35`, 30 skan (10 × 3 takror), hammasi complete |
| Arxiv | `testbed/published/v1-baseline-2026-12-20/` |

v1 rasmiy raqamlari (GT 1.1.0, uch chegara bir xil): seeded recall 0.625 (5/8),
precision 1.00, precision_strict 0.714; direct recall 0.00 (0/8; 7 tasi topish, 1 tasi
aniqlash bo'yicha).

GT 1.1.0 → 1.2.0 farqi faqat ikki yangi negativ (A2.1, `a2_1_reflected_xss`):

- `dvwa-modern-fi-page-xss` — DVWA `GET /vulnerabilities/fi/?page=`. Reflektsiya
  HTML-escape qilinadi (`<`, `>` va qo'sh tirnoq entity'ga aylanadi; yakka tirnoq xom
  qaytadi, lekin HTML matn tugunida u inert). v1 post-hoc FP-1.
- `juice-shop-redirect-to-xss` — Juice Shop `GET /redirect?to=`. Reflektsiya `<title>` va
  `<h2>` ichida to'liq HTML-escape qilinadi. v1 post-hoc FP-2.

Ikkalasi ham inert marker bilan qo'lda tasdiqlangan. Ular v1 uchun **post-hoc**, v2 uchun
**oldindan belgilangan**. `fi?page` A2.4 uchun pozitiv bo'lib qoladi
(`dvwa-modern-fi-page`). `juice-shop-redirect-to` (A2.3) dizayn bo'yicha FN bo'lib qoladi
va qayta tasniflanmaydi.

Evaluator pozitiv va negativni (endpoint, parametr, check) bo'yicha ajratadi:
negativ faqat bir xil uchlik **va** umumiy check bo'lganda pozitivga zid deb rad etiladi
(`evaluate.py`, `parse_ground_truth`); negativ birligi faqat o'z check'ini baholaydi
(`_negative_unit`). Buni `tests/test_evaluate.py::
test_negative_and_positive_on_one_parameter_are_split_by_check` qotiradi.

## 3. v1, v2 ground truth bo'yicha qayta ifodalangan

v1 skanlari (o'zgarmagan) GT 1.2.0 bilan qayta baholandi. Rasmiy v1 artefaktlari va tagi
o'zgarmaydi; bu jadval faqat v2 bilan solishtirish uchun asos. Uch chegarada
(high / high+medium / any) raqamlar bir xil.

| Rejim | Ground truth | TP | FN | FP | TN | unlisted | precision | precision_strict | recall |
|---|---|---|---|---|---|---|---|---|---|
| seeded | 1.1.0 (rasmiy) | 5 | 3 | 0 | 1 | 2 | 1.00 | 0.714 | 0.625 |
| seeded | 1.2.0 | 5 | 3 | 2 | 1 | 0 | 0.714 | 0.714 | 0.625 |
| direct | 1.1.0 (rasmiy) | 0 | 8 | 0 | 0 | 1 | — | 0.00 | 0.00 |
| direct | 1.2.0 | 0 | 8 | 1 | 0 | 0 | 0.00 | 0.00 | 0.00 |

Ikki post-hoc FP endi e'lon qilingan negativlar ichida FALSE_POSITIVE sifatida
hisoblanadi, unlisted emas; shuning uchun 1.2.0 da `precision` = `precision_strict`.
Direct rejimda Juice `redirect?to` va DVWA `brute?password` negativlari NOT_TESTED
(parametr topilmagan). Recall: seeded — `recall_detection_on_tested`, direct —
`recall_end_to_end`.

## 4. v2 o'zgarishlari (qat'iy tartibda)

Har bir o'zgarish v1 FN/FP tahlilidan yoki oldingi audit topilmasidan kelib chiqqan.
Tartib Faza 2 commit'larida saqlanadi.

### 4.1 F3 — doim-rost va vaqt shartlari OR o'rniga AND (A2.2)

- **Check / fayl:** `a2_2_sql_injection`; `sergak-active/sergak_active/rules/__init__.py`
  (`BOOLEAN_TRUE`, `TIME_PAYLOADS` ning OR bilan ulangan yozuvlari).
- **Ta'rif:** doim-rost shart va vaqt shartlari mavjud qiymatga **AND** bilan qo'shiladi.
  Doim-yolg'on shart (`BOOLEAN_FALSE`) o'zgarmaydi. Vaqt chegarasi o'zgarmaydi: 3 s
  (`SQL_SLEEP_SECONDS`), tasdiq qoidasi `time_confirmed` (mediana > baseline mediana +
  max(2.5 s, 3 × baseline std)) o'zgarmaydi. OR ishlatmaydigan (stacked) vaqt yozuvi
  o'zgarmaydi.
- **Qo'shish rejimi (kod bilan tasdiqlangan):** A2.2 payloadni asl qiymat **oxiriga
  qo'shadi**, uni almashtirmaydi: `survey.py:750`, `send()` ichida
  `set_param(url, parameter, orig + value)`. Vaqt bosqichi ham shu `send()` dan o'tadi
  (`survey.py:804`). Shuning uchun AND sharti asl qiymat tanlagan qatorlarga qo'llanadi va
  F3 alohida qo'shish rejimini talab qilmaydi.
- **Sabab — xavfsizlik (AD-7 "zararsizlik"):**
  - OR bilan doim-rost shart so'rovni **barcha qatorlarga** kengaytiradi. Agar parametr
    UPDATE yoki DELETE so'roviga tushsa, bu barcha qatorlarga ta'sir qiladi.
  - OR bilan vaqt sharti **har bir qator uchun** bajariladi. DVWA'da `users` jadvalida
    5 qator bor: v1 da bitta so'rov o'lchangan ≈ 12 s davom etdi (v1 jurnali, `sqli?id`),
    eng yomon holat ≈ 15 s (`timeout-comparison.md`). Shu sabab `--timeout 10` da vaqt
    bosqichi tugamagan.
  - AND bilan shart faqat asl qiymat tanlagan qatorlarga qo'llanadi va vaqt bitta qator
    uchun bir marta sarflanadi.
- **Kutilgan ta'sir:** OR bilan doim-rost javob "ko'proq qator" beradi va boolean farqni
  kuchaytiradi; AND bilan rost javob asl qiymat javobiga teng bo'ladi. Shuning uchun asl
  javob yolg'on javobga yaqin bo'lgan joyda boolean signal yo'qolishi mumkin (§6 da
  `sqli?id`). Bu **ongli savdo**: recall'ning mumkin bo'lgan pasayishi zararsizlik
  evaziga qabul qilinadi.
- **Keyingi qadam (metrikaga aloqasiz):** F3 dan keyin sergak.dev `/scanner` sahifasidagi
  doim-rost shartlar haqidagi jumla muallif bilan qayta ko'rib chiqiladi
  (`frontend/tests/scanner.test.js` buni majburlaydi).

### 4.2 VULN_WARNING va yordam matni — discrepancy D2

- **Fayl:** `sergak/cli.py` (`ACTIVE_DESCRIPTION`, `--active-vuln` yordami, `VULN_WARNING`).
- **Ta'rif:** ogohlantirish va yordam matni A2.2–A2.5 yuboradigan so'rov oilalarini
  (SQL shartlari, kechikish funksiyalari, traversal yo'llari, shell kechikishi) aniq
  aytadi; "hech narsa o'zgartirilmaydi" degan da'vo F3 dan keyingi holatga moslanadi.
- **Kutilgan ta'sir: metrikaga ta'siri yo'q.** Faqat CLI matni o'zgaradi; so'rovlar va
  tasnif o'zgarmaydi.

### 4.3 A2.1 — metabelgili marker va kontekst qoidasi — discrepancy D4

- **Check / fayl:** `a2_1_reflected_xss`; `rules/__init__.py` (`make_marker`,
  `is_inert_marker`, `_classify_one`, `reflection_context`, `CONFIDENCE`), `checks/a2_1.py`.
- **Marker:** noyob alfanumerik qism va HTML metabelgilari: kichik va katta belgisi,
  qo'sh va yakka tirnoq. Marker teg, atribut yoki skript hosil qilmaydi va bajarilmaydi;
  `is_inert_marker` testi shu yangi shaklga qayta ta'riflanadi.
- **Kontekst qoidasi** (marker qaytgan har bir joy uchun; eng xavflisi tanlanadi):

  | Kontekst | Hal qiluvchi belgi (xom, entity emas) | Ishonch |
  |---|---|---|
  | HTML matn tuguni | `<` | high (v1 dagi kabi) |
  | Tirnoqli atribut qiymati | atributni o'rab turgan tirnoq | low (v1 dagi kabi) |
  | Tirnoqsiz atribut qiymati | `>` | low |
  | `<script>` bloki ichida | `<` yoki istalgan tirnoq | high |

  Boshqa belgilarning xom qaytishi hal qiluvchi emas. Masalan HTML matn tugunida xom
  yakka tirnoq (FP-1 dagi holat) signal bermaydi.
- **Escape qilingan reflektsiya:** hal qiluvchi belgi entity sifatida qaytsa yoki
  umuman qaytmasa — **signal yo'q** (low ham emas), har uch chegarada.
- **Kutilgan ta'sir:** FP-1 va FP-2 TN bo'ladi; DVWA `xss_r?name` TP bo'lib qoladi.

### 4.4 A2.4 — traversal chuqurligi va absolyut yo'l

- **Check / fayl:** `a2_4_path_traversal`; `rules/__init__.py` (`TRAVERSAL_PAYLOADS`).
- **Ta'rif:** nisbiy variantlarning chuqurligi **4 → 8**. Bitta **absolyut yo'l**
  varianti qo'shiladi (Linux maqsad fayli, asl qiymat o'rniga). Kodlash va aylanib o'tish
  variantlari (percent-encoded, nested, Windows) o'z shaklida qoladi, faqat chuqurligi 8
  ga oshadi. Imzolar (`TRAVERSAL_SIGNATURES`) va `HEAD_BYTES` o'zgarmaydi.
- **Almashtirish rejimi:** A2.4 payload bilan asl qiymatni **almashtiradi**
  (`survey.py:879`, `set_param(url, parameter, payload)`), A2.2 dan farqli.
- **Asos:** POSIX'da ildizdan yuqoriga qilingan ortiqcha qadam ildizda qoladi, shuning
  uchun chuqurlik 8 boshlang'ich katalogi 1 dan 8 gacha chuqurlikda bo'lgan barcha
  holatlarni qamraydi. Son stend nishoniga (DVWA uchun 5) moslab tanlanmagan.
- **So'rov narxi:** parametr boshiga 4 → 5 so'rov (birinchi imzoda to'xtaydi).
- **Kutilgan ta'sir:** DVWA `fi?page` seeded va direct'da TP.

### 4.5 A2.2 — SQLite xato imzosi

- **Check / fayl:** `a2_2_sql_injection`; `rules/__init__.py` (`SQL_ERROR_SIGNATURES`,
  `sqlite` yozuvi).
- **Ta'rif:** SQLite imzosi `SQLITE_ERROR` natija kodini **qavsli va qavssiz** shaklda
  qamraydi. Mavjud SQLite imzolari saqlanadi. Umumiy "syntax error" iborasi **qo'shilmaydi**
  (u ko'p DB'larda va DB bo'lmagan xabarlarda ham uchraydi — FP xavfi). SQLite uchun vaqt
  payloadi **qo'shilmaydi**: SQLite'da uxlash funksiyasi yo'q, uni og'ir hisoblash bilan
  almashtirish esa AD-7 ga zid.
- **Ishonch:** error usuli o'zgarmagan holda **medium** beradi.
- **Kutilgan ta'sir:** Juice Shop `search?q` — medium darajadagi TP.

## 5. Umumiylik talabi

Tuzatishlar stend nishonlariga moslanmaydi:

- **A2.4:** chuqurlik "DVWA uchun 5" emas, 8 — POSIX'da ortiqcha qadamlar ildizda
  qolgani uchun 1–8 oralig'idagi har qanday boshlang'ich chuqurlikni qamraydi. Absolyut
  variant bitta, nishonga xos yo'l emas.
- **A2.2:** imzo bitta Juice Shop xabarining matni emas, SQLite natija kodining umumiy
  shakli (qavsli va qavssiz). Juice Shop'ga xos "near ...: syntax error" qismi imzoga
  kirmaydi.
- **A2.1:** qoida kontekstga bog'liq va HTML qoidalaridan kelib chiqadi; FP-1/FP-2 dagi
  aniq entity ro'yxatiga bog'lanmagan.
- **F3:** sabab xavfsizlik; recall uchun tanlanmagan.

## 6. Bashorat jadvali (keys bo'yicha)

Asos — v1 jurnallaridagi o'lchangan status va javob hajmlari (`scans.tar.gz`,
1-takror) va yuqoridagi qoidalar. "uncertain" — natija o'lchanmagan bir shartga
bog'liq; asos ustunida o'sha shart yozilgan. Chegaralar: H = high, HM = high+medium,
A = any.

### 6.1 Seeded rejim

v1 jurnalidagi tegishli o'lchovlar (status / bayt):

| Keys | asl qiymat | v1 doim-rost (OR) | doim-yolg'on |
|---|---|---|---|
| `sqli?id` | 200 / 4541 | 200 / 4829 | 200 / 4482 |
| `sqli_blind?id` | 200 / 4593 | 200 / 4593 | 404 / 4599 |
| `brute?username` | 200 / 4437 | 200 / 4399 | 200 / 4399 |
| `search?q` (Juice) | 200 / 1617 | 200 / 30 | 200 / 30 |

Boolean qoidasi (`boolean_consistent`): rost va yolg'on javoblar status bo'yicha yoki
uzunlik bo'yicha 5% dan ko'p farq qilishi kerak.

| # | Keys (check) | v1 | v2 H | v2 HM | v2 A | Asos |
|---|---|---|---|---|---|---|
| P1 | DVWA `sqli?id` (A2.2) | TP high (error+boolean+time) | **TP — uncertain** | TP | TP | AND-rost javobi asl qiymat javobiga teng (4541) bo'ladi; yolg'ondan (4482) farqi 1.3% < 5% — **boolean signal yo'qoladi**. Xato imzosi (MySQL) o'zgarmaydi → medium. High faqat AND-vaqt tasdiqlansa: `id=1` qatori mavjud, kutilgan kechikish ≈ 3 s, chegara ≈ 2.5 s (baseline ≈ 10 ms) — zaxira atigi ≈ 0.5 s, o'lchanmagan. |
| P2 | DVWA `sqli_blind?id` (A2.2) | TP high (boolean+time) | TP | TP | TP | AND-rost javobi asl qiymat javobiga teng (200); yolg'on 404 — status farqi saqlanadi → boolean high. Vaqtga bog'liq emas. |
| P3 | DVWA `brute?username` (A2.2) | TP high (error+time) | **TP — uncertain** | TP | TP | Xato imzosi o'zgarmaydi → medium. v1 da ham boolean yo'q edi. AND-rost javobi asl javobga teng deb faraz qilinsa (4437), yolg'ondan (4399) farqi 0.9% < 5% → boolean yo'q; teng bo'lmasa ham bu keys uchun boolean kutilmaydi. High faqat AND-vaqt tasdiqlansa (`admin` qatori mavjud, ≈ 3 s, P1 dagi kabi zaxira). |
| P4 | DVWA `xss_r?name` (A2.1) | TP high (html_text) | TP | TP | TP | DVWA low reflektsiyani escape qilmaydi; HTML matn tugunida xom `<` qaytadi → high. Metabelgili marker bilan jonli tekshirilmagan, lekin manba kodi escape qilmaydi. |
| P5 | DVWA `fi?page` (A2.4) | FN | **TP — uncertain** | TP — uncertain | TP — uncertain | Chuqurlik 8 kerakli 5 ni qamraydi; absolyut variant ham bor; DVWA low yo'lni to'g'ridan-to'g'ri qo'shadi. Noaniqlik: fayl mazmuni javobning birinchi 4096 baytida (`HEAD_BYTES`) bo'lishi kerak; `include()` sahifa shablonidan oldin chaqiriladi, lekin bu jonli tekshirilmagan. Imzo topilsa ishonch high. |
| P6 | DVWA `open_redirect?redirect` (A2.3) | TP high | TP | TP | TP | A2.3 o'zgarmaydi. |
| P7 | Juice `search?q` (A2.2) | FN | **FN** | TP | TP | Qo'shtirnoq so'rovi 500 va tanasi SQLite natija kodi bilan boshlanadi → yangi imzo → medium. Boolean: AND-rost qo'shimchasi `LIKE` naqshining ichiga tushadi va naqsh oxiri bilan solishtiriladi — shart yolg'on bo'ladi, javob yolg'on javobga teng (30 bayt) → boolean yo'q. SQLite uchun vaqt payloadi yo'q → high yo'q. |
| P8 | Juice `redirect?to` (A2.3) | FN (dizayn) | FN | FN | FN | Allow-list substring tekshiruvi; o'zgarmaydi, qayta tasniflanmaydi. |
| N1 | DVWA `brute?password` (A2.2, negativ) | TN | TN | TN | TN | Qiymat `md5()` dan o'tadi; AND ham, OR ham SQL sintaksisiga yetmaydi. |
| N2 | DVWA `fi?page` (A2.1, negativ) | FP (v1 da unlisted) | TN | TN | TN | `<` entity sifatida qaytadi; xom yakka tirnoq HTML matn tugunida hal qiluvchi emas → signal yo'q. |
| N3 | Juice `redirect?to` (A2.1, negativ) | FP (v1 da unlisted) | TN | TN | TN | Barcha metabelgilar entity sifatida qaytadi → signal yo'q. |

v2 dagi yangi (unlisted) topilmalar uchun bashorat: **0**. Bu bashorat chegaralanmagan:
§10 qoidasiga ko'ra ular alohida triaj qilinadi va faqat `precision_strict` ga ta'sir
qiladi.

### 6.2 Direct rejim

| # | Keys | v1 | v2 (H = HM = A) | Asos |
|---|---|---|---|---|
| D-P5 | DVWA `fi?page` (A2.4) | FN (topilgan, aniqlanmagan) | **TP — uncertain** | v1 da bosh sahifa havolasidan topilgan va A2.4 ga tushgan; P5 dagi asos va noaniqlik. |
| D-other | qolgan 7 pozitiv | NOT_DISCOVERED | NOT_DISCOVERED | Topish (bosh sahifadagi `<a href>`, ≤ 10 URL) o'zgarmaydi. |
| D-N2 | DVWA `fi?page` (A2.1, negativ) | FP (v1 da unlisted) | TN | N2 dagi asos. |
| D-N1, D-N3 | `brute?password`, Juice `redirect?to` | NOT_TESTED | NOT_TESTED | Parametrlar topilmaydi. |

### 6.3 VULN_WARNING (4.2)

Metrikaga ta'siri yo'q.

## 7. Agregat bashorat (§6 jadvalidan hisoblangan)

Raqamlar oldindan qo'yilmagan: §6 jadvali ilova B dagi skriptda kodlangan va shundan
hisoblangan. "Kutilgan" — har bir "uncertain" katak asosda yozilgan natijani beradi;
"eng yomon" — har bir "uncertain" TP o'rniga FN; "eng yaxshi" — har biri TP. Recall:
seeded — `recall_detection_on_tested` (8 pozitivning hammasi sinaladi), direct —
`recall_end_to_end`. `precision_strict` = `precision`, agar unlisted topilmalar 0 bo'lsa.

| Rejim | Chegara | v1 (GT 1.2.0) recall | v2 kutilgan TP | v2 recall: kutilgan [eng yomon – eng yaxshi] | FP | TN | v1 (GT 1.2.0) precision | v2 precision: kutilgan [eng yomon – eng yaxshi] |
|---|---|---|---|---|---|---|---|---|
| seeded | high | 0.625 | 6/8 | 0.750 [0.375 – 0.750] | 0 | 3 | 0.714 | 1.00 [1.00 – 1.00] |
| seeded | high+medium | 0.625 | 7/8 | 0.875 [0.750 – 0.875] | 0 | 3 | 0.714 | 1.00 [1.00 – 1.00] |
| seeded | any | 0.625 | 7/8 | 0.875 [0.750 – 0.875] | 0 | 3 | 0.714 | 1.00 [1.00 – 1.00] |
| direct | high | 0.000 | 1/8 | 0.125 [0.000 – 0.125] | 0 | 1 | 0.00 | 1.00 [— – 1.00] |
| direct | high+medium | 0.000 | 1/8 | 0.125 [0.000 – 0.125] | 0 | 1 | 0.00 | 1.00 [— – 1.00] |
| direct | any | 0.000 | 1/8 | 0.125 [0.000 – 0.125] | 0 | 1 | 0.00 | 1.00 [— – 1.00] |

"—": TP = FP = 0, precision aniqlanmagan.

O'qish:

- **seeded high** da eng yomon holat (0.375) v1 dan (0.625) **past**. Bunga F3 sabab:
  `sqli?id` va `brute?username` high'ni faqat AND-vaqt orqali saqlaydi; u tasdiqlanmasa
  ikkalasi medium'ga tushadi. Bu §4.1 dagi ongli savdo.
- **seeded high+medium / any** da eng yomon holat ham v1 dan past emas (0.750 ≥ 0.625):
  medium darajasidagi xato imzolari F3 dan ta'sirlanmaydi.
- Juice `search?q` faqat medium bo'lgani uchun high'da FN qoladi.
- Precision o'sishi to'liq A2.1 qoidasidan (N2, N3).

## 8. Asosiy metrika

Bu qaror **natijadan oldin**, §6 bashorat jadvali va §7 agregati ochiq yozilgan paytda
qabul qilindi va shu hujjat bilan `a2-v2-prereg-2026-12` tagida qotirildi.

- **Asosiy:** seeded rejim, `recall_detection_on_tested` va `precision`, chegara
  **high+medium**.
- **Ikkilamchi** (hisobotda baribir ko'rsatiladi): high va any chegaralari,
  `precision_strict`, direct rejim (`recall_end_to_end`).
- **Asos:** high+medium skaner amaliy signal sifatida ko'rsatadigan barcha darajalarni
  qamraydi. A2.5 (command injection) har doim medium beradi, shuning uchun faqat high
  chegarasi bu check'ni butunlay chiqarib tashlaydi. A2.2 error usuli ham medium. Low
  darajasini faqat A2.1 ning atribut konteksti beradi (§4.3); u any chegarasida
  ko'rsatiladi.
- **Taqiq:** natija ma'lum bo'lgandan keyin asosiy chegarani, asosiy rejimni yoki asosiy
  metrikani o'zgartirish taqiqlanadi. Boshqa chegaralar faqat ikkilamchi natija sifatida
  beriladi.

## 9. O'lchash protokoli

- **Buyruq (v1 bilan bir xil):**
  `python testbed/run_experiment.py --groups juice-shop,dvwa-noauth --repeat 3 --timeout 30 --budget 500 --evaluate`
- **Image'lar (v1 `metadata.json` dagi digestlar, qotirilgan):**
  - DVWA: `ghcr.io/digininja/dvwa:502ac15@sha256:61167ec23fbf861f7d96a7beb4be3612d043d48dbc6b239d4f90d7e8cdff8115`, security level `low`
  - DVWA DB: `mariadb:10.11.19@sha256:e5fe75b2b9de0eb9f6f9a4d9c97272fb3a7480e389ccd487a786bab2a12cc0d7`
  - Juice Shop: `bkimminich/juice-shop:v20.4.0@sha256:9bbaecc41791f00b002bc65931cc5ff355fbdb941fa72b06558c18dace43197b`
  - Seed proxy: `nginx:1.30.7-alpine@sha256:caf4e1e032a20f9c3c5e28fc7f25ffd768ad8677b4975c54193075997b3a97e3`
- **Ground truth:** 1.2.0, sha256 `685b7da0…a157`. v2 o'lchovida ground truth o'zgartirilmaydi.
- Image digesti yoki ground truth sha farq qilsa, natija v2 o'lchovi hisoblanmaydi.
- Natija v1 (GT 1.2.0 qayta ifodalangan, §3) bilan yonma-yon beriladi; v1 rasmiy raqamlari
  ham alohida ko'rsatiladi.
- Evaluator faqat 1-takrorni A2 metrikalari uchun ishlatadi; takrorlar barqarorligi
  alohida qayd etiladi.
- Laboratoriya faqat lokal Docker konteynerlari; tashqi tizim yo'q.

## 10. Yangi topilmalar qoidasi

- v2 da paydo bo'lgan har qanday unlisted signal **qo'lda triaj** qilinadi (inert marker
  yoki fayl/xato dalili bilan, v1 post-hoc usulida).
- U ikki xil hisoblanadi: `precision` (unlisted chiqariladi) va `precision_strict`
  (unlisted FP deb hisoblanadi).
- U v2 ground truth'iga **qo'shilmaydi**. Faqat v3 uchun oldindan belgilanishi mumkin,
  alohida commit'da va v3 kodidan oldin.

## 11. Cheklovlar

- v2 tuzatishlari shu stenddagi FN/FP'lardan kelib chiqqan va **shu stendda** o'lchanadi.
  Natija shu sababli **optimistik**. §7 dagi v1 → v2 deltalarining hammasi "FN/FP
  tahlilidan kelib chiqqan" deb belgilanadi.
- 8 pozitiv va 3 negativ kichik populyatsiya: bitta keys recall'ni 0.125 ga o'zgartiradi.
- **Holdout nishon** (tahlilda ishlatilmagan ilova) keyingi qadam sifatida
  rejalashtiriladi; bu commit'da qo'shilmaydi. U v2 kodi qotirilgandan keyin tanlanadi
  va natijasi alohida beriladi.
- Bashoratlar v1 jurnallaridagi javob hajmlariga tayanadi; AND-vaqt, `HEAD_BYTES` ichidagi
  fayl mazmuni va metabelgili markerning `xss_r` dagi xatti-harakati jonli o'lchanmagan
  (§6 dagi "uncertain").

## Ilova A. Ko'chirilgan manba matnlari

### Discrepancy D2 — Help text and warning understate A2 payloads

> - `sergak/cli.py::ACTIVE_DESCRIPTION` says every request is body-less
>   `GET`/`HEAD`/`OPTIONS` (true) and "payload yo'q … hech narsa o'zgartirilmaydi"
>   (no payloads, nothing is changed) without mentioning A2.
> - The `--active-vuln` help describes only the inert reflected-XSS marker and says
>   "nothing is changed", while A2.2–A2.5 send SQL tautologies, sleep functions,
>   traversal strings and shell `sleep` commands.
> - `cli.py::VULN_WARNING`, printed when `--active-vuln` is used, likewise describes only
>   the inert `sgk…` marker.

### Discrepancy D4 — A2.1 "high" confidence does not test filtering

(Plagin testlariga havolalar to'liq yo'l bilan yozilgan; matn boshqa o'zgarmagan.)

> - `checks/a2_1.py` docstring, the comment above `rules/__init__.py::CONFIDENCE` and the
>   package README describe `html_text` as "unfiltered HTML text" (`filtrlanmagan HTML
>   matnida`) with high confidence.
> - The marker is alphanumeric, so HTML escaping does not change it; a correctly escaping
>   site produces the same response and the same `high` result. `encoded` is detected
>   only when entities appear right next to the marker in the page's own text
>   (`reflect_encoded` in `sergak-active/tests/test_a2.py` builds exactly that case).
> - `test_escaped_attribute_is_low_confidence` in `sergak-active/tests/test_a2.py` uses a fixture that does
>   not escape the attribute value; the name suggests otherwise.
> - Verified by calling `rules.reflection_context` on sample strings.

### v1 post-hoc xulosalari (qisqa)

- **FP-1, FP-2:** A2.1 "high"; inert marker bilan escape qilingani tasdiqlangan; sabab D4.
- **FN-1 (DVWA `fi?page`, A2.4):** nisbiy chuqurlik 4, nishon katalogidan ildizgacha 5
  kerak; absolyut yo'l varianti yo'q.
- **FN-2 (Juice `search?q`, A2.2):** SQLite xatosi qavssiz natija kodi bilan qaytadi,
  imzo faqat qavsli shaklni taniydi; boolean juftlik LIKE kontekstida farq bermaydi;
  SQLite'da vaqt funksiyasi yo'q.
- **FN-3 (Juice `redirect?to`, A2.3):** dizayn bo'yicha (allow-list substring).
- **Direct:** 8 dan 7 tasi topilmagan (bosh sahifa havolalari, ≤ 10 URL).

## Ilova B. Agregat skripti

§7 shu skript bilan hisoblangan (§6 jadvalining kodlangan nusxasi):

```python
TH = ("high", "high+medium", "any")
U = lambda exp, alt: (exp, alt)        # uncertain katak: (kutilgan, muqobil)
C = lambda o: (o, None)                # aniq katak
seeded_pos = {
 "P1": [U("TP","FN"), C("TP"), C("TP")], "P2": [C("TP")]*3,
 "P3": [U("TP","FN"), C("TP"), C("TP")], "P4": [C("TP")]*3,
 "P5": [U("TP","FN")]*3,                 "P6": [C("TP")]*3,
 "P7": [C("FN"), C("TP"), C("TP")],      "P8": [C("FN")]*3,
}
seeded_neg = {"N1": [C("TN")]*3, "N2": [C("TN")]*3, "N3": [C("TN")]*3}
direct_pos = {"D-P5": [U("TP","FN")]*3, **{f"D-NF{i}": [C("ND")]*3 for i in range(1, 8)}}
direct_neg = {"D-N2": [C("TN")]*3, "D-N1": [C("NT")]*3, "D-N3": [C("NT")]*3}

def pick(cell, case):
    exp, alt = cell
    if alt is None: return exp
    return {"expected": exp, "worst": "FN", "best": "TP"}[case]

for mode, pos, neg in (("seeded", seeded_pos, seeded_neg), ("direct", direct_pos, direct_neg)):
    for i, th in enumerate(TH):
        for case in ("expected", "worst", "best"):
            p = [pick(v[i], case) for v in pos.values()]
            n = [pick(v[i], case) for v in neg.values()]
            tp, fp = p.count("TP"), n.count("FP")
            prec = tp / (tp + fp) if tp + fp else None
            print(mode, th, case, f"TP {tp}/{len(p)}", f"recall {tp/len(p):.3f}",
                  f"FP {fp}", f"precision {prec}")
```
