# A2 v2 — natija va oldindan ro'yxatga olingan bashorat (2026-12-22)

- **Prereg:** `testbed/docs/v2-preregistration.md`, tag `a2-v2-prereg-2026-12` (commit `abe9a68`).
- **O'lchangan kod:** tag `active-rules-v6` (commit `82d3f75`) — sergak-active 0.13.0,
  active-rules-v6, core rules-v2.4.
- **Asosiy o'lchov:** `exp-20261222T053203Z-7a8140` (05:32–05:48 UTC), prereg §9 buyrug'i.
  30 skan (10 × 3 takror), hammasi `complete`, xato va ogohlantirish yo'q.
  Ground truth 1.2.0, sha256 `685b7da0…a157`; image digestlari v1 bilan bir xil (§g).
- **Rasmiy o'lchov bir marta o'tkazildi.** Qayta ishga tushirish bo'lmadi: texnik sabab
  (unhealthy konteyner, digest farqi, uzilish, `complete=False`) yuz bermadi.
- Natijadan keyin qoida kodi, ground truth, evaluator va prereg o'zgartirilmadi.
- Evaluator A2 metrikalari uchun faqat 1-takrorni ishlatadi (prereg §9); 2–3-takrorlar
  quyida barqarorlik uchun alohida beriladi.
- Hujjatda payload satrlari yo'q: variantlar nomi va parametrlari bilan yozilgan
  (prereg §1). Xom so'rovlar `scans.tar.gz` dagi jurnallarda.

**Mos kelmagan keyslar: yo'q.** Har bir keys (P1–P8, N1–N3, direct) uchala chegarada
bashoratdagi kutilgan natijani berdi; "uncertain" keyslarning hammasi kutilgan tomonga
hal bo'ldi (§d).

## a) Metrikalar

### Asosiy metrika (prereg §8): seeded, high+medium

| Metrika | v1 (GT 1.2.0) | Bashorat: kutilgan [eng yomon – eng yaxshi] | **v2 haqiqiy** |
|---|---|---|---|
| `recall_detection_on_tested` | 0.625 (5/8) | 0.875 [0.750 – 0.875] | **0.875 (7/8)** |
| `precision` | 0.714 (5/7) | 1.00 [1.00 – 1.00] | **1.00 (7/7)** |

### Ikkilamchi

| Rejim | Chegara | TP | FN | FP | TN | unlisted | recall | precision | precision_strict |
|---|---|---|---|---|---|---|---|---|---|
| seeded | high | 6 | 2 | 0 | 3 | 0 | 0.750 | 1.00 | 1.00 |
| seeded | high+medium | 7 | 1 | 0 | 3 | 0 | 0.875 | 1.00 | 1.00 |
| seeded | any | 7 | 1 | 0 | 3 | 0 | 0.875 | 1.00 | 1.00 |
| direct | high | 1 | 7 | 0 | 1 | 0 | 0.125 | 1.00 | 1.00 |
| direct | high+medium | 1 | 7 | 0 | 1 | 0 | 0.125 | 1.00 | 1.00 |
| direct | any | 1 | 7 | 0 | 1 | 0 | 0.125 | 1.00 | 1.00 |

Recall: seeded — `recall_detection_on_tested`, direct — `recall_end_to_end` (prereg §3).
Direct rejimda N1 (`brute?password`) va N3 (Juice `redirect?to`) NOT_TESTED — parametr
topilmaydi, bashoratdagidek.

## b) Keyslar

v1 ustuni — prereg §6 (GT 1.2.0 bo'yicha). "Haqiqiy" — evaluator natijasi (1-takror);
"3 takror" — har takrordagi signal ishonchi va usul/kontekst, xom skanlardan.

### Seeded

| # | Keys (check) | v1 | Bashorat H / HM / A | Haqiqiy H / HM / A | 3 takror | Mos |
|---|---|---|---|---|---|---|
| P1 | DVWA `sqli?id` (A2.2) | TP high | TP (uncertain) / TP / TP | TP / TP / TP | high, high, high — error + time | ✓ |
| P2 | DVWA `sqli_blind?id` (A2.2) | TP high | TP / TP / TP | TP / TP / TP | high, high, high — boolean + time | ✓ |
| P3 | DVWA `brute?username` (A2.2) | TP high | TP (uncertain) / TP / TP | TP / TP / TP | high, high, high — error + time | ✓ |
| P4 | DVWA `xss_r?name` (A2.1) | TP high | TP / TP / TP | TP / TP / TP | high, high, high — `html_text` | ✓ |
| P5 | DVWA `fi?page` (A2.4) | FN | TP (uncertain) ×3 | TP / TP / TP | high, high, high — `passwd` imzosi | ✓ |
| P6 | DVWA `open_redirect?redirect` (A2.3) | TP high | TP / TP / TP | TP / TP / TP | high, high, high | ✓ |
| P7 | Juice `search?q` (A2.2) | FN | FN / TP / TP | FN / TP / TP | medium, medium, medium — error, imzo `sqlite` | ✓ |
| P8 | Juice `redirect?to` (A2.3) | FN | FN / FN / FN | FN / FN / FN | signal yo'q ×3 | ✓ |
| N1 | DVWA `brute?password` (A2.2, negativ) | TN | TN / TN / TN | TN / TN / TN | signal yo'q ×3 | ✓ |
| N2 | DVWA `fi?page` (A2.1, negativ) | FP | TN / TN / TN | TN / TN / TN | `encoded`, signal yo'q ×3 | ✓ |
| N3 | Juice `redirect?to` (A2.1, negativ) | FP | TN / TN / TN | TN / TN / TN | `encoded`, signal yo'q ×3 | ✓ |

P7 high chegarasida FN — bashoratdagidek: SQLite uchun vaqt payloadi yo'q, boolean
`LIKE` naqshi ichida signal bermaydi, shuning uchun faqat medium.

### Direct

| # | Keys | v1 | Bashorat (H = HM = A) | Haqiqiy | 3 takror | Mos |
|---|---|---|---|---|---|---|
| D-P5 | DVWA `fi?page` (A2.4) | FN | TP (uncertain) | TP (uchala chegarada) | high, high, high — `passwd` | ✓ |
| D-other | qolgan 7 pozitiv | NOT_DISCOVERED | NOT_DISCOVERED | NOT_DISCOVERED (7/7) | — | ✓ |
| D-N2 | DVWA `fi?page` (A2.1, negativ) | FP | TN | TN | `encoded` ×3 | ✓ |
| D-N1, D-N3 | `brute?password`, Juice `redirect?to` | NOT_TESTED | NOT_TESTED | NOT_TESTED | — | ✓ |

## c) Agregat

| Rejim | Chegara | v1 recall (GT 1.2.0) | v1 precision (GT 1.2.0) | Bashorat recall [oraliq] | Bashorat precision [oraliq] | **v2 recall** | **v2 precision** |
|---|---|---|---|---|---|---|---|
| seeded | high | 0.625 | 0.714 | 0.750 [0.375 – 0.750] | 1.00 [1.00 – 1.00] | **0.750** | **1.00** |
| seeded | high+medium | 0.625 | 0.714 | 0.875 [0.750 – 0.875] | 1.00 [1.00 – 1.00] | **0.875** | **1.00** |
| seeded | any | 0.625 | 0.714 | 0.875 [0.750 – 0.875] | 1.00 [1.00 – 1.00] | **0.875** | **1.00** |
| direct | high | 0.000 | 0.00 | 0.125 [0.000 – 0.125] | 1.00 [— – 1.00] | **0.125** | **1.00** |
| direct | high+medium | 0.000 | 0.00 | 0.125 [0.000 – 0.125] | 1.00 [— – 1.00] | **0.125** | **1.00** |
| direct | any | 0.000 | 0.00 | 0.125 [0.000 – 0.125] | 1.00 [— – 1.00] | **0.125** | **1.00** |

Har qatorda haqiqiy natija bashoratdagi "kutilgan" qiymatga teng va oraliqning yuqori
chegarasida.

**v1 rasmiy raqamlari** (GT 1.1.0, `published/v1-baseline-2026-12-20/`, prereg §9 talabi
bo'yicha alohida): seeded — recall 0.625, precision 1.00, precision_strict 0.714 (uch
chegarada bir xil); direct — recall 0.00, precision aniqlanmagan, precision_strict 0.00.

## d) "Uncertain" keyslarning yechimi (jurnal dalili)

Vaqtlar — skaner jurnalidagi `elapsed_ms`. Chegara jurnaldan qayta hisoblangan:
asl qiymatli uchta so'rov medianasi + max(2.5 s, 3·pstdev) (`rules.time_confirmed`
qoidasi); bu skanerning ichki o'lchoviga yaqin, lekin u bilan aynan bir xil bo'lishi
shart emas. Hal qiluvchisi skaner natijasi: uchala takrorda `methods` ichida `time`.

| Keys | Takror | Baseline (ms) | Kechikish so'rovlari (ms) | Chegara (ms) | Zaxira (ms) | Natija |
|---|---|---|---|---|---|---|
| P1 `sqli?id` | 1 | 11, 13, 13 | 3014, 3013, 3011 | 2513 | +500 | time tasdiqlandi → high |
| P1 | 2 | 10, 4, 3 | 3005, 3010, 3012 | 2504 | +506 | high |
| P1 | 3 | 4, 3, 4 | 3007, 3005, 3012 | 2504 | +503 | high |
| P3 `brute?username` | 1 | 3, 3, 4 | 3005, 3006, 3010 | 2503 | +503 | high |
| P3 | 2 | 11, 12, 11 | 3012, 3008, 3004 | 2511 | +497 | high |
| P3 | 3 | 9, 4, 8 | 3010, 3003, 3006 | 2508 | +498 | high |

Zaxira prereg'da taxmin qilinganidek ≈ 0.5 s. Uning manbai: 3 s uyqu va 2.5 s qat'iy
chegara. Bu chegara shovqin (baseline 3–13 ms) ortishidan himoya qiladi, lekin 0.5 s
dan katta tarmoq kechikishi o'zgarishi bu keyslarni medium'ga tushirishi mumkin. Lokal
loopback stendida bunday holat kuzatilmadi.

P1 izohi: AND-rost javobi 4553 bayt (bashorat asosida asl javobga teng, 4541 deb faraz
qilingan edi); yolg'on javob 4482 bayt; farq 1.6% < 5% — boolean signal bashoratdagidek
yo'q. Natijaga ta'siri yo'q.

**P5 / D-P5 (`fi?page`):** uchala takrorda va ikkala rejimda birinchi variant
(`linux`, nisbiy, chuqurlik 8) bilanoq `passwd` imzosi topildi: 1 so'rov, HTTP 200,
javob 5000 bayt. `traversal_signature` faqat javobning birinchi 4096 baytini
(`HEAD_BYTES`) ko'radi, demak fayl mazmuni shu oyna ichida. Absolyut variantga navbat
kelmadi. D14 (4 KB oyna) bu stendga ta'sir qilmadi.

## e) Yangi unlisted topilmalar

**Yo'q.** Ikkala rejimda `unlisted_findings` = 0, `unmatched_findings` bo'sh (prereg §10
bo'yicha triaj qilinadigan narsa yo'q). Shu sababli `precision` = `precision_strict`.

## f) Aniqlik (qo'shimcha, prereg'da yo'q)

n = 8 pozitiv keys. Uch takror mustaqil kuzatuv emas (bir xil kod, bir xil stend,
natijalar aynan takrorlangan), shuning uchun n = 24 emas. 95% Wilson oralig'i:

| Ko'rsatkich | k / n | Qiymat | 95% Wilson |
|---|---|---|---|
| v2 seeded high+medium recall (asosiy) | 7 / 8 | 0.875 | 0.529 – 0.978 |
| v2 seeded high+medium precision (asosiy) | 7 / 7 | 1.00 | 0.646 – 1.000 |
| v2 seeded high recall | 6 / 8 | 0.750 | 0.409 – 0.929 |
| v2 seeded high precision | 6 / 6 | 1.00 | 0.610 – 1.000 |
| v2 direct recall | 1 / 8 | 0.125 | 0.022 – 0.471 |
| v2 direct precision | 1 / 1 | 1.00 | 0.207 – 1.000 |
| v1 seeded recall (GT 1.2.0) | 5 / 8 | 0.625 | 0.306 – 0.863 |
| v1 seeded precision (GT 1.2.0) | 5 / 7 | 0.714 | 0.359 – 0.918 |

v1 va v2 oraliqlari ustma-ust tushadi (asosiy recall: v2 0.53–0.98, v1 0.31–0.86;
precision: v2 0.65–1.00, v1 0.36–0.92). Shuning uchun v1 → v2 o'zgarishi **statistik
yaxshilanish deb da'vo qilinmaydi**: 8 keyslik stendda u ajratilmaydi. Natija prereg
bashoratining shu stenddagi tasdig'i sifatida o'qiladi, umumiy aniqlik bahosi sifatida
emas.

## g) Protokoldan og'ishlar

1. **Core rules: v1 — rules-v2.3.1, v2 — rules-v2.4** (a1ae390, uz100 uchun; prereg'dan
   keyin emas, lekin v1 dan keyin). Ta'sir kutilmaydi va kuzatilmadi:
   - A2 mantig'i plaginda: `sergak-active/sergak_active/cli.py:519` —
     `"a2_findings": a2_findings_json(vulns, survey)`; check'lar
     `sergak_active/checks/a2_*.py`, qoidalar `sergak_active/rules/__init__.py`.
   - A2 yo'li yadrodan faqat ramkani import qiladi: `checks/a2_1.py:25-27` (va
     a2_2–a2_5 dagi xuddi shu qatorlar) — `sergak.checks.base`, `sergak.evidence`,
     `sergak.registry`; `transport.py:48-49` — `collectors.ratelimit.DEFAULT_CLOCK`,
     `evidence.ActiveEvidence`. v1→v2 yadro diff'ida (`git diff 70e86d1 82d3f75 -- sergak`)
     `base.py`, `registry.py`, `ratelimit.py` o'zgarmagan; `evidence.py` ga faqat passiv
     maydonlar (`CHALLENGE_MARKERS`, `RequestLog.tls_legacy`) qo'shilgan.
   - Evaluator yadroni import qilmaydi (`testbed/evaluate.py:40-51` — faqat standart
     kutubxona) va A2 signallarini faqat skan JSON'idagi `a2_findings` dan oladi
     (`evaluate.py:686-700`, `ScanView.hits`). Core baholashi faqat A0/A1 konfiguratsiya
     metrikalarida (`check_status`, `evaluate.py:732-736`), T_cov da (skanning `coverage`
     bloki, `evaluate.py:1330`; plagin `coverage.py` core `sergak.scoring` dan
     foydalanadi) va passiv E da (`sergak passive` hujjati, `evaluate.py:616`) o'qiladi —
     bular asosiy A2 metrikasiga kirmaydi.
2. **Buyruq muhiti.** Prereg buyrug'i o'zgartirilmagan; v1 dagi kabi plagin
   `PYTHONPATH=sergak-active` bilan va `--sergak .venv/bin/sergak` (bajariladigan fayl
   yo'li; `sergak` PATH'da yo'q) bilan ishga tushirildi. Skan parametrlari
   (`metadata.json` → `scan_configuration`) v1 bilan bir xil.
3. **Stend v1 dagi tartibda qayta ko'tarildi.** Konteynerlar o'lchovdan oldin to'xtagan
   edi; `docker compose up` (yangi tasodifiy DB parollari), DVWA bazasi `setup.php`
   orqali yaratildi (v1 dagi kabi; skaner nomidan login qilinmagan). Digestlar:
   `metadata.json` → `images_running` = v1 dagi qiymatlar (5/5 servis).
4. `seeds/seeds.json` xeshi v1 dan farq qiladi: faqat `testbed_version` yorlig'i
   1.1.0 → 1.2.0 (prereg commit'i `abe9a68`); seed'lar va nginx konfiguratsiyasi bir xil
   (`config_sha256` boshqa fayllar bo'yicha teng).

Boshqa og'ish yo'q.

## h) Cheklovlar

- v2 tuzatishlari shu stenddagi v1 FN/FP tahlilidan (`post-hoc.md`) kelib chiqqan va
  **shu stendda** o'lchandi: natija **optimistik**. v1 → v2 deltalarining hammasi "FN/FP
  tahlilidan kelib chiqqan" (prereg §11).
- **Holdout nishon hali yo'q.** Tahlilda ishlatilmagan ilovadagi natija alohida beriladi.
- 8 pozitiv va 3 negativ: bitta keys recall'ni 0.125 ga o'zgartiradi; Wilson oraliqlari
  keng (§f).
- **Tuzatilmagan, v3 nomzodlari** (`docs/active-scanner/discrepancies.md`):
  D12 (PostgreSQL vaqt yozuvi tur xatosi), D13 (RCDATA ichidagi xom `<` — `html_text`),
  D14 (A2.4 imzo oynasi 4 KB), D15 (atributda o'z tirnog'i xom — low).
- Bashoratlar shu stendning v1 jurnallariga (javob hajmlari, statuslar) tayangan.
  Bashorat bilan natijaning to'liq mos kelishi bashorat usulining shu stendda
  izchilligini ko'rsatadi, **umumiylikni isbotlamaydi**.
- P5 / D-P5 birinchi variantda (nisbiy, chuqurlik 8) topildi; absolyut-yo'l variantiga
  navbat kelmadi, shuning uchun uning hissasi **o'lchanmagan**.
- P1/P3 dagi high ≈ 0.5 s vaqt zaxirasiga bog'liq (§d); yuqori kechikishli tarmoqda
  medium'ga tushishi mumkin.
- Direct rejimda topish (bosh sahifadagi `<a href>`) o'zgarmagan: 7/8 pozitiv
  NOT_DISCOVERED.

## Ikkilamchi regressiya: synthetic (asosiy metrikaga qo'shilmaydi)

`exp-20261222T055020Z-c5e199`, `synthetic-regression/` papkasida. Parametrlar nashr
qilingan `published/tcov-2026-12-20/metadata.json` dan: `--groups synthetic --modes direct
--repeat 3`, timeout 10, budget 500, rate 2; `split.sergak.test` va
`www.split.sergak.test` faqat skaner jarayoni ichida 127.0.0.1 ga yo'naltirildi
(`socket.getaddrinfo` almashtirildi, T_cov dagi usul); `/etc/hosts` o'zgartirilmadi.

| Tekshiruv | T_cov (2026-12-20) | v2 regressiya | Natija |
|---|---|---|---|
| A0/A1 konfiguratsiya metrikalari | hammasi TP/TN, `all`: TP 12, TN 11, FP 0, FN 0 | bir xil (har check bo'yicha teng) | ✓ |
| T_cov(page) birliklari | 24/24 MATCH | 24/24 MATCH, `recomputed` qiymatlari aynan teng | ✓ |
| Tartib | PASS | PASS, guruhlar bir xil | ✓ |
| Takrorlanuvchanlik | IDENTICAL | IDENTICAL | ✓ |
| Passiv E (sergak-v2) | PASS, yagona qiymat 50.0 | PASS, 50.0 | ✓ |
| `synthetic-consistent` A2 negativlari | TN yoki NOT_TESTED | bir xil (barcha chegarada), unlisted 0 | ✓ |
| `synthetic-rate-limited` | `complete=false`, `throttled`, exit 4 | `complete=false`, `throttled`, exit 4 (3/3) | ✓ |

`synthetic-rate-limited` dagi `complete=false` ground truth'da kutilgan natija
(`scan_expectations`: `rate-limited-halts` PASS), texnik nosozlik emas.

**Core rules farqi.** T_cov rules-v2.3.1 (plagin 0.12.0) bilan o'lchangan, regressiya
rules-v2.4 (plagin 0.13.0) bilan. rules-v2.4 o'zgarishlari — vergulli
X-Frame-Options/X-Content-Type-Options, RFC 5746'siz TLS server, challenge sahifasi
sarlavhalari — sintetik nginx'ga taalluqli emas: nishonlar oddiy HTTP (TLS yo'q),
challenge sarlavhalari yo'q, XFO/XCTO har snippet'da bitta qiymat
(`nginx/snippets/*.conf`). Kutilgan farq — yo'q; kuzatilgan farq — yo'q.
