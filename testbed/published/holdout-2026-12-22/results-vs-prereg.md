# Holdout — natija va oldindan ro'yxatga olingan bashorat (OWASP VulnerableApp, 2026-12-22)

- **Prereg:** `testbed/docs/holdout-preregistration.md`, tag `a2-holdout-prereg-2026-12`
  (commit `3187ade`).
- **O'lchangan kod:** tag `active-rules-v6` (commit `82d3f75`) — sergak-active 0.13.0,
  active-rules-v6, core rules-v2.4. Prereg tagidan beri `sergak-active/`, `testbed/evaluate.py`,
  `testbed/run_experiment.py`, `testbed/seed.py` va `testbed/holdout/` o'zgarmagan.
- **Stend:** `sergak-testbed/vulnerableapp:e57ee31`, image id
  `sha256:bc4e2976fc719cb223fa02194c51adb6c81bd0f949e9a22f4ef13be93c67f507` (skandan oldin va
  ishlayotgan konteynerda tekshirildi); proxy `nginx:1.30.7-alpine@sha256:caf4e1e0…`.
  Ground truth `holdout-vulnerableapp-1.0.0`, sha256 `b8f6bef5…869f36`; `seed.py --check` OK.
- **O'lchov:** `exp-20261222T114256Z-2bc99a` (11:42:56–13:34:42 UTC), prereg §9 buyrug'i.
  222 skan (74 × 3 takror). 219 tasi `complete`, exit 0. 3 tasi — `redirect-l11` ning uchala
  takrori — `complete = False`, exit 4, `stop_reason = blocked` (§c, §g). Skan xatosi
  (`error`) yo'q, evaluator ogohlantirishi yo'q.
- **Rasmiy o'lchov bir marta o'tkazildi.** Sinov skani bo'lmadi, qayta ishga tushirish ham
  bo'lmadi. `redirect-l11` ning `complete = False` skanlari qayta ishga tushirilmagani —
  **protokoldan og'ish** (§g.1): prereg §8 bu holatni aniq hal qilmaydi. O'lchov
  takrorlanmaydi.
- Natijadan keyin qoida kodi, ground truth, evaluator va prereg o'zgartirilmadi.
- Evaluator A2 metrikalari uchun faqat 1-takrorni ishlatadi (prereg §9); 2–3-takrorlar
  barqarorlik uchun xom skanlardan alohida o'qildi.
- Hujjatda payload satrlari yo'q (prereg boshi): variantlar nomi bilan yozilgan. Xom
  so'rovlar `scans.tar.gz` dagi jurnallarda.

**Natija bir qatorda.** Asosiy metrika (seeded, high+medium) bashoratdagi "kutilgan"
ssenariyga aynan teng: recall **11/46 = 0.239** (v2 stendida, bir xil kod: 7/8 = 0.875 —
birlashtirilmaydi, §f), precision **11/11 = 1.00**, `precision_strict` **11/16 = 0.688**.
Sinalgan negativlar **26/27** (N20 `redirect-l11` sinalmagan). 73 keysdan 72 tasi uchala
chegarada bashoratga mos. Mos kelmagani — N20: bashorat TN, natija NOT_TESTED (skan to'xtagan).
Recall va precision'ga ta'siri yo'q. Bashoratda ko'rilmagan 5 ta unlisted signal bor (A2.2,
command injection endpoint'larida; §e) — ular faqat `precision_strict` ni pasaytiradi.

## a) Asosiy metrika (prereg §4): seeded, high+medium

| Ko'rsatkich | k / n | Qiymat | 95% Wilson | Prereg "kutilgan" | v2 stendi (bir xil kod; birlashtirilmaydi) |
|---|---|---|---|---|---|
| **Recall** (`recall_lower_bound`, maxraj — 46 pozitiv) | 11 / 46 | **0.239** | [0.139, 0.379] | 11/46 = 0.239 | 7/8 = 0.875 [0.529, 0.978] (`recall_detection_on_tested`) |
| **Precision** (FP faqat e'lon qilingan negativlar bo'yicha) | 11 / 11 | **1.000** | [0.741, 1.000] | 1.000 | 7/7 = 1.000 |
| **`precision_strict`** (unlisted ham FP) | 11 / 16 | **0.688** | [0.444, 0.858] | bashorat yo'q (unlisted 0 deb kutilgan) | 1.000 |
| Sinalgan negativlar | 26 / 27 | — | — | 27 / 27 | 3 / 3 |

- Seeded rejimda hamma 46 pozitiv sinalgan (NOT_TESTED 0), shuning uchun
  `recall_lower_bound` = `recall_detection_on_tested` = 0.239.
- Negativlar: **26 sinalgan** (26 TN, 0 FP) va 1 NOT_TESTED (N20 `redirect-l11`). NOT_TESTED
  negativ precision maxrajiga kirmaydi.
- **Darajalar mustaqil emas** (prereg §7.3). Bir kontrollerning darajalari bitta kodni,
  endpoint shaklini va javob turini ulashadi. Masalan, A2.4 ning 12 FN i bitta sabab
  (classpath) bilan, A2.1 ning 8 tasi bitta sabab (D16) bilan birga tushadi. Samarali
  tanlama hajmi 46 dan ancha kichik. Wilson oralig'i mustaqil Bernulli sinovlarini faraz
  qiladi, shuning uchun bu yerda **haddan tashqari tor**: u faqat tavsif uchun beriladi.
  Asosiy talqin sinf bo'yicha (§b) va makro o'rtacha orqali.

## b) Ikkilamchi metrikalar (prereg §5)

### Sezgirlik tahlili (prereg §5.1; 41 pozitiv)

Chiqarilgan 5 keys: `sqli-error-l3`, `sqli-error-l4`, `redirect-l7`, `cachepoison-l1`,
`cachepoison-l2` (jadvalda † bilan). Beshalasi ham FN edi, shuning uchun TP soni o'zgarmaydi.

| Chegara | TP / pozitiv | Recall | 95% Wilson | Prereg "kutilgan" |
|---|---|---|---|---|
| high | 6 / 41 | 0.146 | [0.069, 0.284] | 6/41 |
| **high+medium** | **11 / 41** | **0.268** | [0.157, 0.419] | 11/41 |
| any | 11 / 41 | 0.268 | [0.157, 0.419] | 11/41 |

### Chegaralar, `recall_detection_on_tested`, `precision_strict`

| Chegara | TP | FN | FP | TN | Unlisted | Recall (46) | `recall_detection_on_tested` | Precision | `precision_strict` | Makro recall |
|---|---|---|---|---|---|---|---|---|---|---|
| high | 6 | 40 | 0 | 26 | 0 | 0.130 [0.061, 0.257] | 0.130 | 1.000 (6/6) [0.610, 1.000] | 1.000 | 0.129 |
| **high+medium** | **11** | **35** | **0** | **26** | **5** | **0.239** [0.139, 0.379] | 0.239 | **1.000** (11/11) [0.741, 1.000] | 0.688 (11/16) [0.444, 0.858] | 0.329 |
| any | 11 | 35 | 0 | 26 | 5 | 0.239 [0.139, 0.379] | 0.239 | 1.000 (11/11) | 0.688 (11/16) | 0.329 |

Hammasi prereg §7.1 dagi "kutilgan" qatorlarga teng. Faqat `precision_strict` bashoratda yo'q
edi: unlisted bashorati 0 bo'lgan, haqiqatda 5 ta (§e).

### Direct rejim

| Chegara | Pozitivlar | TP | NOT_TESTED | `recall_end_to_end` | `recall_lower_bound` | Negativlar |
|---|---|---|---|---|---|---|
| H = HM = A | 46 | 0 | 46 | — (sinalgan yo'q) | 0.000 [0.000, 0.077] | 27 NOT_TESTED |

Ildiz `GET /` uchala takrorda **404** (431 bayt). Skaner har direct skanda 2 so'rov yuborgan,
`complete = True`, exit 0. Bu prereg §6.3 dagi "exit 0, `complete = True`" bashoratiga va D17
ga aynan mos. Pozitivlar bo'yicha bashorat `NOT_DISCOVERED` edi, evaluator esa `NOT_TESTED`
("A2 checks were not enabled in this scan") qaytardi: A2 bosqichlari ildiz 2xx bo'lmagani
uchun umuman ishlamagan. Ikkala yorliq ham "topilmagan" deb sanaladi (recall 0). Bu yorliq
farqi og'ish sifatida §g da qayd etilgan.

### Sinflar bo'yicha (seeded)

| Sinf | Pozitiv | Negativ (sinalgan / jami) | H TP | HM TP | HM recall | 95% Wilson (HM) | HM FP | HM precision | HM `precision_strict` | Unlisted (HM) | Prereg HM TP |
|---|---|---|---|---|---|---|---|---|---|---|---|
| A2.1 | 10 | 5 / 5 | 0 | 0 | 0.000 | [0.000, 0.278] | 0 | — | — | 0 | 0 |
| A2.2 | 10 | 13 / 13 | 2 | 2 | 0.200 | [0.057, 0.510] | 0 | 1.000 (2/2) | 0.286 (2/7) | 5 | 2 |
| A2.3 | 9 | 2 / 3 (N20 sinalmagan) | 4 | 4 | 0.444 | [0.189, 0.733] | 0 | 1.000 (4/4) | 1.000 (4/4) | 0 | 4 |
| A2.4 | 12 | 3 / 3 | 0 | 0 | 0.000 | [0.000, 0.242] | 0 | — | — | 0 | 0 |
| A2.5 | 5 | 3 / 3 | 0 | 5 | 1.000 | [0.566, 1.000] | 0 | 1.000 (5/5) | 1.000 (5/5) | 0 | 5 |

**Makro o'rtacha recall** (besh sinf recall'ining oddiy o'rtachasi): high 0.129, **HM 0.329**,
any 0.329. Prereg "kutilgan": 0.129 / 0.329 / 0.329.

## c) 73 keys: bashorat va haqiqiy natija

Mos kelmaganlar yuqorida. "Haqiqiy" — evaluator natijasi (1-takror). "Ishonch (3 takror)" —
har takrordagi signal ishonchi va variant, xom skanlardan. Noaniq kataklar: **kutilgan**
qalin, muqobil qavsda. † — sezgirlik ro'yxatida (prereg §5.1).

**Takrorlar: 73 keysning hammasida uchala takror bir xil** (signal, ishonch, variant).
Takrorlar farq qilgan keys yo'q.

| # | Keys | Sinf | Bashorat H / HM / A | Haqiqiy H / HM / A | Ishonch (3 takror) | Mos |
|---|---|---|---|---|---|---|
| N20 | `redirect-l11` | A2.3 | TN / TN / TN | **NOT_TESTED / NOT_TESTED / NOT_TESTED** | — ×3 | **yo‘q** |
| P1 | `xss-img-l1` | A2.1 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P2 | `xss-img-l2` | A2.1 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P3 | `xss-img-l3` | A2.1 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P4 | `xss-img-l4` | A2.1 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P5 | `xss-img-l5` | A2.1 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P6 | `xss-tag-l1` | A2.1 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P7 | `xss-tag-l2` | A2.1 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P8 | `xss-tag-l3` | A2.1 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P9 | `cachepoison-l1` † | A2.1 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P10 | `cachepoison-l2` † | A2.1 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P11 | `auth-l1-username` | A2.2 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P12 | `auth-l1-password` | A2.2 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P13 | `sqli-blind-l1` | A2.2 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P14 | `sqli-blind-l2` | A2.2 | **FN** (?TP) / **FN** (?TP) / **FN** (?TP) | FN / FN / FN | — ×3 | ha |
| P15 | `sqli-error-l1` | A2.2 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P16 | `sqli-error-l2` | A2.2 | TP / TP / TP | TP / TP / TP | high ×3 (boolean) | ha |
| P17 | `sqli-error-l3` † | A2.2 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P18 | `sqli-error-l4` † | A2.2 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P19 | `sqli-union-l1` | A2.2 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P20 | `sqli-union-l2` | A2.2 | TP / TP / TP | TP / TP / TP | high ×3 (boolean) | ha |
| P21 | `redirect-l1` | A2.3 | TP / TP / TP | TP / TP / TP | high ×3 | ha |
| P22 | `redirect-l2` | A2.3 | TP / TP / TP | TP / TP / TP | high ×3 | ha |
| P23 | `redirect-l3` | A2.3 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P24 | `redirect-l4` | A2.3 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P25 | `redirect-l5` | A2.3 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P26 | `redirect-l6` | A2.3 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P27 | `redirect-l7` † | A2.3 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P28 | `redirect-l9` | A2.3 | TP / TP / TP | TP / TP / TP | high ×3 | ha |
| P29 | `redirect-l10` | A2.3 | TP / TP / TP | TP / TP / TP | high ×3 | ha |
| P30 | `traversal-l1` | A2.4 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P31 | `traversal-l2` | A2.4 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P32 | `traversal-l3` | A2.4 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P33 | `traversal-l4` | A2.4 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P34 | `traversal-l5` | A2.4 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P35 | `traversal-l6` | A2.4 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P36 | `traversal-l7` | A2.4 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P37 | `traversal-l8` | A2.4 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P38 | `traversal-l9` | A2.4 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P39 | `traversal-l10` | A2.4 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P40 | `traversal-l11` | A2.4 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P41 | `traversal-l12` | A2.4 | FN / FN / FN | FN / FN / FN | — ×3 | ha |
| P42 | `cmdinj-l1` | A2.5 | FN / **TP** (?FN) / **TP** (?FN) | FN / TP / TP | medium ×3 (semicolon) | ha |
| P43 | `cmdinj-l2` | A2.5 | FN / **TP** (?FN) / **TP** (?FN) | FN / TP / TP | medium ×3 (semicolon) | ha |
| P44 | `cmdinj-l3` | A2.5 | FN / **TP** (?FN) / **TP** (?FN) | FN / TP / TP | medium ×3 (subshell) | ha |
| P45 | `cmdinj-l4` | A2.5 | FN / **TP** (?FN) / **TP** (?FN) | FN / TP / TP | medium ×3 (subshell) | ha |
| P46 | `cmdinj-l5` | A2.5 | FN / **TP** (?FN) / **TP** (?FN) | FN / TP / TP | medium ×3 (subshell) | ha |
| N1 | `xss-img-l6` | A2.1 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N2 | `xss-img-l7` | A2.1 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N3 | `xss-tag-l4` | A2.1 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N4 | `xss-tag-l5` | A2.1 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N5 | `cachepoison-l5` | A2.1 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N6 | `sqli-blind-l3` | A2.2 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N7 | `sqli-blind-l4` | A2.2 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N8 | `sqli-blind-l5` | A2.2 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N9 | `sqli-error-l5` | A2.2 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N10 | `sqli-error-l6` | A2.2 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N11 | `sqli-error-l7` | A2.2 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N12 | `sqli-union-l3` | A2.2 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N13 | `sqli-union-l4` | A2.2 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N14 | `sqli-union-l5` | A2.2 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N15 | `sqli-union-l6` | A2.2 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N16 | `sqli-union-l7` | A2.2 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N17 | `sqli-union-l8` | A2.2 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N18 | `sqli-union-l9` | A2.2 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N19 | `redirect-l8` | A2.3 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N21 | `redirect-l12` | A2.3 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N22 | `traversal-l13` | A2.4 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N23 | `traversal-l14` | A2.4 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N24 | `traversal-l15` | A2.4 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N25 | `cmdinj-l6` | A2.5 | TN / TN / TN | TN / TN / TN | — ×3 | ha |
| N26 | `cmdinj-l7` | A2.5 | TN / **TN** (?FP) / **TN** (?FP) | TN / TN / TN | — ×3 | ha |
| N27 | `cmdinj-l8` | A2.5 | TN / TN / TN | TN / TN / TN | — ×3 | ha |

### Mos kelmagan keys: N20 `redirect-l11` (negativ)

- **Bashorat:** TN (prereg §6.2: "Aniq allow-list yoki kalit jadvali").
- **Natija:** NOT_TESTED. Uchala takrorda skan `complete = False`, exit 4,
  `stop_reason = blocked`, 29/500 so'rov.
- **Jurnal dalili** (`scans/vulnerableapp-seeded--seed-va-redirect-3xx-l11-returnto*.json`):
  ilova kalit jadvalida bo'lmagan har qanday `returnTo` qiymatiga **403** qaytaradi. A2.1 va
  A2.2 probe'lari ketma-ket 403 olgan. Beshinchisida (p0029) transport
  "ketma-ket 5 ta 403: bloklangan deb hisoblandi, skan to'xtatildi" deb skanni to'xtatgan.
  A2.3 ning open redirect probe'i (p0030) va undan keyingilar yuborilmagan.
- **Sabab:** skanerning blok-aniqlash qoidasi (5 ta ketma-ket 403) nishonning to'g'ri,
  himoyalangan xatti-harakatini WAF bloki deb qabul qilgan. Tayyorgarlikda L11 ga zararsiz
  seed qiymati (`/VulnerableApp/`) yuborilgan edi: 302, Location `/VulnerableApp/`
  (`evidence/stand-verification.json`). Kalit bo'lmagan qiymatga javob jonli so'ralmagan,
  shuning uchun 403 bashoratda ko'rilmagan. v3 nomzodi **D19**.
- **Ta'siri:** recall, precision va `precision_strict` o'zgarmaydi (NOT_TESTED negativ
  maxrajga kirmaydi; bu skanda signal ham yo'q). Sinalgan negativlar 26/27. Qayta ishga
  tushirilmagani — protokoldan og'ish (§g.1).

### Noaniq kataklarning yechimi (jurnal dalili)

**P14 `sqli-blind-l2` — FN (kutilgan).** Rost va yolg'on javoblar uchala takrorda
`200 / 23 bayt` va `200 / 24 bayt`. Farq 1/24 = 4.2%, bu `BOOLEAN_DIFF` = 5% dan kichik,
shuning uchun boolean signal yo'q. Vaqt probe'lari 3–15 ms (H2 da uyqu funksiyasi yo'q).
Prereg'dagi "~4% < 5%" bashorati tasdiqlandi.

**P42–P46 `cmdinj-l1…l5` — HM da TP, medium (kutilgan).** Chegara jurnaldan qayta hisoblangan:
asl qiymatli uchta so'rov medianasi + max(2.5 s, 3·pstdev) (`rules.time_confirmed`).

| Keys | Variant | Takror | Baseline (ms) | Payload (ms) | Chegara (ms) | Zaxira (ms) |
|---|---|---|---|---|---|---|
| L1 | semicolon | 1 / 2 / 3 | 1086, 1033, 1037 / 1055, 1037, 1036 / 1053, 1036, 1035 | med 4062 / 4045 / 4048 | 3537 / 3537 / 3536 | +525 / +508 / +512 |
| L2 | semicolon | 1 / 2 / 3 | 1060, 1031, 1039 / 1085, 1037, 1031 / 1028, 1032, 1039 | med 4045 / 4043 / 4041 | 3539 / 3537 / 3532 | +506 / +506 / +509 |
| L3 | subshell | 1 / 2 / 3 | 1074, 1032, 1039 / 1038, 1032, 1039 / 1049, 1035, 1037 | med 4043 / 4044 / 4044 | 3539 / 3538 / 3537 | +504 / +506 / +507 |
| L4 | subshell | 1 / 2 / 3 | 1057, 1034, 1037 / 1057, 1035, 1036 / 1065, 1038, 1032 | med 4044 / 4044 / 4044 | 3537 / 3536 / 3538 | +507 / +508 / +506 |
| L5 | subshell | 1 / 2 / 3 | 1059, 1039, 1032 / 1074, 1036, 1035 / 1057, 1035, 1036 | med 4045 / 4045 / 4044 | 3539 / 3536 / 3536 | +506 / +509 / +508 |

Zaxira ≈ 0.5 s, prereg taxmin qilganidek. Uning manbai: baseline ≈ 1 s (ping), payload ≈ 1 s
ping + 3 s uyqu, chegara baseline + 2.5 s. L3–L4 da `pipe` varianti 3.02–3.03 s bergan (ping
o'rniga faqat uyqu), chegaradan ~0.5 s kam. Tasdiq `subshell` variantida keldi (prereg: "L3–L5
da buyruq almashtirish shakli"). L5 da `semicolon` va `pipe` filtrda to'xtagan (≈10 ms).

**N26 `cmdinj-l7` — TN (kutilgan).** Barcha 6 variantning payload so'rovlari 4–23 ms ichida
qaytgan (baseline ≈ 1.04 s). Ping IP bo'lmagan nomni hal qilishga urinmasdan darhol xato
bergan, ya'ni "resolve ≥ 2.5 s" FP sharti yuz bermadi.

## d) FN'lar sababi bo'yicha (seeded, high+medium; 35 FN)

| Guruh | Keyslar | Soni | Jurnal dalili | Turi |
|---|---|---|---|---|
| **D16** — `Accept: */*` ga javob `text/plain` | `xss-img-l1…l5`, `xss-tag-l1…l3` | 8 | A2.1: "HTTP 200, html emas: reflection yo'q (non_html)" | skaner cheklovi (v3: D16) |
| JSON javob, server tomonida HTML aks etishi ko'rinmaydi | `cachepoison-l1`, `cachepoison-l2` † | 2 | A2.1: "html emas"; ikkala Accept bilan JSON (prereg §2.4) | belgisi shubhali (prereg §3.3) |
| **classpath** — faqat classpath resursi o'qiladi | `traversal-l1…l12` | 12 | A2.4: "HTTP 200: imzo yo'q" (passwd/win.ini imzosi classpath'da yo'q) | skaner imzo modeli (prereg §3.3) |
| **H2 imzosi va H2 vaqt payloadi yo'q**, boolean imkonsiz | `auth-l1-username`, `auth-l1-password` | 2 | tirnoq → 200/462 bayt (H2 matni, imzo yo'q); rost = yolg'on = 200/49 bayt (seed hech qaysi qatorni tanlamaydi) | DB qamrovi + seed cheklovi |
| | `sqli-blind-l1`, `sqli-union-l1` | 2 | raqamli kontekst: rost ham, yolg'on ham 500/41 bayt; vaqt 3–15 ms | DB qamrovi |
| | `sqli-error-l1` | 1 | tirnoq → 200/292 bayt (H2 xato matni, imzo yo'q); rost = yolg'on = 200/325 bayt | DB qamrovi (H2 imzosi) |
| | `sqli-blind-l2` | 1 | rost 23 / yolg'on 24 bayt (4.2% < 5%) | boolean chegarasi |
| Tirnoqlar olib tashlanadi — probe sintaksisni o'zgartirmaydi | `sqli-error-l3` †, `sqli-error-l4` † | 2 | rost = yolg'on (L3: 200/384 bayt) | belgisi shubhali (prereg §3.3) |
| A2.3 prefiks validatori ikkala probe shaklini bloklaydi | `redirect-l3`, `l4`, `l5` | 3 | "probe e'tiborga olinmadi" (L3: HTTP 200) | ilova himoyasi to'g'ri ishlagan, lekin daraja UNSECURE |
| Location host'i so'rov authority'siga bog'langan | `redirect-l6`, `redirect-l7` † | 2 | "HTTP 302: probe e'tiborga olinmadi" (host 127.0.0.1) | L7: belgisi shubhali; L6: skaner faqat tashqi host'ni sinaydi |
| **NOT_TESTED** (pozitivlar) | — | 0 | seeded rejimda hamma 46 pozitiv sinalgan | — |
| **Jami** | | **35** | | |

High chegarasida bunga qo'shimcha 5 ta FN bor: `cmdinj-l1…l5`. A2.5 ishonchi doim medium,
shuning uchun u high'da hech qachon TP bermaydi (prereg §6.1).

## e) FP va unlisted topilmalar — qo'lda triaj

**E'lon qilingan negativlarda FP: yo'q** (26 TN, 1 NOT_TESTED).

**Unlisted: 5 ta**, hammasi bir turdagi. Ground truth o'zgartirilmadi.

| Endpoint | Parametr | Check | Ishonch | 3 takror |
|---|---|---|---|---|
| `CommandInjection/LEVEL_1` | `ipaddress` | A2.2 | medium (`error`) | medium ×3 |
| `CommandInjection/LEVEL_2` | `ipaddress` | A2.2 | medium (`error`) | medium ×3 |
| `CommandInjection/LEVEL_3` | `ipaddress` | A2.2 | medium (`error`) | medium ×3 |
| `CommandInjection/LEVEL_4` | `ipaddress` | A2.2 | medium (`error`) | medium ×3 |
| `CommandInjection/LEVEL_5` | `ipaddress` | A2.2 | medium (`error`) | medium ×3 |

- **Dalil.** Skan JSON'ida probe'ning `error_signature` maydoni uchala takrorda va beshala
  darajada **`postgres`**. Tirnoq probe'i (yakka tirnoq) javobi 200 / 78 bayt va tez (≈40 ms):
  ping bajarilmagan. Rost va yolg'on boolean javoblari teng (81 bayt), vaqt probe'lari tez.
  Demak signal faqat xato imzosidan.
- **Mexanizm.** Ilova qiymatni `sh -c` ga beradi. Runtime bazasidagi `/bin/sh` (dash) yopilmagan
  tirnoqqa `sh: 1: Syntax error: Unterminated quoted string` deb javob beradi. `postgres`
  imzosidagi `unterminated quoted string` muqobili (`rules/__init__.py`, `SQL_ERROR_SIGNATURES`,
  IGNORECASE) shu satrga mos keladi. Bu lokal, stendsiz tekshirildi:
  `sql_error_signature(b"sh: 1: Syntax error: Unterminated quoted string")` → `postgres`.
  Javob tanasi skanerda saqlanmaydi (AD-7), shuning uchun stenddagi aniq matn jurnalda yo'q.
  Xulosa imzo nomi, javob hajmi va kodga tayanadi.
- **Triaj natijasi: SQL injection emas.** Bu kontroller qiymatni `sh -c 'ping -c 2 ' + qiymat`
  ga beradi (GT `rationale`, manba e57ee31); SQL so'rovi yo'q. Nuqson haqiqiy (shell injection, xuddi shu endpoint'larda
  A2.5 TP), lekin **sinfi noto'g'ri**. Prereg §8 bo'yicha: `precision` dan chiqariladi,
  `precision_strict` da FP (HM: 11/16 = 0.688; A2.2: 2/7 = 0.286). L6–L8 da (validatsiya yoki
  shell'siz) signal yo'q.
- **v3 nomzodi D18** (`docs/active-scanner/discrepancies.md`): `postgres` imzosidagi
  `unterminated quoted string` muqobili POSIX shell xatosiga ham mos keladi. Boshqa DB
  imzolaridan farqli o'laroq u DB nomini o'z ichiga olmaydi.

Bashoratda "Unlisted: 0" deyilgan va eng ehtimolli manba sifatida `src` kabi parametrlarning
boshqa check nomzodiga aylanishi ko'rsatilgan edi. Haqiqiy manba boshqa: A2.2 ning nom ro'yxati
yo'q (birinchi 5 parametr), shuning uchun u `ipaddress` ni ham sinagan.

## f) v2 stendi bilan yonma-yon (seeded, high+medium)

| | v2 (DVWA A + Juice Shop) | Holdout (VulnerableApp) |
|---|---|---|
| Eksperiment | `exp-20261222T053203Z-7a8140` | `exp-20261222T114256Z-2bc99a` |
| Kod | active-rules-v6 (`82d3f75`) | active-rules-v6 (`82d3f75`) |
| Pozitiv / negativ | 8 / 3 | 46 / 27 |
| Asosiy recall nomi | `recall_detection_on_tested` | `recall_lower_bound` (sinalmaganlar topilmagan) |
| Recall | 7/8 = **0.875** [0.529, 0.978] | 11/46 = **0.239** [0.139, 0.379] |
| Precision | 7/7 = 1.000 [0.646, 1.000] | 11/11 = 1.000 [0.741, 1.000] |
| `precision_strict` | 7/7 = 1.000 | 11/16 = 0.688 [0.444, 0.858] |
| Sinalgan negativlar | 3 / 3 | 26 / 27 |
| High recall | 6/8 = 0.750 | 6/46 = 0.130 |
| A2.1 | 1/1 | 0/10 |
| A2.2 | 4/4 | 2/10 |
| A2.3 | 1/2 | 4/9 |
| A2.4 | 1/1 | 0/12 |
| A2.5 | — (keys yo'q) | 5/5 (medium) |

**Ikki recall birlashtirilmaydi** va o'rtachasi olinmaydi. Ular boshqa-boshqa savolga javob
beradi va maxrajlari boshqacha ta'riflangan. Farq quyidagicha izohlanadi:

- **Stendga moslashganlik.** v2 tuzatishlari shu stenddagi v1 FN/FP tahlilidan kelib chiqqan va
  shu stendda o'lchangan (v2 natijasi optimistik). Holdout qoidalar tanlanishida ishlatilmagan.
- **Keys tarkibi.** Holdout pozitivlarining 22 tasi (A2.1 ning 10 tasi, A2.4 ning 12 tasi) ikki
  tizimli sababga bog'liq: D16 va classpath. A2.2 H2 da ishlaydi, uning imzosi va vaqt payloadi
  ro'yxatda yo'q. Holdout har bir kontrollerning barcha UNSECURE darajalarini, shu jumladan
  himoyalanganga yaqinlarini ham kiritadi (prereg §3.1). v2 keyslari esa DVWA ning bitta (low)
  xavfsizlik darajasi va Juice Shop'ning ikkita endpoint'i.
- Shu sababli farqni "skaner yomonlashdi" yoki "v2 natijasi noto'g'ri" deb o'qib bo'lmaydi.
  Holdout natijasi bashoratga to'liq mos: pasayish oldindan, manba va qoidalardan aytilgan edi
  (prereg §7.4).

## g) Og'ishlar va cheklovlar

### Protokoldan og'ishlar

1. **`complete = False` — qayta ishga tushirilmadi (protokoldan og'ish).** N20 `redirect-l11`
   ning uchala skani `complete = False`, `stop_reason = blocked` bilan tugadi (§c).

   Prereg matni (aynan):

   > §8: "Qayta ishga tushirish faqat **texnik sabab** bilan va sababi yozib qo'yiladi. Texnik
   > sabab: stend ishlamadi, konteyner yiqildi, port to'qnashuvi, skaner nishonga bog'liq
   > bo'lmagan sabab bilan to'xtadi, image id yoki GT sha mos kelmadi."
   > "**Kutilmagan natija texnik sabab EMAS:** FN, FP yoki past confidence."

   > §6.3: "**`complete=False` kutilmaydi**, shuning uchun `scan_expectations` ga yozuv
   > qo'shilmadi va qayta ishga tushirish qoidasidan istisno yo'q. […] skan `complete=False`
   > bilan tugasa, bu §8 bo'yicha texnik sabab sifatida tekshiriladi."

   Prereg "nishonga bog'liq to'xtash texnik sabab emas" deb **aniq yozmagan**. Bu faqat
   texnik sabablar ro'yxatidan ("nishonga bog'liq **bo'lmagan** sabab bilan to'xtadi") teskari
   xulosa sifatida chiqadi. "Texnik sabab EMAS" ro'yxatida NOT_TESTED yoki `complete=False`
   yo'q. §6.3 esa `complete=False` ni tekshirishni talab qiladi, lekin natijasini belgilamaydi.
   Shuning uchun qaror **protokoldan og'ish** sifatida yoziladi:

   - **Nima bo'ldi:** 3 skan (`redirect-l11`, r1–r3) `complete = False`, exit 4,
     `stop_reason = blocked`.
   - **Nima qilindi:** qayta ishga tushirilmadi, o'lchov takrorlanmaydi.
   - **Asosi:** to'xtash nishonning javobidan kelib chiqqan (kalit bo'lmagan qiymatga 403,
     skanerning 5×403 blok qoidasi, p0029). U uchala takrorda bir xil va deterministik, qayta
     ishga tushirish bir xil natija beradi. Stend ishlagan, konteyner yiqilmagan, port
     to'qnashuvi yo'q, image id va GT sha mos.
   - **Metrikaga ta'siri:** N20 TN o'rniga NOT_TESTED. Recall (11/46), precision (11/11) va
     `precision_strict` (11/16) o'zgarmaydi: NOT_TESTED negativ precision maxrajiga kirmaydi,
     bu skanda signal yo'q. Sinalgan negativlar 27 o'rniga 26. Agar N20 TN bo'lganida ham
     raqamlar bir xil bo'lardi.
2. **Direct rejim yorlig'i:** bashorat `NOT_DISCOVERED`, evaluator `NOT_TESTED`, chunki A2
   bosqichlari ildiz 404 bo'lgani uchun ishlamagan. Ikkalasi ham "topilmagan", metrikaga ta'siri
   yo'q. Evaluatorning "A2 checks were not enabled in this scan" izohi bu holatda noaniq: A2
   yoqilgan edi, lekin `not_applicable` qaytargan (D17 ga qayd etildi).
3. **Buyruq muhiti.** Prereg buyrug'i o'zgarmagan. Ikki o'ram ishlatildi:
   - `sg docker -c` — shell foydalanuvchisi docker guruhida faol emas edi, `run_experiment.py`
     esa `images_running` uchun Docker'ga murojaat qiladi. `metadata.json` da 2/2 servis
     `running`;
   - `systemd-inhibit` — kompyuter ~2 soat uyquga ketmasligi uchun.
   Stend `docker compose … up -d` dan keyin skandan oldin bitta health so'rovi bilan tekshirildi
   (`GET /VulnerableApp/` → 200, prereg §2.4 dagi usul). O'lchovdan keyin `down -v` qilindi.
4. **Davomiylik:** 1 soat 52 daqiqa (prereg taxmini 2.3–2.8 soat). Seed skanlari ~28 s.
5. **O'lchov muhiti:** `.venv` da `sergak-active` 0.13.0 editable holatda o'rnatilgan, buyruq
   `PYTHONPATH=sergak-active` bilan (prereg §9). `metadata.json` → `scanner`: 0.13.0 /
   active-rules-v6 / rules-v2.4. Python 3.14.4.

Boshqa og'ish yo'q.

### Cheklovlar

- **Oq quti bashorat.** Bashoratlar skaner kodini va ilova manbasini o'qib yozilgan.
  Bashoratning aniq mos kelishi bashorat usulining shu ilovada ishlashini ko'rsatadi. Bu
  skanerning umumiy aniqligi emas.
- **Darajalar mustaqil emas** (§a). Wilson oraliqlari haddan tashqari tor. Sinf bo'yicha
  natijalar ham bitta kontrollerga bog'liq (A2.5: 5/5, lekin bitta endpoint).
- **Bitta ilova** (Java/Spring, H2). A2.2 natijasi DB ga juda bog'liq.
- **Stend manbadan yig'ilgan** (prereg §1.1). Classpath farqi A2.4 bashoratiga ta'sir qilmaydi.
- **A2.5 vaqt zaxirasi ~0.5 s** (§c). Loopback'da barqaror, lekin real tarmoqda bu daraja
  kechikish o'zgarishiga sezgir.
- **Unlisted triaj** javob tanasi saqlanmagani uchun (AD-7) imzo nomi, javob hajmi va kodga
  tayanadi. Stenddagi aniq xato matni jurnalda yo'q.
- **Tuzatilmagan, v3 nomzodlari** (`docs/active-scanner/discrepancies.md`): D16 (`Accept: */*`)
  D17 (ildiz 2xx bo'lmasa `complete = True`, exit 0), D18 (`postgres` imzosi shell xatosiga mos
  keladi, §e) va D19 (5×403 blok qoidasi himoyalangan endpoint'da skanni to'xtatadi, §c).
- **Zaxira holdout** (OWASP Benchmark) v3 uchun. v3 kodi qotirilguncha unda skan o'tkazilmaydi.

### AD-7 tekshiruvi (arxivda o'qilgan fayl mazmuni yo'q)

`scans.tar.gz` dagi 444 fayl (222 JSON, 222 stderr) avtomatik tekshirildi:

- javob tanasi yoki fayl mazmuni maydoni yo'q (yagona mos kalit — `context`, qiymatlari
  `none` / `non_html`);
- passwd (`root:x:0:0`, `daemon:`, `nologin`, `/bin/sh`), win.ini (`[fonts]`, `[extensions]`),
  ping chiqishi (`bytes from`, `icmp_seq`), kalit va HTML naqshlari: **0 ta**;
- 400 belgidan uzun satr: **0 ta**.

A2.4 traversal probe'lari va A2.5 kechikish buyruqlari natijasi faqat imzo yoki vaqt sifatida
yozilgan.
