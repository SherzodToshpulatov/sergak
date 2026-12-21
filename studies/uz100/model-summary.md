# sergak-v2 modeli — metodika xulosasi (uz100)

Maqola metodikasi uchun: `sergak-v2` profili va `rules-v2.4` aniqlash qoidalari. Hamma
qiymatlar koddan olingan; teg `rules-v2.4` (`a1ae390`) bilan joriy holat orasida
`sergak/checks/`, `sergak/scoring.py`, `sergak/engine.py` da farq yo'q. Havolalar —
repozitoriy ildiziga nisbatan `fayl:satr`.

## 1. Tuzilma: 3 qatlam, 14 nazorat

Qatlamlar xavfsizlik vazifasi bo'yicha ajratiladi, sarlavha nomi bo'yicha emas (HSTS —
sarlavha, lekin transport qatlamida). Manba: [`sergak/scoring.py:109`](../../sergak/scoring.py#L109).

| Qatlam | Qatlam og'irligi | Nazorat (`check_id`) | Og'irlik | Qatlam ichidagi ulush |
|---|---|---|---|---|
| browser | 1 | `csp` | 25 | 25/80 |
| | | `clickjacking` | 15 | 15/80 |
| | | `cookies` | 15 | 15/80 |
| | | `xcto` | 10 | 10/80 |
| | | `referrer` | 5 | 5/80 |
| | | `permissions` | 5 | 5/80 |
| | | `coop` | 5 | 5/80 |
| transport | 1 | `tls_cert` | 3 | 3/10 |
| | | `tls_protocol` | 2 | 2/10 |
| | | `hsts` | 2 | 2/10 |
| | | `https_redirect` | 2 | 2/10 |
| | | `caa` | 1 | 1/10 |
| email | 0.5 | `dmarc` | 2 | 2/3 |
| | | `spf` | 1 | 1/3 |

**Gigiyena** (ballga kirmaydi, faqat `hygiene_issues` ro'yxatida): `disclosure`
(versiya oshkor qilinishi), `xxp` (X-XSS-Protection).

Og'irliklarning asoslanishi ([`scoring.py:94–108`](../../sergak/scoring.py#L94)):
- transport'da `tls_cert` eng og'ir: sertifikat yaroqsiz bo'lsa, qolgan transport nazoratlari ma'nosiz (MITM);
- `tls_protocol`, `hsts`, `https_redirect` har biri alohida hujum yo'lini yopadi, shuning uchun teng;
- `caa` qo'shimcha himoya (defense-in-depth);
- email'da DMARC : SPF = 2 : 1;
- email qatlami 0.5, chunki u ilovaning o'zini emas, domen nomini fishingdan himoya qiladi.

Og'irliklar dastlabki qiymatlar; sezgirlik — analysis-plan §6.

## 2. Formulalar

Manba: [`scoring.py:161`](../../sergak/scoring.py#L161) (`_score_layer`) va
[`scoring.py:180`](../../sergak/scoring.py#L180) (`score_effectiveness`).

Har nazorat i uchun: `mavjudᵢ ∈ {0, 1}` (`present`) va `qᵢ ∈ [0, 1]` (`quality`).
`A_L` — qatlam L ning **hisobga olinadigan** nazoratlari: holati `NOT_APPLICABLE` va
`NOT_MEASURED` bo'lganlar chiqariladi (maxrajga ham kirmaydi).

```
P_L = 100 · Σ_{i∈A_L} wᵢ · mavjudᵢ / Σ_{i∈A_L} wᵢ        nominal qamrov
E_L = 100 · Σ_{i∈A_L} wᵢ · qᵢ      / Σ_{i∈A_L} wᵢ        samarali himoya
```

`A_L` bo'sh bo'lsa, qatlam birlashtirishda qatnashmaydi. Faol qatlamlar to'plami — 𝓛:

```
P = Σ_{L∈𝓛} v_L · P_L / Σ_{L∈𝓛} v_L
E = Σ_{L∈𝓛} v_L · E_L / Σ_{L∈𝓛} v_L
T = (P − E) / P          (P > 0 bo'lsa; aks holda aniqlanmagan)
```

`v_L` — qatlam og'irligi. Qatlam darajasidagi `T_L = (P_L − E_L) / P_L` ham hisoblanadi.
Umumiy T qatlam T_L laridan emas, umumiy P va E dan qayta hisoblanadi
([`scoring.py:157`](../../sergak/scoring.py#L157)).

**Hissa (breakdown):** nazorat i ning `P − E` ga hissasi
`100 · wᵢ · (1 − qᵢ) / Σ_{A_L} w × v_L / Σ v` (faqat `mavjudᵢ = 1` va `qᵢ < 1` bo'lsa).
Hissalar yig'indisi `P − E` ga teng.

**Yaxlitlash:** P, E — 0.1 gacha; T — 0.01 gacha; q — 0.01 gacha
([`base.py:146`](../../sergak/checks/base.py#L146)).

**Soxta xavfsizlik (theater)** ([`scoring.py:212`](../../sergak/scoring.py#L212),
chegaralar [`scoring.py:48`](../../sergak/scoring.py#L48)):

```
is_theater = (T aniqlangan) ∧ (P ≥ 50) ∧ (T ≥ 0.3)
```

Chegaralar dastlabki qiymatlar (kalibrlanadi).

**Holatlar va q** ([`base.py:137`](../../sergak/checks/base.py#L137)):
- `missing` — mavjud = 0, q = 0;
- `ok` — mavjud = 1, q = 1;
- `misconfigured` — mavjud = 1, q < 1;
- `not_applicable` — hisobga olinmaydi;
- `not_measured` — hisobga olinmaydi.

`not_measured` o'lchash xatosi bo'lib, "yo'q" deb hisoblanmaydi. Hech bo'lmasa bitta
`not_measured` nazorat bo'lsa, skan `complete = false` bo'ladi
([`engine.py:122`](../../sergak/engine.py#L122)).

**Skan yaroqliligi** ([`engine.py:110`](../../sergak/engine.py#L110)): `valid = false`, agar
status ≥ 400 bo'lsa yoki hujjatlashtirilgan challenge belgisi bo'lsa (`cf-mitigated:
challenge`, `x-amzn-waf-action: challenge|captcha`,
[`evidence.py:32`](../../sergak/evidence.py#L32)). `valid` ballga ta'sir qilmaydi.

**Taqqoslash uchun — sergak-v1 (eski nominal formula)**
([`scoring.py:89`](../../sergak/scoring.py#L89)):
`Sₙ = CSP×30 + HSTS×25 + XFO×20 + XCTO×15 + XXP×10 − 5×n`. Bu yerda n — misconfigured
sarlavhalar soni.

## 3. q qoidalari (har nazorat)

Umumiy qoida: brauzer qiymatni e'tiborsiz qoldirsa yoki u himoya bermasa, q = 0
([`headers.py:1`](../../sergak/checks/headers.py#L1)). Takrorlanmasligi kerak bo'lgan
sarlavha (`allow_multiple` yo'q) bir nechta farqli qiymat bilan kelsa, q ≤ 0.5 bo'ladi
("zid qiymatlar", [`base.py:188`](../../sergak/checks/base.py#L188)).

### browser

| Nazorat | q = 1 | q = 0.5 | q = 0 | Holat / boshqa |
|---|---|---|---|---|
| `csp` ([`headers.py:71`](../../sergak/checks/headers.py#L71)) | `script-src` (yo'q bo'lsa `default-src`) cheklangan; yoki nonce/hash + `'strict-dynamic'` | wildcard domen (`*.x`) yoki `'unsafe-eval'` | `'unsafe-inline'` (nonce/hash'siz), `*`, `http:`/`https:`/`data:`/`blob:`; `script-src`/`default-src` yo'q; faqat Report-Only | Manba direktivasi yo'q CSP (masalan, faqat `frame-ancestors`) — `missing`. Bir nechta CSP — eng qat'iysi |
| `clickjacking` ([`headers.py:227`](../../sergak/checks/headers.py#L227)) | CSP `frame-ancestors` (`*`, `http:`, `https:` siz); yoki XFO `deny`/`sameorigin`; yoki XFO to'plamida >1 qiymat va deny/allowall/sameorigin bor (brauzer freymni bloklaydi, izoh bilan) | — | `frame-ancestors` da `*`/`http:`/`https:`; XFO faqat yaroqsiz, `ALLOWALL`, `ALLOW-FROM` | `frame-ancestors` bo'lsa XFO e'tiborga olinmaydi. XFO: [`headers.py:187`](../../sergak/checks/headers.py#L187) |
| `cookies` ([`headers.py:399`](../../sergak/checks/headers.py#L399)) | q = talablarga to'liq javob beradigan cookie'lar ulushi: HTTPS'da `Secure`; `SameSite=None` bo'lsa `Secure`; sessiya nomli (`sess`, `sid`, `auth`, `token`, `jwt`, `login`) bo'lsa `HttpOnly` | (ulush) | (ulush) | Set-Cookie yo'q — `not_applicable`; birorta ham xavfsizlik bayrog'i yo'q — `missing` |
| `xcto` ([`headers.py:257`](../../sergak/checks/headers.py#L257)) | birinchi qiymat `nosniff` | — | birinchi qiymat `nosniff` emas | Fetch §3.6: faqat birinchi qiymat; zid qiymat cheki yo'q |
| `referrer` ([`headers.py:307`](../../sergak/checks/headers.py#L307)) | oxirgi tanilgan qiymat: `no-referrer`, `same-origin`, `strict-origin`, `strict-origin-when-cross-origin` | `origin`, `origin-when-cross-origin` | `unsafe-url`, `no-referrer-when-downgrade`; noma'lum qiymat | ro'yxatdagi oxirgi tanilgan qiymat amal qiladi |
| `permissions` ([`headers.py:337`](../../sergak/checks/headers.py#L337)) | kamida bitta xavfli imkoniyat (`camera`, `microphone`, `geolocation`, `payment`, `usb`) cheklangan | faqat boshqa imkoniyatlar cheklangan | sintaksis xatosi (brauzer butun sarlavhani e'tiborsiz qoldiradi); hammasi `*` | — |
| `coop` ([`headers.py:363`](../../sergak/checks/headers.py#L363)) | `same-origin` | `same-origin-allow-popups`, `noopener-allow-popups` | `unsafe-none`; noma'lum qiymat | — |

### transport

| Nazorat | q = 1 | q = 0.5 | q = 0 | Holat / boshqa |
|---|---|---|---|---|
| `tls_cert` ([`transport.py:126`](../../sergak/checks/transport.py#L126)) | brauzer sertifikatni qabul qiladi | oraliq sertifikat yuborilmagan, zanjir AIA orqali ishonchli ildizgacha quriladi | muddati o'tgan (10), hali amal qilmaydi (9), bekor qilingan (23), xost mos emas (62), self-signed (18), ishonchsiz ildiz (19), AIA bilan ham qurilmaydigan zanjir, boshqa xato | AIA tekshirilmagan yoki tarmoq xatosi — `not_measured`; HTTPS yo'q — `missing`; TLS proksi gumoni — `not_measured` ([`transport.py:88`](../../sergak/checks/transport.py#L88)) |
| `tls_protocol` ([`transport.py:225`](../../sergak/checks/transport.py#L225)) | TLS 1.3; TLS 1.2 + AEAD (GCM, ChaCha20) | TLS 1.2 + CBC; RFC 5746'siz server (`min(q, 0.5)`, [`transport.py:218`](../../sergak/checks/transport.py#L218)) | TLS ≤ 1.1; server faqat eskirgan protokol taklif qiladi | faqat kelishilgan ulanish baholanadi (passiv) |
| `hsts` ([`headers.py:104`](../../sergak/checks/headers.py#L104)) | `max-age` ≥ 1 yil | 1 kun ≤ `max-age` < 1 yil; farqli takroriy qatorlar | `max-age` yo'q, 0 yoki < 1 kun; HTTP orqali yuborilgan; brauzer sertifikat xatosini ko'radigan ulanishda (RFC 6797 §8.1) | Brauzer xatoni ko'rishi noma'lum (AIA o'lchanmagan) — `not_measured` ([`base.py:100`](../../sergak/checks/base.py#L100)); birinchi qiymat baholanadi |
| `https_redirect` ([`transport.py:22`](../../sergak/checks/transport.py#L22)) | `http://<host>/` HTTPS'ga yo'naltiradi | — | — (HTTP'da kontent bersa — `missing`) | HTTP xizmati rad etadi, timeout yoki host unreachable — `not_applicable`; boshqa xato — `not_measured` |
| `caa` ([`transport.py:270`](../../sergak/checks/transport.py#L270)) | `issue` yoki `issuewild` yozuvi bor (meros ham) | — | yozuv bor, lekin `issue`/`issuewild` yo'q | yozuv yo'q — `missing`; DNS xatosi — `not_measured` |

### email

| Nazorat | q = 1 | q = 0.5 | q = 0 | Holat / boshqa |
|---|---|---|---|---|
| `dmarc` ([`email.py:242`](../../sergak/checks/email.py#L242)) | `p=reject` (har qanday `pct`); `p=quarantine`, `pct=100` | `p=quarantine`, `0 < pct < 100` | `p=none`; `quarantine` `pct=0`; `p=` yo'q yoki yaroqsiz; bir nechta yozuv | meros: subdomen uchun `sp=`; yozuv yo'q — `missing` |
| `spf` ([`email.py:119`](../../sergak/checks/email.py#L119)) | `-all` yoki `~all` | `?all` yoki `all` yo'q (neutral) | `+all`; bir nechta SPF yozuvi; permerror (lookup > 10, void > 2) | domen CNAME bo'lsa: DMARC majburiy bo'lsa `not_applicable`, aks holda `missing`; to'liq o'qilmadi — `not_measured` |

### Gigiyena (ballga kirmaydi)

| Nazorat | q = 1 | q = 0 |
|---|---|---|
| `disclosure` ([`headers.py:445`](../../sergak/checks/headers.py#L445)) | oshkor qilish yo'q | `Server` da versiya raqami; `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator` |
| `xxp` ([`headers.py:280`](../../sergak/checks/headers.py#L280)) | `0` yoki `1; mode=block` | `1` (`mode=block` siz); noto'g'ri qiymat |

## 4. rules-v2.4 dagi o'zgarishlar (`rules-v2.3.1` ga nisbatan)

Teg `rules-v2.4` (`a1ae390`, 2026-12-20), DECISIONS 103; batafsil —
[analysis-plan §10](analysis-plan.md#10-metodika-ozgarishi-eski-formula-va-sergak-v2).

| O'zgarish | Avval (rules-v2.3.1) | rules-v2.4 | Ta'sir |
|---|---|---|---|
| Vergulli va takroriy X-Frame-Options (WHATWG HTML algoritmi) | alohida qatorlardagi zid qiymatlar q ≤ 0.5; vergulli bitta qator — misconfigured | barcha qatorlar Fetch "get, decode, and split" bilan ajratilib, kichik harfli to'plamga yig'iladi. `SAMEORIGIN, SAMEORIGIN` — q = 1. >1 qiymat va deny/allowall/sameorigin bor — q = 1 (izoh: brauzer freymni bloklaydi). Faqat yaroqsiz qiymatlar — q = 0 | `clickjacking` (va v1 dagi `xfo`) |
| Vergulli va takroriy X-Content-Type-Options (Fetch §3.6) | zid qiymatlar q ≤ 0.5 | faqat birinchi qiymat: `nosniff` — q = 1, aks holda q = 0; zid qiymat cheki yo'q | `xcto` |
| RFC 5746'siz server | OpenSSL 3 ulanmaydi, skan to'xtaydi | faqat shu xatoda bitta qayta urinish `OP_LEGACY_SERVER_CONNECT` bilan (brauzerlar kabi), so'rov belgisi bilan jurnalga yoziladi. Sarlavhalar o'lchanadi; `tls_protocol` q ≤ 0.5 | `tls_protocol`; sezgirlik: q = 0 (analysis-plan §6) |
| Challenge sahifasi (200 status ham) | faqat status ≥ 400 `valid = false` | `cf-mitigated: challenge` yoki `x-amzn-waf-action: challenge|captcha` bo'lsa ham `valid = false` | faqat `valid`, ball o'zgarmaydi |
| HSTS | — | o'zgarmagan | — |

**O'zgarmagan, lekin uz100 uchun muhim:** sertifikat xatosi bor ulanishda sarlavhalar
o'lchanadi va `http_tls_verified = false` bo'ladi. Bunday holatda HSTS q = 0 (RFC 6797
§8.1, `rules-v2.0` dan beri). Tahlildagi talqini — analysis-plan §14.
