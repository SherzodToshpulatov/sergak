# Sergak

Veb saytlarning xavfsizlik sozlamalarini **passiv** audit qiluvchi vosita
(magistrlik dissertatsiyasi loyihasi). Sergak nazorat *mavjudligini* emas, uning
brauzer yoki pochta serverida *amalda ishlashini* baholaydi va ikkisi orasidagi
farqni — "soxta xavfsizlik"ni — o'lchaydi.

Har bir nazorat uchun ikki qiymat aniqlanadi:

- **mavjud** — nazorat joriy etilganmi;
- **q ∈ [0, 1]** — u amalda qanchalik ishlaydi (masalan, `max-age=0` bilan
  yuborilgan HSTS mavjud, lekin q = 0).

`sergak-v2` profili natijalarni uch qatlam bo'yicha jamlaydi va har biri uchun
nominal qamrov **P**, samarali himoya **E** va soxta xavfsizlik indeksi
**T = (P − E) / P** ni hisoblaydi:

| qatlam | nazoratlar |
|---|---|
| browser | CSP, clickjacking, cookie bayroqlari, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP |
| transport | TLS sertifikati, TLS protokoli, HSTS, HTTPS'ga yo'naltirish, CAA |
| email | SPF, DMARC |

`sergak-v1` — taqqoslash uchun asl nominal formula. Qoidalar va ularning asoslari:
[`review/DECISIONS.md`](review/DECISIONS.md).

## In English

Sergak is a **passive** web security configuration auditor developed for a master's
thesis at the Department of Cybersecurity, Tashkent University of Information
Technologies (TATU). For each control (HTTP security headers, cookies, TLS, HSTS, CAA,
SPF, DMARC) it records whether the control is *present* and how well it *works* in a
browser or mail server (q ∈ [0, 1]). The `sergak-v2` profile aggregates these into
nominal coverage **P**, effective protection **E** and a security-theater index
**T = (P − E) / P**. The passive scanner sends only ordinary `GET` requests, one TLS
handshake and public DNS queries.

The optional active scanner (`sergak-active`, a separate plugin) sends test requests
and **must only be used against systems you own or have explicit written permission to
test**. It requires an explicit `--scope`.

Most documentation, code comments and the decision log are in Uzbek. Paper-related
material is listed under [Maqola bilan bog'liq papkalar](#maqola-bilan-bogliq-papkalar-paper-artifacts);
the T_cov result can be reproduced with [these steps](#t_cov-natijasini-qayta-hosil-qilish-reproducing-t_cov).

## O'rnatish

Python 3.10 yoki undan yangi versiya kerak.

```sh
git clone https://github.com/SherzodToshpulatov/sergak.git
cd sergak
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest            # testlar tarmoqsiz ishlaydi
```

## Foydalanish

```sh
sergak passive example.uz
sergak passive example.uz --json > natija.json
```

Skan tuzilmasi (rules-v2.1): kiritilgan sxema va yo'l (`http://example.uz/sahifa`)
e'tiborga olinmaydi, sxemasiz kiritish ham qabul qilinadi, asl manzil
`evidence.requested_url` ga yoziladi.

- **Asosiy o'lchov** — `https://<host>/`: header, cookie, TLS va HSTS shu javobdan.
- **HTTP tekshiruvi** — `http://<host>/`, faqat `https_redirect` uchun: HTTPS'ga
  yo'naltirsa "ishlaydi", HTTP'da kontent bersa "yo'q", javob bermasa (rad etildi,
  timeout yoki — rules-v2.2 — host unreachable) "taalluqli emas".
- **HTTPS ishlamasa** (sertifikat xatosi emas — u tekshiruvsiz o'qiladi) yoki
  HTTPS'dan HTTP'ga yo'naltirsa: asosiy o'lchov HTTP javobidan, `tls_cert` va
  `tls_protocol` — "yo'q".

- **SPF domeni CNAME** (rules-v2.3, v2.3.1): CNAME'ga TXT/SPF qo'yib bo'lmaydi; CNAME
  TXT javobining zanjiridan aniqlanadi, maqsadning SPF'i hech qachon baholanmaydi. DMARC (o'zi yoki meros) `quarantine`/`reject` bo'lsa —
  `spf` "taalluqli emas", aks holda "yo'q".

- **Takroriy va vergulli header'lar** (rules-v2.4): `X-Frame-Options` — HTML
  algoritmi bo'yicha (qiymatlar to'plami; zid qiymatlarda brauzer freymni bloklaydi),
  `X-Content-Type-Options` — Fetch §3.6 bo'yicha (faqat birinchi qiymat).
- **RFC 5746'siz server** (rules-v2.4): brauzerlar kabi bitta legacy qayta urinish,
  so'rovlar jurnalida `tls_legacy`; `tls_protocol` q ≤ 0.5.
- **Challenge sahifasi** (rules-v2.4): `cf-mitigated: challenge` yoki
  `x-amzn-waf-action: challenge|captcha` — `valid = false` (ballga ta'sir qilmaydi).

Asoslar va v2.0 dan farqlar: [`review/DECISIONS.md`](review/DECISIONS.md), 54-band
(v2.2 — 56, v2.3 va v2.3.1 — 63, v2.4 — 103).

Chiqish namunasi (qisqartirilgan, raqamlar tasviriy):

```
Skan: https://example.uz/  (HTTP 200)
TLS: TLSv1.3 TLS_AES_128_GCM_SHA256; sertifikat beruvchi: CN=Example CA
------------------------------------------------------------------------------
[  OK  ] Strict-Transport-Security    q=1.00  max-age=31536000
[ XATO ] DMARC                        q=0.00  p=none: faqat monitoring, soxta xatlar yetkaziladi
...
sergak-v2   P =  86.0   E =  72.7   T = 0.16
  browser   P =  75.0   E =  75.0   T = 0.00
  transport P =  90.0   E =  90.0   T = 0.00
  email     P = 100.0   E =  33.3   T = 0.67
```

Holat belgilari: `[  OK  ]` — ishlaydi, `[ ZAIF ]` — qisman, `[ XATO ]` — mavjud,
lekin ishlamaydi, `[ YO'Q ]` — yo'q, `[  --  ]` — taalluqli emas, `[  ??  ]` —
o'lchab bo'lmadi (ballga kirmaydi).

Tadqiqot rejimi (natija `research/pool.jsonl` ga yoziladi; skan joyi majburiy,
skan oldidan TLS ulanishi buzilmaganligi canary saytlar orqali tekshiriladi):

```sh
sergak passive https://example.uz --research --vantage Toshkent --sector "ta'lim"
```

Statistika (tarmoqsiz; faqat `complete` va `valid` natijalar, har bir check uchun
o'rnatilganlik, samaradorlik va soxta xavfsizlik ulushi, eng ko'p sabablar):

```sh
sergak stats research/pool.jsonl --by-sector
sergak stats research/pool.jsonl --format csv -o stats.csv
sergak stats review/                       # hisobotlar papkasi
```

## Hisobot formati (`schema_version` 4)

`--json` hisobotining yuqori darajadagi kalitlari:

| Kalit | Ma'nosi |
|---|---|
| `schema_version` | JSON sxemasi (4). Yangiroq sxemali fayl eski Sergak bilan yuklanmaydi |
| `engine_version` | dalilni **yig'gan** Sergak versiyasi |
| `valid`, `complete`, `http_tls_verified` | hisoblanadigan bayroqlar (yuklashda qayta hisoblanadi) |
| `rules_version` | topilmalar qaysi aniqlash qoidalari bilan hisoblangani (`sergak.RULES_VERSION`, git tegi) |
| `analyzer_version` | topilma va ballarni **hisoblagan** Sergak versiyasi |
| `analyzed_at` | baholash vaqti (ISO 8601, UTC); oddiy skanda `evidence.collected_at` ga teng |
| `reanalyzed` | `true` — saqlangan dalil keyinroq qayta baholangan; `false` — skan bilan birga (`analyzer_version == engine_version`) |
| `evidence` | xom dalil; dalil yig'ilgan vaqt — `evidence.collected_at`; kiritilgan manzil — `evidence.requested_url`, HTTP tekshiruvi — `evidence.http_probe`, HTTPS ishlamagan bo'lsa — `evidence.https_error` (sxema 4) |
| `findings`, `scores` | topilmalar va profillar bo'yicha ballar |

`evidence.requested_url`, `evidence.http_probe` va `evidence.https_error` sxema 4 da
qo'shilgan (sxema 0–3 da `null`). Kelib chiqish maydonlari (`rules_version`, `analyzer_version`, `analyzed_at`,
`reanalyzed`) sxema 3 da qo'shilgan. Sxema 0–2 hisobotlar ham yuklanadi, lekin ularda
bu maydonlar `null` bo'ladi: `engine_version` dan taxmin qilinmaydi, chunki taxmin
qilingan qiymat o'lchangan qiymatdek ko'rinib qoladi. Bunday hisobot qayta saqlansa
ham `null` qoladi. Yuklashdagi tekshiruvlar:

- sxema 0–2 faylda bu kalitlardan biri bo'lsa — xato (u sxemada bo'lmagan);
- sxema 3 da to'rttasi yo hammasi `null`, yo hammasi to'ldirilgan bo'lishi kerak;
- `reanalyzed: false` bo'lsa, `analyzer_version` `engine_version` ga teng bo'lishi kerak.

Qayta baholash (`Engine.reanalyze`, `sergak-api import-research --reanalyze`) saqlangan
dalilni joriy qoidalar bilan tarmoqsiz baholaydi. Dalil, `evidence.collected_at` va
`engine_version` asl hisobotdan o'zgarmay olinadi. Eski dalilda TLS yoki DNS
qatlami umuman bo'lmasa, tegishli nazoratlar `not_measured` bo'ladi (`missing` emas).

## Deploy: Heroku (API) va Vercel (frontend)

Brauzer API'ga **to'g'ridan-to'g'ri** murojaat qiladi (CORS). Vercel rewrites/proksi
API uchun ishlatilmaydi: aks holda API barcha foydalanuvchilarni proksining IP'si
bilan ko'radi va IP limiti buziladi.

### Heroku (API + worker)

Fayllar: `heroku.yml` (container stack), ildizdagi `Dockerfile` (image'da faqat
`sergak` va `sergak-api`; build `sergak-api check-image` da `sergak_active` yoki
aktiv plagin bo'lsa yiqiladi).

| `heroku.yml` | |
|---|---|
| `build.config` | image'ga `SERGAK_API_RESEARCH_IMPORT=false` (research importi bu muhitda o'chirilgan — `heroku run sergak-api import-research` ham chiqish kodi 3), `SERGAK_API_REQUIRE_TLS=true` va `SERGAK_API_WORKER_MAX_JOBS=2` (512 MB dyno; config var bilan o'zgartiriladi) |
| `release` | `sergak-api release`: avval passivlik tekshiruvi (`check-image`, ichida `assert_passive_only`), keyin `alembic upgrade head`; xato bo'lsa reliz to'xtaydi |
| `web` | `sergak-api serve-all`: API (uvicorn, `$PORT`) va arq worker — **bitta dyno'da ikki alohida OS jarayoni** (`api/sergak_api/supervisor.py`). Oldin qisqa tekshiruv jarayoni (sozlamalar, `assert_passive_only`, `IP_HASH_KEY`, `VANTAGE`) — o'tmasa hech narsa ishga tushmaydi; keyin har bir jarayon o'z tekshiruvini ham bajaradi. SIGTERM ikkalasiga yetkaziladi (25 s, keyin SIGKILL); biri yiqilsa ikkinchisi ham to'xtatiladi va buyruq xato kodi bilan chiqadi — Heroku dyno'ni qayta ishga tushiradi |
| `worker` | `arq sergak_api.worker.WorkerSettings` (o'sha image) — faqat pullik rejimda alohida dyno sifatida (`worker=1`); Eco'da `worker=0`, worker `web` ichida ishlaydi |

Config var'lar:

| O'zgaruvchi | Qiymat | Izoh |
|---|---|---|
| `DATABASE_URL` | Heroku Postgres qo'shadi | `postgres://` → `postgresql+psycopg://`, `sslmode=require` qo'shiladi |
| `REDIS_URL` / `KEY_VALUE_URL` | Heroku Key-Value Store qo'shadi | faqat `rediss://` (TLS) |
| `SERGAK_API_REDIS_TLS_VERIFY` | `false` | Key-Value Store sertifikati o'z-o'zidan imzolangan; shifrlash qoladi |
| `SERGAK_API_IP_HASH_KEY` | `openssl rand -hex 32` | o'zgartirilsa, eski IP hash'lari bilan limit uziladi |
| `SERGAK_API_VANTAGE` | `Heroku EU` | skanlar Heroku EU IP'laridan |
| `SERGAK_API_TRUST_PROXY` | `true` | `X-Forwarded-For` ning **oxirgi** qiymati — Heroku router qo'shgani; `X-Forwarded-Proto` (oxirgi qiymati) `http` bo'lsa — `308` bilan `https://<host><path>` ga (`/health` ham) |
| `SERGAK_API_CORS_ORIGINS` | `https://<vercel-domen>` | faqat aniq domen(lar), vergul bilan; `*` — ilova ishga tushmaydi |
| `SERGAK_API_GLOBAL_RATE_LIMIT_PER_HOUR` | masalan `60` | butun tizim bo'yicha soatiga yangi skanlar; oshsa `429` |

Eco dyno'lar uchun avval hisobda **Eco Dynos Plan** obunasi kerak: Heroku Dashboard →
Account settings → Billing → "Eco Dynos Plan" → Subscribe (obunasiz `:eco` turidagi
`ps:scale` rad etiladi).

```sh
heroku create <app> --region eu --stack container
heroku addons:create heroku-postgresql:essential-0 -a <app>
heroku addons:create heroku-redis:mini -a <app>
heroku config:set -a <app> \
    SERGAK_API_IP_HASH_KEY="$(openssl rand -hex 32)" \
    SERGAK_API_VANTAGE="Heroku EU" \
    SERGAK_API_TRUST_PROXY=true \
    SERGAK_API_CORS_ORIGINS=https://<vercel-domen> \
    SERGAK_API_REDIS_TLS_VERIFY=false \
    SERGAK_API_GLOBAL_RATE_LIMIT_PER_HOUR=60
heroku git:remote -a <app>
git push heroku main                  # build -> release (check-image, migrate) -> web, worker
heroku ps:scale web=1:eco worker=0 -a <app>   # worker web ichida (serve-all); alohida worker — faqat pullik
heroku ps -a <app>                    # faqat web.1: "Eco", holati "up"
heroku releases:output -a <app>       # release bosqichi jurnali
curl https://<app>.herokuapp.com/health
```

`heroku ps` da faqat `web.1` (`eco`, `up`) bo'lishi kerak: ikkita Eco dyno oylik
1000 soatlik limitdan oshadi, shuning uchun worker `web` ichida. `crashed` bo'lsa —
`heroku logs --tail -a <app>` (`serve-all: XATO: ...` — masalan, `IP_HASH_KEY`,
`VANTAGE` berilmagan yoki `CORS_ORIGINS` noto'g'ri). Eco web dyno 30 daqiqa so'rovsiz
qolsa uxlaydi (worker ham u bilan) — navbatdagi skanlar uyg'ongach davom etadi;
frontend birinchi so'rovda "Server uyg'onmoqda" ko'rsatadi. Pullik rejimda:
`heroku ps:scale web=1:basic worker=1:basic` va `web` ni `uvicorn ...` ga qaytarish
(aks holda worker ikki marta ishlaydi).

Xotira (lokal o'lchov, Python 3.14, `serve-all`, `WORKER_MAX_JOBS=2`; Heroku image'i
Python 3.12 — qiymatlar yaqin, lekin bir xil emas):

| Jarayon | RSS | PSS |
|---|---|---|
| `serve-all` supervisor (yadro, pydantic, SQLAlchemy import qilinmaydi) | 16 MB | 10 MB |
| API (uvicorn) — bo'sh / 1500 so'rovdan keyin | 97 / 101 MB | 85 MB |
| worker (arq) — bo'sh | 83 MB | 67 MB |
| worker — 2 ta parallel skan (5 marta, lokal TLS stend, 200 KB sahifa) | ~99 MB (+20 MB) | — |
| **Jami (eng yomon, taxminiy)** | **~216 MB** | **~180 MB** |

512 MB Eco dyno'da ~2× zaxira. `heroku logs` da `R14 (Memory quota exceeded)`
chiqsa — `WORKER_MAX_JOBS=1`. O'lchov usuli: `ps -o rss`, `/proc/<pid>/smaps_rollup`
(PSS — umumiy sahifalar bir marta hisoblanadi, Heroku cgroup hisobiga yaqinroq).

API har bir javobga (404, 422, 429, CORS preflight ham) xavfsizlik header'larini
qo'yadi: `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
`Strict-Transport-Security: max-age=31536000; includeSubDomains`,
`Permissions-Policy: camera=(), microphone=(), geolocation=()`,
`Cross-Origin-Opener-Policy: same-origin`. `Server` header'i yuborilmaydi (uvicorn
`--no-server-header`, ilova darajasida ham olib tashlanadi). Production'da `/docs` va
`/redoc` o'chirilgan (faqat `SERGAK_API_ENV=dev` da), `/openapi.json` qoladi.

Tekshiruv: `/health` da `"passive": true`; `heroku run -a <app> sergak-api check-image`
(chiqish kodi 0); `heroku run -a <app> sergak-api import-research /dev/null` — chiqish
kodi 3.

### Vercel (frontend)

| Sozlama | Qiymat |
|---|---|
| Root Directory | `frontend` |
| Framework Preset | Vite (`npm run build`, chiqish — `dist`) |
| `VITE_API_BASE_URL` (Production) | `https://<app>.herokuapp.com` — build'da majburiy, faqat `https` |

`frontend/vercel.json` — SPA marshrutlari uchun rewrite (`/(.*)` → `/index.html`;
API'ga rewrite yoki proksi yo'q) va xavfsizlik header'lari: CSP, HSTS
(`max-age=31536000; includeSubDomains`), `X-Content-Type-Options: nosniff`,
`Referrer-Policy: strict-origin-when-cross-origin`,
`Permissions-Policy: camera=(), microphone=(), geolocation=()`,
`Cross-Origin-Opener-Policy: same-origin`.

CSP: `default-src`/`script-src`/`style-src`/`font-src 'self'`, `img-src 'self' data:`,
`connect-src 'self' <API origin>`, `object-src 'none'`, `base-uri 'self'`,
`form-action 'self'`, `frame-ancestors 'none'`. Shriftlar (`@fontsource`) bundle
ichida — Google Fonts kerak emas.

**API origin'i `vercel.json` da aniq yoziladi** (hozir `https://api.sergak.dev` —
Heroku app'ga ulangan o'z domen). API manzili o'zgarsa, uni almashtiring
(`connect-src 'self' https://<api-domen>`, yo'lsiz). Vercel
`vercel.json` ni build'dan oldin o'qiydi va muhit o'zgaruvchilarini qo'llamaydi,
shuning uchun build (`vite.config.js`, `checkVercelCsp`) undagi origin
`VITE_API_BASE_URL` origin'i bilan bir xilligini tekshiradi: farq bo'lsa (yoki
`connect-src` da bir nechta origin bo'lsa) build yiqiladi. Production build'da demo (mock)
ma'lumot yo'q; API javob bermasa yoki kechiksa — "Server uyg'onmoqda" va avtomatik
qayta urinish; ishga tushganda `/health` dan API versiyasi, sxema va qoidalar
versiyasi tekshiriladi (`frontend/README.md`).

```sh
cd frontend
# vercel.json: connect-src 'self' https://<app>.herokuapp.com  (commit qiling)
vercel link
vercel env add VITE_API_BASE_URL production     # https://<app>.herokuapp.com
vercel --prod
```

Vercel production domeni aniq bo'lgach, uni Heroku'dagi `SERGAK_API_CORS_ORIGINS` ga
yozing. Preview deploy'lar (boshqa domen) CORS'dan o'tmaydi — bu ataylab.

### Deploy'dan keyin: qabul testi

Ikkala manzilni Sergak'ning o'zi bilan passiv skanlash (faqat o'zingiz deploy qilgan
manzillar; natija saqlanmaydi):

```sh
python scripts/acceptance_scan.py --frontend https://<vercel-domen> \
                                  --api https://<app>.herokuapp.com --vantage "Toshkent"
```

Skript brauzer qatlamida q < 1 (yoki o'lchanmagan) check'larni sababi va tavsiyasi
bilan chiqaradi; taalluqli bo'lmaganlar (masalan, cookie'siz saytda `cookies`)
hisobga olinmaydi. Chiqish kodi: 0 — hammasi q = 1, 1 — kamchilik bor, 2 — skan
bajarilmadi. Joriy header'lar bilan kutilgan natija (`tests/test_acceptance_scan.py`):
frontend ham, API ham — hammasi q = 1, chiqish kodi 0.

## Passiv tamoyil

Sergak saytga oddiy foydalanuvchi brauzeri qiladigan ishdan ortiq hech narsa
qilmaydi:

- **HTTP:** faqat `GET` so'rovlari va redirect'larni kuzatish (ko'pi bilan 5);
  ixtiyoriy yo'l, usul yoki payload yuborilmaydi. Asosiy zanjir `https://<host>/` dan,
  HTTP tekshiruvi `http://<host>/` — `https://` ga yo'naltirish ko'rilgach to'xtaydi
  (odatda bitta qo'shimcha so'rov).
- **TLS:** bitta oddiy handshake; protokol versiyalari yoki shifrlar ataylab
  sinab ko'rilmaydi.
- **DNS:** faqat ochiq yozuvlar (A/AAAA, MX, TXT, CAA) o'qiladi.
- **Dalil:** har bir so'rov va urinish hisobotda yoziladi — passivlikni tekshirish
  mumkin. Cookie qiymatlari yashiriladi.
- **SSRF himoyasi:** ichki tarmoq manzillariga so'rov yuborilmaydi
  (`--allow-private` — faqat lokal sinov stendi uchun).
- O'lchash xatosi (tarmoq uzilishi, ishonchsiz DNS resolver) xavfsizlik xatosi
  sifatida baholanmaydi: bunday nazorat "o'lchanmadi" deb belgilanadi.
- **Sur'at:** bir host'ga ketma-ket ulanishlar orasida kamida 1 s (qayta urinishdan
  oldin ham); research va review skanlarida saytlar orasida 5 s + tasodifiy jitter.
  Qiymatlar `sergak.toml` ning `[network]` bo'limida (`per_host_min_interval`,
  `batch_pause`, `batch_jitter`) va har bir hisobotda (`evidence.toolchain.network`).

## Mas'uliyatli foydalanish

- Passiv skan ham saytga so'rov yuboradi. Faqat ochiq saytlarni, oqilona tezlikda
  skan qiling; sayt egasining shartlari va qonunchilikka rioya qiling.
- Natijalar sozlamaning *bir paytdagi, bir joydan* ko'rinishini aks ettiradi
  (`vantage`); ular zaiflik borligini isbotlamaydi va kirib ko'rish (pentest)
  o'rnini bosmaydi.
- Aniq saytlar haqidagi natijalarni sayt nomi bilan e'lon qilishdan oldin sayt
  egasiga xabar bering. Ushbu repozitoriyda faqat ochiq sinov saytlari
  ([badssl.com](https://badssl.com)) natijalari bor; real saytlar natijalari
  repozitoriyga kiritilmaydi.
- Aktiv tekshiruvlar (`sergak active`) yadroda yo'q va faqat alohida plagin hamda
  aniq ruxsat etilgan doira (`--scope`) bilan mo'ljallangan. **Faol skanerni faqat
  o'zingizga tegishli yoki sinash uchun egasidan aniq (yozma) ruxsat olgan tizimlarda
  ishlating.** Ruxsatsiz skan qilish ko'p davlatlarda qonunga zid.

## Maqola bilan bog'liq papkalar (paper artifacts)

| Papka | Mazmuni |
|---|---|
| [`studies/uz100/`](studies/uz100/) | .uz saytlari tadqiqoti protokoli: tanlash qoidasi (`sampling.md`, §13 — protokoldan chetga chiqishlar), tahlil rejasi (`analysis-plan.md`), metodika xulosasi (`model-summary.md`). Teglar: `uz100-protocol-v1`, `-v1.1`, `-v1.2`, `uz100-data-2026-12`. Domen nomlari bor xom ma'lumot repozitoriyda **yo'q**; faqat arxiv xeshi qayd etilgan. |
| [`testbed/`](testbed/) | Faol skaner uchun laboratoriya stendi (Docker): nishonlar, ground truth, `run_experiment.py`, `evaluate.py`. Oldindan ro'yxatga olish hujjatlari — [`testbed/docs/`](testbed/docs/). Nashr qilingan natijalar — [`testbed/published/`](testbed/published/): `tcov-2026-12-20` (T_cov), `v1-baseline-2026-12-20`, `v2-2026-12-22`, `holdout-2026-12-22` (OWASP VulnerableApp). |
| [`sergak-active/`](sergak-active/) | Faol skaner plagini (`sergak active`). Hujjatlar va ma'lum kamchiliklar — [`docs/active-scanner/`](docs/active-scanner/) (`discrepancies.md`, `safety-and-authorization.md`). |
| [`review/DECISIONS.md`](review/DECISIONS.md) | Qoidalar (`rules-v2.x`) va metodika qarorlari jurnali. |

## T_cov natijasini qayta hosil qilish (reproducing T_cov)

Natija: [`testbed/published/tcov-2026-12-20/`](testbed/published/tcov-2026-12-20/)
(8 sintetik nginx nishoni × 3 takror = 24/24 MATCH). U `tcov-lab-2026-12` tegidagi kod
bilan olingan (core `rules-v2.3.1`, `sergak-active` 0.12.0, `active-rules-v5`). Docker
Engine va Docker Compose v2 kerak; skan faqat lokal konteynerga (`127.0.0.1`) yuboriladi.
Docker'ga root bo'lmagan foydalanuvchi ulana olmasa (`permission denied … docker.sock`),
`docker` buyruqlari uchun `sudo` yoki foydalanuvchini `docker` guruhiga qo'shish kerak.

```sh
git clone https://github.com/SherzodToshpulatov/sergak.git && cd sergak
git checkout tcov-lab-2026-12
python3 -m venv .venv-testbed && . .venv-testbed/bin/activate
python -m pip install -e . -e ./sergak-active
cp testbed/.env.example testbed/.env      # compose uchun ikki parolni lokal qiymatga o'zgartiring
echo '127.0.0.1  split.sergak.test www.split.sergak.test' | sudo tee -a /etc/hosts   # bir marta
docker compose -f testbed/docker-compose.yml --profile synthetic up -d --wait synthetic   # "healthy" ni kutadi
# systemd-resolved bor tizimda (sababi quyida):
unshare -rm sh -c 'mount --bind /run/systemd/resolve/resolv.conf /etc/resolv.conf && exec "$@"' sh \
  python testbed/run_experiment.py --groups synthetic --modes direct --repeat 3 --evaluate
# systemd-resolved yo'q bo'lsa, faqat: python testbed/run_experiment.py ... (parametrlar o'sha)
```

**Nega `unshare`.** `systemd-resolved` `/etc/hosts` yozuvini DNS javobi sifatida ham
qaytaradi. Shunda `split-www` nishonida SPF, DMARC va CAA "o'lchanmagan" emas, "yo'q"
(`missing`) deb baholanadi va passiv E 50,0 o'rniga 40,0 chiqadi (`Passive E: FAIL
[40.0, 50.0]`); T_cov ga bu ta'sir qilmaydi (24/24 MATCH). Buyruq faqat shu jarayon uchun
`/etc/resolv.conf` o'rniga yuqori DNS resolver ro'yxatini qo'yadi, tizim sozlamasi
o'zgarmaydi. To'liq tajribada `sudo` li variant sinalgan (2026-12-23: 24/24 MATCH, passiv
E = 50,0), u [`testbed/README.md`](testbed/README.md#b3-hosts-configuration) B.3 da;
yuqoridagi `sudo` siz `unshare -rm` esa faqat `--dry-run` bilan sinalgan. `unshare -rm` ga
ruxsat bo'lmasa yoki Docker `sudo` talab qilsa ham `sudo` li variantni ishlating.
Nashr qilingan tajriba boshqa usulda olingan: ikki nom faqat skaner jarayoni ichida
127.0.0.1 ga yo'naltirilgan, `/etc/hosts` o'zgartirilmagan (`metadata.json` →
`host_resolution`).

Natija `testbed/results/<experiment-id>/` ga yoziladi; `summary.md` ni nashr qilingan
[`summary.md`](testbed/published/tcov-2026-12-20/summary.md) bilan solishtiring.
Batafsil sozlash: [`testbed/README.md`](testbed/README.md) (B.1–B.5). Bu tajriba faqat
metrika arifmetikasini sintetik nishonlarda tekshiradi; real saytlar haqida xulosa bermaydi.

## Iqtibos (citation)

Dasturiy ta'minotga iqtibos:

```bibtex
@software{sergak,
  author = {Toshpo'latov, Sherzod},
  title  = {Sergak: passive web security configuration auditor},
  year   = {2026},
  url    = {https://github.com/SherzodToshpulatov/sergak},
  note   = {Department of Cybersecurity, Tashkent University of Information Technologies}
}
```

Maqola nashr qilingach, uning bibliografik ma'lumoti shu yerga qo'shiladi. Aniq natijaga
iqtibos keltirganda tegni ham ko'rsating (masalan, `tcov-lab-2026-12`,
`a2-holdout-results-2026-12`).

## Litsenziya

- **Kod** — [Apache License 2.0](LICENSE) (`SPDX: Apache-2.0`). Bunga repozitoriydagi
  barcha kod, skriptlar va konfiguratsiya kiradi, qaysi papkada bo'lishidan qat'i nazar
  (jumladan `testbed/`, `scripts/`, `tools/`, Docker va CI fayllari). Mualliflik va
  atribusiya — [`NOTICE`](NOTICE); Apache-2.0 §4(d) bo'yicha qayta tarqatilgan
  nusxalarda `NOTICE` saqlanadi. Python paketlari (`sergak`, `sergak-api`,
  `sergak-active`) sdist va wheel ichida `LICENSE` va `NOTICE` ni olib yuradi.
- **Biz yozgan hujjatlar va yig'gan ma'lumotlar** —
  [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/legalcode)
  (`CC-BY-4.0`): `docs/`, `studies/`, `testbed/docs/` va `testbed/published/` dagi
  hujjatlar va ma'lumotlar hamda `ground_truth.json` fayllari. Atribusiya:
  «Sherzod Toshpo'latov, Sergak» va manba havolasi; aniq natija uchun tegni ham
  ko'rsating (yuqoridagi «Iqtibos» bo'limi).
- **Istisnolar** — yuqoridagi litsenziyalarga kirmaydi:
  - maqola matnlari (qo'lyozma va nashr qilingan maqola) va dissertatsiya matni —
    ular uchun alohida shartlar amal qiladi;
  - begona vositalar natijalari (masalan, MDN HTTP Observatory chiqishi) — o'z
    vositasi va manbasining shartlarida qoladi;
  - begona materiallar: IBM Plex shriftlari (`frontend/public/scanner/fonts/`) —
    SIL Open Font License 1.1 ([`LICENSE.txt`](frontend/public/scanner/fonts/LICENSE.txt));
    `testbed/` dagi Docker image'lar (DVWA, OWASP Juice Shop, OWASP VulnerableApp,
    nginx, MariaDB) repozitoriyga kiritilmagan va har biri o'z egasining
    litsenziyasida tarqatiladi.
- **Oldingi versiyalar.** Yuqoridagi shartlar va istisnolar repozitoriyning oldingi
  commit'lari va teglaridagi (masalan, `rules-v2.4`, `tcov-lab-2026-12`,
  `uz100-protocol-v1`) mos fayllarga ham tegishli, garchi o'sha versiyalarda `LICENSE`
  yoki `NOTICE` fayli bo'lmasa ham. Teglar o'zgartirilmaydi.
