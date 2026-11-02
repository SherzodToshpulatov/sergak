# sergak-api

Sergak passiv auditining veb API'si: FastAPI + arq (Redis) + PostgreSQL.
Yadroning (`sergak`) faqat ochiq API'sidan foydalanadi; yadro kodi o'zgartirilmaydi.

## Endpoint'lar

| | |
|---|---|
| `POST /scan` `{"url": "..."}` | `202 {scan_id}` (UUID4). Faqat URL — boshqa maydon 422. Sxemasiz (`example.uz`) ham; faqat http/https, 80/443-portlar, domen (IP emas), hostname ≤ 253 belgi. Asosiy o'lchov `https://<host>/`, alohida HTTP tekshiruvi `http://<host>/` (rules-v2.1), kiritilgan manzil `scans.requested_url` da. Aynan shu sayt (host, "www." siz) oxirgi `DOMAIN_COOLDOWN_MINUTES` ichida skan qilingan bo'lsa (istalgan holatda) — `200 {scan_id, reused: true}`; boshqa host'ning natijasi hech qachon qaytarilmaydi. IP bo'yicha soatlik limit — `429 "soatlik skanlar limiti tugadi"`; asosiy domen (PSL, subdomenlar birga) bo'yicha soatiga `DOMAIN_QUOTA_PER_HOUR` (3) ta yangi skan — `429 "bu domen bo'yicha limit tugadi"`; butun tizim bo'yicha soatiga `GLOBAL_RATE_LIMIT_PER_HOUR` (100) ta yangi web skan (barcha IP va domenlar birga; qayta ishlatilgan natija hisoblanmaydi) — `429 "tizim bo'yicha soatlik skanlar limiti tugadi"`; hammasida `Retry-After`. IP: `TRUST_PROXY=true` bo'lsa — `X-Forwarded-For` ning **oxirgi** qiymati (ishonchli proksi, masalan Heroku router qo'shgan; mijoz yuborgan oldingi qiymatlar e'tiborsiz), aks holda ulanish manzili. |
| `GET /scan/{id}` | holat (`queued`/`running`/`done`/`failed`), `url` (asosiy o'lchov `https://<host>/`), `requested_url` (kiritilgan; eski skanlarda `null`), `rules_version` (skanning o'zidan; eski skanlarda `null`) va `Report.to_dict()`. Faqat public hovuz (va netguard bloklagan, sayt yozuvisiz web skan); research — 404. |
| `GET /stats?pool=public\|research[&by_sector=1][&rules_version=rules-vX.Y]` | `sergak.analysis.stats` natijasi: har bir sayt uchun eng oxirgi complete+valid skan, faqat bitta qoidalar versiyasida (standart — joriy `sergak.RULES_VERSION`; boshqa versiyadagi yoki versiyasi noma'lum — sxema 0–2 — saytlar soni `n_other_rules` da). Sabab va observed matnlaridagi hostname/email/IP — `<domen>`/`<email>`/`<ip>`. Public — faqat jamlangan raqamlar. Research — `sites` ro'yxatida faqat `disclosure=open` saytlar; guruhda anonimlashtirilgan saytlar 1–4 ta bo'lsa, guruh qaytarilmaydi. Natija jarayon xotirasida kalit (`pool`, `by_sector`, `rules_version`) bo'yicha `STATS_CACHE_SECONDS` (60) soniya keshlanadi — yangi skan ko'pi bilan shuncha kechikib ko'rinadi; `Cache-Control: public, max-age=60` (CORS bilan `Vary: Origin`); xato javoblar keshlanmaydi. |
| `GET /`, `HEAD /` | `200 {"service": "sergak-api", "web": "https://www.sergak.dev"}` — ataylab minimal (versiya va sozlamalar `/health` da); yo'naltirilmaydi, OpenAPI'da yo'q. Header'lar va middleware (HTTP→HTTPS 308, CORS) boshqa endpoint'lar bilan bir xil |
| `GET /health` | |

Ishga tushishda (API va worker) `Engine(allowed_phases={passive}).assert_passive_only()`:
aktiv check yuklangan bo'lsa jarayon ishga tushmaydi. `/health` javobi:
`{status, api_version, engine_version, schema_version, rules_version, passive}` —
frontend ishga tushganda versiya mosligini shu bilan tekshiradi.

Har bir javobda (xatolar va CORS preflight ham): `Content-Security-Policy:
default-src 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer`, `Strict-Transport-Security: max-age=31536000;
includeSubDomains`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`,
`Cross-Origin-Opener-Policy: same-origin` (`app.py`, `SecurityHeaders`); `Server`
header'i yo'q (uvicorn `--no-server-header`). `/docs` va `/redoc` faqat
`SERGAK_API_ENV=dev` da; production'da `404`, `/openapi.json` doim bor.

Sur'at: bir host'ga va uning IP manzillariga ulanishlar orasida
`SERGAK_API_PER_HOST_MIN_INTERVAL` (1.0 s); bir host'ga va bir IP'ga bir vaqtda faqat
bitta skan (Redis lock'lar `host-lock:<sayt>` va `host-lock:ip:<ip>`; band bo'lsa job
`SERGAK_API_HOST_LOCK_DEFER_SECONDS` ga suriladi, `SERGAK_API_HOST_LOCK_MAX_TRIES`
dan keyin `failed`, sabab `host_lock`); umumiy parallellik — `SERGAK_API_WORKER_MAX_JOBS` (4).

Qayta urinish: HTTP bosqichidagi vaqtinchalik xato (reset, timeout) bilan yiqilgan skan
`SERGAK_API_TRANSIENT_RETRY_DELAY_SECONDS` (60) s dan keyin bir marta qayta navbatga
qo'yiladi (shu orada `queued`); har bir urinish `attempts` da.

netguard bloklagan skan (ichki tarmoq manzili, DNS topilmadi): sayt yozuvi
o'chiriladi (boshqa skani bo'lmasa), skan `site_id = null` bilan va urinish qoladi
(migratsiya 0004).

Port siyosati: worker yadroga `allowed_ports={80, 443}` beradi
(`SERGAK_API_ALLOWED_PORTS`). Boshqa portga redirect — skan to'xtaydi (`failed`,
sabab `port_policy`); boshqa portdagi AIA manzili — so'rov yuborilmaydi,
`tls_cert`/`hsts` o'lchanmagan. Qo'llangan siyosat `evidence.port_policy` da.

## Ishga tushirish

```sh
export POSTGRES_PASSWORD=... SERGAK_API_IP_HASH_KEY=... SERGAK_API_VANTAGE=Toshkent
docker compose up --build
```

Image — repozitoriy ildizidagi `Dockerfile` (API va worker uchun bitta). Heroku —
`heroku.yml` va asosiy `README.md`, "Deploy" bo'limi.

Sozlamalar — `SERGAK_API_*` muhit o'zgaruvchilari (`sergak_api/config.py`).
Istisno: `DATABASE_URL` va `REDIS_URL` / `KEY_VALUE_URL` (platforma qo'shimchalari
nomlari) ham o'qiladi; `SERGAK_API_*` nomi ustun. `postgres://` avtomatik
`postgresql+psycopg://` ga o'giriladi.

| O'zgaruvchi | Standart | |
|---|---|---|
| `SERGAK_API_REQUIRE_TLS` | `false` (Heroku image'ida `true`) | Postgres — `sslmode=require` (berilmasa qo'shiladi; `disable`/`allow`/`prefer` — xato), Redis — faqat `rediss://`, CORS — faqat `https` |
| `SERGAK_API_REDIS_TLS_VERIFY` | `true` | `false` — Redis TLS sertifikati tekshirilmaydi (Heroku Key-Value Store o'z-o'zidan imzolangan sertifikat beradi; shifrlash qoladi) |
| `SERGAK_API_CORS_ORIGINS` | `[]` | faqat aniq origin'lar: JSON ro'yxat yoki vergul bilan; `*`, wildcard va yo'l — ishga tushmaydi |
| `SERGAK_API_TRUST_PROXY` | `false` | `X-Forwarded-For` ning oxirgi qiymati; `X-Forwarded-Proto` ning oxirgi qiymati `http` bo'lsa — `308` → `https://<host><path>[?query]` (barcha marshrutlar, `/health` ham; metod va tana saqlanadi; Host'dagi port tashlanadi; yaroqsiz Host — `400`) |
| `SERGAK_API_GLOBAL_RATE_LIMIT_PER_HOUR` | `100` | butun tizim bo'yicha soatiga yangi web skanlar |
| `SERGAK_API_STATS_CACHE_SECONDS` | `60` | `GET /stats` xotira keshi va `Cache-Control: max-age`; `0` — keshsiz (`no-cache`) |
| `SERGAK_API_RESEARCH_IMPORT` | `true` (Heroku image'ida `false`) | `false` — `import-research` bazaga ulanmasdan rad etiladi (chiqish kodi 3) |
`SERGAK_API_ENV` — `production` (standart) yoki `dev`: dev vositalari
(`scripts/dev_seed_scan.py`, sinov domenli research importi) faqat `dev` va lokal
bazada ishlaydi (`sergak_api/devmode.py`). Docker'siz dev — `frontend/README.md`.

## CLI

```sh
sergak-api migrate
sergak-api import-research research/pool.jsonl [--disclosure open --note "..."] \
                           [--replace] [--reanalyze [--allow-rules-diff]] [--update-sector]
sergak-api set-disclosure example.uz open --note "egasi rozilik berdi"   # tarix saqlanadi
sergak-api check-image          # image'da sergak_active va aktiv plaginlar yo'qligi
sergak-api release              # deploy release bosqichi: check-image, keyin migrate
sergak-api serve-all            # API ($PORT) va arq worker — ikki jarayon, bitta supervisor
```

`serve-all` (Heroku Eco: bitta dyno): avval `python -m sergak_api.supervisor preflight`
(sozlamalar, `assert_passive_only`, `IP_HASH_KEY`, `VANTAGE`), keyin uvicorn va arq
alohida OS jarayonlari sifatida. SIGTERM/SIGINT ikkalasiga yetkaziladi (25 s, keyin
SIGKILL), chiqish kodi 0; biri kutilmaganda to'xtasa, ikkinchisi to'xtatiladi va
chiqish kodi — o'sha jarayonniki (0 yoki signal bo'lsa — 1).

Research skanlari veb orqali emas, `sergak passive --research --vantage ...` bilan
bajariladi va `import-research` bilan import qilinadi.

Qoidalar versiyasi (`scans.rules_version`, migratsiya 0003; eski yozuvlar `null`):

- Partiyada joriy `RULES_VERSION` dan boshqa (yoki `null` — sxema 0–2) yozuvlar
  bo'lsa, partiya qabul qilinadi, lekin ogohlantirish jurnalga yoziladi va
  natijada (`rules_versions`) ko'rsatiladi; `/stats` ularni hisobga olmaydi.
- `--reanalyze` — mavjud research skanlari **joyida** qayta baholanadi: yangi skan
  yoki partiya yaratilmaydi, hech narsa o'chirilmaydi; skan id'si, `batch_id`,
  `attempts` va sayt havolalari o'zgarmaydi. Partiyadagi har bir yozuv bazadagi
  skanga (sayt, `evidence.collected_at`, `vantage`) kaliti bilan moslanadi va
  bazadagi dalil fayldagi bilan to'liq bir xil bo'lishi shart. Mos skan topilmasa,
  bir nechta topilsa yoki dalil farq qilsa — **butun partiya rad etiladi**
  (ro'yxat bilan). Bazadagi saqlangan hisobot `Engine.reanalyze` bilan
  baholanadi: dalil, `evidence.collected_at` va `engine_version` asl hisobotdan;
  `analyzer_version`, `analyzed_at`, `reanalyzed: true` — qayta baholashdan
  (formati — asosiy `README.md`, "Hisobot formati"). `--replace` bilan birga
  ishlatilmaydi. Partiyada yo'q research skanlari soni ogohlantirishda.
- Qayta baholashda birorta topilmaning status yoki q qiymati asl hisobotdan farq
  qilsa, **butun partiya rad etiladi** va farqlar ro'yxati (sayt, check_id,
  eski -> yangi) chiqariladi. Faqat ataylab berilgan `--allow-rules-diff` bilan
  (yangi qoidalar versiyasi uchun) qabul qilinadi; har bir farq jurnalga yoziladi.
- `--replace` research skanlarini o'chiradi (saytlar, anon kodlar, disclosure va
  uning tarixi, eski partiya yozuvi qoladi). Research skaniga `attempts` yozuvi
  bog'langan bo'lsa, FK xatosi o'rniga tushunarli xabar bilan to'xtaydi.

Sektor: bazadagi research saytida sektor bo'sh bo'lsa, partiyadagi qiymat yoziladi;
partiyada sektor bo'lmasa, bazadagisi qoladi. Ikkalasi farq qilsa, partiya rad
etiladi (sayt, eski -> yangi); faqat `--update-sector` bilan yangilanadi va har bir
o'zgarish jurnalga yoziladi.

## Testlar

```sh
pip install -e . -e "./api[dev]"
pytest api/tests          # tarmoqsiz: soxta Engine, SQLite, xotira navbati
```

Postgres migratsiya testi faqat **alohida** test bazasida ishlaydi
(`SERGAK_TEST_DATABASE_URL`; berilmasa — skip). U asosiy baza
(`SERGAK_API_DATABASE_URL`) bilan bir xil bo'lsa, test ishga tushmasdan xato beradi.

```sh
sudo -u postgres psql -c "CREATE DATABASE sergak_test OWNER sergak"
SERGAK_TEST_DATABASE_URL=postgresql+psycopg://sergak:PAROL@localhost:5432/sergak_test \
    pytest api/tests/test_migrations.py
```
