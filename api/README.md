# sergak-api

Sergak passiv auditining veb API'si: FastAPI + arq (Redis) + PostgreSQL.
Yadroning (`sergak`) faqat ochiq API'sidan foydalanadi; yadro kodi o'zgartirilmaydi.

## Endpoint'lar

| | |
|---|---|
| `POST /scan` `{"url": "..."}` | `202 {scan_id}` (UUID4). Faqat URL — boshqa maydon 422. Sxemasiz (`example.uz`) ham; faqat http/https, 80/443-portlar, domen (IP emas), hostname ≤ 253 belgi. Asosiy o'lchov `https://<host>/`, alohida HTTP tekshiruvi `http://<host>/` (rules-v2.1), kiritilgan manzil `scans.requested_url` da. Aynan shu sayt (host, "www." siz) oxirgi `DOMAIN_COOLDOWN_MINUTES` ichida skan qilingan bo'lsa (istalgan holatda) — `200 {scan_id, reused: true}`; boshqa host'ning natijasi hech qachon qaytarilmaydi. IP bo'yicha soatlik limit — `429 "soatlik skanlar limiti tugadi"`; asosiy domen (PSL, subdomenlar birga) bo'yicha soatiga `DOMAIN_QUOTA_PER_HOUR` (3) ta yangi skan — `429 "bu domen bo'yicha limit tugadi"`; ikkalasida `Retry-After`. |
| `GET /scan/{id}` | holat (`queued`/`running`/`done`/`failed`), `url` (asosiy o'lchov `https://<host>/`), `requested_url` (kiritilgan; eski skanlarda `null`), `rules_version` (skanning o'zidan; eski skanlarda `null`) va `Report.to_dict()`. Faqat public hovuz (va netguard bloklagan, sayt yozuvisiz web skan); research — 404. |
| `GET /stats?pool=public\|research[&by_sector=1][&rules_version=rules-vX.Y]` | `sergak.analysis.stats` natijasi: har bir sayt uchun eng oxirgi complete+valid skan, faqat bitta qoidalar versiyasida (standart — joriy `sergak.RULES_VERSION`; boshqa versiyadagi yoki versiyasi noma'lum — sxema 0–2 — saytlar soni `n_other_rules` da). Sabab va observed matnlaridagi hostname/email/IP — `<domen>`/`<email>`/`<ip>`. Public — faqat jamlangan raqamlar. Research — `sites` ro'yxatida faqat `disclosure=open` saytlar; guruhda anonimlashtirilgan saytlar 1–4 ta bo'lsa, guruh qaytarilmaydi. |
| `GET /health` | |

Ishga tushishda (API va worker) `Engine(allowed_phases={passive}).assert_passive_only()`:
aktiv check yuklangan bo'lsa jarayon ishga tushmaydi.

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

Sozlamalar — `SERGAK_API_*` muhit o'zgaruvchilari (`sergak_api/config.py`).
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
```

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
