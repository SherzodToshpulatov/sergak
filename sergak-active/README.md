# sergak-active

[Sergak](https://github.com/SherzodToshpulatov/sergak) veb xavfsizlik auditining **aktiv faza
plagini**. Sergak — TATU magistrlik dissertatsiyasi doirasidagi akademik, notijoriy loyiha.

> **ETIKA.** Aktiv skan nishonga so'rov yuboradi. **Faqat o'zingizga tegishli yoki yozma
> ruxsat berilgan saytlarni** skanerlang. Ruxsatsiz skan qilish ko'p davlatlarda qonunga
> xilof. Dastur buni tekshira olmaydi — javobgarlik sizda. Skaner haqida sayt egalari uchun
> sahifa: <https://sergak.dev/scanner>.

## Nima qiladi

**A0 oilasi — izchillik tekshiruvlari.** Passiv skan faqat bitta yakuniy sahifani ko'radi;
A0 oilasi shu sahifadagi himoya saytning boshqa joylarida ham saqlanadimi, shuni o'lchaydi:

| check | savol |
|---|---|
| **A0.1** header izchilligi | host variantlari (`example.uz` / `www.example.uz` × `http` / `https`) bir xil header'lar beradimi (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy) |
| **A0.2** ichki sahifalar | bosh sahifadagi himoya ichki sahifalarda (masalan, `/login`) ham bormi |
| **A0.3** xato sahifa | mavjud bo'lmagan yo'l (404) javobida ham shu himoya bormi |
| **A0.4** ichki yo'llarda HTTPS | `http://` → `https://` yo'naltirish ichki yo'llarda ham ishlaydimi |
| **A0.5** cookie bayroqlari | bitta cookie hamma sahifada bir xil bayroqlar (Secure, HttpOnly, SameSite) bilan o'rnatiladimi |

- Faqat tanasiz `GET`. Payload yo'q, forma yuborilmaydi, JavaScript bajarilmaydi, havolalardagi
  query va fragment olib tashlanadi.
- A0.1: har variantga bitta so'rov (ko'pi 4 ta), yo'l doim `/`, redirect kuzatilmaydi.
- A0.2–A0.5: bosh sahifa (redirect faqat scope ichida kuzatiladi; apex → `www` bo'lsa asos —
  `www` sahifasi), bitta xato sahifa (`/sergak-<16 hex>`) va bosh sahifa HTML'idagi `<a href>`
  lardan ko'pi bilan **20 ta** ichki yo'l (faqat shu origin; chuqurlik 1, spider emas). Har
  yo'lga bitta so'rov, HTTPS saytda yana bitta `http://` varianti — odatda 50 tagacha so'rov.
- Baholash qoidalari Sergak yadrosiniki (passiv skan bilan bir xil); solishtiriladigan narsa —
  yadro bahosi. A0.2/A0.3 sergak-v2 ning yettita sahifa nazoratini ko'radi (CSP, clickjacking,
  X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, HSTS).
- **Faqat zaiflashish nuqson**: ichki sahifa bosh sahifadan kuchliroq bo'lsa — kuzatuv, FAIL emas.
- Yo'naltiruvchi yoki xato beruvchi yo'l solishtiruvga kirmaydi; scope'dan tashqariga
  yo'naltirsa yoki o'lchab bo'lmasa — "o'lchanmadi" (bu xavfsizlik topilmasi emas) va skan
  "to'liq emas" deb belgilanadi. Budjet tugasa qolgan yo'llar ham "o'lchanmadi" bo'lib ko'rinadi.
- Javob tanasi saqlanmaydi; cookie'lardan faqat **nomlari** ko'rsatiladi, qiymati hech qachon.

**Ikki xil son.** Har check'ning `q` si *sahifa* bo'yicha: o'sha sahifada nechta nazorat bosh
sahifa darajasida (A0.2 da — eng zaif sahifa). `c_k` esa *nazorat* bo'yicha: shu nazorat nechta
variantda bosh sahifa darajasida. `T_cov(page) = (E − E_act) / E`, bu yerda `E` — bosh sahifaning
samarali himoyasi (yadro formulasi), `E_act` — har nazorat `c_k` ga ko'paytirilgandagi qiymat.
Ko'lam — faqat sahifa nazoratlari (TLS va DNS kirmaydi), shuning uchun u doim `T_cov(page)` deb
yoziladi va passiv hisobotdagi `T` bilan aralashtirilmaydi (`T` o'zgarmagan).

Xavfsizlik chegaralari (oshirib bo'lmaydi — dastur xato beradi):

| | standart | ko'pi |
|---|---|---|
| tezlik | 2 so'rov/s | 5 |
| bir skandagi so'rovlar | 150 | 500 |
| har so'rov uchun timeout | 10 s | 30 s |
| parallel ulanishlar | 1 | 1 |
| o'qiladigan javob tanasi | 64 KB | 64 KB |

So'rovlar faqat `--scope` dagi host'larga, skan boshida aniqlangan IP manzilga yuboriladi
(DNS keyin o'zgarsa ham boshqa manzilga ulanilmaydi). Server `429`/`503` qaytarsa dastur
kutadi; takrorlansa yoki himoya tizimi (WAF) bloklasa — skan to'xtaydi. So'rovlar
`User-Agent: Sergak-Active/<versiya> (+https://sergak.dev/scanner)` bilan keladi.

## O'rnatish

```
pip install sergak-active
```

Python 3.10+. `sergak` yadrosi (aniq versiyasi) avtomatik o'rnatiladi; buyruq — `sergak active`.

**Serverga o'rnatmang:** Sergak API/worker muhitida bu paket bo'lsa, ular ishga tushmaydi
(ataylab — aktiv skan faqat odam ishga tushirgan lokal buyruqdan).

## Ishlatish

```
sergak active https://example.uz --scope example.uz,www.example.uz
```

Dastur ogohlantirish chiqaradi va `ha` deb tasdiqlashingizni so'raydi (skriptda —
`--i-understand`). Natija:

```
HOLAT        CHECK  VARIANT                           NATIJA
sahifa       a0.1   https://example.uz/               200 · csp ok, hsts ok, xfo ok, xcto ok, referrer ok
sahifa       a0.1   https://www.example.uz/           200 · csp ok, hsts ok, xfo ok, xcto ok, referrer ok
redirect     a0.1   http://example.uz/                301 → https://example.uz/ (scope ichida)
redirect     a0.1   http://www.example.uz/            301 → https://www.example.uz/ (scope ichida)
sahifa       v0     https://example.uz/               200 · csp ok, clickjacking ok, xcto ok, referrer ok, permissions yo'q, coop yo'q, hsts ok
xato sahifa  a0.3   https://example.uz/sergak-3f…     404 · q = 1
sahifa       a0.2   https://example.uz/about          200 · q = 1
sahifa       a0.2   https://example.uz/login          200 · q = 0.71 · zaiflashgan: csp, clickjacking
redirect     a0.4   http://example.uz/about           301 → https://example.uz/about (https)
redirect     a0.4   http://example.uz/login           301 → https://example.uz/login (https)

PASS  a0.1 header izchilligi: 2 ta variant bir xil (q = 1)
FAIL  a0.2 ichki sahifalar header'lari (q = 0.71)
  - /login: zaiflashgan — csp (bosh sahifa: ok → yo'q), clickjacking (bosh sahifa: ok → yo'q)
PASS  a0.3 xato sahifa header'lari (q = 1)
PASS  a0.4 ichki yo'llarda HTTPS'ga yo'naltirish (q = 1)
TAALLUQLI EMAS  a0.5 cookie bayroqlari izchilligi
T_cov(page) = 0.11 · E = 92.3, E_act = 82.1 · ko'lam: faqat sahifa nazoratlari (TLS/DNS kirmaydi)
  c_k (nazorat bo'yicha, 3 ta variant): csp 0.667 (2/3), clickjacking 0.667 (2/3), xcto 1 (3/3), …
So'rovlar: 10/150 · TO'LIQ
```

### `--scope`

So'rov yuborish mumkin bo'lgan host'lar, vergul bilan. Nishon ham shu ro'yxatda bo'lishi shart.

| yozuv | ma'nosi |
|---|---|
| `example.uz` | faqat `example.uz` — `www.example.uz` **kirmaydi** |
| `example.uz,www.example.uz` | ikkala host |
| `'example.uz,*.example.uz'` | `example.uz` va bir darajali subdomenlari (`a.example.uz`; `a.b.example.uz` emas) |

Scope'da bo'lmagan variant o'lchanmaydi (jadvalda sababi bilan ko'rsatiladi). `*.uz` kabi
keng wildcard qabul qilinmaydi.

### Bayroqlar

| bayroq | ma'nosi |
|---|---|
| `--scope HOSTLAR` | majburiy; yuqoriga qarang |
| `--i-understand` | ogohlantirishni tasdiqlash (so'ralmaydi) |
| `--allow-private` | ichki tarmoq manzillariga ruxsat — faqat o'z lokal sinov stendingiz uchun |
| `--rate N` | soniyasiga so'rovlar (standart 2, ko'pi 5) |
| `--budget N` | bir skandagi so'rovlar (standart 150, ko'pi 500) |
| `--timeout S` | har so'rov uchun soniya (standart 10, ko'pi 30) |
| `--json` | natija JSON ko'rinishida stdout'ga (xabarlar stderr'ga) |

`--json` tarkibi: `plugin_version`, `target`, `complete`, `stop_reason`, `variants` (A0.1:
har variant holati va beshta xavfsizlik header'i), `survey` (bosh sahifa, xato sahifa, ichki
sahifalar va `http://` variantlari: holat, yettita header, yadro bahosi, sahifa bo'yicha `q`,
cookie nomlari), `coverage` (`label: "T_cov(page)"`, `scope: "page_controls"`, `E`, `E_act`,
`t_cov_page`, har nazorat uchun `c`), `findings` (Sergak `Finding` formati, `phase: "active"`,
`probe_ids`), `active` (scope, so'rovlar jurnali, budjet). Javob tanasi, cookie qiymatlari va
boshqa header'lar saqlanmaydi. Dastur diskka hech narsa yozmaydi.

### Chiqish kodlari

| kod | ma'nosi |
|---|---|
| 0 | skan to'liq bajarildi (PASS ham, FAIL ham, "taalluqli emas" ham — natija) |
| 2 | rad etildi: noto'g'ri scope, nishon scope'da emas, ichki manzil, DNS xatosi yoki chegaradan yuqori bayroq |
| 3 | rozilik berilmadi yoki natija yo'q (barcha check'lar "o'lchanmadi") |
| 4 | natija bor, lekin skan to'liq emas (masalan, bitta variant javob bermadi yoki budjet tugadi) |
| 130 | Ctrl+C — shu paytgacha yig'ilgan natija chiqariladi |

## Sayt egasimisiz?

Jurnalingizda `Sergak-Active` ko'rsangiz: <https://sergak.dev/scanner> — bu nima va qanday
bloklash mumkin. Aloqa: contact@sergak.dev.

## Ishlab chiquvchilar uchun

- Yadroga faqat `sergak.checks` entry point'i orqali ulanadi; `sergak==<aniq versiya>` ga
  bog'langan.
- Tarmoq kodi faqat `sergak_active/transport.py` da; so'rov yuboradigan joylar —
  `checks/a0_1.py` va `survey.py` (A0.2–A0.5), faqat shu transport orqali. Yadro qoidalariga
  kirish — `core_rules.py` (nusxa yo'q). Testlar tashqi tarmoqqa chiqmaydi
  (soxta connector yoki `127.0.0.1` dagi vaqtinchalik server).
- Testlar alohida muhitda: `pip install -e . -e ./sergak-active && pytest sergak-active/tests`.
  Plaginni API testlari yuguradigan muhitga o'rnatmang (u yerda `api/tests` ataylab yiqiladi).
- Arxitektura qarorlari: `review/DECISIONS.md`, 68-banddan.
