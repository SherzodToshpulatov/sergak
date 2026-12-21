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

- Faqat tanasiz `GET` va (A1.1 uchun) bitta `OPTIONS`. Payload yo'q, forma yuborilmaydi,
  JavaScript bajarilmaydi, havolalardagi query va fragment olib tashlanadi. Holat
  o'zgartiruvchi usullar (`POST`, `PUT`, `DELETE`, `PATCH`, `TRACE`, `CONNECT`) dasturda
  umuman yuborib bo'lmaydi.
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

**A1 — konfiguratsiya nuqsonlari.** Server o'z sozlamasini qanday e'lon qilishi o'qiladi;
hech narsa sinab ko'rilmaydi va ishlatilmaydi. Natijalar alohida "NUQSONLAR" ro'yxatida, CWE
raqami bilan; ular P/E/T va `T_cov(page)` ga **kirmaydi**.

| check | nima o'qiladi | nuqson |
|---|---|---|
| **A1.1** HTTP metodlari (CWE-650) | bosh sahifaga bitta `OPTIONS`; javobdagi `Allow` sarlavhasi | `Allow` da `PUT`, `DELETE`, `PATCH`, `CONNECT` yoki `TRACE` e'lon qilingan. Bu metodlar **chaqirilmaydi** |
| **A1.2** CORS siyosati (CWE-942) | bosh sahifaga bitta oddiy `GET`, qo'shimcha `Origin: https://probe.sergak.invalid` bilan; javobdagi `Access-Control-Allow-Origin` va `-Credentials` | sinov origin'i aks ettiriladi yoki `*` beriladi **va** `Access-Control-Allow-Credentials: true` |

- "Yo'q" — xavfsiz: `OPTIONS` qo'llanmasa (405/501), javobda `Allow` bo'lmasa yoki redirect
  bo'lsa — A1.1 "taalluqli emas". CORS sarlavhalari yo'q, cheklangan yoki credentialssiz `*`
  (ochiq API) — A1.2 "toza".
- `Access-Control-Allow-Methods` A1.1 da hisobga olinmaydi (u preflight javobi, haqiqiy
  qo'llab-quvvatlash e'loni emas).
| **A1.3** ochiq fayllar (CWE-538) | qat'iy ro'yxatdagi 15 ta yo'lga bittadan `GET` (`/.git/HEAD`, `/.git/config`, `/.env`, `/.svn/entries`, `/.hg/requires`, `/server-status`, `/.htaccess`, `/.DS_Store`, `/config.php.bak`, `/wp-config.php.bak`, `/.aws/credentials`, `/backup.sql`, `/dump.sql`, `/phpinfo.php`, `/.well-known/security.txt`) | status 2xx **va** javob boshida shu faylning aniq imzosi (masalan, `/.git/HEAD` da `ref: refs/`). Shunchaki 200 yetmaydi |
| **A1.4** katalog ro'yxati (CWE-548) | bosh sahifadan topilgan yo'llarning ota kataloglari (`/blog/post` → `/blog/`), ko'pi 10 ta. Yangi yo'l o'ylab topilmaydi | javob boshida avto-ro'yxat imzosi (`Index of /`, `Directory listing for /`, `[To Parent Directory]`) |
| **A1.5** batafsil xato (CWE-209) | bitta `GET /%ff` (noto'g'ri URL kodlash; payload emas) | javob boshida stack trace, debug sahifasi, framework versiyasi yoki ichki fayl yo'li imzosi |

- **Javob mazmuni saqlanmaydi.** A1.3–A1.5 imzoni tananing faqat birinchi 4096 baytida qidiradi
  va tanani shu zahoti tashlaydi. Hisobotda faqat yo'l, status, hajm va imzo **nomi**
  (`git_head`, `python_traceback` …) — fayl mazmuni ham, mos kelgan matn ham yo'q.
- 404, 403, redirect — fayl ochiq emas, ro'yxat yo'q. Fayl imzolari HTML sahifaga mos kelmaydi:
  har yo'lga 200 qaytaradigan sayt soxta topilma bermaydi. `/.well-known/security.txt` bor
  bo'lsa — yaxshi belgi (kuzatuv), nuqson emas. Toza xato sahifasi (shu jumladan toza 400) va
  xato sahifasi ostidagi `nginx/1.x` satri A1.5 da nuqson emas.
- A1.3/A1.4 da taqiqlangan fayl yoki katalog uchun 403 — to'g'ri javob, skanni "bloklandi" deb
  to'xtatmaydi. Himoya tizimining (WAF) bloklash sahifasi esa baribir skanni to'xtatadi.
- A1 so'rovlari A0 yo'llaridan keyin yuboriladi (tartib: A1.1, A1.2, A1.5, A1.4, A1.3) va
  budjetdan sanaladi; budjet yetmasa — "o'lchanmadi", skan "to'liq emas". Butun skan eng ko'pi
  bilan 79 ta so'rov yuboradi (standart budjet 150).

**A2 — zaiflik aniqlash (ixtiyoriy, standart o'chiq).** `--active-vuln` **va** `--i-understand`
ikkalasi berilganda yoqiladi (AD-18). A2 birinchi marta **payload** yuboradi — lekin zararsiz,
aniqlash darajasida. Asosiy tamoyil (AD-16): A2 "topdim" demaydi, balki **signal + ishonch
darajasini** (yuqori/o'rta/past) qaytaradi. A2 oilasi to'liq: A2.1–A2.5.

| check | nima qiladi | signal |
|---|---|---|
| **A2.1** reflected XSS (CWE-79) | bosh sahifadagi havolalardan topilgan **mavjud** GET parametrlarga (AD-17) navbatma-navbat inert belgi (`sgk`+8 hex va `<>"'` — teg, atribut yoki skript hosil qilmaydi, bajarilmaydi) qo'yib, 1 ta `GET`; belgi qaysi kontekstda va qaysi metabelgi xom qaytganini o'qiydi | HTML matnda xom `<` yoki `<script>` blokida xom `<`/tirnoq → **yuqori**; atributda o'z tirnog'i xom → **past**; escape qilingan → signal yo'q |
| **A2.2** SQL injection (CWE-89) | o'sha parametrlarga (≤ 5) uch usul: **error** (zararsiz tirnoq → ma'lum DB xato imzosi), **boolean** (rost `' OR '1'='1` va yolg'on `' AND '1'='2` shart sahifani izchil o'zgartiradimi), **time** (faqat shubhaliga: `SLEEP(3)`/`pg_sleep(3)`/`WAITFOR` javobni statistik kechiktiradimi) | error → **o'rta**; boolean → **yuqori**; time → **yuqori** |
| **A2.3** open redirect (CWE-601) | redirect-nomzod parametrlarga (nomi ro'yxatda yoki qiymati URL'ga o'xshaydi; ≤ 5) mavjud bo'lmagan probe domen `https://sgk-probe.invalid` | `Location` (3xx) probe domenga → **yuqori**; `<meta refresh>`/JS probe domenga → **o'rta** |
| **A2.4** path traversal (CWE-22) | fayl-nomzod parametrlarga (nomi ro'yxatda yoki qiymati fayl yo'liga o'xshaydi; ≤ 5) o'qish payloadlari (chuqurlik 8: `../../../../../../../../etc/passwd`, kodlangan, `win.ini`, `....//` bypass; absolyut `/etc/passwd`) | javob boshida `passwd`/`win.ini` imzosi → **yuqori** |
| **A2.5** command injection (CWE-78) | buyruq-nomzod parametrlarga (nomi ro'yxatda yoki qiymati argumentga o'xshaydi; ≤ 5) FAQAT kechikish payloadlari: `;sleep 3`, `\|sleep 3`, `$(sleep 3)`, `` `sleep 3` ``, `& sleep 3`, `& timeout /t 3` | javob statistik kechiksa (A2.2 time bilan bir xil) → **o'rta** (hech qachon yuqori) |

A2.5 faqat **time-based** (A2.2 vaqt statistikasini qayta ishlatadi): baseline URL bo'yicha
ulashiladi, tasdiq `payload_mediana > baseline + max(2.5 s, 3×std)`. Ishonch **har doim
o'rta** — shell kontekstiga kirish SQLi'dan kamroq aniq. **Faqat kechikish**: `sleep`/`timeout`
— buyruq natijasi o'qilmaydi/saqlanmaydi, `cat`/`id`/`whoami`/`ping` va boshqa buyruq yo'q;
`ping` ishlatilmaydi (tarmoqqa chiqadi), Windows uchun sof `timeout`. `sleep`/`timeout` ≤ 3 s.

A2.3 **probe domenga so'rov yubormaydi**: `sgk-probe.invalid` hech qachon resolve qilinmaydi,
redirect ergashilmaydi — faqat `Location`/meta/JS matni probe domenni ko'rsatadimi, shu o'qiladi.
A2.4 payloadlari faqat **o'qish** (`/etc/passwd`, `win.ini`) — yozish/o'chirish yo'q; fayl
mazmuni saqlanmaydi (imzo tananing boshida tekshiriladi, keyin tana tashlanadi). A2.4
nazoratli stend yoki ruxsat berilgan saytda ma'noli; `passwd` imzosi faqat laboratoriyada
ishonchli dalil — "signal" darajasida qoladi.

A2.2 **ma'lumot chiqarib olmaydi**: `UNION`/`SELECT`/`DROP`/`UPDATE`/`INSERT`/`DELETE` yo'q,
xato orqali sizdirish yo'q — faqat rost/yolg'on/kechikish; `SLEEP ≤ 3 s`; payload asl qiymatga
qo'shiladi, ma'lumot o'zgartirmaydi. Time-based **tejamli**: faqat shubhali parametrga
(error/boolean signal bergan yoki tirnoq 5xx qaytargan) yuboriladi. Faqat 5xx (boshqa signalsiz,
time tasdiqlanmagan) — signal EMAS (buzuq sahifa soxta SQLi bermaydi).

- **"Yo'q/kodlangan" xavfsiz**: belgi qaytmasa, HTML-kodlangan (`&lt;`) bo'lsa yoki javob
  `text/html` emas (JSON) bo'lsa — reflection bo'lsa ham **zaiflik emas** (soxta topilma filtri).
- Faqat **mavjud** parametrlar sinaladi (`<a href="...?param=">`); yangi parametr o'ylab
  topilmaydi, POST yuborilmaydi. Ko'pi 10 parametrli URL, jami ≤ 30 so'rov.
- **AD-7**: javob tanasi ham, belgi atrofidagi oyna matni ham saqlanmaydi — faqat parametr,
  kontekst (enum), ishonch darajasi, status va Content-Type turi.
- Natijalar alohida **"ZAIFLIKLAR"** bo'limida (A1 "NUQSONLAR"dan ham ajratilgan), har biri
  CWE + ishonch darajasi bilan; `--json` da `a2_findings`. Ular ham P/E/T va `T_cov(page)` ga
  **kirmaydi** (AD-9).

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
javob        a1.1   OPTIONS https://example.uz/       200 · Allow: GET, HEAD, PUT, DELETE
javob        a1.2   GET+Origin https://example.uz/    200 · ACAO: yo'q; ACAC: yo'q

PASS  a0.1 header izchilligi: 2 ta variant bir xil (q = 1)
FAIL  a0.2 ichki sahifalar header'lari (q = 0.71)
  - /login: zaiflashgan — csp (bosh sahifa: ok → yo'q), clickjacking (bosh sahifa: ok → yo'q)
PASS  a0.3 xato sahifa header'lari (q = 1)
PASS  a0.4 ichki yo'llarda HTTPS'ga yo'naltirish (q = 1)
TAALLUQLI EMAS  a0.5 cookie bayroqlari izchilligi
T_cov(page) = 0.11 · E = 92.3, E_act = 82.1 · ko'lam: faqat sahifa nazoratlari (TLS/DNS kirmaydi)
  c_k (nazorat bo'yicha, 3 ta variant): csp 0.667 (2/3), clickjacking 0.667 (2/3), xcto 1 (3/3), …

NUQSONLAR (A1 — P/E/T va T_cov(page) ga kirmaydi)
NUQSON  a1.1 e'lon qilingan HTTP metodlari [CWE-650]
  - Allow sarlavhasida holat o'zgartiruvchi/xavfli metodlar e'lon qilingan: PUT, DELETE (CWE-650). Metodlar chaqirilmadi — faqat e'lon o'qildi
TOZA  a1.2 CORS siyosati [CWE-942]

ZAIFLIKLAR (A2 — signal + ishonch darajasi; P/E/T va T_cov(page) ga kirmaydi)
SIGNAL  a2.1 aks etgan XSS signali [CWE-79] · ishonch yuqori
  - q (…/search?q=hi&lang=uz): marker filtrlanmagan HTML matnida qaytdi — ishonch yuqori (CWE-79)
SIGNAL  a2.2 SQL injection signali [CWE-89] · ishonch yuqori
  - v (…/p?v=5): SQL injection signali — usul(lar): kechikish, DB: mysql — ishonch yuqori (CWE-89)
SIGNAL  a2.3 open redirect signali [CWE-601] · ishonch yuqori
  - next (…/go?next=/x): yo'naltirish probe domenga ketadi — server-tomon (Location) — ishonch yuqori (CWE-601)
SIGNAL  a2.4 path traversal signali [CWE-22] · ishonch yuqori
  - file (…/read?file=a.txt): fayl o'qildi — imzo /etc/passwd — ishonch yuqori (CWE-22). Fayl mazmuni saqlanmadi
SIGNAL  a2.5 command injection signali [CWE-78] · ishonch o'rta
  - host (…/ping?host=127.0.0.1): kechikish payloadi javobni kechiktirdi — variant ; (nuqtali vergul) — ishonch o'rta (CWE-78)

So'rovlar: 36/150 · TO'LIQ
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

`--json` tarkibi: `plugin_version`, `rules_version` (yadro qoidalari — A0 shularga tayanadi),
`active_rules_version` (plaginning o'z qoidalari — A1, A2), `target`, `complete`, `stop_reason`, `variants` (A0.1:
har variant holati va beshta xavfsizlik header'i), `survey` (bosh sahifa, xato sahifa, ichki
sahifalar va `http://` variantlari: holat, yettita header, yadro bahosi, sahifa bo'yicha `q`,
cookie nomlari), `coverage` (`label: "T_cov(page)"`, `scope: "page_controls"`, `E`, `E_act`,
`t_cov_page`, har nazorat uchun `c`), `findings` (A0; Sergak `Finding` formati,
`phase: "active"`, `probe_ids`), `a1_findings` (A1 nuqsonlari — alohida, `cwe` bilan; `coverage`
ga kirmaydi), `a2_findings` (A2 zaifliklari — alohida: A2.1 `reflections`, A2.2 `injections`, A2.3 `redirects`
[parametr, url, mexanizm], A2.4 `traversals` [parametr, url, imzo], A2.5 `commands` [parametr,
url, variant]; har biri `confidence` bilan; faqat `--active-vuln` bilan to'ladi), `active`
(scope,
so'rovlar jurnali, budjet). `survey` da A1 uchun `options` (e'lon qilingan metodlar), `cors`
(ACAO/ACAC qiymatlari), `verbose_error`, `dirs`, `files` va A2 uchun `params` (A2.1: parametr,
kontekst, ishonch) va `sqli` (A2.2), `redirects`
(A2.3: parametr, mexanizm, ishonch) va `traversal` (A2.4) va `cmdinj` (A2.5:
parametr, variant, ishonch, baseline/payload medianasi ms — buyruq natijasi yo'q) ham bor. Javob tanasi, cookie qiymatlari va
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
  `checks/a0_1.py` va `survey.py` (A0.2–A0.5, A1), faqat shu transport orqali. A1 qoidalari —
  `rules/` (`active-rules-vX`, yadro `rules-v2.x` dan alohida versiyalanadi). Yadro qoidalariga
  kirish — `core_rules.py` (nusxa yo'q). Testlar tashqi tarmoqqa chiqmaydi
  (soxta connector yoki `127.0.0.1` dagi vaqtinchalik server).
- Testlar alohida muhitda: `pip install -e . -e ./sergak-active && pytest sergak-active/tests`.
  Plaginni API testlari yuguradigan muhitga o'rnatmang (u yerda `api/tests` ataylab yiqiladi).
- Arxitektura qarorlari: `review/DECISIONS.md`, 68-banddan.
