# sergak-active

[Sergak](https://github.com/SherzodToshpulatov/sergak) veb xavfsizlik auditining **aktiv faza
plagini**. Sergak — TATU magistrlik dissertatsiyasi doirasidagi akademik, notijoriy loyiha.

> **ETIKA.** Aktiv skan nishonga so'rov yuboradi. **Faqat o'zingizga tegishli yoki yozma
> ruxsat berilgan saytlarni** skanerlang. Ruxsatsiz skan qilish ko'p davlatlarda qonunga
> xilof. Dastur buni tekshira olmaydi — javobgarlik sizda. Skaner haqida sayt egalari uchun
> sahifa: <https://sergak.dev/scanner>.

## Nima qiladi

Hozircha bitta tekshiruv — **A0.1, xavfsizlik header'lari izchilligi**: saytning host
variantlari (`example.uz` / `www.example.uz` × `http` / `https`) bir xil xavfsizlik
header'larini (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)
beradimi. Passiv skan faqat bitta yakuniy sahifani ko'radi; boshqa variant shu sahifani
himoyasiz berishi mumkin.

- Har variantga bitta tanasiz `GET` (ko'pi bilan 4 ta so'rov), yo'l doim `/`. Payload yo'q,
  forma yuborilmaydi, redirect kuzatilmaydi.
- Baholash qoidalari Sergak yadrosiniki (passiv skan bilan bir xil); solishtiriladigan
  narsa — har header bo'yicha yadro bahosi.
- Yo'naltiruvchi variant solishtiruvga kirmaydi; scope'dan tashqariga yo'naltirsa yoki
  o'lchab bo'lmasa — "o'lchanmadi" (bu xavfsizlik topilmasi emas).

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
HOLAT     CHECK  VARIANT                  NATIJA
sahifa    a0.1   https://example.uz/      200 · csp ok, hsts ok, xfo ok, xcto ok, referrer ok
sahifa    a0.1   https://www.example.uz/  200 · csp ok, hsts yo'q, xfo ok, xcto ok, referrer ok
redirect  a0.1   http://example.uz/       301 → https://example.uz/ (scope ichida)
redirect  a0.1   http://www.example.uz/   301 → https://www.example.uz/ (scope ichida)

FAIL  a0.1 header izchilligi: hsts farq qiladi (q = 0.8)
So'rovlar: 4/150 · TO'LIQ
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

`--json` tarkibi: `plugin_version`, `target`, `complete`, `stop_reason`, `variants`
(har variant holati va beshta xavfsizlik header'i), `findings` (Sergak `Finding` formati,
`phase: "active"`, `probe_ids`), `active` (scope, so'rovlar jurnali, budjet). Javob tanasi
va boshqa header'lar saqlanmaydi. Dastur diskka hech narsa yozmaydi.

### Chiqish kodlari

| kod | ma'nosi |
|---|---|
| 0 | skan to'liq bajarildi (PASS ham, FAIL ham — natija) |
| 2 | rad etildi: noto'g'ri scope, nishon scope'da emas, ichki manzil, DNS xatosi yoki chegaradan yuqori bayroq |
| 3 | rozilik berilmadi yoki natija yo'q (hech narsa solishtirilmadi) |
| 4 | natija bor, lekin skan to'liq emas (masalan, bitta variant javob bermadi) |
| 130 | Ctrl+C — shu paytgacha yig'ilgan natija chiqariladi |

## Sayt egasimisiz?

Jurnalingizda `Sergak-Active` ko'rsangiz: <https://sergak.dev/scanner> — bu nima va qanday
bloklash mumkin. Aloqa: contact@sergak.dev.

## Ishlab chiquvchilar uchun

- Yadroga faqat `sergak.checks` entry point'i orqali ulanadi; `sergak==<aniq versiya>` ga
  bog'langan.
- Tarmoq kodi faqat `sergak_active/transport.py` da; testlar tashqi tarmoqqa chiqmaydi
  (soxta connector yoki `127.0.0.1` dagi vaqtinchalik server).
- Testlar alohida muhitda: `pip install -e . -e ./sergak-active && pytest sergak-active/tests`.
  Plaginni API testlari yuguradigan muhitga o'rnatmang (u yerda `api/tests` ataylab yiqiladi).
- Arxitektura qarorlari: `review/DECISIONS.md`, 68-banddan.
