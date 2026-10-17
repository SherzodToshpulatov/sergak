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

## O'rnatish

Python 3.10 yoki undan yangi versiya kerak.

```sh
git clone git@github.com:SherzodToshpulatov/sergak.git
cd sergak
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest            # testlar tarmoqsiz ishlaydi
```

## Foydalanish

```sh
sergak passive https://example.uz
sergak passive https://example.uz --json > natija.json
```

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

## Passiv tamoyil

Sergak saytga oddiy foydalanuvchi brauzeri qiladigan ishdan ortiq hech narsa
qilmaydi:

- **HTTP:** faqat `GET` so'rovlari va redirect'larni kuzatish (ko'pi bilan 5);
  ixtiyoriy yo'l, usul yoki payload yuborilmaydi.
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
- Aniq saytlar haqidagi natijalarni e'lon qilishdan oldin sayt egasiga xabar
  bering. Ushbu repozitoriyda faqat ochiq sinov saytlari
  ([badssl.com](https://badssl.com)) natijalari bor; real saytlar natijalari
  repozitoriyga kiritilmaydi.
- Aktiv tekshiruvlar (`sergak active`) yadroda yo'q va faqat alohida plagin hamda
  aniq ruxsat etilgan doira (`--scope`) bilan mo'ljallangan.
