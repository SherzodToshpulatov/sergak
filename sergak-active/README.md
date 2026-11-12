# sergak-active

Sergak'ning aktiv faza plagini. Hozircha: paket, yadroga ulanish, qo'riqlash,
**ScopeGate** (scope, DNS mahkamlash, ichki manzillar siyosati, rozilik) va
**ActiveTransport** (faqat mahkamlangan IP'ga, GET/HEAD, tezlik, budjet, qo'lda redirect,
429/503 va WAF'ga moslashish, so'rovlar jurnali). Aktiv check mantig'i (probe, payload,
baholash) yo'q, shuning uchun CLI **hech qanday so'rov yubormaydi** (DNS ham so'ralmaydi):
transport hozircha faqat kutubxona sifatida, testlar bilan (soxta connector yoki
`127.0.0.1` dagi vaqtinchalik server).
Arxitektura qarorlari — `review/DECISIONS.md`, 68–82-bandlar (AD-1..AD-15).

- Faqat lokal CLI uchun: `pip install -e . -e ./sergak-active`, keyin
  `sergak active <url> --scope <host,...> [--allow-private] [--i-understand]
  [--rate N] [--budget N] [--timeout S]`.
- Chegaralar (oshirib bo'lmaydi — xato beradi): tezlik 2 so'rov/s (ko'pi 5), budjet 150
  so'rov/skan (ko'pi 500), timeout 10 s (ko'pi 30), javob tanasi 64 KB, parallellik 1.
- Scope — aniq host'lar, vergul bilan: `example.uz` berilsa `www.example.uz` **kirmaydi**;
  `www.example.uz` ni alohida yoki `*.example.uz` (faqat bitta daraja, apex'siz) yozing.
- Har yugurishda ogohlantirish chiqadi; `--i-understand` yoki `ha` javobisiz skan
  boshlanmaydi. Rozilik saqlanmaydi.
- Yadroga faqat `sergak.checks` entry_points guruhi orqali ulanadi; yadro `sergak_active`
  ni nomi bilan import qilmaydi.
- **Server muhitiga o'rnatilmaydi.** O'rnatilsa, API va worker ishga tushmaydi
  (`PolicyViolation`), `sergak-api check-image` 1 qaytaradi. Shu sababli plaginni API
  testlari yuguradigan muhitga (`.venv`) ham o'rnatmang — alohida muhit ishlating.
- `sergak==<aniq versiya>` ga bog'langan: yadro versiyasi o'zgarsa, pin ham yangilanadi.
