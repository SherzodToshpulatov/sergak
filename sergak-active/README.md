# sergak-active

Sergak'ning aktiv faza plagini. Hozircha: paket, yadroga ulanish, qo'riqlash va
**ScopeGate** (scope, DNS mahkamlash, ichki manzillar siyosati, rozilik). Transport va
aktiv check mantig'i (probe, payload, baholash) yo'q — **hech qanday so'rov yuborilmaydi**.
Arxitektura qarorlari — `review/DECISIONS.md`, 68–82-bandlar (AD-1..AD-15).

- Faqat lokal CLI uchun: `pip install -e . -e ./sergak-active`, keyin
  `sergak active <url> --scope <host,...> [--allow-private] [--i-understand]`.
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
