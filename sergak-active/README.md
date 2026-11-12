# sergak-active

Sergak'ning aktiv faza plagini — hozircha **faqat skelet**: paket, yadroga ulanish va
qo'riqlash. Aktiv check mantig'i (probe, payload, baholash) yo'q; arxitektura qarorlari —
`review/DECISIONS.md`, 68–82-bandlar (AD-1..AD-15).

- Faqat lokal CLI uchun: `pip install -e . -e ./sergak-active`, keyin
  `sergak active <url> --scope <host>`.
- Yadroga faqat `sergak.checks` entry_points guruhi orqali ulanadi; yadro `sergak_active`
  ni nomi bilan import qilmaydi.
- **Server muhitiga o'rnatilmaydi.** O'rnatilsa, API va worker ishga tushmaydi
  (`PolicyViolation`), `sergak-api check-image` 1 qaytaradi. Shu sababli plaginni API
  testlari yuguradigan muhitga (`.venv`) ham o'rnatmang — alohida muhit ishlating.
- `sergak==<aniq versiya>` ga bog'langan: yadro versiyasi o'zgarsa, pin ham yangilanadi.
