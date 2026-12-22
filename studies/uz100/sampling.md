# uz100 — tanlash qoidasi (sampling protocol)

Tadqiqot: sergak-v2 maqolasi uchun 100 ta `.uz` sayt bo'yicha passiv o'lchov.
Bu hujjat **birinchi so'rovdan oldin** commit qilinadi. Commit'dan keyingi har qanday
o'zgarish alohida commit bilan, sababi va sanasi yozilgan holda, §13 "Protokoldan chetga
chiqishlar" bo'limiga kiritiladi. Tahlil rejasi: [analysis-plan.md](analysis-plan.md).

| Maydon | Qiymat |
|---|---|
| Tadqiqot ID | `uz100-2026` |
| Protokol versiyasi | 1 (commit hash shu fayl tarixidan) |
| Tasodifiy seed | `20261220` (shu commit'da e'lon qilinadi, manbalar yuklab olinishidan oldin) |
| Sektorlar va kodlar | fintech `F`, e-commerce `E`, davlat `G`, ta'lim `T`, media `M` |
| Asosiy tanlov | har sektorda 20 sayt, **faqat tasodifiy tartib bo'yicha** — jami 100 |
| Panel | oldingi o'lchovning 15 sayti — asosiy tanlovga **qo'shimcha** (§2); jami ~115 skan |

## 1. Birlik (sayt)

- Birlik — tashkilotning rasmiy bosh sahifasi host'i, `www.` siz
  (`sergak.sitekey.site_key` bilan bir xil ta'rif). `sub.example.uz` va `example.uz` — alohida
  saytlar. Skan shu host'ning bosh sahifasi: `https://<host>/`.
- Bir tashkilot — bitta sayt. Tashkilotning bir nechta domeni bo'lsa, manbada ko'rsatilgan
  yoki tashkilotning rasmiy sahifasidagi asosiy domen olinadi; qolganlari chiqariladi.
- Faqat `.uz` (Public Suffix List bo'yicha `.uz` ostidagi har qanday suffiks: `uz`,
  `co.uz`, `com.uz`, …). Rasmiy sayti `.uz` bo'lmagan tashkilot chiqariladi (sabab:
  `non-uz`).
- **Yagona davlat portali.** Rasmiy sayti alohida domen emas, balki yagona davlat
  portalidagi `/<til>/<tashkilot>` sahifasi bo'lgan tashkilotlar bitta host'ni (portal
  host'ini) baham ko'radi. G freymida ular **bitta birlik** — portal host'i — sifatida bir
  marta hisoblanadi (§6). Bunday tashkilotlar soni hisobotda alohida beriladi.
- **Yakuniy host bo'yicha birlik.** Boshqa host'ga yo'naltiradigan sayt o'sha yakuniy host
  bilan bitta birlik hisoblanadi. Preflight'dan keyin takrorlar birlashtiriladi (§7, sabab:
  `duplicate-final-host`). Birlik host'i — yakuniy host.

## 2. Panel (oldingi 15 sayt)

- Oldingi o'lchovning 15 sayti **panel** guruhi. Panel asosiy 100 talik tanlovning
  **ustida**: u sektor kvotalarini egallamaydi va tasodifiy tartibga ta'sir qilmaydi.
- Panel saytlari ikkala to'lqinda ham **preflight natijasidan qat'i nazar** qo'shimcha skan
  qilinadi (bo'ylama taqqoslash uchun). Preflight natijasi va sababi panel uchun ham
  qayd etiladi.
- Tasodifiy tanlovga o'zi tushgan panel sayti **ikkala guruhda ham** hisoblanadi: asosiy
  tahlilda — tasodifiy tanlov a'zosi sifatida, panel tahlilida — panel a'zosi sifatida
  (bitta skan ikkalasiga xizmat qiladi). Bunday kesishmalar soni hisobotda beriladi.
- Panel faqat bo'ylama tahlilda (analysis-plan O6) ishlatiladi; asosiy tahlillarga
  (O1–O5, O7) kirmaydi.
- **Panel manbasi — faqat xom fayllar** (lokal, `research/panel-2026-04/`, git'ga kirmaydi):

  | Fayl | Mazmuni | SHA-256 |
  |---|---|---|
  | `results.json` | eski Sₙ, 2026-04-16: xom sarlavhalar, statuslar, xatolar | `1e8953161b7186d64bd4019d10f624673b57338ef5294657bbcb7782ef40d42d` |
  | `article.odt` | eski Sₓ: securityheaders.com skrinshotlari, 2026-03-22/23 | `06952c75a294596d46ed019cc485c4217c5de05140b1d624ac4defea34ddccf7` |
  | `panel_units.json` | "eski URL → yangi birlik" moslashuvi, P01–P15 kodlari, §4 sektor kodlari (2026-12-21, preflight'dan oldin) | `693ea70656a94aa911da8182ef5c745ad5b6252bf70afe4457e70095913dc468` |

  E'lon qilingan maqoladagi jadval ishlatilmaydi (xom ma'lumot bilan mos kelmaydi).
  Repozitoriyda panel saytlari faqat kod bilan ko'rsatiladi.
- **Panel saytining yangi birligi** §1 qoidalari bo'yicha. Eski o'lchov yagona davlat
  portalidagi tashkilot sahifasini o'lchagan bo'lsa: tashkilotning o'z `.uz` domeni bo'lsa —
  shu domen; bo'lmasa — yakuniy host qoidasi (§1), izoh bilan. Har panel sayti uchun aniq
  "eski URL → yangi birlik" moslashuvi lokal panel faylida qat'iylashtiriladi (preflight'dan
  oldin, xeshi `metadata.json` da).
- Panel saytining sektori §4 mezonlari bo'yicha belgilanadi (E va M mezonlari ham — sayt
  Tranco'da bor-yo'qligidan qat'i nazar).
- securityheaders.com bu tadqiqotda yangi skan qilinmaydi. Eski Sₓ faqat `article.odt`
  skrinshotlaridan, iqtibos sifatida, panel tahlilida ishlatiladi.

## 3. Ro'yxat manbalari (sampling frame)

Har manba tanlov kuni yuklab olinadi; fayl, URL, yuklab olish vaqti (UTC) va SHA-256 lokal
saqlanadi va `metadata.json` ga yoziladi. Manba fayllari git'ga kirmaydi.

| Sektor | Manba | Izoh |
|---|---|---|
| F — fintech | Markaziy bank: tijorat banklari bosh ofislari ro'yxati (`cbu.uz/uz/credit-organizations/banks/head-offices/`) va to'lov tashkilotlari reyestri (`cbu.uz/.../payment-systems/registers/payment-organizations/`) | To'liq rasmiy ro'yxat. Ikki ro'yxat bitta freym sifatida birlashtiriladi; bank va to'lov tashkiloti farqi `subtype` maydonida (lokal) |
| G — davlat | Yagona davlat portalidagi "Davlat tashkilotlari": vazirliklar, qo'mitalar, agentliklar, inspeksiyalar | To'liq rasmiy ro'yxat. Hokimliklar, markazlar, jamg'armalar kirmaydi. Respublika darajasidagi tashkilotlar. Portal sahifasi bo'lgan tashkilotlar — bitta birlik (§1) |
| T — ta'lim | Oliy ta'lim, fan va innovatsiyalar vazirligining "Oliy ta'lim tashkilotlari ro'yxati" | To'liq rasmiy ro'yxat. Davlat, nodavlat va xorijiy OTM filiallari birga |
| E — e-commerce, M — media | Tranco, ro'yxat **ID 29479** (2026-12-19 yaratilgan; Crux, Farsight, Majestic, Radar, Umbrella; 2026-11-20 — 2026-12-19, 30 kun), top-1M | Mashhurlik bo'yicha ro'yxat (§12). §5 qoidalari bo'yicha |

Domen manbada bo'lmasa, u manbadagi havoladan yoki tashkilotning o'z rasmiy sahifasidan
olinadi; aniqlab bo'lmasa — chiqariladi (sabab: `no-domain`).

## 4. Sektor mezonlari

- **F:** Markaziy bank litsenziyasiga ega bank yoki reyestrdagi to'lov tashkiloti.
- **G:** §3 dagi tashkilot turlaridan biri.
- **T:** ro'yxatdagi oliy ta'lim tashkiloti.
- **E:** sayt o'zi tovar yoki xizmat sotadi va saytda savat yoki buyurtma berish imkoniyati
  bor (marketplace ham). Faqat ma'lumot beruvchi kompaniya sayti — E emas.
- **M:** asosiy mazmuni yangilik yoki tahririyat materiali (onlayn nashr, telekanal/radio
  sayti, yangilik agregatori).
- Asosiy tanlovda E va M faqat Tranco'dan olinadi. Panel saytlariga E va M mezonlari
  Tranco'da bor-yo'qligidan qat'i nazar qo'llanadi.
- Boshqa sektor freymiga tegishli tashkilot (bank, OTM, davlat organi) Tranco'dan E/M sifatida
  olinmaydi. Aralash yoki noaniq sayt — `other`, chiqariladi.
- E/M kodlash faqat bosh sahifa mazmuni bo'yicha va **skan natijasini ko'rmasdan** qilinadi.
  Har domen uchun `sector`, `criterion`, `note` yoziladi. Ikkinchi kodlovchi bo'lsa,
  kodlangan domenlarning kamida 20% ini mustaqil kodlaydi; Cohen κ hisobotda beriladi.

## 5. Tranco qoidasi va zaxira

- Freym: ro'yxat 29479 top-1M ichida Public Suffix List bo'yicha `.uz` ostidagi ro'yxatga
  olinadigan domenlar. Tekshiruv (2026-12-20, `publicsuffixlist` 1.1.2.20261114):
  **699 ta** (`uz` 696, `com.uz` 2, `co.uz` 1); top-100k ichida 72 ta. To'liq ro'yxatda
  (4 157 944 domen) — 2 038 ta. Fayllar xeshi: top-1M
  `8b453256869aacf094e59d0b5e8dd5b46190d5631d307213e1d09d401478db8e`, full
  `211f3311aed62b42fa19848ff97c089e44ac083dbff1c0efaee703c6c7206e11`.
- PSL'da yagona davlat portali domeni suffiks emas: Tranco uning subdomenlarini bitta
  domenga birlashtiradi. Davlat saytlari Tranco'dan olinmaydi (§4), shuning uchun bu
  ta'sir qilmaydi.
- Tranco o'rni faqat freymga kirish mezoni; tartib — §6 dagi seed bilan.
- **Zaxira** (faqat top-1M dagi barcha `.uz` domenlar kodlanib, sektorda 20 to'lmasa):
  1. Ikkinchi manba: media uchun — ro'yxatga olingan onlayn OAV reyestri; e-commerce uchun —
     Cloudflare Radar'ning O'zbekiston bo'yicha top domenlari. Mavjudligi, formati va
     litsenziyasi ishlatishdan oldin tekshiriladi va yoziladi; topilmasa — bu qadam
     o'tkazib yuboriladi. Ikkinchi manba ham §6 tartibida (o'z seed'i bilan) ishlatiladi.
  2. Sektor mezonlari yumshatilmaydi; boshqa sektordan sayt olinmaydi.
  3. Shundan keyin ham n < 20 bo'lsa, sektor kichik n bilan qoladi va n hisobotda
     ko'rsatiladi. n < 10 bo'lsa, sektor xulosaviy taqqoslashga kirmaydi, faqat tavsifiy
     ko'rsatiladi.

## 6. Tasodifiy tartib

1. Har sektor freymi normallashtiriladi: kichik harf, IDNA (punycode), `www.` olib tashlanadi,
   takrorlar birlashtiriladi. G freymida rasmiy sayti yagona davlat portali sahifasi bo'lgan
   barcha tashkilotlar bitta yozuvga — portal host'iga — birlashtiriladi (birlashtirilgan
   tashkilotlar soni yoziladi). Keyin alfavit bo'yicha saralanadi.
2. `random.Random(f"{20261220}:{sektor}")` bilan aralashtiriladi (Python `random.shuffle`).
   Python versiyasi `metadata.json` ga yoziladi.
3. Tartib preflight'dan oldin saqlanadi (lokal `order.json`, SHA-256 bilan).

## 7. Preflight, takrorlarni birlashtirish va almashtirmaslik

- Har sektorda faqat tasodifiy tartib bo'yicha (panel bu tartibda yo'q).
- Preflight — bosh sahifaga bitta `GET` (`https://` avval, javob bo'lmasa `http://`),
  5 tagacha redirect, timeout 10 s, Sergak passiv UA bilan.
- Preflight TLS ulanishi Sergak bilan bir xil (rules-v2.4): server RFC 5746 ni qo'llamasa,
  bitta qayta urinish mijoz tomonidagi `OP_LEGACY_SERVER_CONNECT` bilan qilinadi va
  `tls-legacy-renegotiation` belgisi qayd etiladi (sayt chiqarilmaydi).
- **Javob berdi:** yakuniy javob statusi 200–399, yakuniy host `.uz` ostida va javob
  hujjatlashtirilgan challenge sahifasi emas (rules-v2.4 `valid` qoidasi:
  `cf-mitigated: challenge` yoki `x-amzn-waf-action: challenge|captcha`).
- **Takrorlar (barcha sektorlar bo'yicha umumiy):** javob bergan saytning yakuniy host'i
  (`www.` siz) avval tanlangan birlikning host'i bilan bir xil bo'lsa, u tanlanmaydi
  (sabab: `duplicate-final-host`) va tartibdagi keyingi sayt olinadi. Avval tasodifiy
  tartibda kelgani qoladi; sektorlar F, E, G, T, M tartibida ko'rib chiqiladi.
- **Javob bermadi** — sababi yoziladi: `dns`, `connect`, `tls`, `timeout`, `http-4xx`,
  `http-5xx`, `challenge`, `redirect-off-uz`, `redirect-loop`, `opt-out`, `other`.
- Javob bermagan yoki takror sayt **almashtirilmaydi**: u qayd etiladi va tartibdagi keyingi
  sayt olinadi. Har sektor uchun 20 ta javob bergan, takror bo'lmagan sayt to'lganda
  to'xtatiladi.
- Hisobotda har sektor bo'yicha: freym hajmi, ko'rib chiqilgan, mos kelmagan (sababi bilan),
  javob bermagan (sababi bilan), `duplicate-final-host`, opt-out, tanlangan; G uchun
  portal birligiga birlashtirilgan tashkilotlar soni.

## 8. Opt-out

- `/scanner` sahifasi orqali yoki `contact@sergak.dev` ga opt-out so'ragan domen tanlovdan
  chiqariladi (sabab: `opt-out`) va uning o'rni tartib bo'yicha keyingi sayt bilan
  to'ldiriladi. 1-to'lqindan keyin so'ralsa, 2-to'lqinda skan qilinmaydi va uning
  ma'lumotlari tahlildan chiqariladi; bu hol alohida sanaladi. Panel saytiga ham shu qoida.
- Opt-out so'rovlari (sana, domen) lokal saqlanadi; repozitoriyda faqat soni.

## 9. Skan

- **Boshlash shartlari:** (a) `/scanner` sahifasidagi o'lchov tavsifi va opt-out matni
  saytda e'lon qilingan; (b) shu fayl va `analysis-plan.md` commit qilingan; (c) panel
  fayli ("eski URL → yangi birlik") qat'iylashtirilgan; (d) `rules-v2.4` (legacy
  renegotiation, vergulli XFO/XCTO, challenge sahifasi —
  [analysis-plan.md §10](analysis-plan.md#10-metodika-ozgarishi-eski-formula-va-sergak-v2))
  testlari bilan commit qilingan; (e) `studies/uz100/` maxfiylik tekshiruvi qo'shilgan;
  (f) saqlashdan oldin sessiya/token qiymatlarini yashirish (Sergak va Observatory)
  testlari bilan tatbiq etilgan (§13, 2026-12-20).
  Ikkala to'lqin bir xil `RULES_VERSION` bilan o'tadi.
- **Skan qilinadiganlar:** asosiy tanlovning 100 sayti va panelning 15 sayti (kesishma bir
  marta skan qilinadi).
- **Sergak:** faqat `sergak passive <url> --research --vantage <joy> --sector <kod> --json`.
  Saytlar ketma-ket; bir host'ga kamida 1 s oraliq (`HostRateLimiter`); saytlar orasida
  10 s + tasodifiy 0–5 s pauza; to'liq bo'lmagan natija ko'pi bilan 3 marta qayta
  urinadi, har urinish jurnalga yoziladi.
- **Observatory (Sₓ):** `npx @mdn/mdn-http-observatory@1.7.2 <host>`,
  `RETRIEVER_USER_AGENT="Sergak-research (+https://sergak.dev/scanner; contact@sergak.dev) mdn-http-observatory/1.7.2"`.
  Har sayt uchun Sergak skanidan keyin, o'sha to'lqinda. JSON natija (`scan.grade`,
  `scan.score`, `scan.algorithmVersion`, `tests`) `scripts/survey_observatory.py::sanitize()`
  dan o'tib saqlanadi (sessiya/token qiymatlari yashiriladi, baholash maydonlari
  o'zgarmaydi; §13, 2026-12-20).
- **Ikki to'lqin:** bir xil tanlov, bir xil tartib; 2-to'lqin 1-to'lqin tugaganidan
  kamida 24 soat keyin boshlanadi. 2-to'lqinda javob bermagan sayt almashtirilmaydi,
  sababi bilan qayd etiladi.

## 10. Qayd etiladigan metadata

Har to'lqin uchun `metadata.json`: boshlanish va tugash vaqti (UTC), `sergak` versiyasi,
`RULES_VERSION`, git commit, to'liq Sergak UA satri, Observatory paket versiyasi va
`algorithmVersion`, Node va Python versiyalari, `publicsuffixlist` versiyasi, seed, manba
fayllari, `order.json` va panel fayli xeshlari, vantage (shahar), provayder,
IPv6 bor-yo'qligi, resolver, canary natijalari. IP manzillar repozitoriyga yozilmaydi.

## 11. Maxfiylik va nomlash

- Domen nomlari bilan xom natijalar, freymlar, tartib, preflight jurnali, panel fayli va
  "kod ↔ domen" kaliti faqat lokal saqlanadi (gitignored).
- Repozitoriyga faqat anonim jadval kiradi: kod (`F1`, `E1`, `G1`, `T1`, `M1`, …; panel
  uchun alohida kodlar), sektor, ballar va nazoratlar holati. Kodlar tasodifiy beriladi
  (reyting tartibida emas) va ikkala to'lqinda bir xil. Qayta tanib olishga yordam
  beradigan maydonlar (Tranco o'rni, tashkilot turi yoki hajmi, `subtype`) repozitoriyga
  yozilmaydi.
- Domenli fayllar `research/` ostida (`.gitignore` ushlaydi). `scripts/review_privacy.py`
  panel `results.json` nusxasini ruxsat etilmagan hostname'lar bilan rad etishi tekshirildi
  (2026-12-20). CI `studies/` ni ham (Markdown, CSV va boshqa matn fayllari) tekshiradi
  (`review_privacy.py --text`, 8a0823d; DECISIONS 104). Shu sababli bu hujjatda ham
  tadqiqot saytlarining domenlari yozilmaydi.
- **Ochiq nomlash qoidasi (muallif tasdiqlagan):** sayt nomi faqat **ikkala to'lqinda ham
  E ≥ 80 va `is_theater` = yo'q** bo'lsa ochiq yozilishi mumkin. Qolganlari — faqat kod.
  Davlat saytlariga ham shu qoida.
- Past natijali saytlarga nashrdan oldin `/scanner#oshkor-qilish` tartibi bo'yicha xabar
  beriladi. **→ Bajarilmadi: §13 (2026-12-22).**

## 12. Tanlov cheklovlari

- **Freymlar har xil turda.** F, G, T — to'liq rasmiy ro'yxatlar (tashkilot ro'yxatda bo'lsa,
  mashhurligidan qat'i nazar freymga kiradi); E, M — Tranco, ya'ni **mashhurlik** bo'yicha
  ro'yxat (faqat yetarlicha trafikli saytlar). Shuning uchun sektorlar orasidagi farqlar
  qisman mashhurlik farqi bo'lishi mumkin: mashhur saytlar xavfsizlikka ko'proq resurs
  ajratishi yoki CDN/WAF orqali xizmat ko'rsatishi mumkin. Natijalar shu cheklov bilan
  talqin qilinadi (analysis-plan §12).
- Yagona davlat portalidagi tashkilotlar bitta birlik: G sektori natijasi alohida domenli
  davlat saytlarini va portalni ifodalaydi, portal ichidagi tashkilotlar sonini emas.
- Bitta vantage, bitta kun (har to'lqin): mintaqaviy CDN yoki geo-bloklash farqlari
  qamralmaydi.
- T freymi manbasi (OTM ro'yxati) ro'yxatning yangilangan sanasini ko'rsatmaydi (na
  sahifada, na u foydalanadigan API javobida; 2026-12-21 tekshirildi). Freym holati faqat
  yuklab olingan vaqt (`sources.json`) bilan aniqlanadi; ro'yxatdagi kechikish (yangi
  yoki yopilgan tashkilotlar) baholanmaydi.
- **Bitta vantage va tarmoq uzilishlari.** O'lchov bitta vantage'dan (bitta shahar, bitta
  provayder, uy tarmog'i) o'tkazildi. Ikkala to'lqinda ham qisqa DNS uzilishi bo'ldi (§13,
  2026-12-22); canary qoidasi to'lqinni to'xtatgani uchun uzilish paytidagi natija
  yozilmadi, lekin uzilish oldidan yozilgan natijalarga ta'siri aniqlanmagan. Bitta
  nuqtadan o'lchash tarmoqqa bog'liq farqlarni (resolver, yo'nalish, mintaqaviy CDN,
  vaqtinchalik uzilishlar) to'liq istisno qilmaydi.

## 13. Protokoldan chetga chiqishlar

- **2026-12-20: maxfiylik aniqligi.** Observatory natijasidagi `scan.responseHeaders`
  dagi `set-cookie` qiymatlari diskka yozilishidan oldin Sergak'dagi `redact()` bilan
  yashiriladi (`nomi=<yashirildi>; atributlar`); baho, ball va `tests` o'zgarmaydi
  (`/scanner` sahifasidagi "cookie qiymatlarini saqlamaydi" va'dasi shunga tayanadi).
  §9 boshlash shartlariga **(f)** qo'shildi: shu yashirish run skriptida testlari bilan
  tatbiq etilgan.
- **2026-12-20: opt-out aniqligi** (§8). Opt-out qilingan domen bo'yicha to'plangan barcha
  natijalar (xom skanlar, Observatory JSON, preflight yozuvlari, tahlil jadvallari) run
  skripti tomonidan haqiqatan o'chiriladi, "tahlildan chiqarish" bilan cheklanmaydi.
  Opt-out so'rovining o'zi (sana, domen) lokal saqlanadi; repozitoriyda faqat soni.
- **2026-12-20: kengaytirilgan yashirish** (§11, boshlash sharti (f) ga kiradi). Ikkala
  vositada ham saqlashdan oldin token/sessiya nomli javob sarlavhalari (masalan,
  `X-CSRF-Token`, `X-XSRF-Token`) qiymati va URL'lardagi sessiya parametrlari
  (`;jsessionid=`, `sid=`, `token=` kabi; `Location`, redirect zanjiri, Observatory
  `route`/`destination`) qiymati yashiriladi; baholash o'zgarmaydi (DECISIONS 105).
- **2026-12-21: panel_units.json xeshi qotirildi (preflight'dan oldin).** §2 jadvaliga
  qo'shildi. Fayl §4 sektor kodlarini ham o'z ichiga oladi (bosh sahifalar bo'yicha, skan
  natijasini ko'rmasdan): E 3, F 3, G 2, T 2, M 3, `other` 2. F/G/T panel saytlarining
  rasmiy freymda borligi freymlar yuklanganda avtomatik tekshiriladi (natija alohida lokal
  faylda, panel fayli o'zgarmaydi); topilmasa sektor o'zgarishi shu bo'limga yoziladi.
- **2026-12-21: §11 matni yangilandi.** "skandan oldin `studies/uz100/` ni tekshiradigan
  qadam qo'shiladi" jumlasi eskirgan edi: qadam 8a0823d da qo'shilgan (boshlash sharti (e)).
- **2026-12-21: E/M tartibi (§6, §7 aniqligi).** E va M umumiy Tranco freymidan olinadi,
  sektori kodlashdan oldin noma'lum. EM freymi bitta tartibda
  `random.Random("20261220:EM")` bilan aralashtiriladi; domenlar shu tartibda kodlanadi;
  E va M saytlari shu tartibdagi o'rni bo'yicha o'z sektoriga tanlanadi (§7). F va T — o'z
  seed'i bilan, §6 bo'yicha.
- **2026-12-21: E/M kodlash partiyalar bilan** (§4, §7). EM tartibidagi birinchi 150 domen
  kodlanadi, keyin preflight qilinadi; biror sektorda (E yoki M) 20 ta to'lmasa — tartibdagi
  keyingi partiya (50 tadan) kodlanadi va preflight qilinadi. Preflight natijasini
  ko'rgandan keyin avval berilgan kodlar o'zgartirilmaydi.
- **2026-12-21: ikkinchi kodlovchi har partiyada** (§4 "kamida 20%"). Har E/M kodlash
  partiyasidan (F/G/T freymidagi, oldindan `other` qilingan domenlardan tashqari) ceil(20%)
  domen tasodifiy tanlanadi: 1-partiya seed `"20261220:coder2"`, keyingilari
  `"20261220:coder2:<partiya raqami>"`. Tanlov asosiy kodlovchining kodlariga bog'liq emas,
  oldingi partiyalar tanlovi o'zgarmaydi; ikkinchi kodlovchi asosiy kodlarni ko'rmaydi.
  Cohen κ barcha partiyalar bo'yicha birgalikda hisoblanadi.
- **2026-12-21: kodlashda ochilmagan sayt** (§4). E/M kodlashda bosh sahifasi brauzerda
  ochilmagan domen (ulanib bo'lmadi) mazmuni bo'yicha kodlanmaydi va E/M dan chiqariladi:
  `coding.csv` da `sector = other`, `criterion = "ochilmadi"`. Qator tartibda qoladi (tartib
  o'zgarmaydi), preflight u domenni so'ramaydi; soni hisobotda alohida beriladi.
  1-partiyada: 25 ta.
- **2026-12-21: Observatory lokal o'rnatmadan** (§9). `npx @mdn/mdn-http-observatory@1.7.2`
  o'rniga o'sha 1.7.2 versiya `tools/observatory/` da lockfile bilan o'rnatilgan
  (`package-lock.json` SHA-256 `9121e2bea1d180c65111809c975c99b09e5782b1e8eb202fa9eda197c15febb0`)
  va uning CLI'si ishlatiladi: har ishga tushirishda paket qayta yuklanmaydi, bog'liqliklar
  va CA to'plami qotgan. Buyruq argumenti va `RETRIEVER_USER_AGENT` §9 dagidek. Run skripti:
  `scripts/survey_run.py`; Sergak'ning o'z research pauzasi (`batch_pause` 5 s + 0–1 s)
  qayta urinishlar orasida ham qo'llanadi.
- **2026-12-21: Observatory qayta urinish qoidasi** (§9, umumiy). Observatory xato
  qaytarsa (natija yo'q yoki sanitize tekshiruvidan o'tmasa), Sergak kabi ko'pi bilan 3 marta
  qayta urinadi (urinishlar orasida 10 s); har urinish (vaqt, chiqish kodi, xato matni)
  jurnalga yoziladi. Hamma urinish muvaffaqiyatsiz bo'lsa, birlik O5 dan chiqariladi va
  sababi hisobotda beriladi. 1-to'lqinda qoida skan tugagandan keyin bitta birlikka (M,
  Observatory "site seems to be down") qo'llandi — ballarga qaramasdan; birinchi urinish
  limitga kiradi. 2-to'lqinda avtomatik. Skan tugagandan keyin qolgan birliklar uchun:
  `scripts/survey_run.py <dir> --wave N --retry-observatory` — faqat Observatory'si
  muvaffaqiyatsiz birliklarni qayta uradi, yangilangan yozuv `progress.jsonl` oxiriga
  qo'shiladi (oxirgisi amal qiladi), har ishga tushirish `metadata.json` dagi
  `observatory_retries` ga yoziladi.
- **2026-12-21: Observatory natijasi muvaffaqiyatli hisoblanish mezoni (sanitize mezoni)**
  (§9, qayta urinish qoidasi shunga tayanadi). Urinish faqat quyidagi shakliy shartlarning
  hammasi bajarilsa muvaffaqiyatli (`scripts/survey_run.py::observatory_once`,
  `check_sanitized`):
  1. CLI chiqish kodi 0;
  2. stdout JSON obyekt va unda `scan` kaliti bor;
  3. `sanitize()` dan keyin `scan.responseHeaders` dagi har bir `set-cookie` qiymati
     yashirilgan (`nomi=<yashirildi>`): yashirilmagan qiymat soni 0;
  4. `sanitize()` idempotent: tozalangan natijaga qayta qo'llanganda o'zgarmaydi.

  Shartlarning **hech biri baho, ball, `tests` natijasi yoki `algorithmVersion` qiymatiga
  bog'liq emas**: ular faqat qayd etiladi. Baho yoki ball yo'qligi ham urinishni
  muvaffaqiyatsiz qilmaydi. Shartlar bajarilmasa natija diskka yozilmaydi va qayta urinish
  qoidasi qo'llanadi.
- **2026-12-21: 1-to'lqindagi DNS uzilishi auditi** (faqat faktlar; choralar keyin hal
  qilinadi, ball hisoblanmagan). Jurnaldagi chegara: 09:40:10 UTC da uchala canary DNS
  xatosi bilan yiqildi va sessiya to'xtadi; oldingi muvaffaqiyatli canary 09:39:56,
  2-sessiya 09:41:29 da boshlandi, keyingi muvaffaqiyatli canary 09:41:36. Boshqa barcha
  urinishlarda canary'lar muvaffaqiyatli. To'xtagan urinishdagi birlik 09:41:36 da qayta
  skan qilindi (to'liq); hech bir birlikning yakuniy natijasi uzilish oynasidan olinmagan.
  - Yakuniy natijalarda (`pool.jsonl`, 91 yozuv) DNS dalillarining barcha statuslari
    (A, AAAA, MX, SPF, DMARC, CAA, SPF ichki so'rovlari) `ok` yoki `none`, xato yo'q;
    hammasida `reliable = true`.
  - Barcha urinishlarda DNS bilan bog'liq `not_measured` 2 birlikda, ikkalasi oynadan
    tashqarida va canary'lar muvaffaqiyatli bo'lgan paytda: 09:35 da bitta birlikda SPF
    ichki so'rovi (nameserver javob bermadi) — qayta urinishda to'liq; 09:49–09:50 da
    bitta birlikda SPF so'rovi 4 urinishning hammasida vaqt tugadi — yakuniy natija
    to'liq emas (`spf` o'lchanmagan), shuning uchun `pool.jsonl` ga yozilmagan.
  - Keng oyna (09:30:00–09:55:00; 57 birlik) va tashqarisi (35 birlik) ulushlari:
    DMARC `missing` 19/57 va 6/35; SPF `missing` 7/57 va 4/35; CAA `missing` 54/57 va
    35/35; TLS sertifikati `ok` 52/57 va 35/35; `http_tls_verified = false` 3/57 va 0/35;
    to'liq natija 56/57 va 35/35; Observatory muvaffaqiyatli 57/57 va 35/35. Oynalar
    sektor tarkibi bo'yicha farq qiladi, shuning uchun bu farqlar DNS uzilishiga
    bog'lanmaydi.
- **2026-12-22: 1-to'lqinda Sergak natijasi yo'q birlik** (ballarga qaramasdan). Panel
  birligi P08 (sektor `other`, asosiy tanlovda emas): 09:49–09:50 UTC da SPF so'rovida
  4 urinishning hammasida vaqt tugadi, yakuniy natija to'liq emas. To'liq bo'lmagan skan
  research pool'ga yozilmaydi (`sergak/research.py:98`, dizayn bo'yicha), shuning uchun
  bu birlikda 1-to'lqin Sergak natijasi yo'q; Observatory natijasi bor. Birlik qayta skan
  qilinmaydi.
- **2026-12-22: mavjud birliklar bilan tahlil qoidasi** (`analysis-plan.md` ga umumiy).
  Har to'lqin o'zida mavjud birliklar bilan alohida tahlil qilinadi. Birlik biror
  to'lqinda (Sergak yoki Observatory natijasi) yo'q bo'lsa, u shu natijani talab qiladigan
  juftlangan tahlillardan — to'lqinlararo va Sergak–Observatory — chiqariladi. Chiqarilgan
  birliklar soni sababi bilan hisobotda beriladi.
- **2026-12-22: DNS uzilishi bo'yicha sezgirlik tekshiruvi.** 1-to'lqindagi quyidagi
  birliklar 2-to'lqin natijalari bilan solishtiriladi: uzilishdan oldingi oxirgi
  muvaffaqiyatli canary bilan skan qilingan M birligi (09:39:56 UTC); uzilishda to'xtagan
  va 09:41:36 da qayta skan qilingan M birligi; 1-to'lqinda `http_tls_verified = false`
  bo'lgan 3 birlik (hammasi T). Bu faqat barqarorlik qaydi: natijasi hisobotda alohida
  beriladi, 1-to'lqin ma'lumotlari o'zgartirilmaydi va birliklar tahlildan chiqarilmaydi.
- **2026-12-22: sanitize xatosi qayta urinish qoidasiga kiradi** (§9, sanitize mezoni).
  `sanitize()` kutilmagan `set-cookie` turini (satr ham, ro'yxat ham emas) uchratsa,
  `scripts/survey_run.py::observatory_once` buni ushlaydi va urinishni sanitize
  muvaffaqiyatsizligi deb jurnalga yozadi (vaqt, chiqish kodi, xato matni); skript
  to'xtamaydi va Observatory qayta urinish qoidasi qo'llanadi. Avval bu holatda skript
  urinishni yozmasdan to'xtardi; 1-to'lqinda bu holat uchramagan. O'lchov qiymatlari va
  boshqa mantiq o'zgarmagan. Test:
  `tests/test_survey_run.py::test_unexpected_set_cookie_type_is_a_logged_failure_and_retried`.
- **2026-12-22: to'lqinlar o'tkazilishi — tarmoq uzilishi bilan ikki sessiyada** (§9, §10).
  Ikkala to'lqinda ham vantage tarmog'ida qisqa DNS uzilishi bo'ldi (1-to'lqin 2026-12-21
  09:40:10 UTC, 2-to'lqin 2026-12-22 10:18:44 UTC): uchala canary bir vaqtda muvaffaqiyatsiz,
  to'lqin canary qoidasi bo'yicha to'xtatildi. O'sha paytda skan qilinayotgan birlik natijasi
  yozilmadi va davom ettirishda qayta skan qilindi; tugagan birliklar qayta skan qilinmadi.
  Har to'lqin ikki sessiyada, ikkalasi `metadata.json` da (to'xtash sababi bilan). 2-to'lqin
  1-to'lqin tugaganidan 24 soatdan keyin boshlandi (09:58:10 UTC), `uz100-protocol-v1.2` bo'yicha:
  teg bilan `sergak/` va uz100 skriptlari farqsiz, versiyalar va tanlov xeshlari 1-to'lqindagidek.
  To'liqlik (ikkala to'lqinda bir xil): asosiy 81/81 to'liq va `valid`; panel — P03
  `valid = false` (challenge), P08 to'liq emas (`spf`); Observatory 92/92 (1-to'lqinda bitta
  birlik qayta urinishda). Takrorlangan qisqa DNS uzilishlari — vantage cheklovi (§12).
- **2026-12-22: xom ma'lumot arxivi.** Ikkala to'lqinning lokal xom fayllari (freymlar,
  tartib, kodlash, preflight, ikkala to'lqin, manbalar, panel kaliti) bitta arxivda,
  repozitoriydan tashqarida saqlanadi (domenlar bor). `uz100-data-2026-12.tar.xz`
  SHA-256 `b7d5cacc71f50cf4008f47577531b9957d67f09a4a5637354daa178a88fd73c9`
  (2026-12-22; ichidagi har fayl xeshi arxivdagi manifest bilan tekshirilgan).
- **2026-12-22: o'lchov muhitida `sergak-active` plagini.** 2-to'lqin o'lchovi o'tkazilgan
  lokal `.venv` da `sergak-active` 0.13.0 o'rnatilgan edi (editable; `.venv` ga birinchi
  o'rnatilishi 2026-12-21 16:48 UTC, 1-to'lqin tugaganidan keyin). 1-to'lqin paytida plagin
  `.venv` da bo'lmagan: shu `.venv` da to'lqindan oldin (09:15), to'xtash oralig'ida (09:41) va
  keyin (09:55 UTC) to'liq testlar o'tgan, ular orasida muhitda aktiv check bo'lsa yiqiladigan
  API ishga tushish himoyasi testlari ham bor. Passiv buyruq aktiv check'larni ishga
  tushirmaydi va ularning so'rovlarini yubormaydi: `sergak passive` → `Engine()` faqat
  `Phase.PASSIVE` bilan (`sergak/engine.py:272`, `sergak/cli.py:128-130`); dalil faqat yadro
  kollektorlari bilan yig'iladi (`sergak/engine.py:338-366`); baholashda check'lar bosqich
  bo'yicha filtrlanadi (`sergak/engine.py:280`). Aktiv so'rovlar faqat `sergak active`
  buyrug'idagi `run_active` orqali yuboriladi (`sergak/cli.py:251-262`); plagin modullari
  import paytida tarmoqqa murojaat qilmaydi. Ikkala to'lqin hisobotlarida bir xil 17 ta passiv
  check, aktiv check yo'q. 2-to'lqin oldi tekshiruvida o'rnatilgan plaginlar ro'yxatga
  kirmagan edi. Keyingi o'lchovlar plaginsiz venv'da o'tkaziladi va oldingi tekshiruvga
  o'rnatilgan plaginlar ro'yxati ham kiradi.
- **2026-12-22: §11 dagi xabar berish qoidasi bajarilmadi (muallif qarori).** §11 da
  (`uz100-protocol-v1`) "Past natijali saytlarga nashrdan oldin `/scanner#oshkor-qilish`
  tartibi bo'yicha xabar beriladi" deyilgan edi. Muallif 2026-12-22 da, ikkala to'lqindan
  keyin, saytlarga individual xabar yubormaslikka qaror qildi. Sabab: natijalar anonim nashr
  qilinadi (§11: kod bilan; nomi faqat ochiq nomlash qoidasi bajarilsa); faqat ochiq
  ko'rinadigan sozlamalar o'lchangan (HTTP sarlavhalari, TLS, DNS yozuvlari). **Qaror
  o'lchovdan keyin qabul qilingan** — oldindan ro'yxatga olingan qoidadan chetga chiqish.
  Shu sababli `/scanner` da faqat xabar beriladigan saytlar uchun va'da qilingan
  `GET /.well-known/security.txt` so'rovi ham hech bir saytga yuborilmagan (uz100
  skriptlarida bunday so'rov yo'q). `/scanner#oshkor-qilish` shu sanada yangilandi:
  individual xabar yuborilmaydi, sayt egasi o'z natijasini contact@sergak.dev orqali so'rashi
  mumkin. Natija faqat saytning o'z domenidagi manzilga yoki uning `security.txt` faylida
  yoxud saytida ko'rsatilgan rasmiy aloqa manziliga yuboriladi. Opt-out tartibi o'zgarmagan.
- **2026-12-22: ikkinchi kodlovchi ishlatilmadi; Cohen κ hisoblanmadi** (§4; §13 "ikkinchi
  kodlovchi har partiyada", 2026-12-21). Rejadagi ikkinchi mustaqil kodlash bajarilmadi:
  ikkinchi kodlovchi uchun tasodifiy tanlangan 36 ta E/M domeni kodlanmagan. E/M sektor
  kodlashini bitta tadqiqotchi (muallif) bajardi. Shu sababli §4 dagi Cohen κ hisoblanmadi
  va hisobotda berilmaydi; E/M sektor tayinlanishining kodlovchilararo ishonchliligi
  tekshirilmagan va bu natijalar talqinida cheklov sifatida aytiladi. Tanlov, kodlar va
  o'lchov o'zgarmagan.
- **2026-12-22: `uz100-protocol-v1.2` dagi to'rt yozuv sanasi haqida izoh.** Yuqoridagi
  "1-to'lqinda Sergak natijasi yo'q birlik", "mavjud birliklar bilan tahlil qoidasi", "DNS
  uzilishi bo'yicha sezgirlik tekshiruvi" va "sanitize xatosi qayta urinish qoidasiga
  kiradi" yozuvlari "2026-12-22" sanasi bilan yozilgan, lekin ular `f9334eb` commit'ida
  (tag `uz100-protocol-v1.2`) **2026-12-21 17:26 UTC** (Toshkent vaqti 22:26) da qayd
  etilgan: 1-to'lqindan keyin, 2-to'lqin boshlanishidan (2026-12-22 09:58 UTC) oldin.
  To'g'ri sana — 2026-12-21. Asl yozuvlar o'zgartirilmagan.
- **2026-12-22: davlat portali natijasi alohida berilmaydi** (§1, §11). G sektorida
  yagona davlat portali bitta birlik (§1); G da n = 1 va bu birlik portalning o'zi. Shuning
  uchun §11 bo'yicha kod berilgan taqdirda ham uning natijasi kodidan yoki G sektori
  natijasidan tanib olinadi. Portal natijasi anonim jadvalda alohida qator sifatida ham,
  G sektori bo'yicha ham berilmaydi; u faqat 81 saytlik umumiy jamlangan ko'rsatkichlarga
  kiradi. **Qoida o'lchov va tahlildan keyin, portal ballari ko'rilgandan so'ng qabul
  qilingan.** Tanlov va o'lchov o'zgarmagan.
