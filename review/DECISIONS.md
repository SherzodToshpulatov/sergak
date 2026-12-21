# Sergak — qarorlar jurnali (rules-v2.0 → rules-v2.1 → rules-v2.2)

Holat: 2026-10-17. `rules-v2.0` tegida 346 ta test; joriy ish nusxasida yadro 489 ta,
sergak-api 94 ta (Postgres migratsiya testi va git tarixisiz checkout'da invariant
testlari o'tkaziladi) — hammasi o'tadi (`.venv/bin/pytest`). Asl `tests/test_core.py`
(66 ta test) sessiya davomida o'zgartirilmagan. Yadro versiyasi 0.2.0.

**Qoidalar invarianti** (45, 50, 54, 56-bandlar): `pytest` o'tadi; `review/` dagi barcha
findings'ning va sintetik korpus (`tests/corpus/`) natijalarining status/q qiymatlari
`sergak.RULES_BASELINE` (`rules-v2.2`) bilan bir xil — tekshiruv: `python scripts/check_rules_invariant.py`. Check'lar kodi faqat matn (sabab) bo'yicha
o'zgarishi mumkin. Ataylab o'zgartirilgan holatlar: `rules-v2.0` → `rules-v2.1` — 54-band,
`rules-v2.1` → `rules-v2.2` — 56-band (saqlangan `review/` dalili bo'yicha farq yo'q).
Teglar: push qilingan qoidalar tegi ko'chirilmaydi (57-band).

Hisobot JSON sxemasi: `schema_version = 2` (Sergak 0.2.0; 0 va 1 ham o'qiladi). Ballash profillari: `sergak-v2` (asosiy),
`sergak-v1`.

Bog'liqliklar (`.venv`, skan dalilida `evidence.toolchain` sifatida ham yoziladi):
httpx 0.28.1, dnspython 2.9.0, cryptography 50.0.2, publicsuffixlist 1.1.0.20261017,
certifi 2026.7.22; Python < 3.11 uchun tomli.

---

## (a) DMARC: p / sp / pct → q

Qoida (`sergak/checks/email.py`, `DMARCCheck`): **reject** (har qanday pct) → 1;
**quarantine** pct=100 → 1; **quarantine** 0<pct<100 → 0.5; **quarantine** pct=0 → 0;
**none** → 0.
Asos: quarantine va reject — ikkalasi ham majburiy qo'llash; RFC 7489 §6.6.4 bo'yicha
pct ga tushmagan xatlarga bir pog'ona past siyosat qo'llanadi: reject → quarantine
(baribir majburiy), quarantine → none (bir qismi himoyasiz; pct=0 da — hammasi).

| yozuv joyi | p | sp | pct | holat | q | testlar |
|---|---|---|---|---|---|---|
| o'z domeni | reject | — | 100 (standart) | OK | 1.0 | `test_tls_dns.py::test_dmarc[v=DMARC1; p=reject; rua=mailto:d@t.uz-1.0]` |
| o'z domeni | reject | — | 50 | OK | 1.0 | `test_dmarc[v=DMARC1; p=reject; pct=50-1.0]` |
| o'z domeni | reject | — | 0 | OK | 1.0 | `test_dmarc[v=DMARC1; p=reject; pct=0-1.0]` |
| o'z domeni | quarantine | — | 100 (standart) | OK | 1.0 | `test_dmarc[v=DMARC1; p=quarantine-1.0]`, `test_dmarc[v=DMARC1; p=quarantine; pct=100-1.0]` |
| o'z domeni | quarantine | — | 99 | MISCONFIGURED | 0.5 | `test_dmarc[v=DMARC1; p=quarantine; pct=99-0.5]` |
| o'z domeni | quarantine | — | 1 | MISCONFIGURED | 0.5 | `test_dmarc[v=DMARC1; p=quarantine; pct=1-0.5]` |
| o'z domeni | quarantine | — | 0 | MISCONFIGURED | 0.0 | `test_dmarc[v=DMARC1; p=quarantine; pct=0-0.0]` (amalda p=none) |
| o'z domeni | none | — | 100 / 50 | MISCONFIGURED | 0.0 | `test_dmarc[v=DMARC1; p=none; rua=mailto:d@t.uz-0.0]`, `test_dmarc[v=DMARC1; p=none; pct=50-0.0]` |
| o'z domeni | reject | none | 100 | OK | 1.0 | `test_dmarc[v=DMARC1; p=reject; sp=none-1.0]` (o'z domenida sp= e'tiborsiz) |
| o'z domeni | none | reject | 10 | MISCONFIGURED | 0.0 | `test_dmarc[v=DMARC1; p=none; sp=reject; pct=10-0.0]` (real .uz saytida uchragan shakl) |
| asosiy domendan meros | reject | none | — | MISCONFIGURED | 0.0 | `test_measurement.py::test_subdomain_uses_org_dmarc_sp_and_records_inherited_from` (gov.uz → my.gov.uz, `inherited_from="gov.uz"`), `test_tls_dns.py::test_dmarc_inherited_uses_sp`, `test_tls_dns.py::test_dns_collector_full_walk` |
| asosiy domendan meros | reject | yo'q | — | OK | 1.0 | `test_measurement.py::test_subdomain_without_sp_uses_p`, `test_tls_dns.py::test_dmarc_inherited_uses_sp` |
| — | p yo'q | — | — | MISCONFIGURED | 0.0 | `test_dmarc[v=DMARC1; rua=mailto:d@t.uz-0.0]` |
| — | yaroqsiz (`block`) | — | — | MISCONFIGURED | 0.0 | `test_dmarc[v=DMARC1; p=block-0.0]` |
| bir nechta `v=DMARC1` yozuvi | | | | MISCONFIGURED | 0.0 | `test_dmarc_multiple_records_ignored` |
| yozuv yo'q (o'zida ham, asosiy domenda ham) | | | | MISSING | 0 | `test_dmarc_missing`, `test_measurement.py::test_no_dmarc_anywhere_has_no_inherited_from` |
| so'rov xatosi (qayta urinishdan keyin) | | | | NOT_MEASURED | — | `test_measurement.py::test_dns_two_timeouts_not_measured`, `test_measurement.py::test_org_dmarc_query_error_is_not_measured` |
| resolver ishonchsiz | | | | NOT_MEASURED | — | `test_tls_dns.py::test_broken_resolver_makes_dns_checks_unmeasured` |

Asosiy domen PSL bo'yicha aniqlanadi: `test_tls_dns.py::test_org_domain[...]`,
`test_tls_dns.py::test_dmarc_and_caa_stop_at_psl_org_domain[...]` (example.co.uz,
example.com.uz). Xom yozuv `evidence.dns.dmarc.records` va `findings[].observed` da
saqlanadi (`test_subdomain_uses_org_dmarc_sp_and_records_inherited_from`).
`inherited_from` faqat yozuv asosiy domendan haqiqatan olinganda to'ldiriladi.

---

## (b) NOT_MEASURED, complete va qayta urinish

**Tamoyil:** o'lchash xatosi xavfsizlik xatosi sifatida baholanmaydi.

Holatlar (`sergak/checks/base.py`): `OK`, `MISCONFIGURED`, `MISSING`,
`NOT_APPLICABLE` (saytga taalluqli emas), `NOT_MEASURED` (o'lchab bo'lmadi).
`NOT_APPLICABLE` va `NOT_MEASURED` ikkalasi ham P/E maxrajiga kirmaydi; sergak-v1 da
`NOT_MEASURED` "yo'q" deb hisoblanmaydi (`NominalScore.not_measured`).

**NOT_MEASURED bo'ladigan holatlar:**

| sabab | qaysi check'lar |
|---|---|
| TLS dalili yo'q (eski dalil) yoki TLS kollektori xatosi (qayta urinishdan keyin ham) | `tls_cert`, `tls_protocol`; lekin HTTP kollektori sertifikat xatosini ko'rgan bo'lsa (kod 20/2/21 dan boshqa), `tls_cert` = 0 (xato HTTP dalilida isbotlangan) |
| TLS oraliq proksi gumoni (issuer'da inspeksiya mahsuloti nomi) | `tls_cert`, `tls_protocol` |
| handshake protokoldan boshqa sabab bilan muvaffaqiyatsiz | `tls_cert`, `tls_protocol` |
| "unable to get local issuer" (kod 2/20/21) va AIA o'lchanmagan (TLS kollektori yo'q, AIA tarmoq xatosi) | `tls_cert`, `hsts` (brauzer HSTS'ni qabul qilishi noma'lum) |
| DNS dalili yo'q / resolver ishonchsiz (saytning A/AAAA yozuvi topilmadi) / kollektor xatosi | `spf`, `dmarc`, `caa` |
| aniq so'rov xatosi (timeout, SERVFAIL — qayta urinishdan keyin) | shu yozuvga bog'liq check |
| SPF include/redirect yozuvini yoki a/mx/exists manzilini (void lookup) so'rashda xato | `spf` |

**complete:** `Report.complete = False` ⇔ kamida bitta check `NOT_MEASURED`.
`valid` dan mustaqil. complete=False hisobot CLI'da ogohlantirish bilan ko'rsatiladi,
`--research` rejimida hovuzga **yozilmaydi** (chiqish kodi 4).

**Canary** (research rejimi, skan oldidan): `sergak.toml` dagi `[research] canaries`
(standart: www.google.com, www.wikipedia.org, www.digicert.com) ga tekshiruvli TLS
ulanishi. Birortasi tasdiqlanmasa (sertifikat xatosi, issuer'da inspeksiya mahsuloti,
tarmoq xatosi) — research skani **boshlanmaydi** (chiqish kodi 5), har bir yiqilgan
canary uchun sabab va issuer chiqariladi. Testlar: `tests/test_canary.py`.

**Qayta urinish** (`sergak/collectors/retry.py`): bitta qayta urinish (jami 2 urinish),
faqat vaqtinchalik xatoda. Har bir urinish `RequestLog` sifatida yoziladi; muvaffaqiyatsiz
urinishda `error` maydoni to'ladi. Har bir urinishdan oldin netguard qayta chaqiriladi.

| xato | qayta urinish | natija ikki marta muvaffaqiyatsiz bo'lsa |
|---|---|---|
| `ConnectionResetError`, `ConnectionAbortedError`, `BrokenPipeError`, `TimeoutError` | **ha** | NOT_MEASURED (HTTP'da — skan xato bilan tugaydi) |
| `ssl.SSLEOFError` (handshake paytida ulanish yopildi) | **ha** | NOT_MEASURED |
| httpx: `TimeoutException`, `ReadError`, `WriteError`, `RemoteProtocolError`; sababi yuqoridagilardan biri bo'lgan `ConnectError` | **ha** | — |
| DNS: `dns.exception.Timeout`, `NoNameservers` (SERVFAIL) | **ha** | so'rov `status: "error"` → NOT_MEASURED |
| sertifikat xatosi (`SSLCertVerificationError`) | **yo'q** | bu saytning holati: tekshiruvsiz qayta so'rov (HTTP) / ikkinchi handshake (TLS) |
| protokol xatosi (`UNSUPPORTED_PROTOCOL` va h.k.) | **yo'q** | `tls_protocol` = 0 |
| `ConnectionRefusedError`, DNS'da host topilmadi | **yo'q** | HTTP: skan xatosi; TLS: NOT_MEASURED |
| DNS: `NXDOMAIN`, `NoAnswer` | **yo'q** (bu javob, xato emas) | "yozuv yo'q" |
| HTTP javob kodlari (404, 5xx) | **yo'q** | — |

AIA (oraliq sertifikatni yuklash):

| holat | natija |
|---|---|
| zanjir ishonchli ildizgacha qurildi | `tls_cert` = 0.5, HSTS o'zgarmaydi |
| sertifikatda AIA manzili yo'q | `tls_cert` = 0 |
| AIA javobi 404 / sertifikat emas / zanjir baribir qurilmadi | `tls_cert` = 0; tekshiruvchining aniq sababi `aia.verifier_reason` da |
| AIA manzili ichki IP (netguard bloklaydi, so'rov yuborilmaydi) | `tls_cert` = 0 |
| tarmoq xatosi (reset/timeout qayta urinishdan keyin, ulanish rad etildi, CA host'i DNS'da topilmadi) | `tls_cert` = NOT_MEASURED, `hsts` = NOT_MEASURED |

HTTP kollektori majburiy: u ikki marta muvaffaqiyatsiz bo'lsa (yoki doimiy xato), skan
xato bilan tugaydi — hisobot ham, hovuz yozuvi ham yo'q.

Testlar: `tests/test_measurement.py` (tasnif, MockTransport bilan muvaffaqiyatli qayta
urinish va ikki marta muvaffaqiyatsizlik, TLS, DNS, complete, CLI, research),
`tests/test_cert_error.py` (AIA qayta urinish va o'lchash xatosi).

---

## (c) Ko'rsatmalardan chetga chiqqan yoki o'zim qaror qilgan joylar

Holat: ✔ — tasdiqlangan (2026-10-17 dagi qarorlar) yoki sizning ko'rsatmangiz bo'yicha
o'zgartirilgan; ⚠ — hali tasdiqlanmagan.

Qoida (2026-10-17 dan): faqat quyidagi to'rt toifadagi qarorlar ⚠ bilan tasdiqqa
chiqariladi — (1) check status/q, (2) ma'lumotni saqlash/o'chirish, (3) maxfiylik/
anonimlashtirish, (4) tarmoq xatti-harakati. Qolgan qarorlar ishlab chiquvchi
tomonidan qabul qilinib, darhol ✔ bilan yoziladi.

### TLS / sertifikat

1. **Ishonch ombori — certifi (Mozilla), tizim ombori emas.** AIA bo'yicha ko'rsatmada
   "tizimdagi ishonchli ildiz" deyilgan. Sabab: httpx ham certifi'dan foydalanadi, TLS
   kollektorining tekshiruvli handshake'i ham — uchala tekshiruv bir xil omborda bo'lishi
   kerak; tizim omborida korporativ/antivirus proksi ildizlari bo'lishi mumkin.
   certifi versiyasi `evidence.toolchain` da yoziladi. ✔
2. **Check identifikatori `tls_cert`** (siz `tls_certificate` deb yozgansiz). ✔
3. **Proksi aniqlash — issuer nomidagi kalit so'zlar ro'yxati** (Kaspersky, ESET,
   Fortinet, Zscaler, …, `INTERCEPTION_MARKERS`). Ro'yxat to'liq emas; shuning uchun
   issuer har doim hisobotda ko'rsatiladi. Proksi gumonida `tls_cert`/`tls_protocol`
   NOT_MEASURED va HSTS jazolanmaydi. **Qo'shimcha (sizning qaroringiz):** research
   rejimida skan oldidan canary tekshiruvi — skan joyidagi tarmoq TLS'ni buzayotgan
   bo'lsa (ro'yxatda yo'q mahsulot bo'lsa ham), research skani boshlanmaydi; (b) ga
   qarang. ✔
4. **Yakuniy URL https bo'lmasa, TLS ulanishi qilinmaydi** → TLS check'lari
   NOT_APPLICABLE (ataylab 443-portga ulanmaslik — brauzer xatti-harakati). ✔
5. **`tls_protocol`: TLS 1.2 + CBC → 0.5**, TLS 1.3 yoki TLS 1.2 + AEAD → 1.
   Faqat kelishilgan ulanish baholanadi (eski protokollarni sinash — aktiv skan). ✔
6. **Sertifikat xatosida ikkinchi, tekshiruvsiz handshake** (issuer'ni o'qish uchun). ✔
7. **Kod 19 (server yuborgan ildiz ishonchsiz) uchun alohida sabab** "zanjir ishonchli
   ildizga yetmaydi". ✔
8. **AIA bir necha pog'ona kuzatiladi (ko'pi bilan 4 so'rov)** — YR1 → ISRG Root YR →
   ISRG Root X1 kross-imzosi. ✔
9. **AIA javob formatlari:** DER, PEM, PKCS#7; javob hajmi 64 KB bilan cheklangan. ✔
10. **Zanjir `cryptography` tekshiruvchisi bilan quriladi** (RFC 5280, muddat va domen
    nomi ham). U OpenSSL'dan qat'iyroq bo'lishi mumkin — xato q=0 tomonga ketadi.
    **Qo'shimcha (sizning qaroringiz):** zanjir qurilmasa, tekshiruvchining aniq sababi
    `evidence.tls.aia.verifier_reason` ga, har bir AIA qadamining natijasi
    `aia.fetched[].verify` ga yoziladi va `tls_cert` sababida ko'rsatiladi (keyingi
    qadam boshqa xato bilan tugasa ham saqlanadi). Testlar:
    `test_cert_error.py::test_complete_chain_unknown_root`,
    `test_verifier_reason_kept_when_later_step_fails`. ✔
11. **AIA xatolari tasnifi:** 404 / sertifikat emas / ichki IP → 0; CA host'i DNS'da
    topilmasa va ulanish rad etilsa → tarmoq xatosi → NOT_MEASURED. ✔

### Yaroqsiz sertifikatda skan

12. **Sertifikat istisnosi host bo'yicha** (brauzer xatti-harakati). ✔
13. **Sertifikat xatosida brauzer header check'lari va `https_redirect` o'zgarmaydi.** ✔
14. **Tekshiruvsiz qayta so'rov faqat sertifikat xatosida.** ✔
15. **Ikki kollektor zid bo'lsa — HTTP xatosi ustun.** ✔
16. **Kod 20 + TLS kollektori ishlamagan holat → NOT_MEASURED** (avvalgi q=0 o'rniga);
    boshqa kodlarda q=0. ✔

### DNS / email

17. **Asosiy domen — PSL (`publicsuffixlist`, ro'yxat paket ichida, oflayn).**
    `gov.uz`, `edu.uz`, `ac.uz` PSL'da ochiq suffiks emas → `my.gov.uz` ning asosiy
    domeni `gov.uz`. **Qo'shimcha (sizning qaroringiz):** `evidence.toolchain` =
    {sergak, publicsuffixlist, certifi, dnspython, cryptography} versiyalari (PSL nusxasi
    paket versiyasi bilan aniqlanadi); research yozuvida `profiles` va
    `primary_profile`. Testlar: `test_report_json.py::test_scan_records_toolchain`,
    `test_research_entry_has_profiles`. ✔
18. **CAA qidiruvi asosiy domenda (PSL) to'xtaydi — RFC 8659 dan ongli chetga chiqish.** ✔

    *RFC 8659 §3:* CA tegishli CAA to'plamini topish uchun FQDN dan boshlab ota
    domenlarga, ildizgacha (ildizning o'zisiz) ko'tariladi; birinchi topilgan to'plam
    amal qiladi. Ya'ni `www.example.co.uz` uchun `co.uz` va `uz` ham so'raladi.

    *Bizda:* qidiruv `www.example.co.uz → example.co.uz` da to'xtaydi; ochiq suffikslar
    (`co.uz`, `uz`) so'ralmaydi.

    *Asos:*
    - **Mas'uliyat (attribution).** Sergak sayt egasining sozlamasini baholaydi. Ochiq
      suffiksdagi yozuv registry'niki, sayt egasi uni o'zgartira olmaydi; uni saytning
      bahosiga kiritish egaga tegishli bo'lmagan nazoratni unga yozish bo'lardi.
    - **Empirik holat.** 2026-10-17 da `uz`, `co.uz`, `com.uz`, `org.uz`, `net.uz`,
      `gov.uz` (taqqoslash uchun `com`, `co.uk` ham) — hech birida CAA yo'q. Demak
      hozirgi barcha .uz saytlar uchun natija RFC bo'yicha qidiruv bilan bir xil.
    - **Xato yo'nalishi xavfsiz.** Agar registry kelajakda suffiksga CAA qo'ysa, CA'lar
      unga amal qiladi, Sergak esa `caa = MISSING` ko'rsatadi — ya'ni himoya kam
      ko'rsatiladi (P va E pasayadi), soxta xavfsizlik (yuqori P, past E) paydo
      bo'lmaydi.
    - Kamroq so'rov — passivlik.

    *Kelajakda:* suffiksdagi CAA'ni ballga qo'shmasdan, kuzatuv sifatida dalilga yozish
    mumkin. Testlar: `test_tls_dns.py::test_dmarc_and_caa_stop_at_psl_org_domain`,
    `test_caa_absent_on_psl_domain_does_not_climb_to_suffix`.
19. **CAA: faqat `issue`/`issuewild` mavjudligi baholanadi.** ✔
20. **DNS ishonchliligi: har bir so'rov `ok/none/error`; hamma joyda NXDOMAIN —
    ishonchsiz.** ✔
21. **IP manzil orqali ochilgan sayt: DNS check'lari NOT_APPLICABLE.** ✔
22. **SPF void lookup (RFC 7208 §4.6.4) tatbiq etildi:** 2 tadan ko'p void lookup →
    permerror, q=0. Kollektor `a`, `mx`, `exists` manzillarini so'raydi
    (`evidence.dns.spf_void`), baholash check'da. `all` yo'q → 0.5 (tasdiqlangan).
    Tafsilotlar — 34-band. Testlar: `test_tls_dns.py::test_spf_void_lookups[...]`,
    `test_spf_void_lookups_counted_across_includes`, `test_spf_lookup_targets[...]`,
    `test_dns_collector_queries_void_targets`. ✔
23. **DMARC dalilida `inherited` (bool) ham saqlanib qolgan** (`inherited_from` bilan). ✔

### O'lchash, research, JSON

24. **`complete=False` har qanday NOT_MEASURED dan.** ✔
25. **Vaqtinchalik xatolar ro'yxati** ((b) jadvali). ✔
26. **Qayta urinish `except` bloki tashqarisida** (httpcore `__context__` zanjiri). Texnik qaror.
27. **Research hovuzi dizayni:** JSON Lines, standart yo'l `research/pool.jsonl`,
    `--pool` bilan o'zgartiriladi; vantage yo'q → argparse xatosi (chiqish kodi 2,
    skan boshlanmaydi); to'liq emas → chiqish kodi 4; canary yiqilsa → 5;
    `valid=False` va `http_tls_verified=False` skanlar belgisi bilan yoziladi. ✔
    **Qo'shimcha (sizning qaroringiz):** research rejimidagi HAR BIR urinish
    `research/attempts.jsonl` ga yoziladi (`--attempts` bilan o'zgartiriladi):
    url, vantage, vaqt, natija (`complete` / `incomplete` / `failed`), `not_measured`
    ro'yxati, xato turi va xabari. `pool.jsonl` o'zgarmaydi (faqat to'liq natijalar).
    Tafsilotlar — 40-band. Testlar: `tests/test_attempts.py`. ✔
28. **DMARC `quarantine; pct=0` → 0** (0<pct<100 → 0.5, pct=100 → 1; reject har qanday
    pct → 1). Sizning qaroringiz bo'yicha o'zgartirildi. ✔
29. **sergak-v1 da NOT_MEASURED "yo'q" emas.** ✔
30. **Report JSON: `schema_version = 1`** (Sergak 0.2.0 da 2 ga oshirildi — 43-band). Yangiroq sxemali fayl yuklanganda
    `UnsupportedSchema`: "hisobot sxemasi N, … Sergak >= X kerak". Noma'lum kalitlarda
    qat'iylik: endi **hamma darajada** (yuqori daraja, evidence, requests[], findings[],
    scores, layers) — `SchemaError`, kalit va joy nomi bilan. Avval scores'dagi noma'lum
    kalitlar jim tashlanardi — bu "qat'iylik qolsin" ko'rsatmasiga zid edi, tuzatildi.
    `Report.from_dict` qayta baholamaydi; `valid`/`complete`/`http_tls_verified` qayta
    hisoblanadi (farq bo'lsa `logging.warning`). Tafsilotlar — 36-band. ✔
31. **`unmeasured` → `not_measured`** (v2 score). ✔
32. **Ko'rib chiqish to'plami:** `summary.md` generatori `scripts/review_summary.py` ga
    ko'chirildi; to'plamni to'liq qayta yaratish — `python scripts/review_scan.py`
    (skan + summary). Skan to'liq bo'lmasa yoki xato bilan tugasa, qayta bajariladi
    (eng ko'pi 3 marta); muvaffaqiyatsiz urinishlar stderr bilan
    `review/attempts.jsonl` ga yoziladi (41-band). ✔

### Testlar

33. **Mavjud testlar siz qoidalarni o'zgartirgan joylarda yangilangan**
    (`test_tls_dns.py`, `test_cert_error.py`, `test_research.py`, `test_report_json.py`
    — kalitlar tartibi `schema_version` bilan). `test_core.py` o'zgartirilmagan.

### Shu bosqichda o'zim qaror qilgan joylar (yangi)

34. **Void lookup tafsilotlari.**
    - `a` mexanizmi: A so'raladi, bo'sh bo'lsa AAAA; void — **ikkalasi ham** bo'sh
      bo'lganda. Qabul qiluvchi jo'natuvchining IP versiyasiga qarab faqat bittasini
      so'raydi; biz ikkalasini tekshiramiz — kamroq jazolovchi tanlov. ✔
    - Quyidagi kichik bandlar ham tasdiqlangan: ✔
    - `mx`: MX so'rovi; `exists`: A so'rovi.
    - Makroli manzillar (`%{i}` va h.k.) va `ptr` so'ralmaydi va hisoblanmaydi —
      jo'natuvchiga bog'liq, passiv o'lchab bo'lmaydi.
    - Hisob statik: barcha mexanizmlar sanaladi (qabul qiluvchi birinchi mos kelganda
      to'xtaydi) — 10 lookup chegarasi bilan bir xil yondashuv, eng yomon holat.
    - `include`/`redirect` manzilida SPF yo'qligi void sifatida emas, darhol permerror
      sifatida (avvalgidek) baholanadi.
    - Eski dalilda `spf_void` yo'q → void hisoblanmaydi (natija avvalgidek).
35. **Canary tafsilotlari.**
    - Har qanday canary xatosi (tarmoq xatosi ham) skanni to'xtatadi — qat'iy tanlov. ✔
    - Quyidagi kichik bandlar ham tasdiqlangan: ✔
    - Standart ro'yxat — uch xil CA: Google Trust Services, Let's Encrypt, DigiCert
      (bitta CA muammosi hammasini bir xil yiqitmasligi uchun).
    - Konfiguratsiya: `sergak.toml` (`--config` yoki joriy papkadagi fayl; bo'lmasa
      standart ro'yxat); noma'lum bo'lim/kalit — xato (chiqish kodi 2, tarmoqqa
      chiqilmaydi). Python 3.10 uchun `tomli` bog'liqligi.
    - Canary har doim netguard bilan (`--allow-private` ta'sir qilmaydi).
    - Natijalar hovuz yozuvining `canaries` maydoniga yoziladi.
36. **Sxema tafsilotlari.** ✔
    - `schema_version` yo'q fayl = sxema 0 (rules-v2.0 dan oldingi), moslik qatlami
      orqali yuklanadi.
    - "Sergak >= X" dagi X — fayldagi `engine_version` (faylni yozgan versiya).
    - `schema_version` butun son bo'lmasa yoki manfiy bo'lsa — `SchemaError`.
37. **`toolchain` faqat `Engine.scan` da yoziladi;** saqlangan dalilni `analyze` qilish
    asl qiymatni o'zgartirmaydi. Sizning qaroringiz: **httpx ham kiritildi** — endi
    {sergak, publicsuffixlist, certifi, dnspython, cryptography, httpx}. ✔
38. **`scripts/review_summary.py` saytlar ro'yxatini fayllardan oladi** (alifbo
    tartibida; avval qattiq yozilgan tartib edi). ✔
39. **`.gitignore`** — so'ralganlardan (`.venv`, `__pycache__`, `research/pool.jsonl`)
    tashqari `*.egg-info/` va `.pytest_cache/` (pip/pytest artefaktlari) ham. ✔
    `research/attempts.jsonl` ham e'tiborsiz: `.gitignore` da butun `research/` papkasi
    (sizning ro'yxatingiz). ✔
40. **Research urinishlar jurnali tafsilotlari.** ✔
    - Urinish = skan boshlangan (canary bosqichiga yetgan) research buyrug'i. Skan
      boshlanmasdan rad etilgan buyruq (vantage yo'q, konfiguratsiya xatosi) yozilmaydi.
    - `failed` uchun `stage`: `canary` (canary yiqildi — `CanaryFailed`, xabarda host,
      sabab va issuer; yoki canary tekshiruvining o'zi xato bilan tugadi), `scan`
      (skan xato bilan tugadi, masalan HTTP ikki marta uzildi), `pool` (hovuzga
      yozib bo'lmadi).
    - Qo'shimcha maydonlar: `not_measured_reasons` (har bir o'lchanmagan check
      sababi), `engine_version`, `canaries`.
    - Standart yo'l hovuz yonida: `research/attempts.jsonl`.
    - Testlar repo ichida `research/` yaratmasligi uchun `tests/conftest.py` standart
      yo'llarni vaqtinchalik papkaga yo'naltiradi.
41. **`scripts/review_scan.py` tafsilotlari.** ✔
    - Har bir sayt alohida jarayonda (`python -m sergak.cli passive … --json`).
    - `review/attempts.jsonl` faqat muvaffaqiyatsiz urinishlarni (`failed` va
      `incomplete`) saqlaydi va har generatsiyada yangidan yoziladi (to'plamning
      surati).
    - Hech bir urinish to'liq bo'lmasa — oxirgi to'liq bo'lmagan natija yoziladi
      (`complete=false` bilan); hammasi xato bilan tugasa — eski fayl o'zgarmaydi.
      Bunday holda skript 1 kodi bilan tugaydi.
    - `summary.md` da "Muvaffaqiyatsiz urinishlar" bo'limi.
    - Standart saytlar ro'yxati — faqat ochiq sinov saytlari (badssl.com). Real
      saytlar (`--sites-file review-private/sites.txt --dir review-private`) va ularning
      natijalari repozitoriyga kirmaydi (`review-private/` .gitignore'da). Repozitoriydagi
      `review/` da faqat badssl natijalari va shu fayl.
    - **Qo'shimcha (sizning qaroringiz): eskirgan fayl.** Barcha urinishlar xato bilan
      tugab, eski fayl saqlanib qolsa — u eskirgan deb belgilanadi: `summary.md` da
      "eskirgan (yugurish X)", invariant skripti uni o'tgan deb hisoblamaydi (xato,
      invariant buzilgan). Tafsilotlar — 48-band.
42. **Statistika (`sergak stats`, `sergak/analysis/stats.py`) tafsilotlari.** ✔
    - Kirish: `pool.jsonl`, hisobotlar papkasi (`review/`) yoki bitta `.json`. Tarmoqqa
      chiqmaydi, og'irlik ishlatmaydi (check'lar faqat chiqish tartibi uchun profil
      ro'yxati bo'yicha saralanadi).
    - **Bir sayt bir necha marta bo'lsa — eng oxirgi (`collected_at`) yaroqli yozuv
      olinadi**, takrorlar "tashlab yuborildi"da sanaladi: n — saytlar soni, skanlar
      soni emas. Sizning qaroringiz: sayt kaliti sergak-api bilan bir xil —
      `sergak.sitekey.site_key` (yadrodagi yagona funksiya, 47-band). Turli vantage'lardagi skanlar ham shu qoidaga bo'ysunadi (vantage
      bo'yicha taqqoslash — alohida tahlil).
    - Tashlab yuborish sabablari alohida: `valid=False`, `complete=False`, takroriy sayt,
      o'qib bo'lmadi (buzilgan JSON, sxema xatosi — manba qatori bilan ko'rsatiladi).
    - Sabablar (top 5) faqat `present` va `q < 1` topilmalardan; matndagi raqamlar `N`
      ga, URL'lar `<url>` ga almashtirib guruhlanadi (`max-age=3600` va `max-age=7200` —
      bitta sabab). Host nomlari (masalan, sertifikat xatosidagi) almashtirilmaydi.
    - Soxta xavfsizlik ulushi qismlari: `q=0.5`, `q=0` va `boshqa` (0<q<1, q≠0.5 —
      masalan cookie ulushi 1/3).
    - DMARC/CAA: "hammasi" qatoridan tashqari "o'z yozuvi" va "meros" kesimlari;
      eski dalilda `inherited` (bool) ham hisobga olinadi.
    - Sektor: research yozuvidagi ixtiyoriy `sector` maydoni (`--sector`, faqat
      `--research` bilan; bo'sh qiymat — `null`); urinishlar jurnaliga ham yoziladi.
      Sektorsiz yozuvlar `(sektor yo'q)` guruhida.
    - Chiqish: `--format table|json|csv`, `--output FILE`.

43. **Port siyosati (yadro 0.2.0; sizning qaroringiz — (a), parametr sifatida).** ✔
    - `Engine.scan(..., allowed_ports=None)` → HTTP kollektori va AIA yuklash.
      `None` — cheklovsiz (CLI standarti, xatti-harakat avvalgidek; `--allow-port` yo'q).
      Worker `{80, 443}` beradi (`SERGAK_API_ALLOWED_PORTS`).
    - HTTP: har bir hop (birinchi URL ham, redirect ham) DNS va so'rovdan **oldin**
      tekshiriladi; buzilsa `PortPolicyViolation` (`reason = "port_policy"`) — skan
      to'xtaydi, worker'da `failed`, attempts'da `error_type = "port_policy"`.
    - AIA: ruxsat etilmagan portdagi manzilga so'rov yuborilmaydi; `aia.measured = false`,
      `aia.port_policy = true`, `error = "server port siyosati: …"` → `tls_cert` va `hsts`
      NOT_MEASURED (q=0 emas). Sabab (`tls_cert` va `hsts`): "O'lchanmadi: AIA manzili
      server port siyosati bilan bloklandi (port N)" — faqat matn o'zgardi, status/q
      emas (`aia.blocked_port`). ✔
    - Qo'llangan siyosat `evidence.port_policy` da (saralangan portlar ro'yxati;
      `null` — cheklovsiz). Sizning qaroringiz: **`schema_version = 2`** — yangi Sergak
      yozgan barcha hisobotlar (CLI, research, worker); sxema 0/1 fayllar yuklanadi
      (`test_report_json.py::test_schema_1_report_loads`,
      `test_schema_1_review_files_load`). `schema_version` qiymatini tekshiruvchi 3 ta
      test yangilandi. ✔
    - Testlar: `tests/test_port_policy.py`, `api/tests/test_port_policy_api.py`.
44. **sergak-api MVP — o'zim qaror qilgan joylar.** ✔ (1–10 tasdiqlangan; qo'shimchalar —
    46-band)
    - Sayt identifikatori — URL host'i (`www.` siz); cooldown kaliti — asosiy domen
      (PSL, sizning qaroringiz). Sayt uchun asosiy domen olinmadi: aks holda barcha
      `*.gov.uz` saytlari bitta saytga birlashardi.
    - Anonimlashtirish chegarasi "hammasi" guruhiga ham qo'llanadi; anonimlashtirilgan
      sayt 0 ta bo'lsa guruh yashirilmaydi.
    - Cooldown faqat public skanlar bo'yicha; cooldown bilan qaytarilgan javob IP
      limitiga hisoblanmaydi.
    - URL sifatida IP manzil rad etiladi (domen kerak).
    - Redaksiya topilmalarning `issues`/`observed` matnlariga statistikadan OLDIN
      qo'llanadi (aks holda `normalize_issue` IP'ni qisman qoldiradi: `N:dbN::N`).
    - `GET /scan/{id}` (faqat public) hisobotni redaksiyasiz qaytaradi — so'rovchi
      o'z skanining natijasini ko'radi; redaksiya `/stats` uchun.
    - Public skan orqali yaratilgan saytlar ham `anonymized` va tarixda yozuv bilan.
    - IP hash — HMAC-SHA256 (`SERGAK_API_IP_HASH_KEY`), kalitsiz API ishga tushmaydi;
      `X-Forwarded-For` faqat `TRUST_PROXY=true` da.
    - anon kod — tasodifiy `S-XXXXXX` (ketma-ket raqam import tartibini oshkor qiladi).
    - import-research: yozuvda vantage bo'lmasa hisobotdagi vantage olinadi; ikkalasi
      ham bo'lmasa yozuv o'tkaziladi; takroriy kalit — (sayt, collected_at, vantage).
      **Qo'shimcha (sizning qaroringiz):** import oxirida o'tkazib yuborilgan yozuvlar
      soni va sabablari (toifa bo'yicha sanoq va qator raqamlari) chiqariladi.

45. **Qoidalar invarianti (sizning qaroringiz).** ✔
    - Ta'rif: `pytest` o'tadi va `review/` dagi barcha findings'ning status/q
      qiymatlari `rules-v2.0` bilan bir xil. Check'lar kodi `rules-v2.0` dan faqat
      matn (sabab) bo'yicha farq qilishi mumkin.
    - `scripts/check_rules_invariant.py`: `rules-v2.0` yadrosini `git archive` bilan
      vaqtinchalik papkaga oladi va har bir hisobot dalilini alohida jarayonda u bilan
      ham, joriy yadro bilan ham qayta baholaydi; (1) teg vs joriy yadro va (2) teg vs
      faylda saqlangan findings — status/q solishtiriladi. Ikkala tomonning versiyasi
      tekshiriladi (teg yadrosi haqiqatan alohida yuklanganini isbotlash uchun).
      Eski yadro tanimaydigan dalil maydonlari (`port_policy`) unga berilmaydi.
    - `--dir review-private` bilan xususiy natijalarga ham qo'llanadi.
    - CI: `invariant` job (`fetch-depth: 0`, teg kerak); skriptning o'z testlari
      (`tests/test_rules_invariant.py`) ataylab o'zgartirilgan status/q ni aniqlashini
      tekshiradi; tegsiz checkout'da o'tkaziladi.

46. **Research hovuzi — faqat butun partiya (snapshot).** Qaror sizniki (44-band, 2-banddagi
    qo'shimcha), tafsilotlari tasdiqlangan. ✔ Partiya metama'lumotida import qilingan
    `pool.jsonl` faylining SHA-256 hashi bor (`research_batches.sha256`, `/stats` dagi
    `snapshot.sha256`; test: `api/tests/test_import.py::test_batch_records_pool_sha256`).
    - Hovuz bo'sh bo'lsa fayl bitta partiya sifatida yoziladi; hovuzda skan bo'lsa
      (partiyasiz eski skanlar ham) — qisman qo'shish rad etiladi (chiqish kodi 1,
      sabab va `--replace` ko'rsatmasi bilan).
    - `--replace`: eski partiya `replaced_at` bilan belgilanadi (metama'lumoti qoladi),
      uning **skanlari o'chiriladi**; saytlar, disclosure qarorlari, ularning tarixi
      va anon kodlar saqlanadi (egasining roziligi yo'qolmasligi uchun). Yangi
      partiyada bo'lmagan sayt statistikaga kirmaydi.
    - Butun fayl avval bazaga tegmasdan o'qiladi, keyin bitta tranzaksiyada yoziladi:
      yarim yo'lda xato bo'lsa hech narsa o'zgarmaydi. Yaroqli yozuvi bo'lmagan fayl
      hovuzni almashtirmaydi.
    - Bir fayl ichidagi takror (sayt, collected_at, vantage) bitta deb olinadi.
    - Partiya metama'lumoti: import vaqti, fayl nomi, SHA-256, qatorlar/import/o'tkazib
      yuborilganlar soni, ma'lumot davri (`collected_at` min–max).
    - `/stats?pool=research` javobida `snapshot`: `batch_id`, `imported_at`,
      `collected_from`, `collected_to`, `records`, `sha256` (partiya yo'q bo'lsa `null`).
    - Migratsiya `0002`: `research_batches`, `scans.batch_id`.
    - Testlar: `api/tests/test_import.py`.

47. **Sayt kaliti — yadroda yagona funksiya (`sergak/sitekey.py`, `site_key`).** ✔
    - URL yoki host → host, IDNA (punycode), kichik harf, oxirgi nuqta va boshidagi
      `www.` olib tashlanadi. Asosiy domen (PSL) emas: `my.gov.uz` ≠ `gov.uz`.
    - `sergak stats` takrorlarni shu kalit bilan aniqlaydi (`Record.site`); sergak-api
      `urls.site_domain = site_key` (bir xil obyekt — test bilan tekshiriladi).
    - Testlar: `tests/test_stats.py::test_site_key[...]`,
      `test_duplicates_detected_by_site_key`, `api/tests/test_import.py::test_site_key_is_shared_with_core`.
48. **Eskirgan review fayli va yugurishlar jurnali.**
    - `review/runs.jsonl`: har bir `review_scan.py` yugurishi bitta qator (yugurish
      identifikatori — boshlanish vaqti UTC; har bir fayl: `url`, `result`, `run`,
      `stale`). Oxirgi qator — joriy holat; tarix saqlanadi. Kengaytma `.jsonl` —
      `review/` dagi `*.json` faqat hisobotlar bo'lib qolishi uchun (avval `run.json`
      sinab ko'rildi: uni summary, invariant va `sergak stats` hisobot deb o'qidi). ✔
    - Eskirgan faylning "yugurish X" — uni yozgan yugurish (oldingi jurnal qatoridan);
      jurnal bo'lmasa `noma'lum (collected_at …)`. ✔
    - Invariant: eskirgan fayl — xato (exit 1); `runs.jsonl` yo'q — aniq ogohlantirish;
      faylning jurnalda yozuvi yo'q — ogohlantirish. ✔
    - **`review/runs.jsonl` repozitoriyga commit qilinadi** (`.gitignore` istisnosi):
      aks holda CI'dagi invariant eskirgan faylni ko'ra olmaydi. Ichida faqat ochiq
      sinov saytlari URL'lari va yugurish vaqtlari; `review-private/` ning jurnali
      e'tiborsiz qoladi. ✔ (sizning qaroringiz: `.gitignore` da faqat shu bitta yangi
      istisno — `!review/runs.jsonl`)
    - `review/` yangi kod bilan qayta yaratildi (sxema 2, httpx toolchain'da); rules-v2.0
      davridagi sxema 1 namunasi `tests/data/schema1-expired.badssl.com.json` da
      saqlandi (sxema 1 yuklanishi testi uchun). ✔

49. **review/ maxfiyligi (`scripts/review_privacy.py`, CI `invariant` job'ida).** ✔
    - Commit qilinadigan `review/*.json` va `review/runs.jsonl` dagi barcha hostname'lar
      (`recommendation` kaliti ham) faqat allowlist'dan; boshqasi — CI yiqiladi.
      `runs.jsonl` va xato matnlarida lokal yo'llar va IP manzillar `review_scan.py`
      tomonidan yozishdan oldin yashiriladi (`<yo'l>`, `<ip>`) va tekshiriladi.
    - Allowlist toifali (`scripts/review_hosts_allowlist.txt`, sizning qaroringiz):
      `test_sites` — `*.badssl.com`; `ca_infra` — `*.lencr.org`, `letsencrypt.org`;
      `reserved` — `example.com`, `example.net`, `example.org`, `*.example`.
      `*.X` — X va subdomenlari, `X` — faqat aynan X.
    - TLD bo'yicha istisno yo'q (`boshqa.md` — hostname). Yagona istisno: `git ls-files`
      basename'lari aniq satr sifatida (kuzatiladigan `summary.md` o'tadi,
      kuzatilmaydigan `boshqa.md` yiqiladi).
    - Hostname — Public Suffix List bo'yicha haqiqiy suffiks bilan tugaydigan nom;
      emaildagi domen ham; `.json`/`.jsonl` qo'shimchasi ajratiladi (`maxfiy-sayt.uz.json` kabi
      fayl nomi ham tutiladi).
    - "Xato matnlari" kalitlari: `error`, `verify_error`, `stderr`, `error_message`,
      `unreliable_reason`, `handshake_error`; `runs.jsonl` — barcha satrlar. Dalildagi
      o'lchov IP'lari (`dns.address`) yashirilmaydi.
    - Tavsiya matnlari (faqat matn, status/q emas — invariant tasdiqladi): DMARC
      `rua=mailto:dmarc@example.com`; **CAA ham** `example.com. CAA 0 issue
      "letsencrypt.org"` — siz faqat DMARC'ni aytgansiz, lekin CAA'dagi `example.uz`
      qolsa tekshiruv yiqilardi. Har bir check tavsiyasi allowlist'dagi hostname'lardan
      foydalanishi test bilan tekshiriladi.
    - Testlar: `tests/test_review_privacy.py` (shu jumladan repozitoriydagi review/
      toza ekani).

50. **Invariant uchun sintetik korpus (sizning qaroringiz).** ✔
    - `tests/corpus/cases/*.json` — qo'lda yozilgan Evidence fayllari (8 ta stsenariy:
      `good`, `half`, `zero`, `missing`, `cookies-no-flags`, `not-measured`,
      `hsts-not-measured`, `ip-host`); hostname'lar faqat zaxira domenlar (`*.example`);
      `rules-v2.0` maydonlari bilan (`port_policy`siz) — teg yadrosi ularni to'g'ridan-to'g'ri o'qiydi.
    - `tests/corpus/expected.json` — `rules-v2.0` (sergak 0.1.0) dvigateli bilan qotirilgan
      status/q (`check_rules_invariant.py --freeze-corpus`; qayta qotirish qo'lda
      tahrirsiz bir xil natija berishi test bilan tekshiriladi).
    - Invariant skripti korpusni ham tekshiradi: teg yadrosi va joriy yadro natijasi
      `expected.json` ga teng; yangi holat fayli `expected.json` siz — xato.
    - Qamrov hisoboti: 17 check × 6 holat (q=1, q=0.5, q=0, missing, not_applicable,
      not_measured) — ✓ qamralgan, — erishib bo'lmaydi, ✗ QAMRALMAGAN. Erishib
      bo'lmaydigan juftliklar sababi bilan `tests/corpus/unreachable.json` da (masalan,
      CSP hech qachon not_applicable emas); ro'yxatdagi juftlik korpusda uchrasa —
      ogohlantirish. Hozirgi qamrov: erishiladigan barcha holatlar qamralgan.
      CI: `--require-full-coverage` (qamralmagan holat — xato). `boshqa` q qiymatlari
      (masalan, cookie ulushi 1/3) hisobotda alohida ko'rsatiladi.
    - `--include-private` — `review-private/` ni ham (lokal) tekshirish
      (`--private-dir` bilan boshqa joy); papka bo'lmasa ogohlantirish.
    - **Mustaqil tasdiq** (`scripts/verify_corpus_expected.py`, CI `corpus-expected` job):
      teg `git worktree add` bilan alohida papkaga chiqariladi (invariant skriptidagi
      `git archive` dan boshqa yo'l, alohida baholash kodi), korpus o'sha kod bilan
      baholanib `expected.json` bilan solishtiriladi; import qilingan sergak worktree'dan
      ekani (yo'l, versiya 0.1.0) tekshiriladi; worktree oxirida o'chiriladi. Natija
      (2026-10-17): `rules-v2.0` (5370cbb) — 8 ta holat, 136 finding, farq yo'q.
    - Testlar: `tests/test_corpus.py` (tegsiz ham), `tests/test_rules_invariant.py`.

51. **Sur'atni cheklash (tarmoq xatti-harakati).**
    - Sizning qarorlaringiz: ✔
      - `sergak.toml` `[network]`: `per_host_min_interval` (standart 1.0 s) — bir host'ga
        ketma-ket ulanishlar orasida; HTTP, tekshiruvsiz qayta so'rov, TLS handshake va
        AIA bo'ysunadi; DNS (resolver'ga) bo'ysunmaydi; qayta urinishdan oldingi kutish
        ham shu oraliqdan kam emas.
      - `batch_pause` (standart 5 s) + kichik tasodifiy jitter — research va
        review_scan'da saytlar orasida.
      - Worker: bir host'ga bir vaqtda faqat bitta skan (Redis lock), umumiy
        parallellik sozlanadigan.
      - Qo'llangan qiymatlar dalilda: `evidence.toolchain.network`
        (`per_host_min_interval`, `per_host_waited_seconds` va chaqiruvchining
        qiymatlari: research'da `batch_pause`, `batch_jitter`, `batch_paused_seconds`;
        worker'da `worker_max_jobs`, `host_lock`). Sxema o'zgarmadi (toolchain — erkin
        lug'at).
      - Check'lar va status/q o'zgarmadi: invariant va korpus testlari o'tadi.
    - Tafsilotlar — men tanlaganlar (tarmoq xatti-harakati): ⚠
      1. Oraliq oldingi ulanish **tugagan** paytdan o'lchanadi (boshlanishidan emas):
         timeout'dan keyingi qayta urinish ham to'liq oraliq kutadi. Qat'iyroq tanlov.
      2. Host kaliti — hostname (kichik harf); bir host'ning turli portlari bitta
         cheklovga bo'ysunadi.
      3. Cheklov bitta skan (jarayon) ichida. Worker'ning parallel job'lari turli
         saytlarni skan qilganda umumiy CA host'iga (AIA, masalan `*.lencr.org`)
         so'rovlar jarayonlararo muvofiqlashtirilmaydi.
      4. CLI standarti ham 1.0 s (konfiguratsiyasiz ham) — oddiy `sergak passive`
         avvalgidan sekinroq; `per_host_min_interval = 0` — o'chiradi.
      5. Research pauzasi alohida CLI chaqiruvlari orasida ham ishlaydi: oxirgi
         urinish (`attempts.jsonl` oxirgi qatori, `time`) dan beri `batch_pause +
         [0, batch_jitter]` o'tmagan bo'lsa, qolgani kutiladi; jurnal bo'lmasa pauza yo'q.
      6. Jitter faqat qo'shiladi: [0, `batch_jitter`] s (standart 1.0 s) — pauza hech
         qachon `batch_pause` dan qisqa emas.
      7. review_scan: pauza har bir urinishdan oldin (birinchisidan tashqari) — bir
         saytning qayta urinishlari ham (har biri alohida jarayon).
      8. Worker lock: kalit — sayt kaliti (`www.` siz host); TTL `job_timeout + 60` s;
         band bo'lsa arq `Retry(defer=30 s)`, 20 urinishdan keyin skan `failed`
         ("host_lock"); `worker_max_jobs` standart 4. `max_tries` endi 20, lekin skan
         takrorlanmaydi (`run_scan` faqat `queued` holatdagi skanni bajaradi).
      9. `[network]` noto'g'ri bo'lsa (manfiy, son emas, noma'lum kalit) — har qanday
         `passive` buyrug'i skandan oldin to'xtaydi (chiqish kodi 2).
    - Testlar: `tests/test_ratelimit.py` (soxta soat, haqiqiy kutishsiz),
      `api/tests/test_ratelimit_worker.py`.

52. **`RULES_VERSION` yadroda.** ✔ `sergak/__init__.py` da `RULES_VERSION = "rules-v2.0"`
    — aniqlash qoidalari versiyasining yagona manbai (shu nomdagi git tegi). Uni
    `sergak-api` (`/scan/{id}`, `/stats` dagi `rules_version`), invariant va korpus
    skriptlarining standart `--ref` i, `scripts/export_profile.py` (frontend
    `profile.json` → yon panel va demo ma'lumotlar) oladi. `tests/test_rules_invariant.py`
    teg mavjudligini tekshiradi. Status/q va hisobot sxemasi o'zgarmadi (schema_version 2,
    `Report.to_dict()` ga maydon qo'shilmadi).

53. **Sxema 3: hisobotning kelib chiqishi.** (⚠1–⚠3 — muallif tasdiqlagan; qolgani ✔)
    - ⚠1 `Report.rules_version` — hisobotning o'z maydoni; qiymatni faqat
      `Engine.analyze()` beradi, `to_dict()` `self.rules_version` ni yozadi. Global
      konstanta yozilsa, eski hisobot qayta saqlanganda joriy versiya bilan
      belgilanib qolardi.
    - Sxema 0–2 hisobotlarda `rules_version`, `analyzer_version`, `analyzed_at`,
      `reanalyzed` — `null`; `engine_version` dan taxmin qilinmaydi (taxmin
      "o'lchangan" qiymatdek ko'rinib qoladi). Sxema 0–2 faylda bu kalitlar bo'lsa —
      `SchemaError`; sxema 3 da to'rttasi yo hammasi `null`, yo hammasi to'ldirilgan;
      `reanalyzed=false` ⇒ `analyzer_version == engine_version`.
    - ⚠2 `Engine.reanalyze` / `import-research --reanalyze`: dalil, `collected_at` va
      `engine_version` (dalilni yig'gan) asl hisobotdan; `analyzer_version`,
      `analyzed_at`, `reanalyzed=true` — qayta baholashdan. Birorta topilmaning
      status/q farqi — butun partiya rad etiladi (sayt, check_id, eski → yangi);
      faqat `--allow-rules-diff` bilan qabul qilinadi va farqlar jurnalga yoziladi.
    - ⚠ (muallif) `--reanalyze` skanni o'chirib qayta yaratmaydi: mavjud research
      skani joyida yangilanadi (id, `batch_id`, attempts, sayt havolalari o'zgarmaydi;
      yangi partiya yo'q). ✔ Moslash kaliti — (sayt, `evidence.collected_at`,
      `vantage`), importerdagi takror kaliti bilan bir xil; qo'shimcha shart — bazadagi
      dalil fayldagi bilan to'liq bir xil (kalit tasodifan mos kelsa ham boshqa dalil
      qayta baholanmaydi). Moslanmagan/noaniq yozuv — butun partiya rad etiladi.
      ✔ Qayta baholash bazadagi hisobot ustida (asl = bazadagi), `--replace` bilan
      birga ishlatilmaydi.
    - ⚠ (muallif) Sektor: bazada bo'sh — partiyadagi yoziladi; farq — partiya rad
      etiladi, faqat `--update-sector` bilan (jurnalga yoziladi). `--replace` research
      skaniga attempts bog'langan bo'lsa tushunarli xabar bilan to'xtaydi.
      Eski dalilda TLS/DNS qatlami umuman bo'lmasa — `not_measured` (`missing`
      emas), `from_dict` legacy qoidasi bilan bir xil.
    - ✔ Oddiy skanda `analyzed_at = evidence.collected_at` (bo'sh bo'lsa — hozir):
      natija deterministik, fixture'lar har ishga tushirishda o'zgarmaydi.
    - ✔ `/stats` faqat bitta qoidalar versiyasi bo'yicha (standart — joriy;
      `?rules_version=` bilan boshqasi), ikkala hovuzda ham; boshqa versiyadagi yoki
      `null` saytlar soni — `n_other_rules` (saytlar bo'yicha, `n_sites` kabi).
      Partiya boshqa versiya bilan import qilinsa — qabul, ogohlantirish jurnalda.
    - ✔ `GET /scan/{id}` dagi `rules_version` — skanning o'zidan (`scans.rules_version`,
      migratsiya 0003, eski yozuvlar `null`), global konstantadan emas.
    - ✔ Sergak 0.3.0: yangi sxema yangi versiya bilan (`UnsupportedSchema` xabari
      "Sergak >= {engine_version} kerak" to'g'ri ishlashi uchun).
    - ⚠3 `scripts/dev_reset_db.sh`: `DROP SCHEMA public CASCADE; CREATE SCHEMA public`
      (rol huquqlariga tegilmaydi), faqat `SERGAK_API_ENV=dev`, lokal PostgreSQL,
      test bazasidan farqli baza va `--yes` bilan.

54. **rules-v2.1: asosiy o'lchov `https://<host>/`, alohida HTTP tekshiruvi (sxema 4, Sergak 0.4.0).**
    Qoida va uning asosi — muallifniki (2026-10-26, ikkinchi tahrir: birinchi
    variant — "skan `http://<host>/` dan boshlanadi" — QA'da HTTPS'i bor, lekin
    yo'naltirmaydigan saytni HTTP sahifasi bo'yicha baholab, `hsts.badssl.com` uchun
    P = 0 bergani sababli bekor qilindi). Amalga oshirish tafsilotlari ✔.
    - ⚠ (muallif) Kiritilgan sxema va yo'ldan qat'i nazar **asosiy o'lchov
      `https://<host>/`** zanjiri: header, cookie, TLS, HSTS shu javobdan
      (`sergak/target.py`, `http.collect_site`; API, CLI `passive` va `--research`).
    - ⚠ (muallif) **Alohida HTTP tekshiruvi `http://<host>/`** faqat `https_redirect`
      uchun (`evidence.http_probe`): HTTPS'ga yo'naltirsa — `ok`; HTTP'da kontent
      bersa — `missing`; javob bermasa (ulanish rad etildi yoki qayta urinishdan keyin
      timeout) — `not_applicable`, sabab "HTTP xizmati javob bermadi (rad etildi |
      timeout) — yo'naltirish talab qilinmaydi". Asos: Mozilla HTTP Observatory
      `redirection-not-needed-no-http` — HTTP orqali hech narsa ochilmasa,
      foydalanuvchini himoyasiz kanalda ushlab qoladigan narsa yo'q.
    - ⚠ (muallif) **HTTPS ishlamasa** (ulanib bo'lmaydi; sertifikat xatosi emas — u
      avvalgidek tekshiruvsiz o'qiladi): asosiy o'lchov HTTP javobida
      (`evidence.https_error`), `tls_cert` va `tls_protocol` — `missing` ("sayt
      HTTPS'ni qo'llab-quvvatlamaydi (…)"), `not_applicable` emas. Asos: HTTPS — talab
      qilinadigan nazorat; uning yo'qligi "taalluqli emas" emas, balki "yo'q".
    - ⚠ (muallif, QA-3 kutilgan natijasi `http.badssl.com`) **HTTPS'dan HTTP'ga
      yo'naltirish** (`https://<host>/` ulanadi, lekin yakuniy sahifa `http://`):
      HTTPS orqali kontent yo'q — `tls_cert`, `tls_protocol` = `missing` ("sayt
      HTTPS'ni qo'llab-quvvatlamaydi (HTTPS'dan HTTP'ga yo'naltiradi)"). Faqat v2.1
      dalilida (`http_probe` bor); eski dalil avvalgidek `not_applicable`.
    - ✔ "HTTPS'ga ulanib bo'lmadi" — ulanish rad etildi, timeout (bitta qayta
      urinishdan keyin) yoki TLS handshake xatosi (`ssl.SSLError`, sertifikat
      tekshiruvi xatosi bundan mustasno). Reset va DNS xatosi — o'lchash xatosi,
      skan avvalgidek to'xtaydi (worker uni bir marta qayta navbatga qo'yadi, 55-band).
    - ⚠ (tasnifga ta'sir qiladi; paketlar o'zgarmaydi) **Har bir manzil xatosi.**
      `socket.create_connection` saytning barcha manzillarini sinaydi, lekin faqat
      OXIRGI xatoni qaytaradi. QA-3 da `dns.quad9.net`: IPv4'da 80-port timeout, IPv6
      manzil esa IPv6'siz vantage'da "Network is unreachable" — natija "javob
      bermadi" o'rniga "HTTP tekshiruvi xatosi" (`not_measured`) bo'lgan. Endi HTTP
      kollektori o'sha manzillarga o'sha tartibda ulanadi (`http._connect_all` —
      `socket.create_connection` sikli bilan bir xil, barcha Python versiyalarida;
      `retry.AddressErrors`), har bir manzil xatosini yig'adi (matnda hammasi) va eng
      mazmunlisini ko'taradi: rad etildi > timeout > oxirgisi. (Dastlabki variant
      `create_connection(all_errors=True)` ishlatgan — u faqat Python 3.11+ da
      bor edi, 3.10 da natija boshqacha bo'lardi; CI 3.10 job'i yiqilgan.)
      Mahalliy "Network is unreachable" saytning javobi emas. Barcha manzillar
      faqat mahalliy tarmoq xatosi bilan tugasa — avvalgidek o'lchash xatosi.
    - ✔ HTTP tekshiruvining boshqa xatosi (reset qayta urinishdan keyin ham, keyingi
      hop'dagi xato, redirect'lar ko'pligi) — `https_redirect = not_measured`
      ("HTTP tekshiruvi xatosi: …"); asosiy o'lchovni to'xtatmaydi (o'lchash xatosi
      xavfsizlik xatosi emas). SSRF va port siyosati buzilishi esa tekshiruvda ham
      skanni to'xtatadi.
    - ✔ Ulanishlar minimal: HTTP tekshiruvi `http://` hop'larni kuzatadi va
      `https://` manzilga yo'naltirish ko'rilishi bilan to'xtaydi (u manzil asosiy
      zanjirda o'lchangan) — odatda bitta qo'shimcha so'rov. Asosiy zanjir
      `http://<host>/` ni allaqachon so'ragan bo'lsa (HTTPS'dan HTTP'ga
      yo'naltirish), tekshiruv natijasi shu zanjirdan olinadi va so'rov
      takrorlanmaydi (`http_probe.from_main_chain = true`; QA-3 da `http.badssl.com`
      sahifasi ikki marta so'ralgan edi). HTTPS ishlamasa, asosiy
      o'lchov tekshiruvning o'z javobidan (qayta so'ralmaydi), TLS kollektori ham
      HTTPS'ga qayta ulanmaydi. Ikkala zanjir bitta `HostRateLimiter` (host va IP
      bo'yicha) va bitta `evidence.requests` da.
    - ✔ HTTPS ishlamasa va HTTP ham kontent bermasa (javob bermaydi yoki HTTPS'ga
      yo'naltiradi) — baholanadigan sahifa yo'q: skan xato bilan to'xtaydi.
    - ✔ Standart bo'lmagan aniq port (muallif roziligi, 2026-10-26): kiritilgan sxema
      va port bilan bitta zanjir, HTTP tekshiruvi yo'q (lokal sinov stendi). API
      bunday portlarni baribir rad etadi (43-band).
    - ✔ Sxemasiz kiritish (`example.uz`) API, frontend va CLI'da qabul qilinadi.
    - ✔ Sxema 4: `evidence.requested_url`, `evidence.http_probe` (`{url, result:
      redirect_https|content|refused|timeout|error, chain, status_code, error,
      from_main_chain?}`),
      `evidence.https_error` (`{url, result: refused|timeout|tls_error, error}`).
      Sxema 0–3 faylda ular `null` bo'lmasa — `SchemaError`. Ular yo'q eski dalil
      avvalgi qoidalar bilan baholanadi (`https_redirect` — zanjir bo'yicha; HTTPS'siz
      sayt — TLS `not_applicable`), shuning uchun saqlangan dalilning status/q'i
      o'zgarmaydi.
    - ✔ Invariant: `RULES_BASELINE` — invariant solishtiradigan teg. `rules-v2.1`
      tegi qo'yilgach `RULES_BASELINE = "rules-v2.1"`, `tests/corpus/expected.json`
      shu yadro bilan qotirilgan. Invariant skripti dalilning yangi maydonlarini faqat
      solishtiriladigan yadro ularni tanimasa olib tashlaydi.
    - **v2.0 → v2.1 ataylab o'zgartirilgan holatlar** — 8 ta status/q farqi,
      `python scripts/check_rules_invariant.py --no-pytest --ref rules-v2.0` (saqlangan dalil bo'yicha
      `review/` (5 hisobot, 85 finding) va eski 8 ta korpus holatida farq yo'q —
      tekshirildi; farq faqat yangi dalil maydonlari bor holatlarda):

      | holat (korpus) | check | rules-v2.0 | rules-v2.1 |
      |---|---|---|---|
      | HTTPS bor, HTTP HTTPS'ga yo'naltiradi (`http-probe-redirect`) | `https_redirect` | `not_applicable` (`https://` dan boshlangan) | `ok` q=1 |
      | HTTPS bor, HTTP kontent beradi (`https-no-redirect`) | `https_redirect` | `not_applicable` | `missing` |
      | HTTP tekshiruvi xatosi (`http-probe-error`) | `https_redirect` | `not_applicable` | `not_measured` |
      | HTTPS yo'q (`no-https`) | `tls_cert`, `tls_protocol` | `not_applicable` | `missing` |
      | HTTPS'dan HTTP'ga yo'naltiradi (`https-downgrade`) | `https_redirect`, `tls_cert`, `tls_protocol` | `not_applicable` | `missing` |
      | HTTP javob bermaydi (`http-refused`) | `https_redirect` | `not_applicable` | `not_applicable` (sababi bilan) |

      Yangi skanlarda (dalil yig'ish o'zgargani uchun) qo'shimcha: `http://` bilan
      kiritilgan, HTTPS'i bor, lekin yo'naltirmaydigan sayt v2.0 da HTTP sahifa
      bo'yicha (TLS `not_applicable`, header'lar HTTP javobidan) baholanardi, v2.1 da —
      HTTPS sahifa bo'yicha; HTTP javob bermaydigan saytni `http://` bilan kiritsa
      v2.0 da skan yiqilardi, v2.1 da HTTPS bo'yicha o'tadi. Shu sababli v2.0 va v2.1
      skanlari to'g'ridan-to'g'ri taqqoslanmaydi (`/stats` bitta qoidalar versiyasini
      oladi).

55. **QA (2026-10-26) bo'yicha sergak-api tuzatishlari.** (muallif qarorlari; tafsilotlar ✔)
    - ⚠ (muallif) Natijani qayta ishlatish faqat aynan o'sha host uchun ("www." siz,
      sayt kaliti): `limits.cooldown_scan` `sites.domain` bo'yicha. Boshqa host'ning
      natijasi hech qachon qaytarilmaydi (QA: `badssl.com` so'roviga
      `incomplete-chain.badssl.com` natijasi qaytgan edi).
    - ⚠ (muallif, tarmoq) Asosiy domen (PSL) bo'yicha alohida kvota: soatiga
      `SERGAK_API_DOMAIN_QUOTA_PER_HOUR` (standart 3) ta yangi web skan, barcha
      subdomenlar va IP'lar birga; tugasa — 429 "bu domen bo'yicha limit tugadi" +
      `Retry-After`. ✔ Tartib: host cooldown (qayta ishlatish kvotaga kirmaydi) → IP
      limiti → domen kvotasi. Research importi kvotaga kirmaydi.
    - ⚠ (muallif, tarmoq) Lock va `per_host_min_interval` host bilan birga uning
      resolve qilingan IP manzillari bo'yicha ham: bitta IP'dagi turli host'lar bir
      vaqtda skan qilinmaydi (QA: bitta IP'dagi 5 ta badssl host'i parallel skanda
      `Connection reset by peer`). ✔ Worker lock'lari: `host-lock:<sayt>` va
      `host-lock:ip:<ip>` (hammasi yoki hech biri; band bo'lsa olinganlari
      qaytariladi). Yadroda `HostRateLimiter(resolver=...)` — resolve natijasi host
      bo'yicha keshlanadi, xatosi skanni to'xtatmaydi (faqat host kaliti).
    - ⚠ (muallif, tarmoq) HTTP bosqichidagi vaqtinchalik xato (`retry.is_transient`:
      reset, timeout) bilan yiqilgan job `SERGAK_API_TRANSIENT_RETRY_DELAY_SECONDS`
      (60) s dan keyin bir marta qayta navbatga qo'yiladi; skan shu orada `queued`,
      `error` da sababi. Har bir urinish `attempts` da (`failed`, keyin `complete`/
      `failed`). Ikkinchi yiqilish — yakuniy `failed`.
    - ✔ Hostname umumiy uzunligi ≤ 253 (`sergak.target`, API'da 422).
    - ⚠ (muallif, saqlash) netguard bloklagan skan (ichki manzil, DNS topilmadi):
      sayt yozuvi (va uning `disclosure_changes`) boshqa skani bo'lmasa o'chiriladi;
      skan `site_id = null` bilan va urinish qoladi (migratsiya 0004: `scans.site_id`
      null bo'la oladi, `scans.requested_url`). `GET /scan/{id}` bunday web skanni
      ko'rsatadi. Port siyosati xatosi (`port_policy`) — sayt qoladi (sayt mavjud).
    - ✔ Frontend: holat yorliqlari `ishlaydi` / `qisman` (0 < q < 1) / `ishlamaydi`
      (q = 0) — CLI'dagi `[ ZAIF ]`/`[ XATO ]` bilan bir xil; `http_tls_verified`
      chipi "Sertifikat tekshiruvdan o'tmadi"; karta "Soxta xavfsizlik zonasidagi
      saytlar (P ≥ 50, T ≥ 0.3)", 0% qizil emas; sochilma diagrammada bir xil P/E
      nuqtalar `×n` bilan; skan boshlangan manzil, HTTP fallback sababi, kiritilgan
      manzil, mavjud natija va boshqa yakuniy manzil haqida ogohlantirish. Polling
      ~6 daqiqa (IP lock va 60 s qayta urinish uchun).

56. **rules-v2.2: HTTP tekshiruvida host unreachable — `https_redirect` taalluqli emas
    (Sergak 0.4.1, sxema 4 o'zgarmaydi).** Qoida — muallifniki (2026-10-26, QA-3:
    `dns.quad9.net` 80-portda goh timeout, goh ICMP "No route to host"); tafsilotlar ✔.
    - ⚠ (muallif) HTTP tekshiruvi (`http://<host>/`) qayta urinishdan keyin ham
      EHOSTUNREACH bilan tugasa — `https_redirect = not_applicable`, sabab "HTTP
      xizmati yetib bo'lmaydi (host unreachable)"; `http_probe.result =
      "host_unreachable"`. Asos: ICMP host unreachable — HTTP orqali hech narsa
      ochilmaydi (rad etildi/timeout bilan bir xil ma'noda, 54-band).
    - ⚠ (muallif) ENETUNREACH ("Network is unreachable") — vantage'da shu manzil
      oilasi yo'q (masalan, IPv6): sayt haqida hech narsa demaydi, shu oila uchun
      e'tiborga olinmaydi; xulosa boshqa oila bo'yicha. Barcha manzillar faqat
      ENETUNREACH bilan tugasa — avvalgidek `not_measured`.
    - ⚠ (tarmoq) "qayta urinishdan keyin" uchun HTTP tekshiruvi EHOSTUNREACH'ni
      vaqtinchalik xato deb bir marta qayta urinadi (`retry.call(transient=...)`).
      Faqat HTTP tekshiruvida: asosiy HTTPS o'lchovi, TLS/DNS va worker'ning qayta
      navbatga qo'yishi o'zgarmaydi (asosiy HTTPS'da host unreachable — avvalgidek
      skan to'xtaydi, "HTTPS yo'q" emas).
    - ✔ Manzil xatosini tanlash tartibi: rad etildi > timeout > host unreachable >
      boshqasi; ENETUNREACH — faqat boshqa xato bo'lmasa.
    - ✔ Sergak 0.4.1 (dvigatel xatti-harakati o'zgardi); hisobot sxemasi 4 (yangi
      maydon yo'q, faqat `http_probe.result` ning yangi qiymati).
    - ✔ Korpus: `http-host-unreachable` (IPv4 113 + IPv6 101, ikki urinish);
      `expected.json` `rules-v2.2` bilan qotirildi.
    - **v2.1 → v2.2 farqi** (`python scripts/check_rules_invariant.py --no-pytest
      --ref rules-v2.1` va to'g'ridan-to'g'ri baholash: 15 korpus holati + 5 review
      hisoboti) — faqat bitta holat:

      | holat (korpus) | check | rules-v2.1 | rules-v2.2 |
      |---|---|---|---|
      | HTTP tekshiruvi host unreachable (`http-host-unreachable`) | `https_redirect` | `not_measured` | `not_applicable` (sababi bilan) |

57. **Teglar: push qilingan teg ko'chirilmaydi.** Qoida — muallifniki (2026-10-26).
    - Qoidalar tegi (`rules-vX.Y`) va reliz tegi remote'ga push qilingach
      ko'chirilmaydi va o'chirilmaydi: invariant, hisobotlardagi `rules_version` va
      dissertatsiyadagi havolalar shu tegga tayanadi. Xato topilsa — yangi versiya
      (`rules-vX.Y+1`) va uning tegi, farqlar DECISIONS.md'da.
    - Push qilinmagan lokal tegni ko'chirish mumkin, lekin bu commit xabarida yoki
      DECISIONS.md'da aytiladi. Shunday holat bir marta bo'lgan: `rules-v2.1` QA-3
      tuzatishlari uchun `0b3a2bd` dan `8178fad` ga ko'chirilgan (push'dan oldin).

58. **Deploy: API — Heroku, frontend — Vercel (2026-11-02).** Talablar — muallifniki
    (heroku.yml, config var'lar, XFF oxirgi qiymati, global limit, release, research
    importi o'chirilgan, `VITE_API_BASE_URL`, proksisiz, mock'siz build, "Server
    uyg'onmoqda", `/health` mosligi, `vercel.json`). Status/q ga ta'sir yo'q.
    - ⚠ (maxfiylik) `TRUST_PROXY=true`: hash qilinadigan IP — `X-Forwarded-For` ning
      **oxirgi** qiymati (avval birinchisi edi; mijoz uni soxtalashtira olardi). Bir
      nechta XFF sarlavhasi birlashtiriladi; oxirgi qiymat IP bo'lmasa — ulanish manzili.
      Bir qatlamli proksi (Heroku router, nginx `$proxy_add_x_forwarded_for`) uchun to'g'ri.
    - ⚠ (tarmoq) Global limit: `GLOBAL_RATE_LIMIT_PER_HOUR`, standart 100 (compose
      ham), Heroku uchun README'da 60 tavsiya. Faqat `source="web"` yangi skanlar
      (netguard bloklagan ham — DNS so'rovi baribir bo'lgan); qayta ishlatilgan natija,
      import va dev skanlari hisoblanmaydi. Tekshiruv tartibi: cooldown → IP → domen →
      global (aniqroq xabar birinchi). `0` (o'chirish) ruxsat etilmaydi.
    - ⚠ (tarmoq/xavfsizlik) Heroku Key-Value Store o'z-o'zidan imzolangan sertifikat
      beradi: `REDIS_TLS_VERIFY=false` — shifrlash bor, sertifikat va hostname
      tekshirilmaydi (Heroku hujjatlaridagi tavsiya). Standart `true`.
    - ⚠ (saqlash) Research importi Heroku image'ida o'chirilgan: `heroku.yml`
      `build.config` → Dockerfile `ARG`/`ENV SERGAK_API_RESEARCH_IMPORT=false`, shuning
      uchun `heroku run` ham rad etiladi (chiqish kodi 3, bazaga ulanilmaydi). Config var
      bilan qayta yoqish mumkin — bu ataylab qilinadigan ish. `set-disclosure` cheklanmagan
      (research saytlari yo'q bo'lsa, ta'siri yo'q).
    - ⚠ (tarmoq) Frontend production'da API'ga yetib bo'lmasa (tarmoq xatosi, JSON
      bo'lmagan javob — Heroku H10/H12/H20, 35 s timeout) 2, 4, 8, 10 … s oraliqda
      ~2 daqiqa qayta urinadi, `POST /scan` ham. Takroriy skan yaratilmaydi: API shu host
      bo'yicha cooldown'da mavjud skanni qaytaradi. JSON xatolar (503, 429, 422)
      qayta urinilmaydi.
    - ✔ `Dockerfile` `api/` dan repozitoriy ildiziga ko'chirildi: Heroku build konteksti
      Dockerfile papkasi, image esa yadroni (`sergak/`) ham o'z ichiga oladi. CMD va
      HEALTHCHECK `$PORT` (standart 8000); `--no-proxy-headers` — XFF'ni faqat ilova
      o'qiydi. `.dockerignore` ga `frontend` (node_modules kontekstga tushmasin).
    - ✔ `DATABASE_URL`, `REDIS_URL`, `KEY_VALUE_URL` prefikssiz ham o'qiladi
      (`SERGAK_API_*` ustun). `postgres://` → `postgresql+psycopg://`. `REQUIRE_TLS`
      (Heroku image'ida `true`): Postgres `sslmode` yo'q bo'lsa `require` qo'shiladi,
      `disable/allow/prefer` va SQLite — xato; Redis faqat `rediss://`; CORS faqat
      `https`. Sozlama xatolarida kiritilgan qiymat (parol) ko'rsatilmaydi.
    - ✔ CORS: faqat `sxema://host[:port]`; `*`, wildcard, yo'l — ishga tushmaydi. JSON
      ro'yxat yoki vergul bilan. Preview deploy'lar CORS'dan o'tmaydi.
    - ✔ Postgres pool: `pool_size=5, max_overflow=2, pool_pre_ping` (essential-0 — 20
      ulanish; web + worker ≤ 14, release va `heroku run` uchun joy qoladi).
    - ✔ `sergak-api release` = `check-image` (ichida `assert_passive`), keyin `migrate`;
      tekshiruv o'tmasa migratsiya qo'llanmaydi.
    - ✔ Frontend: `VITE_API_BASE` → `VITE_API_BASE_URL`; production'da berilmasa —
      so'rov yuborilmaydi, xato; Vercel build'ida (`VERCEL=1`) build yiqiladi; faqat
      `https` (localhost bundan mustasno). `VITE_DEMO` olib tashlandi: mock faqat
      `import.meta.env.DEV` shoxchasida dinamik import — production bundle'da yo'q
      (CI `dist/` ni grep qiladi). Dev'dagi Vite proxy (`/api`) qoladi — u faqat lokal.
    - ✔ `/health` mosligi: `api_version` major.minor, `schema_version`, `rules_version`
      `profile.json` dagi qiymatlar bilan (`export_profile.py` — `api_compat`,
      `schema_version`); farq — ro'yxatli ogohlantirish, sahifalar ishlashda davom etadi.
      "Server uyg'onmoqda" banneri javob 4 s dan kechiksa ham chiqadi.
    - ✔ `vercel.json` — faqat `rewrites: /(.*) → /index.html` (statik fayllar Vercel'da
      rewrite'dan oldin beriladi); test proksi/tashqi manzil yo'qligini tekshiradi.

59. **Deploy: Eco dyno'lar, xavfsizlik header'lari, qabul testi (2026-11-02).** Talablar —
    muallifniki. Status/q ga ta'sir yo'q.
    - ⚠ (tarmoq) `scripts/acceptance_scan.py` deploy qilingan frontend va API'ga oddiy
      passiv skan yuboradi (`sergak passive --json`, har biriga bir marta); faqat
      `https://`, natija saqlanmaydi. Qo'lda ishga tushiriladi, CI'da emas (testlari soxta
      skan bilan, tarmoqsiz).
    - ✔ CSP ikki qatlamda: `vercel.json` header'i (`connect-src 'self' https:`,
      `frame-ancestors 'none'`) va build'da `index.html` ga `<meta>` (`connect-src 'self'
      <API origin>`, `VITE_API_BASE_URL` dan). Sabab: Vercel `vercel.json` ni build'dan
      oldin o'qiydi va muhit o'zgaruvchilarini qo'llamaydi; brauzer ikkala siyosatni
      bajaradi, natija — aniq API origin. Ikkalasi bitta `buildCsp()` dan (test bir
      xilligini tekshiradi).
    - ✔ `style-src`/`font-src 'self'` — Google Fonts emas: shriftlar `@fontsource`
      orqali bundle'da, sayt Google Fonts'ga murojaat qilmaydi; ruxsat qo'shish keraksiz
      tashqi manba bo'lardi. `img-src 'self' data:` — `index.html` dagi `data:` ikonka.
      Headless Chrome'da (dist + `vercel.json` header'lari + fixture'lardan soxta API)
      `/`, `/reyting` CSP buzilishisiz ishladi, Recharts chizildi; inline skript (nazorat)
      bloklandi.
    - ✔ API: `SecurityHeaders` — sof ASGI middleware, eng tashqi qatlam (CORS preflight,
      404/422/429 ham); ilova qo'ygan `Server` olib tashlanadi, uvicorn
      `--no-server-header` (heroku.yml, Dockerfile, compose). `/docs` (Swagger UI, CDN
      skriptlari) CSP tufayli ochilmaydi — API uchun maqbul.
    - ✔ API'ga `Permissions-Policy` va `COOP` qo'shilmadi (talabda yo'q): qabul testi API
      uchun `permissions`, `coop` — `missing` ko'rsatadi; bu kutilgan natija sifatida
      testda va README'da qayd etilgan.
    - ✔ README: `ps:scale web=1:eco worker=1:eco`, `heroku ps` bilan tekshirish, Billing'da
      Eco Dynos Plan obunasi.

60. **59-bandga muallif tuzatishlari (2026-11-02).** 59-banddagi CSP ikki qatlami va API
    header'lari bo'yicha qarorlar o'rniga:
    - ✔ CSP faqat `vercel.json` header'ida, `connect-src 'self' <API origin>` aniq; `<meta>`
      CSP olib tashlandi. Repozitoriyda namuna `https://sergak-api.invalid` (`.invalid` —
      zaxira TLD): haqiqiy origin yozilmaguncha Vercel build'i yiqiladi. Build
      (`checkVercelCsp`) `vercel.json` dagi yagona origin `VITE_API_BASE_URL` origin'i
      bilan bir xilligini tekshiradi; `VITE_API_BASE_URL` berilmagan build (CI) —
      solishtirilmaydi.
    - ✔ Shriftlar o'zgarishsiz (`'self'`).
    - ✔ API'ga `Permissions-Policy: camera=(), microphone=(), geolocation=()` va
      `Cross-Origin-Opener-Policy: same-origin`; qabul testi API uchun ham to'liq q = 1
      kutadi (header olib tashlansa — kamchilik sifatida chiqishi ham testda).
    - ✔ `/docs`, `/redoc` faqat `SERGAK_API_ENV=dev` da; production'da `404`.
      `/openapi.json` qoladi.

61. **Heroku: worker web dyno ichida (`sergak-api serve-all`, 2026-11-02).** Talab —
    muallifniki (ikki Eco dyno 1000 soatlik limitdan oshadi).
    - ⚠ (tarmoq) Heroku'da bir vaqtda ko'pi bilan 2 ta skan (`WORKER_MAX_JOBS=2`,
      `heroku.yml` `build.config` → image `ENV`; config var bilan o'zgartiriladi). Eco
      dyno uxlasa worker ham uxlaydi: navbatdagi skanlar uyg'ongach davom etadi
      (arq navbati Redis'da qoladi).
    - ✔ Ikki alohida OS jarayoni (`subprocess`), bitta event loop emas: yadro sinxron.
      Supervisor SIGTERM/SIGINT'ni ikkalasiga yuboradi, 25 s kutadi (Heroku 30 s
      beradi), keyin SIGKILL; chiqish kodi 0. Biri kutilmaganda to'xtasa (0 bilan ham) —
      ikkinchisi to'xtatiladi, chiqish kodi o'sha jarayonniki (0 yoki signal — 1).
      Heroku SIGTERM'ni dyno'dagi barcha jarayonlarga ham yuboradi — bolalar ikki marta
      olishi mumkin; uvicorn va arq buni toza ko'taradi (lokal sinovda tekshirildi).
    - ✔ Tekshiruvlar: avval qisqa `python -m sergak_api.supervisor preflight` jarayoni
      (sozlamalar, `assert_passive_only`, `IP_HASH_KEY`, `VANTAGE`); o'tmasa jarayonlar
      ishga tushmaydi. API (lifespan) va worker (startup) o'z tekshiruvlarini saqlaydi.
      Supervisor'ning o'zi yadro, pydantic, SQLAlchemy'ni import qilmaydi (`cli.py` da
      og'ir importlar dangasa): RSS 60 → 16 MB (test bilan qotirilgan).
    - ✔ Xotira (lokal, README jadvali): jami ~216 MB RSS / ~180 MB PSS eng yomon holatda —
      512 MB ichida. Skan yuki lokal TLS stendida o'lchandi (tashqi saytlarga so'rovsiz).
    - ✔ `worker` process turi `heroku.yml` da qoladi (pullik rejim uchun), README'da
      `ps:scale web=1:eco worker=0`.

62. **API: HTTP → HTTPS yo'naltirish (`X-Forwarded-Proto`, 2026-11-02).** Talab —
    muallifniki (acceptance: `api.sergak.dev` da `https_redirect` missing edi).
    - ⚠ (tarmoq) `TRUST_PROXY=true` da `X-Forwarded-Proto` ning oxirgi qiymati `http`
      bo'lsa — `308` → `https://<host><path>[?query]`, barcha marshrutlarda (`/health`
      ham). 308 metod va tanani saqlaydi; yo'naltirilgan `POST /scan` skan
      yaratmaydi va limitlarga hisoblanmaydi. `TRUST_PROXY=false` da header e'tiborsiz.
    - ✔ Oxirgi qiymat — X-Forwarded-For bilan bir xil qoida (ishonchli proksi qo'shgani).
    - ✔ Host header: hostname yoki `[IPv6]`, ixtiyoriy port; port tashlanadi, kichik
      harf. Yaroqsiz yoki bir nechta Host — `400` (Location'ga ixtiyoriy matn tushmaydi).
      Yo'l `raw_path` dan (percent-encoding saqlanadi), query qo'shiladi.
    - ✔ Middleware `SecurityHeaders` ichida: 308/400 javoblarda ham xavfsizlik
      header'lari bor.

63. **rules-v2.3 / rules-v2.3.1: SPF domeni CNAME — DMARC majburiy bo'lsa `spf`
    taalluqli emas (sxema 4 o'zgarmaydi; 2026-11-02).** Qoida — muallifniki (sabab:
    `api.sergak.dev` — Heroku'ga CNAME, unga TXT/SPF qo'yib bo'lmaydi). Muallif 1–3 va 5
    bandlarni tasdiqladi; 4-band va korpus muallif tuzatishi bilan **rules-v2.3.1**
    da (Sergak 0.4.3). `rules-v2.3` tegi (Sergak 0.4.2, 0df7201) push qilingan —
    ko'chirilmadi (57-band), tuzatish yangi `rules-v2.3.1` tegi.
    - ⚠ (muallif, v2.3.1) CNAME **alohida so'rov bilan emas**, SPF domenining (`dns.domain`
      — host, "www." siz) TXT javobidagi CNAME zanjiridan aniqlanadi: dnspython
      `Answer.canonical_name` (yozuv yo'q bo'lsa `NoAnswer.response().canonical_name()`,
      `NXDOMAIN.canonical_name`) so'ralgan nomdan farq qilsa — CNAME. Dalil:
      `dns.cname = {status, records, domain, target}` (`target` — zanjir oxiri, kichik harf,
      nuqtasiz). Javobdagi SPF xom holda `dns.spf.records` da qoladi, `dns.spf.cname =
      <maqsad>`; include/redirect'lari o'qilmaydi. **CNAME maqsadining TXT'i hech qachon
      SPF sifatida baholanmaydi** — faqat observed'da ("CNAME maqsadiniki, baholanmadi").
      (v2.3 da: alohida `CNAME` so'rovi, CNAME bo'lsa TXT so'ralmagan.)
    - ⚠ (muallif) CNAME bo'lsa va DMARC (o'zi yoki meros) majburiy bo'lsa — `spf =
      not_applicable`, sabab "CNAME'ga TXT/SPF qo'yib bo'lmaydi; himoyani DMARC
      ta'minlaydi"; observed: `<domen> CNAME <maqsad>`, `DMARC (<domen>): <siyosat>`.
      DMARC majburiy bo'lmasa — `missing` (avvalgidek).
    - ⚠ (status) "Majburiy" = amaldagi siyosat (`dmarc_policy`: meros bo'lsa `sp=`,
      bo'lmasa `p=`) `reject` (istalgan pct) yoki `quarantine` va `pct > 0`.
      `quarantine; pct=0` — amalda `p=none` (DMARC check'i ham q=0) → `missing`.
      `quarantine; 0<pct<100` (DMARC q=0.5) → taalluqli emas. Bir nechta DMARC yozuvi,
      `p=` yo'q yoki yaroqsiz — majburiy emas → `missing`.
    - ⚠ (status) CNAME bo'lsa-yu DMARC so'rovi xato bilan tugasa — `spf = not_measured`
      (taalluqli emasmi yoki yo'qmi, aniqlab bo'lmaydi).
    - ⚠ (muallif, v2.3.1) TXT so'rovi xato bilan tugasa — `spf = not_measured` (CNAME
      bormi, aniqlab bo'lmaydi; `dns.cname.status = error`). (v2.3 da: CNAME so'rovi xato
      bo'lsa SPF TXT'dan avvalgidek o'qilgan.) Eski dalilda `dns.cname` yo'q — avvalgidek.
    - ⚠ (status, yangi skanlar) Kollektor o'zgargani uchun: CNAME domen DMARC'siz yoki
      DMARC majburiy bo'lmasa, v2.2 da CNAME maqsadining SPF'i bo'yicha baholangan
      (masalan, q=1) bo'lsa, endi `missing`. Saqlangan dalillar qayta baholanganda
      o'zgarmaydi (ularda `dns.cname` yo'q).
    - ✔ Faqat SPF domeni tekshiriladi, host emas: `www.<domen>` CNAME bo'lsa ham SPF
      `<domen>` da (u CNAME emas) — v2.2 dagidek o'qiladi.
    - ✔ Korpus: `spf-cname-dmarc-enforced` (meros `p=reject`),
      `spf-cname-dmarc-not-enforced` (meros `p=reject; sp=none`) va (v2.3.1, muallif)
      `spf-cname-target-spf` (CNAME maqsadida `v=spf1 -all`, meros `p=none`);
      `expected.json` `rules-v2.3.1` bilan qotirildi. Frontend fixture'lari qayta eksport.
    - ✔ `/stats?rules_version=` naqshi patch qismini qabul qiladi (`rules-v2.3.1`).
    - **v2.2 → v2.3.1 farqi** (`rules-v2.2` va joriy yadro bilan to'g'ridan-to'g'ri
      baholash: 18 korpus holati + 5 review hisoboti + review-private; `python
      scripts/check_rules_invariant.py --no-pytest --ref rules-v2.2` ham) — faqat ikki
      holat. `rules-v2.3` va `rules-v2.3.1` dvigatellari saqlangan dalillarda bir xil
      (farq 0): o'zgarish kollektorda (CNAME qanday aniqlanadi, TXT xatosi).

      | holat (korpus) | check | rules-v2.2 | rules-v2.3 / v2.3.1 |
      |---|---|---|---|
      | SPF domeni CNAME, DMARC majburiy (`spf-cname-dmarc-enforced`) | `spf` | `missing` | `not_applicable` (sababi bilan) |
      | SPF domeni CNAME, maqsadida SPF bor, DMARC majburiy emas (`spf-cname-target-spf`) | `spf` | `ok`, q=1 (maqsad SPF'i) | `missing` |
      | SPF domeni CNAME, DMARC majburiy emas (`spf-cname-dmarc-not-enforced`) | `spf` | `missing` | `missing` (farq yo'q) |

64. **Frontend: natijani saqlash va ulashish (2026-11-02).** Talab — muallifniki; serverga
    yangi endpoint yo'q, CSP (`vercel.json`) o'zgarmagan.
    - ✔ JSON — `GET /scan/{id}` dagi `report` (Report.to_dict) o'zgarishsiz; fayl nomida
      baholangan host (faqat `[a-z0-9.-]`) va skan sanasi (`collected_at`, mahalliy).
    - ✔ PDF — brauzerning chop etishi; tafsilotlar ekranda yopiq bo'lsa ham DOM'da
      (`.collapsed`), chop etishda ochiq. Mobil `max-width` qoidalari faqat `screen`:
      aks holda A4 (~720px) mobil ko'rinishga tushardi (headless skrinshotda topildi).
      Skan vaqti `formatDate` (uz-UZ) + UTC farqi — hujjat boshqa zonada o'qilishi mumkin.
    - ✔ `/skan/<scan_id>` — `openScan`: UUID4 bo'lmagan id'da so'rov yuborilmaydi; 404
      (research, noma'lum) — bitta tushunarli xabar (research va noma'lumni ajratmaydi:
      API ham ajratmaydi). Havola orqali ochilgan natija "mavjud natija" deb
      ko'rsatilmaydi; dev demo natijasida `scan_id` yo'q — havola tugmasi yo'q.
    - ✔ Yangi skan tugaganda manzil satri `/skan/<scan_id>` ga o'tadi (orqaga tugmasi
      formaga qaytaradi).
    - ✔ (muallif tuzatishlari) Fayl nomida host port bilan, `[a-z0-9.-]` dan boshqa
      belgilar `_` (IPv6, port). `/skan/<id>` kutishi: 2 daqiqa, oraliq 1.5 s dan ikki
      baravar 10 s gacha; tugamasa — "Skan hali tugamadi…" (408). To'g'ridan-to'g'ri
      kirish — mavjud SPA rewrite; vercel CLI'siz test Vercel tartibini (fayl, keyin
      rewrite) simulyatsiya qiladi, asset yo'llari absolyut.

65. **API: `GET /` va `HEAD /` (2026-11-02).** Talab — muallifniki (`api.sergak.dev`
    skanida `valid=False`: `/` 404).
    - ✔ `200 {"service": "sergak-api", "web": "https://www.sergak.dev"}` — doimiy matn,
      versiya/sozlama yo'q; `www` ga yo'naltirilmaydi (skaner API'ni baholasin).
    - ✔ Middleware bir xil: xavfsizlik header'lari, `TRUST_PROXY` da HTTP → 308, CORS.
      API'da so'rovlar bo'yicha umumiy rate-limit yo'q (limitlar faqat `POST /scan` da),
      shuning uchun `/` ham `/health` kabi: alohida istisno qo'shilmagan.
    - ✔ OpenAPI'da ko'rsatilmaydi (`include_in_schema=False`). Skaner qoidalari, korpus,
      teglar o'zgarmagan.

66. **API: `GET /stats` keshi (2026-11-02).** Talab — muallifniki (har so'rovda DB
    agregatsiyasi: barcha mos skanlar o'qiladi va `stats.compute`).
    - ✔ Jarayon xotirasida, kalit (`pool`, `by_sector`, `rules_version`), 60 s
      (`STATS_CACHE_SECONDS`, `0` — o'chiq). Redis emas: web — bitta uvicorn jarayoni
      (serve-all); bir nechta jarayonda har biri o'z keshi, eskirish baribir ≤ 60 s.
      Hisoblash qulf ostida (muddat tugaganda agregatsiya bir marta); xato keshlanmaydi.
    - ✔ Javob formati o'zgarmagan (`jsonable_encoder` natijasi, test bilan solishtirilgan).
      `Cache-Control: public, max-age=60` faqat 200 javobda; CORS `Vary: Origin` qo'yadi —
      umumiy kesh boshqa origin'ga noto'g'ri `Access-Control-Allow-Origin` bermaydi.
    - ✔ Yangi skan yoki import `/stats` da ko'pi bilan 60 s kechikib ko'rinadi
      (keshni tozalash yo'q — worker alohida jarayon). Umumiy GET rate-limit yo'q (muallif).

67. **Frontend: brend belgisi va favicon (2026-11-03).** Talab — muallifniki; variant
    (A: "S" + markazdagi gorizontal skan chizig'i) muallif tomonidan tanlangan.
    - ✔ Belgi o'zimizniki: `frontend/brand/mark.svg` — ikki elliptik yoydan iborat path
      (matn/shrift yo'q), stok/Flaticon ikonka ishlatilmagan; litsenziya — loyiha bilan bir.
      Rang faqat `--teal` (fon), "S" oq, chiziq 55% shaffof oq; `@media` yo'q (ilovada
      qorong'i rejim token'lari yo'q, teal qora tabda ham ko'rinadi).
    - ✔ PNG/ICO — `scripts/build-icons.mjs`: tizimdagi `google-chrome` headless, DevTools
      protokoli orqali (yangi npm dependency yo'q); build'ning qismi emas, natijalar
      repo'da. Variantlar (`square`, `maskable` 0.8, chiziqsiz) render paytida DOM'da
      yasaladi — geometriyaning yagona manbai `mark.svg`.
    - ✔ `favicon.ico` 16px kadrida chiziq yo'q: 16px da chiziq kulrang dog'ga aylanadi
      (kattalashtirilgan render bilan tekshirilgan). `favicon.svg` (zamonaviy brauzerlar
      tabda shuni ishlatadi) — to'liq belgi.
    - ✔ og-image: fon `--ink`, IBM Plex Mono/Sans — `@fontsource` lokal woff2
      (`@font-face`), skript `document.fonts` holatini tekshiradi (tizim shriftiga
      tushib qolsa — xato). Meta teglar barcha sahifalar uchun umumiy; skan ma'lumoti
      qo'yilmaydi.
    - ✔ Ranglar: manifest `theme_color` `--teal`, `background_color` `--paper`;
      `<meta name="theme-color">` yorug' — `--teal`, qorong'i — `--ink`.
    - ✔ CSP (`vercel.json`) o'zgarmagan: manifest `manifest-src` yo'q — `default-src 'self'`
      qamraydi; header/print'dagi belgi — `<img src="/favicon.svg">` (`img-src 'self'`).
      Headless sinovda (vercel.json header'lari bilan) CSP buzilishi va konsol xatosi yo'q,
      manifest va favicon 200. `vite.svg` repo'da allaqachon yo'q edi.

68–82-bandlar — **aktiv qism (2-bosqich) arxitektura qarorlari, AD-1..AD-15 (2026-11-12).**
Dissertatsiya arxitektura rejasida kelishilgan, muallif tomonidan berilgan. Bular reja
darajasidagi qarorlar: yozilgan paytda kodda tatbiq etilmagan; passiv yadro, `rules-v2.x`
qoidalari va (d) bo'limdagi sxema 4 o'zgarmagan.

68. **AD-1. Aktiv check'lar darajalari.** Uch daraja: A0 va A1 — tanasiz GET; A2 — xavfsiz
    payload GET parametrlarida (aniqlash, ekspluatatsiyasiz).
    - Asos: "zaifliklar skaneri" mavzusiga mos; ekspluatatsiya xavfdan tashqarida.

69. **AD-2. Aktiv qism faqat lokal CLI.** Token majburlanmaydi; `--scope` — texnik chegara
    + ogohlantirish.
    - Asos: ZAP/Nikto bilan bir xil holat; token faqat API/multi-tenant ochilsa kerak.

70. **AD-3. Scope — aniq host'lar.** `www` va subdomenlar avtomatik kirmaydi.
    - Asos: skaner belgilangan host'dan tashqariga chiqmasligi uchun (texnik chegara).

71. **AD-4. DNS pinning.** Butun skan davomida amal qiladi.
    - Asos: DNS rebinding orqali scope'dan chiqishni yopish.

72. **AD-5. Yagona `ActiveTransport`.** 2 so'rov/s, parallellik 1, budjet 150 (chegara 500).
    - Asos: sayt ishiga ta'sir qilmaslik.

73. **AD-6. 429/503/WAF bloklash — o'lchov xatosi.** Skan incomplete.
    - Asos: o'lchov xatosi xavfsizlik topilmasi emas (passivdagi tamoyil).

74. **AD-7. A1.3 da fayl mazmuni saqlanmaydi.** Faqat imzo natijasi saqlanadi.
    - Asos: boshqa tashkilot sirlarini saqlamaslik.

75. **AD-8. A0 izchillik koeffitsienti `c` va `T_cov`.** Mavjud `T` o'zgarmaydi.
    - Asos: qamrov soxtaligini alohida o'lchash.

76. **AD-9. A1 va A2 natijalari P/E/T ga kirmaydi.** Alohida nuqsonlar ro'yxati.
    - Asos: nazorat va nuqsonni aralashtirmaslik.

77. **AD-10. Aktiv qoidalar alohida versiyalanadi.** `active-rules-vX` teglari bilan.
    - Asos: `rules-v2.x` muzlatilgan, takrorlanuvchanlik.

78. **AD-11. A2 zaiflik check'lari.** Aniqlash darajasida, zararli ekspluatatsiyasiz; POST
    faqat `--allow-forms` bilan.
    - Asos: mavzuga mos, lekin saytga zarar bermaydi; aniqlik ochiq nishonlarda o'lchanadi.

79. **AD-12. A0.2 crawl chuqurligi 1.** Bosh sahifadan ≤ 20 same-origin yo'l; to'liq/AJAX
    spider yo'q.
    - Asos: soddalik va takrorlanuvchanlik; chuqurroq qamrov kelajakdagi ish, ochiq cheklov
      sifatida yoziladi.

80. **AD-13. A2 topilmasini tasdiqlash.** Baseline + qayta o'lchov bilan; ishonch darajasi
    shundan kelib chiqadi.
    - Asos: false positive'ni kamaytirish; precision da'vosining asosi.

81. **AD-14. `/scanner` shaffoflik sahifasi.** Statik HTML (Vercel `public` papka), React
    ilovasiga bog'liq emas.
    - Asos: bog'lanish nuqtasi SPA yuki yoki nosozligidan qat'i nazar doim ochilishi kerak.

82. **AD-15. Aktiv saqlash sxemasi.** Passiv hisobotlar `schema_version` 4 (baytiga
    tegilmaydi), aktiv mazmunli hisobot 5; o'quvchi ≤ 5 qabul qiladi, undan yuqoriga
    `UnsupportedSchema`.
    - Asos: eski o'quvchi aktiv hisobotni jim buzib o'qimasligi, balki tushunarli to'xtashi
      (invariant falsafasi).

82a. **AD-16. A2 — signal, tasdiq emas.** Zaiflik check'lari "zaiflik topdim" demaydi:
    SIGNAL + TASDIQ DARAJASINI (yuqori/o'rta/past) qaytaradi. Signal ≠ tasdiq; vosita soxta
    da'vo qilmaydi.
    - Asos: aktiv skanerlarda false-positive asosiy muammo; ishonch darajasi aniqlik da'vosining
      asosi (passivdagi "o'lchash xatosi topilma emas" tamoyilining davomi).

82b. **AD-17. A2 faqat mavjud GET parametrlarini sinaydi.** A0.2 topgan URL'lardagi `?param=`
    lar; yangi parametr o'ylab topilmaydi, POST/forma yo'q (`--allow-forms` — keyingi ish).
    - Asos: sayt holatini o'zgartirmaslik va ko'r-ko'rona fuzzing qilmaslik; takrorlanuvchanlik.

82c. **AD-18. A2 ikki bayroqli opt-in.** `--active-vuln` **va** `--i-understand` ikkalasi kerak;
    bittasi yetmasa A2 umuman ishga tushmaydi (A0/A1 avvalgidek). Standart — o'chiq.
    - Asos: A2 birinchi marta payload yuboradi; aniq, ataylab yoqish talab qilinadi.

82d. **AD-19. A2.1 marker inert.** Zararsiz alfanumerik belgi (`sgk`+hex), `<script>` EMAS;
    marker BAJARILMAYDI — faqat "qaytdimi va qaysi kontekstda" o'qiladi.
    - Asos: aniqlash darajasi, ekspluatatsiyasiz; markerning o'zi reflection'ni buzmaydi.

83. **Yadro: aktiv faza interfeysi, Sergak 0.5.0 (2026-11-12).** Talab — muallifniki;
    AD-15 ning tatbiqi. Faqat interfeys: aktiv check mantig'i yo'q.
    - ✔ `Evidence.active: ActiveEvidence | None` (`scope`, `probes`, `budget` — placeholder),
      `Finding.phase` (standart `passive`), `Finding.probe_ids` (probe id'lari, indeks emas;
      id so'rovlar jurnalidagi yozuv id'si bilan bir xil). `Check.finding()` fazani
      check'dan oladi.
    - ✔ Standart qiymat JSON'ga yozilmaydi: `active` — `None` bo'lsa, `phase` — passiv
      bo'lsa, `probe_ids` — bo'sh bo'lsa. Passiv hisobot sxema 4 va `rules-v2.3.1` tegi
      yadrosi chiqishi bilan bayt-bayt bir xil (`tests/test_active_interface.py`: `review/`,
      `tests/data`, korpus). Aktiv mazmunli hisobot — sxema 5; sxema ≤ 4 faylda aktiv
      kalitlar — `SchemaError`; sxema > 5 — `UnsupportedSchema`.
    - ✔ `SCHEMA_VERSION = 4` (passiv yozuv; API shuni ko'rsatadi) o'zgarmagan,
      `ACTIVE_SCHEMA_VERSION = MAX_SCHEMA_VERSION = 5`. `__version__` 0.4.3 → 0.5.0 (ommaviy
      interfeys kengaydi); `RULES_VERSION` o'zgarmagan — paket versiyasi qoidalar
      versiyasidan ajratilgan.
    - ✔ Versiya o'zgargani uchun frontend fixture'lari qayta eksport qilindi (farq faqat
      `engine_version`/`analyzer_version` satrlarida). `test_newer_schema_gives_clear_error`
      endi `MAX_SCHEMA_VERSION + 1` ni tekshiradi (5 — o'qiladigan sxema).
    - ✔ Registr va `Engine` o'zgarmagan: `Phase.ACTIVE` bor edi, filtr `Engine.checks()` da,
      registr hammasini qaytaradi (`assert_passive_only()` aktiv plaginni ko'rishi uchun).

84. **`sergak-active` paketi skeleti va plagin ulanishi (2026-11-12).** Talab —
    muallifniki. Faqat paket, ulanish va qo'riqlash: aktiv check mantig'i yo'q.
    - ✔ `sergak-active/` (0.1.0), `sergak==0.5.0` ga aniq pin (aktiv interfeysli yadro;
      pin `sergak.__version__` ga tengligi test bilan tekshiriladi). Yagona ulanish nuqtasi —
      `[project.entry-points."sergak.checks"] active = "sergak_active.checks"`; ikkinchi
      guruh yoki alohida CLI skripti yo'q. Yadro `sergak_active` ni nomi bilan import
      qilmaydi (test: yadro kodida bu satr umuman yo'q).
    - ✔ `sergak_active.checks`: bitta placeholder (`active_placeholder`, `Phase.ACTIVE`, har
      doim `not_measured` — "hali tatbiq etilmagan") va `run_active(args)` (plagin versiyasi
      va aktiv check'lar ro'yxati; tarmoqqa chiqmaydi; kod 3). `scope.py`, `transport.py`,
      `probes/`, `rules/` — docstring va bo'sh interfeys.
    - ✔ `sergak active`: aktiv check yo'q — avvalgi xabar va kod 3 (o'zgarmagan). Bor bo'lsa —
      `registry.plugins()` (entry point yuklagan obyektlar) ichidan `run_active` chaqiriladi.
    - ✔ Server qo'riqlashi o'zgarmagan (API lifespan, worker, supervisor, `check-image`
      build va release'da); endi haqiqiy plagin bilan isbotlangan: CI `guard` job'i —
      bir martalik muhit (yadro + API + plagin), `check-image` 1 qaytaradi, API va worker
      `PolicyViolation` bilan ishga tushmaydi. Bu yetkaziladigan image emas: `image` job'i
      o'zgarmagan, Dockerfile plaginni COPY qilmaydi, `.dockerignore` da ham bor.
    - ✔ Yadro `pyproject.toml`: `include = ["sergak", "sergak.*"]`. Avvalgi `["sergak*"]`
      bilan `sergak-active/` yadro wheel'iga kirib qolardi (build qilib tekshirilgan).
    - ✔ Plagin API testlari yuguradigan muhitga (`.venv`) o'rnatilmaydi — u yerda
      `api/tests` ataylab yiqiladi. `sergak-active/tests` alohida muhitda (CI `active` job'i).

85. **ScopeGate: scope, DNS mahkamlash, ichki manzillar, rozilik — `sergak-active` 0.2.0
    (2026-11-12).** Talab — muallifniki (AD-2, AD-3, AD-4 ning tatbiqi). Tarmoqqa
    chiqilmaydi: transport hali yo'q.
    - ✔ `Scope.parse("a,b,*.c")`: vergul bilan ro'yxat (`--scope` bitta satr). Normalizatsiya
      — `sergak.target.parse` ning o'zi. `example.uz` `www` ni o'z ichiga olmaydi;
      `*.example.uz` — faqat bitta daraja, apex'siz. `ScopeError`: bo'sh ro'yxat/yozuv;
      sxema, yo'l, port, login; `*` boshida bo'lmagan wildcard; public suffix ustidagi
      wildcard (`*.uz`, `*.co.uz` — `publicsuffixlist`); IP ustidagi wildcard. Bitta
      noto'g'ri yozuv butun scope'ni rad etadi.
    - ✔ `ScopeGate(scope, resolver, allow_private=False)`: `resolver` majburiy, standart
      resolver yo'q (modulda `socket`/DNS kodi yo'q — test bilan). `start()` — nishon scope'da
      bo'lmasa `OutOfScope`; nishon va barcha aniq host'lar bir martadan resolve qilinadi.
      `pin()` — birinchi murojaatda bir marta, keyin resolver chaqirilmaydi (DNS o'zgarsa ham
      IP o'zgarmaydi); wildcard host'i — birinchi murojaatda. Mahkamlanadigan IP — javobdagi
      birinchisi. Resolver xatosi yoki bo'sh javob — `ResolutionError`; aniq scope host'i
      resolve bo'lmasa ham skan boshlanmaydi.
    - ✔ Ichki manzil ta'rifi bitta: `netguard._is_forbidden` → ommaviy
      `netguard.is_forbidden_ip` (eski nom — alias; `check_url` shuni chaqiradi, mantiq
      o'zgarmagan — invariant, korpus va yangi `tests/test_netguard_public.py`). Yadro 0.5.0
      da qoladi: 0.5.0 push qilinmagan, bu nom uning asl ta'rifiga kiradi. Javobdagi **barcha**
      manzillar tekshiriladi; bittasi ichki va `--allow-private` yo'q — `PrivateAddressBlocked`.
      IP-literal resolve qilinmaydi, lekin siyosatdan o'tadi.
    - ✔ `run_active` tartibi: scope va nishon (tarmoqsiz) → ogohlantirish va rozilik
      (`--i-understand` yoki terminalda `ha`; terminal bo'lmasa so'ralmaydi — rozilik yo'q) →
      shundan keyingina `ScopeGate`. Rozilik saqlanmaydi; token/yozma ruxsat talab qilinmaydi.
      Chiqish kodi: 2 — scope/DNS/ichki manzil rad etdi; 3 — rozilik yo'q yoki transport yo'q.
      Haqiqiy CLI'da resolver berilmaydi: DNS so'ralmaydi (`NotImplementedError` → kod 3);
      to'liq oqim testlarda soxta resolver bilan.
    - ✔ Yadro CLI: `active` ga `--allow-private`, `--i-understand`; plaginsiz xabar va kod 3
      o'zgarmagan. Scope'dan tashqari host'ni `not_measured` deb belgilash va redirect
      kuzatuvi — transport ishi (keyingi bosqich). 2-bosqichning ikkita skelet testi
      yangilandi (`Scope().allows`, bayroqsiz xabar matni).

86. **ActiveTransport: budjet, tezlik, mahkamlangan IP, redirect, jurnal — `sergak-active`
    0.3.0 (2026-11-12).** Talab — muallifniki (AD-4, AD-5, AD-6 ning tatbiqi). Aktiv check
    mantig'i yo'q; yadroga maydon qo'shilmagan.
    - ✔ Haqiqiy CLI bu bosqichda tarmoqqa chiqmaydi (muallif qarori — check'siz, sababsiz
      so'rov yuborilmaydi): rozilikdan keyin `--rate/--budget/--timeout` tekshiriladi va
      "check'lar hali yo'q: so'rov yuborilmadi", kod 3; tizim resolver'i ulanmagan. Transport
      faqat kutubxona sifatida sinaladi.
    - ✔ Ulanish — stdlib (`http.client` + `ssl`), faqat `ScopeGate` mahkamlagan IP'ga
      (`pinned_connect` IP-literaldan boshqasini qabul qilmaydi; modulda resolve kodi yo'q);
      TLS SNI va sertifikat tekshiruvi host nomi bilan, `Host:` ham. TLS tekshiruvi doim
      yoqiq (certifi); sertifikat xatosi — `tls_error`, tekshiruvsiz qayta urinish yo'q
      (passivdan farqli: aktiv so'rov ishonchsiz ulanishga yuborilmaydi). Har so'rov yangi
      ulanish, `Accept-Encoding: identity`.
    - ✔ Faqat tanasiz GET/HEAD (`ALLOWED_METHODS`), erkin header yo'q. Chaqiruvchi xatosi
      (boshqa usul, tana, sxema, chegaradan yuqori sozlama) — `ValueError`, jim kesilmaydi.
    - ✔ Chegaralar `request()` ichida: tezlik 2/s (ko'pi 5; oldingi so'rov **tugaganidan**
      ≥ 1/rate, soat injekt), parallellik 1 (`Lock`), budjet 150 (ko'pi 500), timeout 10 s
      (ko'pi 30; ulanish va har o'qish, umumiy muddat o'qishlar orasida), tana 64 KB.
      Budjetdan tarmoqqa ketgan har so'rov yechiladi — redirect qadamlari va 429/503 qayta
      urinishlari ham; yuborilmagan urinishlar yechilmaydi.
    - ✔ `Exchange.outcome`: `response` dan boshqasi `measured=False` — o'lchov xatosi,
      topilma emas; transport `Finding` yaratmaydi. `fetch()` — qo'lda redirect, ko'pi 5
      qadam, usul saqlanadi; scope'dan tashqari / http(s) bo'lmagan / ruxsatsiz portli
      manzilga redirect kuzatilmaydi (`out_of_scope`, `port_policy`).
    - ✔ 429/503: `Retry-After` (soniya yoki sana; yo'q — 30 s); > 120 s yoki ketma-ket
      uchinchisi — `throttled`, skan to'xtaydi. WAF: kichik konservativ jadval
      (`cf-mitigated: challenge`, Cloudflare challenge sahifasi, Sucuri, Incapsula incident,
      `x-amzn-waf-action`) yoki ketma-ket 5 ta 403 — `blocked`. Oddiy sahifadagi
      `_Incapsula_Resource` skripti yoki Cloudflare'siz 403 — belgi emas.
    - ✔ To'liqlik `ActiveEvidence.budget` da (muallif qarori, yadro o'zgarmagan):
      `complete` — hamma so'ralgan o'lchov bajarildimi (birorta `measured=False` natija —
      `false`); `stop_reason` — `budget_exhausted` / `throttled` / `blocked` / `interrupted` /
      `error` (skan to'xtagan) yoki `redirect_limit` (to'xtamagan), aks holda `null`.
      `scope`: host'lar, wildcard'lar, mahkamlangan xarita, `allow_private`.
    - ✔ Jurnal (`probes`): har urinish — yuborilmagani ham — `p0001…` id bilan: usul, URL,
      host, IP, port, `sent`, `outcome`, status, baytlar, `truncated`, vaqt, xato. Javob
      tanasi va header'lari yozilmaydi (AD-7 ruhida). `collecting(transport, sink)` — Ctrl+C
      va xatoda ham `sink(evidence())`; faylga yozish orkestrator bilan keladi.
    - ✔ Testlar tashqi tarmoqqa chiqmaydi: soxta connector/soat yoki `127.0.0.1` dagi
      vaqtinchalik server (TLS — test paytida yasalgan sertifikat); `conftest` loopback
      IP-literaldan boshqa har qanday ulanish va DNS'ni taqiqlaydi. Rebinding isboti:
      `example.uz` → `127.0.0.1`, kuzatilgan `getaddrinfo`/`connect` faqat `127.0.0.1:<port>`.
    - ✔ Yadro CLI: `active` ga `--rate`, `--budget`, `--timeout`. 3-bosqich plagin testlarida
      "transport hali yo'q" matnlari yangilandi. `User-Agent` dagi `/scanner` sahifasi (AD-14)
      hali yo'q — haqiqiy so'rov yuborilgunga qadar qo'shilishi kerak.

87. **`/scanner` shaffoflik sahifasi (2026-11-12).** Talab — muallifniki (AD-14 ning tatbiqi;
    birinchi haqiqiy aktiv so'rovning old sharti).
    - ✔ `frontend/public/scanner/index.html` + `scanner.css` + `fonts/` (IBM Plex Sans 400/600,
      Mono 400 — latin woff2, OFL, litsenziya fayli bilan). Skript yo'q, React'ga bog'liq emas,
      faqat `/scanner/` ichidagi resurslar; Vite `public/` ni aynan ko'chiradi (build qilib,
      `dist/scanner` bayt-bayt solishtirilgan).
    - ✔ CSS alohida faylda (muallif qarori): saytning CSP'si `style-src 'self'` — inline
      `<style>` bloklanardi. `vercel.json` (CSP ham) o'zgarmagan.
    - ✔ Mazmun o'zbekcha + server administratorlari uchun inglizcha xulosa: loyiha (TATU,
      notijoriy), trafik (passiv; aktiv — faqat lokal CLI, GET/HEAD, 2 so'rov/s, 150 so'rov),
      `User-Agent` satrlari, `contact@sergak.dev` (muallif qarori; forward'ni muallif sozlaydi),
      GitHub. Sahifadagi sonlar plagin kodidagi konstantalar bilan test orqali bog'langan.
    - ✔ Chiqish so'rovi faqat bajarsa bo'ladigan narsani va'da qiladi: API'da chiqarish
      ro'yxati mexanizmi yo'q, shuning uchun "qo'lda chiqariladi"; mustaqil foydalanuvchilarning
      aktiv skanlarini to'xtata olmasligimiz ochiq aytilgan (`Sergak-Active` bo'yicha bloklash).
    - ⚠ `/scanner` Vercel'da statik ochilishi deploy'siz tasdiqlanmagan (statik fayl
      rewrite'dan oldin beriladi deb kutiladi). Deploy'dan keyin tekshiriladi; SPA ochilsa —
      aniq rewrite (`frontend/README.md`). `sergak.dev` (www'siz) ham tekshiriladi.

88. **A0.1 header izchilligi va uchidan-uchigacha CLI — `sergak-active` 0.4.0 (2026-11-12).**
    Talab — muallifniki (AD-1, AD-8). Birinchi haqiqiy tarmoqqa chiquvchi check; faqat tanasiz
    GET, `ActiveTransport` orqali.
    - ✔ Variantlar (yo'l doim `/`): standart port — https/http × apex/www (4 GET); aniq port —
      shu sxema/portda apex/www (2 GET); IP — www'siz. Redirect kuzatilmaydi (muallif qarori):
      scope ichiga yo'naltiruvchi variant — `redirect`, solishtiruvga kirmaydi; scope'dan
      tashqariga — `not_measured` (yakuniy sahifa ko'rinmaydi). 4xx/5xx — `error_page`
      (sahifa emas, solishtirilmaydi, o'lchov xatosi ham emas).
    - ✔ Qoida nusxalanmagan: har sahifa javobidan sintetik `Evidence` yasalib, registrdagi
      yadro check'lari (`csp`, `hsts`, `xfo`, `xcto`, `referrer`) ning `run()` chaqiriladi;
      solishtiriladigan narsa — yadro qaytargan `(status, q)`. Test: bir xil header'larda
      baho passiv dvigatelniki bilan aynan bir xil; yadro qoidasi o'zgarsa natija ham
      o'zgaradi. HTTP'da sahifa beruvchi variantda HSTS farqi — yadro qoidasi bo'yicha.
    - ✔ Bitta `Finding` (`a0_1_header_consistency`, `phase=active`, `probe_ids` — variant
      so'rovlari): `ok` (q=1) / `misconfigured` (q = mos header'lar ulushi) / `not_measured`
      (2 ta sahifa qolmadi va bunga o'lchanmagan variant sabab) / `not_applicable` (hammasi
      o'lchandi, bittadan ortiq variant sahifa bermaydi). Scope'da bo'lmagan variant
      transportga yuborilmaydi va `budget.complete` ni buzmaydi.
    - ✔ Check registrga `Phase.ACTIVE` bilan yozilgan, `active_placeholder` olib tashlangan
      (server qo'riqlashi endi haqiqiy check'ni rad etadi). `run(evidence)` — `not_measured`:
      aktiv check saqlangan dalildan baholanmaydi (`ActiveEvidence` da javob header'lari yo'q).
    - ✔ CLI: scope/nishon → rozilik → bayroqlar → `ScopeGate.start` → transport → A0.1 →
      jadval yoki `--json`. Tizim resolver'i — yadrodagi `ratelimit.resolve_ips` (IPv4 oldinda;
      plaginda yangi soket kodi yo'q), faqat rozilikdan keyin chaqiriladi. Chiqish kodlari:
      0 — to'liq (PASS/FAIL); 2 — rad etildi; 3 — rozilik yoki natija yo'q; 4 — natija bor,
      to'liq emas; 130 — Ctrl+C (yig'ilgan natija chiqariladi, qisman natija baholanmaydi).
      Xato xabarlari nima qilish kerakligini aytadi. Diskka hech narsa yozilmaydi.
    - ✔ `--json`: `plugin_version`, `target`, `complete`, `stop_reason`, `variants`, `findings`
      (yadro `finding_to_dict`), `active`. To'liq yadro `Report` emas (passiv dalil yo'q);
      `variants[].headers` da faqat beshta xavfsizlik header'i.
    - ✔ Yadroda faqat `sergak/cli.py`: `active` ning `--help` matni (scope sintaksisi, misollar,
      chiqish kodlari, etika) va `--json`. Testlar: soxta sayt yoki `127.0.0.1` dagi
      vaqtinchalik server; hech qanday tashqi saytga so'rov yuborilmagan.

89. **A0 oilasi: A0.2–A0.5 va `T_cov(page)` — `sergak-active` 0.5.0 (2026-11-14).** Talab —
    muallifniki (AD-8, AD-12 ning tatbiqi). Qayta tiklangan: asl ish push qilinmagan va tizim
    qayta o'rnatilganda yo'qolgan; spetsifikatsiya muallifdan, aniqlanmagan joylardagi
    tanlovlar pastda ⚠ bilan. Yadro (`sergak/`), `rules-v2.x` va passiv hisobot o'zgarmagan.
    - ✔ Tuzilma: `survey.py` — A0.2–A0.5 ning yagona tarmoq qatlami (faqat `ActiveTransport`,
      tanasiz GET); `links.py` — HTML'dan yo'llar (tarmoqsiz); `core_rules.py` — yadro
      qoidalariga yagona kirish (`assess_headers` A0.1 dan shu yerga ko'chgan, xatti-harakati
      o'zgarmagan); `coverage.py` — `c_k` va `T_cov(page)`; `checks/a0_2…a0_5.py` — baholash.
    - ✔ Yig'uvchi tartibi: (1) bosh sahifa v0 — ildizga `fetch`, redirect scope ichida
      kuzatiladi, v0 — **yakuniy** sahifa (apex → `www` bo'lsa `www`; ichki yo'llar, xato sahifa
      va `http://` variantlari shu origin'dan — alohida test, `sergak.dev` self-scan holati);
      (2) xato sahifa `/sergak-<16 hex>` — 1 GET; (3) har yo'l: avval v0 origin'ida GET
      (A0.2, A0.5), keyin `http://` (A0.4). Navbatma-navbat. A0.5 yangi so'rov yubormaydi.
    - ✔ Havolalar (AD-12): faqat `<a href>` va birinchi `<base href>`; JS bajarilmaydi, forma
      o'qilmaydi; same-origin (sxema, host, port) + scope; query va fragment olib tashlanadi;
      statik kengaytmalar o'tkaziladi; ≤ 20; HTML'ning birinchi 64 KB i.
    - ✔ **Ikki nazorat to'plami (ataylab).** A0.1 — 0.4.0 dagi beshta header check'i (`csp`,
      `hsts`, `xfo`, `xcto`, `referrer`), o'zgarmagan. A0.2/A0.3/`T_cov(page)` — sergak-v2
      profilining sahifa javobidan o'lchanadigan **yettita** nazorati (`csp`, `clickjacking`,
      `xcto`, `referrer`, `permissions`, `coop`, `hsts`): `c_k` profil nazoratiga ko'paytiriladi,
      shuning uchun to'plam profilniki bo'lishi kerak (`xfo` profilda `clickjacking` ichida).
    - ✔ **Faqat zaiflashish nuqson**: `q_k(v) < q_k(v0)`. Ichki sahifa kuchliroq bo'lsa —
      `observed` da "kuchliroq" deb yoziladi, FAIL emas (bosh sahifaning zaifligi — passiv skan
      topilmasi; ikki marta sanalmaydi). Bir tomonda `not_measured`/`not_applicable` bo'lgan
      nazorat solishtirilmaydi.
    - ✔ A0.2 `a0_2_inner_page_headers`; A0.3 `a0_3_error_page_headers` (redirect —
      `not_applicable`: alohida xato sahifa yo'q; 200 qaytaruvchi "soft 404" ham solishtiriladi);
      A0.4 `a0_4_deep_https_redirect` (scope ichidagi `https://` ga redirect — yo'naltiradi;
      2xx — nuqson; scope'dan tashqariga — `not_measured`; v0 HTTPS emas yoki nostandart port —
      `not_applicable`, so'rov yuborilmaydi); A0.5 `a0_5_cookie_consistency` (yadro
      `CookieCheck` + `parse_set_cookie`, har cookie satri alohida; < 2 cookie-sahifa —
      `not_applicable`).
    - ✔ **Finding `q` va `c_k` — ikki alohida son.** Finding `q` — *sahifa* bo'yicha: o'sha
      sahifada solishtirilgan nazoratlardan v0 darajasidagilari ulushi (A0.2 da — eng zaif
      sahifa; har sahifaning o'z `q` si `observed` va `survey.pages[].q` da). `c_k` — *nazorat*
      bo'yicha: o'lchangan variantlardan (ichki sahifalar + xato sahifa) `q_k(v) ≥ q_k(v0)`
      bo'lganlari ulushi; varianti yo'q nazorat uchun `c_k = 1`. Stend: 5 ichki sahifa + xato
      sahifa, `/login` da CSP va X-Frame-Options yo'q → finding `q = 0.71` (7 dan 5),
      `c_csp = c_clickjacking = 0.833` (6 dan 5).
    - ✔ **`T_cov(page)`**: `E = score_effectiveness(findings(v0), SERGAK_V2).E`, `E_act` — xuddi
      shu yadro funksiyasi, har finding'da `quality = q_k · c_k` (`dataclasses.replace`);
      `T_cov(page) = (E − E_act) / E`, `E = 0` — `null`. E hisobi nusxalanmagan (test: yadro
      funksiyasi ikki marta chaqiriladi). **Ko'lam — faqat sahifa nazoratlari**: v0 javobidan
      yasalgan dalilda TLS/DNS check'lari yadroda o'zi `not_measured` bo'ladi va maxrajga
      kirmaydi. Shuning uchun ko'rsatkich har doim `T_cov(page)` deb yoziladi (shunchaki `T_cov`
      emas), `--json` da `coverage.scope = "page_controls"`. Mavjud `T = (P − E) / P`
      o'zgarmagan: u yadroda, plagin uni hisoblamaydi va hisobotga yozmaydi.
    - ✔ To'liqlik: `ActiveTransport.mark_incomplete()` — so'rov javob olgan, lekin o'lchov
      bajarilmagan holat uchun (scope'dan tashqariga redirect: yakuniy sahifa ko'rinmadi).
      Budjet tugasa yoki skan to'xtasa qolgan yo'llar jim tashlab ketilmaydi: har biri
      transportga beriladi, u yubormaydi va jurnalga yozadi — yo'l `not_measured`,
      `complete = false`. Budjetni chetlab o'tadigan yo'l yo'q.
    - ✔ Saqlanadigan narsa: holat, status, yettita header, yadro bahosi, cookie **nomlari**.
      Javob tanasi va cookie qiymati hech qayerga yozilmaydi (yadro `CookieCheck.observed` xom
      satrni qaytaradi — u olinmaydi; test: qiymat finding, `survey` va `--json` da yo'q).
    - ✔ CLI: jadvalga `v0`, `a0.2`, `a0.3`, `a0.4` qatorlari, beshta xulosa satri va
      `T_cov(page)` + `c_k` qatori; `--json` ga `survey` va `coverage`. Chiqish kodi beshta
      finding bo'yicha: hammasi `not_measured` — 3; birortasi natija bergan va skan to'liq — 0;
      to'liq emas — 4. Standart oqimda eng ko'pi 4 + ≤ 6 + 1 + 20 × 2 = 51 so'rov (budjet 150).
    - ⚠ Spetsifikatsiyada aytilmagan, tiklashda tanlangan (muallif tasdiqlagan): ichki sahifa
      GET'i redirectni kuzatmaydi (A0.1 kabi; scope ichiga redirect va 4xx/5xx solishtiruvga
      kirmaydi); A0.4 `q` — o'lchangan yo'llardan yo'naltiradiganlari ulushi, `http → http`
      redirect kuzatilmaydi va `not_measured`; A0.5 cookie **nomi** bo'yicha solishtiradi, v0
      ham cookie-sahifa, umumiy nom bo'lmasa `not_applicable`; `cookies` va `https_redirect`
      uchun `c_k = 1`; `T_cov(page)` 2 xonagacha (yadro `E` ni 0.1 gacha yaxlitlaydi).
    - ✔ A0.2 finding `q` = solishtirilgan yetti profil-nazoratdan v0 darajasida bo'lganlari
      ulushi (doimiy maxraj, sahifalar bo'yicha taqqoslanadi). `c_k` dan alohida: finding `q`
      per-sahifa, `c_k` per-nazorat. Stendda `/login` — 5/7 = 0.71 (muallif tasdiqlagan).
    - ✔ Testlar: soxta sayt yoki `127.0.0.1` dagi vaqtinchalik stend; tashqi saytga so'rov
      yuborilmagan. `sergak-active/tests` alohida muhitda (plagin `.venv` ga o'rnatilmaydi).

90. **A0.1 izchillik tuzatishi va `not_applicable` chiqish kodi — `sergak-active` 0.5.1
    (2026-11-14).** Talab — muallifniki. Qayta tiklangan (asl tuzatish push qilinmagan edi).
    - ✔ Nuqson: A0.1 varianti scope'dan **tashqariga** redirect qilganda `not_measured` bo'lardi,
      lekin `budget.complete` `true` qolardi (so'rovning o'zi javob olgani uchun) — A0.2–A0.5
      da esa xuddi shu holat skanni "to'liq emas" qiladi. Endi A0.1 ham
      `transport.mark_incomplete()` ni chaqiradi: `complete = false`, chiqish kodi 4.
      A0.1 finding'i o'zgarmagan (test: bir xil holatda status/q o'sha-o'sha).
    - ✔ To'liqlikni **buzmaydigan** holatlar alohida test bilan qotirilgan: scope'da bo'lmagan
      variant (umuman yuborilmaydi — foydalanuvchi belgilagan chegara) va scope **ichidagi**
      redirect (o'lchangan natija).
    - ✔ `not_applicable` ≠ `not_measured`: hamma check `not_applicable` — kod 0 (skan bajarildi,
      saytga taalluqli narsa yo'q; 3 emas); hammasi `not_measured` — 3; aralash va skan to'liq
      emas — 4. Kod 0.5.0 da shunday edi (`exit_code` `Finding.measured` ga tayanadi) — bu
      yerda faqat testlar va izoh qo'shildi.
    - ✔ Versiya 0.5.0 → 0.5.1 (xatti-harakat tuzatishi; interfeys o'zgarmagan). A0 oilasi
      0.5.0 ning asl ta'rifiga kiradi (89-band).

91. **A1.1 HTTP metodlari va A1.2 CORS — `sergak-active` 0.6.0 (2026-11-14).** Talab —
    muallifniki (AD-1, AD-9, AD-10 ning tatbiqi). Sof mudofaaviy konfiguratsiya auditi: server
    o'z sozlamasini qanday E'LON qilishi javob header'laridan o'qiladi; hech narsa sinab
    ko'rilmaydi va ishlatilmaydi (OWASP ZAP / Nikto passiv qoidalari darajasi).
    - ✔ **AD-1 kengayishi.** AD-1 da "A0 va A1 — tanasiz GET" deyilgan; A1.1 uchun bitta
      tanasiz `OPTIONS` kerak. `ALLOWED_METHODS = {GET, HEAD, OPTIONS}`; tana hamon taqiqlangan.
      `POST`, `PUT`, `DELETE`, `PATCH`, `TRACE`, `CONNECT` transportda `ValueError` — yuborishning
      yo'li yo'q (test: har biri rad etiladi, jurnalga ham tushmaydi).
    - ✔ **Yagona qo'shimcha sarlavha.** `request(..., origin=None)`: erkin header yo'q, faqat
      `Origin`; qiymat aynan `sxema://host[:port]` (yo'l, query, login, bo'shliq, boshqaruv
      belgilari — `ValueError`). Jurnal yozuviga `origin` qo'shiladi (`ActiveEvidence.probes` —
      erkin lug'at, yadro o'zgarmagan). `fetch()` da `origin` yo'q.
    - ✔ **Yig'uvchi.** Ikki so'rov A0 yo'llaridan **keyin**: `OPTIONS <v0>` va `GET <v0>` +
      `Origin: https://probe.sergak.invalid` (`.invalid` — RFC 2606, hech qachon resolve
      bo'lmaydi; unga so'rov ketmaydi). Redirect kuzatilmaydi. Oxirida turgani uchun A0
      natijalariga ta'sir qilmaydi (test: A1 javoblari har xil bo'lganda A0 `survey` bir xil).
      Budjet tugasa ikkalasi `not_measured`, `complete = false`. Eng ko'pi 53 so'rov.
    - ✔ **A1.1 `a1_1_http_methods` (CWE-650).** `Allow` da `PUT`/`DELETE`/`PATCH`/`CONNECT`/
      `TRACE` e'lon qilingan — nuqson (issues'da metodlar va CWE). `not_applicable`: 405/501,
      boshqa 4xx/5xx, 3xx, `Allow` siz 2xx — o'qiydigan e'lon yo'q. `Access-Control-Allow-
      Methods` hisobga olinmaydi (preflight javobi, haqiqiy qo'llab-quvvatlash e'loni emas).
      E'lon — dalil emas: metod haqiqatan ishlashi tekshirilmaydi (bu A1 ning ochiq cheklovi).
    - ✔ **A1.2 `a1_2_cors` (CWE-942).** Nuqson: ACAO sinov origin'ini aks ettiradi + ACAC
      `true`, yoki ACAO `*` + ACAC `true`. Nuqson emas: ACAO yo'q, cheklangan, `*`
      credentialssiz (ochiq API); credentialssiz aks ettirish — `observed` da kuzatuv. ACAC —
      aynan `true` (Fetch standarti). Preflight, cookie yoki credentials yuborilmaydi.
    - ✔ **"Yo'q" — xavfsiz.** Faqat aniq zaif konfiguratsiya qayd etiladi; o'lchov xatosi
      (timeout, bloklash, budjet) — `not_measured`, nuqson emas. WAF `OPTIONS` ni bloklasa skan
      baland ovozda to'xtaydi (`stop_reason = blocked`).
    - ✔ **AD-9.** A1 natijalari — alohida nuqsonlar ro'yxati: jadvalda A0 xulosalari va
      `T_cov(page)` dan keyin `NUQSONLAR (A1 — P/E/T va T_cov(page) ga kirmaydi)` bo'limi, har
      satrda CWE (`NUQSON` / `TOZA` / `TAALLUQLI EMAS` / `O'LCHANMADI`); `--json` da A0
      `findings` o'zgarmagan, A1 — `a1_findings` kalitida. `coverage` A1 ni ko'rmaydi (test: A1
      nuqsoni bor/yo'q holatda `E`, `E_act`, `T_cov(page)`, `c_k` aynan bir xil; yadro
      ballashiga faqat v0 ning passiv finding'lari boradi). Nuqson — `misconfigured`, q = 0;
      `Finding.cwe` to'ldirilgan.
    - ✔ **AD-10: ikki qoida manbai, ikki versiya.** A0 yadro qoidalariga tayanadi
      (`rules-v2.x`); A1 — plaginning o'z qoidalari: `sergak_active/rules/` (xavfli metodlar
      ro'yxati, CORS qoidasi, sinov origin'i, CWE'lar), `ACTIVE_RULES_VERSION =
      "active-rules-v1"`. `--json` da ikkalasi alohida: `rules_version` (yadro) va
      `active_rules_version` (plagin). Git tegini (`active-rules-v1`) muallif qo'yadi.
    - ✔ Chiqish kodi yetti finding bo'yicha (A0 — 5, A1 — 2), qoida o'sha: hammasi
      `not_measured` — 3; skan to'liq emas — 4; aks holda 0. Registrda 7 ta aktiv check.
    - ✔ **Yadroda faqat matn**: `sergak/cli.py` dagi `ACTIVE_DESCRIPTION` (`sergak active
      --help`) A0.1–A0.5 va A1 ni tasvirlaydi (avval faqat A0.1 ni aytardi). Mantiq, qoidalar,
      `RULES_VERSION` va passiv hisobot o'zgarmagan (invariant va korpus yashil).
    - ✔ **`/scanner` sahifasi** (o'zbekcha va inglizcha): "faqat tanasiz `GET`, `HEAD` va
      `OPTIONS`; ba'zan qo'shimcha sarlavha (masalan, `Origin`) bilan; server e'lon qilgan
      boshqa usullar chaqirilmaydi". Avvalgi "faqat `GET` va `HEAD`" A1 bilan noto'g'ri bo'lib
      qolardi. Frontend testi sahifadagi usullarni transportning `ALLOWED_METHODS` i bilan
      bog'laydi. ⚠ Sahifa deploy qilinmaguncha (push → Vercel) 0.6.0 bilan haqiqiy saytni
      skanerlash eski va'daga zid — avval push/deploy.
    - ✔ Testlar: soxta sayt yoki `127.0.0.1` stendi (stend `PUT`/`DELETE` ni e'lon qiladi va
      qabul qila oladi — server faqat `GET` va bitta `OPTIONS` ko'rgani tekshirilgan). Tashqi
      saytga so'rov yuborilmagan.

92. **A1.3 ochiq fayllar, A1.4 katalog ro'yxati, A1.5 batafsil xato — `sergak-active` 0.7.0
    (2026-11-14).** Talab — muallifniki (AD-1, AD-7, AD-9, AD-10). Sof mudofaaviy: ochiq
    joylashgan narsa ANIQLANADI, undan foydalanilmaydi, hech narsa o'zgartirilmaydi
    (Nikto / OWASP ZAP darajasi). Faqat tanasiz `GET`; yangi usul yo'q.
    - ✔ **AD-7: tana saqlanmaydi.** Imzo tananing faqat birinchi 4096 baytida
      (`rules.HEAD_BYTES`), yig'ish paytida qidiriladi; shundan keyin tana tashlanadi.
      Saqlanadigani (`survey.BodyProbe`): yo'l, status, hajm, imzo **nomi** (enum), mos/mos
      emas. Mos kelgan matn ham yozilmaydi (A1.5 da u ichki yo'l bo'lishi mumkin): imzo
      funksiyalari faqat nom yoki `bool` qaytaradi. Test: har tanaga noyob belgi qo'yiladi va u
      `survey`, finding, `--json`, jadval va so'rovlar jurnalida yo'qligi tekshiriladi.
    - ✔ **A1.3 `a1_3_exposed_files` (CWE-538).** Qat'iy ro'yxat, 15 yo'l (`rules.EXPOSED_FILES`
      + `POSITIVE_FILES`), har biriga bitta GET, v0 origin'ida; parametr, payload yoki taxminiy
      nomlar yo'q. Nuqson **faqat** 2xx **va** shu faylning aniq imzosi: `/.git/HEAD` —
      `ref: refs/` yoki 40 hex; `/.git/config` — `[core]`; `/.env` — `KALIT=qiymat`;
      `/.svn/entries` — raqam qatori (+ `dir`); `/.hg/requires` — `revlogv1`/`store`/`fncache`;
      `/server-status` — `Apache Server Status`; `/.htaccess` — Apache direktivasi;
      `/.DS_Store` — `Bud1`; `/config.php.bak`, `/wp-config.php.bak` — `<?php`;
      `/.aws/credentials` — `[default]`/`aws_access_key_id`; `/backup.sql`, `/dump.sql` — dump
      sarlavhasi yoki `CREATE TABLE`/`INSERT INTO`; `/phpinfo.php` — `phpinfo()` + `PHP Version`.
      `/.well-known/security.txt` (`Contact:`) — ijobiy kuzatuv, nuqson emas.
    - ✔ **Soxta topilmaga qarshi.** Fayl imzolari HTML tanaga mos kelmaydi (`server-status` va
      `phpinfo` dan tashqari — ular o'zi HTML): har yo'lga 200 qaytaradigan sayt ("soft 404")
      toza chiqadi. 404, 403, redirect, 2xx bo'lmagan har qanday status — ochiq emas.
    - ✔ `/.hg/store` o'rniga `/.hg/requires` (muallif tasdiqlagan): `store` — katalog, unga
      imzo qo'yib bo'lmaydi (301 yoki katalog ro'yxati qaytaradi).
    - ✔ **A1.4 `a1_4_directory_listing` (CWE-548).** Yangi yo'l o'ylab topilmaydi: faqat A0.2
      yig'gan yo'llarning ajdod kataloglari (`/a/b/c` → `/a/`, `/a/b/`), ildizdan tashqari,
      ko'pi 10 ta. A0.2 allaqachon so'ragan `/`-bilan tugaydigan yo'lga qayta so'rov
      yuborilmaydi — imzo o'sha javobda tekshiriladi (`Page.listing`, faqat imzo nomi).
      Imzolar: `<title>Index of /`, `<h1>Index of /`, `Directory listing for /`,
      `[To Parent Directory]`. Ota katalog yo'q — `not_applicable`.
    - ✔ **A1.5 `a1_5_verbose_errors` (CWE-209).** Bitta `GET /%ff` (noto'g'ri URL kodlash,
      payload emas). Imzolar: Python traceback, PHP `… on line N`, Java/.NET/Node stack qatori,
      Django `DEBUG = True`, Werkzeug debugger, Tomcat versiyasi, ichki fayl yo'li. Toza xato
      (toza 400 ham) — `ok`. Xato sahifasi ostidagi `nginx/1.x` / `Apache/2.x` satri imzo emas
      (deyarli har serverda bor — shovqin). Ulanish uzilsa — `not_measured`, nuqson emas.
    - ✔ **AD-6 ga aniqlik: `forbidden_ok`.** Transport ketma-ket 5 ta 403 ni "bloklandi" deb
      skanni to'xtatadi. A1.3/A1.4 da esa 403 — eng odatiy **to'g'ri** javob (nuqtali fayllar
      taqiqlangan, indekssiz katalog): usiz yaxshi sozlangan sayt "bloklandi, to'liq emas"
      chiqardi. `request(..., forbidden_ok=True)` — faqat shu ikki joyda (test: manbada aynan
      2 marta): bunday so'rovdagi 403 sanoqqa qo'shilmaydi va uni nollamaydi. Bu faqat 403
      **soniga** tegishli: WAF imzosi bor javob (Cloudflare challenge, Sucuri, Incapsula,
      `x-amzn-waf-action`) `forbidden_ok` bilan ham blok — imzo tekshiruvi 403 sanog'idan oldin
      turadi; 429/503 qoidasi o'zgarmagan. Toza 403 ≠ WAF bloklagan 403.
    - ✔ **Tartib va budjet.** A1.1, A1.2 dan keyin: A1.5 (1) → A1.4 (≤ 10) → A1.3 (15, eng
      oxirida). Eng ko'pi 4 + 6 + 1 + 40 + 2 + 1 + 10 + 15 = **79 so'rov**, standart 150 ichida
      (test bilan). Budjet tugasa qolgan har yo'l transportga beriladi, yuborilmaydi va
      jurnalga yoziladi: `not_measured`, `complete = false` — jim kesilmaydi.
    - ✔ **AD-9.** Uchala check — NUQSONLAR bo'limida (har satrda CWE) va `--json` ning
      `a1_findings` ida; `coverage` ularni ko'rmaydi (test: nuqson bor/yo'q holatda `E`,
      `E_act`, `T_cov(page)`, `c_k` va A0 `survey` aynan bir xil). Jadvalda har probe qatori:
      holat (`OCHIQ` / `javob` / `o'lchanmadi`), status, hajm va imzo nomi.
    - ✔ **AD-10.** Imzo jadvallari `sergak_active/rules/` da; `ACTIVE_RULES_VERSION` hamon
      `active-rules-v1` — teg hali qo'yilmagan, shuning uchun yangi imzolar shu versiyaga
      kiradi. Teg qo'yilgandan keyingi har imzo o'zgarishi — yangi versiya.
    - ✔ **`/scanner` sahifasi** (o'zbekcha va inglizcha): usullar bo'yicha matn o'zgarmagan
      (yangi usul yo'q); bitta jumla qo'shildi — ochiq-qolgan xizmat fayllari (`.git`, `.env`)
      bor-yo'qligi tekshirilishi va mazmuni saqlanmasligi. Sayt egasi jurnalida `/.git/HEAD`
      so'rovini ko'radi — sahifa buni oldindan aytishi kerak. Frontend testi bilan.
    - ✔ Yadrodagi `sergak active --help` tavsifi (`ACTIVE_DESCRIPTION`) yangilandi
      (2026-11-15, alohida commit; faqat matn, muallif ruxsati bilan — 91-banddagi kabi):
      A0.1–A0.5 va A1.1–A1.5 sanaladi; hamma so'rov tanasiz GET/HEAD/OPTIONS, payload yo'q;
      A1.3–A1.5 javob tanasining faqat boshini (ilk 4 KB) imzo bilan tekshiradi va tana
      mazmuni saqlanmaydi. Avvalgi matn "A1.1-A1.2" va "faqat javob header'larini o'qiydi"
      der edi. Mantiq, `RULES_VERSION` va passiv hisobot o'zgarmagan (invariant, korpus yashil).
    - ⚠ Ochiq cheklovlar: ro'yxat ataylab kichik (15 yo'l) — boshqa nomdagi zaxira yoki fayl
      ko'rinmaydi; imzo faqat birinchi 4 KB da; A1.4 faqat bosh sahifadan ko'rinadigan
      kataloglarni tekshiradi; A1.5 bitta xato turini chaqiradi. "Toza" natija — "nuqson
      topilmadi", "nuqson yo'q" emas.
    - ✔ Registrda 10 ta aktiv check (A0 — 5, A1 — 5). Testlar: soxta sayt yoki `127.0.0.1`
      stendi; stendda server ko'rgan yo'llar ro'yxati kutilgan bilan aynan mos (ortiqcha probe
      yo'q). Tashqi saytga so'rov yuborilmagan.

93. **A2 payload infratuzilmasi va A2.1 reflected XSS — `sergak-active` 0.8.0 (2026-11-15).**
    Talab — muallifniki (AD-7, AD-9, AD-10, AD-16..AD-19). A2 A0/A1 dan tubdan farq qiladi:
    birinchi marta PAYLOAD yuboradi — zararsiz, aniqlash darajasida (OWASP ZAP / Nikto bilan
    bir xil toifа). Yadroda faqat CLI bayrog'i (mantiq emas); `rules-v2.x` va passiv hisobot
    o'zgarmagan (invariant, korpus yashil).
    - ✔ **AD-18: ikki bayroqli opt-in.** `--active-vuln` (`sergak/cli.py` — `--rate` kabi CLI
      plumbing, dalil modeliga maydon emas) **va** rozilik (`--i-understand`/terminal) ikkalasi
      kerak. Bayroqsiz A2 registrdan tanlanmaydi (registratsiya bor — server qo'riqlashi ko'radi),
      A0/A1 avvalgidek. `--active-vuln` yoqilsa kuchliroq ogohlantirish: "payload yuboriladi
      (zararsiz, inert belgi)". Rozilik yo'q bo'lsa butun skan boshlanmaydi.
    - ✔ **AD-17: faqat mavjud parametrlar.** `links.extract_parametrized` — bosh sahifa
      `<a href>` laridan query'si BOR same-origin + scope URL'lar (parametrlari saqlanadi,
      statik fayllar o'tkaziladi, ≤ 10 URL). A0.2 ning `extract_paths` i O'ZGARMAGAN (yo'l-only,
      dedup, takrorlanuvchan) — A2 ning alohida manbai. Yangi parametr o'ylab topilmaydi.
    - ✔ **A2.1 `a2_1_reflected_xss` (CWE-79).** Har (URL, mavjud parametr): o'sha parametr inert
      markerga (`make_marker` — `sgk`+8 hex, alfanumerik; `<script>` EMAS, AD-19) almashtiriladi
      (boshqalari asl qiymatida), 1 ta GET (baseline yo'q — marker noyob, reflection
      deterministik). Kontekst (`rules.reflection_context`) marker ATROFIDAGI belgilardan:
      `html_text` (filtrlanmagan matn `>marker<`) → **yuqori**; `attribute` (tirnoq ichida) →
      **past**; `encoded` (`&lt;`/`&gt;`) yoki qaytmadi → signal yo'q; javob `text/html` emas
      (JSON) → `non_html`, signal yo'q (soxta topilma filtri).
    - ✔ **AD-16: signal ≠ tasdiq.** Finding "XSS topdim" demaydi; `issues` da qaysi parametr,
      qaysi kontekst va ishonch darajasi. Nuqson — `misconfigured` (q=0); reflection yo'q — `ok`;
      parametr yo'q — `not_applicable`. Jadvalda A1 "NUQSONLAR"dan alohida **"ZAIFLIKLAR"**
      bo'limi (`SIGNAL`/`TOZA` + CWE + ishonch); `--json` da `a2_findings` (`confidence` va
      `reflections` [parametr, url, kontekst, ishonch, cwe]).
    - ✔ **AD-7: tana saqlanmaydi.** Marker javob tanasining ilk 64 KB ida qidiriladi, atrofida
      (±32 bayt) oyna faqat tasnif uchun vaqtincha ishlatiladi; `ParamProbe` da faqat parametr,
      kontekst enumi, ishonch, status, Content-Type turi — tana ham, oyna matni ham, mos kelgan
      matn ham yo'q (test: javob/oyna maxfiy belgisi `survey`, finding, `--json`, jurnalda yo'q).
    - ✔ **AD-9: coverage A2 ni ko'rmaydi.** A2 natijalari P/E/T va `T_cov(page)` ga kirmaydi
      (test: A2 signali bor/yo'q holatda `E`, `E_act`, `T_cov(page)`, `c_k` va A0 findinglari
      bir xil; yadro ballashiga faqat v0 passiv finding'lari boradi).
    - ✔ **AD-10: `active-rules-v2`.** A2 plaginning yangi qoidalarini qo'shadi (marker, kontekst
      tasnifi); `active-rules-v1` tegi 24208eb ga mahkam, shuning uchun `ACTIVE_RULES_VERSION =
      "active-rules-v2"` (hali teg qo'yilmagan — muallif push'dan keyin qo'yadi). `--json` da
      `rules_version` (yadro) va `active_rules_version` (plagin) alohida.
    - ✔ Budjet: A2.1 jami ≤ 30 so'rov (`MAX_PARAM_PROBES`); A0 (79) + A2.1 (30) = 109 ≤ 150
      (test). Budjet tugasa qolgan parametrlar `not_measured`, `complete = false`, jim kesilmaydi.
    - ✔ `/scanner` sahifasi (uz + en): bitta jumla — ixtiyoriy chuqur rejimda zararsiz noyob
      belgi bilan reflection tekshirilishi, belgi bajarilmasligi va hech narsa o'zgartirmasligi.
      Frontend testi bilan. Yadro `--help` (`ACTIVE_DESCRIPTION`) bu bosqichda o'zgarmadi (A2
      standart o'chiq; ruxsat faqat bayroq + help uchun edi) — keyingi hujjat ishida yangilanadi.
    - ⚠ Ochiq cheklovlar: kontekst inert marker ATROFIDAN aniqlanadi — "yuqori/past" joylashuv
      bahosi, filtrlashning to'liq isboti emas (shuning uchun "signal", "tasdiq" emas); faqat
      reflected, same-page GET; DOM/stored XSS va POST yo'q. "Signal yo'q" — "zaiflik yo'q" emas.
    - ✔ Registrda 11 aktiv check (A0 5 + A1 5 + A2 1; A2.1 faqat `--active-vuln` bilan yuritiladi).
      Testlar: soxta sayt va `127.0.0.1` stendi (marker haqiqatan simdan query sifatida o'tadi,
      inert, faqat GET). Tashqi saytga so'rov yuborilmagan.

94. **A2.2 SQL injection — `sergak-active` 0.9.0 (2026-11-16).** Talab — muallifniki (AD-7,
    AD-9, AD-10, AD-16, AD-17; XAVFSIZLIK CHEGARASI). A2.2 A2.1 dan murakkabroq: uch usul
    (error/boolean/time) va birinchi marta **time-based tasdiqlash** (baseline + payload
    o'lchov). Yadroga tegilmagan (A2.2 to'liq plaginda, `Exchange.elapsed_ms` ham plagin
    transportida). AD-16: "SQLi topdim" demaydi — signal + ishonch darajasi.
    - ✔ **XAVFSIZLIK (test bilan qotiriladi).** Ma'lumot CHIQARILMAYDI:
      `UNION`/`SELECT`/`DROP`/`UPDATE`/`INSERT`/`DELETE` va h.k. HECH BIR payloadda yo'q
      (`FORBIDDEN_SQL_KEYWORDS` + yuborilgan qiymatlar testi); xato orqali sizdirish yo'q —
      faqat rost/yolg'on/kechikish. `SLEEP`/`pg_sleep`/`WAITFOR` ≤ 3 s (`SQL_SLEEP_SECONDS=3`,
      regex testi). Error payload zararsiz (bitta `'`/`"`); ma'lumot o'zgartirilmaydi.
    - ✔ **Uch usul, uch ishonch** (`a2_2_sql_injection`, CWE-89). **error** (o'rta): tirnoq →
      `sql_error_signature` (MySQL/Oracle/PostgreSQL/MSSQL/SQLite/ODBC, kichik konservativ
      jadval); umumiy 500 (imzosiz) → signal emas. **boolean** (yuqori): bir xil rost×2 +
      yolg'on×2; `boolean_consistent` — rost≈rost va yolg'on≈yolg'on (±2% dopusk: token/vaqt
      shovqinini o'tkazadi) **va** rost yolg'ondan sezilarli farq (status yoki > 5% uzunlik);
      dinamik sahifa (har safar katta farq) → tasdiqlanmaydi. **time** (yuqori): baseline 3
      toza GET (mediana + std), har DB (MySQL/PostgreSQL/MSSQL) 3 payload, birinchi
      tasdiqlaganda to'xtaydi; `time_confirmed` — `payload_mediana > baseline_mediana +
      max(2.5 s, 3×baseline_std)` (beqaror serverda nisbiy chegara soxta tasdiqni rad etadi).
    - ✔ **Time tejamli (1-qaror).** Time FAQAT shubhali parametrga: (a) error imzosi, (b)
      boolean tasdiq, **yoki** (c) bitta tirnoq javobni 5xx qildi. NUANCE: (c) faqat time
      **triggeri** — o'zi nuqson EMAS; faqat (c) bo'lsa va time (ham error/boolean) tasdiqlanmasa
      → SIGNAL YO'Q (5xx qaytaradigan buzuq sahifa soxta SQLi bermaydi; test bilan).
    - ✔ **Payload qo'shiladi (2-qaror).** `id=5` → `id=5'` → `id=5' OR '1'='1` (qator tanlovini
      saqlaydi, realroq); `links.param_value` + `set_param`. A2.1 ning `extract_parametrized`
      manbai (AD-17: faqat mavjud GET parametrlari), ko'pi `MAX_SQLI_PARAMS = 5` (A2.2 har
      parametrga ancha ko'proq so'rov yuboradi).
    - ✔ **AD-7: tana saqlanmaydi.** `SqliProbe` faqat usul(lar), ishonch, DB sintaksisi va xato
      imzosi NOMINI saqlaydi; boolean barmoq izi (`response_fingerprint` — status, uzunlik,
      8-belgili xesh) va time medianalari faqat qaror uchun vaqtincha (test: maxfiy DB mazmuni
      `survey`, finding, `--json`, jurnalda yo'q).
    - ✔ **AD-9.** A2.2 natijalari ZAIFLIKLAR bo'limida (CWE-89 + ishonch + usullar) va `--json`
      `a2_findings` da (`injections`: parametr, url, usullar, ishonch, DB); `coverage` ko'rmaydi
      (test: signal bor/yo'q holatda `E`, `E_act`, `T_cov(page)` bir xil). Bir parametr bir
      nechta usulda signal bersa — eng yuqori ishonch (`stronger_confidence`).
    - ✔ **AD-10: `active-rules-v3`.** A2.2 yangi qoidalar (xato imzolari, boolean/time mantiqi);
      `active-rules-v2` 4606e51 ga mahkam. `ACTIVE_RULES_VERSION = "active-rules-v3"` (teg
      push'dan keyin muallifda). `Exchange.elapsed_ms` qo'shildi (jurnalda bor edi) — time
      o'lchovi uchun; yadro o'zgarmagan.
    - ✔ **Budjet.** Shubhasiz ~6 so'rov/parametr (error 2 + boolean 4), shubhali ~18 (+ baseline
      3 + time ≤9). A0 (79) + A2.1 + A2.2 (bitta shubhali) default 150 ga sig'adi (test); ko'p
      shubhali parametr oshsa — qolgani `not_measured`, `complete = false` (xatosiz degradatsiya).
      Time kechikishi skanni sekinlashtiradi — kutilgan; budjet so'rov soni bilan cheklangan.
    - ✔ `--active-vuln` + `--i-understand` bilan (AD-18); bayroqsiz A2.2 registrdan tanlanmaydi.
      `/scanner` sahifasi o'zgarmadi (yangi usul/tashqi xatti-harakat yo'q — hamon GET, mavjud
      parametrlar; A2.1 ning "zararsiz belgi" jumlasi qamrab oladi).
    - ⚠ Ochiq cheklovlar: faqat reflected/boolean/time, same-page GET; ikkinchi-tartibli, POST,
      WAF orqasidagi va noyob sintaksisli injection ko'rinmaydi; boolean statik-ish sahifada
      ishlaydi (ChSM dinamik sahifa signalni bermaydi). "Signal yo'q" ≠ "zaiflik yo'q".
    - ✔ Registrda 12 aktiv check (A0 5 + A1 5 + A2 2). Testlar: soxta sayt va `127.0.0.1` stendi
      (haqiqiy vaqt kechikishi bilan time-based ham). Tashqi saytga so'rov yuborilmagan.

95. **A2.3 open redirect va A2.4 path traversal — `sergak-active` 0.10.0 (2026-11-16).** Talab —
    muallifniki (AD-7, AD-9, AD-10, AD-16, AD-17; XAVFSIZLIK CHEGARASI). Ikkalasi DETERMINISTIK
    (time-based/baseline yo'q, A2.1 kabi) — shuning uchun bitta guruh. Yadroga tegilmagan.
    - ✔ **A2.3 `a2_3_open_redirect` (CWE-601).** Redirect-nomzod parametrga (nomi
      `REDIRECT_PARAMS` da yoki qiymati `http://`/`https://`/`//`/`/` bilan boshlanadi) MAVJUD
      BO'LMAGAN probe domen (`https://sgk-probe.invalid`, RFC 2606). Absolyut probe avval:
      `Location` (3xx) probe domenga ketsa → **yuqori**, darhol to'xtash; aks holda
      protokol-nisbiy (`//sgk-probe.invalid`) + `<meta refresh>`/JS probe domenga → **o'rta**;
      o'z domeniga yoki e'tiborsiz → signal yo'q.
    - ✔ **A2.3 XAVFSIZLIK.** Probe domen hech qachon resolve qilinmaydi, redirect ERGASHILMAYDI,
      unga SO'ROV YUBORILMAYDI (test qotiradi: probe domenga ulanish → `AssertionError`;
      `ScopeGate` ham uni rad etardi) — faqat `Location`/meta/JS matni tekshiriladi. AD-7:
      "probe domenga ketdimi" — bool; javob tanasi saqlanmaydi.
    - ✔ **A2.4 `a2_4_path_traversal` (CWE-22).** Fayl-nomzod parametrga (nomi `FILE_PARAMS` da
      yoki qiymati fayl yo'liga o'xshaydi) to'rt O'QISH payload: Linux `../../../../etc/passwd`,
      kodlangan `%2e%2e%2f…`, Windows `..\..\..\..\windows\win.ini`, nested bypass
      `....//…` (sinov stendlarida sodda `../` sanitizatsiyani chetlab o'tish uchun — recall).
      Birinchi imzoda to'xtaydi. Javob boshida `passwd` (`root:x:0:0:` shakli) yoki `win.ini`
      (`[fonts]`/`[extensions]`) imzosi → **yuqori**; imzo yo'q / 404 / aks etgan matn → signal yo'q.
    - ✔ **A2.4 XAVFSIZLIK (AD-7).** Payload faqat O'QISH (passwd/win.ini) — yozish/o'chirish YO'Q
      (`FORBIDDEN_WRITE_TOKENS` testi: `>`, `|`, `;`, `DROP`, `rm` va h.k. hech bir payloadda
      yo'q). Fayl MAZMUNI saqlanmaydi: imzo tananing boshida tekshiriladi, keyin tana tashlanadi —
      faqat imzo mos/mos emas (bool) va qaysi imzo (test: maxfiy fayl mazmuni `survey`, finding,
      `--json`, jurnalda yo'q).
    - ✔ **Parametr tanlash (tejamli, AD-17).** `extract_parametrized` manbai; har check faqat
      NOMZOD parametrlarni sinaydi (nom ro'yxati yoki qiymat shakli), hammasini emas, ≤ 5 parametr.
      `looks_like_path` FAQAT `/`, `\`, `..` yoki fayl kengaytmasi bo'lsa qiymatni fayl-nomzod
      qiladi — oddiy nom (`page=about`) ni emas (`FILE_PARAMS` dagi nomlar baribir nom bo'yicha
      sinaladi).
    - ✔ **AD-9.** Ikkala natija ZAIFLIKLAR bo'limida (CWE + ishonch) va `--json` `a2_findings` da
      (`redirects`: mexanizm; `traversals`: imzo); `coverage` ko'rmaydi (test: signal bor/yo'q
      holatda `E`, `E_act`, `T_cov(page)` bir xil).
    - ✔ **AD-10: `active-rules-v4`.** A2.3/A2.4 yangi qoidalar (probe domen, imzo jadvallari);
      `active-rules-v3` a0383d7 ga mahkam. `ACTIVE_RULES_VERSION = "active-rules-v4"` (teg
      push'dan keyin muallifda). Yadro, `rules-v2.x`, passiv hisobot o'zgarmagan.
    - ✔ Budjet: A2.3 ≤ 2/nomzod, A2.4 ≤ 4/nomzod (birinchi imzoda to'xtaydi), ≤ 5 parametr har
      check. Kichik skan default 150 ga sig'adi (test); oshsa `not_measured`, `complete = false`.
      `/scanner` o'zgarmadi (A2.1 ning "ixtiyoriy chuqur rejim" jumlasi qamraydi — hamon GET,
      mavjud parametr).
    - ⚠ Cheklovlar: A2.3 faqat GET, same-page `Location`/meta/JS (POST, 2-tartibli, JS-framework
      yo'naltirishi ko'rinmaydi); A2.4 nazoratli stend/ruxsatli saytda ma'noli — `passwd` imzosi
      faqat laboratoriyada ishonchli dalil. "Signal yo'q" ≠ "zaiflik yo'q".
    - ✔ Registrda 14 aktiv check (A0 5 + A1 5 + A2 4). Testlar: soxta sayt va `127.0.0.1` stendi.
      Tashqi saytga so'rov yuborilmagan.

96. **A2.5 command injection — `sergak-active` 0.11.0 (2026-11-16). A2 TO'LIQ.** Talab —
    muallifniki (AD-7, AD-9, AD-10, AD-16, AD-17; XAVFSIZLIK CHEGARASI). OXIRGI A2 check.
    Faqat time-based (A2.2 vaqt infratuzilmasini qayta ishlatadi), lekin SHELL konteksti.
    Yadroga tegilmagan.
    - ✔ **A2.5 `a2_5_command_injection` (CWE-78).** Shell-metabelgili KECHIKISH payloadlari
      asl qiymatga qo'shiladi (A2.2 kabi): `;sleep 3`, `|sleep 3`, `$(sleep 3)`, `` `sleep 3` ``,
      `& sleep 3`, `& timeout /t 3 /nobreak` (6 variant). Har variant 3 payload, birinchi
      tasdiqda to'xtaydi. Tasdiq — A2.2 `time_confirmed` (bir xil statistika):
      `payload_mediana > baseline_mediana + max(2.5 s, 3×baseline_std)`.
    - ✔ **Ishonch HAR DOIM o'rta** (hech qachon yuqori — metodologik qaror): shell kontekstiga
      kirish SQLi'dan kamroq aniq, tarmoq/server jitteri ehtimoli katta. A2.5 da error/boolean
      yo'q — faqat time.
    - ✔ **XAVFSIZLIK: faqat kechikish.** `sleep`/`timeout` — buyruq natijasi O'QILMAYDI/
      CHIQARILMAYDI; ma'lumot/fayl/tarmoq/boshqa buyruq yo'q (`FORBIDDEN_CMD_TOKENS` testi:
      `cat`/`id`/`whoami`/`ls`/`ping`/`curl`/`>`/`<`/`&&` va h.k. hech bir payloadda yo'q).
      `ping` ISHLATILMAYDI (tarmoqqa chiqadi) — Windows uchun sof kechikish `timeout /t 3`.
      `sleep`/`timeout` ≤ 3 s. AD-7: javob tanasi ham, buyruq natijasi ham saqlanmaydi —
      `CmdInjProbe` faqat vaqt sonlari (baseline/payload medianasi ms), qaysi variant va ishonch.
    - ✔ **Baseline URL bo'yicha ULASHILADI** (muallif qarori): har URL uchun bir marta toza
      GET (3 marta), o'sha URL'ning barcha nomzod parametrlari uchun ulashiladi — budjet
      tejaladi. Har parametr o'z payloadlarini yuboradi.
    - ✔ **Nomzod parametr (tejamli, AD-17).** `extract_parametrized` manbai; nomi `CMD_PARAMS`
      da (`cmd, exec, command, run, ping, host, ip, domain, func, action, do, task`) yoki qiymati
      buyruq argumentiga o'xshaydi (`^[\w.\-/]{1,64}$` — bo'shliqsiz token). `query`/`search`/
      `name` ataylab olib tashlangan (juda umumiy). ≤ 5 parametr.
    - ✔ **AD-9.** ZAIFLIKLAR bo'limida (CWE-78 + o'rta + variant) va `--json` `a2_findings` da
      (`commands`: variant, ishonch); `coverage` ko'rmaydi (test). **AD-10:**
      `ACTIVE_RULES_VERSION = "active-rules-v5"` (`active-rules-v4` efad74d ga mahkam; teg
      push'dan keyin muallifda).
    - ✔ Budjet: baseline 3 (URL bo'yicha) + har variant 3 (birinchi tasdiqda to'xtaydi), ≤ 5
      parametr. Kichik skan default 150 ga sig'adi (test); oshsa `not_measured`,
      `complete = false`. Kechikish skanni sekinlashtiradi — kutilgan. `/scanner` o'zgarmadi.
    - ⚠ Cheklovlar: faqat time-based, GET, same-page; natija-ko'r (ishonch o'rtada qoladi);
      jitter yuqori saytda false-negative. "Signal yo'q" ≠ "zaiflik yo'q".
    - ✔ **Registrda 15 aktiv check (A0 5 + A1 5 + A2 5). A2 OILASI TO'LIQ**: A2.1 XSS, A2.2 SQLi,
      A2.3 open redirect, A2.4 path traversal, A2.5 command injection. Testlar: soxta sayt va
      `127.0.0.1` stendi (haqiqiy vaqt kechikishi bilan). Tashqi saytga so'rov yuborilmagan.

97. **Frontend: lokal hisobot ko'ruvchi `/hisobot`, `X-Frame-Options` (2026-11-17).** Talab —
    muallifniki. Yadro, API, `sergak-active` va `rules-v2.x` / `active-rules-v5` o'zgarmaydi.
    - **Nima:** CLI chiqargan JSON (`sergak passive --json` yoki `sergak active --json`) brauzerda
      tanlanadi yoki sudrab tashlanadi va **faqat brauzerda** o'qiladi (`File.text()` →
      `JSON.parse`). Serverga yangi endpoint yo'q, CSP o'zgarmaydi. Veb orqali aktiv skan
      ishga tushirish **qo'shilmadi** — sahifa faqat tayyor faylni ko'rsatadi.
    - **Tarmoq yo'q:** `src/local-report.js` va `pages/LocalReport.jsx` API mijozini import
      qilmaydi. `/hisobot` da `App` `/health` ni ham so'ramaydi va aloqa bannerlarini
      ko'rsatmaydi (tekshiruv API kerak bo'lgan birinchi sahifada, bir marta) — aks holda
      "fayl serverga yuborilmaydi" sahifasida "Server uyg'onmoqda" chiqardi.
    - **Passiv** — `Scan.jsx` dagi `Report` komponenti o'zgarishsiz qayta ishlatiladi.
      **Aktiv** — kelib chiqishi (`plugin_version`, `rules_version`, `active_rules_version`,
      `target`), scope, `T_cov(page)` (yoki "hisoblanmadi" sababi) va `c_k`, A0, A1, A2
      signallari ishonch darajasi bilan ("signal — isbot emas", AD-16). A1/A2 uchun holat
      yorlig'i "nuqson / toza" va "signal / signal yo'q": yadroning "ishlamaydi" yorlig'i
      zaiflik signaliga mos emas. Dizayn tokenlari o'zgarmadi (faqat yangi sinflar).
    - **Fayl — ishonchsiz kirish** (boshqa odam yuborgan hisobot ham ochiladi): qiymatlar faqat
      React matn tuguni; `dangerouslySetInnerHTML`, `<a>`/`href` yo'q — URL (`javascript:` ham)
      oddiy matn. Boshqaruv va bidi belgilari (U+202E, U+2066, U+200B, ...) **faqat render
      paytida** `\uXXXX` shakliga keltiriladi (`src/visible.js`, kalitlar ham) — matn
      yo'nalishini almashtirib chalg'itib bo'lmaydi; `\n`/`\t` saqlanadi. Ma'lumot obyekti
      o'zgarmaydi: `Report` ko'rsatish uchun nusxa oladi, "JSON yuklab olish" esa aslini
      beradi — `/hisobot` da fayl baytlari (BOM va formatlash bilan, baytma-bayt), `/skan`
      da API'dan kelgan obyekt. Shu sababli `/skan` ham endi bu belgilarni ko'rinadigan
      shaklda chiqaradi (API javobi ham nishon sayt header'laridan kelgan matnni tashiydi). Uzun qiymatlar 160 belgidan keyin
      qisqartiriladi, "to'liq ko'rsatish" bilan ochiladi. Render'ni yiqitadigan turlar
      me'yorlashtiriladi, qolgani uchun `RenderGuard` (error boundary). Fayl chegarasi 5 MB.
    - **Xatolar:** JSON emas / obyekt emas / Sergak hisoboti emas / `schema_version` tanilmadi
      (butun bo'lmagan, manfiy) / majburiy maydon yo'q — aniq xabar. Yangiroq passiv sxema
      (> 4) va tanilmagan `active_rules_version` — **rad emas, ogohlantirish** (lokal
      tekshiruv vositasi; yadro `Report.from_dict` dan farqli — u yangi sxemani rad etadi).
    - **Testlar:** vitest muhitida DOM kutubxonasi yo'q (yangi bog'liqlik qo'shilmadi):
      `renderToStaticMarkup` + sof funksiyalar. "Skript ishlamaydi" — markup'dagi har bir teg
      va atribut ruxsat ro'yxatida ekani bilan (React matnda `< > & " '` ni kodlaydi, demak
      har bir haqiqiy teg — komponent yozgan teg). Qo'shimcha, qo'lda: production build +
      `vercel.json` header'lari bilan headless Chrome'da payload'li fixture ochildi — skript
      ishlamadi, `.main` da havola yo'q, faqat 127.0.0.1 dagi statik fayllar so'raldi.
    - **`X-Frame-Options: DENY`** (`vercel.json`): framing'ni CSP `frame-ancestors 'none'`
      allaqachon to'sadi, shuning uchun v2 da hech narsa o'zgarmaydi; header v1 izchilligi
      uchun (v1 `xfo` ni alohida sanaydi). `X-XSS-Protection` ataylab qo'shilmadi (eskirgan).
      sergak.dev, jonli passiv skan (2026-11-17): deploy'dan oldin P 100.0, E 93.3, T 0.07,
      v1 Sₙ 70 (`xfo`, `xxp` yo'q); deploy'dan keyin P 100.0, E 93.3, T 0.07 (o'zgarmadi),
      v1 Sₙ 90 (`xxp` yo'q), `xfo` — ok (`DENY`). E < 100 sababi — DNS'dagi ikkita SPF
      yozuvi (email qatlami E 66.7; frontend emas).
    - ⚠ Ochiq ishlar: (1) aktiv hisobotda `schema_version` yo'q (`sergak-active`,
      `render_json`) — ko'ruvchi uni shakl bo'yicha taniydi; maydon qo'shilishi kerak (alohida
      commit, `sergak-active`). (2) SPF dubli tuzatilgach sergak.dev email qatlami qayta
      skan qilinadi.

98. **Aniqlik infratuzilmasi: sinov stendi, ground truth, mustaqil baholash — `testbed/`
    (2026-11-22).** Talab — muallifniki (dissertatsiyaning aniqlik bobi). Yadro, API,
    `sergak-active`, `rules-v2.x` / `active-rules-v5` va mavjud testlar o'zgarmaydi;
    `testbed/` — check emas, infratuzilma.
    - **Stend** (`testbed/docker-compose.yml`, faqat lokal: har port
      `${TESTBED_BIND:-127.0.0.1}` ga, image'lar digest bilan mahkamlangan): OWASP Juice
      Shop v20.4.0; **DVWA ikki image** — A: `ghcr.io/digininja/dvwa:502ac15`,
      `DISABLE_AUTHENTICATION=true`, `DEFAULT_SECURITY_LEVEL=low` (aniqlashning nazorat
      bazasi); B: `vulnerables/web-dvwa` (2018), autentifikatsiya talab qilinadi — skaner
      login qilmaydi, stend ham chetlab o'tmaydi (qamrov cheklovi, natija `NOT_ACCESSIBLE`,
      aniqlash xatosi emas); to'qqizta synthetic nginx sayt (A0/A1 pozitiv/negativ holatlar,
      rate-limit, `methods` — `Allow: PUT, DELETE`, `verbose` — soxta stack trace).
    - **Ikki rejim.** *Direct* — Sergak nomzod parametrlarni o'zi ajratadi (bosh sahifa
      `<a href>`, ko'pi 10 URL) va sinaydi: uchidan-uchigacha. *Seeded* — skanerda seed
      interfeysi yo'q va nishon yo'li e'tiborga olinmaydi, shuning uchun har ground-truth URL
      uchun alohida port'da seed proxy: `GET /` — bitta havolali statik sahifa, qolgani
      ilovaga o'zgarishsiz uzatiladi (Host saqlanadi, Location qayta yozilmaydi, header
      qo'shilmaydi). Seeded rejim kirishni almashtiradi, aniqlash dvigatelini emas; scope,
      port siyosati, rozilik va budjet ikkala rejimda bir xil (`--allow-private` faqat lokal
      stend uchun).
    - **Ground truth** (`testbed/ground_truth.json`): faqat Sergak qamrab oladigan sinflar —
      mavjud GET parametrlaridagi reflected XSS, SQLi, open redirect, path traversal,
      command injection. 13 pozitiv holat (DVWA A — 6, DVWA B — 5, hammasi auth talab
      qiladi; Juice Shop — 2), 26 e'lon qilingan negativ birlik, 17 A0/A1 kutilmasi. DOM,
      stored, POST-only (DVWA `exec?ip` — `$_POST['Submit']` talab qiladi), yo'l segmenti
      zaifliklari — sababi bilan `exclusions` da, recall maxrajiga kirmaydi.
    - **Atamalar va metrikalar.** "Discovery" emas — **candidate-observation rate**
      (parametr bosh sahifa havolasidan ajratilgan va kamida bitta A2 check navbatiga
      tushgan; so'rov yuborilganini isbotlamaydi); seeded rejimda — seed ingestion rate.
      Asosiy recall: direct — `recall_end_to_end`, seeded — `recall_detection_on_tested`
      (faqat to'liq sinalganlar). Sinalmagan, qisman sinalgan (budjet — D5 xatti-harakati),
      inconclusive va error hech qachon toza/FN/TN emas; 10-URL va 30-parametr chegarasida
      kuzatilmagan holat — `INCONCLUSIVE`; faqat 404 qaytargan endpoint — `ERROR`
      (deploy nuqsoni). Timeout va budjet farqi uchun manba — so'rovlar jurnali.
    - **CWE-98 → CWE-22** faqat evaluator qatlamida va faqat ikkita DVWA `fi?page` holati
      uchun; Sergak topilmalari qayta yozilmaydi.
    - **Juice Shop `/redirect?to`** — haqqoniy FN sifatida qoldirildi: allowlist URL ichida
      ruxsat etilgan URL bo'lishini talab qiladi, Sergak probe URL'i esa unday emas (406).
    - **Budjet:** `--budget 500` tavsiya (kafolat emas). SQLi `' OR SLEEP(3)-- -` DVWA'da har
      qator uchun ishlashi mumkin (≈15 s > standart 10 s timeout) — `--timeout 30` alohida
      sezgirlik tajribasi; payload va standart timeout o'zgarmaydi.
    - **Mustaqil baholash (AD-19):** `testbed/evaluate.py` (faqat stdlib, deterministik)
      saqlangan `--json` fayllarni ground truth bilan tashqaridan solishtiradi; skanerni
      ishga tushirmaydi va o'zgartirmaydi. `run_experiment.py` har tajribaga yangi papka
      (ustiga yozmaydi): versiyalar, image'lar, konfiguratsiya xeshlari, manifest.
    - **Holat:** lokal testlar o'tdi (`testbed/tests` 162). Docker bu mashinada yo'q —
      `docker compose up`, jonli skanlar va natijalar **hali bajarilmagan**; CI'dagi `testbed`
      job (testlar + `docker compose config`) — CI passed (run on 2026-11-22, commit
      9c01374): `docker compose config` CI'da syntax check passed, konteyner ko'tarilmagan. Tajriba
      natijalari yo'q. Yo'riqnoma va cheklovlar: `testbed/README.md`,
      `testbed/docs/methodology.md`.

99. **`sergak active` interaktiv rejimi — `sergak-active` 0.12.0 (2026-11-23).** Talab —
    muallifniki (CLI qulayligi: begona foydalanuvchi bayroqlarni yodlamasdan buyruq tuzadi).
    `rules-v2.x` / `active-rules-v5`, `RULES_VERSION`, passiv hisobot, skan mantig'i va
    `tests/`, `api/tests/` dagi mavjud testlar o'zgarmaydi.
    - **Yoqilishi:** `sergak active` — URL'siz va bayroqsiz — **va** stdin hamda stdout
      terminal (TTY) bo'lsa. `sergak active <url> --scope …` — to'g'ridan-to'g'ri, avvalgidek.
      Terminal bo'lmasa (quvur, CI, skript) savol berilmaydi: "interaktiv rejim terminal talab
      qiladi; argumentlar bilan ishlating", kod 2. URL'siz bayroq (`sergak active --json`) —
      parser xatosi, kod 2; URL bor, `--scope` yo'q — argparse'ning avvalgi xabari, kod 2.
    - **Bo'linish:** yadro `sergak/cli.py` — faqat parser: `url` ixtiyoriy (`nargs="?"`),
      `--scope` tekshiruvi argparse'dan qo'lda tekshiruvga ko'chdi (matn bir xil), parser
      `build_parser()` ga ajratildi; URL'siz `active` avvalgi `_cmd_active` orqali plaginning
      o'sha `run_active` iga uzatiladi (plagin yo'q — avvalgi "plagin o'rnatilmagan", kod 3).
      Savollar — plaginda (`sergak_active/interactive.py`): A2 savollari plaginga tegishli.
    - **Oqim:** URL (sxema majburiy, `sergak.target.parse`) → scope (`Scope.parse`, nishon
      scope ichida; `host,www.host` taklifi; bo'sh = faqat nishon host; wildcard izohi) →
      skan turi (1 = A0+A1 standart, 2 = A2) → **umumiy rozilik** (`WARNING` + `ha`; yo'q —
      bekor, kod 3) → [A2] **alohida A2 rozilik** (kuchli ogohlantirish + `ha`; yo'q — A2
      o'chadi, A0/A1 davom etadi) → lokal/xususiy `[y/N]` (`--allow-private` + eslatma) →
      budjet `[150]`, 1..500 (A2 da "500 tavsiya") → JSON `[y/N]`. Noto'g'ri javob — sababi
      bilan qayta so'raladi.
    - **Buyruq ko'rsatiladi va AYNAN shu ishga tushadi:** javoblardan argv tuziladi (faqat
      standartdan farq qiladigan bayroqlar), `"sergak " + shlex.join(argv)` ko'rsatiladi,
      "Davom etamizmi? [Y/n]" (bu buyruqni ishga tushirish savoli, rozilik emas). Y/bo'sh →
      argv yadroning `build_parser().parse_args()` idan o'tadi va hosil bo'lgan `Namespace`
      `run_active` ga beriladi — qo'lda yozilgan buyruq bilan bir yo'l (o'rgatuvchi:
      keyingi safar foydalanuvchi uni o'zi yozadi). `n` → bekor, kod 3, buyruq ekranda.
    - **Himoya chetlab o'tilmaydi:** interaktiv rejim faqat argument to'playdi; skan avvalgi
      yo'ldan: `prepare` → `WARNING` → `has_consent` → `validate_limits` → `ScopeGate` (DNS
      mahkamlash, ichki manzil siyosati). Buyruqdagi `--i-understand` so'rovda haqiqatan
      berilgan umumiy rozilikni ifodalaydi (A0/A1 uchun ham — avval terminalda `ha`
      so'ralganidek; yakuniy standart-Y uni almashtirmaydi). Testlar: `--allow-private`siz
      ichki manzil baribir rad etiladi, scope'dan tashqari host'ga so'rov yo'q.
    - **Bekor qilish:** skan boshlanishidan oldin Ctrl+C — kod 130, traceback'siz, DNS ham
      so'rov ham yo'q; EOF (Ctrl+D) — kod 3. Skan boshlangach — avvalgi kodlar.
    - **Testlar:** `sergak-active/tests/test_interactive.py` (61; mock TTY/javoblar, soxta
      resolver va sayt). `test_plugin.py` va `test_transport.py` dagi versiya pinlari 0.12.0
      ga yangilandi; boshqa mavjud testlar o'zgarmagan.

100. **T_cov(page) laboratoriya stendi — `testbed/` 1.1.0, evaluator 1.2.0 (2026-12-19).**
    Maqsad — passiv E bir xil, T_cov(page) esa qurilishi bo'yicha farq qiladigan saytlarda
    metrikani ground truth bilan tekshirish. Skaner (`sergak-active`) o'zgarmaydi.
    - **Nishonlar (sakkizta, har birida 6 ichki sahifa + 404 = 7 variant):** consistent
      (nazorat, 7 + 1), split-www, home-only, bare-404 (mavjudlari, 6 ichki sahifagacha
      to'ldirildi) va yangi 8210–8213: S1 blog-inherit (`location /blog/` o'z
      `add_header`i bilan server darajasidagi header'larni meros olmaydi), S4 stricter-csp,
      S5 csp-unsafe-inline, S7 cookie-inner (`sgk_sid` — HttpOnly bilan va siz; A0.5).
    - **Kutilgan qiymatlar** (aniq kasr; E = 50 hamma joyda: http, HSTS va HTTPS
      yo'naltirish yo'q, TLS/DNS o'lchanmaydi → transport qatlami 0): consistent = S4 =
      split-www = S7 = 0 < bare-404 1/7 (0.14) < S5 30/91 (0.33) < S1 3/7 (0.43) <
      home-only 1 (1.00).
    - **S5** — "bitta nazorat (CSP) zaiflashgan", daraja emas: c_k sahifa bo'yicha ikkilik,
      `'unsafe-inline'` yadroda q = 0.
    - **Ataylab qayd etilgan cheklovlar:** split-www — T_cov(page) host variantlarini
      qamramaydi (A0.1 topadi, T_cov 0); T_cov sahifalar soniga bog'liq (xato sahifasi
      nuqsoni 1/(n+1)), shuning uchun stenddagi tartib tanlangan sahifalar soniga bog'liq.
      Asosiy tasdiq — ground truth bilan aniq moslik va passiv E o'zgarmasligi.
    - **S7 cookie nomi:** yadro HttpOnly'ni faqat sessiyaga o'xshash nomlarda talab qiladi
      (`sess|sid|auth|token|jwt|login`); dastlabki `sgk_lab` nomida ikkala qator ham ok
      bo'lib A0.5 ok qaytardi (haqiqiy plagin bilan emulyatsiyada aniqlandi) — nom `sgk_sid`.
    - **Mustaqil qayta hisoblash:** `evaluate.py` `sergak`/`sergak_active`ni import
      qilmaydi; sahifa natijalaridan c_k, E, E_act, T_cov(page) ni `Fraction` bilan
      `ground_truth.json` dagi `tcov_model` (sergak-v2 og'irliklari qayta yozilgan) bo'yicha
      hisoblaydi. Uch solishtirish: implementatsiya (hisoblangan ↔ skaner), ssenariy
      (skaner ↔ ground truth), tartib (`tcov_order`). Natijalar: `MATCH` / `MISMATCH` /
      `NOT_COMPUTED` / `ERROR`.
    - **Takroriy ishga tushirish va passiv E:** `run_experiment.py --repeat N` (1–5; stend
      uchun 3), manifestda `repetition`; T_cov nishonlari uchun har takrorda
      `sergak passive URL --json --allow-private` (faqat GET). A2/A0/A1 kutilmalari faqat
      1-takrorda baholanadi; `coverage.repeatability` (`IDENTICAL`/`DIFFERENT`) va
      `coverage.passive_E` (`PASS`/`FAIL`/`NOT_AVAILABLE`). Chiqish sxemasi
      `sergak-testbed-evaluation/3` (faqat qo'shimcha maydonlar).
    - **Holat:** haqiqiy plagin (0.12.0) in-process emulyatsiyada, 3 takror: 24/24 `MATCH`,
      tartib `PASS`, `IDENTICAL` (`testbed/tests/test_tcov_contract.py`).
    - **Jonli natija (2026-12-20):** haqiqiy synthetic nginx konteyneri
      (`nginx:1.30.7-alpine`), `--groups synthetic --modes direct --repeat 3`: 24/24
      T_cov(page) `MATCH` (skaner = mustaqil qayta hisob = ground truth), tartib `PASS`,
      takrorlar `IDENTICAL`, passiv E `PASS` — sakkala nishonda yagona qiymat 50.0, ya'ni
      passiv balli bir xil saytlarni metrika ajratadi. Arxiv:
      `testbed/published/tcov-2026-12-20/` (summary, evaluator chiqishi, metadata — image
      digest'lari va host resolution izohi bilan, xom skanlar `scans.tar.gz`). Ko'lam
      o'zgarmas: sakkizta sintetik nishon; real saytlar va A2 aniqlash haqida hech narsa
      demaydi. `split.sergak.test` faqat skaner jarayoni ichida 127.0.0.1 ga bog'landi
      (`/etc/hosts` o'zgarmadi); `run_experiment.py` endi har host resolutionini
      `metadata.json` ga yozadi. Hujjat: `testbed/docs/methodology.md` §13.

101. **A2 v1 baseline — DVWA A + Juice Shop jonli aniqlash (2026-12-20).** Birinchi jonli
    A2 tajribasi (sergak-active 0.12.0): `--groups juice-shop,dvwa-noauth --repeat 3
    --timeout 30 --budget 500`. 30 skan, hammasi complete, 3 takror bir xil. Seeded recall
    0.625 (5/8), direct 0.00 (topish cheklovi). precision 1.00 / precision_strict 0.714.
    Arxiv: `testbed/published/v1-baseline-2026-12-20/` (README, post-hoc.md,
    timeout-comparison.md, xom skanlar). Tag `a2-v1-baseline-2026-12`. Kod va
    `ground_truth.json` **o'zgartirilmagan** — v1 skanerni borligicha o'lchaydi.
    - **Aniqlangan nuqsonlar (post-hoc.md da dalil bilan):** (FN) fi — A2.4 chuqurligi
      qattiq 4, nishon katalogi 5 talab qiladi, absolut yo'l varianti yo'q; Juice `q` —
      SQLite xatosi `SQLITE_ERROR: ...` qavssiz, imzo esa `\[SQLITE_ERROR\]` talab qiladi;
      Juice redirect — dizayn bo'yicha (allow-list substring). (FP) ikki A2.1 "high" —
      aks ettirish HTML-escape qilinadi, A2.1 esa metabelgilarni sinamaydi (discrepancies D4).
    - **v2 tartibi (kelishilgan, HALI BOSHLANMAGAN — qat'iy ketma-ketlik):**
      1. Ikki post-hoc FP (DVWA `fi?page`, Juice `redirect?to`) `ground_truth.json` ga
         oddiy **negativ** sifatida qo'shiladi (v1 uchun post-hoc, v2 uchun oldindan
         belgilangan) + evaluator/test yangilanadi — **ALOHIDA commit, har qanday kod
         tuzatishidan OLDIN**.
      2. Keyin qoida tuzatishlari: SQLite imzosiga qavssiz `SQLITE_ERROR`; A2.4 —
         o'zgaruvchan chuqurlik + absolut-yo'l varianti; A2.1 — escape tekshiruvi (D4).
      3. v2 natijasi v1 bilan yonma-yon beriladi; har tuzatish FN/FP tahlilidan kelib
         chiqqani ochiq yoziladi; imkon bo'lsa, DVWA/Juice'dan boshqa nishonda ham sinaladi.
    - **Faza 0 bajarildi (2026-12-21):** 1-qadam — ikki negativ (`testbed_version` 1.2.0,
      sha256 `685b7da0…a157`) va v2 oldindan ro'yxatga olish hujjati
      `testbed/docs/v2-preregistration.md` (o'zgarishlar tartibi F3 → D2 → A2.1 → A2.4 →
      A2.2 SQLite, parametr darajasida, payload satrlarisiz; keys bo'yicha bashorat va
      agregat). Tag `a2-v2-prereg-2026-12`. Qoida kodi o'zgarmagan.

102. **Passiv skaner User-Agent'i — kontakt va /scanner havolasi (2026-12-20).** 100 ta .uz
    sayt bo'yicha passiv o'lchovdan (sergak-v2 maqolasi) oldin, muallif tasdig'i bilan.
    - `sergak/collectors/http.py::USER_AGENT`: `Sergak/{versiya} (passiv xavfsizlik auditi)` →
      `Sergak/{versiya} (+https://sergak.dev/scanner; contact@sergak.dev; passive security
      research)`. HTTP so'rovlari va TLS AIA yuklash shu satrdan foydalanadi. Aktiv plagin
      UA'si (`Sergak-Active/…`) o'zgarmaydi.
    - Sayt egasi vositani va opt-out yo'lini topa olishi uchun; `/scanner` sahifasidagi
      o'lchov tavsifi va opt-out matni — muallifniki (alohida). Opt-out so'ragan domenlar
      tanlovdan chiqariladi (`sampling.md` qoidasi).
    - **Versiya oshirilmadi** (`sergak` 0.5.0 qoladi): UA o'lchov natijasiga ta'sir qilmaydi,
      plagin esa `sergak==0.5.0` ga aniq bog'langan — oshirish plagin bog'liqligi va
      o'rnatilgan paket metadata'sini ham o'zgartirardi. O'rniga har o'lchovning
      `metadata.json` iga to'liq UA satri va git commit yoziladi. `rules-v2.x`, ballash va
      `RULES_VERSION` o'zgarmaydi.
    - Test: `tests/test_target.py::test_user_agent_identifies_the_tool_and_a_contact`.

103. **rules-v2.4 — takroriy/vergulli XFO va XCTO, RFC 5746'siz server, challenge sahifasi
    (2026-12-20).** uz100 o'lchovining 1-to'lqinidan oldin, muallif qarori bilan; asoslar va
    manbalar — `studies/uz100/analysis-plan.md` §10 (protokol `uz100-protocol-v1`).
    - **X-Frame-Options** (`xfo`, `clickjacking`): WHATWG HTML "check a navigation response's
      adherence to X-Frame-Options" (whatwg/html `da2035843288`). Barcha qatorlar Fetch
      "get, decode, and split" bilan ajratiladi (`headers.split_header_values`), kichik
      harfli to'plam: > 1 qiymat va deny/allowall/sameorigin bor — brauzer freymni rad
      etadi, q = 1 + izoh (`XFO_MIXED_ISSUE`); > 1 qiymat, hammasi yaroqsiz — q = 0;
      bitta deny/sameorigin — q = 1; yolg'iz yaroqsiz (ALLOWALL, ALLOW-FROM) — q = 0.
      Avval: bitta vergulli qator (`SAMEORIGIN, SAMEORIGIN`) q = 0, alohida qatorlardagi
      zid qiymatlar q = 0.5 (`CONFLICT_ISSUE`). Testlar spetsifikatsiyaning misollar
      jadvalini bir qatorli va ko'p qatorli shaklda tekshiradi.
    - **X-Content-Type-Options** (`xcto`): Fetch §3.6 "determine nosniff" — faqat birinchi
      ajratilgan qiymat; zid qiymatlar cheki (q ≤ 0.5) olib tashlandi. `nosniff, nosniff` — ok.
    - **HSTS** o'zgarmaydi (birinchi qiymat, farqli qatorlar q ≤ 0.5).
    - **RFC 5746'siz server:** OpenSSL 3 mijozi ulanmaydi (`UNSAFE_LEGACY_RENEGOTIATION_DISABLED`),
      Firefox (`security.ssl.require_safe_negotiation` = false) va Chromium
      (`SSL_OP_LEGACY_SERVER_CONNECT`) ulanadi. Faqat shu xatoda HTTP hop'i va TLS
      handshake'i **bir marta** `ssl.OP_LEGACY_SERVER_CONNECT` bilan qayta urinadi
      (sertifikat tekshiruvi o'zgarmaydi; keyin sertifikat xatosi bo'lsa — odatdagi
      tekshiruvsiz yo'l). Urinish `requests[].tls_legacy = true` bilan yoziladi (false
      bo'lsa kalit yozilmaydi — avvalgi hisobotlar bayt-bayt o'zgarmaydi), TLS dalilida
      `tls.legacy_renegotiation = true`. `tls_protocol`: q = min(q, 0.5)
      (`LEGACY_RENEGOTIATION_Q`) + izoh. uz100 tahlilida q = 0 sezgirlik varianti.
    - **Challenge sahifasi:** `Evidence.challenge_marker()` — Cloudflare `cf-mitigated:
      challenge`, AWS WAF `x-amzn-waf-action: challenge|captcha` (faqat rasmiy
      hujjatlashtirilgan belgilar). Bor bo'lsa — `valid = false` status kodidan qat'i nazar;
      `Report.invalid_reason` (CLI xabari). Findings va ballarga ta'sir qilmaydi. Belgisiz
      blok sahifasi — cheklov.
    - **rules-v2.3.1 bilan farq** (`check_rules_invariant.py --ref rules-v2.3.1 --no-pytest`):
      review/ (5 hisobot, 85 finding) — farq yo'q; korpus — 7 ta: `half` (xfo, clickjacking,
      xcto: q 0.5 → 1), yangi `comma-joined-xfo-xcto` (xfo, clickjacking, xcto: q 0 → 1),
      yangi `tls-legacy-renegotiation` (tls_protocol: q 1 → 0.5). `xfo`/`clickjacking`/`xcto`
      q = 0.5 holati endi erishib bo'lmaydi (`unreachable.json`).
    - `RULES_VERSION = RULES_BASELINE = "rules-v2.4"`; korpus `expected.json` qayta
      qotirildi. **Versiya oshirilmadi** (`sergak` 0.5.0, 102-banddagi sabab: plagin
      `sergak==0.5.0` ga bog'langan); hisobotda `rules_version` qoidalarni aniqlaydi.
    - Testlar: `tests/test_rules_v24.py`; haqiqiy server bilan —
      `testbed/tests/test_legacy_renegotiation.py`: tlslite-ng (faqat test) asosidagi
      lokal TLS 1.2 server ClientHello'dagi RFC 5746 signalini e'tiborsiz qoldiradi,
      Python/OpenSSL 3 mijozi haqiqatan `UNSAFE_LEGACY_RENEGOTIATION_DISABLED` beradi;
      HTTP va TLS kollektorlari bitta legacy qayta urinish bilan sarlavhalarni oladi
      (`tls_legacy: true`), `tls_protocol` q ≤ 0.5. CI: `TESTBED_REQUIRE_TLSLITE=1`.

104. **studies/ maxfiyligi CI'da (2026-12-20).** uz100 boshlash sharti (e)
    (`studies/uz100/sampling.md` §9, §11). `scripts/review_privacy.py --text`: papka
    rekursiv, `.md/.csv/.tsv/.txt/.json/.jsonl` fayllarining har bir satri — hostname
    allowlist'da (`scripts/studies_hosts_allowlist.txt`: loyiha, freym manbasi, hujjat
    manbalari, misollar, zaxira domenlar), IP manzil va lokal mutlaq yo'l yo'q; boshqa
    turdagi fayl (`.odt`, `.xlsx`, rasm) — xato, chunki ichini tekshirib bo'lmaydi.
    Tadqiqot saytlarining domenlari allowlist'ga hech qachon qo'shilmaydi. Yon tuzatish
    (ikkala rejimga): email domeni ham PSL suffiksi bilan tugashi shart — `paket@1.7.2`
    hostname emas. CI: `tests` job'ida "studies/ maxfiyligi" qadami. Testlar:
    `tests/test_review_privacy.py` (`--text` bo'limi, `test_committed_studies_are_clean`).

105. **Saqlanadigan dalilda sessiya va token qiymatlari yo'q (2026-12-20).** uz100 boshlash
    sharti (f) va `/scanner` sahifasidagi "cookie qiymatlarini yoki shaxsiy ma'lumotlarni
    saqlamaydi" va'dasi (`studies/uz100/sampling.md` §13). Avval faqat `Set-Cookie` qiymati
    yashirilardi; endi `sergak/collectors/http.py`:
    `redact()` — token/sessiya nomli javob sarlavhasi (`SENSITIVE_HEADER`: csrf, xsrf,
    token, session, secret, api-key; masalan `X-CSRF-Token`) qiymati `<yashirildi>`;
    `Location`/`Content-Location`/`Refresh` — `redact_url()`. `redact_url()` — URL'dagi
    sessiya parametrlari (`;jsessionid=`, `?sid=`, `&token=`, `#access_token=`, `ticket=` va
    h.k., ASP.NET `/(S(...))/`) qiymati; parametr nomi, sxema, host, yo'l qoladi.
    `redact_evidence()` — `collect`/`collect_site` chiqishida bir marta: `url`, `final_url`,
    `redirect_chain`, `requests[].url/error`, `tls_errors`, `http_probe`, `https_error`.
    So'rovlar asl URL bilan yuboriladi (faqat saqlanadigan nusxa o'zgaradi); research
    urinishlar jurnalidagi `error_message` ham `redact_url()` dan o'tadi. Baholash
    o'zgarmaydi: tekshiruvlar sxema/host va xavfsizlik sarlavhalarini o'qiydi, ularning
    hech biri shablonga tushmaydi (test qotiradi); yashirilgan va asl dalil bir xil baholanadi.
    Qoidalar (`rules-v2.4`) va `engine_version` o'zgarmaydi; mavjud korpus va review/
    hisobotlarida bunday qiymat yo'q (bayt-bayt bir xil). Observatory natijasi uchun ham shu
    funksiyalar: `scripts/survey_observatory.py::sanitize()` (`scan.responseHeaders` —
    `redact()`, qolgan matnlar — `redact_url()`; baho, ball, `pass`/`result`/`scoreModifier`
    o'zgarmaydi). Doirada emas: `sergak-active` chiqishidagi so'rov URL'lari (A2 asl
    parametr qiymatlari bilan — `docs/active-scanner/limitations.md`), uz100 da ishlatilmaydi.
    Testlar: `tests/test_redaction.py`, `tests/test_survey_observatory.py`.

---

## (d) JSON sxemasi (`sergak passive … --json`, `Report.to_dict()`), schema_version = 4

Aktiv mazmunli hisobot — sxema 5 (83-band): qo'shimcha `evidence.active`
(`{scope, probes, budget}`), `findings[].phase` (`"active"`), `findings[].probe_ids`.
Passiv hisobotda bu kalitlar yo'q va quyidagi sxema 4 o'zgarmagan.

### Yuqori daraja

| maydon | turi | ma'nosi |
|---|---|---|
| `schema_version` | int | hisobot sxemasi (joriy: 4 — rules-v2.1/Sergak 0.4.0; 3 — Sergak 0.3.0; 2 — Sergak 0.2.0; 1 — rules-v2.0/Sergak 0.1.0). Yangiroq sxema eski Sergak bilan yuklanmaydi |
| `engine_version` | str | dalilni **yig'gan** dvigatel versiyasi (`sergak.__version__`); qayta baholashda o'zgarmaydi |
| `rules_version` | str \| null | topilmalarni hisoblagan qoidalar versiyasi (`sergak.RULES_VERSION`, git tegi). Sxema 3 dan; eski hisobotda `null` |
| `analyzer_version` | str \| null | topilma va ballarni hisoblagan dvigatel versiyasi. Sxema 3 dan |
| `analyzed_at` | str \| null | baholash vaqti (ISO 8601, UTC); oddiy skanda `evidence.collected_at`. Sxema 3 dan |
| `reanalyzed` | bool \| null | `true` — saqlangan dalil keyinroq qayta baholangan; `false` — skan bilan birga (`analyzer_version == engine_version`). Sxema 3 dan |
| `valid` | bool | `evidence.status_code < 400` va (rules-v2.4) challenge belgisi yo'q (`cf-mitigated: challenge`, `x-amzn-waf-action: challenge\|captcha`). False — xato yoki challenge sahifasi baholangan; statistikaga kirmaydi |
| `complete` | bool | birorta check `not_measured` emas. False — research hovuziga yozilmaydi |
| `http_tls_verified` | bool | HTTP kollektori yakuniy sahifani sertifikat tekshiruvi bilan olganmi. False — alohida tahlil guruhi (TLS kollektorining natijasi: `evidence.tls.verified`) |
| `evidence` | object | xom dalil (pastda) |
| `findings` | array | har bir check natijasi |
| `scores` | object | `{"sergak-v2": TheaterScore, "sergak-v1": NominalScore}` |

`valid`, `complete`, `http_tls_verified` — hisoblanadigan qiymatlar: yuklashda fayldan
olinmaydi, qayta hisoblanadi; farq bo'lsa ogohlantirish. Har qanday darajadagi noma'lum
kalit — `SchemaError`.

### evidence

| maydon | ma'nosi |
|---|---|
| `url`, `final_url`, `status_code` | asosiy o'lchov zanjiri: boshlangan manzil (`https://<host>/`; HTTPS ishlamasa — `http://<host>/`), yakuniy manzil, yakuniy javob kodi |
| `requested_url` | kiritilgan asl manzil (sxemasiz ham). Sxema 4 dan; eski dalilda `null` |
| `http_probe` | alohida HTTP tekshiruvi: `{url, result: redirect_https/content/refused/timeout/error, chain, status_code, error}` (+ `from_main_chain: true` — natija asosiy zanjirdan, qayta so'ralmagan); `null` — o'tkazilmagan (eski dalil, nostandart port). Sxema 4 dan |
| `https_error` | HTTPS'ga ulanib bo'lmagan (asosiy o'lchov HTTP javobidan): `{url, result: refused/timeout/tls_error, error}`; aks holda `null`. Sxema 4 dan |
| `headers` | `[[nom, qiymat], …]` — Set-Cookie qiymatlari yashirilgan |
| `redirect_chain` | hop'lar ro'yxati |
| `requests` | har bir urinish: `method` (GET/TLS/DNS), `url` (`tls://host:443`, `dns:nom?type=T`), `status_code`, `verified` (sertifikat tekshiruvi bilanmi), `error` (muvaffaqiyatsiz urinish sababi), `tls_legacy` (rules-v2.4; faqat `true` bo'lsa yoziladi — RFC 5746'siz server uchun legacy qayta urinish) |
| `vantage`, `collected_at` | skan joyi, vaqt (ISO 8601, UTC) |
| `http_tls_verified` | yuqoridagi bilan bir xil (manba) |
| `tls_errors` | `[{url, code, error}]` — redirect zanjiridagi har bir sertifikat xatosi |
| `tls` | TLS kollektori: `protocol`, `cipher`, `verified`, `verify_code`, `verify_error`, `issuer`, `subject`, `san`, `not_before`, `not_after`, `self_signed`, `interception_suspected`, `chain_len`, `legacy_renegotiation` (rules-v2.4), `aia{chain_completed, measured, fetched[{url, subjects, verify, error}], error, verifier_reason}`; yoki `skipped` / `error` / `handshake_error` + `protocol_rejected`; `null` — yig'ilmagan |
| `dns` | DNS kollektori: `host`, `domain`, `reliable`, `unreliable_reason`, `address{A,AAAA}`, `mx`, `cname{status, records, domain, target}` (rules-v2.3 dan; SPF domenining CNAME'i, v2.3.1 dan TXT javobining zanjiridan), `spf` (CNAME bo'lsa `cname: <maqsad>` — `records` maqsadniki, baholanmaydi), `spf_includes{}`, `spf_void{"a:dom"/"mx:dom"/"exists:dom": {status, error}}`, `dmarc{…, domain, inherited, inherited_from}`, `caa{…, domain, inherited_from}`; har bir so'rov `{status: ok/none/error, records, error}`; yoki `skipped` / `error`; `null` — yig'ilmagan |
| `toolchain` | `{sergak, publicsuffixlist, certifi, dnspython, cryptography, httpx}` versiyalari (httpx — Sergak 0.2.0 dan); `null` — eski dalil |
| `port_policy` | qo'llangan port siyosati — ruxsat etilgan portlar ro'yxati; `null` — cheklovsiz (CLI standarti). Sxema 2 dan |

### findings[]

`check_id`, `name`, `status` (`ok` / `misconfigured` / `missing` / `not_applicable` /
`not_measured`), `quality` (q, 0..1; mavjud bo'lmasa 0), `observed` (dalil satrlari),
`issues` (nima uchun q<1 yoki nega o'lchanmadi), `recommendation`, `cwe`, `owasp`.

### scores

- **sergak-v2** (`TheaterScore`): `profile`, `P`, `E`, `T` (P=0 bo'lsa `null`),
  `is_theater`, `layers{browser|transport|email: {P, E, T, breakdown}}` (faqat taalluqli
  qatlamlar), `breakdown` (umumiy P−E ga hissa), `not_applicable[]`, `not_measured[]`,
  `hygiene_issues[]`.
- **sergak-v1** (`NominalScore`): `profile`, `sn`, `present_points`, `n`, `missing[]`,
  `misconfigured[]`, `not_measured[]`.

### Eski formatlar (sxema 0–3, yuklashda qabul qilinadi)

| eski | yangi |
|---|---|
| `schema_version` yo'q | sxema 0 |
| sxema 1: `evidence.port_policy` yo'q | `null` (cheklovsiz) |
| sxema 0–2: `rules_version`, `analyzer_version`, `analyzed_at`, `reanalyzed` yo'q | `null` (taxmin qilinmaydi; qayta saqlanganda ham `null`) |
| sxema 0–3: `evidence.requested_url`, `evidence.http_probe`, `evidence.https_error` yo'q | `null` (`null` bo'lmagan qiymat — `SchemaError`); avvalgi qoidalar bilan baholanadi |
| `tls_verified` (yuqori daraja va evidence) | `http_tls_verified` |
| `scores["sergak-v2"].unmeasured` | `not_measured` |
| `findings[].measured=false` + `status="not_applicable"` | `status="not_measured"` |
| yuqori darajadagi bayroqlar yo'q | qayta hisoblanadi |
| `evidence.tls`/`dns`/`tls_errors`/`toolchain`, `requests[].verified`/`error` yo'q | standart qiymatlar (`null`, `[]`, `null`, `true`, `null`) |

### Research urinishlar jurnali (`research/attempts.jsonl`, bir qatorda bitta)

`time` (ISO 8601, UTC), `url`, `vantage`, `sector`, `result` (`complete` / `incomplete` /
`failed`), `stage` (`failed` uchun: `canary` / `scan` / `pool`; aks holda `null`),
`not_measured` (check'lar ro'yxati), `not_measured_reasons` (`{check_id: sabab}`),
`error_type`, `error_message` (`failed` uchun), `engine_version`, `canaries`
(tekshiruv o'tkazilgan bo'lsa).

### Review urinishlari (`review/attempts.jsonl`, `scripts/review_scan.py`)

`time`, `url`, `attempt` (1..3), `result` (`failed` / `incomplete`), `returncode`,
`not_measured`, `stderr` (to'liq).

### Research hovuzi yozuvi (`research/pool.jsonl`, bir qatorda bitta)

`vantage`, `sector` (ixtiyoriy, `null`), `url`, `collected_at`, `engine_version`, `valid`,
`http_tls_verified`, `profiles` (`["sergak-v2", "sergak-v1"]`), `primary_profile` (`"sergak-v2"`),
`canaries` (`[{host, ok, reason, issuer, verified}]`), `report` (yuqoridagi to'liq
hisobot, `schema_version` bilan). Faqat `complete=true`, bo'sh bo'lmagan vantage va
barcha canary'lar o'tganda.
