# Sergak — qarorlar jurnali (rules-v2.0)

Holat: 2026-10-17. `rules-v2.0` tegida 346 ta test; joriy ish nusxasida 367 ta — hammasi o'tadi (`.venv/bin/pytest`). Asl `tests/test_core.py`
(66 ta test) sessiya davomida o'zgartirilmagan.

Hisobot JSON sxemasi: `schema_version = 1`. Ballash profillari: `sergak-v2` (asosiy),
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
30. **Report JSON: `schema_version = 1`.** Yangiroq sxemali fayl yuklanganda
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
    - Quyidagilar hali tasdiqlanmagan: ⚠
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
    - Quyidagilar hali tasdiqlanmagan: ⚠
    - Standart ro'yxat — uch xil CA: Google Trust Services, Let's Encrypt, DigiCert
      (bitta CA muammosi hammasini bir xil yiqitmasligi uchun).
    - Konfiguratsiya: `sergak.toml` (`--config` yoki joriy papkadagi fayl; bo'lmasa
      standart ro'yxat); noma'lum bo'lim/kalit — xato (chiqish kodi 2, tarmoqqa
      chiqilmaydi). Python 3.10 uchun `tomli` bog'liqligi.
    - Canary har doim netguard bilan (`--allow-private` ta'sir qilmaydi).
    - Natijalar hovuz yozuvining `canaries` maydoniga yoziladi.
36. **Sxema tafsilotlari.** ⚠
    - `schema_version` yo'q fayl = sxema 0 (rules-v2.0 dan oldingi), moslik qatlami
      orqali yuklanadi.
    - "Sergak >= X" dagi X — fayldagi `engine_version` (faylni yozgan versiya).
    - `schema_version` butun son bo'lmasa yoki manfiy bo'lsa — `SchemaError`.
37. **`toolchain` faqat `Engine.scan` da yoziladi;** saqlangan dalilni `analyze` qilish
    asl qiymatni o'zgartirmaydi. httpx ro'yxatga kiritilmagan (siz sanagan beshta) —
    qo'shish kerakmi? ⚠
38. **`scripts/review_summary.py` saytlar ro'yxatini fayllardan oladi** (alifbo
    tartibida; avval qattiq yozilgan tartib edi). ⚠
39. **`.gitignore`** — so'ralganlardan (`.venv`, `__pycache__`, `research/pool.jsonl`)
    tashqari `*.egg-info/` va `.pytest_cache/` (pip/pytest artefaktlari) ham. ✔
    Yangi: `research/attempts.jsonl` ham (hovuz bilan bir xil turdagi tadqiqot
    ma'lumoti). ⚠
40. **Research urinishlar jurnali tafsilotlari.** ⚠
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
41. **`scripts/review_scan.py` tafsilotlari.** ⚠
    - Har bir sayt alohida jarayonda (`python -m sergak.cli passive … --json`).
    - `review/attempts.jsonl` faqat muvaffaqiyatsiz urinishlarni (`failed` va
      `incomplete`) saqlaydi va har generatsiyada yangidan yoziladi (to'plamning
      surati).
    - Hech bir urinish to'liq bo'lmasa — oxirgi to'liq bo'lmagan natija yoziladi
      (`complete=false` bilan); hammasi xato bilan tugasa — eski fayl o'zgarmaydi.
      Bunday holda skript 1 kodi bilan tugaydi.
    - `summary.md` da "Muvaffaqiyatsiz urinishlar" bo'limi.
42. **Statistika (`sergak stats`, `sergak/analysis/stats.py`) tafsilotlari.** ⚠
    - Kirish: `pool.jsonl`, hisobotlar papkasi (`review/`) yoki bitta `.json`. Tarmoqqa
      chiqmaydi, og'irlik ishlatmaydi (check'lar faqat chiqish tartibi uchun profil
      ro'yxati bo'yicha saralanadi).
    - **Bir URL bir necha marta bo'lsa — eng oxirgi (`collected_at`) yaroqli yozuv
      olinadi**, takrorlar "tashlab yuborildi"da sanaladi: n — saytlar soni, skanlar
      soni emas. Turli vantage'lardagi skanlar ham shu qoidaga bo'ysunadi (vantage
      bo'yicha taqqoslash — alohida tahlil).
    - Tashlab yuborish sabablari alohida: `valid=False`, `complete=False`, takroriy URL,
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
    - Standart saytlar ro'yxati — faqat ochiq sinov saytlari (badssl.com). Real
      saytlar (`--sites-file review-private/sites.txt --dir review-private`) va ularning
      natijalari repozitoriyga kirmaydi (`review-private/` .gitignore'da). Repozitoriydagi
      `review/` da faqat badssl natijalari va shu fayl.

---

## (d) JSON sxemasi (`sergak passive … --json`, `Report.to_dict()`), schema_version = 1

### Yuqori daraja

| maydon | turi | ma'nosi |
|---|---|---|
| `schema_version` | int | hisobot sxemasi (joriy: 1). Yangiroq sxema eski Sergak bilan yuklanmaydi |
| `engine_version` | str | hisobotni yozgan dvigatel versiyasi (`sergak.__version__`) |
| `valid` | bool | `evidence.status_code < 400`. False — xato sahifasi baholangan; statistikaga kirmaydi |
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
| `url`, `final_url`, `status_code` | boshlang'ich va yakuniy manzil, yakuniy javob kodi |
| `headers` | `[[nom, qiymat], …]` — Set-Cookie qiymatlari yashirilgan |
| `redirect_chain` | hop'lar ro'yxati |
| `requests` | har bir urinish: `method` (GET/TLS/DNS), `url` (`tls://host:443`, `dns:nom?type=T`), `status_code`, `verified` (sertifikat tekshiruvi bilanmi), `error` (muvaffaqiyatsiz urinish sababi) |
| `vantage`, `collected_at` | skan joyi, vaqt (ISO 8601, UTC) |
| `http_tls_verified` | yuqoridagi bilan bir xil (manba) |
| `tls_errors` | `[{url, code, error}]` — redirect zanjiridagi har bir sertifikat xatosi |
| `tls` | TLS kollektori: `protocol`, `cipher`, `verified`, `verify_code`, `verify_error`, `issuer`, `subject`, `san`, `not_before`, `not_after`, `self_signed`, `interception_suspected`, `chain_len`, `aia{chain_completed, measured, fetched[{url, subjects, verify, error}], error, verifier_reason}`; yoki `skipped` / `error` / `handshake_error` + `protocol_rejected`; `null` — yig'ilmagan |
| `dns` | DNS kollektori: `host`, `domain`, `reliable`, `unreliable_reason`, `address{A,AAAA}`, `mx`, `spf`, `spf_includes{}`, `spf_void{"a:dom"/"mx:dom"/"exists:dom": {status, error}}`, `dmarc{…, domain, inherited, inherited_from}`, `caa{…, domain, inherited_from}`; har bir so'rov `{status: ok/none/error, records, error}`; yoki `skipped` / `error`; `null` — yig'ilmagan |
| `toolchain` | `{sergak, publicsuffixlist, certifi, dnspython, cryptography}` versiyalari; `null` — eski dalil |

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

### Eski formatlar (sxema 0, yuklashda qabul qilinadi)

| eski | yangi |
|---|---|
| `schema_version` yo'q | sxema 0 |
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
