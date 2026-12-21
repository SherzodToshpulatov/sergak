"""Sahifa yig'uvchi — A0.2–A0.5 va A1 ning YAGONA tarmoq qatlami (DECISIONS.md: AD-12).

Barcha so'rovlar faqat ActiveTransport orqali: tanasiz GET (A1.1 uchun bitta
OPTIONS), payload yo'q, scope,
mahkamlangan IP, tezlik va budjet — transportniki. Bu modul Finding yaratmaydi:
u o'lchaydi va yadro bahosini (core_rules) yozib qo'yadi; baholash — checks/a0_2…a0_5.

Tartib (navbatma-navbat, parallellik yo'q):
    1. bosh sahifa v0 — nishon ildiziga fetch; redirect scope ICHIDA kuzatiladi va
       v0 = YAKUNIY sahifa (apex → www bo'lsa — www). Ichki yo'llar ham, xato
       sahifa ham shu yakuniy sahifaning origin'idan olinadi;
    2. xato sahifa — <origin>/sergak-<16 hex> ga bitta GET (redirect kuzatilmaydi);
    3. v0 HTML'idan ≤ 20 ichki yo'l (links.py); har yo'l uchun avval v0 origin'ida
       GET (A0.2, A0.5), keyin http:// varianti (A0.4). Redirect kuzatilmaydi;
    4. A1 (A0 yo'llaridan KEYIN — A0 natijalariga ta'sir qilmaydi): v0 ga bitta
       OPTIONS (A1.1: Allow sarlavhasidagi e'lon o'qiladi) va bitta GET +
       Origin: <sinov origin'i> (A1.2: CORS javob sarlavhalari o'qiladi). Faqat
       javob HEADER'lari o'qiladi; e'lon qilingan metodlar chaqirilmaydi;
    5. A1.5 — bitta GET <origin>/%ff (noto'g'ri URL kodlash, payload emas): xato
       javobida stack trace / debug imzosi bormi;
    6. A1.4 — 3-qadamdagi MAVJUD yo'llarning ajdod kataloglari (≤ 10, yangi yo'l
       o'ylab topilmaydi); allaqachon so'ralgan yo'lga qayta so'rov yuborilmaydi;
    7. A1.3 — qat'iy ro'yxatdagi ≤ 15 yo'l (rules.EXPOSED_FILES), har biriga bitta GET;
    8. A2.1 (faqat --active-vuln) — parametrli URL'larga inert marker (reflected XSS);
    9. A2.2 — o'sha parametrlarga SQL injection (error/boolean/time); SLEEP <= 3s;
   10. A2.3 — redirect-nomzod parametrlarga open redirect probe (ergashilmaydi);
   11. A2.4 — fayl-nomzod parametrlarga path traversal O'QISH payloadi (mazmun saqlanmaydi);
   12. A2.5 — buyruq-nomzod parametrlarga FAQAT KECHIKISH payloadi (sleep/timeout, natija
       o'qilmaydi). Hammasi faqat --active-vuln bilan.
5–7-qadamlarda javob tanasining faqat BOSHIDA imzo qidiriladi va tana shu zahoti
tashlanadi: saqlanadigani — yo'l, status, hajm, imzo NOMI va mos/mos emas (AD-7).
A1.3/A1.4 so'rovlari forbidden_ok bilan yuboriladi: taqiqlangan fayl/katalog uchun
403 — to'g'ri javob, blok emas (WAF imzosi baribir blok deb taniladi).

Holatlar (A0.1 dagi bilan bir xil nomlar):
    page         — 2xx: v0 bilan solishtiriladi;
    redirect     — scope ichiga yo'naltiradi: solishtiruvga kirmaydi;
    error_page   — 4xx/5xx (xato sahifa uchun — kutilgan javob, solishtiriladi);
    not_measured — o'lchov xatosi, budjet, bloklash yoki scope'dan TASHQARIGA
                   redirect (yakuniy sahifa ko'rinmadi) — bu holda skan to'liq emas.

Budjet tugasa yoki skan to'xtasa, qolgan yo'llar jim tashlab ketilmaydi: har biri
transportga beriladi, u so'rovni yubormaydi va jurnalga yozadi — yo'l not_measured.

Saqlanadigan narsa: holat, status, yettita xavfsizlik header'i, yadro bahosi va
cookie NOMLARI. Javob tanasi va cookie qiymatlari saqlanmaydi.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from urllib.parse import urljoin

from sergak_active.core_rules import (PAGE_CONTROL_IDS, assess_cookies, assess_headers,
                                      comparable, passive_findings)
from sergak_active.links import (extract_parametrized, extract_paths, MAX_HTML_BYTES,
                                 param_value, query_params, set_param)
from sergak_active.rules import (CONFIDENCE, ERROR_PATH, ERROR_SIGNATURES, EXPOSED_FILES,
                                 LISTING_SIGNATURES, POSITIVE_FILES, PROBE_ORIGIN,
                                 declared_methods, file_signature_matches, first_signature,
                                 is_html_response, make_marker, NON_HTML, NONE,
                                 parent_directories, reflection_context)
from sergak_active.rules import (BOOLEAN_FALSE, BOOLEAN_TRUE, boolean_consistent, ERROR_PAYLOADS,
                                 response_fingerprint, sql_error_signature, stronger_confidence,
                                 TIME_BASELINE_REQUESTS, TIME_PAYLOAD_REQUESTS, TIME_PAYLOADS,
                                 time_confirmed)
from sergak_active.rules import (body_redirects_to_probe, is_file_param, is_redirect_param,
                                 location_points_to_probe, OPEN_REDIRECT_PROBES,
                                 traversal_signature, TRAVERSAL_PAYLOADS)
from sergak_active.rules import CMD_SLEEP_PAYLOADS, is_cmd_param
import statistics

MAX_SQLI_PARAMS = 5              # A2.2 har parametrga ko'p so'rov yuboradi — tig'izroq
MAX_REDIRECT_PARAMS = 5          # A2.3 nomzod parametrlar chegarasi
MAX_TRAVERSAL_PARAMS = 5         # A2.4 nomzod parametrlar chegarasi
MAX_CMDINJ_PARAMS = 5           # A2.5 nomzod parametrlar chegarasi

MAX_PARAM_PROBES = 30            # A2.1: jami (URL, parametr) so'rovlari chegarasi (AD-17)
from sergak_active.scope import ScopeError, normalize_host

# Holatlar va redirect statuslari A0.1 bilan umumiy (checks/a0_1.py shu yerdan oladi;
# bu modul checks paketini import qilmaydi — aylanma import bo'lmasligi uchun).
PAGE, REDIRECT, ERROR_PAGE, NOT_MEASURED = "page", "redirect", "error_page", "not_measured"
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
HOME, INNER, ERROR = "home", "inner", "error"
# A0.4 holatlari
REDIRECT_HTTPS, CONTENT, OTHER = "redirect_https", "content", "other"

# Hisobotga yoziladigan header'lar — yettita nazorat tayanadiganlari.
PAGE_HEADERS = ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options",
                "Referrer-Policy", "Permissions-Policy", "Cross-Origin-Opener-Policy",
                "Strict-Transport-Security")


@dataclass
class Page:
    kind: str                                # home | inner | error
    url: str
    state: str = NOT_MEASURED
    status: int | None = None
    reason: str | None = None
    location: str | None = None
    location_in_scope: bool | None = None
    probe_ids: list = field(default_factory=list)
    headers: dict = field(default_factory=dict)      # {header: [qiymatlar]} — yettitasi
    results: dict = field(default_factory=dict)      # {check_id: [status, q]} — yadro bahosi
    cookies: list = field(default_factory=list)      # [{"name", "result", "issues"}] — qiymatsiz
    # v0 bilan solishtiruv (faqat solishtirilgan sahifada): q — sahifa bo'yicha,
    # v0 darajasidagi nazoratlar ulushi; weakened/stronger — nazorat id'lari.
    q: float | None = None
    weakened: list = field(default_factory=list)
    stronger: list = field(default_factory=list)
    # Avto-ro'yxat imzosining NOMI (A1.4) yoki None; tana saqlanmaydi.
    listing: str | None = None

    @property
    def measured(self) -> bool:
        return self.state != NOT_MEASURED

    @property
    def path(self) -> str:
        return urlsplit(self.url).path or "/"

    def to_dict(self) -> dict:
        return {"kind": self.kind, "url": self.url, "state": self.state,
                "measured": self.measured, "status": self.status, "reason": self.reason,
                "location": self.location, "location_in_scope": self.location_in_scope,
                "probe_ids": list(self.probe_ids), "headers": self.headers,
                "results": self.results, "cookies": self.cookies, "q": self.q,
                "weakened": list(self.weakened), "stronger": list(self.stronger),
                "listing": self.listing}


@dataclass
class HttpProbe:
    """Bitta yo'lning http:// varianti (A0.4)."""
    url: str
    state: str = NOT_MEASURED                # redirect_https | content | other | not_measured
    status: int | None = None
    reason: str | None = None
    location: str | None = None
    probe_ids: list = field(default_factory=list)

    @property
    def measured(self) -> bool:
        return self.state != NOT_MEASURED

    def to_dict(self) -> dict:
        return {"url": self.url, "state": self.state, "measured": self.measured,
                "status": self.status, "reason": self.reason, "location": self.location,
                "probe_ids": list(self.probe_ids)}


@dataclass
class OptionsProbe:
    """v0 ga OPTIONS (A1.1). state: declared — Allow sarlavhasi bor; no_declaration —
    javob bor, lekin o'qiydigan e'lon yo'q (405/501, boshqa 4xx, 3xx, Allow'siz 2xx)."""
    url: str
    state: str = NOT_MEASURED
    status: int | None = None
    reason: str | None = None
    allow: list = field(default_factory=list)        # e'lon qilingan metodlar
    probe_ids: list = field(default_factory=list)

    @property
    def measured(self) -> bool:
        return self.state != NOT_MEASURED

    def to_dict(self) -> dict:
        return {"url": self.url, "state": self.state, "measured": self.measured,
                "status": self.status, "reason": self.reason, "allow": list(self.allow),
                "probe_ids": list(self.probe_ids)}


@dataclass
class CorsProbe:
    """v0 ga GET + Origin (A1.2): javobdagi ACAO va ACAC qiymatlari."""
    url: str
    origin: str
    state: str = NOT_MEASURED                # response | not_measured
    status: int | None = None
    reason: str | None = None
    acao: list = field(default_factory=list)         # Access-Control-Allow-Origin
    acac: list = field(default_factory=list)         # Access-Control-Allow-Credentials
    probe_ids: list = field(default_factory=list)

    @property
    def measured(self) -> bool:
        return self.state != NOT_MEASURED

    def to_dict(self) -> dict:
        return {"url": self.url, "origin": self.origin, "state": self.state,
                "measured": self.measured, "status": self.status, "reason": self.reason,
                "acao": list(self.acao), "acac": list(self.acac),
                "probe_ids": list(self.probe_ids)}


@dataclass
class BodyProbe:
    """Javob tanasining boshidagi imzo tekshiruvi natijasi (A1.3, A1.4, A1.5).
    Tana va mos kelgan matn SAQLANMAYDI: faqat status, hajm, imzo nomi, mos/mos emas."""
    url: str
    state: str = NOT_MEASURED                # response | not_measured
    status: int | None = None
    size: int | None = None                  # o'qilgan tana hajmi, bayt (≤ 64 KB)
    signature: str | None = None             # imzo NOMI (A1.3: kutilgan; A1.4/A1.5: topilgan)
    matched: bool = False
    positive: bool = False                   # A1.3: bor bo'lishi yaxshi belgi (security.txt)
    reused: bool = False                     # A1.4: yangi so'rov yuborilmagan (A0 javobi)
    reason: str | None = None
    probe_ids: list = field(default_factory=list)

    @property
    def measured(self) -> bool:
        return self.state != NOT_MEASURED

    @property
    def path(self) -> str:
        return urlsplit(self.url).path or "/"

    def to_dict(self) -> dict:
        return {"url": self.url, "state": self.state, "measured": self.measured,
                "status": self.status, "size": self.size, "signature": self.signature,
                "matched": self.matched, "positive": self.positive, "reused": self.reused,
                "reason": self.reason, "probe_ids": list(self.probe_ids)}


@dataclass
class ParamProbe:
    """A2.1: bitta (URL, parametr) ga inert marker qo'yib yuborilgan so'rov natijasi.
    AD-7: javob tanasi ham, marker atrofidagi oyna matni ham SAQLANMAYDI — faqat
    parametr nomi, kontekst enumi, ishonch darajasi, status va Content-Type turi."""
    url: str                     # sinalgan URL (marker qo'yilmagan ko'rinishi)
    parameter: str
    state: str = NOT_MEASURED    # response | not_measured
    status: int | None = None
    html: bool = False           # javob text/html mi
    context: str | None = None   # reflection konteksti (rules); None — o'lchanmagan
    confidence: str | None = None    # yuqori/past yoki None (signal yo'q)
    reason: str | None = None
    probe_ids: list = field(default_factory=list)

    @property
    def measured(self) -> bool:
        return self.state != NOT_MEASURED

    def to_dict(self) -> dict:
        return {"url": self.url, "parameter": self.parameter, "state": self.state,
                "measured": self.measured, "status": self.status, "html": self.html,
                "context": self.context, "confidence": self.confidence, "reason": self.reason,
                "probe_ids": list(self.probe_ids)}


@dataclass
class CmdInjProbe:
    """A2.5: command injection signali (faqat time-based). AD-7: buyruq natijasi ham, tana
    ham SAQLANMAYDI — faqat vaqt sonlari (baseline/payload medianasi), qaysi shell-metabelgi
    varianti tasdiqladi va ishonch. Ishonch HAR DOIM o'rta."""
    url: str
    parameter: str
    state: str = NOT_MEASURED        # response | not_measured
    status: int | None = None
    suspicious: bool = False
    confidence: str | None = None    # medium yoki None (signal yo'q)
    variant: str | None = None       # qaysi metabelgi tasdiqladi (semicolon/pipe/...)
    baseline_ms: int | None = None   # toza javob medianasi (ms) — vaqt, mazmun emas
    payload_ms: int | None = None    # tasdiqlagan payload medianasi (ms)
    reason: str | None = None
    probe_ids: list = field(default_factory=list)

    @property
    def measured(self) -> bool:
        return self.state != NOT_MEASURED

    @property
    def signal(self) -> bool:
        return self.confidence is not None

    def to_dict(self) -> dict:
        return {"url": self.url, "parameter": self.parameter, "state": self.state,
                "measured": self.measured, "status": self.status, "suspicious": self.suspicious,
                "confidence": self.confidence, "variant": self.variant,
                "baseline_ms": self.baseline_ms, "payload_ms": self.payload_ms,
                "reason": self.reason, "probe_ids": list(self.probe_ids)}


@dataclass
class RedirectProbe:
    """A2.3: open redirect signali. AD-7: faqat "Location/meta probe domenga ketdimi" —
    mexanizm (location/meta_js) va ishonch; javob tanasi saqlanmaydi."""
    url: str
    parameter: str
    state: str = NOT_MEASURED        # response | not_measured
    status: int | None = None
    mechanism: str | None = None     # location (server) | meta_js (klient) | None
    confidence: str | None = None    # high (location) | medium (meta_js) | None
    reason: str | None = None
    probe_ids: list = field(default_factory=list)

    @property
    def measured(self) -> bool:
        return self.state != NOT_MEASURED

    @property
    def signal(self) -> bool:
        return self.confidence is not None

    def to_dict(self) -> dict:
        return {"url": self.url, "parameter": self.parameter, "state": self.state,
                "measured": self.measured, "status": self.status, "mechanism": self.mechanism,
                "confidence": self.confidence, "reason": self.reason,
                "probe_ids": list(self.probe_ids)}


@dataclass
class TraversalProbe:
    """A2.4: path traversal signali. AD-7: fayl MAZMUNI saqlanmaydi — faqat imzo nomi
    (passwd/win_ini) va mos/mos emas."""
    url: str
    parameter: str
    state: str = NOT_MEASURED        # response | not_measured
    status: int | None = None
    matched: bool = False
    signature: str | None = None     # passwd | win_ini | None
    confidence: str | None = None    # high | None
    reason: str | None = None
    probe_ids: list = field(default_factory=list)

    @property
    def measured(self) -> bool:
        return self.state != NOT_MEASURED

    @property
    def signal(self) -> bool:
        return self.matched

    def to_dict(self) -> dict:
        return {"url": self.url, "parameter": self.parameter, "state": self.state,
                "measured": self.measured, "status": self.status, "matched": self.matched,
                "signature": self.signature, "confidence": self.confidence,
                "reason": self.reason, "probe_ids": list(self.probe_ids)}


@dataclass
class SqliProbe:
    """A2.2: bitta (URL, parametr) uchun SQL injection signali. AD-7: javob tanasi ham,
    mazmun ham SAQLANMAYDI — faqat metadata: qaysi usul(lar) signal berdi, ishonch darajasi,
    DB sintaksisi (time), xato imzosi nomi. Boolean barmoq izi va time medianalari faqat
    qaror uchun vaqtincha ishlatiladi."""
    url: str
    parameter: str
    state: str = NOT_MEASURED        # response | not_measured
    status: int | None = None
    suspicious: bool = False         # time-based triggeri (error/boolean/5xx) — o'zi nuqson emas
    confidence: str | None = None    # high/medium yoki None (signal yo'q)
    methods: list = field(default_factory=list)      # signal bergan usullar: error/boolean/time
    db: str | None = None            # time tasdiqlagan DB sintaksisi
    error_signature: str | None = None               # error usuli imzo nomi
    reason: str | None = None
    probe_ids: list = field(default_factory=list)

    @property
    def measured(self) -> bool:
        return self.state != NOT_MEASURED

    @property
    def signal(self) -> bool:
        return bool(self.methods)

    def to_dict(self) -> dict:
        return {"url": self.url, "parameter": self.parameter, "state": self.state,
                "measured": self.measured, "status": self.status, "suspicious": self.suspicious,
                "confidence": self.confidence, "methods": list(self.methods), "db": self.db,
                "error_signature": self.error_signature, "reason": self.reason,
                "probe_ids": list(self.probe_ids)}


@dataclass
class Survey:
    home: Page | None = None                 # v0 — yakuniy bosh sahifa
    chain: list = field(default_factory=list)        # v0 gacha bo'lgan redirect zanjiri
    error: Page | None = None
    pages: list = field(default_factory=list)        # ichki sahifalar
    http: list = field(default_factory=list)         # HttpProbe — A0.4
    http_skipped: str | None = None          # A0.4 taalluqli emasligi sababi
    links: int | None = None                 # v0 dan tanlangan yo'llar soni
    baseline_findings: list = field(default_factory=list)   # v0: yadro Finding'lari (E uchun)
    options: OptionsProbe | None = None      # A1.1
    cors: CorsProbe | None = None            # A1.2
    verbose_error: BodyProbe | None = None   # A1.5
    dirs: list | None = None                 # A1.4: BodyProbe (None — bosqichga yetilmagan)
    files: list | None = None                # A1.3: BodyProbe
    params: list | None = None               # A2.1: ParamProbe (None — A2 o'chiq/yetilmagan)
    sqli: list | None = None                 # A2.2: SqliProbe (None — A2 o'chiq/yetilmagan)
    redirects: list | None = None            # A2.3: RedirectProbe
    traversal: list | None = None            # A2.4: TraversalProbe
    cmdinj: list | None = None               # A2.5: CmdInjProbe

    @property
    def variants(self) -> list:
        """v0 bilan solishtirilgan variantlar (c_k uchun): ichki sahifalar + xato sahifa."""
        out = [p for p in self.pages if p.state == PAGE]
        if self.error is not None and self.error.state == ERROR_PAGE:
            out.append(self.error)
        return out

    def to_dict(self) -> dict:
        return {"home": None if self.home is None else self.home.to_dict(),
                "chain": list(self.chain),
                "error": None if self.error is None else self.error.to_dict(),
                "links": self.links,
                "pages": [p.to_dict() for p in self.pages],
                "http": [h.to_dict() for h in self.http],
                "http_skipped": self.http_skipped,
                "options": None if self.options is None else self.options.to_dict(),
                "cors": None if self.cors is None else self.cors.to_dict(),
                "verbose_error": (None if self.verbose_error is None
                                  else self.verbose_error.to_dict()),
                "dirs": None if self.dirs is None else [d.to_dict() for d in self.dirs],
                "files": None if self.files is None else [f.to_dict() for f in self.files],
                "params": None if self.params is None else [p.to_dict() for p in self.params],
                "sqli": None if self.sqli is None else [p.to_dict() for p in self.sqli],
                "redirects": (None if self.redirects is None
                              else [p.to_dict() for p in self.redirects]),
                "traversal": (None if self.traversal is None
                              else [p.to_dict() for p in self.traversal]),
                "cmdinj": None if self.cmdinj is None else [p.to_dict() for p in self.cmdinj]}


def redirect_target(base: str, location: str):
    """(to'liq URL, host) yoki (to'liq URL, None) — http(s) emas / hostsiz manzil."""
    full = urljoin(base, location.strip())
    parts = urlsplit(full)
    if parts.scheme.lower() not in ("http", "https"):
        return full, None
    try:
        return full, normalize_host(parts.hostname or "")
    except ScopeError:
        return full, None


# --- yadro bahosi va v0 bilan solishtiruv -------------------------------------

def _assess(page: Page, ex) -> None:
    wanted = {h.lower(): h for h in PAGE_HEADERS}
    for name, value in ex.headers:
        if name.lower() in wanted:
            page.headers.setdefault(wanted[name.lower()], []).append(value)
    page.results = assess_headers(ex.url, ex.status, ex.headers, PAGE_CONTROL_IDS)
    page.cookies = assess_cookies(ex.url, ex.headers)
    if 200 <= ex.status < 300:               # A1.4 uchun: imzo nomi, tana saqlanmaydi
        page.listing = first_signature(ex.body, LISTING_SIGNATURES)


def compare_to_home(page: Page, home: Page) -> None:
    """Sahifa bo'yicha q: solishtirilgan nazoratlardan v0 darajasida (yoki
    kuchliroq) bo'lganlari ulushi. FAQAT zaiflashish (q(v) < q(v0)) nuqson."""
    compared = [i for i in PAGE_CONTROL_IDS if comparable(page.results[i], home.results[i])]
    page.weakened = [i for i in compared if page.results[i][1] < home.results[i][1]]
    page.stronger = [i for i in compared if page.results[i][1] > home.results[i][1]]
    page.q = 1.0 if not compared else (len(compared) - len(page.weakened)) / len(compared)


def _unmeasured(ex) -> str:
    return f"{ex.outcome}: {ex.error}" if ex.error else ex.outcome


# A2.2 / A2.5 o'lchanmagan so'rov sababi (D6). Kod — transport Exchange.outcome qiymati:
# budget_exhausted | timeout | tls_error | blocked | throttled | error | out_of_scope | ...
# "stopped" — skan OLDINROQ to'xtagan: haqiqiy sabab transport.stopped da (masalan,
# 429 dan keyin throttled); u bo'sh bo'lsa — "stopped".
STOPPED_OUTCOME, TIMEOUT_OUTCOME = "stopped", "timeout"
# Sleep payload --timeout dan oshdi: baseline o'lchangan (aks holda payload yuborilmaydi).
# Bu prefiks bilan boshlanadigan reason — A2.2/A2.5 observed'ga qo'lda tekshirish izohi.
SLEEP_TIMEOUT_PREFIX = "timeout: sleep payload"
SLEEP_TIMEOUT_NOTE = "baseline tez, payload timeout — qo'lda tekshirish tavsiya etiladi"


def unmeasured_cause(ex, transport) -> str:
    """O'lchanmagan so'rovning sabab kodi (reason matnining boshidagi so'z)."""
    if ex.outcome == STOPPED_OUTCOME:
        return getattr(transport, "stopped", None) or STOPPED_OUTCOME
    return ex.outcome or "error"


def _stage_reason(ex, transport, stage: str, sleep: bool = False) -> str:
    """'<kod>: <bosqich> o'lchanmadi — <transport xatosi>'. Sleep payload timeout'i —
    alohida matn: kechikish --timeout dan oshdi, bu signal EMAS (o'lchanmadi)."""
    cause = unmeasured_cause(ex, transport)
    if sleep and cause == TIMEOUT_OUTCOME:
        limit = getattr(transport, "timeout", None)
        limit = f" ({limit:g} s)" if isinstance(limit, (int, float)) else ""
        return (f"{SLEEP_TIMEOUT_PREFIX} javobi --timeout{limit} dan oshdi — "
                f"o'lchanmadi, topilma emas")
    detail = f" — {ex.error}" if ex.error else ""
    return f"{cause}: {stage} o'lchanmadi{detail}"


def payload_timed_out(probe) -> bool:
    """Baseline o'lchangan, sleep payload esa timeout berdi (faqat izoh uchun)."""
    return bool(probe.reason) and probe.reason.startswith(SLEEP_TIMEOUT_PREFIX)


def settle(probe, missed: str | None) -> None:
    """D5: probe faqat REJALASHTIRILGAN bosqichlarning HAMMASI o'lchanganda "o'lchangan".
    Signal yo'q va biror so'rov o'lchanmagan (missed — D6 formatidagi sabab) bo'lsa —
    not_measured, avval yig'ilgan qisman metadata (status, baseline_ms) saqlanadi.
    O'lchangan javoblardan topilgan signal keyingi o'lchanmagan so'rov tufayli bekor
    QILINMAYDI. Ataylab o'tkazib yuborilgan bosqich (masalan, shubhasiz parametrda SQLi
    time) — rejada yo'q, missed emas."""
    if missed is not None and not probe.signal:
        probe.state, probe.reason = NOT_MEASURED, missed


def unmeasured_line(probe) -> str:
    """A2 observed: o'lchanmagan parametr qatori — sabab va (sleep payload timeout
    bo'lsa) qo'lda tekshirish izohi. Faqat KUZATUV: confidence va P/E/T o'zgarmaydi."""
    note = f" — {SLEEP_TIMEOUT_NOTE}" if payload_timed_out(probe) else ""
    return f"{probe.parameter} ({probe.url}) — o'lchanmadi: {probe.reason}{note}"


def http_label(status) -> str:
    """'HTTP 200'; status yo'q bo'lsa 'javob' ('HTTP None' chiqmaydi)."""
    return "javob" if status is None else f"HTTP {status}"


def unmeasured_issue(unmeasured: list, total: int) -> str:
    """A2 check'lari uchun NOT_MEASURED sababi: nechta parametr va birinchi 3 sabab."""
    reasons = "; ".join(f"{p.parameter} — {p.reason}" for p in unmeasured[:3])
    more = f" (yana {len(unmeasured) - 3} ta)" if len(unmeasured) > 3 else ""
    return f"{len(unmeasured)}/{total} parametr to'liq o'lchanmadi: {reasons}{more}"


# --- o'lchash -----------------------------------------------------------------

def _measure(transport, kind: str, url: str, home: Page) -> Page:
    """Bitta GET, redirect kuzatilmaydi."""
    page = Page(kind=kind, url=url)
    ex = transport.request("GET", url)
    page.probe_ids = list(ex.probe_ids)
    page.status = ex.status
    if not ex.measured:
        page.reason = _unmeasured(ex)
        return page
    location = ex.header("location")
    if ex.status in REDIRECT_STATUSES and location:
        page.location, host = redirect_target(ex.url, location)
        page.location_in_scope = bool(host) and transport.gate.in_scope(host)
        if page.location_in_scope or kind == ERROR:
            # Xato sahifa uchun har qanday redirect — "alohida xato sahifa yo'q"
            # (o'lchov bajarildi; manzil kuzatilmaydi va kerak ham emas).
            page.state = REDIRECT
        else:
            page.reason = (f"redirect → tashqari ({page.location}): scope'dan tashqari manzil "
                           f"kuzatilmaydi, yakuniy sahifa ko'rinmadi")
            transport.mark_incomplete()
        return page
    is_page = 200 <= ex.status < 300
    if kind == INNER and not is_page:
        page.state = ERROR_PAGE
        page.reason = (f"HTTP {ex.status}: sahifa emas" if ex.status not in REDIRECT_STATUSES
                       else f"HTTP {ex.status}: redirect manzili (Location) yo'q")
        return page
    # ichki sahifa (2xx) yoki xato sahifa (har qanday redirect bo'lmagan javob)
    page.state = PAGE if kind == INNER else ERROR_PAGE
    _assess(page, ex)
    compare_to_home(page, home)
    return page


def _measure_http(transport, url: str) -> HttpProbe:
    probe = HttpProbe(url=url)
    ex = transport.request("GET", url)
    probe.probe_ids = list(ex.probe_ids)
    probe.status = ex.status
    if not ex.measured:
        probe.reason = _unmeasured(ex)
        return probe
    location = ex.header("location")
    if ex.status in REDIRECT_STATUSES and location:
        probe.location, host = redirect_target(ex.url, location)
        in_scope = bool(host) and transport.gate.in_scope(host)
        if in_scope and urlsplit(probe.location).scheme.lower() == "https":
            probe.state = REDIRECT_HTTPS
        elif in_scope:
            probe.reason = (f"redirect → {probe.location} (http): redirect kuzatilmaydi, "
                            f"yakuniy sxema ko'rinmadi")
            transport.mark_incomplete()
        else:
            probe.reason = (f"redirect → tashqari ({probe.location}): scope'dan tashqari "
                            f"manzil kuzatilmaydi")
            transport.mark_incomplete()
        return probe
    if 200 <= ex.status < 300:
        probe.state = CONTENT
        probe.reason = f"HTTP {ex.status}: HTTP orqali kontent beradi, HTTPS'ga yo'naltirmaydi"
    else:
        probe.state = OTHER
        probe.reason = f"HTTP {ex.status}: sahifa emas"
    return probe


DECLARED, NO_DECLARATION, RESPONSE = "declared", "no_declaration", "response"


def _measure_options(transport, url: str) -> OptionsProbe:
    """Bitta tanasiz OPTIONS. Faqat Allow sarlavhasi o'qiladi (Access-Control-Allow-
    Methods emas — u preflight javobi, haqiqiy qo'llab-quvvatlash e'loni emas)."""
    probe = OptionsProbe(url=url)
    ex = transport.request("OPTIONS", url)
    probe.probe_ids = list(ex.probe_ids)
    probe.status = ex.status
    if not ex.measured:
        probe.reason = _unmeasured(ex)
        return probe
    probe.state = NO_DECLARATION
    allow = [v for k, v in ex.headers if k.lower() == "allow"]
    if ex.status in (405, 501):
        probe.reason = f"HTTP {ex.status}: server OPTIONS ni qo'llamaydi"
    elif not 200 <= ex.status < 300:
        probe.reason = f"HTTP {ex.status}: OPTIONS javobi metodlar e'loni emas"
    elif not allow:
        probe.reason = f"HTTP {ex.status}: javobda Allow sarlavhasi yo'q"
    else:
        probe.state = DECLARED
        probe.allow = declared_methods(allow)
    return probe


def _measure_cors(transport, url: str) -> CorsProbe:
    """Bitta oddiy GET, faqat qo'shimcha Origin sarlavhasi bilan."""
    probe = CorsProbe(url=url, origin=PROBE_ORIGIN)
    ex = transport.request("GET", url, origin=PROBE_ORIGIN)
    probe.probe_ids = list(ex.probe_ids)
    probe.status = ex.status
    if not ex.measured:
        probe.reason = _unmeasured(ex)
        return probe
    probe.state = RESPONSE
    probe.acao = [v for k, v in ex.headers if k.lower() == "access-control-allow-origin"]
    probe.acac = [v for k, v in ex.headers if k.lower() == "access-control-allow-credentials"]
    return probe


def _body_probe(transport, url: str, *, forbidden_ok: bool = False):
    """Bitta tanasiz GET (redirect kuzatilmaydi) -> (BodyProbe, Exchange | None).
    Exchange faqat chaqiruvchi imzoni tekshirishi uchun qaytariladi va saqlanmaydi."""
    probe = BodyProbe(url=url)
    ex = transport.request("GET", url, forbidden_ok=forbidden_ok)
    probe.probe_ids = list(ex.probe_ids)
    probe.status = ex.status
    if not ex.measured:
        probe.reason = _unmeasured(ex)
        return probe, None
    probe.state = RESPONSE
    probe.size = len(ex.body)
    return probe, ex


def _measure_verbose_error(transport, origin: str) -> BodyProbe:
    probe, ex = _body_probe(transport, origin + ERROR_PATH)
    if ex is not None:
        probe.signature = first_signature(ex.body, ERROR_SIGNATURES)
        probe.matched = probe.signature is not None
    return probe


def _measure_dirs(transport, s: Survey) -> list:
    """A0.2 yo'llarining ajdod kataloglari. Allaqachon so'ralgan yo'l (ichki sahifa)
    qayta so'ralmaydi — imzo o'sha javobda tekshirilgan (Page.listing)."""
    fetched = {p.url: p for p in s.pages}
    out = []
    for url in parent_directories([p.url for p in s.pages]):
        page = fetched.get(url)
        if page is not None:
            probe = BodyProbe(url=url, reused=True, status=page.status,
                              probe_ids=list(page.probe_ids))
            if page.measured:
                probe.state = RESPONSE
                probe.signature, probe.matched = page.listing, page.listing is not None
            else:
                probe.reason = page.reason
            out.append(probe)
            continue
        probe, ex = _body_probe(transport, url, forbidden_ok=True)
        if ex is not None and 200 <= ex.status < 300:
            probe.signature = first_signature(ex.body, LISTING_SIGNATURES)
            probe.matched = probe.signature is not None
        out.append(probe)
    return out


def _measure_files(transport, origin: str) -> list:
    out = []
    for table, positive in ((EXPOSED_FILES, False), (POSITIVE_FILES, True)):
        for path, name, pattern, html_ok in table:
            probe, ex = _body_probe(transport, origin + path, forbidden_ok=True)
            probe.signature, probe.positive = name, positive
            if ex is not None:
                probe.matched = file_signature_matches(pattern, html_ok, ex.status, ex.body)
            out.append(probe)
    return out


def _measure_param(transport, url: str, parameter: str) -> ParamProbe:
    """Bitta (URL, parametr): shu parametr inert markerga almashtiriladi (boshqalari
    o'zgarmaydi), 1 ta GET. Javobda marker qidiriladi va KONTEKST aniqlanadi; tana
    va oyna matni saqlanmaydi (AD-7)."""
    marker = make_marker()
    probe = ParamProbe(url=url, parameter=parameter)
    ex = transport.request("GET", set_param(url, parameter, marker))
    probe.probe_ids = list(ex.probe_ids)
    probe.status = ex.status
    if not ex.measured:
        probe.reason = _unmeasured(ex)
        return probe
    probe.state = RESPONSE
    probe.html = is_html_response(ex.header("content-type"))
    context = reflection_context(bytes(ex.body[:MAX_HTML_BYTES]).decode("latin-1"), marker)
    if probe.html:
        probe.context = context
        probe.confidence = CONFIDENCE.get(context)       # yuqori/past yoki None
    else:                                                # text/html emas: reflection XSS emas
        probe.context = NON_HTML if context != NONE else NONE
    return probe


def _measure_params(transport, home_body: bytes, home_url: str, in_scope) -> list:
    """A2.1: bosh sahifadan topilgan parametrli URL'larning MAVJUD parametrlarini
    navbatma-navbat sinaydi (AD-17). Jami ko'pi MAX_PARAM_PROBES so'rov."""
    out = []
    for url in extract_parametrized(home_body, home_url, in_scope):
        for name in query_params(url):
            if len(out) >= MAX_PARAM_PROBES:
                return out
            out.append(_measure_param(transport, url, name))
    return out


def _measure_one_sqli(transport, url: str, parameter: str) -> SqliProbe:
    """Bitta (URL, parametr): error -> boolean -> (shubhali bo'lsa) time. Payload asl
    qiymatga QO'SHILADI (id=5 -> id=5'...). Ma'lumot chiqarilmaydi (AD-7, xavfsizlik)."""
    orig = param_value(url, parameter)
    probe = SqliProbe(url=url, parameter=parameter)
    ids: list = []

    def send(value):
        ex = transport.request("GET", set_param(url, parameter, orig + value))
        ids.extend(ex.probe_ids)
        return ex

    # 1. error-based: zararsiz tirnoq; ma'lum DB xato imzosi + 5xx (time triggeri)
    error_sig, quote_5xx = None, False
    for payload in ERROR_PAYLOADS:
        ex = send(payload)
        if not ex.measured:                              # error bosqichi to'liq emas
            probe.probe_ids = ids
            settle(probe, _stage_reason(ex, transport, "error-based"))
            return probe
        probe.state, probe.status = RESPONSE, ex.status
        error_sig = error_sig or sql_error_signature(ex.body)
        quote_5xx = quote_5xx or (ex.status is not None and ex.status >= 500)
        if error_sig:
            break                                        # imzo topildi: ikkinchi tirnoq shart emas

    # 2. boolean-based: bir xil rost×2, yolg'on×2 (dinamik sahifa aniqlanadi)
    boolean_sig, missed = False, None         # missed — birinchi o'lchanmagan so'rov sababi
    true_fps, false_fps = [], []
    for store, payload in ((true_fps, BOOLEAN_TRUE[0]), (true_fps, BOOLEAN_TRUE[0]),
                           (false_fps, BOOLEAN_FALSE[0]), (false_fps, BOOLEAN_FALSE[0])):
        ex = send(payload)
        if not ex.measured:
            missed = _stage_reason(ex, transport, "boolean-based")
            break
        store.append(response_fingerprint(ex.status, ex.body))
    if missed is None:
        boolean_sig = boolean_consistent(true_fps, false_fps)

    methods, confidence = [], None
    if error_sig:
        methods.append("error")
        confidence = stronger_confidence(confidence, "medium")
        probe.error_signature = error_sig
    if boolean_sig:
        methods.append("boolean")
        confidence = stronger_confidence(confidence, "high")
    probe.suspicious = bool(error_sig) or boolean_sig or quote_5xx

    # 3. time-based: FAQAT shubhaliga. Baseline (toza) + payload, statistik tasdiq.
    if probe.suspicious and missed is None:
        baseline = []
        for _ in range(TIME_BASELINE_REQUESTS):
            ex = transport.request("GET", url)
            ids.extend(ex.probe_ids)
            if not ex.measured:
                missed = _stage_reason(ex, transport, "time-based baseline")
                break
            baseline.append(ex.elapsed)
        for db, payload in (TIME_PAYLOADS if missed is None else ()):
            times = []
            for _ in range(TIME_PAYLOAD_REQUESTS):
                ex = send(payload)
                if not ex.measured:
                    missed = _stage_reason(ex, transport, f"time-based payload ({db})",
                                           sleep=True)
                    break
                times.append(ex.elapsed)
            if missed is not None:
                break
            if time_confirmed(baseline, times):
                methods.append("time")
                confidence = stronger_confidence(confidence, "high")
                probe.db = db
                break                                    # birinchi tasdiqlagan DB'da to'xtaydi

    probe.methods, probe.confidence, probe.probe_ids = methods, confidence, ids
    settle(probe, missed)                                # D5: to'liq emas -> not_measured
    return probe


def _measure_sqli(transport, home_body: bytes, home_url: str, in_scope) -> list:
    """A2.1 bilan bir xil parametr manbai (extract_parametrized), ko'pi MAX_SQLI_PARAMS
    parametr (A2.2 har parametrga ancha ko'proq so'rov yuboradi)."""
    out = []
    for url in extract_parametrized(home_body, home_url, in_scope):
        for name in query_params(url):
            if len(out) >= MAX_SQLI_PARAMS:
                return out
            out.append(_measure_one_sqli(transport, url, name))
    return out


def _candidate_params(home_body, home_url, in_scope, predicate, limit):
    """extract_parametrized manbasidagi (URL, parametr) juftlar — faqat `predicate`
    (nomzod nomi yoki qiymat shakli) mos kelganlar, ko'pi `limit`."""
    out = []
    for url in extract_parametrized(home_body, home_url, in_scope):
        for name in query_params(url):
            if predicate(name, param_value(url, name)):
                out.append((url, name))
                if len(out) >= limit:
                    return out
    return out


def _measure_one_redirect(transport, url: str, parameter: str) -> RedirectProbe:
    """Absolyut probe (Location 3xx → yuqori, darhol to'xtash); aks holda protokol-nisbiy
    + meta/JS (→ o'rta). Probe domen MAVJUD EMAS: redirect ergashilmaydi (AD-7, xavfsizlik)."""
    probe = RedirectProbe(url=url, parameter=parameter)
    ids: list = []
    missed = None
    for n, pv in enumerate(OPEN_REDIRECT_PROBES, 1):
        ex = transport.request("GET", set_param(url, parameter, pv))
        ids.extend(ex.probe_ids)
        if not ex.measured:
            missed = _stage_reason(ex, transport,
                                   f"probe {n}/{len(OPEN_REDIRECT_PROBES)}")
            break
        probe.state, probe.status = RESPONSE, ex.status
        if location_points_to_probe(ex.status, ex.header("location")):
            probe.mechanism, probe.confidence = "location", "high"
            break                                        # server-tomon redirect: tasdiq
        if probe.confidence is None and body_redirects_to_probe(ex.body):
            probe.mechanism, probe.confidence = "meta_js", "medium"
    probe.probe_ids = ids
    settle(probe, missed)                                # D5
    return probe


def _measure_one_traversal(transport, url: str, parameter: str) -> TraversalProbe:
    """Besh O'QISH payload (linux/kodlangan/windows/nested — chuqurlik 8 — va absolyut yo'l;
    v2 prereg §4.4); birinchi imzoda to'xtaydi.
    Fayl mazmuni saqlanmaydi — faqat imzo mos/mos emas (AD-7, xavfsizlik)."""
    probe = TraversalProbe(url=url, parameter=parameter)
    ids: list = []
    missed = None
    for variant, payload in TRAVERSAL_PAYLOADS:
        ex = transport.request("GET", set_param(url, parameter, payload))
        ids.extend(ex.probe_ids)
        if not ex.measured:
            missed = _stage_reason(ex, transport, f"payload ({variant})")
            break
        probe.state, probe.status = RESPONSE, ex.status
        sig = traversal_signature(ex.body)
        if sig:
            probe.matched, probe.signature, probe.confidence = True, sig, "high"
            break                                        # fayl o'qildi: tasdiq
    probe.probe_ids = ids
    settle(probe, missed)                                # D5
    return probe


def _measure_redirects(transport, home_body, home_url, in_scope) -> list:
    return [_measure_one_redirect(transport, url, name) for url, name in _candidate_params(
        home_body, home_url, in_scope, is_redirect_param, MAX_REDIRECT_PARAMS)]


def _measure_traversal(transport, home_body, home_url, in_scope) -> list:
    return [_measure_one_traversal(transport, url, name) for url, name in _candidate_params(
        home_body, home_url, in_scope, is_file_param, MAX_TRAVERSAL_PARAMS)]


def _cmdinj_baseline(transport, url: str, ids: list) -> tuple:
    """URL ning toza javob vaqtlari (TIME_BASELINE_REQUESTS marta) -> (times, reason).
    O'lchanmasa times = None, reason — haqiqiy sabab (D6)."""
    times = []
    for _ in range(TIME_BASELINE_REQUESTS):
        ex = transport.request("GET", url)
        ids.extend(ex.probe_ids)
        if not ex.measured:
            return None, _stage_reason(ex, transport, "baseline")
        times.append(ex.elapsed)
    return times, None


def _measure_cmdinj(transport, home_body, home_url, in_scope) -> list:
    """FAQAT time-based. Baseline URL bo'yicha ULASHILADI (bir URL — bir baseline). Har
    variant 3 payload, birinchi tasdiqlaganda to'xtaydi. Ishonch HAR DOIM o'rta."""
    out, baselines = [], {}
    for url, name in _candidate_params(home_body, home_url, in_scope, is_cmd_param,
                                       MAX_CMDINJ_PARAMS):
        probe = CmdInjProbe(url=url, parameter=name)
        ids: list = []
        if url not in baselines:
            baselines[url] = _cmdinj_baseline(transport, url, ids)
        baseline, why = baselines[url]
        if baseline is None or len(baseline) < 2:
            probe.probe_ids = ids
            probe.reason = why or "baseline: kamida 2 o'lchov kerak"
            out.append(probe)
            continue
        probe.state = RESPONSE
        probe.baseline_ms = round(statistics.median(baseline) * 1000)
        orig = param_value(url, name)
        missed = None
        for variant, payload in CMD_SLEEP_PAYLOADS:
            times = []
            for _ in range(TIME_PAYLOAD_REQUESTS):
                ex = transport.request("GET", set_param(url, name, orig + payload))
                ids.extend(ex.probe_ids)
                if not ex.measured:
                    missed = _stage_reason(ex, transport, f"payload ({variant})", sleep=True)
                    break
                probe.status = ex.status
                times.append(ex.elapsed)
            if missed is not None:
                break
            if time_confirmed(baseline, times):
                probe.suspicious = True
                probe.confidence = "medium"          # HAR DOIM o'rta (hech qachon yuqori)
                probe.variant = variant
                probe.payload_ms = round(statistics.median(times) * 1000)
                break
        probe.probe_ids = ids
        settle(probe, missed)                        # D5: to'liq emas -> not_measured
        out.append(probe)
    return out


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def collect(transport, target, survey: Survey | None = None, token: str | None = None,
            active_vuln: bool = False) -> Survey:
    """Yig'adi. `survey` berilsa — natija shu obyektga yozib boriladi (skan uzilsa
    ham shu paytgacha yig'ilgani chaqiruvchida qoladi). `token` — xato sahifa
    yo'li uchun (testlar); berilmasa tasodifiy 16 hex."""
    s = survey if survey is not None else Survey()

    # 1. bosh sahifa: redirect scope ichida kuzatiladi, v0 — yakuniy sahifa
    fetch = transport.fetch("GET", target.start_url)
    final = fetch.final
    home = Page(kind=HOME, url=final.url, status=final.status, probe_ids=list(fetch.probe_ids))
    s.home, s.chain = home, list(fetch.urls)
    if not fetch.measured:
        home.reason = f"{fetch.outcome}: {fetch.error}" if fetch.error else fetch.outcome
        return s
    if not 200 <= final.status < 300:
        home.state = ERROR_PAGE
        home.reason = f"HTTP {final.status}: bosh sahifa sahifa bermaydi"
        return s
    home.state = PAGE
    _assess(home, final)
    s.baseline_findings = passive_findings(final.url, final.status, final.headers)
    origin = _origin(home.url)

    # 2. xato sahifa
    s.error = _measure(transport, ERROR, f"{origin}/sergak-{token or secrets.token_hex(8)}", home)

    # 3. ichki yo'llar: avval v0 origin'ida, keyin http varianti
    parts = urlsplit(home.url)
    if parts.scheme != "https":
        s.http_skipped = "bosh sahifa HTTPS emas: HTTPS'ga yo'naltirish o'lchanmaydi"
    elif parts.port not in (None, 443):
        s.http_skipped = (f"nostandart port ({parts.port}): http:// varianti (port 80) "
                          f"bu xizmatga tegishli emas")
    urls = extract_paths(final.body, home.url, transport.gate.in_scope)
    s.links = len(urls)
    for url in urls:
        s.pages.append(_measure(transport, INNER, url, home))
        if s.http_skipped is None:
            p = urlsplit(url)
            name = f"[{p.hostname}]" if ":" in p.hostname else p.hostname
            s.http.append(_measure_http(transport, f"http://{name}{p.path or '/'}"))

    # 4. A1: konfiguratsiya e'lonlari (faqat javob header'lari o'qiladi)
    s.options = _measure_options(transport, home.url)
    s.cors = _measure_cors(transport, home.url)

    # 5–7. A1.5, A1.4, A1.3: tana boshidagi imzo; tana saqlanmaydi
    s.verbose_error = _measure_verbose_error(transport, origin)
    s.dirs = _measure_dirs(transport, s)
    s.files = _measure_files(transport, origin)

    # 8. A2.1 (faqat --active-vuln): mavjud GET parametrlariga inert marker
    if active_vuln:
        s.params = _measure_params(transport, final.body, home.url, transport.gate.in_scope)
        s.sqli = _measure_sqli(transport, final.body, home.url, transport.gate.in_scope)
        ins = transport.gate.in_scope
        s.redirects = _measure_redirects(transport, final.body, home.url, ins)
        s.traversal = _measure_traversal(transport, final.body, home.url, ins)
        s.cmdinj = _measure_cmdinj(transport, final.body, home.url, ins)
    return s


def no_baseline(check, survey: Survey):
    """v0 solishtirish asosi bo'la olmasa — tayyor Finding, aks holda None."""
    home = survey.home
    if home is None:
        return check.unmeasured("bosh sahifa o'lchanmadi: skan unga yetmadi")
    if not home.measured:
        f = check.unmeasured(f"bosh sahifa o'lchanmadi: {home.reason}",
                             observed=[f"{home.url} — o'lchanmadi"])
    elif home.state != PAGE:
        f = check.finding(present=False, applicable=False, observed=[f"{home.url} — {home.reason}"],
                          issues=[f"{home.reason}: solishtirish asosi yo'q"])
    else:
        return None
    f.probe_ids = list(home.probe_ids)
    return f
