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
       javob HEADER'lari o'qiladi; e'lon qilingan metodlar chaqirilmaydi.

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
from sergak_active.links import extract_paths
from sergak_active.rules import PROBE_ORIGIN, declared_methods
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
                "weakened": list(self.weakened), "stronger": list(self.stronger)}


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
                "cors": None if self.cors is None else self.cors.to_dict()}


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


def compare_to_home(page: Page, home: Page) -> None:
    """Sahifa bo'yicha q: solishtirilgan nazoratlardan v0 darajasida (yoki
    kuchliroq) bo'lganlari ulushi. FAQAT zaiflashish (q(v) < q(v0)) nuqson."""
    compared = [i for i in PAGE_CONTROL_IDS if comparable(page.results[i], home.results[i])]
    page.weakened = [i for i in compared if page.results[i][1] < home.results[i][1]]
    page.stronger = [i for i in compared if page.results[i][1] > home.results[i][1]]
    page.q = 1.0 if not compared else (len(compared) - len(page.weakened)) / len(compared)


def _unmeasured(ex) -> str:
    return f"{ex.outcome}: {ex.error}" if ex.error else ex.outcome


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


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def collect(transport, target, survey: Survey | None = None, token: str | None = None) -> Survey:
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
