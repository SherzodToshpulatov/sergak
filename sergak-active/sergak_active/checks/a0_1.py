"""A0.1 — xavfsizlik header'lari izchilligi (DECISIONS.md: AD-1, AD-8).

Savol: saytning host variantlari (apex / www × http / https) bir xil xavfsizlik
header'larini beradimi? Passiv skan faqat bitta yakuniy sahifani ko'radi;
boshqa variant shu sahifani himoyasiz berishi mumkin.

O'lchash: har variantga bitta tanasiz GET (yo'l doim "/"), redirect
KUZATILMAYDI. Variant holati:
    page         — o'zi sahifa beradi (2xx): solishtiruvga kiradi;
    redirect     — scope ICHIDAGI manzilga yo'naltiradi: solishtiruvga kirmaydi;
    error_page   — 4xx/5xx yoki manzilsiz 3xx: sahifa emas, solishtiruvga kirmaydi;
    not_measured — scope'da emas, scope'dan TASHQARIGA redirect (yakuniy sahifa
                   ko'rinmaydi) yoki o'lchov xatosi (timeout, TLS, bloklash, budjet).

Baholash: bu modulda header tahlili YO'Q. Har "page" variant javobidan sintetik
Evidence yasaladi va yadroning o'z passiv check'lari (csp, hsts, xfo, xcto,
referrer — registrdan) ishga tushiriladi; solishtiriladigan narsa — yadro
qaytargan (status, q). Passiv va aktiv bitta qoidaga tayanadi.

Natija — bitta Finding (phase=ACTIVE, probe_ids — variant so'rovlari):
    ok             — solishtirilgan variantlar barcha header'da bir xil;
    misconfigured  — farq bor, q = mos header'lar ulushi;
    not_measured   — solishtirishga 2 ta variant qolmadi va bunga o'lchanmagan
                     variant sabab (o'lchov xatosi — topilma emas);
    not_applicable — hammasi o'lchandi, lekin bittadan ortiq variant sahifa bermaydi.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import available_checks, register

from sergak_active.scope import ScopeError, normalize_host

CHECK_ID = "a0_1_header_consistency"
# Yadro check'lari (rules-v2.x): qoidalar shu yerdan olinadi, nusxalanmaydi.
CORE_CHECK_IDS = ("csp", "hsts", "xfo", "xcto", "referrer")
# Hisobotga (variants[].headers) yoziladigan header'lar — faqat shu beshtasi.
SECURITY_HEADERS = ("Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options",
                    "X-Content-Type-Options", "Referrer-Policy")

PAGE, REDIRECT, ERROR_PAGE, NOT_MEASURED = "page", "redirect", "error_page", "not_measured"
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


@dataclass
class Variant:
    url: str
    host: str
    state: str = NOT_MEASURED
    status: int | None = None
    reason: str | None = None            # not_measured / error_page sababi
    location: str | None = None          # redirect manzili (to'liq URL)
    location_in_scope: bool | None = None
    probe_ids: list = field(default_factory=list)
    headers: dict = field(default_factory=dict)      # {header: [qiymatlar]} — beshtasi
    results: dict = field(default_factory=dict)      # {check_id: [status, q]} — yadro natijasi

    @property
    def measured(self) -> bool:
        return self.state != NOT_MEASURED

    def to_dict(self) -> dict:
        return {"url": self.url, "host": self.host, "state": self.state,
                "measured": self.measured, "status": self.status, "reason": self.reason,
                "location": self.location, "location_in_scope": self.location_in_scope,
                "probe_ids": list(self.probe_ids), "headers": self.headers,
                "results": self.results}


def variant_urls(target) -> list[tuple[str, str]]:
    """sergak.target.Target -> [(url, host)]. Standart port: https/http × apex/www
    (4 ta); aniq port (lokal stend): shu sxema va portda apex/www (2 ta); IP — www'siz."""
    host = target.host
    if target.is_ip:
        hosts = [host]
    elif host.startswith("www.") and "." in host[4:]:
        hosts = [host[4:], host]
    else:
        hosts = [host, f"www.{host}"]

    def netloc(h, port=None):
        name = f"[{h}]" if target.is_ip and ":" in h else h
        return name if port is None else f"{name}:{port}"

    if target.port is not None:
        scheme = urlsplit(target.start_url).scheme
        return [(f"{scheme}://{netloc(h, target.port)}/", h) for h in hosts]
    return [(f"{scheme}://{netloc(h)}/", h) for scheme in ("https", "http") for h in hosts]


def core_checks() -> dict:
    """Yadroning passiv header check'lari (registrdan). Birortasi topilmasa — xato:
    jim holda boshqa qoida bilan baholanmaydi."""
    found = {c.check_id: c for c in available_checks()
             if c.phase == Phase.PASSIVE and c.check_id in CORE_CHECK_IDS}
    missing = [i for i in CORE_CHECK_IDS if i not in found]
    if missing:
        raise RuntimeError(f"yadro check'lari topilmadi: {missing} — sergak versiyasi mos emas")
    return {i: found[i] for i in CORE_CHECK_IDS}


def assess_headers(url: str, status: int, headers) -> dict:
    """Bitta sahifa javobini yadro qoidalari bilan baholaydi: {check_id: [status, q]}."""
    evidence = Evidence(url=url, final_url=url, status_code=status,
                        headers=[(str(k), str(v)) for k, v in headers])
    out = {}
    for check_id, check in core_checks().items():
        f = check.run(evidence)
        out[check_id] = [f.status.value, f.quality]
    return out


def _redirect_target(base: str, location: str):
    """(to'liq URL, host) yoki (to'liq URL, None) — http(s) emas / hostsiz manzil."""
    full = urljoin(base, location.strip())
    parts = urlsplit(full)
    if parts.scheme.lower() not in ("http", "https"):
        return full, None
    try:
        return full, normalize_host(parts.hostname or "")
    except ScopeError:
        return full, None


def measure_variant(transport, url: str, host: str) -> Variant:
    v = Variant(url=url, host=host)
    if not transport.gate.in_scope(host):
        # Transportga yuborilmaydi: scope'ni foydalanuvchi belgilagan, bu o'lchov xatosi emas.
        v.reason = f"scope'da emas: o'lchash uchun --scope ga {host} ni qo'shing"
        return v
    ex = transport.request("GET", url)
    v.probe_ids = list(ex.probe_ids)
    v.status = ex.status
    if not ex.measured:
        v.reason = f"{ex.outcome}: {ex.error}" if ex.error else ex.outcome
        return v
    location = ex.header("location")
    if ex.status in REDIRECT_STATUSES and location:
        v.location, target_host = _redirect_target(ex.url, location)
        v.location_in_scope = bool(target_host) and transport.gate.in_scope(target_host)
        if v.location_in_scope:
            v.state = REDIRECT
        else:
            v.reason = (f"redirect → tashqari ({v.location}): scope'dan tashqari manzil "
                        f"kuzatilmaydi, yakuniy sahifa ko'rinmadi")
        return v
    if not 200 <= ex.status < 300:
        v.state = ERROR_PAGE
        v.reason = (f"HTTP {ex.status}: sahifa emas" if ex.status not in REDIRECT_STATUSES
                    else f"HTTP {ex.status}: redirect manzili (Location) yo'q")
        return v
    v.state = PAGE
    wanted = {h.lower(): h for h in SECURITY_HEADERS}
    for name, value in ex.headers:
        if name.lower() in wanted:
            v.headers.setdefault(wanted[name.lower()], []).append(value)
    v.results = assess_headers(ex.url, ex.status, ex.headers)
    return v


def _describe(result) -> str:
    status, q = result
    return {"ok": "ok", "missing": "yo'q", "not_applicable": "taalluqli emas",
            "not_measured": "o'lchanmadi"}.get(status, f"zaif (q={q:g})")


@register
class HeaderConsistencyCheck(Check):
    check_id = CHECK_ID
    name = "Xavfsizlik header'lari izchilligi (A0.1)"
    phase = Phase.ACTIVE
    recommendation = ("Barcha host variantlari (apex, www; http, https) bir xil xavfsizlik "
                      "header'larini bersin yoki bitta kanonik manzilga yo'naltirsin")

    def run(self, evidence: Evidence) -> Finding:
        """Yadro dvigateli chaqirsa: aktiv check saqlangan dalildan baholanmaydi —
        u faqat `sergak active` da, ActiveTransport bilan o'lchanadi (measure)."""
        return self.unmeasured("aktiv check: faqat `sergak active` orqali o'lchanadi")

    def measure(self, transport, target, variants: list | None = None) -> Finding:
        """Variantlarni o'lchaydi (har biriga bitta GET) va natijani baholaydi.
        `variants` berilsa — o'lchangan variantlar shu ro'yxatga qo'shib boriladi
        (skan uzilsa ham shu paytgacha o'lchangani chaqiruvchida qoladi)."""
        collected = variants if variants is not None else []
        for url, host in variant_urls(target):
            collected.append(measure_variant(transport, url, host))
        return self.evaluate(collected)

    def evaluate(self, variants: list) -> Finding:
        probe_ids = [i for v in variants for i in v.probe_ids]
        observed = [self._line(v) for v in variants]
        pages = [v for v in variants if v.state == PAGE]
        unmeasured = [v for v in variants if not v.measured]

        if len(pages) < 2:
            if unmeasured:
                reasons = "; ".join(f"{v.url} — {v.reason}" for v in unmeasured)
                f = self.unmeasured(
                    f"solishtirishga kamida 2 ta sahifa beruvchi variant kerak, "
                    f"{len(pages)} ta o'lchandi. O'lchanmagan: {reasons}", observed=observed)
            else:
                f = self.finding(present=False, applicable=False, observed=observed, issues=[
                    f"{len(pages)} ta variant sahifa beradi, qolganlari yo'naltiradi yoki "
                    f"sahifa bermaydi: solishtiradigan narsa yo'q"])
            f.probe_ids = probe_ids
            return f

        issues, same = [], 0
        for check_id in CORE_CHECK_IDS:
            seen = {tuple(v.results[check_id]) for v in pages}
            if len(seen) == 1:
                same += 1
                continue
            detail = "; ".join(f"{v.url} — {_describe(v.results[check_id])}" for v in pages)
            issues.append(f"{check_id} farq qiladi: {detail}")
        f = self.finding(present=True, quality=same / len(CORE_CHECK_IDS), observed=observed,
                         issues=issues)
        f.probe_ids = probe_ids
        return f

    @staticmethod
    def _line(v: Variant) -> str:
        if v.state == PAGE:
            parts = ", ".join(f"{c} {_describe(v.results[c])}" for c in CORE_CHECK_IDS)
            return f"{v.url} — sahifa ({v.status}): {parts}"
        if v.state == REDIRECT:
            return f"{v.url} — redirect ({v.status}) → {v.location} (scope ichida)"
        if v.state == ERROR_PAGE:
            return f"{v.url} — {v.reason}"
        return f"{v.url} — o'lchanmadi: {v.reason}"
