"""Header asosidagi passiv check'lar.

Har bir q qiymati brauzerning amaldagi xatti-harakatiga asoslanadi: agar
brauzer qiymatni e'tiborsiz qoldirsa yoki u himoya bermasa, q = 0. Bu
qoidalar dissertatsiyadagi "aniqlash qoidalari" jadvalining manbai.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from sergak.checks.base import (Check, Finding, HeaderCheck, aia_port_policy_reason,
                                browser_sees_tls_error)
from sergak.evidence import Evidence
from sergak.registry import register

ONE_DAY = 86_400
ONE_YEAR = 31_536_000
ASVS = "ASVS 4.0 V14.4"


def _is_https(evidence: Evidence) -> bool:
    return urlparse(evidence.final_url).scheme == "https"


# --- CSP ---------------------------------------------------------------------

def parse_csp(value: str) -> dict[str, list[str]]:
    policy: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if tokens:
            policy.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return policy


def _has_fetch_directive(policy: dict) -> bool:
    return any(d.endswith("-src") for d in policy)


def csp_xss_quality(policy: dict) -> tuple[float, list[str]]:
    """CSP'ning XSS'ga qarshi samaradorligi."""
    src = policy.get("script-src", policy.get("default-src"))
    if src is None:
        return 0.0, ["script-src ham, default-src ham yo'q: skriptlar cheklanmagan"]

    nonce_or_hash = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
                        for s in src)
    # 'strict-dynamic' + nonce/hash bo'lsa, CSP3 brauzerlari host, sxema va
    # 'unsafe-inline' manbalarini e'tiborsiz qoldiradi.
    strict_dynamic = "'strict-dynamic'" in src and nonce_or_hash

    q, issues = 1.0, []
    if not strict_dynamic:
        if "'unsafe-inline'" in src and not nonce_or_hash:
            q, issues = 0.0, issues + ["'unsafe-inline': istalgan inline skript ishlaydi"]
        if "*" in src:
            q, issues = 0.0, issues + ["'*': istalgan manbadan skript yuklanadi"]
        broad = [s for s in src if s in ("http:", "https:", "data:", "blob:")]
        if broad:
            q, issues = 0.0, issues + [f"keng sxema manbalari {broad}: cheklov amalda yo'q"]
        wild = [s for s in src if s.startswith("*.") or "://*." in s]
        if wild:
            q, issues = min(q, 0.5), issues + [f"wildcard domenlar {wild}: chetlab o'tish mumkin"]
    if "'unsafe-eval'" in src:
        q, issues = min(q, 0.5), issues + ["'unsafe-eval': eval() ga ruxsat"]
    return q, issues


@register
class CSPCheck(Check):
    """CSP — XSS'ga qarshi nazorat sifatida baholanadi."""
    check_id = "csp"
    name = "Content-Security-Policy"
    recommendation = "default-src 'self'; script-src 'self' 'nonce-<tasodifiy>'; object-src 'none'"
    cwe = "CWE-79"
    owasp = ASVS

    def run(self, evidence: Evidence) -> Finding:
        enforced = [v.strip() for v in evidence.header_values("Content-Security-Policy")]
        if not enforced:
            ro = evidence.header_values("Content-Security-Policy-Report-Only")
            if ro:
                return self.finding(present=True, quality=0.0, observed=ro, issues=[
                    "faqat Report-Only rejimi: siyosat hech narsani bloklamaydi"])
            return self.finding(present=False)

        policies = [p for p in map(parse_csp, enforced) if _has_fetch_directive(p)]
        if not policies:
            # Masalan, faqat frame-ancestors yoki upgrade-insecure-requests:
            # bu XSS nazorati emas, u o'z vazifasi bo'yicha boshqa check'da hisoblanadi.
            return self.finding(present=False, observed=enforced, issues=[
                "CSP'da manba direktivalari yo'q: XSS nazorati sifatida hisoblanmaydi"])

        # Bir nechta CSP bo'lsa, brauzer ularning hammasini qo'llaydi,
        # demak eng qat'iy siyosat hal qiluvchi.
        q, issues = max((csp_xss_quality(p) for p in policies), key=lambda r: r[0])
        return self.finding(present=True, quality=q, observed=enforced, issues=issues)


# --- HSTS --------------------------------------------------------------------

@register
class HSTSCheck(HeaderCheck):
    check_id = "hsts"
    name = "Strict-Transport-Security"
    header_name = "Strict-Transport-Security"
    recommendation = "max-age=31536000; includeSubDomains"
    cwe = "CWE-319"
    owasp = ASVS

    def run(self, evidence: Evidence) -> Finding:
        values = [v.strip() for v in evidence.header_values(self.header_name)]
        if values and _is_https(evidence) and browser_sees_tls_error(evidence) is None:
            # Brauzer TLS xatosini ko'radimi — noma'lum (AIA o'lchanmadi).
            reason = (aia_port_policy_reason(evidence)
                      or "TLS ulanishi holati aniqlanmadi: brauzer HSTS'ni qabul qilishi noma'lum")
            return self.unmeasured(reason, observed=values)
        return super().run(evidence)

    def assess(self, values, evidence):
        if not _is_https(evidence):
            return 0.0, ["HSTS HTTP orqali yuborilgan: brauzer uni e'tiborsiz qoldiradi"]
        if browser_sees_tls_error(evidence):
            # RFC 6797 §8.1: xatoli TLS ulanishida kelgan STS header'i e'tiborsiz.
            return 0.0, ["TLS xatosi bor ulanishda brauzer HSTS'ni e'tiborsiz qoldiradi"]
        return self.assess_value(values[0])

    def assess_value(self, value):
        m = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.IGNORECASE)
        if not m:
            return 0.0, ["max-age yo'q: header yaroqsiz"]
        max_age = int(m.group(1))
        if max_age == 0:
            return 0.0, ["max-age=0: HSTS o'chirilgan"]
        if max_age < ONE_DAY:
            return 0.0, [f"max-age={max_age}: bir kundan kam, amalda himoya bermaydi"]
        if max_age < ONE_YEAR:
            return 0.5, [f"max-age={max_age}: bir yildan kam"]
        return 1.0, []


# --- X-Frame-Options va clickjacking -----------------------------------------

HTTP_WS = " \t\n\r"


def split_header_values(values: list[str]) -> list[str]:
    """WHATWG Fetch "get, decode, and split" (rules-v2.4): header'ning barcha
    qatorlari ", " bilan birlashtiriladi va vergul bo'yicha ajratiladi;
    qo'shtirnoq ichidagi vergul ajratmaydi, har qiymat HTTP bo'shliqlaridan
    tozalanadi. Bo'sh qiymatlar ham qoladi ("a," -> ["a", ""])."""
    text = ", ".join(values)
    out, value, i, n = [], "", 0, len(text)
    while True:
        while i < n and text[i] not in '",':
            value += text[i]
            i += 1
        if i < n and text[i] == '"':
            # HTTP quoted string: yopuvchi qo'shtirnoqqacha; teskari chiziq
            # keyingi belgini ekranlaydi.
            value += text[i]
            i += 1
            while i < n and text[i] != '"':
                if text[i] == "\\" and i + 1 < n:
                    value += text[i]
                    i += 1
                value += text[i]
                i += 1
            if i < n:
                value += text[i]
                i += 1
            if i < n:
                continue
        out.append(value.strip(HTTP_WS))
        if i >= n:
            return out
        i += 1                                     # vergul
        value = ""


XFO_VALID = ("deny", "sameorigin")
XFO_MIXED_ISSUE = ("zid yoki aralash qiymatlar — brauzer freymni butunlay bloklaydi "
                   "(HTML: X-Frame-Options qiymatlari to'plami)")


def xfo_quality(values: list[str]) -> tuple[float, list[str]]:
    """X-Frame-Options — WHATWG HTML "check a navigation response's adherence to
    X-Frame-Options" (rules-v2.4). Barcha qatorlar birlashtirilib ajratiladi,
    kichik harfli to'plamga yig'iladi:
      - to'plamda > 1 qiymat va deny/allowall/sameorigin bor — brauzer freymni
        rad etadi: himoya ishlaydi (q = 1, izoh bilan);
      - > 1 qiymat, hammasi yaroqsiz — sarlavha yo'qdek (q = 0);
      - bitta deny yoki sameorigin — q = 1;
      - bitta yaroqsiz qiymat (ALLOWALL, ALLOW-FROM ham) — yo'qdek (q = 0)."""
    xfo: list[str] = []
    for v in split_header_values(values):
        if v.lower() not in xfo:
            xfo.append(v.lower())
    if len(xfo) > 1:
        if any(v in ("deny", "allowall", "sameorigin") for v in xfo):
            return 1.0, [XFO_MIXED_ISSUE]
        return 0.0, [f"faqat noto'g'ri qiymatlar ({', '.join(values)}): brauzer "
                     "sarlavhani e'tiborsiz qoldiradi"]
    if xfo[0] in XFO_VALID:
        return 1.0, []
    if xfo[0].startswith("allow-from"):
        return 0.0, ["ALLOW-FROM eskirgan: zamonaviy brauzerlar uni e'tiborsiz qoldiradi"]
    return 0.0, [f"noto'g'ri qiymat: {values[0] if len(values) == 1 else ', '.join(values)}"]


@register
class XFrameOptionsCheck(HeaderCheck):
    check_id = "xfo"
    name = "X-Frame-Options"
    header_name = "X-Frame-Options"
    recommendation = "DENY yoki SAMEORIGIN"
    cwe = "CWE-1021"
    owasp = ASVS
    allow_multiple = True       # rules-v2.4: takrorlar HTML algoritmi bo'yicha (xfo_quality)

    def assess(self, values, evidence):
        return xfo_quality(values)


@register
class ClickjackingCheck(Check):
    """Clickjacking himoyasi: CSP frame-ancestors yoki X-Frame-Options.
    frame-ancestors bo'lsa, brauzer X-Frame-Options'ni e'tiborsiz qoldiradi."""
    check_id = "clickjacking"
    name = "Clickjacking himoyasi"
    recommendation = "CSP: frame-ancestors 'self' (yoki X-Frame-Options: DENY)"
    cwe = "CWE-1021"
    owasp = ASVS

    def run(self, evidence: Evidence) -> Finding:
        for value in evidence.header_values("Content-Security-Policy"):
            fa = parse_csp(value).get("frame-ancestors")
            if fa is not None:
                observed = [f"CSP frame-ancestors {' '.join(fa)}"]
                bad = [s for s in fa if s in ("*", "http:", "https:")]
                if bad:
                    return self.finding(present=True, quality=0.0, observed=observed, issues=[
                        f"frame-ancestors {bad}: istalgan sayt freymga ola oladi"])
                return self.finding(present=True, quality=1.0, observed=observed)

        xfo = [v.strip() for v in evidence.header_values("X-Frame-Options")]
        if not xfo:
            return self.finding(present=False)
        q, issues = xfo_quality(xfo)
        return self.finding(present=True, quality=q, observed=xfo, issues=issues)


# --- X-Content-Type-Options --------------------------------------------------

@register
class XContentTypeOptionsCheck(HeaderCheck):
    check_id = "xcto"
    name = "X-Content-Type-Options"
    header_name = "X-Content-Type-Options"
    recommendation = "nosniff"
    cwe = "CWE-693"
    owasp = ASVS

    # rules-v2.4: WHATWG Fetch §3.6 "determine nosniff" — barcha qatorlar
    # birlashtirilib ajratiladi, faqat birinchi qiymat hal qiladi; keyingi
    # (shu jumladan zid) qiymatlarni brauzer o'qimaydi.
    allow_multiple = True

    def assess(self, values, evidence):
        first = split_header_values(values)[0]
        if first.lower() == "nosniff":
            return 1.0, []
        return 0.0, [f"birinchi qiymat nosniff emas: {first}"]


# --- X-XSS-Protection (v1 nazorati, v2 da gigiyena) --------------------------

@register
class XXSSProtectionCheck(HeaderCheck):
    """'0' (zamonaviy tavsiya) va '1; mode=block' (eski tavsiya) — ongli
    sozlama. 'mode=block' siz '1' filtrni suiiste'mol qilishga yo'l ochadi."""
    check_id = "xxp"
    name = "X-XSS-Protection"
    header_name = "X-XSS-Protection"
    recommendation = "0"
    cwe = "CWE-693"
    owasp = ASVS

    def assess_value(self, value):
        v = re.sub(r"\s+", "", value.lower())
        if v in ("0", "1;mode=block"):
            return 1.0, []
        if v.startswith("1"):
            return 0.0, ["'1' mode=block siz: filtr ma'lumot sizib chiqishiga sabab bo'lishi mumkin"]
        return 0.0, [f"noto'g'ri qiymat: {value}"]


# --- Referrer-Policy ---------------------------------------------------------

REF_STRONG = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
REF_MEDIUM = {"origin", "origin-when-cross-origin"}
REF_WEAK = {"unsafe-url", "no-referrer-when-downgrade"}


@register
class ReferrerPolicyCheck(HeaderCheck):
    check_id = "referrer"
    name = "Referrer-Policy"
    header_name = "Referrer-Policy"
    allow_multiple = True       # qiymatlar ro'yxat sifatida birlashadi
    recommendation = "strict-origin-when-cross-origin"
    cwe = "CWE-200"
    owasp = ASVS

    def assess(self, values, evidence):
        # Ro'yxatdagi oxirgi tanilgan qiymat amal qiladi (spetsifikatsiya).
        tokens = [t.strip().lower() for t in ",".join(values).split(",")]
        known = [t for t in tokens if t in REF_STRONG | REF_MEDIUM | REF_WEAK]
        if not known:
            return 0.0, [f"noma'lum qiymat: {', '.join(values)}"]
        policy = known[-1]
        if policy in REF_STRONG:
            return 1.0, []
        if policy in REF_MEDIUM:
            return 0.5, [f"{policy}: kelib chiqish manzili har doim yuboriladi"]
        return 0.0, [f"{policy}: brauzerning standart siyosatidan ham zaifroq"]


# --- Permissions-Policy ------------------------------------------------------

_PP_ITEM = re.compile(r'^[a-z][a-z0-9-]*=(\*|self|src|\(\s*((self|src|\*|"[^"]*")\s*)*\))$')
POWERFUL = {"camera", "microphone", "geolocation", "payment", "usb"}


@register
class PermissionsPolicyCheck(HeaderCheck):
    check_id = "permissions"
    name = "Permissions-Policy"
    header_name = "Permissions-Policy"
    allow_multiple = True
    recommendation = "camera=(), microphone=(), geolocation=()"
    cwe = "CWE-693"
    owasp = ASVS

    def assess(self, values, evidence):
        items = [i.split(";")[0].strip() for i in ",".join(values).split(",") if i.strip()]
        invalid = [i for i in items if not _PP_ITEM.match(i)]
        if invalid or not items:
            return 0.0, [f"sintaksis xato {invalid[:3]}: brauzer butun header'ni "
                         "e'tiborsiz qoldiradi (ehtimol eski Feature-Policy sintaksisi)"]
        restricted = {i.split("=")[0] for i in items if i.split("=", 1)[1] != "*"}
        if not restricted:
            return 0.0, ["barcha ruxsatlar '*': hech narsa cheklanmagan"]
        if not restricted & POWERFUL:
            return 0.5, ["kamera, mikrofon, geolokatsiya kabi xavfli imkoniyatlar cheklanmagan"]
        return 1.0, []


# --- Cross-Origin-Opener-Policy ----------------------------------------------

@register
class COOPCheck(HeaderCheck):
    check_id = "coop"
    name = "Cross-Origin-Opener-Policy"
    header_name = "Cross-Origin-Opener-Policy"
    recommendation = "same-origin"
    cwe = "CWE-1021"
    owasp = ASVS

    def assess_value(self, value):
        v = value.split(";")[0].strip().lower()
        if v == "same-origin":
            return 1.0, []
        if v in ("same-origin-allow-popups", "noopener-allow-popups"):
            return 0.5, [f"{v}: popup oynalar uchun izolyatsiya yo'q"]
        if v == "unsafe-none":
            return 0.0, ["unsafe-none: brauzer standarti, himoya bermaydi"]
        return 0.0, [f"noma'lum qiymat: {value}"]


# --- Cookie bayroqlari -------------------------------------------------------

_SESSIONISH = re.compile(r"(sess|sid|auth|token|jwt|login)", re.IGNORECASE)


def parse_set_cookie(line: str) -> tuple[str, dict[str, str]]:
    parts = [p.strip() for p in line.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        if k.strip():
            attrs[k.strip().lower()] = v.strip().lower()
    return name, attrs


@register
class CookieCheck(Check):
    """q — talablarga to'liq javob beradigan cookie'lar ulushi."""
    check_id = "cookies"
    name = "Cookie bayroqlari"
    recommendation = "Secure; HttpOnly (sessiya cookie'lari uchun); SameSite=Lax"
    cwe = "CWE-614"
    owasp = "ASVS 4.0 V3.4"

    def run(self, evidence: Evidence) -> Finding:
        lines = evidence.header_values("Set-Cookie")
        if not lines:
            return self.finding(present=False, applicable=False)

        https = _is_https(evidence)
        any_attr, compliant, issues = False, 0, []
        for line in lines:
            name, attrs = parse_set_cookie(line)
            secure, httponly = "secure" in attrs, "httponly" in attrs
            samesite = attrs.get("samesite")
            any_attr |= secure or httponly or samesite is not None
            problems = []
            if https and not secure:
                problems.append("Secure yo'q")
            if samesite == "none" and not secure:
                problems.append("SameSite=None Secure siz: brauzer cookie'ni rad etadi")
            if _SESSIONISH.search(name) and not httponly:
                problems.append("sessiya cookie'sida HttpOnly yo'q")
            if problems:
                issues.append(f"{name}: {', '.join(problems)}")
            else:
                compliant += 1

        if not any_attr:
            return self.finding(present=False, observed=lines, issues=[
                "cookie'larda birorta ham xavfsizlik bayrog'i yo'q"])
        return self.finding(present=True, quality=compliant / len(lines),
                            observed=lines, issues=issues)


# --- Versiya oshkor qilinishi (gigiyena) -------------------------------------

_VERSION = re.compile(r"\d+(\.\d+)+")
DISCLOSURE_HEADERS = ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator")


@register
class DisclosureCheck(Check):
    """Gigiyena check'i: himoya nazorati emas, shuning uchun v2 da P/E ga
    kirmaydi va alohida ro'yxatda ko'rsatiladi."""
    check_id = "disclosure"
    name = "Texnologiya oshkor qilinishi"
    recommendation = "Server header'idan versiyani olib tashlang, X-Powered-By ni o'chiring"
    cwe = "CWE-200"
    owasp = "ASVS 4.0 V14.3"

    def run(self, evidence: Evidence) -> Finding:
        leaks = [f"Server: {v}" for v in evidence.header_values("Server") if _VERSION.search(v)]
        for h in DISCLOSURE_HEADERS:
            leaks += [f"{h}: {v}" for v in evidence.header_values(h)]
        if leaks:
            return self.finding(present=True, quality=0.0, observed=leaks,
                                issues=["dasturiy ta'minot yoki uning versiyasi oshkor qilingan"])
        return self.finding(present=True, quality=1.0)
