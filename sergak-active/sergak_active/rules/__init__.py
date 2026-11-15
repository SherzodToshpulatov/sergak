"""Aktiv qoidalar — plaginning O'Z qoidalari (DECISIONS.md: AD-10).

A0 oilasi yadro qoidalariga (rules-v2.x, sergak.RULES_VERSION) tayanadi va bu
yerda qoidasi yo'q. A1 dan boshlab plaginning o'z qoidalari bor; ular yadro
qoidalaridan alohida, active-rules-vX teglari bilan versiyalanadi. Qoida
o'zgarsa — ACTIVE_RULES_VERSION ham o'zgaradi (hisobotda ikkalasi yoziladi:
rules_version — yadro, active_rules_version — shu modul).

Bu modul tarmoqqa chiqmaydi: faqat javob header'laridagi E'LONni (A1.1, A1.2) va
javob tanasining BOSHIDAGI imzoni (A1.3–A1.5) baholaydi.

Imzo jadvallari kichik va konservativ: maqsad — soxta topilma kam bo'lishi. Nuqson
uchun ANIQ imzo kerak (shunchaki 200 javob yetmaydi). Imzo faqat tananing birinchi
HEAD_BYTES baytida qidiriladi; funksiyalar faqat imzo NOMINI (yoki None) qaytaradi —
mos kelgan matn hech qachon qaytarilmaydi (AD-7: tana va uning parchasi saqlanmaydi).
"""
from __future__ import annotations

import re
import secrets

ACTIVE_RULES_VERSION = "active-rules-v2"

# --- A1.1: server e'lon qilgan HTTP metodlari (Allow) --------------------------
# Holat o'zgartiruvchi yoki xavfli metodlar. Bu ro'yxat faqat Allow sarlavhasidagi
# e'lonni solishtirish uchun: metodlarning o'zi HECH QACHON yuborilmaydi
# (transport ularni rad etadi).
DANGEROUS_METHODS = ("PUT", "DELETE", "PATCH", "CONNECT", "TRACE")
CWE_HTTP_METHODS = "CWE-650"

# --- A1.2: CORS siyosati --------------------------------------------------------
# Mavjud bo'lmagan sinov origin'i (.invalid — RFC 2606: hech qachon resolve bo'lmaydi).
PROBE_ORIGIN = "https://probe.sergak.invalid"
CWE_CORS = "CWE-942"

REFLECTED_WITH_CREDENTIALS = "reflected_with_credentials"
WILDCARD_WITH_CREDENTIALS = "wildcard_with_credentials"
REFLECTED = "reflected"              # credentialssiz: kuzatuv, nuqson emas
WILDCARD = "wildcard"                # ochiq API: nuqson emas
RESTRICTED = "restricted"
ABSENT = "absent"
CORS_DEFECTS = frozenset({REFLECTED_WITH_CREDENTIALS, WILDCARD_WITH_CREDENTIALS})


def declared_methods(allow_values) -> list[str]:
    """Allow sarlavhasi qiymat(lar)idan metodlar: katta harfda, tartibi bilan, takrorsiz."""
    out = []
    for value in allow_values:
        for token in str(value).split(","):
            method = token.strip().upper()
            if method and method not in out:
                out.append(method)
    return out


def dangerous_methods(methods) -> list[str]:
    return [m for m in DANGEROUS_METHODS if m in methods]


def cors_policy(acao_values, acac_values, probe_origin: str = PROBE_ORIGIN) -> str:
    """CORS javobining turi. Nuqson (CORS_DEFECTS) — faqat credentials bilan birga:
    ixtiyoriy origin aks ettiriladi yoki "*" beriladi. Access-Control-Allow-
    Credentials — aynan "true" (Fetch standarti: boshqa yozilish hisobga olinmaydi)."""
    acao = [str(v).strip() for v in acao_values if str(v).strip()]
    credentials = any(str(v).strip() == "true" for v in acac_values)
    if not acao:
        return ABSENT
    if any(v.lower() == probe_origin.lower() for v in acao):
        return REFLECTED_WITH_CREDENTIALS if credentials else REFLECTED
    if "*" in acao:
        return WILDCARD_WITH_CREDENTIALS if credentials else WILDCARD
    return RESTRICTED


# --- A1.3–A1.5: javob tanasi boshidagi imzolar ------------------------------------
HEAD_BYTES = 4096                    # imzo faqat shu qismda qidiriladi


def _head(body: bytes) -> str:
    """Tananing boshi matn sifatida (latin-1: har bayt — bitta belgi, xatosiz)."""
    return bytes(body[:HEAD_BYTES]).decode("latin-1")


_HTML = re.compile(r"<\s*(?:!doctype\s+html|html|head|body|title)\b", re.IGNORECASE)


def looks_like_html(body: bytes) -> bool:
    return bool(_HTML.search(_head(body)))


# A1.3: (yo'l, imzo nomi, imzo, HTML tanada ham amal qiladimi).
# Fayl imzolari HTML tanaga mos kelmaydi (html=False): har qanday yo'lga 200 bilan
# oddiy sahifa qaytaradigan sayt ("soft 404") soxta topilma bermasligi uchun.
CWE_EXPOSED_FILES = "CWE-538"
_M = re.MULTILINE
EXPOSED_FILES = (
    ("/.git/HEAD", "git_head", re.compile(r"\A(?:ref: refs/|[0-9a-f]{40}\s*\Z)"), False),
    ("/.git/config", "git_config", re.compile(r"^\s*\[core\]", _M), False),
    ("/.env", "dotenv", re.compile(r"^(?:export\s+)?[A-Z][A-Z0-9_]*=", _M), False),
    ("/.svn/entries", "svn_entries",
     re.compile(r"\A\d{1,3}\s*(?:\Z|\n\s*\n?dir\s*\n)"), False),
    ("/.hg/requires", "hg_requires",
     re.compile(r"^(?:revlogv1|store|fncache|dotencode|generaldelta)\s*$", _M), False),
    ("/server-status", "apache_status", re.compile(r"Apache Server Status"), True),
    ("/.htaccess", "htaccess", re.compile(
        r"^\s*(?:RewriteEngine|RewriteRule|RewriteCond|AuthType|AuthUserFile|<IfModule|<Files"
        r"|Deny\s+from|Require\s+\w|ErrorDocument\s+\d|DirectoryIndex)\b",
        _M | re.IGNORECASE), False),
    ("/.DS_Store", "ds_store", re.compile(r"\A\x00\x00\x00\x01Bud1"), False),
    ("/config.php.bak", "php_source", re.compile(r"\A\s*<\?php"), False),
    ("/wp-config.php.bak", "php_source", re.compile(r"\A\s*<\?php"), False),
    ("/.aws/credentials", "aws_credentials",
     re.compile(r"^\s*(?:\[default\]|aws_access_key_id\s*=)", _M | re.IGNORECASE), False),
    ("/backup.sql", "sql_dump", re.compile(
        r"\A\s*-- (?:MySQL|MariaDB) dump|\A\s*-- PostgreSQL database dump"
        r"|^(?:CREATE TABLE|INSERT INTO|DROP TABLE IF EXISTS)\b", _M), False),
    ("/dump.sql", "sql_dump", re.compile(
        r"\A\s*-- (?:MySQL|MariaDB) dump|\A\s*-- PostgreSQL database dump"
        r"|^(?:CREATE TABLE|INSERT INTO|DROP TABLE IF EXISTS)\b", _M), False),
    ("/phpinfo.php", "phpinfo", re.compile(r"phpinfo\(\)(?s:.*)PHP Version|PHP Version(?s:.*)phpinfo\(\)"),
     True),
)
# Yaxshi belgi: bor bo'lsa — ijobiy kuzatuv, nuqson EMAS (RFC 9116).
POSITIVE_FILES = (
    ("/.well-known/security.txt", "security_txt",
     re.compile(r"^Contact:\s*\S", _M | re.IGNORECASE), False),
)
MAX_EXPOSED_PATHS = 15
assert len(EXPOSED_FILES) + len(POSITIVE_FILES) <= MAX_EXPOSED_PATHS


def file_signature_matches(pattern, html_ok: bool, status: int, body: bytes) -> bool:
    """Fayl ochiqmi: FAQAT 2xx + imzo mos (+ fayl imzosi uchun tana HTML emas)."""
    if not 200 <= status < 300:
        return False
    if not html_ok and looks_like_html(body):
        return False
    return bool(pattern.search(_head(body)))


# A1.4: avtomatik katalog ro'yxati (Apache/nginx, Python http.server, IIS).
CWE_DIRECTORY_LISTING = "CWE-548"
MAX_PARENT_DIRS = 10
LISTING_SIGNATURES = (
    ("index_of_title", re.compile(r"<title>\s*Index of /", re.IGNORECASE)),
    ("index_of_h1", re.compile(r"<h1>\s*Index of /", re.IGNORECASE)),
    ("directory_listing_for", re.compile(r"Directory listing for /", re.IGNORECASE)),
    ("to_parent_directory", re.compile(r"\[To Parent Directory\]", re.IGNORECASE)),
)

# A1.5: batafsil xato — stack trace, debug sahifasi, framework versiyasi, ichki yo'l.
# Xato sahifasi ostidagi nginx/Apache versiya satri bu yerda YO'Q (deyarli har
# serverda bor — shovqin).
CWE_VERBOSE_ERRORS = "CWE-209"
ERROR_PATH = "/%ff"                  # noto'g'ri URL kodlash; payload emas
ERROR_SIGNATURES = (
    ("python_traceback", re.compile(r"Traceback \(most recent call last\)")),
    ("php_error", re.compile(
        r"\b(?:Fatal error|Parse error|Warning|Notice)\b[^\n]{0,300}? on line (?:<b>)?\d+"
        r"|\.php(?:</b>)? on line (?:<b>)?\d+")),
    ("java_stack", re.compile(
        r"\bat [\w.$]+\([\w$]+\.java:\d+\)|\bjava\.lang\.\w+(?:Exception|Error)\b")),
    ("dotnet_error", re.compile(r"Server Error in '[^'\n]*' Application|\bat System\.[\w.]+\(")),
    ("node_stack", re.compile(r"\bat [^\n]{1,120}\((?:/|[A-Z]:\\)[^)\n]{1,200}\.js:\d+:\d+\)")),
    ("django_debug", re.compile(
        r"seeing this error because you have\s*<code>DEBUG = True</code>")),
    ("werkzeug_debugger", re.compile(r"Werkzeug Debugger|werkzeug\.debug")),
    ("tomcat_version", re.compile(r"Apache Tomcat/\d")),
    ("internal_path", re.compile(
        r"/var/www/|/usr/share/nginx/|/home/[\w.-]+/(?:public_html|www|htdocs)/"
        r"|[A-Z]:\\(?:inetpub|xampp|wamp)\\")),
)


def first_signature(body: bytes, table) -> str | None:
    """Jadvaldagi birinchi mos imzoning NOMI yoki None. Matn qaytarilmaydi."""
    head = _head(body)
    for name, pattern in table:
        if pattern.search(head):
            return name
    return None


def parent_directories(urls, limit: int = MAX_PARENT_DIRS) -> list[str]:
    """Berilgan (mavjud) URL'larning ajdod kataloglari, ildizdan tashqari:
    /a/b/c -> /a/, /a/b/. Yangi yo'l o'ylab topilmaydi; takrorsiz, ko'pi `limit`."""
    from urllib.parse import urlsplit
    out: list[str] = []
    for url in urls:
        parts = urlsplit(url)
        segments = [x for x in parts.path.split("/")[:-1] if x]
        for i in range(1, len(segments) + 1):
            full = f"{parts.scheme}://{parts.netloc}/" + "/".join(segments[:i]) + "/"
            if full not in out:
                out.append(full)
                if len(out) >= limit:
                    return out
    return out


# --- A2.1: reflected XSS signali (DECISIONS.md: AD-16, AD-19) ----------------------
# A2 "XSS topdim" demaydi: SIGNAL + tasdiq darajasini qaytaradi. Marker INERT —
# faqat alfanumerik (sgk + 8 hex), maxsus belgisiz: markerning o'zi reflection'ni
# buzmaydi va hech qachon bajarilmaydi. Kontekst javobdagi marker ATROFIDAGI
# belgilardan aniqlanadi; marker atrofida (± CONTEXT_WINDOW bayt) oyna faqat
# tasnif uchun vaqtincha ishlatiladi, saqlanmaydi (AD-7).
CWE_REFLECTED_XSS = "CWE-79"
MARKER_RE = re.compile(r"\Asgk[0-9a-f]{8}\Z")
CONTEXT_WINDOW = 32

# Reflection konteksti (tasdiq darajasi bilan):
HTML_TEXT = "html_text"      # filtrlanmagan HTML matnida (>marker<) -> yuqori
ATTRIBUTE = "attribute"      # atribut qiymatida, tirnoq ichida -> past
ENCODED = "encoded"          # atrofi HTML-kodlangan (&lt; &gt;) -> signal yo'q
NON_HTML = "non_html"        # javob text/html emas (JSON/matn) -> signal yo'q
NONE = "none"                # marker qaytmadi -> signal yo'q
CONFIDENCE = {HTML_TEXT: "high", ATTRIBUTE: "low"}   # qolganlari: zaiflik emas
_CONTEXT_RANK = {NONE: 0, NON_HTML: 0, ENCODED: 1, ATTRIBUTE: 2, HTML_TEXT: 3}
_ENTITY_BEFORE = ("&lt;", "&gt;", "&quot;", "&#x27;", "&#39;", "&amp;")
_ENTITY_AFTER = ("&lt;", "&gt;", "&quot;", "&#", "&amp;")


def make_marker() -> str:
    """Noyob inert marker: sgk + 8 hex. Faqat alfanumerik — <script> EMAS."""
    return "sgk" + secrets.token_hex(4)


def is_inert_marker(marker: str) -> bool:
    """Marker zararsizligini qotirish uchun: aynan sgk + 8 hex, boshqa belgi yo'q."""
    return bool(MARKER_RE.fullmatch(marker))


def _classify_one(before: str, after: str) -> str:
    lt, gt = before.rfind("<"), before.rfind(">")
    if lt > gt:                                  # marker teg ICHIDA: atribut/teg konteksti
        return ATTRIBUTE
    # matn tuguni (teg tashqarisida): atrofi kodlangan bo'lsa — signal yo'q
    if before.rstrip().endswith(_ENTITY_BEFORE) or after.lstrip().startswith(_ENTITY_AFTER):
        return ENCODED
    return HTML_TEXT


def reflection_context(text: str, marker: str, window: int = CONTEXT_WINDOW) -> str:
    """Marker javobda qaysi kontekstda qaytganini aniqlaydi (eng xavflisi tanlanadi).
    Faqat kontekst NOMINI qaytaradi — atrofdagi matn qaytarilmaydi (AD-7)."""
    best, start, n = NONE, 0, len(marker)
    while True:
        idx = text.find(marker, start)
        if idx == -1:
            return best
        ctx = _classify_one(text[max(0, idx - window):idx], text[idx + n:idx + n + window])
        if _CONTEXT_RANK[ctx] > _CONTEXT_RANK[best]:
            best = ctx
        start = idx + n


def is_html_response(content_type: str | None) -> bool:
    """Javob text/html mi (reflection faqat HTML javobda XSS signali bo'ladi)."""
    return bool(content_type) and content_type.split(";", 1)[0].strip().lower() == "text/html"
