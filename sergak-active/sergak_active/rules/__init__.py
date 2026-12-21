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

import hashlib
import re
import secrets
import statistics

ACTIVE_RULES_VERSION = "active-rules-v6-dev"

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


# --- A2.1: reflected XSS signali (DECISIONS.md: AD-16, AD-19; v2 prereg §4.3, D4) -----
# A2 "XSS topdim" demaydi: SIGNAL + tasdiq darajasini qaytaradi. Marker INERT: noyob
# alfanumerik qism (sgk + 8 hex) va HTML metabelgilari (MARKER_SUFFIX). Metabelgilar teg,
# atribut yoki skript HOSIL QILMAYDI ("<" dan keyin harf yo'q, "=" yo'q) va bajarilmaydi;
# ular faqat sayt metabelgini xom yoki escape qilib qaytarishini ko'rish uchun (D4: v1
# alfanumerik marker escape qiluvchi saytni zaif saytdan ajrata olmasdi).
# Kontekst javobdagi alfanumerik qism ATROFIDAN aniqlanadi; matn faqat tasnif uchun
# vaqtincha o'qiladi, saqlanmaydi (AD-7).
CWE_REFLECTED_XSS = "CWE-79"
MARKER_SUFFIX = "<>\"'"
MARKER_RE = re.compile(r"\Asgk[0-9a-f]{8}" + re.escape(MARKER_SUFFIX) + r"\Z")
MARKER_TOKEN_LEN = 11                # "sgk" + 8 hex — javobda shu qidiriladi
CONTEXT_WINDOW = 32

# Reflection konteksti va hal qiluvchi belgi (xom, entity emas) — v2 prereg §4.3:
HTML_TEXT = "html_text"      # HTML matn tuguni: xom "<"                   -> yuqori
ATTRIBUTE = "attribute"      # teg ichida: atribut tirnog'i (tirnoqsiz: ">") -> past
SCRIPT = "script"            # <script> bloki ichida: xom "<" yoki tirnoq   -> yuqori
ENCODED = "encoded"          # hal qiluvchi belgi escape/olib tashlangan    -> signal YO'Q
NON_HTML = "non_html"        # javob text/html emas (JSON/matn)             -> signal yo'q
NONE = "none"                # marker qaytmadi                              -> signal yo'q
CONFIDENCE = {HTML_TEXT: "high", ATTRIBUTE: "low", SCRIPT: "high"}  # qolganlari: signal yo'q
_CONTEXT_RANK = {NONE: 0, NON_HTML: 0, ENCODED: 1, ATTRIBUTE: 2, SCRIPT: 3, HTML_TEXT: 3}
# Metabelgining HTML entity shakllari (kichik harfda solishtiriladi).
_ENTITIES = {"<": ("&lt;", "&#60;", "&#x3c;", "&#060;"),
             ">": ("&gt;", "&#62;", "&#x3e;", "&#062;"),
             '"': ("&quot;", "&#34;", "&#x22;", "&#034;"),
             "'": ("&#39;", "&#x27;", "&apos;", "&#039;")}


def make_marker() -> str:
    """Noyob inert marker: sgk + 8 hex + MARKER_SUFFIX. Teg/atribut/skript hosil qilmaydi."""
    return "sgk" + secrets.token_hex(4) + MARKER_SUFFIX


def is_inert_marker(marker: str) -> bool:
    """Marker zararsizligini qotirish uchun: aynan sgk + 8 hex + MARKER_SUFFIX."""
    return bool(MARKER_RE.fullmatch(marker))


def _raw_chars(after: str) -> set:
    """Alfanumerik qismdan keyin MARKER_SUFFIX belgilaridan qaysilari XOM qaytgani.
    Har belgi xom, entity yoki yo'q (olib tashlangan / boshqa kodlash) bo'lishi mumkin."""
    raw, pos, low = set(), 0, after.lower()
    for ch in MARKER_SUFFIX:
        if after.startswith(ch, pos):
            raw.add(ch)
            pos += 1
            continue
        ent = next((e for e in _ENTITIES[ch] if low.startswith(e, pos)), None)
        if ent is not None:
            pos += len(ent)
    return raw


def _context_of(prefix: str, window: int) -> tuple[str, str]:
    """(kontekst, hal qiluvchi belgilar). prefix — javobdagi marker OLDIDAGI matn."""
    low = prefix.lower()
    s_open, s_close = low.rfind("<script"), low.rfind("</script")
    if s_open > s_close and ">" in prefix[s_open:]:
        return SCRIPT, "<\"'"                      # skript bloki ichida
    before = prefix[-window:]
    lt, gt = before.rfind("<"), before.rfind(">")
    if lt > gt:                                    # teg ichida: atribut konteksti
        seg = before[lt:]
        eq = seg.rfind("=")
        value = seg[eq + 1:].lstrip() if eq != -1 else ""
        quote = value[:1] if value[:1] in ("\"", "'") else ""
        return ATTRIBUTE, quote or ">"
    return HTML_TEXT, "<"


def reflection_context(text: str, marker: str, window: int = CONTEXT_WINDOW) -> str:
    """Marker javobda qaysi kontekstda qaytganini aniqlaydi (eng xavflisi tanlanadi).
    Hal qiluvchi belgi xom qaytmasa (escape yoki olib tashlangan) — ENCODED, signal yo'q.
    Faqat kontekst NOMINI qaytaradi — atrofdagi matn qaytarilmaydi (AD-7)."""
    token = marker[:MARKER_TOKEN_LEN]
    best, start, n = NONE, 0, len(token)
    while True:
        idx = text.find(token, start)
        if idx == -1:
            return best
        ctx, decisive = _context_of(text[:idx], window)
        raw = _raw_chars(text[idx + n:idx + n + 8 * len(MARKER_SUFFIX)])
        if not raw.intersection(decisive):
            ctx = ENCODED
        if _CONTEXT_RANK[ctx] > _CONTEXT_RANK[best]:
            best = ctx
        start = idx + n


def is_html_response(content_type: str | None) -> bool:
    """Javob text/html mi (reflection faqat HTML javobda XSS signali bo'ladi)."""
    return bool(content_type) and content_type.split(";", 1)[0].strip().lower() == "text/html"



# --- A2.2: SQL injection signali (DECISIONS.md: AD-16, AD-17; XAVFSIZLIK CHEGARASI) ---
# A2.2 "SQLi topdim" demaydi: SIGNAL + tasdiq darajasi. Uch usul uch ishonch:
#   error   -> O'RTA (xato bor, lekin boshqa sababdan ham bo'lishi mumkin);
#   boolean -> YUQORI (rost/yolg'on izchil farq);
#   time    -> YUQORI (statistik kechikish).
# XAVFSIZLIK: ma'lumot CHIQARILMAYDI (UNION/SELECT/DROP/UPDATE/INSERT/DELETE YO'Q);
# faqat rost/yolg'on/kechikish. SLEEP <= 3s. Payload asl qiymatga QO'SHILADI.
CWE_SQL_INJECTION = "CWE-89"

CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}


def stronger_confidence(a, b):
    best = None
    for c in (a, b):
        if c and (best is None or CONFIDENCE_RANK[c] > CONFIDENCE_RANK[best]):
            best = c
    return best


ERROR_PAYLOADS = ("'", '"')
_SQL = re.IGNORECASE
SQL_ERROR_SIGNATURES = (
    ("mysql_syntax", re.compile(r"You have an error in your SQL syntax|SQL syntax.*MySQL"
                                r"|valid MySQL result|mysql_fetch_(?:array|assoc|row)"
                                r"|mysqli?_(?:query|num_rows)\(\)", _SQL)),
    ("oracle", re.compile(r"\bORA-\d{4,5}\b|quoted string not properly terminated"
                          r"|Oracle.*Driver|\bPLS-\d{4,5}\b", _SQL)),
    ("postgres", re.compile(r"PostgreSQL.*ERROR|pg_query\(\)|pg_exec\(\)|unterminated "
                            r"quoted string|syntax error at or near", _SQL)),
    ("sqlserver", re.compile(r"Microsoft OLE DB Provider for SQL Server|\[Microsoft\]\[ODBC "
                             r"SQL Server|Unclosed quotation mark after the character string"
                             r"|Incorrect syntax near", _SQL)),
    # v2 (prereg §4.5): SQLITE_ERROR natija kodi qavsli ([SQLITE_ERROR], JDBC) va qavssiz
    # (SQLITE_ERROR:, node/Sequelize) shaklda; mavjud imzolar saqlangan. Umumiy "syntax
    # error" QO'SHILMAGAN (FP xavfi); SQLite uchun vaqt payloadi yo'q (AD-7).
    ("sqlite", re.compile(r"SQLiteException|SQLite3::|sqlite3\.OperationalError"
                          r"|SQLite/JDBCDriver|\bSQLITE_ERROR\b", _SQL)),
    ("odbc_generic", re.compile(r"\bSQLSTATE\[|Dynamic SQL Error|System\.Data\.SqlClient"
                                r"\.SqlException|java\.sql\.SQLException", _SQL)),
)
FORBIDDEN_SQL_KEYWORDS = ("UNION", "SELECT", "DROP", "UPDATE", "INSERT", "DELETE", "ALTER",
                          "TRUNCATE", "EXEC", "INTO", "OUTFILE", "LOAD_FILE")


def sql_error_signature(body):
    """Javob boshida ma'lum DB xato imzosi nomi yoki None. Tana saqlanmaydi."""
    head = _head(body)
    for name, pattern in SQL_ERROR_SIGNATURES:
        if pattern.search(head):
            return name
    return None


# F3 (A2 v2, testbed/docs/v2-preregistration.md §4.1; AD-7 zararsizlik): doim-rost va vaqt
# shartlari mavjud qiymatga AND bilan qo'shiladi (survey.py: orig + value). OR bilan shart
# so'rovni BARCHA qatorlarga kengaytirardi (UPDATE/DELETE kontekstida — hammasiga ta'sir) va
# vaqt sharti HAR QATOR uchun uxlardi (DVWA: ~12-15 s). AND bilan shart faqat asl qiymat
# tanlagan qatorlarga qo'llanadi. Doim-yolg'on shart o'zgarmaydi. Narxi ongli: asl javob
# yolg'on javobga yaqin joyda boolean signal yo'qolishi mumkin.
BOOLEAN_TRUE = ("' AND '1'='1", "') AND ('1'='1")
BOOLEAN_FALSE = ("' AND '1'='2", "') AND ('1'='2")
BOOLEAN_TOLERANCE = 0.02
BOOLEAN_DIFF = 0.05


def response_fingerprint(status, body):
    """(status, uzunlik, 8-belgili xesh). Tana SAQLANMAYDI — faqat shu uchlik."""
    return (status, len(body), hashlib.sha1(bytes(body)).hexdigest()[:8])


def _close(a, b, tol):
    hi = max(a, b, 1)
    return abs(a - b) <= tol * hi


def boolean_consistent(true_fps, false_fps):
    """rost×2 o'zaro ~teng (±2%) VA yolg'on×2 o'zaro ~teng VA rost yolg'ondan sezilarli
    farq (status yoki > 5% uzunlik). Dinamik sahifa (katta o'zgaruvchanlik) -> False."""
    if len(true_fps) < 2 or len(false_fps) < 2:
        return False
    ts, tl, _ = true_fps[0]
    if not all(s == ts and _close(l, tl, BOOLEAN_TOLERANCE) for s, l, _ in true_fps):
        return False
    fs, fl, _ = false_fps[0]
    if not all(s == fs and _close(l, fl, BOOLEAN_TOLERANCE) for s, l, _ in false_fps):
        return False
    if ts != fs:
        return True
    return abs(tl - fl) > BOOLEAN_DIFF * max(tl, fl, 1)


SQL_SLEEP_SECONDS = 3
TIME_THRESHOLD = 2.5
TIME_BASELINE_REQUESTS = 3
TIME_PAYLOAD_REQUESTS = 3
# F3: OR ishlatadigan vaqt yozuvlari AND ga o'tgan. Stacked (sqlserver) yozuv F3 doirasidan
# tashqarida: u OR ishlatmaydi va bir marta uxlaydi.
TIME_PAYLOADS = (
    ("mysql", "' AND SLEEP(3)-- -"),
    ("postgres", "' AND pg_sleep(3)-- -"),
    ("sqlserver", "'; WAITFOR DELAY '0:0:3'-- -"),
)


def time_confirmed(baseline_s, payload_s):
    """payload mediana > baseline mediana + max(2.5s, 3×baseline std). Beqaror serverda
    (katta jitter) nisbiy chegara soxta tasdiqni rad etadi."""
    if len(baseline_s) < 2 or len(payload_s) < 2:
        return False
    base = statistics.median(baseline_s)
    spread = statistics.pstdev(baseline_s)
    return statistics.median(payload_s) > base + max(TIME_THRESHOLD, 3 * spread)


# --- A2.3: open redirect signali (DECISIONS.md: AD-16, AD-17; XAVFSIZLIK CHEGARASI) ---
# Redirect-nomzod parametrga MAVJUD BO'LMAGAN probe domen (sgk-probe.invalid, RFC 2606)
# qo'yiladi. XAVFSIZLIK: probe domen hech qachon RESOLVE qilinmaydi, redirect ERGASHILMAYDI,
# unga SO'ROV YUBORILMAYDI — faqat Location/meta/JS matni probe domenni ko'rsatadimi, shu
# tekshiriladi (AD-7: bool, tana saqlanmaydi).
CWE_OPEN_REDIRECT = "CWE-601"
OPEN_REDIRECT_PROBE_HOST = "sgk-probe.invalid"
OPEN_REDIRECT_PROBES = ("https://sgk-probe.invalid", "//sgk-probe.invalid")
REDIRECT_PARAMS = frozenset({"next", "url", "redirect", "redirect_url", "redirecturl", "return",
                             "returnurl", "return_url", "dest", "destination", "continue", "r",
                             "u", "redir", "goto", "target", "to"})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_META_REFRESH = re.compile(
    r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+sgk-probe\.invalid""", re.IGNORECASE)
_JS_REDIRECT = re.compile(
    r"""(?:location\.(?:href|replace|assign)|window\.location)\s*[=(]\s*["']?[^"'<>]*sgk-probe\.invalid""",
    re.IGNORECASE)


def looks_like_url(value):
    v = value.strip().lower()
    return v.startswith(("http://", "https://", "//", "/"))


def is_redirect_param(name, value):
    return name.lower() in REDIRECT_PARAMS or looks_like_url(value)


def location_points_to_probe(status, location):
    """Location sarlavhasi (3xx) probe domenga ketdimi — bool. Redirect ergashilmaydi."""
    if status not in _REDIRECT_STATUSES or not location:
        return False
    from urllib.parse import urlsplit
    try:
        host = urlsplit(location.strip()).hostname
    except ValueError:
        return False
    return (host or "").lower() == OPEN_REDIRECT_PROBE_HOST


def body_redirects_to_probe(body):
    """Javob tanasida klient-tomon redirect (meta-refresh/JS) probe domenga — bool.
    Faqat probe domen qidiriladi; matn saqlanmaydi (AD-7)."""
    head = _head(body)
    return bool(_META_REFRESH.search(head) or _JS_REDIRECT.search(head))


# --- A2.4: path traversal signali (DECISIONS.md: AD-16; XAVFSIZLIK CHEGARASI, AD-7) ---
# Fayl-nomzod parametrga O'QISH payloadlari (passwd/win.ini). XAVFSIZLIK: faqat o'qish —
# yozish/o'chirish YO'Q (FORBIDDEN_WRITE_TOKENS). Fayl MAZMUNI saqlanmaydi: imzo tananing
# boshida tekshiriladi, keyin tana tashlanadi (AD-7). Laboratoriya cheklovi — hujjatda.
CWE_PATH_TRAVERSAL = "CWE-22"
FILE_PARAMS = frozenset({"file", "path", "page", "doc", "document", "template", "include",
                         "load", "read", "name", "filename", "pg", "view", "cat"})
# v2 (prereg §4.4): nisbiy chuqurlik 4 -> 8. POSIX'da ildizdagi ortiqcha ../ ildizda qoladi,
# shuning uchun 8 boshlang'ich chuqurligi 1-8 bo'lgan har qanday katalogni qamraydi (stend
# nishoniga moslab tanlanmagan). Bitta absolyut-yo'l varianti qo'shildi. Kodlash va
# aylanib o'tish variantlari o'z shaklida qoladi. Imzo va uning oynasi (HEAD_BYTES) o'zgarmagan.
TRAVERSAL_DEPTH = 8
TRAVERSAL_PAYLOADS = (
    ("linux", "../../../../../../../../etc/passwd"),
    ("linux_encoded", "%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd"),
    ("windows", r"..\..\..\..\..\..\..\..\windows\win.ini"),
    ("nested_bypass", "....//....//....//....//....//....//....//....//etc/passwd"),
    ("linux_absolute", "/etc/passwd"),
)
TRAVERSAL_SIGNATURES = (
    ("passwd", re.compile(r"(?m)^[a-zA-Z_][\w.-]*:[x*!]?:\d+:\d+:[^:\n]*:")),
    ("win_ini", re.compile(r"(?mi)^\[(?:fonts|extensions|mci extensions)\]"
                           r"|for 16-bit app support")),
)
# Payloadlarda HECH QACHON bo'lmasligi kerak (test bilan qotiriladi): yozish/exec belgilari.
FORBIDDEN_WRITE_TOKENS = (">", ">>", "|", ";", "&", "`", "$(", "rm ", "del ", "DROP", "DELETE",
                          "PUT ", "INSERT", "UPDATE", "wget", "curl", "chmod", "mv ")
_FILE_EXT = re.compile(r"\.[A-Za-z0-9]{1,5}(?:$|[?#&])")


def looks_like_path(value):
    """Qiymat fayl yo'liga o'xshaydimi: /, \\, .. YOKI fayl kengaytmasi. Oddiy nom
    (page=about) fayl-nomzod EMAS."""
    v = value.strip()
    return "/" in v or "\\" in v or ".." in v or bool(_FILE_EXT.search(v))


def is_file_param(name, value):
    return name.lower() in FILE_PARAMS or looks_like_path(value)


def traversal_signature(body):
    """Javob boshida fayl imzosi nomi (passwd/win_ini) yoki None. Tana saqlanmaydi."""
    head = _head(body)
    for name, pattern in TRAVERSAL_SIGNATURES:
        if pattern.search(head):
            return name
    return None


# --- A2.5: command injection signali (DECISIONS.md: AD-16; XAVFSIZLIK CHEGARASI) ---
# FAQAT time-based (A2.2 time infratuzilmasini qayta ishlatadi): shell-metabelgili KECHIKISH
# payloadlari. ISHONCH HAR DOIM O'RTA (hech qachon yuqori — metodologik: shell kontekstiga
# kirish SQLi'dan kamroq aniq, jitter ehtimoli katta).
# XAVFSIZLIK: FAQAT KECHIKISH (sleep/timeout) — buyruq natijasi O'QILMAYDI/CHIQARILMAYDI;
# ma'lumot/fayl/tarmoq/boshqa buyruq YO'Q (FORBIDDEN_CMD_TOKENS). ping ISHLATILMAYDI
# (tarmoqqa chiqadi); Windows uchun sof kechikish `timeout`. sleep/timeout <= 3s.
CWE_COMMAND_INJECTION = "CWE-78"
CMD_PARAMS = frozenset({"cmd", "exec", "command", "run", "ping", "host", "ip", "domain",
                        "func", "action", "do", "task"})
# (variant-nomi, payload) — asl qiymatga QO'SHILADI. Faqat kechikish buyruqlari.
CMD_SLEEP_PAYLOADS = (
    ("semicolon", ";sleep 3"),
    ("pipe", "|sleep 3"),
    ("subshell", "$(sleep 3)"),
    ("backtick", "`sleep 3`"),
    ("background", "& sleep 3"),
    ("windows_timeout", "& timeout /t 3 /nobreak"),
)
# Payloadlarda HECH QACHON bo'lmasligi kerak (test bilan qotiriladi): kechikishdan boshqa
# buyruq, fayl/tarmoq/natija o'qish, yozish/exec.
FORBIDDEN_CMD_TOKENS = ("cat", "id", "whoami", "ls", "dir", "type", "ping", "curl", "wget",
                        "nc", "bash", "sh", "python", "rm", "del", ">", "<", "chmod", "&&")
_CMD_ARG = re.compile(r"^[\w.\-/]{1,64}$")


def looks_like_cmd_arg(value):
    """Qiymat buyruq argumentiga o'xshaydimi: bo'shliqsiz bitta token (host/IP/fayl/arg)."""
    v = value.strip()
    return bool(v) and bool(_CMD_ARG.match(v))


def is_cmd_param(name, value):
    return name.lower() in CMD_PARAMS or looks_like_cmd_arg(value)
