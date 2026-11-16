"""Bosh sahifa HTML'idan ichki yo'llar (DECISIONS.md: AD-12 — chuqurlik 1).

Faqat statik tahlil: <a href> va <base href>. JS bajarilmaydi, forma, skript,
rasm va boshqa teglar o'qilmaydi. Bu modul tarmoqqa chiqmaydi — manzillarni
faqat tanlaydi; so'rov yuborish survey.py (ActiveTransport) ishi.

Tanlash qoidalari:
    * faqat sahifaning o'z origin'i (sxema, host, port) va scope ichidagi host;
    * fragment va query olib tashlanadi (payload yo'q: faqat yo'l);
    * statik fayllar (rasm, uslub, skript, arxiv, ...) o'tkazib yuboriladi;
    * sahifaning o'zi va takrorlar o'tkaziladi; ko'pi bilan MAX_PATHS (20);
    * HTML'ning faqat birinchi MAX_HTML_BYTES (64 KB) qismi o'qiladi.

extract_parametrized (A2, AD-17): shu HTML'dagi query'si BOR same-origin + scope
URL'lar — parametrlari saqlanadi (A2.1 faqat mavjud GET parametrlarini sinaydi,
yangisini o'ylab topmaydi). extract_paths dan ALOHIDA: A0.2 hamon yo'l-only.
"""
from __future__ import annotations

from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

MAX_PATHS = 20
MAX_PARAM_URLS = 10            # A2: parametrli URL'lar chegarasi
MAX_HTML_BYTES = 64 * 1024

STATIC_EXTENSIONS = frozenset({
    "css", "js", "mjs", "map", "json", "xml", "txt", "rss", "atom",
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp",
    "woff", "woff2", "ttf", "otf", "eot",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv",
    "zip", "rar", "7z", "gz", "tar", "exe", "apk", "dmg",
    "mp3", "mp4", "webm", "avi", "mov", "ogg", "wav",
})
DEFAULT_PORTS = {"http": 80, "https": 443}


class _Anchors(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.base: str | None = None
        self.hrefs: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag not in ("a", "base"):
            return
        href = dict(attrs).get("href")
        if not href or not href.strip():
            return
        if tag == "base":
            if self.base is None:                    # HTML: faqat birinchi <base> amal qiladi
                self.base = href.strip()
        else:
            self.hrefs.append(href.strip())


def _origin(url: str):
    """(sxema, host, port) yoki None — http(s) emas / hostsiz / yaroqsiz port."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS or not parts.hostname:
        return None
    try:
        port = parts.port or DEFAULT_PORTS[scheme]
    except ValueError:
        return None
    return scheme, parts.hostname.lower().rstrip("."), port


def _is_static(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return "." in name and name.rsplit(".", 1)[-1].lower() in STATIC_EXTENSIONS


def extract_paths(body: bytes, page_url: str, in_scope, limit: int = MAX_PATHS) -> list[str]:
    """Sahifa tanasidan ichki sahifa manzillari (to'liq URL, query/fragmentsiz),
    hujjatdagi tartibda. `in_scope(host) -> bool` — scope tekshiruvi."""
    origin = _origin(page_url)
    if origin is None:
        return []
    parser = _Anchors()
    try:
        parser.feed(bytes(body[:MAX_HTML_BYTES]).decode("utf-8", errors="replace"))
        parser.close()
    except Exception:  # noqa: BLE001  buzuq HTML — shu paytgacha topilgan havolalar yetadi
        pass
    base = urljoin(page_url, parser.base) if parser.base else page_url
    own = urlsplit(page_url).path or "/"
    seen, out = {own}, []
    for href in parser.hrefs:
        try:
            parts = urlsplit(urljoin(base, href))
        except ValueError:
            continue
        full = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
        if _origin(full) != origin or not in_scope(origin[1]):
            continue
        path = parts.path or "/"
        if path in seen or _is_static(path):
            continue
        seen.add(path)
        out.append(full)
        if len(out) >= limit:
            break
    return out


def extract_parametrized(body: bytes, page_url: str, in_scope,
                         limit: int = MAX_PARAM_URLS) -> list[str]:
    """Bosh sahifa HTML'idagi `<a href>` lardan query'si BOR same-origin + scope
    URL'lar (to'liq, parametrlari bilan), hujjatdagi tartibda, takrorsiz
    (sxema+host+port+yo'l+query bo'yicha). A2.1 shu URL'lardagi MAVJUD parametrlarni
    sinaydi; yangi parametr o'ylab topilmaydi (AD-17). Yo'l-only A0.2 dan alohida."""
    origin = _origin(page_url)
    if origin is None:
        return []
    parser = _Anchors()
    try:
        parser.feed(bytes(body[:MAX_HTML_BYTES]).decode("utf-8", errors="replace"))
        parser.close()
    except Exception:  # noqa: BLE001
        pass
    base = urljoin(page_url, parser.base) if parser.base else page_url
    seen, out = set(), []
    for href in parser.hrefs:
        try:
            parts = urlsplit(urljoin(base, href))
        except ValueError:
            continue
        if not parts.query:
            continue
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        if not pairs:
            continue
        full = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
        if (_origin(full) != origin or not in_scope(origin[1]) or full in seen
                or _is_static(parts.path or "/")):      # statik fayl + cache-buster: sinalmaydi
            continue
        seen.add(full)
        out.append(full)
        if len(out) >= limit:
            break
    return out


def query_params(url: str) -> list[str]:
    """URL'dagi query parametr nomlari (tartibi bilan, takrorsiz)."""
    names = []
    for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        if name not in names:
            names.append(name)
    return names


def param_value(url: str, name: str) -> str:
    """URL'dagi `name` parametrining birinchi qiymati (yo'q bo'lsa bo'sh satr)."""
    for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        if k == name:
            return v
    return ""


def set_param(url: str, name: str, value: str) -> str:
    """Bitta parametr qiymatini almashtiradi; boshqalari o'zgarmaydi (tartib saqlanadi)."""
    from urllib.parse import urlencode
    parts = urlsplit(url)
    pairs = [(k, value if k == name else v)
             for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/",
                       urlencode(pairs), ""))
