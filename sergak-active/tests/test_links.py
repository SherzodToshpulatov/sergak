"""links.py — bosh sahifa HTML'idan ichki yo'llar (tarmoqsiz, faqat tanlash)."""
import inspect

from sergak_active import links
from sergak_active.links import MAX_HTML_BYTES, MAX_PATHS, extract_paths

PAGE = "https://www.example.uz/"


def paths(html, page=PAGE, in_scope=lambda host: True, **kw):
    body = html if isinstance(html, bytes) else html.encode()
    return extract_paths(body, page, in_scope, **kw)


def test_anchor_hrefs_in_document_order():
    html = '<a href="/login">Kirish</a> <A HREF="about">Biz</A> <a href="https://www.example.uz/c/d/">x</a>'
    assert paths(html) == ["https://www.example.uz/login", "https://www.example.uz/about",
                           "https://www.example.uz/c/d/"]


def test_query_and_fragment_are_dropped_and_duplicates_merged():
    html = ('<a href="/search?q=1&x=<script>">a</a><a href="/search?q=2">b</a>'
            '<a href="/search#top">c</a><a href="/news#a">d</a>')
    assert paths(html) == ["https://www.example.uz/search", "https://www.example.uz/news"]
    assert all("?" not in u and "#" not in u for u in paths(html))      # payload yo'q


def test_page_itself_is_skipped():
    assert paths('<a href="/">bosh</a><a href="#top">yuqoriga</a><a href="?lang=ru">ru</a>') == []
    assert paths('<a href="/a">a</a><a href="/b">b</a>', page="https://www.example.uz/a") == [
        "https://www.example.uz/b"]


def test_other_origin_is_skipped():
    html = ('<a href="https://example.uz/apex">apex</a>'             # boshqa host
            '<a href="http://www.example.uz/plain">http</a>'          # boshqa sxema
            '<a href="https://www.example.uz:8443/port">port</a>'     # boshqa port
            '<a href="//cdn.example.net/x">cdn</a>'
            '<a href="https://www.example.uz/ok">ok</a>')
    assert paths(html) == ["https://www.example.uz/ok"]


def test_scope_is_checked():
    assert paths('<a href="/a">a</a>', in_scope=lambda host: False) == []
    seen = []
    paths('<a href="/a">a</a>', in_scope=lambda host: seen.append(host) or True)
    assert seen == ["www.example.uz"]


def test_non_http_schemes_are_skipped():
    html = ('<a href="mailto:a@example.uz">m</a><a href="tel:+998">t</a>'
            '<a href="javascript:alert(1)">j</a><a href="data:text/html,x">d</a>'
            '<a href="ftp://www.example.uz/f">f</a><a href="">bo\'sh</a><a>hrefsiz</a>')
    assert paths(html) == []


def test_static_files_are_skipped():
    html = "".join(f'<a href="/f/x.{ext}">x</a>' for ext in (
        "css", "JS", "png", "jpg", "svg", "ico", "woff2", "pdf", "zip", "mp4", "xml", "json"))
    html += '<a href="/doc.v2/page">ok</a><a href="/page.html">html</a><a href="/a.php">php</a>'
    assert paths(html) == ["https://www.example.uz/doc.v2/page", "https://www.example.uz/page.html",
                           "https://www.example.uz/a.php"]


def test_base_href_is_applied_first_one_only():
    html = '<base href="/shop/"><base href="/ignored/"><a href="item">i</a><a href="/abs">a</a>'
    assert paths(html) == ["https://www.example.uz/shop/item", "https://www.example.uz/abs"]
    # boshqa origin'ga ishora qiluvchi <base>: nisbiy havolalar o'sha yoqqa ketadi — o'tkaziladi
    assert paths('<base href="https://evil.example/"><a href="x">x</a><a href="/y">y</a>') == []


def test_only_anchors_no_javascript_no_forms():
    html = ('<script>var a = \'<a href="/from-js">x</a>\'; location.href = "/js2";</script>'
            '<form action="/submit"><button formaction="/b">b</button></form>'
            '<link href="/style"><img src="/img"><iframe src="/frame"></iframe>'
            '<div onclick="location=\'/click\'" data-href="/data">d</div>'
            '<a href="/real">real</a>')
    assert paths(html) == ["https://www.example.uz/real"]


def test_at_most_twenty_paths():
    html = "".join(f'<a href="/p{i}">p</a>' for i in range(50))
    got = paths(html)
    assert MAX_PATHS == 20 and len(got) == 20
    assert got[0].endswith("/p0") and got[-1].endswith("/p19")
    assert len(paths(html, limit=3)) == 3


def test_only_first_64_kb_is_read():
    assert MAX_HTML_BYTES == 64 * 1024
    head = '<a href="/early">e</a>'
    html = head + " " * (MAX_HTML_BYTES - len(head)) + '<a href="/late">l</a>'
    assert paths(html) == ["https://www.example.uz/early"]


def test_broken_html_and_bad_bytes_do_not_crash():
    assert paths(b'\xff\xfe<a href="/ok">x</a><a href="/b"') == ["https://www.example.uz/ok"]
    assert paths('<a href="http://[bad/x">x</a><a href="/ok">o</a>') == ["https://www.example.uz/ok"]
    assert paths("") == [] and paths("<html>", page="mailto:x") == []


def test_module_has_no_network_code():
    src = inspect.getsource(links)
    for token in ("socket", "http.client", "transport", "urlopen", "requests", "httpx"):
        assert token not in src, token
