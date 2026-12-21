"""A1.3 (ochiq fayllar), A1.4 (katalog ro'yxati), A1.5 (batafsil xato): javob tanasining
BOSHIDAGI imzo — soxta sayt, tarmoqsiz. Tana va mos kelgan matn SAQLANMAYDI (AD-7)."""
import inspect
import json

import pytest

from sergak.checks.base import Phase, Status
from sergak_active import coverage, rules, survey as survey_mod, transport as tr
from sergak_active.checks import a1_3, a1_4, a1_5
from sergak_active.checks.a1_3 import ExposedFilesCheck
from sergak_active.checks.a1_4 import DirectoryListingCheck
from sergak_active.checks.a1_5 import VerboseErrorsCheck
from sergak_active.scope import Scope, ScopeGate
from sergak_active.survey import Survey
from sergak_active.transport import ActiveTransport, RawResponse

from conftest import GOOD_HEADERS, FakeConnector, FakeResolver, without
from test_a0_family import ANSWERS, cli_scan, complete, full_site, https_site, page, redirect, run

HOST = ("https", "example.uz")
PATHS = [p for p, *_ in rules.EXPOSED_FILES + rules.POSITIVE_FILES]
MARK = "NOYOB-BELGI-7f3a"                        # tanalarga qo'yiladigan noyob belgi


def raw(body, status=200, headers=()):
    return RawResponse(status, list(headers), body if isinstance(body, bytes) else body.encode())


def site(files=None, inner=None, error=None, default=None, **kw):
    """https_site + A1.3–A1.5 javoblari: files — {yo'l: javob}; error — /%ff javobi."""
    routes = https_site(inner=inner, **kw)
    if default is not None:
        routes[HOST] = default
    for path, response in (files or {}).items():
        routes[(*HOST, path)] = response
    if error is not None:
        routes[(*HOST, "/%ff")] = error
    return routes


def by_path(probes):
    return {p.path: p for p in probes}


# --- imzo jadvallari (rules) -------------------------------------------------------

def test_file_list_is_small_fixed_and_has_exact_signatures():
    assert PATHS == ["/.git/HEAD", "/.git/config", "/.env", "/.svn/entries", "/.hg/requires",
                     "/server-status", "/.htaccess", "/.DS_Store", "/config.php.bak",
                     "/wp-config.php.bak", "/.aws/credentials", "/backup.sql", "/dump.sql",
                     "/phpinfo.php", "/.well-known/security.txt"]
    assert len(PATHS) == 15 == rules.MAX_EXPOSED_PATHS
    assert [p for p, *_ in rules.POSITIVE_FILES] == ["/.well-known/security.txt"]
    assert all(p.startswith("/") and "?" not in p and "=" not in p and ".." not in p
               for p in PATHS)                                       # payload/parametr yo'q
    assert (rules.CWE_EXPOSED_FILES, rules.CWE_DIRECTORY_LISTING, rules.CWE_VERBOSE_ERRORS) == (
        "CWE-538", "CWE-548", "CWE-209")
    assert rules.HEAD_BYTES == 4096 and rules.MAX_PARENT_DIRS == 10 and rules.ERROR_PATH == "/%ff"
    assert rules.ACTIVE_RULES_VERSION == "active-rules-v6-dev"           # teg hali qo'yilmagan


GOOD_BODIES = {
    "/.git/HEAD": b"ref: refs/heads/main\n",
    "/.git/config": b"[core]\n\trepositoryformatversion = 0\n",
    "/.env": b"APP_ENV=production\nDB_PASSWORD=x\n",
    "/.svn/entries": b"12\n",
    "/.hg/requires": b"dotencode\nfncache\nrevlogv1\nstore\n",
    "/server-status": b"<html><head><title>Apache Status</title></head><body>"
                      b"<h1>Apache Server Status for example.uz</h1>",
    "/.htaccess": b"# qoidalar\nRewriteEngine On\nRewriteRule ^(.*)$ index.php [L]\n",
    "/.DS_Store": b"\x00\x00\x00\x01Bud1\x00\x00\x10\x00",
    "/config.php.bak": b"<?php\n$db_password = 'x';\n",
    "/wp-config.php.bak": b"<?php\ndefine('DB_NAME', 'wp');\n",
    "/.aws/credentials": b"[default]\naws_access_key_id = AKIAEXAMPLE\n",
    "/backup.sql": b"-- MySQL dump 10.13  Distrib 8.0\n--\n",
    "/dump.sql": b"--\n-- PostgreSQL database dump\n--\nCREATE TABLE users (id int);\n",
    "/phpinfo.php": b"<html><head><title>PHP 8.1.2 - phpinfo()</title></head><body>"
                    b"<h1 class=\"p\">PHP Version 8.1.2</h1>",
    "/.well-known/security.txt": b"Contact: mailto:security@example.uz\nExpires: 2027-01-01\n",
}


def _matches(path, body, status=200):
    table = {p: (pattern, html) for p, _, pattern, html in
             rules.EXPOSED_FILES + rules.POSITIVE_FILES}
    pattern, html = table[path]
    return rules.file_signature_matches(pattern, html, status, body)


@pytest.mark.parametrize("path", PATHS)
def test_each_path_matches_its_own_signature_only_with_2xx(path):
    body = GOOD_BODIES[path]
    assert _matches(path, body) and _matches(path, body, 206)
    for status in (301, 302, 401, 403, 404, 500):
        assert not _matches(path, body, status)                      # 2xx bo'lmasa — hech qachon


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("body", [
    b"", b"OK", b"topilmadi", b"<html><head><title>Bosh sahifa</title></head><body>salom</body>",
    b"<!DOCTYPE html><html><body><h1>404</h1>Sahifa topilmadi</body></html>",
    b'{"error": "not found"}',
])
def test_plain_200_without_signature_is_not_a_match(path, body):
    """Shunchaki 200 yetmaydi: imzo ANIQ mos bo'lishi kerak (soft 404 — soxta topilma emas)."""
    assert not _matches(path, body)


@pytest.mark.parametrize("path", [p for p, _, _, html in rules.EXPOSED_FILES + rules.POSITIVE_FILES
                                  if not html])
def test_file_signatures_never_match_an_html_body(path):
    """Fayl imzosi HTML tanaga mos kelmaydi — sahifa ichida imzo matni bo'lsa ham."""
    inside = b"<html><body><pre>" + GOOD_BODIES[path] + b"</pre></body></html>"
    assert not _matches(path, inside)
    assert not _matches(path, GOOD_BODIES[path] + b"\n<html><body>x</body></html>")


def test_signature_is_checked_only_in_the_first_4096_bytes():
    late = b"x" * rules.HEAD_BYTES + b"\nAPP_KEY=secret\n"
    assert not _matches("/.env", late) and _matches("/.env", late[rules.HEAD_BYTES:])
    listing = b" " * rules.HEAD_BYTES + b"<title>Index of /x</title>"
    assert rules.first_signature(listing, rules.LISTING_SIGNATURES) is None
    trace = b"y" * rules.HEAD_BYTES + b"Traceback (most recent call last):"
    assert rules.first_signature(trace, rules.ERROR_SIGNATURES) is None


@pytest.mark.parametrize("body,name", [
    (b"<html><head><title>Index of /uploads</title></head>", "index_of_title"),
    (b"<html><body><h1>Index of /files/</h1><hr><pre>", "index_of_h1"),
    (b"<title>Directory listing for /static/</title>", "directory_listing_for"),
    (b"<pre><A HREF=\"/\">[To Parent Directory]</A><br>", "to_parent_directory"),
])
def test_listing_signatures(body, name):
    assert rules.first_signature(body, rules.LISTING_SIGNATURES) == name


@pytest.mark.parametrize("body", [
    b"<html><head><title>Blog</title></head><body><h1>Maqolalar indeksi</h1>",
    b"<title>Index</title><h1>Index of our products</h1>", b"<h1>403 Forbidden</h1>", b""])
def test_ordinary_pages_are_not_listings(body):
    assert rules.first_signature(body, rules.LISTING_SIGNATURES) is None


@pytest.mark.parametrize("body,name", [
    (b"Traceback (most recent call last):\n  File \"/app/x.py\", line 3", "python_traceback"),
    (b"<b>Warning</b>:  include(x): failed in <b>/a/index.php</b> on line <b>12</b>", "php_error"),
    (b"Fatal error: Uncaught Error in /a/b.php on line 7", "php_error"),
    (b"java.lang.NullPointerException\n\tat uz.app.Main.run(Main.java:42)", "java_stack"),
    (b"<h1>Server Error in '/' Application.</h1>", "dotnet_error"),
    (b"   at System.Web.HttpRuntime.ProcessRequest(HttpWorkerRequest wr)", "dotnet_error"),
    (b"URIError: Failed to decode param\n    at decode (/srv/app/node_modules/x/layer.js:172:12)",
     "node_stack"),
    (b"You're seeing this error because you have <code>DEBUG = True</code> in", "django_debug"),
    (b"<title>ValueError // Werkzeug Debugger</title>", "werkzeug_debugger"),
    (b"<h3>Apache Tomcat/9.0.65</h3>", "tomcat_version"),
    (b"failed to open stream: /var/www/html/index.php", "internal_path"),
    (b"cannot read /var/www/site/config.yml", "internal_path"),
    (b"Could not find file 'C:\\inetpub\\wwwroot\\a.config'", "internal_path"),
])
def test_error_signatures(body, name):
    assert rules.first_signature(body, rules.ERROR_SIGNATURES) == name


@pytest.mark.parametrize("body", [
    b"<html><head><title>400 Bad Request</title></head><body><center><h1>400 Bad Request</h1>"
    b"</center><hr><center>nginx/1.18.0 (Ubuntu)</center></body></html>",
    b"<h1>Bad Request</h1><p>Your browser sent a request that this server could not understand."
    b"</p><hr><address>Apache/2.4.41 (Ubuntu) Server at example.uz Port 443</address>",
    b"<h1>Bad Request (400)</h1>", b"Not Found", b"", b'{"detail":"Not Found"}',
    b"<html><body>Xatolik yuz berdi. Keyinroq urinib ko'ring.</body></html>",
])
def test_clean_errors_and_server_version_footers_are_not_signatures(body):
    """Toza xato sahifasi va nginx/Apache versiya satri — nuqson EMAS (shovqin)."""
    assert rules.first_signature(body, rules.ERROR_SIGNATURES) is None


def test_signature_functions_return_names_never_matched_text():
    body = f"Traceback (most recent call last):\n File \"/srv/{MARK}.py\"".encode()
    name = rules.first_signature(body, rules.ERROR_SIGNATURES)
    assert name == "python_traceback" and MARK not in name
    assert isinstance(_matches("/.env", f"KEY={MARK}".encode()), bool)
    names = [n for _, n, *_ in rules.EXPOSED_FILES + rules.POSITIVE_FILES] + [
        n for n, _ in rules.LISTING_SIGNATURES + rules.ERROR_SIGNATURES]
    assert all(n.replace("_", "").isalnum() and n.islower() for n in names)   # enum, matn emas


def test_parent_directories_come_only_from_existing_paths():
    urls = ["https://example.uz/blog/2024/post", "https://example.uz/blog/about",
            "https://example.uz/top", "https://example.uz/shop/", "https://example.uz/a/b/c/d"]
    assert rules.parent_directories(urls) == [
        "https://example.uz/blog/", "https://example.uz/blog/2024/", "https://example.uz/shop/",
        "https://example.uz/a/", "https://example.uz/a/b/", "https://example.uz/a/b/c/"]
    assert rules.parent_directories(["https://example.uz/x", "https://example.uz/"]) == []
    many = [f"https://example.uz/d{i}/p" for i in range(30)]
    assert len(rules.parent_directories(many)) == 10                 # ≤ 10
    # har natija — berilgan yo'llardan birining prefiksi: yangi nom o'ylab topilmaydi
    assert all(any(u.startswith(d) for u in urls) for d in rules.parent_directories(urls))


# --- A1.3 --------------------------------------------------------------------------

def test_a1_3_git_head_with_signature_is_a_defect(clock):
    s, t, calls = run(clock, site(files={"/.git/HEAD": raw("ref: refs/heads/main\n")}))
    f = ExposedFilesCheck().evaluate(s)
    assert (f.check_id, f.status, f.quality, f.phase, f.cwe) == (
        "a1_3_exposed_files", Status.MISCONFIGURED, 0.0, Phase.ACTIVE, "CWE-538")
    assert f.issues == ["/.git/HEAD ochiq: HTTP 200, 21 bayt, imzo git_head mos (CWE-538). "
                        "Fayl mazmuni saqlanmadi"]
    assert f.observed[0] == "15/15 yo'l o'lchandi; ochiq: 1"
    assert len(f.probe_ids) == 15 and set(f.probe_ids) <= {p["id"] for p in t.probes}
    assert complete(t)                                               # nuqson — natija


def test_a1_3_everything_404_is_ok(clock):
    s, t, calls = run(clock, site())
    f = ExposedFilesCheck().evaluate(s)
    assert (f.status, f.quality, f.issues) == (Status.OK, 1.0, [])
    assert [p.status for p in s.files] == [404] * 15 and not any(p.matched for p in s.files)
    assert f.observed == ["15/15 yo'l o'lchandi; ochiq: 0"] and complete(t)


def test_a1_3_200_without_matching_signature_is_ok(clock):
    """Hamma yo'lga 200 qaytaradigan sayt (soft 404): soxta topilma YO'Q."""
    soft = page(GOOD_HEADERS, b"<html><head><title>Sahifa</title></head><body>ref: refs/ "
                              b"APP_KEY=1 [core] phpinfo()</body></html>")
    s, t, _ = run(clock, site(default=soft))
    f = ExposedFilesCheck().evaluate(s)
    assert [p.status for p in s.files] == [200] * 15
    assert (f.status, f.issues) == (Status.OK, []) and not any(p.matched for p in s.files)
    plain = {p: raw("OK") for p in PATHS}                            # HTML emas, lekin imzo yo'q
    s, _, _ = run(clock, site(files=plain))
    assert ExposedFilesCheck().evaluate(s).status == Status.OK


def test_a1_3_clean_403_everywhere_is_ok_and_not_a_block(clock):
    """Taqiqlangan fayl uchun 403 — to'g'ri javob: 15 ta ketma-ket 403 skanni
    bloklangan deb to'xtatmaydi (forbidden_ok)."""
    s, t, calls = run(clock, site(files={p: raw("Forbidden", 403) for p in PATHS}))
    f = ExposedFilesCheck().evaluate(s)
    assert [p.status for p in s.files] == [403] * 15
    assert (f.status, f.issues) == (Status.OK, [])
    assert t.stopped is None and complete(t) and t.evidence().budget["stop_reason"] is None


@pytest.mark.parametrize("response", [redirect("https://example.uz/login", 302),
                                      redirect("https://evil.example/x", 301),
                                      raw("ref: refs/heads/main\n", 401),
                                      raw("ref: refs/heads/main\n", 500)])
def test_a1_3_redirect_or_error_status_is_not_exposed(clock, response):
    s, t, calls = run(clock, site(files={"/.git/HEAD": response}))
    assert ExposedFilesCheck().evaluate(s).status == Status.OK
    assert by_path(s.files)["/.git/HEAD"].matched is False
    assert all(c["host"] == "example.uz" for c in calls.calls) and complete(t)   # kuzatilmagan


def test_a1_3_security_txt_is_a_positive_observation_not_a_defect(clock):
    s, _, _ = run(clock, site(files={"/.well-known/security.txt":
                                     raw("Contact: mailto:security@example.uz\n")}))
    f = ExposedFilesCheck().evaluate(s)
    sec = by_path(s.files)["/.well-known/security.txt"]
    assert (sec.matched, sec.positive, sec.signature) == (True, True, "security_txt")
    assert (f.status, f.quality, f.issues) == (Status.OK, 1.0, [])
    assert "/.well-known/security.txt — mavjud (HTTP 200): yaxshi belgi (RFC 9116)" in f.observed
    assert "ochiq: 0" in f.observed[0]


def test_a1_3_several_exposed_files_are_all_listed(clock):
    files = {p: raw(GOOD_BODIES[p]) for p in ("/.git/config", "/.env", "/phpinfo.php")}
    s, _, _ = run(clock, site(files=files))
    f = ExposedFilesCheck().evaluate(s)
    assert [i.split(" ")[0] for i in f.issues] == ["/.git/config", "/.env", "/phpinfo.php"]
    assert all("(CWE-538)" in i for i in f.issues) and f.quality == 0.0


def test_a1_3_requests_are_the_fixed_list_once_each_plain_get(clock):
    s, t, calls = run(clock, site(inner={"/a": page()}))
    tail = calls.calls[-15:]
    assert [c["target"] for c in tail] == PATHS                      # ro'yxat — aynan shu, tartibi bilan
    assert {c["method"] for c in tail} == {"GET"} and {c["host"] for c in tail} == {"example.uz"}
    assert all(dict(c["headers"]).keys() == {"Host", "User-Agent", "Accept", "Accept-Encoding",
                                             "Connection"} for c in tail)
    assert [c["target"] for c in calls.calls].count("/.env") == 1
    assert [p.url for p in s.files] == [f"https://example.uz{p}" for p in PATHS]


def test_a1_3_uses_the_final_home_origin(clock):
    routes = https_site(host="www.example.uz")
    routes[HOST] = lambda call: redirect(f"https://www.example.uz{call['target']}")
    s, _, calls = run(clock, routes)
    assert {c["host"] for c in calls.calls[-16:]} == {"www.example.uz"}
    assert s.files[0].url == "https://www.example.uz/.git/HEAD"
    assert s.verbose_error.url == "https://www.example.uz/%ff"


def test_a1_3_measurement_errors_are_not_defects(clock):
    files = {"/.git/HEAD": TimeoutError("t"), "/.env": raw("APP_KEY=1\n")}
    s, t, _ = run(clock, site(files=files))
    f = ExposedFilesCheck().evaluate(s)
    assert f.status == Status.MISCONFIGURED and len(f.issues) == 1   # faqat o'lchangan nuqson
    assert "/.git/HEAD — o'lchanmadi: timeout" in " ".join(f.observed) and not complete(t)
    s, t, _ = run(clock, site(files={p: ConnectionResetError("x") for p in PATHS}))
    f = ExposedFilesCheck().evaluate(s)
    assert f.status == Status.NOT_MEASURED and "birorta yo'l o'lchanmadi" in f.issues[0]


def test_a1_3_waf_block_stops_scan_and_is_not_a_defect(clock):
    """403 + WAF imzosi — baribir blok (forbidden_ok faqat toza 403 SONIGA tegishli)."""
    waf = RawResponse(403, [("Server", "cloudflare"), ("CF-RAY", "1")],
                      b"<title>Just a moment...</title>")
    s, t, calls = run(clock, site(files={"/.env": waf, "/.git/HEAD": raw("ref: refs/heads/x\n")}))
    files = by_path(s.files)
    assert files["/.env"].state == "not_measured" and "blocked" in files["/.env"].reason
    assert t.stopped == "blocked" and t.evidence().budget["stop_reason"] == "blocked"
    assert [c["target"] for c in calls.calls][-1] == "/.env"         # keyingilari yuborilmagan
    assert all(not p.measured for p in s.files[3:])
    f = ExposedFilesCheck().evaluate(s)
    assert f.status == Status.MISCONFIGURED                          # bloklashdan OLDIN o'lchangani
    assert [i.split(" ")[0] for i in f.issues] == ["/.git/HEAD"]


# --- A1.4 --------------------------------------------------------------------------

LISTING = raw("<html><head><title>Index of /blog</title></head><body><h1>Index of /blog</h1>"
              f"<a href=\"{MARK}.zip\">zaxira</a></body></html>")


def test_a1_4_index_of_is_a_defect(clock):
    s, t, calls = run(clock, site(inner={"/blog/post": page()}, files={"/blog/": LISTING}))
    f = DirectoryListingCheck().evaluate(s)
    assert (f.check_id, f.status, f.quality, f.phase, f.cwe) == (
        "a1_4_directory_listing", Status.MISCONFIGURED, 0.0, Phase.ACTIVE, "CWE-548")
    assert f.issues == ["/blog/ katalogi fayllar ro'yxatini ko'rsatadi: HTTP 200, imzo "
                        "index_of_title (CWE-548)"]
    assert f.observed == ["https://example.uz/blog/ — HTTP 200: ro'yxat imzosi (index_of_title)"]
    assert MARK not in repr(f) and complete(t)


def test_a1_4_ordinary_page_403_404_and_redirect_are_ok(clock):
    inner = {"/a/x": page(), "/b/x": page(), "/c/x": page(), "/d/x": page()}
    files = {"/a/": page(GOOD_HEADERS, b"<html><title>Bo'lim</title>oddiy sahifa</html>"),
             "/b/": raw("Forbidden", 403), "/d/": redirect("https://example.uz/d/index.html")}
    s, t, _ = run(clock, site(inner=inner, files=files))             # /c/ — standart 404
    f = DirectoryListingCheck().evaluate(s)
    assert [(d.path, d.status, d.matched) for d in s.dirs] == [
        ("/a/", 200, False), ("/b/", 403, False), ("/c/", 404, False), ("/d/", 301, False)]
    assert (f.status, f.quality, f.issues) == (Status.OK, 1.0, []) and complete(t)
    assert "https://example.uz/b/ — HTTP 403: ro'yxat yo'q" in f.observed


def test_a1_4_only_parents_of_collected_paths_are_requested(clock):
    """Qo'shimcha yo'l injeksiyasi yo'q: faqat A0.2 yig'gan yo'llarning ajdodlari."""
    inner = {"/blog/2024/post": page(), "/blog/about": page(), "/top": page(),
             "/docs/api/v1/ref": page()}
    s, t, calls = run(clock, site(inner=inner))
    expected = ["/blog/", "/blog/2024/", "/docs/", "/docs/api/", "/docs/api/v1/"]
    assert [d.path for d in s.dirs] == expected
    before_files = [c["target"] for c in calls.calls[:-15]]
    assert before_files[-len(expected):] == expected and before_files[-len(expected) - 1] == "/%ff"
    # so'ralgan har katalog — yig'ilgan yo'llardan birining prefiksi; ildiz so'ralmagan
    assert all(any(p.startswith(d) for p in inner) for d in expected) and "/" not in expected
    assert {c["method"] for c in calls.calls[-15 - len(expected):]} == {"GET"}
    for guess in ("/admin/", "/backup/", "/uploads/", "/images/", "/.git/"):
        assert guess not in [c["target"] for c in calls.calls]       # taxminiy kataloglar yo'q


def test_a1_4_no_parent_directories_is_not_applicable(clock):
    s, t, calls = run(clock, site(inner={"/a": page(), "/b": page()}))
    f = DirectoryListingCheck().evaluate(s)
    assert s.dirs == [] and f.status == Status.NOT_APPLICABLE
    assert "ota katalogi yo'q" in f.issues[0] and complete(t)
    s, _, _ = run(clock, site())                                     # havola yo'q
    assert DirectoryListingCheck().evaluate(s).status == Status.NOT_APPLICABLE


def test_a1_4_at_most_ten_directories(clock):
    inner = {f"/d{i}/p": page() for i in range(14)}
    s, t, calls = run(clock, site(inner=inner))
    assert len(s.dirs) == 10 and [d.path for d in s.dirs] == [f"/d{i}/" for i in range(10)]
    assert t.used == 2 + 14 * 2 + 2 + 1 + 10 + 15 and complete(t)


def test_a1_4_already_fetched_path_is_not_requested_again(clock):
    """A0.2 allaqachon so'ragan "/"-bilan tugaydigan yo'l: yangi so'rov yo'q, imzo o'sha
    javobda tekshirilgan."""
    listing = page(GOOD_HEADERS, b"<html><head><title>Index of /files/</title></head>")
    inner = {"/files/": listing, "/shop/": page(), "/shop/item": page()}
    s, t, calls = run(clock, site(inner=inner))
    dirs = by_path(s.dirs)
    assert list(dirs) == ["/files/", "/shop/"]
    assert all(d.reused and d.measured for d in s.dirs)
    assert (dirs["/files/"].matched, dirs["/files/"].signature) == (True, "index_of_title")
    assert dirs["/shop/"].matched is False
    targets = [c["target"] for c in calls.calls if c["scheme"] == "https"]
    assert targets.count("/files/") == 1 and targets.count("/shop/") == 1    # qayta so'ralmagan
    assert dirs["/files/"].probe_ids == s.pages[0].probe_ids
    f = DirectoryListingCheck().evaluate(s)
    assert f.status == Status.MISCONFIGURED and f.issues[0].startswith("/files/ katalogi")


def test_a1_4_many_clean_403_do_not_block(clock):
    inner = {f"/d{i}/p": page() for i in range(8)}
    files = {f"/d{i}/": raw("Forbidden", 403) for i in range(8)}
    s, t, _ = run(clock, site(inner=inner, files=files))
    assert [d.status for d in s.dirs] == [403] * 8 and t.stopped is None and complete(t)
    assert DirectoryListingCheck().evaluate(s).status == Status.OK


def test_a1_4_measurement_error_is_not_a_defect(clock):
    s, t, _ = run(clock, site(inner={"/x/p": page()}, files={"/x/": TimeoutError("t")}))
    f = DirectoryListingCheck().evaluate(s)
    assert f.status == Status.NOT_MEASURED and "timeout" in f.issues[0] and not complete(t)


# --- A1.5 --------------------------------------------------------------------------

TRACE = raw("Traceback (most recent call last):\n  File \"/srv/app/" + MARK + ".py\", line 3\n",
            500)


def test_a1_5_stack_trace_is_a_defect(clock):
    s, t, calls = run(clock, site(error=TRACE))
    f = VerboseErrorsCheck().evaluate(s)
    assert (f.check_id, f.status, f.quality, f.phase, f.cwe) == (
        "a1_5_verbose_errors", Status.MISCONFIGURED, 0.0, Phase.ACTIVE, "CWE-209")
    assert f.issues == ["xato javobida ichki ma'lumot imzosi: python_traceback (HTTP 500) "
                        "(CWE-209). Javob matni saqlanmadi"]
    assert f.observed == [f"GET https://example.uz/%ff — HTTP 500, {len(TRACE.body)} bayt"]
    assert len(f.probe_ids) == 1 and MARK not in repr(f) and complete(t)


@pytest.mark.parametrize("response", [
    raw("<html><head><title>400 Bad Request</title></head><body><center><h1>400 Bad Request"
        "</h1></center><hr><center>nginx/1.18.0</center></body></html>", 400),
    raw("", 400), raw("Bad Request", 400), raw("<h1>Not Found</h1>", 404),
    raw("<html><body>Xatolik yuz berdi</body></html>", 500),
    raw("<html>bosh sahifa</html>", 200), redirect("https://example.uz/", 302),
])
def test_a1_5_clean_error_is_not_a_defect(clock, response):
    """Toza xato (shu jumladan toza 400) — nuqson EMAS."""
    s, t, _ = run(clock, site(error=response))
    f = VerboseErrorsCheck().evaluate(s)
    assert (f.status, f.quality, f.issues) == (Status.OK, 1.0, [])
    assert s.verbose_error.matched is False and s.verbose_error.signature is None
    assert "toza xato javobi" in f.observed[0] and complete(t)


@pytest.mark.parametrize("failure", [ConnectionResetError("reset"), TimeoutError("t"),
                                     ConnectionAbortedError("abort")])
def test_a1_5_dropped_connection_is_a_measurement_error_not_a_defect(clock, failure):
    s, t, _ = run(clock, site(error=failure))
    f = VerboseErrorsCheck().evaluate(s)
    assert f.status == Status.NOT_MEASURED and not complete(t)       # baland ovozda: to'liq emas
    assert ExposedFilesCheck().evaluate(s).status == Status.OK       # skan davom etadi


def test_a1_5_is_exactly_one_request_with_malformed_encoding_and_no_payload(clock):
    s, t, calls = run(clock, site(inner={"/a": page()}))
    errors = [c for c in calls.calls if c["target"] == "/%ff"]
    assert len(errors) == 1 and errors[0]["method"] == "GET" and errors[0]["host"] == "example.uz"
    assert dict(errors[0]["headers"]).keys() == {"Host", "User-Agent", "Accept",
                                                 "Accept-Encoding", "Connection"}
    assert s.verbose_error.url == "https://example.uz/%ff"
    targets = [c["target"] for c in calls.calls]
    for token in ("?", "=", "<", ">", "'", '"', "..", "%00", "%27", "%3c", ";", "{", "|"):
        assert not any(token in t_ for t_ in targets), token         # hech bir so'rovda payload yo'q


# --- AD-7: tana saqlanmaydi --------------------------------------------------------

def test_response_bodies_are_never_stored(clock, capsys):
    """Har javob tanasiga noyob belgi qo'yiladi; u survey, finding, --json va jurnalda
    YO'Q. Saqlanadigani: yo'l, status, hajm, imzo nomi, mos/mos emas."""
    files = {"/.git/HEAD": raw(f"ref: refs/heads/main\n{MARK}-git\n"),
             "/.env": raw(f"DB_PASSWORD={MARK}-env\nAPI_TOKEN={MARK}-token\n"),
             "/.aws/credentials": raw(f"[default]\naws_secret_access_key = {MARK}-aws\n"),
             "/.well-known/security.txt": raw(f"Contact: mailto:{MARK}-sec@example.uz\n"),
             "/phpinfo.php": raw(f"<html><title>phpinfo()</title>PHP Version 8 {MARK}-php"),
             "/blog/": LISTING}
    routes = site(inner={"/blog/post": page(GOOD_HEADERS, f"<html>{MARK}-page".encode())},
                  files=files, error=TRACE,
                  default=page(GOOD_HEADERS, f"topilmadi {MARK}-404".encode(), status=404))
    s, t, calls = run(clock, routes)
    findings = [c().evaluate(s) for c in (ExposedFilesCheck, DirectoryListingCheck,
                                          VerboseErrorsCheck)]
    assert [f.status for f in findings] == [Status.MISCONFIGURED] * 3
    assert len(findings[0].issues) == 4                              # git, env, aws, phpinfo
    stored = (json.dumps(s.to_dict(), ensure_ascii=False) + repr(s) + repr(findings)
              + json.dumps(t.evidence().probes, ensure_ascii=False) + repr(t.probes))
    assert MARK not in stored
    assert "DB_PASSWORD" not in stored and "aws_secret" not in stored and "refs/heads" not in stored
    # saqlangan maydonlar: aynan shular
    git = by_path(s.files)["/.git/HEAD"]
    assert git.to_dict() == {
        "url": "https://example.uz/.git/HEAD", "state": "response", "measured": True,
        "status": 200, "size": len(files["/.git/HEAD"].body), "signature": "git_head",
        "matched": True, "positive": False, "reused": False, "reason": None,
        "probe_ids": git.probe_ids}
    assert not [f for f in vars(git) if "body" in f or "text" in f or "content" in f]
    assert all(isinstance(v, (str, int, bool, list, type(None))) for v in vars(git).values())
    assert "body" not in json.dumps(t.evidence().probes)             # jurnalda faqat hajm
    probe = next(p for p in t.probes if p["url"].endswith("/.env"))
    assert probe["bytes"] == len(files["/.env"].body) and probe["status"] == 200

    # CLI: jadval va --json ham
    routes = full_site(inner={"/blog/post": page()})
    routes.update({k: v for k, v in site(inner={"/blog/post": page()}, files=files,
                                         error=TRACE).items() if k[:2] == HOST and len(k) == 3
                   and k[2] not in ("/", "/blog/post")})
    routes[HOST] = page(GOOD_HEADERS, f"topilmadi {MARK}-404".encode(), status=404)
    for as_json in (False, True):
        code, _ = cli_scan(routes, json=as_json)
        out, err = capsys.readouterr()
        assert code == 0 and MARK not in out and MARK not in err
        assert "git_head" in out and "python_traceback" in out and "index_of_title" in out


def test_no_module_keeps_a_body_field():
    src = inspect.getsource(survey_mod.BodyProbe)
    assert "body" not in src.replace("BodyProbe", "") .replace("tana", "")   # maydon yo'q
    for module in (a1_3, a1_4, a1_5):
        text = inspect.getsource(module)
        assert ".body" not in text and "transport" not in text.split('"""', 2)[2]
    fields = set(survey_mod.BodyProbe.__dataclass_fields__)
    assert fields == {"url", "state", "status", "size", "signature", "matched", "positive",
                      "reused", "reason", "probe_ids"}


# --- transport: forbidden_ok -------------------------------------------------------

def _transport(clock, script, **kw):
    gate = ScopeGate(Scope.parse("example.uz"), FakeResolver(ANSWERS))
    gate.start("example.uz")
    conn = FakeConnector(script, clock=clock)
    return ActiveTransport(gate, clock=clock, connector=conn, **kw), conn


def test_consecutive_403_still_blocks_by_default(clock):
    t, conn = _transport(clock, [RawResponse(403, [], b"")] * 10)
    outcomes = [t.get("https://example.uz/x").outcome for _ in range(6)]
    assert outcomes == ["response"] * 4 + ["blocked", "stopped"]
    assert t.stopped == "blocked" and len(conn.calls) == tr.MAX_CONSECUTIVE_403 == 5


def test_forbidden_ok_does_not_count_clean_403(clock):
    t, conn = _transport(clock, [RawResponse(403, [], b"Forbidden")] * 30)
    for _ in range(20):
        assert t.request("GET", "https://example.uz/.env", forbidden_ok=True).outcome == "response"
    assert t.stopped is None and t.complete and len(conn.calls) == 20
    # sanoq o'zgarmagan (0): oddiy so'rovlar uchun qoida avvalgidek — yana 5 ta kerak
    outcomes = [t.get("https://example.uz/x").outcome for _ in range(5)]
    assert outcomes == ["response"] * 4 + ["blocked"] and t.stopped == "blocked"


def test_forbidden_ok_neither_adds_to_nor_resets_the_counter(clock):
    t, conn = _transport(clock, [RawResponse(403, [], b"")] * 30)
    for _ in range(4):
        t.get("https://example.uz/x")                                # sanoq: 4
    t.request("GET", "https://example.uz/.env", forbidden_ok=True)   # qo'shilmaydi, nollamaydi
    assert t.stopped is None
    assert t.get("https://example.uz/x").outcome == "blocked"        # beshinchi oddiy 403


@pytest.mark.parametrize("response,where", [
    (RawResponse(403, [("cf-mitigated", "challenge")], b""), "cloudflare"),
    (RawResponse(403, [("Server", "cloudflare")], b"<title>Just a moment...</title>"),
     "cloudflare"),
    (RawResponse(403, [("x-amzn-waf-action", "block")], b""), "aws-waf"),
    (RawResponse(403, [("X-Sucuri-Block", "1")], b""), "sucuri"),
    (RawResponse(403, [], b"Sucuri Website Firewall - Access Denied"), "sucuri"),
    (RawResponse(403, [], b"Request unsuccessful. Incapsula incident ID: 1"), "incapsula"),
])
def test_forbidden_ok_403_with_waf_signature_is_still_a_block(clock, response, where):
    """Toza 403 ≠ WAF bloklagan 403: imzo bo'lsa forbidden_ok bilan ham blok."""
    t, conn = _transport(clock, [response])
    ex = t.request("GET", "https://example.uz/.env", forbidden_ok=True)
    assert ex.outcome == "blocked" and not ex.measured and where in ex.error
    assert t.stopped == "blocked" and not t.complete
    assert t.request("GET", "https://example.uz/.git/HEAD", forbidden_ok=True).outcome == "stopped"
    assert len(conn.calls) == 1


def test_forbidden_ok_does_not_change_throttling(clock):
    """429/503 qoidasi avvalgidek: kutiladi, takrorlansa skan to'xtaydi."""
    t, conn = _transport(clock, [RawResponse(429, [("Retry-After", "1")], b"")] * 5)
    ex = t.request("GET", "https://example.uz/.env", forbidden_ok=True)
    assert ex.outcome == "throttled" and t.stopped == "throttled"
    assert len(conn.calls) == tr.MAX_CONSECUTIVE_THROTTLED and clock.sleeps.count(1.0) == 2
    t, conn = _transport(clock, [RawResponse(503, [("Retry-After", "600")], b"")])
    assert t.request("GET", "https://example.uz/.env", forbidden_ok=True).outcome == "throttled"


def test_forbidden_ok_does_not_change_the_request_itself(clock):
    t, conn = _transport(clock, [])
    t.request("GET", "https://example.uz/.env", forbidden_ok=True)
    t.request("GET", "https://example.uz/.env")
    a, b = conn.calls
    assert a == b and "forbidden_ok" not in t.probes[0]
    with pytest.raises(ValueError, match="ruxsat etilmagan"):
        t.request("DELETE", "https://example.uz/.env", forbidden_ok=True)
    with pytest.raises(ValueError, match="tanasi"):
        t.request("GET", "https://example.uz/.env", body=b"x", forbidden_ok=True)
    src = inspect.getsource(survey_mod)
    assert src.count("forbidden_ok=True") == 2                       # faqat A1.3 va A1.4


# --- budjet -------------------------------------------------------------------------

def test_default_budget_fits_the_worst_case():
    """4 (A0.1) + ≤6 (v0) + 1 (xato sahifa) + 20×2 + 2 (A1.1, A1.2) + 1 + ≤10 + 15 = 79 ≤ 150."""
    worst = 4 + (tr.MAX_REDIRECTS + 1) + 1 + 20 * 2 + 2 + 1 + rules.MAX_PARENT_DIRS + \
        rules.MAX_EXPOSED_PATHS
    assert worst == 79 and worst <= tr.DEFAULT_BUDGET


def test_budget_exhausted_before_a1_bodies_marks_all_not_measured(clock):
    inner = {"/blog/post": page()}
    s, t, calls = run(clock, site(inner=inner, files={"/.git/HEAD": raw("ref: refs/heads/x\n"),
                                                      "/blog/": LISTING}, error=TRACE),
                      budget=6)                                      # v0, xato, 2 yo'l so'rovi, A1×2
    assert len(calls.calls) == t.used == 6
    assert t.evidence().budget == {"limit": 6, "used": 6, "rate": 2.0, "timeout": 10.0,
                                   "complete": False, "stop_reason": "budget_exhausted"}
    assert s.verbose_error.state == "not_measured"
    assert [d.state for d in s.dirs] == ["not_measured"] and len(s.files) == 15
    assert all(not p.measured and "budget_exhausted" in p.reason for p in s.files)
    for check in (ExposedFilesCheck, DirectoryListingCheck, VerboseErrorsCheck):
        f = check().evaluate(s)
        assert f.status == Status.NOT_MEASURED and "budget_exhausted" in " ".join(f.issues)
        assert f.probe_ids and set(f.probe_ids) <= {p["id"] for p in t.probes}
    unsent = [p for p in t.probes if not p["sent"]]
    assert [p["url"].split("example.uz")[1] for p in unsent] == ["/%ff", "/blog/"] + PATHS
    assert {p["outcome"] for p in unsent} == {"budget_exhausted"}    # jim kesilmagan


def test_budget_exhausted_in_the_middle_of_the_file_list(clock):
    s, t, calls = run(clock, site(files={"/.git/HEAD": raw("ref: refs/heads/x\n"),
                                         "/phpinfo.php": raw(GOOD_BODIES["/phpinfo.php"])}),
                      budget=10)                                     # v0, xato, A1×2, /%ff, 5 fayl
    assert [p.measured for p in s.files] == [True] * 5 + [False] * 10 and not complete(t)
    f = ExposedFilesCheck().evaluate(s)
    assert f.status == Status.MISCONFIGURED                          # o'lchangani — natija
    assert [i.split(" ")[0] for i in f.issues] == ["/.git/HEAD"]     # phpinfo — o'lchanmadi
    assert f.observed[0] == "5/15 yo'l o'lchandi; ochiq: 1"
    assert "/phpinfo.php — o'lchanmadi: budget_exhausted" in " ".join(f.observed)


def test_a1_bodies_without_baseline(clock):
    for check in (ExposedFilesCheck, DirectoryListingCheck, VerboseErrorsCheck):
        f = check().evaluate(Survey())
        assert f.status == Status.NOT_MEASURED and f.phase is Phase.ACTIVE
        from sergak.evidence import Evidence
        f = check().run(Evidence("https://example.uz/", "https://example.uz/", 200, []))
        assert f.status == Status.NOT_MEASURED
    s, t, calls = run(clock, {HOST: page(status=500)})               # v0 sahifa bermaydi
    assert (s.files, s.dirs, s.verbose_error) == (None, None, None) and len(calls.calls) == 1
    for check in (ExposedFilesCheck, DirectoryListingCheck, VerboseErrorsCheck):
        assert check().evaluate(s).status == Status.NOT_APPLICABLE


# --- AD-9 ---------------------------------------------------------------------------

def test_a1_3_to_a1_5_do_not_enter_e_e_act_or_t_cov(clock, monkeypatch):
    weak = page(without(GOOD_HEADERS, "Content-Security-Policy"))
    inner = {"/blog/post": page(), "/login": weak}
    clean, _, _ = run(clock, site(inner=inner))
    dirty, _, _ = run(clock, site(inner=inner, error=TRACE, files={
        "/blog/": LISTING, "/.git/HEAD": raw("ref: refs/heads/x\n"), "/.env": raw("A_KEY=1\n")}))
    checks = (ExposedFilesCheck, DirectoryListingCheck, VerboseErrorsCheck)
    assert [c().evaluate(clean).status for c in checks] == [Status.OK] * 3
    assert [c().evaluate(dirty).status for c in checks] == [Status.MISCONFIGURED] * 3
    cov_clean, cov_dirty = coverage.for_survey(clean), coverage.for_survey(dirty)
    assert cov_clean == cov_dirty and cov_dirty["t_cov_page"] > 0    # E, E_act, T_cov(page), c_k
    strip = lambda s: {k: v for k, v in s.to_dict().items()
                       if k not in ("files", "dirs", "verbose_error")}
    assert strip(clean) == strip(dirty)                              # A0 natijalari ham bir xil

    seen = []
    real = coverage.score_effectiveness
    monkeypatch.setattr(coverage, "score_effectiveness",
                        lambda findings, profile: seen.append(findings) or real(findings, profile))
    coverage.for_survey(dirty)
    assert {f.phase for fs in seen for f in fs} == {Phase.PASSIVE}
    assert not {f.check_id for fs in seen for f in fs if f.check_id.startswith("a1_")}
    src = inspect.getsource(coverage)
    assert "files" not in src and "dirs" not in src and "verbose" not in src


# --- CLI ----------------------------------------------------------------------------

def cli_routes(**kw):
    routes = full_site(inner=kw.get("inner"))
    extra = site(**kw)
    routes.update({k: v for k, v in extra.items() if k[:2] == HOST and len(k) == 3
                   and k[2] != "/sergak-0123456789abcdef"})
    return routes


def test_cli_lists_five_a1_lines_with_cwe(capsys):
    code, calls = cli_scan(cli_routes(inner={"/blog/post": page()}, error=TRACE, files={
        "/blog/": LISTING, "/.git/HEAD": raw("ref: refs/heads/main\n")}))
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert code == 0
    heading = lines.index("NUQSONLAR (A1 — P/E/T va T_cov(page) ga kirmaydi)")
    verdicts = [l for l in lines[heading + 1:] if l[:1] not in (" ", "") and "a1." in l]
    # a1.1: bu soxta sayt OPTIONS ga Allow'siz 200 beradi — taalluqli emas
    assert verdicts == ["TAALLUQLI EMAS  a1.1 e'lon qilingan HTTP metodlari [CWE-650]",
                        "TOZA  a1.2 CORS siyosati [CWE-942]",
                        "NUQSON  a1.3 ochiq qolgan xizmat fayllari [CWE-538]",
                        "NUQSON  a1.4 katalog ro'yxati [CWE-548]",
                        "NUQSON  a1.5 batafsil xato xabarlari [CWE-209]"]
    assert "OCHIQ        a1.3   https://example.uz/.git/HEAD" in out
    assert "200 · 21 bayt · imzo git_head mos" in out
    assert "OCHIQ        a1.4   https://example.uz/blog/" in out
    assert "NUQSON       a1.5   https://example.uz/%ff" in out and "imzo python_traceback" in out
    assert out.count("javob        a1.3 ") == 14 and "404 · ochiq emas" in out
    assert "So'rovlar: 27/150 · TO'LIQ" in out               # 4 + 2 + 2 + 2 + 1 + 1 + 15
    assert lines.index(next(l for l in lines if l.startswith("T_cov(page)"))) < heading


def test_cli_json_has_all_five_a1_findings(capsys):
    code, _ = cli_scan(cli_routes(error=TRACE, files={"/.env": raw("APP_KEY=1\n")}), json=True)
    doc = json.loads(capsys.readouterr().out)
    assert code == 0
    assert [(f["check_id"], f["status"], f["cwe"], f["phase"]) for f in doc["a1_findings"]] == [
        ("a1_1_http_methods", "not_applicable", "CWE-650", "active"),
        ("a1_2_cors", "ok", "CWE-942", "active"),
        ("a1_3_exposed_files", "misconfigured", "CWE-538", "active"),
        ("a1_4_directory_listing", "not_applicable", "CWE-548", "active"),
        ("a1_5_verbose_errors", "misconfigured", "CWE-209", "active")]
    assert len(doc["findings"]) == 5                                 # A0 — o'zgarmagan
    assert doc["active_rules_version"] == "active-rules-v6-dev"
    assert len(doc["survey"]["files"]) == 15 and doc["survey"]["dirs"] == []
    assert doc["survey"]["verbose_error"]["signature"] == "python_traceback"
    journal = {p["id"] for p in doc["active"]["probes"]}
    assert all(set(f.get("probe_ids", [])) <= journal for f in doc["a1_findings"])
    assert "a1_" not in json.dumps(doc["coverage"])                  # AD-9


def test_cli_budget_cut_marks_a1_not_measured_and_returns_4(capsys):
    code, calls = cli_scan(cli_routes(files={"/.git/HEAD": raw("ref: refs/heads/x\n")}),
                           budget=9)                                 # 4 + 2 + 2 + /%ff
    out, err = capsys.readouterr()
    assert code == 4 and len(calls.calls) == 9
    assert "O'LCHANMADI  a1.3 ochiq qolgan xizmat fayllari [CWE-538]" in out
    assert "NUQSON  " not in out                                     # o'lchanmagan — nuqson emas
    assert out.count("o'lchanmadi  a1.3 ") == 15                     # har yo'l ko'rsatilgan
    assert "TO'LIQ EMAS (sabab: budget_exhausted)" in out and "skan TO'LIQ EMAS" in err
