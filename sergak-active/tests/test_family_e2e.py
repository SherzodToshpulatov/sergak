"""Stend: `sergak active` -> 127.0.0.1 dagi vaqtinchalik sayt (yo'llar bilan).

Haqiqiy yo'l to'liq: yadro CLI -> plagin -> ScopeGate -> ActiveTransport ->
standart connector (haqiqiy soket) -> A0 oilasi -> jadval / --json. Tizim
resolver'i almashtirilgan (example.uz, www.example.uz -> 127.0.0.1); tashqi
tarmoqqa chiqilmaydi (conftest).

Sayt: bosh sahifa 5 ta ichki sahifaga havola beradi; /login da CSP va
X-Frame-Options yo'q va sessiya cookie'si Secure'siz. Qolgan sahifalar va 404
bosh sahifa bilan bir xil. Stend HTTP'da (nostandart port): A0.4 taalluqli emas.

A1: OPTIONS javobida Allow: GET, HEAD, OPTIONS, PUT, DELETE (A1.1 nuqsoni) va bosh
sahifa Origin'ni credentials bilan aks ettiradi (A1.2 nuqsoni). Server PUT/DELETE va
boshqa usullarni ham qabul qila oladi — test ular HECH QACHON kelmaganini tekshiradi.

A1.3–A1.5: /.git/HEAD ochiq ("ref: refs/…"), /.env — 403, security.txt bor (yaxshi belgi);
/files/ katalogi avto-ro'yxat beradi, /blog/ — 403; /%ff ga javob — Python traceback.
Tanalarga noyob belgilar qo'yilgan: ular chiqishda va --json da BO'LMASLIGI kerak (AD-7).
Test server ko'rgan yo'llar ro'yxati kutilgan bilan AYNAN mosligini tekshiradi."""
import http.server
import json
import socketserver
import threading

import pytest

from sergak.cli import main
from sergak_active import cli, transport as tr

from conftest import GOOD_HEADERS, without

HOME = (b'<html><base href="/"><a href="a">a</a> <a href="/b?utm=1#x">b</a> '
        b'<a href="/login">kirish</a> <a href="/files/report">c</a> <a href="/blog/post">d</a> '
        b'<a href="/style.css">css</a> <a href="https://evil.example/x">tashqi</a> '
        b'<a href="mailto:a@example.uz">pochta</a></html>')
PAGES = {
    "/": (200, GOOD_HEADERS + [("Set-Cookie", "sid=SECRETVALUE1; HttpOnly; SameSite=Lax")], HOME),
    "/login": (200, without(GOOD_HEADERS, "Content-Security-Policy", "X-Frame-Options")
               + [("Set-Cookie", "sid=SECRETVALUE2")], b"<html>MAXFIY-TANA</html>"),
}
PLAIN = (200, GOOD_HEADERS, b"<html>sahifa</html>")
NOT_FOUND = (404, GOOD_HEADERS, b"topilmadi")
INNER = ("/a", "/b", "/login", "/files/report", "/blog/post")
# A1.3–A1.5 uchun javoblar; tanalardagi NOYOB-BELGI-* hech qayerga yozilmasligi kerak
EXTRA = {
    "/.git/HEAD": (200, [], b"ref: refs/heads/main\nNOYOB-BELGI-GIT\n"),
    "/.env": (403, [], b"Forbidden"),
    "/.well-known/security.txt": (200, [], b"Contact: mailto:security@example.uz\nNOYOB-BELGI-SEC\n"),
    "/files/": (200, [], b"<html><head><title>Index of /files</title></head><body>"
                         b"<h1>Index of /files</h1><a href=\"NOYOB-BELGI-DIR.zip\">x</a>"),
    "/blog/": (403, [], b"<html><h1>403 Forbidden</h1></html>"),
    "/%ff": (500, [], b"Traceback (most recent call last):\n  File \"/srv/app/NOYOB-BELGI-TRACE.py\","
                      b" line 12, in view\nValueError: bad path\n"),
}
EXPECTED_A1_BODY_PATHS = ["/%ff", "/files/", "/blog/", "/.git/HEAD", "/.git/config", "/.env",
                          "/.svn/entries", "/.hg/requires", "/server-status", "/.htaccess",
                          "/.DS_Store", "/config.php.bak", "/wp-config.php.bak",
                          "/.aws/credentials", "/backup.sql", "/dump.sql", "/phpinfo.php",
                          "/.well-known/security.txt"]
MARKERS = ("NOYOB-BELGI", "SECRETVALUE", "MAXFIY-TANA", "security@example.uz", "/srv/app")


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        host = self.headers.get("Host", "").split(":")[0]
        body_len = self.headers.get("Content-Length")
        self.server.seen.append((self.command, host, self.path, self.headers.get("User-Agent"),
                                 body_len))
        if host != "example.uz":
            status, headers, body = PAGES["/"][0], GOOD_HEADERS, b"<html>www</html>"
        elif self.path in PAGES:
            status, headers, body = PAGES[self.path]
        elif self.path in INNER:
            status, headers, body = PLAIN
        elif self.path in EXTRA:
            status, headers, body = EXTRA[self.path]
        else:
            status, headers, body = NOT_FOUND
        origin = self.headers.get("Origin")
        if origin and self.path == "/":                      # zaif CORS: ixtiyoriy origin + credentials
            headers = headers + [("Access-Control-Allow-Origin", origin),
                                 ("Access-Control-Allow-Credentials", "true")]
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        host = self.headers.get("Host", "").split(":")[0]
        self.server.seen.append((self.command, host, self.path, self.headers.get("User-Agent"),
                                 self.headers.get("Content-Length")))
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, OPTIONS, PUT, DELETE")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def _state_changing(self):               # stend bularni hech qachon ko'rmasligi kerak
        self.server.seen.append((self.command, "", self.path, None, None))
        self.send_error(405)

    do_POST = do_PUT = do_DELETE = do_PATCH = do_TRACE = do_CONNECT = _state_changing


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self):
        self.seen = []
        super().__init__(("127.0.0.1", 0), Handler)

    def handle_error(self, request, client_address):
        pass


@pytest.fixture
def stand(monkeypatch):
    srv = Server()
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    monkeypatch.setattr(cli, "system_resolver", lambda host: ["127.0.0.1"])
    srv.port = srv.server_address[1]
    yield srv
    srv.shutdown()
    srv.server_close()


def argv(stand, *extra):
    return ["active", f"http://example.uz:{stand.port}", "--scope", "example.uz,www.example.uz",
            "--allow-private", "--i-understand", "--rate", "5", *extra]


def test_stand_table(stand, capsys):
    assert main(argv(stand)) == 0
    out, _ = capsys.readouterr()
    print(out)                                                       # pytest -s: stend chiqishi
    base = f"http://example.uz:{stand.port}"
    assert "PASS  a0.1 header izchilligi: 2 ta variant bir xil (q = 1)" in out
    # finding q — SAHIFA bo'yicha: /login da 7 nazoratdan 5 tasi v0 darajasida
    assert "FAIL  a0.2 ichki sahifalar header'lari (q = 0.71)" in out
    assert "  - /login: zaiflashgan — csp (bosh sahifa: ok → yo'q), " \
           "clickjacking (bosh sahifa: ok → yo'q)" in out
    assert "PASS  a0.3 xato sahifa header'lari (q = 1)" in out
    assert "TAALLUQLI EMAS  a0.4" in out and "bosh sahifa HTTPS emas" in out
    assert "FAIL  a0.5 cookie bayroqlari izchilligi (q = 0)" in out
    assert "  - sid: bayroqlar sahifalar bo'yicha farq qiladi: / — mos; /login — bayroqsiz" in out
    # c_k — NAZORAT bo'yicha: 6 variantdan (5 ichki + xato sahifa) 5 tasi mos
    assert "T_cov(page) = " in out and "ko'lam: faqat sahifa nazoratlari (TLS/DNS kirmaydi)" in out
    assert "c_k (nazorat bo'yicha, 6 ta variant): csp 0.833 (5/6), clickjacking 0.833 (5/6), " \
           "xcto 1 (6/6), referrer 1 (6/6), permissions 1 (6/6), coop 1 (6/6), hsts 1 (6/6)" in out
    assert "So'rovlar: 29/150 · TO'LIQ" in out       # 2 + v0 + xato + 5 + A1 (2 + 1 + 2 + 15)
    for marker in MARKERS:                                           # tana mazmuni chiqmaydi
        assert marker not in out, marker

    # A1 — alohida NUQSONLAR bo'limida (A0 xulosalari va T_cov(page) dan keyin), CWE bilan
    lines = out.splitlines()
    heading = lines.index("NUQSONLAR (A1 — P/E/T va T_cov(page) ga kirmaydi)")
    assert heading > next(i for i, l in enumerate(lines) if l.startswith("T_cov(page)"))
    assert lines[heading + 1] == "NUQSON  a1.1 e'lon qilingan HTTP metodlari [CWE-650]"
    assert "e'lon qilingan: PUT, DELETE (CWE-650). Metodlar chaqirilmadi" in lines[heading + 2]
    assert "NUQSON  a1.2 CORS siyosati [CWE-942]" in lines[heading + 4:]
    assert "ixtiyoriy origin aks ettiriladi va Access-Control-Allow-Credentials: true" in out
    # A1.3: faqat imzosi mos fayl; 403 (.env) va 404 — ochiq emas; security.txt — yaxshi belgi
    assert "NUQSON  a1.3 ochiq qolgan xizmat fayllari [CWE-538]" in lines[heading:]
    assert "  - /.git/HEAD ochiq: HTTP 200, 37 bayt, imzo git_head mos (CWE-538). " \
           "Fayl mazmuni saqlanmadi" in lines
    assert out.count(" ochiq: HTTP ") == 1
    git = next(l for l in lines if " a1.3 " in l and "/.git/HEAD" in l)
    assert git.startswith("OCHIQ") and "200 · 37 bayt · imzo git_head mos" in git
    env = next(l for l in lines if " a1.3 " in l and l.rstrip().split()[2].endswith("/.env"))
    assert env.startswith("javob") and "403 · ochiq emas" in env
    sec = next(l for l in lines if "security.txt" in l and " a1.3 " in l)
    assert sec.startswith("javob") and "mavjud (yaxshi belgi)" in sec
    # A1.4: /files/ ro'yxat beradi, /blog/ — 403 (blok emas)
    assert "NUQSON  a1.4 katalog ro'yxati [CWE-548]" in lines[heading:]
    assert "  - /files/ katalogi fayllar ro'yxatini ko'rsatadi: HTTP 200, imzo " \
           "index_of_title (CWE-548)" in lines
    # A1.5: traceback imzosi — faqat NOMI, matni emas
    assert "NUQSON  a1.5 batafsil xato xabarlari [CWE-209]" in lines[heading:]
    assert "  - xato javobida ichki ma'lumot imzosi: python_traceback (HTTP 500) (CWE-209). " \
           "Javob matni saqlanmadi" in lines
    row = next(l for l in lines if " a1.1 " in l and l.startswith("javob"))
    assert "204 · Allow: GET, HEAD, OPTIONS, PUT, DELETE" in row

    # server ko'rgani: faqat tanasiz GET va BITTA OPTIONS; e'lon qilingan PUT/DELETE
    # chaqirilmagan; shaffof UA, payload'siz yo'llar
    methods = [m for m, *_ in stand.seen]
    assert len(stand.seen) == 29 and methods == ["GET"] * 9 + ["OPTIONS"] + ["GET"] * 19
    assert not {"PUT", "DELETE", "PATCH", "POST", "TRACE", "CONNECT"} & set(methods)
    assert {ua for *_, ua, _ in stand.seen} == {tr.USER_AGENT}
    assert {n for *_, n in stand.seen} == {None}                     # so'rov tanasi yo'q
    inner = [p for _, h, p, *_ in stand.seen[4:9]]
    assert inner == list(INNER)                                      # query/fragment/statik yo'q
    assert [(h, p) for _, h, p, *_ in stand.seen[9:11]] == [("example.uz", "/")] * 2  # A1.1, A1.2
    # yuborilgan yo'llar ro'yxati kutilgan bilan AYNAN mos: ortiqcha probe yo'q
    assert [p for *_, p, _, _ in stand.seen[11:]] == EXPECTED_A1_BODY_PATHS
    assert {h for _, h, *_ in stand.seen[11:]} == {"example.uz"}
    everything = [p for _, _, p, *_ in stand.seen]
    assert everything[:4] == ["/", "/", "/", everything[3]] and everything[3].startswith("/sergak-")
    assert everything[4:] == list(INNER) + ["/", "/"] + EXPECTED_A1_BODY_PATHS
    assert all("?" not in p and "#" not in p for p in everything)
    assert stand.seen[2][1:3] == ("example.uz", "/") and stand.seen[3][2].startswith("/sergak-")
    assert f"{base}/b" in out and "utm" not in out and "evil.example" not in out


def test_stand_json(stand, capsys):
    assert main(argv(stand, "--json")) == 0
    out, _ = capsys.readouterr()
    doc = json.loads(out)
    for marker in MARKERS:                           # AD-7: tana mazmuni --json da ham yo'q
        assert marker not in out, marker
    by_id = {f["check_id"]: f for f in doc["findings"]}
    assert [(f["status"], f["quality"]) for f in doc["findings"]] == [
        ("ok", 1.0), ("misconfigured", 0.71), ("ok", 1.0), ("not_applicable", 0.0),
        ("misconfigured", 0.0)]
    cov = doc["coverage"]
    assert (cov["label"], cov["scope"], cov["variants"]) == ("T_cov(page)", "page_controls", 6)
    assert cov["c"]["csp"] == {"c": 0.833, "measured": 6, "consistent": 5}
    assert cov["E_act"] < cov["E"] and cov["t_cov_page"] == round(
        (cov["E"] - cov["E_act"]) / cov["E"], 2)
    assert by_id["a0_2_inner_page_headers"]["quality"] != cov["c"]["csp"]["c"]   # ikki alohida son
    login = next(p for p in doc["survey"]["pages"] if p["url"].endswith("/login"))
    assert (login["q"], login["weakened"]) == (pytest.approx(5 / 7), ["csp", "clickjacking"])
    assert login["cookies"][0]["name"] == "sid" and set(login["cookies"][0]) == {
        "name", "result", "issues"}
    journal = {p["id"] for p in doc["active"]["probes"]}
    assert all(set(f.get("probe_ids", [])) <= journal for f in doc["findings"])
    assert doc["complete"] is True and doc["active"]["budget"]["used"] == 29
    assert [p["method"] for p in doc["active"]["probes"]] == ["GET"] * 9 + ["OPTIONS"] + [
        "GET"] * 19
    # A1 — alohida kalitda; A0 findings va coverage o'zgarmagan (AD-9)
    assert [f["check_id"] for f in doc["findings"]] == [
        "a0_1_header_consistency", "a0_2_inner_page_headers", "a0_3_error_page_headers",
        "a0_4_deep_https_redirect", "a0_5_cookie_consistency"]
    assert [(f["check_id"], f["status"], f["quality"], f["cwe"], f["phase"])
            for f in doc["a1_findings"]] == [
        ("a1_1_http_methods", "misconfigured", 0.0, "CWE-650", "active"),
        ("a1_2_cors", "misconfigured", 0.0, "CWE-942", "active"),
        ("a1_3_exposed_files", "misconfigured", 0.0, "CWE-538", "active"),
        ("a1_4_directory_listing", "misconfigured", 0.0, "CWE-548", "active"),
        ("a1_5_verbose_errors", "misconfigured", 0.0, "CWE-209", "active")]
    # saqlangan narsa: faqat yo'l, status, hajm, imzo NOMI, mos/mos emas
    files = {f["url"].split(str(stand.port))[1]: f for f in doc["survey"]["files"]}
    assert len(files) == 15 and set(files["/.git/HEAD"]) == {
        "url", "state", "measured", "status", "size", "signature", "matched", "positive",
        "reused", "reason", "probe_ids"}
    assert (files["/.git/HEAD"]["status"], files["/.git/HEAD"]["size"],
            files["/.git/HEAD"]["signature"], files["/.git/HEAD"]["matched"]) == (
        200, 37, "git_head", True)
    assert (files["/.env"]["status"], files["/.env"]["matched"]) == (403, False)
    assert [p for p, f in files.items() if f["matched"]] == ["/.git/HEAD",
                                                            "/.well-known/security.txt"]
    assert files["/.well-known/security.txt"]["positive"] is True
    assert [(d["url"].split(str(stand.port))[1], d["status"], d["signature"], d["matched"])
            for d in doc["survey"]["dirs"]] == [("/files/", 200, "index_of_title", True),
                                                ("/blog/", 403, None, False)]
    err = doc["survey"]["verbose_error"]
    assert (err["status"], err["signature"], err["matched"]) == (500, "python_traceback", True)
    assert all(set(f["probe_ids"]) <= journal for f in doc["a1_findings"])
    assert doc["survey"]["options"]["allow"] == ["GET", "HEAD", "OPTIONS", "PUT", "DELETE"]
    assert doc["survey"]["cors"]["acao"] == ["https://probe.sergak.invalid"]
    assert (doc["rules_version"], doc["active_rules_version"]) == ("rules-v2.4",
                                                                  "active-rules-v6-dev")
    assert "a1" not in json.dumps(cov) and set(cov["c"]) == {
        "csp", "clickjacking", "xcto", "referrer", "permissions", "coop", "hsts"}
