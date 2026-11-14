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
boshqa usullarni ham qabul qila oladi — test ular HECH QACHON kelmaganini tekshiradi."""
import http.server
import json
import socketserver
import threading

import pytest

from sergak.cli import main
from sergak_active import cli, transport as tr

from conftest import GOOD_HEADERS, without

HOME = (b'<html><base href="/"><a href="a">a</a> <a href="/b?utm=1#x">b</a> '
        b'<a href="/login">kirish</a> <a href="/c">c</a> <a href="/d">d</a> '
        b'<a href="/style.css">css</a> <a href="https://evil.example/x">tashqi</a> '
        b'<a href="mailto:a@example.uz">pochta</a></html>')
PAGES = {
    "/": (200, GOOD_HEADERS + [("Set-Cookie", "sid=SECRETVALUE1; HttpOnly; SameSite=Lax")], HOME),
    "/login": (200, without(GOOD_HEADERS, "Content-Security-Policy", "X-Frame-Options")
               + [("Set-Cookie", "sid=SECRETVALUE2")], b"<html>MAXFIY-TANA</html>"),
}
PLAIN = (200, GOOD_HEADERS, b"<html>sahifa</html>")
NOT_FOUND = (404, GOOD_HEADERS, b"topilmadi")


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
        elif self.path in ("/a", "/b", "/c", "/d"):
            status, headers, body = PLAIN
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
    assert "So'rovlar: 11/150 · TO'LIQ" in out                       # 2 + v0 + xato + 5 + A1×2
    assert "SECRETVALUE" not in out and "MAXFIY-TANA" not in out

    # A1 — alohida NUQSONLAR bo'limida (A0 xulosalari va T_cov(page) dan keyin), CWE bilan
    lines = out.splitlines()
    heading = lines.index("NUQSONLAR (A1 — P/E/T va T_cov(page) ga kirmaydi)")
    assert heading > next(i for i, l in enumerate(lines) if l.startswith("T_cov(page)"))
    assert lines[heading + 1] == "NUQSON  a1.1 e'lon qilingan HTTP metodlari [CWE-650]"
    assert "e'lon qilingan: PUT, DELETE (CWE-650). Metodlar chaqirilmadi" in lines[heading + 2]
    assert "NUQSON  a1.2 CORS siyosati [CWE-942]" in lines[heading + 4:]
    assert "ixtiyoriy origin aks ettiriladi va Access-Control-Allow-Credentials: true" in out
    row = next(l for l in lines if " a1.1 " in l and l.startswith("javob"))
    assert "204 · Allow: GET, HEAD, OPTIONS, PUT, DELETE" in row

    # server ko'rgani: faqat tanasiz GET va BITTA OPTIONS; e'lon qilingan PUT/DELETE
    # chaqirilmagan; shaffof UA, payload'siz yo'llar
    methods = [m for m, *_ in stand.seen]
    assert len(stand.seen) == 11 and methods == ["GET"] * 9 + ["OPTIONS", "GET"]
    assert not {"PUT", "DELETE", "PATCH", "POST", "TRACE", "CONNECT"} & set(methods)
    assert {ua for *_, ua, _ in stand.seen} == {tr.USER_AGENT}
    assert {n for *_, n in stand.seen} == {None}                     # so'rov tanasi yo'q
    inner = [p for _, h, p, *_ in stand.seen[4:9]]
    assert inner == ["/a", "/b", "/login", "/c", "/d"]               # query/fragment/statik yo'q
    assert [(h, p) for _, h, p, *_ in stand.seen[9:]] == [("example.uz", "/")] * 2   # A1 — v0 ga
    assert stand.seen[2][1:3] == ("example.uz", "/") and stand.seen[3][2].startswith("/sergak-")
    assert f"{base}/b" in out and "utm" not in out and "evil.example" not in out


def test_stand_json(stand, capsys):
    assert main(argv(stand, "--json")) == 0
    out, _ = capsys.readouterr()
    doc = json.loads(out)
    assert "SECRETVALUE" not in out and "MAXFIY-TANA" not in out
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
    assert doc["complete"] is True and doc["active"]["budget"]["used"] == 11
    assert [p["method"] for p in doc["active"]["probes"]] == ["GET"] * 9 + ["OPTIONS", "GET"]
    # A1 — alohida kalitda; A0 findings va coverage o'zgarmagan (AD-9)
    assert [f["check_id"] for f in doc["findings"]] == [
        "a0_1_header_consistency", "a0_2_inner_page_headers", "a0_3_error_page_headers",
        "a0_4_deep_https_redirect", "a0_5_cookie_consistency"]
    assert [(f["check_id"], f["status"], f["quality"], f["cwe"], f["phase"])
            for f in doc["a1_findings"]] == [
        ("a1_1_http_methods", "misconfigured", 0.0, "CWE-650", "active"),
        ("a1_2_cors", "misconfigured", 0.0, "CWE-942", "active")]
    assert all(set(f["probe_ids"]) <= journal for f in doc["a1_findings"])
    assert doc["survey"]["options"]["allow"] == ["GET", "HEAD", "OPTIONS", "PUT", "DELETE"]
    assert doc["survey"]["cors"]["acao"] == ["https://probe.sergak.invalid"]
    assert (doc["rules_version"], doc["active_rules_version"]) == ("rules-v2.3.1",
                                                                  "active-rules-v1")
    assert "a1" not in json.dumps(cov) and set(cov["c"]) == {
        "csp", "clickjacking", "xcto", "referrer", "permissions", "coop", "hsts"}
