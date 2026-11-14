"""Uchidan-uchigacha: `sergak active` -> 127.0.0.1 dagi vaqtinchalik sayt.

Haqiqiy yo'l to'liq: yadro CLI -> plagin -> ScopeGate -> ActiveTransport ->
standart connector (haqiqiy soket) -> A0 oilasi -> jadval / --json. Faqat tizim
resolver'i almashtirilgan (example.uz, www.example.uz -> 127.0.0.1): tashqi
tarmoqqa chiqilmaydi (conftest: loopback IP-literaldan boshqa hammasi taqiqlangan)."""
import http.server
import json
import socketserver
import threading

import pytest

from sergak.cli import main
from sergak_active import cli, rules, transport as tr

from conftest import GOOD_HEADERS, without


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        host = self.headers.get("Host", "").split(":")[0]
        self.server.seen.append((self.command, host, self.path, self.headers.get("User-Agent")))
        status, headers, body = self.server.sites.get(host, (404, [], b"yo'q"))
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self):
        self.seen, self.sites = [], {}
        super().__init__(("127.0.0.1", 0), Handler)

    def handle_error(self, request, client_address):
        pass


@pytest.fixture
def site(monkeypatch):
    srv = Server()
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    resolved = []
    monkeypatch.setattr(cli, "system_resolver",
                        lambda host: resolved.append(host) or ["127.0.0.1"])
    srv.resolved = resolved
    srv.port = srv.server_address[1]
    yield srv
    srv.shutdown()
    srv.server_close()


def argv(site, *extra, scope="example.uz,www.example.uz"):
    return ["active", f"http://example.uz:{site.port}/some/page", "--scope", scope,
            "--allow-private", "--i-understand", "--rate", "5", *extra]


def test_end_to_end_table(site, capsys):
    page = (200, GOOD_HEADERS, b"<html>salom</html>")
    site.sites = {"example.uz": page, "www.example.uz": page}
    assert main(argv(site)) == 0
    out, err = capsys.readouterr()
    assert "mahkamlandi: example.uz -> 127.0.0.1" in out
    assert f"sahifa       a0.1   http://example.uz:{site.port}/" in out
    assert "PASS  a0.1 header izchilligi: 2 ta variant bir xil (q = 1)" in out
    assert "PASS  a0.3 xato sahifa header'lari (q = 1)" in out
    assert "T_cov(page) = 0" in out and "ko'lam: faqat sahifa nazoratlari" in out
    assert "So'rovlar: 22/150 · TO'LIQ" in out
    # server ko'rgani: A0.1 — 2 ta GET ("/"), keyin v0 va xato sahifa, A1.2 ning Origin'li
    # GET'i (A1.1 ning OPTIONS'iga bu server 501 beradi — do_OPTIONS yo'q), so'ng A1.5 (/%ff)
    # va A1.3 ning 15 yo'li; Host — host nomi, UA — shaffof. Bu server har yo'lga bir xil
    # HTML sahifa beradi: fayl imzolari mos kelmaydi — soxta topilma yo'q.
    assert "TOZA  a1.3 ochiq qolgan xizmat fayllari [CWE-538]" in out and "OCHIQ" not in out
    assert "TOZA  a1.5 batafsil xato xabarlari [CWE-209]" in out
    assert [p for _, _, p, _ in site.seen[5:]] == ["/%ff"] + [
        path for path, *_ in rules.EXPOSED_FILES + rules.POSITIVE_FILES]
    assert "TAALLUQLI EMAS  a1.1" in out and "HTTP 501: server OPTIONS ni qo'llamaydi" in out
    assert "TOZA  a1.2 CORS siyosati [CWE-942]" in out
    assert site.seen[4][:3] == ("GET", "example.uz", "/")
    assert [(m, h, p) for m, h, p, _ in site.seen[:3]] == [
        ("GET", "example.uz", "/"), ("GET", "www.example.uz", "/"), ("GET", "example.uz", "/")]
    method, host, path, _ = site.seen[3]
    assert (method, host) == ("GET", "example.uz") and len(site.seen) == 21
    assert path.startswith("/sergak-") and len(path) == len("/sergak-") + 16
    assert int(path[len("/sergak-"):], 16) >= 0                 # 16 hex, payload emas
    assert {ua for *_, ua in site.seen} == {tr.USER_AGENT}
    assert tr.USER_AGENT.endswith("(+https://sergak.dev/scanner)")
    assert sorted(site.resolved) == ["example.uz", "www.example.uz"]     # har biri bir marta


def test_end_to_end_json_fail(site, capsys):
    site.sites = {"example.uz": (200, GOOD_HEADERS, b"<html>"),
                  "www.example.uz": (200, without(GOOD_HEADERS, "Content-Security-Policy",
                                                  "X-Content-Type-Options"), b"<html>")}
    assert main(argv(site, "--json")) == 0
    out, err = capsys.readouterr()
    doc = json.loads(out)
    assert "plagin topildi" in err
    f = doc["findings"][0]
    assert (f["status"], f["quality"], f["phase"]) == ("misconfigured", 0.6, "active")
    assert [i.split(" ")[0] for i in f["issues"]] == ["csp", "xcto"]
    assert f["probe_ids"] == [p["id"] for p in doc["active"]["probes"]][:2] == ["p0001", "p0002"]
    assert doc["complete"] is True and doc["active"]["budget"]["used"] == 22
    assert [p["method"] for p in doc["active"]["probes"]] == ["GET"] * 4 + ["OPTIONS"] + [
        "GET"] * 17
    assert doc["active"]["probes"][5]["origin"] == "https://probe.sergak.invalid"
    assert [(f["check_id"], f["status"]) for f in doc["a1_findings"]] == [
        ("a1_1_http_methods", "not_applicable"), ("a1_2_cors", "ok"),
        ("a1_3_exposed_files", "ok"), ("a1_4_directory_listing", "not_applicable"),
        ("a1_5_verbose_errors", "ok")]
    assert doc["coverage"]["scope"] == "page_controls"
    assert doc["active"]["scope"]["pinned"] == {"example.uz": "127.0.0.1",
                                                "www.example.uz": "127.0.0.1"}
    probe = doc["active"]["probes"][0]
    assert (probe["ip"], probe["port"], probe["status"], probe["sent"]) == (
        "127.0.0.1", site.port, 200, True)
    assert "salom" not in out


def test_end_to_end_redirect_and_missing_www(site, capsys):
    """www boshqa (scope'dan tashqari) saytga yo'naltiradi: kuzatilmaydi; A0.1 o'lchanmadi,
    qolgan check'lar apex sahifasidan natija beradi — natija bor, skan to'liq emas (kod 4)."""
    site.sites = {"example.uz": (200, GOOD_HEADERS, b"<html>"),
                  "www.example.uz": (302, [("Location", "http://evil.example/")], b"")}
    assert main(argv(site)) == 4
    out, err = capsys.readouterr()
    assert "TO'LIQ EMAS" in out and "skan TO'LIQ EMAS" in err
    assert "(scope'dan TASHQARI): kuzatilmadi" in out and "O'LCHANMADI  a0.1" in out
    assert "PASS  a0.3" in out
    assert len(site.seen) == 21 and {h for _, h, _, _ in site.seen} == {"example.uz",
                                                                      "www.example.uz"}


def test_end_to_end_private_address_needs_flag(site, capsys):
    a = [x for x in argv(site) if x != "--allow-private"]
    assert main(a) == 2
    err = capsys.readouterr().err
    assert "ichki tarmoq manzili bloklandi: example.uz -> 127.0.0.1" in err
    assert "--allow-private qo'shing" in err and site.seen == []


def test_end_to_end_ip_target_like_help_example(site, capsys):
    site.sites = {"127.0.0.1": (200, GOOD_HEADERS, b"<html>")}
    code = main(["active", f"http://127.0.0.1:{site.port}", "--scope", "127.0.0.1",
                 "--allow-private", "--i-understand"])
    out, _ = capsys.readouterr()
    assert code == 0 and "TAALLUQLI EMAS  a0.1" in out and site.resolved == []
    assert len(site.seen) == 20
