"""ActiveTransport + standart connector: FAQAT 127.0.0.1 dagi vaqtinchalik sinov
serveri bilan. Tashqi manzilga hech qachon chiqilmaydi (conftest: loopback
IP-literaldan boshqa har qanday ulanish yoki DNS so'rovi testni yiqitadi).

Asosiy isbot: example.uz 127.0.0.1 ga mahkamlangan — transport host nomini
qayta resolve qilmaydi, faqat mahkamlangan IP'ga ulanadi; Host header va TLS
SNI esa host nomi bilan."""
import datetime
import http.server
import json
import socket
import socketserver
import ssl
import threading
import time

import pytest

from sergak_active import transport as tr
from sergak_active.scope import Scope, ScopeGate
from sergak_active.transport import ActiveTransport

from conftest import FakeClock, FakeResolver


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", headers=()):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        self.server.seen.append({"method": self.command, "path": self.path,
                                 "headers": dict(self.headers.items())})
        if self.path == "/big":
            self._send(200, b"x" * 300_000)
        elif self.path == "/redir":
            self._send(302, headers=[("Location", "/final?from=redir")])
        elif self.path == "/out":
            self._send(302, headers=[("Location", "http://evil.example/steal")])
        elif self.path == "/slow":
            time.sleep(1.0)
            self._send(200, b"late")
        elif self.path == "/drip":                       # har bo'lak tez, jami sekin
            self.send_response(200)
            self.send_header("Content-Length", "20")
            self.end_headers()
            try:
                for _ in range(20):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.1)
            except OSError:
                pass
        elif self.path == "/busy":
            self._send(429, b"sekinroq", [("Retry-After", "2")])
        else:
            self._send(200, b"salom " + self.path.encode())

    do_HEAD = do_GET

    def do_POST(self):                                    # hech qachon chaqirilmasligi kerak
        self.server.seen.append({"method": "POST", "path": self.path, "headers": {}})
        self._send(200, b"")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, tls_context=None):
        self.seen = []
        self.tls_context = tls_context
        super().__init__(("127.0.0.1", 0), Handler)

    def get_request(self):
        sock, addr = super().get_request()
        if self.tls_context is not None:
            sock = self.tls_context.wrap_socket(sock, server_side=True)
        return sock, addr

    def handle_error(self, request, client_address):
        pass                                             # uzilgan ulanishlar (kutilgan)


@pytest.fixture
def server():
    srv = Server()
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def transport_for(port, *, scope="example.uz", resolver=None, **kw):
    resolver = resolver or FakeResolver({"example.uz": ["127.0.0.1"]})
    gate = ScopeGate(Scope.parse(scope), resolver, allow_private=True)   # sinov stendi
    gate.start("example.uz")
    kw.setdefault("clock", FakeClock())                  # tezlik kutishi — soxta soatda
    return ActiveTransport(gate, allowed_ports=(port,), **kw), resolver


# --- DNS rebinding yopiq: faqat mahkamlangan IP ------------------------------

def test_connects_only_to_pinned_ip_and_never_resolves_host_name(server, monkeypatch):
    port = server.server_address[1]
    lookups, connects = [], []
    real_getaddrinfo, real_connect = socket.getaddrinfo, socket.socket.connect

    def getaddrinfo(host, *a, **k):
        lookups.append(host)
        return real_getaddrinfo(host, *a, **k)

    def connect(self, addr):
        connects.append(addr[:2])
        return real_connect(self, addr)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", connect)

    t, resolver = transport_for(port)
    assert resolver.calls == ["example.uz"]              # skan boshida bir marta
    url = f"http://example.uz:{port}/hello?x=1"
    ex = t.get(url)
    assert ex.measured and ex.status == 200 and ex.body == b"salom /hello?x=1"

    # DNS "o'zgardi" (rebinding): resolver endi boshqa manzil beradi
    resolver.answers["example.uz"] = ["10.6.6.6"]
    assert t.get(url).measured and t.head(url).measured

    assert connects == [("127.0.0.1", port)] * 3         # faqat mahkamlangan IP:port
    assert lookups == ["127.0.0.1"] * 3                  # IP-literal; host nomi — hech qachon
    assert "example.uz" not in lookups
    assert resolver.calls == ["example.uz"]              # resolver qayta chaqirilmagan
    assert [p["ip"] for p in t.probes] == ["127.0.0.1"] * 3

    seen = server.seen
    assert [s["method"] for s in seen] == ["GET", "GET", "HEAD"]
    assert all(s["headers"]["Host"] == f"example.uz:{port}" for s in seen)
    assert all(s["headers"]["User-Agent"] == tr.USER_AGENT for s in seen)
    assert seen[0]["headers"]["Accept-Encoding"] == "identity"
    assert seen[0]["headers"]["Connection"] == "close"


def test_unpinned_host_name_cannot_be_reached(server):
    """Scope'dan tashqari nom 127.0.0.1 ga ko'rsatsa ham so'rov ketmaydi."""
    port = server.server_address[1]
    t, resolver = transport_for(port, resolver=FakeResolver({"example.uz": ["127.0.0.1"],
                                                             "evil.example": ["127.0.0.1"]}))
    ex = t.get(f"http://evil.example:{port}/")
    assert ex.outcome == "out_of_scope" and server.seen == []
    assert resolver.calls == ["example.uz"]


# --- haqiqiy HTTP ustida: tana, redirect, timeout ----------------------------

def test_body_limit_64_kb_over_real_socket(server):
    port = server.server_address[1]
    t, _ = transport_for(port)
    ex = t.get(f"http://example.uz:{port}/big")
    assert ex.measured and len(ex.body) == 64 * 1024 and ex.truncated is True
    assert t.probes[0]["bytes"] == 65536 and t.probes[0]["truncated"] is True
    small = t.get(f"http://example.uz:{port}/small")
    assert small.truncated is False and small.body == b"salom /small"


def test_head_has_no_body(server):
    port = server.server_address[1]
    t, _ = transport_for(port)
    ex = t.head(f"http://example.uz:{port}/x")
    assert ex.measured and ex.body == b"" and ex.header("content-length") == "8"


def test_manual_redirect_inside_scope(server):
    port = server.server_address[1]
    t, _ = transport_for(port)
    f = t.fetch("GET", f"http://example.uz:{port}/redir")
    assert f.measured and f.final.body == b"salom /final?from=redir"
    assert [s["path"] for s in server.seen] == ["/redir", "/final?from=redir"]
    single = t.get(f"http://example.uz:{port}/redir")
    assert single.status == 302 and len(server.seen) == 3        # request() kuzatmaydi


def test_redirect_out_of_scope_is_not_followed(server):
    port = server.server_address[1]
    t, _ = transport_for(port)
    f = t.fetch("GET", f"http://example.uz:{port}/out")
    assert (f.outcome, f.measured) == ("out_of_scope", False)
    assert [s["path"] for s in server.seen] == ["/out"]          # tashqariga hech narsa ketmagan
    assert t.probes[-1]["sent"] is False and t.probes[-1]["host"] == "evil.example"


def test_timeout_on_slow_server(server):
    port = server.server_address[1]
    t, _ = transport_for(port, timeout=0.2)
    began = time.monotonic()
    ex = t.get(f"http://example.uz:{port}/slow")
    assert time.monotonic() - began < 0.9
    assert (ex.outcome, ex.measured) == ("timeout", False) and t.stopped is None


def test_total_deadline_is_checked_between_reads(server):
    port = server.server_address[1]
    t, _ = transport_for(port, timeout=0.35)             # har bo'lak 0.1 s — o'qish timeout'i yo'q
    began = time.monotonic()
    ex = t.get(f"http://example.uz:{port}/drip")
    assert time.monotonic() - began < 1.5
    assert (ex.outcome, ex.measured) == ("timeout", False) and "umumiy muddat" in ex.error


def test_connection_refused_is_measurement_error():
    with socket.socket() as s:                           # bo'sh port topamiz, keyin yopamiz
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    t, _ = transport_for(port)
    ex = t.get(f"http://example.uz:{port}/")
    assert (ex.outcome, ex.measured) == ("error", False) and "ConnectionRefusedError" in ex.error


def test_retry_after_and_rate_with_real_server(server):
    port = server.server_address[1]
    clock = FakeClock()
    t, _ = transport_for(port, clock=clock)
    ex = t.get(f"http://example.uz:{port}/busy")         # doim 429, Retry-After: 2
    assert (ex.outcome, ex.status) == ("throttled", 429) and t.stopped == "throttled"
    assert len(server.seen) == 3 and clock.sleeps == [2.0, 2.0]
    assert t.evidence().budget["used"] == 3


def test_non_get_method_never_reaches_server(server):
    port = server.server_address[1]
    t, _ = transport_for(port)
    with pytest.raises(ValueError):
        t.request("POST", f"http://example.uz:{port}/")
    assert server.seen == []


def test_real_rate_limit_with_system_clock(server):
    port = server.server_address[1]
    t, _ = transport_for(port, clock=None, rate=5)       # haqiqiy soat: 5 so'rov/s
    began = time.monotonic()
    for _ in range(3):
        assert t.get(f"http://example.uz:{port}/").measured
    assert time.monotonic() - began >= 0.39              # 2 ta oraliq × 0.2 s


# --- TLS: SNI va sertifikat host nomi bilan, ulanish IP'ga --------------------

def make_cert(tmp_path, name):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path


@pytest.fixture
def tls_server(tmp_path):
    cert_path, key_path = make_cert(tmp_path, "example.uz")
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert_path, key_path)
    sni = []
    server_ctx.sni_callback = lambda sock, name, ctx: sni.append(name)
    srv = Server(server_ctx)
    srv.sni = sni
    srv.client_ctx = ssl.create_default_context(cafile=str(cert_path))
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def test_tls_sni_and_certificate_use_host_name_while_connecting_to_ip(tls_server):
    port = tls_server.server_address[1]
    t, _ = transport_for(port, ssl_context=tls_server.client_ctx)
    ex = t.get(f"https://example.uz:{port}/secure")
    assert ex.measured and ex.status == 200 and ex.body == b"salom /secure"
    assert tls_server.sni == ["example.uz"]              # SNI — host nomi, IP emas
    assert t.probes[0]["ip"] == "127.0.0.1"
    assert tls_server.seen[0]["headers"]["Host"] == f"example.uz:{port}"


def test_certificate_for_other_name_is_tls_error_not_a_finding(tls_server):
    """www.example.uz ham 127.0.0.1 ga mahkamlangan, lekin sertifikat example.uz uchun:
    tekshiruv host nomi bo'yicha — tls_error, tekshiruvsiz qayta urinish yo'q."""
    port = tls_server.server_address[1]
    resolver = FakeResolver({"example.uz": ["127.0.0.1"], "www.example.uz": ["127.0.0.1"]})
    t, _ = transport_for(port, scope="example.uz,www.example.uz", resolver=resolver,
                         ssl_context=tls_server.client_ctx)
    ex = t.get(f"https://www.example.uz:{port}/")
    assert (ex.outcome, ex.measured, ex.status) == ("tls_error", False, None)
    assert tls_server.seen == [] and len(t.probes) == 1 and t.used == 1


def test_untrusted_certificate_is_tls_error(tls_server):
    port = tls_server.server_address[1]
    t, _ = transport_for(port)                           # standart ishonch ombori (certifi)
    ex = t.get(f"https://example.uz:{port}/")
    assert (ex.outcome, ex.measured) == ("tls_error", False) and tls_server.seen == []


def test_probe_journal_is_json_and_has_no_content(server):
    port = server.server_address[1]
    t, _ = transport_for(port)
    t.get(f"http://example.uz:{port}/page")
    text = json.dumps(t.evidence().probes)
    assert "salom" not in text and "Content-Length" not in text
