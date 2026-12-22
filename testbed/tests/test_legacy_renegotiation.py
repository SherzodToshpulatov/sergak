"""rules-v2.4 legacy-renegotiation path against a real TLS server (DECISIONS 103).

The unit tests (tests/test_rules_v24.py) simulate the OpenSSL error. Here a local
TLS 1.2 server built with tlslite-ng (pure Python, test-only dependency) ignores the
client's RFC 5746 signal: the ClientHello's renegotiation_info extension and the
TLS_EMPTY_RENEGOTIATION_INFO_SCSV are hidden from the server, so the ServerHello
carries no renegotiation_info — exactly what an unpatched server sends. Python's
OpenSSL 3 client then fails with UNSAFE_LEGACY_RENEGOTIATION_DISABLED, which the
first test asserts, so the stand reproduces the real condition rather than a mock.

Loopback only (127.0.0.1); no Docker, no outside network. Needs tlslite-ng; skipped
if missing unless TESTBED_REQUIRE_TLSLITE is set (CI sets it)."""
from __future__ import annotations

import datetime
import socket
import ssl
import threading

import pytest

from conftest import require_or_skip

tlslite = require_or_skip("tlslite", "TESTBED_REQUIRE_TLSLITE")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from sergak.checks.base import Status  # noqa: E402
from sergak.checks.headers import XFrameOptionsCheck  # noqa: E402
from sergak.checks.transport import (LEGACY_RENEGOTIATION_ISSUE,  # noqa: E402
                                     LEGACY_RENEGOTIATION_Q, TLSProtocolCheck)
from sergak.collectors import http  # noqa: E402
from sergak.collectors import tls as tlscol  # noqa: E402

HOST = "localhost"
RESPONSE = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n"
            b"X-Frame-Options: DENY\r\nConnection: close\r\n\r\nok")


def _certificate():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    return cert_pem, key_pem


def _hide_rfc5746_signal(monkeypatch):
    """Make the tlslite-ng server behave like a pre-RFC 5746 server."""
    from tlslite.constants import CipherSuite, ExtensionType
    from tlslite.messages import ClientHello

    get_ext, parse = ClientHello.getExtension, ClientHello.parse

    def get_extension(self, ext_type):
        return None if ext_type == ExtensionType.renegotiation_info else get_ext(self, ext_type)

    def parse_without_scsv(self, parser):
        result = parse(self, parser)
        self.cipher_suites = [c for c in self.cipher_suites
                              if c != CipherSuite.TLS_EMPTY_RENEGOTIATION_INFO_SCSV]
        return result

    monkeypatch.setattr(ClientHello, "getExtension", get_extension)
    monkeypatch.setattr(ClientHello, "parse", parse_without_scsv)


@pytest.fixture
def legacy_server(monkeypatch, tmp_path):
    _hide_rfc5746_signal(monkeypatch)
    cert_pem, key_pem = _certificate()
    chain = tlslite.X509CertChain()
    chain.parsePemList(cert_pem)
    key = tlslite.parsePEMKey(key_pem, private=True)
    settings = tlslite.HandshakeSettings()
    settings.maxVersion = (3, 3)              # TLS 1.2: RFC 5746 does not apply to TLS 1.3

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                sock, _ = srv.accept()
            except (TimeoutError, OSError):
                continue
            sock.settimeout(10)
            try:
                conn = tlslite.TLSConnection(sock)
                conn.handshakeServer(certChain=chain, privateKey=key, settings=settings)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                conn.send(RESPONSE)
                conn.close()
            except Exception:  # noqa: BLE001  client aborted the handshake (expected)
                sock.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    # Trust the self-signed certificate in both collectors (they read certifi.where()),
    # so the legacy retry is exercised on the verified path.
    bundle = tmp_path / "ca.pem"
    bundle.write_text(cert_pem)
    import certifi
    monkeypatch.setattr(certifi, "where", lambda: str(bundle))
    monkeypatch.setattr(http.socket, "getaddrinfo", _ipv4_only(socket.getaddrinfo))
    yield srv.getsockname()[1]
    stop.set()
    thread.join(timeout=2)
    srv.close()


def _ipv4_only(getaddrinfo):
    def resolve(host, *args, **kwargs):
        return [a for a in getaddrinfo(host, *args, **kwargs) if a[0] == socket.AF_INET]
    return resolve


def test_server_reproduces_unsafe_legacy_renegotiation(legacy_server):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    assert not ctx.options & getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)   # 3.10/3.11: OpenSSL qiymati
    with pytest.raises(ssl.SSLError) as e:
        with socket.create_connection(("127.0.0.1", legacy_server), timeout=10) as sock:
            ctx.wrap_socket(sock, server_hostname=HOST)
    assert e.value.reason == "UNSAFE_LEGACY_RENEGOTIATION_DISABLED"


def test_http_collector_retries_once_and_reads_headers(legacy_server):
    url = f"https://{HOST}:{legacy_server}/"
    evidence = http.collect(url, block_private=False, timeout=10)
    assert evidence.status_code == 200 and evidence.http_tls_verified is True
    assert [(r.verified, r.tls_legacy, r.status_code) for r in evidence.requests] == [
        (True, False, None),                 # ordinary attempt: unsafe legacy renegotiation
        (True, True, 200),                   # the single legacy retry, certificate verified
    ]
    assert "UNSAFE_LEGACY_RENEGOTIATION_DISABLED" in evidence.requests[0].error
    assert evidence.to_dict()["requests"][1]["tls_legacy"] is True
    xfo = XFrameOptionsCheck().run(evidence)
    assert (xfo.status, xfo.quality, xfo.observed) == (Status.OK, 1.0, ["DENY"])


def test_tls_collector_flags_legacy_and_caps_protocol(legacy_server):
    data, log = tlscol.collect(f"https://{HOST}:{legacy_server}/", block_private=False,
                               timeout=10)
    assert data["legacy_renegotiation"] is True and data["verified"] is True
    assert data["protocol"] == "TLSv1.2"
    assert [(r.tls_legacy, bool(r.error)) for r in log] == [(False, True), (True, False)]
    evidence = http.collect(f"https://{HOST}:{legacy_server}/", block_private=False, timeout=10)
    evidence.tls = data
    f = TLSProtocolCheck().run(evidence)
    assert f.quality <= LEGACY_RENEGOTIATION_Q and LEGACY_RENEGOTIATION_ISSUE in f.issues
