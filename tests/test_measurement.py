"""O'lchash xatosi xavfsizlik xatosi sifatida baholanmaydi.

Vaqtinchalik tarmoq xatosida bitta qayta urinish; qayta urinish ham
muvaffaqiyatsiz bo'lsa — NOT_MEASURED, Report.complete = False, research
hovuziga yozilmaydi. Tarmoqsiz: MockTransport, soxta handshake va resolver.
"""
import json
import socket
import ssl
from functools import partial

import dns.exception
import dns.resolver
import httpx
import pytest

from sergak import research
from sergak.checks.base import Status
from sergak.checks.email import DMARCCheck
from sergak.checks.headers import HSTSCheck
from sergak.checks.transport import CAACheck, TLSCertificateCheck, TLSProtocolCheck
from sergak.cli import _print_report, main
from sergak.collectors import dnsrec, http, retry, tls as tlscol
from sergak.engine import Engine
from sergak.evidence import Evidence

# --- Vaqtinchalik xatoni aniqlash --------------------------------------------


def _wrapped(outer, inner):
    try:
        raise inner
    except type(inner) as e:
        try:
            raise outer from e
        except type(outer) as o:
            return o


def _contexted(outer, inner):
    """httpcore kabi: asl xato __context__ da (raise ... from siz)."""
    try:
        try:
            raise inner
        except type(inner):
            raise outer
    except type(outer) as o:
        return o


def _suppressed(outer, inner):
    """httpcore'ning haqiqiy shakli: __context__ + __suppress_context__."""
    try:
        try:
            raise inner
        except type(inner):
            raise outer from None
    except type(outer) as o:
        return o


def _cert_err():
    e = ssl.SSLCertVerificationError(1, "certificate verify failed")
    e.verify_code, e.verify_message = 10, "certificate has expired"
    return e


@pytest.mark.parametrize("exc,transient", [
    (ConnectionResetError(104, "Connection reset by peer"), True),
    (TimeoutError("timed out"), True),
    (ssl.SSLEOFError(8, "EOF occurred in violation of protocol"), True),
    (httpx.ReadTimeout("timeout"), True),
    (httpx.RemoteProtocolError("server disconnected"), True),
    (_wrapped(httpx.ConnectError("reset"), ConnectionResetError(104, "reset")), True),
    (_contexted(httpx.ConnectError("reset"), ConnectionResetError(104, "reset")), True),
    (_suppressed(httpx.ConnectError("reset"), ConnectionResetError(104, "reset")), True),
    (dns.exception.Timeout(), True),
    (dns.resolver.NoNameservers(), True),
    # Saytning holati yoki doimiy xato — qayta urinish yo'q:
    (_cert_err(), False),
    (_wrapped(httpx.ConnectError("cert"), _cert_err()), False),
    (_contexted(httpx.ConnectError("cert"), _cert_err()), False),
    (_suppressed(httpx.ConnectError("cert"), _cert_err()), False),
    (ConnectionRefusedError(111, "Connection refused"), False),
    (ssl.SSLError(1, "[SSL: UNSUPPORTED_PROTOCOL]"), False),
    (dns.resolver.NXDOMAIN(), False),
    (ValueError("x"), False),
])
def test_is_transient(exc, transient):
    assert retry.is_transient(exc) is transient


# --- HTTP kollektori ---------------------------------------------------------

class Flaky:
    """URL bo'yicha: birinchi `fails` ta urinishda vaqtinchalik xato."""

    def __init__(self, fails=1, exc=lambda r: httpx.ReadTimeout("timeout", request=r)):
        self.fails, self.exc, self.calls = fails, exc, []

    def __call__(self, verify, request):
        self.calls.append((str(request.url), verify))
        n = sum(1 for u, v in self.calls if u == str(request.url) and v == verify)
        if verify and request.url.host == "bad.uz":
            try:
                raise _cert_err()
            except ssl.SSLCertVerificationError as e:
                raise httpx.ConnectError("cert", request=request) from e
        if n <= self.fails:
            raise self.exc(request)
        return httpx.Response(200, headers={"Strict-Transport-Security": "max-age=31536000"})


@pytest.fixture
def mock(monkeypatch):
    checked = []

    def install(handler):
        monkeypatch.setattr(http, "_client", lambda verify, timeout: httpx.Client(
            transport=httpx.MockTransport(partial(handler, verify)), follow_redirects=False))
        monkeypatch.setattr(http.netguard, "check_url", checked.append)
        return checked
    return install


def test_http_transient_error_then_success(mock):
    h = Flaky(fails=1)
    checked = mock(h)
    e = http.collect("https://ok.uz/")
    assert e.status_code == 200 and e.http_tls_verified
    assert [(r.url, r.status_code, r.error is not None) for r in e.requests] == [
        ("https://ok.uz/", None, True), ("https://ok.uz/", 200, False)]
    assert "ReadTimeout" in e.requests[0].error
    assert checked == ["https://ok.uz/"] * 2              # netguard har bir urinishdan oldin


def test_http_reset_wrapped_in_connect_error_is_retried(mock):
    def reset(r):
        return _wrapped(httpx.ConnectError("reset", request=r),
                        ConnectionResetError(104, "Connection reset by peer"))
    mock(Flaky(fails=1, exc=reset))
    assert http.collect("https://ok.uz/").status_code == 200


def test_http_two_transient_failures_abort_scan(mock):
    h = Flaky(fails=2)
    mock(h)
    with pytest.raises(httpx.ReadTimeout):               # HTTP majburiy: sahifa yo'q
        http.collect("https://ok.uz/")
    assert len(h.calls) == 2                              # faqat bitta qayta urinish


def test_http_certificate_error_not_retried_but_unverified_retry_is(mock):
    h = Flaky(fails=1)
    mock(h)
    e = http.collect("https://bad.uz/")
    assert [(r.verified, r.status_code, bool(r.error)) for r in e.requests] == [
        (True, None, True),                               # sertifikat xatosi — bir marta
        (False, None, True),                              # tekshiruvsiz: vaqtinchalik xato
        (False, 200, False),                              # tekshiruvsiz: qayta urinish
    ]
    assert e.http_tls_verified is False and len(e.tls_errors) == 1


def test_http_non_transient_error_not_retried(mock):
    h = Flaky(fails=5, exc=lambda r: httpx.ConnectError("refused", request=r))
    mock(h)
    with pytest.raises(httpx.ConnectError):
        http.collect("https://ok.uz/")
    assert len(h.calls) == 1


# --- TLS kollektori ----------------------------------------------------------

def _der():
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "t.uz")])
    issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "R11")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer)
            .public_key(key.public_key()).serial_number(7)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


DER = _der()


def fake_tls(monkeypatch, plan):
    """plan: har bir handshake uchun istisno yoki None (muvaffaqiyat)."""
    plan, calls = list(plan), []

    def handshake(host, port, ctx, timeout):
        calls.append(ctx.verify_mode == ssl.CERT_REQUIRED)
        step = plan.pop(0)
        if step is not None:
            raise step
        return {"protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256",
                "cipher_bits": 128, "der": DER}
    monkeypatch.setattr(tlscol, "_handshake", handshake)
    return calls


def test_tls_reset_then_success(monkeypatch):
    calls = fake_tls(monkeypatch, [ConnectionResetError(104, "reset"), None])
    data, log = tlscol.collect("https://t.uz/", block_private=False)
    assert data["verified"] is True and "error" not in data
    assert calls == [True, True]
    assert [bool(r.error) for r in log] == [True, False]
    assert TLSCertificateCheck().run(ev(tls=data)).status == Status.OK


@pytest.mark.parametrize("exc", [ConnectionResetError(104, "reset"), TimeoutError("t"),
                                 ssl.SSLEOFError(8, "EOF")])
def test_tls_two_transient_failures_not_measured(monkeypatch, exc):
    fake_tls(monkeypatch, [exc, exc])
    data, log = tlscol.collect("https://t.uz/", block_private=False)
    assert "error" in data and "handshake_error" not in data
    assert len(log) == 2 and all(r.error for r in log)
    for check in (TLSCertificateCheck(), TLSProtocolCheck()):
        assert check.run(ev(tls=data)).status == Status.NOT_MEASURED


def test_tls_certificate_error_not_retried(monkeypatch):
    calls = fake_tls(monkeypatch, [_cert_err(), None])
    data, log = tlscol.collect("https://t.uz/", block_private=False)
    assert calls == [True, False]                         # tekshiruvli bir marta, keyin tekshiruvsiz
    assert data["verify_code"] == 10 and data["issuer"] == "CN=R11"


def test_tls_unverified_handshake_retried(monkeypatch):
    calls = fake_tls(monkeypatch, [_cert_err(), ConnectionResetError(104, "r"), None])
    data, log = tlscol.collect("https://t.uz/", block_private=False)
    assert calls == [True, False, False] and data["issuer"] == "CN=R11"
    assert [(r.verified, bool(r.error)) for r in log] == [(True, True), (False, True),
                                                          (False, False)]


# --- Check'lar: TLS kollektori o'lchay olmaganda -----------------------------

def ev(tls=None, dns=None, headers=(), **kw):
    return Evidence("https://t.uz/", "https://t.uz/", 200, list(headers), tls=tls, dns=dns,
                    redirect_chain=["https://t.uz/"], **kw)


HSTS = [("Strict-Transport-Security", "max-age=31536000")]
TLS_FAILED = {"host": "t.uz", "port": 443, "error": "ConnectionResetError: reset"}


def http_cert_error(code, msg):
    return dict(http_tls_verified=False, tls_errors=[{"url": "https://t.uz/", "code": code,
                                                 "error": msg}])


def test_tls_collector_failed_but_http_saw_expired_cert_is_measured():
    # Sertifikat xatosining o'zi HTTP dalilida isbotlangan: bu xavfsizlik holati.
    e = ev(tls=TLS_FAILED, headers=HSTS, **http_cert_error(10, "certificate has expired"))
    assert TLSCertificateCheck().run(e).quality == 0.0
    assert TLSCertificateCheck().run(e).status == Status.MISCONFIGURED
    assert HSTSCheck().run(e).quality == 0.0


def test_tls_collector_failed_with_no_issuer_is_not_measured():
    # Oraliq yo'qmi yoki ildiz noma'lummi — AIA'siz hal qilib bo'lmaydi.
    e = ev(tls=TLS_FAILED, headers=HSTS,
           **http_cert_error(20, "unable to get local issuer certificate"))
    assert TLSCertificateCheck().run(e).status == Status.NOT_MEASURED
    assert HSTSCheck().run(e).status == Status.NOT_MEASURED
    rep = Engine().analyze(e)
    assert not rep.complete
    assert {"tls_cert", "hsts"} <= {f.check_id for f in rep.not_measured}
    # v1 da HSTS "yo'q" deb hisoblanmaydi
    v1 = rep.scores["sergak-v1"]
    assert "hsts" in v1.not_measured and "hsts" not in v1.missing


def test_not_measured_excluded_from_denominator():
    base = dict(headers=HSTS, dns=None)
    measured = Engine().analyze(ev(tls={"host": "t.uz", "verified": True,
                                        "protocol": "TLSv1.3", "cipher": "AES_GCM",
                                        "issuer": "CN=R11"}, **base)).scores["sergak-v2"]
    failed = Engine().analyze(ev(tls=TLS_FAILED, **base)).scores["sergak-v2"]
    assert measured.layers["transport"].E == 100.0
    assert failed.layers["transport"] .E == 100.0          # faqat hsts qoladi, u ishlaydi
    assert set(failed.not_measured) >= {"tls_cert", "tls_protocol"}
    assert not (set(failed.not_measured) & set(failed.not_applicable))


# --- DNS ---------------------------------------------------------------------

A = [type("R", (), {"address": "203.0.113.5"})()]


class FlakyResolver:
    def __init__(self, answers, failures):
        self.answers, self.failures, self.asked = answers, dict(failures), []

    def resolve(self, name, rdtype):
        self.asked.append((name, rdtype))
        left = self.failures.get((name, rdtype), 0)
        if left:
            self.failures[(name, rdtype)] = left - 1
            raise dns.exception.Timeout()
        a = self.answers.get((name, rdtype))
        if a is None:
            raise dns.resolver.NXDOMAIN()
        return a


def test_dns_timeout_then_success():
    r = FlakyResolver({("t.uz", "A"): A}, {("t.uz", "A"): 1})
    data, log = dnsrec.collect("t.uz", resolver=r)
    assert data["reliable"] is True
    a_logs = [x for x in log if x.url == "dns:t.uz?type=A"]
    assert [bool(x.error) for x in a_logs] == [True, False]


def test_dns_nxdomain_not_retried():
    r = FlakyResolver({("t.uz", "A"): A}, {})
    dnsrec.collect("t.uz", resolver=r)
    assert r.asked.count(("t.uz", "TXT")) == 1             # "yozuv yo'q" — javob, xato emas


def test_dns_two_timeouts_not_measured():
    r = FlakyResolver({("t.uz", "A"): A}, {("_dmarc.t.uz", "TXT"): 2})
    data, log = dnsrec.collect("t.uz", resolver=r)
    assert data["dmarc"]["status"] == "error"
    assert r.asked.count(("_dmarc.t.uz", "TXT")) == 2
    assert DMARCCheck().run(ev(dns=data)).status == Status.NOT_MEASURED


# --- DMARC/CAA: meros (inherited_from) ---------------------------------------

def txt(s):
    return type("T", (), {"strings": [s.encode()]})()


def caa(tag, value):
    return type("C", (), {"flags": 0, "tag": tag.encode(), "value": value.encode()})()


def test_subdomain_uses_org_dmarc_sp_and_records_inherited_from():
    r = FlakyResolver({("my.gov.uz", "A"): A,
                       ("_dmarc.gov.uz", "TXT"): [txt("v=DMARC1; p=reject; sp=none")],
                       ("gov.uz", "CAA"): [caa("issue", "letsencrypt.org")]}, {})
    data, _ = dnsrec.collect("my.gov.uz", resolver=r)
    assert data["dmarc"]["inherited_from"] == "gov.uz"
    assert data["dmarc"]["records"] == ["v=DMARC1; p=reject; sp=none"]   # xom yozuv
    f = DMARCCheck().run(ev(dns=data))
    assert (f.status, f.quality) == (Status.MISCONFIGURED, 0.0)
    assert "sp=none" in f.issues[0] and "v=DMARC1; p=reject; sp=none" in f.observed[0]
    assert data["caa"]["inherited_from"] == "gov.uz"
    assert any("meros: gov.uz" in o for o in CAACheck().run(ev(dns=data)).observed)


def test_subdomain_without_sp_uses_p():
    r = FlakyResolver({("my.gov.uz", "A"): A,
                       ("_dmarc.gov.uz", "TXT"): [txt("v=DMARC1; p=reject")]}, {})
    data, _ = dnsrec.collect("my.gov.uz", resolver=r)
    assert DMARCCheck().run(ev(dns=data)).quality == 1.0


def test_own_record_has_no_inherited_from():
    r = FlakyResolver({("t.uz", "A"): A, ("_dmarc.t.uz", "TXT"): [txt("v=DMARC1; p=none")],
                       ("t.uz", "CAA"): [caa("issue", "x")]}, {})
    data, _ = dnsrec.collect("t.uz", resolver=r)
    assert data["dmarc"]["inherited_from"] is None and data["caa"]["inherited_from"] is None


# --- Report.complete, CLI va research ----------------------------------------

def incomplete_report(vantage="Toshkent"):
    return Engine().analyze(ev(tls=TLS_FAILED, headers=HSTS, vantage=vantage))


def test_report_complete_flag():
    rep = incomplete_report()
    assert rep.complete is False and rep.valid is True


def test_cli_warns_on_incomplete(capsys):
    _print_report(incomplete_report())
    out = capsys.readouterr().out
    assert "skan to'liq emas" in out and "[  ??  ]" in out and "tls_cert:" in out


def test_research_skips_incomplete(tmp_path, monkeypatch, capsys):
    pool = tmp_path / "pool.jsonl"
    with pytest.raises(research.IncompleteReport):
        research.append(incomplete_report(), pool)
    monkeypatch.setattr(Engine, "scan", lambda self, url, **kw: incomplete_report(kw["vantage"]))
    code = main(["passive", "https://t.uz", "--research", "--vantage", "Toshkent",
                 "--pool", str(pool)])
    assert code == 4 and not pool.exists()
    assert "yozilmadi" in capsys.readouterr().err


def test_request_log_error_roundtrip():
    e = ev(tls=TLS_FAILED)
    from sergak.evidence import RequestLog
    e.requests = [RequestLog("TLS", "tls://t.uz:443", None, error="ConnectionResetError")]
    e2 = Evidence.from_dict(json.loads(json.dumps(e.to_dict())))
    assert e2.requests[0].error == "ConnectionResetError"


def test_netguard_dns_failure_on_aia_is_network_error():
    try:
        try:
            raise socket.gaierror(-2, "Name or service not known")
        except socket.gaierror as g:
            raise tlscol.netguard.BlockedTarget("DNS topilmadi: ca.test") from g
    except tlscol.netguard.BlockedTarget as b:
        assert tlscol._aia_network_error(b) is True
    assert tlscol._aia_network_error(
        tlscol.netguard.BlockedTarget("ichki tarmoq manzili bloklandi")) is False


def test_no_dmarc_anywhere_has_no_inherited_from():
    r = FlakyResolver({("my.gov.uz", "A"): A}, {})
    data, _ = dnsrec.collect("my.gov.uz", resolver=r)
    assert ("_dmarc.gov.uz", "TXT") in r.asked                 # asosiy domen tekshirildi
    assert data["dmarc"]["status"] == "none"
    assert data["dmarc"]["inherited_from"] is None and data["dmarc"]["domain"] == "my.gov.uz"
    assert DMARCCheck().run(ev(dns=data)).status == Status.MISSING


def test_org_dmarc_query_error_is_not_measured():
    r = FlakyResolver({("my.gov.uz", "A"): A}, {("_dmarc.gov.uz", "TXT"): 2})
    data, _ = dnsrec.collect("my.gov.uz", resolver=r)
    assert data["dmarc"]["status"] == "error" and data["dmarc"]["inherited_from"] is None
    assert DMARCCheck().run(ev(dns=data)).status == Status.NOT_MEASURED
