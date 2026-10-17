"""Yaroqsiz sertifikat: skan to'xtamaydi, brauzer xatti-harakati modellashtiriladi.
Tarmoqsiz: HTTP — httpx.MockTransport, TLS — soxta handshake, AIA — soxta fetch."""
import datetime
import ssl
from functools import partial
from types import SimpleNamespace

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

from sergak.checks.base import Status
from sergak.checks.headers import HSTSCheck
from sergak.checks.transport import CHAIN_NOT_TRUSTED, TLSCertificateCheck
from sergak.collectors import http, tls as tlscol
from sergak.engine import Engine
from sergak.evidence import Evidence

HSTS_ISSUE = "TLS xatosi bor ulanishda brauzer HSTS'ni e'tiborsiz qoldiradi"

GOOD = [
    ("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-r4nd'"),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), geolocation=(self)"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Set-Cookie", "sid=x; Secure; HttpOnly; SameSite=Lax"),
]
TLS_BASE = {
    "host": "t.uz", "port": 443, "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256",
    "issuer": "CN=R11,O=Let's Encrypt,C=US", "subject": "CN=t.uz", "san": ["t.uz"],
    "not_before": "2025-01-01T00:00:00+00:00", "not_after": "2025-04-01T00:00:00+00:00",
    "self_signed": False, "interception_suspected": False,
}
DNS_OK = {
    "host": "t.uz", "domain": "t.uz", "reliable": True,
    "address": {"A": {"status": "ok", "records": ["203.0.113.5"]}},
    "spf": {"status": "ok", "records": ["v=spf1 -all"], "domain": "t.uz"}, "spf_includes": {},
    "dmarc": {"status": "ok", "records": ["v=DMARC1; p=reject"], "domain": "t.uz",
              "inherited": False},
    "caa": {"status": "ok", "records": [{"flags": 0, "tag": "issue", "value": "x"}],
            "domain": "t.uz"},
}


def cert_error_evidence(code=10, error="certificate has expired", tls=None, **tls_kw):
    """http://t.uz -> https://t.uz/; https hop'ida sertifikat xatosi."""
    if tls is None:
        tls = {**TLS_BASE, "verified": False, "verify_code": code, "verify_error": error,
               **tls_kw}
    return Evidence(
        url="http://t.uz", final_url="https://t.uz/", status_code=200, headers=list(GOOD),
        redirect_chain=["http://t.uz", "https://t.uz/"],
        http_tls_verified=False,
        tls_errors=[{"url": "https://t.uz/", "code": code, "error": error}],
        tls=tls, dns=DNS_OK,
    )


def findings(e):
    return {f.check_id: f for f in Engine().analyze(e).findings}


# --- Sintetik dalil: muddati o'tgan sertifikat --------------------------------

@pytest.mark.parametrize("check_id,status,q", [
    ("tls_cert", Status.MISCONFIGURED, 0.0),
    ("hsts", Status.MISCONFIGURED, 0.0),
    ("tls_protocol", Status.OK, 1.0),            # shifr baribir kelishilgan
    ("https_redirect", Status.OK, 1.0),          # jazo tls_cert'da, ikki marta emas
    ("caa", Status.OK, 1.0),
    ("spf", Status.OK, 1.0),
    ("dmarc", Status.OK, 1.0),
    # Ogohlantirish o'tkazib yuborilsa, brauzer header'larni baribir qo'llaydi.
    ("csp", Status.OK, 1.0),
    ("clickjacking", Status.OK, 1.0),
    ("xcto", Status.OK, 1.0),
    ("referrer", Status.OK, 1.0),
    ("permissions", Status.OK, 1.0),
    ("coop", Status.OK, 1.0),
    ("cookies", Status.OK, 1.0),
])
def test_cert_error_every_check(check_id, status, q):
    f = findings(cert_error_evidence())[check_id]
    assert (f.status, f.quality) == (status, q)


def test_cert_error_reasons():
    fs = findings(cert_error_evidence())
    assert fs["tls_cert"].present and "muddati o'tgan" in fs["tls_cert"].issues[0]
    assert "certificate has expired" in fs["tls_cert"].issues[0]
    assert fs["hsts"].issues == [HSTS_ISSUE]


def test_cert_error_v2_scores():
    s = Engine().analyze(cert_error_evidence()).scores["sergak-v2"]
    assert (s.layers["browser"].P, s.layers["browser"].E) == (100.0, 100.0)
    # transport og'irliklari 3+2+2+2+1 = 10; ishlaydi: tls_protocol 2, https_redirect 2, caa 1
    t = s.layers["transport"]
    assert (t.P, t.E, t.T) == (100.0, 50.0, 0.5)
    assert t.breakdown == {"tls_cert": 30.0, "hsts": 20.0}
    assert (s.layers["email"].P, s.layers["email"].E) == (100.0, 100.0)
    # umumiy: (100 + 50 + 0.5×100) / 2.5 = 80
    assert (s.P, s.E, s.T, s.is_theater) == (100.0, 80.0, 0.2, False)
    assert s.breakdown == {"tls_cert": 12.0, "hsts": 8.0}


def test_report_is_valid_but_flagged():
    rep = Engine().analyze(cert_error_evidence())
    assert rep.valid is True and rep.http_tls_verified is False
    assert Engine().analyze(Evidence("https://t.uz", "https://t.uz", 200, [])).http_tls_verified


def test_cert_error_without_tls_collector_evidence():
    # TLS kollektori ishlamagan bo'lsa ham HTTP dalili yetarli.
    for tls in (None, {"error": "timeout"}):
        f = TLSCertificateCheck().run(cert_error_evidence(tls=tls))
        assert (f.status, f.quality) == (Status.MISCONFIGURED, 0.0)
        assert "certificate has expired" in f.issues[0]


def test_collectors_disagree_http_error_wins():
    e = cert_error_evidence(tls={**TLS_BASE, "verified": True})
    f = TLSCertificateCheck().run(e)
    assert f.quality == 0.0 and "issuer: CN=R11,O=Let's Encrypt,C=US" in f.observed


def test_interception_stays_unmeasured_and_hsts_not_blamed():
    e = cert_error_evidence(code=20, error="unable to get local issuer certificate",
                            issuer="CN=Kaspersky Anti-Virus Personal Root Certificate",
                            interception_suspected=True)
    fs = findings(e)
    assert fs["tls_cert"].status == Status.NOT_MEASURED
    assert fs["hsts"].quality == 1.0


def test_old_json_without_new_fields_loads():
    d = Evidence("https://t.uz", "https://t.uz", 200, []).to_dict()
    del d["http_tls_verified"], d["tls_errors"]
    d["requests"] = [{"method": "GET", "url": "https://t.uz", "status_code": 200}]
    e = Evidence.from_dict(d)
    assert e.http_tls_verified is True and e.tls_errors == [] and e.requests[0].verified is True


# --- "unable to get local issuer": AIA bilan tasdiqlash -----------------------

def no_issuer(aia):
    return cert_error_evidence(code=20, error="unable to get local issuer certificate",
                               chain_len=1, aia=aia)


def test_missing_intermediate_completed_via_aia():
    fs = findings(no_issuer({"chain_completed": True, "error": None,
                             "fetched": [{"url": "http://ca.test/i.crt"}]}))
    assert fs["tls_cert"].quality == 0.5
    assert fs["hsts"].quality == 1.0                      # brauzerda TLS xatosi yo'q


@pytest.mark.parametrize("aia", [
    {"chain_completed": False, "error": "validation failed: candidates exhausted",
     "fetched": [{"url": "http://ca.test/i.crt"}]},               # noma'lum ildiz
    {"chain_completed": False, "error": "AIA yuklab bo'lmadi: HTTP 404",
     "fetched": [{"url": "http://ca.test/i.crt", "error": "HTTP 404"}]},
    {"chain_completed": False, "error": "sertifikatda AIA caIssuers manzili yo'q",
     "fetched": []},
])
def test_no_issuer_without_completed_chain_is_zero(aia):
    fs = findings(no_issuer(aia))
    assert fs["tls_cert"].quality == 0.0
    assert fs["tls_cert"].issues[0].startswith(CHAIN_NOT_TRUSTED)
    assert (fs["hsts"].quality, fs["hsts"].issues) == (0.0, [HSTS_ISSUE])


# --- Sintetik PKI: complete_chain va TLS kollektori ---------------------------

NOW = datetime.datetime.now(datetime.timezone.utc)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _aia(url):
    return x509.AuthorityInformationAccess([x509.AccessDescription(
        AuthorityInformationAccessOID.CA_ISSUERS, x509.UniformResourceIdentifier(url))])


def make_cert(cn, key, issuer_cn, issuer_key, *, ca, aia=None, san=None):
    b = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(issuer_cn))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW - datetime.timedelta(days=1))
         .not_valid_after(NOW + datetime.timedelta(days=90))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
             issuer_key.public_key()), False))
    if ca:
        b = b.add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False), critical=True)
    else:
        b = (b.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), False)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False))
    if aia:
        b = b.add_extension(_aia(aia), False)
    return b.sign(issuer_key, hashes.SHA256())


@pytest.fixture(scope="module")
def pki():
    """Root -> Cross (oraliq) -> Inter -> leaf(t.uz). Leaf AIA -> Inter, Inter AIA -> Cross."""
    k = {n: ec.generate_private_key(ec.SECP256R1()) for n in ("root", "cross", "inter", "leaf")}
    root = make_cert("Test Root", k["root"], "Test Root", k["root"], ca=True)
    cross = make_cert("Test Cross", k["cross"], "Test Root", k["root"], ca=True)
    inter = make_cert("Test Inter", k["inter"], "Test Cross", k["cross"], ca=True,
                      aia="http://ca.test/cross.crt")
    leaf = make_cert("t.uz", k["leaf"], "Test Inter", k["inter"], ca=False,
                     aia="http://ca.test/inter.crt", san="t.uz")
    leaf_no_aia = make_cert("t.uz", k["leaf"], "Test Inter", k["inter"], ca=False, san="t.uz")
    leaf_internal = make_cert("t.uz", k["leaf"], "Test Inter", k["inter"], ca=False,
                              aia="http://10.0.0.5/inter.crt", san="t.uz")
    der = lambda c: c.public_bytes(serialization.Encoding.DER)  # noqa: E731
    files = {"http://ca.test/inter.crt": der(inter),
             "http://ca.test/cross.crt": pkcs7.serialize_certificates(
                 [cross], serialization.Encoding.DER)}            # .p7c formati
    return SimpleNamespace(root=root, leaf=der(leaf), leaf_no_aia=der(leaf_no_aia),
                           leaf_internal=der(leaf_internal), files=files)


def fake_fetch(files, calls):
    def fetch(url, timeout):
        calls.append(url)
        if url in files:
            return 200, files[url]
        return 404, b""
    return fetch


@pytest.fixture(autouse=True)
def guard(monkeypatch):
    """netguard chaqiruvlarini yozadi; sinov CA'si (ca.test) DNS'da yo'q, shuning
    uchun unga ruxsat beriladi, qolgan manzillar haqiqiy netguard'dan o'tadi."""
    from urllib.parse import urlparse
    real, checked = tlscol.netguard.check_url, []

    def check(url):
        checked.append(url)
        if urlparse(url).hostname != "ca.test":
            real(url)
    monkeypatch.setattr(tlscol.netguard, "check_url", check)
    return checked


def test_complete_chain_two_level_aia(pki, guard):
    calls = []
    res, log = tlscol.complete_chain(pki.leaf, "t.uz", roots=[pki.root],
                                     fetch=fake_fetch(pki.files, calls))
    assert res["chain_completed"] and res["error"] is None
    assert calls == ["http://ca.test/inter.crt", "http://ca.test/cross.crt"]
    assert guard == calls                                 # har bir AIA so'rovi netguard'dan
    assert [(r.method, r.url, r.status_code) for r in log] == [
        ("GET", "http://ca.test/inter.crt", 200), ("GET", "http://ca.test/cross.crt", 200)]


def test_complete_chain_unknown_root(pki):
    # Xuddi shu zanjir, lekin ildiz ishonch omborida yo'q (certifi): AIA
    # yuklanadi, ammo zanjir ishonchli ildizgacha yetmaydi.
    res, log = tlscol.complete_chain(pki.leaf, "t.uz", fetch=fake_fetch(pki.files, []))
    assert not res["chain_completed"] and res["error"]
    # cryptography tekshiruvchisining aniq sababi dalilda saqlanadi
    assert res["verifier_reason"] and "candidates exhausted" in res["verifier_reason"]
    assert [f["verify"] for f in res["fetched"]] == [res["verifier_reason"]] * 2
    assert [r.status_code for r in log][:2] == [200, 200]


def test_complete_chain_fetch_failures(pki):
    def boom(url, timeout):
        raise httpx.ConnectError("ulanib bo'lmadi")
    res, log = tlscol.complete_chain(pki.leaf, "t.uz", roots=[pki.root], fetch=boom)
    assert not res["chain_completed"] and "AIA yuklab bo'lmadi" in res["error"]
    assert [r.url for r in log] == ["http://ca.test/inter.crt"]       # urinish ham log'da

    res, _ = tlscol.complete_chain(pki.leaf, "t.uz", roots=[pki.root],
                                   fetch=fake_fetch({}, []))
    assert not res["chain_completed"] and "HTTP 404" in res["error"]

    res, _ = tlscol.complete_chain(pki.leaf, "t.uz", roots=[pki.root],
                                   fetch=fake_fetch({"http://ca.test/inter.crt": b"html"}, []))
    assert not res["chain_completed"] and "sertifikat emas" in res["error"]


def test_verifier_reason_kept_when_later_step_fails(pki):
    # Birinchi AIA'dan keyin zanjir qurilmadi, ikkinchisi 404: sabab ham saqlanadi.
    files = {"http://ca.test/inter.crt": pki.files["http://ca.test/inter.crt"]}
    res, _ = tlscol.complete_chain(pki.leaf, "t.uz", roots=[pki.root],
                                   fetch=fake_fetch(files, []))
    assert "HTTP 404" in res["error"] and res["verifier_reason"]
    assert res["fetched"][0]["verify"] == res["verifier_reason"]
    issue = findings(no_issuer(res))["tls_cert"].issues[0]
    assert "HTTP 404" in issue and "tekshiruvchi:" in issue


def test_complete_chain_no_aia_field(pki):
    calls = []
    res, log = tlscol.complete_chain(pki.leaf_no_aia, "t.uz", roots=[pki.root],
                                     fetch=fake_fetch(pki.files, calls))
    assert not res["chain_completed"] and "AIA caIssuers manzili yo'q" in res["error"]
    assert calls == [] and log == []


def test_complete_chain_aia_to_internal_ip_blocked(pki, guard):
    calls = []
    res, log = tlscol.complete_chain(pki.leaf_internal, "t.uz", roots=[pki.root],
                                     fetch=fake_fetch(pki.files, calls))
    assert not res["chain_completed"] and "bloklandi" in res["error"]
    assert calls == [] and log == []                    # so'rov umuman yuborilmagan
    assert guard == ["http://10.0.0.5/inter.crt"]


def test_complete_chain_checks_hostname(pki):
    res, _ = tlscol.complete_chain(pki.leaf, "boshqa.uz", roots=[pki.root],
                                   fetch=fake_fetch(pki.files, []))
    assert not res["chain_completed"]


def _tls_collect(monkeypatch, pki, leaf, roots):
    def fake_handshake(host, port, ctx, timeout):
        if ctx.verify_mode == ssl.CERT_REQUIRED:
            e = ssl.SSLCertVerificationError(1, "certificate verify failed")
            e.verify_code, e.verify_message = 20, "unable to get local issuer certificate"
            raise e
        return {"protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256",
                "cipher_bits": 128, "der": leaf, "chain_len": 1}
    monkeypatch.setattr(tlscol, "_handshake", fake_handshake)
    monkeypatch.setattr(tlscol, "_fetch", fake_fetch(pki.files, []))
    monkeypatch.setattr(tlscol, "trusted_roots", lambda: roots)
    return tlscol.collect("https://t.uz/", block_private=False)


@pytest.mark.parametrize("trusted,q,hsts_q", [(True, 0.5, 1.0), (False, 0.0, 0.0)])
def test_tls_collector_aia_end_to_end(monkeypatch, pki, trusted, q, hsts_q):
    # Ikkala holatda xato kodi bir xil (20): farqni faqat AIA zanjiri hal qiladi.
    other_root = make_cert("Boshqa Root", (k := ec.generate_private_key(ec.SECP256R1())),
                           "Boshqa Root", k, ca=True)
    data, log = _tls_collect(monkeypatch, pki, pki.leaf, [pki.root if trusted else other_root])
    assert data["verify_code"] == 20 and data["aia"]["chain_completed"] is trusted
    assert [r.method for r in log][:2] == ["TLS", "TLS"] and log[1].verified is False
    assert "GET" in [r.method for r in log]
    fs = findings(cert_error_evidence(code=20, error="unable to get local issuer certificate",
                                      tls=data))
    assert fs["tls_cert"].quality == q and fs["hsts"].quality == hsts_q


# --- HTTP kollektori (MockTransport) ------------------------------------------

def _cert_fail(request, code=10, msg="certificate has expired"):
    try:
        e = ssl.SSLCertVerificationError(1, f"certificate verify failed: {msg}")
        e.verify_code, e.verify_message = code, msg
        raise e
    except ssl.SSLCertVerificationError as e:
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED]", request=request) from e


ROUTES = {
    "http://bad.uz/": (301, {"Location": "https://bad.uz/"}),
    "https://bad.uz/": (200, {"Strict-Transport-Security": "max-age=31536000"}),
    "http://hop.uz/": (301, {"Location": "https://hop.uz/"}),
    "https://hop.uz/": (301, {"Location": "https://good.uz/"}),
    "https://good.uz/": (200, {"Strict-Transport-Security": "max-age=31536000"}),
}
BAD_CERT_HOSTS = {"bad.uz", "hop.uz"}


def _handler(verify, request):
    if verify and request.url.scheme == "https" and request.url.host in BAD_CERT_HOSTS:
        _cert_fail(request)
    if request.url.host == "proto.uz":
        raise httpx.ConnectError("[SSL: UNSUPPORTED_PROTOCOL]", request=request)
    status, headers = ROUTES[str(request.url)]
    return httpx.Response(status, headers=headers)


@pytest.fixture
def mock_http(monkeypatch):
    checked = []
    monkeypatch.setattr(http, "_client", lambda verify, timeout: httpx.Client(
        transport=httpx.MockTransport(partial(_handler, verify)), follow_redirects=False))
    monkeypatch.setattr(http.netguard, "check_url", checked.append)
    return checked


def test_http_collector_retries_unverified_and_logs_both(mock_http):
    e = http.collect("http://bad.uz/")
    assert e.final_url == "https://bad.uz/" and e.status_code == 200
    assert [(r.url, r.status_code, r.verified) for r in e.requests] == [
        ("http://bad.uz/", 301, True),
        ("https://bad.uz/", None, True),                 # tekshiruvli urinish — xato
        ("https://bad.uz/", 200, False),                 # tekshiruvsiz qayta urinish
    ]
    assert e.http_tls_verified is False
    assert e.tls_errors == [{"url": "https://bad.uz/", "code": 10,
                             "error": "certificate has expired"}]
    # netguard har bir urinishdan oldin, qayta urinishda ham
    assert mock_http == ["http://bad.uz/", "https://bad.uz/", "https://bad.uz/"]
    f = HSTSCheck().run(e)
    assert (f.quality, f.issues) == (0.0, [HSTS_ISSUE])


def test_http_collector_exception_is_per_host(mock_http):
    e = http.collect("http://hop.uz/")
    assert e.final_url == "https://good.uz/"
    assert [(r.url, r.verified) for r in e.requests] == [
        ("http://hop.uz/", True), ("https://hop.uz/", True), ("https://hop.uz/", False),
        ("https://good.uz/", True)]                      # yangi host — yana tekshiruv bilan
    assert e.http_tls_verified is True and [x["url"] for x in e.tls_errors] == ["https://hop.uz/"]
    assert HSTSCheck().run(e).quality == 1.0
    assert mock_http == ["http://hop.uz/", "https://hop.uz/", "https://hop.uz/",
                         "https://good.uz/"]


def test_http_collector_non_certificate_tls_error_still_fails(mock_http):
    with pytest.raises(httpx.ConnectError):
        http.collect("https://proto.uz/")


def test_http_collector_unverified_retry_respects_netguard(monkeypatch):
    from sergak.collectors.netguard import BlockedTarget
    calls = []

    def guard(url):
        calls.append(url)
        if len(calls) == 2:                               # qayta urinish oldidan bloklaydi
            raise BlockedTarget("ichki tarmoq manzili bloklandi")
    monkeypatch.setattr(http, "_client", lambda verify, timeout: httpx.Client(
        transport=httpx.MockTransport(partial(_handler, verify)), follow_redirects=False))
    monkeypatch.setattr(http.netguard, "check_url", guard)
    with pytest.raises(BlockedTarget):
        http.collect("https://bad.uz/")


def test_untrusted_root_sent_by_server_reason():
    f = TLSCertificateCheck().run(cert_error_evidence(
        code=19, error="self-signed certificate in certificate chain", chain_len=2))
    assert f.quality == 0.0 and f.issues[0].startswith(CHAIN_NOT_TRUSTED)


# --- AIA: vaqtinchalik xato va o'lchash xatosi --------------------------------

def test_aia_transient_error_then_success(pki):
    calls = []
    inner = fake_fetch(pki.files, [])

    def flaky(url, timeout):
        calls.append(url)
        if calls.count(url) == 1:
            raise ConnectionResetError(104, "Connection reset by peer")
        return inner(url, timeout)
    res, log = tlscol.complete_chain(pki.leaf, "t.uz", roots=[pki.root], fetch=flaky)
    assert res["chain_completed"] and res["measured"]
    assert [(r.url.rsplit("/", 1)[1], r.status_code, bool(r.error)) for r in log] == [
        ("inter.crt", None, True), ("inter.crt", 200, False),
        ("cross.crt", None, True), ("cross.crt", 200, False)]


@pytest.mark.parametrize("exc", [
    lambda: httpx.ReadTimeout("timeout"),
    lambda: ConnectionResetError(104, "reset"),
    lambda: httpx.ConnectError("connection refused"),       # tarmoq xatosi, vaqtinchalik emas
])
def test_aia_network_failure_is_not_measured(pki, exc):
    calls = []

    def failing(url, timeout):
        calls.append(url)
        raise exc()
    res, log = tlscol.complete_chain(pki.leaf, "t.uz", roots=[pki.root], fetch=failing)
    assert not res["chain_completed"] and res["measured"] is False
    assert all(r.error for r in log)
    fs = findings(no_issuer(res))
    assert fs["tls_cert"].status == Status.NOT_MEASURED
    assert fs["hsts"].status == Status.NOT_MEASURED
    assert not Engine().analyze(no_issuer(res)).complete


def test_aia_missing_url_is_zero_not_unmeasured(pki):
    res, _ = tlscol.complete_chain(pki.leaf_no_aia, "t.uz", roots=[pki.root],
                                   fetch=fake_fetch(pki.files, []))
    assert res["measured"] is True
    fs = findings(no_issuer(res))
    assert (fs["tls_cert"].status, fs["tls_cert"].quality) == (Status.MISCONFIGURED, 0.0)
    assert fs["hsts"].quality == 0.0


def test_aia_http_404_and_internal_ip_are_measured_zero(pki):
    for leaf, fetch in ((pki.leaf, fake_fetch({}, [])), (pki.leaf_internal, fake_fetch({}, []))):
        res, _ = tlscol.complete_chain(leaf, "t.uz", roots=[pki.root], fetch=fetch)
        assert res["measured"] is True
        assert findings(no_issuer(res))["tls_cert"].quality == 0.0
