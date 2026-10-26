"""Port siyosati (allowed_ports): CLI standartida cheklov yo'q (avvalgidek);
siyosat berilsa — redirect to'xtaydi, AIA so'rovi yuborilmaydi (NOT_MEASURED)."""
import datetime
from functools import partial

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from sergak.checks.base import Status
from sergak.collectors import dnsrec, http, netguard, tls as tlscol
from sergak.engine import SCHEMA_VERSION, Engine, Report
from sergak.evidence import Evidence

from test_cert_error import make_cert

POLICY = {80, 443}
ROUTES = {
    # Engine.scan: HTTP tekshiruvi http://<host>/ (rules-v2.1)
    "http://a.uz/": (301, {"Location": "https://a.uz/"}),
    "http://b.uz/": (301, {"Location": "https://b.uz/"}),
    "https://a.uz/": (301, {"Location": "https://a.uz:8443/admin"}),
    "https://a.uz:8443/admin": (200, {"Strict-Transport-Security": "max-age=31536000"}),
    "https://b.uz/": (301, {"Location": "http://b.uz:80/x"}),
    "http://b.uz/x": (200, {}),
}


@pytest.fixture
def transport(monkeypatch):
    seen = []

    def handler(verify, request):
        seen.append(str(request.url))
        status, headers = ROUTES[str(request.url)]
        return httpx.Response(status, headers=headers)
    monkeypatch.setattr(http, "_client", lambda verify, timeout: httpx.Client(
        transport=httpx.MockTransport(partial(handler, verify)), follow_redirects=False))
    monkeypatch.setattr(netguard, "check_url", lambda url: None)
    return seen


# --- HTTP ----------------------------------------------------------------------

def test_cli_default_follows_nonstandard_port_redirect(transport):
    e = http.collect("https://a.uz/")
    assert e.final_url == "https://a.uz:8443/admin"
    assert transport == ["https://a.uz/", "https://a.uz:8443/admin"]


def test_policy_stops_redirect_before_request(transport):
    with pytest.raises(netguard.PortPolicyViolation) as e:
        http.collect("https://a.uz/", allowed_ports=POLICY)
    assert e.value.reason == "port_policy"
    assert "port 8443" in str(e.value) and str(e.value).startswith("port_policy")
    assert transport == ["https://a.uz/"]                     # 8443 ga so'rov yuborilmadi


def test_policy_initial_url_checked_too(transport):
    with pytest.raises(netguard.PortPolicyViolation):
        http.collect("https://a.uz:8443/admin", allowed_ports=POLICY)
    assert transport == []


def test_policy_allows_standard_and_extra_ports(transport):
    assert http.collect("https://b.uz/", allowed_ports=POLICY).final_url == "http://b.uz:80/x"
    e = http.collect("https://a.uz/", allowed_ports={80, 443, 8443})
    assert e.final_url == "https://a.uz:8443/admin"


@pytest.mark.parametrize("url,port", [("https://x.uz/", 443), ("http://x.uz/", 80),
                                      ("https://x.uz:8443/", 8443), ("http://x.uz:443/", 443)])
def test_effective_port(url, port):
    assert netguard.effective_port(url) == port


# --- Engine va evidence -------------------------------------------------------

@pytest.fixture
def offline_collectors(monkeypatch):
    calls = {}

    def fake_tls(url, **kw):
        calls["tls"] = kw
        return {"skipped": "test"}, []
    monkeypatch.setattr(tlscol, "collect", fake_tls)
    monkeypatch.setattr(dnsrec, "collect", lambda host, **kw: ({"skipped": "test"}, []))
    return calls


def test_engine_default_has_no_policy(transport, offline_collectors):
    rep = Engine().scan("https://a.uz/")
    assert rep.evidence.port_policy is None
    d = rep.to_dict()
    assert d["evidence"]["port_policy"] is None and d["schema_version"] == SCHEMA_VERSION == 4
    assert offline_collectors["tls"]["allowed_ports"] is None


def test_engine_records_applied_policy(transport, offline_collectors):
    rep = Engine().scan("https://b.uz/", allowed_ports=POLICY)
    assert rep.evidence.port_policy == [80, 443]
    assert offline_collectors["tls"]["allowed_ports"] == frozenset(POLICY)
    d = rep.to_dict()
    assert d["evidence"]["port_policy"] == [80, 443]
    back = Report.from_dict(d)
    assert back.evidence.port_policy == [80, 443] and back == rep


def test_engine_policy_violation_propagates(transport, offline_collectors):
    with pytest.raises(netguard.PortPolicyViolation):
        Engine().scan("https://a.uz/", allowed_ports=POLICY)
    assert "tls" not in offline_collectors                   # skan to'xtadi


def test_evidence_without_policy_key_loads():
    d = Evidence("https://a.uz", "https://a.uz", 200, []).to_dict()
    assert d["port_policy"] is None
    del d["port_policy"]                                     # sxema 0/1 dalili
    assert Evidence.from_dict(d).port_policy is None


# --- AIA ----------------------------------------------------------------------

NOW = datetime.datetime.now(datetime.timezone.utc)


@pytest.fixture(scope="module")
def pki():
    k = {n: ec.generate_private_key(ec.SECP256R1()) for n in ("root", "inter", "leaf")}
    root = make_cert("Test Root", k["root"], "Test Root", k["root"], ca=True)
    inter = make_cert("Test Inter", k["inter"], "Test Root", k["root"], ca=True)
    der = lambda c: c.public_bytes(serialization.Encoding.DER)  # noqa: E731
    leaves = {port: der(make_cert("t.uz", k["leaf"], "Test Inter", k["inter"], ca=False,
                                  aia=f"http://ca.test{port}/inter.crt", san="t.uz"))
              for port in (":8080", ":80", "")}
    return root, der(inter), leaves


def fetcher(inter_der, calls):
    def fetch(url, timeout):
        calls.append(url)
        return 200, inter_der
    return fetch


def test_aia_on_disallowed_port_is_not_fetched(pki, monkeypatch):
    monkeypatch.setattr(netguard, "check_url", lambda url: None)
    root, inter, leaves = pki
    calls = []
    res, log = tlscol.complete_chain(leaves[":8080"], "t.uz", roots=[root],
                                     fetch=fetcher(inter, calls), allowed_ports=POLICY)
    assert calls == [] and log == []
    assert (res["chain_completed"], res["measured"], res["port_policy"]) == (False, False, True)
    assert res["error"].startswith("server port siyosati") and "8080" in res["error"]


def test_aia_port_policy_gives_not_measured_not_zero(pki, monkeypatch):
    monkeypatch.setattr(netguard, "check_url", lambda url: None)
    root, inter, leaves = pki
    aia, _ = tlscol.complete_chain(leaves[":8080"], "t.uz", roots=[root],
                                   fetch=fetcher(inter, []), allowed_ports=POLICY)
    tls = {"host": "t.uz", "port": 443, "verified": False, "verify_code": 20,
           "verify_error": "unable to get local issuer certificate", "protocol": "TLSv1.3",
           "cipher": "TLS_AES_128_GCM_SHA256", "issuer": "CN=Test Inter", "self_signed": False,
           "interception_suspected": False, "chain_len": 1, "aia": aia}
    e = Evidence("https://t.uz/", "https://t.uz/", 200,
                 [("Strict-Transport-Security", "max-age=31536000")],
                 redirect_chain=["https://t.uz/"], http_tls_verified=False,
                 tls_errors=[{"url": "https://t.uz/", "code": 20, "error": "unable to get"}],
                 tls=tls)
    fs = {f.check_id: f for f in Engine().analyze(e).findings}
    reason = "O'lchanmadi: AIA manzili server port siyosati bilan bloklandi (port 8080)"
    assert (fs["tls_cert"].status, fs["tls_cert"].quality) == (Status.NOT_MEASURED, 0.0)
    assert fs["tls_cert"].issues == [reason]
    assert (fs["hsts"].status, fs["hsts"].issues) == (Status.NOT_MEASURED, [reason])
    assert aia["blocked_port"] == 8080


def test_aia_without_policy_fetches_any_port(pki, monkeypatch):
    monkeypatch.setattr(netguard, "check_url", lambda url: None)
    root, inter, leaves = pki
    calls = []
    res, _ = tlscol.complete_chain(leaves[":8080"], "t.uz", roots=[root],
                                   fetch=fetcher(inter, calls))
    assert calls == ["http://ca.test:8080/inter.crt"] and res["chain_completed"]


@pytest.mark.parametrize("port", [":80", ""])
def test_aia_on_allowed_port_is_fetched(pki, monkeypatch, port):
    monkeypatch.setattr(netguard, "check_url", lambda url: None)
    root, inter, leaves = pki
    calls = []
    res, _ = tlscol.complete_chain(leaves[port], "t.uz", roots=[root],
                                   fetch=fetcher(inter, calls), allowed_ports=POLICY)
    assert len(calls) == 1 and res["chain_completed"] and "port_policy" not in res


def test_tls_collect_passes_policy_to_aia(monkeypatch, pki):
    import ssl
    _, _, leaves = pki
    seen = {}

    def handshake(host, port, ctx, timeout):
        if ctx.verify_mode == ssl.CERT_REQUIRED:
            e = ssl.SSLCertVerificationError(1, "x")
            e.verify_code, e.verify_message = 20, "unable to get local issuer certificate"
            raise e
        return {"protocol": "TLSv1.3", "cipher": "X", "cipher_bits": 128,
                "der": leaves[":8080"], "chain_len": 1}

    def chain(der, host, **kw):
        seen.update(kw)
        return {"chain_completed": False, "measured": False, "fetched": [], "error": "x"}, []
    monkeypatch.setattr(tlscol, "_handshake", handshake)
    monkeypatch.setattr(tlscol, "complete_chain", chain)
    tlscol.collect("https://t.uz/", block_private=False, allowed_ports=POLICY)
    assert seen["allowed_ports"] == POLICY
