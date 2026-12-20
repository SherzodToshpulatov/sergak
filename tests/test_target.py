"""rules-v2.1: asosiy o'lchov https://<host>/, alohida HTTP tekshiruvi http://<host>/
(faqat https_redirect uchun; evidence.http_probe), HTTPS'ga ulanib bo'lmasa — HTTP
javobidan (evidence.https_error); kiritilgan manzil evidence.requested_url da."""
import json
import ssl
from functools import partial

import httpx
import pytest

from sergak import target
from sergak.checks.base import Status
from sergak.checks.transport import HTTPSRedirectCheck
from sergak.cli import main
from sergak.collectors import dnsrec, http, netguard, ratelimit, tls
from sergak.engine import SCHEMA_VERSION, Engine, Report
from sergak.evidence import Evidence, SchemaError

# --- Boshlang'ich manzil -------------------------------------------------------


@pytest.mark.parametrize("raw,host", [
    ("badssl.com", "badssl.com"),
    ("  badssl.com  ", "badssl.com"),
    ("https://badssl.com", "badssl.com"),
    ("http://Badssl.COM/a/b?q=1#x", "badssl.com"),
    ("http://badssl.com:80/x", "badssl.com"),
    ("https://badssl.com:443", "badssl.com"),
    ("badssl.com/yo'l", "badssl.com"),
    ("https://пример.uz/", "xn--e1afmkfd.uz"),
    ("http://[::1]/", "[::1]"),
    ("203.0.113.5", "203.0.113.5"),
])
def test_standard_ports_measure_https_root_and_probe_http_root(raw, host):
    t = target.parse(raw)
    assert t.dual and t.requested == raw.strip()
    assert (t.start_url, t.https_url, t.http_url) == (f"https://{host}/", f"https://{host}/",
                                                      f"http://{host}/")


@pytest.mark.parametrize("raw,start", [
    ("http://localhost:8000/x", "http://localhost:8000/"),         # lokal sinov stendi
    ("https://a.uz:8443/admin", "https://a.uz:8443/"),
    ("a.uz:8080", "http://a.uz:8080/"),
])
def test_nonstandard_port_keeps_scheme_and_port_single_chain(raw, start):
    t = target.parse(raw)
    assert t.start_url == start and not t.dual


def test_https_url_is_root_of_same_host():
    assert target.parse("https://a.uz/x").https_url == "https://a.uz/"
    assert target.parse("[2001:db8::1]").https_url == "https://[2001:db8::1]/"


@pytest.mark.parametrize("raw,reason", [
    ("", "bo'sh"), ("   ", "bo'sh"), ("ftp://a.uz", "http"),
    ("https://u:p@a.uz", "login"), ("https://a.uz:99999", "port"),
    ("https://" + "a" * 64 + ".uz", "yaroqsiz domen"),
])
def test_invalid_targets(raw, reason):
    with pytest.raises(target.InvalidTarget, match=reason):
        target.parse(raw)


def test_hostname_total_length_limit():
    ok = ".".join(["a" * 63] * 3) + "." + "b" * 61               # 253 belgi
    assert len(ok) == 253 and target.parse(ok).host == ok
    with pytest.raises(target.InvalidTarget, match="juda uzun"):
        target.parse(ok + "b")


# --- HTTP kollektori: asosiy HTTPS + HTTP tekshiruvi -------------------------------

H, S = "http://a.uz/", "https://a.uz/"


def refused(request):
    raise httpx.ConnectError("[Errno 111] Connection refused") from ConnectionRefusedError(
        111, "Connection refused")


def timeout(request):
    raise httpx.ConnectTimeout("timed out")


def reset(request):
    raise httpx.ConnectError("[Errno 104] reset") from ConnectionResetError(104, "reset")


def tls_broken(request):
    raise httpx.ConnectError("[SSL: WRONG_VERSION_NUMBER]") from ssl.SSLError(
        1, "[SSL: WRONG_VERSION_NUMBER] wrong version number")


def cert_expired(request):
    try:
        e = ssl.SSLCertVerificationError(1, "certificate verify failed: certificate has expired")
        e.verify_code, e.verify_message = 10, "certificate has expired"
        raise e
    except ssl.SSLCertVerificationError as e:
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED]", request=request) from e


@pytest.fixture
def routes(monkeypatch):
    """url -> (status, headers) | callable(request) | {"verified": ..., "unverified": ...}."""
    table, seen = {}, []

    def handler(verify, request):
        url = str(request.url)
        seen.append(url if verify else f"{url} (tekshiruvsiz)")
        r = table[url]
        if isinstance(r, dict):
            r = r["verified" if verify else "unverified"]
        if callable(r):
            return r(request)
        status, headers = r
        return httpx.Response(status, headers=headers)
    monkeypatch.setattr(http, "_client", lambda verify, timeout: httpx.Client(
        transport=httpx.MockTransport(partial(handler, verify)), follow_redirects=False))
    monkeypatch.setattr(netguard, "check_url", lambda url: None)
    return table, seen


def site(**kw):
    return http.collect_site(S, H, **kw)


def test_https_main_and_http_probe_redirect(routes):
    table, seen = routes
    table.update({S: (200, {"Strict-Transport-Security": "max-age=31536000"}),
                  H: (301, {"Location": S})})
    e = site()
    assert (e.url, e.final_url, e.redirect_chain) == (S, S, [S])
    assert e.header_values("Strict-Transport-Security") == ["max-age=31536000"]
    assert e.http_probe == {"url": H, "result": "redirect_https", "chain": [H, S],
                            "status_code": None, "error": None}
    assert e.https_error is None
    assert seen == [S, H]                          # https:// qayta so'ralmaydi — 2 ta so'rov
    assert [r.url for r in e.requests] == [S, H]  # ikkala zanjir ham dalilda
    assert HTTPSRedirectCheck().run(e).status == Status.OK


def test_http_probe_follows_http_hops_until_https(routes):
    table, seen = routes
    table.update({S: (200, {}), H: (301, {"Location": "http://www.a.uz/"}),
                  "http://www.a.uz/": (301, {"Location": "https://www.a.uz/"})})
    e = site()
    assert e.http_probe["chain"] == [H, "http://www.a.uz/", "https://www.a.uz/"]
    assert seen == [S, H, "http://www.a.uz/"]


def test_http_content_is_missing_but_main_measurement_is_https(routes):
    table, _ = routes
    table.update({S: (200, {"Strict-Transport-Security": "max-age=31536000"}), H: (200, {})})
    e = site()
    assert e.final_url == S and e.header_values("Strict-Transport-Security")
    assert (e.http_probe["result"], e.http_probe["status_code"]) == ("content", 200)
    f = HTTPSRedirectCheck().run(e)
    assert f.status == Status.MISSING and "yo'naltirmaydi" in f.issues[0]


@pytest.mark.parametrize("handler,result,text,attempts", [
    (refused, "refused", "rad etildi", 1),
    (timeout, "timeout", "timeout", 2),                         # bitta qayta urinish
])
def test_http_not_answering_is_not_applicable(routes, handler, result, text, attempts):
    table, seen = routes
    table.update({S: (200, {}), H: handler})
    e = site()
    assert e.http_probe["result"] == result and seen.count(H) == attempts
    f = HTTPSRedirectCheck().run(e)
    assert (f.status, f.quality) == (Status.NOT_APPLICABLE, 0.0)
    assert f.issues == [f"HTTP xizmati javob bermadi ({text}) — yo'naltirish talab qilinmaydi"]


def test_other_http_probe_error_is_not_measured_not_fatal(routes):
    table, seen = routes
    table.update({S: (200, {}), H: reset})
    e = site()
    assert e.final_url == S and e.http_probe["result"] == "error"
    assert seen.count(H) == 2                                    # vaqtinchalik — qayta urinildi
    f = HTTPSRedirectCheck().run(e)
    assert f.status == Status.NOT_MEASURED and "HTTP tekshiruvi xatosi" in f.issues[0]


def test_http_probe_later_hop_refused_is_error(routes):
    table, _ = routes
    table.update({S: (200, {}), H: (301, {"Location": "http://b.uz/"}), "http://b.uz/": refused})
    assert site().http_probe["result"] == "error"


@pytest.mark.parametrize("handler,result", [(refused, "refused"), (timeout, "timeout"),
                                            (tls_broken, "tls_error")])
def test_no_https_main_measurement_from_http(routes, handler, result):
    table, seen = routes
    table.update({S: handler, H: (200, {"Server": "nginx"})})
    e = site()
    assert (e.url, e.final_url) == (H, H) and e.header_values("Server") == ["nginx"]
    assert e.https_error["result"] == result and e.https_error["url"] == S
    assert e.http_probe["result"] == "content"
    assert seen.count(H) == 1                    # HTTP javobi qayta so'ralmaydi
    assert [r.url for r in e.requests][-1] == H and S in [r.url for r in e.requests]


def test_cert_error_is_not_https_unavailable(routes):
    """Sertifikat xatosi — HTTPS bor: avvalgidek tekshiruvsiz o'qiladi."""
    table, seen = routes
    table.update({S: {"verified": cert_expired, "unverified": (200, {})}, H: (301, {"Location": S})})
    e = site()
    assert e.https_error is None and e.final_url == S and e.http_tls_verified is False
    assert seen == [S, f"{S} (tekshiruvsiz)", H]


def test_no_https_and_http_redirects_to_https_fails(routes):
    table, _ = routes
    table.update({S: refused, H: (301, {"Location": S})})
    with pytest.raises(RuntimeError, match="baholanadigan sahifa yo'q"):
        site()


def test_both_down_fails(routes):
    table, _ = routes
    table.update({S: refused, H: refused})
    with pytest.raises(RuntimeError, match="sayt javob bermadi"):
        site()


def test_https_reset_still_stops_the_scan(routes):
    table, _ = routes
    table.update({S: reset, H: (200, {})})
    with pytest.raises(httpx.ConnectError):
        site()


def test_probe_respects_port_policy(routes):
    table, seen = routes
    table.update({S: (200, {}), H: (301, {"Location": "http://a.uz:8080/"})})
    with pytest.raises(netguard.PortPolicyViolation):
        site(allowed_ports={80, 443})
    assert "http://a.uz:8080/" not in seen


def test_rate_limit_applies_to_both_chains(routes, fake_clock):
    table, _ = routes
    table.update({S: (200, {}), H: (301, {"Location": S})})
    site(limiter=ratelimit.HostRateLimiter(1.0))
    assert fake_clock.sleeps == [pytest.approx(1.0)]          # http://a.uz/ — https'dan keyin


# --- TLS check'lari: HTTPS yo'q -----------------------------------------------------

def test_tls_checks_missing_when_https_unavailable():
    from sergak.checks.transport import TLSCertificateCheck, TLSProtocolCheck
    e = Evidence(H, H, 200, [], tls={"skipped": "x"}, https_error={
        "url": S, "result": "refused", "error": "ConnectError: refused"})
    for c in (TLSCertificateCheck(), TLSProtocolCheck()):
        f = c.run(e)
        assert (f.status, f.quality) == (Status.MISSING, 0.0)
        assert f.issues == ["sayt HTTPS'ni qo'llab-quvvatlamaydi (ulanish rad etildi)"]


def test_old_http_only_evidence_keeps_not_applicable():
    """Eski dalil (https_error yo'q): HTTPS'siz sayt — avvalgidek taalluqli emas."""
    from sergak.checks.transport import TLSCertificateCheck
    e = Evidence(H, H, 200, [], tls={"skipped": "sayt HTTPS orqali ochilmaydi"})
    assert TLSCertificateCheck().run(e).status == Status.NOT_APPLICABLE


def test_https_redirect_rules_unchanged_without_probe():
    c = HTTPSRedirectCheck()
    assert c.run(Evidence(H, S, 200, [], redirect_chain=[H, S])).status == Status.OK
    assert c.run(Evidence(H, H, 200, [])).status == Status.MISSING
    https_start = c.run(Evidence(S, S, 200, []))
    assert https_start.status == Status.NOT_APPLICABLE and https_start.issues == []


# --- Engine va CLI ---------------------------------------------------------------

@pytest.fixture
def offline(monkeypatch, routes):
    calls = []
    monkeypatch.setattr(tls, "collect", lambda url, **k: calls.append(url) or ({"skipped": "test"}, []))
    monkeypatch.setattr(dnsrec, "collect", lambda *a, **k: ({"skipped": "test"}, []))
    monkeypatch.setattr(ratelimit, "resolve_ips", lambda host: ["192.0.2.1"])
    return (*routes, calls)


@pytest.mark.parametrize("raw", ["a.uz", "http://a.uz/ichki/sahifa?x=1"])
def test_engine_structure_and_requested_url(offline, raw):
    table, seen, tls_calls = offline
    table.update({S: (200, {}), H: (301, {"Location": S})})
    rep = Engine().scan(raw)
    assert seen == [S, H] and tls_calls == [S]
    assert rep.evidence.requested_url == raw and rep.evidence.http_probe["result"] == "redirect_https"
    assert next(f for f in rep.findings if f.check_id == "https_redirect").status == Status.OK
    d = rep.to_dict()
    assert d["schema_version"] == SCHEMA_VERSION == 4 and d["evidence"]["requested_url"] == raw
    assert Report.from_dict(d) == rep


def test_engine_no_https_skips_tls_connection(offline):
    table, _, tls_calls = offline
    table.update({S: refused, H: (200, {})})
    rep = Engine().scan("a.uz")
    assert tls_calls == []                                    # HTTPS'ga qayta ulanilmaydi
    f = {x.check_id: x for x in rep.findings}
    assert f["tls_cert"].status == f["tls_protocol"].status == Status.MISSING
    assert f["https_redirect"].status == Status.MISSING
    assert Report.from_dict(rep.to_dict()).evidence.https_error == rep.evidence.https_error


def test_engine_nonstandard_port_single_chain(offline):
    table, seen, _ = offline
    table.update({"http://a.uz:8000/": (200, {})})
    rep = Engine().scan("http://a.uz:8000/x")
    assert seen == ["http://a.uz:8000/"] and rep.evidence.http_probe is None


def test_cli_accepts_schemeless_input(offline, capsys):
    table, seen, _ = offline
    table.update({S: (200, {}), H: (301, {"Location": S})})
    assert main(["passive", "a.uz", "--json"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert seen == [S, H] and d["evidence"]["requested_url"] == "a.uz"


def test_engine_limiter_keys_by_ip(offline, fake_clock):
    """https://a.uz/ -> https://www.a.uz/: boshqa host, lekin bitta IP — oraliq saqlanadi."""
    table, _, _ = offline
    table.update({S: (301, {"Location": "https://www.a.uz/"}), "https://www.a.uz/": (200, {}),
                  H: (301, {"Location": S})})
    rep = Engine().scan("a.uz", min_interval=1.0)
    assert rep.evidence.toolchain["network"]["per_host_waited_seconds"] > 0


# --- Sur'at cheklovchisi IP bo'yicha ---------------------------------------------

class Clock:
    def __init__(self):
        self.now, self.sleeps = 0.0, []

    def monotonic(self):
        return self.now

    def sleep(self, s):
        self.sleeps.append(s)
        self.now += s


def test_limiter_same_ip_different_hosts_wait():
    clock = Clock()
    ips = {"a.uz": ["192.0.2.1"], "b.uz": ["192.0.2.1"], "c.uz": ["192.0.2.9"]}
    lim = ratelimit.HostRateLimiter(1.0, clock=clock, resolver=lambda h: ips[h])
    lim.before("a.uz")
    lim.after("a.uz")
    lim.before("c.uz")                                       # boshqa IP — kutmaydi
    assert clock.sleeps == []
    lim.before("b.uz")                                       # a.uz bilan bir IP
    assert clock.sleeps == [1.0]


def test_limiter_without_resolver_is_host_only():
    clock = Clock()
    lim = ratelimit.HostRateLimiter(1.0, clock=clock)
    lim.before("a.uz")
    lim.before("b.uz")
    assert clock.sleeps == [] and lim.keys("A.uz.") == ["a.uz"]


def test_limiter_resolver_result_cached():
    calls = []
    lim = ratelimit.HostRateLimiter(0, clock=Clock(),
                                    resolver=lambda h: calls.append(h) or ["192.0.2.1"])
    for _ in range(3):
        lim.before("a.uz")
        lim.after("a.uz")
    assert calls == ["a.uz"] and lim.keys("a.uz") == ["a.uz", "ip:192.0.2.1"]


def test_resolve_ips_swallows_errors(monkeypatch):
    import socket

    def boom(*a, **k):
        raise socket.gaierror("yo'q")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    assert ratelimit.resolve_ips("a.uz") == []


# --- Sxema 4 ----------------------------------------------------------------------

@pytest.mark.parametrize("field,value", [("requested_url", "a.uz"),
                                         ("http_probe", {"url": H, "result": "content"}),
                                         ("https_error", {"url": S, "result": "refused"})])
def test_v4_fields_rejected_in_older_schema(field, value):
    rep = Engine().analyze(Evidence(S, S, 200, [], **{field: value}))
    d = rep.to_dict()
    d["schema_version"] = 3
    with pytest.raises(SchemaError, match=field):
        Report.from_dict(d)
    d["evidence"][field] = None                              # null — ruxsat
    assert getattr(Report.from_dict(d).evidence, field) is None



# --- HTTPS'dan HTTP'ga yo'naltirish (QA-3: http.badssl.com) --------------------------

def test_https_downgrade_reuses_main_chain_and_tls_missing(offline):
    """https://a.uz/ -> http://a.uz/: http://a.uz/ bir marta so'raladi, TLS — yo'q."""
    table, seen, tls_calls = offline
    table.update({S: (301, {"Location": H}), H: (200, {})})
    rep = Engine().scan("a.uz")
    assert seen == [S, H]                                     # http://a.uz/ bir marta
    assert tls_calls == [H]           # haqiqiy kollektor http:// da ulanmasdan "skipped" qaytaradi
    probe = rep.evidence.http_probe
    assert (probe["result"], probe["chain"], probe["status_code"], probe["from_main_chain"]) == (
        "content", [H], 200, True)
    f = {x.check_id: x for x in rep.findings}
    assert f["https_redirect"].status == Status.MISSING
    for cid in ("tls_cert", "tls_protocol"):
        assert f[cid].status == Status.MISSING
        assert f[cid].issues == ["sayt HTTPS'ni qo'llab-quvvatlamaydi (HTTPS'dan HTTP'ga yo'naltiradi)"]


def test_main_chain_through_http_then_https_reused(routes):
    table, seen = routes
    table.update({S: (301, {"Location": H}), H: (301, {"Location": "https://www.a.uz/"}),
                  "https://www.a.uz/": (200, {})})
    e = site()
    assert seen == [S, H, "https://www.a.uz/"]
    assert (e.http_probe["result"], e.http_probe["chain"]) == ("redirect_https",
                                                               [H, "https://www.a.uz/"])


# --- Ulanish xatolari: har bir manzil (dual-stack, IPv6'siz tarmoq) --------------------

NETUNREACH = OSError(101, "Network is unreachable")


def _connect_fails(monkeypatch, *errors):
    """_connect_all barcha manzillarda muvaffaqiyatsiz (tartib bilan errors)."""
    from sergak.collectors import retry

    def fake(host, port, timeout, source_address=None):
        raise retry.AddressErrors(f"{host}:{port} — " + "; ".join(map(str, errors)), errors)
    monkeypatch.setattr(http, "_connect_all", fake)


@pytest.mark.parametrize("errors,kind,reason", [
    ((TimeoutError("timed out"), NETUNREACH), "ConnectTimeout", "timeout"),
    ((ConnectionRefusedError(111, "Connection refused"), NETUNREACH), "ConnectError", "refused"),
    ((NETUNREACH, ConnectionRefusedError(111, "Connection refused")), "ConnectError", "refused"),
    ((TimeoutError("timed out"), ConnectionRefusedError(111, "x")), "ConnectError", "refused"),
    ((NETUNREACH, OSError(113, "No route to host")), "ConnectError", None),
])
def test_backend_reports_most_meaningful_address_error(monkeypatch, errors, kind, reason):
    import httpcore
    _connect_fails(monkeypatch, *errors)
    with pytest.raises(getattr(httpcore, kind)) as e:
        http._address_errors_backend().connect_tcp("dual.example", 80, timeout=1)
    assert http.unreachable_reason(e.value) == reason
    for err in errors:                                         # barcha manzil xatolari matnda
        assert str(err) in str(e.value)


class FakeSocket:
    """socket.socket o'rnida: connect natijasi manzil bo'yicha (OUTCOMES)."""
    OUTCOMES: dict = {}
    log: list = []

    def __init__(self, family, kind, proto):
        self.family, self.closed = family, False

    def settimeout(self, t):
        self.timeout = t

    def bind(self, addr):
        FakeSocket.log.append(("bind", addr))

    def connect(self, address):
        FakeSocket.log.append(("connect", address[0], self.timeout))
        err = FakeSocket.OUTCOMES[address[0]]
        if err is not None:
            raise err

    def close(self):
        FakeSocket.log.append(("close", self.family))


@pytest.fixture
def fake_net(monkeypatch):
    import socket
    infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 80)),
             (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.2", 80)),
             (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 80, 0, 0))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: infos)
    monkeypatch.setattr(socket, "socket", FakeSocket)
    FakeSocket.log = []
    return FakeSocket


def test_connect_all_same_order_as_create_connection_and_collects(fake_net):
    from sergak.collectors import retry
    fake_net.OUTCOMES = {"192.0.2.1": TimeoutError("timed out"), "192.0.2.2": TimeoutError("t"),
                         "2001:db8::1": NETUNREACH}
    with pytest.raises(retry.AddressErrors) as e:
        http._connect_all("a.uz", 80, 5)
    assert [x[1] for x in fake_net.log if x[0] == "connect"] == ["192.0.2.1", "192.0.2.2",
                                                                "2001:db8::1"]
    assert all(x[2] == 5 for x in fake_net.log if x[0] == "connect")
    assert len(e.value.exceptions) == 3 and http.probe_reason(e.value) == "timeout"


def test_connect_all_returns_first_success_without_trying_rest(fake_net):
    fake_net.OUTCOMES = {"192.0.2.1": ConnectionRefusedError(111, "x"), "192.0.2.2": None,
                         "2001:db8::1": None}
    sock = http._connect_all("a.uz", 80, 5, ("0.0.0.0", 0))
    assert isinstance(sock, FakeSocket)
    assert [x[1] for x in fake_net.log if x[0] == "connect"] == ["192.0.2.1", "192.0.2.2"]
    assert ("bind", ("0.0.0.0", 0)) in fake_net.log


def test_backend_real_loopback_refused():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                                  # port yopiq — rad etiladi
    with http._client(True, 2) as client, pytest.raises(httpx.ConnectError) as e:
        client.get(f"http://127.0.0.1:{port}/")
    assert http.unreachable_reason(e.value) == "refused"


def test_client_uses_address_errors_backend():
    with http._client(False, 2) as client:
        backend = client._transport._pool._network_backend
    assert type(backend).__name__ == "AddressErrorsBackend"


def test_user_agent_identifies_the_tool_and_a_contact():
    from sergak import __version__
    assert http.USER_AGENT == (f"Sergak/{__version__} (+https://sergak.dev/scanner; "
                               f"contact@sergak.dev; passive security research)")
    with http._client(False, 2) as client:
        assert client.headers["User-Agent"] == http.USER_AGENT


# --- rules-v2.2: HTTP tekshiruvida host unreachable -----------------------------------

def host_unreach(request):
    raise httpx.ConnectError("[Errno 113] No route to host") from OSError(113, "No route to host")


def test_http_host_unreachable_retried_then_not_applicable(routes):
    table, seen = routes
    table.update({S: (200, {}), H: host_unreach})
    e = site()
    assert seen.count(H) == 2                                  # bitta qayta urinish
    assert e.http_probe["result"] == "host_unreachable"
    f = HTTPSRedirectCheck().run(e)
    assert (f.status, f.quality) == (Status.NOT_APPLICABLE, 0.0)
    assert f.issues == ["HTTP xizmati yetib bo'lmaydi (host unreachable)"]


def test_https_host_unreachable_unchanged(routes):
    """Qoida faqat HTTP tekshiruvi uchun: asosiy HTTPS'da qayta urinilmaydi va
    "HTTPS yo'q" deb hisoblanmaydi — skan avvalgidek to'xtaydi."""
    table, seen = routes
    table.update({S: host_unreach, H: (200, {})})
    with pytest.raises(httpx.ConnectError):
        site()
    assert seen == [S]


@pytest.mark.parametrize("errors,reason", [
    ((OSError(113, "No route to host"), NETUNREACH), "host_unreachable"),    # IPv4 113, IPv6 101
    ((NETUNREACH, OSError(113, "No route to host")), "host_unreachable"),
    ((OSError(113, "No route to host"), TimeoutError("timed out")), "timeout"),
    ((NETUNREACH, NETUNREACH), None),                                        # faqat oila yo'q
])
def test_probe_reason_ignores_missing_address_family(monkeypatch, errors, reason):
    import httpcore
    _connect_fails(monkeypatch, *errors)
    with pytest.raises((httpcore.ConnectError, httpcore.ConnectTimeout)) as e:
        http._address_errors_backend().connect_tcp("dual.example", 80, timeout=1)
    assert http.probe_reason(e.value) == reason
    picked = e.value.__cause__
    assert not (isinstance(picked, OSError) and picked.errno == 101) or reason is None
