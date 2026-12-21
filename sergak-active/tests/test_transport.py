"""ActiveTransport: budjet, tezlik, redirect, serverga moslashish, jurnal.
Soxta connector va soxta soat — tarmoq ham, haqiqiy kutish ham yo'q."""
import inspect
import json
import threading
from datetime import datetime, timezone

import pytest

from sergak.evidence import ActiveEvidence, Evidence
from sergak_active import __version__, transport as tr
from sergak_active.scope import Scope, ScopeGate
from sergak_active.transport import ActiveTransport, RawResponse, collecting

from conftest import FakeConnector, FakeResolver

NOW = datetime(2026, 11, 12, 10, 0, 0, tzinfo=timezone.utc)
ANSWERS = {"example.uz": ["93.184.216.34"], "www.example.uz": ["93.184.216.35"],
           "a.example.uz": ["93.184.216.36"]}


def make(clock, script=(), *, scope="example.uz,www.example.uz", took=0.0, **kw):
    resolver = FakeResolver(ANSWERS)
    gate = ScopeGate(Scope.parse(scope), resolver)
    gate.start("example.uz")
    conn = FakeConnector(script, clock=clock, took=took)
    t = ActiveTransport(gate, clock=clock, connector=conn, now=lambda: NOW, **kw)
    t.test_resolver = resolver
    return t, conn


def resp(status=200, headers=(), body=b"ok"):
    return RawResponse(status, list(headers), body)


def redirect(location, status=302):
    return resp(status, [("Location", location)], b"")


# --- chaqiruvchi xatolari: darhol ValueError --------------------------------

@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "TRACE", "CONNECT",
                                    "put", "Delete", "PROPFIND", "", None, "GET /x"])
def test_only_get_head_and_options(clock, method):
    """Holat o'zgartiruvchi/xavfli usullar transportda RAD ETILADI: A1.1 ularni faqat
    Allow sarlavhasidan o'qiydi, yuborishning yo'li yo'q."""
    t, conn = make(clock)
    with pytest.raises(ValueError, match="ruxsat etilmagan"):
        t.request(method, "https://example.uz/")
    with pytest.raises(ValueError):
        t.fetch(method, "https://example.uz/")
    assert conn.calls == [] and t.probes == [] and t.used == 0
    assert tr.ALLOWED_METHODS == {"GET", "HEAD", "OPTIONS"}


def test_get_head_and_options_are_sent(clock):
    t, conn = make(clock)
    assert t.request("get", "https://example.uz/").measured
    assert t.head("https://example.uz/").measured
    assert t.request("options", "https://example.uz/").measured
    assert [c["method"] for c in conn.calls] == ["GET", "HEAD", "OPTIONS"]
    assert [p["method"] for p in t.probes] == ["GET", "HEAD", "OPTIONS"] and t.used == 3
    with pytest.raises(ValueError, match="tanasi"):            # OPTIONS ham tanasiz
        t.request("OPTIONS", "https://example.uz/", body=b"x")
    assert len(conn.calls) == 3


def test_origin_is_the_only_extra_header(clock):
    t, conn = make(clock)
    ex = t.request("GET", "https://example.uz/", origin="https://probe.sergak.invalid")
    assert ex.measured
    assert dict(conn.calls[0]["headers"])["Origin"] == "https://probe.sergak.invalid"
    assert [k for k, _ in conn.calls[0]["headers"]] == ["Host", "User-Agent", "Accept",
                                                       "Accept-Encoding", "Connection", "Origin"]
    assert t.probes[0]["origin"] == "https://probe.sergak.invalid"       # jurnalda
    t.request("GET", "https://example.uz/")                             # Origin'siz: o'zgarmagan
    assert "Origin" not in dict(conn.calls[1]["headers"]) and "origin" not in t.probes[1]
    assert set(inspect.signature(t.request).parameters) == {"method", "url", "body", "origin",
                                                            "forbidden_ok"}
    assert "origin" not in inspect.signature(t.fetch).parameters


@pytest.mark.parametrize("origin", [
    "probe.sergak.invalid", "https://probe.sergak.invalid/", "https://probe.sergak.invalid/x",
    "https://probe.sergak.invalid?a=1", "https://u:p@probe.sergak.invalid", "ftp://x.invalid",
    "null", "*", "", "https://", "https://a.invalid\r\nX-Injected: 1", "https://a.invalid b",
    "https://a.invalid\tb", "HTTPS://A.INVALID", "https://a.invalid:99999", 5, b"https://a.invalid"])
def test_bad_origin_is_refused(clock, origin):
    t, conn = make(clock)
    with pytest.raises(ValueError, match="Origin"):
        t.request("GET", "https://example.uz/", origin=origin)
    assert conn.calls == [] and t.probes == []


def test_origin_with_port_and_unsent_request_is_logged(clock):
    t, conn = make(clock, budget=1)
    t.request("GET", "https://example.uz/", origin="http://probe.sergak.invalid:8080")
    ex = t.request("GET", "https://example.uz/", origin="https://probe.sergak.invalid")
    assert ex.outcome == "budget_exhausted" and len(conn.calls) == 1
    assert [p.get("origin") for p in t.probes] == ["http://probe.sergak.invalid:8080",
                                                   "https://probe.sergak.invalid"]


def test_body_and_bad_urls_are_refused(clock):
    t, conn = make(clock)
    with pytest.raises(ValueError, match="tanasi"):
        t.request("GET", "https://example.uz/", body=b"x")
    for url in ("ftp://example.uz/", "file:///etc/passwd", "example.uz", "", None,
                "https://user:pw@example.uz/", "https://example.uz:99999/", "https:///x"):
        with pytest.raises(ValueError):
            t.request("GET", url)
    assert "headers" not in inspect.signature(t.request).parameters     # erkin header yo'q
    assert conn.calls == [] and t.probes == []


@pytest.mark.parametrize("kw", [
    {"rate": 5.01}, {"rate": 6}, {"rate": 0}, {"rate": -1}, {"rate": "2"}, {"rate": True},
    {"budget": 501}, {"budget": 0}, {"budget": -5}, {"budget": 1.5}, {"budget": 10**6},
    {"timeout": 30.5}, {"timeout": 0}, {"timeout": -1}, {"timeout": 3600},
    {"allowed_ports": ()}, {"allowed_ports": (0,)}, {"allowed_ports": (70000,)},
])
def test_limits_cannot_be_exceeded(clock, kw):
    with pytest.raises(ValueError):
        make(clock, **kw)


def test_limit_defaults_and_maximums(clock):
    t, _ = make(clock)
    assert (t.rate, t.budget, t.timeout) == (2.0, 150, 10.0)
    assert (tr.MAX_RATE, tr.MAX_BUDGET, tr.MAX_TIMEOUT) == (5.0, 500, 30.0)
    t, _ = make(clock, rate=5, budget=500, timeout=30)
    assert (t.rate, t.budget, t.timeout) == (5.0, 500, 30.0)
    assert tr.validate_limits() == (2.0, 150, 10.0)


def test_gate_is_mandatory(clock):
    with pytest.raises(TypeError, match="ScopeGate"):
        ActiveTransport(None)
    with pytest.raises(TypeError):
        ActiveTransport(Scope.parse("example.uz"))


# --- ulanish: faqat mahkamlangan IP -----------------------------------------

def test_connects_to_pinned_ip_with_host_name_for_sni_and_host_header(clock):
    t, conn = make(clock)
    ex = t.get("https://Example.UZ/a/b?x=1&y=2#frag")
    c = conn.calls[0]
    assert (c["ip"], c["port"], c["host"], c["scheme"]) == ("93.184.216.34", 443, "example.uz",
                                                             "https")
    assert c["target"] == "/a/b?x=1&y=2"                         # fragment yuborilmaydi
    headers = dict(c["headers"])
    assert headers["Host"] == "example.uz"
    assert headers["User-Agent"] == f"Sergak-Active/{__version__} (+https://sergak.dev/scanner)"
    assert headers["Accept-Encoding"] == "identity" and headers["Connection"] == "close"
    assert ex.ip == "93.184.216.34" and ex.url == "https://example.uz/a/b?x=1&y=2"
    t.get("http://www.example.uz/")
    c = conn.calls[1]
    assert (c["ip"], c["port"], c["scheme"], dict(c["headers"])["Host"]) == \
        ("93.184.216.35", 80, "http", "www.example.uz")


def test_user_agent():
    assert tr.USER_AGENT == "Sergak-Active/0.13.0.dev0 (+https://sergak.dev/scanner)"


def test_never_resolves_again_even_if_dns_changes(clock):
    t, conn = make(clock)
    calls_after_start = list(t.test_resolver.calls)
    t.test_resolver.answers["example.uz"] = ["10.0.0.5"]          # rebinding urinishi
    for _ in range(4):
        assert t.get("https://example.uz/").measured
    assert {c["ip"] for c in conn.calls} == {"93.184.216.34"}
    assert t.test_resolver.calls == calls_after_start             # resolver chaqirilmagan


def test_transport_module_has_no_resolution_code():
    src = inspect.getsource(tr)
    for forbidden in ("getaddrinfo", "gethostbyname", "import socket", "create_connection",
                      "import dns", "httpx", "requests", "urllib.request"):
        assert forbidden not in src, forbidden
    # yagona tarmoq nuqtasi — pinned_connect, u IP-literaldan boshqasini qabul qilmaydi
    with pytest.raises(ValueError):
        tr.pinned_connect(ip="example.uz", port=80, host="example.uz", scheme="http",
                          method="GET", target="/", headers=[], timeout=1)


def test_no_other_network_code_in_package():
    import pathlib
    import sergak_active
    root = pathlib.Path(sergak_active.__file__).parent
    for f in root.rglob("*.py"):
        if f.name == "transport.py":
            continue
        text = f.read_text(encoding="utf-8")
        for forbidden in ("import socket", "http.client", "httpx", "urllib.request", "import ssl",
                          "getaddrinfo"):
            assert forbidden not in text, (f.name, forbidden)


# --- scope va port siyosati --------------------------------------------------

def test_out_of_scope_host_is_not_sent(clock):
    t, conn = make(clock, scope="example.uz")
    ex = t.get("https://www.example.uz/")
    assert (ex.outcome, ex.measured, ex.status) == ("out_of_scope", False, None)
    assert "www.example.uz" in ex.error and conn.calls == [] and t.used == 0
    entry = t.probes[0]
    assert entry["sent"] is False and entry["outcome"] == "out_of_scope" and entry["ip"] is None
    assert t.stopped is None                                     # skan davom etadi
    assert t.get("https://example.uz/").measured
    b = t.evidence().budget
    assert (b["complete"], b["stop_reason"]) == (False, None)    # o'lchanmagan narsa bor


def test_port_policy(clock):
    t, conn = make(clock)
    ex = t.get("https://example.uz:8443/")
    assert (ex.outcome, ex.measured) == ("port_policy", False) and "8443" in ex.error
    assert conn.calls == [] and t.probes[0]["sent"] is False and t.probes[0]["port"] == 8443
    t2, conn2 = make(clock, allowed_ports=(80, 443, 8443))
    assert t2.get("https://example.uz:8443/").measured
    assert conn2.calls[0]["port"] == 8443
    assert dict(conn2.calls[0]["headers"])["Host"] == "example.uz:8443"


def test_wildcard_host_pinned_on_first_use_and_gate_errors_are_measurement_errors(clock):
    t, conn = make(clock, scope="example.uz,*.example.uz")
    assert t.get("https://a.example.uz/").measured and conn.calls[0]["ip"] == "93.184.216.36"
    t.test_resolver.answers["int.example.uz"] = ["192.168.0.7"]
    ex = t.get("https://int.example.uz/")
    assert (ex.outcome, ex.measured) == ("error", False)
    assert "PrivateAddressBlocked" in ex.error and len(conn.calls) == 1
    ex = t.get("https://gone.example.uz/")
    assert ex.outcome == "error" and "ResolutionError" in ex.error and len(conn.calls) == 1


# --- tezlik va parallellik ---------------------------------------------------

def test_rate_waits_from_end_of_previous_request(clock):
    t, conn = make(clock, took=0.2)                               # har so'rov 0.2 s davom etadi
    ends = []
    for _ in range(4):
        t.get("https://example.uz/")
        ends.append(clock.t)
    assert clock.sleeps == [0.5, 0.5, 0.5]                        # 2 so'rov/s: tugaganidan 0.5 s
    assert all(round(b - a, 6) == 0.7 for a, b in zip(ends, ends[1:]))


@pytest.mark.parametrize("rate,gap", [(5, 0.2), (1, 1.0), (0.5, 2.0)])
def test_rate_setting(clock, rate, gap):
    t, _ = make(clock, rate=rate)
    t.get("https://example.uz/")
    t.get("https://example.uz/")
    assert clock.sleeps == [gap]


def test_no_wait_when_enough_time_passed(clock):
    t, _ = make(clock)
    t.get("https://example.uz/")
    clock.t += 3
    t.get("https://example.uz/")
    assert clock.sleeps == []


def test_rate_applies_across_hosts(clock):
    t, _ = make(clock)
    t.get("https://example.uz/")
    t.get("https://www.example.uz/")
    assert clock.sleeps == [0.5]


def test_parallelism_is_one():
    from conftest import FakeClock
    active, peak = [0], [0]
    guard = threading.Lock()
    gate_open = threading.Event()

    def slow(call):
        with guard:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        gate_open.wait(0.05)
        with guard:
            active[0] -= 1
        return resp()

    clock = FakeClock()
    t, conn = make(clock, [slow] * 6)
    threads = [threading.Thread(target=t.get, args=("https://example.uz/",)) for _ in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(5)
    assert len(conn.calls) == 6 and peak[0] == 1
    assert [p["id"] for p in t.probes] == [f"p{i:04d}" for i in range(1, 7)]


# --- budjet ------------------------------------------------------------------

def test_budget_exhaustion_stops_and_marks_incomplete(clock):
    t, conn = make(clock, budget=3)
    assert [t.get("https://example.uz/").outcome for _ in range(3)] == ["response"] * 3
    assert t.evidence().budget["complete"] is True
    ex = t.get("https://example.uz/")
    assert (ex.outcome, ex.measured) == ("budget_exhausted", False)
    assert t.stopped == "budget_exhausted" and len(conn.calls) == 3 and t.used == 3
    assert t.get("https://example.uz/").outcome == "budget_exhausted"     # keyingilari ham
    assert len(conn.calls) == 3
    assert t.evidence().budget == {"limit": 3, "used": 3, "rate": 2.0, "timeout": 10.0,
                                   "complete": False, "stop_reason": "budget_exhausted"}
    assert [p["sent"] for p in t.probes] == [True, True, True, False, False]


def test_budget_counts_redirect_hops(clock):
    """Buzuq redirect zanjiri budjetni chetlab o'tolmaydi: har qadam sanaladi."""
    loop = [redirect("/a"), redirect("/b")] * 50
    t, conn = make(clock, loop, budget=4)
    results = [t.fetch("GET", "https://example.uz/") for _ in range(3)]
    assert len(conn.calls) == 4 and t.used == 4                  # jami — budjetdan oshmaydi
    assert results[0].outcome == "budget_exhausted" and not results[0].measured
    assert t.stopped == "budget_exhausted"
    assert all(r.outcome == "budget_exhausted" and len(r.exchanges) == 1 for r in results[1:])


def test_budget_counts_429_and_503_retries(clock):
    script = [resp(429, [("Retry-After", "1")]), resp(200),
              resp(503, [("Retry-After", "1")]), resp(200),
              resp(429, [("Retry-After", "1")]), resp(200)]
    t, conn = make(clock, script, budget=5)
    assert t.get("https://example.uz/").measured and t.used == 2          # 429 + qayta
    assert t.get("https://example.uz/").measured and t.used == 4          # 503 + qayta
    ex = t.get("https://example.uz/")                                     # 429, qaytaga budjet yo'q
    assert ex.outcome == "budget_exhausted" and t.used == 5 and len(conn.calls) == 5
    assert len(ex.probe_ids) == 2 and t.stopped == "budget_exhausted"
    assert t.evidence().budget["used"] == 5


def test_unsent_attempts_do_not_consume_budget(clock):
    t, conn = make(clock, scope="example.uz", budget=2)
    for _ in range(5):
        t.get("https://evil.uz/")
        t.get("https://example.uz:8443/")
    assert t.used == 0 and conn.calls == []
    assert t.get("https://example.uz/").measured


# --- javob tanasi va timeout -------------------------------------------------

def test_body_is_capped_at_64_kb(clock):
    t, _ = make(clock, [RawResponse(200, [], b"x" * (64 * 1024), True),
                        RawResponse(200, [], b"y" * 200_000),         # buzuq connector ham kesiladi
                        resp(200, body=b"z" * 100)])
    a, b, c = (t.get("https://example.uz/") for _ in range(3))
    assert (len(a.body), a.truncated) == (65536, True)
    assert (len(b.body), b.truncated) == (65536, True)
    assert (len(c.body), c.truncated) == (100, False)
    assert [(p["bytes"], p["truncated"]) for p in t.probes] == [(65536, True), (65536, True),
                                                                (100, False)]
    assert tr.MAX_BODY_BYTES == 64 * 1024


def test_timeout_is_measurement_error_and_passed_to_connector(clock):
    t, conn = make(clock, [TimeoutError("timed out"), resp()], timeout=7)
    ex = t.get("https://example.uz/")
    assert (ex.outcome, ex.measured, ex.status) == ("timeout", False, None)
    assert "timeout (7 s)" in ex.error and conn.calls[0]["timeout"] == 7.0
    assert t.stopped is None and t.used == 1                     # sanaladi, skan davom etadi
    assert t.get("https://example.uz/").measured
    assert t.probes[0]["outcome"] == "timeout" and t.probes[0]["sent"] is True
    assert t.evidence().budget["complete"] is False


def test_tls_and_network_errors_are_measurement_errors(clock):
    import http.client
    import ssl
    t, _ = make(clock, [ssl.SSLCertVerificationError("certificate verify failed"),
                        ConnectionRefusedError("refused"), http.client.BadStatusLine("x"),
                        resp()])
    outcomes = [t.get("https://example.uz/") for _ in range(4)]
    assert [o.outcome for o in outcomes] == ["tls_error", "error", "error", "response"]
    assert not any(o.measured for o in outcomes[:3]) and t.stopped is None
    assert "certificate verify failed" in outcomes[0].error


# --- redirect ---------------------------------------------------------------

def test_request_does_not_follow_redirects(clock):
    t, conn = make(clock, [redirect("https://www.example.uz/")])
    ex = t.get("https://example.uz/")
    assert ex.status == 302 and ex.header("LOCATION") == "https://www.example.uz/"
    assert len(conn.calls) == 1


def test_fetch_follows_redirects_inside_scope(clock):
    t, conn = make(clock, [redirect("https://www.example.uz/", 301), redirect("/uz/?a=1"),
                           resp(200, body=b"<html>")])
    f = t.fetch("GET", "http://example.uz/")
    assert f.measured and f.outcome == "response" and f.final.status == 200
    assert f.urls == ("http://example.uz/", "https://www.example.uz/",
                      "https://www.example.uz/uz/?a=1")
    assert [(c["ip"], c["port"]) for c in conn.calls] == [("93.184.216.34", 80),
                                                          ("93.184.216.35", 443),
                                                          ("93.184.216.35", 443)]
    assert f.probe_ids == ("p0001", "p0002", "p0003") and t.used == 3
    assert t.evidence().budget["complete"] is True


def test_fetch_keeps_method(clock):
    t, conn = make(clock, [redirect("/a", 303), redirect("/b", 307), resp()])
    assert t.fetch("HEAD", "https://example.uz/").measured
    assert [c["method"] for c in conn.calls] == ["HEAD"] * 3


@pytest.mark.parametrize("location", ["https://evil.uz/", "//evil.uz/x", "https://sub.example.uz/",
                                      "http://example.uz.evil.uz/", "https://93.184.216.34/"])
def test_redirect_out_of_scope_is_not_followed(clock, location):
    t, conn = make(clock, [redirect(location), resp()])
    f = t.fetch("GET", "https://example.uz/")
    assert (f.outcome, f.measured) == ("out_of_scope", False)
    assert len(conn.calls) == 1                                  # tashqariga so'rov ketmagan
    assert len(f.exchanges) == 2 and f.final.status is None
    assert [p["sent"] for p in t.probes] == [True, False]
    assert t.probes[1]["outcome"] == "out_of_scope" and t.probes[1]["ip"] is None
    assert t.stopped is None                                     # topilma ham, to'xtash ham emas
    b = t.evidence().budget
    assert (b["complete"], b["stop_reason"]) == (False, None)


@pytest.mark.parametrize("location", ["mailto:a@example.uz", "javascript:alert(1)",
                                      "ftp://example.uz/x", "https://u:p@example.uz/"])
def test_redirect_to_non_http_target_is_not_followed(clock, location):
    t, conn = make(clock, [redirect(location)])
    f = t.fetch("GET", "https://example.uz/")
    assert (f.outcome, f.measured) == ("out_of_scope", False) and len(conn.calls) == 1
    assert "redirect kuzatilmadi" in f.error and t.probes[-1]["sent"] is False


def test_redirect_to_disallowed_port_is_not_followed(clock):
    t, conn = make(clock, [redirect("https://example.uz:8443/")])
    f = t.fetch("GET", "https://example.uz/")
    assert (f.outcome, f.measured) == ("port_policy", False) and len(conn.calls) == 1


def test_redirect_limit_is_five_hops(clock):
    t, conn = make(clock, [redirect(f"/{i}") for i in range(1, 6)] + [resp()])
    f = t.fetch("GET", "https://example.uz/")
    assert f.measured and len(conn.calls) == 6                   # 5 qadam — ruxsat
    t, conn = make(clock, [redirect(f"/{i}") for i in range(1, 20)])
    f = t.fetch("GET", "https://example.uz/")
    assert (f.outcome, f.measured) == ("redirect_limit", False)
    assert len(conn.calls) == 6 and "5 qadamdan oshdi" in f.error
    assert t.stopped is None                                     # faqat shu o'lchov bajarilmadi
    assert t.evidence().budget["complete"] is False
    assert t.evidence().budget["stop_reason"] == "redirect_limit"
    assert tr.MAX_REDIRECTS == 5


def test_redirect_without_location_is_a_plain_response(clock):
    t, _ = make(clock, [resp(302)])
    f = t.fetch("GET", "https://example.uz/")
    assert f.measured and f.final.status == 302


# --- 429 / 503 ---------------------------------------------------------------

@pytest.mark.parametrize("status", [429, 503])
def test_retry_after_seconds_is_obeyed(clock, status):
    t, conn = make(clock, [resp(status, [("Retry-After", "7")]), resp(200)])
    ex = t.get("https://example.uz/")
    assert ex.measured and ex.status == 200 and len(conn.calls) == 2
    assert clock.sleeps == [7.0]                                 # Retry-After, keyin darhol
    assert ex.probe_ids == ("p0001", "p0002") and ex.probe_id == "p0002"
    assert [(p["outcome"], p["status"]) for p in t.probes] == [("throttled", status),
                                                              ("response", 200)]
    assert t.evidence().budget["complete"] is True               # oxir-oqibat o'lchandi


def test_retry_after_missing_or_garbage_defaults_to_30_s(clock):
    t, _ = make(clock, [resp(429), resp(200), resp(503, [("Retry-After", "soon")]), resp(200)])
    assert t.get("https://example.uz/").measured
    assert t.get("https://example.uz/").measured
    assert clock.sleeps == [30.0, 0.5, 30.0]              # 0.5 — ikki so'rov orasidagi tezlik kutishi


def test_retry_after_http_date(clock):
    t, _ = make(clock, [resp(503, [("Retry-After", "Thu, 12 Nov 2026 10:00:45 GMT")]), resp(200)])
    assert t.get("https://example.uz/").measured and clock.sleeps == [45.0]
    assert tr.parse_retry_after("Thu, 12 Nov 2026 09:00:00 GMT", NOW) == 0.0     # o'tgan sana
    assert tr.parse_retry_after(None, NOW) is None and tr.parse_retry_after("-5", NOW) is None


def test_retry_after_longer_than_120_s_stops_scan(clock):
    t, conn = make(clock, [resp(429, [("Retry-After", "121")]), resp(200)])
    ex = t.get("https://example.uz/")
    assert (ex.outcome, ex.measured, ex.status) == ("throttled", False, 429)
    assert clock.sleeps == [] and len(conn.calls) == 1 and t.stopped == "throttled"
    assert "121 s" in ex.error
    t, _ = make(clock, [resp(429, [("Retry-After", "120")]), resp(200)])
    assert t.get("https://example.uz/").measured and clock.sleeps[-1] == 120.0


def test_third_consecutive_throttle_stops_scan(clock):
    t, conn = make(clock, [resp(429, [("Retry-After", "2")]), resp(503, [("Retry-After", "3")]),
                           resp(429, [("Retry-After", "4")]), resp(200)])
    ex = t.get("https://example.uz/")
    assert (ex.outcome, ex.measured) == ("throttled", False) and "ketma-ket 3 marta" in ex.error
    assert len(conn.calls) == 3
    assert clock.sleeps == [2.0, 3.0]                            # uchinchisidan keyin kutilmaydi
    assert t.stopped == "throttled"
    after = t.get("https://example.uz/")
    assert (after.outcome, after.measured) == ("stopped", False) and len(conn.calls) == 3
    b = t.evidence().budget
    assert (b["complete"], b["stop_reason"], b["used"]) == (False, "throttled", 3)


def test_other_status_resets_throttle_counter(clock):
    one = [resp(429, [("Retry-After", "1")]), resp(429, [("Retry-After", "1")]), resp(200)]
    t, conn = make(clock, one * 3)
    for _ in range(3):
        assert t.get("https://example.uz/").measured             # 2 ta ketma-ket, keyin 200
    assert t.stopped is None and len(conn.calls) == 9


def test_throttled_response_is_never_a_measurement(clock):
    t, _ = make(clock, [resp(429, [("Retry-After", "999")], b"rate limited")])
    ex = t.get("https://example.uz/")
    assert not ex.measured and ex.outcome != "response"


# --- WAF --------------------------------------------------------------------

CF_HTML = b"<html><title>Just a moment...</title></html>"


@pytest.mark.parametrize("response", [
    resp(403, [("cf-mitigated", "challenge")], b""),
    resp(200, [("CF-Mitigated", "Challenge")], b""),
    resp(403, [("Server", "cloudflare")], CF_HTML),
    resp(503, [("CF-RAY", "8a1b2c-FRA")], CF_HTML),
    resp(403, [("Server", "cloudflare")], b"<title>Attention Required! | Cloudflare</title>"),
    resp(403, [], b"<h1>Access Denied - Sucuri Website Firewall</h1>"),
    resp(403, [("X-Sucuri-Block", "1")], b""),
    resp(403, [], b"Request unsuccessful. Incapsula incident ID: 123-456"),
    resp(405, [("x-amzn-waf-action", "captcha")], b""),
])
def test_waf_signature_stops_scan_as_measurement_error(clock, response):
    t, conn = make(clock, [response, resp(200)])
    ex = t.get("https://example.uz/")
    assert (ex.outcome, ex.measured) == ("blocked", False)
    assert "o'lchov xatosi, topilma emas" in ex.error and t.stopped == "blocked"
    assert clock.sleeps == []                                    # 503 challenge'da kutilmaydi
    assert t.get("https://example.uz/").outcome == "stopped" and len(conn.calls) == 1
    b = t.evidence().budget
    assert (b["complete"], b["stop_reason"]) == (False, "blocked")
    assert t.probes[0]["outcome"] == "blocked" and t.probes[0]["status"] == response.status


@pytest.mark.parametrize("response", [
    resp(200, [("Server", "cloudflare"), ("CF-RAY", "x")], b"<html>oddiy sahifa</html>"),
    resp(200, [("Server", "cloudflare")], CF_HTML),              # 200 sahifadagi matn — belgi emas
    resp(403, [("Server", "nginx")], b"<h1>403 Forbidden</h1>"),
    resp(403, [("Server", "nginx")], CF_HTML),                   # Cloudflare belgisisiz
    resp(404, [], b"Access Denied"),
    resp(200, [], b"<script src='/_Incapsula_Resource?x'></script>"),
])
def test_conservative_table_does_not_flag_ordinary_responses(clock, response):
    assert tr.waf_signature(response.status, response.headers, response.body) is None
    t, _ = make(clock, [response])
    assert t.get("https://example.uz/").measured and t.stopped is None


def test_five_consecutive_403_means_blocked(clock):
    t, conn = make(clock, [resp(403)] * 10)
    outcomes = [t.get("https://example.uz/").outcome for _ in range(6)]
    assert outcomes == ["response"] * 4 + ["blocked", "stopped"]
    assert len(conn.calls) == 5 and t.stopped == "blocked"
    assert "ketma-ket 5 ta 403" in t.probes[4]["error"]


def test_403_counter_resets_on_other_status(clock):
    t, _ = make(clock, ([resp(403)] * 4 + [resp(200)]) * 3)
    assert all(t.get("https://example.uz/").measured for _ in range(15))
    assert t.stopped is None


# --- Ctrl+C / xato: yig'ilgan dalil saqlanadi --------------------------------

def test_ctrl_c_saves_incomplete_evidence(clock):
    t, conn = make(clock, [resp(), resp(), KeyboardInterrupt()])
    saved = []
    with pytest.raises(KeyboardInterrupt):
        with collecting(t, saved.append):
            for _ in range(10):
                t.get("https://example.uz/")
    assert len(saved) == 1 and isinstance(saved[0], ActiveEvidence)
    ev = saved[0]
    assert [p["outcome"] for p in ev.probes] == ["response", "response", "interrupted"]
    assert ev.probes[2]["sent"] is True and ev.probes[2]["status"] is None
    assert ev.budget["complete"] is False and ev.budget["stop_reason"] == "interrupted"
    assert ev.budget["used"] == 3 and t.stopped == "interrupted"
    assert t.get("https://example.uz/").outcome == "stopped" and len(conn.calls) == 3


def test_ctrl_c_between_requests_is_also_saved(clock):
    t, _ = make(clock)
    saved = []
    with pytest.raises(KeyboardInterrupt):
        with collecting(t, saved.append):
            t.get("https://example.uz/")
            raise KeyboardInterrupt
    assert saved[0].budget["stop_reason"] == "interrupted" and len(saved[0].probes) == 1


def test_unexpected_error_is_loud_and_saved(clock):
    t, _ = make(clock, [resp(), RuntimeError("connector buzildi")])
    saved = []
    with pytest.raises(RuntimeError, match="connector buzildi"):
        with collecting(t, saved.append):
            t.get("https://example.uz/")
            t.get("https://example.uz/")
    assert saved[0].budget == {"limit": 150, "used": 2, "rate": 2.0, "timeout": 10.0,
                               "complete": False, "stop_reason": "error"}
    assert saved[0].probes[1]["outcome"] == "error"
    assert "RuntimeError: connector buzildi" in saved[0].probes[1]["error"]


def test_error_in_caller_code_is_saved_too(clock):
    t, _ = make(clock)
    saved = []
    with pytest.raises(ZeroDivisionError):
        with collecting(t, saved.append):
            t.get("https://example.uz/")
            1 / 0
    assert saved[0].budget["stop_reason"] == "error" and saved[0].budget["complete"] is False


def test_collecting_saves_complete_evidence_on_normal_exit(clock):
    t, _ = make(clock)
    saved = []
    with collecting(t, saved.append):
        t.get("https://example.uz/")
    assert saved[0].budget["complete"] is True and saved[0].budget["stop_reason"] is None


# --- jurnal va ActiveEvidence ------------------------------------------------

def test_every_attempt_is_logged_with_stable_id(clock):
    t, _ = make(clock, [resp(200, body=b"hello"), redirect("https://evil.uz/"),
                        TimeoutError("t")], took=0.142, scope="example.uz")
    t.get("https://example.uz/a?x=1")
    t.fetch("HEAD", "https://example.uz/b")
    t.get("https://example.uz/c")
    t.get("https://example.uz:8443/")
    assert [p["id"] for p in t.probes] == ["p0001", "p0002", "p0003", "p0004", "p0005"]
    assert t.probes[0] == {
        "id": "p0001", "method": "GET", "url": "https://example.uz/a?x=1", "host": "example.uz",
        "ip": "93.184.216.34", "port": 443, "sent": True, "outcome": "response", "status": 200,
        "bytes": 5, "truncated": False, "started_at": "2026-11-12T10:00:00.000+00:00",
        "elapsed_ms": 142, "error": None}
    assert [(p["method"], p["sent"], p["outcome"]) for p in t.probes[1:]] == [
        ("HEAD", True, "response"), ("HEAD", False, "out_of_scope"),
        ("GET", True, "timeout"), ("GET", False, "port_policy")]
    keys = set(t.probes[0])
    assert all(set(p) == keys for p in t.probes)
    assert "body" not in keys and "headers" not in keys          # mazmun jurnalga yozilmaydi
    snapshot = t.evidence().probes
    t.get("https://example.uz/d")
    assert len(snapshot) == 5 and [p["id"] for p in t.probes][:5] == [p["id"] for p in snapshot]


def test_evidence_fits_core_schema_5(clock):
    t, _ = make(clock, [resp(200, body=b"SECRET-BODY", headers=[("Set-Cookie", "sid=SECRET")])],
                scope="example.uz,www.example.uz,*.example.uz")
    t.get("https://example.uz/")
    active = t.evidence()
    assert active.scope == {"hosts": ["example.uz", "www.example.uz"],
                            "wildcards": ["*.example.uz"],
                            "pinned": {"example.uz": "93.184.216.34",
                                       "www.example.uz": "93.184.216.35"},
                            "allow_private": False}
    assert active.budget == {"limit": 150, "used": 1, "rate": 2.0, "timeout": 10.0,
                             "complete": True, "stop_reason": None}
    ev = Evidence("https://example.uz/", "https://example.uz/", 200, [], active=active)
    text = json.dumps(ev.to_dict())
    assert "SECRET" not in text
    assert Evidence.from_dict(json.loads(text)).active == active  # yadro sxemasi o'zgarmagan


def test_transport_never_creates_findings():
    src = inspect.getsource(tr)
    assert "Finding" not in src.replace("Finding yaratmaydi", "").replace("Finding.probe_ids", "")
    assert "sergak.checks" not in src and "Status" not in src
