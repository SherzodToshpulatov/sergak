"""Sur'at cheklovi: soxta soat bilan (haqiqiy kutishsiz)."""
import importlib.util
import json
import ssl
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path

import httpx
import pytest

from sergak import config, research
from sergak.cli import main
from sergak.collectors import dnsrec, http, netguard, ratelimit, tls as tlscol
from sergak.engine import Engine
from sergak.evidence import Evidence

ROOT = Path(__file__).resolve().parent.parent


# --- Cheklovchining o'zi -------------------------------------------------------

def test_first_request_no_wait(fake_clock):
    lim = ratelimit.HostRateLimiter(1.0)
    lim.before("a.example")
    assert fake_clock.sleeps == []


def test_consecutive_requests_wait_interval(fake_clock):
    lim = ratelimit.HostRateLimiter(1.0)
    lim.before("a.example"); lim.after("a.example")
    fake_clock.advance(0.4)
    lim.before("A.example.")                              # kalit: kichik harf, nuqtasiz
    assert fake_clock.sleeps == [pytest.approx(0.6)]
    assert lim.waited == {"a.example": pytest.approx(0.6)}


def test_interval_measured_from_end_of_previous(fake_clock):
    # Uzoq davom etgan (masalan, timeout bo'lgan) so'rovdan keyin ham to'liq oraliq.
    lim = ratelimit.HostRateLimiter(1.0)
    lim.before("a.example")
    fake_clock.advance(10)                                # so'rov 10 s davom etdi
    lim.after("a.example")
    lim.before("a.example")
    assert fake_clock.sleeps == [pytest.approx(1.0)]


def test_hosts_are_independent(fake_clock):
    lim = ratelimit.HostRateLimiter(1.0)
    for h in ("a.example", "b.example", "c.example"):
        lim.before(h); lim.after(h)
    assert fake_clock.sleeps == []


def test_zero_disables_and_negative_rejected(fake_clock):
    lim = ratelimit.HostRateLimiter(0)
    for _ in range(3):
        lim.before("a.example"); lim.after("a.example")
    assert fake_clock.sleeps == []
    with pytest.raises(ValueError):
        ratelimit.HostRateLimiter(-1)


# --- HTTP ----------------------------------------------------------------------

def _mock(monkeypatch, handler):
    monkeypatch.setattr(http, "_client", lambda verify, timeout: httpx.Client(
        transport=httpx.MockTransport(partial(handler, verify)), follow_redirects=False))
    monkeypatch.setattr(netguard, "check_url", lambda url: None)


def test_http_redirects_same_host_are_spaced(monkeypatch, fake_clock):
    routes = {"https://a.example/": "https://a.example/1", "https://a.example/1": "https://a.example/2"}

    def handler(verify, request):
        to = routes.get(str(request.url))
        return httpx.Response(301, headers={"Location": to}) if to else httpx.Response(200)
    _mock(monkeypatch, handler)
    http.collect("https://a.example/")
    assert fake_clock.sleeps == [pytest.approx(1.0)] * 2


def test_http_redirect_to_other_host_not_delayed(monkeypatch, fake_clock):
    def handler(verify, request):
        if request.url.host == "a.example":
            return httpx.Response(301, headers={"Location": "https://b.example/"})
        return httpx.Response(200)
    _mock(monkeypatch, handler)
    http.collect("https://a.example/")
    assert fake_clock.sleeps == []


def test_http_retry_waits_at_least_interval(monkeypatch, fake_clock):
    calls = []

    def handler(verify, request):
        calls.append(fake_clock.now)
        if len(calls) == 1:
            fake_clock.advance(10)                        # timeout 10 s davom etdi
            raise httpx.ReadTimeout("timeout", request=request)
        return httpx.Response(200)
    _mock(monkeypatch, handler)
    http.collect("https://a.example/")
    assert fake_clock.sleeps == [pytest.approx(1.0)]       # timeout tugagandan keyin 1 s
    assert calls[1] - calls[0] == pytest.approx(11.0)


def test_http_unverified_retry_waits(monkeypatch, fake_clock):
    def handler(verify, request):
        if verify:
            try:
                e = ssl.SSLCertVerificationError(1, "x")
                e.verify_code, e.verify_message = 10, "certificate has expired"
                raise e
            except ssl.SSLCertVerificationError as e:
                raise httpx.ConnectError("cert", request=request) from e
        return httpx.Response(200)
    _mock(monkeypatch, handler)
    http.collect("https://a.example/")
    assert fake_clock.sleeps == [pytest.approx(1.0)]


# --- TLS va AIA ----------------------------------------------------------------

def test_tls_second_handshake_waits(monkeypatch, fake_clock):
    from test_measurement import DER

    def handshake(host, port, ctx, timeout):
        if ctx.verify_mode == ssl.CERT_REQUIRED:
            e = ssl.SSLCertVerificationError(1, "x")
            e.verify_code, e.verify_message = 10, "certificate has expired"
            raise e
        return {"protocol": "TLSv1.3", "cipher": "X", "cipher_bits": 128, "der": DER}
    monkeypatch.setattr(tlscol, "_handshake", handshake)
    tlscol.collect("https://a.example/", block_private=False)
    assert fake_clock.sleeps == [pytest.approx(1.0)]


def test_shared_limiter_spaces_http_then_tls(monkeypatch, fake_clock):
    lim = ratelimit.HostRateLimiter(1.0)
    _mock(monkeypatch, lambda verify, request: httpx.Response(200))
    http.collect("https://a.example/", limiter=lim)
    monkeypatch.setattr(tlscol, "_handshake", lambda *a: (_ for _ in ()).throw(
        ConnectionRefusedError(111, "refused")))
    tlscol.collect("https://a.example/", block_private=False, limiter=lim)
    assert fake_clock.sleeps == [pytest.approx(1.0)]


def test_aia_fetches_rate_limited_per_host(monkeypatch, fake_clock):
    from test_cert_error import fake_fetch, make_cert  # noqa: F401  (PKI yordamchilari)
    import datetime as dt

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    k = {n: ec.generate_private_key(ec.SECP256R1()) for n in ("r", "x", "i", "l")}
    root = make_cert("R", k["r"], "R", k["r"], ca=True)
    cross = make_cert("X", k["x"], "R", k["r"], ca=True)
    inter = make_cert("I", k["i"], "X", k["x"], ca=True, aia="http://ca.example/x.crt")
    leaf = make_cert("t.example", k["l"], "I", k["i"], ca=False,
                     aia="http://ca.example/i.crt", san="t.example")
    der = lambda c: c.public_bytes(serialization.Encoding.DER)  # noqa: E731
    files = {"http://ca.example/i.crt": der(inter), "http://ca.example/x.crt": der(cross)}
    monkeypatch.setattr(netguard, "check_url", lambda url: None)
    res, _ = tlscol.complete_chain(der(leaf), "t.example", roots=[root],
                                   fetch=fake_fetch(files, []))
    assert res["chain_completed"]
    assert fake_clock.sleeps == [pytest.approx(1.0)]       # ikki AIA — bitta host


def test_dns_not_rate_limited(fake_clock):
    from test_tls_dns import FakeResolver, A
    dnsrec.collect("t.example", resolver=FakeResolver({("t.example", "A"): A}))
    assert fake_clock.sleeps == []


# --- Engine va dalil -------------------------------------------------------------

def _offline(monkeypatch):
    _mock(monkeypatch, lambda verify, request: httpx.Response(200))
    monkeypatch.setattr(tlscol, "collect", lambda *a, **k: ({"skipped": "x"}, []))
    monkeypatch.setattr(dnsrec, "collect", lambda *a, **k: ({"skipped": "x"}, []))


def test_engine_records_applied_values(monkeypatch, fake_clock):
    _offline(monkeypatch)
    rep = Engine().scan("https://a.example/", min_interval=2.5,
                        network={"batch_pause": 5.0, "batch_paused_seconds": 3.2})
    # https://a.example/ dan keyin HTTP tekshiruvi (http://a.example/) — o'sha host, 2.5 s
    assert rep.evidence.toolchain["network"] == {
        "batch_pause": 5.0, "batch_paused_seconds": 3.2,
        "per_host_min_interval": 2.5, "per_host_waited_seconds": 2.5}
    back = Evidence.from_dict(json.loads(json.dumps(rep.evidence.to_dict())))
    assert back.toolchain["network"]["per_host_min_interval"] == 2.5


def test_engine_default_interval(monkeypatch):
    _offline(monkeypatch)
    assert Engine().scan("https://a.example/").evidence.toolchain["network"][
        "per_host_min_interval"] == ratelimit.DEFAULT_MIN_INTERVAL == 1.0


# --- Konfiguratsiya --------------------------------------------------------------

def test_network_defaults(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert config.load()["network"] == {"per_host_min_interval": 1.0, "batch_pause": 5.0,
                                        "batch_jitter": 1.0}


@pytest.mark.parametrize("text,ok", [
    ("[network]\nper_host_min_interval = 2\nbatch_pause = 0\n", True),
    ("[network]\nper_host_min_interval = -1\n", False),
    ("[network]\nbatch_pause = \"tez\"\n", False),
    ("[network]\nbatch_pause = true\n", False),
    ("[network]\nparallel = 3\n", False),
])
def test_network_validation(tmp_path, text, ok):
    p = tmp_path / "s.toml"
    p.write_text(text)
    if ok:
        net = config.load(p)["network"]
        assert (net["per_host_min_interval"], net["batch_pause"]) == (2.0, 0.0)
    else:
        with pytest.raises(config.ConfigError):
            config.load(p)


def test_cli_passes_interval_from_config(tmp_path, monkeypatch):
    seen = {}

    def scan(self, url, **kw):
        seen.update(kw)
        return Engine().analyze(Evidence(url, url, 200, []))
    monkeypatch.setattr(Engine, "scan", scan)
    (tmp_path / "s.toml").write_text("[network]\nper_host_min_interval = 3\n")
    assert main(["passive", "https://a.example", "--json", "--config",
                 str(tmp_path / "s.toml")]) == 0
    assert seen["min_interval"] == 3.0


def test_cli_bad_network_config_stops_before_scan(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(Engine, "scan", lambda *a, **k: pytest.fail("skan bo'lmasligi kerak"))
    (tmp_path / "s.toml").write_text("[network]\nper_host_min_interval = -2\n")
    with pytest.raises(SystemExit) as e:
        main(["passive", "https://a.example", "--config", str(tmp_path / "s.toml")])
    assert e.value.code == 2 and "manfiy" in capsys.readouterr().err


# --- research: skanlar orasidagi pauza ----------------------------------------------

def _attempt_at(path, seconds_ago, now):
    t = datetime.fromtimestamp(now - seconds_ago, tz=timezone.utc)
    path.write_text(json.dumps({"time": t.isoformat(timespec="seconds")}) + "\n")


@pytest.mark.parametrize("ago,jitter,expected", [
    (2.0, 0.5, 3.5),          # 5 + 0.5 - 2
    (10.0, 0.5, 0.0),         # pauza o'tib bo'lgan
    (0.0, 0.0, 5.0),
])
def test_research_batch_pause(tmp_path, monkeypatch, fake_clock, ago, jitter, expected):
    monkeypatch.setattr(research._rng, "uniform", lambda a, b: b)
    now = 1_800_000_000.0
    p = tmp_path / "attempts.jsonl"
    _attempt_at(p, ago, now)
    waited = research.batch_pause(p, 5.0, jitter, now=now)
    assert waited == pytest.approx(expected)
    assert fake_clock.sleeps == ([pytest.approx(expected)] if expected else [])


def test_research_batch_pause_without_history(tmp_path, fake_clock):
    assert research.batch_pause(tmp_path / "yoq.jsonl", 5.0, 1.0) == 0.0
    assert fake_clock.sleeps == []


def test_research_cli_pauses_and_records(tmp_path, monkeypatch, fake_clock):
    from test_attempts import DNS, TLS
    seen = {}

    def scan(self, url, **kw):
        seen.update(kw)
        return Engine().analyze(Evidence(url, url, 200, [], vantage=kw.get("vantage", ""),
                                         tls=TLS, dns=DNS))
    monkeypatch.setattr(Engine, "scan", scan)
    monkeypatch.setattr(research._rng, "uniform", lambda a, b: 0.0)
    now = 1_800_000_000.0                                   # qat'iy vaqt: test barqaror
    monkeypatch.setattr(research.time, "time", lambda: now)
    att = tmp_path / "a.jsonl"
    _attempt_at(att, 1.0, now)
    assert main(["passive", "https://a.example", "--research", "--vantage", "T",
                 "--pool", str(tmp_path / "p.jsonl"), "--attempts", str(att)]) == 0
    assert fake_clock.sleeps == [pytest.approx(4.0)]          # 5 - 1
    assert seen["network"]["batch_pause"] == 5.0
    assert seen["network"]["batch_paused_seconds"] == pytest.approx(4.0)


# --- review_scan: saytlar va urinishlar orasidagi pauza -------------------------------

def _review_scan():
    import sys
    sys.path.insert(0, str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location("review_scan", ROOT / "scripts" / "review_scan.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_review_scan_pauses_between_sites_and_attempts(tmp_path, monkeypatch, fake_clock):
    from test_review_scripts import runner_from
    scan = _review_scan()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(scan._rng, "uniform", lambda a, b: 0.25)
    monkeypatch.setattr(scan, "run_cli", runner_from({
        "http://a.example": ["ok"], "http://b.example": ["reset", "ok"],
        "http://c.example": ["ok"]}))
    scan.main(["http://a.example", "http://b.example", "http://c.example",
               "--dir", str(tmp_path / "r")])
    # 4 ta urinish: birinchisidan oldin pauza yo'q, qolgan 3 tasidan oldin 5 + 0.25 s
    assert fake_clock.sleeps == [pytest.approx(5.25)] * 3
