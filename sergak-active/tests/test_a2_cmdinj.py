"""A2.5 command injection (faqat time-based): mock yoki 127.0.0.1. A2 "topdim" demaydi —
signal + ishonch (AD-16). Ishonch HAR DOIM o'rta. XAVFSIZLIK: faqat kechikish (sleep/
timeout), buyruq natijasi o'qilmaydi, sleep <= 3s."""
import inspect
import json
import re

import pytest

from sergak import target as targets
from sergak.checks.base import Phase, Status
from sergak_active import cli, coverage, rules, survey as survey_mod
from sergak_active.checks.a2_5 import CommandInjectionCheck
from sergak_active.scope import Scope, ScopeGate
from sergak_active.survey import Survey, collect
from sergak_active.transport import ActiveTransport, RawResponse

from conftest import FakeClock, FakeResolver, GOOD_HEADERS
from test_a0_family import ANSWERS, PathSite, https_site
from test_a2 import cli_args

HTML = [("Content-Type", "text/html")]
SLEEP_RE = re.compile(r"sleep 3|timeout /t 3")


def html(body, status=200):
    return RawResponse(status, list(HTML), body if isinstance(body, bytes) else body.encode())


def links(*hrefs):
    return (b"<html>" + b"".join(f'<a href="{h}">x</a>'.encode() for h in hrefs)
            + b"</html>")


def site(handlers, clock, home_links, host="example.uz"):
    routes = https_site(host=host)
    routes[("https", host, "/")] = html(links(*home_links))

    def dispatch(call):
        from urllib.parse import parse_qsl, urlsplit
        parts = urlsplit(call["target"])
        if parts.path == "/":
            return html(links(*home_links))
        fn = handlers.get(parts.path)
        if fn is None:
            return html(b"<html>404</html>", status=404)
        qs = parse_qsl(parts.query, keep_blank_values=True)
        return fn(qs[0][1] if qs else "", clock)

    routes[("https", host)] = dispatch
    return routes


def run(clock, handlers, home_links, *, budget=None, **kw):
    target = targets.parse("https://example.uz")
    gate = ScopeGate(Scope.parse("example.uz"), FakeResolver(ANSWERS), allow_private=True)
    gate.start(target.host)
    s = PathSite(site(handlers, clock, home_links))
    transport = ActiveTransport(gate, clock=clock, connector=s, budget=budget or 300, **kw)
    survey = collect(transport, target, token="0123456789abcdef", active_vuln=True)
    return survey, transport, s


def by_param(probes):
    return {p.parameter: p for p in probes}


# --- handlerlar -------------------------------------------------------------------

def h_vuln(value, clock):            # sleep/timeout -> 3s kechikish
    if SLEEP_RE.search(value):
        clock.t += 3.0
    else:
        clock.t += 0.02
    return html(b"<html>natija</html>")


def h_safe(value, clock):            # metabelgi ishlamaydi (sanitizatsiya) -> kechikish yo'q
    clock.t += 0.02
    return html(b"<html>ok</html>")


def h_jitter(value, clock):          # faqat kichik jitter, hech qachon 3s
    clock.t += 0.1
    return html(b"<html>ok</html>")


# --- tasdiq / ishonch -------------------------------------------------------------

def test_sleep_delay_is_medium_confidence_never_high(clock):
    s, t, _ = run(clock, {"/ping": h_vuln}, ["/ping?host=127.0.0.1"])
    p = by_param(s.cmdinj)["host"]
    assert p.suspicious and p.confidence == "medium"           # HAR DOIM o'rta, hech qachon yuqori
    assert p.variant == "semicolon" and p.baseline_ms is not None and p.payload_ms >= 3000
    f = CommandInjectionCheck().evaluate(s)
    assert (f.check_id, f.status, f.quality, f.phase, f.cwe) == (
        "a2_5_command_injection", Status.MISCONFIGURED, 0.0, Phase.ACTIVE, "CWE-78")
    assert "ishonch o'rta" in f.issues[0] and "kechikish" in f.issues[0]


def test_confidence_is_never_high_for_any_variant(clock):
    # har variant alohida: faqat o'sha metabelgi ishlaydi
    for idx, (variant, payload) in enumerate(rules.CMD_SLEEP_PAYLOADS):
        meta = payload  # masalan ";sleep 3"

        def only_this(value, c, _m=meta):
            if _m in value:
                c.t += 3.0
            else:
                c.t += 0.02
            return html(b"ok")

        s, t, _ = run(FakeClock(), {"/c": only_this}, ["/c?cmd=run"])
        p = by_param(s.cmdinj)["cmd"]
        assert p.confidence == "medium" and p.variant == variant, (variant, p.variant)


def test_jitter_only_is_not_confirmed(clock):
    s, t, _ = run(clock, {"/j": h_jitter}, ["/j?host=1.1.1.1"])
    p = by_param(s.cmdinj)["host"]
    assert p.confidence is None and not p.suspicious
    assert CommandInjectionCheck().evaluate(s).status == Status.OK


def test_unstable_server_relative_threshold_rejects(clock):
    state = {"n": 0}

    def h_unstable(value, c):
        if SLEEP_RE.search(value):
            c.t += 3.0
            return html(b"ok")
        state["n"] += 1
        c.t += (6.0 if state["n"] % 2 else 0.1)                # juda beqaror baseline
        return html(b"ok")

    s, t, _ = run(clock, {"/u": h_unstable}, ["/u?host=1.1.1.1"])
    p = by_param(s.cmdinj)["host"]
    assert p.confidence is None                                # 3s < baseline_median + 3×std
    assert CommandInjectionCheck().evaluate(s).status == Status.OK


def test_sanitized_param_is_ok(clock):
    s, t, _ = run(clock, {"/r": h_safe}, ["/r?cmd=ls"])
    assert by_param(s.cmdinj)["cmd"].confidence is None
    assert CommandInjectionCheck().evaluate(s).status == Status.OK


# --- baseline URL bo'yicha ulashiladi ---------------------------------------------

def test_baseline_shared_per_url(clock):
    """Bir URL'da ikki nomzod parametr: baseline bir marta olinadi (ulashiladi)."""
    s, t, site_ = run(clock, {"/x": h_safe}, ["/x?host=a&cmd=b"])   # bir URL, ikki param
    probes = by_param(s.cmdinj)
    assert set(probes) == {"host", "cmd"}
    # baseline (parametrsiz /x?host=a&cmd=b) FAQAT 3 marta so'ralgan (ulashilgan)
    from urllib.parse import urlsplit
    clean = [c for c in site_.calls if urlsplit(c["target"]).path == "/x"
             and not SLEEP_RE.search(c["target"]) and "sgk" not in c["target"]
             and "'" not in c["target"] and "etc" not in c["target"]
             and "probe" not in c["target"] and "%24" not in c["target"]]
    # ikkala probe bir xil baseline_ms (ulashilgan vaqtlar)
    assert probes["host"].baseline_ms == probes["cmd"].baseline_ms


def test_separate_urls_get_separate_baselines(clock):
    s, t, _ = run(clock, {"/a": h_safe, "/b": h_safe}, ["/a?host=1", "/b?host=2"])
    assert len({p.url for p in s.cmdinj}) == 2 and len(s.cmdinj) == 2


# --- XAVFSIZLIK: faqat kechikish, natija o'qilmaydi -------------------------------

def _sent_values(site_):
    from urllib.parse import parse_qsl, urlsplit
    return [v for c in site_.calls for _, v in parse_qsl(urlsplit(c["target"]).query,
                                                        keep_blank_values=True)]


def test_only_sleep_timeout_payloads_no_other_command(clock):
    s, t, site_ = run(clock, {"/ping": h_vuln}, ["/ping?host=127.0.0.1"])
    cmd_values = [v for v in _sent_values(site_) if "sleep" in v.lower() or "timeout" in v.lower()]
    assert cmd_values                                          # kechikish payloadlari yuborilgan
    for v in cmd_values:
        low = v.lower()
        for tok in rules.FORBIDDEN_CMD_TOKENS:
            assert tok not in low, (v, tok)                    # cat/id/whoami/ping/... YO'Q
    # qoidalar jadvalida ham faqat kechikish
    for name, payload in rules.CMD_SLEEP_PAYLOADS:
        assert "sleep 3" in payload or "timeout /t 3" in payload
        for tok in rules.FORBIDDEN_CMD_TOKENS:
            assert tok not in payload, (payload, tok)


def test_ping_is_never_used(clock):
    """ping tarmoqqa chiqadi — ishlatilmaydi; Windows uchun sof timeout."""
    assert all("ping" not in p for _, p in rules.CMD_SLEEP_PAYLOADS)
    assert any("timeout" in p for _, p in rules.CMD_SLEEP_PAYLOADS)   # Windows kechikishi bor
    joined = " ".join(p for _, p in rules.CMD_SLEEP_PAYLOADS).lower()
    for net in ("ping", "curl", "wget", "nc ", "http"):
        assert net not in joined


def test_sleep_never_exceeds_three_seconds():
    for name, payload in rules.CMD_SLEEP_PAYLOADS:
        for m in re.finditer(r"sleep (\d+)|timeout /t (\d+)", payload):
            assert int(m.group(1) or m.group(2)) <= 3


def test_command_output_is_never_read_or_stored(clock):
    SECRET = "UID_1000_root_SECRET42"

    def h_leak(value, c):
        # zaif server buyruq NATIJASINI qaytarardi — lekin biz ;id yubormaymiz, faqat ;sleep
        if SLEEP_RE.search(value):
            c.t += 3.0
        return html(f"<html>buyruq natijasi: {SECRET}</html>".encode())

    s, t, _ = run(clock, {"/ping": h_leak}, ["/ping?host=1.1.1.1"])
    f = CommandInjectionCheck().evaluate(s)
    stored = (json.dumps(s.to_dict(), ensure_ascii=False) + repr(s) + repr(f)
              + json.dumps(t.evidence().probes, ensure_ascii=False) + repr(t.probes))
    assert SECRET not in stored                                # javob mazmuni saqlanmaydi
    p = by_param(s.cmdinj)["host"]
    assert set(p.to_dict()) == {"url", "parameter", "state", "measured", "status", "suspicious",
                                "confidence", "variant", "baseline_ms", "payload_ms", "reason",
                                "probe_ids"}
    assert "body" not in json.dumps(t.evidence().probes)       # jurnalda tana yo'q


def test_cmdinj_probe_has_no_body_field():
    assert "body" not in inspect.getsource(survey_mod.CmdInjProbe)
    fields = set(survey_mod.CmdInjProbe.__dataclass_fields__)
    assert fields == {"url", "parameter", "state", "status", "suspicious", "confidence",
                      "variant", "baseline_ms", "payload_ms", "reason", "probe_ids"}


# --- parametr tanlash -------------------------------------------------------------

def test_candidate_selection(clock):
    home = ["/a?cmd=x", "/b?q=salom dunyo", "/c?host=1.2.3.4", "/d?msg=hello+world"]
    handlers = {k: h_safe for k in ("/a", "/b", "/c", "/d")}
    s, t, _ = run(clock, handlers, home)
    tested = {p.parameter for p in s.cmdinj}
    assert "cmd" in tested and "host" in tested                # nomzod nom
    # q="salom dunyo" (bo'shliq) -> arg emas; msg="hello world" -> arg emas
    assert "q" not in tested and "msg" not in tested
    assert not rules.looks_like_cmd_arg("salom dunyo")


def test_no_candidate_params_is_not_applicable(clock):
    s, t, _ = run(clock, {"/x": h_safe}, ["/x?q=hello+world"])
    assert s.cmdinj == []
    f = CommandInjectionCheck().evaluate(s)
    assert f.status == Status.NOT_APPLICABLE and "buyruq-nomzod parametr yo'q" in f.issues[0]


def test_param_limit_is_five(clock):
    home = [f"/e{i}?host=1.1.1.{i}" for i in range(8)]
    s, t, _ = run(clock, {f"/e{i}": h_safe for i in range(8)}, home)
    assert len(s.cmdinj) == survey_mod.MAX_CMDINJ_PARAMS == 5


# --- budjet -----------------------------------------------------------------------

def test_budget_exhaustion_marks_not_measured(clock):
    s, t, _ = run(clock, {"/ping": h_vuln}, ["/ping?host=1.1.1.1"], budget=6)
    assert t.evidence().budget["complete"] is False
    assert s.cmdinj is not None and all(not p.measured for p in s.cmdinj)
    assert CommandInjectionCheck().evaluate(s).status == Status.NOT_MEASURED


def test_default_budget_fits_a_small_scan():
    from sergak_active import transport as tr
    a0 = 4 + (tr.MAX_REDIRECTS + 1) + 1 + 20 * 2 + 2 + 1 + rules.MAX_PARENT_DIRS + \
        rules.MAX_EXPOSED_PATHS
    one_cmd = rules.TIME_BASELINE_REQUESTS + rules.TIME_PAYLOAD_REQUESTS   # birinchi variant tasdiq
    assert a0 + one_cmd <= tr.DEFAULT_BUDGET


# --- AD-9 -------------------------------------------------------------------------

def test_cmdinj_does_not_change_coverage(clock, monkeypatch):
    clean, _, _ = run(FakeClock(), {"/r": h_safe}, ["/r?host=1.1.1.1"])
    dirty, _, _ = run(FakeClock(), {"/ping": h_vuln}, ["/ping?host=1.1.1.1"])
    assert CommandInjectionCheck().evaluate(dirty).status == Status.MISCONFIGURED
    assert coverage.for_survey(clean) == coverage.for_survey(dirty)
    seen = []
    real = coverage.score_effectiveness
    monkeypatch.setattr(coverage, "score_effectiveness",
                        lambda fs, pr: seen.append(fs) or real(fs, pr))
    coverage.for_survey(dirty)
    assert not {f.check_id for fs in seen for f in fs if f.check_id.startswith("a2_")}
    assert "cmdinj" not in inspect.getsource(coverage)


# --- CLI --------------------------------------------------------------------------

def cli_run(handlers, clock, home_links, *, json=False, budget=None):
    s = PathSite(site(handlers, clock, home_links))
    code = cli.run_active(cli_args(active_vuln=True, json=json, budget=budget),
                          resolver=FakeResolver(ANSWERS), connector=s, clock=clock)
    return code, s


def test_cli_table_shows_a2_5(clock, capsys):
    code, _ = cli_run({"/ping": h_vuln}, clock, ["/ping?host=1.1.1.1"])
    out = capsys.readouterr().out
    assert code == 0
    assert "SIGNAL  a2.5 command injection signali [CWE-78] · ishonch o'rta" in out
    assert "variant ;" in out or "nuqtali vergul" in out


def test_cli_json_a2_5(clock, capsys):
    code, _ = cli_run({"/ping": h_vuln}, clock, ["/ping?host=1.1.1.1"], json=True)
    doc = json.loads(capsys.readouterr().out)
    cm = next(f for f in doc["a2_findings"] if f["check_id"] == "a2_5_command_injection")
    assert (cm["status"], cm["cwe"], cm["confidence"]) == ("misconfigured", "CWE-78", "medium")
    assert cm["commands"][0]["variant"] == "semicolon" and cm["commands"][0]["confidence"] == "medium"
    assert len(doc["a2_findings"]) == 5                        # A2 TO'LIQ: 5 check
    assert doc["active_rules_version"] == "active-rules-v6-dev"
    assert "a2" not in json.dumps(doc["coverage"])
    journal = {p["id"] for p in doc["active"]["probes"]}
    assert all(set(f.get("probe_ids", [])) <= journal for f in doc["a2_findings"])


def test_run_without_transport_is_unmeasured():
    from sergak.evidence import Evidence
    ev = Evidence("https://example.uz/", "https://example.uz/", 200, [])
    assert CommandInjectionCheck().run(ev).status == Status.NOT_MEASURED
    assert CommandInjectionCheck().evaluate(Survey()).status == Status.NOT_MEASURED


# --- 127.0.0.1 stend: haqiqiy soket + haqiqiy kechikish ---------------------------

def test_a2_5_over_a_real_socket_with_real_delay(monkeypatch, capsys):
    import http.server
    import socketserver
    import threading
    import time as _time
    from urllib.parse import parse_qsl, urlsplit

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_GET(self):
            parts = urlsplit(self.path)
            qs = dict(parse_qsl(parts.query, keep_blank_values=True))
            v = qs.get("host", "")
            if parts.path == "/":
                body = links("/ping?host=127.0.0.1")
            elif parts.path == "/ping":
                if SLEEP_RE.search(v):
                    _time.sleep(0.4)                           # haqiqiy kechikish (test uchun qisqa)
                body = b"<html>ok</html>"
            else:
                body = b"<html>404</html>"
            st = 200 if parts.path in ("/", "/ping") else 404
            self.send_response(st)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    monkeypatch.setattr(cli, "system_resolver", lambda host: ["127.0.0.1"])
    monkeypatch.setattr(survey_mod, "time_confirmed",
                        lambda b, p: __import__("statistics").median(p)
                        > __import__("statistics").median(b) + 0.25)
    port = srv.server_address[1]
    try:
        from sergak.cli import main
        code = main(["active", f"http://example.uz:{port}", "--scope", "example.uz",
                     "--allow-private", "--i-understand", "--active-vuln", "--rate", "5", "--json"])
        out, _ = capsys.readouterr()
    finally:
        srv.shutdown()
        srv.server_close()
    doc = json.loads(out)
    assert code == 0
    cm = next(f for f in doc["a2_findings"] if f["check_id"] == "a2_5_command_injection")
    assert cm["status"] == "misconfigured" and cm["confidence"] == "medium"
    assert "body" not in json.dumps(doc["active"]["probes"])
