"""A2.2 SQL injection: error/boolean/time, mock yoki 127.0.0.1. A2.2 "SQLi topdim"
demaydi — signal + ishonch (AD-16). XAVFSIZLIK: ma'lumot chiqarilmaydi, SLEEP <= 3s."""
import inspect
import json
import re

import pytest

from sergak import target as targets
from sergak.checks.base import Phase, Status
from sergak_active import cli, coverage, rules, survey as survey_mod
from sergak_active.checks.a2_2 import SqlInjectionCheck
from sergak_active.scope import Scope, ScopeGate
from sergak_active.survey import Survey, collect
from sergak_active.transport import ActiveTransport, RawResponse

from conftest import FakeClock, FakeResolver, GOOD_HEADERS
from test_a0_family import ANSWERS, PathSite, https_site
from test_a2 import cli_args

HTML = [("Content-Type", "text/html")]


def html(body, status=200):
    return RawResponse(status, list(HTML), body if isinstance(body, bytes) else body.encode())


def links(*paths):
    return (b"<html>" + b"".join(f'<a href="{p}">x</a>'.encode() for p in paths)
            + b"</html>")


def sqli_site(handlers, clock, home=None, host="example.uz"):
    """handlers: {yo'l: fn(value, clock) -> RawResponse}. Bosh sahifa shu yo'llarga
    bittadan parametrli havola beradi. Noma'lum yo'l — 404."""
    routes = https_site(host=host)
    paths = home or [f"{p}?v=5" for p in handlers]
    routes[(host and "https", host, "/")] = html(links(*paths))

    def dispatch(call):
        from urllib.parse import parse_qsl, urlsplit
        parts = urlsplit(call["target"])
        if parts.path == "/":
            return html(links(*paths))
        fn = handlers.get(parts.path)
        if fn is None:
            return html(b"<html>topilmadi</html>", status=404)
        qs = parse_qsl(parts.query, keep_blank_values=True)
        value = qs[0][1] if qs else ""
        return fn(value, clock)

    routes[("https", host)] = dispatch
    return routes


def run_sqli(clock, handlers, *, scope="example.uz", budget=None, home=None, **kw):
    target = targets.parse("https://example.uz")
    gate = ScopeGate(Scope.parse(scope), FakeResolver(ANSWERS), allow_private=True)
    gate.start(target.host)
    site = PathSite(sqli_site(handlers, clock, home=home))
    transport = ActiveTransport(gate, clock=clock, connector=site, budget=budget or 200, **kw)
    s = collect(transport, target, token="0123456789abcdef", active_vuln=True)
    return s, transport, site


def by_param(probes):
    return {p.parameter: p for p in probes}


# --- handlerlar ---------------------------------------------------------------------

def h_error(value, clock):
    clock.t += 0.02
    if "'" in value or '"' in value:
        return html(b"Database error: You have an error in your SQL syntax near ''")
    return html(b"<html>mahsulot 5</html>")


def h_generic_500(value, clock):    # (c): tirnoq 5xx, lekin SQL imzosi yo'q
    clock.t += 0.02
    if "'" in value:
        return html(b"<html><h1>500 Internal Server Error</h1></html>", status=500)
    return html(b"<html>sahifa</html>")


def h_boolean(value, clock):        # rost -> uzun, yolg'on -> qisqa, deterministik
    clock.t += 0.02
    if "1'='1" in value:
        return html(b"<html>" + b"qator " * 200 + b"</html>")
    if "1'='2" in value:
        return html(b"<html>natija yo'q</html>")
    return html(b"<html>" + b"qator " * 200 + b"</html>")


_counter = {"n": 0}


def h_dynamic(value, clock):        # har safar katta farq -> izchillik yo'q
    clock.t += 0.02
    _counter["n"] += 1
    return html(b"<html>" + b"x" * (100 * _counter["n"]) + b"</html>")


def h_token_noise(value, clock):    # rost/yolg'on farqi katta, lekin har javobda kichik token
    clock.t += 0.02
    _counter["n"] += 1
    token = f"<!-- req {_counter['n']} -->".encode()       # ~15 bayt shovqin (< 2%)
    if "1'='2" in value:
        return html(b"<html>natija yo'q " + token + b"</html>")
    return html(b"<html>" + b"qator " * 200 + token + b"</html>")


def h_time(value, clock):           # SLEEP -> 3s; tirnoq -> 5xx (shubhali qiladi)
    if "SLEEP" in value or "pg_sleep" in value or "WAITFOR" in value:
        clock.t += 3.0
        return html(b"<html>kechikdi</html>")
    if "'" in value or '"' in value:
        return html(b"<html>500</html>", status=500)
    clock.t += 0.02
    return html(b"<html>normal</html>")


def h_clean(value, clock):          # hech qanday signal: ' -> oddiy 200, imzosiz
    clock.t += 0.02
    return html(b"<html>toza sahifa</html>")


def h_jitter(value, clock):         # shubhali (5xx), lekin sleep ishlamaydi -> tasdiq yo'q
    if "SLEEP" in value or "pg_sleep" in value or "WAITFOR" in value:
        clock.t += 0.1                                      # jitter, 3s emas
        return html(b"<html>ok</html>")
    if "'" in value:
        return html(b"<html>500</html>", status=500)
    clock.t += 0.1
    return html(b"<html>ok</html>")


# --- error-based --------------------------------------------------------------------

@pytest.mark.parametrize("body, expected", [
    # v1 post-hoc FN-2: Juice Shop (Sequelize/node) qavssiz shakli
    (b'Error: SQLITE_ERROR: near "\'%\'": syntax error', "sqlite"),
    # qavsli shakl (JDBC drayverlari)
    (b"[SQLITE_ERROR] SQL error or missing database (unrecognized token)", "sqlite"),
    # mavjud SQLite imzolari saqlangan
    (b"sqlite3.OperationalError: unrecognized token", "sqlite"),
    (b"System.Data.SQLite.SQLiteException (0x80004005)", "sqlite"),
    # SQLite'siz umumiy "syntax error" — mos KELMAYDI
    (b"Parse error: syntax error, unexpected '}' in /var/www/index.php on line 3", None),
    (b"<html>JSON syntax error in request body</html>", None),
    (b"<html>SQLITE_ERRORS_TOTAL metric page</html>", None),
])
def test_v2_sqlite_error_signature(body, expected):
    """v2 prereg §4.5: SQLITE_ERROR qavsli va qavssiz; umumiy 'syntax error' yo'q."""
    assert rules.sql_error_signature(body) == expected


def test_v2_sqlite_error_gives_medium_without_time_payload(clock):
    """Juice Shop shakli: tirnoq -> 500 + qavssiz SQLITE_ERROR -> error usuli, medium.
    SQLite uchun vaqt payloadi qo'shilmagan."""
    def h_sqlite(value, clock):
        clock.t += 0.02
        if "'" in value:
            return html(b'Error: SQLITE_ERROR: near "\'%\'": syntax error', status=500)
        return html(b"<html>mahsulotlar</html>")
    s, t, _ = run_sqli(clock, {"/p": h_sqlite})
    p = by_param(s.sqli)["v"]
    assert p.error_signature == "sqlite" and "error" in p.methods and p.confidence == "medium"
    assert not any("sqlite" in db for db, _ in rules.TIME_PAYLOADS)


def test_error_signature_is_medium_confidence(clock):
    s, t, _ = run_sqli(clock, {"/p": h_error})
    p = by_param(s.sqli)["v"]
    assert p.methods == ["error"] and p.confidence == "medium"
    assert p.error_signature == "mysql_syntax" and p.suspicious
    f = SqlInjectionCheck().evaluate(s)
    assert (f.check_id, f.status, f.quality, f.phase, f.cwe) == (
        "a2_2_sql_injection", Status.MISCONFIGURED, 0.0, Phase.ACTIVE, "CWE-89")
    assert "xato imzosi" in f.issues[0] and "ishonch o'rta" in f.issues[0]


def test_generic_500_without_signature_is_not_a_signal(clock):
    """(c) nuance: faqat 5xx, SQL imzosi yo'q, time tasdiqlanmadi → SIGNAL YO'Q."""
    s, t, _ = run_sqli(clock, {"/p": h_generic_500})
    p = by_param(s.sqli)["v"]
    assert p.suspicious is True and p.methods == [] and p.confidence is None   # shubhali, lekin signal yo'q
    assert SqlInjectionCheck().evaluate(s).status == Status.OK
    # shubhali bo'lgani uchun time YUBORILGAN, lekin tasdiqlanmagan (jitter 0.02)
    assert any("SLEEP" in c["target"] or "pg_sleep" in c["target"] or "WAITFOR" in c["target"]
               for c in _.calls)


# --- boolean-based ------------------------------------------------------------------

def test_boolean_consistent_difference_is_high_confidence(clock):
    s, t, _ = run_sqli(clock, {"/s": h_boolean})
    p = by_param(s.sqli)["v"]
    assert "boolean" in p.methods and p.confidence == "high"
    f = SqlInjectionCheck().evaluate(s)
    assert f.status == Status.MISCONFIGURED and "rost/yolg'on farqi" in f.issues[0]


def test_dynamic_page_is_not_confirmed(clock):
    _counter["n"] = 0
    s, t, _ = run_sqli(clock, {"/d": h_dynamic})
    p = by_param(s.sqli)["v"]
    assert "boolean" not in p.methods                                # har safar farq → izchil emas
    assert SqlInjectionCheck().evaluate(s).status == Status.OK


def test_token_noise_within_tolerance_still_confirms(clock):
    _counter["n"] = 0
    s, t, _ = run_sqli(clock, {"/s": h_token_noise})
    p = by_param(s.sqli)["v"]
    assert "boolean" in p.methods and p.confidence == "high"         # ±2% shovqin tasdiqni buzmaydi


# --- time-based ---------------------------------------------------------------------

def test_time_delay_is_high_confidence(clock):
    s, t, site = run_sqli(clock, {"/t": h_time})
    p = by_param(s.sqli)["v"]
    assert "time" in p.methods and p.confidence == "high" and p.db == "mysql"
    assert p.suspicious                                              # 5xx triggeri
    f = SqlInjectionCheck().evaluate(s)
    assert f.status == Status.MISCONFIGURED and "kechikish" in f.issues[0] and "DB: mysql" in f.issues[0]


def test_time_jitter_only_is_not_confirmed(clock):
    s, t, site = run_sqli(clock, {"/j": h_jitter})
    p = by_param(s.sqli)["v"]
    assert p.suspicious and "time" not in p.methods                 # sleep ishlamadi
    assert SqlInjectionCheck().evaluate(s).status == Status.OK


def test_time_unstable_server_relative_threshold_rejects(clock):
    """Katta jitter (beqaror server): nisbiy chegara (3×std) soxta tasdiqni rad etadi."""
    state = {"n": 0}

    def h_unstable(value, c):
        if "SLEEP" in value or "pg_sleep" in value or "WAITFOR" in value:
            c.t += 3.0                                               # sleep 3s
            return html(b"<html>kechikdi</html>")
        if "'" in value:
            return html(b"<html>500</html>", status=500)
        state["n"] += 1
        c.t += (6.0 if state["n"] % 2 else 0.1)                     # baseline juda beqaror
        return html(b"<html>ok</html>")

    s, t, _ = run_sqli(clock, {"/u": h_unstable})
    p = by_param(s.sqli)["v"]
    assert p.suspicious and "time" not in p.methods                 # 3s < baseline_median + 3×std
    assert SqlInjectionCheck().evaluate(s).status == Status.OK


def test_time_only_sent_to_suspicious_params(clock):
    """Shubhasiz parametrga (toza sahifa) time YUBORILMAYDI — tejamli (1-qaror)."""
    s, t, site = run_sqli(clock, {"/clean": h_clean, "/t": h_time})
    clean = by_param(s.sqli)["v"] if len(s.sqli) == 1 else None
    probes = {p.url.split("/")[-1].split("?")[0]: p for p in s.sqli}
    # /clean parametriga sleep payload ketmagan
    clean_sleeps = [c for c in site.calls if "clean" in c["target"]
                    and ("SLEEP" in c["target"] or "pg_sleep" in c["target"]
                         or "WAITFOR" in c["target"])]
    assert clean_sleeps == []
    assert not any(p.suspicious for p in s.sqli if "clean" in p.url)
    # /t ga sleep ketgan (shubhali)
    assert any("SLEEP" in c["target"] and "/t" in c["target"] for c in site.calls)


# --- XAVFSIZLIK (eng muhim, alohida) ------------------------------------------------

def _all_sent_values(site):
    from urllib.parse import parse_qsl, urlsplit
    out = []
    for c in site.calls:
        for _, v in parse_qsl(urlsplit(c["target"]).query, keep_blank_values=True):
            out.append(v)
    return out


def test_no_forbidden_sql_keywords_are_ever_sent(clock):
    s, t, site = run_sqli(clock, {"/p": h_error, "/s": h_boolean, "/t": h_time})
    for v in _all_sent_values(site):
        up = v.upper()
        for kw in rules.FORBIDDEN_SQL_KEYWORDS:
            assert kw not in up, (v, kw)                            # UNION/SELECT/DROP/... yo'q
    # qoidalar jadvalida ham taqiqlangan kalit so'z yo'q
    payloads = (list(rules.ERROR_PAYLOADS) + list(rules.BOOLEAN_TRUE)
                + list(rules.BOOLEAN_FALSE) + [p for _, p in rules.TIME_PAYLOADS])
    for p in payloads:
        assert not any(kw in p.upper() for kw in rules.FORBIDDEN_SQL_KEYWORDS), p


def test_f3_conditions_never_widen_the_query_with_or(clock):
    """F3 (v2 prereg §4.1, AD-7): doim-rost va vaqt shartlari OR ishlatmaydi — so'rovni
    barcha qatorlarga kengaytirmaydi va har qator uchun uxlamaydi. Yolg'on shart va qo'shish
    rejimi (asl qiymat + payload) o'zgarmagan."""
    or_word = re.compile(r"\bOR\b", re.IGNORECASE)
    for p in list(rules.BOOLEAN_TRUE) + list(rules.BOOLEAN_FALSE) + \
            [p for _, p in rules.TIME_PAYLOADS]:
        assert not or_word.search(p), p
    for p in rules.BOOLEAN_TRUE:
        assert re.search(r"\bAND\b", p), p
    assert rules.BOOLEAN_FALSE == ("' AND '1'='2", "') AND ('1'='2")
    # yuborilgan har bir so'rovda ham OR yo'q va asl qiymat saqlangan
    s, t, site = run_sqli(clock, {"/p": h_error, "/s": h_boolean, "/t": h_time})
    sent = list(_all_sent_values(site))
    assert sent
    for v in sent:
        assert not or_word.search(v), v


def test_sleep_never_exceeds_three_seconds(clock):
    s, t, site = run_sqli(clock, {"/t": h_time})
    for v in _all_sent_values(site):
        for m in re.finditer(r"(?:SLEEP|pg_sleep)\((\d+)\)", v):
            assert int(m.group(1)) <= 3
        for m in re.finditer(r"WAITFOR DELAY '0:0:(\d+)'", v):
            assert int(m.group(1)) <= 3
    assert rules.SQL_SLEEP_SECONDS == 3
    assert all("4" not in p and "9" not in p.replace("0:0:3", "")
               for _, p in rules.TIME_PAYLOADS)


def test_db_content_is_never_read_or_stored(clock):
    SECRET = "MAXFIYQATOR42"

    def h_leak(value, c):
        c.t += 0.02
        # javob tanasida maxfiy DB mazmuni + SQL xato imzosi
        if "'" in value:
            return html(f"<html>SQL syntax error. Row: {SECRET}</html>".encode())
        return html(f"<html>{SECRET}</html>".encode())

    s, t, _ = run_sqli(clock, {"/p": h_leak})
    f = SqlInjectionCheck().evaluate(s)
    stored = (json.dumps(s.to_dict(), ensure_ascii=False) + repr(s) + repr(f)
              + json.dumps(t.evidence().probes, ensure_ascii=False) + repr(t.probes))
    assert SECRET not in stored                                     # DB mazmuni saqlanmaydi
    p = by_param(s.sqli)["v"]
    assert set(p.to_dict()) == {"url", "parameter", "state", "measured", "status", "suspicious",
                                "confidence", "methods", "db", "error_signature", "reason",
                                "probe_ids"}
    assert not [a for a in vars(p) if a in ("body", "fingerprint", "content", "rows")]
    assert "body" not in json.dumps(t.evidence().probes)           # jurnalda tana yo'q


def test_sqli_probe_has_no_body_field():
    assert "body" not in inspect.getsource(survey_mod.SqliProbe)
    fields = set(survey_mod.SqliProbe.__dataclass_fields__)
    assert fields == {"url", "parameter", "state", "status", "suspicious", "confidence",
                      "methods", "db", "error_signature", "reason", "probe_ids"}
    # payload qoidalarida ma'lumot o'qish konstruksiyalari yo'q
    src = inspect.getsource(rules)
    for token in ("information_schema", "@@version", "CONCAT(", "GROUP_CONCAT", "0x"):
        assert token not in src, token


# --- bir nechta usul + umumiy ishonch -----------------------------------------------

def test_multiple_methods_report_highest_confidence(clock):
    def h_both(value, c):           # ham xato imzosi, ham boolean farqi
        c.t += 0.02
        if "1'='2" in value:
            return html(b"<html>yo'q</html>")
        if "'" in value or '"' in value:
            return html(b"<html>" + b"row " * 200 + b"You have an error in your SQL syntax near</html>")
        return html(b"<html>" + b"row " * 200 + b"</html>")

    s, t, _ = run_sqli(clock, {"/m": h_both})
    p = by_param(s.sqli)["v"]
    assert set(p.methods) >= {"error", "boolean"} and p.confidence == "high"   # eng yuqori
    f = SqlInjectionCheck().evaluate(s)
    assert "ishonch yuqori" in f.issues[0]


def test_no_parameters_is_not_applicable(clock):
    s, t, _ = run_sqli(clock, {}, home=["/about"])
    assert s.sqli == []
    f = SqlInjectionCheck().evaluate(s)
    assert f.status == Status.NOT_APPLICABLE and "parametr yo'q" in f.issues[0]


def test_clean_param_is_ok(clock):
    s, t, _ = run_sqli(clock, {"/clean": h_clean})
    p = by_param(s.sqli)["v"]
    assert p.methods == [] and not p.suspicious
    assert SqlInjectionCheck().evaluate(s).status == Status.OK


def test_param_limit_is_five(clock):
    home = [f"/e{i}?v=1" for i in range(8)]
    s, t, _ = run_sqli(clock, {f"/e{i}": h_clean for i in range(8)}, home=home)
    assert len(s.sqli) == survey_mod.MAX_SQLI_PARAMS == 5


# --- budjet -------------------------------------------------------------------------

def test_budget_exhaustion_marks_sqli_not_measured(clock):
    # budjetni A2.2 dan oldin tugatamiz
    s, t, site = run_sqli(clock, {"/p": h_error, "/s": h_boolean}, budget=6)
    assert t.evidence().budget["complete"] is False
    assert s.sqli is not None and all(not p.measured for p in s.sqli)
    f = SqlInjectionCheck().evaluate(s)
    assert f.status == Status.NOT_MEASURED
    assert f.probe_ids and set(f.probe_ids) <= {p["id"] for p in t.probes}


def test_default_budget_fits_a_small_scan():
    """A0 (79) + A2.1 (bir nechta) + A2.2 (bir shubhali ~18) default 150 ga sig'adi."""
    from sergak_active import transport as tr
    a0 = 4 + (tr.MAX_REDIRECTS + 1) + 1 + 20 * 2 + 2 + 1 + rules.MAX_PARENT_DIRS + \
        rules.MAX_EXPOSED_PATHS
    one_sqli = 2 + 4 + rules.TIME_BASELINE_REQUESTS + 3 * rules.TIME_PAYLOAD_REQUESTS   # ~18
    assert a0 + 1 + one_sqli <= tr.DEFAULT_BUDGET


# --- AD-9 ---------------------------------------------------------------------------

def test_sqli_does_not_change_coverage(clock, monkeypatch):
    clean, _, _ = run_sqli(FakeClock(), {"/clean": h_clean})
    dirty, _, _ = run_sqli(FakeClock(), {"/p": h_error})
    assert SqlInjectionCheck().evaluate(clean).status == Status.OK
    assert SqlInjectionCheck().evaluate(dirty).status == Status.MISCONFIGURED
    assert coverage.for_survey(clean) == coverage.for_survey(dirty)
    seen = []
    real = coverage.score_effectiveness
    monkeypatch.setattr(coverage, "score_effectiveness",
                        lambda fs, pr: seen.append(fs) or real(fs, pr))
    coverage.for_survey(dirty)
    assert not {f.check_id for fs in seen for f in fs if f.check_id.startswith("a2_")}
    src = inspect.getsource(coverage)
    assert "sqli" not in src


# --- CLI --------------------------------------------------------------------------

def cli_run(handlers, clock, *, json=False, budget=None, home=None):
    site = PathSite(sqli_site(handlers, clock, home=home))
    code = cli.run_active(cli_args(active_vuln=True, json=json, budget=budget),
                          resolver=FakeResolver(ANSWERS), connector=site, clock=clock)
    return code, site


def test_cli_table_shows_a2_2_signal(clock, capsys):
    code, site = cli_run({"/t": h_time}, clock)
    out = capsys.readouterr().out
    assert code == 0
    assert "SIGNAL  a2.2 SQL injection signali [CWE-89] · ishonch yuqori" in out
    assert "usul: time" in out and "DB mysql" in out
    row = next(l for l in out.splitlines() if " a2.2 " in l and l.startswith("SIGNAL"))
    assert "ishonch yuqori" in row


def test_cli_json_a2_2_findings(clock, capsys):
    code, _ = cli_run({"/p": h_error, "/clean": h_clean}, clock, json=True)
    doc = json.loads(capsys.readouterr().out)
    assert code == 0
    sq = next(f for f in doc["a2_findings"] if f["check_id"] == "a2_2_sql_injection")
    assert (sq["status"], sq["cwe"], sq["phase"], sq["confidence"]) == (
        "misconfigured", "CWE-89", "active", "medium")
    assert [(i["parameter"], i["methods"], i["confidence"]) for i in sq["injections"]] == [
        ("v", ["error"], "medium")]
    assert doc["active_rules_version"] == "active-rules-v6-dev"
    assert [(p["parameter"], p["methods"], p["suspicious"]) for p in doc["survey"]["sqli"]] == [
        ("v", ["error"], True), ("v", [], False)]
    assert "a2" not in json.dumps(doc["coverage"])
    journal = {p["id"] for p in doc["active"]["probes"]}
    assert all(set(f.get("probe_ids", [])) <= journal for f in doc["a2_findings"])


def test_run_without_transport_is_unmeasured():
    from sergak.evidence import Evidence
    f = SqlInjectionCheck().run(Evidence("https://example.uz/", "https://example.uz/", 200, []))
    assert f.status == Status.NOT_MEASURED and f.phase is Phase.ACTIVE
    assert SqlInjectionCheck().evaluate(Survey()).status == Status.NOT_MEASURED


# --- 127.0.0.1 stend: haqiqiy soket + haqiqiy vaqt kechikishi ----------------------

def test_a2_2_over_a_real_socket_with_real_delay(monkeypatch, capsys):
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
            v = qs.get("v", "")
            if parts.path == "/":
                body, st = links("/p?v=5"), 200
            elif parts.path == "/p":
                if "SLEEP" in v or "pg_sleep" in v or "WAITFOR" in v:
                    _time.sleep(0.4)                           # haqiqiy kechikish (test uchun qisqa)
                    body, st = b"<html>kechikdi</html>", 200
                elif "'" in v:
                    body, st = b"Database error: You have an error in your SQL syntax", 200
                else:
                    body, st = b"<html>mahsulot</html>", 200
            else:
                body, st = b"<html>404</html>", 404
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
    port = srv.server_address[1]
    # haqiqiy time-based uchun TIME_THRESHOLD va SLEEP ni test muddatiga moslaymiz
    monkeypatch.setattr(rules, "TIME_THRESHOLD", 0.25)
    monkeypatch.setattr(survey_mod, "time_confirmed",
                        lambda b, p: __import__("statistics").median(p)
                        > __import__("statistics").median(b) + 0.25)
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
    sq = next(f for f in doc["a2_findings"] if f["check_id"] == "a2_2_sql_injection")
    assert sq["status"] == "misconfigured"
    (inj,) = sq["injections"]
    assert inj["parameter"] == "v" and "error" in inj["methods"]     # xato imzosi (o'rta)
    # haqiqiy kechikish time ni ham tasdiqladi
    assert "time" in inj["methods"] and inj["db"] in ("mysql", "postgres", "sqlserver")
    # DB mazmuni/tana jurnalga yozilmagan
    assert "body" not in json.dumps(doc["active"]["probes"])
