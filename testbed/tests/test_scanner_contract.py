"""Contract between the evaluator and the installed scanner.

1. The evaluator's copies of scanner constants (stage names, caps, outcome values,
   CWE per check) equal the plugin's own values.
2. The commands written by run_experiment.py are accepted by the real `sergak active`
   argument parser.
3. End-to-end on real scanner output: sergak_active.cli.run_active is driven against
   in-process emulations of testbed targets through its documented connector/clock
   injection points (no sockets, no Docker, no sleeping), and the resulting JSON is
   evaluated against the real ground truth.

The emulations are simplifications of the live targets. They check that the
evaluation pipeline interprets real scanner output correctly; they are NOT evidence of
how Sergak performs against DVWA, Juice Shop or nginx.

Skipped when sergak_active is not installed, unless TESTBED_REQUIRE_PLUGIN is set (CI)."""
from __future__ import annotations

import argparse
import io
import json
import re
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus, urlsplit

import pytest

import evaluate as ev
import run_experiment as rx
import seed as seedgen
from conftest import TESTBED, ScanBuilder, require_or_skip, unit

require_or_skip("sergak_active", "TESTBED_REQUIRE_PLUGIN")

from sergak_active import cli as acli  # noqa: E402
from sergak_active import rules, survey, transport  # noqa: E402
from sergak_active.checks import a2_1, a2_2, a2_3, a2_4, a2_5  # noqa: E402
from sergak_active.transport import RawResponse  # noqa: E402

GT_PATH = TESTBED / "ground_truth.json"
GOOD = [("Content-Security-Policy", "default-src 'self'"), ("X-Frame-Options", "DENY"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"), ("Content-Type", "text/html")]


# --- 1. constants ----------------------------------------------------------------

def test_url_cap_matches_the_plugin():
    from sergak_active import links
    assert ev.MAX_PARAM_URLS == links.MAX_PARAM_URLS == 10


def test_stage_caps_match_the_plugin():
    assert ev.STAGE_CAPS == {"params": survey.MAX_PARAM_PROBES, "sqli": survey.MAX_SQLI_PARAMS,
                             "redirects": survey.MAX_REDIRECT_PARAMS,
                             "traversal": survey.MAX_TRAVERSAL_PARAMS,
                             "cmdinj": survey.MAX_CMDINJ_PARAMS}


def test_stage_names_exist_on_survey():
    fields = set(survey.Survey.__dataclass_fields__)
    assert set(ev.STAGE_BY_CHECK.values()) <= fields


def test_outcome_values_match_the_transport():
    assert ev.SUCCESS_OUTCOME == transport.RESPONSE
    assert ev.RETRY_OUTCOME == transport.THROTTLED
    assert ev.BUDGET_OUTCOMES == {transport.BUDGET_EXHAUSTED}
    assert ev.HALT_OUTCOMES == {transport.STOPPED, transport.INTERRUPTED, transport.THROTTLED,
                                transport.BLOCKED}
    assert ev.NETWORK_ERROR_OUTCOMES == {transport.TIMEOUT, transport.ERROR,
                                         transport.TLS_ERROR}


def test_check_ids_and_cwes_match_the_plugin():
    classes = {a2_1.ReflectedXssCheck: "a2_1_reflected_xss",
               a2_2.SqlInjectionCheck: "a2_2_sql_injection",
               a2_3.OpenRedirectCheck: "a2_3_open_redirect",
               a2_4.PathTraversalCheck: "a2_4_path_traversal",
               a2_5.CommandInjectionCheck: "a2_5_command_injection"}
    for cls, check_id in classes.items():
        assert cls.check_id == check_id
        assert cls.cwe == ev.CWE_BY_CHECK[check_id]


def test_consent_word_and_budget_limits():
    assert transport.MAX_BUDGET == rx.RECOMMENDED_BUDGET == 500
    assert transport.MAX_CONSECUTIVE_THROTTLED == 3        # ground truth rationale


# --- 2. CLI syntax ---------------------------------------------------------------

def test_run_experiment_commands_parse_with_the_real_cli(monkeypatch, gt):
    import sergak.cli as core_cli
    seen = []
    monkeypatch.setattr(core_cli, "_cmd_active", lambda args: seen.append(args) or 0)
    plan = rx.plan_scans(gt, {t["group"] for t in gt["targets"].values()}, {"direct", "seeded"})
    for s in plan:
        cmd = rx.command_for(s, "sergak", 500, 2.0, 10.0)
        assert core_cli.main(cmd[1:]) == 0
    assert len(seen) == len(plan) == 29
    assert all(a.allow_private and a.i_understand and a.json and a.budget == 500
               for a in seen)
    assert sum(a.active_vuln for a in seen) == 17


def test_passive_commands_parse_with_the_real_cli(monkeypatch, gt):
    import sergak.cli as core_cli
    seen = []
    monkeypatch.setattr(core_cli, "_cmd_passive", lambda args: seen.append(args) or 0)
    targets = {e["target"] for e in gt["coverage_expectations"].values()}
    plan = [s for s in rx.plan_scans(gt, {"synthetic"}, {"direct"}) if s["target"] in targets]
    for s in plan:
        assert core_cli.main(rx.passive_command_for(s, "sergak")[1:]) == 0
    assert len(seen) == len(plan) == 8
    assert all(a.json and a.allow_private and not a.research for a in seen)


# --- 3. end to end on real scanner output -----------------------------------------

class Clock:
    def __init__(self):
        self.t = 1000.0

    def monotonic(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds


def html(body, status=200, headers=GOOD):
    return RawResponse(status, list(headers), body.encode("utf-8"))


def scan(app, url, scope="127.0.0.1", active_vuln=True, budget=500):
    """Runs the real plugin; returns (exit code, JSON document)."""
    clock = Clock()

    def connector(*, ip, port, host, scheme, method, target, headers, timeout,
                  ssl_context=None):
        resp, delay = app(method, target, dict(headers), port)
        clock.t += 0.05 + delay
        return resp

    cmd = ["active", url, "--scope", scope, "--allow-private", "--i-understand", "--json",
           "--budget", str(budget)] + (["--active-vuln"] if active_vuln else [])
    import sergak.cli as core_cli
    holder = {}
    original = core_cli._cmd_active
    core_cli._cmd_active = lambda args: holder.setdefault("args", args) and 0
    try:
        core_cli.main(cmd)
    finally:
        core_cli._cmd_active = original
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = acli.run_active(holder["args"], resolver=lambda h: ["127.0.0.1"],
                               connector=connector, clock=clock)
    return code, json.loads(out.getvalue())


def evaluate_docs(tmp_path, gt, docs):
    """docs: {(target, seed): document}"""
    from conftest import write_experiment
    builders = {}
    for key, doc in docs.items():
        b = ScanBuilder()
        b.doc = doc
        builders[key] = b
    exp = write_experiment(tmp_path, builders)
    return ev.run(exp, GT_PATH)


def seed_home(gt, seed_id):
    return seedgen.seed_page(gt["seeds"][seed_id])


def dvwa_sqli(gt, vulnerable=True):
    """Emulated DVWA sqli/low behind the seed proxy (port 8111)."""
    page = seed_home(gt, "seed-dvwa-noauth-sqli")

    def app(method, target, headers, port):
        parts = urlsplit(target)
        if parts.path == "/":
            return html(page), 0.0
        if parts.path != "/vulnerabilities/sqli/":
            return html("<html>Not Found</html>", 404), 0.0
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        v = q.get("id", "")
        if not vulnerable or "Submit" not in q:
            return html("<html><pre>ID: 1</pre></html>"), 0.0
        if "SLEEP(3)" in v:
            return html("<html></html>"), 15.0
        if "OR '1'='1" in v or "OR ('1'='1" in v:
            rows = "".join(f"<pre>ID: x First name: u{i}</pre>" for i in range(5))
            return html(f"<html>{rows}</html>"), 0.0
        if "AND '1'='2" in v or "AND ('1'='2" in v:
            return html("<html></html>"), 0.0
        if v.count("'") % 2 or v.endswith('"'):
            return html("<html><pre>You have an error in your SQL syntax; check the manual "
                        "that corresponds to your MySQL server version</pre></html>"), 0.0
        return html("<html><pre>ID: 1 First name: admin</pre></html>"), 0.0
    return app


def test_seeded_sqli_on_real_scanner_output_is_detected(tmp_path, gt):
    code, doc = scan(dvwa_sqli(gt), "http://127.0.0.1:8111")
    assert code in (0, 4)
    result = evaluate_docs(tmp_path, gt, {("dvwa-noauth-seeded", "seed-dvwa-noauth-sqli"): doc})
    u = unit(result, "dvwa-modern-sqli-id", "dvwa-noauth-seeded")
    assert u["outcome"] == ev.DISCOVERED_AND_DETECTED, u
    acct = result["seed_accounting"][0]
    assert acct["supplied_parameters"] == ["id", "Submit"]
    assert acct["observed_parameters"] == ["id", "Submit"]
    # Other DVWA cases were not part of this experiment's seed scans.
    assert unit(result, "dvwa-modern-xss-r-name", "dvwa-noauth-seeded")["outcome"] == \
        ev.NOT_TESTED
    assert not result["warnings"]


def test_clean_parameter_on_real_output_is_a_detection_negative(tmp_path, gt):
    code, doc = scan(dvwa_sqli(gt, vulnerable=False), "http://127.0.0.1:8111")
    result = evaluate_docs(tmp_path, gt, {("dvwa-noauth-seeded", "seed-dvwa-noauth-sqli"): doc})
    u = unit(result, "dvwa-modern-sqli-id", "dvwa-noauth-seeded")
    assert u["outcome"] == ev.DISCOVERED_BUT_NOT_DETECTED and u["reason"] == \
        "fully tested; no signal"


def test_budget_exhaustion_on_real_output_is_never_a_clean_negative(tmp_path, gt):
    """Regression on real scanner output: when the budget cuts off A2.2 after its first
    requests, later payloads are never sent. Since the D5 fix the scanner itself reports
    the parameter and the finding as 'not_measured' (before it reported 'ok'). The
    evaluator, which reads the journal rather than the verdict, still classifies the
    parameter as INCONCLUSIVE, not as DISCOVERED_BUT_NOT_DETECTED."""
    _, full = scan(dvwa_sqli(gt, vulnerable=False), "http://127.0.0.1:8111")
    sqli_ids = full["survey"]["sqli"][0]["probe_ids"]
    first = [p["id"] for p in full["active"]["probes"]].index(sqli_ids[0])
    code, doc = scan(dvwa_sqli(gt, vulnerable=False), "http://127.0.0.1:8111",
                     budget=first + 2)
    assert code == 4 and doc["complete"] is False
    sq = next(f for f in doc["a2_findings"] if f["check_id"] == "a2_2_sql_injection")
    assert sq["status"] == "not_measured"           # the scanner's own verdict (D5)
    assert doc["survey"]["sqli"][0]["state"] == "not_measured"
    result = evaluate_docs(tmp_path, gt, {("dvwa-noauth-seeded", "seed-dvwa-noauth-sqli"): doc})
    u = unit(result, "dvwa-modern-sqli-id", "dvwa-noauth-seeded")
    assert u["outcome"] == ev.INCONCLUSIVE, u
    assert "budget_exhausted" in u["reason"]
    m = result["metrics"]["seeded"]["any"]["overall"]
    assert (m["FN_detection"], m["inconclusive"]) == (0, 1)
    assert m["recall_detection_on_tested"] is None


def test_login_redirect_on_real_output_is_not_accessible(tmp_path, gt):
    def app(method, target, headers, port):
        path = urlsplit(target).path
        if path == "/login.php":
            return html("<html><form method=post>login</form></html>"), 0.0
        return RawResponse(302, [("Location", "login.php")], b""), 0.0

    _, direct = scan(app, "http://127.0.0.1:8083")
    page = seed_home(gt, "seed-dvwa-auth-sqli")

    def seeded(method, target, headers, port):
        if urlsplit(target).path == "/":
            return html(page), 0.0
        return app(method, target, headers, port)

    _, seeded_doc = scan(seeded, "http://127.0.0.1:8121")
    result = evaluate_docs(tmp_path, gt, {("dvwa-auth-direct", None): direct,
                                          ("dvwa-auth-seeded", "seed-dvwa-auth-sqli"): seeded_doc})
    d = unit(result, "dvwa-legacy-sqli-id", "dvwa-auth-direct")
    assert d["outcome"] == ev.NOT_ACCESSIBLE and "login page" in d["reason"]
    s = unit(result, "dvwa-legacy-sqli-id", "dvwa-auth-seeded")
    assert s["outcome"] == ev.NOT_ACCESSIBLE and "login required" in s["reason"]
    m = result["metrics"]["direct"]["any"]["overall"]
    assert m["FN_detection"] == 0 and m["not_accessible"] == 5


def test_rate_limit_expectation_on_real_output(tmp_path, gt):
    count = {"n": 0}

    def app(method, target, headers, port):
        count["n"] += 1
        if count["n"] <= 3:
            return html("<html><a href='/a.html'>a</a></html>"), 0.0
        return RawResponse(429, [("Retry-After", "1")], b"Too Many Requests"), 0.0

    code, doc = scan(app, "http://127.0.0.1:8207", active_vuln=False)
    result = evaluate_docs(tmp_path, gt, {("synthetic-rate-limited", None): doc})
    assert result["scan_expectations"][0]["outcome"] == "PASS", result["scan_expectations"]


def synthetic_app(site):
    """Rough emulation of testbed/nginx/synthetic.conf for one site, serving the real
    files from testbed/synthetic/<site>. Only the behaviour relevant to the A1
    expectations is reproduced."""
    root = TESTBED / "synthetic" / site
    aliases = {"/.git/HEAD": root / "dot-git" / "HEAD", "/.env": root / "dot-env"}

    def app(method, target, headers, port):
        path = unquote_plus(urlsplit(target).path)
        base = GOOD[:-1]
        if site == "methods":
            base = base + [("Allow", "PUT, DELETE")]
            if method == "OPTIONS":
                return RawResponse(204, base, b""), 0.0
        if path.endswith("/") and site == "leaky" and path == "/uploads/":
            listing = ("<html>\r\n<head><title>Index of /uploads/</title></head>\r\n<body>\r\n"
                       "<h1>Index of /uploads/</h1><hr><pre><a href=\"../\">../</a>\r\n"
                       "<a href=\"notes.html\">notes.html</a></pre><hr></body>\r\n</html>\r\n")
            return RawResponse(200, base + [("Content-Type", "text/html")],
                               listing.encode()), 0.0
        file = aliases.get(path) if site == "leaky" else None
        if file is None:
            rel = "index.html" if path == "/" else path.lstrip("/")
            file = root / rel
        if method in ("GET", "HEAD") and file.is_file() and ".." not in path:
            ctype = "text/html" if file.suffix == ".html" else "text/plain"
            return RawResponse(200, base + [("Content-Type", ctype)], file.read_bytes()), 0.0
        if method not in ("GET", "HEAD"):
            return RawResponse(405, base, b"<html>405 Not Allowed</html>"), 0.0
        if site == "verbose":
            return RawResponse(500, base + [("Content-Type", "text/html")],
                               (root / "trace.html").read_bytes()), 0.0
        return RawResponse(404, base + [("Content-Type", "text/html")],
                           b"<html><center>404 Not Found</center></html>"), 0.0
    return app


@pytest.mark.parametrize("site, target, expected", [
    ("leaky", "synthetic-leaky", {"leaky-a1-3": ev.DISCOVERED_AND_DETECTED,
                                  "leaky-a1-4": ev.DISCOVERED_AND_DETECTED}),
    ("methods", "synthetic-methods", {"methods-a1-1": ev.DISCOVERED_AND_DETECTED}),
    ("verbose", "synthetic-verbose", {"verbose-a1-5": ev.DISCOVERED_AND_DETECTED}),
    ("consistent", "synthetic-consistent", {
        "consistent-a1-1": ev.TRUE_NEGATIVE, "consistent-a1-2": ev.TRUE_NEGATIVE,
        "consistent-a1-3": ev.TRUE_NEGATIVE, "consistent-a1-4": ev.TRUE_NEGATIVE,
        "consistent-a1-5": ev.TRUE_NEGATIVE}),
])
def test_synthetic_file_bodies_satisfy_the_a1_expectations(tmp_path, gt, site, target, expected):
    origin = gt["targets"][target]["origin"]
    _, doc = scan(synthetic_app(site), origin, active_vuln=target == "synthetic-consistent")
    result = evaluate_docs(tmp_path, gt, {(target, None): doc})
    got = {u["id"]: u["outcome"] for u in result["configuration"] if u["id"] in expected}
    assert got == expected


def test_consistent_site_negatives_on_real_output(tmp_path, gt):
    _, doc = scan(synthetic_app("consistent"), "http://127.0.0.1:8206")
    result = evaluate_docs(tmp_path, gt, {("synthetic-consistent", None): doc})
    neg = [u for u in result["units"] if u["kind"] == "negative" and u["threshold"] == "any"
           and u["target"] == "synthetic-consistent"]
    assert neg and all(u["outcome"] in (ev.TRUE_NEGATIVE, ev.NOT_TESTED) for u in neg)
    tested = {(u["id"], u["check"]) for u in neg if u["outcome"] == ev.TRUE_NEGATIVE}
    assert ("consistent-go-next", "a2_3_open_redirect") in tested
    assert ("consistent-view-file", "a2_4_path_traversal") in tested
    # A2.3 selects only redirect-like parameters: others are NOT_TESTED, never TN.
    assert ("consistent-search-q", "a2_3_open_redirect") not in tested
    m = result["metrics"]["direct"]["any"]["overall"]
    assert m["FP"] == 0 and m["TN"] == len(tested)


# --- schema fidelity of the hand-built fixtures ----------------------------------

def _keys(obj):
    return set(obj) if isinstance(obj, dict) else set()


def test_scan_builder_uses_only_real_field_names(gt):
    _, doc = scan(dvwa_sqli(gt), "http://127.0.0.1:8111")
    fake = ScanBuilder()
    fake.probe("a2_2_sql_injection", "/q", "id")
    fake.hit("a2_2_sql_injection", "/q", "id", "high")
    assert _keys(fake.doc) <= _keys(doc)
    assert _keys(fake.doc["survey"]) <= _keys(doc["survey"])
    assert _keys(fake.doc["survey"]["home"]) <= _keys(doc["survey"]["home"])
    assert _keys(fake.doc["survey"]["sqli"][0]) <= _keys(doc["survey"]["sqli"][0])
    real_finding = next(f for f in doc["a2_findings"] if f["check_id"] == "a2_2_sql_injection")
    assert _keys(fake.doc["a2_findings"][0]) <= _keys(real_finding)
    assert _keys(fake.doc["a2_findings"][0]["injections"][0]) <= _keys(
        real_finding["injections"][0])
    assert _keys(fake.journal[0]) <= _keys(doc["active"]["probes"][0])
    assert _keys(fake.doc["active"]["budget"]) <= _keys(doc["active"]["budget"])
    for f in doc["a2_findings"]:
        if f["check_id"] in ev.HIT_LIST_BY_CHECK:
            assert ev.HIT_LIST_BY_CHECK[f["check_id"]] in f
