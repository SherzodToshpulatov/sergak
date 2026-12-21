"""Unit tests for testbed/evaluate.py: normalisation, matching, outcome classification,
metrics and denominators. Inputs are small hand-built scan documents."""
from __future__ import annotations

import copy
import json

import pytest

import evaluate as ev
from conftest import ScanBuilder, unit, write_experiment

SQLI, XSS, TRAV, REDIR, CMD = ev.A2_CHECKS[1], ev.A2_CHECKS[0], ev.A2_CHECKS[3], \
    ev.A2_CHECKS[2], ev.A2_CHECKS[4]


def mini_gt(**over):
    doc = {
        "schema": ev.GROUND_TRUTH_SCHEMA, "testbed_version": "test",
        "cwe_equivalences": [{"id": "fi", "from": "CWE-98", "to": "CWE-22",
                              "cases": ["app-fi"], "rationale": "test"}],
        "applications": [
            {"id": "app", "image": "x@sha256:0", "login_path": None},
            {"id": "locked", "image": "y@sha256:0", "login_path": "/login.php"}],
        "targets": [
            {"id": "app-direct", "application": "app", "mode": "direct", "group": "g",
             "origin": "http://127.0.0.1:9000", "scope": "127.0.0.1", "active_vuln": True},
            {"id": "app-seeded", "application": "app", "mode": "seeded", "group": "g",
             "scope": "127.0.0.1", "active_vuln": True, "seed_upstream": "http://app:80"},
            {"id": "locked-direct", "application": "locked", "mode": "direct", "group": "g",
             "origin": "http://127.0.0.1:9100", "scope": "127.0.0.1", "active_vuln": True}],
        "seeds": [
            {"id": "s-sqli", "target": "app-seeded", "port": 9001, "url": "/q?id=1&x=2",
             "cases": ["app-sqli"]},
            {"id": "s-fi", "target": "app-seeded", "port": 9002, "url": "/inc?page=a",
             "cases": ["app-fi"]}],
        "cases": [
            {"id": "app-sqli", "application": "app", "method": "GET", "endpoint": "/q",
             "parameter": "id", "category": "sql_injection", "cwe": "CWE-89", "check": SQLI,
             "accessibility": "public", "expected_discovery": {}, "expected_detection": {}},
            {"id": "app-fi", "application": "app", "method": "GET", "endpoint": "/inc",
             "parameter": "page", "category": "file_inclusion", "cwe": "CWE-98",
             "check": TRAV, "accessibility": "public", "expected_discovery": {},
             "expected_detection": {}},
            {"id": "locked-xss", "application": "locked", "method": "GET", "endpoint": "/x",
             "parameter": "name", "category": "reflected_xss", "cwe": "CWE-79", "check": XSS,
             "accessibility": "authentication_required", "expected_discovery": {},
             "expected_detection": {}}],
        "negatives": [
            {"id": "app-x", "application": "app", "method": "GET", "endpoint": "/q",
             "parameter": "x", "checks": [SQLI, XSS], "rationale": "test"}],
        "configuration_expectations": [],
        "scan_expectations": [],
        "exclusions": [{"application": "app", "method": "GET", "endpoint": "/dom",
                        "parameter": "q", "cwe": "CWE-79", "reason": "DOM"}],
    }
    doc.update(over)
    return ev.parse_ground_truth(doc)


def run_eval(tmp_path, gt, scans, **kw):
    exp = write_experiment(tmp_path, scans, **kw)
    manifest = ev.load_manifest(exp, gt)
    return ev.evaluate(gt, manifest, {s["scan_id"]: ev.read_scan(exp, s)
                                      for s in manifest["scans"]})


def direct(**kw):
    return ScanBuilder(requested="http://127.0.0.1:9000", **kw)


# --- normalisation --------------------------------------------------------------

@pytest.mark.parametrize("raw, expected", [
    ("", "/"), ("/", "/"), ("/a/b/", "/a/b/"), ("/a//b", "/a/b"), ("/a/./b/../c", "/a/c"),
    ("/%7Euser/%2Fx", "/~user/%2Fx"), ("/a%2db", "/a-b"), ("/A/B", "/A/B"),
    ("relative", "/relative"), ("/a/b/..", "/a/"),
])
def test_endpoint_normalisation(raw, expected):
    assert ev.normalize_path(raw) == expected


def test_method_parameter_cwe_normalisation():
    assert ev.normalize_method(" get ") == "GET"
    assert ev.normalize_parameter("id") == "id" and ev.normalize_parameter("ID") == "ID"
    assert ev.normalize_parameter("é") == "é"           # NFC
    assert ev.normalize_cwe("cwe-89") == ev.normalize_cwe(89) == ev.normalize_cwe("89") \
        == "CWE-89"
    for bad in ("CWE89", "CWE-0", "", None, True):
        with pytest.raises(ev.InputError):
            ev.normalize_cwe(bad)


def test_origin_normalisation():
    assert ev.origin_of("HTTP://LocalHost:80/x?y") == "http://localhost"
    assert ev.origin_of("http://127.0.0.1:8111/") == "http://127.0.0.1:8111"


# --- ground truth parsing -------------------------------------------------------

def test_minimal_ground_truth_parses_and_normalises():
    gt = mini_gt()
    assert gt["cases"]["app-fi"]["cwe"] == "CWE-98"
    assert ev.comparison_cwes(gt, gt["cases"]["app-fi"]) == {"CWE-98", "CWE-22"}
    assert ev.comparison_cwes(gt, gt["cases"]["app-sqli"]) == {"CWE-89"}
    assert gt["seeds"]["s-sqli"]["parameters"] == ["id", "x"]
    assert gt["seeds"]["s-sqli"]["origin"] == "http://127.0.0.1:9001"


@pytest.mark.parametrize("mutate, message", [
    (lambda d: d.update(schema="other"), "schema"),
    (lambda d: d["cases"].append(copy.deepcopy(d["cases"][0])), "duplicate ids"),
    (lambda d: d["cases"][0].update(check="a9_unknown"), "check must be"),
    (lambda d: d["cases"][0].update(cwe="SQLi"), "CWE"),
    (lambda d: d["cases"][0].pop("parameter"), "missing field 'parameter'"),
    (lambda d: d["cases"][0].update(accessibility="maybe"), "accessibility"),
    (lambda d: d["cases"][0].update(application="nope"), "not defined"),
    (lambda d: d["seeds"][1].update(port=9001), "already used"),
    (lambda d: d["seeds"][0].update(url="/q?other=1"), "does not carry"),
    (lambda d: d["seeds"][0].update(url="http://evil/q?id=1"), "absolute path"),
    (lambda d: d["cwe_equivalences"].clear(), "can never match"),
    (lambda d: d["cwe_equivalences"][0].update(cases=["a", "b"]), "has CWE-89"),
    (lambda d: d["cwe_equivalences"][0].update(cases=["zzz"]), "unknown case"),
    (lambda d: d["negatives"][0].update(parameter="id"), "contradicts"),
    (lambda d: d["targets"][0].update(mode="crawl"), "mode must be"),
    (lambda d: d["targets"][0].update(origin="http://127.0.0.1:9000/path"), "bare origin"),
])
def test_malformed_ground_truth_is_rejected(mutate, message):
    base = {
        "schema": ev.GROUND_TRUTH_SCHEMA, "testbed_version": "t",
        "cwe_equivalences": [{"id": "fi", "from": "CWE-98", "to": "CWE-22",
                              "cases": ["b"], "rationale": "r"}],
        "applications": [{"id": "app", "image": "i", "login_path": None}],
        "targets": [{"id": "d", "application": "app", "mode": "direct", "group": "g",
                     "origin": "http://127.0.0.1:9000", "scope": "127.0.0.1",
                     "active_vuln": True},
                    {"id": "s", "application": "app", "mode": "seeded", "group": "g",
                     "scope": "127.0.0.1", "active_vuln": True}],
        "seeds": [{"id": "s1", "target": "s", "port": 9001, "url": "/q?id=1", "cases": ["a"]},
                  {"id": "s2", "target": "s", "port": 9002, "url": "/i?page=1",
                   "cases": ["b"]}],
        "cases": [{"id": "a", "application": "app", "method": "GET", "endpoint": "/q",
                   "parameter": "id", "category": "c", "cwe": "CWE-89", "check": SQLI,
                   "accessibility": "public", "expected_discovery": {},
                   "expected_detection": {}},
                  {"id": "b", "application": "app", "method": "GET", "endpoint": "/i",
                   "parameter": "page", "category": "c", "cwe": "CWE-98", "check": TRAV,
                   "accessibility": "public", "expected_discovery": {},
                   "expected_detection": {}}],
        "negatives": [{"id": "n", "application": "app", "method": "GET", "endpoint": "/q",
                       "parameter": "z", "checks": [SQLI], "rationale": "r"}],
    }
    ev.parse_ground_truth(copy.deepcopy(base))                 # the base itself is valid
    doc = copy.deepcopy(base)
    mutate(doc)
    with pytest.raises(ev.InputError, match=message):
        ev.parse_ground_truth(doc)


def test_ground_truth_file_errors(tmp_path):
    with pytest.raises(ev.InputError, match="cannot read"):
        ev.load_ground_truth(tmp_path / "missing.json")
    (tmp_path / "bad.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ev.InputError, match="not valid JSON"):
        ev.load_ground_truth(tmp_path / "bad.json")
    (tmp_path / "list.json").write_text("[]", encoding="utf-8")
    with pytest.raises(ev.InputError, match="JSON object"):
        ev.load_ground_truth(tmp_path / "list.json")


# --- matching and classification ------------------------------------------------

def test_detected_case_is_true_positive(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(SQLI, "/q", "id")
    s.hit(SQLI, "/q", "id", "high")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    u = unit(r, "app-sqli", "app-direct")
    assert u["outcome"] == ev.DISCOVERED_AND_DETECTED and u["observed"] is True


def test_match_requires_same_parameter_endpoint_and_check(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(SQLI, "/q", "id")
    s.hit(SQLI, "/q", "ID", "high")                 # parameter names are case-sensitive
    s.hit(SQLI, "/q/", "id", "high")                # trailing slash is a different endpoint
    s.hit(XSS, "/q", "id", "high")                  # different class
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    assert unit(r, "app-sqli", "app-direct")["outcome"] == ev.DISCOVERED_BUT_NOT_DETECTED
    assert {(f["endpoint"], f["parameter"], f["check"]) for f in r["unmatched_findings"]} == {
        ("/q", "ID", SQLI), ("/q/", "id", SQLI), ("/q", "id", XSS)}


def test_cwe_equivalence_applies_only_to_listed_case(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(TRAV, "/inc", "page")
    s.hit(TRAV, "/inc", "page", "high", cwe="CWE-22")      # Sergak reports CWE-22
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    assert unit(r, "app-fi", "app-direct")["outcome"] == ev.DISCOVERED_AND_DETECTED
    # Without the documented equivalence the ground truth is rejected outright: a
    # CWE-98 case could never match A2.4.
    with pytest.raises(ev.InputError, match="can never match"):
        mini_gt(cwe_equivalences=[])
    # Sergak's own finding keeps CWE-22; nothing is rewritten.
    assert s.doc["a2_findings"][0]["traversals"][0]["cwe"] == "CWE-22"


def test_duplicate_findings_count_once(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(SQLI, "/q", "id")
    for conf in ("medium", "high", "high"):
        s.hit(SQLI, "/q", "id", conf)
    s.hit(XSS, "/other", "z", "low")
    s.hit(XSS, "/other", "z", "high")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    m = r["metrics"]["direct"]["any"]["overall"]
    assert m["TP"] == 1
    assert [(f["parameter"], f["confidence"]) for f in r["unmatched_findings"]] == [("z", "high")]
    assert m["unlisted_findings"] == 1


def test_confidence_thresholds(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(SQLI, "/q", "id")
    s.hit(SQLI, "/q", "id", "medium")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    assert unit(r, "app-sqli", "app-direct", "high")["outcome"] == \
        ev.DISCOVERED_BUT_NOT_DETECTED
    assert "below the threshold" in unit(r, "app-sqli", "app-direct", "high")["reason"]
    assert unit(r, "app-sqli", "app-direct", "high+medium")["outcome"] == \
        ev.DISCOVERED_AND_DETECTED
    assert unit(r, "app-sqli", "app-direct", "any")["outcome"] == ev.DISCOVERED_AND_DETECTED


def test_discovery_related_false_negative(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(XSS, "/elsewhere", "q")                 # A2.1 ran, the case was never observed
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    u = unit(r, "app-sqli", "app-direct")
    assert u["outcome"] == ev.NOT_DISCOVERED and u["observed"] is False
    m = r["metrics"]["direct"]["any"]["overall"]
    assert (m["FN_discovery"], m["FN_detection"]) == (2, 0)


def test_detection_related_false_negative(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(XSS, "/q", "id")
    s.probe(SQLI, "/q", "id", outcomes=("response",) * 6)
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    u = unit(r, "app-sqli", "app-direct")
    assert u["outcome"] == ev.DISCOVERED_BUT_NOT_DETECTED and u["reason"] == \
        "fully tested; no signal"
    assert r["metrics"]["direct"]["any"]["overall"]["FN_detection"] == 1


def test_discovered_but_not_selected_is_not_tested(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(XSS, "/inc", "page")                    # discovered by A2.1 ...
    for i in range(5):                              # ... but A2.4 used its 5 slots elsewhere
        s.probe(TRAV, f"/f{i}", "file")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    u = unit(r, "app-fi", "app-direct")
    assert u["outcome"] == ev.NOT_TESTED and "cap of 5" in u["reason"]
    assert u["observed"] is True


def test_candidate_predicate_rejection_is_not_tested(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(XSS, "/inc", "page")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    assert "candidate predicate" in unit(r, "app-fi", "app-direct")["reason"]


def test_inaccessible_target_login_redirect(tmp_path):
    gt = mini_gt()
    s = ScanBuilder(requested="http://127.0.0.1:9100", home_path="/login.php")
    r = run_eval(tmp_path, gt, {("locked-direct", None): s})
    u = unit(r, "locked-xss", "locked-direct")
    assert u["outcome"] == ev.NOT_ACCESSIBLE and u["observed"] is False
    m = r["metrics"]["direct"]["any"]["overall"]
    assert m["not_accessible"] == 1 and m["FN"] == 1 and m["FN_detection"] == 0
    assert m["recall_end_to_end"] == 0.0 and m["recall_detection_on_tested"] is None


def test_inaccessible_tested_endpoint_redirects_to_login(tmp_path):
    gt = mini_gt()
    s = ScanBuilder(requested="http://127.0.0.1:9100")
    s.probe(XSS, "/x", "name", status=302)
    r = run_eval(tmp_path, gt, {("locked-direct", None): s})
    u = unit(r, "locked-xss", "locked-direct")
    assert u["outcome"] == ev.NOT_ACCESSIBLE and "login required" in u["reason"]


def test_untested_when_a2_disabled_or_stage_missing(tmp_path):
    gt = mini_gt()
    r = run_eval(tmp_path, gt, {("app-direct", None): direct(a2=False)})
    assert unit(r, "app-sqli", "app-direct")["outcome"] == ev.NOT_TESTED
    assert "not enabled" in unit(r, "app-sqli", "app-direct")["reason"]
    s = direct(complete=False, stop_reason="budget_exhausted")
    s.doc["survey"]["traversal"] = None             # stage never reached
    r = run_eval(tmp_path / "b", gt, {("app-direct", None): s})
    assert unit(r, "app-fi", "app-direct")["outcome"] == ev.NOT_TESTED
    assert "not reached" in unit(r, "app-fi", "app-direct")["reason"]


def test_partial_measurement_because_of_budget_is_inconclusive(tmp_path):
    """Regression: in A2.2-A2.5 a probe counts as measured after its first successful
    request; if later payload requests are not sent (budget) the scanner still reports
    the parameter as "no signal" (finding status ok) and records only a probe reason and
    complete=false. A parameter with incomplete later-stage measurements must not be
    treated as a detection failure or as a clean negative."""
    gt = mini_gt()
    s = direct(complete=False, stop_reason="budget_exhausted")
    s.probe(XSS, "/q", "id")
    s.probe(SQLI, "/q", "id", outcomes=("response", "response", "budget_exhausted"),
            reason="budget_exhausted: boolean-based o'lchanmadi — skan to'xtagan (budget_exhausted)")
    s.probe(SQLI, "/q", "x", outcomes=("response", "budget_exhausted"),
            reason="budget_exhausted: boolean-based o'lchanmadi — skan to'xtagan (budget_exhausted)")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    u = unit(r, "app-sqli", "app-direct")
    assert u["outcome"] == ev.INCONCLUSIVE and "budget_exhausted" in u["reason"]
    neg = unit(r, "app-x", "app-direct", check=SQLI)
    assert neg["outcome"] == ev.INCONCLUSIVE
    m = r["metrics"]["direct"]["any"]["overall"]
    assert (m["FN_detection"], m["TN"], m["inconclusive"]) == (0, 0, 1)
    assert m["negatives_incomplete"] >= 1


def test_partial_measurement_without_journal_failure_still_inconclusive(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(SQLI, "/q", "id", reason="budget_exhausted: payload (semicolon) o'lchanmadi — skan to'xtagan (budget_exhausted)")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    assert unit(r, "app-sqli", "app-direct")["outcome"] == ev.INCONCLUSIVE


def test_parameter_never_reached_is_not_tested(tmp_path):
    gt = mini_gt()
    s = direct(complete=False, stop_reason="budget_exhausted")
    s.probe(SQLI, "/q", "id", outcomes=("budget_exhausted",), state="not_measured",
            reason="budget")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    u = unit(r, "app-sqli", "app-direct")
    assert u["outcome"] == ev.NOT_TESTED and "never measured" in u["reason"]


def test_retried_throttle_is_tolerated_but_halt_is_not(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(SQLI, "/q", "id", outcomes=("throttled", "response", "response"))
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    assert unit(r, "app-sqli", "app-direct")["outcome"] == ev.DISCOVERED_BUT_NOT_DETECTED
    s = direct(complete=False, stop_reason="throttled")
    s.probe(SQLI, "/q", "id", outcomes=("response", "throttled", "stopped"),
            reason="throttled: boolean-based o'lchanmadi — skan to'xtagan (throttled)")
    r = run_eval(tmp_path / "b", gt, {("app-direct", None): s})
    assert unit(r, "app-sqli", "app-direct")["outcome"] == ev.INCONCLUSIVE


def test_network_errors_are_errors(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(SQLI, "/q", "id", outcomes=("timeout", "error"), state="not_measured",
            reason="timeout")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    assert unit(r, "app-sqli", "app-direct")["outcome"] == ev.ERROR
    s = direct()
    s.probe(SQLI, "/q", "id", outcomes=("response", "timeout"), reason="timeout")
    r = run_eval(tmp_path / "b", gt, {("app-direct", None): s})
    assert unit(r, "app-sqli", "app-direct")["outcome"] == ev.INCONCLUSIVE


def test_truncated_discovery_evidence_is_inconclusive(tmp_path):
    gt = mini_gt()
    s = direct()
    for i in range(ev.STAGE_CAPS["params"]):
        s.probe(XSS, f"/p{i}", "a")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    assert unit(r, "app-sqli", "app-direct")["outcome"] == ev.INCONCLUSIVE


def test_error_outcomes_for_bad_scan_output(tmp_path):
    gt = mini_gt()
    r = run_eval(tmp_path, gt, {("app-direct", None): None})          # file missing
    assert unit(r, "app-sqli", "app-direct")["outcome"] == ev.ERROR
    assert "unreadable" in unit(r, "app-sqli", "app-direct")["reason"]
    for i, (text, needle) in enumerate([("", "empty"), ("{oops", "not JSON"),
                                        ("[]", "not a JSON object"),
                                        ("{\"survey\": {}}", "lacks fields")]):
        r = run_eval(tmp_path / str(i), gt, {("app-direct", None): None},
                     raw={("app-direct", None): text})
        u = unit(r, "app-sqli", "app-direct")
        assert u["outcome"] == ev.ERROR and needle in u["reason"]
    r = run_eval(tmp_path / "refused", gt, {("app-direct", None): direct()},
                 exit_codes={("app-direct", None): 2})
    assert "exit code 2" in unit(r, "app-sqli", "app-direct")["reason"]
    s = direct()
    s.doc["survey"]["home"]["measured"] = False
    r = run_eval(tmp_path / "home", gt, {("app-direct", None): s})
    assert unit(r, "app-sqli", "app-direct")["reason"].startswith("home page not measured")
    m = r["metrics"]["direct"]["any"]["overall"]
    assert m["errors"] == 2 and m["recall_end_to_end"] is None


def test_seeded_mode_uses_only_the_seed_scan_of_each_case(tmp_path):
    gt = mini_gt()
    seq = ScanBuilder(requested="http://127.0.0.1:9001")
    seq.probe(XSS, "/q", "id")
    seq.probe(XSS, "/q", "x")
    seq.probe(SQLI, "/q", "id")
    seq.probe(SQLI, "/q", "x")
    seq.hit(SQLI, "/q", "id", "high")
    r = run_eval(tmp_path, gt, {("app-seeded", "s-sqli"): seq})
    assert unit(r, "app-sqli", "app-seeded")["outcome"] == ev.DISCOVERED_AND_DETECTED
    fi = unit(r, "app-fi", "app-seeded")
    assert fi["outcome"] == ev.NOT_TESTED and fi["reason"] == "seed scan was not executed"
    assert unit(r, "app-x", "app-seeded", check=SQLI)["outcome"] == ev.TRUE_NEGATIVE
    acct = r["seed_accounting"][0]
    assert acct["supplied_parameters"] == ["id", "x"]
    assert acct["observed_parameters"] == ["id", "x"]
    assert [t["parameter"] for t in acct["tested_by_check"][SQLI]] == ["id", "x"]


def test_seed_supplied_but_not_observed(tmp_path):
    gt = mini_gt()
    s = ScanBuilder(requested="http://127.0.0.1:9002")
    r = run_eval(tmp_path, gt, {("app-seeded", "s-fi"): s})
    u = unit(r, "app-fi", "app-seeded")
    assert u["outcome"] == ev.NOT_DISCOVERED and "seed ingestion failure" in u["reason"]
    assert r["seed_accounting"][0]["observed_parameters"] == []


def test_target_origin_mismatch_warns(tmp_path):
    gt = mini_gt()
    s = ScanBuilder(requested="http://127.0.0.1:9999")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    assert any("expected origin http://127.0.0.1:9000" in w for w in r["warnings"])


def test_exclusion_matches_are_not_false_positives(tmp_path):
    gt = mini_gt()
    s = direct()
    s.hit(XSS, "/dom", "q", "high")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    assert r["unmatched_findings"][0]["classification"] == ev.KNOWN_EXCLUDED_FINDING
    m = r["metrics"]["direct"]["any"]["overall"]
    assert (m["FP"], m["unlisted_findings"]) == (0, 0)


def test_negative_and_positive_on_one_parameter_are_split_by_check(tmp_path):
    """v2 pre-registration: DVWA fi?page is an A2.4 positive and an A2.1 negative on the
    same (endpoint, parameter). Each signal is scored only against the unit of its own
    check; neither becomes an unlisted finding."""
    neg = {"id": "app-inc-xss", "application": "app", "method": "GET", "endpoint": "/inc",
           "parameter": "page", "checks": [XSS], "rationale": "escaped reflection"}
    gt = mini_gt(negatives=[neg])
    s = direct()
    s.probe(TRAV, "/inc", "page")
    s.probe(XSS, "/inc", "page")
    s.hit(TRAV, "/inc", "page", "high", cwe="CWE-22")
    s.hit(XSS, "/inc", "page", "high")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    for th in ("high", "high+medium", "any"):
        assert unit(r, "app-fi", "app-direct", th)["outcome"] == ev.DISCOVERED_AND_DETECTED
        assert unit(r, "app-inc-xss", "app-direct", th, check=XSS)["outcome"] == \
            ev.FALSE_POSITIVE
    assert r["unmatched_findings"] == []
    m = r["metrics"]["direct"]["any"]["overall"]
    assert (m["TP"], m["FP"], m["unlisted_findings"]) == (1, 1, 0)

    # Without the XSS signal the negative is a true negative and the positive stays a TP.
    s2 = direct()
    s2.probe(TRAV, "/inc", "page")
    s2.probe(XSS, "/inc", "page")
    s2.hit(TRAV, "/inc", "page", "high", cwe="CWE-22")
    r2 = run_eval(tmp_path / "2", gt, {("app-direct", None): s2})
    assert unit(r2, "app-inc-xss", "app-direct", check=XSS)["outcome"] == ev.TRUE_NEGATIVE
    assert unit(r2, "app-fi", "app-direct")["outcome"] == ev.DISCOVERED_AND_DETECTED

    # A negative that shares the positive's check on the same triple is rejected.
    with pytest.raises(ev.InputError, match="contradicts case 'app-fi'"):
        mini_gt(negatives=[{**neg, "checks": [XSS, TRAV]}])


# --- metrics and denominators ---------------------------------------------------

def test_metric_denominators_with_hand_counted_population():
    pos = [{"outcome": o, "observed": d} for o, d in [
        (ev.DISCOVERED_AND_DETECTED, True), (ev.DISCOVERED_AND_DETECTED, True),
        (ev.DISCOVERED_AND_DETECTED, True), (ev.DISCOVERED_BUT_NOT_DETECTED, True),
        (ev.NOT_DISCOVERED, False), (ev.NOT_DISCOVERED, False), (ev.NOT_ACCESSIBLE, False),
        (ev.NOT_TESTED, True), (ev.INCONCLUSIVE, True), (ev.ERROR, None)]]
    neg = [{"outcome": o} for o in (ev.TRUE_NEGATIVE, ev.TRUE_NEGATIVE, ev.TRUE_NEGATIVE,
                                    ev.FALSE_POSITIVE, ev.NOT_TESTED)]
    m = ev.compute_metrics(pos, neg, unlisted=2, mode="direct")
    assert (m["TP"], m["FN"], m["FN_detection"], m["FN_discovery"], m["not_accessible"]) == \
        (3, 4, 1, 2, 1)
    assert (m["not_tested"], m["inconclusive"], m["errors"]) == (1, 1, 1)
    assert (m["FP"], m["TN"], m["negatives_incomplete"]) == (1, 3, 1)
    assert m["precision"] == round(3 / 4, 4)                          # TP / (TP + FP)
    assert m["precision_strict"] == round(3 / 6, 4)                   # + unlisted
    assert m["recall_end_to_end"] == round(3 / 7, 4)                  # TP / (TP+FNdet+FNdisc+NA)
    assert m["recall_detection_on_tested"] == round(3 / 4, 4)        # TP / (TP + FNdet)
    assert m["recall_lower_bound"] == round(3 / 10, 4)                # TP / all positives
    assert m["candidate_observation_rate"] == round(6 / 9, 4)         # observed / known
    assert m["seed_ingestion_rate"] is None                           # direct mode
    assert m["specificity"] == round(3 / 4, 4)
    assert m["primary_recall"] == m["recall_end_to_end"]
    p, r = 3 / 4, 3 / 7
    assert m["f1"] == round(2 * round(p, 4) * round(r, 4) / (round(p, 4) + round(r, 4)), 4)
    seeds = [{"ingested": True}, {"ingested": True}, {"ingested": False}, {"ingested": None}]
    seeded = ev.compute_metrics(pos, neg, unlisted=2, mode="seeded", seeds=seeds)
    assert seeded["primary_recall"] == seeded["recall_detection_on_tested"]
    assert seeded["seed_ingestion_rate"] == round(2 / 3, 4)          # unreadable scan excluded
    assert seeded["candidate_observation_rate"] is None
    # Inaccessible positives: in the end-to-end denominator, not in detection recall;
    # the overall FN count includes them in both modes.
    assert seeded["FN"] == m["FN"] == 4 and seeded["not_accessible"] == 1


def test_empty_population_gives_undefined_metrics_not_zero():
    m = ev.compute_metrics([], [], unlisted=0, mode="direct")
    for key in ("precision", "precision_strict", "recall_end_to_end",
                "recall_detection_on_tested", "recall_lower_bound",
                "candidate_observation_rate", "specificity", "f1"):
        assert m[key] is None, key


def test_incomplete_units_never_count_as_clean(tmp_path):
    gt = mini_gt()
    s = direct(complete=False, stop_reason="budget_exhausted")
    s.probe(XSS, "/q", "x", outcomes=("budget_exhausted",), state="not_measured",
            reason="budget")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    neg = unit(r, "app-x", "app-direct", check=XSS)
    assert neg["outcome"] == ev.NOT_TESTED
    assert r["metrics"]["direct"]["any"]["overall"]["TN"] == 0


def test_by_check_and_by_application_breakdowns(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(SQLI, "/q", "id")
    s.hit(SQLI, "/q", "id", "high")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    by_check = r["metrics"]["direct"]["any"]["by_check"]
    assert by_check[SQLI]["TP"] == 1 and by_check[TRAV]["TP"] == 0
    assert set(r["metrics"]["direct"]["any"]["by_application"]) == {"app"}


# --- manifest, determinism, CLI -------------------------------------------------

def test_manifest_validation(gt):
    good = {"schema": ev.MANIFEST_SCHEMA, "experiment_id": "e", "scans": [
        {"scan_id": "a", "target": "synthetic-leaky", "seed": None, "output": "a.json"}]}
    ev.parse_manifest(good, gt)
    for scans, message in [
        ([{"scan_id": "a", "target": "nope", "output": "a.json"}], "not in the ground truth"),
        ([{"scan_id": "a", "target": "dvwa-noauth-seeded", "output": "a.json"}],
         "needs a seed"),
        ([{"scan_id": "a", "target": "synthetic-leaky", "seed": "seed-dvwa-noauth-sqli",
           "output": "a.json"}], "takes no seed"),
        ([{"scan_id": "a", "target": "synthetic-leaky", "output": "a.json"},
          {"scan_id": "b", "target": "synthetic-leaky", "output": "b.json"}], "duplicate"),
        ([{"scan_id": "a", "target": "synthetic-leaky"}], "output"),
    ]:
        with pytest.raises(ev.InputError, match=message):
            ev.parse_manifest({**good, "scans": scans}, gt)
    with pytest.raises(ev.InputError, match="schema"):
        ev.parse_manifest({"scans": []}, gt)


def test_evaluation_is_deterministic(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(SQLI, "/q", "id")
    s.hit(SQLI, "/q", "id", "high")
    a = ev.dumps(run_eval(tmp_path / "a", gt, {("app-direct", None): s}))
    b = ev.dumps(run_eval(tmp_path / "b", gt, {("app-direct", None): copy.deepcopy(s)}))
    assert a == b


def test_cli_writes_outputs_and_refuses_to_overwrite(tmp_path, capsys):
    s = ScanBuilder(requested="http://127.0.0.1:8204", a2=False)
    s.status("a1_3_exposed_files", "misconfigured")
    s.status("a1_4_directory_listing", "ok")
    exp = write_experiment(tmp_path, {("synthetic-leaky", None): s})
    assert ev.main([str(exp)]) == 0
    result = json.loads((exp / "evaluation.json").read_text(encoding="utf-8"))
    outcomes = {u["id"]: u["outcome"] for u in result["configuration"]}
    assert outcomes == {"leaky-a1-3": ev.DISCOVERED_AND_DETECTED,
                        "leaky-a1-4": ev.DISCOVERED_BUT_NOT_DETECTED}
    assert "A0/A1 configuration expectations" in (exp / "summary.md").read_text("utf-8")
    assert ev.main([str(exp)]) == 2
    assert "use --force" in capsys.readouterr().err
    assert ev.main([str(exp), "--force"]) == 0
    assert ev.main([str(tmp_path / "missing")]) == 2


def test_configuration_outcomes_cover_all_states(tmp_path, gt):
    s = ScanBuilder(requested="http://127.0.0.1:8206", a2=False)
    s.status("a0_2_inner_page_headers", "misconfigured")     # expected clean -> FP
    s.status("a0_3_error_page_headers", "ok")                # expected clean -> TN
    s.status("a1_1_http_methods", "not_measured")            # -> INCONCLUSIVE
    s.status("a1_2_cors", "weird")                            # -> ERROR
    exp = write_experiment(tmp_path, {("synthetic-consistent", None): s})
    result = ev.run(exp, ev.Path(__file__).resolve().parents[1] / "ground_truth.json")
    got = {u["id"]: u["outcome"] for u in result["configuration"]}
    assert got["consistent-a0-2"] == ev.FALSE_POSITIVE
    assert got["consistent-a0-3"] == ev.TRUE_NEGATIVE
    assert got["consistent-a1-1"] == ev.INCONCLUSIVE
    assert got["consistent-a1-2"] == ev.ERROR
    assert got["consistent-a1-3"] == ev.NOT_TESTED                 # missing from output
    cm = result["configuration_metrics"]["all"]
    assert (cm["FP"], cm["TN"], cm["TP"]) == (1, 1, 0) and cm["precision"] == 0.0


def test_scan_expectation_pass_and_fail(tmp_path):
    for complete, stop, expected in [(False, "throttled", "PASS"), (True, None, "FAIL")]:
        s = ScanBuilder(requested="http://127.0.0.1:8207", a2=False, complete=complete,
                        stop_reason=stop)
        exp = write_experiment(tmp_path / expected, {("synthetic-rate-limited", None): s})
        result = ev.run(exp, ev.Path(__file__).resolve().parents[1] / "ground_truth.json")
        assert result["scan_expectations"][0]["outcome"] == expected


# --- C2: the 10-URL candidate cap (links.py::MAX_PARAM_URLS) ---------------------

def _candidates(s, n, path="/l"):
    """n distinct parameterised URLs, each with one parameter, as A2.1 lists them."""
    for i in range(n):
        s.probe(XSS, f"{path}{i}", "a")


def test_fewer_than_ten_candidate_urls_keeps_not_discovered(tmp_path):
    gt = mini_gt()
    s = direct()
    _candidates(s, 9)
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    u = unit(r, "app-sqli", "app-direct")
    assert u["outcome"] == ev.NOT_DISCOVERED and "candidate list complete" in u["reason"]
    assert u["observed"] is False


def test_exactly_ten_candidate_urls_is_possibly_truncated(tmp_path):
    gt = mini_gt()
    s = direct()
    _candidates(s, 10)
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    u = unit(r, "app-sqli", "app-direct")
    assert u["outcome"] == ev.INCONCLUSIVE
    assert u["reason"] == "discovery evidence possibly truncated: 10-URL cap"
    assert u["observed"] is None
    m = r["metrics"]["direct"]["any"]["overall"]
    assert m["FN_discovery"] == 0 and m["inconclusive"] == 2


def test_more_than_ten_known_candidate_urls_is_possibly_truncated(tmp_path):
    """The scanner never lists more than 10 URLs, but evidence from several stages is
    combined; any count at or above the cap is treated as possibly truncated."""
    gt = mini_gt()
    s = direct()
    _candidates(s, 8)
    for i in range(4):
        s.probe(SQLI, f"/m{i}", "b")                 # 8 + 4 = 12 distinct URLs
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    assert unit(r, "app-fi", "app-direct")["outcome"] == ev.INCONCLUSIVE


def test_observed_case_is_unaffected_by_the_url_cap(tmp_path):
    gt = mini_gt()
    s = direct()
    _candidates(s, 9)
    s.probe(XSS, "/q", "id")
    s.probe(SQLI, "/q", "id")                        # the 10th URL is the case itself
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    assert unit(r, "app-sqli", "app-direct")["outcome"] == ev.DISCOVERED_BUT_NOT_DETECTED
    # ... while an unobserved case in the same scan cannot be called NOT_DISCOVERED.
    u = unit(r, "app-fi", "app-direct")
    assert u["outcome"] == ev.INCONCLUSIVE and "10-URL cap" in u["reason"]


def test_same_url_with_several_parameters_counts_once(tmp_path):
    gt = mini_gt()
    s = direct()
    for name in "abcdefghijkl":                      # 12 parameters, one URL
        s.probe(XSS, "/one", name, query="&".join(f"{n}=1" for n in "abcdefghijkl"))
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    assert unit(r, "app-sqli", "app-direct")["outcome"] == ev.NOT_DISCOVERED


# --- C3: 404 responses -----------------------------------------------------------

def test_public_endpoint_with_only_404_is_an_error_not_a_miss(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(SQLI, "/q", "id", outcomes=("response",) * 4, status=404)
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    u = unit(r, "app-sqli", "app-direct")
    assert u["outcome"] == ev.ERROR and u["reason"].startswith("endpoint missing in deployment")
    m = r["metrics"]["direct"]["any"]["overall"]
    # The only FN is the other, genuinely unobserved case (app-fi); the 404 case is an
    # error and stays out of every recall denominator.
    assert unit(r, "app-fi", "app-direct")["outcome"] == ev.NOT_DISCOVERED
    assert (m["FN"], m["FN_detection"], m["not_accessible"], m["errors"]) == (1, 0, 0, 1)
    assert m["recall_end_to_end"] == 0.0 and m["recall_lower_bound"] == 0.0
    assert m["recall_detection_on_tested"] is None


def test_authentication_required_with_404_and_login_redirects(tmp_path):
    gt = mini_gt()
    s = ScanBuilder(requested="http://127.0.0.1:9100")
    p = s.probe(XSS, "/x", "name", status=302)
    p["probe_ids"].append(s.entry("response", 404))
    r = run_eval(tmp_path, gt, {("locked-direct", None): s})
    u = unit(r, "locked-xss", "locked-direct")
    assert u["outcome"] == ev.NOT_ACCESSIBLE and "[302, 404]" in u["reason"]
    s = ScanBuilder(requested="http://127.0.0.1:9100")
    s.probe(XSS, "/x", "name", status=404)           # only 404: no login evidence
    r = run_eval(tmp_path / "b", gt, {("locked-direct", None): s})
    assert unit(r, "locked-xss", "locked-direct")["outcome"] == ev.ERROR


def test_public_endpoint_with_mixed_responses_is_classified_normally(tmp_path):
    gt = mini_gt()
    s = direct()
    p = s.probe(SQLI, "/q", "id", status=200)
    p["probe_ids"].append(s.entry("response", 404))
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    u = unit(r, "app-sqli", "app-direct")
    assert u["outcome"] == ev.DISCOVERED_BUT_NOT_DETECTED and u["measurement"] == "full"


def test_negative_with_only_404_is_an_error_not_a_true_negative(tmp_path):
    gt = mini_gt()
    s = direct()
    s.probe(SQLI, "/q", "x", status=404)
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    neg = unit(r, "app-x", "app-direct", check=SQLI)
    assert neg["outcome"] == ev.ERROR
    assert r["metrics"]["direct"]["any"]["overall"]["TN"] == 0


# --- observation / testing fields and terminology --------------------------------

def test_units_distinguish_observed_tested_and_measured(tmp_path):
    gt = mini_gt()
    s = direct(complete=False, stop_reason="budget_exhausted")
    s.probe(XSS, "/q", "id")
    s.probe(SQLI, "/q", "id", outcomes=("budget_exhausted",), state="not_measured",
            reason="budget")
    s.probe(XSS, "/inc", "page")
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    never = unit(r, "app-sqli", "app-direct")
    assert (never["observed"], never["tested"], never["measurement"]) == (True, False,
                                                                           "unreached")
    unselected = unit(r, "app-fi", "app-direct")
    assert (unselected["observed"], unselected["tested"]) == (True, False)
    assert unselected["outcome"] == ev.NOT_TESTED


def test_seed_ingestion_rate_in_seeded_mode(tmp_path):
    gt = mini_gt()
    ok = ScanBuilder(requested="http://127.0.0.1:9001")
    ok.probe(XSS, "/q", "id")
    ok.probe(XSS, "/q", "x")
    missing = ScanBuilder(requested="http://127.0.0.1:9002")      # seed not ingested
    r = run_eval(tmp_path, gt, {("app-seeded", "s-sqli"): ok, ("app-seeded", "s-fi"): missing})
    assert [a["ingested"] for a in r["seed_accounting"]] == [False, True]
    m = r["metrics"]["seeded"]["any"]["overall"]
    assert m["seed_ingestion_rate"] == 0.5 and m["candidate_observation_rate"] is None
    assert r["metrics"]["direct"]["any"]["overall"]["seed_ingestion_rate"] is None


def test_output_uses_the_new_terminology(tmp_path):
    gt = mini_gt()
    r = run_eval(tmp_path, gt, {("app-direct", None): direct()})
    text = ev.dumps(r) + ev.render_summary(r)
    assert "discovery_recall" not in text and "discovery recall" not in text
    assert "candidate_observation_rate" in text and "seed_ingestion_rate" in text
    assert r["schema"] == "sergak-testbed-evaluation/3"


# --- N1: seed ingestion is evaluable only when the seed page was fetched ----------

def _seed_scan(observe=True, home_measured=True):
    s = ScanBuilder(requested="http://127.0.0.1:9001")
    if observe:
        s.probe(XSS, "/q", "id")
        s.probe(XSS, "/q", "x")
    s.doc["survey"]["home"]["measured"] = home_measured
    return s


@pytest.mark.parametrize("observe, home_measured, ingested, rate", [
    (True, True, True, 1.0),            # 1. home measured, seed ingested
    (False, True, False, 0.0),          # 2. home measured, seed not ingested
    (False, False, None, None),         # 3. home not measured, readable output
])
def test_seed_ingestion_accounting(tmp_path, observe, home_measured, ingested, rate):
    gt = mini_gt()
    r = run_eval(tmp_path, gt, {("app-seeded", "s-sqli"): _seed_scan(observe, home_measured)})
    row = r["seed_accounting"][0]
    assert row["ingested"] is ingested
    assert r["metrics"]["seeded"]["any"]["overall"]["seed_ingestion_rate"] == rate
    if ingested is None:
        assert "not evaluable" in row["ingestion_note"]
        # The case itself keeps its existing classification.
        assert unit(r, "app-sqli", "app-seeded")["outcome"] == ev.ERROR


def test_unmeasured_home_is_excluded_from_the_ingestion_denominator(tmp_path):
    gt = mini_gt()
    ok = _seed_scan(observe=True)
    unmeasured = ScanBuilder(requested="http://127.0.0.1:9002")
    unmeasured.doc["survey"]["home"]["measured"] = False
    r = run_eval(tmp_path, gt, {("app-seeded", "s-sqli"): ok,
                                ("app-seeded", "s-fi"): unmeasured})
    assert [a["ingested"] for a in r["seed_accounting"]] == [None, True]
    assert r["metrics"]["seeded"]["any"]["overall"]["seed_ingestion_rate"] == 1.0


@pytest.mark.parametrize("raw, code", [("{trunc", 130), ("", 0)])
def test_unreadable_seed_scan_keeps_the_error_classification(tmp_path, raw, code):
    """4. Interrupted or unreadable output: existing ERROR path, ingestion unknown."""
    gt = mini_gt()
    key = ("app-seeded", "s-sqli")
    r = run_eval(tmp_path, gt, {key: None}, raw={key: raw}, exit_codes={key: code})
    assert r["seed_accounting"][0]["ingested"] is None
    assert r["seed_accounting"][0]["error"]
    assert unit(r, "app-sqli", "app-seeded")["outcome"] == ev.ERROR
    assert r["metrics"]["seeded"]["any"]["overall"]["seed_ingestion_rate"] is None


# --- N2: per-scan timeout from active.budget.timeout ------------------------------

@pytest.mark.parametrize("value, expected, shown", [
    (10.0, 10.0, "10"),                 # 1. baseline
    (30.0, 30.0, "30"),                 # 2. sensitivity variant
    (None, None, "—"),                  # 3. present but null
    ("10", None, "—"),                  # 3. invalid type
    (True, None, "—"),                  # 3. bool is not a number of seconds
    (0, None, "—"),                     # 3. non-positive
    ("absent", None, "—"),              # 3. field missing
])
def test_scan_timeout_is_reported_from_scan_metadata(tmp_path, value, expected, shown):
    gt = mini_gt()
    s = direct()
    if value == "absent":
        del s.doc["active"]["budget"]["timeout"]
    else:
        s.doc["active"]["budget"]["timeout"] = value
    r = run_eval(tmp_path, gt, {("app-direct", None): s})
    assert r["scans"][0]["timeout_s"] == expected
    row = next(line for line in ev.render_summary(r).splitlines()
               if line.startswith("| app-direct |"))
    assert row.split(" | ")[5] == shown                # 4. Markdown matches JSON


def test_timeout_is_not_inferred_from_ids_or_commands(tmp_path):
    gt = mini_gt()
    s = direct()
    del s.doc["active"]["budget"]["timeout"]
    exp = write_experiment(tmp_path, {("app-direct", None): s})
    manifest = json.loads((exp / "manifest.json").read_text())
    manifest["experiment_id"] = "exp-timeout-30"
    manifest["scans"][0]["command"] = ["sergak", "active", "--timeout", "30"]
    (exp / "manifest.json").write_text(json.dumps(manifest))
    m = ev.load_manifest(exp, gt)
    r = ev.evaluate(gt, m, {x["scan_id"]: ev.read_scan(exp, x) for x in m["scans"]})
    assert r["scans"][0]["timeout_s"] is None


def test_unreadable_scan_has_unavailable_timeout(tmp_path):
    gt = mini_gt()
    r = run_eval(tmp_path, gt, {("app-direct", None): None})
    assert r["scans"][0]["timeout_s"] is None
