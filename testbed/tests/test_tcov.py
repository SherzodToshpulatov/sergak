"""T_cov(page) stand: ground-truth arithmetic and the evaluator's independent
recomputation, order, repeatability and passive-E checks. No plugin needed: scan
documents are built by hand with the field names of `sergak active --json`
(tests/test_tcov_contract.py runs the same evaluation on real plugin output)."""
from __future__ import annotations

import copy
import json
from fractions import Fraction

import pytest

import evaluate as ev
from conftest import TESTBED, ScanBuilder, write_experiment

OK, MISSING = ["ok", 1.0], ["missing", 0.0]
BROWSER = ("csp", "clickjacking", "xcto", "referrer", "permissions", "coop")


def raw():
    return json.loads((TESTBED / "ground_truth.json").read_text(encoding="utf-8"))


# --- ground truth ------------------------------------------------------------------

def test_model_restates_the_scanner_weights(gt):
    m = gt["tcov_model"]
    assert m["profile"] == "sergak-v2"
    assert m["layers"]["browser"] == {"csp": 25, "clickjacking": 15, "cookies": 15, "xcto": 10,
                                      "referrer": 5, "permissions": 5, "coop": 5}
    assert m["layer_weights"] == {"browser": 1, "transport": 1, "email": 0.5}
    assert m["page_controls"] == list(BROWSER) + ["hsts"]


def test_expected_values_follow_from_a_hand_formula(gt):
    """Independent of evaluate.py: with the transport layer at 0 and cookies not
    applicable, E = 50 and T_cov(page) = sum w_k (1 - c_k) / 65 over the six header
    controls (65 = 25 + 15 + 10 + 5 + 5 + 5)."""
    w = gt["tcov_model"]["layers"]["browser"]
    for e in gt["coverage_expectations"].values():
        t = sum(w[k] * (1 - e["expected_c"][k]) for k in BROWSER) / Fraction(65)
        assert t == e["expected_t_cov_exact"], e["id"]
        assert round(float(t), 2) == e["expected_t_cov_page"], e["id"]
        assert e["expected_E"] == 50.0
        assert round(50 * float(1 - t), 1) == e["expected_E_act"], e["id"]
        n = e["variants"]["inner_pages"] + e["variants"]["error_page"]
        assert all((c * n).denominator == 1 for c in e["expected_c"].values()), e["id"]


def test_expected_order_is_the_agreed_one(gt):
    assert gt["tcov_order"] == [
        ["synthetic-consistent", "synthetic-stricter-csp", "synthetic-split-www",
         "synthetic-cookie-inner"],
        ["synthetic-bare-404"], ["synthetic-csp-unsafe-inline"], ["synthetic-blog-inherit"],
        ["synthetic-home-only"]]
    by_target = {e["target"]: e["expected_t_cov_exact"]
                 for e in gt["coverage_expectations"].values()}
    values = [[by_target[t] for t in g] for g in gt["tcov_order"]]
    assert all(len(set(g)) == 1 for g in values)
    assert [g[0] for g in values] == sorted(g[0] for g in values)
    assert len({g[0] for g in values}) == len(values)


def test_s5_is_documented_as_one_weakened_control(gt):
    e = gt["coverage_expectations"]["tcov-csp-unsafe-inline"]
    assert e["title"] == "One control (CSP) weakened on inner pages"
    assert "binary per page" in e["rationale"] and "q = 0" in e["rationale"]
    assert "'unsafe-inline'" in e["rationale"]


def test_t_cov_targets_have_six_inner_pages_and_a_home_link_to_each(gt):
    import re
    from tcov_sites import SITES
    for e in gt["coverage_expectations"].values():
        site = TESTBED / "synthetic" / SITES[e["target"]]
        links = set(re.findall(r'href="(/[^"?#]*)', (site / "index.html").read_text()))
        assert len(links) == e["variants"]["inner_pages"], e["target"]
        assert all((site / l.lstrip("/")).is_file() for l in links), e["target"]


@pytest.mark.parametrize("mutate, message", [
    (lambda d: d["coverage_expectations"][0].update(expected_c={"csp": "8/7"}), "fraction"),
    (lambda d: d["coverage_expectations"][0].update(expected_c={"cookies": "1"}), "unknown"),
    (lambda d: d["coverage_expectations"][0].update(target="dvwa-noauth-seeded"), "direct"),
    (lambda d: d["tcov_order"].pop(), "tcov_order"),
    (lambda d: d["tcov_model"]["fixed_controls"].pop("spf"), "partition"),
    (lambda d: d["tcov_model"]["tolerance"].pop("c"), "tolerance"),
    (lambda d: d.pop("tcov_model"), "tcov_model"),
])
def test_malformed_tcov_ground_truth_is_rejected(tmp_path, mutate, message):
    doc = raw()
    mutate(doc)
    path = tmp_path / "gt.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ev.InputError, match=message):
        ev.load_ground_truth(path)


# --- recomputation -----------------------------------------------------------------

def home_results(csp=OK):
    return {"csp": csp, **{k: OK for k in BROWSER[1:]}, "hsts": MISSING}


def tcov_doc(target_gt, inner, error, reported=None, home=None):
    """A scan document with the given per-variant results. `reported` overrides
    the scanner's coverage section (default: what the scanner would report)."""
    b = ScanBuilder(requested=target_gt["origin"], a2=False)
    origin = b.origin
    b.doc["survey"]["home"]["results"] = home or home_results()
    b.doc["survey"]["pages"] = [{"kind": "inner", "url": f"{origin}/page-{i}.html",
                                 "state": "page", "results": r}
                                for i, r in enumerate(inner, 1)]
    b.doc["survey"]["error"] = {"kind": "error", "url": f"{origin}/sergak-x",
                                "state": "error_page", "results": error}
    rec = ev.tcov_recompute(GT_MODEL, b.doc["survey"]["home"]["results"], inner + [error])
    b.doc["coverage"] = reported if reported is not None else {
        "label": "T_cov(page)", "scope": "page_controls", "profile": "sergak-v2",
        "E": rec["E"], "E_act": rec["E_act"], "t_cov_page": rec["t_cov_page"],
        "c": {k: {"c": round(float(v), 3), "measured": len(inner) + 1, "consistent": 0}
              for k, v in rec["c"].items()},
        "variants": len(inner) + 1, "reason": None}
    return b


GT_MODEL = ev.load_ground_truth(TESTBED / "ground_truth.json")["tcov_model"]
BARE = {k: MISSING for k in BROWSER} | {"hsts": MISSING}
FULL = home_results()
INLINE = home_results(csp=["misconfigured", 0.0])


def scenario(name):
    """Per-variant results that realise each coverage expectation."""
    return {"synthetic-consistent": ([FULL] * 7, FULL),
            "synthetic-stricter-csp": ([FULL] * 6, FULL),
            "synthetic-split-www": ([FULL] * 6, FULL),
            "synthetic-cookie-inner": ([FULL] * 6, FULL),
            "synthetic-bare-404": ([FULL] * 6, BARE),
            "synthetic-csp-unsafe-inline": ([INLINE] * 6, FULL),
            "synthetic-blog-inherit": ([FULL] * 3 + [BARE] * 3, FULL),
            "synthetic-home-only": ([BARE] * 6, BARE)}[name]


def run_stand(tmp_path, gt, docs, passive=None, reps=1):
    """docs: {target: ScanBuilder}; every target scanned `reps` times."""
    exp = write_experiment(tmp_path, {(t, None): b for t, b in docs.items()})
    manifest = json.loads((exp / "manifest.json").read_text())
    extra = []
    for s in manifest["scans"]:
        s["repetition"] = 1
        for r in range(2, reps + 1):
            out = f"scans/{s['scan_id']}--r{r}.json"
            (exp / out).write_text((exp / s["output"]).read_text())
            extra.append({**s, "scan_id": f"{s['scan_id']}--r{r}", "repetition": r,
                          "output": out})
    manifest["scans"] += extra
    for s in manifest["scans"]:
        value = (passive or {}).get((s["target"], s["repetition"]), 50.0)
        if value is not None:
            out = f"scans/{s['scan_id']}.passive.json"
            (exp / out).write_text(json.dumps({"scores": {"sergak-v2": {"E": value}}}))
            s["passive_output"] = out
    (exp / "manifest.json").write_text(json.dumps(manifest))
    return ev.run(exp, TESTBED / "ground_truth.json")


def stand_docs(gt):
    return {t: tcov_doc(gt["targets"][t], *scenario(t))
            for t in (e["target"] for e in gt["coverage_expectations"].values())}


def test_recompute_matches_every_expectation_exactly(gt):
    for e in gt["coverage_expectations"].values():
        inner, error = scenario(e["target"])
        rec = ev.tcov_recompute(gt["tcov_model"], FULL, inner + [error])
        assert rec["t_cov_exact"] == e["expected_t_cov_exact"], e["id"]
        assert (rec["E"], rec["E_act"], rec["t_cov_page"]) == (
            e["expected_E"], e["expected_E_act"], e["expected_t_cov_page"]), e["id"]
        assert rec["c"] == e["expected_c"], e["id"]


def test_not_comparable_variants_are_left_out(gt):
    unmeasured = {k: ["not_measured", 0.0] for k in FULL}
    rec = ev.tcov_recompute(gt["tcov_model"], FULL, [FULL, unmeasured, BARE])
    assert rec["c"]["csp"] == Fraction(1, 2)
    assert ev.tcov_recompute(gt["tcov_model"], FULL, [])["t_cov_exact"] == 0
    assert ev.tcov_recompute(gt["tcov_model"], {"csp": OK}, [FULL]) is None


def test_whole_stand_matches_with_order_repeatability_and_passive_e(tmp_path, gt):
    r = run_stand(tmp_path, gt, stand_docs(gt), reps=3)
    cov = r["coverage"]
    assert len(cov["units"]) == 8 * 3
    assert {u["outcome"] for u in cov["units"]} == {ev.MATCH}, \
        [u["reason"] for u in cov["units"] if u["outcome"] != ev.MATCH]
    assert cov["order"]["outcome"] == ev.PASS
    assert {x["outcome"] for x in cov["repeatability"]} == {ev.IDENTICAL}
    assert cov["passive_E"]["outcome"] == ev.PASS and cov["passive_E"]["distinct"] == [50.0]
    # Repetitions never double-count the A0/A1 expectations.
    assert len([u for u in r["configuration"] if u["target"] == "synthetic-bare-404"]) == 2
    summary = ev.render_summary(r)
    assert "## T_cov(page) (synthetic targets)" in summary and "Expected order: PASS" in summary


def test_implementation_mismatch_is_reported(tmp_path, gt):
    docs = stand_docs(gt)
    cov = docs["synthetic-bare-404"].doc["coverage"]
    cov["c"]["csp"]["c"] = 1.0                  # scanner says csp consistent; pages say not
    r = run_stand(tmp_path, gt, docs)
    u = next(u for u in r["coverage"]["units"] if u["target"] == "synthetic-bare-404")
    assert u["outcome"] == ev.MISMATCH
    assert "implementation: c[csp] recomputed 6/7, reported 1.0" in u["reason"]
    assert "c[csp]: reported 1.0, expected 6/7" in u["reason"]


def test_scenario_mismatch_is_reported_even_when_consistent(tmp_path, gt):
    """The site behaved differently (e.g. the 404 page kept its headers): the scanner
    and the recomputation agree with each other but not with the ground truth."""
    docs = stand_docs(gt)
    docs["synthetic-bare-404"] = tcov_doc(gt["targets"]["synthetic-bare-404"], [FULL] * 6, FULL)
    r = run_stand(tmp_path, gt, docs)
    u = next(u for u in r["coverage"]["units"] if u["target"] == "synthetic-bare-404")
    assert u["outcome"] == ev.MISMATCH and "implementation" not in u["reason"]
    assert "recomputed exact T_cov 0, expected 1/7" in u["reason"]
    assert r["coverage"]["order"]["outcome"] == ev.FAIL


def test_wrong_variant_count_is_a_mismatch(tmp_path, gt):
    docs = stand_docs(gt)
    docs["synthetic-home-only"] = tcov_doc(gt["targets"]["synthetic-home-only"],
                                           [BARE] * 5, BARE)
    r = run_stand(tmp_path, gt, docs)
    u = next(u for u in r["coverage"]["units"] if u["target"] == "synthetic-home-only")
    assert u["outcome"] == ev.MISMATCH and "variants: 5 inner + 1 error page" in u["reason"]


def test_home_page_must_have_the_model_evidence(tmp_path, gt):
    docs = stand_docs(gt)
    home = home_results()
    home["hsts"] = ["ok", 1.0]
    docs["synthetic-consistent"] = tcov_doc(gt["targets"]["synthetic-consistent"],
                                            [FULL] * 7, FULL, home=home)
    r = run_stand(tmp_path, gt, docs)
    u = next(u for u in r["coverage"]["units"] if u["target"] == "synthetic-consistent")
    assert u["outcome"] == ev.MISMATCH and "home hsts" in u["reason"]


def test_not_computed_coverage(tmp_path, gt):
    docs = stand_docs(gt)
    docs["synthetic-home-only"].doc["coverage"] = {
        "t_cov_page": None, "reason": "bosh sahifa o'lchanmadi", "c": {}}
    r = run_stand(tmp_path, gt, docs)
    u = next(u for u in r["coverage"]["units"] if u["target"] == "synthetic-home-only")
    assert u["outcome"] == ev.NOT_COMPUTED and "bosh sahifa o'lchanmadi" in u["reason"]
    assert r["coverage"]["order"]["outcome"] == ev.INCOMPLETE


def test_repetitions_that_differ_are_reported(tmp_path, gt):
    exp_docs = stand_docs(gt)
    r = run_stand(tmp_path, gt, exp_docs, reps=2)
    # Change repetition 2 of one target after writing.
    exp = tmp_path / "exp"
    p = exp / "scans" / "synthetic-blog-inherit--r2.json"
    doc = json.loads(p.read_text())
    doc["coverage"]["t_cov_page"] = 0.29
    p.write_text(json.dumps(doc))
    r = ev.evaluate(ev.load_ground_truth(TESTBED / "ground_truth.json"),
                    ev.parse_manifest(json.loads((exp / "manifest.json").read_text()), gt),
                    {s["scan_id"]: ev.read_scan(exp, s)
                     for s in json.loads((exp / "manifest.json").read_text())["scans"]})
    rep = {x["target"]: x for x in r["coverage"]["repeatability"]}
    assert rep["synthetic-blog-inherit"]["outcome"] == ev.DIFFERENT
    assert rep["synthetic-blog-inherit"]["t_cov_page"] == [0.43, 0.29]
    assert rep["synthetic-consistent"]["outcome"] == ev.IDENTICAL
    # Only repetition 1 feeds the order check.
    assert r["coverage"]["order"]["outcome"] == ev.PASS


@pytest.mark.parametrize("passive, outcome", [
    ({}, ev.PASS),
    ({("synthetic-home-only", 1): 45.0}, ev.FAIL),
    ({("synthetic-home-only", 1): None}, ev.NOT_AVAILABLE),
])
def test_passive_e_must_not_change(tmp_path, gt, passive, outcome):
    r = run_stand(tmp_path, gt, stand_docs(gt), passive=passive)
    assert r["coverage"]["passive_E"]["outcome"] == outcome


def test_unreadable_passive_output_is_not_available(tmp_path, gt):
    r = run_stand(tmp_path, gt, stand_docs(gt))
    exp = tmp_path / "exp"
    (exp / "scans" / "synthetic-split-www.passive.json").write_text("not json")
    r = ev.run(exp, TESTBED / "ground_truth.json")
    pe = r["coverage"]["passive_E"]
    assert pe["outcome"] == ev.NOT_AVAILABLE and pe["missing"] == ["synthetic-split-www"]


def test_experiment_without_coverage_targets_has_no_section(tmp_path, gt):
    exp = write_experiment(tmp_path, {("synthetic-leaky", None): ScanBuilder(
        requested="http://127.0.0.1:8204", a2=False)})
    assert ev.run(exp, TESTBED / "ground_truth.json")["coverage"] is None


def test_manifest_repetitions_are_validated(gt):
    base = {"schema": ev.MANIFEST_SCHEMA, "experiment_id": "e"}
    one = {"scan_id": "a", "target": "synthetic-leaky", "output": "a.json"}
    m = ev.parse_manifest({**base, "scans": [one, {**one, "scan_id": "b", "repetition": 2}]},
                          gt)
    assert [s["repetition"] for s in m["scans"]] == [1, 2]
    for scans, message in [
        ([one, {**one, "scan_id": "b", "repetition": 1}], "duplicate"),
        ([{**one, "repetition": 2}], "without repetition 1"),
        ([{**one, "repetition": 0}], "positive integer"),
        ([{**one, "passive_output": 3}], "passive_output"),
    ]:
        with pytest.raises(ev.InputError, match=message):
            ev.parse_manifest({**base, "scans": copy.deepcopy(scans)}, gt)
