"""Invariants of the committed ground truth (testbed/ground_truth.json)."""
from __future__ import annotations

import json
import re

import evaluate as ev
from conftest import TESTBED

COVERED = {"a2_1_reflected_xss": "CWE-79", "a2_2_sql_injection": "CWE-89",
           "a2_3_open_redirect": "CWE-601", "a2_4_path_traversal": "CWE-22",
           "a2_5_command_injection": "CWE-78"}


def raw():
    return json.loads((TESTBED / "ground_truth.json").read_text(encoding="utf-8"))


def test_ground_truth_parses(gt):
    assert gt["schema"] == ev.GROUND_TRUTH_SCHEMA
    assert len(gt["cases"]) == 13 and len(gt["seeds"]) == 13 and len(gt["targets"]) == 19


def test_positives_are_only_covered_get_parameter_classes(gt):
    for c in gt["cases"].values():
        assert c["method"] == "GET", c["id"]
        assert c["parameter"], c["id"]
        assert COVERED[c["check"]] in ev.comparison_cwes(gt, c), c["id"]


def test_every_case_has_documented_expectations(gt):
    for c in raw()["cases"]:
        for key in ("expected_discovery", "expected_detection"):
            assert c[key].get("rationale"), (c["id"], key)
        assert c["expected_detection"]["prediction"] in (
            "likely", "uncertain", "not_expected"), c["id"]
        assert set(c["expected_discovery"]) >= {"direct", "seeded", "rationale"}


def test_cwe_equivalence_is_scoped_and_documented(gt):
    (eq,) = gt["cwe_equivalences"]
    assert (eq["from"], eq["to"]) == ("CWE-98", "CWE-22")
    assert eq["cases"] == ["dvwa-legacy-fi-page", "dvwa-modern-fi-page"]
    assert "never rewritten" in eq["rationale"]
    for c in gt["cases"].values():
        if c["id"] not in eq["cases"]:
            assert ev.comparison_cwes(gt, c) == {c["cwe"]}


def test_juice_shop_redirect_stays_a_genuine_false_negative(gt):
    c = gt["cases"]["juice-shop-redirect-to"]
    assert c["check"] == "a2_3_open_redirect" and c["accessibility"] == "public"
    assert c["expected_detection"]["prediction"] == "not_expected"
    assert "allowlist" in c["expected_detection"]["rationale"]
    assert "genuine false negative" in c["notes"]


def test_dvwa_dual_configuration(gt):
    modern = [c for c in gt["cases"].values() if c["application"] == "dvwa-modern"]
    legacy = [c for c in gt["cases"].values() if c["application"] == "dvwa-legacy"]
    assert modern and legacy
    assert all(c["accessibility"] == "public" for c in modern)
    assert all(c["accessibility"] == "authentication_required" for c in legacy)
    assert "DISABLE_AUTHENTICATION=true" in gt["applications"]["dvwa-modern"]["configuration"]
    assert gt["applications"]["dvwa-legacy"]["login_path"] == "/login.php"


def test_images_are_pinned_by_digest(gt):
    for a in gt["applications"].values():
        if a["image"].startswith("nginx"):
            continue
        assert re.search(r":[\w.-]+@sha256:[0-9a-f]{64}$", a["image"]), a["image"]


def test_exclusions_do_not_overlap_positives(gt):
    for x in gt["exclusions"]:
        assert x["reason"]
        for c in gt["cases"].values():
            same = (x["application"], x["method"], x.get("parameter")) == (
                c["application"], c["method"], c["parameter"])
            assert not (same and x["endpoint"] == c["endpoint"]), (x, c["id"])


def test_every_positive_case_is_seeded_in_its_seeded_target(gt):
    seeded = {c for s in gt["seeds"].values() for c in s["cases"]}
    assert seeded == set(gt["cases"])
    for s in gt["seeds"].values():
        target = gt["targets"][s["target"]]
        for cid in s["cases"]:
            assert gt["cases"][cid]["application"] == target["application"]


def test_state_changing_endpoints_are_never_seeded(gt):
    for s in gt["seeds"].values():
        assert "csrf" not in s["url"] and "setup" not in s["url"] and "logout" not in s["url"]
        assert "exec" not in s["url"]


def test_targets_are_local(gt):
    for t in gt["targets"].values():
        if t["mode"] == "direct":
            host = ev.urlsplit(t["origin"]).hostname
            assert host == "127.0.0.1" or host.endswith(".sergak.test"), t["id"]
        for host in t["scope"].split(","):
            assert host == "127.0.0.1" or host.endswith(".sergak.test"), t["id"]


def test_configuration_expectations_cover_methods_and_verbose(gt):
    exp = {(e["target"], e["check"]): e["expected"]
           for e in gt["configuration_expectations"].values()}
    assert exp[("synthetic-methods", "a1_1_http_methods")] == "defect"
    assert exp[("synthetic-verbose", "a1_5_verbose_errors")] == "defect"
    assert exp[("synthetic-leaky", "a1_3_exposed_files")] == "defect"
    assert exp[("synthetic-split-www", "a0_1_header_consistency")] == "defect"
