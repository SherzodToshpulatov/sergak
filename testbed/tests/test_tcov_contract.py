"""T_cov(page) stand end to end on REAL scanner output: sergak_active.cli.run_active is
driven against in-process emulations of the eight T_cov targets (tests/tcov_sites.py,
built from the real nginx snippets and synthetic files), three times each, and the
documents are evaluated against the real ground truth. No sockets, Docker or sleeping.

What this shows: the ground-truth arithmetic, the scanner's coverage.py and the
evaluator's independent recomputation agree on the emulated responses. What it does
not show: that the live nginx container sends those responses (that is the Docker run,
docs/methodology.md#13-t_covpage-stand).

Skipped when sergak_active is not installed, unless TESTBED_REQUIRE_PLUGIN is set (CI)."""
from __future__ import annotations

import json

import pytest

import evaluate as ev
from conftest import TESTBED, require_or_skip

require_or_skip("sergak_active", "TESTBED_REQUIRE_PLUGIN")

from sergak_active.transport import RawResponse  # noqa: E402

import tcov_sites  # noqa: E402
from test_scanner_contract import scan  # noqa: E402

REPS = 3


def scan_target(gt, target):
    t = gt["targets"][target]
    return scan(tcov_sites.tcov_app(tcov_sites.SITES[target], RawResponse), t["origin"],
                scope=t["scope"], active_vuln=t["active_vuln"])


@pytest.fixture(scope="module")
def stand(tmp_path_factory):
    """Experiment directory with REPS repetitions of every T_cov target."""
    gt = ev.load_ground_truth(TESTBED / "ground_truth.json")
    exp = tmp_path_factory.mktemp("tcov") / "exp"
    (exp / "scans").mkdir(parents=True)
    records = []
    for e in sorted(gt["coverage_expectations"].values(), key=lambda e: e["target"]):
        for rep in range(1, REPS + 1):
            sid = e["target"] if rep == 1 else f"{e['target']}--r{rep}"
            code, doc = scan_target(gt, e["target"])
            (exp / f"scans/{sid}.json").write_text(json.dumps(doc), encoding="utf-8")
            records.append({"scan_id": sid, "target": e["target"], "seed": None,
                            "repetition": rep, "output": f"scans/{sid}.json",
                            "exit_code": code})
    (exp / "manifest.json").write_text(json.dumps({
        "schema": ev.MANIFEST_SCHEMA, "experiment_id": "exp-tcov",
        "testbed_version": gt["testbed_version"], "scans": records}), encoding="utf-8")
    return ev.run(exp, TESTBED / "ground_truth.json")


def test_every_target_and_repetition_matches_the_ground_truth(stand):
    units = stand["coverage"]["units"]
    assert len(units) == 8 * REPS
    bad = [(u["target"], u["repetition"], u["reason"]) for u in units
           if u["outcome"] != ev.MATCH]
    assert not bad, bad


def test_recomputation_equals_the_scanner_report(stand):
    for u in stand["coverage"]["units"]:
        assert u["recomputed"]["t_cov_page"] == u["reported"]["t_cov_page"]
        assert u["recomputed"]["E_act"] == u["reported"]["E_act"]
        assert u["recomputed"]["t_cov_exact"] == u["expected"]["t_cov_exact"]


def test_order_and_repeatability(stand):
    cov = stand["coverage"]
    assert cov["order"]["outcome"] == ev.PASS, cov["order"]
    assert {r["outcome"] for r in cov["repeatability"]} == {ev.IDENTICAL}
    # No passive documents in this in-process run: reported, never guessed.
    assert cov["passive_E"]["outcome"] == ev.NOT_AVAILABLE


@pytest.mark.parametrize("unit_id, target, expected", [
    ("blog-inherit-a0-2", "synthetic-blog-inherit", ev.DISCOVERED_AND_DETECTED),
    ("blog-inherit-a0-3", "synthetic-blog-inherit", ev.TRUE_NEGATIVE),
    ("stricter-csp-a0-2", "synthetic-stricter-csp", ev.TRUE_NEGATIVE),
    ("csp-unsafe-inline-a0-2", "synthetic-csp-unsafe-inline", ev.DISCOVERED_AND_DETECTED),
    ("cookie-inner-a0-5", "synthetic-cookie-inner", ev.DISCOVERED_AND_DETECTED),
    ("cookie-inner-a0-2", "synthetic-cookie-inner", ev.TRUE_NEGATIVE),
    ("bare-404-a0-2", "synthetic-bare-404", ev.TRUE_NEGATIVE),
    ("bare-404-a0-3", "synthetic-bare-404", ev.DISCOVERED_AND_DETECTED),
    ("home-only-a0-2", "synthetic-home-only", ev.DISCOVERED_AND_DETECTED),
    ("home-only-a0-3", "synthetic-home-only", ev.DISCOVERED_AND_DETECTED),
    ("split-www-a0-1", "synthetic-split-www", ev.DISCOVERED_AND_DETECTED),
    ("consistent-a0-2", "synthetic-consistent", ev.TRUE_NEGATIVE),
])
def test_configuration_expectations_on_the_same_scans(stand, unit_id, target, expected):
    got = {u["id"]: u["outcome"] for u in stand["configuration"]}
    assert got[unit_id] == expected


def test_cookie_inconsistency_does_not_move_t_cov(stand):
    u = next(u for u in stand["coverage"]["units"]
             if u["target"] == "synthetic-cookie-inner" and u["repetition"] == 1)
    assert u["reported"]["t_cov_page"] == 0.0 and "cookies" not in u["reported"]["c"]
