"""Holdout stand (OWASP VulnerableApp): ground truth, seeds, compose isolation, the
--ground-truth path of run_experiment.py and the prereg table. No Docker, no network.
See testbed/docs/holdout-preregistration.md."""
from __future__ import annotations

import json
import re
from collections import Counter

import pytest

import evaluate as ev
import run_experiment as rx
import seed
from conftest import TESTBED, require_or_skip

HOLDOUT = TESTBED / "holdout" / "vulnerableapp"
GT_PATH = HOLDOUT / "ground_truth.json"
PREREG = TESTBED / "docs" / "holdout-preregistration.md"
CLASS = {"a2_1_reflected_xss": "A2.1", "a2_2_sql_injection": "A2.2", "a2_3_open_redirect": "A2.3",
         "a2_4_path_traversal": "A2.4", "a2_5_command_injection": "A2.5"}


@pytest.fixture(scope="module")
def hgt():
    return ev.load_ground_truth(GT_PATH)


@pytest.fixture(scope="module")
def raw():
    return json.loads(GT_PATH.read_text(encoding="utf-8"))


def test_counts_per_class(hgt):
    pos = Counter(CLASS[c["check"]] for c in hgt["cases"].values())
    neg = Counter(CLASS[n["checks"][0]] for n in hgt["negatives"].values())
    assert pos == {"A2.1": 10, "A2.2": 10, "A2.3": 9, "A2.4": 12, "A2.5": 5}
    assert neg == {"A2.1": 5, "A2.2": 13, "A2.3": 3, "A2.4": 3, "A2.5": 3}
    assert len(hgt["exclusions"]) == 20


def test_labels_follow_the_source_variant(raw):
    assert all(c["holdout"]["variant"] == "UNSECURE" for c in raw["cases"])
    assert all(n["holdout"]["variant"] == "SECURE" for n in raw["negatives"])
    assert all(c["method"] == "GET" for c in raw["cases"] + raw["negatives"])
    assert all(len(n["checks"]) == 1 for n in raw["negatives"])


def test_variants_match_the_applications_scanner_endpoint(raw):
    """Every level listed by /VulnerableApp/scanner (saved before any scan) carries the
    same variant as the ground truth; levels it omits are SECURE (no @AttackVector)."""
    listed = {e["url"].split("/VulnerableApp", 1)[1]: e["variant"] for e in json.loads(
        (HOLDOUT / "evidence" / "scanner-endpoint.json").read_text(encoding="utf-8"))}
    for e in raw["cases"] + raw["negatives"]:
        path = e["endpoint"].removeprefix("/VulnerableApp")
        if path in listed:
            assert listed[path] == e["holdout"]["variant"], e["id"]
        else:
            assert e["holdout"]["variant"] == "SECURE", e["id"]
    assert all(c["endpoint"].removeprefix("/VulnerableApp") in listed for c in raw["cases"])


def test_one_seed_per_case_on_its_own_port(hgt):
    seeds = sorted(hgt["seeds"].values(), key=lambda s: s["port"])
    ids = list(hgt["cases"]) + list(hgt["negatives"])
    assert len(seeds) == len(ids) == 73
    assert [s["port"] for s in seeds] == list(range(9101, 9174))
    assert sorted(s["id"].removeprefix("seed-") for s in seeds) == sorted(ids)
    for s in seeds:
        unit = hgt["cases"].get(s["id"].removeprefix("seed-")) or \
            hgt["negatives"][s["id"].removeprefix("seed-")]
        assert s["endpoint"] == unit["endpoint"] and unit["parameter"] in s["parameters"]


def test_every_stand_request_answered(raw):
    """The seed URL of each case is the benign request verified on the stand."""
    ver = json.loads((HOLDOUT / "evidence" / "stand-verification.json").read_text())
    by_case = {r["case"]: r for r in ver["requests"]}
    seeds = {s["id"].removeprefix("seed-"): s for s in raw["seeds"]}
    assert set(by_case) == set(seeds)
    for cid, r in by_case.items():
        assert r["status"] != 404, cid
        assert r["request"].split("?")[0] == seeds[cid]["url"].split("?")[0]


def test_generated_seed_files_are_fresh(hgt):
    files = seed.generate(hgt, seed.gt_label(GT_PATH))
    for rel, content in files.items():
        assert (HOLDOUT / rel).read_text(encoding="utf-8") == content, rel
    assert seed.main(["--ground-truth", str(GT_PATH), "--check"]) == 0


def test_main_testbed_seed_files_unchanged():
    assert seed.gt_label(TESTBED / "ground_truth.json") == "testbed/ground_truth.json"
    assert seed.main(["--check"]) == 0


def test_dry_run_plans_one_direct_and_73_seeded_scans(tmp_path, capsys):
    assert rx.main(["--dry-run", "--ground-truth", str(GT_PATH), "--groups", "vulnerableapp",
                    "--results-dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert out.count("sergak active ") == 74 and "sergak passive" not in out
    assert "http://127.0.0.1:9100 " in out and "http://127.0.0.1:9173 " in out
    assert list(tmp_path.iterdir()) == []


def test_holdout_run_records_its_own_files(tmp_path, monkeypatch):
    monkeypatch.setattr(rx, "is_lab_address", lambda host: (True, "127.0.0.1"))
    seen = []
    monkeypatch.setattr(rx, "docker_images", lambda *a: seen.append(a) or {"available": False})
    stub = tmp_path / "sergak"
    stub.write_text("#!/bin/sh\necho '{}'\nexit 0\n")
    stub.chmod(0o755)
    assert rx.main(["--ground-truth", str(GT_PATH), "--groups", "vulnerableapp", "--modes",
                    "direct", "--results-dir", str(tmp_path / "r"), "--experiment-id", "exp-h",
                    "--sergak", str(stub)]) == 0
    exp = tmp_path / "r" / "exp-h"
    meta = json.loads((exp / "metadata.json").read_text())
    assert (exp / "ground_truth.json").read_bytes() == GT_PATH.read_bytes()
    assert (exp / "seeds.json").read_bytes() == (HOLDOUT / "seeds" / "seeds.json").read_bytes()
    assert meta["ground_truth_file"] == "holdout/vulnerableapp/ground_truth.json"
    assert {"ground_truth.json", "docker-compose.yml", "Dockerfile", "build.sh",
            "nginx/direct.conf", "nginx/generated/seed-vulnerableapp.conf"} <= set(
        meta["config_sha256"])
    assert seen == [(HOLDOUT / "docker-compose.yml",)]


def test_default_configuration_files_unchanged():
    assert rx.config_files(rx.HERE) == rx.CONFIG_FILES


def test_primary_metric_counts_untested_positives_as_not_found():
    """Prereg §8(b): denominator = all positives; NOT_TESTED and INCONCLUSIVE count as
    not found. That is evaluate.py's recall_lower_bound."""
    pos = [{"outcome": o, "observed": None} for o in (
        ev.DISCOVERED_AND_DETECTED, ev.DISCOVERED_AND_DETECTED, ev.DISCOVERED_BUT_NOT_DETECTED,
        ev.NOT_TESTED, ev.INCONCLUSIVE)]
    m = ev.compute_metrics(pos, [], 0, "seeded")
    assert m["recall_lower_bound"] == 0.4
    assert m["recall_detection_on_tested"] == round(2 / 3, 4)


def test_prereg_table_matches_ground_truth(raw):
    """Ilova B of the prereg encodes §6; it must equal the predictions in the GT."""
    text = PREREG.read_text(encoding="utf-8")
    block = text.split('T = """', 1)[1].split('"""', 1)[0]
    rows = {line.split()[0]: line.split() for line in block.strip().splitlines()}
    assert len(rows) == 73
    for e in raw["cases"] + raw["negatives"]:
        key = re.sub(r"-(src|value|banner|id|returnto|filename|ipaddress)$", "",
                     e["id"].removeprefix("va-")).replace("redirect-3xx", "redirect")
        p, alt = e["holdout"]["seeded_prediction"], e["holdout"]["uncertain_alternative"]
        alt = "-" if alt is None else ",".join(alt[t] or "-" for t in ("high", "high+medium", "any"))
        kind = "pos" if e in raw["cases"] else "neg"
        check = e.get("check") or e["checks"][0]
        assert rows[key][1:] == [CLASS[check], kind, p["high"], p["high+medium"], p["any"], alt], key


def test_compose_isolation():
    yaml = require_or_skip("yaml", "TESTBED_REQUIRE_YAML")
    doc = yaml.safe_load((HOLDOUT / "docker-compose.yml").read_text(encoding="utf-8"))
    app, proxy = doc["services"]["vulnerableapp"], doc["services"]["seed-vulnerableapp"]
    assert doc["networks"]["holdout-internal"]["internal"] is True
    assert list(app["networks"]) == ["holdout-internal"] and "ports" not in app
    assert app["pull_policy"] == "never"
    assert proxy["ports"] == ["${TESTBED_BIND:-127.0.0.1}:9100-9173:9100-9173"]
    assert "@sha256:" in proxy["image"]


def test_sensitivity_list_is_fixed(raw):
    """Prereg §5.1: positives without a visible exploitation path in the source."""
    fixed = ["va-sqli-error-l3-id", "va-sqli-error-l4-id", "va-redirect-3xx-l7-returnto",
             "va-cachepoison-l1-banner", "va-cachepoison-l2-banner"]
    assert raw["sensitivity_analysis"]["excluded_cases"] == fixed
    assert sorted(c["id"] for c in raw["cases"] if c["holdout"]["sensitivity_excluded"]) == sorted(fixed)
    assert not any(c["holdout"]["sensitivity_excluded"] for c in raw["cases"]
                   if c["check"] == "a2_4_path_traversal")


def test_a21_accept_evidence_supports_the_lists(raw):
    """Prereg §2.4: HTML only for a browser Accept -> scanner limitation (FN, D16);
    HTML for neither -> sensitivity list."""
    rows = json.loads((HOLDOUT / "evidence" / "a21-accept-check.json").read_text())["requests"]
    xss = {c["id"] for c in raw["cases"] if c["check"] == "a2_1_reflected_xss"}
    assert {r["case"] for r in rows} == xss
    sens = set(raw["sensitivity_analysis"]["excluded_cases"])
    for r in rows:
        assert r["scanner"]["accept"] == "*/*"
        assert not r["scanner"]["content_type"].startswith("text/html")
        html_browser = r["browser"]["content_type"].startswith("text/html")
        assert (r["case"] in sens) == (not html_browser), r["case"]


def test_scanner_accept_header_is_star():
    """The Accept value used in §2.4 is the one the scanner sends (transport.py:526)."""
    src = (TESTBED.parent / "sergak-active" / "sergak_active" / "transport.py").read_text()
    assert src.splitlines()[525].count('("Accept", "*/*")') == 1
