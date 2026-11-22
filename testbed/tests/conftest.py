"""Shared helpers for the testbed tests. No test here needs Docker or the network.

ScanBuilder produces documents with the same shape as `sergak active --json`
(sergak-active 0.11.0). tests/test_scanner_contract.py verifies that shape against
documents produced by the installed plugin itself."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

TESTBED = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TESTBED))

import evaluate as ev  # noqa: E402

STAGE_OF = ev.STAGE_BY_CHECK


def require_or_skip(module: str, env: str):
    """Import `module`; skip if missing, unless the environment variable `env` is set
    (CI sets it so that a missing dependency fails instead of silently skipping)."""
    if os.environ.get(env):
        return __import__(module)
    return pytest.importorskip(module)


class ScanBuilder:
    def __init__(self, requested="http://127.0.0.1:8111", home_path="/", a2=True,
                 complete=True, stop_reason=None):
        origin = ev.origin_of(requested)
        self.origin = origin
        self.journal = []
        home_id = self.entry()
        self.doc = {
            "plugin_version": "0.11.0", "rules_version": "rules-v2.3.1",
            "active_rules_version": "active-rules-v5",
            "target": {"requested": requested, "host": "127.0.0.1", "port": 8111},
            "complete": complete, "stop_reason": stop_reason, "variants": [],
            "survey": {"home": {"kind": "home", "url": origin + home_path, "state": "page",
                                "measured": True, "status": 200, "probe_ids": [home_id]},
                       "params": [] if a2 else None, "sqli": [] if a2 else None,
                       "redirects": [] if a2 else None, "traversal": [] if a2 else None,
                       "cmdinj": [] if a2 else None},
            "coverage": None, "findings": [], "a1_findings": [], "a2_findings": [],
            "active": {"scope": {}, "probes": self.journal,
                       "budget": {"limit": 500, "used": 1, "timeout": 10.0, "complete": complete,
                                  "stop_reason": stop_reason}},
        }

    def entry(self, outcome="response", status=200):
        pid = f"p{len(self.journal) + 1:04d}"
        self.journal.append({"id": pid, "method": "GET", "url": "", "outcome": outcome,
                             "status": status if outcome == "response" else None,
                             "sent": outcome == "response"})
        return pid

    def probe(self, check, path, parameter, outcomes=("response",), status=200,
              state="response", reason=None, query=None):
        ids = [self.entry(o, status) for o in outcomes]
        url = f"{self.origin}{path}?{query or parameter + '=1'}"
        p = {"url": url, "parameter": parameter, "state": state,
             "measured": state != "not_measured", "status": status, "reason": reason,
             "probe_ids": ids}
        self.doc["survey"][STAGE_OF[check]].append(p)
        return p

    def hit(self, check, path, parameter, confidence, cwe=None):
        key = ev.HIT_LIST_BY_CHECK[check]
        finding = next((f for f in self.doc["a2_findings"] if f["check_id"] == check), None)
        if finding is None:
            finding = {"check_id": check, "status": "misconfigured", "phase": "active",
                       "cwe": ev.CWE_BY_CHECK[check], "confidence": confidence, key: []}
            self.doc["a2_findings"].append(finding)
        finding[key].append({"parameter": parameter, "url": f"{self.origin}{path}?{parameter}=1",
                             "confidence": confidence, "cwe": cwe or ev.CWE_BY_CHECK[check]})

    def status(self, check, status):
        bucket = "findings" if check.startswith("a0_") else "a1_findings"
        self.doc[bucket].append({"check_id": check, "status": status})


def write_experiment(tmp_path: Path, scans: dict, exit_codes=None, raw=None) -> Path:
    """scans: {(target, seed): ScanBuilder | None}; raw: {(target, seed): text}."""
    exp = tmp_path / "exp"
    (exp / "scans").mkdir(parents=True)
    records = []
    for (target, seed), builder in sorted(scans.items(), key=lambda kv: str(kv[0])):
        sid = target if seed is None else f"{target}--{seed}"
        out = f"scans/{sid}.json"
        if raw and (target, seed) in raw:
            (exp / out).write_text(raw[(target, seed)], encoding="utf-8")
        elif builder is not None:
            (exp / out).write_text(json.dumps(builder.doc), encoding="utf-8")
        records.append({"scan_id": sid, "target": target, "seed": seed, "output": out,
                        "exit_code": (exit_codes or {}).get((target, seed), 0)})
    (exp / "manifest.json").write_text(json.dumps({
        "schema": ev.MANIFEST_SCHEMA, "experiment_id": "exp-test",
        "created_at": "2026-11-22T00:00:00+00:00", "testbed_version": "1.0.0",
        "scans": records}), encoding="utf-8")
    return exp


@pytest.fixture
def gt():
    return ev.load_ground_truth(TESTBED / "ground_truth.json")


def unit(result, unit_id, target, threshold="any", check=None):
    for u in result["units"]:
        if u["id"] == unit_id and u["target"] == target and u["threshold"] == threshold \
                and (check is None or u["check"] == check):
            return u
    raise AssertionError(f"unit {unit_id} / {target} / {threshold} not found")
