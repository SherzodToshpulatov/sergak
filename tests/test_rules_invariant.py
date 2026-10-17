"""scripts/check_rules_invariant.py: status/q farqini aniqlaydi."""
import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HAS_TAG = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "-q", "--verify",
                          "rules-v2.0^{commit}"], capture_output=True).returncode == 0
pytestmark = pytest.mark.skipif(not HAS_TAG, reason="rules-v2.0 tegi yo'q (git tarixisiz checkout)")


@pytest.fixture
def script():
    spec = importlib.util.spec_from_file_location(
        "check_rules_invariant", ROOT / "scripts" / "check_rules_invariant.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def review_copy(tmp_path):
    for p in (ROOT / "review").glob("*.json"):
        shutil.copy(p, tmp_path / p.name)
    return tmp_path


def test_invariant_holds_on_review(script, review_copy, capsys):
    assert script.main(["--no-pytest", "--dir", str(review_copy)]) == 0
    err = capsys.readouterr().err
    assert "sergak 0.1.0" in err and "invariant: saqlangan" in err


def test_detects_changed_status(script, review_copy, capsys):
    p = next(review_copy.glob("expired*.json"))
    d = json.loads(p.read_text())
    f = next(x for x in d["findings"] if x["check_id"] == "tls_cert")
    f["status"], f["quality"] = "ok", 1.0
    p.write_text(json.dumps(d))
    assert script.main(["--no-pytest", "--dir", str(review_copy)]) == 1
    err = capsys.readouterr().err
    assert "tls_cert" in err and "saqlangan findings" in err and "BUZILGAN" in err


def test_schema_2_evidence_is_compared(script, review_copy):
    # Joriy sxemadagi dalil (port_policy bilan) ham eski yadroga beriladi.
    p = next(review_copy.glob("expired*.json"))
    d = json.loads(p.read_text())
    d["evidence"]["port_policy"] = [80, 443]
    p.write_text(json.dumps(d))
    assert script.main(["--no-pytest", "--dir", str(review_copy)]) == 0


def _write_runs(d, stale_name=None):
    files = {p.name: {"url": "x", "result": "complete", "run": "2026-10-17T00:00:00Z",
                      "stale": p.name == stale_name} for p in d.glob("*.json")}
    (d / "runs.jsonl").write_text(json.dumps({"run_id": "2026-10-17T00:00:00Z",
                                              "files": files}) + "\n")


def test_stale_file_fails_invariant(script, review_copy, capsys):
    _write_runs(review_copy, stale_name="expired.badssl.com.json")
    assert script.main(["--no-pytest", "--dir", str(review_copy)]) == 1
    err = capsys.readouterr().err
    assert "expired.badssl.com.json: ESKIRGAN" in err and "BUZILGAN" in err


def test_missing_run_log_warns(script, review_copy, capsys):
    assert script.main(["--no-pytest", "--dir", str(review_copy)]) == 0
    assert "OGOHLANTIRISH" in capsys.readouterr().err


def test_fresh_run_log_no_warning(script, review_copy, capsys):
    _write_runs(review_copy)
    assert script.main(["--no-pytest", "--dir", str(review_copy)]) == 0
    assert "OGOHLANTIRISH" not in capsys.readouterr().err
