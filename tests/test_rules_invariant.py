"""scripts/check_rules_invariant.py: status/q farqini aniqlaydi."""
import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from sergak import RULES_BASELINE, RULES_VERSION

ROOT = Path(__file__).resolve().parent.parent
HAS_TAG = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "-q", "--verify",
                          f"{RULES_BASELINE}^{{commit}}"], capture_output=True).returncode == 0
pytestmark = pytest.mark.skipif(not HAS_TAG,
                                reason=f"{RULES_BASELINE} tegi yo'q (git tarixisiz checkout)")


def test_baseline_names_existing_tag():
    """sergak.RULES_BASELINE — mavjud git tegi (invariant shu bilan solishtiradi);
    har bir qoidalar relizidan beri joriy qoidalar bilan bir xil."""
    assert RULES_BASELINE == RULES_VERSION == "rules-v2.3.1"
    assert HAS_TAG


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
    assert "sergak 0.4.3" in err and "invariant: saqlangan" in err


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


# --- Sintetik korpus -----------------------------------------------------------

@pytest.fixture
def corpus_copy(tmp_path):
    dest = tmp_path / "corpus"
    shutil.copytree(ROOT / "tests" / "corpus", dest)
    return dest


def run(script, review_copy, corpus, *extra):
    return script.main(["--no-pytest", "--dir", str(review_copy), "--corpus", str(corpus),
                        *extra])


def test_corpus_full_coverage(script, review_copy, corpus_copy, capsys):
    assert run(script, review_copy, corpus_copy, "--require-full-coverage") == 0
    err = capsys.readouterr().err
    assert "Korpus qamrovi (18 ta holat fayli" in err and "QAMRALMAGAN: yo'q" in err
    assert "invariant: saqlangan" in err


def test_committed_expected_is_reproducible(script, corpus_copy):
    committed = json.loads((corpus_copy / "expected.json").read_text())
    (corpus_copy / "expected.json").unlink()
    assert script.main(["--freeze-corpus", "--corpus", str(corpus_copy)]) == 0
    assert json.loads((corpus_copy / "expected.json").read_text()) == committed


def test_corpus_detects_changed_expected(script, review_copy, corpus_copy, capsys):
    p = corpus_copy / "expected.json"
    d = json.loads(p.read_text())
    d["results"]["half"]["hsts"] = ["ok", 1.0]
    p.write_text(json.dumps(d))
    assert run(script, review_copy, corpus_copy) == 1
    err = capsys.readouterr().err
    assert f"korpus/half: {RULES_BASELINE} vs expected.json — hsts" in err
    assert "korpus/half: joriy yadro vs expected.json — hsts" in err


def test_corpus_case_without_expected(script, review_copy, corpus_copy, capsys):
    shutil.copy(corpus_copy / "cases" / "good.json", corpus_copy / "cases" / "yangi.json")
    assert run(script, review_copy, corpus_copy) == 1
    assert "korpus/yangi: expected.json da yo'q" in capsys.readouterr().err


def test_coverage_gap_reported_and_required(script, review_copy, corpus_copy, capsys):
    (corpus_copy / "cases" / "zero.json").unlink()
    p = corpus_copy / "expected.json"
    d = json.loads(p.read_text())
    del d["results"]["zero"]
    p.write_text(json.dumps(d))
    assert run(script, review_copy, corpus_copy) == 0           # faqat hisobot
    err = capsys.readouterr().err
    assert "csp q=0" in err and "QAMRALMAGAN: " in err and "QAMRALMAGAN: yo'q" not in err
    assert run(script, review_copy, corpus_copy, "--require-full-coverage") == 1
    assert "korpus qamrovi to'liq emas" in capsys.readouterr().err


def test_stale_unreachable_entry_warns(script, review_copy, corpus_copy, capsys):
    p = corpus_copy / "unreachable.json"
    d = json.loads(p.read_text())
    d["csp"]["q=1"] = "noto'g'ri yozuv"
    p.write_text(json.dumps(d))
    assert run(script, review_copy, corpus_copy) == 0
    assert "unreachable.json eskirgan: csp q=1" in capsys.readouterr().err


def test_include_private(script, review_copy, corpus_copy, tmp_path, capsys):
    empty = tmp_path / "bosh"
    empty.mkdir()
    assert run(script, review_copy, corpus_copy, "--include-private",
               "--private-dir", str(empty)) == 0
    assert "da hisobot yo'q: tekshirilmadi" in capsys.readouterr().err
    private = tmp_path / "review-private"
    shutil.copytree(review_copy, private)
    assert run(script, review_copy, corpus_copy, "--include-private",
               "--private-dir", str(private)) == 0
    assert "10 hisobot" in capsys.readouterr().err


# --- expected.json ning mustaqil (git worktree) tekshiruvi ---------------------

@pytest.fixture
def verifier():
    spec = importlib.util.spec_from_file_location(
        "verify_corpus_expected", ROOT / "scripts" / "verify_corpus_expected.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _worktrees():
    out = subprocess.run(["git", "-C", str(ROOT), "worktree", "list", "--porcelain"],
                         capture_output=True, text=True).stdout
    return [x for x in out.splitlines() if x.startswith("worktree ")]


def test_expected_verified_by_worktree(verifier, capsys):
    before = _worktrees()
    assert verifier.main([]) == 0
    err = capsys.readouterr().err
    assert "git worktree, sergak 0.4.3" in err and "bir xil" in err
    assert _worktrees() == before                                  # worktree o'chirildi


def test_worktree_verifier_detects_tampering(verifier, corpus_copy, capsys):
    p = corpus_copy / "expected.json"
    d = json.loads(p.read_text())
    d["results"]["good"]["csp"] = ["misconfigured", 0.5]
    p.write_text(json.dumps(d))
    assert verifier.main(["--corpus", str(corpus_copy)]) == 1
    err = capsys.readouterr().err
    assert "FARQ BOR" in err and "good/csp: worktree ['ok', 1.0] != expected.json" in err
