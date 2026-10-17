"""Sintetik korpus (tests/corpus): tuzilishi va gigiyenasi (git tegisiz ham)."""
import json
import sys
from pathlib import Path

from sergak.engine import Engine
from sergak.evidence import Evidence

CORPUS = Path(__file__).parent / "corpus"
sys.path.insert(0, str(CORPUS.parent.parent / "scripts"))


def cases():
    return {p.stem: json.loads(p.read_text()) for p in sorted((CORPUS / "cases").glob("*.json"))}


def test_expected_matches_cases_and_current_engine():
    exp = json.loads((CORPUS / "expected.json").read_text())
    assert exp["ref"] == "rules-v2.0" and exp["engine_version"] == "0.1.0"
    assert set(exp["results"]) == set(cases())
    for name, ev in cases().items():
        rep = Engine().analyze(Evidence.from_dict(ev))
        got = {f.check_id: [f.status.value, f.quality] for f in rep.findings}
        assert got == exp["results"][name], name


def test_cases_use_only_rules_v2_fields_and_reserved_hosts():
    import review_privacy as priv
    reserved = ["*.example", "example.com"]
    for name, ev in cases().items():
        assert "port_policy" not in ev, name                 # rules-v2.0 to'g'ridan o'qiydi
        text = json.dumps(ev)
        assert all(priv.allowed(h, reserved) for h in priv.hostnames(text)), name


def test_unreachable_entries_have_reasons():
    u = json.loads((CORPUS / "unreachable.json").read_text())
    states = {"q=1", "q=0.5", "q=0", "missing", "not_applicable", "not_measured"}
    for check_id, entries in u.items():
        if check_id.startswith("_"):
            continue
        assert entries and set(entries) <= states, check_id
        assert all(isinstance(r, str) and r.strip() for r in entries.values()), check_id
