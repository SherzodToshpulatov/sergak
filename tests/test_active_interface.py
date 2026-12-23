"""Aktiv faza interfeysi (sxema 5): Evidence.active, Finding.phase/probe_ids.

Asosiy kafolat: passiv hisobotlar o'zgarmaydi — yangi kalitlar faqat aktiv
mazmun bo'lganda yoziladi, passiv hisobot sxema 4 bo'lib qoladi va baza tegi
(RULES_BASELINE) yadrosi chiqargan JSON bilan bayt-bayt bir xil. Tarmoqsiz."""
import importlib.util
import json
import subprocess
import sys
from dataclasses import fields
from pathlib import Path

import pytest

from sergak import RULES_BASELINE, RULES_VERSION, __version__
from sergak.checks.base import Check, Finding, Phase, Status
from sergak.engine import (ACTIVE_SCHEMA_VERSION, MAX_SCHEMA_VERSION, SCHEMA_VERSION, Engine,
                           PolicyViolation, Report, UnsupportedSchema)
from sergak.evidence import ActiveEvidence, Evidence, SchemaError

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

ACTIVE_KEYS = {"active", "phase", "probe_ids"}


def evidence(**kw):
    return Evidence("https://t.uz", "https://t.uz", 200,
                    [("X-Content-Type-Options", "nosniff")], **kw)


def dumps(d):
    return json.dumps(d, ensure_ascii=False, default=str)


class FakeActive(Check):
    check_id, name, phase = "fake_active", "Aktiv", Phase.ACTIVE

    def run(self, evidence):
        return self.finding(present=True, quality=1)


@pytest.fixture
def active_plugin(monkeypatch):
    from sergak import registry
    registry.available_checks()                       # ichki check'lar yuklansin
    monkeypatch.setitem(registry._REGISTRY, "fake_active", FakeActive)


# --- passiv chiqish o'zgarmaydi ---------------------------------------------

def test_versions():
    assert __version__ == "0.5.0" and RULES_VERSION == RULES_BASELINE == "rules-v2.4"
    assert (SCHEMA_VERSION, ACTIVE_SCHEMA_VERSION, MAX_SCHEMA_VERSION) == (4, 5, 5)


def test_passive_output_has_no_active_keys():
    ev = evidence()
    assert ev.active is None and "active" not in ev.to_dict()
    rep = Engine().analyze(ev)
    d = rep.to_dict()
    assert d["schema_version"] == 4 and not rep.has_active_content
    assert "active" not in d["evidence"]
    assert rep.findings and all(f.phase is Phase.PASSIVE and f.probe_ids == []
                                for f in rep.findings)
    assert not any(ACTIVE_KEYS & set(f) for f in d["findings"])
    assert not any(f'"{k}"' in dumps(d) for k in ACTIVE_KEYS)


def test_new_fields_are_last_with_safe_defaults():
    assert [f.name for f in fields(Evidence)][-1] == "active"
    assert [f.name for f in fields(Finding)][-2:] == ["phase", "probe_ids"]
    a, b = ActiveEvidence(), ActiveEvidence()
    assert (a.scope, a.probes, a.budget) == (None, [], None)
    assert a.probes is not b.probes                               # mutable default yo'q
    f = Finding("x", "X", Status.OK, 1.0)
    assert f.probe_ids is not Finding("y", "Y", Status.OK, 1.0).probe_ids


BYTES = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
import sergak, sergak.engine as eng
from sergak.engine import Engine, Report
from sergak.evidence import Evidence
if not sergak.__file__.startswith(sys.argv[1]):
    sys.exit(f"noto'g'ri sergak import qilindi: {sergak.__file__}")
eng.__version__ = "X"          # faqat versiya satri farq qiladi — tenglashtiriladi
dump = lambda d: json.dumps(d, ensure_ascii=False, default=str)
inp = json.load(sys.stdin)
out = {"reports": [dump(Report.from_dict(r).to_dict()) for r in inp["reports"]],
       "evidence": [dump(Evidence.from_dict(e).to_dict()) for e in inp["cases"]],
       "analyzed": [dump(Engine().analyze(Evidence.from_dict(e)).to_dict()) for e in inp["cases"]]}
json.dump(out, sys.stdout)
"""


def _has_baseline() -> bool:
    return subprocess.run(["git", "-C", str(ROOT), "rev-parse", "-q", "--verify",
                           f"refs/tags/{RULES_BASELINE}"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _has_baseline(), reason=f"{RULES_BASELINE} tegi yo'q (git tarixisiz)")
def test_passive_json_byte_identical_to_baseline(tmp_path):
    """review/, tests/data va korpus: from_dict -> to_dict -> json.dumps natijasi
    baza tegi yadrosi (aktiv interfeysdan oldingi kod) bilan bayt-bayt bir xil."""
    import check_rules_invariant as inv
    inv.extract_ref(RULES_BASELINE, tmp_path)
    paths = sorted((ROOT / "review").glob("*.json")) + sorted((ROOT / "tests/data").glob("*.json"))
    cases = sorted((ROOT / "tests/corpus/cases").glob("*.json"))
    assert len(paths) >= 6 and len(cases) >= 18
    payload = json.dumps({"reports": [json.loads(p.read_text(encoding="utf-8")) for p in paths],
                          "cases": [json.loads(p.read_text(encoding="utf-8")) for p in cases]})
    out = {}
    for name, root in (("baseline", tmp_path), ("current", ROOT)):
        p = subprocess.run([sys.executable, "-c", BYTES, str(root)], input=payload,
                           capture_output=True, text=True, cwd=root)
        assert p.returncode == 0, p.stderr
        out[name] = json.loads(p.stdout)
    for key in ("reports", "evidence", "analyzed"):
        assert out["current"][key] == out["baseline"][key], key
    assert out["current"] == out["baseline"]


# --- aktiv mazmun: sxema 5 --------------------------------------------------

def active_report():
    ev = evidence(active=ActiveEvidence(scope={"hosts": ["t.uz"]},
                                        probes=[{"id": "p1"}], budget={"limit": 150}))
    rep = Engine().analyze(ev)
    rep.findings.append(Finding("fake_active", "Aktiv", Status.NOT_MEASURED, 0.0,
                                phase=Phase.ACTIVE, probe_ids=["p1"]))
    return rep


def test_active_report_round_trip():
    d = json.loads(dumps(active_report().to_dict()))
    assert d["schema_version"] == 5
    assert d["evidence"]["active"] == {"scope": {"hosts": ["t.uz"]}, "probes": [{"id": "p1"}],
                                       "budget": {"limit": 150}}
    assert d["findings"][-1]["phase"] == "active" and d["findings"][-1]["probe_ids"] == ["p1"]
    assert not any(ACTIVE_KEYS & set(f) for f in d["findings"][:-1])   # passivlari avvalgidek
    back = Report.from_dict(d)
    assert back.evidence.active == ActiveEvidence({"hosts": ["t.uz"]}, [{"id": "p1"}],
                                                  {"limit": 150})
    assert back.findings[-1].phase is Phase.ACTIVE and back.findings[-1].probe_ids == ["p1"]
    assert back.findings[0].phase is Phase.PASSIVE and back.findings[0].probe_ids == []
    assert dumps(back.to_dict()) == dumps(d)


@pytest.mark.parametrize("make", [
    lambda: Report("0.5.0", evidence(active=ActiveEvidence()), [], {}),
    lambda: Report("0.5.0", evidence(), [Finding("a", "A", Status.OK, 1.0, phase=Phase.ACTIVE)], {}),
    lambda: Report("0.5.0", evidence(), [Finding("a", "A", Status.OK, 1.0, probe_ids=["p"])], {}),
])
def test_any_active_content_means_schema_5(make):
    rep = make()
    assert rep.has_active_content and rep.to_dict()["schema_version"] == 5


def test_evidence_active_round_trip_and_strict_keys():
    ev = evidence(active=ActiveEvidence(probes=[{"id": "p1"}]))
    d = json.loads(dumps(ev.to_dict()))
    assert list(d)[-1] == "active"
    assert Evidence.from_dict(d).active == ActiveEvidence(probes=[{"id": "p1"}])
    assert Evidence.from_dict({**d, "active": None}).active is None
    with pytest.raises(SchemaError, match=r"evidence\.active.*payload"):
        Evidence.from_dict({**d, "active": {"scope": None, "payload": "x"}})
    with pytest.raises(SchemaError, match=r"evidence\.active"):
        Evidence.from_dict({**d, "active": ["p1"]})


def test_schema_4_file_rejects_active_content():
    d = json.loads(dumps(active_report().to_dict()))
    d["schema_version"] = 4
    with pytest.raises(SchemaError, match="active"):
        Report.from_dict(d)
    del d["evidence"]["active"]
    with pytest.raises(SchemaError, match="phase"):
        Report.from_dict(d)


def test_unknown_phase_and_newer_schema():
    d = json.loads(dumps(active_report().to_dict()))
    with pytest.raises(UnsupportedSchema, match="sxemasi 6"):
        Report.from_dict({**d, "schema_version": 6})
    d["findings"][-1]["phase"] = "exploit"
    with pytest.raises(SchemaError, match="phase"):
        Report.from_dict(d)


# --- faza: check -> finding, dvigatel filtri --------------------------------

def test_finding_takes_phase_from_check():
    assert FakeActive().finding(present=True, quality=1).phase is Phase.ACTIVE
    assert FakeActive().unmeasured("sabab").phase is Phase.ACTIVE
    for c in Engine().checks():
        assert c.phase is Phase.PASSIVE
        assert c.unmeasured("sabab").phase is Phase.PASSIVE


def test_engine_filters_by_phase(active_plugin):
    from sergak.registry import available_checks
    assert "fake_active" in {c.check_id for c in available_checks()}      # registr: hammasi
    passive = Engine()
    assert "fake_active" not in {c.check_id for c in passive.checks()}
    rep = passive.analyze(evidence())
    assert "fake_active" not in {f.check_id for f in rep.findings}
    assert rep.to_dict()["schema_version"] == 4
    both = Engine(allowed_phases={Phase.PASSIVE, Phase.ACTIVE})
    assert "fake_active" in {c.check_id for c in both.checks()}
    assert both.analyze(evidence()).to_dict()["schema_version"] == 5
    with pytest.raises(PolicyViolation, match="fake_active"):
        passive.assert_passive_only()


@pytest.mark.skipif(importlib.util.find_spec("sergak_active") is not None,
                    reason="sergak-active o'rnatilgan: bu test plaginsiz muhit uchun")
def test_passive_engine_passes_guard_without_plugin():
    Engine().assert_passive_only()
