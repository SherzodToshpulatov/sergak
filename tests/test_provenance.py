"""Sxema 3: hisobotning kelib chiqishi (rules_version, analyzer_version,
analyzed_at, reanalyzed) va Engine.reanalyze. Tarmoqsiz."""
import json
from dataclasses import asdict
from pathlib import Path

import pytest

from sergak import RULES_VERSION, __version__
from sergak.checks.base import Status
from sergak.engine import PROVENANCE_KEYS, SCHEMA_VERSION, Engine, Report, findings_diff
from sergak.evidence import Evidence, SchemaError

ROOT = Path(__file__).resolve().parent.parent
SCHEMA1 = ROOT / "tests" / "data" / "schema1-expired.badssl.com.json"
SCHEMA2 = ROOT / "review" / "expired.badssl.com.json"
AT = "2026-10-19T12:00:00+00:00"
NEW_LAYER_CHECKS = ("tls_cert", "tls_protocol", "caa", "spf", "dmarc")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def as_json(rep):
    return json.loads(json.dumps(rep.to_dict(), ensure_ascii=False, default=str))


def fresh():
    return Engine().analyze(Evidence("https://t.uz", "https://t.uz", 200, [],
                                     collected_at="2026-10-18T09:00:00+00:00"))


# --- v1, v2, v3 yuklash ---------------------------------------------------------

@pytest.mark.parametrize("path,version", [(SCHEMA1, 1), (SCHEMA2, 2)])
def test_old_schemas_load_with_unknown_provenance(path, version):
    d = load(path)
    assert d["schema_version"] == version and not set(PROVENANCE_KEYS) & set(d)
    back = Report.from_dict(d)
    # engine_version bor, lekin undan rules_version taxmin qilinmaydi
    assert back.engine_version == d["engine_version"]
    assert all(getattr(back, k) is None for k in PROVENANCE_KEYS)
    # qayta saqlansa — joriy sxema (4), kelib chiqish null bo'lib qoladi
    again = as_json(back)
    assert again["schema_version"] == SCHEMA_VERSION == 4
    assert {k: again[k] for k in PROVENANCE_KEYS} == dict.fromkeys(PROVENANCE_KEYS)
    assert all(getattr(Report.from_dict(again), k) is None for k in PROVENANCE_KEYS)


def test_v3_fresh_report_roundtrip():
    rep = fresh()
    d = as_json(rep)
    assert d["schema_version"] == SCHEMA_VERSION
    assert (d["rules_version"], d["analyzer_version"], d["engine_version"]) == (
        RULES_VERSION, __version__, __version__)
    assert d["analyzed_at"] == d["evidence"]["collected_at"] and d["reanalyzed"] is False
    assert Report.from_dict(d) == rep


def test_analyze_without_collected_at_stamps_now():
    rep = Engine().analyze(Evidence("https://t.uz", "https://t.uz", 200, []))
    assert rep.analyzed_at and rep.analyzed_at.endswith("+00:00")


@pytest.mark.parametrize("version", [0, 1, 2])
def test_old_schema_with_provenance_key_is_rejected(version):
    d = as_json(fresh())
    d["schema_version"] = version
    with pytest.raises(SchemaError, match="kalitlari bo'lmaydi"):
        Report.from_dict(d)


@pytest.mark.parametrize("change,match", [
    ({"analyzer_version": None}, "qisman"),
    ({"rules_version": None}, "qisman"),
    ({"rules_version": ""}, "rules_version"),
    ({"analyzed_at": 5}, "analyzed_at"),
    ({"reanalyzed": "no"}, "reanalyzed bool"),
    ({"analyzer_version": "9.9.9"}, "reanalyzed=false"),
])
def test_v3_provenance_validation(change, match):
    d = {**as_json(fresh()), **change}
    with pytest.raises(SchemaError, match=match):
        Report.from_dict(d)


# --- reanalyze ------------------------------------------------------------------

def test_reanalyze_keeps_collection_provenance():
    original = Report.from_dict(load(SCHEMA1))
    new = Engine().reanalyze(original, at=AT)
    assert new.engine_version == "0.1.0"                     # dalilni yig'gan dvigatel
    assert new.evidence.collected_at == original.evidence.collected_at
    assert new.evidence == original.evidence
    assert (new.analyzer_version, new.analyzed_at, new.reanalyzed, new.rules_version) == (
        __version__, AT, True, RULES_VERSION)
    d = as_json(new)
    assert Report.from_dict(d) == new                        # reanalyzed=True: versiyalar farqi joiz
    assert findings_diff(original, new) == []                # rules-v2.0 invarianti


def test_findings_diff_lists_changes():
    original = Report.from_dict(load(SCHEMA2))
    d = load(SCHEMA2)
    for f in d["findings"]:
        if f["check_id"] == "hsts":
            f["status"], f["quality"] = "ok", 1.0
        if f["check_id"] == "csp":
            f["quality"] = 0.5 if f["quality"] != 0.5 else 0.25
    tampered = Report.from_dict(d)
    new = Engine().reanalyze(tampered, at=AT)
    diff = findings_diff(tampered, new)
    ids = [cid for cid, _, _ in diff]
    assert "csp" in ids
    assert findings_diff(original, new) == []
    old_by_id = {f.check_id: f for f in original.findings}
    for cid, old, new_ in diff:
        f = old_by_id[cid]
        assert new_ == f"{f.status.value} q={f.quality:g}" and old != new_


def test_findings_diff_missing_finding_shown_as_dash():
    rep = fresh()
    d = as_json(rep)
    d["findings"] = [f for f in d["findings"] if f["check_id"] != "csp"]
    diff = findings_diff(Report.from_dict(d), rep)
    assert diff == [("csp", "—", next(f"{f.status.value} q={f.quality:g}"
                                       for f in rep.findings if f.check_id == "csp"))]


def test_reanalyze_legacy_evidence_without_tls_dns_is_not_measured():
    """Eski dalilda TLS/DNS qatlami umuman yo'q: qayta baholashda missing emas,
    not_measured — from_dict'dagi legacy qoidasi (measured=False n/a ->
    not_measured) bilan bir xil natija, shuning uchun farq yo'q."""
    ev = Evidence("https://t.uz", "https://t.uz", 200,
                  [("Strict-Transport-Security", "max-age=31536000")],
                  collected_at="2025-01-01T00:00:00+00:00").to_dict()
    del ev["tls"], ev["dns"]
    # Eski (sxema 0) hisobot: yangi check'lar measured=False bo'lgan n/a
    base = Engine().analyze(Evidence.from_dict(ev))
    legacy = as_json(base)
    for k in ("schema_version", *PROVENANCE_KEYS):
        del legacy[k]
    legacy["engine_version"] = "0.0.9"
    for f in legacy["findings"]:
        if f["check_id"] in NEW_LAYER_CHECKS:
            f.update(status="not_applicable", quality=0.0, measured=False)
    original = Report.from_dict(legacy)
    assert all(f.status == Status.NOT_MEASURED for f in original.findings
               if f.check_id in NEW_LAYER_CHECKS)

    new = Engine().reanalyze(original, at=AT)
    statuses = {f.check_id: f.status for f in new.findings}
    assert all(statuses[c] == Status.NOT_MEASURED for c in NEW_LAYER_CHECKS)
    assert Status.MISSING not in {statuses[c] for c in NEW_LAYER_CHECKS}
    assert findings_diff(original, new) == []
    assert not new.complete and new.engine_version == "0.0.9"


def test_report_fields_match_provenance_keys():
    assert set(PROVENANCE_KEYS) <= set(asdict(fresh()))
