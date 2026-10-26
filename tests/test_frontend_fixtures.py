"""frontend/tests/fixtures/reports: review/ hisobotlarining anonimlashtirilgan
nusxalari (scripts/export_frontend_fixtures.py). Tarmoqsiz.

Fixture'lar review/ dan yuklanadi — shu yerning o'zida tekshiriladi:
hostname'lar .example ga almashtirilganda ballar va status/q o'zgarmaydi.
"""
import json
import re
import sys
from pathlib import Path

import pytest

from sergak import RULES_VERSION

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import export_frontend_fixtures as fx  # noqa: E402

FIXTURES = ROOT / "frontend" / "tests" / "fixtures"
REVIEW = sorted((ROOT / "review").glob("*.badssl.com.json"))


@pytest.mark.parametrize("path", REVIEW, ids=lambda p: p.name)
def test_anonymized_scores_unchanged(path):
    original = json.loads(path.read_text(encoding="utf-8"))
    anon = fx.verify_anonymized(original, fx.anonymize(original))   # ballar, status/q
    assert anon["scores"]["sergak-v2"]["P"] == original["scores"]["sergak-v2"]["P"]
    assert anon["evidence"]["url"].endswith(".sinov.example")
    assert not re.search("badssl", json.dumps(anon), re.I)
    # kelib chiqish: dalilni yig'gan dvigatel va vaqt asl hisobotdan
    assert anon["engine_version"] == original["engine_version"]
    assert anon["evidence"]["collected_at"] == original["evidence"]["collected_at"]
    assert (anon["schema_version"], anon["reanalyzed"], anon["analyzed_at"]) == (4, True, fx.AT)
    assert anon["rules_version"] == RULES_VERSION


def test_verify_detects_changed_scores():
    original = json.loads(REVIEW[0].read_text(encoding="utf-8"))
    anon = fx.anonymize(original)
    anon["evidence"]["headers"] = [*anon["evidence"].get("headers", []),
                                   ["X-Content-Type-Options", "nosniff"]]
    with pytest.raises(AssertionError):
        fx.verify_anonymized(original, anon)


def test_review_fixtures_up_to_date():
    reviewed = fx.review_reports()
    for name in fx.FIXTURE_REVIEW_REPORTS:
        saved = json.loads((FIXTURES / "reports" / name).read_text(encoding="utf-8"))
        assert saved == reviewed[name], "python scripts/export_frontend_fixtures.py"


def test_no_original_hostnames_in_fixtures():
    for f in FIXTURES.rglob("*.json"):
        assert not re.search("badssl", f.read_text(encoding="utf-8"), re.I), f
        assert "badssl" not in f.name
