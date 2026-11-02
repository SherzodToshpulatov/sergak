"""Sintetik korpus (tests/corpus): tuzilishi va gigiyenasi (git tegisiz ham)."""
import json
import sys
from pathlib import Path

from sergak import RULES_BASELINE
from sergak.engine import Engine
from sergak.evidence import Evidence

CORPUS = Path(__file__).parent / "corpus"
sys.path.insert(0, str(CORPUS.parent.parent / "scripts"))


def cases():
    return {p.stem: json.loads(p.read_text()) for p in sorted((CORPUS / "cases").glob("*.json"))}


def test_expected_matches_cases_and_current_engine():
    exp = json.loads((CORPUS / "expected.json").read_text())
    assert exp["ref"] == RULES_BASELINE == "rules-v2.3.1" and exp["engine_version"] == "0.4.3"
    assert set(exp["results"]) == set(cases())
    for name, ev in cases().items():
        rep = Engine().analyze(Evidence.from_dict(ev))
        got = {f.check_id: [f.status.value, f.quality] for f in rep.findings}
        assert got == exp["results"][name], name


def test_cases_use_only_rules_v2_fields_and_reserved_hosts():
    import check_rules_invariant as inv
    import review_privacy as priv
    reserved = ["*.example", "example.com"]
    v2_fields = set(Evidence.__dataclass_fields__) - inv.NEWER_EVIDENCE_FIELDS
    for name, ev in cases().items():
        assert "port_policy" not in ev, name                 # rules-v2.0 to'g'ridan o'qiydi
        # sxema 4 maydonlari — faqat ma'lum ro'yxatdan (NEWER_EVIDENCE_FIELDS)
        assert set(ev) <= v2_fields | {"requested_url", "http_probe", "https_error"}, name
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


def test_http_refused_case_reason():
    """rules-v2.1: HTTP rad etilgan holat — https_redirect taalluqli emas, sababi bilan."""
    ev = cases()["http-refused"]
    f = next(f for f in Engine().analyze(Evidence.from_dict(ev)).findings
             if f.check_id == "https_redirect")
    assert f.status.value == "not_applicable"
    assert f.issues == ["HTTP xizmati javob bermadi (rad etildi) — yo'naltirish talab qilinmaydi"]


def test_http_host_unreachable_case_reason():
    """rules-v2.2: HTTP tekshiruvida host unreachable — https_redirect taalluqli emas."""
    ev = cases()["http-host-unreachable"]
    f = next(f for f in Engine().analyze(Evidence.from_dict(ev)).findings
             if f.check_id == "https_redirect")
    assert f.status.value == "not_applicable"
    assert f.issues == ["HTTP xizmati yetib bo'lmaydi (host unreachable)"]


def test_spf_cname_cases():
    """rules-v2.3: SPF domeni CNAME — DMARC majburiy bo'lsa spf taalluqli emas,
    bo'lmasa (meros sp=none) — avvalgidek yo'q."""
    def spf(name):
        ev = cases()[name]
        return next(f for f in Engine().analyze(Evidence.from_dict(ev)).findings
                    if f.check_id == "spf")
    f = spf("spf-cname-dmarc-enforced")
    assert f.status.value == "not_applicable"
    assert f.issues == ["CNAME'ga TXT/SPF qo'yib bo'lmaydi; himoyani DMARC ta'minlaydi"]
    assert f.observed[0] == "app.site.example CNAME app.paas.example"
    assert spf("spf-cname-dmarc-not-enforced").status.value == "missing"
    # CNAME maqsadida SPF bor (v2.2: q=1) — hech qachon SPF sifatida baholanmaydi
    f = spf("spf-cname-target-spf")
    assert f.status.value == "missing"
    assert "baholanmadi" in f.observed[1]
