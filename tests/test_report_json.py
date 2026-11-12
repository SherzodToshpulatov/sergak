"""Report serializatsiyasi: valid, complete, http_tls_verified aniq maydonlar;
v2 da not_measured; eski JSON formatlari yuklanadi."""
import json

import pytest

from sergak.checks.base import Status
from sergak.cli import main
from sergak.engine import (MAX_SCHEMA_VERSION, PROVENANCE_KEYS, SCHEMA_VERSION, Engine, Report,
                           UnsupportedSchema)
from sergak.evidence import Evidence, RequestLog, SchemaError

TLS = {"host": "t.uz", "port": 443, "verified": True, "verify_code": None,
       "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "issuer": "CN=R11",
       "self_signed": False, "interception_suspected": False}
DNS = {"host": "t.uz", "domain": "t.uz", "reliable": True,
       "spf": {"status": "ok", "records": ["v=spf1 -all"]}, "spf_includes": {},
       "dmarc": {"status": "ok", "records": ["v=DMARC1; p=reject"], "domain": "t.uz"},
       "caa": {"status": "none", "records": [], "domain": None}}
HEADERS = [("Strict-Transport-Security", "max-age=31536000"),
           ("X-Content-Type-Options", "nosniff")]


def report(**kw):
    kw.setdefault("tls", TLS)
    kw.setdefault("dns", DNS)
    status = kw.pop("status_code", 200)
    return Engine().analyze(Evidence("https://t.uz", "https://t.uz", status, list(HEADERS), **kw))


def as_json(rep):
    return json.loads(json.dumps(rep.to_dict(), ensure_ascii=False, default=str))


@pytest.mark.parametrize("kw,valid,complete,http_tls_verified", [
    ({}, True, True, True),
    ({"status_code": 403}, False, True, True),
    ({"tls": None}, True, False, True),                              # TLS o'lchanmagan
    ({"http_tls_verified": False,
      "tls_errors": [{"url": "https://t.uz", "code": 10, "error": "expired"}]},
     True, True, False),
])
def test_flags_are_explicit_top_level_fields(kw, valid, complete, http_tls_verified):
    d = as_json(report(**kw))
    assert list(d)[:5] == ["schema_version", "engine_version", "valid", "complete",
                           "http_tls_verified"]
    assert (d["valid"], d["complete"], d["http_tls_verified"]) == (valid, complete, http_tls_verified)


def test_v2_score_has_not_measured_list():
    d = as_json(report(tls=None))
    v2 = d["scores"]["sergak-v2"]
    assert v2["not_measured"] == ["tls_cert", "tls_protocol"] and "unmeasured" not in v2
    assert as_json(report())["scores"]["sergak-v2"]["not_measured"] == []
    statuses = {f["check_id"]: f["status"] for f in d["findings"]}
    assert statuses["tls_cert"] == "not_measured"                    # oddiy satr, enum emas


def test_cli_json_output(monkeypatch, capsys):
    monkeypatch.setattr(Engine, "scan", lambda self, url, **kw: report(tls=None))
    assert main(["passive", "https://t.uz", "--json"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert (d["valid"], d["complete"], d["http_tls_verified"]) == (True, False, True)
    assert d["scores"]["sergak-v2"]["not_measured"] == ["tls_cert", "tls_protocol"]


@pytest.mark.parametrize("kw", [{}, {"tls": None}, {"status_code": 500}])
def test_roundtrip(kw):
    rep = report(**kw)
    back = Report.from_dict(as_json(rep))
    assert back == rep
    assert (back.valid, back.complete, back.http_tls_verified) == (rep.valid, rep.complete,
                                                              rep.http_tls_verified)


def _downgrade(d):
    """Joriy JSON'ni eski formatga aylantiradi (oldingi versiyalar shunday yozgan)."""
    d = json.loads(json.dumps(d))
    for k in ("valid", "complete", "http_tls_verified"):
        del d[k]
    v2 = d["scores"]["sergak-v2"]
    v2["unmeasured"] = v2.pop("not_measured")
    del d["scores"]["sergak-v1"]["not_measured"]
    for f in d["findings"]:                                          # Finding.measured maydoni bor edi
        f["measured"] = f["status"] != "not_measured"
        if f["status"] == "not_measured":
            f["status"] = "not_applicable"
    ev = d["evidence"]
    for k in ("http_tls_verified", "tls_errors"):
        del ev[k]
    for r in ev["requests"]:
        r.pop("verified"), r.pop("error")
    return d


def test_old_format_json_loads():
    rep = report(tls=None)
    rep.evidence.requests = []
    old = _downgrade(as_json(rep))
    back = Report.from_dict(old)
    assert back.complete is False and back.valid is True and back.http_tls_verified is True
    assert back.score.not_measured == ["tls_cert", "tls_protocol"]
    f = {x.check_id: x for x in back.findings}
    assert f["tls_cert"].status == Status.NOT_MEASURED              # measured=False -> NOT_MEASURED
    assert f["hsts"].status == Status.OK
    # qayta serializatsiya — yangi formatda
    assert "not_measured" in as_json(back)["scores"]["sergak-v2"]


def test_oldest_format_without_tls_dns_loads():
    # TLS/DNS qatlamlaridan oldingi JSON: evidence'da tls/dns ham yo'q.
    d = _downgrade(as_json(report()))
    for k in ("tls", "dns"):
        del d["evidence"][k]
    d["evidence"]["requests"] = [{"method": "GET", "url": "https://t.uz", "status_code": 200}]
    back = Report.from_dict(d)
    assert back.evidence.tls is None and back.evidence.requests[0].verified is True


def test_research_entry_report_has_flags(tmp_path):
    from sergak import research
    rep = report(vantage="Toshkent")
    entry = research.append(rep, tmp_path / "pool.jsonl")
    line = json.loads((tmp_path / "pool.jsonl").read_text())
    assert (line["report"]["valid"], line["report"]["complete"],
            line["report"]["http_tls_verified"]) == (True, True, True)
    assert entry["report"]["scores"]["sergak-v2"]["not_measured"] == []


# --- Eski kalit: tls_verified -> http_tls_verified ---------------------------

def test_http_tls_verified_is_the_new_name():
    d = as_json(report())
    assert "http_tls_verified" in d and "tls_verified" not in d
    assert "http_tls_verified" in d["evidence"] and "tls_verified" not in d["evidence"]


@pytest.mark.parametrize("value", [True, False])
def test_old_tls_verified_key_is_accepted(value, caplog):
    rep = report(http_tls_verified=value,
                 tls_errors=[] if value else [{"url": "https://t.uz", "code": 10,
                                               "error": "expired"}])
    d = as_json(rep)
    d["tls_verified"] = d.pop("http_tls_verified")                   # eski yuqori darajadagi kalit
    d["evidence"]["tls_verified"] = d["evidence"].pop("http_tls_verified")
    with caplog.at_level("WARNING", logger="sergak.engine"):
        back = Report.from_dict(d)
    assert back.http_tls_verified is value and back.evidence.http_tls_verified is value
    assert caplog.records == []                                      # qiymatlar mos


def test_evidence_old_key_only_in_evidence():
    d = report().evidence.to_dict()
    d["tls_verified"] = False
    del d["http_tls_verified"]
    assert Evidence.from_dict(d).http_tls_verified is False


# --- Saqlangan bayroq qayta hisoblangandan farq qilsa — ogohlantirish --------

def test_clean_roundtrip_has_no_warning(caplog):
    with caplog.at_level("WARNING", logger="sergak.engine"):
        Report.from_dict(as_json(report(tls=None)))
    assert caplog.records == []


@pytest.mark.parametrize("key,stored", [
    ("valid", False),                       # haqiqatda 200 -> True
    ("complete", False),                    # haqiqatda hammasi o'lchangan -> True
    ("http_tls_verified", False),
    ("tls_verified", False),                # eski nom ham solishtiriladi
])
def test_mismatched_stored_flag_warns(key, stored, caplog):
    d = as_json(report())
    d.pop("http_tls_verified")
    d[key] = stored
    with caplog.at_level("WARNING", logger="sergak.engine"):
        back = Report.from_dict(d)
    assert len(caplog.records) == 1
    msg = caplog.records[0].getMessage()
    assert key in msg and "farq qiladi" in msg and "https://t.uz" in msg
    # Qayta hisoblangan qiymat ustun: fayldagi qiymat qabul qilinmaydi.
    assert getattr(back, "http_tls_verified" if key == "tls_verified" else key) is True


def test_missing_flags_do_not_warn(caplog):
    d = as_json(report())
    for k in ("valid", "complete", "http_tls_verified"):
        del d[k]
    with caplog.at_level("WARNING", logger="sergak.engine"):
        Report.from_dict(d)
    assert caplog.records == []


# --- schema_version va qat'iylik ---------------------------------------------

def test_schema_version_written():
    assert as_json(report())["schema_version"] == SCHEMA_VERSION == 4


def test_newer_schema_gives_clear_error():
    d = as_json(report())
    d["schema_version"] = MAX_SCHEMA_VERSION + 1      # 5 — aktiv mazmun, o'qiladi
    d["engine_version"] = "0.3.0"
    with pytest.raises(UnsupportedSchema) as e:
        Report.from_dict(d)
    msg = str(e.value)
    assert f"sxemasi {MAX_SCHEMA_VERSION + 1}" in msg and "Sergak >= 0.3.0 kerak" in msg


@pytest.mark.parametrize("bad", ["1", -1, 1.5, None])
def test_invalid_schema_version(bad):
    d = as_json(report())
    d["schema_version"] = bad
    with pytest.raises(SchemaError):
        Report.from_dict(d)


def test_missing_schema_version_is_legacy_and_loads():
    d = as_json(report())
    for k in ("schema_version", *PROVENANCE_KEYS):
        del d[k]
    back = Report.from_dict(d)
    assert (back.findings, back.scores) == (report().findings, report().scores)
    assert all(getattr(back, k) is None for k in PROVENANCE_KEYS)    # taxmin qilinmaydi


@pytest.mark.parametrize("path", [
    (), ("evidence",), ("evidence", "requests", 0), ("findings", 0),
    ("scores", "sergak-v2"), ("scores", "sergak-v1"), ("scores", "sergak-v2", "layers", "browser"),
])
def test_unknown_keys_are_rejected(path):
    rep = report()
    rep.evidence.requests = [RequestLog("GET", "https://t.uz", 200)]
    d = as_json(rep)
    node = d
    for p in path:
        node = node[p]
    node["kelajak_maydoni"] = 1
    with pytest.raises(SchemaError) as e:
        Report.from_dict(d)
    assert "kelajak_maydoni" in str(e.value)


# --- toolchain va profillar --------------------------------------------------

def test_scan_records_toolchain(monkeypatch):
    from sergak.collectors import dnsrec, http, tls
    monkeypatch.setattr(http, "collect_site", lambda url, http_url, **kw: Evidence(url, url, 200, []))
    monkeypatch.setattr(tls, "collect", lambda *a, **kw: (TLS, []))
    monkeypatch.setattr(dnsrec, "collect", lambda *a, **kw: (DNS, []))
    tc = Engine().scan("https://t.uz").evidence.toolchain
    assert set(tc) == {"sergak", "publicsuffixlist", "certifi", "dnspython", "cryptography",
                       "httpx", "network"}
    assert all(isinstance(v, str) and v for k, v in tc.items() if k != "network")
    assert tc["network"] == {"per_host_min_interval": 1.0, "per_host_waited_seconds": 0.0}
    # JSON orqali saqlanadi va tiklanadi
    assert Evidence.from_dict(json.loads(json.dumps(Evidence("u", "u", 200, [],
                                                             toolchain=tc).to_dict()))).toolchain == tc


def test_research_entry_has_profiles(tmp_path):
    from sergak import research
    entry = research.append(report(vantage="Toshkent"), tmp_path / "pool.jsonl")
    assert entry["profiles"] == ["sergak-v2", "sergak-v1"]
    assert entry["primary_profile"] == "sergak-v2"


# --- Sxema 1 (rules-v2.0, Sergak 0.1.0) fayllari ------------------------------

def _as_schema_1(d):
    """Joriy hisobotni sxema 1 shakliga keltiradi (port_policy yo'q)."""
    d = json.loads(json.dumps(d))
    d["schema_version"] = 1
    d["engine_version"] = "0.1.0"
    del d["evidence"]["port_policy"]
    for k in PROVENANCE_KEYS:
        del d[k]
    return d


def test_schema_1_report_loads(caplog):
    rep = report()
    with caplog.at_level("WARNING", logger="sergak.engine"):
        back = Report.from_dict(_as_schema_1(as_json(rep)))
    assert caplog.records == []
    assert back.evidence.port_policy is None
    assert back.findings == rep.findings and back.scores == rep.scores
    # qayta yozilsa — joriy sxemada
    assert as_json(back)["schema_version"] == SCHEMA_VERSION and as_json(back)["evidence"]["port_policy"] is None
    assert as_json(back)["rules_version"] is None                    # taxmin qilinmaydi


def test_schema_1_review_files_load():
    """rules-v2.0 (Sergak 0.1.0) yozgan haqiqiy review fayli — tests/data da saqlangan
    namuna (review/ endi joriy sxemada qayta yaratiladi)."""
    from pathlib import Path
    files = sorted((Path(__file__).parent / "data").glob("schema1-*.json"))
    assert files
    for p in files:
        d = json.loads(p.read_text())
        assert d["schema_version"] == 1
        back = Report.from_dict(d)
        assert [(f.check_id, f.status.value, f.quality) for f in back.findings] == [
            (f["check_id"], f["status"], f["quality"]) for f in d["findings"]]
