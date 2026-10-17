"""Research rejimi: vantage majburiy, joyi noma'lum skan hovuzga yozilmaydi.
Tarmoqsiz: Engine.scan soxta dalil qaytaradi."""
import json

import pytest

from sergak import research
from sergak.cli import main
from sergak.engine import Engine
from sergak.evidence import Evidence


TLS = {"host": "t.uz", "port": 443, "verified": True, "verify_code": None,
       "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "issuer": "CN=R11",
       "self_signed": False, "interception_suspected": False}
DNS = {"host": "t.uz", "domain": "t.uz", "reliable": True,
       "spf": {"status": "ok", "records": ["v=spf1 -all"]}, "spf_includes": {},
       "dmarc": {"status": "ok", "records": ["v=DMARC1; p=reject"], "domain": "t.uz"},
       "caa": {"status": "none", "records": [], "domain": None}}


def complete_evidence(url="https://t.uz", **kw):
    """Barcha nazoratlar o'lchangan dalil (Report.complete = True)."""
    return Evidence(url, url, kw.pop("status_code", 200), [("X-Content-Type-Options", "nosniff")],
                    collected_at="2026-10-17T10:00:00+00:00", tls=TLS, dns=DNS, **kw)


@pytest.fixture
def fake_scan(monkeypatch):
    calls = []

    def scan(self, url, *, block_private=True, vantage="", **kw):
        calls.append(vantage)
        return Engine().analyze(complete_evidence(url, vantage=vantage))
    monkeypatch.setattr(Engine, "scan", scan)
    return calls


@pytest.mark.parametrize("extra", [[], ["--vantage", ""], ["--vantage", "   "]])
def test_research_requires_vantage_before_scanning(tmp_path, fake_scan, capsys, extra):
    pool = tmp_path / "pool.jsonl"
    with pytest.raises(SystemExit) as e:
        main(["passive", "https://t.uz", "--research", "--pool", str(pool), *extra])
    assert e.value.code == 2
    assert "--vantage" in capsys.readouterr().err
    assert fake_scan == [] and not pool.exists()          # tarmoqqa chiqilmagan, hech narsa yozilmagan


def test_research_writes_entry(tmp_path, fake_scan):
    pool = tmp_path / "sub" / "pool.jsonl"
    for url in ("https://a.uz", "https://b.uz"):
        assert main(["passive", url, "--json", "--research", "--vantage", " Toshkent ",
                     "--pool", str(pool)]) == 0
    lines = [json.loads(x) for x in pool.read_text().splitlines()]
    assert [x["url"] for x in lines] == ["https://a.uz", "https://b.uz"]
    assert {x["vantage"] for x in lines} == {"Toshkent"}
    assert all(x["valid"] is True and x["http_tls_verified"] is True for x in lines)
    assert lines[0]["report"]["scores"]["sergak-v2"]["P"] > 0


def test_plain_scan_does_not_touch_pool(tmp_path, fake_scan):
    pool = tmp_path / "pool.jsonl"
    assert main(["passive", "https://t.uz", "--json", "--pool", str(pool)]) == 0
    assert main(["passive", "https://t.uz", "--json", "--vantage", "Toshkent",
                 "--pool", str(pool)]) == 0
    assert not pool.exists()


def test_append_itself_rejects_blank_vantage(tmp_path):
    # CLI'dan tashqari chaqirilganda ham (masalan, server yoki skript) himoya ishlaydi.
    pool = tmp_path / "pool.jsonl"
    for vantage in ("", "  "):
        rep = Engine().analyze(Evidence("https://t.uz", "https://t.uz", 200, [], vantage=vantage))
        with pytest.raises(research.ResearchPoolError):
            research.append(rep, pool)
    assert not pool.exists()


def test_flagged_scans_are_kept_with_flags(tmp_path):
    pool = tmp_path / "pool.jsonl"
    rep = Engine().analyze(complete_evidence(status_code=403, vantage="Samarqand",
                                             http_tls_verified=False,
                                             tls_errors=[{"url": "https://t.uz", "code": 10,
                                                          "error": "expired"}]))
    assert rep.complete
    entry = research.append(rep, pool)
    assert (entry["valid"], entry["http_tls_verified"]) == (False, False)
