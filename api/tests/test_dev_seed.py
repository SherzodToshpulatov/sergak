"""Dev ma'lumotlari: SERGAK_API_ENV, lokal baza, dev skanlari /stats'ga kirmaydi,
sinov domenli research importi faqat dev'da. Skript testlari — test_dev_seed_script.py."""
import json
from pathlib import Path

import pytest
from sqlalchemy import select

from sergak_api.cli import main as cli_main
from sergak_api.config import Settings
from sergak_api.devmode import DEV_SOURCE, dev_allowed, is_local_db, is_test_host
from sergak_api.importer import ImportRejected, import_research
from sergak_api.models import Scan

from conftest import KEY
from test_stats_api import add

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "review" / "incomplete-chain.badssl.com.json"     # sinov sayti (badssl)


def cfg(**kw):
    return Settings(**{"database_url": "sqlite://", "ip_hash_key": KEY, **kw})


def test_env_default_is_production(monkeypatch):
    monkeypatch.delenv("SERGAK_API_ENV", raising=False)
    assert Settings().env == "production"


def test_dev_scans_excluded_from_stats(client, session_factory):
    """source="dev" skanlari (scripts/dev_seed_scan.py) /stats'ga kirmaydi."""
    with session_factory() as s:
        add(s, "real.uz", pool="public", disclosure="open")
        dev = add(s, "dev.uz", pool="public", disclosure="open")
        add(s, "ochiq.uz", disclosure="open")
        dev_r = add(s, "dev-research.uz", disclosure="open")
        for sc in s.scalars(select(Scan)).all():
            if sc.site_id in (dev.id, dev_r.id):
                sc.source = DEV_SOURCE
        s.commit()
    pub = client.get("/stats", params={"pool": "public"}).json()
    res = client.get("/stats", params={"pool": "research"}).json()
    assert (pub["n_sites"], pub["n_complete"]) == (1, 1)
    assert [x["site"] for x in res["sites"]] == ["ochiq.uz"] and res["n_sites"] == 1
    assert "dev.uz" not in json.dumps(pub) and "dev-research.uz" not in json.dumps(res)


@pytest.mark.parametrize("host,expected", [
    ("wrong.host.badssl.com", True), ("a.sinov.example", True), ("example.org", True),
    ("x.test", True), ("bank.uz", False), ("example.uz", False), ("badssl.com.uz", False)])
def test_is_test_host(host, expected):
    assert is_test_host(host) is expected


def test_is_local_db():
    assert is_local_db("sqlite://") and is_local_db("sqlite:///./x.db")
    assert is_local_db("postgresql+psycopg://u:p@localhost:5432/s")
    assert is_local_db("postgresql+psycopg://u:p@127.0.0.1/s")
    assert not is_local_db("postgresql+psycopg://u:p@db.internal:5432/s")
    assert dev_allowed(cfg(env="dev")) and not dev_allowed(cfg())


def pool_file(tmp_path):
    rep = json.loads(REPORT.read_text())
    p = tmp_path / "pool.jsonl"
    p.write_text(json.dumps({"report": rep, "sector": "sinov", "vantage": "lokal"}) + "\n")
    return p


def test_import_test_hosts_rejected_unless_allowed(session_factory, tmp_path):
    with pytest.raises(ImportRejected, match="faqat lokal dev bazaga"):
        import_research(session_factory, pool_file(tmp_path))
    with session_factory() as s:
        assert s.scalars(select(Scan)).all() == []
    r = import_research(session_factory, pool_file(tmp_path), allow_test_hosts=True)
    assert r["imported"] == 1


def test_cli_import_test_hosts_by_env(monkeypatch, session_factory, tmp_path, capsys):
    from sergak_api import config
    for env, code in (("production", 1), ("dev", 0)):
        monkeypatch.setenv("SERGAK_API_ENV", env)
        monkeypatch.setenv("SERGAK_API_DATABASE_URL", "sqlite://")
        config.get_settings.cache_clear()
        assert cli_main(["import-research", str(pool_file(tmp_path)), "--replace"],
                        session_factory=session_factory) == code, env
    config.get_settings.cache_clear()
    assert "SERGAK_API_ENV=dev" in capsys.readouterr().err
