"""scripts/dev_seed_scan.py: faqat SERGAK_API_ENV=dev + lokal baza; yozilgan skan
source="dev" va /stats'ga kirmaydi; /skan uni cooldown bo'yicha qaytaradi."""
import importlib.util
import json
from pathlib import Path

import pytest
from sqlalchemy import select

from sergak_api.devmode import DevOnly
from sergak_api.models import Scan

from test_dev_seed import REPORT, cfg
from test_stats_api import add

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("dev_seed_scan", ROOT / "scripts" / "dev_seed_scan.py")
dev_seed_scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dev_seed_scan)
DOMAIN = "incomplete-chain.badssl.com"


def test_seed_refused_in_production(session_factory):
    with pytest.raises(DevOnly, match="SERGAK_API_ENV=dev"):
        dev_seed_scan.seed(cfg(), REPORT, session_factory)
    with session_factory() as s:
        assert s.scalars(select(Scan)).all() == []


def test_seed_refused_on_remote_db(session_factory):
    remote = cfg(env="dev", database_url="postgresql+psycopg://u:p@db.example.org:5432/sergak")
    with pytest.raises(DevOnly, match="lokal"):
        dev_seed_scan.seed(remote, REPORT, session_factory)


def test_seed_script_exit_code_in_production(monkeypatch, capsys):
    monkeypatch.setenv("SERGAK_API_ENV", "production")
    monkeypatch.setenv("SERGAK_API_DATABASE_URL", "sqlite://")
    assert dev_seed_scan.main([str(REPORT)]) == 3
    assert "SERGAK_API_ENV=dev" in capsys.readouterr().err


def test_seeded_scan_marked_dev_and_excluded_from_stats(client, session_factory):
    sid = dev_seed_scan.seed(cfg(env="dev"), REPORT, session_factory)
    with session_factory() as s:
        scan = s.get(Scan, sid)
        assert (scan.source, scan.status, scan.site.pool) == ("dev", "done", "public")
    for pool in ("public", "research"):
        d = client.get("/stats", params={"pool": pool}).json()
        assert (d["n_sites"], d["n_complete"]) == (0, 0), pool
        assert DOMAIN not in json.dumps(d)
    # /skan: o'sha URL — cooldown bo'yicha dev skani qaytadi, yangi skan yo'q
    url = json.loads(REPORT.read_text())["evidence"]["url"]
    r = client.post("/scan", json={"url": url})
    assert r.status_code == 200 and r.json() == {"scan_id": sid, "status": "done", "reused": True}
    assert client.get(f"/scan/{sid}").json()["report"]["scores"]["sergak-v2"]["P"] == 28.0


def test_dev_scan_does_not_hide_real_scan(client, session_factory):
    with session_factory() as s:
        add(s, "real.uz", pool="public", disclosure="open")
        s.commit()
    dev_seed_scan.seed(cfg(env="dev"), REPORT, session_factory)
    assert client.get("/stats", params={"pool": "public"}).json()["n_complete"] == 1
