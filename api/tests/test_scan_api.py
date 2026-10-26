"""POST /scan, GET /scan/{id}, /health, CORS, worker natijalari."""
import uuid

import httpx
import pytest
from sqlalchemy import select

from sergak import RULES_VERSION
from sergak.engine import SCHEMA_VERSION
from sergak_api.limits import hash_ip
from sergak_api.models import Attempt, Scan, Site
from sergak_api.sites import get_or_create_site

from conftest import KEY, make_report


def post(client, url, **extra):
    return client.post("/scan", json={"url": url, **extra})


def test_scan_lifecycle(client, run_jobs, session_factory, fake_engine):
    r = post(client, "https://www.example.uz/path?q=1")
    assert r.status_code == 202
    body = r.json()
    assert uuid.UUID(body["scan_id"]).version == 4
    assert (body["status"], body["reused"]) == ("queued", False)
    assert client.get(f"/scan/{body['scan_id']}").json()["status"] == "queued"

    assert run_jobs() == ["done"]
    assert fake_engine.calls == [("https://www.example.uz/path?q=1", True, "Toshkent")]
    d = client.get(f"/scan/{body['scan_id']}").json()
    assert d["status"] == "done" and d["report"]["schema_version"] == SCHEMA_VERSION == 4
    assert (d["url"], d["requested_url"]) == ("https://www.example.uz/",
                                              "https://www.example.uz/path?q=1")
    assert d["rules_version"] == d["report"]["rules_version"] == RULES_VERSION
    assert d["report"]["complete"] is True and d["finished_at"]
    with session_factory() as s:
        scan = s.get(Scan, body["scan_id"])
        assert (scan.valid, scan.complete, scan.http_tls_verified, scan.schema_version,
                scan.rules_version) == (True, True, True, 4, RULES_VERSION)
        assert scan.site.domain == "example.uz" and scan.cooldown_key == "example.uz"
        [a] = s.scalars(select(Attempt)).all()
        assert (a.result, a.vantage, a.not_measured) == ("complete", "Toshkent", [])


@pytest.mark.parametrize("extra", [{"mode": "active"}, {"phase": "active"}, {"scope": "x"}])
def test_only_url_accepted(client, extra, queue):
    assert post(client, "https://example.uz", **extra).status_code == 422
    assert queue.jobs == []


@pytest.mark.parametrize("url,reason", [
    ("ftp://example.uz", "http"),
    ("https://user:pass@example.uz", "login"),
    ("https://example.uz:8080/", "port 8080"),
    ("http://example.uz:22", "port 22"),
    ("https://203.0.113.5/", "IP manzil"),
    ("https://localhost/", "to'liq domen"),
    ("", "bo'sh"),
])
def test_invalid_urls(client, url, reason, queue):
    r = post(client, url)
    assert r.status_code == 422 and reason in r.json()["detail"]
    assert queue.jobs == []


@pytest.mark.parametrize("url", ["https://example.uz:443/", "http://example.uz:80/",
                                 "https://ПРИМЕР.uz/", "example.uz", " example.uz/yo'l "])
def test_allowed_urls(client, url, session_factory):
    assert post(client, url).status_code == 202
    with session_factory() as s:
        scan = s.scalars(select(Scan)).one()
        assert scan.url.startswith("https://") and scan.url.endswith(".uz/")  # asosiy: https://<host>/
        assert scan.requested_url == url.strip()


def test_hostname_longer_than_253_rejected(client, queue):
    host = ".".join(["a" * 60] * 32) + ".badssl.com"
    r = post(client, f"https://{host}")
    assert r.status_code == 422 and "juda uzun" in r.json()["detail"]
    ok = ".".join(["a" * 60] * 3) + ".example.uz"                 # 194 belgi
    assert post(client, f"https://{ok}").status_code == 202


def test_failed_scan_recorded(client, run_jobs, session_factory, fake_engine):
    fake_engine.behaviors["https://down.uz"] = httpx.ConnectError("[Errno 104] reset")
    sid = post(client, "https://down.uz").json()["scan_id"]
    assert run_jobs() == ["failed"]
    d = client.get(f"/scan/{sid}").json()
    assert d["status"] == "failed" and "ConnectError" in d["error"] and d["report"] is None
    with session_factory() as s:
        [a] = s.scalars(select(Attempt)).all()
        assert (a.result, a.error_type) == ("failed", "ConnectError")


def test_incomplete_scan_recorded(client, run_jobs, session_factory, fake_engine):
    fake_engine.behaviors["https://half.uz"] = "incomplete"
    sid = post(client, "https://half.uz").json()["scan_id"]
    run_jobs()
    assert client.get(f"/scan/{sid}").json()["report"]["complete"] is False
    with session_factory() as s:
        [a] = s.scalars(select(Attempt)).all()
        assert a.result == "incomplete" and a.not_measured == ["tls_cert", "tls_protocol"]


@pytest.mark.parametrize("sid", ["yoq", "123", str(uuid.uuid1()), str(uuid.uuid4())])
def test_scan_not_found(client, sid):
    assert client.get(f"/scan/{sid}").status_code == 404


def test_research_scan_is_404(client, session_factory):
    with session_factory() as s:
        site = get_or_create_site(s, "maxfiy.uz", "research", note="test")
        scan = Scan(site=site, url="https://maxfiy.uz/", cooldown_key="maxfiy.uz",
                    status="done", source="import", report=make_report("https://maxfiy.uz/").to_dict())
        s.add(scan)
        s.commit()
        sid = scan.id
    assert uuid.UUID(sid).version == 4
    assert client.get(f"/scan/{sid}").status_code == 404


def test_ip_stored_only_as_hmac(client, session_factory):
    post(client, "https://a.uz")
    with session_factory() as s:
        scan = s.scalars(select(Scan)).one()
        assert scan.requester_ip_hash == hash_ip("testclient", KEY)
        assert len(scan.requester_ip_hash) == 64
        rows = [str(vars(x)) for x in s.scalars(select(Scan)).all() + s.scalars(select(Site)).all()]
    assert not any("testclient" in r for r in rows)


def test_health(client):
    d = client.get("/health").json()
    assert d["status"] == "ok" and d["passive"] is True and d["schema_version"] == SCHEMA_VERSION
    assert d["rules_version"] == RULES_VERSION


def test_cors(client):
    ok = client.get("/health", headers={"Origin": "http://localhost:5173"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:5173"
    bad = client.get("/health", headers={"Origin": "https://yomon.example"})
    assert "access-control-allow-origin" not in bad.headers


def test_queue_failure_marks_scan_failed(settings, session_factory):
    from fastapi.testclient import TestClient

    from sergak_api.app import create_app

    class Broken:
        async def enqueue(self, scan_id):
            raise ConnectionError("redis yo'q")

        async def close(self):
            pass

    with TestClient(create_app(settings, session_factory, Broken())) as c:
        r = c.post("/scan", json={"url": "https://a.uz"})
    assert r.status_code == 503
    with session_factory() as s:
        scan = s.scalars(select(Scan)).one()
        assert scan.status == "failed" and "redis" in scan.error
