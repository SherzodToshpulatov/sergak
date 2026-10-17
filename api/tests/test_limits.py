"""IP limiti va domen cooldown (asosiy domen, PSL)."""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from sergak_api.app import create_app
from sergak_api.models import Scan
from sergak_api.sites import get_or_create_site

from conftest import make_report


def post(client, url, ip=None):
    headers = {"X-Forwarded-For": ip} if ip else {}
    return client.post("/scan", json={"url": url}, headers=headers)


def test_rate_limit_per_ip(client):
    for d in ("a.uz", "b.uz", "c.uz"):
        assert post(client, f"https://{d}").status_code == 202
    r = post(client, "https://d.uz")
    assert r.status_code == 429
    assert 1 <= int(r.headers["Retry-After"]) <= 3601


def test_rate_limit_window_expires(client, session_factory):
    for d in ("a.uz", "b.uz", "c.uz"):
        post(client, f"https://{d}")
    with session_factory() as s:          # skanlar 61 daqiqa oldin bo'lgan
        for sc in s.scalars(select(Scan)):
            sc.created_at = sc.created_at - timedelta(minutes=61)
        s.commit()
    assert post(client, "https://d.uz").status_code == 202


def test_reused_results_do_not_count(client):
    assert post(client, "https://a.uz").status_code == 202
    for _ in range(5):
        assert post(client, "https://a.uz").status_code == 200       # cooldown
    assert post(client, "https://b.uz").status_code == 202


def test_forwarded_for_only_with_trust_proxy(settings, session_factory, queue):
    trusting = settings.model_copy(update={"trust_proxy": True})
    with TestClient(create_app(trusting, session_factory, queue)) as c:
        for i, d in enumerate(("a.uz", "b.uz", "c.uz", "d.uz")):
            assert post(c, f"https://{d}", ip=f"198.51.100.{i}").status_code == 202
    # trust_proxy=False: sarlavha e'tiborsiz, hammasi bitta IP (testclient)
    with TestClient(create_app(settings, session_factory, queue)) as c:
        assert post(c, "https://e.uz", ip="198.51.100.9").status_code == 202
        assert post(c, "https://f.uz", ip="198.51.100.10").status_code == 202
        assert post(c, "https://g.uz", ip="198.51.100.11").status_code == 202
        assert post(c, "https://h.uz", ip="198.51.100.12").status_code == 429


@pytest.mark.parametrize("status", ["queued", "running", "done", "failed"])
def test_cooldown_any_status(client, session_factory, status):
    first = post(client, "https://example.uz").json()["scan_id"]
    with session_factory() as s:
        s.execute(update(Scan).values(status=status))
        s.commit()
    r = post(client, "https://example.uz/boshqa-sahifa")
    assert r.status_code == 200
    assert r.json() == {"scan_id": first, "status": status, "reused": True}


@pytest.mark.parametrize("second", ["https://www.example.uz", "https://mail.example.uz",
                                    "http://deep.sub.example.uz/x"])
def test_cooldown_key_is_org_domain(client, second):
    first = post(client, "https://example.uz").json()["scan_id"]
    r = post(client, second)
    assert r.status_code == 200 and r.json()["scan_id"] == first


@pytest.mark.parametrize("a,b", [("https://one.co.uz", "https://two.co.uz"),
                                 ("https://a.com.uz", "https://b.com.uz")])
def test_public_suffix_siblings_are_different_domains(client, a, b):
    assert post(client, a).status_code == 202
    assert post(client, b).status_code == 202


def test_cooldown_expires(client, session_factory):
    post(client, "https://example.uz")
    with session_factory() as s:
        s.execute(update(Scan).values(created_at=Scan.created_at - timedelta(minutes=61)))
        s.commit()
    assert post(client, "https://example.uz").json()["reused"] is False


def test_research_scans_do_not_trigger_cooldown(client, session_factory):
    with session_factory() as s:
        site = get_or_create_site(s, "example.uz", "research", note="test")
        s.add(Scan(site=site, url="https://example.uz/", cooldown_key="example.uz",
                   status="done", source="import",
                   report=make_report("https://example.uz/").to_dict()))
        s.commit()
    assert post(client, "https://example.uz").status_code == 202
