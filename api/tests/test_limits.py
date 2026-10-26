"""IP limiti, host cooldown (natijani qayta ishlatish faqat aynan o'sha host uchun)
va asosiy domen (PSL) bo'yicha kvota."""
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


@pytest.mark.parametrize("second", ["https://www.example.uz", "example.uz", "WWW.Example.UZ/x",
                                    "http://example.uz:80/boshqa"])
def test_cooldown_reuses_same_host_only(client, second):
    first = post(client, "https://example.uz").json()["scan_id"]
    r = post(client, second)
    assert r.status_code == 200 and r.json()["scan_id"] == first


@pytest.mark.parametrize("second", ["https://mail.example.uz", "http://deep.sub.example.uz/x"])
def test_other_host_never_gets_foreign_result(client, second, session_factory):
    first = post(client, "https://example.uz").json()["scan_id"]
    r = post(client, second)
    assert r.status_code == 202 and r.json()["scan_id"] != first
    with session_factory() as s:
        assert s.get(Scan, r.json()["scan_id"]).site.domain == second.split("//")[1].split("/")[0]


def test_domain_quota_per_org_domain(settings, session_factory, queue):
    roomy = settings.model_copy(update={"rate_limit_per_hour": 100, "domain_quota_per_hour": 3})
    with TestClient(create_app(roomy, session_factory, queue)) as c:
        for h in ("a", "b", "c"):
            assert post(c, f"https://{h}.badssl.com").status_code == 202
        r = post(c, "https://d.badssl.com")
        assert r.status_code == 429 and r.json()["detail"] == "bu domen bo'yicha limit tugadi"
        assert 1 <= int(r.headers["Retry-After"]) <= 3601
        assert post(c, "https://a.badssl.com").status_code == 200          # qayta ishlatish — kvotadan tashqari
        assert post(c, "https://boshqa.uz").status_code == 202             # boshqa domen
    assert len(queue.jobs) == 4


def test_domain_quota_is_configurable_and_expires(settings, session_factory, queue):
    one = settings.model_copy(update={"rate_limit_per_hour": 100, "domain_quota_per_hour": 1})
    with TestClient(create_app(one, session_factory, queue)) as c:
        assert post(c, "https://a.example.uz").status_code == 202
        assert post(c, "https://b.example.uz").status_code == 429
        with session_factory() as s:
            s.execute(update(Scan).values(created_at=Scan.created_at - timedelta(minutes=61)))
            s.commit()
        assert post(c, "https://b.example.uz").status_code == 202


def test_domain_quota_ignores_research_imports(settings, session_factory, queue):
    with session_factory() as s:
        for i in range(5):
            site = get_or_create_site(s, f"s{i}.example.uz", "research", note="test")
            s.add(Scan(site=site, url=f"https://s{i}.example.uz/", cooldown_key="example.uz",
                       status="done", source="import",
                       report=make_report(f"https://s{i}.example.uz/").to_dict()))
        s.commit()
    with TestClient(create_app(settings, session_factory, queue)) as c:
        assert post(c, "https://example.uz").status_code == 202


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
