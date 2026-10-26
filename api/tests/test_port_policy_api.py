"""Worker port siyosati: {80, 443}; boshqa portga redirect -> failed (port_policy)."""
from functools import partial

import httpx
from sqlalchemy import select

from sergak.collectors import dnsrec, http, netguard, tls
from sergak.engine import Engine
from sergak_api import worker
from sergak_api.models import Attempt, Scan


def test_worker_passes_default_policy(client, run_jobs, fake_engine):
    client.post("/scan", json={"url": "https://a.uz"})
    run_jobs()
    assert fake_engine.ports == [frozenset({80, 443})]


def test_policy_violation_marks_failed(client, run_jobs, session_factory, fake_engine):
    fake_engine.behaviors["https://a.uz"] = netguard.PortPolicyViolation(
        "port_policy: https://a.uz:8443/ — port 8443 ruxsat etilmagan (ruxsat: 80, 443)")
    sid = client.post("/scan", json={"url": "https://a.uz"}).json()["scan_id"]
    assert run_jobs() == ["failed"]
    d = client.get(f"/scan/{sid}").json()
    assert d["status"] == "failed" and d["error"].startswith("port_policy") and d["report"] is None
    with session_factory() as s:
        [a] = s.scalars(select(Attempt)).all()
        assert (a.result, a.error_type) == ("failed", "port_policy")
        assert "8443" in a.error_message


def test_real_engine_redirect_to_other_port(client, run_jobs, session_factory, monkeypatch):
    """Haqiqiy yadro (soxta Engine emas): redirect 8443 ga — so'rov yuborilmaydi."""
    monkeypatch.setattr(worker, "make_engine", Engine)
    seen = []

    def handler(verify, request):
        seen.append(str(request.url))
        if str(request.url) == "https://a.uz/":
            return httpx.Response(302, headers={"Location": "https://a.uz:8443/"})
        return httpx.Response(200)
    monkeypatch.setattr(http, "_client", lambda verify, timeout: httpx.Client(
        transport=httpx.MockTransport(partial(handler, verify)), follow_redirects=False))
    monkeypatch.setattr(netguard, "check_url", lambda url: None)
    monkeypatch.setattr(tls, "collect", lambda *a, **k: (_ for _ in ()).throw(AssertionError))
    monkeypatch.setattr(dnsrec, "collect", lambda *a, **k: (_ for _ in ()).throw(AssertionError))

    sid = client.post("/scan", json={"url": "https://a.uz"}).json()["scan_id"]
    assert run_jobs() == ["failed"]
    assert seen == ["https://a.uz/"]                          # 8443 ga ham, HTTP tekshiruviga ham yo'q
    with session_factory() as s:
        scan = s.get(Scan, sid)
        assert scan.error.startswith("port_policy") and "8443" in scan.error
        assert s.scalars(select(Attempt)).one().error_type == "port_policy"


def test_successful_scan_records_policy_in_evidence(client, run_jobs, monkeypatch):
    monkeypatch.setattr(worker, "make_engine", Engine)
    monkeypatch.setattr(http, "_client", lambda verify, timeout: httpx.Client(
        transport=httpx.MockTransport(lambda r: httpx.Response(200)), follow_redirects=False))
    monkeypatch.setattr(netguard, "check_url", lambda url: None)
    monkeypatch.setattr(tls, "collect", lambda *a, **k: ({"skipped": "test"}, []))
    monkeypatch.setattr(dnsrec, "collect", lambda *a, **k: ({"skipped": "test"}, []))
    sid = client.post("/scan", json={"url": "https://a.uz"}).json()["scan_id"]
    run_jobs()
    assert client.get(f"/scan/{sid}").json()["report"]["evidence"]["port_policy"] == [80, 443]


def test_worker_startup_uses_settings_ports(monkeypatch):
    import asyncio

    from sergak_api.config import Settings
    monkeypatch.setattr(worker, "get_settings",
                        lambda: Settings(vantage="Toshkent", allowed_ports=[443]))
    monkeypatch.setattr(worker, "make_session_factory", lambda url: None)
    ctx = {}
    asyncio.run(worker.startup(ctx))
    assert ctx["allowed_ports"] == frozenset({443})
