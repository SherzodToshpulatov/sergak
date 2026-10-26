"""Worker sur'ati: bir host'ga va bir IP'ga bir vaqtda bitta skan (lock), oraliq yadroga
uzatiladi; vaqtinchalik xatoda bitta qayta urinish; netguard bloklagan skan sayt yozuvisiz."""
import asyncio

import httpx
import pytest
from arq import Retry
from sqlalchemy import select

from sergak.collectors import netguard
from sergak_api import worker
from sergak_api.models import Attempt, DisclosureChange, Scan, Site

IPS = {"a.example.com": ["192.0.2.1"], "b.example.com": ["192.0.2.1"],
       "c.example.com": ["192.0.2.9"]}


class FakeLock:
    def __init__(self, store, name):
        self.store, self.name, self.owned = store, name, False

    async def acquire(self):
        if self.name in self.store.held:
            return False
        self.store.held.add(self.name)
        self.owned = True
        return True

    async def release(self):
        self.store.held.discard(self.name)
        self.store.released.append(self.name)


class FakeRedis:
    def __init__(self):
        self.held, self.released, self.locks = set(), [], []

    def lock(self, name, timeout=None, blocking=True):
        self.locks.append((name, timeout, blocking))
        return FakeLock(self, name)


@pytest.fixture
def ctx(settings, session_factory):
    return {"session_factory": session_factory, "settings": settings, "vantage": "Toshkent",
            "allowed_ports": frozenset({80, 443}), "redis": FakeRedis(), "job_try": 1,
            "resolve": lambda host: IPS.get(host.removeprefix("www."), [])}


def new_scan(client, url):
    return client.post("/scan", json={"url": url}).json()["scan_id"]


def test_job_passes_interval_and_records_network(client, ctx, fake_engine):
    sid = new_scan(client, "https://a.example.com")
    assert asyncio.run(worker.scan_job(ctx, sid)) == "done"
    [kw] = fake_engine.kwargs
    assert kw["min_interval"] == ctx["settings"].per_host_min_interval == 1.0
    assert kw["network"] == {"worker_max_jobs": 4, "host_lock": True, "ip_lock": True}
    names = [n for n, _, _ in ctx["redis"].locks]
    assert names == ["sergak:host-lock:a.example.com", "sergak:host-lock:ip:192.0.2.1"]
    assert all(t == worker.WorkerSettings.job_timeout + 60 and b is False
               for _, t, b in ctx["redis"].locks)
    assert ctx["redis"].released == names and not ctx["redis"].held


def test_one_scan_per_host_at_a_time(client, ctx, settings, session_factory):
    sid = new_scan(client, "https://www.a.example.com")
    ctx["redis"].held.add("sergak:host-lock:a.example.com")      # boshqa skan ishlayapti
    with pytest.raises(Retry) as e:
        asyncio.run(worker.scan_job(ctx, sid))
    assert e.value.defer_score == settings.host_lock_defer_seconds * 1000
    with session_factory() as s:
        assert s.get(Scan, sid).status == "queued"                # hali kutmoqda


def test_lock_wait_exhausted_marks_failed(client, ctx, settings, session_factory):
    sid = new_scan(client, "https://a.example.com")
    ctx["redis"].held.add("sergak:host-lock:a.example.com")
    ctx["job_try"] = settings.host_lock_max_tries
    assert asyncio.run(worker.scan_job(ctx, sid)) == "failed"
    with session_factory() as s:
        scan = s.get(Scan, sid)
        assert scan.status == "failed" and scan.error.startswith("host_lock")
        assert s.scalars(select(Attempt)).one().error_type == "host_lock"


def test_lock_released_after_failed_scan(client, ctx, fake_engine):
    fake_engine.behaviors["https://a.example.com"] = httpx.ConnectError("reset")
    sid = new_scan(client, "https://a.example.com")
    assert asyncio.run(worker.scan_job(ctx, sid)) == "failed"
    assert not ctx["redis"].held


def test_already_processed_scan_does_not_lock(client, ctx, run_jobs):
    sid = new_scan(client, "https://a.example.com")
    run_jobs()                                                   # allaqachon bajarilgan
    assert asyncio.run(worker.scan_job(ctx, sid)) is None
    assert ctx["redis"].locks == []


def test_worker_settings_concurrency(monkeypatch):
    from sergak_api.config import Settings
    s = Settings(worker_max_jobs=2, per_host_min_interval=2.5)
    assert (s.worker_max_jobs, s.per_host_min_interval) == (2, 2.5)
    assert worker.WorkerSettings.max_jobs == Settings().worker_max_jobs


def test_hosts_on_same_ip_are_not_scanned_together(client, ctx, settings, session_factory):
    sid = new_scan(client, "https://b.example.com")
    ctx["redis"].held.add("sergak:host-lock:ip:192.0.2.1")      # a.example.com skanlanmoqda
    with pytest.raises(Retry) as e:
        asyncio.run(worker.scan_job(ctx, sid))
    assert e.value.defer_score == settings.host_lock_defer_seconds * 1000
    # host lock'i olingan edi — qaytarildi, boshqa lock'lar ushlab qolinmadi
    assert ctx["redis"].held == {"sergak:host-lock:ip:192.0.2.1"}
    with session_factory() as s:
        assert s.get(Scan, sid).status == "queued"
    other = new_scan(client, "https://c.example.com")            # boshqa IP — kutmaydi
    assert asyncio.run(worker.scan_job(ctx, other)) == "done"


def test_unresolvable_host_takes_only_host_lock(client, ctx):
    sid = new_scan(client, "https://nomalum.example.com")
    assert asyncio.run(worker.scan_job(ctx, sid)) == "done"
    assert [n for n, _, _ in ctx["redis"].locks] == ["sergak:host-lock:nomalum.example.com"]


def reset_error():
    try:
        raise ConnectionResetError(104, "Connection reset by peer")
    except ConnectionResetError as cause:
        try:
            raise httpx.ConnectError("[Errno 104] Connection reset by peer") from cause
        except httpx.ConnectError as e:
            return e


def test_transient_failure_requeued_once_after_delay(client, ctx, settings, session_factory,
                                                     fake_engine):
    fake_engine.behaviors["https://a.example.com"] = reset_error()
    sid = new_scan(client, "https://a.example.com")
    with pytest.raises(Retry) as e:
        asyncio.run(worker.scan_job(ctx, sid))
    assert e.value.defer_score == settings.transient_retry_delay_seconds * 1000 == 60_000
    assert not ctx["redis"].held                                  # lock'lar qaytarildi
    with session_factory() as s:
        scan = s.get(Scan, sid)
        assert scan.status == "queued" and scan.started_at is None
        assert "60 s dan keyin qayta urinish" in scan.error
        [a] = s.scalars(select(Attempt)).all()
        assert (a.result, a.error_type) == ("failed", "ConnectError")
    # ikkinchi urinish ham yiqiladi -> yakuniy failed, qayta navbat yo'q
    ctx["job_try"] = 2
    assert asyncio.run(worker.scan_job(ctx, sid)) == "failed"
    with session_factory() as s:
        assert s.get(Scan, sid).status == "failed"
        assert [x.result for x in s.scalars(select(Attempt))] == ["failed", "failed"]
    assert len(fake_engine.calls) == 2


def test_transient_failure_then_success(client, ctx, session_factory, fake_engine):
    fake_engine.behaviors["https://a.example.com"] = reset_error()
    sid = new_scan(client, "https://a.example.com")
    with pytest.raises(Retry):
        asyncio.run(worker.scan_job(ctx, sid))
    del fake_engine.behaviors["https://a.example.com"]
    assert asyncio.run(worker.scan_job(ctx, sid)) == "done"
    with session_factory() as s:
        assert [x.result for x in s.scalars(select(Attempt))] == ["failed", "complete"]


def test_non_transient_failure_not_requeued(client, ctx, session_factory, fake_engine):
    fake_engine.behaviors["https://a.example.com"] = RuntimeError("redirect'lar soni 5 dan oshdi")
    sid = new_scan(client, "https://a.example.com")
    assert asyncio.run(worker.scan_job(ctx, sid)) == "failed"


@pytest.mark.parametrize("err", [
    netguard.BlockedTarget("ichki tarmoq manzili bloklandi: 127.1 -> 127.0.0.1"),
    netguard.BlockedTarget("DNS topilmadi: yoq.example.com"),
])
def test_netguard_block_leaves_no_site(client, ctx, session_factory, fake_engine, err):
    fake_engine.behaviors["http://127.1.example.com"] = err
    sid = new_scan(client, "http://127.1.example.com")
    assert asyncio.run(worker.scan_job(ctx, sid)) == "failed"
    with session_factory() as s:
        scan = s.get(Scan, sid)
        assert scan.site_id is None and scan.status == "failed"
        assert s.scalars(select(Site)).all() == []
        assert s.scalars(select(DisclosureChange)).all() == []
        [a] = s.scalars(select(Attempt)).all()                    # urinish qoladi
        assert (a.result, a.error_type) == ("failed", "BlockedTarget")
    d = client.get(f"/scan/{sid}").json()                         # natija ko'rinadi
    assert d["status"] == "failed" and "BlockedTarget" in d["error"]


def test_netguard_block_keeps_site_with_other_scans(client, ctx, session_factory, fake_engine,
                                                    run_jobs):
    first = new_scan(client, "https://a.example.com")
    run_jobs()
    with session_factory() as s:                                  # cooldown o'tdi
        s.get(Scan, first).created_at = s.get(Scan, first).created_at.replace(year=2020)
        s.commit()
    fake_engine.behaviors["https://a.example.com"] = netguard.BlockedTarget("DNS topilmadi")
    sid = new_scan(client, "https://a.example.com")
    assert asyncio.run(worker.scan_job(ctx, sid)) == "failed"
    with session_factory() as s:
        assert s.get(Scan, sid).site_id is None
        assert s.get(Scan, first).site.domain == "a.example.com"


def test_port_policy_failure_keeps_site(client, ctx, session_factory, fake_engine):
    fake_engine.behaviors["https://a.example.com"] = netguard.PortPolicyViolation("port_policy: x")
    sid = new_scan(client, "https://a.example.com")
    assert asyncio.run(worker.scan_job(ctx, sid)) == "failed"
    with session_factory() as s:
        assert s.get(Scan, sid).site.domain == "a.example.com"
