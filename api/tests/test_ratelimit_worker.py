"""Worker sur'ati: bir host'ga bir vaqtda bitta skan (lock), oraliq yadroga uzatiladi."""
import asyncio

import httpx
import pytest
from arq import Retry
from sqlalchemy import select

from sergak_api import worker
from sergak_api.models import Attempt, Scan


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
            "allowed_ports": frozenset({80, 443}), "redis": FakeRedis(), "job_try": 1}


def new_scan(client, url):
    return client.post("/scan", json={"url": url}).json()["scan_id"]


def test_job_passes_interval_and_records_network(client, ctx, fake_engine):
    sid = new_scan(client, "https://a.example.com")
    assert asyncio.run(worker.scan_job(ctx, sid)) == "done"
    [kw] = fake_engine.kwargs
    assert kw["min_interval"] == ctx["settings"].per_host_min_interval == 1.0
    assert kw["network"] == {"worker_max_jobs": 4, "host_lock": True}
    name, timeout, blocking = ctx["redis"].locks[0]
    assert name == "sergak:host-lock:a.example.com" and blocking is False
    assert timeout == worker.WorkerSettings.job_timeout + 60
    assert ctx["redis"].released == [name] and not ctx["redis"].held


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
    fake_engine.behaviors["https://a.example.com/"] = httpx.ConnectError("reset")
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
