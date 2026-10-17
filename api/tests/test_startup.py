"""Ishga tushishdagi passivlik tekshiruvi: API va worker."""
import asyncio

import pytest
from fastapi.testclient import TestClient

from sergak import registry
from sergak.checks.base import Check, Phase
from sergak.engine import PolicyViolation
from sergak_api import worker
from sergak_api.app import create_app


class FakeActive(Check):
    check_id, name, phase = "fake_active", "Aktiv", Phase.ACTIVE

    def run(self, evidence):
        return self.finding(present=True, quality=1)


@pytest.fixture
def active_plugin(monkeypatch):
    monkeypatch.setitem(registry._REGISTRY, "fake_active", FakeActive)


def test_api_refuses_to_start_with_active_check(settings, session_factory, queue, active_plugin):
    with pytest.raises(PolicyViolation):
        with TestClient(create_app(settings, session_factory, queue)):
            pass


def test_api_requires_ip_hash_key(settings, session_factory, queue):
    with pytest.raises(RuntimeError, match="IP_HASH_KEY"):
        with TestClient(create_app(settings.model_copy(update={"ip_hash_key": ""}),
                                   session_factory, queue)):
            pass


def test_api_starts_when_passive(client):
    assert client.get("/health").status_code == 200


def test_worker_refuses_to_start_with_active_check(active_plugin):
    with pytest.raises(PolicyViolation):
        asyncio.run(worker.startup({}))


def test_worker_requires_vantage(monkeypatch):
    from sergak_api.config import Settings
    monkeypatch.setattr(worker, "get_settings", lambda: Settings(vantage="  "))
    with pytest.raises(RuntimeError, match="VANTAGE"):
        asyncio.run(worker.startup({}))


def test_worker_settings():
    from sergak_api.config import get_settings
    # max_tries — faqat host lock band bo'lganda qayta navbat (skanning o'zi takrorlanmaydi)
    assert worker.WorkerSettings.max_tries == get_settings().host_lock_max_tries
    assert worker.WorkerSettings.max_jobs == get_settings().worker_max_jobs
    assert worker.scan_job in worker.WorkerSettings.functions
