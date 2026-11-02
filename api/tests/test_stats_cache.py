"""GET /stats: 60 s xotira keshi (pool, by_sector, rules_version) va Cache-Control."""
import threading

import pytest
from fastapi.testclient import TestClient

from sergak_api import app as app_module
from sergak_api.app import create_app
from sergak_api.cache import TTLCache
from sergak_api.config import Settings
from sergak_api.stats_service import build_stats

from test_stats_api import add


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def counted(monkeypatch):
    """build_stats chaqiruvlari soni (DB agregatsiyasi)."""
    calls = []
    real = app_module.build_stats

    def wrapped(*a, **kw):
        calls.append((a[1], a[2], kw.get("rules_version")))
        return real(*a, **kw)
    monkeypatch.setattr(app_module, "build_stats", wrapped)
    return calls


@pytest.fixture
def cached(settings, session_factory, queue, counted, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(app_module, "TTLCache", lambda ttl: TTLCache(ttl, clock=clock))
    s = settings.model_copy(update={"stats_cache_seconds": 60})
    with TestClient(create_app(s, session_factory, queue)) as c:
        yield c, clock


def test_default_is_60_seconds():
    assert Settings.model_fields["stats_cache_seconds"].default == 60


def test_cached_for_60s_per_key(cached, counted, session_factory):
    c, clock = cached
    with session_factory() as s:
        add(s, "a.uz", pool="public")
        s.commit()
    r1 = c.get("/stats", params={"pool": "public"})
    assert r1.status_code == 200
    assert r1.headers["cache-control"] == "public, max-age=60"
    with session_factory() as s:                       # yangi skan — 60 s ichida ko'rinmaydi
        add(s, "b.uz", pool="public")
        s.commit()
    clock.t += 59
    r2 = c.get("/stats", params={"pool": "public"})
    assert r2.json() == r1.json() and len(counted) == 1
    # boshqa kalitlar — alohida
    c.get("/stats", params={"pool": "research"})
    c.get("/stats", params={"pool": "public", "by_sector": 1})
    c.get("/stats", params={"pool": "public", "rules_version": "rules-v2.2"})
    assert len(counted) == 4
    clock.t += 1.5                                     # 60 s o'tdi — qayta hisoblanadi
    r3 = c.get("/stats", params={"pool": "public"})
    assert len(counted) == 5
    assert r3.json() != r1.json()


def test_format_unchanged(cached, session_factory):
    """Keshdan javob — build_stats natijasi bilan bir xil (birinchi va ikkinchi so'rov)."""
    c, _ = cached
    with session_factory() as s:
        for i in range(3):
            add(s, f"s{i}.uz", pool="public", sector="bank")
        s.commit()
        expected = build_stats(s, "public", True, 5)
    import json
    expected = json.loads(json.dumps(expected))
    first = c.get("/stats", params={"pool": "public", "by_sector": 1})
    second = c.get("/stats", params={"pool": "public", "by_sector": 1})
    assert first.json() == expected == second.json()
    assert first.headers["content-type"] == "application/json"


def test_errors_not_cached_and_no_cache_control(cached, counted):
    c, _ = cached
    r = c.get("/stats", params={"pool": "x"})
    assert r.status_code == 422 and "cache-control" not in r.headers
    r = c.get("/stats", params={"pool": "public", "rules_version": "bad"})
    assert r.status_code == 422 and counted == []


def test_cors_vary_origin_with_public_cache(cached):
    """public kesh + CORS: javob Origin'ga qarab farq qiladi — Vary: Origin bo'lishi shart."""
    c, _ = cached
    r = c.get("/stats", params={"pool": "public"}, headers={"Origin": "http://localhost:5173"})
    assert r.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "origin" in r.headers.get("vary", "").lower()
    assert r.headers["cache-control"] == "public, max-age=60"


def test_disabled_cache(client, counted):
    client.get("/stats", params={"pool": "public"})
    r = client.get("/stats", params={"pool": "public"})
    assert len(counted) == 2 and r.headers["cache-control"] == "no-cache"


def test_ttlcache_concurrent_compute_once():
    cache = TTLCache(60)
    calls, started = [], threading.Event()

    def compute():
        calls.append(1)
        started.wait(0.05)
        return {"x": 1}
    threads = [threading.Thread(target=cache.get_or_compute, args=("k", compute)) for _ in range(8)]
    for t in threads:
        t.start()
    started.set()
    for t in threads:
        t.join()
    assert len(calls) == 1


def test_ttlcache_exception_not_cached():
    cache, n = TTLCache(60), []

    def boom():
        n.append(1)
        raise RuntimeError("db")
    for _ in range(2):
        with pytest.raises(RuntimeError):
            cache.get_or_compute("k", boom)
    assert len(n) == 2
