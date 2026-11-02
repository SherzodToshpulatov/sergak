"""API testlari: tarmoqsiz. SQLite (xotira), xotira navbati, soxta Engine."""
import ipaddress
import socket
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from sergak.engine import Engine
from sergak.evidence import Evidence
from sergak_api import worker
from sergak_api.app import create_app
from sergak_api.config import Settings
from sergak_api.db import make_session_factory
from sergak_api.models import Base
from sergak_api.queue import MemoryQueue

KEY = "test-ip-hash-key"

TLS = {"host": "x", "port": 443, "verified": True, "verify_code": None,
       "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "issuer": "CN=R11",
       "self_signed": False, "interception_suspected": False}
DNS = {"host": "x", "domain": "x", "reliable": True,
       "spf": {"status": "ok", "records": ["v=spf1 -all"]}, "spf_includes": {},
       "dmarc": {"status": "ok", "records": ["v=DMARC1; p=reject"], "domain": "x"},
       "caa": {"status": "none", "records": [], "domain": None}}


def make_report(url, headers=(), *, tls=TLS, dns=DNS, status=200, vantage="Toshkent",
                at="2026-10-17T10:00:00+00:00"):
    return Engine().analyze(Evidence(url, url, status, list(headers), tls=tls, dns=dns,
                                     vantage=vantage, collected_at=at))


class FakeEngine:
    """Yadroning soxta Engine'i: tarmoqqa chiqmaydi. behaviors: url -> Exception |
    "incomplete" | headers ro'yxati."""
    behaviors: dict = {}
    calls: list = []
    ports: list = []                       # har bir chaqiruvdagi allowed_ports
    kwargs: list = []                      # har bir chaqiruvdagi qo'shimcha argumentlar

    def scan(self, url, *, block_private=True, vantage="", allowed_ports=None, **kw):
        FakeEngine.calls.append((url, block_private, vantage))
        FakeEngine.ports.append(allowed_ports)
        FakeEngine.kwargs.append(kw)
        b = FakeEngine.behaviors.get(url, [("Strict-Transport-Security", "max-age=31536000")])
        if isinstance(b, Exception):
            raise b
        if b == "incomplete":
            return make_report(url, tls=None, vantage=vantage)
        return make_report(url, b, vantage=vantage)


@pytest.fixture(autouse=True)
def fake_engine(monkeypatch):
    FakeEngine.behaviors, FakeEngine.calls, FakeEngine.ports = {}, [], []
    FakeEngine.kwargs = []
    monkeypatch.setattr(worker, "make_engine", FakeEngine)
    return FakeEngine


@pytest.fixture
def settings():
    return Settings(database_url="sqlite://", ip_hash_key=KEY, rate_limit_per_hour=3,
                    domain_cooldown_minutes=60, cors_origins=["http://localhost:5173"],
                    vantage="Toshkent", min_anonymized_per_group=5,
                    stats_cache_seconds=0)   # testlar ma'lumotni o'zgartiradi; kesh — test_stats_cache.py


@pytest.fixture
def session_factory(settings):
    sf = make_session_factory(settings.database_url)
    Base.metadata.create_all(sf.kw["bind"])
    return sf


@pytest.fixture
def queue():
    return MemoryQueue()


@pytest.fixture
def client(settings, session_factory, queue):
    with TestClient(create_app(settings, session_factory, queue)) as c:
        yield c


@pytest.fixture
def run_jobs(session_factory, queue):
    def run():
        done = []
        while queue.jobs:
            done.append(worker.run_scan(session_factory, queue.jobs.pop(0), "Toshkent"))
        return done
    return run


def utc(*args):
    return datetime(*args, tzinfo=timezone.utc)


# --- Tarmoqsiz testlar -------------------------------------------------------

def _local(host) -> bool:
    if host in ("localhost", "", None, "testserver"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Tashqi ulanish, DNS so'rovi, UDP yuborish — test yiqiladi. Loopback
    (masalan, CI'dagi Postgres service) ruxsat etilgan."""
    real_connect, real_sendto, real_gai = (socket.socket.connect, socket.socket.sendto,
                                           socket.getaddrinfo)

    def refuse(what):
        raise RuntimeError(f"test tarmoqqa chiqishga urindi: {what}")

    def connect(self, addr):
        if isinstance(addr, tuple) and not _local(addr[0]):
            refuse(addr)
        return real_connect(self, addr)

    def sendto(self, data, *args):
        if isinstance(args[-1], tuple) and not _local(args[-1][0]):
            refuse(args[-1])
        return real_sendto(self, data, *args)

    def getaddrinfo(host, *a, **kw):
        if not _local(host):
            try:
                ipaddress.ip_address(host)
            except (ValueError, TypeError):
                refuse(f"DNS {host}")
        return real_gai(host, *a, **kw)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "sendto", sendto)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


@pytest.fixture(autouse=True)
def fake_clock(monkeypatch):
    """Sur'at cheklovi testlarda haqiqiy kutishsiz (soxta soat)."""
    from sergak.collectors import ratelimit

    class Clock:
        now = 1000.0
        sleeps: list = []

        def monotonic(self):
            return self.now

        def sleep(self, s):
            self.sleeps.append(s)
            self.now += s
    clock = Clock()
    clock.sleeps = []
    monkeypatch.setattr(ratelimit, "DEFAULT_CLOCK", clock)
    return clock
