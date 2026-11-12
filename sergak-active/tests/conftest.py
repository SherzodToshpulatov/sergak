"""sergak-active testlari tarmoqqa chiqmaydi: har qanday tashqi ulanish, DNS
so'rovi yoki UDP yuborish testni yiqitadi (yadrodagi tests/conftest.py kabi).
DNS — faqat soxta resolver orqali."""
import ipaddress
import socket

import pytest


def _is_local(host) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(what):
        raise RuntimeError(f"test tarmoqqa chiqishga urindi: {what}")

    real_connect, real_sendto = socket.socket.connect, socket.socket.sendto

    def connect(self, addr):
        if isinstance(addr, tuple) and not _is_local(addr[0]):
            refuse(addr)
        return real_connect(self, addr)

    def sendto(self, data, *args):
        if isinstance(args[-1], tuple) and not _is_local(args[-1][0]):
            refuse(args[-1])
        return real_sendto(self, data, *args)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect)
    monkeypatch.setattr(socket.socket, "sendto", sendto)
    real_getaddrinfo = socket.getaddrinfo

    def getaddrinfo(host, *a, **k):
        # Faqat loopback IP-literal (localhost'dagi sinov serveri): bu DNS so'rovi emas.
        # Har qanday host NOMI (hatto "localhost") — DNS: test yiqiladi.
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except (ValueError, TypeError):
            loopback = False
        if not loopback:
            refuse(f"DNS {host}")
        return real_getaddrinfo(host, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket, "gethostbyname", lambda host: refuse(f"DNS {host}"))


class FakeResolver:
    """Soxta resolver: host -> manzillar ro'yxati yoki Exception. Chaqiruvlar yoziladi."""

    def __init__(self, answers=None):
        self.answers = dict(answers or {})
        self.calls = []

    def __call__(self, host):
        self.calls.append(host)
        answer = self.answers.get(host, [])
        if isinstance(answer, Exception):
            raise answer
        return list(answer)


@pytest.fixture
def resolver():
    return FakeResolver({"example.uz": ["93.184.216.34"], "www.example.uz": ["93.184.216.35"],
                         "a.example.uz": ["93.184.216.36", "2606:2800:220:1::1"]})


class FakeClock:
    """Soxta soat: sleep() vaqtni suradi va yoziladi — testlar haqiqiy kutmaydi."""

    def __init__(self):
        self.t = 1000.0
        self.sleeps = []

    def monotonic(self):
        return self.t

    def sleep(self, seconds):
        self.sleeps.append(round(seconds, 6))
        self.t += seconds


class FakeConnector:
    """Soxta connector: tarmoqqa chiqmaydi. script — navbat bilan beriladigan
    javoblar: RawResponse, Exception (ko'tariladi) yoki callable(call) -> RawResponse.
    Navbat tugasa — default (200). Har chaqiruv calls ga yoziladi."""

    def __init__(self, script=(), clock=None, took=0.0):
        self.script = list(script)
        self.calls = []
        self.clock, self.took = clock, took

    def __call__(self, **call):
        from sergak_active.transport import RawResponse
        self.calls.append(call)
        if self.clock is not None:
            self.clock.t += self.took                      # so'rov "davom etgan" vaqt
        item = self.script.pop(0) if self.script else RawResponse(200, [], b"ok")
        if callable(item) and not isinstance(item, BaseException):
            item = item(call)
        if isinstance(item, BaseException):
            raise item
        return item


@pytest.fixture
def clock():
    return FakeClock()


GOOD_HEADERS = [("Content-Security-Policy", "default-src 'self'"),
                ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
                ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "strict-origin-when-cross-origin")]


def without(headers, *names):
    drop = {n.lower() for n in names}
    return [(k, v) for k, v in headers if k.lower() not in drop]


class Site:
    """Soxta sayt (connector): (scheme, host) -> RawResponse | Exception.
    Topilmagan variant — ConnectionRefusedError. Tarmoqqa chiqmaydi."""

    def __init__(self, routes, clock=None):
        self.routes = dict(routes)
        self.calls = []
        self.clock = clock

    def __call__(self, **call):
        self.calls.append(call)
        item = self.routes.get((call["scheme"], call["host"]), ConnectionRefusedError("refused"))
        if isinstance(item, BaseException):
            raise item
        return item
