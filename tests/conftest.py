"""Testlar tarmoqqa chiqmaydi: research rejimidagi canary tekshiruvi standart
holda muvaffaqiyatli soxta natija qaytaradi. Canary testlari (test_canary.py)
buni o'zi almashtiradi."""
import pytest


@pytest.fixture(autouse=True)
def offline_canaries(monkeypatch):
    from sergak import research
    monkeypatch.setattr(research, "probe", lambda host: {
        "host": host, "ok": True, "reason": None, "issuer": "CN=Test CA", "verified": True})


@pytest.fixture(autouse=True)
def isolated_research_paths(tmp_path, monkeypatch):
    """Research hovuzi va urinishlar jurnalining standart yo'llari test vaqtida
    vaqtinchalik papkaga — testlar repo ichida research/ yaratmasligi uchun."""
    from sergak import research
    monkeypatch.setattr(research, "DEFAULT_POOL", tmp_path / "research" / "pool.jsonl")
    monkeypatch.setattr(research, "DEFAULT_ATTEMPTS", tmp_path / "research" / "attempts.jsonl")


# --- Tarmoqsiz testlar -------------------------------------------------------

def _is_local(host) -> bool:
    import ipaddress
    if host in ("localhost", "", None):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Har qanday tashqi ulanish, DNS so'rovi yoki UDP yuborish testni yiqitadi.
    Testlar faqat qo'lda yaratilgan dalil, soxta resolver va MockTransport bilan
    ishlaydi; bu himoya CI'da ham, lokal muhitda ham shuni kafolatlaydi."""
    import socket

    def refuse(what):
        raise RuntimeError(f"test tarmoqqa chiqishga urindi: {what}")

    real_connect, real_connect_ex = socket.socket.connect, socket.socket.connect_ex
    real_sendto, real_getaddrinfo = socket.socket.sendto, socket.getaddrinfo

    def connect(self, addr):
        if isinstance(addr, tuple) and not _is_local(addr[0]):
            refuse(addr)
        return real_connect(self, addr)

    def connect_ex(self, addr):
        if isinstance(addr, tuple) and not _is_local(addr[0]):
            refuse(addr)
        return real_connect_ex(self, addr)

    def sendto(self, data, *args):
        addr = args[-1]
        if isinstance(addr, tuple) and not _is_local(addr[0]):
            refuse(addr)
        return real_sendto(self, data, *args)

    def getaddrinfo(host, *args, **kwargs):
        if not _is_local(host) and not _is_ip(host):
            refuse(f"DNS {host}")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket.socket, "sendto", sendto)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


def _is_ip(host) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host)
        return True
    except (ValueError, TypeError):
        return False


# --- Soxta soat: sur'at cheklovi haqiqiy kutishsiz ----------------------------

class FakeClock:
    """monotonic() — soxta vaqt; sleep() — vaqtni suradi va kutishlarni yozadi."""

    def __init__(self):
        self.now = 1000.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture(autouse=True)
def fake_clock(monkeypatch):
    from sergak.collectors import ratelimit
    clock = FakeClock()
    monkeypatch.setattr(ratelimit, "DEFAULT_CLOCK", clock)
    return clock
