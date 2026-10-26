"""Bir host'ga so'rovlar sur'atini cheklash.

per_host_min_interval — bir host'ga ketma-ket ikki ulanish orasidagi minimal
vaqt (standart 1.0 s). Oraliq oldingi ulanish TUGAGAN paytdan o'lchanadi:
shuning uchun qayta urinish oldidan kutish ham (masalan, timeout'dan keyin)
shu oraliqdan kam bo'lmaydi. HTTP so'rovlari (tekshiruvsiz qayta so'rov
ham), TLS handshake va AIA yuklash shunga bo'ysunadi; DNS so'rovlari saytga
emas, resolver'ga ketgani uchun cheklanmaydi.

Cheklovchi bitta skan (bitta jarayon) ichida ishlaydi. Turli jarayonlar
(worker'ning parallel job'lari) orasida bir host'ga bir vaqtda faqat bitta
skan — sergak-api worker'idagi Redis lock bilan.

IP bo'yicha ham (resolver berilsa): host'ning resolve qilingan IP manzillari
ham kalit — bitta IP'dagi turli host'larga (masalan, redirect'dan keyingi
www.) ulanishlar ham shu oraliqqa bo'ysunadi. Resolve natijasi host bo'yicha
keshlanadi; resolve xatosi skanni to'xtatmaydi (faqat host kaliti qoladi —
DNS xatosini netguard alohida aniqlaydi).

Soat almashtiriladigan (testlar haqiqiy kutishsiz, soxta soat bilan).
"""
from __future__ import annotations

import socket
import time

DEFAULT_MIN_INTERVAL = 1.0


class SystemClock:
    def monotonic(self) -> float:
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


DEFAULT_CLOCK = SystemClock()        # testlarda soxta soat bilan almashtiriladi


def resolve_ips(host: str) -> list[str]:
    """Host'ning IP manzillari (saralangan). Xato bo'lsa — bo'sh ro'yxat."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except Exception:  # noqa: BLE001  resolve xatosi sur'at kalitiga ta'sir qilmaydi
        return []
    return sorted({info[4][0] for info in infos})


class HostRateLimiter:
    def __init__(self, min_interval: float = DEFAULT_MIN_INTERVAL, clock=None,
                 resolver=None):
        """resolver(host) -> IP'lar ro'yxati; None — faqat host kaliti."""
        if min_interval < 0:
            raise ValueError("per_host_min_interval manfiy bo'lishi mumkin emas")
        self.min_interval = float(min_interval)
        self.clock = clock or DEFAULT_CLOCK
        self.resolver = resolver
        self._last: dict[str, float] = {}
        self._ips: dict[str, list[str]] = {}
        self.waited: dict[str, float] = {}         # host -> jami kutilgan vaqt

    @staticmethod
    def key(host: str) -> str:
        return (host or "").lower().rstrip(".")

    def keys(self, host: str) -> list[str]:
        """Sur'at kalitlari: host va (resolver bo'lsa) uning IP manzillari."""
        k = self.key(host)
        if self.resolver is None or not k:
            return [k]
        if k not in self._ips:
            self._ips[k] = list(self.resolver(k))
        return [k, *(f"ip:{ip}" for ip in self._ips[k])]

    def before(self, host: str) -> None:
        """Ulanishdan oldin: zarur bo'lsa kutadi (eng kech ulanish bo'yicha)."""
        keys = self.keys(host)
        lasts = [self._last[k] for k in keys if k in self._last]
        if lasts:
            delay = max(lasts) + self.min_interval - self.clock.monotonic()
            if delay > 0:
                self.clock.sleep(delay)
                self.waited[keys[0]] = self.waited.get(keys[0], 0.0) + delay
        now = self.clock.monotonic()
        for k in keys:
            self._last[k] = now

    def after(self, host: str) -> None:
        """Ulanish tugagach (muvaffaqiyatli yoki xato bilan)."""
        now = self.clock.monotonic()
        for k in self.keys(host):
            self._last[k] = now
