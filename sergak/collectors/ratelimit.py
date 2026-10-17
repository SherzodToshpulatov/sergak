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

Soat almashtiriladigan (testlar haqiqiy kutishsiz, soxta soat bilan).
"""
from __future__ import annotations

import time

DEFAULT_MIN_INTERVAL = 1.0


class SystemClock:
    def monotonic(self) -> float:
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


DEFAULT_CLOCK = SystemClock()        # testlarda soxta soat bilan almashtiriladi


class HostRateLimiter:
    def __init__(self, min_interval: float = DEFAULT_MIN_INTERVAL, clock=None):
        if min_interval < 0:
            raise ValueError("per_host_min_interval manfiy bo'lishi mumkin emas")
        self.min_interval = float(min_interval)
        self.clock = clock or DEFAULT_CLOCK
        self._last: dict[str, float] = {}
        self.waited: dict[str, float] = {}         # host -> jami kutilgan vaqt

    @staticmethod
    def key(host: str) -> str:
        return (host or "").lower().rstrip(".")

    def before(self, host: str) -> None:
        """Ulanishdan oldin: zarur bo'lsa kutadi."""
        k = self.key(host)
        last = self._last.get(k)
        if last is not None:
            delay = last + self.min_interval - self.clock.monotonic()
            if delay > 0:
                self.clock.sleep(delay)
                self.waited[k] = self.waited.get(k, 0.0) + delay
        self._last[k] = self.clock.monotonic()

    def after(self, host: str) -> None:
        """Ulanish tugagach (muvaffaqiyatli yoki xato bilan)."""
        self._last[self.key(host)] = self.clock.monotonic()
