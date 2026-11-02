"""Jarayon xotirasidagi qisqa muddatli kesh (GET /stats).

/stats har so'rovda DB'dan barcha mos skanlarni o'qib agregatsiya qiladi; natija
kalit (pool, by_sector, rules_version) bo'yicha `ttl` soniya saqlanadi. Web —
bitta uvicorn jarayoni (serve-all), shuning uchun Redis shart emas; bir nechta
jarayonda har biri o'z keshini tutadi (natija ko'pi bilan `ttl` eskiradi).
Endpoint sinxron (threadpool'da) — hisoblash qulf ostida: muddat tugaganda bir
vaqtdagi so'rovlar agregatsiyani bir marta bajaradi.
"""
from __future__ import annotations

import threading
import time


class TTLCache:
    def __init__(self, ttl: float, clock=time.monotonic):
        self.ttl, self.clock = ttl, clock
        self._data: dict = {}
        self._lock = threading.Lock()

    def get_or_compute(self, key, compute):
        if self.ttl <= 0:
            return compute()
        with self._lock:
            hit = self._data.get(key)
            now = self.clock()
            if hit is not None and now < hit[0]:
                return hit[1]
            value = compute()                 # xato bo'lsa keshlanmaydi
            self._data[key] = (self.clock() + self.ttl, value)
            return value

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
