"""Skan navbati: prod — arq (Redis), testlar — xotira."""
from __future__ import annotations


class ArqQueue:
    def __init__(self, redis_url: str):
        self.redis_url = redis_url
        self._pool = None

    async def enqueue(self, scan_id: str) -> None:
        if self._pool is None:
            from arq import create_pool
            from arq.connections import RedisSettings
            self._pool = await create_pool(RedisSettings.from_dsn(self.redis_url))
        await self._pool.enqueue_job("scan_job", scan_id, _job_id=scan_id)

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.aclose()


class MemoryQueue:
    """Testlar uchun: navbatga qo'yilgan id'lar ro'yxati."""
    def __init__(self):
        self.jobs: list[str] = []

    async def enqueue(self, scan_id: str) -> None:
        self.jobs.append(scan_id)

    async def close(self) -> None:
        pass
