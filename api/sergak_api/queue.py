"""Skan navbati: prod — arq (Redis), testlar — xotira."""
from __future__ import annotations

from arq.connections import RedisSettings


def redis_settings(settings) -> RedisSettings:
    """API va worker uchun bir xil: rediss:// — TLS; redis_tls_verify=false bo'lsa
    (Heroku Key-Value Store, o'z-o'zidan imzolangan sertifikat) sertifikat tekshirilmaydi."""
    rs = RedisSettings.from_dsn(settings.redis_url)
    if rs.ssl and not settings.redis_tls_verify:
        rs.ssl_cert_reqs = "none"
        rs.ssl_check_hostname = False
    return rs


class ArqQueue:
    def __init__(self, settings: RedisSettings):
        self.redis_settings = settings
        self._pool = None

    async def enqueue(self, scan_id: str) -> None:
        if self._pool is None:
            from arq import create_pool
            self._pool = await create_pool(self.redis_settings)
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
