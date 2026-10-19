"""arq worker: navbatdagi skanlarni bajaradi.

Har bir job — bitta urinish: natijasi (complete / incomplete / failed) attempts
jadvaliga yoziladi. Avtomatik qayta skan yo'q (max_tries=1): vaqtinchalik
tarmoq xatolarida qayta urinishni yadroning o'zi bajaradi.

Sur'at: per_host_min_interval yadroga uzatiladi (HTTP, TLS, AIA); bir host'ga
(sayt kaliti, "www." siz) bir vaqtda faqat bitta skan — Redis lock; band
bo'lsa job host_lock_defer_seconds ga suriladi (arq Retry), host_lock_max_tries
dan keyin skan failed ("host_lock"). Umumiy parallellik — worker_max_jobs.

Port siyosati: worker yadroga allowed_ports (standart {80, 443}) beradi. Boshqa
portga redirect — skan to'xtaydi (failed, sabab "port_policy"); boshqa portdagi
AIA manzili — so'rov yuborilmaydi, tls_cert/hsts o'lchanmagan.
"""
from __future__ import annotations

import asyncio

from arq import Retry
from arq.connections import RedisSettings

from sergak.engine import Engine
from sergak.sitekey import site_key
from sergak_api.config import get_settings
from sergak_api.db import make_session_factory
from sergak_api.models import Attempt, Scan, utcnow
from sergak_api.passive import assert_passive


def make_engine() -> Engine:
    """Testlarda soxta Engine bilan almashtiriladi."""
    return Engine()


DEFAULT_PORTS = frozenset({80, 443})


def run_scan(session_factory, scan_id: str, vantage: str,
             allowed_ports=DEFAULT_PORTS, min_interval: float = 1.0,
             network: dict | None = None) -> str | None:
    """Skanni bajaradi va natijani yozadi; yakuniy holatni qaytaradi."""
    with session_factory() as s:
        scan = s.get(Scan, scan_id)
        if scan is None or scan.status != "queued":
            return None                          # takroriy job — e'tiborsiz
        scan.status, scan.started_at, scan.vantage = "running", utcnow(), vantage
        url = scan.url
        s.commit()

    try:
        report = make_engine().scan(url, block_private=True, vantage=vantage,
                                    allowed_ports=allowed_ports, min_interval=min_interval,
                                    network=network)
    except Exception as e:  # noqa: BLE001  xato yoziladi, worker to'xtamaydi
        reason = getattr(e, "reason", None)        # masalan, "port_policy"
        with session_factory() as s:
            scan = s.get(Scan, scan_id)
            scan.status, scan.finished_at = "failed", utcnow()
            scan.error = str(e) if reason else f"{type(e).__name__}: {e}"
            s.add(Attempt(scan_id=scan_id, result="failed",
                          error_type=reason or type(e).__name__,
                          error_message=str(e), vantage=vantage))
            s.commit()
        return "failed"

    d = report.to_dict()
    with session_factory() as s:
        scan = s.get(Scan, scan_id)
        scan.status, scan.finished_at = "done", utcnow()
        scan.report = d
        scan.engine_version, scan.schema_version = d["engine_version"], d["schema_version"]
        scan.rules_version = d["rules_version"]
        scan.valid, scan.complete = d["valid"], d["complete"]
        scan.http_tls_verified = d["http_tls_verified"]
        scan.collected_at = d["evidence"]["collected_at"]
        s.add(Attempt(scan_id=scan_id, result="complete" if report.complete else "incomplete",
                      not_measured=[f.check_id for f in report.not_measured], vantage=vantage))
        s.commit()
    return "done"


LOCK_PREFIX = "sergak:host-lock:"


def _scan_url(session_factory, scan_id: str) -> str | None:
    with session_factory() as s:
        scan = s.get(Scan, scan_id)
        return scan.url if scan is not None and scan.status == "queued" else None


def _fail(session_factory, scan_id: str, reason: str, message: str, vantage: str) -> None:
    with session_factory() as s:
        scan = s.get(Scan, scan_id)
        scan.status, scan.finished_at, scan.error = "failed", utcnow(), f"{reason}: {message}"
        s.add(Attempt(scan_id=scan_id, result="failed", error_type=reason,
                      error_message=message, vantage=vantage))
        s.commit()


async def scan_job(ctx, scan_id: str) -> str | None:
    sf, settings = ctx["session_factory"], ctx["settings"]
    url = await asyncio.to_thread(_scan_url, sf, scan_id)
    if url is None:
        return None
    key = site_key(url)
    lock = ctx["redis"].lock(LOCK_PREFIX + key, timeout=WorkerSettings.job_timeout + 60,
                             blocking=False)
    if not await lock.acquire():
        # Bir host'ga bir vaqtda faqat bitta skan: keyinroq qayta urinish.
        if ctx.get("job_try", 1) >= settings.host_lock_max_tries:
            await asyncio.to_thread(_fail, sf, scan_id, "host_lock",
                                    f"{key} uchun boshqa skan tugashini kutish muddati tugadi",
                                    ctx["vantage"])
            return "failed"
        raise Retry(defer=settings.host_lock_defer_seconds)
    try:
        network = {"worker_max_jobs": settings.worker_max_jobs, "host_lock": True}
        return await asyncio.to_thread(run_scan, sf, scan_id, ctx["vantage"],
                                       ctx["allowed_ports"], settings.per_host_min_interval,
                                       network)
    finally:
        try:
            await lock.release()
        except Exception:  # noqa: BLE001  lock muddati tugagan bo'lishi mumkin
            pass


async def startup(ctx) -> None:
    assert_passive()
    settings = get_settings()
    if not settings.vantage.strip():
        raise RuntimeError("SERGAK_API_VANTAGE berilmagan: skan joyi majburiy")
    ctx["session_factory"] = make_session_factory(settings.database_url)
    ctx["vantage"] = settings.vantage.strip()
    ctx["allowed_ports"] = frozenset(settings.allowed_ports)
    ctx["settings"] = settings


class WorkerSettings:
    functions = [scan_job]
    on_startup = startup
    # Retry faqat host lock band bo'lganda ko'tariladi (skanning o'zi takrorlanmaydi:
    # run_scan faqat "queued" holatdagi skanni bajaradi).
    max_tries = get_settings().host_lock_max_tries
    max_jobs = get_settings().worker_max_jobs           # umumiy parallellik limiti
    job_timeout = 600
    redis_settings = RedisSettings.from_dsn(get_settings().redis_url)
