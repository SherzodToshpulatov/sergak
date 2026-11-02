"""arq worker: navbatdagi skanlarni bajaradi.

Har bir urinish natijasi (complete / incomplete / failed) attempts jadvaliga
yoziladi. Vaqtinchalik tarmoq xatolarida har bir so'rovni yadroning o'zi bir
marta takrorlaydi; shunda ham HTTP bosqichi vaqtinchalik xato (reset, timeout)
bilan yiqilsa, skan transient_retry_delay_seconds (60 s) dan keyin bir marta
qayta navbatga qo'yiladi (ikkinchi yiqilish — failed).

Sur'at: per_host_min_interval yadroga uzatiladi (HTTP, TLS, AIA; host va IP
bo'yicha); bir host'ga (sayt kaliti, "www." siz) va bir IP'ga bir vaqtda faqat
bitta skan — Redis lock'lar (bitta IP'dagi turli host'lar ham ketma-ket); band
bo'lsa job host_lock_defer_seconds ga suriladi (arq Retry), host_lock_max_tries
dan keyin skan failed ("host_lock"). Umumiy parallellik — worker_max_jobs.

netguard bloklagan skan (ichki tarmoq manzili, DNS topilmadi): sayt yozuvi
o'chiriladi (boshqa skani bo'lmasa), skan site_id=null bilan va urinish qoladi.

Port siyosati: worker yadroga allowed_ports (standart {80, 443}) beradi. Boshqa
portga redirect — skan to'xtaydi (failed, sabab "port_policy"); boshqa portdagi
AIA manzili — so'rov yuborilmaydi, tls_cert/hsts o'lchanmagan.
"""
from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

from arq import Retry
from sqlalchemy import delete, func, select

from sergak.collectors import netguard, ratelimit, retry
from sergak.engine import Engine
from sergak.sitekey import site_key
from sergak_api.config import get_settings
from sergak_api.db import make_session_factory
from sergak_api.models import Attempt, DisclosureChange, Scan, Site, utcnow
from sergak_api.passive import assert_passive
from sergak_api.queue import redis_settings as make_redis_settings


def make_engine() -> Engine:
    """Testlarda soxta Engine bilan almashtiriladi."""
    return Engine()


DEFAULT_PORTS = frozenset({80, 443})


def _detach_site(s, scan: Scan) -> None:
    """netguard bloklagan skan: sayt yozuvi yaratilmagandek bo'lsin. Skan va
    urinish qoladi (site_id=null); sayt boshqa skanlari bo'lmasa o'chiriladi."""
    site = scan.site
    scan.site = None
    if site is None or site.pool != "public":
        return
    s.flush()
    if s.scalar(select(func.count()).select_from(Scan).where(Scan.site_id == site.id)) == 0:
        s.execute(delete(DisclosureChange).where(DisclosureChange.site_id == site.id))
        s.delete(site)


def run_scan(session_factory, scan_id: str, vantage: str,
             allowed_ports=DEFAULT_PORTS, min_interval: float = 1.0,
             network: dict | None = None, *, retry_delay: int | None = None) -> str | None:
    """Skanni bajaradi va natijani yozadi; yakuniy holatni qaytaradi.

    retry_delay berilsa (scan_job): HTTP bosqichidagi vaqtinchalik xatoda, agar bu
    skan hali qayta urinilmagan bo'lsa, skan yana "queued" bo'ladi va "retry"
    qaytariladi — chaqiruvchi uni retry_delay soniyadan keyin qayta navbatga qo'yadi."""
    with session_factory() as s:
        scan = s.get(Scan, scan_id)
        if scan is None or scan.status != "queued":
            return None                          # takroriy job — e'tiborsiz
        scan.status, scan.started_at, scan.vantage = "running", utcnow(), vantage
        url = scan.requested_url or scan.url     # eski yozuvlarda requested_url yo'q
        s.commit()

    try:
        report = make_engine().scan(url, block_private=True, vantage=vantage,
                                    allowed_ports=allowed_ports, min_interval=min_interval,
                                    network=network)
    except Exception as e:  # noqa: BLE001  xato yoziladi, worker to'xtamaydi
        reason = getattr(e, "reason", None)        # masalan, "port_policy"
        message = str(e) if reason else f"{type(e).__name__}: {e}"
        with session_factory() as s:
            scan = s.get(Scan, scan_id)
            earlier_failures = s.scalar(select(func.count()).select_from(Attempt).where(
                Attempt.scan_id == scan_id, Attempt.result == "failed"))
            s.add(Attempt(scan_id=scan_id, result="failed",
                          error_type=reason or type(e).__name__,
                          error_message=str(e), vantage=vantage))
            if retry_delay is not None and earlier_failures == 0 and retry.is_transient(e):
                scan.status, scan.started_at = "queued", None
                scan.error = f"{message} — {retry_delay} s dan keyin qayta urinish"
                s.commit()
                return "retry"
            scan.status, scan.finished_at, scan.error = "failed", utcnow(), message
            if (isinstance(e, netguard.BlockedTarget)
                    and not isinstance(e, netguard.PortPolicyViolation)):
                _detach_site(s, scan)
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


async def _release(locks) -> None:
    for lock in locks:
        try:
            await lock.release()
        except Exception:  # noqa: BLE001  lock muddati tugagan bo'lishi mumkin
            pass


async def scan_job(ctx, scan_id: str) -> str | None:
    sf, settings = ctx["session_factory"], ctx["settings"]
    url = await asyncio.to_thread(_scan_url, sf, scan_id)
    if url is None:
        return None
    key = site_key(url)
    # Host va uning IP manzillari: bitta IP'dagi turli host'lar ham bir vaqtda
    # skan qilinmaydi. Resolve xatosi — faqat host lock'i (DNS xatosini skan aniqlaydi).
    ips = await asyncio.to_thread(ctx.get("resolve", ratelimit.resolve_ips),
                                  urlsplit(url).hostname or key)
    held = []
    for name in [key, *(f"ip:{ip}" for ip in ips)]:
        lock = ctx["redis"].lock(LOCK_PREFIX + name, timeout=WorkerSettings.job_timeout + 60,
                                 blocking=False)
        if not await lock.acquire():
            await _release(held)
            # Bir host'ga (IP'ga) bir vaqtda faqat bitta skan: keyinroq qayta urinish.
            if ctx.get("job_try", 1) >= settings.host_lock_max_tries:
                await asyncio.to_thread(
                    _fail, sf, scan_id, "host_lock",
                    f"{name} uchun boshqa skan tugashini kutish muddati tugadi", ctx["vantage"])
                return "failed"
            raise Retry(defer=settings.host_lock_defer_seconds)
        held.append(lock)
    try:
        network = {"worker_max_jobs": settings.worker_max_jobs, "host_lock": True,
                   "ip_lock": True}
        result = await asyncio.to_thread(
            run_scan, sf, scan_id, ctx["vantage"], ctx["allowed_ports"],
            settings.per_host_min_interval, network,
            retry_delay=settings.transient_retry_delay_seconds)
    finally:
        await _release(held)
    if result == "retry":
        raise Retry(defer=settings.transient_retry_delay_seconds)
    return result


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
    # Retry host lock band bo'lganda va vaqtinchalik xatodan keyingi yagona qayta
    # urinishda ko'tariladi (run_scan faqat "queued" holatdagi skanni bajaradi).
    max_tries = get_settings().host_lock_max_tries
    max_jobs = get_settings().worker_max_jobs           # umumiy parallellik limiti
    job_timeout = 600
    redis_settings = make_redis_settings(get_settings())
