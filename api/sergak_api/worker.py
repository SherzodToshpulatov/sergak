"""arq worker: navbatdagi skanlarni bajaradi.

Har bir job — bitta urinish: natijasi (complete / incomplete / failed) attempts
jadvaliga yoziladi. Avtomatik qayta skan yo'q (max_tries=1): vaqtinchalik
tarmoq xatolarida qayta urinishni yadroning o'zi bajaradi.

Port siyosati: worker yadroga allowed_ports (standart {80, 443}) beradi. Boshqa
portga redirect — skan to'xtaydi (failed, sabab "port_policy"); boshqa portdagi
AIA manzili — so'rov yuborilmaydi, tls_cert/hsts o'lchanmagan.
"""
from __future__ import annotations

import asyncio

from arq.connections import RedisSettings

from sergak.engine import Engine
from sergak_api.config import get_settings
from sergak_api.db import make_session_factory
from sergak_api.models import Attempt, Scan, utcnow
from sergak_api.passive import assert_passive


def make_engine() -> Engine:
    """Testlarda soxta Engine bilan almashtiriladi."""
    return Engine()


DEFAULT_PORTS = frozenset({80, 443})


def run_scan(session_factory, scan_id: str, vantage: str,
             allowed_ports=DEFAULT_PORTS) -> str | None:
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
                                    allowed_ports=allowed_ports)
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
        scan.valid, scan.complete = d["valid"], d["complete"]
        scan.http_tls_verified = d["http_tls_verified"]
        scan.collected_at = d["evidence"]["collected_at"]
        s.add(Attempt(scan_id=scan_id, result="complete" if report.complete else "incomplete",
                      not_measured=[f.check_id for f in report.not_measured], vantage=vantage))
        s.commit()
    return "done"


async def scan_job(ctx, scan_id: str) -> str | None:
    return await asyncio.to_thread(run_scan, ctx["session_factory"], scan_id, ctx["vantage"],
                                   ctx["allowed_ports"])


async def startup(ctx) -> None:
    assert_passive()
    settings = get_settings()
    if not settings.vantage.strip():
        raise RuntimeError("SERGAK_API_VANTAGE berilmagan: skan joyi majburiy")
    ctx["session_factory"] = make_session_factory(settings.database_url)
    ctx["vantage"] = settings.vantage.strip()
    ctx["allowed_ports"] = frozenset(settings.allowed_ports)


class WorkerSettings:
    functions = [scan_job]
    on_startup = startup
    max_tries = 1
    job_timeout = 600
    redis_settings = RedisSettings.from_dsn(get_settings().redis_url)
