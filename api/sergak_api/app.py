"""FastAPI ilovasi.

    uvicorn --factory sergak_api.app:create_app

Faqat passiv skan: so'rovda URL'dan boshqa parametr qabul qilinmaydi.
Ishga tushishda passivlik tekshiriladi — muvaffaqiyatsiz bo'lsa ilova ishga tushmaydi.
"""
from __future__ import annotations

import re
import uuid
from contextlib import asynccontextmanager
from typing import Literal
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.encoders import jsonable_encoder
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import and_, or_, select, text

from sergak import __version__ as engine_version
from sergak.engine import SCHEMA_VERSION
from sergak import RULES_VERSION
from sergak_api import __version__
from sergak_api.cache import TTLCache
from sergak_api.config import Settings, get_settings
from sergak_api.db import make_session_factory
from sergak_api.limits import (as_utc, client_ip, cooldown_scan, domain_quota_retry_after,
                               global_quota_retry_after, hash_ip, rate_limit_retry_after)
from sergak_api.models import Scan, Site, utcnow
from sergak_api.passive import assert_passive
from sergak_api.queue import ArqQueue, redis_settings
from sergak_api.sites import get_or_create_site
from sergak_api.stats_service import RULES_VERSION_PATTERN, build_stats
from sergak_api.urls import InvalidURL, parse_target


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")      # mode/phase va boshqa maydonlar — 422
    url: str


def _iso(dt):
    """Vaqt doim UTC belgisi bilan (SQLite vaqt zonasini saqlamaydi)."""
    return None if dt is None else as_utc(dt).isoformat()


def _scan_id_or_404(scan_id: str) -> str:
    try:
        u = uuid.UUID(scan_id)
    except ValueError:
        raise HTTPException(404, "skan topilmadi") from None
    if u.version != 4 or str(u) != scan_id.lower():
        raise HTTPException(404, "skan topilmadi")
    return str(u)


# Barcha javoblarga (404, 422, 429, CORS preflight ham). API faqat JSON beradi:
# hech qanday resurs yuklanmaydi va sahifa ramkaga qo'yilmaydi.
SECURITY_HEADERS = (
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"strict-transport-security", b"max-age=31536000; includeSubDomains"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
)
_SECURITY_NAMES = {name for name, _ in SECURITY_HEADERS} | {b"server"}

ROOT_BODY = {"service": "sergak-api", "web": "https://www.sergak.dev"}


class SecurityHeaders:
    """ASGI middleware: xavfsizlik header'larini qo'yadi va ilova darajasidagi
    `Server` header'ini olib tashlaydi (uvicorn'niki — `--no-server-header`)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = [(k, v) for k, v in message.get("headers", [])
                           if k.lower() not in _SECURITY_NAMES]
                message = {**message, "headers": headers + list(SECURITY_HEADERS)}
            await send(message)

        await self.app(scope, receive, send_with_headers)


# Host header: hostname yoki [IPv6], ixtiyoriy port. Boshqa belgi bo'lsa yo'naltirilmaydi
# (Location'ga mijoz yuborgan ixtiyoriy matn tushmasin) — 400.
_HOST = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])"
                   r"(?::[0-9]{1,5})?$")


def forwarded_proto(headers: list[tuple[bytes, bytes]]) -> str | None:
    """X-Forwarded-Proto'ning OXIRGI qiymati (X-Forwarded-For bilan bir xil qoida:
    oxirgisini ishonchli proksi qo'shgan)."""
    values = [v.decode("latin-1") for k, v in headers if k.lower() == b"x-forwarded-proto"]
    if not values:
        return None
    return values[-1].split(",")[-1].strip().lower() or None


class HttpsRedirect:
    """ASGI middleware: ishonchli proksi `X-Forwarded-Proto: http` desa — 308 bilan
    `https://<host><path>[?query]` ga (metod va tana saqlanadi; /health ham).
    Faqat TRUST_PROXY=true da: aks holda header'ni mijoz yuborgan bo'lishi mumkin.
    Host'dagi port tashlanadi (https standart port)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or forwarded_proto(scope.get("headers", [])) != "http":
            return await self.app(scope, receive, send)
        hosts = [v.decode("latin-1") for k, v in scope.get("headers", []) if k == b"host"]
        if len(hosts) != 1 or not _HOST.match(hosts[0]):
            return await self._respond(send, 400, [], b'{"detail":"noto\'g\'ri Host"}')
        host = hosts[0]
        host = host[:host.rindex("]") + 1] if host.startswith("[") else host.split(":")[0]
        path = scope.get("raw_path") or quote(scope.get("path", "/")).encode()
        if not path.startswith(b"/"):              # "*" yoki absolute-form — ildizga
            path = b"/"
        location = b"https://" + host.lower().encode() + path
        if scope.get("query_string"):
            location += b"?" + scope["query_string"]
        await self._respond(send, 308, [(b"location", location)], b"")

    @staticmethod
    async def _respond(send, status, headers, body):
        headers = headers + [(b"content-length", str(len(body)).encode())]
        if body:
            headers.append((b"content-type", b"application/json"))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})


def create_app(settings: Settings | None = None, session_factory=None, queue=None) -> FastAPI:
    settings = settings or get_settings()
    session_factory = session_factory or make_session_factory(settings.database_url)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        assert_passive()                           # aktiv check bo'lsa — ishga tushmaydi
        if not settings.ip_hash_key:
            raise RuntimeError("SERGAK_API_IP_HASH_KEY berilmagan: IP'lar faqat hash bilan "
                               "saqlanadi, kalitsiz ishga tushirilmaydi")
        app.state.queue = queue or ArqQueue(redis_settings(settings))
        yield
        await app.state.queue.close()

    # /docs va /redoc (Swagger UI, ReDoc) faqat dev'da; /openapi.json doim.
    docs = settings.env == "dev"
    app = FastAPI(title="Sergak API", version=__version__, lifespan=lifespan,
                  docs_url="/docs" if docs else None, redoc_url="/redoc" if docs else None)
    if settings.cors_origins:
        app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins,
                           allow_methods=["GET", "POST"], allow_headers=["Content-Type"])
    if settings.trust_proxy:                       # X-Forwarded-Proto faqat ishonchli proksidan
        app.add_middleware(HttpsRedirect)
    app.add_middleware(SecurityHeaders)            # oxirgi qo'shilgan — eng tashqi qatlam

    @app.post("/scan", status_code=202)
    async def create_scan(body: ScanRequest, request: Request):
        try:
            target = parse_target(body.url, tuple(settings.allowed_ports))
        except InvalidURL as e:
            raise HTTPException(422, str(e)) from None
        now = utcnow()
        with session_factory() as s:
            existing = cooldown_scan(s, target.domain, settings.domain_cooldown_minutes, now)
            if existing is not None:
                # Shu sayt yaqinda skan qilingan: mavjud natija (faqat aynan shu host'niki).
                return JSONResponse({"scan_id": existing.id, "status": existing.status,
                                     "reused": True}, status_code=200)
            ip_hash = hash_ip(client_ip(request.headers, request.client and request.client.host,
                                        settings.trust_proxy), settings.ip_hash_key)
            retry = rate_limit_retry_after(s, ip_hash, settings.rate_limit_per_hour, now)
            if retry is not None:
                raise HTTPException(429, "soatlik skanlar limiti tugadi",
                                    headers={"Retry-After": str(retry)})
            # Sergak orqali bir domenga (subdomenlar orqali ham) ko'p so'rov yuborib bo'lmasin.
            retry = domain_quota_retry_after(s, target.cooldown_key,
                                             settings.domain_quota_per_hour, now)
            if retry is not None:
                raise HTTPException(429, "bu domen bo'yicha limit tugadi",
                                    headers={"Retry-After": str(retry)})
            # Butun tizim bo'yicha: worker va skan qilinadigan saytlarga umumiy yuk chegarasi.
            retry = global_quota_retry_after(s, settings.global_rate_limit_per_hour, now)
            if retry is not None:
                raise HTTPException(429, "tizim bo'yicha soatlik skanlar limiti tugadi",
                                    headers={"Retry-After": str(retry)})
            site = get_or_create_site(s, target.domain, "public",
                                      note="web skan orqali yaratildi")
            scan = Scan(site=site, url=target.url, requested_url=target.requested,
                        cooldown_key=target.cooldown_key, status="queued", source="web",
                        requester_ip_hash=ip_hash, created_at=now)
            s.add(scan)
            s.commit()
            scan_id = scan.id
        try:
            await request.app.state.queue.enqueue(scan_id)
        except Exception as e:  # noqa: BLE001
            with session_factory() as s:
                sc = s.get(Scan, scan_id)
                sc.status, sc.finished_at, sc.error = "failed", utcnow(), f"navbat xatosi: {e}"
                s.commit()
            raise HTTPException(503, "navbat mavjud emas") from None
        return {"scan_id": scan_id, "status": "queued", "reused": False}

    @app.get("/scan/{scan_id}")
    def get_scan(scan_id: str):
        sid = _scan_id_or_404(scan_id)
        with session_factory() as s:
            # Public skan yoki netguard bloklagan web skan (sayt yozuvisiz).
            scan = s.scalars(select(Scan).outerjoin(Site).where(
                Scan.id == sid,
                or_(Site.pool == "public", and_(Scan.site_id.is_(None), Scan.source == "web")),
            )).first()
            if scan is None:                       # research skanlari ham 404
                raise HTTPException(404, "skan topilmadi")
            return {"scan_id": scan.id, "status": scan.status, "url": scan.url,
                    "requested_url": scan.requested_url,
                    "created_at": _iso(scan.created_at), "started_at": _iso(scan.started_at),
                    "finished_at": _iso(scan.finished_at), "error": scan.error,
                    "rules_version": scan.rules_version, "report": scan.report}

    stats_cache = TTLCache(settings.stats_cache_seconds)
    app.state.stats_cache = stats_cache
    stats_cache_control = (f"public, max-age={settings.stats_cache_seconds}"
                           if settings.stats_cache_seconds > 0 else "no-cache")

    @app.get("/stats")
    def get_stats(pool: Literal["public", "research"] = Query(...),
                  by_sector: bool = Query(False),
                  rules_version: str = Query(RULES_VERSION, pattern=RULES_VERSION_PATTERN)):
        def compute():
            with session_factory() as s:
                return jsonable_encoder(build_stats(s, pool, by_sector,
                                                    settings.min_anonymized_per_group,
                                                    rules_version=rules_version))
        body = stats_cache.get_or_compute((pool, by_sector, rules_version), compute)
        return JSONResponse(body, headers={"Cache-Control": stats_cache_control})

    # Ildiz: skaner va brauzer API manzilini ochganda 404 emas, qisqa JSON. Ataylab
    # minimal — versiya va sozlamalar /health da; www'ga yo'naltirilmaydi (aks holda
    # API manzilini skanlash frontend'ni baholaydi).
    @app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
    def root():
        return ROOT_BODY

    @app.get("/health")
    def health():
        with session_factory() as s:
            s.execute(text("SELECT 1"))
        return {"status": "ok", "api_version": __version__, "engine_version": engine_version,
                "schema_version": SCHEMA_VERSION, "rules_version": RULES_VERSION,
                "passive": True}

    return app
