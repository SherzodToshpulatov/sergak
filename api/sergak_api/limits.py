"""Suiiste'molga qarshi: IP limiti, domen cooldown, IP hash."""
from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sergak_api.models import Scan, Site


def as_utc(dt: datetime) -> datetime:
    """SQLite vaqt zonasini saqlamaydi: hamma vaqtlar UTC."""
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def hash_ip(ip: str, key: str) -> str:
    """HMAC-SHA256: kalitsiz IP manzilni hash'dan tiklab bo'lmaydi."""
    return hmac.new(key.encode(), ip.encode(), hashlib.sha256).hexdigest()


def client_ip(headers, peer: str | None, trust_proxy: bool) -> str:
    if trust_proxy:
        forwarded = headers.get("x-forwarded-for", "")
        if forwarded.strip():
            return forwarded.split(",")[0].strip()
    return peer or "unknown"


def cooldown_scan(session: Session, key: str, minutes: int, now: datetime) -> Scan | None:
    """Oxirgi `minutes` ichida shu asosiy domen uchun public skan (istalgan holatda:
    queued, running, done, failed) bo'lsa — o'sha (eng oxirgisi)."""
    cutoff = now - timedelta(minutes=minutes)
    return session.scalars(
        select(Scan).join(Site)
        .where(Site.pool == "public", Scan.cooldown_key == key, Scan.created_at >= cutoff)
        .order_by(Scan.created_at.desc()).limit(1)
    ).first()


def rate_limit_retry_after(session: Session, ip_hash: str, limit: int,
                           now: datetime) -> int | None:
    """Limitdan oshgan bo'lsa — necha soniyadan keyin urinish mumkin; aks holda None."""
    cutoff = now - timedelta(hours=1)
    where = (Scan.requester_ip_hash == ip_hash, Scan.created_at >= cutoff)
    count = session.scalar(select(func.count()).select_from(Scan).where(*where))
    if count < limit:
        return None
    oldest = session.scalar(select(func.min(Scan.created_at)).where(*where))
    return max(1, int((as_utc(oldest) + timedelta(hours=1) - now).total_seconds()) + 1)
