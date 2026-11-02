"""Suiiste'molga qarshi: IP limiti, host cooldown, domen kvotasi, global limit, IP hash.

Natijani qayta ishlatish (cooldown) faqat aynan o'sha host ("www." siz, ya'ni
sayt) uchun: boshqa host'ning natijasi hech qachon qaytarilmaydi. Asosiy domen
(PSL) bo'yicha esa alohida kvota — soatiga N ta yangi skan (subdomenlar birga);
subdomenlar orqali bir domenga ko'p so'rov yuborib bo'lmasligi uchun."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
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
    """Mijoz IP'si. trust_proxy bo'lsa — X-Forwarded-For'ning OXIRGI qiymati: uni
    ishonchli proksi (Heroku router) qo'shgan; oldingi qiymatlarni mijozning o'zi
    yuborgan bo'lishi mumkin (soxta). Oxirgi qiymat IP bo'lmasa — ulanish manzili."""
    if trust_proxy:
        values = (headers.getlist("x-forwarded-for") if hasattr(headers, "getlist")
                  else [headers.get("x-forwarded-for", "")])
        parts = [p.strip() for p in ",".join(values).split(",") if p.strip()]
        if parts:
            try:
                return str(ipaddress.ip_address(parts[-1]))
            except ValueError:
                pass
    return peer or "unknown"


def cooldown_scan(session: Session, domain: str, minutes: int, now: datetime) -> Scan | None:
    """Oxirgi `minutes` ichida aynan shu sayt (host, "www." siz) uchun public skan
    (istalgan holatda: queued, running, done, failed) bo'lsa — o'sha (eng oxirgisi)."""
    cutoff = now - timedelta(minutes=minutes)
    return session.scalars(
        select(Scan).join(Site)
        .where(Site.pool == "public", Site.domain == domain, Scan.created_at >= cutoff)
        .order_by(Scan.created_at.desc()).limit(1)
    ).first()


def _retry_after(session: Session, where, limit: int, now: datetime) -> int | None:
    """Oxirgi soatda `where` skanlari limitga yetgan bo'lsa — necha soniyadan keyin
    urinish mumkin (eng eski skan oynadan chiqquncha); aks holda None."""
    where = (*where, Scan.created_at >= now - timedelta(hours=1))
    count = session.scalar(select(func.count()).select_from(Scan).where(*where))
    if count < limit:
        return None
    oldest = session.scalar(select(func.min(Scan.created_at)).where(*where))
    return max(1, int((as_utc(oldest) + timedelta(hours=1) - now).total_seconds()) + 1)


def rate_limit_retry_after(session: Session, ip_hash: str, limit: int,
                           now: datetime) -> int | None:
    """Bitta IP'dan soatiga yangi skanlar limiti."""
    return _retry_after(session, (Scan.requester_ip_hash == ip_hash,), limit, now)


def domain_quota_retry_after(session: Session, key: str, limit: int,
                             now: datetime) -> int | None:
    """Asosiy domen (PSL) bo'yicha soatiga yangi web skanlar kvotasi (barcha
    subdomenlar va barcha IP'lar birga; research importi hisoblanmaydi)."""
    return _retry_after(session, (Scan.cooldown_key == key, Scan.source == "web"), limit, now)


def global_quota_retry_after(session: Session, limit: int, now: datetime) -> int | None:
    """Butun tizim bo'yicha soatiga yangi web skanlar (barcha IP va domenlar birga;
    qayta ishlatilgan natija, research importi va dev skanlari hisoblanmaydi)."""
    return _retry_after(session, (Scan.source == "web",), limit, now)
