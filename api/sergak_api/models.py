"""Ma'lumotlar bazasi modellari (SQLAlchemy 2).

sites.domain — URL host'i (kichik harflarda, "www." siz): sayt identifikatori.
scans.cooldown_key — asosiy domen (PSL): domen kvotasi shu kalit bo'yicha
(natijani qayta ishlatish esa sayt, ya'ni host bo'yicha).
scans.site_id — null: netguard bloklagan web skan (ichki manzil, DNS topilmadi) —
sayt yozuvi yaratilmaydi/o'chiriladi, skan va urinish qoladi.
Bazada haqiqiy domen saqlanadi; anonimlashtirish faqat API javobida.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

JSONType = JSON().with_variant(JSONB(), "postgresql")

POOLS = ("public", "research")
DISCLOSURES = ("open", "anonymized")
SCAN_STATUSES = ("queued", "running", "done", "failed")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class Site(Base):
    __tablename__ = "sites"
    __table_args__ = (UniqueConstraint("domain", "pool", name="uq_sites_domain_pool"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(253), index=True)
    pool: Mapped[str] = mapped_column(String(16))
    sector: Mapped[str | None] = mapped_column(String(100), nullable=True)
    disclosure: Mapped[str] = mapped_column(String(16), default="anonymized")
    anon_code: Mapped[str] = mapped_column(String(16), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    scans: Mapped[list[Scan]] = relationship(back_populates="site")
    disclosure_changes: Mapped[list[DisclosureChange]] = relationship(back_populates="site")


class DisclosureChange(Base):
    """disclosure o'zgarishlari tarixi (kim/qachon/nega — note majburiy)."""
    __tablename__ = "disclosure_changes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id"), index=True)
    old: Mapped[str | None] = mapped_column(String(16), nullable=True)   # None — yaratilganda
    new: Mapped[str] = mapped_column(String(16))
    note: Mapped[str] = mapped_column(Text)
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    site: Mapped[Site] = relationship(back_populates="disclosure_changes")


class ResearchBatch(Base):
    """Research hovuzining bitta partiyasi (snapshot). Hovuz faqat butun partiya
    sifatida import qilinadi; --replace bilan almashtirilganda eski partiya
    replaced_at bilan belgilanadi va uning skanlari o'chiriladi."""
    __tablename__ = "research_batches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    source_name: Mapped[str] = mapped_column(String(255))
    sha256: Mapped[str] = mapped_column(String(64))
    lines: Mapped[int] = mapped_column(Integer)
    imported: Mapped[int] = mapped_column(Integer)
    skipped: Mapped[int] = mapped_column(Integer)
    collected_from: Mapped[str | None] = mapped_column(String(40), nullable=True)
    collected_to: Mapped[str | None] = mapped_column(String(40), nullable=True)
    replaced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    site_id: Mapped[int | None] = mapped_column(ForeignKey("sites.id"), index=True,
                                                nullable=True)
    url: Mapped[str] = mapped_column(Text)          # asosiy o'lchov URL'i (https://<host>/)
    # Kiritilgan asl manzil (rules-v2.1); null — 0004 migratsiyasidan oldingi yozuv.
    requested_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    cooldown_key: Mapped[str] = mapped_column(String(253), index=True)
    status: Mapped[str] = mapped_column(String(16), default="queued")
    source: Mapped[str] = mapped_column(String(16), default="web")      # web | import
    requester_ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    vantage: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow,
                                                 index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    collected_at: Mapped[str | None] = mapped_column(String(40), nullable=True)  # dalildan
    engine_version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    schema_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Hisobotdagi rules_version (sxema 3). null — noma'lum (sxema 0–2 hisobot yoki
    # 0003 migratsiyasidan oldingi yozuv); /stats faqat bitta versiyani oladi.
    rules_version: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    valid: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    complete: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    http_tls_verified: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    report: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    batch_id: Mapped[int | None] = mapped_column(ForeignKey("research_batches.id"),
                                                 nullable=True, index=True)

    site: Mapped[Site | None] = relationship(back_populates="scans")
    attempts: Mapped[list[Attempt]] = relationship(back_populates="scan")
    batch: Mapped[ResearchBatch | None] = relationship()


class Attempt(Base):
    """Worker'dagi har bir skan urinishi (failed ham)."""
    __tablename__ = "attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), index=True)
    time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    result: Mapped[str] = mapped_column(String(16))          # complete | incomplete | failed
    not_measured: Mapped[list] = mapped_column(JSONType, default=list)
    error_type: Mapped[str | None] = mapped_column(String(100), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    vantage: Mapped[str | None] = mapped_column(String(200), nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="attempts")
