"""Saytlar va disclosure (o'zgarishlar tarixi bilan)."""
from __future__ import annotations

import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from sergak_api.models import DISCLOSURES, DisclosureChange, Site, utcnow

# Ketma-ket raqam emas: u import tartibi va saytlar sonini oshkor qiladi.
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def new_anon_code(session: Session) -> str:
    while True:
        code = "S-" + "".join(secrets.choice(_ALPHABET) for _ in range(6))
        if session.scalar(select(Site.id).where(Site.anon_code == code)) is None:
            return code


def get_or_create_site(session: Session, domain: str, pool: str, *, sector: str | None = None,
                       disclosure: str = "anonymized", note: str) -> Site:
    site = session.scalars(select(Site).where(Site.domain == domain, Site.pool == pool)).first()
    if site is not None:
        return site
    if disclosure not in DISCLOSURES:
        raise ValueError(f"disclosure: {DISCLOSURES} dan biri bo'lishi kerak")
    site = Site(domain=domain, pool=pool, sector=sector, disclosure=disclosure,
                anon_code=new_anon_code(session))
    session.add(site)
    session.add(DisclosureChange(site=site, old=None, new=disclosure, note=note,
                                 changed_at=utcnow()))
    session.flush()
    return site


def set_disclosure(session: Session, domain: str, value: str, note: str,
                   pool: str = "research") -> DisclosureChange:
    if value not in DISCLOSURES:
        raise ValueError(f"disclosure: {DISCLOSURES} dan biri bo'lishi kerak")
    if not (note or "").strip():
        raise ValueError("--note majburiy: o'zgarish sababi yozilishi kerak")
    site = session.scalars(select(Site).where(Site.domain == domain, Site.pool == pool)).first()
    if site is None:
        raise LookupError(f"sayt topilmadi: {domain} ({pool})")
    change = DisclosureChange(site=site, old=site.disclosure, new=value, note=note.strip(),
                              changed_at=utcnow())
    site.disclosure = value
    session.add(change)
    return change
