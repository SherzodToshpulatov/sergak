"""/stats: bazadagi skanlar bo'yicha sergak.analysis.stats natijasi.

Har bir sayt uchun faqat complete=True va valid=True skanlarning eng oxirgisi
olinadi. Anonimlashtirish faqat shu yerda (javobda): bazada haqiqiy domen.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from sergak.analysis import stats
from sergak.engine import Report
from sergak_api import RULES_VERSION
from sergak_api.devmode import DEV_SOURCE
from sergak_api.limits import as_utc
from sergak_api.models import Scan, Site
from sergak_api.redact import redact, redact_finding_texts

NO_USABLE = "complete va valid skan yo'q"


NOT_DEV = Scan.source != DEV_SOURCE


def latest_usable(session: Session, pool: str) -> tuple[list[tuple[Site, Scan]], int]:
    """(sayt, eng oxirgi yaroqli skan) juftliklari va yaroqli skani yo'q saytlar soni.
    Dev skanlari (source="dev", scripts/dev_seed_scan.py) hisobga olinmaydi."""
    sites = session.scalars(select(Site).where(Site.pool == pool)).all()
    scans = session.scalars(
        select(Scan).join(Site).where(Site.pool == pool, Scan.status == "done", NOT_DEV,
                                      Scan.complete.is_(True), Scan.valid.is_(True))
    ).all()
    best: dict[int, Scan] = {}
    for sc in scans:
        cur = best.get(sc.site_id)
        if cur is None or (sc.collected_at or "", sc.created_at) > (cur.collected_at or "",
                                                                   cur.created_at):
            best[sc.site_id] = sc
    by_id = {s.id: s for s in sites}
    pairs = [(by_id[sid], sc) for sid, sc in best.items()]
    with_scans = {sc.site_id for sc in session.scalars(
        select(Scan).join(Site).where(Site.pool == pool, NOT_DEV,
                                      Scan.status.in_(("done", "failed"))))}
    return pairs, len(with_scans - set(best))


def _group_members(pairs, group: str) -> list[Site]:
    if group == stats.ALL:
        return [site for site, _ in pairs]
    return [site for site, _ in pairs if (site.sector or stats.NO_SECTOR) == group]


def redacted_report(data: dict) -> Report:
    """Hisobot, topilmalarning issues va observed matnlari redaksiya qilingan holda.

    Redaksiya statistikadan OLDIN bajariladi: stats.normalize_issue raqamlarni N ga
    almashtiradi, keyin redaksiya qilinsa IP manzillar to'liq yashirilmaydi
    (masalan, IPv6 dan "N:dbN::N" qoladi)."""
    report = Report.from_dict(data)
    for f in report.findings:
        f.issues = [redact(x) for x in f.issues]
        f.observed = [redact(x) for x in f.observed]
    return report


def site_counts(session: Session, pool: str) -> dict:
    """n_sites — tugagan (done) skani bor saytlar; n_valid — eng oxirgi tugagan
    skani valid bo'lganlar."""
    scans = session.scalars(select(Scan).join(Site).where(Site.pool == pool, NOT_DEV,
                                                          Scan.status == "done")).all()
    latest: dict[int, Scan] = {}
    for sc in scans:
        cur = latest.get(sc.site_id)
        if cur is None or (sc.collected_at or "", sc.created_at) > (cur.collected_at or "",
                                                                   cur.created_at):
            latest[sc.site_id] = sc
    return {"n_sites": len(latest), "n_valid": sum(1 for sc in latest.values() if sc.valid)}


def build_stats(session: Session, pool: str, by_sector: bool, min_anonymized: int) -> dict:
    from sergak_api.stats_contract import build_contract
    pairs, no_usable = latest_usable(session, pool)
    loaded = stats.Loaded(
        records=[stats.Record(url=site.domain, report=redacted_report(sc.report),
                              sector=site.sector, vantage=sc.vantage or "",
                              collected_at=sc.collected_at or "") for site, sc in pairs],
        total=len(pairs) + no_usable)
    if no_usable:
        loaded.skipped[NO_USABLE] = no_usable
    result = stats.compute(loaded, by_sector=by_sector)
    result.pop("source", None)
    result.pop("unreadable", None)
    result = redact_finding_texts(result)          # ikkinchi himoya qatlami
    result["pool"] = pool

    if pool == "research":
        from sergak_api.importer import active_batch
        batch = active_batch(session)
        result["snapshot"] = None if batch is None else {
            "batch_id": batch.id, "imported_at": as_utc(batch.imported_at).isoformat(),
            "collected_from": batch.collected_from, "collected_to": batch.collected_to,
            "records": batch.imported, "sha256": batch.sha256}
        for name in list(result["groups"]):
            anonymized = sum(1 for s in _group_members(pairs, name) if s.disclosure != "open")
            if 0 < anonymized < min_anonymized:
                result["groups"][name] = {
                    "suppressed": True,
                    "reason": f"guruhda anonimlashtirilgan saytlar {min_anonymized} tadan kam: "
                              "qayta identifikatsiya xavfi sababli statistika qaytarilmaydi"}
    # Frontend shartnomasi (frontend/README.md); "groups" va "snapshot" ham qoladi.
    result.pop("by_sector", None)                  # stats'dagi bool o'rniga ro'yxat
    result.update(build_contract(result, pairs, site_counts(session, pool), pool))
    result["rules_version"] = RULES_VERSION
    return result
