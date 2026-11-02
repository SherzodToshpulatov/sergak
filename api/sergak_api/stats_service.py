"""/stats: bazadagi skanlar bo'yicha sergak.analysis.stats natijasi.

Har bir sayt uchun faqat complete=True va valid=True skanlarning eng oxirgisi
olinadi. Anonimlashtirish faqat shu yerda (javobda): bazada haqiqiy domen.

Bitta statistikada turli qoidalar versiyalari aralashmaydi: faqat
scans.rules_version == rules_version (standart: joriy sergak.RULES_VERSION)
bo'lgan skanlar olinadi. Yaroqli skani faqat boshqa versiyada yoki null
(sxema 0–2 hisobot) bo'lgan saytlar statistikaga kirmaydi — ularning soni
n_other_rules da.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from sergak.analysis import stats
from sergak.engine import Report
from sergak import RULES_VERSION
from sergak_api.devmode import DEV_SOURCE
from sergak_api.limits import as_utc
from sergak_api.models import Scan, Site
from sergak_api.redact import redact, redact_finding_texts

NO_USABLE = "complete va valid skan yo'q"


NOT_DEV = Scan.source != DEV_SOURCE
RULES_VERSION_PATTERN = r"^rules-v\d+\.\d+(?:\.\d+)?$"   # rules-v2.3, rules-v2.3.1


def _usable(pool: str):
    return select(Scan).join(Site).where(Site.pool == pool, Scan.status == "done", NOT_DEV,
                                         Scan.complete.is_(True), Scan.valid.is_(True))


def latest_usable(session: Session, pool: str,
                  rules_version: str = RULES_VERSION) -> tuple[list[tuple[Site, Scan]], int, int]:
    """(sayt, eng oxirgi yaroqli skan) juftliklari, yaroqli skani yo'q saytlar soni
    va yaroqli skani faqat boshqa qoidalar versiyasida (yoki null) bo'lgan saytlar
    soni (n_other_rules). Dev skanlari (source="dev", scripts/dev_seed_scan.py)
    hisobga olinmaydi."""
    sites = session.scalars(select(Site).where(Site.pool == pool)).all()
    scans = session.scalars(_usable(pool).where(Scan.rules_version == rules_version)).all()
    other = {sc.site_id for sc in session.scalars(_usable(pool).where(
        (Scan.rules_version != rules_version) | Scan.rules_version.is_(None)))}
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
    other -= set(best)
    return pairs, len(with_scans - set(best) - other), len(other)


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


def site_counts(session: Session, pool: str, rules_version: str = RULES_VERSION) -> dict:
    """n_sites — shu qoidalar versiyasida tugagan (done) skani bor saytlar;
    n_valid — ulardan eng oxirgi tugagan skani valid bo'lganlar."""
    scans = session.scalars(select(Scan).join(Site).where(
        Site.pool == pool, NOT_DEV, Scan.status == "done",
        Scan.rules_version == rules_version)).all()
    latest: dict[int, Scan] = {}
    for sc in scans:
        cur = latest.get(sc.site_id)
        if cur is None or (sc.collected_at or "", sc.created_at) > (cur.collected_at or "",
                                                                   cur.created_at):
            latest[sc.site_id] = sc
    return {"n_sites": len(latest), "n_valid": sum(1 for sc in latest.values() if sc.valid)}


def build_stats(session: Session, pool: str, by_sector: bool, min_anonymized: int,
                rules_version: str = RULES_VERSION) -> dict:
    from sergak_api.stats_contract import build_contract
    pairs, no_usable, other_rules = latest_usable(session, pool, rules_version)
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
    counts = {**site_counts(session, pool, rules_version), "n_other_rules": other_rules}
    result.update(build_contract(result, pairs, counts, pool))
    result["rules_version"] = rules_version
    return result
