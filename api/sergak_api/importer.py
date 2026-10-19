"""`sergak-api import-research research/pool.jsonl [--replace]`

Research skanlari veb orqali emas, CLI orqali (vantage bilan) bajariladi va
shu yo'l bilan import qilinadi. Research hovuzi faqat BUTUN PARTIYA (snapshot)
sifatida import qilinadi:

  - hovuz bo'sh bo'lsa — fayl bitta partiya sifatida yoziladi;
  - hovuzda allaqachon ma'lumot bo'lsa — qisman qo'shish rad etiladi;
    --replace bilan butun hovuz almashtiriladi: eski partiya replaced_at bilan
    belgilanadi, research skanlari o'chiriladi. Saytlar (disclosure qarorlari va
    ularning tarixi, anon kodlar) saqlanib qoladi. Research skaniga attempts
    yozuvi bog'langan bo'lsa (attempts.scan_id, ON DELETE yo'q), --replace FK
    xatosi o'rniga tushunarli xabar bilan to'xtaydi.

Sektor: bazadagi research saytida sektor bo'sh bo'lsa (yoki sayt yangi) —
partiyadagi qiymat yoziladi. Ikkalasi farq qilsa, partiya rad etiladi (sayt,
eski -> yangi); faqat ataylab berilgan --update-sector bilan yangilanadi va
har bir o'zgarish jurnalga yoziladi.

Butun fayl avval (bazaga tegmasdan) o'qiladi va tekshiriladi, keyin bitta
tranzaksiyada yoziladi. Yaroqli yozuvi bo'lmagan fayl hovuzni almashtirmaydi.
Har bir yozuv Report.from_dict orqali o'qiladi (sxema tekshiruvi);
o'tkazib yuborilganlar soni va sabablari natijada qaytariladi.

Qoidalar versiyasi (scans.rules_version): /stats faqat joriy RULES_VERSION
bo'yicha hisoblaydi. Partiyada boshqa versiyadagi yoki versiyasi noma'lum
(sxema 0–2) yozuvlar bo'lsa, partiya qabul qilinadi, lekin ogohlantirish
jurnalga yoziladi va natijada (rules_versions) ko'rsatiladi.

--reanalyze: yangi skan yaratilmaydi va hech narsa o'chirilmaydi. Partiyadagi
har bir yozuv bazadagi mavjud research skaniga moslanadi — kalit (sayt,
evidence.collected_at, vantage) va bazadagi dalil fayldagi bilan to'liq bir xil
bo'lishi sharti — va shu skan joyida qayta baholanadi (Engine.reanalyze: dalil,
collected_at va engine_version asl hisobotdan; analyzer_version, analyzed_at,
reanalyzed=true — qayta baholashdan). Skan id'si, batch_id, attempts va sayt
havolalari o'zgarmaydi; yangi partiya yaratilmaydi. Moslanmagan yozuv bo'lsa,
butun partiya rad etiladi (ro'yxat bilan). Asl hisobotga nisbatan birorta
topilmaning status yoki q qiymati farq qilsa ham partiya rad etiladi (sayt,
check_id, eski -> yangi); faqat ataylab berilgan --allow-rules-diff bilan
qabul qilinadi (yangi qoidalar versiyasi uchun), har bir farq jurnalga
yoziladi. --replace bilan birga ishlatilmaydi. Asl JSONL fayl o'zgarmaydi.
"""
from __future__ import annotations

import hashlib
import json
import logging
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import delete, func, select

from sergak import RULES_VERSION
from sergak.collectors.dnsrec import org_domain
from sergak.engine import Engine, Report, UnsupportedSchema, findings_diff, utc_now_iso
from sergak.evidence import SchemaError
from sergak_api.devmode import is_test_host
from sergak_api.models import Attempt, ResearchBatch, Scan, Site, utcnow
from sergak_api.sites import get_or_create_site
from sergak_api.urls import site_domain


log = logging.getLogger(__name__)
MAX_LISTED_DIFFS = 50


class ImportRejected(Exception):
    pass


def _diff_lines(diffs) -> list[str]:
    lines = [f"  {host}  {cid}: {old} -> {new}" for host, cid, old, new in diffs[:MAX_LISTED_DIFFS]]
    if len(diffs) > MAX_LISTED_DIFFS:
        lines.append(f"  … yana {len(diffs) - MAX_LISTED_DIFFS} ta")
    return lines


class _Skip(ValueError):
    """Yozuv o'tkazib yuboriladi; reason — sabab toifasi."""
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(detail or reason)
        self.reason = reason


def _parse(line: str):
    try:
        entry = json.loads(line)
    except json.JSONDecodeError as e:
        raise _Skip("buzilgan JSON", str(e)) from None
    if not isinstance(entry, dict) or not isinstance(entry.get("report"), dict):
        raise _Skip("research yozuvi emas")
    try:
        report = Report.from_dict(entry["report"])
    except UnsupportedSchema as e:
        raise _Skip("yangiroq sxema", str(e)) from None
    except SchemaError as e:
        raise _Skip("sxema xatosi", str(e)) from None
    except (ValueError, KeyError, TypeError) as e:
        raise _Skip("hisobot o'qilmadi", f"{type(e).__name__}: {e}") from None
    vantage = (entry.get("vantage") or report.evidence.vantage or "").strip()
    if not vantage:
        raise _Skip("vantage yo'q")
    host = urlsplit(report.evidence.url).hostname
    if not host:
        raise _Skip("URL'da host yo'q")
    return entry, report, vantage, host


def active_batch(session) -> ResearchBatch | None:
    return session.scalars(select(ResearchBatch).where(ResearchBatch.replaced_at.is_(None))
                           .order_by(ResearchBatch.id.desc())).first()


def _sector_plan(s, items, update_sector: bool) -> dict[str, tuple[str | None, str]]:
    """Partiyadagi sektorlarni bazadagi research saytlari bilan solishtiradi.

    Bazada sektor bo'sh (yoki sayt yangi) — partiyadagi qiymat yoziladi. Ikkalasi
    farq qilsa — partiya rad etiladi (sayt, eski -> yangi); faqat update_sector bilan
    qabul qilinadi va har bir o'zgarish jurnalga yoziladi. Natija: domen ->
    (eski, yangi) — yoziladigan o'zgarishlar."""
    wanted: dict[str, set[str]] = {}
    for _, entry, _, _, host in items:
        if entry.get("sector"):
            wanted.setdefault(site_domain(host), set()).add(entry["sector"])
    mixed = sorted(f"  {d}: {', '.join(sorted(v))}" for d, v in wanted.items() if len(v) > 1)
    if mixed:
        raise ImportRejected("\n".join(["partiyada bitta saytga turli sektorlar berilgan — "
                                        "research hovuzi o'zgartirilmadi:", *mixed]))
    current = {site.domain: site.sector for site in s.scalars(
        select(Site).where(Site.pool == "research", Site.domain.in_(list(wanted))))}
    plan, conflicts = {}, []
    for domain, (sector,) in sorted(wanted.items()):
        old = current.get(domain)
        if old == sector:
            continue
        if old and not update_sector:
            conflicts.append(f"  {domain}: {old} -> {sector}")
        plan[domain] = (old, sector)
    if conflicts:
        raise ImportRejected("\n".join([
            f"{len(conflicts)} ta saytning sektori bazadagidan farq qiladi — partiya rad etildi "
            "(ataylab yangilash uchun: --update-sector):", *conflicts]))
    for domain, (old, sector) in plan.items():
        if old:
            log.warning("--update-sector: %s: %s -> %s", domain, old, sector)
    return plan


def _apply_sectors(s, plan) -> list[dict]:
    """Mavjud saytlarga sektor o'zgarishlari (yangi saytlar sektor bilan yaratiladi)."""
    changes = []
    for site in s.scalars(select(Site).where(Site.pool == "research",
                                             Site.domain.in_(list(plan)))):
        old, sector = plan[site.domain]
        site.sector = sector
        changes.append({"site": site.domain, "old": old, "new": sector})
    return changes


def _reject_attempts_on_research_scans(s) -> None:
    """--replace research skanlarini o'chiradi; attempts.scan_id ularga bog'langan
    bo'lsa (ON DELETE yo'q), FK xatosi o'rniga tushunarli xabar bilan to'xtaydi."""
    rows = s.execute(select(Site.domain, func.count(Attempt.id))
                     .join(Scan, Scan.id == Attempt.scan_id).join(Site, Site.id == Scan.site_id)
                     .where(Site.pool == "research").group_by(Site.domain)
                     .order_by(Site.domain)).all()
    if rows:
        total = sum(n for _, n in rows)
        listed = ", ".join(f"{d} ({n})" for d, n in rows[:5]) + (" …" if len(rows) > 5 else "")
        raise ImportRejected(
            f"research skanlariga {total} ta attempts yozuvi bog'langan: {listed} — --replace "
            "skanlarni o'chiradi, attempts esa ularga havola qiladi; research hovuzi "
            "o'zgartirilmadi (skanlarni joyida qayta baholash: --reanalyze)")


def import_research(session_factory, path: str | Path, *, disclosure: str = "anonymized",
                    note: str | None = None, replace: bool = False,
                    allow_test_hosts: bool = False, reanalyze: bool = False,
                    allow_rules_diff: bool = False, update_sector: bool = False) -> dict:
    """allow_test_hosts — sinov/zaxira domenlari (badssl, .example ...) bo'lgan
    partiyani qabul qilish; faqat ENV=dev va lokal bazada (cli: devmode.dev_allowed).
    reanalyze, allow_rules_diff, update_sector — modul izohida."""
    if allow_rules_diff and not reanalyze:
        raise ImportRejected("--allow-rules-diff faqat --reanalyze bilan ma'noga ega")
    if reanalyze and replace:
        raise ImportRejected("--reanalyze mavjud skanlarni joyida yangilaydi: --replace bilan "
                             "birga ishlatilmaydi")
    path = Path(path)
    raw = path.read_bytes()
    note = note or f"import-research: {path.name}"

    # 1. Butun faylni bazaga tegmasdan o'qish va tekshirish
    items, reasons, errors, lines = [], Counter(), [], 0
    for i, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        if not line.strip():
            continue
        lines += 1
        try:
            items.append((i, *_parse(line)))
        except _Skip as e:
            reasons[e.reason] += 1
            errors.append(f"{path.name}:{i}: {e.reason}" + (f" — {e}" if str(e) != e.reason else ""))
    if not items:
        raise ImportRejected(f"{path.name} da yaroqli yozuv yo'q ({lines} qator): "
                             "research hovuzi o'zgartirilmadi")
    test_hosts = sorted({host for *_, host in items if is_test_host(host)})
    if test_hosts and not allow_test_hosts:
        raise ImportRejected(
            f"{path.name} da sinov/zaxira domenlari bor ({', '.join(test_hosts[:3])}"
            f"{' …' if len(test_hosts) > 3 else ''}): bunday ma'lumot faqat lokal dev bazaga "
            "(SERGAK_API_ENV=dev) import qilinadi — research hovuzi o'zgartirilmadi")
    base = {"lines": lines, "skipped": sum(reasons.values()), "skipped_reasons": dict(reasons),
            "errors": errors}
    if reanalyze:
        return {**base, **_reanalyze_in_place(session_factory, path, items,
                                              allow_rules_diff=allow_rules_diff,
                                              update_sector=update_sector)}

    versions = Counter(report.rules_version or "null" for _, _, report, _, _ in items)
    other = {v: n for v, n in versions.items() if v != RULES_VERSION}
    if other:
        log.warning("%s: %d ta yozuv joriy qoidalar versiyasida (%s) emas: %s — /stats ularni "
                    "hisobga olmaydi (n_other_rules)", path.name, sum(other.values()),
                    RULES_VERSION, dict(sorted(other.items())))

    with session_factory() as s:
        # 2. Faqat butun partiya: mavjud hovuzga qisman qo'shish yo'q
        current = active_batch(s)
        research_ids = select(Site.id).where(Site.pool == "research")
        existing = s.scalar(select(func.count()).select_from(Scan)
                            .where(Scan.site_id.in_(research_ids)))
        if (current is not None or existing) and not replace:
            since = f" (partiya #{current.id}, {current.imported_at:%Y-%m-%d %H:%M} UTC)" \
                if current is not None else ""
            raise ImportRejected(
                f"research hovuzida allaqachon {existing} ta skan bor{since}: qisman qo'shish "
                "mumkin emas — butun hovuzni almashtirish uchun --replace")
        plan = _sector_plan(s, items, update_sector)
        replaced = None
        if replace:
            _reject_attempts_on_research_scans(s)
            s.execute(delete(Scan).where(Scan.site_id.in_(research_ids)))
            if current is not None:
                current.replaced_at, replaced = utcnow(), current.id
        sector_changes = _apply_sectors(s, plan)

        batch = ResearchBatch(imported_at=utcnow(), source_name=path.name,
                              sha256=hashlib.sha256(raw).hexdigest(), lines=lines,
                              imported=0, skipped=sum(reasons.values()))
        s.add(batch)

        # 3. Yozish (partiya ichidagi takrorlar bitta deb olinadi)
        seen, duplicates, collected = set(), 0, []
        for _, entry, report, vantage, host in items:
            domain = site_domain(host)
            key = (domain, report.evidence.collected_at, vantage)
            if key in seen:
                duplicates += 1
                continue
            seen.add(key)
            site = get_or_create_site(s, domain, "research", sector=entry.get("sector"),
                                      disclosure=disclosure, note=note)
            d = report.to_dict()
            s.add(Scan(site=site, url=report.evidence.url, cooldown_key=org_domain(domain),
                       status="done", source="import", vantage=vantage,
                       collected_at=report.evidence.collected_at, created_at=utcnow(),
                       finished_at=utcnow(), engine_version=d["engine_version"],
                       schema_version=d["schema_version"], rules_version=d["rules_version"],
                       valid=d["valid"],
                       complete=d["complete"], http_tls_verified=d["http_tls_verified"],
                       report=d, batch=batch))
            collected.append(report.evidence.collected_at)
        batch.imported = len(seen)
        dated = sorted(c for c in collected if c)
        batch.collected_from, batch.collected_to = (dated[0], dated[-1]) if dated else (None, None)
        s.commit()
        info = {"id": batch.id, "imported_at": batch.imported_at.isoformat(),
                "sha256": batch.sha256, "collected_from": batch.collected_from,
                "collected_to": batch.collected_to}

    return {**base, "mode": "import", "imported": len(seen), "duplicates": duplicates,
            "batch": info, "replaced_batch": replaced,
            "rules_versions": dict(sorted(versions.items())), "sector_changes": sector_changes}


def _reanalyze_in_place(session_factory, path: Path, items, *, allow_rules_diff: bool,
                        update_sector: bool) -> dict:
    """--reanalyze: partiyadagi har bir yozuv bazadagi mavjud research skaniga
    moslanadi va shu skan joyida qayta baholanadi (id, attempts, batch_id, sayt
    havolalari o'zgarmaydi; yangi partiya yaratilmaydi).

    Moslash kaliti: (sayt, evidence.collected_at, vantage) — importer takrorlarni
    ham shu kalit bilan aniqlaydi — va qo'shimcha shart: bazadagi hisobot dalili
    fayldagi dalil bilan to'liq bir xil. Mos skan topilmasa, bir nechta topilsa
    yoki dalil farq qilsa — butun partiya rad etiladi (ro'yxat bilan). Qayta
    baholash bazadagi saqlangan hisobot ustida; status/q farqi bo'lsa — rad
    (faqat allow_rules_diff bilan qabul)."""
    engine, at = Engine(), utc_now_iso()
    with session_factory() as s:
        index: dict[tuple, list[Scan]] = {}
        research = s.execute(select(Scan, Site.domain).join(Site, Site.id == Scan.site_id)
                             .where(Site.pool == "research")).all()
        for scan, domain in research:
            index.setdefault((domain, scan.collected_at or "", scan.vantage or ""), []).append(scan)

        matched, problems, seen, duplicates = [], [], set(), 0
        for i, _, report, vantage, host in items:
            key = (site_domain(host), report.evidence.collected_at or "", vantage)
            if key in seen:
                duplicates += 1
                continue
            seen.add(key)
            where = f"  {path.name}:{i}  {key[0]}  collected_at={key[1] or '—'}  vantage={vantage}"
            cands = index.get(key, [])
            if not cands:
                problems.append(f"{where}: bazada mos skan yo'q")
                continue
            if len(cands) > 1:
                problems.append(f"{where}: bazada {len(cands)} ta mos skan (noaniq)")
                continue
            stored = Report.from_dict(cands[0].report)
            if stored.evidence != report.evidence:
                problems.append(f"{where}: bazadagi skan dalili fayldagidan farq qiladi")
                continue
            matched.append((cands[0], stored, host))
        if problems:
            raise ImportRejected("\n".join([
                f"{path.name}: {len(problems)} ta yozuv bazadagi research skaniga moslanmadi — "
                "partiya rad etildi, hech narsa o'zgartirilmadi:", *problems[:MAX_LISTED_DIFFS],
                *([f"  … yana {len(problems) - MAX_LISTED_DIFFS} ta"]
                  if len(problems) > MAX_LISTED_DIFFS else [])]))

        plan = _sector_plan(s, items, update_sector)
        before = Counter(stored.rules_version or "null" for _, stored, _ in matched)
        rules_diffs, updates = [], []
        for scan, stored, host in matched:
            new = engine.reanalyze(stored, at=at)
            rules_diffs += [(host, *d) for d in findings_diff(stored, new)]
            updates.append((scan, new))
        if rules_diffs and not allow_rules_diff:
            raise ImportRejected(
                "\n".join([f"{path.name}: qayta baholashda {len(rules_diffs)} ta topilmaning "
                           "status/q qiymati asl hisobotdan farq qildi — partiya rad etildi "
                           "(yangi qoidalar versiyasi uchun ataylab: --allow-rules-diff):",
                           *_diff_lines(rules_diffs)]))
        for host, cid, old, new in rules_diffs:
            log.warning("--allow-rules-diff: %s %s: %s -> %s", host, cid, old, new)

        for scan, new in updates:
            d = new.to_dict()
            scan.report = d
            scan.schema_version, scan.rules_version = d["schema_version"], d["rules_version"]
            scan.engine_version = d["engine_version"]
            scan.valid, scan.complete = d["valid"], d["complete"]
            scan.http_tls_verified = d["http_tls_verified"]
        sector_changes = _apply_sectors(s, plan)
        not_covered = len(research) - len(matched)
        if not_covered:
            log.warning("%s: bazadagi %d ta research skani partiyada yo'q — qayta baholanmadi",
                        path.name, not_covered)
        after = Counter(scan.rules_version or "null" for scan, _ in research)
        batches = sorted({scan.batch_id for scan, _, _ in matched if scan.batch_id is not None})
        s.commit()

    return {"mode": "reanalyze", "updated": len(updates), "duplicates": duplicates,
            "batches": batches, "not_covered": not_covered,
            "rules_versions_before": dict(sorted(before.items())),
            "rules_versions": dict(sorted(after.items())),
            "rules_diffs": [{"site": h, "check_id": c, "old": o, "new": n}
                            for h, c, o, n in rules_diffs],
            "sector_changes": sector_changes}


def summary_text(result: dict) -> str:
    """Import yakuni (konsol uchun): sonlar va o'tkazib yuborilganlar sabablari."""
    if result.get("mode") == "reanalyze":
        out = [f"Qayta baholash yakuni (--reanalyze, joyida): {result['lines']} qator — "
               f"{result['updated']} ta skan yangilandi, {result['duplicates']} ta takroriy, "
               f"{result['skipped']} ta o'tkazib yuborildi; partiyalar: "
               f"{', '.join(f'#{b}' for b in result['batches']) or '—'}",
               f"Qoidalar versiyalari: oldin {result['rules_versions_before']}, keyin (butun "
               f"research hovuzi) {result['rules_versions']}; joriy {RULES_VERSION}"]
        if result["not_covered"]:
            out.append(f"⚠ bazadagi {result['not_covered']} ta research skani partiyada yo'q — "
                       "qayta baholanmadi")
    else:
        out = [f"Import yakuni: {result['lines']} qator — {result['imported']} ta import "
               f"qilindi, {result['duplicates']} ta takroriy, {result['skipped']} ta o'tkazib "
               "yuborildi"]
        b = result["batch"]
        out.append(f"Partiya #{b['id']} ({b['imported_at']}), ma'lumot davri: "
                   f"{b['collected_from']} — {b['collected_to']}"
                   + (f"; almashtirildi: partiya #{result['replaced_batch']}"
                      if result["replaced_batch"] else ""))
    other = {v: n for v, n in result.get("rules_versions", {}).items() if v != RULES_VERSION}
    if other:
        out.append(f"⚠ {sum(other.values())} ta yozuv boshqa qoidalar versiyasida: {other} — "
                   "/stats ularni hisobga olmaydi (n_other_rules)")
    if result.get("rules_diffs"):
        out.append(f"⚠ --allow-rules-diff: {len(result['rules_diffs'])} ta status/q farqi qabul "
                   "qilindi:")
        out += _diff_lines([(d["site"], d["check_id"], d["old"], d["new"])
                            for d in result["rules_diffs"]])
    for c in result.get("sector_changes", []):
        out.append(f"sektor: {c['site']}: {c['old'] or '—'} -> {c['new']}"
                   + (" (--update-sector)" if c["old"] else ""))
    if result["skipped"]:
        out.append("O'tkazib yuborilganlar sabablari:")
        for reason, n in sorted(result["skipped_reasons"].items(), key=lambda kv: -kv[1]):
            out.append(f"  {n:>4} × {reason}")
        for e in result["errors"]:
            out.append(f"         {e}")
    return "\n".join(out)
