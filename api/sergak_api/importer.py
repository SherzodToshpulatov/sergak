"""`sergak-api import-research research/pool.jsonl [--replace]`

Research skanlari veb orqali emas, CLI orqali (vantage bilan) bajariladi va
shu yo'l bilan import qilinadi. Research hovuzi faqat BUTUN PARTIYA (snapshot)
sifatida import qilinadi:

  - hovuz bo'sh bo'lsa — fayl bitta partiya sifatida yoziladi;
  - hovuzda allaqachon ma'lumot bo'lsa — qisman qo'shish rad etiladi;
    --replace bilan butun hovuz almashtiriladi: eski partiya replaced_at bilan
    belgilanadi, uning skanlari o'chiriladi. Saytlar (disclosure qarorlari va
    ularning tarixi, anon kodlar) saqlanib qoladi.

Butun fayl avval (bazaga tegmasdan) o'qiladi va tekshiriladi, keyin bitta
tranzaksiyada yoziladi. Yaroqli yozuvi bo'lmagan fayl hovuzni almashtirmaydi.
Har bir yozuv Report.from_dict orqali o'qiladi (sxema tekshiruvi);
o'tkazib yuborilganlar soni va sabablari natijada qaytariladi.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import delete, func, select

from sergak.collectors.dnsrec import org_domain
from sergak.engine import Report, UnsupportedSchema
from sergak.evidence import SchemaError
from sergak_api.devmode import is_test_host
from sergak_api.models import ResearchBatch, Scan, Site, utcnow
from sergak_api.sites import get_or_create_site
from sergak_api.urls import site_domain


class ImportRejected(Exception):
    pass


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


def import_research(session_factory, path: str | Path, *, disclosure: str = "anonymized",
                    note: str | None = None, replace: bool = False,
                    allow_test_hosts: bool = False) -> dict:
    """allow_test_hosts — sinov/zaxira domenlari (badssl, .example ...) bo'lgan
    partiyani qabul qilish; faqat ENV=dev va lokal bazada (cli: devmode.dev_allowed)."""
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
        replaced = None
        if replace:
            s.execute(delete(Scan).where(Scan.site_id.in_(research_ids)))
            if current is not None:
                current.replaced_at, replaced = utcnow(), current.id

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
            if entry.get("sector"):
                site.sector = entry["sector"]
            d = report.to_dict()
            s.add(Scan(site=site, url=report.evidence.url, cooldown_key=org_domain(domain),
                       status="done", source="import", vantage=vantage,
                       collected_at=report.evidence.collected_at, created_at=utcnow(),
                       finished_at=utcnow(), engine_version=d["engine_version"],
                       schema_version=d["schema_version"], valid=d["valid"],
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

    return {"lines": lines, "imported": len(seen), "duplicates": duplicates,
            "skipped": sum(reasons.values()), "skipped_reasons": dict(reasons),
            "errors": errors, "batch": info, "replaced_batch": replaced}


def summary_text(result: dict) -> str:
    """Import yakuni (konsol uchun): sonlar va o'tkazib yuborilganlar sabablari."""
    out = [f"Import yakuni: {result['lines']} qator — {result['imported']} ta import qilindi, "
           f"{result['duplicates']} ta takroriy, {result['skipped']} ta o'tkazib yuborildi"]
    b = result["batch"]
    out.append(f"Partiya #{b['id']} ({b['imported_at']}), ma'lumot davri: "
               f"{b['collected_from']} — {b['collected_to']}"
               + (f"; almashtirildi: partiya #{result['replaced_batch']}"
                  if result["replaced_batch"] else ""))
    if result["skipped"]:
        out.append("O'tkazib yuborilganlar sabablari:")
        for reason, n in sorted(result["skipped_reasons"].items(), key=lambda kv: -kv[1]):
            out.append(f"  {n:>4} × {reason}")
        for e in result["errors"]:
            out.append(f"         {e}")
    return "\n".join(out)
