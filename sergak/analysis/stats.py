"""Research hovuzi (yoki review papkasi) bo'yicha tavsifiy statistika.

Tarmoqqa chiqmaydi va ballash og'irliklarini ishlatmaydi: har bir check
alohida, faqat holat (status) va q bo'yicha sanaladi.

Kirish:
    pool.jsonl  — research yozuvlari (har qatorda bitta, "report" maydoni bilan;
                  sektor yozuvning "sector" maydonidan olinadi);
    papka       — har biri bitta hisobot bo'lgan *.json fayllar (review/), sektorsiz;
    fayl.json   — bitta hisobot.

Faqat complete=True va valid=True hisobotlar olinadi; qolganlari sababi bilan
sanaladi. Bir sayt (sergak.sitekey.site_key: "www." siz host — sergak-api bilan
bir xil ta'rif) bir necha marta uchrasa, eng oxirgi (collected_at) yaroqli yozuv
olinadi — n "baholangan saytlar soni" bo'lishi uchun; takrorlar soni ko'rsatiladi.

Har bir check uchun:
    n               — baholangan saytlar (NOT_APPLICABLE va NOT_MEASURED chiqariladi)
    o'rnatilganlik  — present / n
    samaradorlik    — ok / present
    soxta xavfsizlik — (present va q < 1) / present; q = 0.5, q = 0 va boshqa
                      oraliq qiymatlar (masalan, cookie ulushi) alohida
    sabablar        — present va q < 1 bo'lgan topilmalar issues matni, top 5
                      (raqamlar N ga, URL'lar <url> ga almashtirib guruhlanadi)

DMARC va CAA: asosiy domendan meros qilingan (inherited_from) natijalar
"o'z yozuvi" va "meros" kesimlarida alohida ham sanaladi.
"""
from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from sergak.checks.base import Status
from sergak.engine import Report
from sergak.scoring import SERGAK_V2
from sergak.sitekey import site_key

TOP_ISSUES = 5
NO_SECTOR = "(sektor yo'q)"
ALL = "hammasi"
INHERITABLE = ("dmarc", "caa")          # meros kesimi bo'lgan check'lar

_URL = re.compile(r"\b(?:https?|tls|dns)://\S+?(?=[\s);,]|:(?:\s|$)|$)|\bdns:\S+")
_NUM = re.compile(r"\d+(?:\.\d+)*")


@dataclass
class Record:
    url: str
    report: Report
    sector: str | None = None
    vantage: str = ""
    collected_at: str = ""
    source: str = ""                    # fayl yoki fayl:qator — xabarlar uchun
    site: str = ""                      # site_key(url); bo'sh bo'lsa url dan hisoblanadi

    def __post_init__(self):
        self.site = self.site or site_key(self.url)


@dataclass
class Loaded:
    records: list[Record] = field(default_factory=list)       # ishlatiladiganlar
    total: int = 0
    skipped: Counter = field(default_factory=Counter)        # sabab -> soni
    unreadable: list[str] = field(default_factory=list)      # "manba: xato"


def normalize_issue(text: str) -> str:
    return _NUM.sub("N", _URL.sub("<url>", text)).strip()


# --- O'qish ------------------------------------------------------------------

def _raw_items(path: Path):
    """(manba, xom matn, research yozuvimi) ketma-ketligi. JSON bu yerda
    o'qilmaydi: generator ichidagi istisno qolgan yozuvlarni ham yo'qotardi."""
    if path.is_dir():
        for p in sorted(path.glob("*.json")):
            yield str(p), p.read_text(encoding="utf-8"), False
    elif path.suffix == ".jsonl":
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if line.strip():
                yield f"{path}:{i}", line, True
    else:
        yield str(path), path.read_text(encoding="utf-8"), False


def load(path: str | Path) -> Loaded:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"topilmadi: {path}")
    out = Loaded()
    usable: dict[str, Record] = {}
    for source, text, is_entry in _raw_items(path):
        out.total += 1
        try:
            data = json.loads(text)
            entry, raw = (data, data["report"]) if is_entry else (None, data)
            if not isinstance(raw, dict) or not isinstance(entry or {}, dict):
                raise ValueError("yozuv JSON obyekt emas")
            rep = Report.from_dict(raw)
        except (ValueError, KeyError, TypeError) as e:
            out.skipped["o'qib bo'lmadi"] += 1
            out.unreadable.append(f"{source}: {e}")
            continue
        if not rep.valid:
            out.skipped["valid=False (xato yoki challenge sahifasi)"] += 1
            continue
        if not rep.complete:
            out.skipped["complete=False (o'lchanmagan check bor)"] += 1
            continue
        entry = entry or {}
        rec = Record(url=rep.evidence.url, report=rep, sector=entry.get("sector"),
                     vantage=entry.get("vantage") or rep.evidence.vantage,
                     collected_at=rep.evidence.collected_at, source=source)
        prev = usable.get(rec.site)
        if prev is not None:
            out.skipped["takroriy sayt (eng oxirgisi olindi)"] += 1
            if prev.collected_at > rec.collected_at:
                continue
        usable[rec.site] = rec
    out.records = list(usable.values())
    return out


# --- Hisoblash ---------------------------------------------------------------

def inherited_from(report: Report, check_id: str) -> str | None:
    dns = report.evidence.dns or {}
    data = dns.get(check_id) or {}
    if data.get("inherited_from"):
        return data["inherited_from"]
    if check_id == "dmarc" and data.get("inherited"):        # eski dalil
        return data.get("domain")
    return None


def _ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def check_stats(findings) -> dict:
    """Bitta check'ning topilmalari (har sayt uchun bittadan) bo'yicha."""
    evaluated = [f for f in findings
                 if f.status not in (Status.NOT_APPLICABLE, Status.NOT_MEASURED)]
    present = [f for f in evaluated if f.present]
    ok = [f for f in present if f.status == Status.OK]
    weak = [f for f in present if f.quality < 1]
    q_half = sum(1 for f in weak if f.quality == 0.5)
    q_zero = sum(1 for f in weak if f.quality == 0)
    reasons = Counter(normalize_issue(i) for f in weak for i in f.issues)
    return {
        "n": len(evaluated),
        "excluded_not_applicable": sum(1 for f in findings if f.status == Status.NOT_APPLICABLE),
        "excluded_not_measured": sum(1 for f in findings if f.status == Status.NOT_MEASURED),
        "present": len(present),
        "ok": len(ok),
        "weak": len(weak),
        "q_0_5": q_half,
        "q_0": q_zero,
        "q_other": len(weak) - q_half - q_zero,
        "installed": _ratio(len(present), len(evaluated)),
        "effective": _ratio(len(ok), len(present)),
        "theater": _ratio(len(weak), len(present)),
        "theater_q_0_5": _ratio(q_half, len(present)),
        "theater_q_0": _ratio(q_zero, len(present)),
        "top_issues": [{"issue": k, "count": v} for k, v in reasons.most_common(TOP_ISSUES)],
    }


def _check_order(records: list[Record]) -> list[str]:
    seen = {f.check_id for r in records for f in r.report.findings}
    order = [c for c in [*SERGAK_V2.check_ids, *SERGAK_V2.hygiene] if c in seen]
    return order + sorted(seen - set(order))


def group_stats(records: list[Record]) -> dict:
    rows = []
    for cid in _check_order(records):
        pairs = [(r, f) for r in records for f in r.report.findings if f.check_id == cid]
        rows.append({"check_id": cid, "subset": ALL, **check_stats([f for _, f in pairs])})
        if cid in INHERITABLE:
            own = [f for r, f in pairs if not inherited_from(r.report, cid)]
            inh = [f for r, f in pairs if inherited_from(r.report, cid)]
            rows.append({"check_id": cid, "subset": "o'z yozuvi", **check_stats(own)})
            rows.append({"check_id": cid, "subset": "meros", **check_stats(inh)})
    return {"sites": len(records), "checks": rows}


def compute(loaded: Loaded, by_sector: bool = False, source: str = "") -> dict:
    groups = {ALL: group_stats(loaded.records)}
    if by_sector:
        sectors = sorted({r.sector or NO_SECTOR for r in loaded.records})
        for s in sectors:
            groups[s] = group_stats([r for r in loaded.records if (r.sector or NO_SECTOR) == s])
    return {
        "source": source,
        "records_total": loaded.total,
        "used": len(loaded.records),
        "skipped": dict(loaded.skipped),
        "skipped_total": sum(loaded.skipped.values()),
        "unreadable": loaded.unreadable,
        "by_sector": by_sector,
        "groups": groups,
    }


# --- Chiqish -----------------------------------------------------------------

def _pct(x: float | None) -> str:
    return "—" if x is None else f"{100 * x:5.1f}%"


def render_table(result: dict) -> str:
    out = [f"Manba: {result['source']}",
           f"Yozuvlar: {result['records_total']}, ishlatildi: {result['used']}, "
           f"tashlab yuborildi: {result['skipped_total']}"]
    for reason, n in sorted(result["skipped"].items()):
        out.append(f"    {reason}: {n}")
    for u in result["unreadable"]:
        out.append(f"    o'qilmadi — {u}")
    header = (f"{'check':<14} {'kesim':<11} {'n':>4} {'o`rnat.':>7} {'samara':>7} "
              f"{'soxta':>7} {'q=0.5':>7} {'q=0':>7} {'boshqa':>6}")
    for name, g in result["groups"].items():
        out += ["", f"== {name} (saytlar: {g['sites']}) ==", header, "-" * len(header)]
        for r in g["checks"]:
            out.append(f"{r['check_id']:<14} {r['subset']:<11} {r['n']:>4} "
                       f"{_pct(r['installed']):>7} {_pct(r['effective']):>7} "
                       f"{_pct(r['theater']):>7} {_pct(r['theater_q_0_5']):>7} "
                       f"{_pct(r['theater_q_0']):>7} {r['q_other']:>6}")
        reasons = [(r, i) for r in g["checks"] if r["subset"] == ALL for i in r["top_issues"]]
        if reasons:
            out.append("\nEng ko'p sabablar (q < 1):")
            for cid in dict.fromkeys(r["check_id"] for r, _ in reasons):
                out.append(f"  {cid}:")
                for r, i in reasons:
                    if r["check_id"] == cid:
                        out.append(f"    {i['count']:>3} × {i['issue']}")
    out.append("\no'rnat. = present/n; samara = ok/present; soxta = (present va q<1)/present; "
               "q=0.5, q=0 — soxta ulushining qismlari; boshqa — 0<q<1, q≠0.5 bo'lganlar soni.")
    return "\n".join(out) + "\n"


CSV_FIELDS = ["group", "check_id", "subset", "n", "excluded_not_applicable",
              "excluded_not_measured", "present", "ok", "weak", "q_0_5", "q_0", "q_other",
              "installed", "effective", "theater", "theater_q_0_5", "theater_q_0", "top_issues"]


def render_csv(result: dict) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    w.writeheader()
    for name, g in result["groups"].items():
        for r in g["checks"]:
            row = {k: r.get(k) for k in CSV_FIELDS if k not in ("group", "top_issues")}
            row["group"] = name
            row["top_issues"] = " | ".join(f"{i['count']}× {i['issue']}" for i in r["top_issues"])
            w.writerow(row)
    return buf.getvalue()


def render_json(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=2)
