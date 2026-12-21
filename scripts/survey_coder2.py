"""uz100: ikkinchi kodlovchi tanlovi va Cohen κ (studies/uz100/sampling.md §4).

    python scripts/survey_coder2.py sample research/uz100   # yangi to'liq partiyalar uchun
    python scripts/survey_coder2.py kappa research/uz100    # ikkala fayl to'lgach

Partiyalar (§13): 1 — coding.csv 1..150 qatorlari; n >= 2 — keyingi 50 talik qatorlar.
Har to'liq partiyadan asosiy kodlovchi kodlashi kerak bo'lgan qatorlar (F/G/T freymidagi
oldindan "other" qilinganlar emas — ular order.json freymlaridan aniqlanadi, asosiy
kodlarga bog'liq emas) ichidan ceil(20%) qator: 1-partiya seed "20261220:coder2", keyingilari
"20261220:coder2:<partiya>". Tanlov coding_coder2.csv oxiriga qo'shiladi (faqat order va
domain, kod ustunlari bo'sh); coder2_sample.json ga partiya bo'yicha seed, pool va qatorlar
xeshi yoziladi. Oldingi tanlov o'zgarmaydi. `survey_order.py coding` yangi partiya qo'shganda
shu tanlov avtomatik bajariladi. κ barcha partiyalar bo'yicha birgalikda.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import survey_order as so  # noqa: E402

SEED = "20261220:coder2"
SHARE = 0.20
CATEGORIES = ("E", "M", "other")


class Coder2Error(RuntimeError):
    pass


def batch_range(b: int) -> tuple[int, int]:
    """Partiya b ning coding.csv dagi o'rinlari (1 dan, ikkala chegara ham kiradi)."""
    if b == 1:
        return 1, so.FIRST_BATCH
    start = so.FIRST_BATCH + (b - 2) * so.NEXT_BATCH + 1
    return start, start + so.NEXT_BATCH - 1


def batch_seed(b: int) -> str:
    return SEED if b == 1 else f"{SEED}:{b}"


def eligible_rows(base: Path, lo: int = 1, hi: int | None = None) -> list[dict]:
    order = json.loads((base / "order.json").read_text(encoding="utf-8"))
    other = so.other_frames(base, order)
    return [{"order": r["order"], "domain": r["domain"]}
            for r in so.read_coding(base / "coding.csv")
            if r["domain"] not in other and lo <= int(r["order"]) <= (hi or 10**9)]


def list_sha256(rows: list[dict]) -> str:
    text = "\n".join(f"{r['order']},{r['domain']}" for r in rows) + "\n"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_meta(path: Path) -> dict:
    if not path.exists():
        return {"batches": []}
    meta = json.loads(path.read_text(encoding="utf-8"))
    if "batches" not in meta:                       # birinchi format: faqat 1-partiya
        lo, hi = batch_range(1)
        meta = {"batches": [{"batch": 1, "range": [lo, hi], **meta}]}
    return meta


def all_rows(meta: dict) -> list[list]:
    return [row for b in meta["batches"] for row in b["rows"]]


def sample(base: Path) -> list[dict]:
    """Hali tanlanmagan har to'liq partiya uchun 20% tanlov. Qaytaradi: yangi partiyalar."""
    out_csv, meta_path = base / "coding_coder2.csv", base / "coder2_sample.json"
    meta = load_meta(meta_path)
    existing = so.read_coding(out_csv) if out_csv.exists() else []
    if [[int(r["order"]), r["domain"]] for r in existing] != all_rows(meta):
        raise Coder2Error("coding_coder2.csv coder2_sample.json dagi ro'yxatdan farq qiladi")
    n_rows = len(so.read_coding(base / "coding.csv"))
    new = []
    b = len(meta["batches"]) + 1
    while batch_range(b)[1] <= n_rows:
        lo, hi = batch_range(b)
        pool = eligible_rows(base, lo, hi)
        n = math.ceil(SHARE * len(pool))
        picked = sorted(random.Random(batch_seed(b)).sample(pool, n), key=lambda r: int(r["order"]))
        new.append({"batch": b, "range": [lo, hi], "seed": batch_seed(b),
                    "method": "random.Random(seed).sample(pool, ceil(0.2*len(pool))); pool = "
                              "partiya qatorlari, F/G/T freymidagilardan tashqari, tartib bo'yicha",
                    "pool_size": len(pool), "pool_sha256": list_sha256(pool), "n": n,
                    "rows": [[int(r["order"]), r["domain"]] for r in picked],
                    "rows_sha256": list_sha256(picked)})
        b += 1
    if not new:
        return []
    rows = existing + [{"order": str(o), "domain": d, "sector": "", "criterion": "", "note": ""}
                       for x in new for o, d in x["rows"]]
    for x in new:
        meta["batches"].append(x)
    meta["all_rows_sha256"] = list_sha256([{"order": o, "domain": d} for o, d in all_rows(meta)])
    for path, writer in ((out_csv, "csv"), (meta_path, "json")):
        if path.exists():
            path.chmod(0o644)
        tmp = path.with_name(path.name + ".tmp")
        if writer == "csv":
            with tmp.open("w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=so.CODING_COLUMNS)
                w.writeheader()
                w.writerows(rows)
        else:
            tmp.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        tmp.replace(path)
    meta_path.chmod(0o444)
    return new


def cohen_kappa(a: list[str], b: list[str], categories=CATEGORIES) -> float:
    if len(a) != len(b) or not a:
        raise Coder2Error("kodlar ro'yxati bo'sh yoki uzunligi teng emas")
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[c] * cb[c] for c in categories) / (n * n)
    if pe == 1:
        return 1.0                                  # ikkalasi ham bitta toifa: to'liq mos
    return (po - pe) / (1 - pe)


def kappa(base: Path) -> dict:
    meta = load_meta(base / "coder2_sample.json")
    second = so.read_coding(base / "coding_coder2.csv")
    if not second or [[int(r["order"]), r["domain"]] for r in second] != all_rows(meta):
        raise Coder2Error("coding_coder2.csv qatorlari coder2_sample.json ro'yxatidan farq qiladi")
    first = {r["order"]: r for r in so.read_coding(base / "coding.csv")}
    a, b, unreachable = [], [], 0
    for r in second:
        p = first.get(r["order"])
        if p is None or p["domain"] != r["domain"]:
            raise Coder2Error(f"{r['order']}-qator coding.csv bilan mos emas")
        for who, x in (("asosiy", p), ("ikkinchi", r)):
            if x["sector"] not in CATEGORIES:
                raise Coder2Error(f"{r['order']}-qator: {who} kodlovchi kodi yo'q yoki noto'g'ri")
        if so.UNREACHABLE_CRITERION in (p["criterion"].strip(), r["criterion"].strip()):
            unreachable += 1            # birortasi "ochilmadi": mazmun bo'yicha kodlanmagan
            continue
        a.append(p["sector"])
        b.append(r["sector"])
    confusion = {f"{x}|{y}": c for (x, y), c in sorted(Counter(zip(a, b)).items())}
    return {"batches": len(meta["batches"]), "sampled": len(second),
            "excluded_unreachable": unreachable, "n": len(a), "kappa": round(cohen_kappa(a, b), 4),
            "agreement": round(sum(x == y for x, y in zip(a, b)) / len(a), 4),
            "confusion_primary|second": confusion}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=("sample", "kappa"))
    ap.add_argument("dir", type=Path)
    args = ap.parse_args(argv)
    try:
        r = sample(args.dir) if args.command == "sample" else kappa(args.dir)
    except (Coder2Error, so.OrderError) as e:
        print(f"XATO: {e}", file=sys.stderr)
        return 2
    if args.command == "sample":
        if not r:
            print("yangi to'liq partiya yo'q")
        for x in r:
            print(f"partiya {x['batch']} ({x['range'][0]}–{x['range'][1]}): pool {x['pool_size']}, "
                  f"tanlandi {x['n']}, rows_sha256={x['rows_sha256']}")
    else:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
