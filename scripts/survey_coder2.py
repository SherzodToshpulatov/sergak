"""uz100: ikkinchi kodlovchi tanlovi va Cohen κ (studies/uz100/sampling.md §4).

    python scripts/survey_coder2.py sample research/uz100   # coding_coder2.csv + coder2_sample.json
    python scripts/survey_coder2.py kappa research/uz100    # ikkala fayl to'lgach

Tanlov: coding.csv dagi asosiy kodlovchi kodlashi kerak bo'lgan qatorlar (F/G/T freymidagi
oldindan "other" qilinganlar emas — ular order.json freymlaridan qayta aniqlanadi, asosiy
kodlovchining kodlariga bog'liq emas) ichidan ceil(20%) qator,
`random.Random("20261220:coder2").sample(...)`. coding_coder2.csv da faqat order va domain;
kod ustunlari bo'sh (asosiy kodlar ko'rinmaydi). Seed, qatorlar ro'yxati va uning xeshi
coder2_sample.json ga yoziladi; fayllar qayta yozilmaydi.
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


def eligible_rows(base: Path) -> list[dict]:
    order = json.loads((base / "order.json").read_text(encoding="utf-8"))
    other = so.other_frames(base, order)
    return [{"order": r["order"], "domain": r["domain"]}
            for r in so.read_coding(base / "coding.csv") if r["domain"] not in other]


def list_sha256(rows: list[dict]) -> str:
    text = "\n".join(f"{r['order']},{r['domain']}" for r in rows) + "\n"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sample(base: Path) -> dict:
    out_csv, meta_path = base / "coding_coder2.csv", base / "coder2_sample.json"
    if out_csv.exists() or meta_path.exists():
        raise Coder2Error("coding_coder2.csv / coder2_sample.json mavjud — qayta yozilmaydi")
    pool = eligible_rows(base)
    n = math.ceil(SHARE * len(pool))
    picked = random.Random(SEED).sample(pool, n)
    picked.sort(key=lambda r: int(r["order"]))
    with out_csv.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=so.CODING_COLUMNS)
        w.writeheader()
        for r in picked:
            w.writerow({**r, "sector": "", "criterion": "", "note": ""})
    meta = {"seed": SEED, "method": "random.Random(seed).sample(pool, ceil(0.2*len(pool))); "
                                     "pool = coding.csv qatorlari, F/G/T freymidagilardan tashqari, "
                                     "tartib bo'yicha",
            "pool_size": len(pool), "pool_sha256": list_sha256(pool), "n": n,
            "rows": [[int(r["order"]), r["domain"]] for r in picked],
            "rows_sha256": list_sha256(picked),
            "coding_rows_at_sampling": len(so.read_coding(base / "coding.csv"))}
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return meta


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
    meta = json.loads((base / "coder2_sample.json").read_text(encoding="utf-8"))
    second = so.read_coding(base / "coding_coder2.csv")
    if [[int(r["order"]), r["domain"]] for r in second] != meta["rows"]:
        raise Coder2Error("coding_coder2.csv qatorlari coder2_sample.json ro'yxatidan farq qiladi")
    first = {r["order"]: r for r in so.read_coding(base / "coding.csv")}
    a, b = [], []
    for r in second:
        p = first.get(r["order"])
        if p is None or p["domain"] != r["domain"]:
            raise Coder2Error(f"{r['order']}-qator coding.csv bilan mos emas")
        for who, x in (("asosiy", p), ("ikkinchi", r)):
            if x["sector"] not in CATEGORIES:
                raise Coder2Error(f"{r['order']}-qator: {who} kodlovchi kodi yo'q yoki noto'g'ri")
        a.append(p["sector"])
        b.append(r["sector"])
    confusion = {f"{x}|{y}": c for (x, y), c in sorted(Counter(zip(a, b)).items())}
    return {"n": len(a), "kappa": round(cohen_kappa(a, b), 4),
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
        print(f"pool {r['pool_size']}, tanlandi {r['n']}, rows_sha256={r['rows_sha256']}")
    else:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
