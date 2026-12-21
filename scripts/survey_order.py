"""uz100 (c): tasodifiy tartib va E/M kodlash jadvali (studies/uz100/sampling.md §6, §13).

    python scripts/survey_order.py order research/uz100            # frames/ -> order.json
    python scripts/survey_order.py coding research/uz100 --upto 150 # coding.csv (1..150)
    python scripts/survey_order.py coding research/uz100 --upto 200 # keyingi partiya qo'shiladi

Tartib (§6): freym host'lari alfavit bo'yicha saralanadi va
`random.Random(f"20261220:{sektor}")` bilan aralashtiriladi. Sektorlar: F, G, T va EM
(E va M umumiy Tranco freymi, bitta tartib — §13, 2026-12-21). Tranco o'rni tartibga ham,
kodlash jadvaliga ham kirmaydi.

order.json bir marta yoziladi: qayta ishga tushirilganda tartib qayta hosil qilinadi va
mavjud fayl bilan solishtiriladi (farq bo'lsa — xato). coding.csv faqat oxiriga
kengaytiriladi: mavjud qatorlar (berilgan kodlar) o'zgartirilmaydi.

F/G/T freymidagi EM domenlari (§4: boshqa sektor tashkiloti E/M sifatida olinmaydi)
jadvalda oldindan to'ldiriladi: sector=other, criterion="§4: F/G/T freymida",
note=freym(lar). Bu har partiyada avtomatik qo'llanadi (faqat bo'sh qatorlarga);
preflight ham ularni `other-sector-frame` sababi bilan chiqaradi.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import random
import sys
from pathlib import Path

SEED = 20261220
SECTORS = ("F", "G", "T", "EM")
CODING_COLUMNS = ("order", "domain", "sector", "criterion", "note")
FIRST_BATCH, NEXT_BATCH = 150, 50
OTHER_FRAME_CRITERION = "§4: F/G/T freymida"


class OrderError(RuntimeError):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def frame_hosts(path: Path) -> list[str]:
    with path.open(newline="", encoding="utf-8") as fh:
        hosts = [row["host"] for row in csv.DictReader(fh)]
    if len(set(hosts)) != len(hosts):
        raise OrderError(f"{path.name}: freymda takror host bor")
    return hosts


def shuffled(hosts: list[str], sector: str) -> list[str]:
    """§6: alfavit bo'yicha saralash, keyin sektor seed'i bilan aralashtirish."""
    out = sorted(hosts)
    random.Random(f"{SEED}:{sector}").shuffle(out)
    return out


def build_order(base: Path) -> dict:
    frames = base / "frames"
    sectors = {}
    for sec in SECTORS:
        p = frames / f"{sec}.csv"
        if not p.exists():
            raise OrderError(f"freym fayli yo'q: {p}")
        hosts = frame_hosts(p)
        sectors[sec] = {"seed": f"{SEED}:{sec}", "frame_file": p.name,
                        "frame_sha256": sha256(p), "size": len(hosts),
                        "order": shuffled(hosts, sec)}
    fj = frames / "frames.json"
    return {"protocol": "studies/uz100/sampling.md §6, §13 (2026-12-21)",
            "python": platform.python_version(),
            "shuffle": "random.Random(f'{seed}').shuffle(sorted(hosts))",
            "frames_json_sha256": sha256(fj) if fj.exists() else None,
            "sectors": sectors}


def write_order(base: Path) -> tuple[Path, str]:
    order = build_order(base)
    path = base / "order.json"
    if path.exists():
        old = json.loads(path.read_text(encoding="utf-8"))
        for sec in SECTORS:
            if old["sectors"][sec]["order"] != order["sectors"][sec]["order"] or \
                    old["sectors"][sec]["frame_sha256"] != order["sectors"][sec]["frame_sha256"]:
                raise OrderError(f"order.json mavjud va {sec} tartibi/freymi farq qiladi — "
                                 "qayta yozilmaydi")
        return path, sha256(path)
    path.write_text(json.dumps(order, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path, sha256(path)


def other_frames(base: Path, order: dict) -> dict[str, str]:
    """EM domeni -> u kirgan F/G/T freymlari ("F", "F/T"). Freym fayllari order.json
    tuzilgandagi bilan bir xil bo'lishi shart."""
    out: dict[str, list[str]] = {}
    for sec in ("F", "G", "T"):
        p = base / "frames" / f"{sec}.csv"
        if sha256(p) != order["sectors"][sec]["frame_sha256"]:
            raise OrderError(f"{p.name} order.json dagi freymdan farq qiladi")
        for h in frame_hosts(p):
            out.setdefault(h, []).append(sec)
    return {h: "/".join(v) for h, v in out.items()}


def write_coding(base: Path, upto: int) -> tuple[Path, int, int]:
    """coding.csv ni EM tartibining 1..upto o'rinlarigacha yaratadi yoki kengaytiradi."""
    order_path = base / "order.json"
    if not order_path.exists():
        raise OrderError("order.json yo'q — avval `order` buyrug'i")
    order = json.loads(order_path.read_text(encoding="utf-8"))
    em = order["sectors"]["EM"]["order"]
    other = other_frames(base, order)
    upto = min(upto, len(em))
    path = base / "coding.csv"
    rows: list[dict] = []
    if path.exists():
        with path.open(newline="", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            if tuple(reader.fieldnames or ()) != CODING_COLUMNS:
                raise OrderError("coding.csv ustunlari kutilganidan farq qiladi")
            rows = list(reader)
        for i, r in enumerate(rows, 1):
            if r["order"] != str(i) or r["domain"] != em[i - 1]:
                raise OrderError(f"coding.csv {i}-qatori EM tartibiga mos emas")
        if upto < len(rows):
            raise OrderError(f"coding.csv da {len(rows)} qator bor; qisqartirilmaydi")
    before = len(rows)
    rows += [{"order": str(i), "domain": em[i - 1], "sector": "", "criterion": "", "note": ""}
             for i in range(before + 1, upto + 1)]
    for r in rows:                      # faqat bo'sh qatorlar; berilgan kod o'zgarmaydi
        if r["domain"] in other and not (r["sector"] or r["criterion"] or r["note"]):
            r.update(sector="other", criterion=OTHER_FRAME_CRITERION, note=other[r["domain"]])
    tmp = path.with_suffix(".csv.tmp")
    with tmp.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=CODING_COLUMNS)
        w.writeheader()
        w.writerows(rows)
    tmp.replace(path)
    return path, before, len(rows)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=("order", "coding"))
    ap.add_argument("dir", type=Path, help="research/uz100")
    ap.add_argument("--upto", type=int, default=FIRST_BATCH,
                    help=f"EM tartibidagi oxirgi o'rin (birinchi partiya {FIRST_BATCH}, "
                         f"keyingilari +{NEXT_BATCH})")
    args = ap.parse_args(argv)
    try:
        if args.command == "order":
            path, digest = write_order(args.dir)
            o = json.loads(path.read_text(encoding="utf-8"))
            print(f"{path}: sha256={digest}")
            print("hajmlar:", {s: v["size"] for s, v in o["sectors"].items()},
                  "python", o["python"])
        else:
            path, before, after = write_coding(args.dir, args.upto)
            print(f"{path}: {before} -> {after} qator")
    except OrderError as e:
        print(f"XATO: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
