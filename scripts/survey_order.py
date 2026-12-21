"""uz100 (c): tasodifiy tartib va E/M kodlash jadvali (studies/uz100/sampling.md §6, §13).

    python scripts/survey_order.py order research/uz100            # frames/ -> order.json
    python scripts/survey_order.py coding research/uz100 --upto 150 # coding.csv (1..150)
    python scripts/survey_order.py coding research/uz100 --upto 200 # keyingi partiya qo'shiladi
    python scripts/survey_order.py code research/uz100              # interaktiv kodlash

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
import subprocess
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


# ---------- interaktiv kodlash ----------

CODE_KEYS = {"e": "E", "m": "M", "o": "other"}
# Kodlashda brauzerda ochilmagan sayt: mazmuni ko'rinmaydi — E/M dan chiqariladi (§13).
UNREACHABLE_KEY, UNREACHABLE_CRITERION = "x", "ochilmadi"


def read_coding(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if tuple(reader.fieldnames or ()) != CODING_COLUMNS:
            raise OrderError("coding.csv ustunlari kutilganidan farq qiladi")
        return list(reader)


def is_blank(r: dict) -> bool:
    return not (r["sector"] or r["criterion"] or r["note"])


def set_code(path: Path, order: str, sector: str, criterion: str, note: str = "") -> None:
    """Bitta qatorni yozadi (fayl qayta o'qiladi, atomik almashtiriladi). Qator bo'sh
    bo'lmasa — xato: berilgan kod o'zgartirilmaydi."""
    if sector not in CODE_KEYS.values() or not criterion.strip():
        raise OrderError("sector E/M/other va criterion bo'sh bo'lmasligi shart")
    rows = read_coding(path)
    row = next((r for r in rows if r["order"] == order), None)
    if row is None:
        raise OrderError(f"{order}-qator yo'q")
    if not is_blank(row):
        raise OrderError(f"{order}-qator allaqachon to'ldirilgan — o'zgartirilmaydi")
    row.update(sector=sector, criterion=criterion.strip(), note=note.strip())
    tmp = path.with_suffix(".csv.tmp")
    with tmp.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=CODING_COLUMNS)
        w.writeheader()
        w.writerows(rows)
    tmp.replace(path)


def open_in_browser(domain: str) -> None:
    subprocess.Popen(["xdg-open", f"https://{domain}"], stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)


def code_session(base: Path, ask=input, say=print, opener=open_in_browser) -> dict:
    """Bo'sh qatorlarni tartib bo'yicha ko'rsatadi; e/m/o + criterion (+ ixtiyoriy note)
    darhol faylga yoziladi. s — o'tkazib yuborish (oxirida qaytish taklif qilinadi),
    q — chiqish. To'ldirilgan qatorlar ko'rsatilmaydi va o'zgartirilmaydi."""
    path = base / "coding.csv"
    if not path.exists():
        raise OrderError("coding.csv yo'q — avval `coding` buyrug'i")
    queue = [(r["order"], r["domain"]) for r in read_coding(path) if is_blank(r)]
    done = skipped_total = 0
    while queue:
        skipped = []
        for i, (order, domain) in enumerate(queue):
            say(f"\n[{order}] {domain}   (qolgan: {len(queue) - i})")
            opener(domain)
            while True:
                key = ask("e / m / o (other), x — ochilmadi, s — o'tkazib yuborish, q — chiqish: "
                          ).strip().lower()
                if key in CODE_KEYS or key in (UNREACHABLE_KEY, "s", "q"):
                    break
                say("  noma'lum javob")
            if key == "q":
                return {"coded": done, "skipped": len(skipped) + len(queue) - i, "quit": True}
            if key == "s":
                skipped.append((order, domain))
                continue
            if key == UNREACHABLE_KEY:
                note = ask("  brauzer xatosi (ixtiyoriy): ")
                set_code(path, order, "other", UNREACHABLE_CRITERION, note)
                done += 1
                continue
            criterion = ""
            while not criterion.strip():
                criterion = ask("  criterion: ")
            note = ask("  note (ixtiyoriy): ")
            set_code(path, order, CODE_KEYS[key], criterion, note)
            done += 1
        skipped_total = len(skipped)
        if not skipped or ask(f"\n{len(skipped)} ta o'tkazib yuborilgan. Qaytaylikmi? (y/n): "
                              ).strip().lower() != "y":
            break
        queue = skipped
    return {"coded": done, "skipped": skipped_total if queue else 0, "quit": False}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=("order", "coding", "code"))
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
        elif args.command == "code":
            try:
                r = code_session(args.dir)
            except (KeyboardInterrupt, EOFError):
                print("\nto'xtatildi (kiritilgan javoblar saqlangan)")
                return 0
            left = sum(is_blank(x) for x in read_coding(args.dir / "coding.csv"))
            print(f"\nkodlandi: {r['coded']}; bo'sh qoldi: {left}")
        else:
            path, before, after = write_coding(args.dir, args.upto)
            print(f"{path}: {before} -> {after} qator")
            import survey_coder2                    # ikkinchi kodlovchi: har to'liq partiyadan 20%
            for x in survey_coder2.sample(args.dir):
                print(f"coder2: partiya {x['batch']} — {x['n']} qator coding_coder2.csv ga qo'shildi")
    except (OrderError, RuntimeError) as e:
        print(f"XATO: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
