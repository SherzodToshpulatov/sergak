"""Ko'rib chiqish to'plamini (review/) qayta yaratadi.

    python scripts/review_scan.py                     # ochiq sinov saytlari -> review/
    python scripts/review_scan.py http://a.uz ...     # boshqa saytlar
    python scripts/review_scan.py --sites-file review-private/sites.txt --dir review-private

Standart ro'yxat faqat ochiq sinov saytlari (badssl.com). Real saytlar
natijalari repozitoriyga kirmaydi: ular ro'yxati va natijalari
review-private/ da saqlanadi (.gitignore'da).

Har bir sayt `sergak passive <url> --json` bilan alohida jarayonda skan
qilinadi. Natija to'liq bo'lmasa (incomplete) yoki skan xato bilan tugasa
(failed), ko'pi bilan MAX_ATTEMPTS marta qayta bajariladi. Har bir
muvaffaqiyatsiz urinish chiqish kodi va stderr bilan review/attempts.jsonl
ga yoziladi (fayl har generatsiyada yangidan yoziladi). Oxirida summary.md
quriladi (scripts/review_summary.py).

review/<host>.json: to'liq natija; hech biri to'liq bo'lmasa — oxirgi to'liq
bo'lmagan natija (complete=false belgisi bilan); hamma urinish xato bilan
tugasa — eski fayl o'zgartirilmaydi va ESKIRGAN deb belgilanadi.

review/runs.jsonl — yugurishlar jurnali (har yugurish bitta qator, oxirgisi —
joriy holat): yugurish identifikatori (boshlanish vaqti) va har bir fayl qaysi
yugurishda yozilgani (`run`), eskirganmi (`stale`). Kengaytma .jsonl: review/
dagi *.json fayllar — faqat hisobotlar.
summary.md eskirgan faylni "eskirgan (yugurish X)" deb ko'rsatadi; invariant
skripti (check_rules_invariant.py) eskirgan faylni o'tgan deb hisoblamaydi.

Sur'at: sergak.toml [network] — har bir urinishdan oldin (birinchisidan
tashqari) batch_pause + tasodifiy [0, batch_jitter] s pauza; bir saytning
qayta urinishlari ham alohida jarayon bo'lgani uchun shunga bo'ysunadi.
Host ichidagi oraliq (per_host_min_interval) — CLI'ning o'zida.

Yozishdan oldin xato matnlari (hisobotdagi error/verify_error va h.k.,
attempts.jsonl dagi stderr) va runs.jsonl dagi barcha satrlardan lokal yo'llar
va IP manzillar yashiriladi (review_privacy.scrub_*). Commit qilinadigan
fayllar tekshiruvi — scripts/review_privacy.py (CI).
"""
from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import review_summary  # noqa: E402
from review_privacy import scrub_report, scrub_text  # noqa: E402

SITES = [
    "http://expired.badssl.com", "http://incomplete-chain.badssl.com",
    "http://untrusted-root.badssl.com", "http://self-signed.badssl.com",
    "http://wrong.host.badssl.com",
]
MAX_ATTEMPTS = 3
TIMEOUT = 180
RUN_FILE = "runs.jsonl"


def load_run(review_dir: Path) -> dict:
    """Oxirgi yugurish (runs.jsonl ning oxirgi qatori); bo'lmasa {}."""
    p = review_dir / RUN_FILE
    if not p.exists():
        return {}
    lines = [x for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]
    return json.loads(lines[-1]) if lines else {}


def file_origin(review_dir: Path, name: str, previous: dict) -> str:
    """Saqlanib qolgan faylni qaysi yugurish yozgan: oldingi yugurish yozuvidan;
    u yo'q bo'lsa — fayldagi collected_at."""
    prev = (previous.get("files") or {}).get(name) or {}
    if prev.get("run"):
        return prev["run"]
    try:
        data = json.loads((review_dir / name).read_text(encoding="utf-8"))
        return f"noma'lum (collected_at {data['evidence']['collected_at']})"
    except (ValueError, KeyError, OSError):
        return "noma'lum"


_rng = random.Random()              # testlarda almashtiriladi
CONFIG: str | None = None           # --config (CLI chaqiruvlariga ham uzatiladi)


def batch_pause(net: dict) -> float:
    """Saytlar/urinishlar orasidagi pauza (soxta soat bilan testlanadi)."""
    from sergak.collectors import ratelimit
    seconds = net["batch_pause"] + (_rng.uniform(0, net["batch_jitter"])
                                    if net["batch_jitter"] > 0 else 0.0)
    if seconds > 0:
        ratelimit.DEFAULT_CLOCK.sleep(seconds)
    return seconds


def run_cli(url: str) -> tuple[int, str, str]:
    """(chiqish kodi, stdout, stderr). Testlarda almashtiriladi."""
    cmd = [sys.executable, "-m", "sergak.cli", "passive", url, "--json"]
    if CONFIG:
        cmd += ["--config", CONFIG]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT, cwd=ROOT)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        return -1, "", f"{TIMEOUT} s ichida tugamadi\n{e.stderr or ''}"


def _write_report(path: Path, text: str) -> None:
    """Hisobotni xato matnlari tozalangan holda yozadi."""
    path.write_text(json.dumps(scrub_report(json.loads(text)), ensure_ascii=False, indent=2)
                    + "\n", encoding="utf-8")


def scan_site(url: str, review_dir: Path, attempts: list[dict], runner=None,
              before_attempt=None) -> str:
    """Saytni skan qiladi; natija: complete | incomplete | failed."""
    runner = runner or run_cli          # chaqiruv paytida — testlarda almashtiriladi
    host = urlparse(url).hostname
    last_incomplete = None
    for n in range(1, MAX_ATTEMPTS + 1):
        if before_attempt is not None:
            before_attempt()
        code, out, err = runner(url)
        entry = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                 "url": url, "attempt": n, "returncode": code, "stderr": scrub_text(err)}
        report = None
        if code == 0:
            try:
                report = json.loads(out)
            except ValueError as e:
                entry["stderr"] = f"{err}\nJSON o'qilmadi: {e}"
        if report is not None and report.get("complete"):
            _write_report(review_dir / f"{host}.json", out)
            return "complete"
        if report is not None:
            last_incomplete = out
            attempts.append({**entry, "result": "incomplete",
                             "not_measured": report["scores"]["sergak-v2"]["not_measured"]})
        else:
            attempts.append({**entry, "result": "failed", "not_measured": []})
    if last_incomplete is not None:
        _write_report(review_dir / f"{host}.json", last_incomplete)
        return "incomplete"
    return "failed"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("sites", nargs="*")
    p.add_argument("--sites-file", type=Path,
                   help="saytlar ro'yxati fayli (har qatorda bitta URL, # — izoh)")
    p.add_argument("--dir", type=Path, default=ROOT / "review")
    p.add_argument("--config", default=None,
                   help="sergak.toml ([network]); CLI chaqiruvlariga ham uzatiladi")
    args = p.parse_args(argv)
    from sergak import config
    global CONFIG
    CONFIG = args.config
    net = config.load(args.config)["network"]
    started = []

    def before_attempt():
        if started:                     # birinchi urinishdan oldin pauza yo'q
            batch_pause(net)
        started.append(1)
    if args.sites_file:
        args.sites += [x.strip() for x in args.sites_file.read_text(encoding="utf-8").splitlines()
                       if x.strip() and not x.lstrip().startswith("#")]
    args.sites = args.sites or SITES
    args.dir.mkdir(parents=True, exist_ok=True)

    previous = load_run(args.dir)
    run_id = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    files = {name: {**info, "stale": info.get("stale", False)}
             for name, info in (previous.get("files") or {}).items()}
    attempts: list[dict] = []
    results = {}
    for url in args.sites:
        name = f"{urlparse(url).hostname}.json"
        results[url] = scan_site(url, args.dir, attempts, before_attempt=before_attempt)
        if results[url] in ("complete", "incomplete"):
            files[name] = {"url": url, "result": results[url], "run": run_id, "stale": False}
        elif (args.dir / name).exists():
            files[name] = {"url": url, "result": "failed", "stale": True,
                           "run": file_origin(args.dir, name, previous)}
        else:
            files.pop(name, None)
        stale = files.get(name, {}).get("stale")
        print(f"{url}: {results[url]}"
              + (f" — eski fayl saqlandi, ESKIRGAN (yugurish {files[name]['run']})"
                 if stale else ""), file=sys.stderr)
    with (args.dir / "attempts.jsonl").open("w", encoding="utf-8") as f:
        for a in attempts:
            f.write(json.dumps({**a, "run": run_id}, ensure_ascii=False) + "\n")
    with (args.dir / RUN_FILE).open("a", encoding="utf-8") as f:
        f.write(json.dumps(scrub_report({"run_id": run_id, "finished_at": datetime.now(
            timezone.utc).isoformat(timespec="seconds"), "files": dict(sorted(files.items()))},
            all_strings=True), ensure_ascii=False) + "\n")
    review_summary.main(["--dir", str(args.dir)])
    bad = [u for u, r in results.items() if r != "complete"]
    if bad:
        print(f"DIQQAT: to'liq natija olinmadi: {', '.join(bad)}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
