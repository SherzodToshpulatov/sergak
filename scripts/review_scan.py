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
tugasa — eski fayl o'zgartirilmaydi.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import review_summary  # noqa: E402

SITES = [
    "http://expired.badssl.com", "http://incomplete-chain.badssl.com",
    "http://untrusted-root.badssl.com", "http://self-signed.badssl.com",
    "http://wrong.host.badssl.com",
]
MAX_ATTEMPTS = 3
TIMEOUT = 180


def run_cli(url: str) -> tuple[int, str, str]:
    """(chiqish kodi, stdout, stderr). Testlarda almashtiriladi."""
    try:
        p = subprocess.run([sys.executable, "-m", "sergak.cli", "passive", url, "--json"],
                           capture_output=True, text=True, timeout=TIMEOUT, cwd=ROOT)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        return -1, "", f"{TIMEOUT} s ichida tugamadi\n{e.stderr or ''}"


def scan_site(url: str, review_dir: Path, attempts: list[dict], runner=None) -> str:
    """Saytni skan qiladi; natija: complete | incomplete | failed."""
    runner = runner or run_cli          # chaqiruv paytida — testlarda almashtiriladi
    host = urlparse(url).hostname
    last_incomplete = None
    for n in range(1, MAX_ATTEMPTS + 1):
        code, out, err = runner(url)
        entry = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                 "url": url, "attempt": n, "returncode": code, "stderr": err}
        report = None
        if code == 0:
            try:
                report = json.loads(out)
            except ValueError as e:
                entry["stderr"] = f"{err}\nJSON o'qilmadi: {e}"
        if report is not None and report.get("complete"):
            (review_dir / f"{host}.json").write_text(out, encoding="utf-8")
            return "complete"
        if report is not None:
            last_incomplete = out
            attempts.append({**entry, "result": "incomplete",
                             "not_measured": report["scores"]["sergak-v2"]["not_measured"]})
        else:
            attempts.append({**entry, "result": "failed", "not_measured": []})
    if last_incomplete is not None:
        (review_dir / f"{host}.json").write_text(last_incomplete, encoding="utf-8")
        return "incomplete"
    return "failed"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("sites", nargs="*")
    p.add_argument("--sites-file", type=Path,
                   help="saytlar ro'yxati fayli (har qatorda bitta URL, # — izoh)")
    p.add_argument("--dir", type=Path, default=ROOT / "review")
    args = p.parse_args(argv)
    if args.sites_file:
        args.sites += [x.strip() for x in args.sites_file.read_text(encoding="utf-8").splitlines()
                       if x.strip() and not x.lstrip().startswith("#")]
    args.sites = args.sites or SITES
    args.dir.mkdir(parents=True, exist_ok=True)

    attempts: list[dict] = []
    results = {}
    for url in args.sites:
        results[url] = scan_site(url, args.dir, attempts)
        print(f"{url}: {results[url]}", file=sys.stderr)
    with (args.dir / "attempts.jsonl").open("w", encoding="utf-8") as f:
        for a in attempts:
            f.write(json.dumps(a, ensure_ascii=False) + "\n")
    review_summary.main(["--dir", str(args.dir)])
    bad = [u for u, r in results.items() if r != "complete"]
    if bad:
        print(f"DIQQAT: to'liq natija olinmadi: {', '.join(bad)}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
