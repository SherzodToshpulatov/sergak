"""Deploy'dan keyingi qabul testi: frontend va API'ni `sergak passive` bilan skanlaydi
va brauzer qatlamida q < 1 bo'lgan check'larni ro'yxat qiladi.

    python scripts/acceptance_scan.py --frontend https://<vercel-domen> \\
                                      --api https://<app>.herokuapp.com [--vantage "..."]

Faqat o'zingiz deploy qilgan manzillar uchun. Har bir manzilga oddiy passiv skan
(`sergak passive URL --json`): GET so'rovlar, bitta TLS handshake, ochiq DNS yozuvlari.
Natija hech qayerga saqlanmaydi.

Chiqish kodi: 0 — brauzer qatlamida hammasi q = 1 (taalluqli bo'lmaganlar hisobga
olinmaydi); 1 — q < 1 yoki o'lchanmagan check bor; 2 — skan bajarilmadi.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sergak.scoring import SERGAK_V2  # noqa: E402

BROWSER_CHECKS = tuple(SERGAK_V2.layers["browser"])


class ScanFailed(Exception):
    pass


def run_sergak(url: str, vantage: str) -> dict:
    """`sergak passive URL --json` — hisobot (Report.to_dict())."""
    cmd = [sys.executable, "-m", "sergak.cli", "passive", url, "--json"]
    if vantage:
        cmd += ["--vantage", vantage]
    p = subprocess.run(cmd, capture_output=True, text=True)
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError:
        raise ScanFailed(f"{url}: skan bajarilmadi (kod {p.returncode}): "
                         f"{(p.stderr or p.stdout).strip()[-500:]}") from None


def browser_gaps(report: dict) -> list[dict]:
    """Brauzer qatlamidagi q < 1 (yoki o'lchanmagan) check'lar; taalluqli emaslari
    (masalan, cookie'siz saytda cookies) chiqarilmaydi."""
    gaps = []
    for f in report.get("findings", []):
        if f["check_id"] not in BROWSER_CHECKS or f["status"] == "not_applicable":
            continue
        q = f.get("quality")
        if f["status"] == "not_measured" or q is None or q < 1:
            gaps.append({"check_id": f["check_id"], "status": f["status"], "q": q,
                         "issue": (f.get("issues") or [""])[0],
                         "recommendation": f.get("recommendation") or ""})
    return gaps


def render(target: str, url: str, report: dict, gaps: list[dict]) -> str:
    lines = [f"== {target}: {url}  (valid={report.get('valid')}, "
             f"complete={report.get('complete')}, qoidalar={report.get('rules_version')})"]
    if not gaps:
        lines.append("   brauzer qatlami: hammasi q = 1")
    for g in gaps:
        q = "—" if g["q"] is None else f"{g['q']:.1f}"
        lines.append(f"   {g['check_id']:<13} {g['status']:<15} q={q}  {g['issue']}")
        if g["recommendation"]:
            lines.append(f"   {'':<13} tavsiya: {g['recommendation']}")
    return "\n".join(lines)


def main(argv=None, scan=run_sergak) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--frontend", required=True, help="Vercel manzili (https://...)")
    p.add_argument("--api", required=True, help="Heroku API manzili (https://...)")
    p.add_argument("--vantage", default="", help="skan joyi (hisobotga yoziladi)")
    p.add_argument("--json", action="store_true", help="natija JSON ko'rinishida")
    args = p.parse_args(argv)

    result = {}
    for target, url in (("frontend", args.frontend), ("api", args.api)):
        if not url.startswith("https://"):
            p.error(f"--{target}: faqat https:// manzil")
        try:
            report = scan(url, args.vantage)
        except ScanFailed as e:
            print(f"Xato: {e}", file=sys.stderr)
            return 2
        gaps = browser_gaps(report)
        result[target] = {"url": url, "valid": report.get("valid"),
                          "complete": report.get("complete"), "gaps": gaps}
        if not args.json:
            print(render(target, url, report, gaps))
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 1 if any(r["gaps"] for r in result.values()) else 0


if __name__ == "__main__":
    raise SystemExit(main())
