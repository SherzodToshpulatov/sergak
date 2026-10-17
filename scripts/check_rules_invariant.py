"""Qoidalar invarianti: aniqlash qoidalari rules-v2.0 bilan bir xil.

    python scripts/check_rules_invariant.py              # pytest + review/ solishtiruvi
    python scripts/check_rules_invariant.py --no-pytest  # faqat solishtiruv (CI)
    python scripts/check_rules_invariant.py --dir review-private --ref rules-v2.0

Invariant:
  1. pytest (tests/ va api/tests/) o'tadi;
  2. review/ dagi har bir hisobotning dalili rules-v2.0 yadrosi va joriy yadro
     bilan qayta baholanganda barcha findings'ning status va q qiymatlari bir xil;
  3. fayldagi saqlangan findings ham rules-v2.0 qayta bahosi bilan bir xil;
  4. eskirgan fayl (review/runs.jsonl oxirgi qatorida stale — oxirgi yugurishda
     skan qilinmagan) yo'q: u o'tgan deb hisoblanmaydi, invariant buzilgan
     sanaladi. runs.jsonl bo'lmasa — aniq ogohlantirish (eskirganlik tekshirilmadi).

Matnlar (issues, observed) solishtirilmaydi: ular o'zgarishi mumkin (masalan,
sabab matni aniqlashtirilgan), status va q esa o'zgarmasligi kerak.

rules-v2.0 yadrosi `git archive` bilan vaqtinchalik papkaga olinadi va alohida
jarayonda ishga tushiriladi (joriy o'rnatilgan sergak bilan aralashmasligi
tekshiriladi).
"""
from __future__ import annotations

import argparse
import io
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Keyingi sxemalarda qo'shilgan, eski yadro tanimaydigan va check'larga ta'sir
# qilmaydigan dalil maydonlari (eski yadroga berishdan oldin olib tashlanadi).
NEWER_EVIDENCE_FIELDS = {"port_policy"}

EVAL = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
import sergak
from sergak.engine import Engine
from sergak.evidence import Evidence
if not sergak.__file__.startswith(sys.argv[1]):
    sys.exit(f"noto'g'ri sergak import qilindi: {sergak.__file__}")
out = {"version": sergak.__version__, "results": []}
for ev in json.load(sys.stdin):
    rep = Engine().analyze(Evidence.from_dict(ev))
    out["results"].append({f.check_id: [f.status.value, f.quality] for f in rep.findings})
json.dump(out, sys.stdout)
"""


def extract_ref(ref: str, dest: Path) -> None:
    data = subprocess.run(["git", "-C", str(ROOT), "archive", ref, "sergak"],
                          check=True, capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(dest, filter="data")


def evaluate(code_root: Path, evidences: list[dict]) -> dict:
    p = subprocess.run([sys.executable, "-c", EVAL, str(code_root)],
                       input=json.dumps(evidences), capture_output=True, text=True,
                       cwd=code_root)
    if p.returncode != 0:
        raise SystemExit(f"baholash xatosi ({code_root}):\n{p.stderr}")
    return json.loads(p.stdout)


def load_reports(review_dir: Path) -> list[tuple[str, dict]]:
    return [(p.name, json.loads(p.read_text(encoding="utf-8")))
            for p in sorted(review_dir.glob("*.json"))]


def stored(report: dict) -> dict:
    return {f["check_id"]: [f["status"], f["quality"]] for f in report["findings"]}


def diff(a: dict, b: dict) -> list[str]:
    return [f"{k}: {a.get(k)} != {b.get(k)}" for k in sorted(set(a) | set(b))
            if a.get(k) != b.get(k)]


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--ref", default="rules-v2.0", help="solishtiriladigan git teg/commit")
    p.add_argument("--dir", type=Path, default=ROOT / "review")
    p.add_argument("--no-pytest", action="store_true")
    args = p.parse_args(argv)
    failures: list[str] = []

    if not args.no_pytest:
        paths = ["tests"] + (["api/tests"] if (ROOT / "api" / "tests").exists() else [])
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", *paths], cwd=ROOT)
        if r.returncode != 0:
            failures.append(f"pytest muvaffaqiyatsiz (kod {r.returncode})")

    reports = load_reports(args.dir)
    if not reports:
        raise SystemExit(f"{args.dir} da hisobot yo'q")
    warnings: list[str] = []
    run_path = args.dir / "runs.jsonl"
    run_lines = ([x for x in run_path.read_text(encoding="utf-8").splitlines() if x.strip()]
                 if run_path.exists() else [])
    if run_lines:
        run = json.loads(run_lines[-1])
        files = run.get("files") or {}
        for name, _ in reports:
            info = files.get(name)
            if info is None:
                warnings.append(f"{name}: runs.jsonl da yo'q — qaysi yugurishdan ekani noma'lum")
            elif info.get("stale"):
                failures.append(f"{name}: ESKIRGAN (yugurish {info.get('run')}) — oxirgi "
                                f"yugurishda ({run.get('run_id')}) skan qilinmagan; invariant "
                                "uchun yaroqsiz, review'ni qayta yarating")
    else:
        warnings.append(f"{run_path} yo'q: fayllar eskirganligi tekshirilmadi")
    old_ev = [{k: v for k, v in rep["evidence"].items() if k not in NEWER_EVIDENCE_FIELDS}
              for _, rep in reports]
    with tempfile.TemporaryDirectory() as tmp:
        extract_ref(args.ref, Path(tmp))
        ref = evaluate(Path(tmp), old_ev)
    cur = evaluate(ROOT, [rep["evidence"] for _, rep in reports])
    if ref["version"] == cur["version"]:
        failures.append(f"ikkala tomonda bir xil versiya ({cur['version']}): "
                        f"{args.ref} yadrosi alohida yuklanmadi")

    findings = 0
    for (name, rep), r, c in zip(reports, ref["results"], cur["results"]):
        findings += len(r)
        for d in diff(r, c):
            failures.append(f"{name}: {args.ref} vs joriy yadro — {d}")
        for d in diff(r, stored(rep)):
            failures.append(f"{name}: {args.ref} vs saqlangan findings — {d}")

    print(f"{args.ref} (sergak {ref['version']}) vs joriy (sergak {cur['version']}): "
          f"{len(reports)} hisobot, {findings} finding, status/q farqlari: "
          f"{sum(' vs ' in f for f in failures)}", file=sys.stderr)
    for w in warnings:
        print(f"  OGOHLANTIRISH: {w}", file=sys.stderr)
    for f in failures:
        print(f"  XATO: {f}", file=sys.stderr)
    print("invariant: " + ("BUZILGAN" if failures else "saqlangan"), file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
