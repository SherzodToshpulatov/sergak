"""Qoidalar invarianti: aniqlash qoidalari sergak.RULES_BASELINE (rules-v2.1) bilan bir xil.

    python scripts/check_rules_invariant.py              # pytest + review/ + korpus
    python scripts/check_rules_invariant.py --no-pytest  # faqat solishtiruv (CI)
    python scripts/check_rules_invariant.py --include-private   # + review-private/ (lokal)
    python scripts/check_rules_invariant.py --freeze-corpus     # expected.json ni qotirish

Invariant:
  1. pytest (tests/ va api/tests/) o'tadi;
  2. review/ dagi har bir hisobotning dalili baza tegi yadrosi va joriy yadro
     bilan qayta baholanganda barcha findings'ning status va q qiymatlari bir xil;
  3. fayldagi saqlangan findings ham baza qayta bahosi bilan bir xil;
  4. eskirgan fayl (review/runs.jsonl oxirgi qatorida stale — oxirgi yugurishda
     skan qilinmagan) yo'q: u o'tgan deb hisoblanmaydi, invariant buzilgan
     sanaladi. runs.jsonl bo'lmasa — aniq ogohlantirish (eskirganlik tekshirilmadi);
  5. sintetik korpus (tests/corpus/cases/*.json — qo'lda yozilgan dalillar):
     baza va joriy yadro natijasi tests/corpus/expected.json ga (baza tegi
     bilan qotirilgan) teng. Qamrov hisoboti: har bir check'ning har bir holati
     (q=1, q=0.5, q=0, missing, not_applicable, not_measured) korpusda qamralganmi,
     kod tuzilishiga ko'ra erishib bo'lmaydimi (tests/corpus/unreachable.json) yoki
     QAMRALMAGAN. --require-full-coverage bilan qamralmagan holat — xato.

Matnlar (issues, observed) solishtirilmaydi: ular o'zgarishi mumkin, status va q
esa o'zgarmasligi kerak.

Baza tegi yadrosi `git archive` bilan vaqtinchalik papkaga olinadi va alohida
jarayonda ishga tushiriladi (joriy o'rnatilgan sergak bilan aralashmasligi
import qilingan modul yo'li bo'yicha tekshiriladi). v2.0 -> v2.1 ataylab
o'zgartirilgan holatlar: review/DECISIONS.md, 54-band (`--ref rules-v2.0` bilan
ko'rish mumkin).
"""
from __future__ import annotations

import argparse
import io
import json
import subprocess
import sys
import tarfile
import tempfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sergak import RULES_BASELINE  # noqa: E402  (standart --ref: qoidalar bazasi tegi)
CORPUS = ROOT / "tests" / "corpus"
STATES = ("q=1", "q=0.5", "q=0", "missing", "not_applicable", "not_measured")

# Keyingi sxemalarda qo'shilgan dalil maydonlari. Solishtiriladigan (--ref) yadro
# ularni TANIMASA, unga berishdan oldin olib tashlanadi (u ularsiz baholaydi);
# taniydigan yadroga o'zgarmay beriladi. Ro'yxatda yo'q noma'lum maydon — xato.
NEWER_EVIDENCE_FIELDS = {"port_policy", "requested_url", "http_probe", "https_error"}

EVAL = r"""
import json, sys
from dataclasses import fields
sys.path.insert(0, sys.argv[1])
import sergak
from sergak.engine import Engine
from sergak.evidence import Evidence
if not sergak.__file__.startswith(sys.argv[1]):
    sys.exit(f"noto'g'ri sergak import qilindi: {sergak.__file__}")
known = {f.name for f in fields(Evidence)}
newer = set(json.loads(sys.argv[2]))
out = {"version": sergak.__version__, "results": []}
for ev in json.load(sys.stdin):
    unknown = set(ev) - known
    if unknown - newer:
        sys.exit(f"yadro tanimaydigan dalil maydonlari: {sorted(unknown - newer)}")
    rep = Engine().analyze(Evidence.from_dict({k: v for k, v in ev.items() if k in known}))
    out["results"].append({f.check_id: [f.status.value, f.quality] for f in rep.findings})
json.dump(out, sys.stdout)
"""


def extract_ref(ref: str, dest: Path) -> None:
    data = subprocess.run(["git", "-C", str(ROOT), "archive", ref, "sergak"],
                          check=True, capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(dest, filter="data")


def evaluate(code_root: Path, evidences: list[dict]) -> dict:
    p = subprocess.run([sys.executable, "-c", EVAL, str(code_root),
                        json.dumps(sorted(NEWER_EVIDENCE_FIELDS))],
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


def state(status_q) -> str:
    status, q = status_q
    if status in ("ok", "misconfigured"):
        return f"q={q:g}"
    return status


class Checker:
    def __init__(self, ref: str, ref_root: Path):
        self.ref, self.ref_root = ref, ref_root
        self.failures: list[str] = []
        self.warnings: list[str] = []
        self.versions: set[tuple[str, str]] = set()
        self.findings = 0
        self.reports = 0

    def both(self, evidences: list[dict]) -> tuple[list[dict], list[dict]]:
        # Har bir tomon o'z papkasidan yuklangani EVAL'da (sergak.__file__) tekshiriladi;
        # versiyalar bir xil bo'lishi mumkin (baza — joriy qoidalar tegi).
        ref = evaluate(self.ref_root, evidences)
        cur = evaluate(ROOT, evidences)
        self.versions.add((ref["version"], cur["version"]))
        return ref["results"], cur["results"]

    # --- review/ papkalari -----------------------------------------------------
    def check_reports(self, review_dir: Path) -> None:
        reports = load_reports(review_dir)
        if not reports:
            raise SystemExit(f"{review_dir} da hisobot yo'q")
        self._check_run_log(review_dir, reports)
        refs, curs = self.both([rep["evidence"] for _, rep in reports])
        prefix = "" if review_dir == ROOT / "review" else f"{review_dir.name}/"
        for (name, rep), r, c in zip(reports, refs, curs):
            self.findings += len(r)
            for d in diff(r, c):
                self.failures.append(f"{prefix}{name}: {self.ref} vs joriy yadro — {d}")
            for d in diff(r, stored(rep)):
                self.failures.append(f"{prefix}{name}: {self.ref} vs saqlangan findings — {d}")
        self.reports += len(reports)

    def _check_run_log(self, review_dir: Path, reports) -> None:
        run_path = review_dir / "runs.jsonl"
        lines = ([x for x in run_path.read_text(encoding="utf-8").splitlines() if x.strip()]
                 if run_path.exists() else [])
        if not lines:
            self.warnings.append(f"{run_path} yo'q: fayllar eskirganligi tekshirilmadi")
            return
        run = json.loads(lines[-1])
        files = run.get("files") or {}
        for name, _ in reports:
            info = files.get(name)
            if info is None:
                self.warnings.append(f"{name}: runs.jsonl da yo'q — qaysi yugurishdan ekani "
                                     "noma'lum")
            elif info.get("stale"):
                self.failures.append(
                    f"{name}: ESKIRGAN (yugurish {info.get('run')}) — oxirgi yugurishda "
                    f"({run.get('run_id')}) skan qilinmagan; invariant uchun yaroqsiz, "
                    "review'ni qayta yarating")

    # --- sintetik korpus ---------------------------------------------------------
    def check_corpus(self, corpus: Path, require_full: bool) -> list[str]:
        cases = {p.stem: json.loads(p.read_text(encoding="utf-8"))
                 for p in sorted((corpus / "cases").glob("*.json"))}
        expected_path = corpus / "expected.json"
        if not expected_path.exists():
            self.failures.append(f"{expected_path} yo'q: --freeze-corpus bilan yarating")
            return []
        expected = json.loads(expected_path.read_text(encoding="utf-8"))["results"]
        for name in sorted(set(cases) - set(expected)):
            self.failures.append(f"korpus/{name}: expected.json da yo'q (--freeze-corpus)")
        for name in sorted(set(expected) - set(cases)):
            self.failures.append(f"korpus/{name}: expected.json da bor, lekin fayl yo'q")
        names = [n for n in cases if n in expected]
        refs, curs = self.both([cases[n] for n in names])
        for name, r, c in zip(names, refs, curs):
            for d in diff(r, expected[name]):
                self.failures.append(f"korpus/{name}: {self.ref} vs expected.json — {d}")
            for d in diff(c, expected[name]):
                self.failures.append(f"korpus/{name}: joriy yadro vs expected.json — {d}")
        return self._coverage(corpus, {n: expected[n] for n in names}, require_full)

    def _coverage(self, corpus: Path, results: dict, require_full: bool) -> list[str]:
        unreachable = {k: v for k, v in json.loads(
            (corpus / "unreachable.json").read_text(encoding="utf-8")).items()
            if not k.startswith("_")}
        seen: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
        for case, res in results.items():
            for check_id, sq in res.items():
                seen[check_id][state(sq)].append(case)
        lines = [f"Korpus qamrovi ({len(results)} ta holat fayli; ✓ qamralgan, "
                 "— erishib bo'lmaydi, ✗ QAMRALMAGAN):",
                 f"  {'check':<15}" + "".join(f"{s:>15}" for s in STATES)]
        missing = []
        for check_id in sorted(seen):
            cells = []
            for s in STATES:
                if seen[check_id].get(s):
                    cells.append("✓")
                    if s in unreachable.get(check_id, {}):
                        self.warnings.append(f"unreachable.json eskirgan: {check_id} {s} "
                                             f"korpusda uchradi ({seen[check_id][s][0]})")
                elif s in unreachable.get(check_id, {}):
                    cells.append("—")
                else:
                    cells.append("✗")
                    missing.append(f"{check_id} {s}")
            lines.append(f"  {check_id:<15}" + "".join(f"{c:>15}" for c in cells))
        q_other = sorted({f"{c} {state(sq)}" for res in results.values()
                          for c, sq in res.items() if state(sq) not in STATES})
        if q_other:
            lines.append(f"  boshqa q qiymatlari: {', '.join(q_other)}")
        lines.append("  QAMRALMAGAN: " + (", ".join(missing) if missing else "yo'q"))
        if missing and require_full:
            self.failures.append(f"korpus qamrovi to'liq emas: {', '.join(missing)}")
        return lines


def freeze_corpus(ref: str, ref_root: Path, corpus: Path) -> int:
    cases = {p.stem: json.loads(p.read_text(encoding="utf-8"))
             for p in sorted((corpus / "cases").glob("*.json"))}
    out = evaluate(ref_root, list(cases.values()))
    data = {"_izoh": f"{ref} (sergak {out['version']}) dvigateli bilan qotirilgan. Qo'lda "
                     "o'zgartirmang: scripts/check_rules_invariant.py --freeze-corpus",
            "ref": ref, "engine_version": out["version"],
            "results": dict(zip(cases, out["results"]))}
    (corpus / "expected.json").write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                                          encoding="utf-8")
    print(f"{corpus / 'expected.json'}: {len(cases)} ta holat, {ref} "
          f"(sergak {out['version']})", file=sys.stderr)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--ref", default=RULES_BASELINE, help="solishtiriladigan git teg/commit")
    p.add_argument("--dir", type=Path, default=ROOT / "review")
    p.add_argument("--include-private", action="store_true",
                   help="review-private/ ni ham tekshirish (lokal; repozitoriyda yo'q)")
    p.add_argument("--private-dir", type=Path, default=ROOT / "review-private")
    p.add_argument("--corpus", type=Path, default=CORPUS)
    p.add_argument("--no-corpus", action="store_true")
    p.add_argument("--freeze-corpus", action="store_true",
                   help="korpusni --ref dvigateli bilan baholab expected.json ga yozish")
    p.add_argument("--require-full-coverage", action="store_true",
                   help="erishiladigan holat korpusda qamralmagan bo'lsa — xato")
    p.add_argument("--no-pytest", action="store_true")
    args = p.parse_args(argv)

    with tempfile.TemporaryDirectory() as tmp:
        extract_ref(args.ref, Path(tmp))
        if args.freeze_corpus:
            return freeze_corpus(args.ref, Path(tmp), args.corpus)

        checker = Checker(args.ref, Path(tmp))
        if not args.no_pytest:
            paths = ["tests"] + (["api/tests"] if (ROOT / "api" / "tests").exists() else [])
            r = subprocess.run([sys.executable, "-m", "pytest", "-q", *paths], cwd=ROOT)
            if r.returncode != 0:
                checker.failures.append(f"pytest muvaffaqiyatsiz (kod {r.returncode})")
        checker.check_reports(args.dir)
        if args.include_private:
            private = args.private_dir
            if any(private.glob("*.json")):
                checker.check_reports(private)
            else:
                checker.warnings.append(f"{private} da hisobot yo'q: tekshirilmadi")
        coverage = ([] if args.no_corpus else
                    checker.check_corpus(args.corpus, args.require_full_coverage))

    ref_v = ", ".join(sorted({r for r, _ in checker.versions}))
    cur_v = ", ".join(sorted({c for _, c in checker.versions}))
    status_q = sum(" vs " in f for f in checker.failures)
    print(f"{args.ref} (sergak {ref_v}) vs joriy (sergak {cur_v}): {checker.reports} hisobot, "
          f"{checker.findings} finding" + ("" if args.no_corpus else ", korpus")
          + f", status/q farqlari: {status_q}", file=sys.stderr)
    for line in coverage:
        print(line, file=sys.stderr)
    for w in checker.warnings:
        print(f"  OGOHLANTIRISH: {w}", file=sys.stderr)
    for f in checker.failures:
        print(f"  XATO: {f}", file=sys.stderr)
    print("invariant: " + ("BUZILGAN" if checker.failures else "saqlangan"), file=sys.stderr)
    return 1 if checker.failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
