"""tests/corpus/expected.json haqiqatan baza tegi (RULES_BASELINE) dvigateli natijasimi — mustaqil tekshiruv.

    python scripts/verify_corpus_expected.py [--ref rules-v2.1]

check_rules_invariant.py dan mustaqil (u `git archive` ishlatadi, bu esa
`git worktree add`): teg alohida worktree'ga chiqariladi, korpus o'sha kod
bilan alohida jarayonda baholanadi va expected.json bilan solishtiriladi.
Import qilingan sergak haqiqatan worktree'dan ekani (yo'l va versiya)
tekshiriladi. Worktree oxirida o'chiriladi. Farq bo'lsa — chiqish kodi 1.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sergak import RULES_BASELINE  # noqa: E402  (standart --ref: qoidalar bazasi tegi)
CORPUS = ROOT / "tests" / "corpus"
# Keyingi sxemalardagi dalil maydonlari: worktree yadrosi tanimasa olib tashlanadi
# (check_rules_invariant.NEWER_EVIDENCE_FIELDS bilan bir xil).
NEWER_EVIDENCE_FIELDS = {"port_policy", "requested_url", "http_probe", "https_error"}

EVAL = r"""
import json, sys
from dataclasses import fields
root = sys.argv[1]
sys.path.insert(0, root)
import sergak
from sergak.engine import Engine
from sergak.evidence import Evidence
known = {f.name for f in fields(Evidence)}
newer = set(json.loads(sys.argv[2]))
cases = json.load(sys.stdin)
for name, ev in cases.items():
    if set(ev) - known - newer:
        sys.exit(f"{name}: yadro tanimaydigan dalil maydonlari: {sorted(set(ev) - known - newer)}")
cases = {name: {k: v for k, v in ev.items() if k in known} for name, ev in cases.items()}
print(json.dumps({
    "file": sergak.__file__, "version": sergak.__version__,
    "results": {name: {f.check_id: [f.status.value, f.quality]
                       for f in Engine().analyze(Evidence.from_dict(ev)).findings}
                for name, ev in cases.items()}}))
"""


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True,
                          text=True).stdout.strip()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--ref", default=RULES_BASELINE)
    p.add_argument("--corpus", type=Path, default=CORPUS)
    args = p.parse_args(argv)

    expected = json.loads((args.corpus / "expected.json").read_text(encoding="utf-8"))
    cases = {f.stem: json.loads(f.read_text(encoding="utf-8"))
             for f in sorted((args.corpus / "cases").glob("*.json"))}
    commit = git("rev-parse", f"{args.ref}^{{commit}}")

    with tempfile.TemporaryDirectory() as tmp:
        wt = Path(tmp) / "wt"
        git("worktree", "add", "--detach", str(wt), commit)
        try:
            proc = subprocess.run([sys.executable, "-c", EVAL, str(wt),
                                   json.dumps(sorted(NEWER_EVIDENCE_FIELDS))], input=json.dumps(cases),
                                  capture_output=True, text=True, cwd=wt)
        finally:
            git("worktree", "remove", "--force", str(wt))
    if proc.returncode != 0:
        print(f"baholash xatosi:\n{proc.stderr}", file=sys.stderr)
        return 1
    out = json.loads(proc.stdout)

    problems = []
    if not out["file"].startswith(str(wt)):
        problems.append(f"sergak worktree'dan emas, {out['file']} dan import qilindi")
    if out["version"] != expected.get("engine_version"):
        problems.append(f"versiya: worktree {out['version']} != expected.json "
                        f"{expected.get('engine_version')}")
    if expected.get("ref") != args.ref:
        problems.append(f"expected.json ref={expected.get('ref')!r}, tekshirilgan {args.ref!r}")
    exp = expected["results"]
    for name in sorted(set(cases) | set(exp)):
        got, want = out["results"].get(name), exp.get(name)
        if got is None or want is None:
            problems.append(f"{name}: {'expected.json da yo`q' if want is None else 'fayl yo`q'}")
            continue
        for check_id in sorted(set(got) | set(want)):
            if got.get(check_id) != want.get(check_id):
                problems.append(f"{name}/{check_id}: worktree {got.get(check_id)} != "
                                f"expected.json {want.get(check_id)}")

    findings = sum(len(r) for r in out["results"].values())
    print(f"{args.ref} ({commit[:7]}, git worktree, sergak {out['version']}): {len(cases)} ta "
          f"holat, {findings} finding — expected.json bilan "
          + ("FARQ BOR" if problems else "bir xil"), file=sys.stderr)
    for x in problems:
        print(f"  XATO: {x}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
