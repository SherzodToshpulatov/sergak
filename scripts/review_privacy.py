"""review/ maxfiyligi: commit qilinadigan fayllarda faqat ruxsat etilgan hostname'lar,
runs.jsonl va xato matnlarida lokal yo'llar va IP manzillar yo'q.

    python scripts/review_privacy.py                 # review/ ni tekshirish (CI)
    python scripts/review_privacy.py --dir boshqa/
    python scripts/review_privacy.py --text --dir studies \
        --allowlist scripts/studies_hosts_allowlist.txt   # tadqiqot hujjatlari (CI)

Tekshiruvlar (birortasi buzilsa — chiqish kodi 1):
  1. review/*.json va review/runs.jsonl dagi barcha satrlarda uchragan har bir
     hostname allowlist'da (scripts/review_hosts_allowlist.txt, toifalar:
     test_sites, ca_infra, reserved; "*.X" — X va subdomenlari, "X" — faqat X).
     Hostname — Public Suffix List bo'yicha haqiqiy suffiks bilan tugaydigan nom
     (versiyalar hostname emas; ".json" qo'shimchasi ajratiladi). TLD bo'yicha
     istisno yo'q: "boshqa.md" ham hostname. Yagona istisno — repozitoriyda
     kuzatiladigan fayl nomlari (`git ls-files` basename'lari) aniq satr sifatida.
  2. runs.jsonl dagi va xato matnlaridagi (ERROR_KEYS) satrlarda lokal fayl
     yo'llari va IP manzillar yo'q — ular review_scan.py tomonidan yashiriladi
     (scrub_report / scrub_text).

--text (check_text; tadqiqot hujjatlari, masalan studies/): papka rekursiv,
TEXT_SUFFIXES dagi har bir faylning har bir satri — 1-qoida (hostname'lar) va
lokal yo'llar hamda IP manzillar umuman yo'q. Boshqa turdagi fayl (masalan,
.odt, .xlsx, rasm) — xato: ichini tekshirib bo'lmaydi, domen oshkor bo'lishi mumkin.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ALLOWLIST = Path(__file__).with_name("review_hosts_allowlist.txt")

# Xato matnlari bo'lgan kalitlar (dalil, attempts va runs yozuvlarida).
ERROR_KEYS = {"error", "verify_error", "stderr", "error_message", "unreliable_reason",
              "handshake_error"}

_PATH = re.compile(r"(?:(?<![\w.])/(?:home|Users|tmp|root|var|opt|usr|private|mnt|srv)/"
                   r"[^\s'\"),;:]*)|(?:\b[A-Za-z]:\\[^\s'\"),;:]*)")
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\w)")
_IPV6 = re.compile(r"(?<![\w:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*")
_HOST = re.compile(r"(?<![\w@.-])(?:[A-Za-z0-9_*](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+"
                   r"[A-Za-z][A-Za-z0-9-]{1,62}(?![\w-])")
_EMAIL = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")


def _ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def scrub_text(text: str) -> str:
    """Lokal yo'llar -> <yo'l>, IP manzillar -> <ip>."""
    text = _PATH.sub("<yo'l>", text)
    text = _IPV6.sub(lambda m: "<ip>" if _ip(m.group(0)) else m.group(0), text)
    return _IPV4.sub(lambda m: "<ip>" if _ip(m.group(0)) else m.group(0), text)


def scrub_report(obj, all_strings: bool = False):
    """ERROR_KEYS dagi (all_strings=True bo'lsa — barcha) satrlarni tozalaydi."""
    if isinstance(obj, dict):
        return {k: (scrub_report(v, True) if k in ERROR_KEYS else scrub_report(v, all_strings))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [scrub_report(v, all_strings) for v in obj]
    if isinstance(obj, str) and all_strings:
        return scrub_text(obj)
    return obj


@lru_cache(maxsize=1)
def _psl():
    from publicsuffixlist import PublicSuffixList
    return PublicSuffixList(accept_unknown=False)


_FILE_SUFFIX = re.compile(r"\.jsonl?\b")


def hostnames(text: str) -> set[str]:
    # "maxfiy-sayt.uz.json" kabi fayl nomi ham hostname'ni oshkor qiladi: qo'shimcha
    # ajratiladi va qolgan qism tekshiriladi.
    text = _FILE_SUFFIX.sub(" ", text)
    found = set()
    for m in _EMAIL.finditer(text):
        # "paket@1.7.2" (npm versiyasi) — email emas: domen PSL suffiksi bilan tugashi shart.
        domain = m.group(1).lower()
        if _psl().publicsuffix(domain) is not None and domain != _psl().publicsuffix(domain):
            found.add(domain)
    for m in _HOST.finditer(text):
        host = m.group(0).lower().lstrip("*.").rstrip(".")
        if _psl().publicsuffix(host) is not None and host != _psl().publicsuffix(host):
            found.add(host)
    return found


def allowed(host: str, allowlist) -> bool:
    """"*.X" — X va subdomenlari; "X" — faqat aynan X."""
    for pattern in allowlist:
        if pattern.startswith("*."):
            base = pattern[2:]
            if host == base or host.endswith("." + base):
                return True
        elif host == pattern:
            return True
    return False


def load_allowlist_categories(path: Path) -> dict[str, list[str]]:
    """[toifa] sarlavhalari bilan fayl -> {toifa: [naqshlar]}."""
    cats: dict[str, list[str]] = {}
    current = "default"
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            cats.setdefault(current, [])
        else:
            cats.setdefault(current, []).append(line)
    return cats


def load_allowlist(path: Path) -> list[str]:
    return [p for patterns in load_allowlist_categories(path).values() for p in patterns]


def tracked_basenames(root: Path = ROOT) -> set[str]:
    """Repozitoriyda kuzatiladigan fayllar nomlari (git ls-files); git yo'q — bo'sh."""
    import subprocess
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files"], capture_output=True,
                             text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return set()
    return {Path(x).name.lower() for x in out.splitlines() if x.strip()}


def _strings(obj, in_error=False, key=None):
    """(satr, xato matnimi, kalit) ketma-ketligi — dict kalitlari ham."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k, in_error, None
            yield from _strings(v, in_error or k in ERROR_KEYS, k)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v, in_error, key)
    elif isinstance(obj, str):
        yield obj, in_error, key


def check(review_dir: Path, allowlist, tracked: set[str] | None = None) -> list[str]:
    """tracked — aniq satr sifatida ruxsat etilgan fayl nomlari (standart: git ls-files)."""
    tracked = tracked_basenames() if tracked is None else {t.lower() for t in tracked}
    problems = []
    sources = [(p.name, json.loads(p.read_text(encoding="utf-8")), False)
               for p in sorted(review_dir.glob("*.json"))]
    runs = review_dir / "runs.jsonl"
    if runs.exists():
        for i, line in enumerate(runs.read_text(encoding="utf-8").splitlines(), 1):
            if line.strip():
                sources.append((f"runs.jsonl:{i}", json.loads(line), True))
    for name, data, is_runs in sources:
        for text, in_error, key in _strings(data):
            for host in sorted(hostnames(text)):
                if not allowed(host, allowlist) and host not in tracked:
                    problems.append(f"{name}: ruxsat etilmagan hostname '{host}'"
                                    + (f" (kalit: {key})" if key else ""))
            if is_runs or in_error:
                if _PATH.search(text):
                    problems.append(f"{name}: lokal yo'l: {_PATH.search(text).group(0)!r}")
                if any(_ip(m.group(0)) for r in (_IPV4, _IPV6) for m in r.finditer(text)):
                    problems.append(f"{name}: IP manzil xato matnida/runs.jsonl da"
                                    + (f" (kalit: {key})" if key else ""))
    return problems


TEXT_SUFFIXES = {".md", ".csv", ".tsv", ".txt", ".json", ".jsonl"}


def check_text(root: Path, allowlist, tracked: set[str] | None = None) -> list[str]:
    """--text rejimi: root ostidagi barcha fayllar, satrma-satr (yuqoridagi docstring)."""
    tracked = tracked_basenames() if tracked is None else {t.lower() for t in tracked}
    problems = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        if path.suffix.lower() not in TEXT_SUFFIXES:
            problems.append(f"{rel}: tekshirilmaydigan fayl turi ({path.suffix or 'kengaytmasiz'})"
                            " — faqat " + ", ".join(sorted(TEXT_SUFFIXES)))
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            problems.append(f"{rel}: UTF-8 matn emas")
            continue
        for i, line in enumerate(lines, 1):
            for host in sorted(hostnames(line)):
                if not allowed(host, allowlist) and host not in tracked:
                    problems.append(f"{rel}:{i}: ruxsat etilmagan hostname '{host}'")
            if _PATH.search(line):
                problems.append(f"{rel}:{i}: lokal yo'l: {_PATH.search(line).group(0)!r}")
            if any(_ip(m.group(0)) for r in (_IPV4, _IPV6) for m in r.finditer(line)):
                problems.append(f"{rel}:{i}: IP manzil")
    return problems


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--dir", type=Path, default=ROOT / "review")
    p.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST)
    p.add_argument("--text", action="store_true",
                   help="papkadagi barcha matn fayllari rekursiv (Markdown, CSV, ...)")
    args = p.parse_args(argv)
    cats = load_allowlist_categories(args.allowlist)
    problems = (check_text if args.text else check)(args.dir, load_allowlist(args.allowlist))
    for x in problems:
        print(f"  XATO: {x}", file=sys.stderr)
    desc = "; ".join(f"{c}: {', '.join(p)}" for c, p in cats.items())
    print(f"review maxfiyligi ({args.dir}; allowlist — {desc}): "
          + ("BUZILGAN" if problems else "toza"), file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
