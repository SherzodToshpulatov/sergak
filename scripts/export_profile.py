"""sergak-v2/v1 profillarini frontend uchun JSON ga eksport qiladi.

    python scripts/export_profile.py            # frontend/src/generated/profile.json
    python scripts/export_profile.py --check    # fayl eskirgan bo'lsa — chiqish kodi 1

Og'irliklar, qatlam og'irliklari va chegaralarning yagona manbai —
sergak/scoring.py; kutilgan hisobot sxemasi va API versiyasi (major.minor) —
sergak.engine.SCHEMA_VERSION va api/sergak_api/__init__.py. frontend/src/model.js shu faylni import qiladi; yorliqlar
(o'zbekcha nomlar) model.js da qoladi. CI faylni qayta yaratib,
`git diff --exit-code` bilan tekshiradi.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sergak import RULES_VERSION  # noqa: E402
from sergak.engine import SCHEMA_VERSION  # noqa: E402
from sergak.scoring import SERGAK_V1, SERGAK_V2  # noqa: E402

API_INIT = ROOT / "api" / "sergak_api" / "__init__.py"


def api_compat() -> str:
    """Frontend kutadigan sergak-api versiyasi: major.minor (sergak_api.__version__).
    API paketi o'rnatilmagan muhitda ham (frontend CI) — fayldan o'qiladi."""
    m = re.search(r'^__version__ = "(\d+)\.(\d+)\.', API_INIT.read_text(encoding="utf-8"), re.M)
    return f"{m.group(1)}.{m.group(2)}"

OUT = ROOT / "frontend" / "src" / "generated" / "profile.json"


def build() -> dict:
    return {
        "_generated": "scripts/export_profile.py — qo'lda tahrirlamang",
        "rules_version": RULES_VERSION,
        # /health bilan solishtiriladi (frontend ishga tushganda).
        "schema_version": SCHEMA_VERSION,
        "api_compat": api_compat(),
        "sergak-v2": {
            "layers": SERGAK_V2.layers,
            "layer_weights": SERGAK_V2.layer_weights,
            "hygiene": list(SERGAK_V2.hygiene),
            "theater_min_p": SERGAK_V2.theater_min_p,
            "theater_min_t": SERGAK_V2.theater_min_t,
        },
        "sergak-v1": {
            "weights": SERGAK_V1.weights,
            "misconfig_penalty": SERGAK_V1.misconfig_penalty,
        },
    }


def render() -> str:
    return json.dumps(build(), indent=2, ensure_ascii=False) + "\n"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--out", type=Path, default=OUT)
    p.add_argument("--check", action="store_true", help="faylni yozmasdan solishtirish")
    args = p.parse_args(argv)
    text = render()
    if args.check:
        current = args.out.read_text(encoding="utf-8") if args.out.exists() else None
        if current != text:
            print(f"{args.out} eskirgan: python scripts/export_profile.py", file=sys.stderr)
            return 1
        return 0
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8")
    print(f"yozildi: {args.out.relative_to(ROOT)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
