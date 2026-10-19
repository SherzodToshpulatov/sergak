"""Faqat dev: saqlangan hisobotni public hovuzga tugagan dev skani sifatida yozadi.

    SERGAK_API_ENV=dev SERGAK_API_DATABASE_URL=postgresql+psycopg://...@localhost/... \\
        python scripts/dev_seed_scan.py frontend/tests/fixtures/reports/incomplete-chain.sinov.example.json

/skan sahifasini tarmoqsiz tekshirish uchun: skan created_at=hozir bilan yoziladi,
shuning uchun UI'da o'sha URL kiritilsa, API domen cooldown'i bo'yicha shu
skanni qaytaradi (200, reused) — worker hech narsa skan qilmaydi.

Himoya (sergak_api/devmode.py):
  - faqat SERGAK_API_ENV=dev va lokal baza (localhost/SQLite) — aks holda chiqish kodi 3;
  - skan source="dev" bilan belgilanadi: /stats (research ham, public ham) uni
    hisobga olmaydi.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "api"))


def seed(settings, report_path: Path, session_factory=None) -> str:
    """Skan id'sini qaytaradi; dev bo'lmasa — devmode.DevOnly."""
    from sergak.collectors.dnsrec import org_domain
    from sergak.engine import Report
    from sergak_api.db import make_session_factory
    from sergak_api.devmode import DEV_SOURCE, require_dev
    from sergak_api.models import Scan, utcnow
    from sergak_api.sites import get_or_create_site
    from sergak_api.urls import site_domain

    require_dev(settings, "dev_seed_scan")
    d = Report.from_dict(json.loads(Path(report_path).read_text(encoding="utf-8"))).to_dict()
    url = d["evidence"]["url"]
    domain = site_domain(urlsplit(url).hostname)
    sf = session_factory or make_session_factory(settings.database_url)
    with sf() as s:
        site = get_or_create_site(s, domain, "public", note="dev_seed_scan (faqat dev)")
        now = utcnow()
        scan = Scan(site=site, url=url, cooldown_key=org_domain(domain), status="done",
                    source=DEV_SOURCE, collected_at=d["evidence"].get("collected_at"),
                    created_at=now, started_at=now, finished_at=now,
                    engine_version=d["engine_version"], schema_version=d["schema_version"],
                    rules_version=d["rules_version"],
                    valid=d["valid"], complete=d["complete"],
                    http_tls_verified=d["http_tls_verified"], report=d)
        s.add(scan)
        s.commit()
        return scan.id


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    from sergak_api.config import Settings
    from sergak_api.devmode import DevOnly
    try:
        scan_id = seed(Settings(), Path(argv[0]))
    except DevOnly as e:
        print(f"Xato: {e}", file=sys.stderr)
        return 3
    print(f"{scan_id}  (public, source=dev — /stats'ga kirmaydi)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
