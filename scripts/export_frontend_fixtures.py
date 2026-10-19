"""Frontend testlari uchun fixture'lar (frontend/tests/fixtures/).

    python scripts/export_frontend_fixtures.py

reports/ — sergak-v2 hisoblari (model.js) backend bilan solishtiriladigan
hisobotlar:
  * review/ dagi saqlangan hisobotlar (ochiq sinov saytlari — badssl), lekin
    hostname'lar .example ga almashtirilgan (anonymize): fixture ochiq repoda
    domen nomi va zaifliklari bilan turmasin. Almashtirishdan keyin dalil
    yadroda qayta baholanadi (Engine.reanalyze, analyzed_at=AT) — ballar va har
    bir status/q asl hisobot bilan bir xil bo'lishi shart (verify_anonymized),
    aks holda skript to'xtaydi. Fixture'ga qayta baholangan hisobot yoziladi:
    review/ fayllari sxema 2 (rules_version yo'q), /stats esa faqat joriy
    qoidalar versiyasidagi skanlarni oladi;
  * tests/corpus/cases dagi sintetik dalillar, yadro Engine().analyze bilan
    baholangan (tarmoqsiz) — not_measured, taalluqli emas qatlamlar va h.k.
api/ — haqiqiy sergak-api javoblari (xotiradagi SQLite, TestClient; tarmoqsiz):
  stats-research.json, stats-public.json, scan-done.json. mock.js shakli shular
  bilan solishtiriladi; api/tests/test_contract.py ular eskirmaganini tekshiradi.

Anonimlashtirilgan research domenlari bu yerga tushmaydi: research hovuziga faqat
review/ dagi badssl hisobotlarining .example ga almashtirilgan nusxalari yoziladi.
tests/test_frontend_fixtures.py fayllar shu skript natijasi bilan bir xilligini
va ballar o'zgarmaganini tekshiradi. Natijani
`python scripts/review_privacy.py --dir frontend/tests/fixtures/<dir>` tekshiradi.
"""
from __future__ import annotations

import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "api"))

OUT = ROOT / "frontend" / "tests" / "fixtures"
REVIEW_REPORTS = ["expired.badssl.com.json", "incomplete-chain.badssl.com.json",
                  "self-signed.badssl.com.json"]
AT = "2026-10-17T10:00:00+00:00"

# Hostname almashtirish: hisobotning har bir satrida (url, final_url,
# redirect_chain, requests, TLS host/subject/SAN/issuer, DNS domenlari,
# observed/issues matnlari). Sertifikat zanjiridagi CA infratuzilmasi
# (masalan, *.lencr.org) sayt emas — o'zgarmaydi.
REPLACEMENTS = [(re.compile(r"badssl\.com", re.I), "sinov.example"),
                (re.compile(r"badssl", re.I), "Sinov")]


def anonymize(x):
    if isinstance(x, dict):
        return {anonymize(k): anonymize(v) for k, v in x.items()}
    if isinstance(x, list):
        return [anonymize(v) for v in x]
    if isinstance(x, str):
        for pattern, repl in REPLACEMENTS:
            x = pattern.sub(repl, x)
    return x


def anonymized_name(name: str) -> str:
    return anonymize(name)


def verify_anonymized(original: dict, anon: dict) -> dict:
    """Anonimlashtirilgan dalil qayta baholanganda ballar va status/q asl
    hisobot bilan bir xil bo'lishi kerak; anon nusxada eski nom qolmasligi kerak.
    Qayta baholangan (sxema 3, reanalyzed=true) hisobotni qaytaradi."""
    from sergak.engine import Engine, Report, findings_diff

    text = json.dumps(anon)
    if re.search("badssl", text, re.I):
        raise AssertionError("anonimlashtirilgan hisobotda 'badssl' qoldi")
    rescored = Engine().reanalyze(Report.from_dict(anon), at=AT)
    scores = rescored.to_dict()["scores"]
    if scores != original["scores"] or anon["scores"] != original["scores"]:
        raise AssertionError(f"ballar o'zgardi: {original['scores']} -> {scores}")
    diff = findings_diff(Report.from_dict(original), rescored)
    if diff:
        raise AssertionError(f"status/q o'zgardi: {diff}")
    return json.loads(json.dumps(rescored.to_dict(), ensure_ascii=False))   # tuple -> list


def review_reports() -> dict[str, dict]:
    """fixture nomi -> anonimlashtirilgan va tekshirilgan hisobot."""
    out = {}
    for name in sorted(p.name for p in (ROOT / "review").glob("*.badssl.com.json")):
        original = json.loads((ROOT / "review" / name).read_text(encoding="utf-8"))
        out[anonymized_name(name)] = verify_anonymized(original, anonymize(original))
    return out


FIXTURE_REVIEW_REPORTS = [anonymized_name(n) for n in REVIEW_REPORTS]


def dump(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def export_reports() -> list[str]:
    from sergak.engine import Engine
    from sergak.evidence import Evidence

    out = OUT / "reports"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    names = []
    reviewed = review_reports()
    for name in FIXTURE_REVIEW_REPORTS:
        dump(out / name, reviewed[name])
        names.append(name)
    for case in sorted((ROOT / "tests" / "corpus" / "cases").glob("*.json")):
        ev = Evidence.from_dict(json.loads(case.read_text(encoding="utf-8")))
        dump(out / f"corpus-{case.name}", Engine().analyze(ev).to_dict())
        names.append(f"corpus-{case.name}")
    return names


def export_api() -> list[str]:
    from fastapi.testclient import TestClient

    from sergak_api.app import create_app
    from sergak_api.config import Settings
    from sergak_api.db import make_session_factory
    from sergak_api.models import Base, Scan
    from sergak_api.queue import MemoryQueue
    from sergak_api.sites import get_or_create_site
    from sergak_api import worker

    settings = Settings(database_url="sqlite://", ip_hash_key="fixture-key",
                        vantage="Toshkent", min_anonymized_per_group=5)
    sf = make_session_factory(settings.database_url)
    Base.metadata.create_all(sf.kw["bind"])
    reports = review_reports()

    with sf() as s:
        for name, rep in reports.items():
            domain = name.removesuffix(".json")
            for pool in ("research", "public"):
                site = get_or_create_site(s, domain, pool, sector="sinov", disclosure="open",
                                          note="frontend fixture: ochiq sinov sayti")
                s.add(Scan(site=site, url=rep["evidence"]["url"], cooldown_key=domain,
                           status="done", source="import", collected_at=AT, report=rep,
                           rules_version=rep["rules_version"],
                           valid=rep["valid"], complete=rep["complete"],
                           http_tls_verified=rep["http_tls_verified"]))
        s.commit()

    # POST /scan oqimi: worker in'ektsiya qilingan Engine bilan (tarmoqsiz)
    rep = reports[FIXTURE_REVIEW_REPORTS[1]]

    class FixtureEngine:
        def scan(self, url, **kw):
            from sergak.engine import Engine
            from sergak.evidence import Evidence
            return Engine().analyze(Evidence.from_dict(rep["evidence"]))

    worker.make_engine = FixtureEngine
    queue = MemoryQueue()
    with TestClient(create_app(settings, sf, queue)) as c:
        sid = c.post("/scan", json={"url": rep["evidence"]["url"]}).json()["scan_id"]
        for job in list(queue.jobs):
            worker.run_scan(sf, job, settings.vantage)
        dump(OUT / "api" / "scan-done.json", c.get(f"/scan/{sid}").json())
        for pool in ("research", "public"):
            dump(OUT / "api" / f"stats-{pool}.json",
                 c.get("/stats", params={"pool": pool, "by_sector": 1}).json())
    return ["scan-done.json", "stats-research.json", "stats-public.json"]


def main() -> int:
    reports = export_reports()
    api = export_api()
    print(f"yozildi: {OUT.relative_to(ROOT)}/reports ({len(reports)}), api ({len(api)})",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
