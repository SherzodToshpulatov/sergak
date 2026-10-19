"""Sxema 3: scans.rules_version, /stats'da bitta qoidalar versiyasi (n_other_rules),
import-research ogohlantirishi, --reanalyze va --allow-rules-diff."""
import json

import pytest
from sqlalchemy import select

from sergak import RULES_VERSION
from sergak.engine import PROVENANCE_KEYS
from sergak_api.cli import main
from sergak_api.importer import ImportRejected, import_research, summary_text
from sergak_api.models import Scan
from sergak_api.sites import get_or_create_site

from conftest import make_report
from test_stats_api import HSTS, add

OLD = "rules-v1.9"
CSP = ("Content-Security-Policy", "script-src 'self'")


def stats(client, pool="research", **params):
    r = client.get("/stats", params={"pool": pool, "by_sector": 1, **params})
    assert r.status_code == 200, r.text
    return r.json()


# --- /stats: versiyalar aralashmaydi ---------------------------------------------

@pytest.fixture
def mixed_rules(session_factory):
    with session_factory() as s:
        for i in range(3):
            add(s, f"joriy{i}.uz", disclosure="open", headers=(HSTS, CSP))
        add(s, "eski.uz", disclosure="open", rules=OLD, headers=())
        add(s, "nomalum.uz", disclosure="open", rules=None, headers=())
        # ikkala versiyada skani bor sayt — joriy versiya bo'yicha olinadi
        add(s, "ikkalasi.uz", disclosure="open", rules=OLD, headers=(),
            at="2026-10-18T10:00:00+00:00")
        add(s, "ikkalasi.uz", disclosure="open", headers=(HSTS, CSP))
        s.commit()


@pytest.mark.parametrize("pool", ["research", "public"])
def test_stats_only_current_rules(client, session_factory, pool):
    with session_factory() as s:
        add(s, "joriy.uz", pool, disclosure="open", headers=(HSTS, CSP))
        add(s, "eski.uz", pool, disclosure="open", rules=OLD, headers=())
        add(s, "nomalum.uz", pool, disclosure="open", rules=None, headers=())
        s.commit()
    d = stats(client, pool)
    assert d["rules_version"] == RULES_VERSION
    assert (d["n_sites"], d["n_complete"], d["n_other_rules"]) == (1, 1, 2)
    assert d["per_control"] and all(r["n"] == 1 for r in d["per_control"])


def test_stats_sites_and_counts(client, mixed_rules):
    d = stats(client)
    assert d["n_other_rules"] == 2                     # eski.uz, nomalum.uz
    assert d["n_sites"] == d["n_complete"] == 4
    assert sorted(x["site"] for x in d["sites"]) == [
        "ikkalasi.uz", "joriy0.uz", "joriy1.uz", "joriy2.uz"]
    # ikkalasi.uz: eski versiyadagi skan yangiroq bo'lsa ham, joriy versiyadagisi olinadi
    by_site = {x["site"]: x for x in d["sites"]}
    assert by_site["ikkalasi.uz"]["P"] == by_site["joriy0.uz"]["P"]
    assert d["skipped"].get("complete va valid skan yo'q") is None


def test_stats_other_version_by_param(client, mixed_rules):
    d = stats(client, rules_version=OLD)
    assert d["rules_version"] == OLD
    assert sorted(x["site"] for x in d["sites"]) == ["eski.uz", "ikkalasi.uz"]
    assert d["n_other_rules"] == 4                     # 3 × joriy + nomalum.uz


@pytest.mark.parametrize("bad", ["", "v2.0", "rules-v2", "rules-v2.0; drop", "RULES-V2.0"])
def test_stats_rules_version_validated(client, bad):
    r = client.get("/stats", params={"pool": "research", "rules_version": bad})
    assert r.status_code == 422


def test_stats_no_other_rules_is_zero(client, session_factory):
    with session_factory() as s:
        add(s, "joriy.uz", disclosure="open")
        s.commit()
    assert stats(client)["n_other_rules"] == 0


# --- /scan/{id}: rules_version skanning o'zidan ------------------------------------

def test_scan_rules_version_from_scan(client, run_jobs, session_factory):
    sid = client.post("/scan", json={"url": "https://yangi.uz/"}).json()["scan_id"]
    assert client.get(f"/scan/{sid}").json()["rules_version"] is None      # navbatda
    run_jobs()
    d = client.get(f"/scan/{sid}").json()
    assert d["rules_version"] == d["report"]["rules_version"] == RULES_VERSION
    with session_factory() as s:
        assert s.get(Scan, sid).rules_version == RULES_VERSION


def test_old_scan_has_null_rules_version(client, session_factory):
    d = make_report("https://eski.uz/").to_dict()
    for k in PROVENANCE_KEYS:
        d[k] = None
    with session_factory() as s:
        site = get_or_create_site(s, "eski.uz", "public", note="test")
        scan = Scan(site=site, url="https://eski.uz/", cooldown_key="eski.uz", status="done",
                    source="web", report=d, valid=True, complete=True, http_tls_verified=True)
        s.add(scan)
        s.commit()
        sid = scan.id
    r = client.get(f"/scan/{sid}").json()
    assert r["rules_version"] is None and r["report"]["rules_version"] is None


# --- import-research ---------------------------------------------------------------

def v2_report(url, headers=(HSTS,), at="2026-10-17T10:00:00+00:00", engine="0.2.0"):
    """Sxema 2 hisobot (rules-v2.0 davri): kelib chiqish maydonlarisiz."""
    d = make_report(url, headers, at=at).to_dict()
    for k in PROVENANCE_KEYS:
        del d[k]
    d["schema_version"], d["engine_version"] = 2, engine
    return d


def write_pool(tmp_path, reports, name="pool.jsonl"):
    p = tmp_path / name
    p.write_text("\n".join(json.dumps({"vantage": "Toshkent", "sector": "sinov", "report": r},
                                      default=str) for r in reports) + "\n")
    return p


def test_import_old_rules_accepted_with_warning(session_factory, tmp_path, caplog):
    p = write_pool(tmp_path, [v2_report("https://a.uz/"), v2_report("https://b.uz/"),
                              make_report("https://c.uz/").to_dict()])
    with caplog.at_level("WARNING", logger="sergak_api.importer"):
        r = import_research(session_factory, p)
    assert r["imported"] == 3
    assert r["rules_versions"] == {"null": 2, RULES_VERSION: 1}
    assert any("2 ta yozuv joriy qoidalar versiyasida" in m and "'null': 2" in m
               for m in caplog.messages)
    assert "⚠ 2 ta yozuv boshqa qoidalar versiyasida" in summary_text(r)
    with session_factory() as s:
        got = {sc.site.domain: sc.rules_version for sc in s.scalars(select(Scan))}
    assert got == {"a.uz": None, "b.uz": None, "c.uz": RULES_VERSION}      # taxmin yo'q


def test_import_current_rules_no_warning(session_factory, tmp_path, caplog):
    p = write_pool(tmp_path, [make_report("https://a.uz/").to_dict()])
    with caplog.at_level("WARNING", logger="sergak_api.importer"):
        r = import_research(session_factory, p)
    assert r["rules_versions"] == {RULES_VERSION: 1} and caplog.messages == []
    assert "⚠" not in summary_text(r)


def test_import_reanalyze(session_factory, tmp_path, client):
    original = json.loads(json.dumps(v2_report("https://a.uz/", engine="0.2.0")))
    p = write_pool(tmp_path, [original, v2_report("https://b.uz/")])
    raw = p.read_bytes()
    r = import_research(session_factory, p, disclosure="open", note="test", reanalyze=True)
    assert r["reanalyzed"] and r["rules_versions"] == {RULES_VERSION: 2} and r["rules_diffs"] == []
    assert p.read_bytes() == raw                                   # asl fayl o'zgarmaydi
    with session_factory() as s:
        sc = s.scalars(select(Scan).where(Scan.url == "https://a.uz/")).one()
        d = sc.report
    assert sc.rules_version == RULES_VERSION == d["rules_version"]
    assert d["reanalyzed"] is True and d["schema_version"] == 3
    assert d["engine_version"] == "0.2.0"                          # dalilni yig'gan
    assert d["evidence"] == original["evidence"]                   # collected_at ham
    assert d["analyzer_version"] != "0.2.0" and d["analyzed_at"]
    assert [(f["check_id"], f["status"], f["quality"]) for f in d["findings"]] == [
        (f["check_id"], f["status"], f["quality"]) for f in original["findings"]]
    assert stats(client)["n_sites"] == 2 and stats(client)["n_other_rules"] == 0


def tampered(url):
    d = v2_report(url)
    for f in d["findings"]:
        if f["check_id"] == "hsts":
            f["status"], f["quality"] = "missing", 0.0
    return d


def test_reanalyze_diff_rejects_whole_batch(session_factory, tmp_path):
    p = write_pool(tmp_path, [v2_report("https://a.uz/"), tampered("https://b.uz/")])
    with pytest.raises(ImportRejected) as e:
        import_research(session_factory, p, reanalyze=True)
    msg = str(e.value)
    assert "1 ta topilmaning status/q" in msg and "--allow-rules-diff" in msg
    assert "b.uz  hsts: missing q=0 -> ok q=1" in msg
    with session_factory() as s:
        assert s.scalars(select(Scan)).all() == []                 # hech narsa yozilmadi


def test_reanalyze_diff_allowed_is_logged(session_factory, tmp_path, caplog):
    p = write_pool(tmp_path, [v2_report("https://a.uz/"), tampered("https://b.uz/")])
    with caplog.at_level("WARNING", logger="sergak_api.importer"):
        r = import_research(session_factory, p, reanalyze=True, allow_rules_diff=True)
    assert r["imported"] == 2
    assert r["rules_diffs"] == [{"site": "b.uz", "check_id": "hsts",
                                 "old": "missing q=0", "new": "ok q=1"}]
    assert any("--allow-rules-diff: b.uz hsts: missing q=0 -> ok q=1" in m
               for m in caplog.messages)
    assert "b.uz  hsts: missing q=0 -> ok q=1" in summary_text(r)


def test_allow_rules_diff_requires_reanalyze(session_factory, tmp_path):
    p = write_pool(tmp_path, [v2_report("https://a.uz/")])
    with pytest.raises(ImportRejected, match="faqat --reanalyze bilan"):
        import_research(session_factory, p, allow_rules_diff=True)


def test_cli_reanalyze_flags(session_factory, tmp_path, capsys):
    p = write_pool(tmp_path, [tampered("https://b.uz/")])
    assert main(["import-research", str(p), "--reanalyze"], session_factory) == 1
    assert "b.uz  hsts" in capsys.readouterr().err
    assert main(["import-research", str(p), "--reanalyze", "--allow-rules-diff"],
                session_factory) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["rules_diffs"][0]["check_id"] == "hsts"
