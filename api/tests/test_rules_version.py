"""Sxema 3: scans.rules_version, /stats'da bitta qoidalar versiyasi (n_other_rules),
import-research ogohlantirishi, --reanalyze va --allow-rules-diff."""
import json

import pytest
from sqlalchemy import func, select

from sergak import RULES_VERSION
from sergak.engine import PROVENANCE_KEYS
from sergak_api.cli import main
from sergak_api.importer import ImportRejected, import_research, summary_text
from sergak_api.models import Attempt, DisclosureChange, ResearchBatch, Scan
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


@pytest.mark.parametrize("bad", ["", "v2.0", "rules-v2", "rules-v2.0; drop", "RULES-V2.0",
                                 "rules-v2.3.1.1", "rules-v2.3."])
def test_stats_rules_version_validated(client, bad):
    r = client.get("/stats", params={"pool": "research", "rules_version": bad})
    assert r.status_code == 422


@pytest.mark.parametrize("good", ["rules-v2.3", "rules-v2.3.1"])
def test_stats_rules_version_patch_accepted(client, good):
    r = client.get("/stats", params={"pool": "research", "rules_version": good})
    assert r.status_code == 200 and r.json()["rules_version"] == good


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


def research_state(session_factory):
    """Skanlar (id -> (batch_id, rules_version)), attempts, partiyalar, disclosure tarixi."""
    with session_factory() as s:
        scans = {sc.id: (sc.batch_id, sc.rules_version) for sc in s.scalars(select(Scan))}
        return (scans, s.scalar(select(func.count(Attempt.id))),
                s.scalar(select(func.count(ResearchBatch.id))),
                s.scalar(select(func.count(DisclosureChange.id))))


def add_attempts(session_factory, url, n=2):
    with session_factory() as s:
        sc = s.scalars(select(Scan).where(Scan.url == url)).one()
        for _ in range(n):
            s.add(Attempt(scan_id=sc.id, result="complete", not_measured=[], vantage="Toshkent"))
        s.commit()


def test_reanalyze_in_place_keeps_ids_and_attempts(session_factory, tmp_path, client):
    original = json.loads(json.dumps(v2_report("https://a.uz/", engine="0.2.0")))
    p = write_pool(tmp_path, [original, v2_report("https://b.uz/")])
    import_research(session_factory, p, disclosure="open", note="test")
    add_attempts(session_factory, "https://a.uz/")
    scans, attempts, batches, changes = research_state(session_factory)
    assert attempts == 2 and batches == 1 and set(v for _, v in scans.values()) == {None}
    assert stats(client)["n_other_rules"] == 2
    raw = p.read_bytes()

    r = import_research(session_factory, p, reanalyze=True)
    assert (r["mode"], r["updated"], r["not_covered"], r["rules_diffs"]) == ("reanalyze", 2, 0, [])
    assert r["rules_versions_before"] == {"null": 2} and r["rules_versions"] == {RULES_VERSION: 2}
    after, attempts2, batches2, changes2 = research_state(session_factory)
    assert after.keys() == scans.keys()                            # skan id'lari o'zgarmadi
    assert {k: b for k, (b, _) in after.items()} == {k: b for k, (b, _) in scans.items()}
    assert (attempts2, batches2, changes2) == (attempts, batches, changes)   # yangi partiya yo'q
    assert p.read_bytes() == raw                                   # asl fayl o'zgarmaydi
    with session_factory() as s:
        sc = s.scalars(select(Scan).where(Scan.url == "https://a.uz/")).one()
        d = sc.report
        assert len(sc.attempts) == 2
    assert sc.rules_version == RULES_VERSION == d["rules_version"]
    assert d["reanalyzed"] is True and d["schema_version"] == 4 == sc.schema_version
    assert d["engine_version"] == "0.2.0" == sc.engine_version     # dalilni yig'gan
    assert d["evidence"] == original["evidence"]                   # collected_at ham
    assert d["analyzer_version"] != "0.2.0" and d["analyzed_at"]
    assert [(f["check_id"], f["status"], f["quality"]) for f in d["findings"]] == [
        (f["check_id"], f["status"], f["quality"]) for f in original["findings"]]
    assert d["scores"] == original["scores"]
    st = stats(client)
    assert (st["n_sites"], st["n_other_rules"]) == (2, 0)


def test_reanalyze_rejects_unmatched_records(session_factory, tmp_path):
    import_research(session_factory, write_pool(tmp_path, [v2_report("https://a.uz/")]))
    before = research_state(session_factory)
    p = write_pool(tmp_path, [v2_report("https://a.uz/"), v2_report("https://c.uz/"),
                              v2_report("https://a.uz/", at="2026-10-18T10:00:00+00:00")],
                   name="new.jsonl")
    with pytest.raises(ImportRejected) as e:
        import_research(session_factory, p, reanalyze=True)
    msg = str(e.value)
    assert "2 ta yozuv bazadagi research skaniga moslanmadi" in msg
    assert "new.jsonl:2  c.uz  collected_at=2026-10-17T10:00:00+00:00" in msg
    assert "new.jsonl:3  a.uz  collected_at=2026-10-18T10:00:00+00:00" in msg
    assert "bazada mos skan yo'q" in msg
    assert research_state(session_factory) == before                # hech narsa o'zgarmadi


def test_reanalyze_rejects_different_evidence(session_factory, tmp_path):
    import_research(session_factory, write_pool(tmp_path, [v2_report("https://a.uz/")]))
    before = research_state(session_factory)
    other = v2_report("https://a.uz/")
    other["evidence"]["headers"].append(["X-Content-Type-Options", "nosniff"])
    with pytest.raises(ImportRejected, match="dalili fayldagidan farq qiladi"):
        import_research(session_factory, write_pool(tmp_path, [other], name="o.jsonl"),
                        reanalyze=True)
    assert research_state(session_factory) == before


def test_reanalyze_partial_file_warns_not_covered(session_factory, tmp_path, caplog):
    import_research(session_factory, write_pool(tmp_path, [v2_report("https://a.uz/"),
                                                           v2_report("https://b.uz/")]))
    one = write_pool(tmp_path, [v2_report("https://a.uz/")], name="one.jsonl")
    with caplog.at_level("WARNING", logger="sergak_api.importer"):
        r = import_research(session_factory, one, reanalyze=True)
    assert (r["updated"], r["not_covered"]) == (1, 1)
    assert r["rules_versions"] == {"null": 1, RULES_VERSION: 1}
    assert any("1 ta research skani partiyada yo'q" in m for m in caplog.messages)
    assert "⚠ bazadagi 1 ta research skani partiyada yo'q" in summary_text(r)


def test_reanalyze_with_replace_rejected(session_factory, tmp_path):
    p = write_pool(tmp_path, [v2_report("https://a.uz/")])
    with pytest.raises(ImportRejected, match="--replace bilan birga ishlatilmaydi"):
        import_research(session_factory, p, reanalyze=True, replace=True)


def tampered(url):
    d = v2_report(url)
    for f in d["findings"]:
        if f["check_id"] == "hsts":
            f["status"], f["quality"] = "missing", 0.0
    return d


def test_reanalyze_diff_rejects_whole_batch(session_factory, tmp_path):
    p = write_pool(tmp_path, [v2_report("https://a.uz/"), tampered("https://b.uz/")])
    import_research(session_factory, p)
    before = research_state(session_factory)
    with pytest.raises(ImportRejected) as e:
        import_research(session_factory, p, reanalyze=True)
    msg = str(e.value)
    assert "1 ta topilmaning status/q" in msg and "--allow-rules-diff" in msg
    assert "b.uz  hsts: missing q=0 -> ok q=1" in msg
    assert research_state(session_factory) == before               # a.uz ham yangilanmadi


def test_reanalyze_diff_allowed_is_logged(session_factory, tmp_path, caplog):
    p = write_pool(tmp_path, [v2_report("https://a.uz/"), tampered("https://b.uz/")])
    import_research(session_factory, p)
    with caplog.at_level("WARNING", logger="sergak_api.importer"):
        r = import_research(session_factory, p, reanalyze=True, allow_rules_diff=True)
    assert r["updated"] == 2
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
    assert main(["import-research", str(p)], session_factory) == 0
    capsys.readouterr()
    assert main(["import-research", str(p), "--reanalyze"], session_factory) == 1
    assert "b.uz  hsts" in capsys.readouterr().err
    assert main(["import-research", str(p), "--reanalyze", "--allow-rules-diff"],
                session_factory) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["mode"] == "reanalyze" and out["rules_diffs"][0]["check_id"] == "hsts"
