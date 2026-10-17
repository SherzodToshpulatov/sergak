"""sergak-api import-research va set-disclosure."""
import json

import pytest
from sqlalchemy import func, select

from sergak_api.cli import main
from sergak_api.importer import ImportRejected, active_batch, import_research
from sergak_api.models import DisclosureChange, ResearchBatch, Scan, Site

from conftest import make_report


def entry(url, sector=None, vantage="Toshkent", at="2026-10-17T10:00:00+00:00"):
    return {"vantage": vantage, "sector": sector, "url": url,
            "report": make_report(url, vantage=vantage, at=at).to_dict()}


@pytest.fixture
def pool(tmp_path):
    lines = [json.dumps(entry("https://www.a.uz/", "ta'lim"), default=str),
             json.dumps(entry("https://b.uz/", "bank"), default=str),
             json.dumps(entry("https://b.uz/", "bank", at="2026-10-18T10:00:00+00:00"),
                        default=str),
             "{buzilgan",
             json.dumps({"vantage": "", "report": make_report("https://c.uz/", vantage="")
                         .to_dict()}, default=str),
             json.dumps({"vantage": "T", "report": {"kelajak": 1}})]
    p = tmp_path / "pool.jsonl"
    p.write_text("\n".join(lines) + "\n")
    return p


def test_import(session_factory, pool):
    r = import_research(session_factory, pool)
    assert (r["lines"], r["imported"], r["duplicates"], r["skipped"]) == (6, 3, 0, 3)
    assert len(r["errors"]) == 3 and "pool.jsonl:4" in r["errors"][0]
    with session_factory() as s:
        sites = {x.domain: x for x in s.scalars(select(Site))}
        assert set(sites) == {"a.uz", "b.uz"}
        assert all(x.pool == "research" and x.disclosure == "anonymized" for x in sites.values())
        assert sites["a.uz"].sector == "ta'lim" and sites["a.uz"].anon_code.startswith("S-")
        scans = s.scalars(select(Scan)).all()
        assert all(x.source == "import" and x.status == "done" and x.vantage == "Toshkent"
                   and x.complete and x.valid for x in scans)
        [ch] = s.scalars(select(DisclosureChange).where(
            DisclosureChange.site_id == sites["a.uz"].id)).all()
        assert (ch.old, ch.new, ch.note) == (None, "anonymized", "import-research: pool.jsonl")


def _counts(session_factory):
    with session_factory() as s:
        return (s.scalar(select(func.count()).select_from(Scan)),
                s.scalar(select(func.count()).select_from(ResearchBatch)))


def test_partial_import_rejected(session_factory, pool):
    import_research(session_factory, pool)
    before = _counts(session_factory)
    with pytest.raises(ImportRejected, match="qisman qo'shish mumkin emas.*--replace"):
        import_research(session_factory, pool)
    assert _counts(session_factory) == before


def test_partial_import_rejected_cli(session_factory, pool, capsys):
    assert main(["import-research", str(pool)], session_factory) == 2
    capsys.readouterr()
    assert main(["import-research", str(pool)], session_factory) == 1
    err = capsys.readouterr().err
    assert "partiya #1" in err and "--replace" in err


def test_existing_scans_without_batch_also_block(session_factory, pool):
    from sergak_api.sites import get_or_create_site
    with session_factory() as s:
        site = get_or_create_site(s, "eski.uz", "research", note="test")
        s.add(Scan(site=site, url="https://eski.uz/", cooldown_key="eski.uz", status="done",
                   source="import"))
        s.commit()
    with pytest.raises(ImportRejected):
        import_research(session_factory, pool)


def test_replace_swaps_whole_pool_keeps_sites(session_factory, pool, tmp_path):
    first = import_research(session_factory, pool)
    main(["set-disclosure", "a.uz", "open", "--note", "egasi rozilik berdi"], session_factory)
    new = tmp_path / "pool2.jsonl"
    new.write_text(json.dumps(entry("https://a.uz/", "ta'lim",
                                    at="2026-11-01T10:00:00+00:00"), default=str) + "\n")
    r = import_research(session_factory, new, replace=True)
    assert (r["imported"], r["replaced_batch"]) == (1, first["batch"]["id"])
    with session_factory() as s:
        scans = s.scalars(select(Scan)).all()
        assert [x.collected_at for x in scans] == ["2026-11-01T10:00:00+00:00"]
        assert scans[0].batch_id == r["batch"]["id"]
        old = s.get(ResearchBatch, first["batch"]["id"])
        assert old.replaced_at is not None
        assert active_batch(s).id == r["batch"]["id"]
        a = s.scalars(select(Site).where(Site.domain == "a.uz")).one()
        assert a.disclosure == "open"                          # qaror saqlandi
        assert len(a.disclosure_changes) == 2                  # tarix saqlandi
        assert s.scalars(select(Site).where(Site.domain == "b.uz")).one()  # sayt qoladi


def test_batch_is_all_or_nothing(session_factory, pool, monkeypatch):
    import sergak_api.importer as importer
    import_research(session_factory, pool)
    before = _counts(session_factory)
    real, calls = importer.get_or_create_site, []

    def flaky(*a, **kw):
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError("DB uzildi")
        return real(*a, **kw)
    monkeypatch.setattr(importer, "get_or_create_site", flaky)
    with pytest.raises(RuntimeError):
        import_research(session_factory, pool, replace=True)
    assert _counts(session_factory) == before                  # eski hovuz butun
    with session_factory() as s:
        assert active_batch(s).replaced_at is None


def test_file_without_valid_records_changes_nothing(session_factory, pool, tmp_path):
    import_research(session_factory, pool)
    before = _counts(session_factory)
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{buzilgan\n" + json.dumps({"vantage": "T", "report": {"x": 1}}) + "\n")
    with pytest.raises(ImportRejected, match="yaroqli yozuv yo'q"):
        import_research(session_factory, bad, replace=True)
    assert _counts(session_factory) == before


def test_duplicates_within_batch(session_factory, tmp_path):
    p = tmp_path / "dup.jsonl"
    line = json.dumps(entry("https://a.uz/"), default=str)
    p.write_text("\n".join([line, line]) + "\n")
    r = import_research(session_factory, p)
    assert (r["imported"], r["duplicates"], r["skipped"]) == (1, 1, 0)


def test_skipped_reasons_reported(session_factory, pool, capsys):
    assert main(["import-research", str(pool)], session_factory) == 2
    out, err = capsys.readouterr()
    r = json.loads(out)
    assert r["skipped_reasons"] == {"buzilgan JSON": 1, "vantage yo'q": 1, "sxema xatosi": 1}
    assert "6 qator — 3 ta import qilindi, 0 ta takroriy, 3 ta o'tkazib yuborildi" in err
    assert "O'tkazib yuborilganlar sabablari:" in err
    for reason in ("1 × buzilgan JSON", "1 × vantage yo'q", "1 × sxema xatosi"):
        assert reason in err
    assert "pool.jsonl:4: buzilgan JSON" in err and "pool.jsonl:6: sxema xatosi" in err


def test_stats_snapshot(client, session_factory, pool):
    assert client.get("/stats", params={"pool": "research"}).json()["snapshot"] is None
    r = import_research(session_factory, pool)
    snap = client.get("/stats", params={"pool": "research"}).json()["snapshot"]
    assert snap["batch_id"] == r["batch"]["id"] and snap["records"] == 3
    assert snap["imported_at"] == r["batch"]["imported_at"]
    assert (snap["collected_from"], snap["collected_to"]) == (
        "2026-10-17T10:00:00+00:00", "2026-10-18T10:00:00+00:00")
    assert "snapshot" not in client.get("/stats", params={"pool": "public"}).json()


def test_cli_import_open_requires_note(session_factory, pool, capsys):
    with pytest.raises(SystemExit) as e:
        main(["import-research", str(pool), "--disclosure", "open"], session_factory)
    assert e.value.code == 2 and "--note" in capsys.readouterr().err
    assert main(["import-research", str(pool), "--disclosure", "open", "--note",
                 "ochiq tadqiqot to'plami"], session_factory) == 2   # 3 ta yozuv o'tkazildi
    with session_factory() as s:
        assert {x.disclosure for x in s.scalars(select(Site))} == {"open"}
        notes = {c.note for c in s.scalars(select(DisclosureChange))}
        assert notes == {"ochiq tadqiqot to'plami"}


def test_set_disclosure_with_history(session_factory, pool):
    import_research(session_factory, pool)
    assert main(["set-disclosure", "a.uz", "open", "--note", "egasi rozilik berdi"],
                session_factory) == 0
    assert main(["set-disclosure", "a.uz", "anonymized", "--note", "rozilik qaytarildi"],
                session_factory) == 0
    with session_factory() as s:
        site = s.scalars(select(Site).where(Site.domain == "a.uz")).one()
        assert site.disclosure == "anonymized"
        hist = s.scalars(select(DisclosureChange).where(DisclosureChange.site_id == site.id)
                         .order_by(DisclosureChange.id)).all()
        assert [(h.old, h.new, h.note) for h in hist] == [
            (None, "anonymized", "import-research: pool.jsonl"),
            ("anonymized", "open", "egasi rozilik berdi"),
            ("open", "anonymized", "rozilik qaytarildi")]
        assert all(h.changed_at is not None for h in hist)


def test_set_disclosure_requires_note(session_factory, capsys):
    with pytest.raises(SystemExit) as e:
        main(["set-disclosure", "a.uz", "open"], session_factory)
    assert e.value.code == 2
    assert main(["set-disclosure", "a.uz", "open", "--note", "  "], session_factory) == 1
    assert "majburiy" in capsys.readouterr().err


def test_set_disclosure_unknown_site(session_factory, capsys):
    assert main(["set-disclosure", "yoq.uz", "open", "--note", "x"], session_factory) == 1
    assert "topilmadi" in capsys.readouterr().err


def test_imported_research_not_exposed_via_scan(client, session_factory, pool):
    import_research(session_factory, pool)
    with session_factory() as s:
        ids = [x.id for x in s.scalars(select(Scan))]
    assert all(client.get(f"/scan/{i}").status_code == 404 for i in ids)



def test_batch_records_pool_sha256(session_factory, pool):
    import hashlib
    r = import_research(session_factory, pool)
    expected = hashlib.sha256(pool.read_bytes()).hexdigest()
    assert r["batch"]["sha256"] == expected
    with session_factory() as s:
        assert active_batch(s).sha256 == expected


def test_site_key_is_shared_with_core():
    import sergak.sitekey
    from sergak_api import urls
    assert urls.site_domain is sergak.sitekey.site_key
    assert urls.parse_target("https://WWW.Example.uz/").domain == "example.uz"
