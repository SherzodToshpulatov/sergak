"""import-research: sektor qoidasi (--update-sector) va --replace'da research
skaniga bog'langan attempts — tushunarli xabar (FK xatosi emas)."""
import json

import pytest
from sqlalchemy import func, select

from sergak_api.cli import main
from sergak_api.importer import ImportRejected, import_research, summary_text
from sergak_api.models import Attempt, DisclosureChange, ResearchBatch, Scan, Site

from conftest import make_report


def pool(tmp_path, rows, name="pool.jsonl"):
    """rows: [(url, sector)]"""
    p = tmp_path / name
    p.write_text("\n".join(json.dumps({"vantage": "Toshkent", "sector": sector,
                                       "report": make_report(url).to_dict()}, default=str)
                           for url, sector in rows) + "\n")
    return p


def sectors(session_factory):
    with session_factory() as s:
        return {x.domain: x.sector for x in s.scalars(select(Site).where(Site.pool == "research"))}


def state(session_factory):
    with session_factory() as s:
        return (sectors(session_factory),
                sorted(sc.id for sc in s.scalars(select(Scan))),
                s.scalar(select(func.count(ResearchBatch.id))),
                s.scalar(select(func.count(DisclosureChange.id))))


# --- sektor --------------------------------------------------------------------

def test_empty_sector_is_filled(session_factory, tmp_path):
    import_research(session_factory, pool(tmp_path, [("https://a.uz/", None),
                                                     ("https://b.uz/", None)]))
    assert sectors(session_factory) == {"a.uz": None, "b.uz": None}
    r = import_research(session_factory, pool(tmp_path, [("https://a.uz/", "bank"),
                                                         ("https://b.uz/", None)], "2.jsonl"),
                        replace=True)
    assert sectors(session_factory) == {"a.uz": "bank", "b.uz": None}
    assert r["sector_changes"] == [{"site": "a.uz", "old": None, "new": "bank"}]
    assert "sektor: a.uz: — -> bank" in summary_text(r)


def test_same_sector_no_change(session_factory, tmp_path):
    import_research(session_factory, pool(tmp_path, [("https://a.uz/", "bank")]))
    r = import_research(session_factory, pool(tmp_path, [("https://a.uz/", "bank")], "2.jsonl"),
                        replace=True)
    assert r["sector_changes"] == [] and sectors(session_factory) == {"a.uz": "bank"}


def test_missing_sector_in_batch_keeps_db_value(session_factory, tmp_path):
    import_research(session_factory, pool(tmp_path, [("https://a.uz/", "bank")]))
    import_research(session_factory, pool(tmp_path, [("https://a.uz/", None)], "2.jsonl"),
                    replace=True)
    assert sectors(session_factory) == {"a.uz": "bank"}


def test_sector_conflict_rejects_batch(session_factory, tmp_path):
    import_research(session_factory, pool(tmp_path, [("https://a.uz/", "bank"),
                                                     ("https://b.uz/", "ta'lim")]))
    before = state(session_factory)
    p = pool(tmp_path, [("https://a.uz/", "sog'liq"), ("https://b.uz/", "ta'lim"),
                        ("https://c.uz/", "bank")], "2.jsonl")
    with pytest.raises(ImportRejected) as e:
        import_research(session_factory, p, replace=True)
    msg = str(e.value)
    assert "1 ta saytning sektori bazadagidan farq qiladi" in msg and "--update-sector" in msg
    assert "  a.uz: bank -> sog'liq" in msg and "b.uz" not in msg
    assert state(session_factory) == before        # skanlar o'chirilmadi, partiya yo'q


def test_update_sector_accepts_and_logs(session_factory, tmp_path, caplog):
    import_research(session_factory, pool(tmp_path, [("https://a.uz/", "bank")]))
    with caplog.at_level("WARNING", logger="sergak_api.importer"):
        r = import_research(session_factory, pool(tmp_path, [("https://a.uz/", "sog'liq")],
                                                  "2.jsonl"), replace=True, update_sector=True)
    assert sectors(session_factory) == {"a.uz": "sog'liq"}
    assert r["sector_changes"] == [{"site": "a.uz", "old": "bank", "new": "sog'liq"}]
    assert any("--update-sector: a.uz: bank -> sog'liq" in m for m in caplog.messages)
    assert "sektor: a.uz: bank -> sog'liq (--update-sector)" in summary_text(r)


def test_sector_conflict_in_reanalyze(session_factory, tmp_path):
    import_research(session_factory, pool(tmp_path, [("https://a.uz/", "bank")]))
    # make_report bir xil dalil beradi (collected_at qat'iy) — skan moslanadi
    p = pool(tmp_path, [("https://a.uz/", "sog'liq")], "2.jsonl")
    with pytest.raises(ImportRejected, match="a.uz: bank -> sog'liq"):
        import_research(session_factory, p, reanalyze=True)
    r = import_research(session_factory, p, reanalyze=True, update_sector=True)
    assert r["updated"] == 1 and sectors(session_factory) == {"a.uz": "sog'liq"}


def test_mixed_sectors_within_batch_rejected(session_factory, tmp_path):
    p = pool(tmp_path, [("https://a.uz/", "bank"), ("https://www.a.uz/x", "sog'liq")])
    with pytest.raises(ImportRejected, match="bitta saytga turli sektorlar"):
        import_research(session_factory, p)


def test_cli_update_sector(session_factory, tmp_path, capsys):
    import_research(session_factory, pool(tmp_path, [("https://a.uz/", "bank")]))
    p = pool(tmp_path, [("https://a.uz/", "sog'liq")], "2.jsonl")
    assert main(["import-research", str(p), "--replace"], session_factory) == 1
    assert "a.uz: bank -> sog'liq" in capsys.readouterr().err
    assert main(["import-research", str(p), "--replace", "--update-sector"], session_factory) == 0
    assert sectors(session_factory) == {"a.uz": "sog'liq"}


# --- --replace va attempts ---------------------------------------------------------

def test_replace_with_attempts_gives_clear_message(session_factory, tmp_path):
    import_research(session_factory, pool(tmp_path, [("https://a.uz/", "bank")]))
    with session_factory() as s:
        sc = s.scalars(select(Scan)).one()
        s.add(Attempt(scan_id=sc.id, result="complete", not_measured=[], vantage="Toshkent"))
        s.commit()
    before = state(session_factory)
    with pytest.raises(ImportRejected) as e:
        import_research(session_factory, pool(tmp_path, [("https://a.uz/", "bank")], "2.jsonl"),
                        replace=True)
    msg = str(e.value)
    assert "1 ta attempts yozuvi bog'langan: a.uz (1)" in msg and "--reanalyze" in msg
    assert state(session_factory) == before
    with session_factory() as s:
        assert s.scalar(select(func.count(Attempt.id))) == 1


def test_replace_ignores_public_attempts(session_factory, tmp_path):
    from sergak_api.sites import get_or_create_site
    import_research(session_factory, pool(tmp_path, [("https://a.uz/", "bank")]))
    with session_factory() as s:
        site = get_or_create_site(s, "a.uz", "public", note="test")
        sc = Scan(site=site, url="https://a.uz/", cooldown_key="a.uz", status="done")
        s.add(sc)
        s.flush()
        s.add(Attempt(scan_id=sc.id, result="complete", not_measured=[], vantage="Toshkent"))
        s.commit()
    r = import_research(session_factory, pool(tmp_path, [("https://a.uz/", "bank")], "2.jsonl"),
                        replace=True)
    assert r["imported"] == 1
