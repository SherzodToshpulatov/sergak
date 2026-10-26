"""Alembic migratsiyasi modellarga mos (SQLite; Postgres — alohida test bazasida).

Postgres testi faqat SERGAK_TEST_DATABASE_URL berilganda ishlaydi (aks holda skip).
U asosiy baza (SERGAK_API_DATABASE_URL) bilan bir xil bo'lsa, test ishga tushmasdan
xato beradi: migratsiya testi bazani o'zgartiradi, dev/production ma'lumotiga tegmasin.
Test bazasini yaratish — api/README.md ("Testlar").
"""
import os

import pytest
from sqlalchemy import create_engine, inspect

from sergak_api.devmode import same_database
from sergak_api.migrate import upgrade
from sergak_api.models import Base


def _check(url):
    upgrade(url)
    insp = inspect(create_engine(url))
    for table in Base.metadata.sorted_tables:
        cols = {c["name"] for c in insp.get_columns(table.name)}
        assert cols == {c.name for c in table.columns}, table.name


def test_migration_sqlite(tmp_path):
    _check(f"sqlite:///{tmp_path / 'm.db'}")


def _old_rows_keep_null_rules_version(url):
    """0002 dagi yozuv 0003 (scans.rules_version) dan keyin null qoladi — taxmin yo'q."""
    from sqlalchemy import text
    upgrade(url, "0002")
    engine = create_engine(url)
    with engine.begin() as c:
        c.execute(text("INSERT INTO sites (domain, pool, disclosure, anon_code, created_at) "
                       "VALUES ('eski.uz', 'research', 'open', 'S-MIGR0003', CURRENT_TIMESTAMP)"))
        site_id = c.execute(text("SELECT id FROM sites WHERE anon_code = 'S-MIGR0003'")).scalar()
        c.execute(text("INSERT INTO scans (id, site_id, url, cooldown_key, status, source, "
                       "created_at, engine_version, schema_version) VALUES "
                       "('00000000-0000-4000-8000-000000000003', :sid, 'https://eski.uz/', "
                       "'eski.uz', 'done', 'import', CURRENT_TIMESTAMP, '0.2.0', 2)"),
                  {"sid": site_id})
    upgrade(url)
    with engine.begin() as c:
        row = c.execute(text("SELECT engine_version, rules_version FROM scans WHERE id = "
                             "'00000000-0000-4000-8000-000000000003'")).one()
        assert tuple(row) == ("0.2.0", None)
        c.execute(text("DELETE FROM scans WHERE id = '00000000-0000-4000-8000-000000000003'"))
        c.execute(text("DELETE FROM sites WHERE id = :sid"), {"sid": site_id})
    insp = inspect(engine)
    assert "ix_scans_rules_version" in {i["name"] for i in insp.get_indexes("scans")}


def test_migration_0003_keeps_old_rows_null(tmp_path):
    _old_rows_keep_null_rules_version(f"sqlite:///{tmp_path / 'm.db'}")


def _migration_0004(url):
    """0004: eski yozuvda requested_url null (taxmin yo'q); site_id endi null bo'la oladi."""
    from sqlalchemy import text
    upgrade(url, "0003")
    engine = create_engine(url)
    with engine.begin() as c:
        c.execute(text("INSERT INTO sites (domain, pool, disclosure, anon_code, created_at) "
                       "VALUES ('eski.uz', 'public', 'anonymized', 'S-MIGR0004', CURRENT_TIMESTAMP)"))
        site_id = c.execute(text("SELECT id FROM sites WHERE anon_code = 'S-MIGR0004'")).scalar()
        c.execute(text("INSERT INTO scans (id, site_id, url, cooldown_key, status, source, "
                       "created_at) VALUES ('00000000-0000-4000-8000-000000000004', :sid, "
                       "'https://eski.uz/', 'eski.uz', 'done', 'web', CURRENT_TIMESTAMP)"),
                  {"sid": site_id})
    upgrade(url)
    with engine.begin() as c:
        row = c.execute(text("SELECT url, requested_url, site_id FROM scans WHERE id = "
                             "'00000000-0000-4000-8000-000000000004'")).one()
        assert tuple(row) == ("https://eski.uz/", None, site_id)
        c.execute(text("UPDATE scans SET site_id = NULL WHERE id = "
                       "'00000000-0000-4000-8000-000000000004'"))
        c.execute(text("DELETE FROM scans WHERE id = '00000000-0000-4000-8000-000000000004'"))
        c.execute(text("DELETE FROM sites WHERE id = :sid"), {"sid": site_id})
    nullable = {c["name"]: c["nullable"] for c in inspect(engine).get_columns("scans")}
    assert nullable["site_id"] is True and nullable["requested_url"] is True


def test_migration_0004_requested_url_and_nullable_site(tmp_path):
    _migration_0004(f"sqlite:///{tmp_path / 'm.db'}")


def resolve_test_database_url() -> str:
    url = os.environ.get("SERGAK_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Postgres testi: SERGAK_TEST_DATABASE_URL berilmagan (alohida test bazasi)")
    main = os.environ.get("SERGAK_API_DATABASE_URL")
    if main and same_database(url, main):
        raise RuntimeError("SERGAK_TEST_DATABASE_URL asosiy baza (SERGAK_API_DATABASE_URL) "
                           "bilan bir xil — test ishga tushirilmadi; alohida baza "
                           "(masalan, sergak_test) bering")
    return url


@pytest.fixture
def test_database_url():
    return resolve_test_database_url()


def test_migration_postgres(test_database_url):
    from sergak_api.migrate import alembic_config
    from alembic import command
    command.downgrade(alembic_config(test_database_url), "base")   # alohida test bazasi
    _old_rows_keep_null_rules_version(test_database_url)
    command.downgrade(alembic_config(test_database_url), "base")
    _migration_0004(test_database_url)
    _check(test_database_url)


@pytest.mark.parametrize("a,b,same", [
    ("postgresql+psycopg://s:x@localhost:5432/sergak", "postgresql://s:y@127.0.0.1/sergak", True),
    ("postgresql+psycopg://s:x@localhost/sergak", "postgresql+psycopg://s:x@localhost/sergak_test", False),
    ("postgresql+psycopg://s:x@db1/sergak", "postgresql+psycopg://s:x@db2/sergak", False),
    ("postgresql+psycopg://s:x@localhost:5433/sergak", "postgresql+psycopg://s:x@localhost/sergak", False),
])
def test_same_database(a, b, same):
    assert same_database(a, b) is same


def test_guard_errors_on_main_database(monkeypatch):
    url = "postgresql+psycopg://s:x@localhost:5432/sergak"
    monkeypatch.setenv("SERGAK_TEST_DATABASE_URL", url)
    monkeypatch.setenv("SERGAK_API_DATABASE_URL", url.replace("s:x", "s:boshqa"))
    with pytest.raises(RuntimeError, match="asosiy baza"):
        resolve_test_database_url()


def test_guard_skips_without_url(monkeypatch):
    monkeypatch.delenv("SERGAK_TEST_DATABASE_URL", raising=False)
    with pytest.raises(pytest.skip.Exception):
        resolve_test_database_url()
