"""Alembic migratsiyasi modellarga mos (SQLite; Postgres — alohida test bazasida).

Postgres testi faqat SERGAK_TEST_DATABASE_URL berilganda ishlaydi (aks holda skip).
U asosiy baza (SERGAK_API_DATABASE_URL) bilan bir xil bo'lsa, test ishga tushmasdan
xato beradi: migratsiya testi bazani o'zgartiradi, dev/production ma'lumotiga tegmasin.
Test bazasini yaratish — api/README.md ("Testlar").
"""
import os

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.engine import make_url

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


LOCAL = {None, "", "localhost", "127.0.0.1", "::1"}


def same_database(a: str, b: str) -> bool:
    """Ikki URL bitta bazaga ishora qiladimi (parol va driver farqi hisobga olinmaydi)."""
    ua, ub = make_url(a), make_url(b)
    def key(u):
        backend = u.get_backend_name()
        if backend == "sqlite":
            return backend, u.database or ":memory:"
        host = "local" if u.host in LOCAL else u.host
        return backend, host, u.port or 5432, u.database
    return key(ua) == key(ub)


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
