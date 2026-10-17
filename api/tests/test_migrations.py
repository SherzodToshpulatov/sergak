"""Alembic migratsiyasi modellarga mos (SQLite; Postgres — CI'da, env bilan)."""
import os

import pytest
from sqlalchemy import create_engine, inspect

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


@pytest.mark.skipif(not os.environ.get("SERGAK_API_TEST_POSTGRES_URL"),
                    reason="Postgres faqat CI'da (SERGAK_API_TEST_POSTGRES_URL)")
def test_migration_postgres():
    _check(os.environ["SERGAK_API_TEST_POSTGRES_URL"])
