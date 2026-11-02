"""DB ulanishi va sessiyalar."""
from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool


def make_session_factory(database_url: str) -> sessionmaker[Session]:
    kwargs = {}
    if database_url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in database_url or database_url == "sqlite://":
            kwargs["poolclass"] = StaticPool       # testlar: bitta umumiy xotira bazasi
    else:
        # Heroku Postgres (essential-0) — 20 ta ulanish: web va worker birga 2×(5+2);
        # boshqaruv tomonidan uzilgan bo'sh ulanishlar ishlatilishdan oldin tekshiriladi.
        kwargs.update(pool_size=5, max_overflow=2, pool_pre_ping=True)
    engine = create_engine(database_url, **kwargs)
    return sessionmaker(engine, expire_on_commit=False)
