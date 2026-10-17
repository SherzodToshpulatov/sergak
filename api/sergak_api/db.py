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
    engine = create_engine(database_url, **kwargs)
    return sessionmaker(engine, expire_on_commit=False)
