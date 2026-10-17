"""Passivlik kafolatlari: ishga tushishda tekshiruv va image tekshiruvi."""
from __future__ import annotations

from importlib.metadata import entry_points

from sergak.checks.base import Phase
from sergak.engine import Engine
from sergak.registry import ENTRY_POINT_GROUP


def assert_passive() -> None:
    """API va worker ishga tushishida chaqiriladi. Aktiv check yuklangan bo'lsa
    PolicyViolation — jarayon ishga tushmaydi."""
    Engine(allowed_phases={Phase.PASSIVE}).assert_passive_only()


def check_image() -> list[str]:
    """Image ichida aktiv komponentlar yo'qligini tekshiradi; muammolar ro'yxati."""
    problems = []
    try:
        import sergak_active  # noqa: F401
        problems.append("sergak_active import qilinadi: aktiv plagin o'rnatilgan")
    except ModuleNotFoundError:
        pass
    plugins = [ep.value for ep in entry_points(group=ENTRY_POINT_GROUP)]
    if plugins:
        problems.append(f"'{ENTRY_POINT_GROUP}' plaginlari o'rnatilgan: {plugins}")
    try:
        assert_passive()
    except Exception as e:  # noqa: BLE001
        problems.append(f"passivlik tekshiruvi: {e}")
    return problems
