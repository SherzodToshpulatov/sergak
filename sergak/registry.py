"""Plagin reyestri.

Ichki check'lar @register orqali ro'yxatdan o'tadi. Tashqi plaginlar
(masalan, sergak-active) yadroga nomi bilan import qilinmaydi: ular
"sergak.checks" entry_points guruhi orqali topiladi. Plagin o'rnatilmagan
bo'lsa, uning kodi umuman yuklanmaydi.
"""
from __future__ import annotations

from importlib.metadata import entry_points

ENTRY_POINT_GROUP = "sergak.checks"

_REGISTRY: dict[str, type] = {}
# Entry point nomi -> yuklangan plagin obyekti (odatda modul). Yadro plaginni
# faqat shu orqali ko'radi (masalan, CLI undan run_active ni oladi).
_PLUGINS: dict[str, object] = {}
_loaded = False


def register(cls):
    if cls.check_id in _REGISTRY:
        raise ValueError(f"check_id takrorlangan: {cls.check_id}")
    _REGISTRY[cls.check_id] = cls
    return cls


def _load():
    global _loaded
    if _loaded:
        return
    _loaded = True
    import sergak.checks.headers  # noqa: F401  ichki passiv check'lar
    import sergak.checks.transport  # noqa: F401
    import sergak.checks.email  # noqa: F401
    for ep in entry_points(group=ENTRY_POINT_GROUP):
        # plagin modulini import qilish @register ni ishga tushiradi
        _PLUGINS[ep.name] = ep.load()


def plugins() -> dict[str, object]:
    """Entry points orqali yuklangan plaginlar: nom -> yuklangan obyekt."""
    _load()
    return dict(_PLUGINS)


def available_checks() -> list:
    """Yuklangan barcha check'lar (fazasidan qat'i nazar)."""
    _load()
    return [cls() for cls in _REGISTRY.values()]
