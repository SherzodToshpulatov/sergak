"""Aktiv check'lar — "sergak.checks" entry point'i shu modulni yuklaydi.

Import paytida check'lar yadro registriga @register orqali yoziladi (hozircha
A0.1 — a0_1.py). run_active — `sergak active` buyrug'i boshqaruvni shu
funksiyaga beradi: yadro uni yuklangan plagin modulidan nomi bo'yicha oladi.
Tatbiq — sergak_active.cli (chaqiruv paytida import qilinadi: cli shu paketdagi
check'larni import qiladi, aylanma import bo'lmasligi uchun)."""
from __future__ import annotations

from sergak_active.checks import a0_1  # noqa: F401  @register: a0_1_header_consistency

__all__ = ["run_active", "a0_1"]


def run_active(args, **kwargs) -> int:
    from sergak_active.cli import run_active as run
    return run(args, **kwargs)
