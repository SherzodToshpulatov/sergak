"""Aktiv check'lar — "sergak.checks" entry point'i shu modulni yuklaydi.

Import paytida check'lar yadro registriga @register orqali yoziladi. Hozircha
bitta placeholder: u faqat ulanish ishlashini ko'rsatadi (registr, CLI, server
qo'riqlashi) va hech narsani o'lchamaydi.

run_active — `sergak active` buyrug'i boshqaruvni shu funksiyaga beradi
(yadro uni yuklangan plagin modulidan nomi bo'yicha oladi)."""
from __future__ import annotations

import sys

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import available_checks, register

from sergak_active import __version__

NOT_IMPLEMENTED_EXIT = 3


@register
class ActivePlaceholder(Check):
    """Placeholder: har doim "o'lchanmadi". Tarmoqqa chiqmaydi."""
    check_id = "active_placeholder"
    name = "Aktiv faza (placeholder)"
    phase = Phase.ACTIVE

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("hali tatbiq etilmagan")


def run_active(args) -> int:
    """`sergak active <url> --scope <host>`: hozircha faqat plagin topilganini
    ko'rsatadi. Tarmoqqa chiqmaydi; chiqish kodi 3 (tatbiq etilmagan)."""
    active = sorted(c.check_id for c in available_checks() if c.phase == Phase.ACTIVE)
    print(f"sergak-active {__version__}: plagin topildi")
    print(f"aktiv check'lar: {', '.join(active)}")
    print("Aktiv skan hali tatbiq etilmagan: so'rov yuborilmadi.", file=sys.stderr)
    return NOT_IMPLEMENTED_EXIT
