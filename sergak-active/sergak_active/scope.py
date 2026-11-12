"""Scope — aktiv skan chiqishi mumkin bo'lgan chegara (skelet, mantiqsiz).

Rejalashtirilgan (DECISIONS.md: AD-2, AD-3, AD-4): aniq host'lar ro'yxati
(www va subdomenlar avtomatik kirmaydi), butun skan davomida DNS pinning.
Hozircha faqat interfeys."""
from __future__ import annotations


class Scope:
    """Ruxsat etilgan host'lar. Tatbiq keyingi bosqichda."""

    def allows(self, url: str) -> bool:
        raise NotImplementedError("scope hali tatbiq etilmagan")
