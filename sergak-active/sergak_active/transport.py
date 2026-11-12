"""ActiveTransport — aktiv so'rovlar uchun yagona chiqish nuqtasi (skelet, mantiqsiz).

Rejalashtirilgan (DECISIONS.md: AD-5, AD-6): tezlik va parallellik chegarasi,
so'rovlar budjeti, har bir so'rov jurnalga id bilan yoziladi (Finding.probe_ids
shu id'larga havola qiladi). Hozircha faqat interfeys: tarmoq kodi yo'q."""
from __future__ import annotations


class ActiveTransport:
    """Barcha aktiv so'rovlar shu orqali o'tadi. Tatbiq keyingi bosqichda."""

    def send(self, probe):
        raise NotImplementedError("aktiv transport hali tatbiq etilmagan")
