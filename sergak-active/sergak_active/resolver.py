"""Tizim resolver'i — ScopeGate uchun (skan boshida har bir host bir marta).

Plaginda o'z DNS/soket kodi yo'q: yadrodagi sergak.collectors.ratelimit.resolve_ips
chaqiriladi. Farqi — tartib: IPv4 manzillar oldinda. ScopeGate javobdagi
birinchi manzilni mahkamlaydi; IPv6 aloqasi yo'q mashinada birinchi manzil
IPv6 bo'lsa, skan ulanib bo'lmaydigan manzilga mahkamlanib qolardi."""
from __future__ import annotations

import ipaddress

from sergak.collectors import ratelimit


def system_resolver(host: str) -> list[str]:
    """host -> IP manzillar (IPv4 oldinda, har guruh ichida saralangan).
    Topilmasa — bo'sh ro'yxat (ScopeGate buni ResolutionError ga aylantiradi)."""
    addresses = ratelimit.resolve_ips(host)
    return sorted(addresses, key=lambda a: (ipaddress.ip_address(a).version, a))
