"""SSRF himoyasi: ichki tarmoq manzillariga so'rov yuborishni bloklaydi.

Serverda doim yoqilgan. CLI'da lokal sinov stendini (localhost) skan qilish
uchun ataylab o'chirilishi mumkin.

Cheklov: bu yerda manzil avval tekshiriladi, keyin ulaniladi. Ikki qadam
orasida DNS javobi o'zgarishi (DNS rebinding) nazariy jihatdan mumkin.
To'liq yechim — tekshirilgan IP'ga to'g'ridan-to'g'ri ulanish; bu keyingi
bosqichda qo'shiladi va dissertatsiyada cheklov sifatida ko'rsatiladi.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class BlockedTarget(Exception):
    pass


def _is_forbidden(ip: ipaddress._BaseAddress) -> bool:
    return (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
        or ip.is_multicast or ip.is_unspecified
    )


def check_url(url: str) -> None:
    """URL xavfsiz bo'lmasa BlockedTarget ko'taradi."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise BlockedTarget(f"ruxsat etilmagan sxema: {parsed.scheme}")
    host = parsed.hostname
    if not host:
        raise BlockedTarget("manzilda host yo'q")
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise BlockedTarget(f"DNS topilmadi: {host}") from e
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if _is_forbidden(ip):
            raise BlockedTarget(f"ichki tarmoq manzili bloklandi: {host} -> {ip}")
