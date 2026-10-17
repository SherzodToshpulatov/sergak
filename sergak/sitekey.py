"""Sayt kaliti — bitta sayt sifatida sanaladigan host.

Yagona ta'rif (statistika va sergak-api shu funksiyani ishlatadi): URL yoki
host'dan host olinadi, IDNA (punycode) ko'rinishiga keltiriladi, kichik
harflarga o'tkaziladi, oxirgi nuqta va boshidagi "www." olib tashlanadi.
Asosiy domen (PSL) EMAS: my.gov.uz va gov.uz — alohida saytlar.
"""
from __future__ import annotations

from urllib.parse import urlsplit


def site_key(url_or_host: str) -> str:
    text = (url_or_host or "").strip()
    host = urlsplit(text).hostname if "://" in text else text
    host = (host or "").rstrip(".").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass                         # yaroqsiz IDNA — o'zicha (kalit baribir barqaror)
    return host[4:] if host.startswith("www.") else host
