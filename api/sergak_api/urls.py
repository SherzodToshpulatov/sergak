"""Skan uchun URL tekshiruvi. Faqat http/https, login-parolsiz, faqat ruxsat
etilgan portlar (standart 80/443) — Sergak ixtiyoriy portlarni skan qilish
vositasiga aylanmasligi uchun. IP manzil emas, domen bo'lishi kerak."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from sergak.collectors.dnsrec import org_domain
from sergak.sitekey import site_key

MAX_URL_LENGTH = 2048


class InvalidURL(ValueError):
    pass


@dataclass(frozen=True)
class ScanTarget:
    url: str              # normallashtirilgan (IDNA host, fragmentsiz)
    domain: str           # sayt identifikatori: host, kichik harflarda, "www." siz
    cooldown_key: str     # asosiy domen (PSL)


# Sayt identifikatori — yadrodagi yagona ta'rif (statistika bilan bir xil).
site_domain = site_key


def parse_target(url: str, allowed_ports=(80, 443)) -> ScanTarget:
    url = (url or "").strip()
    if not url or len(url) > MAX_URL_LENGTH:
        raise InvalidURL("URL bo'sh yoki juda uzun")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise InvalidURL("faqat http:// yoki https:// manzillar")
    if parts.username or parts.password:
        raise InvalidURL("URL'da login/parol bo'lmasligi kerak")
    try:
        port = parts.port
    except ValueError as e:
        raise InvalidURL("yaroqsiz port") from e
    if port is not None and port not in allowed_ports:
        raise InvalidURL(f"port {port} ruxsat etilmagan (faqat {', '.join(map(str, allowed_ports))})")
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise InvalidURL("URL'da host yo'q")
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:                    # InvalidURL ham ValueError — try ichida yutilib ketmasin
        raise InvalidURL("IP manzil emas, domen nomi kerak")
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as e:
        raise InvalidURL("yaroqsiz domen nomi") from e
    if "." not in host:
        raise InvalidURL("to'liq domen nomi kerak")
    netloc = host if port is None else f"{host}:{port}"
    normalized = urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))
    domain = site_domain(host)
    return ScanTarget(url=normalized, domain=domain, cooldown_key=org_domain(domain))
