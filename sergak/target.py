"""Skan manzillari (rules-v2.1).

Kiritilgan sxema va yo'l (path, query, fragment) e'tiborga olinmaydi: asosiy
o'lchov https://<host>/, alohida HTTP tekshiruvi http://<host>/ (faqat
https_redirect uchun) — natija kiritish shakliga bog'liq bo'lmaydi. Kiritilgan
asl manzil evidence.requested_url ga yoziladi.

Sxemasiz kiritish ("example.uz") qabul qilinadi. Istisno — standart bo'lmagan
port (masalan, lokal sinov stendi http://localhost:8000): kiritilgan sxema va
port saqlanadi, bitta zanjir, HTTP tekshiruvi yo'q (dual=False).

API, CLI (passive, research) shu modulni ishlatadi.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_HOSTNAME_LENGTH = 253              # RFC 1035: nuqtalar bilan, oxirgi nuqtasiz
DEFAULT_PORTS = {"http": 80, "https": 443}


class InvalidTarget(ValueError):
    pass


@dataclass(frozen=True)
class Target:
    requested: str          # kiritilgan manzil (bo'shliqlarsiz)
    start_url: str          # asosiy o'lchov: https://<host>/ (nostandart portda — kiritilgani)
    host: str               # IDNA, kichik harflarda (IP bo'lsa — o'zi)
    port: int | None        # standart bo'lmagan aniq port; None — standart
    is_ip: bool
    # True: asosiy o'lchov https://<host>/ + alohida HTTP tekshiruvi http://<host>/.
    dual: bool

    @property
    def https_url(self) -> str:
        return f"https://{_netloc(self.host, None, self.is_ip)}/"

    @property
    def http_url(self) -> str:
        return f"http://{_netloc(self.host, None, self.is_ip)}/"


def _netloc(host: str, port: int | None, is_ip: bool) -> str:
    h = f"[{host}]" if is_ip and ":" in host else host
    return h if port is None else f"{h}:{port}"


def parse(raw: str) -> Target:
    text = (raw or "").strip()
    if not text:
        raise InvalidTarget("manzil bo'sh")
    parts = urlsplit(text if "://" in text else f"http://{text}")
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise InvalidTarget("faqat http:// yoki https:// manzillar")
    if parts.username or parts.password:
        raise InvalidTarget("URL'da login/parol bo'lmasligi kerak")
    try:
        port = parts.port
    except ValueError as e:
        raise InvalidTarget("yaroqsiz port") from e
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise InvalidTarget("URL'da host yo'q")
    try:
        host = str(ipaddress.ip_address(host))
        is_ip = True
    except ValueError:
        is_ip = False
    if not is_ip:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError as e:
            raise InvalidTarget("yaroqsiz domen nomi") from e
        if len(host) > MAX_HOSTNAME_LENGTH:
            raise InvalidTarget(f"domen nomi juda uzun ({len(host)} belgi, "
                                f"ko'pi bilan {MAX_HOSTNAME_LENGTH})")
    if port is None or port == DEFAULT_PORTS[scheme]:
        return Target(text, f"https://{_netloc(host, None, is_ip)}/", host, None, is_ip, True)
    return Target(text, f"{scheme}://{_netloc(host, port, is_ip)}/", host, port, is_ip, False)
