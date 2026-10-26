"""Skan uchun URL tekshiruvi. Faqat http/https, login-parolsiz, faqat ruxsat
etilgan portlar (standart 80/443) — Sergak ixtiyoriy portlarni skan qilish
vositasiga aylanmasligi uchun. IP manzil emas, domen bo'lishi kerak.

Skan manzillari yadroda (sergak.target, rules-v2.1): asosiy o'lchov
https://<host>/, alohida HTTP tekshiruvi http://<host>/; sxemasiz kiritish
("example.uz") ham qabul qilinadi; kiritilgan asl manzil alohida saqlanadi
(scans.requested_url)."""
from __future__ import annotations

from dataclasses import dataclass

from sergak import target as targets
from sergak.collectors.dnsrec import org_domain
from sergak.sitekey import site_key

MAX_URL_LENGTH = 2048


class InvalidURL(ValueError):
    pass


@dataclass(frozen=True)
class ScanTarget:
    url: str              # asosiy o'lchov URL'i: https://<host>/ (IDNA)
    requested: str        # kiritilgan manzil (bo'shliqlarsiz)
    domain: str           # sayt identifikatori: host, kichik harflarda, "www." siz
    cooldown_key: str     # asosiy domen (PSL): domen kvotasi shu kalit bo'yicha


# Sayt identifikatori — yadrodagi yagona ta'rif (statistika bilan bir xil).
site_domain = site_key


def parse_target(url: str, allowed_ports=(80, 443)) -> ScanTarget:
    url = (url or "").strip()
    if not url or len(url) > MAX_URL_LENGTH:
        raise InvalidURL("URL bo'sh yoki juda uzun")
    try:
        t = targets.parse(url)
    except targets.InvalidTarget as e:
        raise InvalidURL(str(e)) from None
    port = t.port if t.port is not None else 80
    if port not in allowed_ports:
        raise InvalidURL(f"port {port} ruxsat etilmagan (faqat {', '.join(map(str, allowed_ports))})")
    if t.is_ip:
        raise InvalidURL("IP manzil emas, domen nomi kerak")
    if "." not in t.host:
        raise InvalidURL("to'liq domen nomi kerak")
    domain = site_domain(t.host)
    return ScanTarget(url=t.start_url, requested=t.requested, domain=domain,
                      cooldown_key=org_domain(domain))
