"""Scope va ScopeGate — aktiv skan chiqishi mumkin bo'lgan chegara.

Scope — ruxsat etilgan host'lar (DECISIONS.md: AD-3): aniq host'lar va bir
darajali wildcard. `example.uz` berilsa `www.example.uz` AVTOMATIK kirmaydi.

ScopeGate — skan darvozasi (AD-4): host scope ichidami (predikat), har bir
host bir marta resolve qilinadi va IP butun skan davomiga mahkamlanadi (DNS
rebinding orqali scope'dan chiqib bo'lmaydi), ichki manzillar siyosati.

Bu modul tarmoqqa chiqmaydi: DNS — faqat injekt qilingan resolver orqali
(standart resolver ataylab yo'q). Scope'dan tashqari host'ni NOT_MEASURED deb
belgilash va redirect'larni kuzatish — transport ishi; bu yerda faqat predikat
va OutOfScope bor.

Ichki manzil ta'rifi yadrodan olinadi (sergak.collectors.netguard.is_forbidden_ip)
— passiv kollektorlar bilan bitta qoida.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from functools import lru_cache
from typing import Callable, Iterable

from sergak import target as targets
from sergak.collectors import netguard

Resolver = Callable[[str], Iterable[str]]


class ScopeGateError(Exception):
    """Darvoza skanni boshlashga yoki host'ga chiqishga ruxsat bermadi."""


class ScopeError(ScopeGateError, ValueError):
    """Scope yozuvi noto'g'ri: skan boshlanmaydi."""


class OutOfScope(ScopeGateError):
    """Host scope ichida emas."""


class ResolutionError(ScopeGateError):
    """Host'ni resolve qilib bo'lmadi (resolver xatosi yoki bo'sh javob)."""


class PrivateAddressBlocked(ScopeGateError):
    """Host ichki/xususiy manzilga ko'rsatadi va allow_private berilmagan."""


@lru_cache(maxsize=1)
def _psl():
    from publicsuffixlist import PublicSuffixList      # paket ichidagi nusxa, tarmoqsiz
    return PublicSuffixList()


def normalize_host(text: str) -> str:
    """Host nomi yadrodagi sergak.target.parse bilan bir xil ko'rinishga
    keltiriladi (kichik harf, IDNA, oxirgi nuqtasiz; IP — kanonik shaklda).
    Faqat host qabul qilinadi: sxema, yo'l, port, login — ScopeError."""
    raw = text if isinstance(text, str) else ""
    entry = raw.strip()
    if not entry:
        raise ScopeError("bo'sh host")
    if any(c.isspace() for c in entry):
        raise ScopeError(f"host ichida bo'shliq: {raw!r}")
    if "://" in entry:
        raise ScopeError(f"faqat host yoziladi, sxemasiz: {entry!r}")
    if any(c in entry for c in "/?#@"):
        raise ScopeError(f"faqat host yoziladi (yo'l, so'rov yoki login bo'lmaydi): {entry!r}")
    bare = entry[1:-1] if entry.startswith("[") and entry.endswith("]") else entry
    try:
        return str(ipaddress.ip_address(bare))
    except ValueError:
        pass
    if ":" in entry or "[" in entry or "]" in entry:
        raise ScopeError(f"faqat host yoziladi, portsiz: {entry!r}")
    try:
        parsed = targets.parse(entry)
    except targets.InvalidTarget as e:
        raise ScopeError(f"yaroqsiz host {entry!r}: {e}") from e
    if parsed.port is not None or not parsed.host:
        raise ScopeError(f"yaroqsiz host: {entry!r}")
    return parsed.host


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@dataclass(frozen=True)
class Scope:
    """Ruxsat etilgan host'lar. Scope.parse() orqali yaratiladi."""
    hosts: frozenset          # aniq host'lar (normallashtirilgan)
    wildcards: frozenset      # "*.example.uz" uchun "example.uz" — faqat bitta daraja

    @classmethod
    def parse(cls, text: str) -> "Scope":
        """Vergul bilan ajratilgan ro'yxat: "example.uz,www.example.uz,*.example.uz".
        Noto'g'ri yozuv — ScopeError (jim tashlab yuborilmaydi)."""
        if not isinstance(text, str) or not text.strip():
            raise ScopeError("scope bo'sh: kamida bitta host kerak (masalan, --scope example.uz)")
        hosts, wildcards = set(), set()
        for raw in text.split(","):
            entry = raw.strip()
            if not entry:
                raise ScopeError(f"scope'da bo'sh yozuv: {text!r}")
            if "*" not in entry:
                hosts.add(normalize_host(entry))
                continue
            if not entry.startswith("*.") or "*" in entry[2:] or not entry[2:]:
                raise ScopeError(
                    f"yaroqsiz wildcard {entry!r}: faqat boshida va butun bitta daraja "
                    f"uchun yoziladi (*.example.uz)")
            base = normalize_host(entry[2:])
            if _is_ip(base):
                raise ScopeError(f"IP manzil ustida wildcard bo'lmaydi: {entry!r}")
            if _psl().publicsuffix(base) == base:
                raise ScopeError(
                    f"public suffix ustida wildcard bo'lmaydi: {entry!r} "
                    f"({base} — ro'yxatga oluvchi zona, bitta tashkilot emas)")
            wildcards.add(base)
        return cls(frozenset(hosts), frozenset(wildcards))

    def in_scope(self, host: str) -> bool:
        """Host scope ichidami: aniq host yoki bir darajali wildcard
        (*.example.uz -> a.example.uz; example.uz va a.b.example.uz — yo'q).
        Yaroqsiz host — False."""
        try:
            h = normalize_host(host)
        except ScopeError:
            return False
        if h in self.hosts:
            return True
        if _is_ip(h):
            return False
        label, _, parent = h.partition(".")
        return bool(label) and parent in self.wildcards

    def describe(self) -> str:
        return ", ".join(sorted(self.hosts) + sorted(f"*.{w}" for w in self.wildcards))


@dataclass(frozen=True)
class PinnedHost:
    host: str
    ip: str                   # mahkamlangan manzil: resolver javobidagi birinchisi
    addresses: tuple          # resolver qaytargan barcha manzillar (hammasi tekshirilgan)


class ScopeGate:
    """Skan darvozasi. resolver(host) -> IP manzillar ro'yxati — majburiy
    argument: standart resolver yo'q, hech qaysi kod yo'li tasodifan haqiqiy
    DNS'ga chiqmaydi."""

    def __init__(self, scope: Scope, resolver: Resolver, allow_private: bool = False):
        if not isinstance(scope, Scope):
            raise TypeError("scope — Scope obyekti bo'lishi kerak (Scope.parse)")
        if not callable(resolver):
            raise TypeError("resolver(host) -> list[str] berilishi shart (standart resolver yo'q)")
        self.scope = scope
        self.allow_private = bool(allow_private)
        self._resolver = resolver
        self._pins: dict[str, PinnedHost] = {}

    def in_scope(self, host: str) -> bool:
        return self.scope.in_scope(host)

    def start(self, target_host: str) -> dict[str, str]:
        """Skan boshida: nishon scope ichida bo'lishi shart (aks holda OutOfScope);
        nishon va barcha ANIQ scope host'lari bir martadan resolve qilinib
        mahkamlanadi. Birortasi o'tmasa — xato, skan boshlanmaydi.
        Mahkamlangan host -> IP xaritasini qaytaradi."""
        if not self.in_scope(target_host):
            raise OutOfScope(
                f"nishon scope ichida emas: {target_host} (scope: {self.scope.describe()}). "
                f"www va subdomenlar avtomatik kirmaydi — ularni scope'ga aniq yozing")
        self.pin(target_host)
        for host in sorted(self.scope.hosts):
            self.pin(host)
        return self.pinned()

    def pin(self, host: str) -> PinnedHost:
        """Host'ning mahkamlangan manzili. Birinchi murojaatda bir marta resolve
        qilinadi; keyin resolver qayta chaqirilmaydi (DNS javobi o'zgarsa ham
        mahkamlangan IP o'zgarmaydi). Scope'dan tashqari host — OutOfScope."""
        if not self.in_scope(host):
            raise OutOfScope(f"host scope ichida emas: {host} (scope: {self.scope.describe()})")
        h = normalize_host(host)
        if h not in self._pins:
            self._pins[h] = self._resolve(h)
        return self._pins[h]

    def pinned(self) -> dict[str, str]:
        """host -> mahkamlangan IP (nusxa). Transport faqat shu manzillarga ulanadi."""
        return {host: p.ip for host, p in self._pins.items()}

    def _resolve(self, host: str) -> PinnedHost:
        if _is_ip(host):
            addresses = [host]                           # IP-literal: DNS so'ralmaydi
        else:
            try:
                answer = self._resolver(host)
                addresses = [] if answer is None else list(answer)
            except Exception as e:  # noqa: BLE001  resolver xatosi jim o'tmaydi
                raise ResolutionError(
                    f"{host} ni resolve qilib bo'lmadi: {type(e).__name__}: {e}") from e
            if not addresses:
                raise ResolutionError(f"{host} ni resolve qilib bo'lmadi: manzil topilmadi")
        ips = []
        for a in addresses:
            try:
                ips.append(ipaddress.ip_address(a))
            except (ValueError, TypeError) as e:
                raise ResolutionError(
                    f"{host}: resolver yaroqsiz manzil qaytardi: {a!r}") from e
        if not self.allow_private:
            for ip in ips:                               # BARCHA manzillar, passivdagidek
                if netguard.is_forbidden_ip(ip):
                    raise PrivateAddressBlocked(
                        f"ichki tarmoq manzili bloklandi: {host} -> {ip} "
                        f"(lokal sinov stendi uchun: --allow-private)")
        return PinnedHost(host, str(ips[0]), tuple(str(ip) for ip in ips))
