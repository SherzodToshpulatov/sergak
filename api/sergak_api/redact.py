"""Umumiy redaktor: matndagi hostname, email va IP manzillarni
<domen> / <email> / <ip> ga almashtiradi. /stats javobidagi sabab (issues) va
observed matnlari uchun — public va research hovuzlarida ham."""
from __future__ import annotations

import ipaddress
import re

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w.]*\w)")
_IPV6_CANDIDATE = re.compile(r"(?<![\w:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?:/\d{1,3})?")
# label'lar: harf/raqam/_/-; TLD harf bilan boshlanadi (TLSv1.2, 4.0 kabi versiyalar emas)
_HOST = re.compile(r"(?<![\w@.-])(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+"
                   r"[A-Za-z][A-Za-z0-9-]{1,62}(?![\w-])")


def _ipv6(match: re.Match) -> str:
    text = match.group(0)
    try:
        ipaddress.ip_network(text, strict=False) if "/" in text else ipaddress.ip_address(text)
    except ValueError:
        return text
    return "<ip>"


def _ipv4(match: re.Match) -> str:
    text = match.group(0)
    try:
        ipaddress.ip_network(text, strict=False) if "/" in text else ipaddress.ip_address(text)
    except ValueError:
        return text
    return "<ip>"


def redact(text: str) -> str:
    text = _EMAIL.sub("<email>", text)
    text = _IPV6_CANDIDATE.sub(_ipv6, text)
    text = _IPV4.sub(_ipv4, text)
    return _HOST.sub("<domen>", text)


def redact_finding_texts(obj):
    """issues/observed/issue kalitlaridagi barcha satrlarni redaksiya qiladi."""
    if isinstance(obj, dict):
        return {k: (_redact_values(v) if k in ("issues", "observed", "issue") else
                    redact_finding_texts(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_finding_texts(x) for x in obj]
    return obj


def _redact_values(v):
    if isinstance(v, str):
        return redact(v)
    if isinstance(v, list):
        return [_redact_values(x) for x in v]
    return v
