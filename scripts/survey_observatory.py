"""uz100: MDN HTTP Observatory natijasini diskka yozishdan oldin tozalash.

Observatory CLI JSON'idagi `scan.responseHeaders` yakuniy javobning barcha
sarlavhalarini o'z ichiga oladi, jumladan `set-cookie` qiymatlarini (sessiya
tokenlari). studies/uz100/sampling.md §13 (2026-12-20) va /scanner sahifasidagi
"cookie qiymatlarini saqlamaydi" va'dasiga ko'ra ular Sergak'dagi bilan bir xil
qoidalar bilan yashiriladi (sergak.collectors.http, DECISIONS 105):

- `scan.responseHeaders`: har bir sarlavha `redact()` orqali — `set-cookie` ->
  `nomi=<yashirildi>; atributlar`; token/sessiya nomli sarlavha (X-CSRF-Token ...) ->
  `<yashirildi>`; `location`/`content-location`/`refresh` -> sessiya parametrlari yashiriladi;
- qolgan barcha matn va lug'at kalitlari (`tests.redirection.route`/`destination`,
  SRI skript URL'lari ...) -> `redact_url()`: faqat `;jsessionid=`, `?sid=`, `&token=`
  kabi parametr qiymatlari.

Baho, ball, `pass`, `result`, `scoreModifier` o'zgarmaydi: Observatory ularni
allaqachon hisoblagan, ular sonlar yoki ichida URL bo'lmagan nomlar. Run skripti
(keyingi qadam) faqat shu funksiya natijasini yozadi.
"""
from __future__ import annotations

import copy

from sergak.collectors.http import redact, redact_url


def _urls(value):
    if isinstance(value, str):
        return redact_url(value)
    if isinstance(value, list):
        return [_urls(v) for v in value]
    if isinstance(value, dict):
        return {(redact_url(k) if isinstance(k, str) else k): _urls(v) for k, v in value.items()}
    return value


def _header(name: str, value):
    """axios sarlavhasi: satr yoki (set-cookie uchun) satrlar ro'yxati."""
    if isinstance(value, list):
        return [_header(name, v) for v in value]
    if isinstance(value, str):
        return redact(name, value)
    if name.lower() == "set-cookie":
        raise ValueError(f"kutilmagan set-cookie turi: {type(value).__name__}")
    return value


def sanitize(result: dict) -> dict:
    """Observatory natijasining tozalangan nusxasi; asl obyekt o'zgarmaydi."""
    headers = (result.get("scan") or {}).get("responseHeaders")
    out = _urls(copy.deepcopy({k: v for k, v in result.items()}))
    if isinstance(headers, dict):
        out["scan"]["responseHeaders"] = {k: _header(k, v) for k, v in headers.items()}
    return out
