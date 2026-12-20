"""uz100: MDN HTTP Observatory natijasini diskka yozishdan oldin tozalash.

Observatory CLI JSON'idagi `scan.responseHeaders` yakuniy javobning barcha
sarlavhalarini o'z ichiga oladi, jumladan `set-cookie` qiymatlarini (sessiya
tokenlari). studies/uz100/sampling.md §13 (2026-12-20) va /scanner sahifasidagi
"cookie qiymatlarini saqlamaydi" va'dasiga ko'ra ular Sergak'dagi
`sergak.collectors.http.redact()` bilan yashiriladi: `nomi=<yashirildi>; atributlar`.

Faqat `scan.responseHeaders` o'zgaradi. Baho, ball va `tests` (shu jumladan
`tests.cookies.data` — unda qiymat yo'q, faqat nom va atributlar) o'zgarmaydi:
Observatory ularni allaqachon hisoblagan. Run skripti (keyingi qadam) faqat shu
funksiya natijasini yozadi.
"""
from __future__ import annotations

import copy

from sergak.collectors.http import redact


def sanitize(result: dict) -> dict:
    """Observatory natijasining nusxasi, `set-cookie` qiymatlari yashirilgan.

    axios sarlavhalari: `set-cookie` — satrlar ro'yxati (ba'zan bitta satr);
    kalit registri har xil bo'lishi mumkin. Asl obyekt o'zgarmaydi."""
    out = copy.deepcopy(result)
    headers = (out.get("scan") or {}).get("responseHeaders")
    if not isinstance(headers, dict):
        return out
    for key in list(headers):
        if key.lower() != "set-cookie":
            continue
        value = headers[key]
        if isinstance(value, list):
            headers[key] = [redact("set-cookie", v) for v in value]
        elif isinstance(value, str):
            headers[key] = redact("set-cookie", value)
        else:
            raise ValueError(f"kutilmagan set-cookie turi: {type(value).__name__}")
    return out
