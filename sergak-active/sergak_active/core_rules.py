"""Yadro qoidalariga yagona kirish nuqtasi (DECISIONS.md: A0 oilasi).

Bu modulda header yoki cookie TAHLILI YO'Q: har javobdan sintetik Evidence
yasaladi va yadroning o'z passiv check'lari (registrdan) ishga tushiriladi.
Aktiv check'lar solishtiradigan narsa — yadro qaytargan (status, q). Yadro
qoidasi o'zgarsa, aktiv natija ham o'zgaradi; nusxa yo'q.

Ikki nazorat to'plami (ataylab):
    A0_1_CHECK_IDS   — A0.1: host variantlari bo'yicha beshta header check'i
                       (0.4.0 dagi ta'rif, o'zgarmagan);
    PAGE_CONTROL_IDS — A0.2 / A0.3 / T_cov(page): sergak-v2 profilining sahifa
                       javobidan o'lchanadigan yettita nazorati.
"""
from __future__ import annotations

from dataclasses import replace

from sergak.checks.base import Phase
from sergak.evidence import Evidence
from sergak.registry import available_checks

A0_1_CHECK_IDS = ("csp", "hsts", "xfo", "xcto", "referrer")
PAGE_CONTROL_IDS = ("csp", "clickjacking", "xcto", "referrer", "permissions", "coop", "hsts")
COOKIE_CHECK_ID = "cookies"

# (status, q) solishtirilmaydigan holatlar: nazorat bu javobda baholanmagan.
NOT_COMPARABLE = frozenset({"not_measured", "not_applicable"})


def passive_checks() -> dict:
    """Yadroning barcha passiv check'lari: {check_id: check}."""
    return {c.check_id: c for c in available_checks() if c.phase == Phase.PASSIVE}


def core_checks(ids=A0_1_CHECK_IDS) -> dict:
    """Yadroning passiv check'lari (registrdan), `ids` tartibida. Birortasi
    topilmasa — xato: jim holda boshqa qoida bilan baholanmaydi."""
    found = passive_checks()
    missing = [i for i in ids if i not in found]
    if missing:
        raise RuntimeError(f"yadro check'lari topilmadi: {missing} — sergak versiyasi mos emas")
    return {i: found[i] for i in ids}


def page_evidence(url: str, status: int, headers) -> Evidence:
    """Bitta sahifa javobidan sintetik dalil (TLS/DNS dalili yo'q: o'sha
    check'lar yadroda o'zi "o'lchanmadi" bo'ladi)."""
    return Evidence(url=url, final_url=url, status_code=status,
                    headers=[(str(k), str(v)) for k, v in headers])


def assess_headers(url: str, status: int, headers, ids=A0_1_CHECK_IDS) -> dict:
    """Bitta sahifa javobini yadro qoidalari bilan baholaydi: {check_id: [status, q]}."""
    evidence = page_evidence(url, status, headers)
    out = {}
    for check_id, check in core_checks(ids).items():
        f = check.run(evidence)
        out[check_id] = [f.status.value, f.quality]
    return out


def passive_findings(url: str, status: int, headers) -> list:
    """Sahifa javobi uchun yadroning BARCHA passiv Finding'lari (T_cov(page) dagi
    E hisobi uchun: score_effectiveness shularni oladi). `observed` olib
    tashlanadi — unda xom header qiymatlari (Set-Cookie ham) bo'ladi, ballga
    esa faqat status va q kerak."""
    evidence = page_evidence(url, status, headers)
    return [replace(check.run(evidence), observed=[]) for check in passive_checks().values()]


def assess_cookies(url: str, headers) -> list[dict]:
    """Har Set-Cookie satri uchun yadro CookieCheck bahosi:
    [{"name", "result": [status, q], "issues"}]. Nom yadroning parse_set_cookie
    funksiyasidan; cookie QIYMATI hech qayerga yozilmaydi (yadro `observed` ga
    xom satrni qo'yadi — u bu yerda olinmaydi; `issues` da faqat nom va sabab)."""
    from sergak.checks.headers import parse_set_cookie
    check = core_checks((COOKIE_CHECK_ID,))[COOKIE_CHECK_ID]
    out = []
    for name, value in headers:
        if str(name).lower() != "set-cookie":
            continue
        cookie_name, _ = parse_set_cookie(str(value))
        f = check.run(page_evidence(url, 200, [("Set-Cookie", str(value))]))
        out.append({"name": cookie_name, "result": [f.status.value, f.quality],
                    "issues": list(f.issues)})
    return out


def comparable(result, baseline) -> bool:
    """Ikkala tomonda ham nazorat baholanganmi (solishtirsa bo'ladimi)."""
    return result[0] not in NOT_COMPARABLE and baseline[0] not in NOT_COMPARABLE


def describe(result) -> str:
    status, q = result
    return {"ok": "ok", "missing": "yo'q", "not_applicable": "taalluqli emas",
            "not_measured": "o'lchanmadi"}.get(status, f"zaif (q={q:g})")
