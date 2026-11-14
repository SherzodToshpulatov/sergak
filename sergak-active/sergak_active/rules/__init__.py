"""Aktiv qoidalar — plaginning O'Z qoidalari (DECISIONS.md: AD-10).

A0 oilasi yadro qoidalariga (rules-v2.x, sergak.RULES_VERSION) tayanadi va bu
yerda qoidasi yo'q. A1 dan boshlab plaginning o'z qoidalari bor; ular yadro
qoidalaridan alohida, active-rules-vX teglari bilan versiyalanadi. Qoida
o'zgarsa — ACTIVE_RULES_VERSION ham o'zgaradi (hisobotda ikkalasi yoziladi:
rules_version — yadro, active_rules_version — shu modul).

Bu modul tarmoqqa chiqmaydi: faqat javob header'laridagi E'LONni baholaydi.
"""
from __future__ import annotations

ACTIVE_RULES_VERSION = "active-rules-v1"

# --- A1.1: server e'lon qilgan HTTP metodlari (Allow) --------------------------
# Holat o'zgartiruvchi yoki xavfli metodlar. Bu ro'yxat faqat Allow sarlavhasidagi
# e'lonni solishtirish uchun: metodlarning o'zi HECH QACHON yuborilmaydi
# (transport ularni rad etadi).
DANGEROUS_METHODS = ("PUT", "DELETE", "PATCH", "CONNECT", "TRACE")
CWE_HTTP_METHODS = "CWE-650"

# --- A1.2: CORS siyosati --------------------------------------------------------
# Mavjud bo'lmagan sinov origin'i (.invalid — RFC 2606: hech qachon resolve bo'lmaydi).
PROBE_ORIGIN = "https://probe.sergak.invalid"
CWE_CORS = "CWE-942"

REFLECTED_WITH_CREDENTIALS = "reflected_with_credentials"
WILDCARD_WITH_CREDENTIALS = "wildcard_with_credentials"
REFLECTED = "reflected"              # credentialssiz: kuzatuv, nuqson emas
WILDCARD = "wildcard"                # ochiq API: nuqson emas
RESTRICTED = "restricted"
ABSENT = "absent"
CORS_DEFECTS = frozenset({REFLECTED_WITH_CREDENTIALS, WILDCARD_WITH_CREDENTIALS})


def declared_methods(allow_values) -> list[str]:
    """Allow sarlavhasi qiymat(lar)idan metodlar: katta harfda, tartibi bilan, takrorsiz."""
    out = []
    for value in allow_values:
        for token in str(value).split(","):
            method = token.strip().upper()
            if method and method not in out:
                out.append(method)
    return out


def dangerous_methods(methods) -> list[str]:
    return [m for m in DANGEROUS_METHODS if m in methods]


def cors_policy(acao_values, acac_values, probe_origin: str = PROBE_ORIGIN) -> str:
    """CORS javobining turi. Nuqson (CORS_DEFECTS) — faqat credentials bilan birga:
    ixtiyoriy origin aks ettiriladi yoki "*" beriladi. Access-Control-Allow-
    Credentials — aynan "true" (Fetch standarti: boshqa yozilish hisobga olinmaydi)."""
    acao = [str(v).strip() for v in acao_values if str(v).strip()]
    credentials = any(str(v).strip() == "true" for v in acac_values)
    if not acao:
        return ABSENT
    if any(v.lower() == probe_origin.lower() for v in acao):
        return REFLECTED_WITH_CREDENTIALS if credentials else REFLECTED
    if "*" in acao:
        return WILDCARD_WITH_CREDENTIALS if credentials else WILDCARD
    return RESTRICTED
