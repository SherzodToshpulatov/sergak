"""A2.1 — reflected XSS signali (DECISIONS.md: AD-16, AD-17, AD-19).

A2 A0/A1 dan tubdan farq qiladi: birinchi marta PAYLOAD yuboradi — lekin zararsiz,
aniqlash darajasida. ASOSIY TAMOYIL (AD-16): bu check "XSS topdim" demaydi.
"Reflection topdim, qanday kontekstda" deydi va TASDIQ DARAJASINI (yuqori/past)
qaytaradi. Signal ≠ tasdiq.

O'lchash — survey.py (faqat `--active-vuln` yoqilganda): bosh sahifadan topilgan
parametrli URL'larning MAVJUD GET parametrlari (AD-17: yangisi o'ylab topilmaydi)
navbatma-navbat inert markerga (sgk+8hex, alfanumerik — bajarilmaydi) almashtiriladi,
1 ta GET. Javobda marker qaysi kontekstda qaytgani aniqlanadi:
    html_text  — filtrlanmagan HTML matnida (>marker<)            → YUQORI ishonch;
    attribute  — atribut qiymatida (tirnoq ichida)                → PAST ishonch;
    encoded    — atrofi HTML-kodlangan (&lt; &gt;) yoki qaytmadi   → signal yo'q;
    non_html   — javob text/html emas (JSON/matn)                 → signal yo'q (FP filtri).

Natija — zaifliklar ro'yxatiga (P/E/T va T_cov(page) ga KIRMAYDI — AD-9), har biri
CWE-79 + ishonch darajasi bilan. AD-7: javob tanasi ham, marker atrofidagi oyna
matni ham saqlanmaydi — faqat kontekst natijasi.
"""
from __future__ import annotations

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import register

from sergak_active.rules import CWE_REFLECTED_XSS
from sergak_active.survey import no_baseline

CHECK_ID = "a2_1_reflected_xss"
_CONTEXT_LABEL = {"html_text": "filtrlanmagan HTML matnida", "attribute": "atribut qiymatida"}


def hits(survey) -> list:
    """Reflection signali bor probe'lar (ishonch darajasi aniqlangan)."""
    return [p for p in (survey.params or []) if p.confidence]


@register
class ReflectedXssCheck(Check):
    check_id = CHECK_ID
    name = "Aks etgan XSS signali (A2.1)"
    phase = Phase.ACTIVE
    recommendation = ("Foydalanuvchi kiritgan qiymatni javobga chiqarishdan oldin kontekstga "
                      "mos kodlang (HTML-escape); imkon bo'lsa Content-Security-Policy qo'shing")
    cwe = CWE_REFLECTED_XSS

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("aktiv check: faqat `sergak active --active-vuln` orqali o'lchanadi")

    def evaluate(self, survey) -> Finding:
        f = no_baseline(self, survey)
        if f is not None:
            return f
        probes = survey.params
        if probes is None:
            return self.unmeasured("A2 o'chiq: --active-vuln va --i-understand kerak")
        probe_ids = [i for p in probes for i in p.probe_ids]
        measured = [p for p in probes if p.measured]
        unmeasured = [p for p in probes if not p.measured]
        signals = hits(survey)
        observed = [self._line(p) for p in probes]
        if signals:
            issues = [f"{p.parameter} ({p.url}): marker {_CONTEXT_LABEL[p.context]} qaytdi — "
                      f"ishonch {'yuqori' if p.confidence == 'high' else 'past'} ({self.cwe})"
                      for p in signals]
            f = self.finding(present=True, quality=0.0, observed=observed, issues=issues)
        elif not probes:
            f = self.finding(present=False, applicable=False, issues=[
                "bosh sahifada parametrli havola yo'q: sinaydigan parametr yo'q"])
        elif not measured:
            reasons = "; ".join(f"{p.parameter} — {p.reason}" for p in unmeasured[:3])
            more = f" (yana {len(unmeasured) - 3} ta)" if len(unmeasured) > 3 else ""
            f = self.unmeasured(f"birorta parametr o'lchanmadi: {reasons}{more}", observed=observed)
        else:
            f = self.finding(present=True, quality=1.0, observed=observed)   # reflection yo'q
        f.probe_ids = probe_ids
        return f

    @staticmethod
    def _line(p) -> str:
        if not p.measured:
            return f"{p.parameter} ({p.url}) — o'lchanmadi: {p.reason}"
        ct = "html" if p.html else "html emas"
        if p.confidence:
            return (f"{p.parameter} ({p.url}) — HTTP {p.status}, {ct}: reflection "
                    f"{p.context} (ishonch {'yuqori' if p.confidence == 'high' else 'past'})")
        return f"{p.parameter} ({p.url}) — HTTP {p.status}, {ct}: reflection yo'q ({p.context})"
