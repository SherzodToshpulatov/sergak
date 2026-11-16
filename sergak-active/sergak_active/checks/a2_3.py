"""A2.3 — open redirect signali (DECISIONS.md: AD-16, AD-17; XAVFSIZLIK CHEGARASI).

A2 "topdim" demaydi: signal + tasdiq darajasi (AD-16). O'lchash — survey.py (faqat
`--active-vuln`): redirect-nomzod parametrga (nomi ro'yxatda yoki qiymati URL'ga o'xshasa)
MAVJUD BO'LMAGAN probe domen (https://sgk-probe.invalid, RFC 2606) qo'yiladi.

TASDIQ DARAJASI:
    location — Location sarlavhasi (3xx) probe domenga ketdi (server-tomon)  → YUQORI;
    meta_js  — javob tanasida meta-refresh yoki JS redirect probe domenga   → O'RTA (klient);
    (yo'q)   — o'z domeniga redirect yoki parametr e'tiborsiz               → signal yo'q.

XAVFSIZLIK: probe domen hech qachon RESOLVE qilinmaydi, redirect ERGASHILMAYDI, probe
domenga SO'ROV YUBORILMAYDI (test bilan qotiriladi) — faqat Location/meta/JS matni
tekshiriladi. AD-7: "probe domenga ketdimi" — bool; javob tanasi saqlanmaydi.

Natija — zaifliklar ro'yxatiga (P/E/T va T_cov(page) ga KIRMAYDI — AD-9), CWE-601.
"""
from __future__ import annotations

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import register

from sergak_active.rules import CWE_OPEN_REDIRECT
from sergak_active.survey import no_baseline

CHECK_ID = "a2_3_open_redirect"
_MECH = {"location": "server-tomon (Location)", "meta_js": "klient-tomon (meta/JS)"}
_CONF = {"high": "yuqori", "medium": "o'rta"}


def hits(survey) -> list:
    return [p for p in (survey.redirects or []) if p.signal]


@register
class OpenRedirectCheck(Check):
    check_id = CHECK_ID
    name = "Open redirect signali (A2.3)"
    phase = Phase.ACTIVE
    recommendation = ("Yo'naltirish manzilini foydalanuvchi kiritgan qiymatdan olmang; "
                      "faqat ichki yo'llar yoki ruxsat etilgan domenlar ro'yxatidan tanlang")
    cwe = CWE_OPEN_REDIRECT

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("aktiv check: faqat `sergak active --active-vuln` orqali o'lchanadi")

    def evaluate(self, survey) -> Finding:
        f = no_baseline(self, survey)
        if f is not None:
            return f
        probes = survey.redirects
        if probes is None:
            return self.unmeasured("A2 o'chiq: --active-vuln va --i-understand kerak")
        probe_ids = [i for p in probes for i in p.probe_ids]
        measured = [p for p in probes if p.measured]
        unmeasured = [p for p in probes if not p.measured]
        signals = hits(survey)
        observed = [self._line(p) for p in probes]
        if signals:
            issues = [f"{p.parameter} ({p.url}): yo'naltirish probe domenga ketadi — "
                      f"{_MECH[p.mechanism]} — ishonch {_CONF[p.confidence]} ({self.cwe})"
                      for p in signals]
            f = self.finding(present=True, quality=0.0, observed=observed, issues=issues)
        elif not probes:
            f = self.finding(present=False, applicable=False, issues=[
                "redirect-nomzod parametr yo'q: sinaydigan parametr yo'q"])
        elif not measured:
            reasons = "; ".join(f"{p.parameter} — {p.reason}" for p in unmeasured[:3])
            f = self.unmeasured(f"birorta parametr o'lchanmadi: {reasons}", observed=observed)
        else:
            f = self.finding(present=True, quality=1.0, observed=observed)   # signal yo'q
        f.probe_ids = probe_ids
        return f

    @staticmethod
    def _line(p) -> str:
        if not p.measured:
            return f"{p.parameter} ({p.url}) — o'lchanmadi: {p.reason}"
        if p.signal:
            return (f"{p.parameter} ({p.url}) — HTTP {p.status}: probe domenga "
                    f"[{p.mechanism}] ishonch {_CONF[p.confidence]}")
        return f"{p.parameter} ({p.url}) — HTTP {p.status}: probe e'tiborga olinmadi"
