"""A1.2 — CORS siyosati (DECISIONS.md: AD-1, AD-9).

Savol: server begona origin'dan kelgan so'rovga credentials bilan ruxsat beradimi?

O'lchash — survey.py: bosh sahifaga (v0) bitta oddiy tanasiz GET, faqat qo'shimcha
`Origin: https://probe.sergak.invalid` sarlavhasi bilan (mavjud bo'lmagan sinov
origin'i). Javobdagi Access-Control-Allow-Origin (ACAO) va Access-Control-Allow-
Credentials (ACAC) o'qiladi. Preflight yuborilmaydi, cookie yoki credentials
yuborilmaydi, javob tanasi ishlatilmaydi — ekspluatatsiya yo'q.

Natija — nuqsonlar ro'yxatiga (P/E/T va T_cov(page) ga KIRMAYDI — AD-9):
    misconfigured (q=0) — CWE-942: ACAO sinov origin'ini aks ettiradi + ACAC: true,
                          yoki ACAO: * + ACAC: true;
    ok                  — ACAO yo'q, cheklangan ACAO yoki credentialssiz "*" (ochiq
                          API — normal). Credentialssiz aks ettirish — kuzatuv
                          (`observed`), nuqson emas;
    not_measured        — o'lchov xatosi: topilma emas.

Qoida — sergak_active.rules (active-rules-vX), yadro qoidasi emas.
"""
from __future__ import annotations

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import register

from sergak_active.rules import (ABSENT, CORS_DEFECTS, CWE_CORS, REFLECTED,
                                 REFLECTED_WITH_CREDENTIALS, RESTRICTED, WILDCARD, cors_policy)
from sergak_active.survey import no_baseline

CHECK_ID = "a1_2_cors"

NOTES = {
    ABSENT: "CORS sarlavhalari yo'q: begona origin'ga ruxsat berilmagan",
    RESTRICTED: "ACAO cheklangan: sinov origin'iga ruxsat berilmagan",
    WILDCARD: "ACAO: * credentialssiz — ochiq API (nuqson emas)",
    REFLECTED: "ACAO sinov origin'ini aks ettiradi, lekin credentialssiz (kuzatuv, nuqson emas)",
}


@register
class CorsCheck(Check):
    check_id = CHECK_ID
    name = "CORS siyosati (A1.2)"
    phase = Phase.ACTIVE
    recommendation = ("Access-Control-Allow-Origin ga faqat ishonchli origin'lar ro'yxatidan "
                      "qiymat bering; Access-Control-Allow-Credentials: true ni ixtiyoriy "
                      "origin yoki * bilan birga ishlatmang")
    cwe = CWE_CORS

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("aktiv check: faqat `sergak active` orqali o'lchanadi")

    def evaluate(self, survey) -> Finding:
        f = no_baseline(self, survey)
        if f is not None:
            return f
        probe = survey.cors
        if probe is None:
            return self.unmeasured("CORS so'rovi yuborilmadi: skan unga yetmadi")
        if not probe.measured:
            f = self.unmeasured(f"CORS o'lchanmadi: {probe.reason}",
                                observed=[f"GET {probe.url} (Origin: {probe.origin}) — o'lchanmadi"])
            f.probe_ids = list(probe.probe_ids)
            return f
        policy = cors_policy(probe.acao, probe.acac, probe.origin)
        none = "yo'q"
        headers = (f"ACAO: {', '.join(probe.acao) or none}; "
                   f"ACAC: {', '.join(probe.acac) or none}")
        observed = [f"GET {probe.url} (Origin: {probe.origin}) — {probe.status}, {headers}"]
        if policy in CORS_DEFECTS:
            what = ("ixtiyoriy origin aks ettiriladi" if policy == REFLECTED_WITH_CREDENTIALS
                    else "ACAO: * beriladi")
            f = self.finding(present=True, quality=0.0, observed=observed, issues=[
                f"{what} va Access-Control-Allow-Credentials: true — begona sayt foydalanuvchi "
                f"nomidan javobni o'qiy oladi ({self.cwe})"])
        else:
            f = self.finding(present=True, quality=1.0, observed=observed + [NOTES[policy]])
        f.probe_ids = list(probe.probe_ids)
        return f
