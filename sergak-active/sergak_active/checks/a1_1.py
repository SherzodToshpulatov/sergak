"""A1.1 — server e'lon qilgan HTTP metodlari (DECISIONS.md: AD-1, AD-9).

Savol: server holat o'zgartiruvchi yoki xavfli metodlarni (PUT, DELETE, PATCH,
CONNECT, TRACE) qo'llashini E'LON qiladimi?

O'lchash — survey.py: bosh sahifaga (v0) bitta tanasiz OPTIONS; javobdagi Allow
sarlavhasi o'qiladi. E'lon qilingan metodlar CHAQIRILMAYDI — transport ularni
umuman yubormaydi. Bu konfiguratsiya auditi: nima e'lon qilingani qayd etiladi,
metod haqiqatan ishlashi tekshirilmaydi va undan foydalanilmaydi.

Natija — nuqsonlar ro'yxatiga (P/E/T va T_cov(page) ga KIRMAYDI — AD-9):
    misconfigured (q=0) — xavfli metod e'lon qilingan (CWE-650);
    ok                  — Allow bor, xavfli metod yo'q;
    not_applicable      — o'qiydigan e'lon yo'q: 405/501, boshqa 4xx/5xx, 3xx
                          yoki Allow'siz 2xx ("yo'q" — xavfsiz, nuqson emas);
    not_measured        — o'lchov xatosi (timeout, bloklash, budjet): topilma emas.

Qoida — sergak_active.rules (active-rules-vX), yadro qoidasi emas.
"""
from __future__ import annotations

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import register

from sergak_active.rules import CWE_HTTP_METHODS, dangerous_methods
from sergak_active.survey import DECLARED, no_baseline

CHECK_ID = "a1_1_http_methods"


@register
class HttpMethodsCheck(Check):
    check_id = CHECK_ID
    name = "E'lon qilingan HTTP metodlari (A1.1)"
    phase = Phase.ACTIVE
    recommendation = ("Kerak bo'lmagan metodlarni (PUT, DELETE, PATCH, TRACE, CONNECT) "
                      "veb-server sozlamasida o'chiring yoki faqat autentifikatsiyalangan "
                      "API yo'llarida qoldiring")
    cwe = CWE_HTTP_METHODS

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("aktiv check: faqat `sergak active` orqali o'lchanadi")

    def evaluate(self, survey) -> Finding:
        f = no_baseline(self, survey)
        if f is not None:
            return f
        probe = survey.options
        if probe is None:
            return self.unmeasured("OPTIONS so'rovi yuborilmadi: skan unga yetmadi")
        if not probe.measured:
            f = self.unmeasured(f"OPTIONS o'lchanmadi: {probe.reason}",
                                observed=[f"OPTIONS {probe.url} — o'lchanmadi"])
        elif probe.state != DECLARED:
            f = self.finding(present=False, applicable=False,
                             observed=[f"OPTIONS {probe.url} — {probe.reason}"],
                             issues=[f"{probe.reason}: metodlar e'loni o'qilmadi"])
        else:
            observed = [f"OPTIONS {probe.url} — {probe.status}, Allow: {', '.join(probe.allow)}"]
            bad = dangerous_methods(probe.allow)
            if bad:
                f = self.finding(present=True, quality=0.0, observed=observed, issues=[
                    f"Allow sarlavhasida holat o'zgartiruvchi/xavfli metodlar e'lon qilingan: "
                    f"{', '.join(bad)} ({self.cwe}). Metodlar chaqirilmadi — faqat e'lon o'qildi"])
            else:
                f = self.finding(present=True, quality=1.0, observed=observed)
        f.probe_ids = list(probe.probe_ids)
        return f
