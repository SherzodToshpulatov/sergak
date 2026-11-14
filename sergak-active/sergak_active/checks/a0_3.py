"""A0.3 — xato sahifa xavfsizlik header'lari (DECISIONS.md: AD-8).

Savol: mavjud bo'lmagan yo'l (404 va h.k.) javobida ham bosh sahifadagi (v0)
himoya bormi? Xato sahifalar ko'pincha boshqa qatlamdan (veb-server, CDN)
beriladi va ilova qo'ygan header'larsiz qoladi.

O'lchash — survey.py: <origin>/sergak-<16 hex> ga bitta GET, redirect
kuzatilmaydi. Javob redirect bo'lsa — xato sahifa yo'q: taalluqli emas.
Baholash — A0.2 bilan bir xil: yadro qoidalari, yettita nazorat, FAQAT
zaiflashish nuqson. Finding.quality — xato sahifada v0 darajasidagi nazoratlar ulushi.
"""
from __future__ import annotations

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import register

from sergak_active.checks.a0_2 import weakened_issue
from sergak_active.core_rules import describe
from sergak_active.survey import ERROR_PAGE, no_baseline

CHECK_ID = "a0_3_error_page_headers"


@register
class ErrorPageHeadersCheck(Check):
    check_id = CHECK_ID
    name = "Xato sahifa xavfsizlik header'lari (A0.3)"
    phase = Phase.ACTIVE
    recommendation = ("Xato sahifalar (404, 500) ham oddiy sahifalar bilan bir xil "
                      "xavfsizlik header'lari bilan berilsin")

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("aktiv check: faqat `sergak active` orqali o'lchanadi")

    def evaluate(self, survey) -> Finding:
        f = no_baseline(self, survey)
        if f is not None:
            return f
        home, page = survey.home, survey.error
        if page is None:
            f = self.unmeasured("xato sahifa so'ralmadi: skan unga yetmadi")
            f.probe_ids = list(home.probe_ids)
            return f
        if not page.measured:
            f = self.unmeasured(f"xato sahifa o'lchanmadi: {page.reason}",
                                observed=[f"{page.url} — o'lchanmadi"])
        elif page.state != ERROR_PAGE:
            f = self.finding(present=False, applicable=False, observed=[
                f"{page.url} — redirect ({page.status}) → {page.location}"], issues=[
                "mavjud bo'lmagan yo'l yo'naltiriladi: alohida xato sahifa yo'q"])
        else:
            line = f"{page.url} — HTTP {page.status}: q = {round(page.q, 2):g}"
            if page.stronger:
                line += "; kuchliroq: " + ", ".join(
                    f"{i} ({describe(home.results[i])} → {describe(page.results[i])})"
                    for i in page.stronger)
            f = self.finding(present=True, quality=page.q, observed=[line],
                             issues=[weakened_issue(page, home)] if page.weakened else [])
        f.probe_ids = list(home.probe_ids) + list(page.probe_ids)
        return f
