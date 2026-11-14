"""A0.2 — ichki sahifalar xavfsizlik header'lari (DECISIONS.md: AD-8, AD-12).

Savol: bosh sahifadagi (v0) himoya ichki sahifalarda ham saqlanadimi? Passiv
skan faqat bosh sahifani ko'radi; /login kabi sahifa shu header'larsiz
berilishi mumkin.

O'lchash — survey.py: v0 HTML'idan ≤ 20 same-origin yo'l, har biriga bitta GET.
Baholash — yadro qoidalari (core_rules), sergak-v2 ning YETTITA sahifa nazorati:
csp, clickjacking, xcto, referrer, permissions, coop, hsts.

FAQAT zaiflashish nuqson: q_k(sahifa) < q_k(v0). Ichki sahifa kuchliroq bo'lsa —
kuzatuv sifatida yoziladi, FAIL emas (bosh sahifaning zaifligi passiv skan ishi).

Finding.quality — SAHIFA bo'yicha: eng zaif sahifada v0 darajasidagi nazoratlar
ulushi (har sahifaning o'z q si `observed` da). Bu T_cov(page) dagi c_k EMAS:
c_k — nazorat bo'yicha, variantlar ulushi (coverage.py).
"""
from __future__ import annotations

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import register

from sergak_active.core_rules import describe
from sergak_active.survey import PAGE, no_baseline

CHECK_ID = "a0_2_inner_page_headers"


def weakened_issue(page, home) -> str:
    detail = ", ".join(f"{i} (bosh sahifa: {describe(home.results[i])} → "
                       f"{describe(page.results[i])})" for i in page.weakened)
    return f"{page.path}: zaiflashgan — {detail}"


def page_line(page, home) -> str:
    if page.state != PAGE:
        if not page.measured:
            return f"{page.url} — o'lchanmadi: {page.reason}"
        if page.location is not None:
            return f"{page.url} — redirect ({page.status}) → {page.location} (scope ichida)"
        return f"{page.url} — {page.reason}"
    line = f"{page.url} — sahifa ({page.status}): q = {round(page.q, 2):g}"
    if page.weakened:
        line += f"; zaiflashgan: {', '.join(page.weakened)}"
    if page.stronger:
        line += "; kuchliroq: " + ", ".join(
            f"{i} ({describe(home.results[i])} → {describe(page.results[i])})"
            for i in page.stronger)
    return line


@register
class InnerPageHeadersCheck(Check):
    check_id = CHECK_ID
    name = "Ichki sahifalar xavfsizlik header'lari (A0.2)"
    phase = Phase.ACTIVE
    recommendation = ("Xavfsizlik header'larini alohida sahifada emas, server yoki ilova "
                      "darajasida barcha javoblarga qo'ying")

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("aktiv check: faqat `sergak active` orqali o'lchanadi")

    def evaluate(self, survey) -> Finding:
        f = no_baseline(self, survey)
        if f is not None:
            return f
        home, pages = survey.home, survey.pages
        probe_ids = list(home.probe_ids) + [i for p in pages for i in p.probe_ids]
        observed = [page_line(p, home) for p in pages]
        compared = [p for p in pages if p.state == PAGE]
        unmeasured = [p for p in pages if not p.measured]
        if not compared:
            if unmeasured:
                reasons = "; ".join(f"{p.path} — {p.reason}" for p in unmeasured[:3])
                more = f" (yana {len(unmeasured) - 3} ta)" if len(unmeasured) > 3 else ""
                f = self.unmeasured(f"birorta ichki sahifa o'lchanmadi: {reasons}{more}",
                                    observed=observed)
            elif not pages:
                f = self.finding(present=False, applicable=False, issues=[
                    "bosh sahifada ichki havola topilmadi (same-origin, scope ichida): "
                    "solishtiradigan sahifa yo'q"])
            else:
                f = self.finding(present=False, applicable=False, observed=observed, issues=[
                    "ichki yo'llar sahifa bermaydi (yo'naltiradi yoki xato): "
                    "solishtiradigan sahifa yo'q"])
            f.probe_ids = probe_ids
            return f
        issues = [weakened_issue(p, home) for p in compared if p.weakened]
        f = self.finding(present=True, quality=min(p.q for p in compared), observed=observed,
                         issues=issues)
        f.probe_ids = probe_ids
        return f
