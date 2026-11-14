"""A0.5 — cookie bayroqlari izchilligi (DECISIONS.md: AD-8).

Savol: bitta cookie hamma sahifada bir xil himoya bayroqlari bilan
o'rnatiladimi? /login da Secure/HttpOnly bilan, boshqa sahifada ularsiz
o'rnatilgan cookie — eng zaif sahifa darajasida himoyalangan.

Yangi so'rov yo'q: bosh sahifa (v0) va A0.2 ichki sahifalari javoblaridagi
Set-Cookie ishlatiladi. Baholash — yadro CookieCheck (har cookie satri alohida;
nom — yadroning parse_set_cookie funksiyasidan), nusxa yo'q.

Solishtiriladigan narsa — cookie NOMI bo'yicha yadro bahosi (status, q):
kamida ikki sahifada o'rnatilgan nom hamma sahifada bir xil baho olishi kerak.
Finding.quality — shunday nomlardan izchillari ulushi.

Taalluqli emas: cookie o'rnatadigan sahifalar 2 tadan kam yoki birorta nom ikki
sahifada uchramaydi. Hisobotda faqat cookie NOMLARI; qiymat HECH QACHON yozilmaydi.
"""
from __future__ import annotations

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import register

from sergak_active.survey import PAGE, no_baseline

CHECK_ID = "a0_5_cookie_consistency"

LABELS = {"ok": "mos", "misconfigured": "zaif", "missing": "bayroqsiz"}


def _label(result) -> str:
    return LABELS.get(result[0], result[0])


def page_cookies(page) -> dict:
    """{nom: [status, q]} — sahifa bir nomni bir necha marta o'rnatsa, eng zaifi."""
    out = {}
    for c in page.cookies:
        if c["name"] not in out or c["result"][1] < out[c["name"]][1]:
            out[c["name"]] = list(c["result"])
    return out


@register
class CookieConsistencyCheck(Check):
    check_id = CHECK_ID
    name = "Cookie bayroqlari izchilligi (A0.5)"
    phase = Phase.ACTIVE
    recommendation = ("Cookie bayroqlarini (Secure, HttpOnly, SameSite) bitta joyda — sessiya "
                      "sozlamasida belgilang, toki har sahifa bir xil o'rnatsin")

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("aktiv check: faqat `sergak active` orqali o'lchanadi")

    def evaluate(self, survey) -> Finding:
        f = no_baseline(self, survey)
        if f is not None:
            return f
        pages = [p for p in [survey.home] + [p for p in survey.pages if p.state == PAGE]
                 if p.cookies]
        probe_ids = [i for p in pages for i in p.probe_ids]
        per_page = [(p, page_cookies(p)) for p in pages]
        observed = [f"{p.url} — " + ", ".join(f"{n} ({_label(r)})" for n, r in sorted(c.items()))
                    for p, c in per_page]
        if len(pages) < 2:
            f = self.finding(present=False, applicable=False, observed=observed, issues=[
                f"cookie o'rnatadigan sahifalar: {len(pages)} ta — solishtirishga kamida 2 ta kerak"])
            f.probe_ids = probe_ids
            return f
        seen: dict = {}
        for p, cookies in per_page:
            for name, result in cookies.items():
                seen.setdefault(name, []).append((p, result))
        shared = {n: v for n, v in seen.items() if len(v) >= 2}
        if not shared:
            f = self.finding(present=False, applicable=False, observed=observed, issues=[
                "birorta cookie nomi ikki sahifada uchramaydi: solishtiradigan narsa yo'q"])
            f.probe_ids = probe_ids
            return f
        issues, same = [], 0
        for name in sorted(shared):
            if len({tuple(r) for _, r in shared[name]}) == 1:
                same += 1
                continue
            detail = "; ".join(f"{p.path} — {_label(r)}" for p, r in shared[name])
            issues.append(f"{name}: bayroqlar sahifalar bo'yicha farq qiladi: {detail}")
        f = self.finding(present=True, quality=same / len(shared), observed=observed,
                         issues=issues)
        f.probe_ids = probe_ids
        return f
