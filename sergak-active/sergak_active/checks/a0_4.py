"""A0.4 — ichki yo'llarda HTTPS'ga yo'naltirish (DECISIONS.md: AD-8).

Savol: http:// → https:// yo'naltirish faqat bosh sahifada emas, ichki yo'llarda
ham ishlaydimi? Passiv skan faqat http://<host>/ ni ko'radi.

O'lchash — survey.py: har ichki yo'lning http:// variantiga bitta GET, redirect
kuzatilmaydi:
    redirect_https — scope ichidagi https:// manzilga yo'naltiradi;
    content        — HTTP orqali kontent beradi (2xx) — nuqson;
    other          — 4xx/5xx: sahifa emas, hisobga kirmaydi;
    not_measured   — o'lchov xatosi yoki scope'dan tashqariga / http ga redirect
                     (yakuniy manzil ko'rinmadi) — skan to'liq emas.

Taalluqli emas: v0 HTTPS emas yoki nostandart portda (http:// varianti boshqa
xizmat), ichki yo'l yo'q yoki birorta yo'l HTTP'da javob bermaydi.

Finding.quality — o'lchangan yo'llardan HTTPS'ga yo'naltiradiganlari ulushi.
"""
from __future__ import annotations

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import register

from sergak_active.survey import CONTENT, REDIRECT_HTTPS, no_baseline

CHECK_ID = "a0_4_deep_https_redirect"


def http_line(h) -> str:
    if h.state == REDIRECT_HTTPS:
        return f"{h.url} — yo'naltiradi ({h.status}) → {h.location}"
    if not h.measured:
        return f"{h.url} — o'lchanmadi: {h.reason}"
    return f"{h.url} — {h.reason}"


@register
class DeepHttpsRedirectCheck(Check):
    check_id = CHECK_ID
    name = "Ichki yo'llarda HTTPS'ga yo'naltirish (A0.4)"
    phase = Phase.ACTIVE
    recommendation = "Barcha yo'llardagi HTTP so'rovlarini 301 bilan HTTPS'ga yo'naltiring"

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("aktiv check: faqat `sergak active` orqali o'lchanadi")

    def evaluate(self, survey) -> Finding:
        f = no_baseline(self, survey)
        if f is not None:
            return f
        if survey.http_skipped:
            return self.finding(present=False, applicable=False, issues=[survey.http_skipped])
        probes = survey.http
        probe_ids = [i for h in probes for i in h.probe_ids]
        observed = [http_line(h) for h in probes]
        redirects = [h for h in probes if h.state == REDIRECT_HTTPS]
        content = [h for h in probes if h.state == CONTENT]
        unmeasured = [h for h in probes if not h.measured]
        if not redirects and not content:
            if unmeasured:
                reasons = "; ".join(f"{h.url} — {h.reason}" for h in unmeasured[:3])
                more = f" (yana {len(unmeasured) - 3} ta)" if len(unmeasured) > 3 else ""
                f = self.unmeasured(f"birorta http:// yo'l o'lchanmadi: {reasons}{more}",
                                    observed=observed)
            elif not probes:
                f = self.finding(present=False, applicable=False, issues=[
                    "bosh sahifada ichki havola topilmadi: tekshiradigan yo'l yo'q"])
            else:
                f = self.finding(present=False, applicable=False, observed=observed, issues=[
                    "ichki yo'llar HTTP orqali sahifa bermaydi: yo'naltirish talab qilinmaydi"])
            f.probe_ids = probe_ids
            return f
        f = self.finding(present=bool(redirects),
                         quality=len(redirects) / (len(redirects) + len(content)),
                         observed=observed, issues=[
                             f"{h.url}: HTTP orqali ochiladi, HTTPS'ga yo'naltirmaydi"
                             for h in content])
        f.probe_ids = probe_ids
        return f
