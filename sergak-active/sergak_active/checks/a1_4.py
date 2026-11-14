"""A1.4 — katalog ro'yxati (DECISIONS.md: AD-1, AD-7, AD-9).

Savol: veb-server katalog ichidagi fayllar ro'yxatini avtomatik ko'rsatadimi?

O'lchash — survey.py: YANGI yo'l o'ylab topilmaydi. Faqat A0.2 bosh sahifadan
yig'gan MAVJUD yo'llarning ajdod kataloglari (/blog/post -> /blog/), ildizdan
tashqari, ko'pi 10 ta; har biriga bitta tanasiz GET. A0.2 allaqachon so'ragan
yo'lga qayta so'rov yuborilmaydi — imzo o'sha javobda tekshirilgan.

Nuqson: 2xx javob tanasining boshida avto-ro'yxat imzosi ("Index of /",
"Directory listing for /", "[To Parent Directory]"). Oddiy sahifa, 403/404,
redirect — ro'yxat yo'q. Tana saqlanmaydi (AD-7): faqat imzo nomi.

Natija — nuqsonlar ro'yxatiga (P/E/T va T_cov(page) ga KIRMAYDI — AD-9).
"""
from __future__ import annotations

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import register

from sergak_active.rules import CWE_DIRECTORY_LISTING
from sergak_active.survey import no_baseline

CHECK_ID = "a1_4_directory_listing"


@register
class DirectoryListingCheck(Check):
    check_id = CHECK_ID
    name = "Katalog ro'yxati (A1.4)"
    phase = Phase.ACTIVE
    recommendation = ("Veb-serverda avtomatik katalog ro'yxatini o'chiring "
                      "(Apache: Options -Indexes; nginx: autoindex off)")
    cwe = CWE_DIRECTORY_LISTING

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("aktiv check: faqat `sergak active` orqali o'lchanadi")

    def evaluate(self, survey) -> Finding:
        f = no_baseline(self, survey)
        if f is not None:
            return f
        dirs = survey.dirs
        if dirs is None:
            return self.unmeasured("kataloglar so'ralmadi: skan ularga yetmadi")
        if not dirs:
            return self.finding(present=False, applicable=False, issues=[
                "bosh sahifadagi ichki yo'llarning ota katalogi yo'q: tekshiradigan katalog yo'q"])
        probe_ids = [i for p in dirs for i in p.probe_ids]
        measured = [p for p in dirs if p.measured]
        unmeasured = [p for p in dirs if not p.measured]
        listed = [p for p in measured if p.matched]
        observed = [f"{p.url} — HTTP {p.status}: " + (f"ro'yxat imzosi ({p.signature})"
                                                      if p.matched else "ro'yxat yo'q")
                    for p in measured]
        observed += [f"{p.url} — o'lchanmadi: {p.reason}" for p in unmeasured]
        if listed:
            f = self.finding(present=True, quality=0.0, observed=observed, issues=[
                f"{p.path} katalogi fayllar ro'yxatini ko'rsatadi: HTTP {p.status}, imzo "
                f"{p.signature} ({self.cwe})" for p in listed])
        elif not measured:
            reasons = "; ".join(f"{p.path} — {p.reason}" for p in unmeasured[:3])
            f = self.unmeasured(f"birorta katalog o'lchanmadi: {reasons}", observed=observed)
        else:
            f = self.finding(present=True, quality=1.0, observed=observed)
        f.probe_ids = probe_ids
        return f
