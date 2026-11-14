"""A1.5 — batafsil xato xabarlari (DECISIONS.md: AD-1, AD-7, AD-9).

Savol: server xato javobida ichki ma'lumotni (stack trace, debug sahifasi,
framework versiyasi, ichki fayl yo'li) oshkor qiladimi?

O'lchash — survey.py: v0 origin'ida BITTA tanasiz GET, noto'g'ri kodlangan yo'lga
(/%ff). Bu payload emas — faqat yaroqsiz URL kodlash; parametr, forma yoki
in'ektsiya yo'q.

Nuqson: javob tanasining boshida ANIQ imzo (Python "Traceback (most recent call
last)", PHP "… on line N", Java/.NET/Node stack qatori, Django DEBUG, Werkzeug
debugger, Tomcat versiyasi, ichki fayl yo'li). Toza xato sahifasi (shu jumladan
toza 400) — nuqson emas; xato sahifasi ostidagi nginx/Apache versiya satri ham
nuqson emas. Server ulanishni uzsa — o'lchov xatosi, nuqson emas.

AD-7: tana ham, mos kelgan matn ham saqlanmaydi (u ichki yo'l bo'lishi mumkin) —
faqat imzo NOMI.

Natija — nuqsonlar ro'yxatiga (P/E/T va T_cov(page) ga KIRMAYDI — AD-9).
"""
from __future__ import annotations

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import register

from sergak_active.rules import CWE_VERBOSE_ERRORS
from sergak_active.survey import no_baseline

CHECK_ID = "a1_5_verbose_errors"


@register
class VerboseErrorsCheck(Check):
    check_id = CHECK_ID
    name = "Batafsil xato xabarlari (A1.5)"
    phase = Phase.ACTIVE
    recommendation = ("Ishlab chiqarish muhitida debug rejimini o'chiring va foydalanuvchiga "
                      "umumiy xato sahifasini ko'rsating; tafsilotlar faqat server jurnaliga "
                      "yozilsin")
    cwe = CWE_VERBOSE_ERRORS

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("aktiv check: faqat `sergak active` orqali o'lchanadi")

    def evaluate(self, survey) -> Finding:
        f = no_baseline(self, survey)
        if f is not None:
            return f
        probe = survey.verbose_error
        if probe is None:
            return self.unmeasured("xato so'rovi yuborilmadi: skan unga yetmadi")
        if not probe.measured:
            f = self.unmeasured(f"xato javobi o'lchanmadi: {probe.reason}",
                                observed=[f"GET {probe.url} — o'lchanmadi"])
        elif probe.matched:
            f = self.finding(present=True, quality=0.0,
                             observed=[f"GET {probe.url} — HTTP {probe.status}, {probe.size} bayt"],
                             issues=[f"xato javobida ichki ma'lumot imzosi: {probe.signature} "
                                     f"(HTTP {probe.status}) ({self.cwe}). Javob matni saqlanmadi"])
        else:
            f = self.finding(present=True, quality=1.0, observed=[
                f"GET {probe.url} — HTTP {probe.status}, {probe.size} bayt: toza xato javobi"])
        f.probe_ids = list(probe.probe_ids)
        return f
