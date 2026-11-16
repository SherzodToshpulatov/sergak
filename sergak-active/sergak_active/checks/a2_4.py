"""A2.4 — path traversal signali (DECISIONS.md: AD-16; XAVFSIZLIK CHEGARASI, AD-7).

A2 "topdim" demaydi: signal + tasdiq darajasi (AD-16). O'lchash — survey.py (faqat
`--active-vuln`): fayl-nomzod parametrga (nomi ro'yxatda yoki qiymati fayl yo'liga o'xshasa)
O'QISH payloadlari (Linux /etc/passwd, kodlangan, Windows win.ini, nested bypass), birinchi
imzoda to'xtaydi.

TASDIQ DARAJASI:
    passwd/win_ini imzosi javob boshida  → YUQORI;
    imzo yo'q / 404 / payload aks etgan  → signal yo'q.

XAVFSIZLIK (AD-7, eng muhim): payload faqat O'QISH (passwd/win.ini) — yozish/o'chirish
YO'Q. Fayl MAZMUNI saqlanmaydi: imzo tananing boshida tekshiriladi, keyin tana tashlanadi
— faqat imzo mos/mos emas (bool) va qaysi imzo.

CHEKLOV: nazoratli stend yoki ruxsat berilgan saytda ma'noli; passwd imzosi faqat
laboratoriyada ishonchli dalil. "Signal" darajasida qoladi.

Natija — zaifliklar ro'yxatiga (P/E/T va T_cov(page) ga KIRMAYDI — AD-9), CWE-22.
"""
from __future__ import annotations

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import register

from sergak_active.rules import CWE_PATH_TRAVERSAL
from sergak_active.survey import no_baseline

CHECK_ID = "a2_4_path_traversal"
_SIG = {"passwd": "/etc/passwd", "win_ini": "windows/win.ini"}


def hits(survey) -> list:
    return [p for p in (survey.traversal or []) if p.signal]


@register
class PathTraversalCheck(Check):
    check_id = CHECK_ID
    name = "Path traversal signali (A2.4)"
    phase = Phase.ACTIVE
    recommendation = ("Fayl nomini foydalanuvchi kiritgan qiymatdan olmang; yo'lni "
                      "kanonik holatga keltirib ruxsat etilgan katalog ichidaligini "
                      "tekshiring (allowlist), '..' va absolyut yo'llarni rad eting")
    cwe = CWE_PATH_TRAVERSAL

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("aktiv check: faqat `sergak active --active-vuln` orqali o'lchanadi")

    def evaluate(self, survey) -> Finding:
        f = no_baseline(self, survey)
        if f is not None:
            return f
        probes = survey.traversal
        if probes is None:
            return self.unmeasured("A2 o'chiq: --active-vuln va --i-understand kerak")
        probe_ids = [i for p in probes for i in p.probe_ids]
        measured = [p for p in probes if p.measured]
        unmeasured = [p for p in probes if not p.measured]
        signals = hits(survey)
        observed = [self._line(p) for p in probes]
        if signals:
            issues = [f"{p.parameter} ({p.url}): fayl o'qildi — imzo {_SIG[p.signature]} — "
                      f"ishonch yuqori ({self.cwe}). Fayl mazmuni saqlanmadi" for p in signals]
            f = self.finding(present=True, quality=0.0, observed=observed, issues=issues)
        elif not probes:
            f = self.finding(present=False, applicable=False, issues=[
                "fayl-nomzod parametr yo'q: sinaydigan parametr yo'q"])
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
            return f"{p.parameter} ({p.url}) — HTTP {p.status}: fayl imzosi {p.signature} mos"
        return f"{p.parameter} ({p.url}) — HTTP {p.status}: imzo yo'q"
