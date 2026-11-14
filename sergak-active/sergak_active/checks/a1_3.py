"""A1.3 — ochiq qolgan xizmat fayllari (DECISIONS.md: AD-1, AD-7, AD-9).

Savol: veb-ildizda tasodifan ochiq qolgan xizmat fayllari bormi (.git, .env,
zaxira nusxalar, phpinfo, server-status)?

O'lchash — survey.py: QAT'IY, kichik ro'yxatdagi (≤ 15, rules.EXPOSED_FILES) har
yo'lga bitta tanasiz GET, v0 origin'ida. Yo'llar o'zgarmas — parametr, payload yoki
taxminiy nomlar yo'q.

Nuqson FAQAT: status 2xx VA tananing boshida shu faylning ANIQ imzosi (masalan
/.git/HEAD da "ref: refs/"). Shunchaki 200 yetmaydi; fayl imzolari HTML tanaga mos
kelmaydi (har yo'lga 200 qaytaradigan sayt soxta topilma bermaydi). 404, 403,
redirect — fayl ochiq emas.

AD-7: fayl MAZMUNI saqlanmaydi va hisobotga yozilmaydi — faqat yo'l, status, hajm va
imzo nomi. /.well-known/security.txt — yaxshi belgi: bor bo'lsa ijobiy kuzatuv.

Natija — nuqsonlar ro'yxatiga (P/E/T va T_cov(page) ga KIRMAYDI — AD-9).
"""
from __future__ import annotations

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import register

from sergak_active.rules import CWE_EXPOSED_FILES
from sergak_active.survey import no_baseline

CHECK_ID = "a1_3_exposed_files"


@register
class ExposedFilesCheck(Check):
    check_id = CHECK_ID
    name = "Ochiq qolgan xizmat fayllari (A1.3)"
    phase = Phase.ACTIVE
    recommendation = ("Xizmat fayllarini (.git, .env, zaxira nusxalar, phpinfo) veb-ildizdan "
                      "olib tashlang yoki veb-serverda ularga kirishni taqiqlang; ochiq qolgan "
                      "sirlarni (parol, kalit) almashtiring")
    cwe = CWE_EXPOSED_FILES

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("aktiv check: faqat `sergak active` orqali o'lchanadi")

    def evaluate(self, survey) -> Finding:
        f = no_baseline(self, survey)
        if f is not None:
            return f
        files = survey.files
        if files is None:
            return self.unmeasured("fayl yo'llari so'ralmadi: skan ularga yetmadi")
        probe_ids = [i for p in files for i in p.probe_ids]
        measured = [p for p in files if p.measured]
        unmeasured = [p for p in files if not p.measured]
        exposed = [p for p in measured if p.matched and not p.positive]
        observed = [f"{len(measured)}/{len(files)} yo'l o'lchandi; ochiq: {len(exposed)}"]
        observed += [f"{p.path} — mavjud (HTTP {p.status}): yaxshi belgi (RFC 9116)"
                     for p in measured if p.matched and p.positive]
        observed += [f"{p.path} — o'lchanmadi: {p.reason}" for p in unmeasured]
        if exposed:
            f = self.finding(present=True, quality=0.0, observed=observed, issues=[
                f"{p.path} ochiq: HTTP {p.status}, {p.size} bayt, imzo {p.signature} mos "
                f"({self.cwe}). Fayl mazmuni saqlanmadi" for p in exposed])
        elif not measured:
            reasons = "; ".join(f"{p.path} — {p.reason}" for p in unmeasured[:3])
            f = self.unmeasured(f"birorta yo'l o'lchanmadi: {reasons}", observed=observed)
        else:
            f = self.finding(present=True, quality=1.0, observed=observed)
        f.probe_ids = probe_ids
        return f
