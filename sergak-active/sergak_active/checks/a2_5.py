"""A2.5 — command injection signali (DECISIONS.md: AD-16; XAVFSIZLIK CHEGARASI).

OXIRGI A2 check. FAQAT time-based (A2.2 time infratuzilmasini qayta ishlatadi), lekin SHELL
konteksti: shell-metabelgili KECHIKISH payloadlari (`;sleep 3`, `|sleep 3`, `$(sleep 3)`,
``` `sleep 3` ```, `& sleep 3`, `& timeout /t 3`) mavjud parametrga qo'shiladi, javob
statistik kechiksa — signal.

ISHONCH HAR DOIM O'RTA (hech qachon yuqori — metodologik qaror): shell kontekstiga kirish
SQLi'dan kamroq aniq, tarmoq/server jitteri ehtimoli katta.

XAVFSIZLIK: FAQAT KECHIKISH (sleep/timeout) — buyruq natijasi O'QILMAYDI/CHIQARILMAYDI,
ma'lumot/fayl/tarmoq/boshqa buyruq yo'q; `ping` ishlatilmaydi (tarmoqqa chiqadi), Windows
uchun sof kechikish `timeout`. sleep/timeout <= 3s. AD-7: javob tanasi ham, buyruq natijasi
ham saqlanmaydi — faqat vaqt sonlari.

Tasdiq (A2.2 time_confirmed bilan bir xil statistika): baseline 3 toza GET (URL bo'yicha
ulashilgan, mediana + std); har variant 3 payload; payload mediana > baseline mediana +
max(2.5s, 3×baseline_std). Bir martalik emas.

Natija — zaifliklar ro'yxatiga (P/E/T va T_cov(page) ga KIRMAYDI — AD-9), CWE-78.
"""
from __future__ import annotations

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import register

from sergak_active.rules import CWE_COMMAND_INJECTION
from sergak_active.survey import no_baseline, partial_note

CHECK_ID = "a2_5_command_injection"
_VARIANT = {"semicolon": "; (nuqtali vergul)", "pipe": "| (quvur)",
            "subshell": "$(...) (buyruq almashtirish)", "backtick": "`...` (backtick)",
            "background": "& (fon)", "windows_timeout": "& timeout (Windows)"}


def hits(survey) -> list:
    return [p for p in (survey.cmdinj or []) if p.signal]


@register
class CommandInjectionCheck(Check):
    check_id = CHECK_ID
    name = "Command injection signali (A2.5)"
    phase = Phase.ACTIVE
    recommendation = ("Foydalanuvchi kiritgan qiymatni shell buyrug'iga ulashtirmang; "
                      "tizim buyruqlarini argument massivi bilan (shell'siz) chaqiring va "
                      "kiritishni qat'iy allowlist bo'yicha tekshiring")
    cwe = CWE_COMMAND_INJECTION

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("aktiv check: faqat `sergak active --active-vuln` orqali o'lchanadi")

    def evaluate(self, survey) -> Finding:
        f = no_baseline(self, survey)
        if f is not None:
            return f
        probes = survey.cmdinj
        if probes is None:
            return self.unmeasured("A2 o'chiq: --active-vuln va --i-understand kerak")
        probe_ids = [i for p in probes for i in p.probe_ids]
        measured = [p for p in probes if p.measured]
        unmeasured = [p for p in probes if not p.measured]
        signals = hits(survey)
        observed = [self._line(p) for p in probes]
        if signals:
            issues = [f"{p.parameter} ({p.url}): kechikish payloadi javobni kechiktirdi — "
                      f"variant {_VARIANT.get(p.variant, p.variant)} — ishonch o'rta ({self.cwe})"
                      for p in signals]
            f = self.finding(present=True, quality=0.0, observed=observed, issues=issues)
        elif not probes:
            f = self.finding(present=False, applicable=False, issues=[
                "buyruq-nomzod parametr yo'q: sinaydigan parametr yo'q"])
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
            return (f"{p.parameter} ({p.url}) — HTTP {p.status}: kechikish "
                    f"[{p.variant}] baseline {p.baseline_ms} ms → payload {p.payload_ms} ms "
                    f"(ishonch o'rta)")
        return f"{p.parameter} ({p.url}) — HTTP {p.status}: kechikish yo'q{partial_note(p)}"
