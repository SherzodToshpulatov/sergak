"""A2.2 — SQL injection signali (DECISIONS.md: AD-16, AD-17; XAVFSIZLIK CHEGARASI).

A2.2 uch usul bilan ishlaydi va har biri boshqa ISHONCH beradi (AD-16: signal ≠ tasdiq):
    error   — parametrga zararsiz tirnoq (' yoki "); javobda MA'LUM DB xato imzosi → O'RTA;
    boolean — rost (' OR '1'='1) va yolg'on (' AND '1'='2) shart sahifани izchil
              o'zgartirsa (rost≈rost, yolg'on≈yolg'on, rost≠yolg'on) → YUQORI;
    time    — FAQAT shubhali parametrga (error/boolean signal yoki tirnoq 5xx bergan):
              SLEEP(3)/pg_sleep(3)/WAITFOR javobni statistik kechiktirsa → YUQORI.

XAVFSIZLIK (test bilan qotiriladi): ma'lumot CHIQARILMAYDI — UNION/SELECT/DROP/UPDATE/
INSERT/DELETE yo'q, xato orqali sizdirish yo'q; faqat rost/yolg'on/kechikish. SLEEP ≤ 3s.
Payload asl qiymatga qo'shiladi, ma'lumot o'zgartirilmaydi.

AD-7: javob tanasi ham, mazmun ham saqlanmaydi — SqliProbe faqat usul, ishonch, DB
sintaksisi va xato imzosi NOMINI saqlaydi (boolean barmoq izi va time medianalari faqat
qaror uchun vaqtincha).

Natija — zaifliklar ro'yxatiga (P/E/T va T_cov(page) ga KIRMAYDI — AD-9), CWE-89 +
ishonch darajasi + qaysi usul(lar) bilan.
"""
from __future__ import annotations

from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import register

from sergak_active.rules import CWE_SQL_INJECTION, stronger_confidence
from sergak_active.survey import no_baseline, partial_note

CHECK_ID = "a2_2_sql_injection"
_METHOD_LABEL = {"error": "xato imzosi", "boolean": "rost/yolg'on farqi", "time": "kechikish"}
_CONF_LABEL = {"high": "yuqori", "medium": "o'rta", "low": "past"}


def hits(survey) -> list:
    """Signal bergan (bitta usulda ham bo'lsa tasdiqlangan) probe'lar."""
    return [p for p in (survey.sqli or []) if p.signal]


def overall_confidence(survey) -> str | None:
    conf = None
    for p in hits(survey):
        conf = stronger_confidence(conf, p.confidence)
    return conf


@register
class SqlInjectionCheck(Check):
    check_id = CHECK_ID
    name = "SQL injection signali (A2.2)"
    phase = Phase.ACTIVE
    recommendation = ("Foydalanuvchi kiritgan qiymatni SQL so'rovga parametrlangan so'rov "
                      "(prepared statement) orqali bering; satrni so'rovga bevosita "
                      "ulashtirmang va DB xatolarini foydalanuvchiga ko'rsatmang")
    cwe = CWE_SQL_INJECTION

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("aktiv check: faqat `sergak active --active-vuln` orqali o'lchanadi")

    def evaluate(self, survey) -> Finding:
        f = no_baseline(self, survey)
        if f is not None:
            return f
        probes = survey.sqli
        if probes is None:
            return self.unmeasured("A2 o'chiq: --active-vuln va --i-understand kerak")
        probe_ids = [i for p in probes for i in p.probe_ids]
        measured = [p for p in probes if p.measured]
        unmeasured = [p for p in probes if not p.measured]
        signals = hits(survey)
        observed = [self._line(p) for p in probes]
        if signals:
            issues = [self._issue(p) for p in signals]
            f = self.finding(present=True, quality=0.0, observed=observed, issues=issues)
        elif not probes:
            f = self.finding(present=False, applicable=False, issues=[
                "bosh sahifada parametrli havola yo'q: sinaydigan parametr yo'q"])
        elif not measured:
            reasons = "; ".join(f"{p.parameter} — {p.reason}" for p in unmeasured[:3])
            f = self.unmeasured(f"birorta parametr o'lchanmadi: {reasons}", observed=observed)
        else:
            f = self.finding(present=True, quality=1.0, observed=observed)   # signal yo'q
        f.probe_ids = probe_ids
        return f

    def _issue(self, p) -> str:
        methods = ", ".join(_METHOD_LABEL[m] for m in p.methods)
        db = f", DB: {p.db}" if p.db else ""
        return (f"{p.parameter} ({p.url}): SQL injection signali — usul(lar): {methods}{db} — "
                f"ishonch {_CONF_LABEL[p.confidence]} ({self.cwe})")

    @staticmethod
    def _line(p) -> str:
        if not p.measured:
            return f"{p.parameter} ({p.url}) — o'lchanmadi: {p.reason}"
        if p.signal:
            return (f"{p.parameter} ({p.url}) — HTTP {p.status}: signal "
                    f"[{', '.join(p.methods)}] ishonch {_CONF_LABEL[p.confidence]}")
        tail = " (shubhali, lekin tasdiqlanmadi)" if p.suspicious else ""
        return f"{p.parameter} ({p.url}) — HTTP {p.status}: signal yo'q{tail}{partial_note(p)}"
