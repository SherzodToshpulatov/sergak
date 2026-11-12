"""Check interfeysi va natija modeli.

Har bir check ikki narsani aniqlaydi:
    present — nazorat joriy etilganmi (nominal)
    quality — u amalda qanchalik ishlaydi, q ∈ [0, 1] (samarali)

Holat (status) q dan kelib chiqadi:
    MISSING         — nazorat yo'q
    OK              — bor va q = 1
    MISCONFIGURED   — bor, lekin q < 1 (zaif yoki umuman ishlamaydi)
    NOT_APPLICABLE  — saytga taalluqli emas (masalan, cookie o'rnatilmagan)
    NOT_MEASURED    — nazoratni o'lchab bo'lmadi: dalil yig'ilmagan, qayta
                      urinishdan keyin ham tarmoq xatosi, DNS resolver
                      ishonchsiz, TLS oraliq proksi orqali ko'rilgan

Tamoyil: o'lchash xatosi xavfsizlik xatosi sifatida baholanmaydi.
NOT_MEASURED ham, NOT_APPLICABLE ham P/E maxrajiga kirmaydi, lekin
NOT_MEASURED bo'lgan hisobot to'liq emas (Report.complete = False) va
research hovuziga yozilmaydi.

Aniqlash qoidalari barcha profillar uchun bitta. Profillar faqat natijalarni
qanday jamlash bilan farq qiladi. Shuning uchun v1 va v2 ni taqqoslaganda
faqat bitta o'zgaruvchi — formula — o'zgaradi.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum

from sergak.collectors.tls import NO_ISSUER_CODES
from sergak.evidence import Evidence

CONFLICT_ISSUE = "header bir-biriga zid qiymatlar bilan bir necha marta yuborilgan"


class Status(str, Enum):
    MISSING = "missing"
    OK = "ok"
    MISCONFIGURED = "misconfigured"
    NOT_APPLICABLE = "not_applicable"
    NOT_MEASURED = "not_measured"


class Phase(str, Enum):
    PASSIVE = "passive"
    ACTIVE = "active"


@dataclass
class Finding:
    check_id: str
    name: str
    status: Status
    quality: float                                  # q; MISSING/NA uchun 0
    observed: list[str] = field(default_factory=list)   # dalil
    issues: list[str] = field(default_factory=list)     # nima uchun q < 1
    recommendation: str = ""
    cwe: str = ""
    owasp: str = ""
    # Topilma qaysi fazada olingan. Passiv (standart) JSON'ga yozilmaydi.
    phase: Phase = Phase.PASSIVE
    # Topilma tayangan probe'lar: evidence.active.probes[*]["id"] (indeks emas;
    # so'rovlar jurnalidagi yozuv id'si bilan bir xil). Bo'sh — JSON'ga yozilmaydi.
    probe_ids: list[str] = field(default_factory=list)

    @property
    def present(self) -> bool:
        return self.status in (Status.OK, Status.MISCONFIGURED)

    @property
    def measured(self) -> bool:
        return self.status != Status.NOT_MEASURED


def tls_chain_completed(evidence: Evidence) -> bool:
    """Server oraliq sertifikatni yubormagan, lekin zanjir AIA orqali
    ishonchli ildizgacha quriladi: Chrome/Firefox sahifani xatosiz ochadi."""
    return bool(((evidence.tls or {}).get("aia") or {}).get("chain_completed"))


def aia_port_policy_reason(evidence: Evidence) -> str | None:
    """AIA manzili skan qiluvchining port siyosati bilan bloklangan bo'lsa — sabab.
    Bu saytning holati emas: tegishli check'lar o'lchanmagan (status/q o'zgarmaydi)."""
    aia = (evidence.tls or {}).get("aia") or {}
    if not aia.get("port_policy"):
        return None
    return ("O'lchanmadi: AIA manzili server port siyosati bilan bloklandi "
            f"(port {aia.get('blocked_port', '?')})")


def final_tls_error(evidence: Evidence) -> dict | None:
    """Yakuniy sahifa ulanishidagi sertifikat xatosi (HTTP kollektoridan)."""
    if evidence.http_tls_verified:
        return None
    final = [e for e in evidence.tls_errors if e.get("url") in evidence.redirect_chain[-1:]]
    return (final or evidence.tls_errors[-1:] or [{}])[0]


def browser_sees_tls_error(evidence: Evidence) -> bool | None:
    """Brauzer yakuniy sahifa ulanishida sertifikat xatosini ko'radimi.
    None — aniqlab bo'lmadi (o'lchash xatosi).

    TLS oraliq proksi orqali ko'rilgan bo'lsa, xato proksining ildizi
    ishonch omborida yo'qligidan bo'lishi mumkin — saytga yozilmaydi.
    "unable to get local issuer" xatosida javob AIA tekshiruviga bog'liq:
    zanjir qurilsa — xato yo'q, qurilmasa — bor, AIA o'lchanmagan bo'lsa —
    noma'lum."""
    tls = evidence.tls or {}
    if tls.get("interception_suspected"):
        return False
    error = final_tls_error(evidence)
    if error is None:
        return False
    if error.get("code") not in NO_ISSUER_CODES:
        return True
    aia = tls.get("aia")
    if tls_chain_completed(evidence):
        return False
    if not aia or aia.get("measured") is False:
        return None
    return True


class Check(ABC):
    check_id: str = ""
    name: str = ""
    phase: Phase = Phase.PASSIVE
    recommendation: str = ""
    cwe: str = ""
    owasp: str = ""

    @abstractmethod
    def run(self, evidence: Evidence) -> Finding:
        ...

    def finding(self, *, present: bool, quality: float = 0.0, observed=(),
                issues=(), applicable: bool = True, measured: bool = True) -> Finding:
        if not measured:
            status, q = Status.NOT_MEASURED, 0.0
        elif not applicable:
            status, q = Status.NOT_APPLICABLE, 0.0
        elif not present:
            status, q = Status.MISSING, 0.0
        else:
            q = round(max(0.0, min(quality, 1.0)), 2)
            status = Status.OK if q >= 1.0 else Status.MISCONFIGURED
        return Finding(
            check_id=self.check_id, name=self.name, status=status, quality=q,
            observed=list(observed), issues=list(issues),
            recommendation=self.recommendation, cwe=self.cwe, owasp=self.owasp,
            phase=self.phase,
        )

    def unmeasured(self, reason: str, observed=()) -> Finding:
        """Nazoratni o'lchab bo'lmadi: soxta "yo'q" topilmasi o'rniga."""
        return self.finding(present=False, measured=False, observed=observed, issues=[reason])


class DnsCheck(Check):
    """DNS yozuviga asoslangan check'lar uchun umumiy mantiq.

    Resolver ishlamasa, har bir so'rov "yozuv yo'q" bo'lib ko'rinadi. Shuning
    uchun natija faqat resolver ishonchli va aynan shu so'rov xatosiz
    bajarilgan bo'lsa baholanadi; aks holda check o'lchanmagan deb belgilanadi.
    """

    def dns_query(self, evidence: Evidence, key: str) -> dict | Finding:
        """So'rov natijasi (dict) yoki baholab bo'lmasligi haqidagi Finding."""
        dns = evidence.dns
        if dns is None:
            return self.unmeasured("DNS dalili yig'ilmagan")
        if dns.get("skipped"):
            return self.finding(present=False, applicable=False, issues=[dns["skipped"]])
        if dns.get("error"):
            return self.unmeasured(f"DNS kollektori xatosi: {dns['error']}")
        if not dns.get("reliable"):
            return self.unmeasured("DNS resolver ishonchsiz: saytning o'z manzili topilmadi, "
                                   "\"yozuv yo'q\" natijalariga ishonib bo'lmaydi")
        result = dns.get(key)
        if result is None:
            return self.unmeasured(f"{key} so'rovi bajarilmagan")
        if result.get("status") == "error":
            return self.unmeasured(f"{key} so'rovida xato: {result.get('error', '')}")
        return result


class HeaderCheck(Check):
    """Bitta header'ga asoslangan check'lar uchun umumiy mantiq.

    Pastki klass assess_value() ni (yoki butun ro'yxat kerak bo'lsa assess())
    yozadi va (q, muammolar) qaytaradi.
    """
    header_name: str = ""
    # True: header bir necha marta kelishi spetsifikatsiyaga ko'ra normal
    # (masalan, CSP yoki ro'yxat ko'rinishidagi header'lar).
    allow_multiple: bool = False

    def run(self, evidence: Evidence) -> Finding:
        values = [v.strip() for v in evidence.header_values(self.header_name)]
        if not values:
            return self.finding(present=False)
        q, issues = self.assess(values, evidence)
        if not self.allow_multiple and len({v.lower() for v in values}) > 1:
            q, issues = min(q, 0.5), issues + [CONFLICT_ISSUE]
        return self.finding(present=True, quality=q, observed=values, issues=issues)

    def assess(self, values: list[str], evidence: Evidence) -> tuple[float, list[str]]:
        return self.assess_value(values[0])

    def assess_value(self, value: str) -> tuple[float, list[str]]:
        raise NotImplementedError
