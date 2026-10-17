"""Dvigatel: dalilni oladi, ruxsat etilgan fazadagi check'larni ishga
tushiradi va ballni hisoblaydi.

Faza cheklovi yadro darajasida: Engine yaratilganda qaysi fazalarga ruxsat
borligi beriladi va keyin o'zgartirilmaydi. Server faqat passiv dvigatel
yaratadi va ishga tushishda assert_passive_only() ni chaqiradi.
"""
from __future__ import annotations

import logging
from dataclasses import asdict, dataclass

from sergak import __version__
from sergak.checks.base import Finding, Phase, Status
from sergak.evidence import Evidence, SchemaError, check_keys, field_names
from sergak.registry import available_checks
from sergak.scoring import PRIMARY_PROFILE, score_all, score_from_dict


log = logging.getLogger(__name__)

# Report JSON sxemasi. Format o'zgarsa oshiriladi; yangiroq sxemali fayl
# eski Sergak bilan yuklanmaydi (tushunarli xato bilan). Sxema yo'q = 0
# (rules-v2.0 dan oldingi fayllar) — moslik qatlami orqali yuklanadi.
#   1 — rules-v2.0 (Sergak 0.1.0)
#   2 — evidence.port_policy qo'shildi (Sergak 0.2.0); 0 va 1 ham o'qiladi
SCHEMA_VERSION = 2
REPORT_KEYS = {"schema_version", "engine_version", "valid", "complete", "http_tls_verified",
               "tls_verified", "evidence", "findings", "scores"}
TOOLCHAIN_PACKAGES = ("publicsuffixlist", "certifi", "dnspython", "cryptography", "httpx")


class UnsupportedSchema(SchemaError):
    pass


def toolchain() -> dict:
    """Natijaga ta'sir qiluvchi dasturiy ta'minot versiyalari."""
    from importlib.metadata import PackageNotFoundError, version
    out = {"sergak": __version__}
    for pkg in TOOLCHAIN_PACKAGES:
        try:
            out[pkg] = version(pkg)
        except PackageNotFoundError:
            out[pkg] = None
    return out

# Saqlangan hisobotdagi hisoblanadigan bayroqlar va ularning eski nomlari.
DERIVED_FLAGS = {"valid": ("valid",), "complete": ("complete",),
                 "http_tls_verified": ("http_tls_verified", "tls_verified")}


class PolicyViolation(Exception):
    pass


@dataclass
class Report:
    engine_version: str
    evidence: Evidence
    findings: list[Finding]
    scores: dict            # profil nomi -> ball; barcha profillar parallel

    @property
    def score(self):
        """Asosiy profil (sergak-v2) bo'yicha ball."""
        return self.scores[PRIMARY_PROFILE]

    @property
    def valid(self) -> bool:
        """Xato sahifasi (4xx/5xx) baholangan bo'lsa, natija saytning haqiqiy
        sozlamasini ifodalamasligi mumkin: statistikaga kiritilmaydi."""
        return self.evidence.status_code < 400

    @property
    def not_measured(self) -> list[Finding]:
        return [f for f in self.findings if f.status == Status.NOT_MEASURED]

    @property
    def complete(self) -> bool:
        """False: kamida bitta nazoratni o'lchab bo'lmadi. Natija ko'rsatiladi,
        lekin research hovuziga yozilmaydi."""
        return not self.not_measured

    @property
    def http_tls_verified(self) -> bool:
        """False: sahifa sertifikat xatosi bor ulanish orqali olingan. Skan
        yaroqli (valid o'zgarmaydi), lekin tahlilda alohida guruh."""
        return self.evidence.http_tls_verified

    def to_dict(self) -> dict:
        """JSON uchun. valid, complete, http_tls_verified — hisoblanadigan xossalar,
        tahlilchi dalilni qayta baholamasdan guruhlay olishi uchun aniq yoziladi."""
        return {
            "schema_version": SCHEMA_VERSION,
            "engine_version": self.engine_version,
            "valid": self.valid,
            "complete": self.complete,
            "http_tls_verified": self.http_tls_verified,
            "evidence": self.evidence.to_dict(),
            "findings": [{**asdict(f), "status": f.status.value} for f in self.findings],
            "scores": {name: asdict(s) for name, s in self.scores.items()},
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Report":
        """Saqlangan hisobotni (eski formatlarni ham) qayta baholamasdan tiklaydi.

        valid/complete/http_tls_verified saqlanmaydi — dalil va natijalardan
        qayta hisoblanadi. Faylda saqlangan qiymat qayta hisoblangandan farq
        qilsa, logging.warning chiqadi: fayl qo'lda o'zgartirilgan yoki boshqa
        qoidalar bilan yozilgan bo'lishi mumkin. Eski kalit "tls_verified" ham
        solishtiriladi. Eski JSON'da Finding.measured = False bo'lgan
        NOT_APPLICABLE holati NOT_MEASURED ga aylantiriladi (avvalgi ma'nosi).

        Yangiroq schema_version — UnsupportedSchema; noma'lum kalit — SchemaError.
        """
        version = d.get("schema_version", 0)
        if not isinstance(version, int) or version < 0:
            raise SchemaError(f"yaroqsiz schema_version: {version!r}")
        if version > SCHEMA_VERSION:
            raise UnsupportedSchema(
                f"hisobot sxemasi {version}, bu Sergak {__version__} faqat sxema "
                f"<= {SCHEMA_VERSION} ni o'qiydi: Sergak >= "
                f"{d.get('engine_version') or '(noma`lum)'} kerak")
        check_keys(d, REPORT_KEYS, "report")
        findings = []
        for i, f in enumerate(d.get("findings", [])):
            f = dict(f)
            measured = f.pop("measured", True)
            check_keys(f, field_names(Finding), f"findings[{i}]")
            status = Status(f["status"])
            if not measured and status == Status.NOT_APPLICABLE:
                status = Status.NOT_MEASURED
            f["status"] = status
            findings.append(Finding(**f))
        report = cls(
            engine_version=d.get("engine_version", ""),
            evidence=Evidence.from_dict(d["evidence"]),
            findings=findings,
            scores={name: score_from_dict(s, f"scores.{name}")
                    for name, s in d.get("scores", {}).items()},
        )
        for flag, keys in DERIVED_FLAGS.items():
            actual = getattr(report, flag)
            for key in keys:
                if key in d and d[key] != actual:
                    log.warning("saqlangan %s=%r qayta hisoblangan qiymatdan farq qiladi "
                                "(%r): %s", key, d[key], actual, report.evidence.url)
        return report


class Engine:
    def __init__(self, allowed_phases=frozenset({Phase.PASSIVE})):
        self._allowed = frozenset(Phase(p) for p in allowed_phases)

    @property
    def allowed_phases(self) -> frozenset:
        return self._allowed

    def checks(self) -> list:
        return [c for c in available_checks() if c.phase in self._allowed]

    def assert_passive_only(self) -> None:
        """Server ishga tushishida chaqiriladi. Muhitda aktiv plagin
        o'rnatilgan bo'lsa ham, xato jim o'tib ketmasligi uchun to'xtatadi."""
        active = [c.check_id for c in available_checks() if c.phase == Phase.ACTIVE]
        if Phase.ACTIVE in self._allowed or active:
            raise PolicyViolation(
                f"passiv rejim buzildi: aktiv check'lar yuklangan {active}"
            )

    def analyze(self, evidence: Evidence) -> Report:
        """Tarmoqsiz: saqlangan dalilni qayta baholash uchun ham ishlatiladi."""
        findings = [c.run(evidence) for c in self.checks()]
        return Report(
            engine_version=__version__,
            evidence=evidence,
            findings=findings,
            scores=score_all(findings),
        )

    def scan(self, url: str, *, block_private: bool = True, vantage: str = "",
             allowed_ports=None, min_interval: float | None = None,
             network: dict | None = None) -> Report:
        """allowed_ports: None — cheklovsiz (CLI standarti). To'plam berilsa,
        HTTP hop'lari (redirect ham) va AIA yuklash faqat shu portlarga;
        HTTP'da buzilish — PortPolicyViolation (skan to'xtaydi), AIA'da —
        so'rov yuborilmaydi va zanjir o'lchanmagan deb belgilanadi.

        min_interval: bir host'ga ketma-ket ulanishlar orasidagi minimal vaqt
        (None — standart 1.0 s; HTTP, TLS, AIA; DNS emas). network — chaqiruvchi
        qo'llagan boshqa tarmoq qiymatlari (masalan, batch pauza); qo'llangan
        qiymatlar evidence.toolchain["network"] ga yoziladi."""
        from urllib.parse import urlparse

        from sergak.collectors import dnsrec, http, ratelimit, tls

        limiter = ratelimit.HostRateLimiter(
            ratelimit.DEFAULT_MIN_INTERVAL if min_interval is None else min_interval)

        ports = None if allowed_ports is None else frozenset(allowed_ports)
        # HTTP kollektori majburiy: u ishlamasa, baholanadigan sahifa yo'q.
        evidence = http.collect(url, block_private=block_private, vantage=vantage,
                                allowed_ports=ports, limiter=limiter)
        evidence.port_policy = None if ports is None else sorted(ports)
        host = urlparse(evidence.final_url).hostname or ""
        # Qo'shimcha kollektorlar skanni to'xtatmaydi: xato dalilga yoziladi,
        # tegishli check'lar o'lchanmagan deb belgilanadi.
        for field_name, collect in (
            ("tls", lambda: tls.collect(evidence.final_url, block_private=block_private,
                                        allowed_ports=ports, limiter=limiter)),
            ("dns", lambda: dnsrec.collect(host)),
        ):
            try:
                data, log = collect()
            except Exception as e:  # noqa: BLE001
                data, log = {"error": f"{type(e).__name__}: {e}"}, []
            setattr(evidence, field_name, data)
            evidence.requests.extend(log)
        evidence.toolchain = toolchain()
        evidence.toolchain["network"] = {
            **(network or {}),
            "per_host_min_interval": limiter.min_interval,
            "per_host_waited_seconds": round(sum(limiter.waited.values()), 3),
        }
        return self.analyze(evidence)
