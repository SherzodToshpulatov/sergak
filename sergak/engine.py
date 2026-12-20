"""Dvigatel: dalilni oladi, ruxsat etilgan fazadagi check'larni ishga
tushiradi va ballni hisoblaydi.

Faza cheklovi yadro darajasida: Engine yaratilganda qaysi fazalarga ruxsat
borligi beriladi va keyin o'zgartirilmaydi. Server faqat passiv dvigatel
yaratadi va ishga tushishda assert_passive_only() ni chaqiradi.
"""
from __future__ import annotations

import logging
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone

from sergak import RULES_VERSION, __version__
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
#   3 — kelib chiqish (Sergak 0.3.0): rules_version, analyzer_version,
#       analyzed_at, reanalyzed (PROVENANCE_KEYS); 0–2 ham o'qiladi
#   4 — rules-v2.1 (Sergak 0.4.0): asosiy o'lchov https://<host>/, alohida HTTP
#       tekshiruvi; evidence.requested_url, evidence.http_probe,
#       evidence.https_error (EVIDENCE_V4_KEYS); 0–3 ham o'qiladi, ularda null
#   5 — aktiv faza (Sergak 0.5.0): evidence.active, findings[].phase,
#       findings[].probe_ids. FAQAT aktiv mazmunli hisobot 5 bilan yoziladi;
#       passiv hisobot 4 bo'lib qoladi va bayt darajasida o'zgarmaydi
#       (standart qiymatlar yozilmaydi). 0–4 ham o'qiladi.
SCHEMA_VERSION = 4            # passiv hisobotlar yoziladigan sxema
ACTIVE_SCHEMA_VERSION = 5     # aktiv mazmunli hisobot; o'qiladigan eng yuqori sxema
MAX_SCHEMA_VERSION = ACTIVE_SCHEMA_VERSION
# Kelib chiqish maydonlari. engine_version — dalilni YIG'GAN dvigatel (qayta
# baholashda asl hisobotdan o'zgarmay o'tadi); dalil yig'ilgan vaqt —
# evidence.collected_at. Topilma va ballarni hisoblagan tomon:
#   rules_version    — qoidalar versiyasi (sergak.RULES_VERSION, git tegi);
#   analyzer_version — baholagan dvigatel versiyasi;
#   analyzed_at      — baholash vaqti (ISO 8601, UTC); yangi skanda = collected_at;
#   reanalyzed       — True: saqlangan dalil keyinroq qayta baholangan
#                      (Engine.reanalyze); False: skan bilan birga baholangan,
#                      bunda analyzer_version == engine_version.
# Sxema 0–2 hisobotlarda bu ma'lumot yo'q: hammasi None (null) bo'ladi va
# engine_version'dan taxmin qilinmaydi — taxmin "o'lchangan" qiymatdek
# ko'rinib qoladi. Sxema 3 da to'rttasi yo hammasi null (eski hisobot qayta
# saqlangan), yo hammasi to'ldirilgan bo'lishi shart.
PROVENANCE_KEYS = ("rules_version", "analyzer_version", "analyzed_at", "reanalyzed")
EVIDENCE_V4_KEYS = ("requested_url", "http_probe", "https_error")
FINDING_V5_KEYS = ("phase", "probe_ids")
REPORT_KEYS = {"schema_version", "engine_version", "valid", "complete", "http_tls_verified",
               "tls_verified", "evidence", "findings", "scores", *PROVENANCE_KEYS}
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
    # Kelib chiqish (PROVENANCE_KEYS); None — noma'lum (sxema 0–2 hisobot).
    rules_version: str | None = None
    analyzer_version: str | None = None
    analyzed_at: str | None = None
    reanalyzed: bool | None = None

    @property
    def score(self):
        """Asosiy profil (sergak-v2) bo'yicha ball."""
        return self.scores[PRIMARY_PROFILE]

    @property
    def valid(self) -> bool:
        """Xato sahifasi (4xx/5xx) yoki (rules-v2.4) hujjatlashtirilgan WAF
        challenge sahifasi baholangan bo'lsa, natija saytning haqiqiy sozlamasini
        ifodalamasligi mumkin: statistikaga kiritilmaydi. Ballga ta'sir qilmaydi."""
        return self.invalid_reason is None

    @property
    def invalid_reason(self) -> str | None:
        """valid = False sababi (None — yaroqli)."""
        if self.evidence.status_code >= 400:
            return f"HTTP {self.evidence.status_code}"
        marker = self.evidence.challenge_marker()
        return f"challenge sahifasi ({marker})" if marker else None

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

    @property
    def has_active_content(self) -> bool:
        """Hisobotda aktiv faza mazmuni bor: sxema 5 bilan yoziladi."""
        return self.evidence.active is not None or any(
            f.phase != Phase.PASSIVE or f.probe_ids for f in self.findings)

    def to_dict(self) -> dict:
        """JSON uchun. valid, complete, http_tls_verified — hisoblanadigan xossalar,
        tahlilchi dalilni qayta baholamasdan guruhlay olishi uchun aniq yoziladi.
        Passiv hisobot — sxema 4, aktiv maydonlarsiz (avvalgidek bayt-bayt)."""
        return {
            "schema_version": (ACTIVE_SCHEMA_VERSION if self.has_active_content
                               else SCHEMA_VERSION),
            "engine_version": self.engine_version,
            "valid": self.valid,
            "complete": self.complete,
            "http_tls_verified": self.http_tls_verified,
            **{k: getattr(self, k) for k in PROVENANCE_KEYS},
            "evidence": self.evidence.to_dict(),
            "findings": [finding_to_dict(f) for f in self.findings],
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

        Kelib chiqish (PROVENANCE_KEYS): sxema 0–2 da None — bunday kalit
        faylda bo'lsa SchemaError (u sxemada yo'q edi, demak qo'lda qo'shilgan);
        sxema 3 da check_provenance qoidalari. Dalilning sxema 4 maydonlari
        (EVIDENCE_V4_KEYS) sxema 0–3 faylda null bo'lmasa — SchemaError.

        Yangiroq schema_version — UnsupportedSchema; noma'lum kalit — SchemaError.
        """
        version = d.get("schema_version", 0)
        if not isinstance(version, int) or version < 0:
            raise SchemaError(f"yaroqsiz schema_version: {version!r}")
        if version > MAX_SCHEMA_VERSION:
            raise UnsupportedSchema(
                f"hisobot sxemasi {version}, bu Sergak {__version__} faqat sxema "
                f"<= {MAX_SCHEMA_VERSION} ni o'qiydi: Sergak >= "
                f"{d.get('engine_version') or '(noma`lum)'} kerak")
        check_keys(d, REPORT_KEYS, "report")
        provenance = {k: d.get(k) for k in PROVENANCE_KEYS}
        if version < 3:
            extra = sorted(k for k in PROVENANCE_KEYS if k in d)
            if extra:
                raise SchemaError(f"report: sxema {version} da {extra} kalitlari bo'lmaydi")
        else:
            check_provenance(provenance, d.get("engine_version", ""))
        if version < 4:
            ev = d.get("evidence") or {}
            extra = sorted(k for k in EVIDENCE_V4_KEYS if ev.get(k) is not None)
            if extra:
                raise SchemaError(f"evidence: sxema {version} da {extra} kalitlari bo'lmaydi")
        if version < ACTIVE_SCHEMA_VERSION:
            if (d.get("evidence") or {}).get("active") is not None:
                raise SchemaError(f"evidence: sxema {version} da ['active'] kaliti bo'lmaydi")
        findings = []
        for i, f in enumerate(d.get("findings", [])):
            f = dict(f)
            measured = f.pop("measured", True)
            check_keys(f, field_names(Finding), f"findings[{i}]")
            if version < ACTIVE_SCHEMA_VERSION:
                extra = sorted(k for k in FINDING_V5_KEYS if k in f)
                if extra:
                    raise SchemaError(
                        f"findings[{i}]: sxema {version} da {extra} kalitlari bo'lmaydi")
            if "phase" in f:
                try:
                    f["phase"] = Phase(f["phase"])
                except ValueError:
                    raise SchemaError(
                        f"findings[{i}]: noma'lum phase: {f['phase']!r}") from None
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
            **provenance,
        )
        for flag, keys in DERIVED_FLAGS.items():
            actual = getattr(report, flag)
            for key in keys:
                if key in d and d[key] != actual:
                    log.warning("saqlangan %s=%r qayta hisoblangan qiymatdan farq qiladi "
                                "(%r): %s", key, d[key], actual, report.evidence.url)
        return report


def finding_to_dict(f: Finding) -> dict:
    """Topilma JSON'i. Aktiv faza maydonlari faqat standartdan farq qilganda
    yoziladi: passiv topilma avvalgi (sxema 4) ko'rinishida qoladi."""
    d = {**asdict(f), "status": f.status.value}
    if f.phase == Phase.PASSIVE:
        del d["phase"]
    else:
        d["phase"] = f.phase.value
    if not f.probe_ids:
        del d["probe_ids"]
    return d


def check_provenance(p: dict, engine_version: str) -> None:
    """Sxema 3 kelib chiqish maydonlari: hammasi null yoki hammasi to'g'ri turda."""
    if all(p[k] is None for k in PROVENANCE_KEYS):
        return
    missing = [k for k in PROVENANCE_KEYS if p[k] is None]
    if missing:
        raise SchemaError(f"report: kelib chiqish maydonlari qisman to'ldirilgan "
                          f"({missing} null): hammasi null yoki hammasi berilishi kerak")
    for k in ("rules_version", "analyzer_version", "analyzed_at"):
        if not isinstance(p[k], str) or not p[k]:
            raise SchemaError(f"report: {k} bo'sh bo'lmagan satr bo'lishi kerak: {p[k]!r}")
    if not isinstance(p["reanalyzed"], bool):
        raise SchemaError(f"report: reanalyzed bool bo'lishi kerak: {p['reanalyzed']!r}")
    if not p["reanalyzed"] and p["analyzer_version"] != engine_version:
        raise SchemaError(f"report: reanalyzed=false, lekin analyzer_version "
                          f"({p['analyzer_version']}) != engine_version ({engine_version})")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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
            rules_version=RULES_VERSION,
            analyzer_version=__version__,
            analyzed_at=evidence.collected_at or utc_now_iso(),
            reanalyzed=False,
        )

    def reanalyze(self, original: Report, *, at: str | None = None) -> Report:
        """Saqlangan dalilni joriy qoidalar bilan qayta baholaydi (tarmoqsiz).

        Dalil (collected_at ham) va engine_version — dalilni yig'gan dvigatel —
        asl hisobotdan o'zgarmay olinadi; analyzer_version, analyzed_at (at yoki
        hozir) va rules_version — qayta baholash, reanalyzed=True. Asl hisobot
        bilan status/q farqini findings_diff ko'rsatadi."""
        fresh = self.analyze(original.evidence)
        return replace(fresh, engine_version=original.engine_version,
                       analyzed_at=at or utc_now_iso(), reanalyzed=True)


    def scan(self, url: str, *, block_private: bool = True, vantage: str = "",
             allowed_ports=None, min_interval: float | None = None,
             network: dict | None = None) -> Report:
        """url — kiritilgan manzil (sxemasiz ham), evidence.requested_url ga yoziladi.
        Tuzilma (rules-v2.1, sergak.target, http.collect_site): asosiy o'lchov
        https://<host>/ (HTTPS'ga ulanib bo'lmasa — HTTP javobi), alohida HTTP
        tekshiruvi http://<host>/ faqat https_redirect uchun. Standart bo'lmagan
        port — kiritilgan manzildan bitta zanjir (lokal sinov stendi).

        allowed_ports: None — cheklovsiz (CLI standarti). To'plam berilsa,
        HTTP hop'lari (redirect ham) va AIA yuklash faqat shu portlarga;
        HTTP'da buzilish — PortPolicyViolation (skan to'xtaydi), AIA'da —
        so'rov yuborilmaydi va zanjir o'lchanmagan deb belgilanadi.

        min_interval: bir host'ga (va uning IP manzillariga) ketma-ket ulanishlar
        orasidagi minimal vaqt (None — standart 1.0 s; HTTP, TLS, AIA; DNS emas). network — chaqiruvchi
        qo'llagan boshqa tarmoq qiymatlari (masalan, batch pauza); qo'llangan
        qiymatlar evidence.toolchain["network"] ga yoziladi."""
        from urllib.parse import urlparse

        from sergak import target as targets
        from sergak.collectors import dnsrec, http, ratelimit, tls

        target = targets.parse(url)
        limiter = ratelimit.HostRateLimiter(
            ratelimit.DEFAULT_MIN_INTERVAL if min_interval is None else min_interval,
            resolver=ratelimit.resolve_ips)

        ports = None if allowed_ports is None else frozenset(allowed_ports)
        # HTTP kollektori majburiy: u ishlamasa, baholanadigan sahifa yo'q.
        net = dict(block_private=block_private, vantage=vantage, allowed_ports=ports,
                   limiter=limiter)
        if target.dual:
            evidence = http.collect_site(target.https_url, target.http_url, **net)
        else:
            evidence = http.collect(target.start_url, **net)
        evidence.requested_url = target.requested
        evidence.port_policy = None if ports is None else sorted(ports)
        host = urlparse(evidence.final_url).hostname or ""
        # Qo'shimcha kollektorlar skanni to'xtatmaydi: xato dalilga yoziladi,
        # tegishli check'lar o'lchanmagan deb belgilanadi.
        def collect_tls():
            if evidence.https_error:                # HTTPS'ga ulanib bo'lmadi — qayta urinilmaydi
                return {"skipped": "HTTPS'ga ulanib bo'lmadi: "
                                   f"{evidence.https_error['error']}"}, []
            return tls.collect(evidence.final_url, block_private=block_private,
                               allowed_ports=ports, limiter=limiter)
        for field_name, collect in (
            ("tls", collect_tls),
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


def findings_diff(old: Report, new: Report) -> list[tuple[str, str, str]]:
    """(check_id, eski, yangi) — status yoki q farq qilgan topilmalar.

    Ikkala tomon Report ko'rinishida solishtiriladi: eski JSON'dagi legacy
    qoidalar (measured=False -> not_measured) from_dict'da qo'llangan bo'ladi.
    Faqat bir tomonda bor topilma "—" bilan ko'rsatiladi."""
    def sq(r):
        return {f.check_id: f"{f.status.value} q={f.quality:g}" for f in r.findings}
    a, b = sq(old), sq(new)
    return [(cid, a.get(cid, "—"), b.get(cid, "—"))
            for cid in sorted(a.keys() | b.keys()) if a.get(cid) != b.get(cid)]
