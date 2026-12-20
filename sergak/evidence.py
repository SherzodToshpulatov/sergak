"""Dalil (evidence) — kollektorlar yig'gan xom ma'lumot.

Check'lar tarmoqqa chiqmaydi, faqat shu obyekt ustida ishlaydi. Dalil JSON
ko'rinishida saqlanadi, shuning uchun formula o'zgarsa, saytni qayta skan
qilmasdan eski dalilni qayta baholash mumkin.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields


class SchemaError(ValueError):
    """Saqlangan JSON joriy sxemaga mos emas (noma'lum kalit va h.k.)."""


def check_keys(d: dict, allowed, where: str) -> None:
    """Noma'lum kalitlarda qat'iy: jim tashlab yuborilmaydi."""
    unknown = sorted(set(d) - set(allowed))
    if unknown:
        raise SchemaError(f"{where}: noma'lum kalitlar {unknown}")


def field_names(cls) -> set[str]:
    return {f.name for f in fields(cls)}


# rules-v2.4: challenge sahifasining rasmiy belgilari (sarlavha -> qiymatlar).
# Cloudflare: developers.cloudflare.com/cloudflare-challenges/challenge-types/
#   challenge-pages/detect-response/ ("challenge is the only valid value").
# AWS WAF: docs.aws.amazon.com/waf/latest/developerguide/
#   waf-captcha-and-challenge-actions.html (challenge — 202, captcha — 405).
CHALLENGE_MARKERS = {
    "cf-mitigated": ("challenge",),
    "x-amzn-waf-action": ("challenge", "captcha"),
}


@dataclass
class RequestLog:
    """Yuborilgan har bir so'rov. Passivlikni isbotlash uchun saqlanadi."""
    method: str
    url: str
    status_code: int | None
    # False: sertifikat tekshiruvisiz yuborilgan (sertifikat xatosidan keyin).
    verified: bool = True
    # Urinish muvaffaqiyatsiz bo'lsa — xato turi (qayta urinishlar ham yoziladi).
    error: str | None = None
    # rules-v2.4: True — server RFC 5746'ni qo'llamagani uchun mijoz tomonidagi
    # OP_LEGACY_SERVER_CONNECT bilan qayta urinish. False bo'lsa JSON'ga
    # yozilmaydi (avvalgi hisobotlar bayt-bayt o'zgarmaydi).
    tls_legacy: bool = False


@dataclass
class ActiveEvidence:
    """Aktiv faza dalili (sergak-active plagini to'ldiradi). Hozircha faqat
    interfeys: maydonlarning ichki tuzilmasi aktiv bosqichlarda belgilanadi.
    Passiv skanda Evidence.active = None va JSON'ga umuman yozilmaydi."""
    # Ruxsat etilgan chegara (aniq host'lar va h.k.). None — to'ldirilmagan.
    scope: dict | None = None
    # Yuborilgan probe'lar jurnali. Har bir yozuvning "id" si so'rovlar
    # jurnalidagi yozuv id'si bilan bir xil; Finding.probe_ids shunga havola qiladi.
    probes: list[dict] = field(default_factory=list)
    # So'rovlar budjeti (limit, sarflangan). None — to'ldirilmagan.
    budget: dict | None = None


@dataclass
class Evidence:
    url: str
    final_url: str
    status_code: int
    # Header'lar ro'yxat ko'rinishida: bir header bir necha marta kelishi
    # mumkin, va bu o'zi noto'g'ri konfiguratsiya belgisi bo'lishi mumkin.
    headers: list[tuple[str, str]]
    redirect_chain: list[str] = field(default_factory=list)
    requests: list[RequestLog] = field(default_factory=list)
    vantage: str = ""          # skan qayerdan bajarilgani (IP yoki joy nomi)
    collected_at: str = ""     # ISO 8601
    # HTTP kollektorining sertifikat tekshiruvi. False: baholanayotgan
    # yakuniy javob sertifikat tekshiruvisiz olingan (tekshiruvli urinish
    # sertifikat xatosi bilan tugagan). Bunday skan yaroqli, lekin tahlilda
    # alohida guruh. TLS kollektorining natijasi esa tls["verified"] da.
    # Eski JSON'dagi "tls_verified" kaliti yuklashda shu maydonga o'tadi.
    http_tls_verified: bool = True
    # Redirect zanjiridagi har bir sertifikat xatosi: {"url", "code", "error"}.
    tls_errors: list[dict] = field(default_factory=list)
    # Qo'shimcha kollektorlar natijasi (JSON bilan mos dict). None — kollektor
    # ishga tushirilmagan (masalan, eski dalil): tegishli check'lar o'lchanmaydi.
    tls: dict | None = None
    dns: dict | None = None
    # Skan bajarilgan dasturiy ta'minot versiyalari (takrorlanuvchanlik uchun):
    # sergak, publicsuffixlist (PSL nusxasi), certifi (ishonch ombori),
    # dnspython, cryptography, httpx. None — eski dalil.
    toolchain: dict | None = None
    # Qo'llangan port siyosati (ruxsat etilgan portlar, saralangan).
    # None — cheklovsiz (CLI standarti). Sxema 2 dan; sxema 0/1 fayllarda yo'q.
    port_policy: list[int] | None = None
    # Kiritilgan asl manzil (sergak.target). Sxema 4 dan; eski fayllarda None.
    requested_url: str | None = None
    # rules-v2.1: alohida HTTP tekshiruvi (http://<host>/, faqat https_redirect
    # uchun): {"url", "result", "chain", "status_code", "error"} (+ "from_main_chain":
    # True — natija asosiy zanjirdan, qayta so'ralmagan); result —
    # redirect_https | content | refused | timeout | host_unreachable (v2.2) | error.
    # None — tekshiruv
    # o'tkazilmagan (eski dalil yoki standart bo'lmagan port). Sxema 4 dan.
    http_probe: dict | None = None
    # rules-v2.1: HTTPS'ga ulanib bo'lmagan (asosiy o'lchov HTTP javobidan):
    # {"url", "result": refused | timeout | tls_error, "error"}. None — HTTPS
    # ishlagan yoki eski dalil. Sxema 4 dan.
    https_error: dict | None = None
    # Aktiv faza dalili. None — passiv skan: to_dict() kalitni yozmaydi, shuning
    # uchun passiv hisobotlar o'zgarmaydi (sxema 4). Sxema 5 dan.
    active: ActiveEvidence | None = None

    def header_values(self, name: str) -> list[str]:
        """Berilgan header'ning barcha qiymatlari (registrga sezgir emas)."""
        n = name.lower()
        return [v for k, v in self.headers if k.lower() == n]

    def to_dict(self) -> dict:
        d = asdict(self)
        if self.active is None:
            del d["active"]
        for r in d["requests"]:
            if not r["tls_legacy"]:
                del r["tls_legacy"]
        return d

    def challenge_marker(self) -> str | None:
        """rules-v2.4: javob WAF/bot challenge sahifasi ekanini bildiruvchi rasmiy
        hujjatlashtirilgan sarlavha (Cloudflare "cf-mitigated: challenge"; AWS WAF
        "x-amzn-waf-action: challenge|captcha"). Topilsa — "header: qiymat"."""
        for name, values in CHALLENGE_MARKERS.items():
            for v in self.header_values(name):
                if v.strip().lower() in values:
                    return f"{name}: {v.strip()}"
        return None

    @classmethod
    def from_dict(cls, d: dict) -> "Evidence":
        d = dict(d)
        if "tls_verified" in d:                     # eski nom (v0.1, rename'dan oldin)
            d.setdefault("http_tls_verified", d["tls_verified"])
            del d["tls_verified"]
        check_keys(d, field_names(cls), "evidence")
        for i, r in enumerate(d.get("requests", [])):
            check_keys(r, field_names(RequestLog), f"evidence.requests[{i}]")
        d["headers"] = [tuple(h) for h in d.get("headers", [])]
        d["requests"] = [RequestLog(**r) for r in d.get("requests", [])]
        active = d.get("active")
        if active is not None:
            if not isinstance(active, dict):
                raise SchemaError(f"evidence.active: obyekt bo'lishi kerak: {active!r}")
            check_keys(active, field_names(ActiveEvidence), "evidence.active")
            d["active"] = ActiveEvidence(**active)
        return cls(**d)
