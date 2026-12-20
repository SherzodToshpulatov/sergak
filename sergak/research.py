"""Research hovuzi: dissertatsiya statistikasi uchun skan natijalari.

Har bir yozuv — bitta skan, JSON Lines formatida (bir qatorda bitta JSON).
Hovuzga faqat skan joyi (vantage) ko'rsatilgan natija yoziladi: natijalar
skan qayerdan bajarilganiga bog'liq (DNS resolver, TLS oraliq proksi,
mintaqaviy CDN), shuning uchun joyi noma'lum skanni boshqalari bilan
taqqoslab bo'lmaydi.

To'liq bo'lmagan skan (Report.complete = False — kamida bitta nazorat
o'lchash xatosi sababli NOT_MEASURED) yozilmaydi: o'lchash xatosi
statistikaga xavfsizlik holati sifatida kirmasligi kerak.

Xato sahifasi (valid=False) va sertifikat xatosi bor skan (http_tls_verified=
False) esa yoziladi, lekin belgisi bilan: tahlilda ular alohida guruh.

Canary tekshiruvi: research skani oldidan ma'lum yaroqli saytlarga (sergak.toml,
[research] canaries) tekshiruvli TLS ulanishi qilinadi. Birortasi tasdiqlanmasa
(yoki issuer'da TLS inspeksiya mahsuloti bo'lsa), skan joyidagi tarmoq TLS'ni
buzmoqda (proksi, antivirus, filtr) — natijalar saytni emas, tarmoqni
ifodalaydi, shuning uchun research skani boshlanmaydi. Natija hovuz yozuviga
qo'shiladi.

Urinishlar jurnali (attempts.jsonl): research rejimidagi HAR BIR urinish —
muvaffaqiyatli, to'liq bo'lmagan yoki xato bilan tugagan — alohida yoziladi.
Hovuz faqat to'liq natijalarni saqlaydi; jurnal esa nimalar tushib qolganini
ko'rsatadi (tanlanma siljishini tahlil qilish uchun). Skan boshlanmasdan
rad etilgan buyruq (vantage yo'q, konfiguratsiya xatosi) urinish hisoblanmaydi.
"""
from __future__ import annotations

import json
import random
import time
from datetime import datetime, timezone
from pathlib import Path

from sergak.scoring import PRIMARY_PROFILE, PROFILES

DEFAULT_POOL = Path("research") / "pool.jsonl"
DEFAULT_ATTEMPTS = Path("research") / "attempts.jsonl"

# Urinish natijalari
COMPLETE, INCOMPLETE, FAILED = "complete", "incomplete", "failed"


class ResearchPoolError(ValueError):
    pass


class IncompleteReport(ResearchPoolError):
    pass


class CanaryFailed(Exception):
    pass


def probe(host: str) -> dict:
    """Bitta canary: tekshiruvli TLS ulanishi (TLS kollektori orqali).
    Testlarda almashtiriladi."""
    from sergak.collectors import tls
    data, _ = tls.collect(f"https://{host}/", block_private=True)
    reason = None
    if data.get("error") or data.get("handshake_error"):
        reason = data.get("error") or data.get("handshake_error")
    elif not data.get("verified"):
        reason = f"sertifikat tasdiqlanmadi: {data.get('verify_error')}"
    elif data.get("interception_suspected"):
        reason = "issuer TLS inspeksiya mahsulotiga o'xshaydi"
    return {"host": host, "ok": reason is None, "reason": reason,
            "issuer": data.get("issuer"), "verified": data.get("verified")}


def check_canaries(hosts) -> list[dict]:
    return [probe(h) for h in hosts]


def require_vantage(vantage: str | None) -> str:
    v = (vantage or "").strip()
    if not v:
        raise ResearchPoolError(
            "research rejimida skan joyi (--vantage) majburiy: joyi noma'lum "
            "skan research hovuziga yozilmaydi")
    return v


def normalize_sector(sector: str | None) -> str | None:
    """Sektor nomi (ixtiyoriy): bo'sh bo'lsa None."""
    s = (sector or "").strip()
    return s or None


def append(report, pool: str | Path = DEFAULT_POOL, canaries: list[dict] | None = None,
           sector: str | None = None) -> dict:
    """Report'ni hovuzga qo'shadi va yozilgan yozuvni qaytaradi."""
    ev = report.evidence
    require_vantage(ev.vantage)
    if not report.complete:
        ids = ", ".join(f.check_id for f in report.not_measured)
        raise IncompleteReport(f"skan to'liq emas (o'lchanmadi: {ids}): research "
                               "hovuziga yozilmadi — skanni qayta bajaring")
    entry = {
        "vantage": ev.vantage.strip(),
        "sector": normalize_sector(sector),
        "url": ev.url,
        "collected_at": ev.collected_at,
        "engine_version": report.engine_version,
        "valid": report.valid,
        "http_tls_verified": report.http_tls_verified,
        "profiles": list(PROFILES),
        "primary_profile": PRIMARY_PROFILE,
        "canaries": canaries,
        "report": report.to_dict(),
    }
    _write_line(pool, entry)
    return entry


def _write_line(path: str | Path, entry: dict) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")


def record_attempt(path: str | Path, *, url: str, vantage: str, result: str,
                   stage: str | None = None, report=None, error: BaseException | None = None,
                   canaries: list[dict] | None = None, sector: str | None = None) -> dict:
    """Bitta research urinishini jurnalga yozadi.

    result: complete | incomplete | failed. stage — failed bo'lsa qayerda:
    canary | scan | pool. report bo'lsa not_measured ro'yxati undan olinadi.
    """
    from sergak import __version__
    from sergak.collectors.http import redact_url as _redact_url
    if result not in (COMPLETE, INCOMPLETE, FAILED):
        raise ValueError(f"noma'lum natija: {result}")
    not_measured = [f.check_id for f in report.not_measured] if report is not None else []
    entry = {
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "url": url,
        "vantage": (vantage or "").strip(),
        "sector": normalize_sector(sector),
        "result": result,
        "stage": stage,
        "not_measured": not_measured,
        "not_measured_reasons": {f.check_id: (f.issues[0] if f.issues else "")
                                 for f in report.not_measured} if report is not None else {},
        "error_type": type(error).__name__ if error is not None else None,
        "error_message": _redact_url(str(error)) if error is not None else None,
        "engine_version": __version__,
        "canaries": canaries,
    }
    _write_line(path, entry)
    return entry


_rng = random.Random()          # testlarda almashtiriladi


def batch_pause(attempts: str | Path, pause: float, jitter: float, *, now=None) -> float:
    """Research skanlari orasidagi pauza (alohida CLI chaqiruvlari orasida ham).

    Oxirgi urinish (attempts.jsonl oxirgi qatori, "time") dan beri pause +
    tasodifiy [0, jitter] s o'tmagan bo'lsa — qolganini kutadi. Kutilgan
    vaqtni qaytaradi. Jitter faqat qo'shiladi: pauza hech qachon qisqarmaydi.
    """
    from sergak.collectors import ratelimit
    path = Path(attempts)
    if pause <= 0 or not path.exists():
        return 0.0
    lines = [x for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
    if not lines:
        return 0.0
    try:
        last = datetime.fromisoformat(json.loads(lines[-1])["time"]).timestamp()
    except (ValueError, KeyError, TypeError):
        return 0.0
    elapsed = (now if now is not None else time.time()) - last
    needed = pause + _rng.uniform(0, jitter) if jitter > 0 else pause
    wait = max(0.0, needed - elapsed)
    if wait > 0:
        ratelimit.DEFAULT_CLOCK.sleep(wait)
    return round(wait, 3)
