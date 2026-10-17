"""Passiv HTTP kollektori.

Faqat GET yuboradi va faqat redirect'larni kuzatadi. Tashqaridan ixtiyoriy
yo'l, usul yoki payload qabul qilmaydi. Har bir hop'dan oldin manzil
SSRF himoyasidan o'tkaziladi va har bir so'rov dalilga yoziladi.

Sertifikat xatosi skanni to'xtatmaydi. Brauzerdagi kabi: foydalanuvchi
ogohlantirishni o'tkazib yuborsa, sahifa baribir yuklanadi va uning
header'lari qo'llanadi. Shuning uchun xato dalilga yoziladi va aynan shu hop
sertifikat tekshiruvisiz qayta so'raladi (yana netguard'dan o'tib). Istisno
host bo'yicha: keyingi hop boshqa host'ga o'tsa, u yana tekshiruv bilan
so'raladi. Faqat sertifikat xatosi qayta urinishga sabab bo'ladi; protokol
yoki ulanish xatosida ko'rsatiladigan sahifa yo'q va skan to'xtaydi.

Vaqtinchalik tarmoq xatosida (reset, timeout) har bir so'rov bir marta
takrorlanadi (collectors.retry); har bir urinish dalilga yoziladi.

Port siyosati (allowed_ports): None — cheklovsiz (CLI standarti, avvalgi
xatti-harakat). To'plam berilsa (masalan, veb worker {80, 443}), ruxsat
etilmagan portga hop (redirect ham) so'rov yuborilmasdan PortPolicyViolation
bilan skanni to'xtatadi.
"""
from __future__ import annotations

import ssl
from contextlib import ExitStack
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

from sergak import __version__
from sergak.collectors import netguard, retry
from sergak.collectors.ratelimit import HostRateLimiter
from sergak.evidence import Evidence, RequestLog

USER_AGENT = f"Sergak/{__version__} (passiv xavfsizlik auditi)"
MAX_REDIRECTS = 5
REDACTED = "<yashirildi>"


def redact(name: str, value: str) -> str:
    """Set-Cookie qiymatini yashiradi, faqat nomi va atributlari qoladi.
    Sessiya tokenlari dalil sifatida bazaga yozilmasligi kerak."""
    if name.lower() != "set-cookie":
        return value
    first, sep, rest = value.partition(";")
    return f"{first.split('=', 1)[0].strip()}={REDACTED}{sep}{rest}"


def _client(verify: bool, timeout: float):
    """Testlarda httpx.MockTransport bilan almashtiriladi."""
    import httpx
    return httpx.Client(follow_redirects=False, timeout=timeout, verify=verify,
                        headers={"User-Agent": USER_AGENT})


def cert_error(exc: BaseException) -> ssl.SSLCertVerificationError | None:
    """httpx xatosi sababi zanjirida sertifikat tekshiruvi xatosi bo'lsa — o'sha."""
    seen = set()
    while exc is not None and id(exc) not in seen:
        if isinstance(exc, ssl.SSLCertVerificationError):
            return exc
        seen.add(id(exc))
        exc = exc.__cause__ or exc.__context__
    return None


def collect(url: str, *, block_private: bool = True, timeout: float = 10.0,
            vantage: str = "", allowed_ports=None,
            limiter: HostRateLimiter | None = None) -> Evidence:
    """limiter — bir host'ga sur'at cheklovi (None: standart oraliq bilan yangisi)."""
    limiter = limiter or HostRateLimiter()
    import httpx

    chain: list[str] = []
    log: list[RequestLog] = []
    tls_errors: list[dict] = []
    current = url

    with ExitStack() as stack:
        client = stack.enter_context(_client(True, timeout))
        unverified = None
        for _ in range(MAX_REDIRECTS + 1):
            hop = current

            hop_host = urlsplit(hop).hostname or ""

            def guard():
                netguard.check_port(hop, allowed_ports)      # DNS'dan oldin, so'rovsiz
                if block_private:
                    netguard.check_url(hop)
                limiter.before(hop_host)

            def done():
                limiter.after(hop_host)
            err = None
            try:
                resp, record = retry.call(lambda: client.get(hop), log=log, before=guard,
                                          after=done, entry=lambda: RequestLog("GET", hop, None))
                hop_verified = True
            except httpx.ConnectError as e:
                err = cert_error(e)
                if err is None:
                    raise
            # Tekshiruvsiz qayta urinish except blokidan tashqarida: uning
            # xatolari sertifikat xatosini __context__ sifatida olmasligi uchun.
            if err is not None:
                tls_errors.append({"url": current, "code": err.verify_code,
                                   "error": err.verify_message or str(err)})
                if unverified is None:
                    unverified = stack.enter_context(_client(False, timeout))
                resp, record = retry.call(
                    lambda: unverified.get(hop), log=log, before=guard, after=done,
                    entry=lambda: RequestLog("GET", hop, None, verified=False))
                hop_verified = False
            record.status_code = resp.status_code
            chain.append(current)
            location = resp.headers.get("location")
            if resp.is_redirect and location:
                current = urljoin(current, location)
                continue
            break
        else:
            raise RuntimeError(f"redirect'lar soni {MAX_REDIRECTS} dan oshdi")

    return Evidence(
        url=url,
        final_url=current,
        status_code=resp.status_code,
        headers=[(k, redact(k, v)) for k, v in resp.headers.multi_items()],
        redirect_chain=chain,
        requests=log,
        http_tls_verified=hop_verified,
        tls_errors=tls_errors,
        vantage=vantage,
        collected_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
