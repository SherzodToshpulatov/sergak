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

Skan tuzilmasi (rules-v2.1, collect_site): asosiy o'lchov https://<host>/
(header, cookie, TLS, HSTS shu javobdan); alohida HTTP tekshiruvi http://<host>/
faqat https_redirect uchun (evidence.http_probe). HTTPS'ga ulanib bo'lmasa,
asosiy o'lchov HTTP javobidan (evidence.https_error).

Port siyosati (allowed_ports): None — cheklovsiz (CLI standarti, avvalgi
xatti-harakat). To'plam berilsa (masalan, veb worker {80, 443}), ruxsat
etilmagan portga hop (redirect ham) so'rov yuborilmasdan PortPolicyViolation
bilan skanni to'xtatadi.
"""
from __future__ import annotations

import ssl
from contextlib import ExitStack
from dataclasses import dataclass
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


def unreachable_reason(exc: BaseException) -> str | None:
    """Xizmat javob bermadi: "refused" (ulanish rad etildi) yoki "timeout" (qayta
    urinishdan keyin ham). Boshqa xato (reset, DNS, protokol) — None."""
    import httpx
    chain = list(retry._chain(exc))
    if any(isinstance(e, ConnectionRefusedError) for e in chain):
        return "refused"
    if any(isinstance(e, (TimeoutError, httpx.TimeoutException)) for e in chain):
        return "timeout"
    return None


def https_unavailable_reason(exc: BaseException) -> str | None:
    """HTTPS'ga ulanib bo'lmadi: rad etildi, timeout yoki TLS handshake xatosi
    (sertifikat xatosi emas — u tekshiruvsiz o'qiladi). Boshqa xato — None."""
    reason = unreachable_reason(exc)
    if reason is not None:
        return reason
    chain = list(retry._chain(exc))
    if any(isinstance(e, ssl.SSLCertVerificationError) for e in chain):
        return None
    if any(isinstance(e, ssl.SSLError) for e in chain):
        return "tls_error"
    return None


@dataclass
class _RedirectToHttps:
    """HTTP tekshiruvi https:// manzilga yo'naltirishni ko'rdi va to'xtadi."""
    location: str


def collect(url: str, *, block_private: bool = True, timeout: float = 10.0,
            vantage: str = "", allowed_ports=None,
            limiter: HostRateLimiter | None = None) -> Evidence:
    """url dan bitta zanjir (standart bo'lmagan port, masalan lokal sinov stendi).
    limiter — bir host'ga sur'at cheklovi (None: standart oraliq bilan yangisi)."""
    limiter = limiter or HostRateLimiter()
    return _follow(url, [], [], block_private, timeout, vantage, allowed_ports, limiter)


def collect_site(https_url: str, http_url: str, *, block_private: bool = True,
                 timeout: float = 10.0, vantage: str = "", allowed_ports=None,
                 limiter: HostRateLimiter | None = None) -> Evidence:
    """rules-v2.1 tuzilmasi: asosiy o'lchov https://<host>/ zanjiri, alohida HTTP
    tekshiruvi http://<host>/ (faqat https_redirect uchun). Ikkalasining so'rovlari
    bitta evidence.requests da, sur'at cheklovi ikkalasiga ham qo'llanadi.

    HTTP tekshiruvi https:// manzilga yo'naltirishni ko'rgach to'xtaydi (u manzil
    asosiy zanjirda o'lchangan) — odatda bitta qo'shimcha so'rov. Natija
    evidence.http_probe: {url, result, chain, status_code, error}, result:
    redirect_https | content | refused | timeout | error.

    HTTPS'ga ulanib bo'lmasa (rad etildi, timeout, TLS handshake xatosi; sertifikat
    xatosi emas): asosiy o'lchov HTTP javobidan, evidence.https_error = {url,
    result, error}. HTTP ham kontent bermasa — skan xato bilan to'xtaydi."""
    limiter = limiter or HostRateLimiter()
    import httpx

    log: list[RequestLog] = []
    https_error = None
    try:
        evidence = _follow(https_url, [], log, block_private, timeout, vantage,
                           allowed_ports, limiter)
    except httpx.TransportError as e:
        reason = https_unavailable_reason(e)
        if reason is None:
            raise
        https_error = {"url": https_url, "result": reason, "error": retry.describe(e)}
        evidence = None

    chain: list[str] = []
    probe = {"url": http_url, "result": None, "chain": chain, "status_code": None, "error": None}
    try:
        got = _follow(http_url, chain, log, block_private, timeout, vantage, allowed_ports,
                      limiter, stop_on_https=True)
    except netguard.BlockedTarget:
        raise                                      # SSRF va port siyosati — skan to'xtaydi
    except Exception as e:  # noqa: BLE001  HTTP tekshiruvi asosiy o'lchovni to'xtatmaydi
        got = None
        probe["error"] = retry.describe(e)
        probe["result"] = (unreachable_reason(e) if not chain else None) or "error"
        if evidence is None:
            raise RuntimeError(f"sayt javob bermadi: HTTPS ({https_error['result']}: "
                               f"{https_error['error']}), HTTP ({probe['error']})") from e
    if isinstance(got, _RedirectToHttps):
        probe["result"] = "redirect_https"
        chain.append(got.location)
        if evidence is None:
            raise RuntimeError(f"HTTPS ishlamaydi ({https_error['result']}: "
                               f"{https_error['error']}), HTTP esa {got.location} ga "
                               "yo'naltiradi: baholanadigan sahifa yo'q")
    elif got is not None:
        probe["result"], probe["status_code"] = "content", got.status_code
        if evidence is None:
            evidence = got                         # HTTPS yo'q: asosiy o'lchov HTTP javobidan
    evidence.requests = log
    evidence.http_probe = probe
    evidence.https_error = https_error
    return evidence


def _follow(url: str, chain: list[str], log: list[RequestLog], block_private: bool,
            timeout: float, vantage: str, allowed_ports,
            limiter: HostRateLimiter, *, stop_on_https: bool = False):
    """url dan redirect'larni kuzatadi. chain va log chaqiruvchiniki: xato bo'lsa,
    shu paytgacha bajarilgan hop'lar va urinishlar ularda qoladi. stop_on_https:
    https:// manzilga redirect so'ralmaydi — _RedirectToHttps qaytadi."""
    import httpx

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
                if stop_on_https and urlsplit(current).scheme == "https":
                    return _RedirectToHttps(current)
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
