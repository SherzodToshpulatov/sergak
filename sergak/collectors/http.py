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

Istisno (rules-v2.4): server RFC 5746 xavfsiz qayta kelishuvini qo'llamaydi
(OpenSSL 3: "unsafe legacy renegotiation disabled"). Firefox (NSS,
security.ssl.require_safe_negotiation = false) va Chromium (BoringSSL,
SSL_OP_LEGACY_SERVER_CONNECT) bunday serverga ulanadi va sahifani ko'rsatadi.
Shuning uchun faqat shu xatoda shu hop bir marta mijoz tomonidagi
ssl.OP_LEGACY_SERVER_CONNECT bilan qayta so'raladi; urinish
RequestLog.tls_legacy = True bilan yoziladi, kamchilik tls_protocol'da.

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

import errno
import re
import socket
import ssl
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

from sergak import __version__
from sergak.collectors import netguard, retry
from sergak.collectors.ratelimit import HostRateLimiter
from sergak.collectors.tls import LEGACY_REASON, LEGACY_SERVER_CONNECT
from sergak.evidence import Evidence, RequestLog

# Sayt egasi uchun identifikatsiya: vosita tavsifi va opt-out (/scanner) hamda aloqa
# manzili. Faqat tanishtiradi — o'lchovga ta'sir qilmaydi (DECISIONS 102).
USER_AGENT = (f"Sergak/{__version__} (+https://sergak.dev/scanner; contact@sergak.dev; "
              f"passive security research)")
MAX_REDIRECTS = 5
REDACTED = "<yashirildi>"


# Saqlanadigan dalildan sessiya/token qiymatlari olib tashlanadi (DECISIONS 105;
# studies/uz100/sampling.md §13, 2026-12-20). Faqat saqlanadigan nusxa: keyingi so'rov
# va baholash uchun ahamiyatli qismlar (sxema, host, port, xavfsizlik sarlavhalari) o'zgarmaydi.
# Nomi token yoki sessiyaga o'xshagan javob sarlavhasi (X-CSRF-Token, X-XSRF-Token,
# X-Session-Id, X-Api-Key ...) — qiymati butunlay yashiriladi. Hech bir tekshiruv
# o'qiydigan sarlavha bu shablonga tushmaydi (test qotiradi).
SENSITIVE_HEADER = re.compile(r"csrf|xsrf|token|session|secret|api[-_]?key", re.IGNORECASE)
# URL saqlaydigan sarlavhalar: ulardagi sessiya parametrlari yashiriladi.
URL_HEADERS = frozenset({"location", "content-location", "refresh"})
# URL'dagi sessiya/token parametrlari: yo'l parametri (;jsessionid=), so'rov (?sid=, &token=)
# va fragment (#access_token=); ASP.NET cookie'siz sessiyasi /(S(...))/.
_SESSION_PARAM = re.compile(
    r"([;?&#](?:jsessionid|phpsessid|aspsessionid\w*|sessionid|session_id|session|sid|token|"
    r"access_token|auth_token|id_token|csrf_token|_csrf|xsrf_token|ticket)=)[^&;#?\s]*",
    re.IGNORECASE)
_ASPNET_COOKIELESS = re.compile(r"\(([A-Z])\([^()/]*\)\)")


def redact_url(url: str) -> str:
    """URL (yoki URL'li matn) dagi sessiya/token parametr qiymatlari -> <yashirildi>;
    parametr nomi, sxema, host va yo'l qoladi."""
    url = _SESSION_PARAM.sub(lambda m: m.group(1) + REDACTED, url)
    return _ASPNET_COOKIELESS.sub(lambda m: f"({m.group(1)}({REDACTED}))", url)


def redact(name: str, value: str) -> str:
    """Saqlanadigan javob sarlavhasi qiymati. Set-Cookie: faqat nomi va atributlari
    qoladi; token/sessiya nomli sarlavha: qiymat yashiriladi; Location va boshqa URL
    sarlavhalari: sessiya parametrlari yashiriladi. Qolganlari o'zgarmaydi."""
    n = name.lower()
    if n == "set-cookie":
        first, sep, rest = value.partition(";")
        return f"{first.split('=', 1)[0].strip()}={REDACTED}{sep}{rest}"
    if n in URL_HEADERS:
        return redact_url(value)
    if SENSITIVE_HEADER.search(n):
        return REDACTED
    return value


def _redact_opt(text):
    return redact_url(text) if isinstance(text, str) else text


def redact_evidence(ev: Evidence) -> Evidence:
    """Saqlanadigan dalildagi barcha URL va xato matnlaridagi sessiya parametrlari.
    Kollektor chiqishida bir marta: zanjir ichidagi taqqoslashlar (http_url zanjirda bormi,
    oxirgi hop'ning TLS xatosi) bir xil yashirilgan qiymatlar bilan izchil qoladi."""
    ev.url, ev.final_url = redact_url(ev.url), redact_url(ev.final_url)
    ev.redirect_chain = [redact_url(u) for u in ev.redirect_chain]
    for r in ev.requests:
        r.url, r.error = redact_url(r.url), _redact_opt(r.error)
    for d in [*ev.tls_errors, *(x for x in (ev.http_probe, ev.https_error) if x)]:
        for k in ("url", "error"):
            if k in d:
                d[k] = _redact_opt(d[k])
        if isinstance(d.get("chain"), list):
            d["chain"] = [redact_url(u) for u in d["chain"]]
    return ev


def _pick_connect_error(errors: list[BaseException]) -> BaseException:
    """Bir nechta manzil xatosidan eng mazmunlisi: rad etildi (server javob berdi)
    > timeout > host unreachable > boshqasi. ENETUNREACH (vantage'da shu manzil
    oilasi yo'q, masalan IPv6) — saytning javobi emas, faqat boshqa xato bo'lmasa."""
    for match in (lambda e: isinstance(e, ConnectionRefusedError),
                  lambda e: isinstance(e, TimeoutError),
                  lambda e: _is_errno(e, errno.EHOSTUNREACH),
                  lambda e: not _is_errno(e, errno.ENETUNREACH)):
        for e in errors:
            if match(e):
                return e
    return errors[-1]


def _connect_all(host: str, port: int, timeout, source_address=None) -> socket.socket:
    """socket.create_connection bilan bir xil: getaddrinfo tartibida har bir manzilga
    ulanadi va birinchi muvaffaqiyatlisini qaytaradi (yuboriladigan paketlar bir
    xil). Farqi — hammasi muvaffaqiyatsiz bo'lsa faqat oxirgi xatoni emas, har bir
    manzil xatosini retry.AddressErrors da ko'taradi (barcha Python versiyalarida)."""
    errors: list[OSError] = []
    for family, kind, proto, _, address in socket.getaddrinfo(host, port, 0,
                                                              socket.SOCK_STREAM):
        sock = None
        try:
            sock = socket.socket(family, kind, proto)
            sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(address)
            return sock
        except OSError as e:
            errors.append(e)
            if sock is not None:
                sock.close()
    if not errors:
        raise OSError(f"getaddrinfo {host} uchun manzil qaytarmadi")
    text = "; ".join(f"{type(e).__name__}: {e}" for e in errors)
    raise retry.AddressErrors(f"{host}:{port} — {text}", errors)


def _address_errors_backend():
    """httpcore backend'i: _connect_all bilan ulanadi (create_connection kabi, paketlar
    bir xil), lekin har bir manzil xatosini yig'adi. Aks holda dual-stack saytda
    IPv6'siz tarmoqdan IPv4'ning "rad etildi"/timeout javobi IPv6'ning "Network is
    unreachable" xatosi ostida yo'qolardi va HTTP tekshiruvi "o'lchanmadi" bo'lardi."""
    import httpcore
    from httpcore._backends.sync import SyncStream

    class AddressErrorsBackend(httpcore.SyncBackend):
        def connect_tcp(self, host, port, timeout=None, local_address=None,
                        socket_options=None):
            source = None if local_address is None else (local_address, 0)
            try:
                sock = _connect_all(host, port, timeout, source)
            except retry.AddressErrors as group:
                picked = _pick_connect_error(list(group.exceptions))
                kind = (httpcore.ConnectTimeout if isinstance(picked, TimeoutError)
                        else httpcore.ConnectError)
                raise kind(str(group)) from picked
            except TimeoutError as e:
                raise httpcore.ConnectTimeout(str(e)) from e
            except OSError as e:                   # masalan, DNS (gaierror)
                raise httpcore.ConnectError(str(e)) from e
            for option in socket_options or []:
                sock.setsockopt(*option)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return SyncStream(sock)

    return AddressErrorsBackend()


def legacy_ssl_context(verify: bool) -> ssl.SSLContext:
    """RFC 5746'siz serverga ulanish uchun kontekst (rules-v2.4): httpx'ning odatiy
    konteksti (certifi) + OP_LEGACY_SERVER_CONNECT. Faqat ulanishga ruxsat beradi,
    sertifikat tekshiruvi o'zgarmaydi."""
    import httpx
    ctx = httpx.create_ssl_context(verify=verify)
    ctx.options |= LEGACY_SERVER_CONNECT
    return ctx


def _client(verify: bool, timeout: float, legacy: bool = False):
    """Testlarda httpx.MockTransport bilan almashtiriladi. legacy=True — faqat
    RFC 5746'siz server uchun qayta urinishda (legacy_renegotiation_error)."""
    import httpx
    client = httpx.Client(follow_redirects=False, timeout=timeout,
                          verify=legacy_ssl_context(verify) if legacy else verify,
                          headers={"User-Agent": USER_AGENT})
    # Manzil xatolarini yig'ish (_connect_all). httpcore'ning ichki atributi:
    # versiya o'zgarsa tests/test_target.py::test_client_uses_address_errors_backend yiqiladi.
    pool = getattr(client._transport, "_pool", None)
    if hasattr(pool, "_network_backend"):
        pool._network_backend = _address_errors_backend()
    return client


def cert_error(exc: BaseException) -> ssl.SSLCertVerificationError | None:
    """httpx xatosi sababi zanjirida sertifikat tekshiruvi xatosi bo'lsa — o'sha."""
    seen = set()
    while exc is not None and id(exc) not in seen:
        if isinstance(exc, ssl.SSLCertVerificationError):
            return exc
        seen.add(id(exc))
        exc = exc.__cause__ or exc.__context__
    return None


def legacy_renegotiation_error(exc: BaseException) -> bool:
    """Xato zanjirida OpenSSL "unsafe legacy renegotiation disabled" bormi:
    server RFC 5746 (renegotiation_info) ni qo'llamaydi (rules-v2.4)."""
    for e in retry._chain(exc):
        if isinstance(e, ssl.SSLError) and (
                getattr(e, "reason", None) == LEGACY_REASON
                or "unsafe legacy renegotiation" in str(e).lower()):
            return True
    return False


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


def _is_errno(exc: BaseException, code: int) -> bool:
    return isinstance(exc, OSError) and exc.errno == code


def host_unreachable(exc: BaseException) -> bool:
    """Zanjirda EHOSTUNREACH ("No route to host": ICMP host unreachable) bormi."""
    return any(_is_errno(e, errno.EHOSTUNREACH) for e in retry._chain(exc))


def probe_reason(exc: BaseException) -> str | None:
    """HTTP tekshiruvi (http://<host>/) javob bermagan holat: "refused", "timeout"
    yoki (rules-v2.2) "host_unreachable". ENETUNREACH — vantage'da shu manzil
    oilasi (masalan, IPv6) yo'q: sayt haqida hech narsa demaydi, e'tiborga
    olinmaydi; xulosa boshqa oila bo'yicha. Boshqa xato — None (o'lchanmadi)."""
    reason = unreachable_reason(exc)
    if reason is not None:
        return reason
    return "host_unreachable" if host_unreachable(exc) else None


def _probe_transient(exc: BaseException) -> bool:
    """HTTP tekshiruvida host unreachable ham bir marta qayta urinadi (rules-v2.2)."""
    return retry.is_transient(exc) or host_unreachable(exc)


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
    return redact_evidence(
        _follow(url, [], [], block_private, timeout, vantage, allowed_ports, limiter))


def collect_site(https_url: str, http_url: str, *, block_private: bool = True,
                 timeout: float = 10.0, vantage: str = "", allowed_ports=None,
                 limiter: HostRateLimiter | None = None) -> Evidence:
    """rules-v2.1 tuzilmasi: asosiy o'lchov https://<host>/ zanjiri, alohida HTTP
    tekshiruvi http://<host>/ (faqat https_redirect uchun). Ikkalasining so'rovlari
    bitta evidence.requests da, sur'at cheklovi ikkalasiga ham qo'llanadi.

    HTTP tekshiruvi https:// manzilga yo'naltirishni ko'rgach to'xtaydi (u manzil
    asosiy zanjirda o'lchangan) — odatda bitta qo'shimcha so'rov. Natija
    evidence.http_probe: {url, result, chain, status_code, error}, result:
    redirect_https | content | refused | timeout | host_unreachable | error. Asosiy zanjir
    http://<host>/ ni allaqachon so'ragan bo'lsa — natija undan (from_main_chain).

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
    if evidence is not None and http_url in evidence.redirect_chain:
        # Asosiy zanjir http://<host>/ ni allaqachon so'ragan (masalan, HTTPS'dan
        # HTTP'ga yo'naltirish) — qayta so'ralmaydi, natija zanjirning o'zidan.
        tail = evidence.redirect_chain[evidence.redirect_chain.index(http_url):]
        to_https = next((u for u in tail if urlsplit(u).scheme == "https"), None)
        if to_https:
            chain.extend(tail[:tail.index(to_https) + 1])
            probe["result"] = "redirect_https"
        else:
            chain.extend(tail)
            probe["result"], probe["status_code"] = "content", evidence.status_code
        probe["from_main_chain"] = True
        evidence.requests, evidence.http_probe, evidence.https_error = log, probe, None
        return redact_evidence(evidence)
    try:
        got = _follow(http_url, chain, log, block_private, timeout, vantage, allowed_ports,
                      limiter, stop_on_https=True, transient=_probe_transient)
    except netguard.BlockedTarget:
        raise                                      # SSRF va port siyosati — skan to'xtaydi
    except Exception as e:  # noqa: BLE001  HTTP tekshiruvi asosiy o'lchovni to'xtatmaydi
        got = None
        probe["error"] = retry.describe(e)
        probe["result"] = (probe_reason(e) if not chain else None) or "error"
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
    return redact_evidence(evidence)


def _follow(url: str, chain: list[str], log: list[RequestLog], block_private: bool,
            timeout: float, vantage: str, allowed_ports,
            limiter: HostRateLimiter, *, stop_on_https: bool = False, transient=None):
    """url dan redirect'larni kuzatadi. chain va log chaqiruvchiniki: xato bo'lsa,
    shu paytgacha bajarilgan hop'lar va urinishlar ularda qoladi. stop_on_https:
    https:// manzilga redirect so'ralmaydi — _RedirectToHttps qaytadi."""
    import httpx

    tls_errors: list[dict] = []
    current = url

    with ExitStack() as stack:
        clients: dict = {}

        def client_for(verify: bool, legacy: bool):
            if (verify, legacy) not in clients:
                clients[verify, legacy] = stack.enter_context(
                    _client(verify, timeout, legacy=True) if legacy else _client(verify, timeout))
            return clients[verify, legacy]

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

            def get(verify: bool, legacy: bool):
                return retry.call(lambda: client_for(verify, legacy).get(hop), log=log,
                                  before=guard, after=done,
                                  entry=lambda: RequestLog("GET", hop, None, verified=verify,
                                                           tls_legacy=legacy),
                                  transient=transient)

            # Qayta urinishlar except bloklaridan tashqarida: ularning xatolari
            # oldingi xatoni __context__ sifatida olmasligi uchun.
            legacy, err, resp = False, None, None
            try:
                resp, record = get(True, False)
            except httpx.ConnectError as e:
                if legacy_renegotiation_error(e):
                    legacy = True                  # rules-v2.4: bitta qayta urinish
                else:
                    err = cert_error(e)
                    if err is None:
                        raise
            if legacy:
                try:
                    resp, record = get(True, True)
                except httpx.ConnectError as e:
                    err = cert_error(e)
                    if err is None:
                        raise
            hop_verified = err is None
            if err is not None:
                tls_errors.append({"url": current, "code": err.verify_code,
                                   "error": err.verify_message or str(err)})
                resp, record = get(False, legacy)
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
