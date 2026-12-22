"""Passiv TLS kollektori.

Brauzer qiladigan bitta oddiy ulanish: TLS handshake, HTTP so'rovi
yuborilmaydi. Protokol versiyalari yoki shifrlar ataylab sinab ko'rilmaydi
(bu aktiv skan bo'lardi) — faqat server oddiy mijoz bilan nimani kelishgani
yoziladi. Python 3.10+ standart konteksti (TLS >= 1.2, faqat ECDHE/DHE,
SHA1 yo'q) zamonaviy brauzer taklifiga yaqin; ishonch ombori — certifi
(Mozilla ro'yxati, httpx ham shuni ishlatadi).

Sertifikat tekshiruvdan o'tmasa, sertifikatning o'zini o'qish uchun ikkinchi,
tekshiruvsiz handshake qilinadi (brauzer ham xato sahifasida sertifikatni
ko'rsatadi). Ikkala ulanish ham dalilga yoziladi.

Sertifikatni kim bergani (issuer) har doim yoziladi: oraliq proksi
(antivirus, korporativ shlyuz) TLS'ni ochib qayta shifrlasa, kollektor
saytning emas, proksining sertifikatini ko'radi. Ma'lum inspeksiya
mahsulotlari nomi issuer'da uchrasa, interception_suspected = True.

"unable to get local issuer certificate" xatosi ikki xil holatda chiqadi:
server oraliq sertifikatni yubormagan (brauzer ko'pincha tiklaydi) yoki
ildiz CA noma'lum (brauzer ham rad etadi). Faqat xato kodiga tayanmaslik
uchun Chrome kabi AIA caIssuers manzilidan oraliq sertifikatlar yuklanadi
va zanjirni ishonchli ildizgacha (certifi — tekshiruvli handshake'dagi
bilan bir xil ombor) qurish urinib ko'riladi. AIA so'rovlari saytga emas,
CA serveriga ketadi; har biri netguard'dan o'tadi va dalilga yoziladi.
Zanjir cryptography'ning RFC 5280 tekshiruvchisi bilan quriladi (muddat va
domen nomi ham tekshiriladi); u OpenSSL'dan qat'iyroq bo'lishi mumkin —
bunday holatda natija q = 0 tomonga xato qiladi.

Vaqtinchalik tarmoq xatosida (reset, timeout) handshake va AIA yuklash bir
marta takrorlanadi; sertifikat xatosi takrorlanmaydi. Qayta urinish ham
muvaffaqiyatsiz bo'lsa — o'lchash xatosi: ulanish uchun "error", AIA uchun
aia.measured = False (bog'liq check'lar NOT_MEASURED).

Kollektor istisno ko'tarmaydi: har qanday xato natija dict'iga yoziladi.
"""
from __future__ import annotations

import re
import socket
import ssl
from urllib.parse import urlparse

from sergak.collectors import netguard, retry
from sergak.collectors.ratelimit import HostRateLimiter
from sergak.evidence import RequestLog

# Issuer'da shu nomlar uchrasa, ulanish TLS inspeksiya qiluvchi proksi orqali
# o'tgan bo'lishi ehtimoli yuqori. Ro'yxat to'liq emas: shuning uchun issuer
# har doim hisobotda ko'rsatiladi va tadqiqotchi uni o'zi ham tekshira oladi.
INTERCEPTION_MARKERS = re.compile(
    r"\b(kaspersky|eset|fortinet|fortigate|zscaler|sophos|bitdefender|avast|avg"
    r"|palo alto|blue ?coat|netskope|forcepoint|websense|check ?point|barracuda"
    r"|mcafee web|symantec web|cisco umbrella|untangle|smoothwall|mitmproxy|burp)\b",
    re.IGNORECASE,
)

# Server faqat eskirgan protokol (TLS 1.0/1.1) taklif qilganda OpenSSL
# qaytaradigan sabablar. Zamonaviy brauzer ham bunday saytga ulanmaydi.
PROTOCOL_REJECTED = {"UNSUPPORTED_PROTOCOL", "TLSV1_ALERT_PROTOCOL_VERSION",
                     "NO_PROTOCOLS_AVAILABLE"}

# OpenSSL: zanjirni ishonchli ildizgacha qurib bo'lmadi (X509_V_ERR_UNABLE_TO_
# GET_ISSUER_CERT, ..._LOCALLY, ..._VERIFY_LEAF_SIGNATURE).
NO_ISSUER_CODES = {2, 20, 21}
# OpenSSL 3: server RFC 5746 (renegotiation_info) ni qo'llamaydi (rules-v2.4).
LEGACY_REASON = "UNSAFE_LEGACY_RENEGOTIATION_DISABLED"
# ssl.OP_LEGACY_SERVER_CONNECT faqat Python 3.12 dan bor; paket >=3.10 ni qo'llaydi.
# 0x4 — OpenSSL'ning SSL_OP_LEGACY_SERVER_CONNECT qiymati (3.12+ dagi konstanta aynan
# shu). Usiz 3.10/3.11 da legacy qayta urinish AttributeError beradi va skan to'xtaydi.
# Yagona manba: collectors/http.py ham shuni ishlatadi.
def _legacy_server_connect() -> int:
    return getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)


LEGACY_SERVER_CONNECT = _legacy_server_connect()
MAX_AIA_FETCHES = 4             # leaf -> oraliq -> kross-imzo -> ... (Chrome ham bir necha pog'ona)
AIA_MAX_BYTES = 64 * 1024


def _context(verify: bool, legacy: bool = False) -> ssl.SSLContext:
    """legacy=True (rules-v2.4) — RFC 5746'siz server uchun bitta qayta urinish:
    mijoz tomonidagi OP_LEGACY_SERVER_CONNECT (Firefox/Chromium kabi ulanadi)."""
    import certifi
    ctx = ssl.create_default_context(cafile=certifi.where())
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if legacy:
        ctx.options |= LEGACY_SERVER_CONNECT
    return ctx


def _handshake(host: str, port: int, ctx: ssl.SSLContext, timeout: float) -> dict:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            name, _, bits = tls.cipher()
            out = {"protocol": tls.version(), "cipher": name, "cipher_bits": bits,
                   "der": tls.getpeercert(binary_form=True)}
            # Python 3.13+: server yuborgan zanjir uzunligi. Tekshiruv
            # muvaffaqiyatsiz bo'lganda "oraliq sertifikat yuborilmagan"
            # holatini "ildiz CA noma'lum" holatidan ajratish uchun kerak.
            if not ctx.check_hostname and hasattr(tls, "get_unverified_chain"):
                out["chain_len"] = len(tls.get_unverified_chain() or [])
            return out


def describe_cert(der: bytes) -> dict:
    """DER sertifikatdan dalil uchun kerakli maydonlar."""
    from cryptography import x509
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    issuer = cert.issuer.rfc4514_string()
    return {
        "issuer": issuer,
        "subject": cert.subject.rfc4514_string(),
        "san": list(san),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "self_signed": cert.issuer == cert.subject,
        "interception_suspected": bool(INTERCEPTION_MARKERS.search(issuer)),
    }


# --- AIA orqali zanjirni to'ldirish ------------------------------------------

def _fetch(url: str, timeout: float) -> tuple[int, bytes]:
    """Testlarda almashtiriladi."""
    import httpx

    from sergak.collectors.http import USER_AGENT
    with httpx.Client(timeout=timeout, follow_redirects=False,
                      headers={"User-Agent": USER_AGENT}) as client:
        resp = client.get(url)
        return resp.status_code, resp.content[:AIA_MAX_BYTES]


def _load_certs(blob: bytes) -> list:
    """AIA javobi: DER, PEM yoki PKCS#7 (.p7c) ko'rinishida bo'lishi mumkin."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import pkcs7
    loaders = (lambda b: [x509.load_der_x509_certificate(b)],
               x509.load_pem_x509_certificates,
               pkcs7.load_der_pkcs7_certificates,
               pkcs7.load_pem_pkcs7_certificates)
    for load in loaders:
        try:
            certs = load(blob)
        except Exception:  # noqa: BLE001  keyingi formatni sinaymiz
            continue
        if certs:
            return list(certs)
    raise ValueError("javob sertifikat emas (DER/PEM/PKCS#7)")


def aia_urls(cert) -> list[str]:
    from cryptography import x509
    from cryptography.x509.oid import AuthorityInformationAccessOID
    try:
        aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except x509.ExtensionNotFound:
        return []
    return [d.access_location.value for d in aia
            if d.access_method == AuthorityInformationAccessOID.CA_ISSUERS
            and isinstance(d.access_location, x509.UniformResourceIdentifier)]


_ROOTS: list | None = None


def trusted_roots() -> list:
    global _ROOTS
    if _ROOTS is None:
        import warnings

        import certifi
        from cryptography import x509
        with open(certifi.where(), "rb") as f, warnings.catch_warnings():
            # Mozilla to'plamidagi ayrim eski ildizlar RFC 5280'ga to'liq mos emas
            # (masalan, manfiy seriya raqami) — bu ombor ma'lumoti, xato emas.
            warnings.simplefilter("ignore")
            _ROOTS = x509.load_pem_x509_certificates(f.read())
    return _ROOTS


def _verify_chain(leaf, intermediates: list, host: str, roots: list) -> str | None:
    """Zanjir ishonchli ildizgacha qurilsa None, aks holda sabab."""
    import ipaddress

    from cryptography import x509
    from cryptography.x509.verification import PolicyBuilder, Store, VerificationError
    if not roots:
        return "ishonch ombori bo'sh"
    try:
        subject = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        subject = x509.DNSName(host)
    try:
        verifier = PolicyBuilder().store(Store(roots)).build_server_verifier(subject)
        verifier.verify(leaf, intermediates)
        return None
    except VerificationError as e:
        return str(e)
    except Exception as e:  # noqa: BLE001  yaroqsiz sertifikat va h.k.
        return f"{type(e).__name__}: {e}"


def _aia_network_error(exc: BaseException) -> bool:
    """AIA yuklashdagi xato tarmoq (o'lchash) xatosimi yoki sozlama holatimi.
    Ichki manzilga olib boruvchi AIA — sozlama holati (brauzer ham ololmaydi)."""
    import httpx
    if isinstance(exc, netguard.BlockedTarget):
        import socket
        return isinstance(exc.__cause__, socket.gaierror)     # DNS topilmadi
    return isinstance(exc, (httpx.TransportError, OSError)) or retry.is_transient(exc)


def complete_chain(leaf_der: bytes, host: str, *, roots: list | None = None,
                   block_private: bool = True, timeout: float = 10.0,
                   fetch=None, allowed_ports=None,
                   limiter: HostRateLimiter | None = None) -> tuple[dict, list[RequestLog]]:
    """AIA caIssuers orqali yetishmayotgan oraliq sertifikatlarni yuklab,
    zanjirni ishonchli ildizgacha qurishga urinadi.

    measured = False — AIA tarmoq xatosi sababli yuklanmadi (o'lchash xatosi).
    verifier_reason — cryptography tekshiruvchisining oxirgi aniq sababi
    (zanjir qurilmagan bo'lsa); har bir fetched[] yozuvida o'sha qadamdagi
    tekshiruv natijasi (verify: "ok" yoki sabab).
    """
    from cryptography import x509
    fetch = fetch or _fetch
    limiter = limiter or HostRateLimiter()
    roots = trusted_roots() if roots is None else roots
    log: list[RequestLog] = []
    fetched: list[dict] = []
    result = {"chain_completed": False, "measured": True, "fetched": fetched, "error": None,
              "verifier_reason": None}

    leaf = x509.load_der_x509_certificate(leaf_der)
    intermediates: list = []
    current = leaf
    for _ in range(MAX_AIA_FETCHES):
        urls = aia_urls(current)
        if not urls:
            result["error"] = ("sertifikatda AIA caIssuers manzili yo'q" if current is leaf
                               else f"{current.subject.rfc4514_string()} da AIA manzili yo'q")
            return result, log
        url, entry = urls[0], {"url": urls[0]}
        fetched.append(entry)
        try:
            netguard.check_port(url, allowed_ports)
        except netguard.PortPolicyViolation as e:
            # So'rov yuborilmaydi. Bu saytning xatosi emas, skan qiluvchi tomonning
            # siyosati: zanjirni baholab bo'lmadi (q=0 emas, o'lchanmagan).
            entry["error"] = str(e)
            result.update(measured=False, port_policy=True,
                          blocked_port=netguard.effective_port(url),
                          error=f"server port siyosati: {e}")
            return result, log

        aia_host = urlparse(url).hostname or ""

        def guard(u=url, h=aia_host):
            if block_private:
                netguard.check_url(u)
            limiter.before(h)
        try:
            (status, body), record = retry.call(
                lambda u=url: fetch(u, timeout), log=log, before=guard,
                after=lambda h=aia_host: limiter.after(h),
                entry=lambda u=url: RequestLog("GET", u, None))
            record.status_code = status
            if status != 200:
                raise ValueError(f"HTTP {status}")
            certs = _load_certs(body)
        except Exception as e:  # noqa: BLE001  netguard bloki ham shu yerda
            entry["error"] = str(e)
            result["error"] = f"AIA yuklab bo'lmadi ({url}): {e}"
            result["measured"] = not _aia_network_error(e)
            return result, log
        entry["subjects"] = [c.subject.rfc4514_string() for c in certs]
        intermediates += certs
        reason = _verify_chain(leaf, intermediates, host, roots)
        entry["verify"] = reason or "ok"
        if reason is None:
            result.update(chain_completed=True, error=None)
            return result, log
        result["error"] = result["verifier_reason"] = reason
        current = certs[0]
    result["error"] = f"{MAX_AIA_FETCHES} ta AIA so'rovidan keyin ham zanjir qurilmadi"
    return result, log


def collect(url: str, *, block_private: bool = True, timeout: float = 10.0,
            allowed_ports=None,
            limiter: HostRateLimiter | None = None) -> tuple[dict, list[RequestLog]]:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return {"skipped": "sayt HTTPS orqali ochilmaydi: TLS ulanishi baholanmaydi"}, []

    host, port = parsed.hostname, parsed.port or 443
    data: dict = {"host": host, "port": port}
    limiter = limiter or HostRateLimiter()
    log: list[RequestLog] = []
    target = f"tls://{host}:{port}"

    def guard():
        if block_private:
            netguard.check_url(url)
        limiter.before(host)

    legacy = False

    def attempt(verify: bool) -> dict:
        hs, _ = retry.call(lambda: _handshake(host, port, _context(verify, legacy), timeout),
                           log=log, before=guard, after=lambda: limiter.after(host),
                           entry=lambda: RequestLog("TLS", target, None, verified=verify,
                                                    tls_legacy=legacy))
        return hs

    def verified_attempt() -> tuple[dict | None, BaseException | None]:
        try:
            return attempt(verify=True), None
        except Exception as e:  # noqa: BLE001  chaqiruvchi tahlil qiladi
            return None, e

    hs, exc = verified_attempt()
    if isinstance(exc, ssl.SSLError) and getattr(exc, "reason", None) == LEGACY_REASON:
        # rules-v2.4: server RFC 5746'ni qo'llamaydi — bitta qayta urinish (except
        # blokidan tashqarida). Kamchilik tls_protocol'da baholanadi.
        legacy = True
        data["legacy_renegotiation"] = True
        hs, exc = verified_attempt()
    if exc is None:
        data.update(verified=True, verify_error=None, verify_code=None)
    elif isinstance(exc, ssl.SSLCertVerificationError):
        data.update(verified=False, verify_error=exc.verify_message, verify_code=exc.verify_code)
    else:                                          # ulanish xatosi skanni to'xtatmaydi
        if isinstance(exc, ssl.SSLError) and not retry.is_transient(exc):
            reason = exc.reason or type(exc).__name__
            data["handshake_error"] = reason
            data["protocol_rejected"] = reason in PROTOCOL_REJECTED
        else:
            data["error"] = retry.describe(exc)
        return data, log

    if hs is None:
        # Sertifikatni o'qish uchun tekshiruvsiz handshake — except blokidan
        # tashqarida (qayta urinish sertifikat xatosini meros qilmasligi uchun).
        try:
            hs = attempt(verify=False)
        except Exception as e:  # noqa: BLE001  xato dalilga yoziladi
            data["error"] = f"sertifikatni o'qib bo'lmadi: {retry.describe(e)}"
            return data, log

    der = hs.pop("der")
    data.update(hs)
    try:
        data.update(describe_cert(der))
    except Exception as e:  # noqa: BLE001
        data["error"] = f"sertifikatni tahlil qilib bo'lmadi: {e}"
        return data, log

    if (data.get("verify_code") in NO_ISSUER_CODES and not data["self_signed"]
            and not data["interception_suspected"]):
        try:
            aia, aia_log = complete_chain(der, host, block_private=block_private,
                                          timeout=timeout, allowed_ports=allowed_ports,
                                          limiter=limiter)
        except Exception as e:  # noqa: BLE001  kutilmagan xato — o'lchash xatosi
            aia, aia_log = {"chain_completed": False, "measured": False, "fetched": [],
                            "error": retry.describe(e)}, []
        data["aia"] = aia
        log += aia_log
    return data, log
