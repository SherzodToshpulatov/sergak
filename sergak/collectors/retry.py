"""Vaqtinchalik tarmoq xatolarida bitta qayta urinish.

Tamoyil: o'lchash xatosi xavfsizlik xatosi sifatida baholanmaydi. Ulanish
uzilishi (reset) yoki timeout saytning sozlamasi haqida hech narsa demaydi,
shuning uchun bunday urinish bir marta takrorlanadi. Sertifikat xatosi esa
saytning holati — u takrorlanmaydi. Har bir urinish, muvaffaqiyatsizi ham,
dalilga yoziladi. Qayta urinish ham muvaffaqiyatsiz bo'lsa, xato
kollektorga qaytadi va bog'liq check'lar NOT_MEASURED holatini oladi.
"""
from __future__ import annotations

import ssl

from sergak.evidence import RequestLog

ATTEMPTS = 2        # birinchi urinish + bitta qayta urinish

_TRANSIENT_OS = (ConnectionResetError, ConnectionAbortedError, BrokenPipeError,
                 TimeoutError, ssl.SSLEOFError)




class AddressErrors(OSError):
    """Host'ning barcha manzillariga ulanish muvaffaqiyatsiz: exceptions — har bir
    manzil xatosi (tartib bilan). ExceptionGroup o'rniga — Python 3.10 da ham bir
    xil ishlashi uchun (http._connect_all)."""

    def __init__(self, message: str, exceptions):
        super().__init__(message)
        self.exceptions = tuple(exceptions)



def _chain(exc: BaseException):
    """Xato va uning sabablari. httpcore asl xatoni (reset, sertifikat)
    __context__ da, __suppress_context__ bilan saqlaydi, shuning uchun u ham
    kuzatiladi. AddressErrors a'zolari ham (ulanishdagi har bir manzil xatosi —
    http._connect_all). Muhim: qayta urinish except bloki ichida
    bajarilmasligi kerak, aks holda yangi xato oldingisini "meros" qiladi."""
    seen, pending = set(), [exc]
    while pending:
        exc = pending.pop(0)
        while exc is not None and id(exc) not in seen:
            seen.add(id(exc))
            yield exc
            if isinstance(exc, AddressErrors):
                pending.extend(exc.exceptions)
            exc = exc.__cause__ or exc.__context__


def _transient_types() -> tuple:
    types = list(_TRANSIENT_OS)
    try:
        import httpx
        types += [httpx.TimeoutException, httpx.ReadError, httpx.WriteError,
                  httpx.RemoteProtocolError]
    except ImportError:
        pass
    try:
        import dns.exception
        import dns.resolver
        types += [dns.exception.Timeout, dns.resolver.NoNameservers]
    except ImportError:
        pass
    return tuple(types)


def is_transient(exc: BaseException) -> bool:
    """Vaqtinchalik tarmoq xatosimi (reset, timeout). Sertifikat xatosi — yo'q."""
    chain = list(_chain(exc))
    if any(isinstance(e, ssl.SSLCertVerificationError) for e in chain):
        return False
    transient = _transient_types()
    return any(isinstance(e, transient) for e in chain)


def describe(exc: BaseException) -> str:
    text = str(exc)
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


def call(fn, *, log: list[RequestLog], entry, before=None, after=None, transient=None):
    """fn() ni ko'pi bilan ATTEMPTS marta chaqiradi (faqat vaqtinchalik xatoda).

    transient(exc) — qaysi xato vaqtinchalik (standart: is_transient). Masalan,
    HTTP tekshiruvi host unreachable'ni ham bir marta qayta urinadi (rules-v2.2).

    entry() — har bir urinish uchun yangi RequestLog yaratadi, u darhol log'ga
    qo'shiladi; muvaffaqiyatsiz urinishda error maydoni to'ldiriladi.
    before() — har bir urinishdan oldin (masalan, netguard.check_url, sur'at cheklovi).
    after() — har bir urinish tugagach, natijasidan qat'i nazar (sur'at cheklovi).
    Muvaffaqiyatda (natija, oxirgi RequestLog) qaytaradi.
    """
    for attempt in range(1, ATTEMPTS + 1):
        if before is not None:
            before()
        record = entry()
        log.append(record)
        try:
            return fn(), record
        except Exception as e:
            record.error = describe(e)
            if attempt < ATTEMPTS and (transient or is_transient)(e):
                continue
            raise
        finally:
            if after is not None:
                after()
    raise AssertionError("unreachable")
