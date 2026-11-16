"""ActiveTransport — aktiv so'rov yuborishning YAGONA yo'li (DECISIONS.md: AD-4..AD-6).

Probe'lar faqat shu orqali chiqadi; paketning boshqa joyida tarmoq kodi yo'q.

Kafolatlar (hammasi request() ichida, chetlab o'tadigan yo'l yo'q):
  * ulanish FAQAT ScopeGate mahkamlagan IP'ga; host nomi hech qachon qayta
    resolve qilinmaydi (bu modulda host nomi bilan resolve chaqiruvi yo'q) —
    TLS SNI va Host header esa host nomi bilan;
  * har so'rovdan oldin host scope'dan va port siyosatidan o'tadi;
  * faqat GET, HEAD va OPTIONS, tanasiz (ALLOWED_METHODS); holat o'zgartiruvchi
    usullar (POST, PUT, DELETE, PATCH, TRACE, CONNECT) hech qachon yuborilmaydi;
  * erkin header yo'q: yagona ixtiyoriy sarlavha — Origin (request(origin=...),
    CORS siyosatini o'qish uchun), qiymati sxema://host[:port] shaklida tekshiriladi;
  * tezlik (standart 2 so'rov/s, ko'pi 5), parallellik 1, budjet (standart 150,
    ko'pi 500 — tarmoqqa ketgan HAR so'rov sanaladi: redirect qadamlari va
    429/503 dan keyingi qayta urinishlar ham), timeout (10 s, ko'pi 30),
    javob tanasi 64 KB gacha;
  * redirect avtomatik emas: fetch() qo'lda, ko'pi 5 qadam, har qadam scope'dan o'tadi;
  * 429/503 — Retry-After ga rioya; WAF bloklasa yoki server qayta-qayta
    sekinlatsa — skan to'xtaydi. Ketma-ket 403 ham blok deb hisoblanadi; istisno —
    request(forbidden_ok=True): 403 kutilgan TO'G'RI javob bo'lgan probe'lar
    (taqiqlangan fayl yoki katalog) sanoqqa kirmaydi. Bu faqat 403 SONIGA tegishli:
    WAF imzosi bor javob va 429/503 har doim avvalgidek baholanadi.

O'lchov muammosi istisno emas, Exchange.outcome: "response" dan boshqa har
qanday natija measured=False — bu o'lchov xatosi, xavfsizlik topilmasi EMAS.
Transport Finding yaratmaydi. Chaqiruvchining xatosi (boshqa usul, tana,
noto'g'ri sxema, chegaradan yuqori sozlama) — darhol ValueError.

Har bir urinish (yuborilmagani ham) jurnalga barqaror id bilan yoziladi
(ActiveTransport.probes -> ActiveEvidence.probes; Finding.probe_ids shu id'larga
havola qiladi). Javob tanasi va header'lari jurnalga yozilmaydi.
"""
from __future__ import annotations

import copy
import http.client
import ipaddress
import ssl
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlsplit

from sergak.collectors.ratelimit import DEFAULT_CLOCK
from sergak.evidence import ActiveEvidence

from sergak_active import __version__
from sergak_active.scope import OutOfScope, ScopeError, ScopeGate, ScopeGateError, normalize_host

USER_AGENT = f"Sergak-Active/{__version__} (+https://sergak.dev/scanner)"

ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})    # tanasiz; boshqasi — ValueError
SCHEME_PORTS = {"http": 80, "https": 443}

DEFAULT_RATE, MAX_RATE = 2.0, 5.0                  # so'rov/s
DEFAULT_BUDGET, MAX_BUDGET = 150, 500              # so'rov/skan
DEFAULT_TIMEOUT, MAX_TIMEOUT = 10.0, 30.0          # s, har so'rov
MAX_BODY_BYTES = 64 * 1024
MAX_REDIRECTS = 5
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

THROTTLE_STATUSES = frozenset({429, 503})
DEFAULT_RETRY_AFTER = 30.0                         # Retry-After yo'q bo'lsa
MAX_RETRY_AFTER = 120.0                            # bundan uzoq kutish so'ralsa — to'xtash
MAX_CONSECUTIVE_THROTTLED = 3
MAX_CONSECUTIVE_403 = 5

# Exchange.outcome qiymatlari
RESPONSE = "response"
OUT_OF_SCOPE = "out_of_scope"
PORT_POLICY = "port_policy"
BUDGET_EXHAUSTED = "budget_exhausted"
THROTTLED = "throttled"
BLOCKED = "blocked"
TIMEOUT = "timeout"
TLS_ERROR = "tls_error"
ERROR = "error"
STOPPED = "stopped"
INTERRUPTED = "interrupted"                        # faqat jurnalda / stop_reason
REDIRECT_LIMIT = "redirect_limit"                  # faqat Fetch.outcome / stop_reason


def validate_limits(rate=None, budget=None, timeout=None) -> tuple[float, int, float]:
    """Sozlamalar chegaradan chiqsa — ValueError (jim kesilmaydi). None — standart."""
    rate = DEFAULT_RATE if rate is None else rate
    budget = DEFAULT_BUDGET if budget is None else budget
    timeout = DEFAULT_TIMEOUT if timeout is None else timeout
    if isinstance(rate, bool) or not isinstance(rate, (int, float)) or not 0 < rate <= MAX_RATE:
        raise ValueError(f"rate {rate!r}: 0 dan katta va ko'pi bilan {MAX_RATE:g} so'rov/s "
                         f"bo'lishi kerak (oshirib bo'lmaydi)")
    if isinstance(budget, bool) or not isinstance(budget, int) or not 1 <= budget <= MAX_BUDGET:
        raise ValueError(f"budget {budget!r}: 1..{MAX_BUDGET} oralig'idagi butun son bo'lishi kerak")
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not 0 < timeout <= MAX_TIMEOUT):
        raise ValueError(f"timeout {timeout!r}: 0 dan katta va ko'pi bilan {MAX_TIMEOUT:g} s "
                         f"bo'lishi kerak")
    return float(rate), budget, float(timeout)


# --- past daraja: mahkamlangan IP'ga bitta so'rov ---------------------------

@dataclass(frozen=True)
class RawResponse:
    status: int
    headers: list            # [(nom, qiymat)]
    body: bytes              # ko'pi bilan MAX_BODY_BYTES
    truncated: bool = False


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """TCP — mahkamlangan IP'ga; TLS SNI va sertifikat tekshiruvi — host nomi bilan."""

    def __init__(self, ip, port, *, server_hostname, context, timeout):
        super().__init__(ip, port, timeout=timeout, context=context)
        self._pinned_context = context
        self._server_hostname = server_hostname

    def connect(self):
        http.client.HTTPConnection.connect(self)             # (ip, port) ga: DNS yo'q
        self.sock = self._pinned_context.wrap_socket(
            self.sock, server_hostname=self._server_hostname)


def default_ssl_context() -> ssl.SSLContext:
    import certifi
    return ssl.create_default_context(cafile=certifi.where())


def pinned_connect(*, ip: str, port: int, host: str, scheme: str, method: str, target: str,
                   headers: list, timeout: float, ssl_context=None) -> RawResponse:
    """Standart connector. `ip` — IP-literal (ScopeGate mahkamlagan): ulanish
    shunga, `host` faqat SNI/sertifikat tekshiruvi uchun (Host header `headers` da).
    Timeout — ulanish va har bir o'qish uchun; umumiy muddat o'qishlar orasida
    tekshiriladi. Tana MAX_BODY_BYTES gacha o'qiladi, keyin ulanish yopiladi."""
    ipaddress.ip_address(ip)                                 # host nomi bu yerga kelmaydi
    deadline = time.monotonic() + timeout
    if scheme == "https":
        conn = _PinnedHTTPSConnection(ip, port, server_hostname=host,
                                      context=ssl_context or default_ssl_context(),
                                      timeout=timeout)
    else:
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
        for name, value in headers:
            conn.putheader(name, value)
        conn.endheaders()
        resp = conn.getresponse()
        body, truncated = b"", False
        if method != "HEAD":                                 # OPTIONS javobi tanasi ham ≤ 64 KB
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError(f"umumiy muddat tugadi ({timeout:g} s)")
                chunk = resp.read1(8192)
                if not chunk:
                    break
                body += chunk
                if len(body) > MAX_BODY_BYTES:
                    body, truncated = body[:MAX_BODY_BYTES], True
                    break                                     # qolgani o'qilmaydi
        return RawResponse(resp.status, list(resp.getheaders()), body, truncated)
    finally:
        conn.close()


# --- natijalar ---------------------------------------------------------------

@dataclass(frozen=True)
class Exchange:
    """Bitta request() natijasi. measured=False — o'lchov xatosi (topilma emas)."""
    probe_id: str                    # yakuniy urinishning jurnaldagi id'si
    probe_ids: tuple                 # barcha urinishlar (429/503 dan keyingi qaytalar bilan)
    method: str
    url: str
    outcome: str
    status: int | None = None
    headers: tuple = ()              # ((nom, qiymat), ...) — faqat xotirada
    body: bytes = b""                # ko'pi 64 KB — faqat xotirada, jurnalga yozilmaydi
    truncated: bool = False
    ip: str | None = None
    error: str | None = None
    elapsed_ms: int = 0              # so'rov davomiyligi (A2.2 time-based uchun); jurnaldan

    @property
    def measured(self) -> bool:
        return self.outcome == RESPONSE

    @property
    def elapsed(self) -> float:
        return self.elapsed_ms / 1000.0

    def header(self, name: str) -> str | None:
        n = name.lower()
        for k, v in self.headers:
            if k.lower() == n:
                return v
        return None


@dataclass(frozen=True)
class Fetch:
    """fetch() natijasi: qo'lda kuzatilgan redirect zanjiri."""
    exchanges: tuple                 # har bir qadam (Exchange)
    outcome: str                     # RESPONSE yoki o'lchov xatosi sababi
    error: str | None = None

    @property
    def final(self) -> Exchange:
        return self.exchanges[-1]

    @property
    def measured(self) -> bool:
        return self.outcome == RESPONSE

    @property
    def probe_ids(self) -> tuple:
        return tuple(i for e in self.exchanges for i in e.probe_ids)

    @property
    def urls(self) -> tuple:
        return tuple(e.url for e in self.exchanges)


# --- WAF belgilari (kichik, konservativ jadval) ------------------------------

_WAF_BODY_STATUSES = frozenset({403, 406, 429, 503})


def waf_signature(status: int, headers, body: bytes) -> str | None:
    """Ma'lum bloklash/challenge imzosi nomi yoki None. Evristika: faqat aniq
    belgilar (noaniq holat — bloklash emas; ketma-ket 403 alohida sanaladi)."""
    h = {k.lower(): v for k, v in headers}
    if h.get("cf-mitigated", "").strip().lower() == "challenge":
        return "cloudflare: cf-mitigated=challenge"
    if "x-amzn-waf-action" in h:
        return f"aws-waf: x-amzn-waf-action={h['x-amzn-waf-action']}"
    if "x-sucuri-block" in h:
        return "sucuri: x-sucuri-block"
    if status not in _WAF_BODY_STATUSES or not body:
        return None
    text = body.decode("latin-1").lower()
    cloudflare = "cloudflare" in h.get("server", "").lower() or "cf-ray" in h
    if cloudflare and ("just a moment..." in text or "attention required! | cloudflare" in text):
        return "cloudflare: challenge sahifasi"
    if "sucuri website firewall" in text and "access denied" in text:
        return "sucuri: access denied"
    if "incapsula incident id" in text:
        return "incapsula: incident sahifasi"
    return None


def parse_retry_after(value, now: datetime) -> float | None:
    """Retry-After: soniyalar yoki HTTP-sana. None — yo'q yoki tushunarsiz."""
    if value is None:
        return None
    v = value.strip()
    if v.isdigit():
        return float(v)
    try:
        when = parsedate_to_datetime(v)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - now).total_seconds())


# --- transport ---------------------------------------------------------------

@dataclass
class _Target:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    host_header: str = field(default="")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ActiveTransport:
    def __init__(self, gate: ScopeGate, *, rate=DEFAULT_RATE, budget=DEFAULT_BUDGET,
                 timeout=DEFAULT_TIMEOUT, allowed_ports=(80, 443), clock=None,
                 connector=None, ssl_context=None, now=None):
        if not isinstance(gate, ScopeGate):
            raise TypeError("gate — ScopeGate bo'lishi kerak: transport faqat u mahkamlagan "
                            "manzillarga ulanadi")
        self.rate, self.budget, self.timeout = validate_limits(rate, budget, timeout)
        ports = frozenset(allowed_ports)
        if not ports or not all(isinstance(p, int) and not isinstance(p, bool)
                                and 0 < p < 65536 for p in ports):
            raise ValueError(f"allowed_ports yaroqsiz: {sorted(map(str, allowed_ports))}")
        self.gate = gate
        self.allowed_ports = ports
        self.used = 0                               # tarmoqqa ketgan so'rovlar
        self.probes: list[dict] = []                # jurnal
        self.stopped: str | None = None             # skanni to'xtatgan sabab
        self._clock = clock or DEFAULT_CLOCK
        self._connector = connector or pinned_connect
        self._ssl_context = ssl_context
        self._now = now or _utc_now
        self._lock = threading.Lock()               # parallellik 1
        self._last_end: float | None = None
        self._throttled = 0                         # ketma-ket 429/503
        self._forbidden = 0                         # ketma-ket 403
        self._incomplete = False                    # birorta o'lchov bajarilmadi
        self._reason: str | None = None             # to'xtatmaydigan sabab (redirect_limit)

    # -- holat ---------------------------------------------------------------

    @property
    def complete(self) -> bool:
        """Hamma so'ralgan o'lchov bajarildimi. False — hisobot incomplete."""
        return not self._incomplete and self.stopped is None

    @property
    def stop_reason(self) -> str | None:
        return self.stopped or self._reason

    def evidence(self) -> ActiveEvidence:
        """Shu paytgacha yig'ilgan aktiv dalil (istalgan paytda, to'xtagandan keyin ham)."""
        scope = self.gate.scope
        return ActiveEvidence(
            scope={"hosts": sorted(scope.hosts),
                   "wildcards": sorted(f"*.{w}" for w in scope.wildcards),
                   "pinned": self.gate.pinned(),
                   "allow_private": self.gate.allow_private},
            probes=copy.deepcopy(self.probes),
            budget={"limit": self.budget, "used": self.used, "rate": self.rate,
                    "timeout": self.timeout, "complete": self.complete,
                    "stop_reason": self.stop_reason})

    def halt(self, reason: str) -> None:
        """Skanni to'xtatadi: keyingi so'rovlar yuborilmaydi. Birinchi sabab saqlanadi."""
        if self.stopped is None:
            self.stopped = reason
        self._incomplete = True

    def mark_incomplete(self) -> None:
        """Check so'ralgan o'lchovni bajara olmadi, garchi so'rovning o'zi javob
        olgan bo'lsa ham (masalan, javob scope'dan TASHQARIGA yo'naltiradi:
        yakuniy sahifa ko'rinmadi). Skan to'xtamaydi, lekin hisobot to'liq emas."""
        self._incomplete = True

    # -- so'rov --------------------------------------------------------------

    def request(self, method: str, url: str, *, body=None, origin=None,
                forbidden_ok: bool = False) -> Exchange:
        """Bitta so'rov, redirect kuzatilmaydi. 429/503 da Retry-After kutilib
        qayta yuboriladi (har urinish budjetdan). Natija — Exchange; o'lchov
        muammosi istisno emas (outcome). Chaqiruvchi xatosi — ValueError.
        `origin` — yagona ixtiyoriy sarlavha (Origin: sxema://host[:port]); jurnalga
        yoziladi. Boshqa header berib bo'lmaydi. `forbidden_ok` — bu so'rovda 403
        ketma-ket-403 sanog'iga qo'shilmaydi (so'rovning o'zini o'zgartirmaydi)."""
        method, target = self._validate(method, url, body)
        origin = self._validate_origin(origin)
        with self._lock:
            ids: list[str] = []
            while True:
                ex = self._attempt(method, target, ids, origin, bool(forbidden_ok))
                if ex is not None:
                    if not ex.measured:
                        self._incomplete = True
                    return ex

    def get(self, url: str) -> Exchange:
        return self.request("GET", url)

    def head(self, url: str) -> Exchange:
        return self.request("HEAD", url)

    def fetch(self, method: str, url: str) -> Fetch:
        """request() + qo'lda redirect: ko'pi MAX_REDIRECTS qadam, usul saqlanadi.
        Har qadam scope va port siyosatidan o'tadi; scope'dan tashqariga olib
        boradigan redirect kuzatilmaydi (out_of_scope, measured=False)."""
        exchanges: list[Exchange] = []
        current = url
        while True:
            ex = self.request(method, current)
            exchanges.append(ex)
            if not ex.measured:
                return Fetch(tuple(exchanges), ex.outcome, ex.error)
            location = ex.header("location")
            if ex.status not in REDIRECT_STATUSES or not location:
                return Fetch(tuple(exchanges), RESPONSE)
            if len(exchanges) > MAX_REDIRECTS:
                self._incomplete = True
                self._reason = self._reason or REDIRECT_LIMIT
                return Fetch(tuple(exchanges), REDIRECT_LIMIT,
                             f"redirect {MAX_REDIRECTS} qadamdan oshdi: {ex.url} -> {location}")
            nxt = urljoin(ex.url, location.strip())
            try:
                self._parse(nxt)
            except ValueError as e:                  # http(s) emas / hostsiz manzilga redirect
                refused = self._refuse(method, nxt, OUT_OF_SCOPE,
                                       f"redirect kuzatilmadi: {e}")
                exchanges.append(refused)
                return Fetch(tuple(exchanges), OUT_OF_SCOPE, refused.error)
            current = nxt

    # -- ichki ---------------------------------------------------------------

    def _validate(self, method, url, body) -> tuple[str, _Target]:
        if not isinstance(method, str) or method.upper() not in ALLOWED_METHODS:
            raise ValueError(f"usul {method!r} ruxsat etilmagan: bu bosqichda faqat "
                             f"{', '.join(sorted(ALLOWED_METHODS))}")
        if body is not None:
            raise ValueError("so'rov tanasi ruxsat etilmagan: bu bosqichda faqat tanasiz "
                             "GET/HEAD/OPTIONS")
        return method.upper(), self._parse(url)

    @staticmethod
    def _validate_origin(origin) -> str | None:
        """Origin qiymati: aynan sxema://host[:port] (yo'l, query, login, bo'shliq va
        boshqaruv belgilarisiz) — sarlavhaga boshqa narsa qo'shib bo'lmaydi."""
        if origin is None:
            return None
        bad = ValueError(f"yaroqsiz Origin {origin!r}: sxema://host[:port] bo'lishi kerak")
        if not isinstance(origin, str) or not origin.isascii() or not origin.isprintable() \
                or " " in origin:
            raise bad
        parts = urlsplit(origin)
        try:
            port = parts.port
        except ValueError:
            raise bad from None
        if (parts.scheme not in SCHEME_PORTS or not parts.hostname or parts.username
                or parts.password or parts.path or parts.query or parts.fragment):
            raise bad
        if origin != f"{parts.scheme}://{parts.hostname}" + (f":{port}" if port else ""):
            raise bad
        return origin

    @staticmethod
    def _parse(url) -> _Target:
        if not isinstance(url, str) or not url.strip():
            raise ValueError(f"yaroqsiz URL: {url!r}")
        parts = urlsplit(url.strip())
        scheme = parts.scheme.lower()
        if scheme not in SCHEME_PORTS:
            raise ValueError(f"sxema {parts.scheme!r} ruxsat etilmagan (faqat http/https): {url!r}")
        if parts.username or parts.password:
            raise ValueError(f"URL'da login/parol bo'lmasligi kerak: {url!r}")
        try:
            port = parts.port or SCHEME_PORTS[scheme]
        except ValueError as e:
            raise ValueError(f"yaroqsiz port: {url!r}") from e
        try:
            host = normalize_host(parts.hostname or "")
        except ScopeError as e:
            raise ValueError(f"yaroqsiz host: {url!r} ({e})") from e
        name = f"[{host}]" if ":" in host else host
        netloc = name if port == SCHEME_PORTS[scheme] else f"{name}:{port}"
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        return _Target(f"{scheme}://{netloc}{path}", scheme, host, port, path, netloc)

    def _log(self, method: str, t: _Target, **kw) -> dict:
        entry = {"id": f"p{len(self.probes) + 1:04d}", "method": method, "url": t.url,
                 "host": t.host, "ip": None, "port": t.port, "sent": False, "outcome": None,
                 "status": None, "bytes": 0, "truncated": False,
                 "started_at": self._now().isoformat(timespec="milliseconds"),
                 "elapsed_ms": 0, "error": None}
        entry.update(kw)
        self.probes.append(entry)
        return entry

    def _unsent(self, method, t, ids, outcome, error, ip=None, origin=None) -> Exchange:
        extra = {} if origin is None else {"origin": origin}
        entry = self._log(method, t, outcome=outcome, error=error, ip=ip, **extra)
        ids.append(entry["id"])
        return Exchange(entry["id"], tuple(ids), method, t.url, outcome, ip=ip, error=error)

    def _refuse(self, method: str, url: str, outcome: str, error: str) -> Exchange:
        """Tahlil qilib bo'lmaydigan manzil (masalan, mailto: ga redirect): yuborilmaydi."""
        with self._lock:
            t = _Target(url, urlsplit(url).scheme.lower(), "", 0, "")
            self._incomplete = True
            return self._unsent(method, t, [], outcome, error)

    def _attempt(self, method: str, t: _Target, ids: list, origin=None,
                 forbidden_ok: bool = False) -> Exchange | None:
        """Bitta urinish. None — 429/503 dan keyin kutildi, qayta urinish kerak."""
        if self.stopped is not None:
            outcome = BUDGET_EXHAUSTED if self.stopped == BUDGET_EXHAUSTED else STOPPED
            return self._unsent(method, t, ids, outcome,
                                f"skan to'xtagan ({self.stopped}): so'rov yuborilmadi",
                                origin=origin)
        if not self.gate.in_scope(t.host):
            return self._unsent(method, t, ids, OUT_OF_SCOPE,
                                f"host scope ichida emas: {t.host} — so'rov yuborilmadi",
                                origin=origin)
        if t.port not in self.allowed_ports:
            return self._unsent(
                method, t, ids, PORT_POLICY,
                f"port {t.port} ruxsat etilmagan (ruxsat: "
                f"{', '.join(map(str, sorted(self.allowed_ports)))}) — so'rov yuborilmadi",
                origin=origin)
        try:
            ip = self.gate.pin(t.host).ip            # mahkamlangan; qayta resolve yo'q
        except OutOfScope as e:
            return self._unsent(method, t, ids, OUT_OF_SCOPE, str(e), origin=origin)
        except ScopeGateError as e:                  # yangi (wildcard) host: DNS / ichki manzil
            return self._unsent(method, t, ids, ERROR, f"{type(e).__name__}: {e}",
                                origin=origin)
        if self.used >= self.budget:
            self.halt(BUDGET_EXHAUSTED)
            return self._unsent(method, t, ids, BUDGET_EXHAUSTED,
                                f"budjet tugadi ({self.budget} so'rov): so'rov yuborilmadi", ip,
                                origin=origin)
        if self._last_end is not None:               # tezlik: oldingi so'rov TUGAGANIDAN keyin
            wait = self._last_end + 1.0 / self.rate - self._clock.monotonic()
            if wait > 0:
                self._clock.sleep(wait)

        self.used += 1
        entry = self._log(method, t, ip=ip, sent=True,
                          **({} if origin is None else {"origin": origin}))
        ids.append(entry["id"])
        headers = [("Host", t.host_header), ("User-Agent", USER_AGENT), ("Accept", "*/*"),
                   ("Accept-Encoding", "identity"), ("Connection", "close")]
        if origin is not None:
            headers.append(("Origin", origin))
        started = self._clock.monotonic()

        def finish(outcome, error=None):
            self._last_end = self._clock.monotonic()
            entry.update(outcome=outcome, error=error,
                         elapsed_ms=int(round((self._last_end - started) * 1000)))

        try:
            raw = self._connector(ip=ip, port=t.port, host=t.host, scheme=t.scheme,
                                  method=method, target=t.path, headers=headers,
                                  timeout=self.timeout, ssl_context=self._ssl_context)
        except KeyboardInterrupt:
            finish(INTERRUPTED, "foydalanuvchi to'xtatdi")
            self.halt(INTERRUPTED)
            raise
        except TimeoutError as e:
            finish(TIMEOUT, f"timeout ({self.timeout:g} s): {e}")
            return self._failed(entry, ids, method, t, ip)
        except ssl.SSLError as e:
            finish(TLS_ERROR, f"{type(e).__name__}: {e}")
            return self._failed(entry, ids, method, t, ip)
        except (OSError, http.client.HTTPException) as e:
            finish(ERROR, f"{type(e).__name__}: {e}")
            return self._failed(entry, ids, method, t, ip)
        except BaseException as e:                   # kutilmagan xato: jim o'tmaydi
            finish(ERROR, f"{type(e).__name__}: {e}")
            self.halt(ERROR)
            raise

        body = raw.body[:MAX_BODY_BYTES]
        truncated = bool(raw.truncated) or len(raw.body) > MAX_BODY_BYTES
        entry.update(status=raw.status, bytes=len(body), truncated=truncated)

        def result(outcome, error=None):
            finish(outcome, error)
            return Exchange(entry["id"], tuple(ids), method, t.url, outcome, raw.status,
                            tuple((str(k), str(v)) for k, v in raw.headers), body, truncated,
                            ip, error, entry["elapsed_ms"])

        signature = waf_signature(raw.status, raw.headers, body)
        if signature:
            self.halt(BLOCKED)
            return result(BLOCKED, f"WAF bloklash belgisi ({signature}): skan to'xtatildi — "
                                   f"bu o'lchov xatosi, topilma emas")
        if raw.status in THROTTLE_STATUSES:
            self._forbidden = 0
            self._throttled += 1
            if self._throttled >= MAX_CONSECUTIVE_THROTTLED:
                self.halt(THROTTLED)
                return result(THROTTLED, f"ketma-ket {self._throttled} marta {raw.status}: "
                                         f"skan to'xtatildi")
            retry_after = parse_retry_after(_header(raw.headers, "retry-after"), self._now())
            wait = DEFAULT_RETRY_AFTER if retry_after is None else retry_after
            if wait > MAX_RETRY_AFTER:
                self.halt(THROTTLED)
                return result(THROTTLED, f"{raw.status}: server {wait:g} s kutishni so'radi "
                                         f"(> {MAX_RETRY_AFTER:g} s): skan to'xtatildi")
            finish(THROTTLED, f"{raw.status}: {wait:g} s kutilib qayta yuboriladi")
            self._clock.sleep(wait)
            return None
        self._throttled = 0
        if raw.status == 403 and forbidden_ok:
            pass                                     # kutilgan javob: sanoq o'zgarmaydi
        elif raw.status == 403:
            self._forbidden += 1
            if self._forbidden >= MAX_CONSECUTIVE_403:
                self.halt(BLOCKED)
                return result(BLOCKED, f"ketma-ket {self._forbidden} ta 403: bloklangan deb "
                                       f"hisoblandi, skan to'xtatildi — o'lchov xatosi")
        else:
            self._forbidden = 0
        return result(RESPONSE)

    @staticmethod
    def _failed(entry, ids, method, t, ip) -> Exchange:
        return Exchange(entry["id"], tuple(ids), method, t.url, entry["outcome"], ip=ip,
                        error=entry["error"])


def _header(headers, name: str):
    for k, v in headers:
        if k.lower() == name:
            return v
    return None


@contextmanager
def collecting(transport: ActiveTransport, sink):
    """HAR qanday chiqishda (normal, Ctrl+C, xato) sink(transport.evidence()) ni
    chaqiradi — shu paytgacha yig'ilgan dalil yo'qolmaydi. Ctrl+C / xatoda skan
    to'xtagan deb belgilanadi (complete=False) va istisno qayta ko'tariladi."""
    try:
        yield transport
    except KeyboardInterrupt:
        transport.halt(INTERRUPTED)
        raise
    except BaseException:
        transport.halt(ERROR)
        raise
    finally:
        sink(transport.evidence())
