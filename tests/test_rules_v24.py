"""rules-v2.4 (DECISIONS 103): takroriy/vergulli X-Frame-Options va
X-Content-Type-Options brauzer algoritmlari bo'yicha, RFC 5746'siz server
(legacy renegotiation) va hujjatlashtirilgan challenge sahifasi.

Manbalar (studies/uz100/analysis-plan.md §10):
- XFO: WHATWG HTML "check a navigation response's adherence to X-Frame-Options"
  (whatwg/html da2035843288) va uning misollar jadvali;
- XCTO: WHATWG Fetch §3.6 "determine nosniff";
- Fetch "get, decode, and split" — qiymatlarni ajratish.
"""
from functools import partial
import ssl

import httpx
import pytest

from sergak.checks.base import Status
from sergak.checks.headers import (ClickjackingCheck, XContentTypeOptionsCheck,
                                   XFrameOptionsCheck, XFO_MIXED_ISSUE, split_header_values)
from sergak.checks.transport import (LEGACY_RENEGOTIATION_ISSUE, LEGACY_RENEGOTIATION_Q,
                                     TLSProtocolCheck)
from sergak.collectors import http
from sergak.collectors import tls as tlscol
from sergak.engine import Engine, Report
from sergak.evidence import Evidence, RequestLog

from test_measurement import DER, _cert_err

XFO, XCTO, CSP = "X-Frame-Options", "X-Content-Type-Options", "Content-Security-Policy"


def ev(headers, status=200, tls=None):
    return Evidence("https://t.uz/", "https://t.uz/", status, list(headers),
                    redirect_chain=["https://t.uz/"], tls=tls)


# --- Fetch: get, decode, and split -------------------------------------------

@pytest.mark.parametrize("values,expected", [
    (["nosniff"], ["nosniff"]),
    (["SAMEORIGIN, SAMEORIGIN"], ["SAMEORIGIN", "SAMEORIGIN"]),
    (["SAMEORIGIN", "DENY"], ["SAMEORIGIN", "DENY"]),           # alohida qatorlar birlashadi
    (["SAMEORIGIN,"], ["SAMEORIGIN", ""]),                       # bo'sh qiymat qoladi
    ([" a ,\tb "], ["a", "b"]),                                  # HTTP bo'shliqlari olinadi
    (['x"a,b"y, z'], ['x"a,b"y', "z"]),                          # qo'shtirnoq ichidagi vergul
    (['"a\\",b", c'], ['"a\\",b"', "c"]),                        # ekranlangan qo'shtirnoq
    ([""], [""]),
])
def test_split_header_values(values, expected):
    assert split_header_values(values) == expected


# --- X-Frame-Options: HTML spetsifikatsiyasidagi misollar jadvali -------------
# Spetsifikatsiya: "The same results are obtained whether the values are
# delivered in a single header whose value is comma-delimited, or in
# multiple headers." — shuning uchun har holat ikki shaklda ham tekshiriladi.

SPEC_TABLE = [
    # (qiymatlar, spetsifikatsiya natijasi, q, izoh bormi)
    (["DENY"], "embedding disallowed", 1.0, False),
    (["SAMEORIGIN"], "same-origin embedding allowed", 1.0, False),
    (["INVALID"], "embedding allowed", 0.0, True),
    (["ALLOWALL"], "embedding allowed", 0.0, True),
    (["ALLOW-FROM=https://example.com/"], "embedding allowed (from anywhere)", 0.0, True),
    (["SAMEORIGIN", "SAMEORIGIN"], "same-origin embedding allowed", 1.0, False),
    (["SAMEORIGIN", "DENY"], "embedding disallowed", 1.0, True),
    (["SAMEORIGIN", ""], "embedding disallowed", 1.0, True),
    (["SAMEORIGIN", "ALLOWALL"], "embedding disallowed", 1.0, True),
    (["SAMEORIGIN", "INVALID"], "embedding disallowed", 1.0, True),
    (["ALLOWALL", "INVALID"], "embedding disallowed", 1.0, True),
    (["ALLOWALL", ""], "embedding disallowed", 1.0, True),
    (["INVALID", "INVALID"], "embedding allowed", 0.0, True),
]


@pytest.mark.parametrize("form", ["one_line", "separate_lines"])
@pytest.mark.parametrize("values,spec,q,has_issue", SPEC_TABLE)
def test_xfo_follows_html_spec_table(values, spec, q, has_issue, form):
    lines = [", ".join(values)] if form == "one_line" else values
    headers = [(XFO, v) for v in lines]
    for check in (XFrameOptionsCheck(), ClickjackingCheck()):
        f = check.run(ev(headers))
        assert (f.present, f.quality) == (True, q), (check.check_id, spec)
        assert f.status == (Status.OK if q == 1.0 else Status.MISCONFIGURED)
        assert bool(f.issues) == has_issue


def test_xfo_case_insensitive_duplicates_are_one_value():
    f = XFrameOptionsCheck().run(ev([(XFO, "sameorigin, SameOrigin")]))
    assert (f.quality, f.issues) == (1.0, [])


def test_xfo_mixed_values_note_says_browser_blocks_framing():
    f = ClickjackingCheck().run(ev([(XFO, "SAMEORIGIN, DENY")]))
    assert f.issues == [XFO_MIXED_ISSUE]


def test_csp_frame_ancestors_still_overrides_xfo():
    f = ClickjackingCheck().run(ev([(CSP, "frame-ancestors 'self'"), (XFO, "INVALID, INVALID")]))
    assert f.quality == 1.0 and f.observed == ["CSP frame-ancestors 'self'"]


# --- X-Content-Type-Options: Fetch §3.6 determine nosniff --------------------

@pytest.mark.parametrize("lines,q", [
    (["nosniff"], 1.0),
    (["NoSniff"], 1.0),
    (["nosniff, nosniff"], 1.0),
    (["nosniff", "nosniff"], 1.0),
    (["nosniff", "foo"], 1.0),          # faqat birinchi qiymat hal qiladi — zid qiymat cheki yo'q
    (["nosniff, foo"], 1.0),
    (["foo, nosniff"], 0.0),
    (["foo", "nosniff"], 0.0),
    ([", nosniff"], 0.0),               # birinchi qiymat bo'sh
    ([""], 0.0),
])
def test_xcto_uses_first_value_only(lines, q):
    f = XContentTypeOptionsCheck().run(ev([(XCTO, v) for v in lines]))
    assert (f.present, f.quality) == (True, q)
    assert (f.issues == []) == (q == 1.0)


def test_hsts_duplicate_logic_unchanged():
    from sergak.checks.base import CONFLICT_ISSUE
    from sergak.checks.headers import HSTSCheck
    hsts = "Strict-Transport-Security"
    same = HSTSCheck().run(ev([(hsts, "max-age=31536000")] * 2))
    diff = HSTSCheck().run(ev([(hsts, "max-age=31536000"), (hsts, "max-age=0")]))
    assert same.quality == 1.0
    assert diff.quality == 0.5 and CONFLICT_ISSUE in diff.issues


# --- Legacy renegotiation: HTTP kollektori -----------------------------------

def _legacy_fail(request):
    try:
        e = ssl.SSLError(1, "[SSL: UNSAFE_LEGACY_RENEGOTIATION_DISABLED] unsafe legacy "
                            "renegotiation disabled")
        e.reason = "UNSAFE_LEGACY_RENEGOTIATION_DISABLED"
        raise e
    except ssl.SSLError as e:
        raise httpx.ConnectError("[SSL: UNSAFE_LEGACY_RENEGOTIATION_DISABLED]",
                                 request=request) from e


def _cert_fail(request):
    try:
        raise _cert_err()
    except ssl.SSLCertVerificationError as e:
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED]", request=request) from e


LEGACY_HOSTS = {"legacy.uz", "both.uz", "again.uz"}


def _handler(verify, legacy, request):
    host = request.url.host
    if request.url.scheme == "https" and host in LEGACY_HOSTS and (not legacy or host == "again.uz"):
        _legacy_fail(request)
    if verify and host == "both.uz":
        _cert_fail(request)
    return httpx.Response(200, headers={XFO: "DENY"})


@pytest.fixture
def legacy_http(monkeypatch):
    made = []

    def client(verify, timeout, legacy=False):
        made.append((verify, legacy))
        return httpx.Client(transport=httpx.MockTransport(partial(_handler, verify, legacy)),
                            follow_redirects=False)
    monkeypatch.setattr(http, "_client", client)
    monkeypatch.setattr(http.netguard, "check_url", lambda url: None)
    return made


def test_legacy_server_retried_once_with_legacy_option(legacy_http):
    e = http.collect("https://legacy.uz/")
    assert e.status_code == 200 and e.http_tls_verified is True
    assert [(r.verified, r.tls_legacy, r.status_code, bool(r.error)) for r in e.requests] == [
        (True, False, None, True),          # oddiy urinish: legacy xatosi
        (True, True, 200, False),           # bitta qayta urinish, sertifikat tekshiruvi bilan
    ]
    assert legacy_http == [(True, False), (True, True)]


def test_legacy_retry_with_certificate_error_goes_unverified(legacy_http):
    e = http.collect("https://both.uz/")
    assert [(r.verified, r.tls_legacy) for r in e.requests] == [
        (True, False), (True, True), (False, True)]
    assert e.http_tls_verified is False and e.tls_errors[0]["code"] == 10


def test_legacy_retry_is_not_repeated(legacy_http):
    with pytest.raises(httpx.ConnectError):
        http.collect("https://again.uz/")


def test_other_tls_errors_do_not_trigger_legacy_retry(monkeypatch):
    made = []

    def handler(request):
        raise httpx.ConnectError("[SSL: UNSUPPORTED_PROTOCOL]", request=request)

    def client(verify, timeout, legacy=False):
        made.append(legacy)
        return httpx.Client(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(http, "_client", client)
    monkeypatch.setattr(http.netguard, "check_url", lambda url: None)
    with pytest.raises(httpx.ConnectError):
        http.collect("https://proto.uz/")
    assert made == [False]


def test_legacy_ssl_context_only_adds_the_option():
    for verify in (True, False):
        ctx = http.legacy_ssl_context(verify)
        base = httpx.create_ssl_context(verify=verify)
        assert ctx.options & tlscol.LEGACY_SERVER_CONNECT
        assert not base.options & tlscol.LEGACY_SERVER_CONNECT
        assert (ctx.verify_mode, ctx.check_hostname) == (base.verify_mode, base.check_hostname)


def test_legacy_constant_falls_back_to_openssl_value_without_ssl_attribute(monkeypatch):
    """Python 3.10/3.11 holati: ssl.OP_LEGACY_SERVER_CONNECT yo'q -> 0x4; legacy kontekstlar
    ssl atributiga murojaat qilmaydi, ya'ni AttributeError (skan to'xtashi) yo'q."""
    monkeypatch.delattr(ssl, "OP_LEGACY_SERVER_CONNECT", raising=False)
    assert tlscol._legacy_server_connect() == 0x4
    assert tlscol._context(True, legacy=True).options & 0x4
    assert http.legacy_ssl_context(True).options & 0x4


@pytest.mark.skipif(not hasattr(ssl, "OP_LEGACY_SERVER_CONNECT"), reason="Python < 3.12")
def test_legacy_constant_equals_ssl_on_312_plus():
    assert tlscol.LEGACY_SERVER_CONNECT == ssl.OP_LEGACY_SERVER_CONNECT == 0x4


def test_tls_legacy_serialized_only_when_true():
    e = ev([])
    e.requests = [RequestLog("GET", "https://t.uz/", 200),
                  RequestLog("GET", "https://t.uz/", 200, tls_legacy=True)]
    reqs = e.to_dict()["requests"]
    assert "tls_legacy" not in reqs[0] and reqs[1]["tls_legacy"] is True
    assert Evidence.from_dict(e.to_dict()).requests == e.requests


# --- Legacy renegotiation: TLS kollektori va tls_protocol --------------------

def _legacy_ssl_error():
    e = ssl.SSLError(1, "unsafe legacy renegotiation disabled")
    e.reason = "UNSAFE_LEGACY_RENEGOTIATION_DISABLED"
    return e


def fake_tls(monkeypatch, plan):
    plan, calls = list(plan), []

    def handshake(host, port, ctx, timeout):
        calls.append((ctx.verify_mode == ssl.CERT_REQUIRED,
                      bool(ctx.options & tlscol.LEGACY_SERVER_CONNECT)))
        step = plan.pop(0)
        if step is not None:
            raise step
        return {"protocol": "TLSv1.2", "cipher": "ECDHE-RSA-AES128-GCM-SHA256",
                "cipher_bits": 128, "der": DER}
    monkeypatch.setattr(tlscol, "_handshake", handshake)
    return calls


def test_tls_collector_legacy_retry(monkeypatch):
    calls = fake_tls(monkeypatch, [_legacy_ssl_error(), None])
    data, log = tlscol.collect("https://t.uz/", block_private=False)
    assert calls == [(True, False), (True, True)]
    assert data["legacy_renegotiation"] is True and data["verified"] is True
    assert [(r.tls_legacy, bool(r.error)) for r in log] == [(False, True), (True, False)]
    f = TLSProtocolCheck().run(ev([], tls=data))
    assert (f.status, f.quality) == (Status.MISCONFIGURED, LEGACY_RENEGOTIATION_Q)
    assert f.issues == [LEGACY_RENEGOTIATION_ISSUE]


def test_tls_collector_legacy_then_certificate_error(monkeypatch):
    calls = fake_tls(monkeypatch, [_legacy_ssl_error(), _cert_err(), None])
    data, _ = tlscol.collect("https://t.uz/", block_private=False)
    assert calls == [(True, False), (True, True), (False, True)]
    assert data["legacy_renegotiation"] is True and data["verify_code"] == 10


def test_tls_collector_legacy_retry_only_once(monkeypatch):
    calls = fake_tls(monkeypatch, [_legacy_ssl_error(), _legacy_ssl_error()])
    data, log = tlscol.collect("https://t.uz/", block_private=False)
    assert calls == [(True, False), (True, True)] and len(log) == 2
    assert data["handshake_error"] == "UNSAFE_LEGACY_RENEGOTIATION_DISABLED"
    assert TLSProtocolCheck().run(ev([], tls=data)).status == Status.NOT_MEASURED


def test_tls_collector_without_legacy_error_has_no_flag(monkeypatch):
    calls = fake_tls(monkeypatch, [None])
    data, _ = tlscol.collect("https://t.uz/", block_private=False)
    assert calls == [(True, False)] and "legacy_renegotiation" not in data


@pytest.mark.parametrize("proto,cipher,q", [
    ("TLSv1.3", "TLS_AES_128_GCM_SHA256", 0.5),
    ("TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256", 0.5),
    ("TLSv1.2", "ECDHE-RSA-AES128-SHA", 0.5),        # CBC va legacy: ikkalasi ham 0.5 chegara
    ("TLSv1", "ECDHE-RSA-AES128-SHA", 0.0),
])
def test_tls_protocol_legacy_caps_quality(proto, cipher, q):
    tls = {"host": "t.uz", "port": 443, "protocol": proto, "cipher": cipher,
           "verified": True, "legacy_renegotiation": True}
    f = TLSProtocolCheck().run(ev([], tls=tls))
    assert f.quality == q and LEGACY_RENEGOTIATION_ISSUE in f.issues


# --- Challenge sahifasi: faqat yaroqlilik -----------------------------------

@pytest.mark.parametrize("headers,status,valid", [
    ([("cf-mitigated", "challenge")], 403, False),
    ([("CF-Mitigated", "Challenge")], 200, False),      # registr va status kodidan qat'i nazar
    ([("x-amzn-waf-action", "challenge")], 202, False),
    ([("x-amzn-waf-action", "captcha")], 405, False),
    ([("x-amzn-waf-action", "captcha")], 200, False),
    ([("cf-mitigated", "other")], 200, True),           # hujjatda yagona qiymat — challenge
    ([("x-amzn-waf-action", "block")], 200, True),
    ([("cf-ray", "abc")], 200, True),                    # Cloudflare orqali, challenge emas
    ([], 200, True),
    ([], 404, False),
])
def test_challenge_marker_sets_valid_false(headers, status, valid):
    e = ev(headers + [(XFO, "DENY")], status=status)
    rep = Engine().analyze(e)
    assert rep.valid is valid
    assert (rep.invalid_reason is None) is valid
    assert rep.to_dict()["valid"] is valid


def test_challenge_does_not_change_scores():
    plain = Engine().analyze(ev([(XFO, "DENY")]))
    chal = Engine().analyze(ev([(XFO, "DENY"), ("cf-mitigated", "challenge")]))
    assert chal.valid is False and plain.valid is True
    assert [(f.check_id, f.status, f.quality) for f in chal.findings] == \
        [(f.check_id, f.status, f.quality) for f in plain.findings]
    from dataclasses import asdict
    assert {k: asdict(s) for k, s in chal.scores.items()} == \
        {k: asdict(s) for k, s in plain.scores.items()}


def test_challenge_reason_and_reload():
    rep = Engine().analyze(ev([("cf-mitigated", "challenge")]))
    assert rep.invalid_reason == "challenge sahifasi (cf-mitigated: challenge)"
    again = Report.from_dict(rep.to_dict())
    assert again.valid is False
