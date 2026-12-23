"""Yadro testlari. Tarmoqsiz: barcha dalillar qo'lda yaratiladi."""
import importlib.util

import pytest

from sergak import registry
from sergak.checks.base import Check, Finding, Phase, Status
from sergak.checks.headers import (ClickjackingCheck, COOPCheck, CookieCheck, CSPCheck,
                                   DisclosureCheck, HSTSCheck, PermissionsPolicyCheck,
                                   ReferrerPolicyCheck, XContentTypeOptionsCheck,
                                   XFrameOptionsCheck, XXSSProtectionCheck)
from sergak.collectors.http import REDACTED, redact
from sergak.engine import Engine, PolicyViolation
from sergak.evidence import Evidence


def ev(headers, url="https://t.uz") -> Evidence:
    return Evidence(url=url, final_url=url, status_code=200, headers=list(headers))


def run(check, header, *values, url="https://t.uz") -> Finding:
    return check.run(ev([(header, v) for v in values], url=url))


# --- CSP (XSS nazorati) ------------------------------------------------------

CSP = "Content-Security-Policy"


@pytest.mark.parametrize("value,q", [
    ("default-src 'self'", 1.0),
    ("script-src 'none'", 1.0),
    ("script-src 'self' 'unsafe-inline'", 0.0),
    ("script-src 'self' 'unsafe-inline' 'nonce-abc'", 1.0),       # nonce bilan e'tiborsiz
    ("script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'", 1.0),
    ("script-src 'self' 'unsafe-eval'", 0.5),
    ("script-src 'self' *.cdn.uz", 0.5),
    ("script-src 'self' https:", 0.0),
    ("default-src *", 0.0),
    ("img-src 'self'", 0.0),                                       # skriptlar cheklanmagan
])
def test_csp_quality(value, q):
    assert run(CSPCheck(), CSP, value).quality == q


def test_csp_report_only_is_present_but_useless():
    f = run(CSPCheck(), "Content-Security-Policy-Report-Only", "default-src 'self'")
    assert (f.status, f.quality) == (Status.MISCONFIGURED, 0.0)


def test_csp_frame_ancestors_only_is_not_an_xss_control():
    e = ev([(CSP, "frame-ancestors 'none'")])
    assert CSPCheck().run(e).status == Status.MISSING
    assert ClickjackingCheck().run(e).status == Status.OK


def test_multiple_csp_strictest_wins():
    assert run(CSPCheck(), CSP, "default-src *", "script-src 'self'").quality == 1.0


# --- HSTS --------------------------------------------------------------------

@pytest.mark.parametrize("value,q", [
    ("max-age=31536000; includeSubDomains", 1.0),
    ("max-age=2592000", 0.5),
    ("max-age=3600", 0.0),
    ("max-age=0", 0.0),
    ("includeSubDomains", 0.0),
])
def test_hsts(value, q):
    assert run(HSTSCheck(), "Strict-Transport-Security", value).quality == q


def test_hsts_over_http_is_ignored_by_browsers():
    f = run(HSTSCheck(), "Strict-Transport-Security", "max-age=31536000", url="http://t.uz")
    assert (f.present, f.quality) == (True, 0.0)


# --- Clickjacking, XFO, XCTO, XXP --------------------------------------------

@pytest.mark.parametrize("headers,q", [
    ([("X-Frame-Options", "DENY")], 1.0),
    ([("X-Frame-Options", "ALLOW-FROM https://a.uz")], 0.0),
    ([(CSP, "frame-ancestors 'self'"), ("X-Frame-Options", "ALLOW-FROM x")], 1.0),
    ([(CSP, "frame-ancestors *")], 0.0),
    # rules-v2.4: HTML algoritmi — zid qiymatlar to'plami freymni butunlay bloklaydi.
    ([("X-Frame-Options", "DENY"), ("X-Frame-Options", "SAMEORIGIN")], 1.0),
])
def test_clickjacking(headers, q):
    assert ClickjackingCheck().run(ev(headers)).quality == q


@pytest.mark.parametrize("check,header,value,status", [
    (XFrameOptionsCheck(), "X-Frame-Options", "sameorigin", Status.OK),
    (XFrameOptionsCheck(), "X-Frame-Options", "yes", Status.MISCONFIGURED),
    (XContentTypeOptionsCheck(), "X-Content-Type-Options", "nosniff", Status.OK),
    (XContentTypeOptionsCheck(), "X-Content-Type-Options", "sniff", Status.MISCONFIGURED),
    (XXSSProtectionCheck(), "X-XSS-Protection", "0", Status.OK),
    (XXSSProtectionCheck(), "X-XSS-Protection", "1;mode=block", Status.OK),
    (XXSSProtectionCheck(), "X-XSS-Protection", "1", Status.MISCONFIGURED),
])
def test_simple_headers(check, header, value, status):
    assert run(check, header, value).status == status


# --- Yangi v2 nazoratlari ----------------------------------------------------

@pytest.mark.parametrize("values,q", [
    (["strict-origin-when-cross-origin"], 1.0),
    (["no-referrer, strict-origin-when-cross-origin"], 1.0),
    (["strict-origin", "unsafe-url"], 0.0),                 # oxirgisi amal qiladi
    (["origin"], 0.5),
    (["no-referrer-when-downgrade"], 0.0),
    (["yolg'on"], 0.0),
])
def test_referrer(values, q):
    assert run(ReferrerPolicyCheck(), "Referrer-Policy", *values).quality == q


@pytest.mark.parametrize("value,q", [
    ("camera=(), microphone=(), geolocation=(self)", 1.0),
    ('geolocation=(self "https://map.uz")', 1.0),
    ("fullscreen=(self)", 0.5),
    ("camera=*, geolocation=*", 0.0),
    ("camera 'none'; geolocation 'none'", 0.0),             # eski Feature-Policy sintaksisi
])
def test_permissions_policy(value, q):
    assert run(PermissionsPolicyCheck(), "Permissions-Policy", value).quality == q


@pytest.mark.parametrize("value,q", [
    ("same-origin", 1.0), ("same-origin; report-to=x", 1.0),
    ("same-origin-allow-popups", 0.5), ("unsafe-none", 0.0),
])
def test_coop(value, q):
    assert run(COOPCheck(), "Cross-Origin-Opener-Policy", value).quality == q


def test_cookies():
    c = CookieCheck()
    assert c.run(ev([])).status == Status.NOT_APPLICABLE
    assert run(c, "Set-Cookie", "sid=x; Secure; HttpOnly; SameSite=Lax").quality == 1.0
    assert run(c, "Set-Cookie", "sid=x; Secure", "lang=uz; Secure").quality == 0.5
    assert run(c, "Set-Cookie", "PHPSESSID=x; SameSite=None").quality == 0.0
    assert run(c, "Set-Cookie", "a=1", "b=2").status == Status.MISSING
    # HTTP saytda Secure talab qilinmaydi (u yerda Secure cookie o'rnatilmaydi)
    assert run(c, "Set-Cookie", "lang=uz; SameSite=Lax", url="http://t.uz").quality == 1.0


def test_disclosure():
    d = DisclosureCheck()
    assert run(d, "Server", "nginx").status == Status.OK
    assert run(d, "Server", "nginx/1.18.0").status == Status.MISCONFIGURED
    assert run(d, "X-Powered-By", "PHP/7.4.3").status == Status.MISCONFIGURED


def test_cookie_values_are_redacted():
    assert redact("Set-Cookie", "sid=SECRET123; Secure") == f"sid={REDACTED}; Secure"
    assert redact("Server", "nginx") == "nginx"


# --- sergak-v2: P, E, T ------------------------------------------------------

GOOD = [
    (CSP, "default-src 'self'; script-src 'self' 'nonce-r4nd'"),
    ("Strict-Transport-Security", "max-age=31536000"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), geolocation=(self)"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Set-Cookie", "sid=x; Secure; HttpOnly; SameSite=Lax"),
    ("X-XSS-Protection", "0"),
]
# Hammasi bor, hammasi ishlamaydi -> sof soxta xavfsizlik.
THEATER = [
    (CSP, "default-src * 'unsafe-inline'"),
    ("Strict-Transport-Security", "max-age=0"),
    ("X-Frame-Options", "ALLOW-FROM https://a.uz"),
    ("X-Content-Type-Options", "sniff"),
    ("Referrer-Policy", "unsafe-url"),
    ("Permissions-Policy", "camera 'none'"),
    ("Cross-Origin-Opener-Policy", "unsafe-none"),
    ("Set-Cookie", "PHPSESSID=x; SameSite=None"),
    ("X-XSS-Protection", "1"),
    ("Server", "Apache/2.4.41"),
]


def v2(headers, url="https://t.uz"):
    return Engine().analyze(ev(headers, url)).scores["sergak-v2"]


def test_v2_fully_effective():
    s = v2(GOOD)
    assert (s.P, s.E, s.T, s.is_theater, s.hygiene_issues) == (100.0, 100.0, 0.0, False, [])


def test_v2_pure_theater():
    s = v2(THEATER)
    assert (s.P, s.E, s.T, s.is_theater) == (100.0, 0.0, 1.0, True)
    # Har bir hissa 0.1 gacha yaxlitlanadi, yig'indida kichik xato bo'lishi mumkin.
    assert sum(s.breakdown.values()) == pytest.approx(s.P - s.E, abs=0.05 * len(s.breakdown))
    # Teng qatlam og'irliklarida transport qatlami (bu yerda faqat HSTS) umumiy
    # ballning yarmini belgilaydi, shuning uchun eng katta hissa — hsts.
    assert list(s.breakdown)[:2] == ["hsts", "csp"]
    assert s.hygiene_issues == ["Texnologiya oshkor qilinishi — Server: Apache/2.4.41",
                                "X-XSS-Protection — 1"]


def test_v2_partial():
    # CSP q=0.5: browser qatlamida 25/80 og'irlikning yarmi yo'qoladi.
    headers = [(CSP, "script-src 'self' 'unsafe-eval'")] + GOOD[1:]
    s = v2(headers)
    assert (s.layers["browser"].P, s.layers["browser"].E) == (100.0, 84.4)
    assert (s.layers["transport"].P, s.layers["transport"].E) == (100.0, 100.0)
    assert (s.P, s.E, s.T, s.is_theater) == (100.0, 92.2, 0.08, False)


def test_v2_layers_isolate_where_theater_is():
    # Brauzer himoyasi to'liq ishlaydi, transport esa soxta (HSTS max-age=0).
    headers = [h for h in GOOD if h[0] != "Strict-Transport-Security"]
    s = v2(headers + [("Strict-Transport-Security", "max-age=0")])
    assert s.layers["browser"].T == 0.0
    assert s.layers["transport"].T == 1.0
    assert s.breakdown == {"hsts": 50.0}


def test_v2_not_applicable_excluded_from_denominator():
    s = v2([h for h in GOOD if h[0] != "Set-Cookie"])
    assert s.not_applicable == ["cookies", "https_redirect"]
    assert (s.P, s.E) == (100.0, 100.0)


def test_https_redirect():
    from sergak.checks.transport import HTTPSRedirectCheck
    c = HTTPSRedirectCheck()
    ok = Evidence("http://t.uz", "https://t.uz/", 200, [],
                  redirect_chain=["http://t.uz", "https://t.uz/"])
    stays_http = Evidence("http://t.uz", "http://t.uz/", 200, [])
    assert c.run(ok).status == Status.OK
    assert c.run(stays_http).status == Status.MISSING
    assert c.run(ev([])).status == Status.NOT_APPLICABLE       # https:// dan boshlangan


def test_v2_nothing_deployed():
    s = v2([])
    assert (s.P, s.E, s.T, s.is_theater) == (0.0, 0.0, None, False)


def test_low_coverage_is_not_theater_even_if_broken():
    # Faqat bitta nazorat bor va u ishlamaydi: T = 1, lekin P past -> theater emas
    s = v2([("X-Content-Type-Options", "sniff")])
    assert s.T == 1.0 and s.P < 50 and not s.is_theater


# --- sergak-v1: Sₙ (regressiya) ----------------------------------------------

V1_GOOD = [(CSP, "default-src 'self'"), ("Strict-Transport-Security", "max-age=31536000"),
           ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"),
           ("X-XSS-Protection", "0")]
V1_BAD = [(CSP, "default-src *"), ("Strict-Transport-Security", "max-age=0"),
          ("X-Frame-Options", "ALLOW-FROM https://a.uz"), ("X-Content-Type-Options", "sniff"),
          ("X-XSS-Protection", "1")]


@pytest.mark.parametrize("headers,sn,n", [
    (V1_GOOD, 100, 0),
    (V1_BAD, 75, 5),
    (V1_GOOD[:2], 55, 0),
    ([], 0, 0),
])
def test_v1_sn(headers, sn, n):
    s = Engine().analyze(ev(headers)).scores["sergak-v1"]
    assert (s.sn, s.n) == (sn, n)


def test_error_page_report_is_invalid():
    e = Evidence("https://t.uz", "https://t.uz", 403, [])
    assert not Engine().analyze(e).valid
    assert Engine().analyze(ev(GOOD)).valid


def test_evidence_roundtrip_gives_same_scores():
    e = ev(THEATER)
    assert Engine().analyze(Evidence.from_dict(e.to_dict())).scores == Engine().analyze(e).scores


# --- Faza cheklovi va SSRF ---------------------------------------------------

@pytest.mark.skipif(importlib.util.find_spec("sergak_active") is not None,
                    reason="sergak-active o'rnatilgan: bu test plaginsiz muhit uchun")
def test_passive_engine_has_no_active_checks():
    assert all(c.phase == Phase.PASSIVE for c in Engine().checks())
    Engine().assert_passive_only()


def test_server_refuses_to_start_if_active_plugin_loaded(monkeypatch):
    class FakeActive(Check):
        check_id, name, phase = "fake_active", "Fake", Phase.ACTIVE
        def run(self, evidence): return self.finding(present=True, quality=1)

    monkeypatch.setitem(registry._REGISTRY, "fake_active", FakeActive)
    engine = Engine()
    assert "fake_active" not in [c.check_id for c in engine.checks()]
    with pytest.raises(PolicyViolation):
        engine.assert_passive_only()


def test_private_targets_blocked():
    from sergak.collectors.netguard import BlockedTarget, check_url
    for url in ["http://127.0.0.1", "http://10.0.0.5", "http://169.254.169.254",
                "http://localhost", "file:///etc/passwd"]:
        with pytest.raises(BlockedTarget):
            check_url(url)
