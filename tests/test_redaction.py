"""DECISIONS 105 / studies/uz100/sampling.md §13 (2026-12-20): saqlanadigan dalilda sessiya
va token qiymatlari yo'q — Set-Cookie, token nomli sarlavhalar, Location va zanjirdagi
URL'lardagi sessiya parametrlari. Baholash (sxema, host, xavfsizlik sarlavhalari) o'zgarmaydi."""
import json
import re
from functools import partial
from pathlib import Path

import httpx
import pytest

from sergak.collectors import http
from sergak.collectors.http import (REDACTED, SENSITIVE_HEADER, URL_HEADERS, redact,
                                    redact_url)

SECRET = "S3CR3Tvalue42"


@pytest.mark.parametrize("url,expected", [
    (f"https://a.uz/app;jsessionid={SECRET}", f"https://a.uz/app;jsessionid={REDACTED}"),
    (f"https://a.uz/app;JSESSIONID={SECRET}?x=1", f"https://a.uz/app;JSESSIONID={REDACTED}?x=1"),
    (f"https://a.uz/?lang=uz&sid={SECRET}&page=2", f"https://a.uz/?lang=uz&sid={REDACTED}&page=2"),
    (f"https://a.uz/?token={SECRET}", f"https://a.uz/?token={REDACTED}"),
    (f"https://a.uz/?PHPSESSID={SECRET}", f"https://a.uz/?PHPSESSID={REDACTED}"),
    (f"https://sso.a.uz/login?ticket={SECRET}", f"https://sso.a.uz/login?ticket={REDACTED}"),
    (f"https://a.uz/cb#access_token={SECRET}&state=1", f"https://a.uz/cb#access_token={REDACTED}&state=1"),
    (f"/(S({SECRET}))/default.aspx", f"/(S({REDACTED}))/default.aspx"),
    (f"0; url=/home?session_id={SECRET}", f"0; url=/home?session_id={REDACTED}"),
])
def test_redact_url_hides_session_parameters(url, expected):
    assert redact_url(url) == expected


@pytest.mark.parametrize("url", [
    "https://a.uz/", "https://a.uz/uz/?lang=uz&page=2", "https://a.uz/?id=5&sort=date",
    "https://a.uz/?tokens_page=1&sidebar=0",          # nom aynan mos kelishi kerak
    "https://a.uz/news/session-2026", "https://a.uz/sid/report",
])
def test_redact_url_leaves_ordinary_urls(url):
    assert redact_url(url) == url


def test_header_redaction():
    assert redact("Set-Cookie", f"sid={SECRET}; Secure") == f"sid={REDACTED}; Secure"
    for name in ("X-CSRF-Token", "X-XSRF-TOKEN", "X-Session-Id", "X-Api-Key", "csrf-token"):
        assert redact(name, SECRET) == REDACTED
    assert redact("Location", f"/app;jsessionid={SECRET}") == f"/app;jsessionid={REDACTED}"
    assert redact("Refresh", f"0; url=/?sid={SECRET}") == f"0; url=/?sid={REDACTED}"
    assert redact("Server", "nginx") == "nginx"
    assert redact("Content-Security-Policy", "default-src 'self'") == "default-src 'self'"


def test_no_header_read_by_checks_is_redacted():
    """Tekshiruvlar o'qiydigan sarlavhalar hech qachon yashirilmaydi (baho o'zgarmaydi)."""
    root = Path(__file__).resolve().parent.parent / "sergak"
    text = "\n".join(p.read_text(encoding="utf-8")
                     for p in [*root.glob("checks/*.py"), root / "evidence.py"])
    names = {n.lower() for n in re.findall(r"[\"']([A-Za-z]+(?:-[A-Za-z]+)+)[\"']", text)}
    names |= {"strict-transport-security", "content-security-policy", "x-frame-options",
              "x-content-type-options", "referrer-policy", "permissions-policy",
              "cross-origin-opener-policy", "cross-origin-embedder-policy",
              "cross-origin-resource-policy", "access-control-allow-origin",
              "access-control-allow-credentials", "cf-mitigated", "x-amzn-waf-action"}
    hit = sorted(n for n in names if SENSITIVE_HEADER.search(n) or n in URL_HEADERS)
    assert hit == []


@pytest.fixture
def chain_site(monkeypatch):
    """http://s.uz/ -> https://s.uz/;jsessionid=... -> https://s.uz/home?sid=... (200)."""
    def handler(verify, request):
        url = str(request.url)
        if url == "https://s.uz/":
            return httpx.Response(302, headers={"Location": f"/;jsessionid={SECRET}"})
        if url == f"https://s.uz/;jsessionid={SECRET}":
            return httpx.Response(302, headers={"Location": f"/home?lang=uz&sid={SECRET}"})
        if url == f"https://s.uz/home?lang=uz&sid={SECRET}":
            return httpx.Response(200, headers=[
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Frame-Options", "DENY"),
                ("X-CSRF-Token", SECRET),
                ("Set-Cookie", f"JSESSIONID={SECRET}; Path=/; Secure; HttpOnly")])
        if url == "http://s.uz/":
            return httpx.Response(301, headers={"Location": "https://s.uz/"})
        raise AssertionError(url)
    seen = []

    def make(verify, timeout, legacy=False):
        def h(req):
            seen.append(str(req.url))
            return handler(verify, req)
        return httpx.Client(transport=httpx.MockTransport(h), follow_redirects=False)
    monkeypatch.setattr(http, "_client", make)
    monkeypatch.setattr(http.netguard, "check_url", lambda u: None)
    return seen


def test_collected_evidence_has_no_session_values(chain_site):
    ev = http.collect_site("https://s.uz/", "http://s.uz/", block_private=False)
    # so'rovlar asl URL bilan yuborilgan (zanjir to'g'ri kuzatilgan)
    assert f"https://s.uz/home?lang=uz&sid={SECRET}" in chain_site
    dumped = json.dumps(ev.to_dict())
    assert SECRET not in dumped
    assert ev.final_url == f"https://s.uz/home?lang=uz&sid={REDACTED}"
    assert ev.redirect_chain == ["https://s.uz/", f"https://s.uz/;jsessionid={REDACTED}",
                                 f"https://s.uz/home?lang=uz&sid={REDACTED}"]
    assert ev.header_values("X-Frame-Options") == ["DENY"]
    assert ev.header_values("X-CSRF-Token") == [REDACTED]
    assert ev.header_values("Set-Cookie") == [f"JSESSIONID={REDACTED}; Path=/; Secure; HttpOnly"]
    assert ev.http_probe["result"] == "redirect_https"


def test_scores_unchanged_by_redaction(chain_site, monkeypatch):
    """Yashirilgan va yashirilmagan dalil bir xil baholanadi."""
    from sergak.engine import Engine
    from sergak.evidence import Evidence
    ev = http.collect_site("https://s.uz/", "http://s.uz/", block_private=False)
    raw = Evidence.from_dict(json.loads(json.dumps(ev.to_dict()).replace(REDACTED, SECRET)))
    a, b = Engine().analyze(ev).to_dict(), Engine().analyze(raw).to_dict()
    assert a["scores"] == b["scores"]
    assert [(f["check_id"], f["status"], f["quality"]) for f in a["findings"]] == \
        [(f["check_id"], f["status"], f["quality"]) for f in b["findings"]]


def test_attempt_log_error_message_redacted(tmp_path):
    from sergak import research
    e = research.record_attempt(tmp_path / "a.jsonl", url="https://s.uz/", vantage="test",
                                result="failed", stage="scan",
                                error=RuntimeError(f"HTTP esa /x;jsessionid={SECRET} ga"))
    assert SECRET not in json.dumps(e)
