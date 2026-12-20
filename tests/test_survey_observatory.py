"""scripts/survey_observatory.py: Observatory JSON'idagi set-cookie qiymatlari yashiriladi,
baho, ball va tests o'zgarmaydi (studies/uz100/sampling.md §13, 2026-12-20)."""
import copy
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import survey_observatory as obs  # noqa: E402
from sergak.collectors.http import REDACTED  # noqa: E402

SECRET = "s3cr3t-session-value"

RESULT = {
    "scan": {
        "algorithmVersion": 6, "grade": "B", "score": 70, "statusCode": 200, "error": None,
        "testsFailed": 3, "testsPassed": 7, "testsQuantity": 10,
        "responseHeaders": {
            "content-type": "text/html; charset=utf-8",
            "set-cookie": [f"sid={SECRET}; Path=/; HttpOnly; Secure; SameSite=Lax",
                           f"lang=uz; Path=/"],
            "x-frame-options": "DENY",
        },
    },
    "tests": {
        "cookies": {"pass": False, "result": "cookies-without-secure-flag", "scoreModifier": -20,
                    "data": {"sid": {"domain": "site.example", "httponly": True, "secure": True,
                                     "samesite": "Lax", "path": "/", "expires": None,
                                     "max-age": None, "port": None}}},
        "x-frame-options": {"pass": True, "result": "x-frame-options-sameorigin-or-deny",
                            "scoreModifier": 0, "data": "DENY"},
    },
}


def test_set_cookie_values_hidden_names_and_attributes_kept():
    out = obs.sanitize(RESULT)
    assert out["scan"]["responseHeaders"]["set-cookie"] == [
        f"sid={REDACTED}; Path=/; HttpOnly; Secure; SameSite=Lax",
        f"lang={REDACTED}; Path=/"]
    assert SECRET not in json.dumps(out)


def test_grade_score_and_tests_unchanged():
    before = copy.deepcopy(RESULT)
    out = obs.sanitize(RESULT)
    assert RESULT == before                                   # asl obyekt o'zgarmaydi
    assert out["tests"] == RESULT["tests"]
    for k, v in RESULT["scan"].items():
        if k != "responseHeaders":
            assert out["scan"][k] == v
    other = {k: v for k, v in out["scan"]["responseHeaders"].items() if k != "set-cookie"}
    assert other == {"content-type": "text/html; charset=utf-8", "x-frame-options": "DENY"}


@pytest.mark.parametrize("key,value,expected", [
    ("Set-Cookie", f"a={SECRET}; Secure", f"a={REDACTED}; Secure"),     # registr, bitta satr
    ("set-cookie", f"flag", f"flag={REDACTED}"),                        # qiymatsiz cookie
    ("set-cookie", [], []),
])
def test_shapes(key, value, expected):
    out = obs.sanitize({"scan": {"responseHeaders": {key: value}}, "tests": {}})
    assert out["scan"]["responseHeaders"][key] == expected


def test_without_headers_or_on_error_result():
    assert obs.sanitize({"scan": {"error": "site down"}}) == {"scan": {"error": "site down"}}
    assert obs.sanitize({}) == {}


def test_token_headers_and_urls_redacted_everywhere():
    """Kengaytirilgan yashirish (DECISIONS 105): token nomli sarlavhalar, Location va
    tests ichidagi URL'lar (redirection.route/destination, SRI kalitlari)."""
    res = copy.deepcopy(RESULT)
    res["scan"]["responseHeaders"].update({
        "x-csrf-token": SECRET, "location": f"/app;jsessionid={SECRET}"})
    res["tests"]["redirection"] = {
        "pass": True, "result": "redirection-to-https", "scoreModifier": 0,
        "destination": f"https://site.example/home?sid={SECRET}",
        "route": ["http://site.example/", f"https://site.example/;jsessionid={SECRET}"],
        "redirects": True}
    res["tests"]["subresource-integrity"] = {
        "pass": True, "result": "sri-implemented-and-external-scripts-loaded-securely",
        "scoreModifier": 5,
        "data": {f"https://cdn.example/a.js?token={SECRET}": {"crossorigin": "anonymous",
                                                              "integrity": "sha384-x"}}}
    out = obs.sanitize(res)
    assert SECRET not in json.dumps(out)
    h = out["scan"]["responseHeaders"]
    assert h["x-csrf-token"] == REDACTED
    assert h["location"] == f"/app;jsessionid={REDACTED}"
    assert h["x-frame-options"] == "DENY"
    red = out["tests"]["redirection"]
    assert red["route"] == ["http://site.example/", f"https://site.example/;jsessionid={REDACTED}"]
    assert red["destination"] == f"https://site.example/home?sid={REDACTED}"
    for name, test in res["tests"].items():                 # baholash maydonlari o'zgarmaydi
        for k in ("pass", "result", "scoreModifier"):
            assert out["tests"][name][k] == test[k]
    assert out["tests"]["cookies"] == res["tests"]["cookies"]


def test_unexpected_type_fails_loudly():
    with pytest.raises(ValueError):
        obs.sanitize({"scan": {"responseHeaders": {"set-cookie": {"x": 1}}}})
