"""scripts/acceptance_scan.py: brauzer qatlamida q < 1 check'lar (tarmoqsiz — skan soxta)."""
import importlib.util
import json
from pathlib import Path

import pytest

from sergak.engine import Engine
from sergak.evidence import Evidence

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("acceptance_scan", ROOT / "scripts" / "acceptance_scan.py")
acc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acc)

TLS = {"host": "x", "port": 443, "verified": True, "verify_code": None,
       "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "issuer": "CN=R11",
       "self_signed": False, "interception_suspected": False}
DNS = {"host": "x", "domain": "x", "reliable": True,
       "spf": {"status": "ok", "records": ["v=spf1 -all"]}, "spf_includes": {},
       "dmarc": {"status": "ok", "records": ["v=DMARC1; p=reject"], "domain": "x"},
       "caa": {"status": "none", "records": [], "domain": None}}
FRONTEND = "https://sergak.sinov.example/"
API = "https://api.sinov.example/"
# api/sergak_api/app.py SECURITY_HEADERS bilan bir xil (api/tests/test_deploy.py tekshiradi).
API_HEADERS = [("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
               ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
               ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
               ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
               ("Cross-Origin-Opener-Policy", "same-origin")]


def report(url, headers):
    return Engine().analyze(Evidence(url, url, 200, list(headers), tls=TLS, dns=DNS,
                                     vantage="sinov", collected_at="2026-11-02T10:00:00+00:00")
                            ).to_dict()


def vercel_headers():
    cfg = json.loads((ROOT / "frontend" / "vercel.json").read_text(encoding="utf-8"))
    return [(h["key"], h["value"]) for h in cfg["headers"][0]["headers"]]


def test_vercel_headers_give_full_browser_layer():
    assert acc.browser_gaps(report(FRONTEND, vercel_headers())) == []


def test_api_headers_give_full_browser_layer():
    assert acc.browser_gaps(report(API, API_HEADERS)) == []


@pytest.mark.parametrize("drop,check", [("Permissions-Policy", "permissions"),
                                        ("Cross-Origin-Opener-Policy", "coop"),
                                        ("Content-Security-Policy", "csp")])
def test_missing_header_is_reported(drop, check):
    gaps = acc.browser_gaps(report(API, [h for h in API_HEADERS if h[0] != drop]))
    assert check in [g["check_id"] for g in gaps]


def test_not_applicable_skipped_not_measured_listed():
    rep = {"findings": [
        {"check_id": "cookies", "status": "not_applicable", "quality": 0.0},
        {"check_id": "csp", "status": "not_measured", "quality": None},
        {"check_id": "xcto", "status": "ok", "quality": 1.0},
        {"check_id": "hsts", "status": "missing", "quality": 0.0},          # transport — emas
        {"check_id": "referrer", "status": "misconfigured", "quality": 0.5,
         "issues": ["unsafe-url"], "recommendation": "strict-origin-when-cross-origin"},
    ]}
    assert [g["check_id"] for g in acc.browser_gaps(rep)] == ["csp", "referrer"]


def test_main_exit_codes_and_output(capsys):
    reps = {FRONTEND: report(FRONTEND, vercel_headers()), API: report(API, API_HEADERS)}
    calls = []

    def fake_scan(url, vantage):
        calls.append((url, vantage))
        return reps[url]
    # Deploy qilingan header'lar bilan: ikkalasi ham to'liq q = 1
    assert acc.main(["--frontend", FRONTEND, "--api", API, "--vantage", "Toshkent"],
                    scan=fake_scan) == 0
    out = capsys.readouterr().out
    assert out.count("brauzer qatlami: hammasi q = 1") == 2
    assert calls == [(FRONTEND, "Toshkent"), (API, "Toshkent")]

    reps[API] = report(API, [h for h in API_HEADERS if h[0] != "Cross-Origin-Opener-Policy"])
    assert acc.main(["--frontend", FRONTEND, "--api", API, "--json"], scan=fake_scan) == 1
    gaps = json.loads(capsys.readouterr().out)["api"]["gaps"]
    assert [g["check_id"] for g in gaps] == ["coop"]


def test_scan_failure_and_https_only(capsys):
    def boom(url, vantage):
        raise acc.ScanFailed(f"{url}: DNS topilmadi")
    assert acc.main(["--frontend", FRONTEND, "--api", API], scan=boom) == 2
    with pytest.raises(SystemExit):
        acc.main(["--frontend", "http://sergak.sinov.example", "--api", API], scan=boom)
