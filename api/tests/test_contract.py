"""Frontend shartnomasi (frontend/README.md): /stats va /scan/{id} shakli.

Bu yerdagi kalitlar ro'yxati frontend/tests/contract.test.js dagi bilan bir xil
bo'lishi kerak — mock.js shu kalitlar bilan tekshiriladi.
"""
import json
from datetime import datetime
from statistics import median

import pytest

from sergak import RULES_VERSION

from sergak.scoring import SERGAK_V2
from sergak_api.models import Scan

from test_stats_api import HSTS, add

STATS_KEYS = {"pool", "rules_version", "n_sites", "n_valid", "n_complete", "n_anonymized",
              "summary", "per_control", "layers", "by_sector", "sites"}
SUMMARY_KEYS = {"median_P", "median_E", "median_T", "theater_share"}
PER_CONTROL_KEYS = {"check_id", "layer", "n", "ok", "misconfigured", "missing",
                    "not_applicable", "not_measured"}
LAYER_KEYS = {"layer", "median_P", "median_E", "median_T"}
SECTOR_KEYS = {"sector", "n", "median_P", "median_E", "median_T", "theater_share"}
SITE_KEYS = {"site", "anonymized", "sector", "complete", "P", "E", "T", "is_theater",
             "sn_v1", "scanned_at"}
SCAN_KEYS = {"scan_id", "status", "url", "requested_url", "created_at", "started_at",
             "finished_at", "error", "rules_version", "report"}
CSP = ("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")


@pytest.fixture
def mixed(session_factory):
    """6 anonim + 3 ochiq; turli header'lar — ballar har xil bo'lsin."""
    with session_factory() as s:
        for i in range(6):
            add(s, f"anon{i}.uz", sector="ta'lim", headers=(HSTS, CSP) if i % 2 else (HSTS,))
        for i in range(3):
            add(s, f"ochiq{i}.uz", sector="sog'liq", disclosure="open",
                headers=(HSTS, CSP) if i else ())
        add(s, "yaroqsiz.uz", sector="sog'liq", disclosure="open", valid=False)
        add(s, "chala.uz", sector="sog'liq", disclosure="open", complete=False)
        s.commit()


def stats(client, pool="research"):
    r = client.get("/stats", params={"pool": pool, "by_sector": 1})
    assert r.status_code == 200
    return r.json()


def v2_scores(session_factory):
    with session_factory() as s:
        return {sc.site.domain: sc.report["scores"]["sergak-v2"]
                for sc in s.query(Scan).all() if sc.valid and sc.complete}


def test_stats_shape(client, mixed):
    d = stats(client)
    assert STATS_KEYS <= set(d)
    assert d["rules_version"] == RULES_VERSION == "rules-v2.3.1"
    assert set(d["summary"]) == SUMMARY_KEYS
    assert {r["check_id"] for r in d["per_control"]} == {
        c for checks in SERGAK_V2.layers.values() for c in checks}
    assert all(set(r) == PER_CONTROL_KEYS for r in d["per_control"])
    assert [x["layer"] for x in d["layers"]] == list(SERGAK_V2.layers)
    assert all(set(x) == LAYER_KEYS for x in d["layers"])
    assert all(set(x) == SECTOR_KEYS for x in d["by_sector"])
    assert all(set(x) == SITE_KEYS for x in d["sites"])


def test_counts(client, mixed):
    d = stats(client)
    # 11 sayt; yaroqsiz.uz — valid emas; chala.uz — complete emas
    assert (d["n_sites"], d["n_valid"], d["n_complete"], d["n_anonymized"]) == (11, 10, 9, 6)


def test_per_control_counts_add_up(client, mixed):
    d = stats(client)
    for r in d["per_control"]:
        assert r["layer"] in SERGAK_V2.layers and r["check_id"] in SERGAK_V2.layers[r["layer"]]
        parts = (r["ok"] + r["misconfigured"] + r["missing"] + r["not_applicable"]
                 + r["not_measured"])
        assert parts == r["n"] == d["n_complete"], r
    csp = next(r for r in d["per_control"] if r["check_id"] == "csp")
    assert (csp["misconfigured"], csp["missing"]) == (5, 4)       # unsafe-inline: 3+2


def test_medians_from_backend_scores(client, mixed, session_factory):
    d = stats(client)
    v2 = v2_scores(session_factory)
    for key in ("P", "E"):
        assert d["summary"][f"median_{key}"] == round(median(v[key] for v in v2.values()), 1)
    assert d["summary"]["theater_share"] == round(
        sum(v["is_theater"] for v in v2.values()) / len(v2), 2)
    browser = next(x for x in d["layers"] if x["layer"] == "browser")
    assert browser["median_E"] == round(median(v["layers"]["browser"]["E"]
                                               for v in v2.values()), 1)
    sector = {x["sector"]: x for x in d["by_sector"]}
    assert sector["ta'lim"]["n"] == 6 and sector["sog'liq"]["n"] == 3


def test_sites_only_open_and_no_anonymized_leak(client, mixed, session_factory):
    d = stats(client)
    assert [x["site"] for x in d["sites"]] == ["ochiq0.uz", "ochiq1.uz", "ochiq2.uz"]
    v2 = v2_scores(session_factory)
    for x in d["sites"]:
        assert x["anonymized"] is False and x["complete"] is True
        assert (x["P"], x["E"], x["T"], x["is_theater"]) == tuple(
            v2[x["site"]][k] for k in ("P", "E", "T", "is_theater"))
        assert isinstance(x["sn_v1"], int) and x["scanned_at"].startswith("2026-")
    text = json.dumps(d)
    assert not any(f"anon{i}" in text for i in range(6))


def test_suppressed_overall_has_no_numbers(client, session_factory):
    with session_factory() as s:
        add(s, "a.uz", sector="x")
        add(s, "b.uz", sector="x", disclosure="open")
        s.commit()
    d = stats(client)
    assert d["summary"]["suppressed"] is True and d["summary"]["reason"]
    assert all(d["summary"][k] is None for k in SUMMARY_KEYS)
    assert d["per_control"] == [] and d["layers"] == []
    [x] = d["by_sector"]
    assert x["suppressed"] is True and x["n"] is None and x["median_P"] is None
    assert [x["site"] for x in d["sites"]] == ["b.uz"] and d["n_anonymized"] == 1


def test_public_pool_aggregates_only(client, session_factory):
    with session_factory() as s:
        for i in range(3):
            add(s, f"p{i}.uz", pool="public", disclosure="open")
        s.commit()
    d = stats(client, "public")
    assert d["sites"] == [] and d["n_complete"] == 3 and d["summary"]["median_P"] is not None
    assert "p0.uz" not in json.dumps(d)


def test_empty_pool(client):
    d = stats(client)
    assert (d["n_sites"], d["n_complete"], d["sites"]) == (0, 0, [])
    assert d["summary"]["median_P"] is None and d["summary"]["theater_share"] is None


def test_scan_response_matches_frontend(client, run_jobs):
    sid = client.post("/scan", json={"url": "https://www.example.uz/"}).json()["scan_id"]
    run_jobs()
    d = client.get(f"/scan/{sid}").json()
    assert set(d) == SCAN_KEYS and d["rules_version"] == RULES_VERSION
    assert (d["url"], d["requested_url"]) == ("https://www.example.uz/", "https://www.example.uz/")
    for k in ("created_at", "started_at", "finished_at"):
        assert datetime.fromisoformat(d[k]).tzinfo is not None, k
    rep = d["report"]
    assert {"engine_version", "valid", "complete", "http_tls_verified", "evidence",
            "findings", "scores"} <= set(rep)
    v2 = rep["scores"]["sergak-v2"]
    assert set(v2["layers"]) <= set(SERGAK_V2.layers)
    assert all({"P", "E", "T", "breakdown"} <= set(x) for x in v2["layers"].values())
    assert {"sn", "n", "misconfigured"} <= set(rep["scores"]["sergak-v1"])


def test_rate_limit_is_json_429_with_retry_after(client):
    codes = [client.post("/scan", json={"url": f"https://sayt{i}.uz/"}) for i in range(4)]
    r = codes[-1]
    assert r.status_code == 429 and r.headers["content-type"].startswith("application/json")
    assert isinstance(r.json()["detail"], str) and int(r.headers["retry-after"]) > 0


def test_queue_unavailable_is_json_503(settings, session_factory):
    """Frontend: JSON 503 — API tirik, server xatosi (demo emas)."""
    from fastapi.testclient import TestClient

    from sergak_api.app import create_app

    class Broken:
        async def enqueue(self, scan_id):
            raise ConnectionError("redis yo'q")

        async def close(self):
            pass
    with TestClient(create_app(settings, session_factory, Broken())) as c:
        r = c.post("/scan", json={"url": "https://www.example.uz/"})
    assert r.status_code == 503 and r.headers["content-type"].startswith("application/json")
    assert isinstance(r.json()["detail"], str)


# --- frontend fixture'lari eskirmaganmi ---------------------------------------
# frontend/tests/contract.test.js mock.js ni shu fayllar bilan solishtiradi;
# bu yerda esa fayllar hozirgi API javobi bilan bir xil tuzilmada ekani
# tekshiriladi. Yangilash: python scripts/export_frontend_fixtures.py

from pathlib import Path  # noqa: E402

FIXTURES = Path(__file__).resolve().parents[2] / "frontend" / "tests" / "fixtures" / "api"


def key_tree(x):
    """Faqat kalitlar tuzilmasi (qiymatlar emas); ro'yxat — birinchi element."""
    if isinstance(x, dict):
        return {k: key_tree(v) for k, v in x.items()}
    if isinstance(x, list):
        return [key_tree(x[0])] if x and isinstance(x[0], (dict, list)) else []
    return None


def badssl_like(session_factory):
    """review/ dagi badssl hisobotlari — fixture skripti kabi .example ga
    almashtirilgan va ballari qayta baholash bilan tekshirilgan holda."""
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
    import export_frontend_fixtures as fx
    from sergak_api.sites import get_or_create_site

    with session_factory() as s:
        for name, rep in fx.review_reports().items():       # verify_anonymized ichida
            for pool in ("research", "public"):
                site = get_or_create_site(s, name.removesuffix(".json"), pool, sector="sinov",
                                          disclosure="open", note="test")
                s.add(Scan(site=site, url=rep["evidence"]["url"], cooldown_key=site.domain,
                           status="done", source="import", collected_at="2026-10-17T10:00:00+00:00",
                           report=rep, valid=rep["valid"], complete=rep["complete"],
                           http_tls_verified=rep["http_tls_verified"],
                           rules_version=rep["rules_version"]))
        s.commit()


@pytest.mark.parametrize("pool", ["research", "public"])
def test_frontend_stats_fixture_up_to_date(client, session_factory, pool):
    badssl_like(session_factory)
    live = stats(client, pool)
    saved = json.loads((FIXTURES / f"stats-{pool}.json").read_text(encoding="utf-8"))
    assert key_tree(saved) == key_tree(live), "python scripts/export_frontend_fixtures.py"
    assert saved["summary"] == live["summary"] and saved["per_control"] == live["per_control"]


def test_frontend_scan_fixture_up_to_date(client, run_jobs):
    sid = client.post("/scan", json={"url": "https://www.example.uz/"}).json()["scan_id"]
    run_jobs()
    live = client.get(f"/scan/{sid}").json()
    saved = json.loads((FIXTURES / "scan-done.json").read_text(encoding="utf-8"))
    assert set(saved) == set(live) == SCAN_KEYS
    assert set(saved["report"]) == set(live["report"])
    for name in ("sergak-v2", "sergak-v1"):
        assert set(saved["report"]["scores"][name]) == set(live["report"]["scores"][name])
    for x in (saved, live):                    # breakdown — check'ga bog'liq, kalitlari emas
        assert all(set(v) == {"P", "E", "T", "breakdown"}
                   for v in x["report"]["scores"]["sergak-v2"]["layers"].values())
    assert set(saved["report"]["findings"][0]) == set(live["report"]["findings"][0])
