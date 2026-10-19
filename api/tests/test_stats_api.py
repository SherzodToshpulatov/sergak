"""GET /stats: faqat jamlangan raqamlar, anonimlashtirish, redaksiya."""
import json

import pytest

from sergak_api.models import Scan
from sergak_api.redact import redact
from sergak_api.sites import get_or_create_site, set_disclosure

from conftest import TLS, make_report

HSTS = ("Strict-Transport-Security", "max-age=31536000")
CURRENT = object()


def add(session, domain, pool="research", *, sector=None, disclosure="anonymized",
        complete=True, valid=True, at="2026-10-17T10:00:00+00:00", headers=(HSTS,), tls=TLS,
        rules=CURRENT):
    """rules — scans.rules_version; standart (CURRENT) — hisobotdagi joriy qiymat."""
    site = get_or_create_site(session, domain, pool, sector=sector, disclosure=disclosure,
                              note="test")
    rep = make_report(f"https://{domain}/", headers, tls=tls if complete else None,
                      status=200 if valid else 500, at=at)
    d = rep.to_dict()
    session.add(Scan(site=site, url=f"https://{domain}/", cooldown_key=domain, status="done",
                     source="import", collected_at=at, report=d, valid=d["valid"],
                     complete=d["complete"], http_tls_verified=d["http_tls_verified"],
                     rules_version=d["rules_version"] if rules is CURRENT else rules))
    session.flush()
    return site


@pytest.fixture
def research(session_factory):
    with session_factory() as s:
        for i in range(5):
            add(s, f"anon{i}.uz", sector="ta'lim")
        add(s, "ochiq-talim.uz", sector="ta'lim", disclosure="open")
        add(s, "bank1.uz", sector="bank")
        add(s, "bank2.uz", sector="bank")                       # bank: 2 anonim < 5
        for i in range(3):
            add(s, f"sogliq{i}.uz", sector="sog'liq", disclosure="open")   # 0 anonim
        s.commit()


def test_research_by_sector_suppression(client, research):
    d = client.get("/stats", params={"pool": "research", "by_sector": 1}).json()
    g = d["groups"]
    assert g["bank"]["suppressed"] is True and "5 tadan kam" in g["bank"]["reason"]
    assert "checks" not in g["bank"]
    assert g["ta'lim"]["sites"] == 6 and "suppressed" not in g["ta'lim"]
    assert g["sog'liq"]["sites"] == 3                          # anonim yo'q — ko'rsatiladi
    assert g["hammasi"]["sites"] == 11                         # 7 anonim >= 5


def test_sites_list_only_open(client, research):
    d = client.get("/stats", params={"pool": "research"}).json()
    assert [x["site"] for x in d["sites"]] == [
        "ochiq-talim.uz", "sogliq0.uz", "sogliq1.uz", "sogliq2.uz"]
    assert set(d["sites"][0]) == {"site", "anonymized", "sector", "complete", "P", "E", "T",
                                  "is_theater", "sn_v1", "scanned_at"}
    assert not any(x["anonymized"] for x in d["sites"])
    assert d["n_anonymized"] == 7 and d["n_complete"] == 11
    text = json.dumps(d)
    assert not any(f"anon{i}.uz" in text for i in range(5)) and "bank1" not in text


def test_overall_group_suppressed_when_few_anonymized(client, session_factory):
    with session_factory() as s:
        add(s, "a.uz", sector="x")
        add(s, "b.uz", sector="x", disclosure="open")
        s.commit()
    d = client.get("/stats", params={"pool": "research"}).json()
    assert d["groups"]["hammasi"]["suppressed"] is True
    assert [x["site"] for x in d["sites"]] == ["b.uz"]


def test_disclosure_change_affects_listing(client, session_factory, research):
    with session_factory() as s:
        set_disclosure(s, "anon0.uz", "open", note="egasi rozilik berdi")
        s.commit()
    d = client.get("/stats", params={"pool": "research"}).json()
    assert "anon0.uz" in [x["site"] for x in d["sites"]]


def test_public_only_aggregates(client, session_factory):
    with session_factory() as s:
        for i in range(2):
            add(s, f"p{i}.uz", pool="public")
        s.commit()
    d = client.get("/stats", params={"pool": "public", "by_sector": 1}).json()
    assert d["sites"] == [] and d["pool"] == "public"     # M2: faqat jamlangan raqamlar
    assert d["groups"]["hammasi"]["sites"] == 2
    assert "p0.uz" not in json.dumps(d)


def test_only_latest_complete_valid_scan_per_site(client, session_factory):
    with session_factory() as s:
        add(s, "a.uz", disclosure="open", at="2026-10-01T00:00:00+00:00", headers=())
        add(s, "a.uz", disclosure="open", at="2026-10-10T00:00:00+00:00", headers=(HSTS,))
        add(s, "a.uz", disclosure="open", at="2026-10-15T00:00:00+00:00", complete=False)
        add(s, "a.uz", disclosure="open", at="2026-10-16T00:00:00+00:00", valid=False)
        add(s, "b.uz", disclosure="open", complete=False)          # yaroqli skani yo'q
        s.commit()
    d = client.get("/stats", params={"pool": "research"}).json()
    assert d["used"] == 1 and d["skipped"] == {"complete va valid skan yo'q": 1}
    hsts = next(r for r in d["groups"]["hammasi"]["checks"] if r["check_id"] == "hsts")
    assert (hsts["n"], hsts["present"], hsts["ok"]) == (1, 1, 1)   # 10-oktabr skani


def test_issue_texts_redacted(client, session_factory):
    bad_tls = {**TLS, "verified": False, "verify_code": 62,
               "verify_error": "Hostname mismatch, certificate is not valid for 'maxfiy.uz'. "
                               "admin@maxfiy.uz 203.0.113.9 2001:db8::1"}
    with session_factory() as s:
        for pool in ("public", "research"):
            add(s, "maxfiy.uz", pool=pool, tls=bad_tls)
        s.commit()
    for pool in ("public", "research"):
        d = client.get("/stats", params={"pool": pool}).json()
        text = json.dumps(d, ensure_ascii=False)
        assert "maxfiy.uz" not in text and "203.0.113.9" not in text and "2001:db8" not in text
        if pool == "public":
            issues = [i["issue"] for r in d["groups"]["hammasi"]["checks"]
                      if r["check_id"] == "tls_cert" for i in r["top_issues"]]
            assert any("'<domen>'. <email> <ip> <ip>" in i for i in issues), issues
        assert "dbN" not in text                                 # IPv6 qoldig'i yo'q


def test_invalid_pool(client):
    assert client.get("/stats", params={"pool": "hammasi"}).status_code == 422
    assert client.get("/stats").status_code == 422


@pytest.mark.parametrize("text,expected", [
    ("certificate is not valid for 'x.example.uz'.", "certificate is not valid for '<domen>'."),
    ("AIA (http://r3.i.lencr.org/) xato", "AIA (http://<domen>/) xato"),
    ("v=spf1 ip4:203.0.113.0/24 include:_spf.google.com -all",
     "v=spf1 ip4:<ip> include:<domen> -all"),
    ("rua=mailto:dmarc@example.uz", "rua=mailto:<email>"),
    ("manzil 2001:db8::1 va 10.0.0.1", "manzil <ip> va <ip>"),
    ("TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256"),
    ("ASVS 4.0 V9.1; max-age=3600 10:00:28", "ASVS 4.0 V9.1; max-age=3600 10:00:28"),
])
def test_redactor(text, expected):
    assert redact(text) == expected
