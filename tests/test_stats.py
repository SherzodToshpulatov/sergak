"""sergak stats: sintetik to'plamda aniq raqamlar (tarmoqsiz)."""
import csv
import io
import json

import pytest

from sergak.analysis import stats
from sergak.checks.base import Status
from sergak.cli import main
from sergak.engine import Engine
from sergak.evidence import Evidence

TLS = {"host": "x", "port": 443, "verified": True, "verify_code": None,
       "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "issuer": "CN=R11",
       "self_signed": False, "interception_suspected": False}


def dns(dmarc="v=DMARC1; p=none", dmarc_from=None, caa=None, caa_from=None):
    d = {"host": "x", "domain": "x", "reliable": True,
         "spf": {"status": "ok", "records": ["v=spf1 -all"]}, "spf_includes": {},
         "dmarc": {"status": "ok", "records": [dmarc], "domain": dmarc_from or "x",
                   "inherited": bool(dmarc_from), "inherited_from": dmarc_from},
         "caa": {"status": "none", "records": [], "domain": None, "inherited_from": None}}
    if caa:
        d["caa"] = {"status": "ok", "records": [{"flags": 0, "tag": "issue", "value": caa}],
                    "domain": caa_from or "x", "inherited_from": caa_from}
    return d


def report(url, headers=(), *, tls=TLS, dns_=None, status=200, at="2026-10-17T10:00:00+00:00"):
    return Engine().analyze(Evidence(url, url, status, list(headers), tls=tls,
                                     dns=dns_ or dns(), collected_at=at))


HSTS = "Strict-Transport-Security"
# 6 ta yaroqli sayt:
SITES = {
    "https://a.uz": dict(sector="ta'lim", headers=[(HSTS, "max-age=31536000"),
                                                   ("Set-Cookie", "sid=x; Secure; HttpOnly")],
                         dns_=dns("v=DMARC1; p=reject", caa="letsencrypt.org")),
    "https://b.uz": dict(sector="ta'lim", headers=[(HSTS, "max-age=2592000"),       # q=0.5
                                                   ("Set-Cookie", "sid=x; Secure; HttpOnly"),
                                                   ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")],
                         dns_=dns("v=DMARC1; p=reject; sp=none", dmarc_from="parent.uz")),
    "https://c.uz": dict(sector="ta'lim", headers=[(HSTS, "max-age=0")],             # q=0
                         dns_=dns("v=DMARC1; p=reject", dmarc_from="parent.uz",
                                  caa="letsencrypt.org", caa_from="parent.uz")),
    "https://d.uz": dict(sector="bank", headers=[]),                                 # HSTS yo'q
    "https://e.uz": dict(sector="bank", headers=[(HSTS, "max-age=3600")]),           # q=0
    "https://f.uz": dict(sector=None, headers=[(HSTS, "max-age=7200")]),             # q=0
}


def entry(url, rep, sector=None):
    return {"vantage": "Toshkent", "sector": sector, "url": url, "report": rep.to_dict()}


@pytest.fixture
def pool(tmp_path):
    lines = []
    for url, kw in SITES.items():
        kw = dict(kw)
        sector = kw.pop("sector")
        lines.append(json.dumps(entry(url, report(url, **kw), sector), default=str))
    # a.uz ning ESKIROQ skani — fayl oxirida, lekin collected_at bo'yicha eski: e'tiborsiz
    old = report("https://a.uz", [], at="2026-10-01T10:00:00+00:00")
    lines.append(json.dumps(entry("https://a.uz", old, "ta'lim"), default=str))
    # to'liq emas (TLS o'lchanmagan) va yaroqsiz (403)
    lines.append(json.dumps(entry("https://g.uz", report("https://g.uz", tls=None)), default=str))
    lines.append(json.dumps(entry("https://h.uz", report("https://h.uz", status=403)),
                            default=str))
    # buzilgan qator va noma'lum kalitli hisobot
    lines.append("{buzilgan json")
    bad = entry("https://i.uz", report("https://i.uz"))
    bad["report"]["kelajak"] = 1
    lines.append(json.dumps(bad, default=str))
    p = tmp_path / "pool.jsonl"
    p.write_text("\n".join(lines) + "\n")
    return p


def row(result, check_id, subset=stats.ALL, group=stats.ALL):
    return next(r for r in result["groups"][group]["checks"]
                if r["check_id"] == check_id and r["subset"] == subset)


@pytest.fixture
def result(pool):
    return stats.compute(stats.load(pool), by_sector=True, source=str(pool))


def test_skipped_records_counted(result):
    assert (result["records_total"], result["used"], result["skipped_total"]) == (11, 6, 5)
    assert result["skipped"] == {
        "takroriy sayt (eng oxirgisi olindi)": 1,
        "complete=False (o'lchanmagan check bor)": 1,
        "valid=False (xato yoki challenge sahifasi)": 1,
        "o'qib bo'lmadi": 2,
    }
    assert any("kelajak" in u for u in result["unreadable"])


def test_latest_duplicate_wins(pool):
    loaded = stats.load(pool)
    a = next(r for r in loaded.records if r.url == "https://a.uz")
    assert a.collected_at.startswith("2026-10-17")          # eski skan emas


def test_hsts_exact_numbers(result):
    r = row(result, "hsts")
    assert (r["n"], r["present"], r["ok"], r["weak"]) == (6, 5, 1, 4)
    assert (r["q_0_5"], r["q_0"], r["q_other"]) == (1, 3, 0)
    assert r["installed"] == pytest.approx(5 / 6, abs=1e-4)
    assert (r["effective"], r["theater"], r["theater_q_0_5"], r["theater_q_0"]) == (
        0.2, 0.8, 0.2, 0.6)
    # raqamlar N ga almashtiriladi: 3600 va 7200 — bitta sabab
    assert r["top_issues"][0] == {
        "issue": "max-age=N: bir kundan kam, amalda himoya bermaydi", "count": 2}
    assert {i["issue"] for i in r["top_issues"]} == {
        "max-age=N: bir kundan kam, amalda himoya bermaydi",
        "max-age=N: bir yildan kam", "max-age=N: HSTS o'chirilgan"}


def test_not_applicable_excluded_and_other_q(result):
    r = row(result, "cookies")                               # faqat a va b da cookie bor
    assert (r["n"], r["excluded_not_applicable"]) == (2, 4)
    assert (r["present"], r["ok"], r["weak"], r["q_0_5"], r["q_0"], r["q_other"]) == (
        2, 1, 1, 0, 0, 1)                                    # b: 1/3 cookie -> q=0.33
    assert r["theater"] == 0.5


def test_not_measured_excluded_from_n():
    # load() to'liq bo'lmaganlarni tashlaydi; hisoblash qoidasining o'zini tekshiramiz.
    recs = [stats.Record("https://a.uz", report("https://a.uz", [(HSTS, "max-age=31536000")])),
            stats.Record("https://g.uz", report("https://g.uz", tls=None))]
    assert next(f for f in recs[1].report.findings
                if f.check_id == "tls_cert").status == Status.NOT_MEASURED
    r = next(x for x in stats.group_stats(recs)["checks"] if x["check_id"] == "tls_cert")
    assert (r["n"], r["excluded_not_measured"], r["present"], r["ok"]) == (1, 1, 1, 1)


def test_dmarc_inherited_counted_separately(result):
    all_, own, inh = (row(result, "dmarc", s) for s in (stats.ALL, "o'z yozuvi", "meros"))
    assert (all_["n"], all_["present"], all_["ok"], all_["q_0"]) == (6, 6, 2, 4)
    assert (own["n"], own["ok"], own["q_0"]) == (4, 1, 3)        # a reject; d, e, f none
    assert (inh["n"], inh["ok"], inh["q_0"]) == (2, 1, 1)        # c reject; b sp=none
    assert own["n"] + inh["n"] == all_["n"]


def test_caa_inherited_counted_separately(result):
    all_, own, inh = (row(result, "caa", s) for s in (stats.ALL, "o'z yozuvi", "meros"))
    assert (all_["n"], all_["present"], all_["ok"]) == (6, 2, 2)
    assert (own["n"], own["present"]) == (5, 1)
    assert (inh["n"], inh["present"], inh["ok"]) == (1, 1, 1)


def test_by_sector(result):
    assert {k: g["sites"] for k, g in result["groups"].items()} == {
        stats.ALL: 6, "bank": 2, "ta'lim": 3, stats.NO_SECTOR: 1}
    bank = row(result, "hsts", group="bank")
    assert (bank["n"], bank["present"], bank["q_0"]) == (2, 1, 1)


def test_no_weights_used():
    # Natija faqat sanoqlar: profil og'irliklarini o'zgartirish natijani o'zgartirmaydi.
    from sergak import scoring
    recs = [stats.Record(u, report(u, kw["headers"])) for u, kw in SITES.items()]
    before = stats.group_stats(recs)
    scoring.SERGAK_V2.layers["transport"]["hsts"] = 99
    try:
        assert stats.group_stats(recs) == before
    finally:
        scoring.SERGAK_V2.layers["transport"]["hsts"] = 2


@pytest.mark.parametrize("text,norm", [
    ("max-age=3600: bir kundan kam", "max-age=N: bir kundan kam"),
    ("sertifikat tekshiruvdan o'tmadi (https://a.uz/: expired)",
     "sertifikat tekshiruvdan o'tmadi (<url>: expired)"),
    ("pct=50: quarantine", "pct=N: quarantine"),
])
def test_normalize_issue(text, norm):
    assert stats.normalize_issue(text) == norm


# --- CLI va chiqish formatlari -----------------------------------------------

def test_cli_json(pool, capsys):
    assert main(["stats", str(pool), "--format", "json", "--by-sector"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert d["used"] == 6 and set(d["groups"]) == {stats.ALL, "bank", "ta'lim", stats.NO_SECTOR}
    assert next(r for r in d["groups"][stats.ALL]["checks"] if r["check_id"] == "hsts")["n"] == 6


def test_cli_csv_to_file(pool, tmp_path):
    out = tmp_path / "s.csv"
    assert main(["stats", str(pool), "--format", "csv", "-o", str(out)]) == 0
    rows = list(csv.DictReader(io.StringIO(out.read_text())))
    hsts = next(r for r in rows if r["check_id"] == "hsts")
    assert (hsts["group"], hsts["n"], hsts["present"], hsts["theater"]) == (
        stats.ALL, "6", "5", "0.8")
    assert {r["group"] for r in rows} == {stats.ALL}          # --by-sector siz


def test_cli_table(pool, capsys):
    assert main(["stats", str(pool)]) == 0
    out = capsys.readouterr().out
    assert "ishlatildi: 6, tashlab yuborildi: 5" in out
    line = next(x for x in out.splitlines() if x.startswith("hsts "))
    assert "83.3%" in line and "80.0%" in line
    assert "2 × max-age=N: bir kundan kam" in out


def test_review_directory_input(tmp_path, capsys):
    for url in ("https://a.uz", "https://b.uz"):
        (tmp_path / f"{url[8:]}.json").write_text(
            json.dumps(report(url, [(HSTS, "max-age=0")]).to_dict(), default=str))
    (tmp_path / "attempts.jsonl").write_text("bu o'qilmasligi kerak\n")
    assert main(["stats", str(tmp_path), "--format", "json"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert d["used"] == 2 and d["skipped_total"] == 0
    hsts = next(r for r in d["groups"][stats.ALL]["checks"] if r["check_id"] == "hsts")
    assert (hsts["n"], hsts["q_0"]) == (2, 2)


def test_missing_source_is_error(capsys, tmp_path):
    assert main(["stats", str(tmp_path / "yoq.jsonl")]) == 1
    assert "topilmadi" in capsys.readouterr().err


# --- research yozuvidagi sektor ----------------------------------------------

def _fake_scan(monkeypatch):
    def scan(self, url, *, block_private=True, vantage="", **kw):
        return Engine().analyze(Evidence(url, url, 200, [], vantage=vantage, tls=TLS, dns=dns()))
    monkeypatch.setattr(Engine, "scan", scan)


def test_research_sector_stored_and_used(monkeypatch, tmp_path, capsys):
    _fake_scan(monkeypatch)
    pool, att = tmp_path / "p.jsonl", tmp_path / "a.jsonl"
    for url, sector in (("https://a.uz", " ta'lim "), ("https://b.uz", None)):
        args = ["passive", url, "--research", "--vantage", "Toshkent", "--pool", str(pool),
                "--attempts", str(att), "--json"]
        if sector:
            args += ["--sector", sector]
        assert main(args) == 0
    entries = [json.loads(x) for x in pool.read_text().splitlines()]
    assert [e["sector"] for e in entries] == ["ta'lim", None]
    assert [json.loads(x)["sector"] for x in att.read_text().splitlines()] == ["ta'lim", None]
    capsys.readouterr()
    main(["stats", str(pool), "--by-sector", "--format", "json"])
    groups = json.loads(capsys.readouterr().out)["groups"]
    assert (groups["ta'lim"]["sites"], groups[stats.NO_SECTOR]["sites"]) == (1, 1)


def test_sector_without_research_is_rejected(capsys):
    with pytest.raises(SystemExit) as e:
        main(["passive", "https://a.uz", "--sector", "bank"])
    assert e.value.code == 2 and "--research" in capsys.readouterr().err


def test_broken_line_does_not_drop_following_records(tmp_path):
    p = tmp_path / "pool.jsonl"
    good = [json.dumps(entry(u, report(u)), default=str) for u in ("https://a.uz", "https://b.uz")]
    p.write_text("\n".join(["{buzilgan", good[0], '{"report": 1}', good[1]]) + "\n")
    loaded = stats.load(p)
    assert sorted(r.url for r in loaded.records) == ["https://a.uz", "https://b.uz"]
    assert (loaded.total, loaded.skipped["o'qib bo'lmadi"]) == (4, 2)
    assert [u.split(": ", 1)[0].rsplit("/", 1)[-1] for u in loaded.unreadable] == [
        "pool.jsonl:1", "pool.jsonl:3"]                       # qaysi qator ekani ko'rinadi



# --- Sayt kaliti: www siz host (sergak-api bilan bir xil) ----------------------

@pytest.mark.parametrize("value,key", [
    ("https://www.Example.UZ./path?q=1", "example.uz"),
    ("http://example.uz:8080/", "example.uz"),
    ("WWW.example.uz", "example.uz"),
    ("https://my.gov.uz/", "my.gov.uz"),                   # asosiy domen (PSL) emas
    ("https://www.www.uz/", "www.uz"),
    ("https://пример.uz/", "xn--e1afmkfd.uz"),             # IDNA
])
def test_site_key(value, key):
    from sergak.sitekey import site_key
    assert site_key(value) == key


def test_duplicates_detected_by_site_key(tmp_path):
    p = tmp_path / "pool.jsonl"
    rows = [("https://www.a.uz/", "2026-10-01T00:00:00+00:00", []),
            ("http://a.uz/sahifa", "2026-10-05T00:00:00+00:00", [(HSTS, "max-age=0")]),
            ("https://my.gov.uz/", "2026-10-01T00:00:00+00:00", []),
            ("https://gov.uz/", "2026-10-01T00:00:00+00:00", [])]
    p.write_text("\n".join(json.dumps(entry(u, report(u, h, at=at)), default=str)
                           for u, at, h in rows) + "\n")
    loaded = stats.load(p)
    assert sorted(r.site for r in loaded.records) == ["a.uz", "gov.uz", "my.gov.uz"]
    assert loaded.skipped["takroriy sayt (eng oxirgisi olindi)"] == 1
    a = next(r for r in loaded.records if r.site == "a.uz")
    assert a.url == "http://a.uz/sahifa"                     # eng oxirgisi
