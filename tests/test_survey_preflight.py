"""scripts/survey_preflight.py: preflight tasniflash va tanlov (sintetik; tarmoqsiz)."""
import csv
import json
import socket
import ssl
import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import survey_order as so  # noqa: E402
import survey_preflight as sp  # noqa: E402
from sergak.collectors import netguard  # noqa: E402
from sergak.evidence import Evidence, RequestLog  # noqa: E402


def ev(url, final, status=200, headers=(), legacy=False, verified=True):
    return Evidence(url=url, final_url=final, status_code=status, headers=list(headers),
                    redirect_chain=[url] if url == final else [url, final],
                    requests=[RequestLog("GET", url, status, tls_legacy=legacy)],
                    http_tls_verified=verified)


def chained(outer, inner):
    try:
        raise inner
    except BaseException as e:
        try:
            raise outer from e
        except BaseException as o:
            return o


# ---------- tasniflash ----------

@pytest.mark.parametrize("exc,reason", [
    (chained(netguard.BlockedTarget("DNS topilmadi: a.example.uz"), socket.gaierror(-2, "x")), "dns"),
    (netguard.BlockedTarget("ichki tarmoq manzili bloklandi"), "other"),
    (httpx.ConnectTimeout("t"), "timeout"),
    (chained(httpx.ConnectError("x"), ssl.SSLError(1, "handshake failure")), "tls"),
    (chained(httpx.ConnectError("x"), ConnectionRefusedError(111, "refused")), "connect"),
    (RuntimeError("redirect'lar soni 5 dan oshdi"), "redirect-loop"),
    (ValueError("boshqa"), "other"),
])
def test_classify(exc, reason):
    assert sp.classify(exc) == reason


def test_probe_outcomes():
    def fetch_ok(url):
        return ev(url, "https://www.a.example.uz/uz/", legacy=True)
    r = sp.probe("a.example.uz", fetch_ok)
    assert (r["responded"], r["final_host"], r["tls_legacy"], r["attempts"]) == \
        (True, "a.example.uz", True, [])

    calls = []

    def fetch_http_only(url):
        calls.append(url)
        if url.startswith("https"):
            raise httpx.ConnectTimeout("t")
        return ev(url, url)
    r = sp.probe("b.example.uz", fetch_http_only)
    assert r["responded"] and calls == ["https://b.example.uz/", "http://b.example.uz/"]
    assert r["attempts"][0]["reason"] == "timeout"

    calls.clear()

    def fetch_dns(url):
        calls.append(url)
        raise chained(netguard.BlockedTarget("DNS topilmadi"), socket.gaierror(-2, "x"))
    r = sp.probe("c.example.uz", fetch_dns)
    assert (r["responded"], r["reason"], len(calls)) == (False, "dns", 1)   # http:// so'ralmaydi

    cases = [(ev("https://d.example.uz/", "https://d.example.uz/", 403,
                 [("cf-mitigated", "challenge")]), "challenge"),
             (ev("https://d.example.uz/", "https://d.example.uz/", 404), "http-4xx"),
             (ev("https://d.example.uz/", "https://d.example.uz/", 503), "http-5xx"),
             (ev("https://d.example.uz/", "https://d.example.com/"), "redirect-off-uz")]
    for e, reason in cases:
        r = sp.probe("d.example.uz", lambda url, e=e: e)
        assert (r["responded"], r["reason"]) == (False, reason)


def test_probe_redacts_final_url():
    r = sp.probe("a.example.uz", lambda url: ev(url, "https://a.example.uz/;jsessionid=SECRET"))
    assert "SECRET" not in json.dumps(r)


# ---------- tanlov ----------

def make_base(tmp_path, *, em, codes, F=(), G=(), T=()):
    base = tmp_path / "uz100"
    (base / "frames").mkdir(parents=True)
    for sec, hosts in (("F", F), ("G", G), ("T", T)):
        with (base / "frames" / f"{sec}.csv").open("w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["host", "rule", "orgs", "subtypes"])
            for h in hosts:
                w.writerow([h, "website", "X", "y"])
    with (base / "frames" / "EM.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["host", "rank", "other_sector_frame"])
        for h in em:
            w.writerow([h, "1", "False"])
    (base / "frames" / "frames.json").write_text(json.dumps({"info": {"G": {"portal_host_merged": 3}}}))
    so.write_order(base)
    so.write_coding(base, len(em))
    for order_no, row in enumerate(so.read_coding(base / "coding.csv"), 1):
        c = codes.get(row["domain"])
        if c and so.is_blank(row):
            so.set_code(base / "coding.csv", str(order_no), c, "mezon")
    return base


def fake_fetch(final_of=None, fail=()):
    seen = []

    def fetch(url):
        host = url.split("/")[2]
        seen.append(url)
        if host in fail:
            raise httpx.ConnectTimeout("t")
        final = (final_of or {}).get(host, host)
        return ev(url, f"https://{final}/")
    fetch.seen = seen
    return fetch


def test_em_other_sector_frame_and_codes(tmp_path, monkeypatch):
    monkeypatch.setattr(sp, "QUOTA", 2)
    em = ["e1.example.uz", "e2.example.uz", "m1.example.uz", "bank.example.uz",
          "o1.example.uz", "e3.example.uz", "redir.example.uz"]
    codes = {"e1.example.uz": "E", "e2.example.uz": "E", "m1.example.uz": "M",
             "o1.example.uz": "other", "e3.example.uz": "E", "redir.example.uz": "M"}
    base = make_base(tmp_path, em=em, codes=codes, F=["bank.example.uz", "pay.example.uz"],
                     G=["portal.example.uz"], T=["u.example.uz"])
    # coding.csv da bank domeni oldindan "other"; uni qo'lda E ga o'zgartirsak ham chiqariladi
    rows = so.read_coding(base / "coding.csv")
    assert next(r for r in rows if r["domain"] == "bank.example.uz")["sector"] == "other"
    fetch = fake_fetch(final_of={"redir.example.uz": "pay.example.uz"})
    s = sp.run(base, tmp_path / "no-panel.json", network=True, fetch=fetch, sleep=lambda x: None)
    order = json.loads((base / "order.json").read_text())["sectors"]["EM"]["order"]
    E, M = s["sectors"]["E"], s["sectors"]["M"]
    # M butun EM tartibini ko'radi: bank (kirish host'i) va redir (yakuniy host F freymida)
    assert M["mismatched"][sp.OTHER_SECTOR_FRAME] == 2
    assert M["mismatched"] == {sp.OTHER_SECTOR_FRAME: 2, "coded-E": 3, "coded-other": 1}
    assert all(x["host"] in ("e1.example.uz", "e2.example.uz", "e3.example.uz") for x in E["selected"])
    assert [x["host"] for x in M["selected"]] == ["m1.example.uz"]       # redir -> F freymi
    assert M["status"] == "frame-exhausted"
    assert s["g_portal_merged_organizations"] == 3
    assert all(r["position"] == order.index(r["host"]) + 1 for r in E["selected"])


def test_needs_coding_stops_sector(tmp_path, monkeypatch):
    monkeypatch.setattr(sp, "QUOTA", 5)
    em = [f"s{i}.example.uz" for i in range(6)]
    order = so.shuffled(em, "EM")
    codes = {order[0]: "E", order[1]: "M"}                              # qolganlari kodlanmagan
    base = make_base(tmp_path, em=em, codes=codes, F=["f.example.uz"], G=["g.example.uz"],
                     T=["t.example.uz"])
    s = sp.run(base, tmp_path / "x.json", network=True, fetch=fake_fetch(), sleep=lambda x: None)
    assert (s["sectors"]["E"]["status"], s["sectors"]["E"]["stopped_at"]) == ("needs-coding", 3)
    assert s["sectors"]["E"]["n_selected"] == 1 and s["sectors"]["M"]["n_selected"] == 1


def test_duplicate_final_host_across_sectors_and_failures(tmp_path, monkeypatch):
    monkeypatch.setattr(sp, "QUOTA", 3)
    base = make_base(tmp_path, em=["x.example.uz"], codes={"x.example.uz": "E"},
                     F=["f1.example.uz", "f2.example.uz"], G=["g1.example.uz", "g2.example.uz"],
                     T=["t1.example.uz"])
    fetch = fake_fetch(final_of={"g1.example.uz": "f1.example.uz"}, fail={"g2.example.uz"})
    s = sp.run(base, tmp_path / "x.json", network=True, fetch=fetch, sleep=lambda x: None)
    assert s["sectors"]["F"]["n_selected"] == 2                         # F avval
    assert s["sectors"]["G"]["failed"] == {sp.DUPLICATE: 1, "timeout": 1}
    assert s["sectors"]["G"]["n_selected"] == 0


def test_cache_resume_optout_and_report_mode(tmp_path, monkeypatch):
    monkeypatch.setattr(sp, "QUOTA", 5)
    base = make_base(tmp_path, em=["x.example.uz"], codes={"x.example.uz": "M"},
                     F=["f1.example.uz", "f2.example.uz"], G=["g.example.uz"], T=["t.example.uz"])
    (base / "optout.txt").write_text("# izoh\nwww.f2.example.uz\n")
    rep = sp.run(base, tmp_path / "x.json", network=False)               # so'rovsiz
    assert rep["sectors"]["F"]["status"] == "pending-network"
    assert not (base / "preflight" / "selection.json").exists()

    fetch = fake_fetch()
    s1 = sp.run(base, tmp_path / "x.json", network=True, fetch=fetch, sleep=lambda x: None)
    assert "https://f2.example.uz/" not in fetch.seen and s1["sectors"]["F"]["failed"] == {"opt-out": 1}
    n = len(fetch.seen)
    fetch2 = fake_fetch()
    s2 = sp.run(base, tmp_path / "x.json", network=True, fetch=fetch2, sleep=lambda x: None)
    assert fetch2.seen == [] and n > 0                                   # hammasi keshdan
    assert s2["sectors"] == s1["sectors"]
    assert (base / "preflight" / "selection.json").exists()


def test_codes_used_cannot_change(tmp_path, monkeypatch):
    monkeypatch.setattr(sp, "QUOTA", 1)
    base = make_base(tmp_path, em=["x.example.uz", "y.example.uz"],
                     codes={"x.example.uz": "E", "y.example.uz": "M"},
                     F=["f.example.uz"], G=["g.example.uz"], T=["t.example.uz"])
    sp.run(base, tmp_path / "x.json", network=True, fetch=fake_fetch(), sleep=lambda x: None)
    rows = so.read_coding(base / "coding.csv")
    for r in rows:
        if r["domain"] == "x.example.uz":
            r["sector"] = "M"
    with (base / "coding.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=so.CODING_COLUMNS)
        w.writeheader()
        w.writerows(rows)
    with pytest.raises(sp.PreflightError):
        sp.run(base, tmp_path / "x.json", network=False)


def test_panel_recorded_regardless(tmp_path, monkeypatch):
    monkeypatch.setattr(sp, "QUOTA", 2)
    base = make_base(tmp_path, em=["x.example.uz"], codes={"x.example.uz": "E"},
                     F=["f.example.uz"], G=["g.example.uz"], T=["t.example.uz"])
    panel = tmp_path / "panel.json"
    panel.write_text(json.dumps({"sites": [
        {"code": "P1", "sector": "F", "new_unit": {"host": "f.example.uz", "rule": "host"}},
        {"code": "P2", "sector": "G", "new_unit": {"host": None, "start_url": "https://edu.example.uz/",
                                                   "rule": "final-host"}},
        {"code": "P3", "sector": "M", "new_unit": {"host": "dead.example.uz", "rule": "host"}}]}))
    fetch = fake_fetch(final_of={"edu.example.uz": "g.example.uz"}, fail={"dead.example.uz"})
    s = sp.run(base, panel, network=True, fetch=fetch, sleep=lambda x: None)
    p = {r["code"]: r for r in s["panel"]}
    assert p["P1"]["in_random_sample"] and p["P2"]["unit_host"] == "g.example.uz"
    assert p["P2"]["in_random_sample"] and (p["P3"]["responded"], p["P3"]["reason"]) == (False, "timeout")
    assert s["panel_in_random_sample"] == 2


def test_select_never_requests_other_frame_em_domain_even_if_coded():
    order = {"sectors": {"F": {"order": []}, "G": {"order": []}, "T": {"order": []},
                         "EM": {"order": ["bank.example.uz", "e.example.uz"]}}}
    calls = []

    def get(h):
        calls.append(h)
        return {"responded": True, "reason": None, "final_host": h, "status": 200}
    rep, used, _ = sp.select(order, {"bank.example.uz": "E", "e.example.uz": "E"},
                             {"bank.example.uz": "F"}, set(), get)
    assert calls == ["e.example.uz"]
    assert rep["E"]["mismatched"] == {sp.OTHER_SECTOR_FRAME: 1}
    assert [x["host"] for x in rep["E"]["selected"]] == ["e.example.uz"]


def test_sectors_subset_skips_em_codes_and_panel_and_writes_metadata(tmp_path, monkeypatch):
    monkeypatch.setattr(sp, "QUOTA", 2)
    base = make_base(tmp_path, em=["x.example.uz"], codes={"x.example.uz": "E"},
                     F=["f.example.uz"], G=["g.example.uz"], T=["t.example.uz"])
    panel = tmp_path / "panel.json"
    panel.write_text(json.dumps({"sites": [
        {"code": "P1", "sector": "M", "new_unit": {"host": "p.example.uz", "rule": "host"}}]}))
    fetch = fake_fetch()
    s = sp.run(base, panel, network=True, fetch=fetch, sleep=lambda x: None, pause=1.0,
               sectors=("T", "F", "G"))
    assert s["sectors_run"] == ["F", "G", "T"]
    assert s["sectors"]["E"]["status"] == s["sectors"]["M"]["status"] == "not-run"
    assert sorted(fetch.seen) == ["https://f.example.uz/", "https://g.example.uz/", "https://t.example.uz/"]
    assert s["panel"] == []
    assert json.loads((base / "preflight" / "codes_used.json").read_text()) == {}
    meta = json.loads((base / "preflight" / "metadata.json").read_text())
    assert meta["runs"][0]["pause_s"] == 1.0 and meta["runs"][0]["sectors_run"] == ["F", "G", "T"]
    # keyin to'liq ishga tushirish: F/G/T keshdan, E va panel so'raladi
    fetch2 = fake_fetch()
    s2 = sp.run(base, panel, network=True, fetch=fetch2, sleep=lambda x: None)
    assert sorted(fetch2.seen) == ["https://p.example.uz/", "https://x.example.uz/"]
    assert s2["sectors"]["E"]["n_selected"] == 1
    assert len(json.loads((base / "preflight" / "metadata.json").read_text())["runs"]) == 2


def test_unreachable_coded_domains_diagnostic_only(tmp_path, monkeypatch):
    monkeypatch.setattr(sp, "QUOTA", 2)
    em = ["e1.example.uz", "dead.example.uz", "alive.example.uz"]
    base = make_base(tmp_path, em=em, codes={"e1.example.uz": "E"},
                     F=["f.example.uz"], G=["g.example.uz"], T=["t.example.uz"])
    for r in so.read_coding(base / "coding.csv"):
        if r["domain"] != "e1.example.uz":
            so.set_code(base / "coding.csv", r["order"], "other", so.UNREACHABLE_CRITERION)
    fetch = fake_fetch(fail={"dead.example.uz"})
    v = {"city": "X", "provider": "Y", "network_type": "Z"}
    s = sp.run(base, tmp_path / "x.json", network=True, fetch=fetch, sleep=lambda x: None, vantage=v)
    assert s["coding_unreachable_diagnostic"] == {"n": 2, "reasons": {"timeout": 1, "responded": 1},
                                                 "pending": 0}
    assert [x["host"] for x in s["sectors"]["E"]["selected"]] == ["e1.example.uz"]   # ta'sir yo'q
    assert all(x["host"] != "alive.example.uz" for sec in "EM" for x in s["sectors"][sec]["selected"])
    meta = json.loads((base / "preflight" / "metadata.json").read_text())
    assert meta["runs"][-1]["vantage"] == v


def test_run_cli_requires_vantage(tmp_path):
    assert sp.main(["run", str(tmp_path)]) == 2
