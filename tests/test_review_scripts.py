"""scripts/review_scan.py: muvaffaqiyatsiz urinishlar stderr bilan attempts.jsonl ga."""
import importlib.util
import json
from pathlib import Path

import pytest

from sergak.engine import Engine
from sergak.evidence import Evidence

ROOT = Path(__file__).resolve().parent.parent
TLS = {"host": "t.uz", "port": 443, "verified": True, "verify_code": None,
       "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "issuer": "CN=R11",
       "self_signed": False, "interception_suspected": False}
DNS = {"host": "t.uz", "domain": "t.uz", "reliable": True,
       "spf": {"status": "ok", "records": ["v=spf1 -all"]}, "spf_includes": {},
       "dmarc": {"status": "ok", "records": ["v=DMARC1; p=reject"], "domain": "t.uz"},
       "caa": {"status": "none", "records": [], "domain": None}}


def load(name):
    import sys
    sys.path.insert(0, str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def report_json(url, tls=TLS):
    rep = Engine().analyze(Evidence(url, url, 200, [], tls=tls, dns=DNS))
    return json.dumps(rep.to_dict(), default=str)


@pytest.fixture
def scan():
    return load("review_scan")


def runner_from(plan):
    """plan: url -> [(kod, natija_turi)] — 'ok', 'incomplete' yoki stderr matni."""
    plan = {u: list(steps) for u, steps in plan.items()}

    def run(url):
        kind = plan[url].pop(0)
        if kind == "ok":
            return 0, report_json(url), ""
        if kind == "incomplete":
            return 0, report_json(url, tls=None), ""
        return 1, "", f"Xato: {kind}\n"
    return run


def test_failed_then_complete(scan, tmp_path):
    attempts = []
    run = runner_from({"http://a.uz": ["[Errno 104] Connection reset by peer", "ok"]})
    assert scan.scan_site("http://a.uz", tmp_path, attempts, run) == "complete"
    assert json.loads((tmp_path / "a.uz.json").read_text())["complete"] is True
    [a] = attempts
    assert (a["attempt"], a["result"], a["returncode"]) == (1, "failed", 1)
    assert "Connection reset by peer" in a["stderr"]


def test_incomplete_three_times_keeps_flagged_result(scan, tmp_path):
    attempts = []
    run = runner_from({"http://b.uz": ["incomplete"] * 3})
    assert scan.scan_site("http://b.uz", tmp_path, attempts, run) == "incomplete"
    assert json.loads((tmp_path / "b.uz.json").read_text())["complete"] is False
    assert [a["result"] for a in attempts] == ["incomplete"] * 3
    assert attempts[0]["not_measured"] == ["tls_cert", "tls_protocol"]


def test_all_failed_keeps_old_file(scan, tmp_path):
    (tmp_path / "c.uz.json").write_text("ESKI")
    attempts = []
    run = runner_from({"http://c.uz": ["timeout"] * 3})
    assert scan.scan_site("http://c.uz", tmp_path, attempts, run) == "failed"
    assert (tmp_path / "c.uz.json").read_text() == "ESKI"
    assert len(attempts) == 3 and all("timeout" in a["stderr"] for a in attempts)


def test_main_writes_attempts_and_summary(scan, tmp_path, monkeypatch):
    monkeypatch.setattr(scan, "run_cli", runner_from({
        "http://a.uz": ["ok"], "http://b.uz": ["reset", "ok"]}))
    assert scan.main(["http://a.uz", "http://b.uz", "--dir", str(tmp_path)]) == 0
    rows = [json.loads(x) for x in (tmp_path / "attempts.jsonl").read_text().splitlines()]
    assert [(r["url"], r["result"]) for r in rows] == [("http://b.uz", "failed")]
    summary = (tmp_path / "summary.md").read_text()
    assert "## Muvaffaqiyatsiz urinishlar" in summary and "Xato: reset" in summary


def test_summary_without_failures_says_so(scan, tmp_path, monkeypatch):
    monkeypatch.setattr(scan, "run_cli", runner_from({"http://a.uz": ["ok"]}))
    assert scan.main(["http://a.uz", "--dir", str(tmp_path)]) == 0
    assert (tmp_path / "attempts.jsonl").read_text() == ""
    assert "birinchi urinishda to'liq" in (tmp_path / "summary.md").read_text()


def test_default_sites_are_public_test_sites_only(scan):
    assert scan.SITES and all(u.endswith(".badssl.com") for u in scan.SITES)


def test_sites_file(scan, tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(scan, "run_cli", lambda url: (seen.append(url), (1, "", "x"))[1])
    (tmp_path / "sites.txt").write_text("# xususiy\nhttp://a.uz\n\nhttp://b.uz\n")
    with pytest.raises(SystemExit):              # hammasi xato: summary uchun JSON yo'q
        scan.main(["--sites-file", str(tmp_path / "sites.txt"), "--dir", str(tmp_path)])
    assert sorted(set(seen)) == ["http://a.uz", "http://b.uz"]


def test_network_is_blocked_in_tests():
    import socket
    with pytest.raises(RuntimeError, match="tarmoqqa chiqishga urindi"):
        socket.create_connection(("93.184.215.14", 443), timeout=1)
    with pytest.raises(RuntimeError, match="DNS example.com"):
        socket.getaddrinfo("example.com", 443)


# --- Eskirgan fayl (barcha urinishlar xato) -----------------------------------

def _runs(path):
    return [json.loads(x) for x in (path / "runs.jsonl").read_text().splitlines()]


def test_stale_file_marked_with_origin_run(scan, tmp_path, monkeypatch):
    (tmp_path / "a.uz.json").write_text(report_json("http://a.uz"))
    (tmp_path / "runs.jsonl").write_text(json.dumps({"run_id": "2026-10-01T00:00:00Z", "files": {
        "a.uz.json": {"url": "http://a.uz", "result": "complete",
                      "run": "2026-10-01T00:00:00Z", "stale": False}}}) + "\n")
    monkeypatch.setattr(scan, "run_cli", runner_from({"http://a.uz": ["reset"] * 3}))
    assert scan.main(["http://a.uz", "--dir", str(tmp_path)]) == 1
    runs = _runs(tmp_path)
    assert len(runs) == 2                                       # tarix saqlanadi
    info = runs[-1]["files"]["a.uz.json"]
    assert (info["stale"], info["run"], info["result"]) == (True, "2026-10-01T00:00:00Z", "failed")
    summary = (tmp_path / "summary.md").read_text()
    assert "eskirgan (yugurish 2026-10-01T00:00:00Z)" in summary
    assert "**eskirgan fayllar: a.uz**" in summary


def test_stale_without_run_log_uses_collected_at(scan, tmp_path, monkeypatch):
    (tmp_path / "a.uz.json").write_text(report_json("http://a.uz"))
    monkeypatch.setattr(scan, "run_cli", runner_from({"http://a.uz": ["reset"] * 3}))
    scan.main(["http://a.uz", "--dir", str(tmp_path)])
    info = _runs(tmp_path)[-1]["files"]["a.uz.json"]
    assert info["stale"] and info["run"].startswith("noma'lum (collected_at ")


def test_successful_run_clears_stale(scan, tmp_path, monkeypatch):
    (tmp_path / "a.uz.json").write_text(report_json("http://a.uz"))
    monkeypatch.setattr(scan, "run_cli", runner_from({"http://a.uz": ["reset"] * 3 + ["ok"]}))
    scan.main(["http://a.uz", "--dir", str(tmp_path)])
    assert scan.main(["http://a.uz", "--dir", str(tmp_path)]) == 0
    runs = _runs(tmp_path)
    assert runs[-1]["files"]["a.uz.json"] == {"url": "http://a.uz", "result": "complete",
                                              "run": runs[-1]["run_id"], "stale": False}
    assert "eskirgan fayl yo'q" in (tmp_path / "summary.md").read_text()


def test_run_log_is_not_read_as_report(scan, tmp_path, monkeypatch):
    from sergak.analysis import stats
    monkeypatch.setattr(scan, "run_cli", runner_from({"http://a.uz": ["ok"]}))
    scan.main(["http://a.uz", "--dir", str(tmp_path)])
    loaded = stats.load(tmp_path)
    assert loaded.total == 1 and not loaded.unreadable


def test_summary_without_run_log(tmp_path):
    summary = load("review_summary")
    (tmp_path / "a.uz.json").write_text(report_json("http://a.uz"))
    assert "runs.jsonl) yo'q" in summary.build(tmp_path)
