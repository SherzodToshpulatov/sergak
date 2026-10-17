"""Research rejimi: har bir urinish attempts.jsonl ga yoziladi (tarmoqsiz)."""
import json
from datetime import datetime

import httpx
import pytest

from sergak import research
from sergak.cli import main
from sergak.engine import Engine
from sergak.evidence import Evidence

TLS = {"host": "t.uz", "port": 443, "verified": True, "verify_code": None,
       "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "issuer": "CN=R11",
       "self_signed": False, "interception_suspected": False}
DNS = {"host": "t.uz", "domain": "t.uz", "reliable": True,
       "spf": {"status": "ok", "records": ["v=spf1 -all"]}, "spf_includes": {},
       "dmarc": {"status": "ok", "records": ["v=DMARC1; p=reject"], "domain": "t.uz"},
       "caa": {"status": "none", "records": [], "domain": None}}


@pytest.fixture
def paths(tmp_path):
    return tmp_path / "pool.jsonl", tmp_path / "attempts.jsonl"


def lines(path):
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


def scan_returning(monkeypatch, tls=TLS, exc=None):
    calls = []

    def scan(self, url, *, block_private=True, vantage="", **kw):
        calls.append(url)
        if exc is not None:
            raise exc
        return Engine().analyze(Evidence(url, url, 200, [], vantage=vantage, tls=tls, dns=DNS))
    monkeypatch.setattr(Engine, "scan", scan)
    return calls


def run(paths, *extra, vantage=" Toshkent "):
    pool, attempts = paths
    return main(["passive", "https://t.uz", "--research", "--vantage", vantage,
                 "--pool", str(pool), "--attempts", str(attempts), *extra])


def test_complete_attempt(monkeypatch, paths):
    scan_returning(monkeypatch)
    assert run(paths) == 0
    pool, attempts = paths
    assert len(lines(pool)) == 1
    [a] = lines(attempts)
    assert (a["url"], a["vantage"], a["result"], a["stage"]) == (
        "https://t.uz", "Toshkent", "complete", None)
    assert a["not_measured"] == [] and a["error_type"] is None and a["error_message"] is None
    assert datetime.fromisoformat(a["time"]).tzinfo is not None
    assert [c["host"] for c in a["canaries"]] == ["www.google.com", "www.wikipedia.org",
                                                  "www.digicert.com"]


def test_incomplete_attempt(monkeypatch, paths, capsys):
    scan_returning(monkeypatch, tls=None)                 # TLS o'lchanmagan
    assert run(paths) == 4
    pool, attempts = paths
    assert lines(pool) == []                              # hovuz o'zgarmaydi
    [a] = lines(attempts)
    assert a["result"] == "incomplete"
    assert a["not_measured"] == ["tls_cert", "tls_protocol"]
    assert "TLS dalili yig'ilmagan" in a["not_measured_reasons"]["tls_cert"]
    assert "yozilmadi" in capsys.readouterr().err


def test_failed_canary_attempt(monkeypatch, paths):
    calls = scan_returning(monkeypatch)
    monkeypatch.setattr(research, "probe", lambda host: {
        "host": host, "ok": host != "www.wikipedia.org", "verified": host != "www.wikipedia.org",
        "reason": None if host != "www.wikipedia.org" else "sertifikat tasdiqlanmadi: x",
        "issuer": "CN=Kaspersky Root" if host == "www.wikipedia.org" else "CN=OK"})
    assert run(paths) == 5
    assert calls == []
    [a] = lines(paths[1])
    assert (a["result"], a["stage"], a["error_type"]) == ("failed", "canary", "CanaryFailed")
    assert "www.wikipedia.org" in a["error_message"] and "CN=Kaspersky Root" in a["error_message"]
    assert len(a["canaries"]) == 3


def test_canary_probe_exception_attempt(monkeypatch, paths):
    scan_returning(monkeypatch)

    def boom(host):
        raise RuntimeError("kutilmagan xato")
    monkeypatch.setattr(research, "probe", boom)
    assert run(paths) == 1                                # umumiy xato ishlovchisi
    [a] = lines(paths[1])
    assert (a["result"], a["stage"], a["error_type"]) == ("failed", "canary", "RuntimeError")
    assert a["canaries"] is None


def test_failed_scan_attempt(monkeypatch, paths, capsys):
    scan_returning(monkeypatch, exc=httpx.ConnectError("[Errno 104] Connection reset by peer"))
    assert run(paths) == 1
    assert "Xato:" in capsys.readouterr().err
    pool, attempts = paths
    assert lines(pool) == []
    [a] = lines(attempts)
    assert (a["result"], a["stage"], a["error_type"]) == ("failed", "scan", "ConnectError")
    assert "Connection reset" in a["error_message"] and a["not_measured"] == []
    assert len(a["canaries"]) == 3                        # canary o'tgan edi


def test_failed_pool_write_attempt(monkeypatch, paths, tmp_path):
    scan_returning(monkeypatch)
    pool_dir = tmp_path / "pool_is_a_dir"
    pool_dir.mkdir()
    assert run((pool_dir, paths[1])) == 1
    [a] = lines(paths[1])
    assert (a["result"], a["stage"]) == ("failed", "pool")
    assert a["error_type"] in ("IsADirectoryError", "PermissionError")


def test_every_attempt_appended_pool_only_complete(monkeypatch, paths):
    scan_returning(monkeypatch, tls=None)
    run(paths)
    scan_returning(monkeypatch)
    run(paths)
    run(paths)
    pool, attempts = paths
    assert [a["result"] for a in lines(attempts)] == ["incomplete", "complete", "complete"]
    assert len(lines(pool)) == 2


def test_rejected_before_attempt_is_not_logged(monkeypatch, paths, tmp_path, capsys):
    scan_returning(monkeypatch)
    with pytest.raises(SystemExit):                      # vantage yo'q
        run(paths, vantage="  ")
    (tmp_path / "bad.toml").write_text("[research]\ncanaries = []\n")
    with pytest.raises(SystemExit):                      # konfiguratsiya xatosi
        run(paths, "--config", str(tmp_path / "bad.toml"))
    assert lines(paths[1]) == []


def test_plain_scan_writes_no_attempt(monkeypatch, paths):
    scan_returning(monkeypatch)
    assert main(["passive", "https://t.uz", "--json", "--attempts", str(paths[1])]) == 0
    assert lines(paths[1]) == []


def test_default_attempts_path_next_to_pool():
    assert research.DEFAULT_ATTEMPTS.parent == research.DEFAULT_POOL.parent


def test_record_attempt_rejects_unknown_result(tmp_path):
    with pytest.raises(ValueError):
        research.record_attempt(tmp_path / "a.jsonl", url="u", vantage="v", result="ok")
