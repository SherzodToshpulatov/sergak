"""scripts/survey_sources.py: manbalarni yuklash va qayd etish (tarmoqsiz, MockTransport)."""
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import survey_sources as ss  # noqa: E402
from sergak.collectors.http import USER_AGENT  # noqa: E402

BODY = b"rank,domain\n1,a.example\n"


class Limiter:
    def __init__(self):
        self.calls = []

    def before(self, host):
        self.calls.append(("before", host))

    def after(self, host):
        self.calls.append(("after", host))


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setattr(ss.netguard, "check_url", lambda u: None)
    seen = []

    def handler(req):
        seen.append(req)
        if req.url.path == "/missing":
            return httpx.Response(404)
        if req.url.path == "/old":
            return httpx.Response(302, headers={"Location": "/list.csv"})
        return httpx.Response(200, content=BODY, headers={"Content-Type": "text/csv"})
    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True,
                          headers={"User-Agent": USER_AGENT})
    manifest = tmp_path / "m.json"
    return tmp_path, manifest, client, seen


def write(manifest, sources):
    manifest.write_text(json.dumps({"sources": sources}))


def test_download_records_hash_time_and_file(setup):
    tmp, manifest, client, seen = setup
    write(manifest, [{"id": "tranco", "url": "https://list.example/old",
                      "expect_sha256": hashlib.sha256(BODY).hexdigest()}])
    lim = Limiter()
    [e] = ss.run(manifest, client=client, limiter=lim)
    assert e["final_url"] == "https://list.example/list.csv" and e["status"] == 200
    assert e["sha256"] == hashlib.sha256(BODY).hexdigest() and e["bytes"] == len(BODY)
    assert (tmp / "sources" / e["file"]).read_bytes() == BODY
    assert e["file"].startswith("tranco/") and e["file"].endswith("-list.csv")
    datetime.fromisoformat(e["fetched_at"])
    assert json.loads((tmp / "sources" / "sources.json").read_text()) == [e]
    assert seen[0].headers["user-agent"] == USER_AGENT
    assert lim.calls == [("before", "list.example"), ("after", "list.example")]


def test_hash_mismatch_stops_and_writes_nothing(setup):
    tmp, manifest, client, _ = setup
    write(manifest, [{"id": "tranco", "url": "https://list.example/list.csv",
                      "expect_sha256": "0" * 64}])
    with pytest.raises(ss.HashMismatch):
        ss.run(manifest, client=client, limiter=Limiter())
    assert not (tmp / "sources").exists()


def test_main_returns_2_on_mismatch(setup, monkeypatch):
    tmp, manifest, client, _ = setup
    write(manifest, [{"id": "t", "url": "https://list.example/x", "expect_sha256": "0" * 64}])
    monkeypatch.setattr(httpx, "Client", lambda **kw: client)       # run() ichidagi import
    assert ss.main([str(manifest)]) == 2


def test_http_error_raises(setup):
    _, manifest, client, _ = setup
    write(manifest, [{"id": "x", "url": "https://list.example/missing"}])
    with pytest.raises(httpx.HTTPStatusError):
        ss.run(manifest, client=client, limiter=Limiter())


def test_second_download_keeps_first_and_only_filter(setup, monkeypatch):
    tmp, manifest, client, _ = setup
    write(manifest, [{"id": "a", "url": "https://list.example/a.csv"},
                     {"id": "b", "url": "https://list.example/b.csv"}])
    t = iter([datetime(2026, 12, 21, 10, tzinfo=timezone.utc),
              datetime(2026, 12, 21, 11, tzinfo=timezone.utc)])
    orig = ss.fetch
    monkeypatch.setattr(ss, "fetch", lambda *a, **k: orig(*a, now=lambda: next(t), **k))
    ss.run(manifest, client=client, limiter=Limiter(), only={"a"})
    ss.run(manifest, client=client, limiter=Limiter(), only={"a"})
    log = json.loads((tmp / "sources" / "sources.json").read_text())
    assert [x["id"] for x in log] == ["a", "a"]
    assert len({x["file"] for x in log}) == 2
    assert all((tmp / "sources" / x["file"]).exists() for x in log)


@pytest.mark.parametrize("url,ct,name", [
    ("https://h.example/uz/banks/head-offices/", "text/html; charset=utf-8", "head-offices.html"),
    ("https://h.example/", "text/html", "index.html"),
    ("https://h.example/f/Reyestr%20(1).xlsx", None, "Reyestr_1_.xlsx"),
    ("https://h.example/download/29479/1000000", "text/csv", "1000000.csv"),
    ("https://h.example/../../etc/passwd", None, "passwd.bin"),
])
def test_safe_name(url, ct, name):
    assert ss.safe_name(url, ct) == name
