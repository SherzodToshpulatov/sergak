"""Research rejimi: skan oldidan canary tekshiruvi (tarmoqsiz, mock bilan)."""
import json

import pytest

from sergak import config, research
from sergak.cli import main
from sergak.collectors import tls as tlscol
from sergak.engine import Engine
from sergak.evidence import Evidence

TLS = {"host": "t.uz", "port": 443, "verified": True, "verify_code": None,
       "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "issuer": "CN=R11",
       "self_signed": False, "interception_suspected": False}
DNS = {"host": "t.uz", "domain": "t.uz", "reliable": True,
       "spf": {"status": "ok", "records": ["v=spf1 -all"]}, "spf_includes": {},
       "dmarc": {"status": "ok", "records": ["v=DMARC1; p=reject"], "domain": "t.uz"},
       "caa": {"status": "none", "records": [], "domain": None}}

OK = {"verified": True, "issuer": "CN=WE2,O=Google Trust Services,C=US",
      "interception_suspected": False}
PROXY_UNTRUSTED = {"verified": False, "verify_code": 20,
                   "verify_error": "unable to get local issuer certificate",
                   "issuer": "CN=Kaspersky Anti-Virus Personal Root Certificate",
                   "interception_suspected": True}
PROXY_TRUSTED = {"verified": True, "issuer": "CN=FortiGate CA,O=Fortinet",
                 "interception_suspected": True}
NETWORK = {"error": "ConnectionResetError: [Errno 104] Connection reset by peer"}

REAL_PROBE = research.probe        # import paytida — conftest uni test vaqtida almashtiradi


@pytest.fixture
def tls_answers(monkeypatch):
    """research.probe ning haqiqiy kodi, lekin tls.collect soxta: host -> natija."""
    monkeypatch.setattr(research, "probe", REAL_PROBE)    # haqiqiy probe, soxta tls.collect
    answers, asked = {}, []

    def collect(url, *, block_private=True, timeout=10.0):
        host = url.split("//")[1].rstrip("/")
        asked.append((host, block_private))
        return {"host": host, **answers.get(host, OK)}, []
    monkeypatch.setattr(tlscol, "collect", collect)
    return answers, asked


@pytest.fixture
def fake_scan(monkeypatch):
    calls = []

    def scan(self, url, *, block_private=True, vantage="", **kw):
        calls.append(url)
        return Engine().analyze(Evidence(url, url, 200, [], vantage=vantage, tls=TLS, dns=DNS))
    monkeypatch.setattr(Engine, "scan", scan)
    return calls


@pytest.fixture(autouse=True)
def in_tmp(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)                 # ./sergak.toml ta'sir qilmasligi uchun


def run(*extra, pool="pool.jsonl"):
    return main(["passive", "https://t.uz", "--research", "--vantage", "Toshkent",
                 "--pool", pool, *extra])


def test_all_canaries_ok_scan_runs_and_results_recorded(tls_answers, fake_scan, tmp_path):
    answers, asked = tls_answers
    assert run() == 0
    assert [h for h, _ in asked] == list(config.DEFAULT_CANARIES)
    assert all(bp for _, bp in asked)                      # canary ham netguard'dan o'tadi
    assert fake_scan == ["https://t.uz"]
    entry = json.loads((tmp_path / "pool.jsonl").read_text())
    assert [c["host"] for c in entry["canaries"]] == list(config.DEFAULT_CANARIES)
    assert all(c["ok"] and c["issuer"] for c in entry["canaries"])


@pytest.mark.parametrize("answer,reason_part", [
    (PROXY_UNTRUSTED, "sertifikat tasdiqlanmadi: unable to get local issuer certificate"),
    (PROXY_TRUSTED, "TLS inspeksiya"),
    (NETWORK, "Connection reset"),
])
def test_failed_canary_blocks_research_scan(tls_answers, fake_scan, capsys, tmp_path,
                                            answer, reason_part):
    answers, _ = tls_answers
    answers["www.wikipedia.org"] = answer
    assert run() == 5
    assert fake_scan == [] and not (tmp_path / "pool.jsonl").exists()
    err = capsys.readouterr().err
    assert "canary tekshiruvi muvaffaqiyatsiz" in err and "research skani boshlanmadi" in err
    line = next(x for x in err.splitlines() if "www.wikipedia.org" in x)
    assert reason_part in line
    if answer.get("issuer"):
        assert answer["issuer"] in line                    # issuer ko'rsatiladi
    assert "www.google.com" not in err                     # faqat yiqilganlari


def test_canaries_from_config_file(tls_answers, fake_scan, tmp_path):
    _, asked = tls_answers
    (tmp_path / "my.toml").write_text('[research]\ncanaries = ["a.example", " b.example "]\n')
    assert run("--config", str(tmp_path / "my.toml")) == 0
    assert [h for h, _ in asked] == ["a.example", "b.example"]


def test_default_config_file_in_cwd(tls_answers, fake_scan, tmp_path):
    _, asked = tls_answers
    (tmp_path / "sergak.toml").write_text('[research]\ncanaries = ["c.example"]\n')
    assert run() == 0
    assert [h for h, _ in asked] == ["c.example"]


@pytest.mark.parametrize("text,msg", [
    ('[research]\ncanaries = []\n', "bo'sh bo'lmagan"),
    ('[research]\ncanaries = "www.google.com"\n', "ro'yxati"),
    ('[research]\ncanary = ["x"]\n', "noma'lum kalitlar"),
    ('[reserch]\ncanaries = ["x"]\n', "noma'lum bo'lim"),
    ('[research\n', "TOML xatosi"),
])
def test_bad_config_stops_before_network(tls_answers, fake_scan, capsys, tmp_path, text, msg):
    _, asked = tls_answers
    (tmp_path / "bad.toml").write_text(text)
    with pytest.raises(SystemExit) as e:
        run("--config", str(tmp_path / "bad.toml"))
    assert e.value.code == 2 and msg in capsys.readouterr().err
    assert asked == [] and fake_scan == []


def test_missing_config_file_is_error(tls_answers, fake_scan, capsys):
    with pytest.raises(SystemExit):
        run("--config", "yoq.toml")
    assert "topilmadi" in capsys.readouterr().err


def test_plain_scan_has_no_canary(tls_answers, fake_scan):
    _, asked = tls_answers
    assert main(["passive", "https://t.uz", "--json"]) == 0
    assert asked == [] and fake_scan == ["https://t.uz"]


def test_append_records_canaries_and_none_when_absent(tmp_path):
    rep = Engine().analyze(Evidence("https://t.uz", "https://t.uz", 200, [],
                                    vantage="Toshkent", tls=TLS, dns=DNS))
    assert research.append(rep, tmp_path / "p.jsonl")["canaries"] is None
    c = [{"host": "x", "ok": True, "reason": None, "issuer": "CN=X", "verified": True}]
    assert research.append(rep, tmp_path / "p.jsonl", canaries=c)["canaries"] == c
