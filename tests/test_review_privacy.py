"""scripts/review_privacy.py: hostname allowlist, lokal yo'llar va IP'lar yashirilishi."""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def priv():
    return load("review_privacy")


ALLOW = ["*.badssl.com"]


def write(d, name, obj):
    (d / name).write_text(json.dumps(obj))


@pytest.mark.parametrize("text,expected", [
    ("Traceback: File \"/home/user/Desktop/sergak/x.py\", line 3",
     "Traceback: File \"<yo'l>\", line 3"),
    ("open /tmp/abc/run.txt failed", "open <yo'l> failed"),
    ("C:\\Users\\ali\\sergak\\a.py: xato", "<yo'l>: xato"),
    ("[Errno 111] Connection refused 104.154.89.105:443", "[Errno 111] Connection refused <ip>:443"),
    ("manzil 2001:db8::1 javob bermadi", "manzil <ip> javob bermadi"),
    ("certificate has expired (_ssl.c:1081) 10:00:28 TLSv1.2", None),
])
def test_scrub_text(priv, text, expected):
    assert priv.scrub_text(text) == (text if expected is None else expected)


def test_scrub_report_only_error_keys(priv):
    d = {"evidence": {"dns": {"address": {"A": {"records": ["104.154.89.105"]}}},
                      "requests": [{"url": "https://x.badssl.com/", "error": "reset 1.2.3.4"}],
                      "tls": {"verify_error": "x /home/u/y", "aia": {"error": "z 5.6.7.8"}}}}
    out = priv.scrub_report(d)
    assert out["evidence"]["dns"]["address"]["A"]["records"] == ["104.154.89.105"]  # o'lchov
    assert out["evidence"]["requests"][0] == {"url": "https://x.badssl.com/", "error": "reset <ip>"}
    assert out["evidence"]["tls"]["verify_error"] == "x <yo'l>"
    assert out["evidence"]["tls"]["aia"]["error"] == "z <ip>"


@pytest.mark.parametrize("text,hosts", [
    ("https://expired.badssl.com/ va tls://a.b.badssl.com:443", {"expired.badssl.com", "a.b.badssl.com"}),
    ("expired.badssl.com.json runs.jsonl", {"expired.badssl.com"}),   # .json fayllar emas
    ("summary.md cli.py", {"summary.md", "cli.py"}),     # .md/.py — haqiqiy TLD: ataylab qat'iy
    ("TLSv1.2 ASVS 4.0 2026.7.22 sergak 0.2.0", set()),
    ("rua=mailto:dmarc@example.uz", {"example.uz"}),
    ("CN=*.badssl.com,O=BadSSL", {"badssl.com"}),
])
def test_hostname_detection(priv, text, hosts):
    assert priv.hostnames(text) == hosts


def test_clean_dir_passes(priv, tmp_path):
    write(tmp_path, "a.badssl.com.json", {"url": "https://a.badssl.com/",
                                          "dns": {"records": ["badssl.com", "104.154.89.105"]}})
    (tmp_path / "runs.jsonl").write_text(json.dumps(
        {"run_id": "r", "files": {"a.badssl.com.json": {"url": "http://a.badssl.com"}}}) + "\n")
    assert priv.check(tmp_path, ALLOW) == []


@pytest.mark.parametrize("obj,needle", [
    ({"url": "https://maxfiy.uz/"}, "maxfiy.uz"),
    ({"tls": {"aia": {"fetched": [{"url": "http://r3.i.lencr.org/"}]}}}, "r3.i.lencr.org"),
    ({"recommendation": "rua=mailto:dmarc@example.uz"}, "example.uz"),
    ({"requests": [{"error": "reset 10.0.0.5"}]}, "IP manzil"),
    ({"tls": {"error": "File /home/user/x.py"}}, "lokal yo'l"),
])
def test_violations_detected(priv, tmp_path, obj, needle):
    write(tmp_path, "a.badssl.com.json", obj)
    problems = priv.check(tmp_path, ALLOW)
    assert problems and any(needle in p for p in problems)


@pytest.mark.parametrize("line,needle", [
    ({"run_id": "r", "files": {"x.json": {"url": "https://boshqa.uz"}}}, "boshqa.uz"),
    ({"run_id": "r", "files": {"maxfiy-sayt.uz.json": {"result": "complete"}}}, "maxfiy-sayt.uz"),  # fayl nomi
    ({"run_id": "r", "note": "/home/user/Desktop/sergak/review"}, "lokal yo'l"),
    ({"run_id": "r", "note": "vantage 192.168.1.10"}, "IP manzil"),
])
def test_runs_jsonl_checked(priv, tmp_path, line, needle):
    (tmp_path / "runs.jsonl").write_text(json.dumps(line) + "\n")
    assert any(needle in p for p in priv.check(tmp_path, ALLOW))


def test_cli_and_allowlist_file(priv, tmp_path, capsys):
    write(tmp_path, "a.badssl.com.json", {"u": "http://ca.boshqa-ca.uz/"})
    assert priv.main(["--dir", str(tmp_path)]) == 1
    assert "BUZILGAN" in capsys.readouterr().err
    allow = tmp_path / "allow.txt"
    allow.write_text("# izoh\n[test_sites]\n*.badssl.com\n[ca_infra]\n*.boshqa-ca.uz\n")
    assert priv.main(["--dir", str(tmp_path), "--allowlist", str(allow)]) == 0


def test_default_allowlist_categories(priv):
    assert priv.load_allowlist_categories(priv.DEFAULT_ALLOWLIST) == {
        "test_sites": ["*.badssl.com"],
        "ca_infra": ["*.lencr.org", "letsencrypt.org"],
        "reserved": ["example.com", "example.net", "example.org", "*.example"]}


@pytest.mark.parametrize("host,ok", [
    ("badssl.com", True), ("expired.badssl.com", True), ("a.b.badssl.com", True),
    ("notbadssl.com", False),
    ("yr1.i.lencr.org", True), ("lencr.org", True),
    ("letsencrypt.org", True), ("www.letsencrypt.org", False),   # "X" — faqat aynan X
    ("example.com", True), ("mail.example.com", False), ("foo.example", True),
    ("example.uz", False), ("maxfiy-sayt.uz", False),
])
def test_allowlist_matching(priv, host, ok):
    assert priv.allowed(host, priv.load_allowlist(priv.DEFAULT_ALLOWLIST)) is ok


def test_tracked_basenames_allowed_as_exact_strings(priv, tmp_path):
    write(tmp_path, "a.badssl.com.json", {"note": "summary.md tayyor, boshqa.md ham"})
    problems = priv.check(tmp_path, ALLOW, tracked={"summary.md"})
    assert problems == ["a.badssl.com.json: ruxsat etilmagan hostname 'boshqa.md' (kalit: note)"]
    # aniq satr: tracked nomning bir qismi yoki unga o'xshash nom — ruxsat emas
    write(tmp_path, "a.badssl.com.json", {"note": "x.summary.md"})
    assert priv.check(tmp_path, ALLOW, tracked={"summary.md"})


def test_real_tracked_basenames(priv):
    names = priv.tracked_basenames()
    assert {"readme.md", "cli.py", "decisions.md"} <= names


def test_check_recommendations_use_allowed_hosts_only(priv):
    from sergak.registry import available_checks
    allow = priv.load_allowlist(priv.DEFAULT_ALLOWLIST)
    for c in available_checks():
        for host in priv.hostnames(c.recommendation):
            assert priv.allowed(host, allow), (c.check_id, host)


def test_review_scan_scrubs_before_writing(tmp_path, monkeypatch):
    scan = load("review_scan")
    from sergak.engine import Engine
    from sergak.evidence import Evidence, RequestLog
    ev = Evidence("http://a.badssl.com", "http://a.badssl.com", 200, [],
                  collected_at="2026-10-17T10:00:00+00:00",
                  requests=[RequestLog("GET", "http://a.badssl.com", None,
                                       error="ConnectError: reset 104.154.89.105 /home/u/x.py")],
                  tls={"skipped": "x"}, dns={"skipped": "x"})
    good = json.dumps(Engine().analyze(ev).to_dict(), default=str)
    plan = [(1, "", 'File "/home/user/sergak/cli.py", line 9\nXato: reset 10.1.2.3\n'),
            (0, good, "")]
    monkeypatch.setattr(scan, "run_cli", lambda url: plan.pop(0))
    scan.main(["http://a.badssl.com", "--dir", str(tmp_path)])
    text = (tmp_path / "a.badssl.com.json").read_text()
    assert "104.154.89.105" not in text and "/home/u" not in text and "<ip>" in text
    att = (tmp_path / "attempts.jsonl").read_text()
    assert "/home/user" not in att and "10.1.2.3" not in att and "<yo'l>" in att
    priv = load("review_privacy")
    assert priv.check(tmp_path, priv.load_allowlist(priv.DEFAULT_ALLOWLIST)) == []



def test_committed_review_is_clean(priv):
    """Repozitoriydagi review/ standart allowlist bilan toza (CI bilan bir xil)."""
    assert priv.check(ROOT / "review", priv.load_allowlist(priv.DEFAULT_ALLOWLIST)) == []


# --- --text rejimi (studies/: Markdown, CSV va boshqa matn fayllari) ----------

STUDIES_ALLOWLIST = ROOT / "scripts" / "studies_hosts_allowlist.txt"


@pytest.mark.parametrize("name,content,needle", [
    ("a.md", "Natija: G1 — sayt-nomi.uz past ball", "ruxsat etilmagan hostname 'sayt-nomi.uz'"),
    ("t.csv", "kod,domen\nF1,toqima-bank-misol.uz\n",
     "t.csv:2: ruxsat etilmagan hostname 'toqima-bank-misol.uz'"),
    ("sub/b.md", "https://www.misol.co.uz/oz/", "sub/b.md:1: ruxsat etilmagan hostname"),
    ("c.txt", "admin@toqima-maktab-misol.uz", "ruxsat etilmagan hostname 'toqima-maktab-misol.uz'"),
    ("d.md", "server 10.1.2.3 javob bermadi", "d.md:1: IP manzil"),
    ("e.md", "fayl /home/user/research/x.json", "e.md:1: lokal yo'l"),
    ("f.odt", "binary", "f.odt: tekshirilmaydigan fayl turi"),
    ("g", "kengaytmasiz", "g: tekshirilmaydigan fayl turi"),
])
def test_text_mode_violations(priv, tmp_path, name, content, needle):
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(content)
    problems = priv.check_text(tmp_path, priv.load_allowlist(STUDIES_ALLOWLIST), tracked=set())
    assert any(needle in p for p in problems), problems


def test_text_mode_clean(priv, tmp_path):
    (tmp_path / "plan.md").write_text(
        "contact@sergak.dev; npx @mdn/mdn-http-observatory@1.7.2; publicsuffixlist "
        "1.1.2.20261114; https://example.uz/ va sub.example.uz; G1, E3")
    (tmp_path / "anon.csv").write_text("kod,sektor,E\nG1,G,42.5\n")
    assert priv.check_text(tmp_path, priv.load_allowlist(STUDIES_ALLOWLIST),
                           tracked=set()) == []


def test_email_domain_must_have_public_suffix(priv):
    assert priv.hostnames("npx pkg@1.7.2 va ali@toqima-maktab-misol.uz") == {"toqima-maktab-misol.uz"}


def test_text_mode_cli(priv, tmp_path, capsys):
    (tmp_path / "x.md").write_text("toqima-bank-misol.uz")
    assert priv.main(["--text", "--dir", str(tmp_path), "--allowlist",
                      str(STUDIES_ALLOWLIST)]) == 1
    assert "BUZILGAN" in capsys.readouterr().err


def test_committed_studies_are_clean(priv):
    """Repozitoriydagi studies/ studies allowlist bilan toza (CI bilan bir xil)."""
    assert priv.check_text(ROOT / "studies", priv.load_allowlist(STUDIES_ALLOWLIST)) == []
