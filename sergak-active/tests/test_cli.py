"""`sergak active` oqimi: scope -> rozilik -> bayroqlar -> ScopeGate -> A0 oilasi -> chiqish.
Soxta resolver, soxta sayt (connector) va soxta soat — tarmoqsiz.

Soxta sayt havolasiz sahifa beradi: A0.1 ning 4 ta so'rovidan keyin sahifa yig'uvchi
yana 20 ta yuboradi: bosh sahifa v0, xato sahifa, A1.1 OPTIONS, A1.2 GET+Origin, A1.5 /%ff
va A1.3 ning 15 ta yo'li (A1.4 — ota katalog yo'q) — jami 24. Soxta sayt har yo'lga 200 +
HTML qaytaradi ("soft 404"): fayl imzolari HTML'ga mos kelmaydi, A1.3 toza chiqishi kerak. A0.2–A0.5 ning o'z
testlari — test_a0_family.py."""
import argparse
import io
import json

import pytest

from sergak.checks.base import Finding, Phase
from sergak.cli import main
from sergak.engine import Report
from sergak.evidence import ActiveEvidence, Evidence, field_names
from sergak_active import __version__, checks as plugin, cli
from sergak_active.transport import RawResponse

from conftest import GOOD_HEADERS, FakeClock, FakeResolver, Site, without

ARGV = ["active", "https://example.uz/login?x=1", "--scope", "example.uz"]
ANSWERS = {"example.uz": ["93.184.216.34"], "www.example.uz": ["93.184.216.35"]}


def page(headers=GOOD_HEADERS):
    return RawResponse(200, list(headers), b"<html>")


def redirect(location):
    return RawResponse(301, [("Location", location)], b"")


SITE = {("https", "example.uz"): page(), ("https", "www.example.uz"): page(),
        ("http", "example.uz"): redirect("https://example.uz/"),
        ("http", "www.example.uz"): redirect("https://www.example.uz/")}


def args(**kw):
    base = dict(url="https://example.uz", scope="example.uz,www.example.uz", allow_private=False,
                i_understand=True, rate=None, budget=None, timeout=None, json=False)
    return argparse.Namespace(**{**base, **kw})


def scan(routes=SITE, answers=ANSWERS, **kw):
    """(chiqish kodi, resolver, sayt) — run_active soxta tarmoq bilan."""
    resolver, site = FakeResolver(answers), Site(routes)
    code = cli.run_active(args(**kw), resolver=resolver, confirm=boom, connector=site,
                          clock=FakeClock())
    return code, resolver, site


def boom(*a, **k):
    raise AssertionError("chaqirilmasligi kerak")


# --- rozilik -----------------------------------------------------------------

def test_no_flag_and_no_confirmation_does_not_start(capsys):
    resolver, site = FakeResolver(ANSWERS), Site(SITE)
    code = cli.run_active(args(i_understand=False), resolver=resolver, confirm=lambda: False,
                          connector=site)
    assert code == 3
    out, err = capsys.readouterr()
    assert cli.WARNING in err and "Rozilik berilmadi: skan boshlanmadi" in err
    assert "--i-understand" in err
    assert resolver.calls == [] and site.calls == []            # DNS ham, so'rov ham yo'q


def test_warning_text():
    assert "Aktiv skan nishonga so'rov yuboradi" in cli.WARNING
    assert "Faqat o'zingizga tegishli yoki ruxsat berilgan saytlarni skanerlang" in cli.WARNING


def test_confirmation_starts_scan(capsys):
    resolver, site = FakeResolver(ANSWERS), Site(SITE)
    code = cli.run_active(args(i_understand=False), resolver=resolver, confirm=lambda: True,
                          connector=site, clock=FakeClock())
    assert code == 0 and len(site.calls) == 24              # 4 (A0.1) + v0 + xato sahifa + A1 (18)
    assert cli.WARNING in capsys.readouterr().err


@pytest.mark.parametrize("typed,expected", [("ha\n", True), (" HA \n", True), ("yo'q\n", False),
                                            ("\n", False), ("y\n", False), ("", False)])
def test_terminal_prompt(monkeypatch, typed, expected):
    stdin = io.StringIO(typed)
    stdin.isatty = lambda: True
    monkeypatch.setattr("sys.stdin", stdin)
    assert cli.ask_on_terminal() is expected


def test_non_interactive_stdin_is_not_consent(monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("ha\n"))       # quvur: so'ralmaydi
    assert cli.ask_on_terminal() is False


def test_nothing_is_stored_on_disk(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert scan()[0] == 0
    assert list(tmp_path.rglob("*")) == []                      # rozilik ham, natija ham


# --- to'liq skan: jadval -----------------------------------------------------

def test_full_scan_pass_table(capsys):
    code, resolver, site = scan()
    assert code == 0
    out, err = capsys.readouterr()
    assert f"sergak-active {__version__}: plagin topildi" in out
    assert "mahkamlandi: example.uz -> 93.184.216.34" in out
    assert "transport: 2 so'rov/s, budjet 150, timeout 10 s" in out
    lines = out.splitlines()
    header = next(i for i, l in enumerate(lines) if l.startswith("HOLAT"))
    assert lines[header].split() == ["HOLAT", "CHECK", "VARIANT", "NATIJA"]
    rows = lines[header + 1:header + 5]
    assert rows[0].split()[:3] == ["sahifa", "a0.1", "https://example.uz/"]
    assert "200 · csp ok, hsts ok, xfo ok, xcto ok, referrer ok" in rows[0]
    assert rows[2].split()[:3] == ["redirect", "a0.1", "http://example.uz/"]
    assert "301 → https://example.uz/ (scope ichida)" in rows[2]
    assert "PASS  a0.1 header izchilligi: 2 ta variant bir xil (q = 1)" in out
    assert "So'rovlar: 24/150 · TO'LIQ" in out and "TO'LIQ EMAS" not in out
    assert sorted(resolver.calls) == ["example.uz", "www.example.uz"]    # har biri bir marta
    assert [c["ip"] for c in site.calls] == ["93.184.216.34", "93.184.216.35"] * 2 + [
        "93.184.216.34"] * 20                        # v0, xato sahifa, A1 — nishon host'i
    assert [c["method"] for c in site.calls] == ["GET"] * 6 + ["OPTIONS"] + ["GET"] * 17
    # har yo'lga 200 + HTML qaytaradigan sayt: soxta "ochiq fayl" topilmasi yo'q
    assert "TOZA  a1.3 ochiq qolgan xizmat fayllari [CWE-538]" in out and "OCHIQ" not in out
    assert "TOZA  a1.5 batafsil xato xabarlari [CWE-209]" in out
    assert cli.WARNING in err


def test_full_scan_fail_table(capsys):
    routes = {**SITE, ("https", "www.example.uz"): page(without(GOOD_HEADERS, "Strict-Transport-Security",
                                                                 "X-Frame-Options"))}
    code, _, _ = scan(routes)
    assert code == 0                                            # FAIL ham — natija
    out = capsys.readouterr().out
    assert "csp ok, hsts yo'q, xfo yo'q, xcto ok, referrer ok" in out
    assert "FAIL  a0.1 header izchilligi: hsts, xfo farq qiladi (q = 0.6)" in out
    assert "  - hsts farq qiladi: https://example.uz/ — ok; https://www.example.uz/ — yo'q" in out
    assert "Tavsiya:" in out and "So'rovlar: 24/150 · TO'LIQ" in out


def test_redirect_outside_scope_is_marked_in_table(capsys):
    routes = {**SITE, ("http", "www.example.uz"): redirect("https://evil.example/")}
    code, _, site = scan(routes)
    out = capsys.readouterr().out
    row = next(l for l in out.splitlines() if "http://www.example.uz/" in l and "a0.1" in l)
    assert row.startswith("o'lchanmadi")
    assert "301 → https://evil.example/ (scope'dan TASHQARI): kuzatilmadi" in row
    assert "PASS  a0.1" in out                                  # 2 ta sahifa solishtirildi
    # yakuniy sahifa ko'rinmadi: natija bor, lekin skan to'liq emas — kod 4
    assert code == 4 and "TO'LIQ EMAS (sabab: ayrim so'rovlar o'lchanmadi" in out
    assert all(c["host"].endswith("example.uz") for c in site.calls)


def test_variant_out_of_scope_row_and_no_result_code(capsys):
    routes = {("https", "example.uz"): page(), ("http", "example.uz"): redirect("https://example.uz/")}
    code, _, site = scan(routes, scope="example.uz")
    out, err = capsys.readouterr()
    # A0.1 da solishtiradigan narsa qolmadi, lekin boshqa check'lar natija berdi (A0.3) va
    # scope'da bo'lmagan variant to'liqlikni buzmaydi: kod 0
    assert code == 0
    assert "scope'da emas: o'lchash uchun --scope ga www.example.uz ni qo'shing" in out
    assert "O'LCHANMADI  a0.1 header izchilligi" in out
    assert "PASS  a0.3 xato sahifa header'lari" in out
    assert "So'rovlar: 22/150 · TO'LIQ" in out and "TO'LIQ EMAS" not in out
    assert "Natija yo'q" not in err and len(site.calls) == 22
    assert {c["host"] for c in site.calls} == {"example.uz"}    # www ga so'rov ketmagan


def test_incomplete_scan_is_shown_and_returns_4(capsys):
    routes = {**SITE, ("http", "example.uz"): TimeoutError("t")}
    code, _, _ = scan(routes)
    out, err = capsys.readouterr()
    assert code == 4
    assert "PASS  a0.1" in out                                  # natija bor
    assert "So'rovlar: 24/150 · TO'LIQ EMAS (sabab: ayrim so'rovlar o'lchanmadi" in out
    assert "o'lchanmadi  a0.1   http://example.uz/" in out and "timeout" in out
    assert "skan TO'LIQ EMAS" in err


def test_blocked_scan_shows_stop_reason(capsys):
    routes = {**SITE, ("https", "example.uz"): RawResponse(403, [("cf-mitigated", "challenge")], b"")}
    code, _, site = scan(routes)
    out, err = capsys.readouterr()
    assert code == 3 and len(site.calls) == 1
    assert "O'LCHANMADI  a0.1" in out and "FAIL" not in out      # bloklash — topilma emas
    assert "So'rovlar: 1/150 · TO'LIQ EMAS (sabab: blocked)" in out


def test_budget_flag_limits_requests(capsys):
    code, _, site = scan(budget=2)
    out = capsys.readouterr().out
    assert len(site.calls) == 2 and code == 4
    assert "So'rovlar: 2/2 · TO'LIQ EMAS (sabab: budget_exhausted)" in out


def test_ip_target_single_variant_is_not_applicable(capsys):
    routes = {("http", "93.184.216.34"): page()}
    code, resolver, site = scan(routes, url="http://93.184.216.34:8080", scope="93.184.216.34")
    out = capsys.readouterr().out
    assert code == 0 and resolver.calls == [] and len(site.calls) == 21
    assert site.calls[0]["port"] == 8080
    assert "TAALLUQLI EMAS  a0.1 header izchilligi" in out


# --- chiqish kodi: not_applicable ≠ not_measured ------------------------------

def _finding(status):
    check = cli.HeaderConsistencyCheck()
    return {"ok": lambda: check.finding(present=True, quality=1.0),
            "fail": lambda: check.finding(present=True, quality=0.5),
            "na": lambda: check.finding(present=False, applicable=False),
            "nm": lambda: check.unmeasured("sinov")}[status]()


@pytest.mark.parametrize("statuses,complete,expected", [
    (["na"] * 10, True, 0),                # hammasi taalluqli emas — o'lchangan natija: 0 (3 EMAS)
    (["nm"] * 10, False, 3),               # hammasi o'lchanmadi — natija yo'q
    (["nm"] * 10, True, 3),
    (["nm"] * 5 + ["fail", "nm", "nm", "nm", "nm"], False, 4),   # faqat A1 nuqsoni — natija bor
    (["ok", "nm", "na", "na", "na"], False, 4),    # aralash, to'liq emas
    (["na", "nm", "nm", "nm", "nm"], False, 4),    # bitta "taalluqli emas" ham — natija
    (["ok", "fail", "na", "na", "na"], True, 0),   # FAIL ham natija
    (["ok", "nm", "na", "na", "na"], True, 0),     # scope'da bo'lmagan variant: to'liqlik buzilmagan
])
def test_exit_code_distinguishes_not_applicable_from_not_measured(statuses, complete, expected):
    evidence = ActiveEvidence(budget={"complete": complete})
    assert cli.exit_code([_finding(s) for s in statuses], evidence) == expected


def test_all_checks_not_applicable_returns_0(capsys):
    """Hamma check not_applicable: skan bajarildi, saytga taalluqli narsa yo'q — kod 0."""
    routes = {("http", "93.184.216.34"): RawResponse(500, [], b"xato")}
    code, _, site = scan(routes, url="http://93.184.216.34:8080", scope="93.184.216.34")
    out, err = capsys.readouterr()
    assert code == 0 and "Natija yo'q" not in err
    assert out.count("TAALLUQLI EMAS  a0.") == 5 and "O'LCHANMADI  a0." not in out
    assert out.count("TAALLUQLI EMAS  a1.") == 5 and "O'LCHANMADI  a1." not in out
    assert "PASS" not in out and "FAIL" not in out
    assert "TO'LIQ" in out and "TO'LIQ EMAS" not in out and len(site.calls) == 2


def test_all_checks_not_measured_returns_3(capsys):
    code, _, site = scan({})                                    # hech bir host javob bermaydi
    out, err = capsys.readouterr()
    assert code == 3 and "Natija yo'q" in err
    assert out.count("O'LCHANMADI  a0.") == 5 and "TAALLUQLI EMAS" not in out
    assert out.count("O'LCHANMADI  a1.") == 5
    assert "TO'LIQ EMAS" in out


# --- --json ------------------------------------------------------------------

def test_json_output_schema(capsys):
    routes = {**SITE, ("https", "www.example.uz"): page(without(GOOD_HEADERS, "Referrer-Policy"))}
    code, _, _ = scan(routes, json=True, url="https://example.uz/a?b=1")
    out, err = capsys.readouterr()
    doc = json.loads(out)                                       # stdout — faqat JSON
    assert code == 0 and "plagin topildi" in err and "mahkamlandi" in err
    assert list(doc) == ["plugin_version", "rules_version", "active_rules_version", "target",
                         "complete", "stop_reason", "variants", "survey", "coverage",
                         "findings", "a1_findings", "a2_findings", "active"]
    assert doc["a2_findings"] == [] and doc["survey"]["params"] is None    # A2 o'chiq
    assert doc["survey"]["sqli"] is None and doc["survey"]["redirects"] is None
    assert doc["survey"]["cmdinj"] is None
    # ikki qoida manbai, ikki versiya: yadro (A0) va plagin (A1)
    import sergak
    assert doc["rules_version"] == sergak.RULES_VERSION == "rules-v2.4"
    assert doc["active_rules_version"] == "active-rules-v6-dev"
    assert doc["plugin_version"] == __version__
    assert doc["target"] == {"requested": "https://example.uz/a?b=1", "host": "example.uz",
                             "port": None}
    assert (doc["complete"], doc["stop_reason"]) == (True, None)

    # findings — yadro Finding formati (sxema 5): yadro o'zi o'qiy oladi
    assert [x["check_id"] for x in doc["findings"]] == [
        "a0_1_header_consistency", "a0_2_inner_page_headers", "a0_3_error_page_headers",
        "a0_4_deep_https_redirect", "a0_5_cookie_consistency"]
    assert all(set(x) <= field_names(Finding) and x["phase"] == "active" for x in doc["findings"])
    f = doc["findings"][0]
    assert (f["check_id"], f["status"], f["quality"], f["phase"]) == (
        "a0_1_header_consistency", "misconfigured", 0.8, "active")
    assert f["probe_ids"] == ["p0001", "p0002", "p0003", "p0004"]
    assert f["issues"] == ["referrer farq qiladi: https://example.uz/ — ok; "
                           "https://www.example.uz/ — yo'q"]

    # active — yadro ActiveEvidence; probe_ids jurnaldagi id'larga mos
    active = Evidence.from_dict({"url": "x", "final_url": "x", "status_code": 200, "headers": [],
                                 "active": doc["active"]}).active
    assert isinstance(active, ActiveEvidence)
    assert [p["id"] for p in active.probes][:4] == f["probe_ids"]
    journal = {p["id"] for p in active.probes}
    assert all(set(x.get("probe_ids", [])) <= journal for x in doc["findings"])
    assert active.budget == {"limit": 150, "used": 24, "rate": 2.0, "timeout": 10.0,
                             "complete": True, "stop_reason": None}
    assert active.scope["pinned"] == {"example.uz": "93.184.216.34",
                                      "www.example.uz": "93.184.216.35"}

    # yadro Report sifatida ham yuklanadi (sxema 5): maydon nomlari mos
    report = Report.from_dict({"schema_version": 5, "engine_version": "0.5.0",
                               "evidence": {"url": "x", "final_url": "x", "status_code": 200,
                                            "headers": [], "active": doc["active"]},
                               "findings": doc["findings"], "scores": {}})
    assert report.findings[0].phase is Phase.ACTIVE and report.has_active_content

    # variants
    assert [v["state"] for v in doc["variants"]] == ["page", "page", "redirect", "redirect"]
    assert set(doc["variants"][0]["headers"]) <= {
        "Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options",
        "X-Content-Type-Options", "Referrer-Policy"}
    assert doc["variants"][1]["results"]["referrer"] == ["missing", 0.0]
    assert doc["variants"][2]["location_in_scope"] is True


def test_json_incomplete(capsys):
    code, _, _ = scan({**SITE, ("http", "example.uz"): TimeoutError("t")}, json=True)
    doc = json.loads(capsys.readouterr().out)
    assert code == 4 and doc["complete"] is False and doc["stop_reason"] is None
    assert doc["variants"][2]["measured"] is False
    assert doc["active"]["probes"][2]["outcome"] == "timeout"


# --- Ctrl+C / xato: yig'ilgan natija chiqariladi -----------------------------

def test_ctrl_c_prints_partial_result(capsys):
    routes = {**SITE, ("http", "example.uz"): KeyboardInterrupt()}
    code, _, site = scan(routes, json=True)
    out, err = capsys.readouterr()
    doc = json.loads(out)
    assert code == 130 and "To'xtatildi (Ctrl+C)" in err
    assert (doc["complete"], doc["stop_reason"]) == (False, "interrupted")
    assert len(doc["variants"]) == 2 and len(doc["active"]["probes"]) == 3
    assert doc["active"]["probes"][2]["outcome"] == "interrupted"
    assert doc["findings"][0]["status"] == "not_measured"       # qisman natija baholanmaydi
    assert "skan uzildi" in doc["findings"][0]["issues"][0]


def test_unexpected_error_prints_partial_result_and_is_loud(capsys):
    routes = {**SITE, ("https", "www.example.uz"): RuntimeError("buzildi")}
    with pytest.raises(RuntimeError, match="buzildi"):
        scan(routes)
    out = capsys.readouterr().out
    assert "O'LCHANMADI  a0.1" in out and "TO'LIQ EMAS (sabab: error)" in out


# --- rad etish: aniq xabar, nima qilish kerakligi, kod 2 ----------------------

@pytest.mark.parametrize("kw,expected", [
    ({"scope": "*.uz"}, ["public suffix", "--scope example.uz,www.example.uz"]),
    ({"scope": "https://example.uz"}, ["sxemasiz", "sxema/yo'l/portsiz"]),
    ({"scope": ""}, ["scope bo'sh"]),
    ({"url": "https://www.example.uz/", "scope": "example.uz"},
     ["nishon scope ichida emas: www.example.uz", "avtomatik kirmaydi",
      "Nishon host'ini --scope ga aniq yozing"]),
    ({"url": "ftp://example.uz"}, ["yaroqsiz nishon", "https://example.uz ko'rinishida"]),
])
def test_refused_before_consent_and_dns(capsys, kw, expected):
    resolver, site = FakeResolver(ANSWERS), Site(SITE)
    code = cli.run_active(args(**kw), resolver=resolver, confirm=boom, connector=site)
    err = capsys.readouterr().err
    assert code == 2 and "Skan boshlanmadi" in err
    for text in expected:
        assert text in err, err
    assert cli.WARNING not in err and resolver.calls == [] and site.calls == []


def test_private_ip_refused_with_hint_unless_allowed(capsys):
    private = {"example.uz": ["192.168.1.10"], "www.example.uz": ["192.168.1.11"]}
    code, _, site = scan(answers=private)
    err = capsys.readouterr().err
    assert code == 2 and site.calls == []
    assert "ichki tarmoq manzili bloklandi: example.uz -> 192.168.1.10" in err
    assert "--allow-private qo'shing" in err and "Skan boshlanmadi" in err
    code, _, site = scan(answers=private, allow_private=True)
    assert code == 0 and site.calls[0]["ip"] == "192.168.1.10"


def test_dns_error_refused_with_hint(capsys):
    code, _, site = scan(answers={"example.uz": ["93.184.216.34"]})       # www topilmaydi
    err = capsys.readouterr().err
    assert code == 2 and site.calls == []
    assert "www.example.uz ni resolve qilib bo'lmadi" in err
    assert "--scope dan olib tashlang" in err and "DNS ulanishini tekshiring" in err


@pytest.mark.parametrize("kw,why", [({"rate": 5.5}, "rate 5.5"), ({"rate": 0}, "rate 0"),
                                    ({"budget": 501}, "budget 501"), ({"budget": 0}, "budget 0"),
                                    ({"timeout": 31}, "timeout 31")])
def test_limits_above_cap_are_refused_not_clamped(capsys, kw, why):
    code, resolver, site = scan(**kw)
    err = capsys.readouterr().err
    assert code == 2 and why in err and "chegaradan oshirmang" in err
    assert resolver.calls == [] and site.calls == []            # DNS'dan oldin rad etiladi


def test_limits_reach_transport(capsys):
    code, _, _ = scan(rate=4.0, budget=30, timeout=5.0)
    out = capsys.readouterr().out
    assert code == 0 and "transport: 4 so'rov/s, budjet 30, timeout 5 s" in out
    assert "So'rovlar: 24/30" in out


# --- yadro CLI orqali (`sergak active`) --------------------------------------

def test_cli_without_flag_returns_3_without_dns(capsys):
    assert main(ARGV) == 3                                      # stdin terminal emas
    out, err = capsys.readouterr()
    assert "plagin topildi" in out and cli.WARNING in err and "Rozilik berilmadi" in err


def test_cli_passes_flags_to_plugin(monkeypatch):
    seen = []
    monkeypatch.setattr(plugin, "run_active", lambda a: seen.append(a) or 0)
    assert main(ARGV + ["--allow-private", "--i-understand", "--json", "--rate", "3"]) == 0
    assert main(ARGV) == 0
    assert [(a.allow_private, a.i_understand, a.json, a.rate, a.scope) for a in seen] == \
        [(True, True, True, 3.0, "example.uz"), (False, False, False, None, "example.uz")]
    assert (seen[1].budget, seen[1].timeout) == (None, None)


def test_cli_refusals_return_2(capsys):
    assert main(["active", "https://example.uz", "--scope", "https://example.uz"]) == 2
    assert main(["active", "https://www.example.uz", "--scope", "example.uz", "--i-understand"]) == 2
    assert main(ARGV + ["--i-understand", "--rate", "9"]) == 2
    capsys.readouterr()


def test_cli_uses_system_resolver_only_after_consent(monkeypatch, capsys):
    """Haqiqiy yo'l: tizim resolver'i (bu yerda soxta) — faqat rozilikdan keyin."""
    calls = []
    monkeypatch.setattr(cli, "system_resolver", lambda host: calls.append(host) or [])
    assert main(ARGV) == 3 and calls == []
    assert main(ARGV + ["--i-understand"]) == 2                 # resolve bo'lmadi — rad
    assert calls == ["example.uz"]
    assert "example.uz ni resolve qilib bo'lmadi" in capsys.readouterr().err


def test_help_explains_flags_scope_examples_and_ethics(capsys):
    with pytest.raises(SystemExit) as e:
        main(["active", "--help"])
    assert e.value.code == 0
    text = capsys.readouterr().out
    for flag in ("--scope", "--i-understand", "--allow-private", "--rate", "--budget",
                 "--timeout", "--json"):
        assert flag in text
    for snippet in ("example.uz,*.example.uz", "www.example.uz KIRMAYDI",
                    "sergak active https://example.uz --scope example.uz,www.example.uz",
                    "--allow-private --i-understand", "standart 2, ko'pi 5",
                    "standart 150, ko'pi 500", "chiqish kodlari", "ETIKA",
                    "yozma\nruxsat berilgan saytlarni skanerlang", "https://sergak.dev/scanner"):
        assert snippet in text, snippet


def test_system_resolver_prefers_ipv4_and_uses_core(monkeypatch):
    from sergak.collectors import ratelimit
    from sergak_active import resolver
    assert resolver.ratelimit is ratelimit
    monkeypatch.setattr(ratelimit, "resolve_ips",
                        lambda host: ["2606:2800:220:1::1", "93.184.216.34", "10.0.0.1"])
    assert resolver.system_resolver("example.uz") == ["10.0.0.1", "93.184.216.34",
                                                      "2606:2800:220:1::1"]
    monkeypatch.setattr(ratelimit, "resolve_ips", lambda host: [])
    assert resolver.system_resolver("example.uz") == []
