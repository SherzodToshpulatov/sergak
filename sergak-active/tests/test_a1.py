"""A1.1 (HTTP metodlari) va A1.2 (CORS): konfiguratsiya e'lonini O'QISH — soxta sayt,
tarmoqsiz. Hech qanday e'lon qilingan metod chaqirilmaydi; faqat javob header'lari."""
import inspect
import json

import pytest

from sergak.checks.base import Phase, Status
from sergak.scoring import SERGAK_V2
from sergak_active import coverage, rules, survey as survey_mod
from sergak_active.checks import a1_1, a1_2
from sergak_active.checks.a1_1 import HttpMethodsCheck
from sergak_active.checks.a1_2 import CorsCheck
from sergak_active.survey import Survey
from sergak_active.transport import RawResponse

from conftest import GOOD_HEADERS, without
from test_a0_family import (ANSWERS, cli_scan, complete, full_site, https_site, page, redirect,
                            run)

PROBE = "https://probe.sergak.invalid"
HOME = ("https", "example.uz", "/")


def a1_site(options=None, cors=(), inner=None, home_headers=GOOD_HEADERS):
    """https_site + A1: `options` — OPTIONS javobi (RawResponse/Exception; None — 204 +
    Allow: GET, HEAD); `cors` — Origin'li GET javobiga qo'shiladigan header'lar."""
    routes = https_site(inner=inner, home_headers=home_headers)
    plain = routes[HOME]

    def home(call):
        if call["method"] == "OPTIONS":
            return options if options is not None else RawResponse(
                204, [("Allow", "GET, HEAD")], b"")
        if "Origin" in dict(call["headers"]):
            extra = cors(call) if callable(cors) else list(cors)
            if isinstance(extra, (RawResponse, BaseException)):
                return extra
            return RawResponse(plain.status, list(plain.headers) + extra, plain.body)
        return plain

    routes[HOME] = home
    return routes


def _imports(module) -> set:
    import ast
    names = set()
    for node in ast.walk(ast.parse(inspect.getsource(module))):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module)
    return names


def allow(value, status=200):
    return RawResponse(status, [("Allow", value)], b"")


# --- qoidalar (sergak_active.rules) -------------------------------------------

def test_active_rules_are_versioned_separately_from_core():
    import sergak
    assert rules.ACTIVE_RULES_VERSION == "active-rules-v6-dev"
    assert sergak.RULES_VERSION == "rules-v2.4"                      # yadro qoidalari (DECISIONS 103)
    assert rules.DANGEROUS_METHODS == ("PUT", "DELETE", "PATCH", "CONNECT", "TRACE")
    assert (rules.CWE_HTTP_METHODS, rules.CWE_CORS) == ("CWE-650", "CWE-942")
    assert rules.PROBE_ORIGIN == PROBE and PROBE.endswith(".invalid")    # RFC 2606
    assert _imports(rules) == {"__future__", "hashlib", "re", "secrets", "statistics", "urllib.parse"}   # qoidalar tarmoqsiz
    assert "request(" not in inspect.getsource(rules)


def test_declared_methods_parsing():
    assert rules.declared_methods(["GET, head ,OPTIONS", "put", " ", "GET"]) == [
        "GET", "HEAD", "OPTIONS", "PUT"]
    assert rules.declared_methods([]) == [] and rules.declared_methods([",, "]) == []
    assert rules.dangerous_methods(["GET", "TRACE", "DELETE", "PROPFIND"]) == ["DELETE", "TRACE"]


@pytest.mark.parametrize("acao,acac,expected", [
    ([], [], "absent"), ([], ["true"], "absent"), ([" "], ["true"], "absent"),
    ([PROBE], ["true"], "reflected_with_credentials"),
    ([PROBE.upper()], [" true "], "reflected_with_credentials"),
    (["*"], ["true"], "wildcard_with_credentials"),
    ([PROBE], [], "reflected"), ([PROBE], ["false"], "reflected"),
    ([PROBE], ["TRUE"], "reflected"),                                # faqat aynan "true"
    (["*"], [], "wildcard"), (["*"], ["false"], "wildcard"),
    (["https://app.example.uz"], ["true"], "restricted"),
    (["null"], ["true"], "restricted"),
    (["https://probe.sergak.invalid.evil.uz"], ["true"], "restricted"),
])
def test_cors_policy_rule(acao, acac, expected):
    assert rules.cors_policy(acao, acac) == expected
    assert (expected in rules.CORS_DEFECTS) == expected.endswith("_with_credentials")


# --- A1.1 ----------------------------------------------------------------------

def test_a1_1_dangerous_methods_declared_is_a_defect(clock):
    s, t, site = run(clock, a1_site(options=allow("GET, HEAD, OPTIONS, PUT, DELETE")))
    f = HttpMethodsCheck().evaluate(s)
    assert (f.check_id, f.status, f.quality, f.phase, f.cwe) == (
        "a1_1_http_methods", Status.MISCONFIGURED, 0.0, Phase.ACTIVE, "CWE-650")
    assert f.issues == ["Allow sarlavhasida holat o'zgartiruvchi/xavfli metodlar e'lon qilingan: "
                        "PUT, DELETE (CWE-650). Metodlar chaqirilmadi — faqat e'lon o'qildi"]
    assert f.observed == ["OPTIONS https://example.uz/ — 200, Allow: GET, HEAD, OPTIONS, PUT, DELETE"]
    assert s.options.allow == ["GET", "HEAD", "OPTIONS", "PUT", "DELETE"]
    assert f.probe_ids == s.options.probe_ids and len(f.probe_ids) == 1
    assert f.probe_ids[0] in {p["id"] for p in t.probes} and complete(t)   # nuqson — natija


@pytest.mark.parametrize("value,bad", [("TRACE", "TRACE"), ("get, patch", "PATCH"),
                                       ("GET,CONNECT,TRACE", "CONNECT, TRACE"),
                                       ("GET, PUT, DELETE, PATCH, CONNECT, TRACE",
                                        "PUT, DELETE, PATCH, CONNECT, TRACE")])
def test_a1_1_each_dangerous_method_is_reported(clock, value, bad):
    s, _, _ = run(clock, a1_site(options=allow(value, 204)))
    f = HttpMethodsCheck().evaluate(s)
    assert f.status == Status.MISCONFIGURED and f"e'lon qilingan: {bad} (CWE-650)" in f.issues[0]


def test_a1_1_declared_methods_are_never_called(clock):
    """E'lon qilingan PUT/DELETE/... CHAQIRILMAYDI: saytga faqat GET va bitta OPTIONS
    boradi, tanasiz; transportda bu usullarni yuborishning yo'li yo'q."""
    s, t, site = run(clock, a1_site(options=allow("GET, PUT, DELETE, PATCH, CONNECT, TRACE"),
                                    inner={"/a": page()}))
    methods = [c["method"] for c in site.calls]
    assert methods.count("OPTIONS") == 1 and set(methods) == {"GET", "OPTIONS"}
    assert {p["method"] for p in t.probes} == {"GET", "OPTIONS"}
    assert all("body" not in c for c in site.calls)
    for method in rules.DANGEROUS_METHODS + ("POST",):
        with pytest.raises(ValueError, match="ruxsat etilmagan"):
            t.request(method, "https://example.uz/")
    assert [c["method"] for c in site.calls] == methods              # hech narsa ketmagan
    for module in (a1_1, a1_2, rules):                               # check'lar so'rov yubormaydi
        assert not {m for m in _imports(module) if "transport" in m or m in ("socket", "http")}
        assert ".request(" not in inspect.getsource(module)
    src = inspect.getsource(survey_mod)
    assert src.count('transport.request("OPTIONS"') == 1
    for method in rules.DANGEROUS_METHODS + ("POST",):
        assert f'"{method}"' not in src


def test_a1_1_safe_methods_only_is_ok(clock):
    s, t, _ = run(clock, a1_site(options=allow("GET, HEAD, OPTIONS")))
    f = HttpMethodsCheck().evaluate(s)
    assert (f.status, f.quality, f.issues) == (Status.OK, 1.0, []) and complete(t)
    s, _, _ = run(clock, a1_site(options=allow("GET, HEAD, POST")))      # POST ro'yxatda emas
    assert HttpMethodsCheck().evaluate(s).status == Status.OK


@pytest.mark.parametrize("response,why", [
    (RawResponse(405, [("Allow", "GET, PUT")], b""), "HTTP 405: server OPTIONS ni qo'llamaydi"),
    (RawResponse(501, [], b""), "HTTP 501: server OPTIONS ni qo'llamaydi"),
    (RawResponse(403, [], b""), "HTTP 403: OPTIONS javobi metodlar e'loni emas"),
    (RawResponse(404, [("Allow", "DELETE")], b""), "HTTP 404"),
    (RawResponse(400, [], b""), "HTTP 400"),
    (RawResponse(500, [], b""), "HTTP 500"),
    (redirect("https://example.uz/x", 302), "HTTP 302"),
    (redirect("https://evil.example/", 301), "HTTP 301"),
    (RawResponse(200, GOOD_HEADERS, b"<html>"), "HTTP 200: javobda Allow sarlavhasi yo'q"),
    (RawResponse(204, [("Access-Control-Allow-Methods", "PUT, DELETE")], b""),
     "HTTP 204: javobda Allow sarlavhasi yo'q"),                     # ACAM hisobga olinmaydi
])
def test_a1_1_no_declaration_is_not_applicable(clock, response, why):
    """"Yo'q" — xavfsiz: o'qiydigan e'lon bo'lmasa nuqson qayd etilmaydi."""
    s, t, site = run(clock, a1_site(options=response))
    f = HttpMethodsCheck().evaluate(s)
    assert f.status == Status.NOT_APPLICABLE and f.measured and why in f.issues[0]
    assert s.options.state == "no_declaration" and s.options.allow == []
    assert complete(t)                                               # o'lchangan: to'liq
    assert [c["method"] for c in site.calls].count("OPTIONS") == 1   # redirect kuzatilmagan
    assert all(c["host"] == "example.uz" for c in site.calls)


def test_a1_1_measurement_error_is_not_a_defect(clock):
    s, t, _ = run(clock, a1_site(options=TimeoutError("t")))
    f = HttpMethodsCheck().evaluate(s)
    assert f.status == Status.NOT_MEASURED and "timeout" in f.issues[0] and not complete(t)
    assert CorsCheck().evaluate(s).status == Status.OK               # skan davom etadi


def test_a1_1_waf_block_on_options_is_loud_not_a_defect(clock):
    blocked = RawResponse(403, [("cf-mitigated", "challenge"), ("Allow", "PUT")], b"")
    s, t, site = run(clock, a1_site(options=blocked))
    f = HttpMethodsCheck().evaluate(s)
    assert f.status == Status.NOT_MEASURED and "blocked" in f.issues[0]
    assert t.stopped == "blocked" and t.evidence().budget["stop_reason"] == "blocked"
    cors = CorsCheck().evaluate(s)                                   # keyingi so'rov yuborilmagan
    assert cors.status == Status.NOT_MEASURED and "stopped" in cors.issues[0]
    assert [c["method"] for c in site.calls][-1] == "OPTIONS"


# --- A1.2 ----------------------------------------------------------------------

def test_a1_2_reflected_origin_with_credentials_is_a_defect(clock):
    reflect = lambda call: [("Access-Control-Allow-Origin", dict(call["headers"])["Origin"]),
                            ("Access-Control-Allow-Credentials", "true")]
    s, t, site = run(clock, a1_site(cors=reflect))
    f = CorsCheck().evaluate(s)
    assert (f.check_id, f.status, f.quality, f.phase, f.cwe) == (
        "a1_2_cors", Status.MISCONFIGURED, 0.0, Phase.ACTIVE, "CWE-942")
    assert f.issues == ["ixtiyoriy origin aks ettiriladi va Access-Control-Allow-Credentials: "
                        "true — begona sayt foydalanuvchi nomidan javobni o'qiy oladi (CWE-942)"]
    assert f.observed == [f"GET https://example.uz/ (Origin: {PROBE}) — 200, "
                          f"ACAO: {PROBE}; ACAC: true"]
    assert f.probe_ids == s.cors.probe_ids and complete(t)


def test_a1_2_wildcard_with_credentials_is_a_defect(clock):
    s, _, _ = run(clock, a1_site(cors=[("Access-Control-Allow-Origin", "*"),
                                       ("access-control-allow-credentials", "true")]))
    f = CorsCheck().evaluate(s)
    assert f.status == Status.MISCONFIGURED and "ACAO: * beriladi" in f.issues[0]
    assert "(CWE-942)" in f.issues[0]


def test_a1_2_wildcard_without_credentials_is_not_a_defect(clock):
    s, _, _ = run(clock, a1_site(cors=[("Access-Control-Allow-Origin", "*")]))
    f = CorsCheck().evaluate(s)
    assert (f.status, f.quality, f.issues) == (Status.OK, 1.0, [])
    assert "ACAO: * credentialssiz — ochiq API (nuqson emas)" in f.observed


def test_a1_2_restricted_origin_is_ok(clock):
    s, _, _ = run(clock, a1_site(cors=[("Access-Control-Allow-Origin", "https://app.example.uz"),
                                       ("Access-Control-Allow-Credentials", "true")]))
    f = CorsCheck().evaluate(s)
    assert (f.status, f.issues) == (Status.OK, [])
    assert "ACAO cheklangan: sinov origin'iga ruxsat berilmagan" in f.observed


def test_a1_2_no_cors_headers_is_ok(clock):
    s, _, _ = run(clock, a1_site())
    f = CorsCheck().evaluate(s)
    assert (f.status, f.issues) == (Status.OK, [])
    assert "CORS sarlavhalari yo'q: begona origin'ga ruxsat berilmagan" in f.observed
    assert s.cors.acao == [] and s.cors.acac == []


def test_a1_2_reflection_without_credentials_is_observed_not_a_defect(clock):
    s, _, _ = run(clock, a1_site(cors=[("Access-Control-Allow-Origin", PROBE)]))
    f = CorsCheck().evaluate(s)
    assert (f.status, f.quality, f.issues) == (Status.OK, 1.0, [])
    assert any("aks ettiradi, lekin credentialssiz (kuzatuv, nuqson emas)" in o
               for o in f.observed)
    s, _, _ = run(clock, a1_site(cors=[("Access-Control-Allow-Origin", PROBE),
                                       ("Access-Control-Allow-Credentials", "false")]))
    assert CorsCheck().evaluate(s).status == Status.OK


def test_a1_2_is_one_plain_get_with_only_an_origin_header(clock):
    """Bitta oddiy tanasiz GET; farqi — faqat Origin sarlavhasi. Preflight yo'q,
    cookie/credentials yuborilmaydi, sinov origin'iga so'rov ketmaydi."""
    s, t, site = run(clock, a1_site(inner={"/a": page()}))
    with_origin = [c for c in site.calls if "Origin" in dict(c["headers"])]
    assert len(with_origin) == 1
    probe, plain = with_origin[0], site.calls[0]
    assert (probe["method"], probe["host"], probe["target"]) == ("GET", "example.uz", "/")
    assert dict(probe["headers"])["Origin"] == PROBE
    assert [k for k, _ in probe["headers"]] == [k for k, _ in plain["headers"]] + ["Origin"]
    names = {k.lower() for c in site.calls for k, _ in c["headers"]}
    assert names == {"host", "user-agent", "accept", "accept-encoding", "connection", "origin"}
    assert all("sergak.invalid" not in c["host"] for c in site.calls)
    assert [p.get("origin") for p in t.probes].count(PROBE) == 1     # jurnalda
    at = site.calls.index(probe)                                     # A0 dan keyin, OPTIONS dan so'ng
    assert site.calls[at - 1]["method"] == "OPTIONS" and at == 5
    assert ("https", "example.uz", "/a") in site.seen()[:at]


def test_a1_2_measurement_error_is_not_a_defect(clock):
    s, t, _ = run(clock, a1_site(cors=lambda call: ConnectionResetError("uzildi")))
    f = CorsCheck().evaluate(s)
    assert f.status == Status.NOT_MEASURED and "error" in f.issues[0] and not complete(t)


def test_a1_2_non_2xx_response_headers_are_still_read(clock):
    weak = [("Access-Control-Allow-Origin", PROBE), ("Access-Control-Allow-Credentials", "true")]
    s, t, _ = run(clock, a1_site(cors=lambda call: RawResponse(302, [("Location", "/x")] + weak,
                                                              b"")))
    assert CorsCheck().evaluate(s).status == Status.MISCONFIGURED and complete(t)


# --- umumiy: asos, budjet, uzilish ------------------------------------------------

def test_a1_without_baseline(clock):
    for check in (HttpMethodsCheck, CorsCheck):
        f = check().evaluate(Survey())                               # skan uzilgan
        assert f.status == Status.NOT_MEASURED and f.phase is Phase.ACTIVE
        from sergak.evidence import Evidence
        f = check().run(Evidence("https://example.uz/", "https://example.uz/", 200, []))
        assert f.status == Status.NOT_MEASURED                       # saqlangan dalildan emas
    s, t, site = run(clock, {("https", "example.uz"): page(status=500)})
    assert s.options is None and s.cors is None and len(site.calls) == 1
    assert HttpMethodsCheck().evaluate(s).status == Status.NOT_APPLICABLE
    assert CorsCheck().evaluate(s).status == Status.NOT_APPLICABLE


def test_a1_probes_go_to_the_final_home_page(clock):
    """apex → www: A1 so'rovlari ham YAKUNIY sahifaga (v0) boradi."""
    routes = https_site(host="www.example.uz")
    routes[("https", "example.uz")] = lambda call: redirect(
        f"https://www.example.uz{call['target']}")
    s, _, site = run(clock, routes)
    assert s.options.url == s.cors.url == "https://www.example.uz/"
    at = [c["method"] for c in site.calls].index("OPTIONS")
    assert [(c["method"], c["host"], c["target"]) for c in site.calls[at:at + 2]] == [
        ("OPTIONS", "www.example.uz", "/"), ("GET", "www.example.uz", "/")]
    assert {c["host"] for c in site.calls[at:]} == {"www.example.uz"}    # A1.3–A1.5 ham


def test_budget_exhausted_before_a1_marks_both_not_measured(clock):
    """A0 budjetni tugatsa A1 so'rovlari yuborilmaydi: not_measured, complete=False."""
    inner = {"/a": page(), "/b": page()}
    s, t, site = run(clock, a1_site(options=allow("PUT"), inner=inner), budget=6)
    assert len(site.calls) == t.used == 6 and "OPTIONS" not in {c["method"] for c in site.calls}
    assert t.evidence().budget["complete"] is False
    assert t.evidence().budget["stop_reason"] == "budget_exhausted"
    assert (s.options.state, s.cors.state) == ("not_measured", "not_measured")
    for check in (HttpMethodsCheck, CorsCheck):
        f = check().evaluate(s)
        assert f.status == Status.NOT_MEASURED and "budget_exhausted" in f.issues[0]
        assert f.probe_ids and f.probe_ids[0] in {p["id"] for p in t.probes}   # jurnalda
    unsent = [p for p in t.probes if not p["sent"]]
    assert [p["method"] for p in unsent] == ["OPTIONS"] + ["GET"] * 17   # jim kesilmagan
    assert unsent[1]["origin"] == PROBE


def test_budget_exhausted_between_the_two_a1_probes(clock):
    s, t, site = run(clock, a1_site(options=allow("GET, TRACE")), budget=3)
    assert [c["method"] for c in site.calls] == ["GET", "GET", "OPTIONS"]
    assert HttpMethodsCheck().evaluate(s).status == Status.MISCONFIGURED    # o'lchangani — natija
    assert CorsCheck().evaluate(s).status == Status.NOT_MEASURED and not complete(t)


def test_a1_does_not_change_a0_results(clock):
    """A1 so'rovlari A0 yo'llaridan keyin: A0 natijalari A1 siz bilan bir xil."""
    from sergak_active.checks.a0_2 import InnerPageHeadersCheck
    weak = page(without(GOOD_HEADERS, "Content-Security-Policy"))
    inner = {"/a": page(), "/login": weak}
    reflect = [("Access-Control-Allow-Origin", PROBE), ("Access-Control-Allow-Credentials", "true")]
    clean, _, _ = run(clock, a1_site(inner=inner))
    dirty, _, _ = run(clock, a1_site(options=allow("PUT, DELETE, TRACE"), cors=reflect,
                                     inner=inner))
    strip = lambda s: {k: v for k, v in s.to_dict().items() if k not in ("options", "cors")}
    assert strip(clean) == strip(dirty)
    assert InnerPageHeadersCheck().evaluate(clean) == InnerPageHeadersCheck().evaluate(dirty)


# --- AD-9: A1 P/E/T va T_cov(page) ga kirmaydi ---------------------------------

def test_a1_findings_do_not_enter_e_e_act_or_t_cov(clock, monkeypatch):
    weak = page(without(GOOD_HEADERS, "Content-Security-Policy"))
    inner = {"/a": page(), "/login": weak}
    reflect = [("Access-Control-Allow-Origin", PROBE), ("Access-Control-Allow-Credentials", "true")]
    clean, _, _ = run(clock, a1_site(inner=inner))
    dirty, _, _ = run(clock, a1_site(options=allow("PUT, DELETE, TRACE"), cors=reflect,
                                     inner=inner))
    assert HttpMethodsCheck().evaluate(clean).status == CorsCheck().evaluate(clean).status \
        == Status.OK
    assert HttpMethodsCheck().evaluate(dirty).status == CorsCheck().evaluate(dirty).status \
        == Status.MISCONFIGURED
    cov_clean, cov_dirty = coverage.for_survey(clean), coverage.for_survey(dirty)
    assert cov_clean == cov_dirty                                    # E, E_act, T_cov(page), c_k
    assert cov_dirty["t_cov_page"] > 0 and cov_dirty["E"] > cov_dirty["E_act"]

    # coverage A1 ni umuman ko'rmaydi: yadro ballashiga faqat v0 ning passiv finding'lari boradi
    seen = []
    real = coverage.score_effectiveness
    monkeypatch.setattr(coverage, "score_effectiveness",
                        lambda findings, profile: seen.append(findings) or real(findings, profile))
    coverage.for_survey(dirty)
    ids = {f.check_id for findings in seen for f in findings}
    assert not {i for i in ids if i.startswith(("a0_", "a1_"))}
    assert {f.phase for findings in seen for f in findings} == {Phase.PASSIVE}
    # profil ham A1 ni bilmaydi; coverage manbasida A1 ga havola yo'q
    profile_ids = set(SERGAK_V2.check_ids) | set(SERGAK_V2.hygiene)
    assert not {"a1_1_http_methods", "a1_2_cors"} & profile_ids
    src = inspect.getsource(coverage)
    assert "a1_" not in src and "options" not in src and "cors" not in src


# --- CLI: NUQSONLAR bo'limi, --json -------------------------------------------------

def cli_site(**kw):
    """full_site (A0.1 uchun www ham javob beradi) + A1 javoblari."""
    routes = full_site()
    routes.update({k: v for k, v in a1_site(**kw).items() if k[:2] == ("https", "example.uz")})
    routes[("https", "example.uz")] = routes[("https", "example.uz", "/sergak-0123456789abcdef")]
    return routes


def test_cli_defects_section_is_separate_and_has_cwe(capsys):
    reflect = [("Access-Control-Allow-Origin", PROBE), ("Access-Control-Allow-Credentials", "true")]
    code, site = cli_scan(cli_site(options=allow("GET, HEAD, PUT, DELETE"), cors=reflect))
    out = capsys.readouterr().out
    assert code == 0                                                 # nuqson — natija
    assert "a1_1_http_methods, a1_2_cors" in out                     # aktiv check'lar ro'yxati
    lines = out.splitlines()
    heading = lines.index("NUQSONLAR (A1 — P/E/T va T_cov(page) ga kirmaydi)")
    t_cov = next(i for i, l in enumerate(lines) if l.startswith("T_cov(page)"))
    last_a0 = max(i for i, l in enumerate(lines) if "  a0." in l and not l.startswith(" "))
    assert last_a0 < t_cov < heading                                 # A0 va T_cov dan KEYIN
    section = lines[heading + 1:]
    assert section[0] == "NUQSON  a1.1 e'lon qilingan HTTP metodlari [CWE-650]"
    assert "e'lon qilingan: PUT, DELETE (CWE-650)" in section[1]
    assert section[2].startswith("  Tavsiya: ")
    assert section[3] == "NUQSON  a1.2 CORS siyosati [CWE-942]"
    assert "(CWE-942)" in section[4]
    assert not any("a1." in l for l in lines[:heading] if l[:4] in ("PASS", "FAIL", "NUQS", "TOZA"))
    assert f"javob        a1.1   OPTIONS https://example.uz/" in out
    assert "200 · Allow: GET, HEAD, PUT, DELETE" in out
    assert f"200 · ACAO: {PROBE}; ACAC: true" in out
    assert "So'rovlar: 24/150 · TO'LIQ" in out
    assert [c["method"] for c in site.calls] == ["GET"] * 6 + ["OPTIONS"] + ["GET"] * 17


def test_cli_clean_site_shows_toza(capsys):
    code, _ = cli_scan(cli_site())
    out = capsys.readouterr().out
    assert code == 0 and "NUQSON  " not in out
    assert "TOZA  a1.1 e'lon qilingan HTTP metodlari [CWE-650]" in out
    assert "TOZA  a1.2 CORS siyosati [CWE-942]" in out


def test_cli_json_a1_findings_are_separate(capsys):
    reflect = [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")]
    code, _ = cli_scan(cli_site(options=allow("GET, TRACE"), cors=reflect), json=True)
    doc = json.loads(capsys.readouterr().out)
    assert code == 0
    assert [f["check_id"] for f in doc["findings"]] == [
        "a0_1_header_consistency", "a0_2_inner_page_headers", "a0_3_error_page_headers",
        "a0_4_deep_https_redirect", "a0_5_cookie_consistency"]       # A0 — o'zgarmagan
    assert [(f["check_id"], f["status"], f["quality"], f["cwe"], f["phase"])
            for f in doc["a1_findings"][:2]] == [
        ("a1_1_http_methods", "misconfigured", 0.0, "CWE-650", "active"),
        ("a1_2_cors", "misconfigured", 0.0, "CWE-942", "active")]
    journal = {p["id"]: p for p in doc["active"]["probes"]}
    options_id, cors_id = (f["probe_ids"][0] for f in doc["a1_findings"][:2])
    assert journal[options_id]["method"] == "OPTIONS" and "origin" not in journal[options_id]
    assert (journal[cors_id]["method"], journal[cors_id]["origin"]) == ("GET", PROBE)
    assert doc["survey"]["options"] == {
        "url": "https://example.uz/", "state": "declared", "measured": True, "status": 200,
        "reason": None, "allow": ["GET", "TRACE"], "probe_ids": [options_id]}
    assert doc["survey"]["cors"]["acao"] == ["*"] and doc["survey"]["cors"]["origin"] == PROBE
    assert (doc["rules_version"], doc["active_rules_version"]) == ("rules-v2.4",
                                                                  "active-rules-v6-dev")
    assert doc["coverage"]["scope"] == "page_controls"
    assert "a1_" not in json.dumps(doc["coverage"])                  # AD-9


def test_cli_a1_defects_do_not_change_coverage_or_a0_findings(capsys):
    reflect = [("Access-Control-Allow-Origin", PROBE), ("Access-Control-Allow-Credentials", "true")]
    cli_scan(cli_site(), json=True)
    clean = json.loads(capsys.readouterr().out)
    cli_scan(cli_site(options=allow("PUT, DELETE"), cors=reflect), json=True)
    dirty = json.loads(capsys.readouterr().out)
    assert clean["coverage"] == dirty["coverage"]
    strip = lambda fs: [{k: v for k, v in f.items() if k != "observed"} for f in fs]
    assert strip(clean["findings"]) == strip(dirty["findings"])
    assert [f["status"] for f in clean["a1_findings"][:2]] == ["ok", "ok"]
    assert [f["status"] for f in dirty["a1_findings"][:2]] == ["misconfigured", "misconfigured"]


def test_cli_budget_cut_before_a1_returns_4(capsys):
    code, site = cli_scan(cli_site(options=allow("PUT")), budget=6)
    out, err = capsys.readouterr()
    assert code == 4 and len(site.calls) == 6
    assert "O'LCHANMADI  a1.1 e'lon qilingan HTTP metodlari [CWE-650]" in out
    assert "O'LCHANMADI  a1.2 CORS siyosati [CWE-942]" in out and "NUQSON  " not in out
    assert "TO'LIQ EMAS (sabab: budget_exhausted)" in out and "skan TO'LIQ EMAS" in err
