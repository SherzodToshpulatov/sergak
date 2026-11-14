"""A0.1 — header izchilligi: soxta sayt (connector) va soxta soat, tarmoqsiz."""
import inspect

import pytest

from sergak import registry, target as targets
from sergak.checks import headers as core_headers
from sergak.checks.base import Phase, Status
from sergak.engine import Engine
from sergak.evidence import Evidence
from sergak_active.checks import a0_1
from sergak_active.checks.a0_1 import CHECK_ID, HeaderConsistencyCheck, variant_urls
from sergak_active.scope import Scope, ScopeGate
from sergak_active.transport import ActiveTransport, RawResponse

from conftest import GOOD_HEADERS, FakeResolver, Site, without

ANSWERS = {"example.uz": ["93.184.216.34"], "www.example.uz": ["93.184.216.35"]}
APEX_S, WWW_S = ("https", "example.uz"), ("https", "www.example.uz")
APEX_H, WWW_H = ("http", "example.uz"), ("http", "www.example.uz")


def page(headers=GOOD_HEADERS, status=200):
    return RawResponse(status, list(headers), b"<html>")


def redirect(location, status=301):
    return RawResponse(status, [("Location", location)], b"")


def run(clock, routes, *, scope="example.uz,www.example.uz", url="https://example.uz/x?y=1",
        answers=ANSWERS, **kw):
    target = targets.parse(url)
    gate = ScopeGate(Scope.parse(scope), FakeResolver(answers))
    gate.start(target.host)
    site = Site(routes)
    transport = ActiveTransport(gate, clock=clock, connector=site, **kw)
    variants = []
    finding = HeaderConsistencyCheck().measure(transport, target, variants)
    return finding, variants, transport, site


CANONICAL = {APEX_S: page(), WWW_S: page(),
             APEX_H: redirect("https://example.uz/"), WWW_H: redirect("https://www.example.uz/")}


# --- variantlar ---------------------------------------------------------------

def test_variants_standard_port_are_four_roots():
    urls = [u for u, _ in variant_urls(targets.parse("https://example.uz/deep/path?q=1"))]
    assert urls == ["https://example.uz/", "https://www.example.uz/",
                    "http://example.uz/", "http://www.example.uz/"]
    assert variant_urls(targets.parse("www.example.uz")) == variant_urls(targets.parse("example.uz"))


def test_variants_explicit_port_and_ip():
    assert variant_urls(targets.parse("http://example.uz:8080/")) == [
        ("http://example.uz:8080/", "example.uz"), ("http://www.example.uz:8080/", "www.example.uz")]
    assert variant_urls(targets.parse("https://93.184.216.34/")) == [
        ("https://93.184.216.34/", "93.184.216.34"), ("http://93.184.216.34/", "93.184.216.34")]
    assert variant_urls(targets.parse("http://127.0.0.1:8080")) == [
        ("http://127.0.0.1:8080/", "127.0.0.1")]
    assert variant_urls(targets.parse("http://[::1]:8080")) == [("http://[::1]:8080/", "::1")]


# --- natijalar ----------------------------------------------------------------

def test_identical_variants_pass(clock):
    f, variants, t, site = run(clock, CANONICAL)
    assert (f.check_id, f.status, f.quality, f.phase) == (CHECK_ID, Status.OK, 1.0, Phase.ACTIVE)
    assert f.issues == [] and f.measured
    assert [v.state for v in variants] == ["page", "page", "redirect", "redirect"]
    assert len(site.calls) == 4 and t.used == 4                 # 4 ta GET, redirect kuzatilmagan
    assert {c["method"] for c in site.calls} == {"GET"}
    assert {c["target"] for c in site.calls} == {"/"}           # yo'l doim "/"
    assert f.probe_ids == ["p0001", "p0002", "p0003", "p0004"]
    assert f.probe_ids == [p["id"] for p in t.probes]           # jurnalga havola
    assert t.evidence().budget["complete"] is True


def test_missing_header_on_one_variant_fails(clock):
    routes = {**CANONICAL, WWW_S: page(without(GOOD_HEADERS, "Strict-Transport-Security"))}
    f, variants, t, _ = run(clock, routes)
    assert (f.status, f.quality) == (Status.MISCONFIGURED, 0.8)
    assert len(f.issues) == 1
    assert f.issues[0] == ("hsts farq qiladi: https://example.uz/ — ok; "
                           "https://www.example.uz/ — yo'q")
    assert variants[0].results["hsts"] == ["ok", 1.0]
    assert variants[1].results["hsts"] == ["missing", 0.0]
    assert "Strict-Transport-Security" not in variants[1].headers
    assert t.evidence().budget["complete"] is True              # FAIL — natija, o'lchov xatosi emas


def test_weaker_value_and_several_headers_differ(clock):
    weak = [("Content-Security-Policy", "default-src 'self'"),
            ("Strict-Transport-Security", "max-age=3600"),        # yadro: q=0
            ("X-Frame-Options", "ALLOW-FROM https://x.uz")]       # yadro: q=0
    f, variants, _, _ = run(clock, {**CANONICAL, WWW_S: page(weak)})
    assert (f.status, f.quality) == (Status.MISCONFIGURED, 0.2)   # faqat csp mos
    assert [i.split(" ")[0] for i in f.issues] == ["hsts", "xfo", "xcto", "referrer"]


def test_same_quality_different_text_is_consistent(clock):
    """Solishtiriladigan narsa — yadro bahosi (status, q), matn emas."""
    other = [("Content-Security-Policy", "default-src 'self'; img-src 'self' data:"),
             ("Strict-Transport-Security", "max-age=63072000"),
             ("X-Frame-Options", "SAMEORIGIN"), ("X-Content-Type-Options", "nosniff"),
             ("Referrer-Policy", "no-referrer")]
    f, _, _, _ = run(clock, {**CANONICAL, WWW_S: page(other)})
    assert (f.status, f.quality) == (Status.OK, 1.0)


def test_http_page_without_redirect_is_compared_with_core_hsts_rule(clock):
    """http sahifa beradi (redirect yo'q): HSTS'ning HTTP'dagi qoidasi — yadroniki."""
    routes = {APEX_S: page(), WWW_S: redirect("https://example.uz/"),
              APEX_H: page(), WWW_H: redirect("https://example.uz/")}
    f, variants, _, _ = run(clock, routes)
    assert (f.status, f.quality) == (Status.MISCONFIGURED, 0.8)
    assert variants[2].results["hsts"] == ["misconfigured", 0.0]   # HTTP orqali — e'tiborsiz
    assert f.issues[0].startswith("hsts farq qiladi")


# --- redirect -----------------------------------------------------------------

def test_redirecting_variants_are_excluded_from_comparison(clock):
    """Redirect javobida xavfsizlik header'i yo'q — bu FAIL emas."""
    f, variants, _, _ = run(clock, CANONICAL)
    http = variants[2]
    assert (http.state, http.status, http.measured) == ("redirect", 301, True)
    assert (http.location, http.location_in_scope) == ("https://example.uz/", True)
    assert http.results == {} and http.headers == {}
    assert f.status == Status.OK
    assert "http://example.uz/ — redirect (301) → https://example.uz/ (scope ichida)" in f.observed


def test_relative_redirect_is_resolved(clock):
    f, variants, _, _ = run(clock, {**CANONICAL, APEX_H: redirect("/uz/", 302)})
    assert (variants[2].state, variants[2].location) == ("redirect", "http://example.uz/uz/")


@pytest.mark.parametrize("location", ["https://evil.uz/", "//cdn.other.uz/x", "mailto:a@example.uz",
                                      "https://sub.example.uz/"])
def test_redirect_out_of_scope_is_not_measured(clock, location):
    f, variants, t, site = run(clock, {**CANONICAL, WWW_S: redirect(location)})
    www = variants[1]
    assert (www.state, www.measured, www.location_in_scope) == ("not_measured", False, False)
    assert "redirect → tashqari" in www.reason and "yakuniy sahifa ko'rinmadi" in www.reason
    assert len(site.calls) == 4                                 # tashqariga so'rov ketmagan
    assert {c["host"] for c in site.calls} == {"example.uz", "www.example.uz"}
    # solishtirishga bitta sahifa qoldi va bunga o'lchanmagan variant sabab
    assert f.status == Status.NOT_MEASURED and not f.measured
    assert "redirect → tashqari" in f.issues[0]
    # so'rov javob oldi, lekin o'lchov bajarilmadi: skan to'liq emas (A0.2–A0.5 kabi)
    assert t.evidence().budget["complete"] is False and t.stopped is None
    assert t.evidence().budget["stop_reason"] is None           # to'xtamagan


def test_redirect_out_of_scope_marks_incomplete_but_keeps_finding(clock):
    """A0.1 izchillik tuzatishi: scope'dan tashqariga redirect budget.complete ni
    False qiladi, lekin A0.1 finding'i o'zgarmaydi (2 ta sahifa solishtirilgan)."""
    routes = {**CANONICAL, WWW_H: redirect("https://evil.uz/")}
    f, variants, t, site = run(clock, routes)
    assert variants[3].state == "not_measured" and variants[3].location_in_scope is False
    assert (f.status, f.quality, f.issues) == (Status.OK, 1.0, [])   # finding o'sha-o'sha
    assert t.evidence().budget["complete"] is False
    assert len(site.calls) == 4 and {c["host"] for c in site.calls} == {"example.uz",
                                                                      "www.example.uz"}
    same, _, t2, _ = run(clock, CANONICAL)                      # tashqi redirect'siz: to'liq
    assert (same.status, same.quality) == (f.status, f.quality)
    assert t2.evidence().budget["complete"] is True


def test_redirect_inside_scope_does_not_break_completeness(clock):
    """Scope ICHIDAGI redirect — o'lchangan natija: to'liqlikni buzmaydi."""
    routes = {**CANONICAL, WWW_S: redirect("https://example.uz/"),
              WWW_H: redirect("//www.example.uz/x"), APEX_H: redirect("/boshqa")}
    f, variants, t, _ = run(clock, routes)
    assert [v.state for v in variants] == ["page", "redirect", "redirect", "redirect"]
    assert all(v.location_in_scope for v in variants[1:])
    assert t.evidence().budget["complete"] is True
    assert f.status == Status.NOT_APPLICABLE                    # bitta sahifa — o'lchangan


def test_only_one_page_everything_measured_is_not_applicable(clock):
    routes = {APEX_S: page(), WWW_S: redirect("https://example.uz/"),
              APEX_H: redirect("https://example.uz/"), WWW_H: redirect("https://example.uz/")}
    f, variants, t, _ = run(clock, routes)
    assert f.status == Status.NOT_APPLICABLE and f.measured
    assert "solishtiradigan narsa yo'q" in f.issues[0]
    assert t.evidence().budget["complete"] is True and len(f.probe_ids) == 4


def test_error_page_is_not_compared(clock):
    routes = {**CANONICAL, WWW_S: RawResponse(404, [], b"not found")}
    f, variants, _, _ = run(clock, routes)
    assert (variants[1].state, variants[1].measured) == ("error_page", True)
    assert variants[1].reason == "HTTP 404: sahifa emas" and variants[1].results == {}
    assert f.status == Status.NOT_APPLICABLE                    # 404 — himoyasiz sahifa emas


# --- scope --------------------------------------------------------------------

def test_variant_out_of_scope_is_not_sent_and_scan_continues(clock):
    routes = {APEX_S: page(), APEX_H: page(without(GOOD_HEADERS, "X-Frame-Options"))}
    f, variants, t, site = run(clock, routes, scope="example.uz")
    assert [v.state for v in variants] == ["page", "not_measured", "page", "not_measured"]
    www = variants[1]
    assert www.measured is False and www.probe_ids == [] and www.status is None
    assert www.reason == "scope'da emas: o'lchash uchun --scope ga www.example.uz ni qo'shing"
    assert {c["host"] for c in site.calls} == {"example.uz"} and len(site.calls) == 2
    assert len(t.probes) == 2                                   # jurnalda ham yo'q
    assert t.evidence().budget["complete"] is True              # to'liqlikni buzmaydi
    assert f.measured and f.status == Status.MISCONFIGURED      # qolganlari solishtirildi
    assert [i.split(" ")[0] for i in f.issues] == ["hsts", "xfo"]


def test_out_of_scope_leaving_one_page_is_not_measured(clock):
    f, variants, t, _ = run(clock, {APEX_S: page(), APEX_H: redirect("https://example.uz/")},
                            scope="example.uz")
    assert f.status == Status.NOT_MEASURED
    assert "--scope ga www.example.uz ni qo'shing" in f.issues[0]
    assert t.evidence().budget["complete"] is True


# --- o'lchov xatolari topilma emas -------------------------------------------

def test_measurement_errors_never_become_fail(clock):
    import ssl
    routes = {APEX_S: page(), WWW_S: ssl.SSLCertVerificationError("verify failed"),
              APEX_H: TimeoutError("t")}                         # WWW_H: refused
    f, variants, t, _ = run(clock, routes)
    assert [v.state for v in variants] == ["page", "not_measured", "not_measured", "not_measured"]
    assert [v.reason.split(":")[0] for v in variants[1:]] == ["tls_error", "timeout", "error"]
    assert f.status == Status.NOT_MEASURED and f.quality == 0.0
    assert t.evidence().budget["complete"] is False
    assert len(f.probe_ids) == 4


def test_unmeasured_variant_does_not_enter_score(clock):
    routes = {**CANONICAL, APEX_H: TimeoutError("t")}
    f, variants, t, _ = run(clock, routes)
    assert (f.status, f.quality) == (Status.OK, 1.0)             # 2 ta sahifa solishtirildi
    assert variants[2].measured is False
    assert t.evidence().budget["complete"] is False              # lekin skan to'liq emas


def test_waf_block_stops_scan_and_is_not_a_finding(clock):
    routes = {**CANONICAL, APEX_S: RawResponse(403, [("cf-mitigated", "challenge")], b"")}
    f, variants, t, site = run(clock, routes)
    assert len(site.calls) == 1 and t.stopped == "blocked"
    assert [v.state for v in variants] == ["not_measured"] * 4
    assert variants[0].reason.startswith("blocked") and variants[1].reason.startswith("stopped")
    assert f.status == Status.NOT_MEASURED
    assert t.evidence().budget["stop_reason"] == "blocked"


def test_budget_exhaustion(clock):
    f, variants, t, site = run(clock, CANONICAL, budget=1)
    assert len(site.calls) == 1 and f.status == Status.NOT_MEASURED
    assert t.evidence().budget == {"limit": 1, "used": 1, "rate": 2.0, "timeout": 10.0,
                                   "complete": False, "stop_reason": "budget_exhausted"}


# --- yadro qoidasi qayta ishlatiladi (nusxa emas) ----------------------------

def test_core_checks_come_from_core_registry():
    checks = a0_1.core_checks()
    assert list(checks) == ["csp", "hsts", "xfo", "xcto", "referrer"]
    assert isinstance(checks["hsts"], core_headers.HSTSCheck)
    assert isinstance(checks["csp"], core_headers.CSPCheck)
    assert all(c.phase is Phase.PASSIVE and type(c).__module__ == "sergak.checks.headers"
               for c in checks.values())


def test_assessment_equals_passive_engine_on_same_headers():
    """Bir xil header'lar uchun A0.1 bahosi passiv dvigatel bahosi bilan aynan bir xil."""
    for headers in (GOOD_HEADERS, without(GOOD_HEADERS, "Referrer-Policy"),
                    [("Strict-Transport-Security", "max-age=100")],
                    [("Content-Security-Policy-Report-Only", "default-src 'self'")], []):
        url = "https://example.uz/"
        passive = {f.check_id: [f.status.value, f.quality]
                   for f in Engine().analyze(Evidence(url, url, 200, list(headers))).findings}
        got = a0_1.assess_headers(url, 200, headers)
        assert got == {k: passive[k] for k in a0_1.CORE_CHECK_IDS}


def test_core_rule_change_is_followed(clock, monkeypatch):
    """Yadro qoidasi o'zgarsa, A0.1 natijasi ham o'zgaradi: o'z nusxasi yo'q."""
    calls = []
    real = core_headers.HSTSCheck.assess_value

    def strict(self, value):
        calls.append(value)
        return (0.5, ["sinov"]) if "includeSubDomains" not in value else real(self, value)

    monkeypatch.setattr(core_headers.HSTSCheck, "assess_value", strict)
    www = [(k, "max-age=31536000") if k == "Strict-Transport-Security" else (k, v)
           for k, v in GOOD_HEADERS]
    f, variants, _, _ = run(clock, {**CANONICAL, WWW_S: page(www)})
    assert len(calls) == 2                                       # yadro funksiyasi chaqirilgan
    assert f.status == Status.MISCONFIGURED and variants[1].results["hsts"] == ["misconfigured", 0.5]


def _imported_modules(src):
    import ast
    names = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module)
    return names


def test_module_has_no_header_parsing_of_its_own():
    from sergak_active import core_rules
    for module in (a0_1, core_rules):
        src = inspect.getsource(module)
        for token in ("max-age", "nosniff", "unsafe-inline", "sameorigin", "parse_csp",
                      "socket", "http.client", "Status.MISSING"):
            assert token not in src, (module.__name__, token)
        assert "re" not in _imported_modules(src), module.__name__      # regex yo'q
    # baho — yadro check'ining run() i (core_rules.py), a0_1 uni shu yerdan oladi
    assert "check.run(evidence)" in inspect.getsource(core_rules.assess_headers)
    assert a0_1.assess_headers is core_rules.assess_headers
    assert a0_1.core_checks is core_rules.core_checks


def test_missing_core_check_is_loud(monkeypatch):
    registry.available_checks()
    monkeypatch.delitem(registry._REGISTRY, "referrer")
    with pytest.raises(RuntimeError, match="referrer"):
        a0_1.core_checks()


# --- hisobot -----------------------------------------------------------------

def test_variant_headers_keep_only_five_security_headers(clock):
    noisy = GOOD_HEADERS + [("Set-Cookie", "sid=SECRET"), ("Server", "nginx/1.2"),
                            ("X-Powered-By", "PHP"), ("content-security-policy", "img-src *")]
    f, variants, _, _ = run(clock, {**CANONICAL, APEX_S: page(noisy)})
    d = variants[0].to_dict()
    assert set(d["headers"]) == set(a0_1.SECURITY_HEADERS)
    assert d["headers"]["Content-Security-Policy"] == ["default-src 'self'", "img-src *"]
    assert "SECRET" not in repr(d) and "nginx" not in repr(d)
    assert set(d) == {"url", "host", "state", "measured", "status", "reason", "location",
                      "location_in_scope", "probe_ids", "headers", "results"}


def test_run_without_transport_is_unmeasured():
    f = HeaderConsistencyCheck().run(Evidence("https://example.uz/", "https://example.uz/", 200, []))
    assert f.status == Status.NOT_MEASURED and f.phase is Phase.ACTIVE
