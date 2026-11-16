"""A0.2–A0.5 va T_cov(page): sahifa yig'uvchi (survey.py) soxta sayt bilan, tarmoqsiz."""
import inspect
import json

import pytest

from sergak import target as targets
from sergak.checks import headers as core_headers
from sergak.checks.base import Phase, Status
from sergak.scoring import SERGAK_V2, score_effectiveness
from sergak_active import core_rules, coverage, survey as survey_mod
from sergak_active.checks.a0_2 import InnerPageHeadersCheck
from sergak_active.checks.a0_3 import ErrorPageHeadersCheck
from sergak_active.checks.a0_4 import DeepHttpsRedirectCheck
from sergak_active.checks.a0_5 import CookieConsistencyCheck
from sergak_active.scope import Scope, ScopeGate
from sergak_active.survey import Survey, collect
from sergak_active.transport import ActiveTransport, RawResponse

from conftest import GOOD_HEADERS, FakeResolver, without

ANSWERS = {"example.uz": ["93.184.216.34"], "www.example.uz": ["93.184.216.35"]}
TOKEN = "0123456789abcdef"
ERROR_PATH = f"/sergak-{TOKEN}"
FULL = GOOD_HEADERS + [("Permissions-Policy", "camera=(), microphone=()"),
                       ("Cross-Origin-Opener-Policy", "same-origin")]
SEVEN = ["csp", "clickjacking", "xcto", "referrer", "permissions", "coop", "hsts"]
# A1 ning yig'uvchi oxiridagi so'rovlari: A1.1 OPTIONS + A1.2 GET+Origin, keyin A1.5 (1) va
# A1.3 (15 yo'l). A1.4 — bir darajali yo'llarda ota katalog yo'q (0 so'rov).
A1_HEADERS, A1_BODIES = 2, 1 + 15
A1_TAIL = A1_HEADERS + A1_BODIES


def page(headers=GOOD_HEADERS, body=b"<html>", status=200):
    return RawResponse(status, list(headers), body)


def redirect(location, status=301):
    return RawResponse(status, [("Location", location)], b"")


def links(*paths):
    return "".join(f'<a href="{p}">x</a>' for p in paths).encode()


class PathSite:
    """Soxta sayt: (sxema, host, yo'l) -> javob; topilmasa (sxema, host) -> javob;
    u ham bo'lmasa — ConnectionRefusedError. Tarmoqqa chiqmaydi."""

    def __init__(self, routes):
        self.routes, self.calls = dict(routes), []

    def __call__(self, **call):
        self.calls.append(call)
        key = (call["scheme"], call["host"])
        item = self.routes.get((*key, call["target"]),
                               self.routes.get(key, ConnectionRefusedError("refused")))
        if callable(item) and not isinstance(item, BaseException):
            item = item(call)
        if isinstance(item, BaseException):
            raise item
        return item

    def seen(self, scheme=None):
        return [(c["scheme"], c["host"], c["target"]) for c in self.calls
                if scheme in (None, c["scheme"])]


def https_site(home_headers=GOOD_HEADERS, inner=None, error=None, http=None, host="example.uz"):
    """https://<host>/ — bosh sahifa; inner: {yo'l: javob}; http varianti — standart
    holatda shu yo'lning https'iga 301."""
    inner = dict(inner or {})
    # Noma'lum yo'l (A1.3 fayllari, A1.4 kataloglari, A1.5 /%ff) — oddiy 404.
    routes = {("https", host, "/"): page(home_headers, links(*inner)),
              ("https", host): page(home_headers, b"topilmadi", status=404),
              ("https", host, ERROR_PATH): error or page(home_headers, status=404),
              ("http", host): lambda call: redirect(f"https://{host}{call['target']}")}
    for path, response in inner.items():
        routes[("https", host, path)] = response
    for path, response in (http or {}).items():
        routes[("http", host, path)] = response
    return routes


def run(clock, routes, *, url="https://example.uz", scope="example.uz,www.example.uz",
        answers=ANSWERS, ports=(80, 443), **kw):
    target = targets.parse(url)
    gate = ScopeGate(Scope.parse(scope), FakeResolver(answers), allow_private=True)
    gate.start(target.host)
    site = PathSite(routes)
    transport = ActiveTransport(gate, clock=clock, connector=site, allowed_ports=ports, **kw)
    s = collect(transport, target, token=TOKEN)
    return s, transport, site


def complete(t):
    return t.evidence().budget["complete"]


# --- yig'uvchi: tartib, usul, chegaralar --------------------------------------

def test_order_home_error_then_each_path_https_before_http(clock):
    s, t, site = run(clock, https_site(inner={"/a": page(), "/b": page()}))
    assert site.seen()[:8] == [("https", "example.uz", "/"), ("https", "example.uz", ERROR_PATH),
                           ("https", "example.uz", "/a"), ("http", "example.uz", "/a"),
                           ("https", "example.uz", "/b"), ("http", "example.uz", "/b"),
                           ("https", "example.uz", "/"), ("https", "example.uz", "/")]   # A1
    # faqat tanasiz GET; A1.1 uchun oxiridan oldingi bitta OPTIONS
    assert [c["method"] for c in site.calls] == ["GET"] * 6 + ["OPTIONS"] + ["GET"] * 17
    assert all(set(c) == {"ip", "port", "host", "scheme", "method", "target", "headers",
                          "timeout", "ssl_context"} for c in site.calls)   # tana/payload yo'q
    assert all("?" not in c["target"] for c in site.calls)
    assert len(site.calls) == t.used == len(t.probes) == 6 + A1_TAIL    # hammasi transport orqali
    assert complete(t) and s.links == 2
    assert [c["port"] for c in site.calls][:8] == [443, 443, 443, 80, 443, 80, 443, 443]
    assert {c["port"] for c in site.calls[8:]} == {443}              # A1 — faqat v0 origin'ida


def test_error_page_path_is_random_16_hex(clock):
    target = targets.parse("https://example.uz")
    gate = ScopeGate(Scope.parse("example.uz"), FakeResolver(ANSWERS))
    gate.start(target.host)
    seen = set()
    for _ in range(2):
        site = PathSite({("https", "example.uz"): page()})
        s = collect(ActiveTransport(gate, clock=clock, connector=site), target)
        path = site.calls[1]["target"]
        assert path.startswith("/sergak-") and len(path) == 8 + 16 and int(path[8:], 16) >= 0
        seen.add(path)
    assert len(seen) == 2


def test_at_most_twenty_inner_pages_are_requested(clock):
    inner = {f"/p{i}": page() for i in range(30)}
    s, t, site = run(clock, https_site(inner=inner))
    assert s.links == 20 and len(s.pages) == 20 and len(s.http) == 20
    assert t.used == 1 + 1 + 20 * 2 + A1_TAIL and complete(t)        # + A1


def test_other_origin_links_are_not_requested(clock):
    body = (b'<a href="https://www.example.uz/www">w</a><a href="https://evil.example/x">e</a>'
            b'<a href="http://example.uz/plain">h</a><a href="/img.png">i</a><a href="/ok?q=1#f">o</a>')
    routes = https_site(inner={"/ok": page()})
    routes[("https", "example.uz", "/")] = page(GOOD_HEADERS, body)
    s, t, site = run(clock, routes)
    assert [p.url for p in s.pages] == ["https://example.uz/ok"]
    assert {c["host"] for c in site.calls} == {"example.uz"}         # scope ichidagi www ham emas
    assert ("https", "example.uz", "/ok") in site.seen() and complete(t)


def test_home_redirect_apex_to_www_collects_paths_from_final_page(clock):
    """sergak.dev self-scan holati: apex -> www. v0 — YAKUNIY sahifa (www); ichki
    yo'llar, xato sahifa va http variantlari www dan, apex'dan emas."""
    routes = https_site(inner={"/about": page(), "/login": page()}, host="www.example.uz")
    routes[("https", "example.uz")] = lambda call: redirect(
        f"https://www.example.uz{call['target']}")
    s, t, site = run(clock, routes)
    assert s.chain == ["https://example.uz/", "https://www.example.uz/"]
    assert (s.home.url, s.home.state, s.home.status) == ("https://www.example.uz/", "page", 200)
    assert s.home.probe_ids == ["p0001", "p0002"]
    assert s.error.url == f"https://www.example.uz{ERROR_PATH}"
    assert [p.url for p in s.pages] == ["https://www.example.uz/about", "https://www.example.uz/login"]
    assert [h.url for h in s.http] == ["http://www.example.uz/about", "http://www.example.uz/login"]
    assert site.seen()[0] == ("https", "example.uz", "/")            # apex'ga faqat birinchi so'rov
    assert {host for _, host, _ in site.seen()[1:]} == {"www.example.uz"}
    f = InnerPageHeadersCheck().evaluate(s)
    assert (f.status, f.quality) == (Status.OK, 1.0) and complete(t)


def test_home_redirect_out_of_scope_is_not_measured(clock):
    routes = {("https", "example.uz"): redirect("https://www.example.uz/")}
    s, t, site = run(clock, routes, scope="example.uz")
    assert not s.home.measured and "out_of_scope" in s.home.reason
    assert len(site.calls) == 1 and not complete(t)                  # www ga so'rov ketmagan
    for check in (InnerPageHeadersCheck, ErrorPageHeadersCheck, DeepHttpsRedirectCheck,
                  CookieConsistencyCheck):
        f = check().evaluate(s)
        assert f.status == Status.NOT_MEASURED and "bosh sahifa o'lchanmadi" in f.issues[0]
        assert f.phase is Phase.ACTIVE
    assert coverage.for_survey(s)["t_cov_page"] is None


def test_home_error_status_makes_checks_not_applicable(clock):
    s, t, site = run(clock, {("https", "example.uz"): page(status=500)})
    assert s.home.state == "error_page" and len(site.calls) == 1 and complete(t)
    f = InnerPageHeadersCheck().evaluate(s)
    assert f.status == Status.NOT_APPLICABLE and "solishtirish asosi yo'q" in f.issues[0]


def test_budget_exhaustion_marks_remaining_paths_not_measured(clock):
    """Budjet tugasa qolgan yo'llar jim tashlab ketilmaydi: har biri not_measured,
    jurnalda yuborilmagan urinish sifatida, skan to'liq emas."""
    inner = {f"/p{i}": page() for i in range(6)}
    s, t, site = run(clock, https_site(inner=inner), budget=5)
    assert len(site.calls) == t.used == 5                            # chegaradan oshmagan
    assert t.evidence().budget["complete"] is False
    assert t.evidence().budget["stop_reason"] == "budget_exhausted"
    assert len(s.pages) == 6 and len(s.http) == 6                    # hech biri tushib qolmagan
    assert [p.state for p in s.pages] == ["page", "page"] + ["not_measured"] * 4
    assert [h.state for h in s.http] == ["redirect_https"] + ["not_measured"] * 5
    assert all("budget_exhausted" in p.reason for p in s.pages[2:])
    unsent = [p for p in t.probes if not p["sent"]]
    assert len(unsent) == 9 + A1_TAIL and {p["outcome"] for p in unsent} == {"budget_exhausted"}
    assert all(p.probe_ids for p in s.pages)                         # har biri jurnalga bog'langan
    f = InnerPageHeadersCheck().evaluate(s)
    assert f.status == Status.OK and "o'lchanmadi" in " ".join(f.observed)


def test_budget_exhausted_before_any_inner_page_is_not_measured(clock):
    s, t, site = run(clock, https_site(inner={"/a": page(), "/b": page()}), budget=2)
    assert [p.state for p in s.pages] == ["not_measured"] * 2 and not complete(t)
    f = InnerPageHeadersCheck().evaluate(s)
    assert f.status == Status.NOT_MEASURED and "budget_exhausted" in f.issues[0]
    assert DeepHttpsRedirectCheck().evaluate(s).status == Status.NOT_MEASURED


def test_survey_is_the_only_network_layer_of_the_family():
    from sergak_active.checks import a0_2, a0_3, a0_4, a0_5
    for module in (a0_2, a0_3, a0_4, a0_5, coverage, core_rules):
        src = inspect.getsource(module)
        for token in ("transport.request", "transport.fetch", ".get(url", "socket", "http.client"):
            assert token not in src, (module.__name__, token)
    src = inspect.getsource(survey_mod)
    assert "socket" not in src and "http.client" not in src and "connector" not in src
    assert "body=" not in src and '"POST"' not in src


def test_stored_survey_has_no_body_and_only_seven_security_headers(clock):
    noisy = GOOD_HEADERS + [("Server", "nginx/1.2"), ("X-Powered-By", "PHP"),
                            ("Set-Cookie", "sid=TOPSECRET; Secure; HttpOnly")]
    routes = https_site(home_headers=noisy, inner={"/a": page(noisy, b"MAXFIY-TANA")})
    s, _, _ = run(clock, routes)
    text = json.dumps(s.to_dict(), ensure_ascii=False)
    assert "TOPSECRET" not in text and "MAXFIY-TANA" not in text and "nginx" not in text
    assert set(s.home.headers) <= set(survey_mod.PAGE_HEADERS) and len(survey_mod.PAGE_HEADERS) == 7
    assert s.home.cookies == [{"name": "sid", "result": ["ok", 1.0], "issues": []}]


# --- A0.2 ----------------------------------------------------------------------

def test_a0_2_all_pages_at_home_level_pass(clock):
    s, t, _ = run(clock, https_site(inner={"/a": page(), "/b": page()}))
    f = InnerPageHeadersCheck().evaluate(s)
    assert (f.check_id, f.status, f.quality, f.phase) == (
        "a0_2_inner_page_headers", Status.OK, 1.0, Phase.ACTIVE)
    assert f.issues == [] and [p.q for p in s.pages] == [1.0, 1.0]
    assert list(s.home.results) == SEVEN                             # yettita nazorat
    assert set(f.probe_ids) <= {p["id"] for p in t.probes} and f.probe_ids[0] == "p0001"


def test_a0_2_weaker_inner_page_is_a_defect(clock):
    weak = page(without(GOOD_HEADERS, "Content-Security-Policy", "X-Frame-Options"))
    s, t, _ = run(clock, https_site(inner={"/a": page(), "/login": weak}))
    f = InnerPageHeadersCheck().evaluate(s)
    login = s.pages[1]
    assert login.weakened == ["csp", "clickjacking"] and login.stronger == []
    assert login.q == pytest.approx(5 / 7)                           # sahifa bo'yicha: 7 dan 5
    assert (f.status, f.quality) == (Status.MISCONFIGURED, 0.71)     # eng zaif sahifa
    assert f.issues == ["/login: zaiflashgan — csp (bosh sahifa: ok → yo'q), "
                        "clickjacking (bosh sahifa: ok → yo'q)"]
    assert "https://example.uz/login — sahifa (200): q = 0.71; zaiflashgan: csp, clickjacking" \
        in f.observed
    assert complete(t)                                               # FAIL — natija, xato emas


def test_a0_2_weaker_value_not_only_missing(clock):
    weak = [(k, "unsafe-url") if k == "Referrer-Policy" else (k, v) for k, v in GOOD_HEADERS]
    s, _, _ = run(clock, https_site(inner={"/a": page(weak)}))
    f = InnerPageHeadersCheck().evaluate(s)
    assert s.pages[0].weakened == ["referrer"] and f.status == Status.MISCONFIGURED
    assert "referrer (bosh sahifa: ok → zaif (q=0))" in f.issues[0]


def test_a0_2_stronger_inner_page_is_observed_not_fail(clock):
    """FAQAT zaiflashish nuqson: ichki sahifa kuchliroq bo'lsa — kuzatuv."""
    s, _, _ = run(clock, https_site(inner={"/a": page(FULL), "/b": page()}))
    f = InnerPageHeadersCheck().evaluate(s)
    a = s.pages[0]
    assert a.stronger == ["permissions", "coop"] and a.weakened == [] and a.q == 1.0
    assert (f.status, f.quality, f.issues) == (Status.OK, 1.0, [])
    assert "kuchliroq: permissions (yo'q → ok), coop (yo'q → ok)" in f.observed[0]


def test_a0_2_redirecting_and_error_paths_are_not_compared(clock):
    inner = {"/moved": redirect("https://www.example.uz/moved"), "/gone": page(status=404),
             "/a": page()}
    s, t, _ = run(clock, https_site(inner=inner))
    assert [p.state for p in s.pages] == ["redirect", "error_page", "page"]
    assert s.pages[0].q is None and s.pages[1].results == {}
    f = InnerPageHeadersCheck().evaluate(s)
    assert (f.status, f.quality) == (Status.OK, 1.0) and complete(t)   # scope ichidagi redirect
    assert [v.url for v in s.variants] == ["https://example.uz/a", s.error.url]


def test_a0_2_redirect_out_of_scope_is_not_measured_and_incomplete(clock):
    inner = {"/out": redirect("https://evil.example/x"), "/a": page()}
    s, t, site = run(clock, https_site(inner=inner))
    out = s.pages[0]
    assert (out.state, out.location_in_scope) == ("not_measured", False)
    assert "redirect → tashqari" in out.reason
    assert not complete(t) and t.stopped is None                     # to'liq emas, lekin davom etadi
    assert all(c["host"] == "example.uz" for c in site.calls)        # tashqariga so'rov ketmagan
    f = InnerPageHeadersCheck().evaluate(s)
    assert f.status == Status.OK                                     # qolgan sahifa solishtirildi


def test_a0_2_no_links_is_not_applicable(clock):
    s, t, _ = run(clock, https_site())
    f = InnerPageHeadersCheck().evaluate(s)
    assert f.status == Status.NOT_APPLICABLE and "ichki havola topilmadi" in f.issues[0]
    assert s.links == 0 and t.used == 2 + A1_TAIL and complete(t)    # v0, xato sahifa, A1


def test_a0_2_only_redirecting_paths_is_not_applicable(clock):
    s, _, _ = run(clock, https_site(inner={"/m": redirect("/a/")}))
    f = InnerPageHeadersCheck().evaluate(s)
    assert f.status == Status.NOT_APPLICABLE and "sahifa bermaydi" in f.issues[0]


def test_a0_2_measurement_errors_never_become_fail(clock):
    s, t, _ = run(clock, https_site(inner={"/a": TimeoutError("t")}))
    f = InnerPageHeadersCheck().evaluate(s)
    assert f.status == Status.NOT_MEASURED and "timeout" in f.issues[0] and not complete(t)


def test_a0_2_core_rule_change_is_followed(clock, monkeypatch):
    """Yadro qoidasi o'zgarsa natija ham o'zgaradi: baho yadro funksiyasidan."""
    calls = []
    real = core_headers.COOPCheck.assess_value

    def strict(self, value):
        calls.append(value)
        return (0.0, ["sinov"]) if "report-to" in value else real(self, value)

    monkeypatch.setattr(core_headers.COOPCheck, "assess_value", strict)
    inner = [(k, 'same-origin; report-to="x"') if k == "Cross-Origin-Opener-Policy" else (k, v)
             for k, v in FULL]
    s, _, _ = run(clock, https_site(home_headers=FULL, inner={"/a": page(inner)}))
    # v0 (yettita nazorat), v0 (E uchun barcha passiv check'lar), xato sahifa, /a
    assert len(calls) == 4 and s.pages[0].weakened == ["coop"]


def test_inactive_run_is_unmeasured():
    from sergak.evidence import Evidence
    ev = Evidence("https://example.uz/", "https://example.uz/", 200, [])
    for check in (InnerPageHeadersCheck, ErrorPageHeadersCheck, DeepHttpsRedirectCheck,
                  CookieConsistencyCheck):
        f = check().run(ev)
        assert f.status == Status.NOT_MEASURED and f.phase is Phase.ACTIVE
    for check in (InnerPageHeadersCheck, ErrorPageHeadersCheck, DeepHttpsRedirectCheck,
                  CookieConsistencyCheck):                           # bo'sh survey (skan uzilgan)
        assert check().evaluate(Survey()).status == Status.NOT_MEASURED


# --- A0.3 ----------------------------------------------------------------------

def test_a0_3_error_page_with_same_headers_passes(clock):
    s, _, _ = run(clock, https_site())
    f = ErrorPageHeadersCheck().evaluate(s)
    assert (f.check_id, f.status, f.quality) == ("a0_3_error_page_headers", Status.OK, 1.0)
    assert s.error.status == 404 and s.error.state == "error_page"
    assert f.probe_ids == ["p0001", "p0002"]


def test_a0_3_bare_error_page_is_a_defect(clock):
    s, t, _ = run(clock, https_site(error=page([], status=404)))
    f = ErrorPageHeadersCheck().evaluate(s)
    assert s.error.weakened == ["csp", "clickjacking", "xcto", "referrer", "hsts"]
    assert (f.status, f.quality) == (Status.MISCONFIGURED, 0.29)     # 7 dan 2 tasi v0 darajasida
    assert f.issues[0].startswith(f"{ERROR_PATH}: zaiflashgan — csp (bosh sahifa: ok → yo'q)")
    assert complete(t)


def test_a0_3_soft_404_is_still_compared(clock):
    s, _, _ = run(clock, https_site(error=page(without(GOOD_HEADERS, "X-Content-Type-Options"))))
    f = ErrorPageHeadersCheck().evaluate(s)
    assert s.error.status == 200 and s.error.weakened == ["xcto"] and f.quality == 0.86


@pytest.mark.parametrize("location", ["/", "https://www.example.uz/404", "https://evil.example/"])
def test_a0_3_redirect_is_not_applicable(clock, location):
    s, t, site = run(clock, https_site(error=redirect(location, 302)))
    f = ErrorPageHeadersCheck().evaluate(s)
    assert f.status == Status.NOT_APPLICABLE and "alohida xato sahifa yo'q" in f.issues[0]
    assert s.error.state == "redirect" and complete(t)
    assert len(site.calls) == 2 + A1_TAIL                            # redirect kuzatilmagan
    assert s.variants == []                                          # c_k ga kirmaydi


def test_a0_3_unmeasured(clock):
    s, t, _ = run(clock, https_site(error=TimeoutError("t")))
    f = ErrorPageHeadersCheck().evaluate(s)
    assert f.status == Status.NOT_MEASURED and "timeout" in f.issues[0] and not complete(t)


# --- A0.4 ----------------------------------------------------------------------

def test_a0_4_every_path_redirects_to_https(clock):
    s, _, site = run(clock, https_site(inner={"/a": page(), "/b": page()}))
    f = DeepHttpsRedirectCheck().evaluate(s)
    assert (f.check_id, f.status, f.quality) == ("a0_4_deep_https_redirect", Status.OK, 1.0)
    assert [h.state for h in s.http] == ["redirect_https"] * 2
    assert "http://example.uz/a — yo'naltiradi (301) → https://example.uz/a" in f.observed
    assert site.seen("http") == [("http", "example.uz", "/a"), ("http", "example.uz", "/b")]


def test_a0_4_content_over_http_is_a_defect(clock):
    s, t, _ = run(clock, https_site(inner={"/a": page(), "/b": page(), "/c": page()},
                                    http={"/b": page([], b"plain")}))
    f = DeepHttpsRedirectCheck().evaluate(s)
    assert [h.state for h in s.http] == ["redirect_https", "content", "redirect_https"]
    assert (f.status, f.quality) == (Status.MISCONFIGURED, 0.67)
    assert f.issues == ["http://example.uz/b: HTTP orqali ochiladi, HTTPS'ga yo'naltirmaydi"]
    assert complete(t)


def test_a0_4_no_path_redirects_is_missing(clock):
    s, _, _ = run(clock, https_site(inner={"/a": page()}, http={"/a": page()}))
    f = DeepHttpsRedirectCheck().evaluate(s)
    assert (f.status, f.quality) == (Status.MISSING, 0.0)


def test_a0_4_redirect_out_of_scope_is_not_measured(clock):
    s, t, site = run(clock, https_site(inner={"/a": page(), "/b": page()},
                                       http={"/a": redirect("https://evil.example/a")}))
    assert s.http[0].state == "not_measured" and "tashqari" in s.http[0].reason
    assert not complete(t) and all(c["host"] == "example.uz" for c in site.calls)
    f = DeepHttpsRedirectCheck().evaluate(s)
    assert (f.status, f.quality) == (Status.OK, 1.0)                 # o'lchangan yo'l bo'yicha


def test_a0_4_only_unmeasured_is_not_measured(clock):
    s, t, _ = run(clock, https_site(inner={"/a": page()},
                                    http={"/a": redirect("https://evil.example/")}))
    f = DeepHttpsRedirectCheck().evaluate(s)
    assert f.status == Status.NOT_MEASURED and "tashqari" in f.issues[0] and not complete(t)


def test_a0_4_http_to_http_redirect_is_not_followed_and_not_measured(clock):
    s, t, site = run(clock, https_site(inner={"/a": page()},
                                       http={"/a": redirect("http://www.example.uz/a")}))
    assert s.http[0].state == "not_measured" and "yakuniy sxema ko'rinmadi" in s.http[0].reason
    assert not complete(t) and len(site.calls) == 4 + A1_TAIL        # redirect kuzatilmagan


def test_a0_4_http_error_status_is_not_counted(clock):
    s, t, _ = run(clock, https_site(inner={"/a": page()}, http={"/a": page(status=404)}))
    f = DeepHttpsRedirectCheck().evaluate(s)
    assert s.http[0].state == "other" and complete(t)
    assert f.status == Status.NOT_APPLICABLE and "yo'naltirish talab qilinmaydi" in f.issues[0]


def test_a0_4_non_https_home_or_explicit_port_is_not_applicable(clock):
    routes = {("http", "example.uz", "/"): page(GOOD_HEADERS, links("/a")),
              ("http", "example.uz"): page()}
    s, t, site = run(clock, routes, url="http://example.uz:8080", ports=(80, 443, 8080))
    f = DeepHttpsRedirectCheck().evaluate(s)
    assert f.status == Status.NOT_APPLICABLE and "HTTPS emas" in f.issues[0]
    assert s.http == [] and {c["port"] for c in site.calls} == {8080}    # 80-portga so'rov yo'q
    assert [p.url for p in s.pages] == ["http://example.uz:8080/a"] and complete(t)

    routes = {("https", "example.uz", "/"): page(GOOD_HEADERS, links("/a")),
              ("https", "example.uz"): page()}
    s, t, site = run(clock, routes, url="https://example.uz:8443", ports=(80, 443, 8443))
    f = DeepHttpsRedirectCheck().evaluate(s)
    assert f.status == Status.NOT_APPLICABLE and "nostandart port (8443)" in f.issues[0]
    assert s.http == [] and {c["port"] for c in site.calls} == {8443}


def test_a0_4_no_links_is_not_applicable(clock):
    s, _, _ = run(clock, https_site())
    f = DeepHttpsRedirectCheck().evaluate(s)
    assert f.status == Status.NOT_APPLICABLE and "ichki havola topilmadi" in f.issues[0]


# --- A0.5 ----------------------------------------------------------------------

def cookie(*lines):
    return GOOD_HEADERS + [("Set-Cookie", line) for line in lines]


def test_a0_5_same_flags_everywhere_pass(clock):
    good = "sid=AAA111; Secure; HttpOnly; SameSite=Lax"
    s, t, site = run(clock, https_site(home_headers=cookie(good),
                                       inner={"/a": page(cookie("sid=BBB222; Secure; HttpOnly"))}))
    before = len(site.calls)
    f = CookieConsistencyCheck().evaluate(s)
    assert (f.check_id, f.status, f.quality) == ("a0_5_cookie_consistency", Status.OK, 1.0)
    assert len(site.calls) == before                                 # yangi so'rov yo'q
    assert f.observed == ["https://example.uz/ — sid (mos)", "https://example.uz/a — sid (mos)"]


def test_a0_5_weaker_flags_on_another_page_is_a_defect(clock):
    inner = {"/login": page(cookie("sid=BBB222; HttpOnly", "lang=uz; Secure")),
             "/a": page(cookie("sid=CCC333; Secure; HttpOnly", "lang=uz; Secure"))}
    s, t, _ = run(clock, https_site(home_headers=cookie("sid=AAA111; Secure; HttpOnly"),
                                    inner=inner))
    f = CookieConsistencyCheck().evaluate(s)
    assert (f.status, f.quality) == (Status.MISCONFIGURED, 0.5)      # sid — farq, lang — izchil
    assert f.issues == ["sid: bayroqlar sahifalar bo'yicha farq qiladi: / — mos; "
                        "/login — zaif; /a — mos"]
    assert complete(t)


def test_a0_5_cookie_values_never_appear(clock):
    inner = {"/login": page(cookie("sid=SECRETVALUE2; HttpOnly"))}
    s, _, _ = run(clock, https_site(home_headers=cookie("sid=SECRETVALUE1; Secure; HttpOnly"),
                                    inner=inner))
    f = CookieConsistencyCheck().evaluate(s)
    dump = repr(f) + json.dumps(s.to_dict(), ensure_ascii=False) + repr(s.baseline_findings)
    assert "SECRETVALUE" not in dump and "sid" in dump               # faqat nom
    assert f.status == Status.MISCONFIGURED


def test_a0_5_fewer_than_two_cookie_pages_is_not_applicable(clock):
    s, _, _ = run(clock, https_site(home_headers=cookie("sid=A; Secure; HttpOnly"),
                                    inner={"/a": page()}))
    f = CookieConsistencyCheck().evaluate(s)
    assert f.status == Status.NOT_APPLICABLE and "1 ta" in f.issues[0]
    s, _, _ = run(clock, https_site(inner={"/a": page()}))
    assert CookieConsistencyCheck().evaluate(s).status == Status.NOT_APPLICABLE


def test_a0_5_no_shared_name_is_not_applicable(clock):
    s, _, _ = run(clock, https_site(home_headers=cookie("a=1; Secure"),
                                    inner={"/x": page(cookie("b=2"))}))
    f = CookieConsistencyCheck().evaluate(s)
    assert f.status == Status.NOT_APPLICABLE and "ikki sahifada uchramaydi" in f.issues[0]


def test_a0_5_uses_core_cookie_check_and_parser(clock, monkeypatch):
    seen, parsed = [], []
    real_run, real_parse = core_headers.CookieCheck.run, core_headers.parse_set_cookie

    def spy(self, evidence):
        seen.append(evidence.header_values("Set-Cookie"))
        return real_run(self, evidence)

    def parse(line):
        parsed.append(line)
        return real_parse(line)

    monkeypatch.setattr(core_headers.CookieCheck, "run", spy)
    monkeypatch.setattr(core_headers, "parse_set_cookie", parse)
    s, _, _ = run(clock, https_site(home_headers=cookie("sid=A; Secure; HttpOnly"),
                                    inner={"/a": page(cookie("sid=B"))}))
    f = CookieConsistencyCheck().evaluate(s)
    assert ["sid=A; Secure; HttpOnly"] in seen and ["sid=B"] in seen     # har satr alohida
    assert "sid=B" in parsed and f.status == Status.MISCONFIGURED
    src = inspect.getsource(core_rules) + inspect.getsource(
        __import__("sergak_active.checks.a0_5", fromlist=["x"]))
    for token in ('split(";")', "attrs.get(", " in attrs", "partition("):
        assert token not in src, token                               # o'z tahlili yo'q


# --- T_cov(page) -----------------------------------------------------------------

def test_t_cov_zero_when_every_variant_matches(clock):
    s, _, _ = run(clock, https_site(inner={"/a": page(), "/b": page()}))
    cov = coverage.for_survey(s)
    assert cov["t_cov_page"] == 0 and cov["E"] == cov["E_act"] > 0
    assert cov["variants"] == 3                                      # 2 ichki + xato sahifa
    assert {k: v["c"] for k, v in cov["c"].items()} == dict.fromkeys(SEVEN, 1.0)


def test_t_cov_positive_when_home_has_control_and_inner_page_lacks_it(clock):
    weak = page(without(GOOD_HEADERS, "Content-Security-Policy", "X-Frame-Options"))
    s, _, _ = run(clock, https_site(inner={"/a": page(), "/login": weak}))
    cov = coverage.for_survey(s)
    assert cov["t_cov_page"] > 0 and cov["E_act"] < cov["E"]
    assert cov["c"]["csp"] == {"c": 0.667, "measured": 3, "consistent": 2}
    assert cov["c"]["xcto"]["c"] == 1.0


def test_t_cov_stronger_inner_page_does_not_change_it(clock):
    s, _, _ = run(clock, https_site(inner={"/a": page(FULL)}))
    cov = coverage.for_survey(s)
    assert cov["t_cov_page"] == 0 and cov["c"]["permissions"]["c"] == 1.0


def test_t_cov_label_and_scope_are_always_page_controls(clock):
    s, _, _ = run(clock, https_site(inner={"/a": page()}))
    for cov in (coverage.for_survey(s), coverage.for_survey(Survey())):
        assert (cov["label"], cov["scope"], cov["profile"]) == (
            "T_cov(page)", "page_controls", "sergak-v2")
    assert coverage.for_survey(Survey())["reason"] == "bosh sahifa o'lchanmadi"


def test_t_cov_e_comes_from_core_scoring(clock, monkeypatch):
    """E va E_act — yadroning score_effectiveness funksiyasidan (nusxa yo'q)."""
    weak = page(without(GOOD_HEADERS, "Content-Security-Policy"))
    s, _, _ = run(clock, https_site(inner={"/a": page(), "/b": weak}))
    calls = []

    def spy(findings, profile):
        calls.append((list(findings), profile))
        return score_effectiveness(findings, profile)

    monkeypatch.setattr(coverage, "score_effectiveness", spy)
    cov = coverage.for_survey(s)
    assert len(calls) == 2 and all(profile is SERGAK_V2 for _, profile in calls)
    assert cov["E"] == score_effectiveness(s.baseline_findings, SERGAK_V2).E
    base, adjusted = ({f.check_id: f for f in fs} for fs, _ in calls)
    assert adjusted["csp"].quality == pytest.approx(base["csp"].quality * 2 / 3)
    assert adjusted["xcto"].quality == base["xcto"].quality          # c = 1: o'zgarmagan
    assert adjusted["csp"].status == base["csp"].status              # faqat quality (replace)
    assert cov["t_cov_page"] == round((cov["E"] - cov["E_act"]) / cov["E"], 2)
    src = inspect.getsource(coverage)
    assert "layer_weights" not in src and "_score_layer" not in src


def test_t_cov_scope_excludes_tls_and_dns_controls(clock):
    """Ko'lam — sahifa nazoratlari: TLS/DNS check'lari v0 dalilida o'lchanmagan va
    yadro ularni maxrajga kiritmaydi."""
    s, _, _ = run(clock, https_site(inner={"/a": page()}))
    by_id = {f.check_id: f.status for f in s.baseline_findings}
    for check_id in ("tls_cert", "tls_protocol", "caa", "dmarc", "spf"):
        assert by_id[check_id] == Status.NOT_MEASURED
    assert set(SERGAK_V2.check_ids) | set(SERGAK_V2.hygiene) <= set(by_id)
    assert all(f.observed == [] for f in s.baseline_findings)        # xom qiymatlar saqlanmaydi
    score = score_effectiveness(s.baseline_findings, SERGAK_V2)
    assert "email" not in score.layers and set(score.not_measured) >= {"tls_cert", "dmarc"}


def test_t_cov_undefined_when_e_is_zero(clock):
    s, _, _ = run(clock, https_site(home_headers=[], inner={"/a": page([])}))
    cov = coverage.for_survey(s)
    assert cov["E"] == 0 and cov["t_cov_page"] is None and "E = 0" in cov["reason"]


def test_control_without_variants_has_c_one():
    base = {i: ["ok", 1.0] for i in SEVEN}
    assert all(v == {"c": 1.0, "measured": 0, "consistent": 0}
               for v in coverage.consistency(base, []).values())
    variant = {**base, "hsts": ["not_measured", 0.0], "csp": ["missing", 0.0]}
    c = coverage.consistency(base, [variant])
    assert c["hsts"] == {"c": 1.0, "measured": 0, "consistent": 0}   # solishtirib bo'lmaydi
    assert c["csp"] == {"c": 0.0, "measured": 1, "consistent": 0}


def test_finding_q_and_c_k_are_two_separate_numbers(clock):
    """Stend holati: 5 ichki sahifa + xato sahifa = 6 variant; /login da CSP va
    clickjacking olib tashlangan. Finding q — SAHIFA bo'yicha (/login da 7 nazoratdan
    5 tasi v0 darajasida), c_k — NAZORAT bo'yicha (6 variantdan 5 tasi mos)."""
    weak = page(without(GOOD_HEADERS, "Content-Security-Policy", "X-Frame-Options"))
    inner = {"/a": page(), "/b": page(), "/login": weak, "/c": page(), "/d": page()}
    s, _, _ = run(clock, https_site(inner=inner))
    f = InnerPageHeadersCheck().evaluate(s)
    cov = coverage.for_survey(s)
    assert f.quality == 0.71                                         # sahifa bo'yicha (5/7)
    assert cov["variants"] == 6
    assert cov["c"]["csp"] == {"c": 0.833, "measured": 6, "consistent": 5}
    assert cov["c"]["clickjacking"]["c"] == 0.833                    # nazorat bo'yicha (5/6)
    assert cov["c"]["xcto"]["c"] == 1.0
    assert f.quality != cov["c"]["csp"]["c"]
    assert 0 < cov["t_cov_page"] < 1 - f.quality                     # birlashtirilmagan


# --- CLI: jadval, --json, uzilish ------------------------------------------------

def cli_scan(routes, **kw):
    import argparse
    from conftest import FakeClock
    from sergak_active import cli
    base = dict(url="https://example.uz", scope="example.uz,www.example.uz", allow_private=False,
                i_understand=True, rate=None, budget=None, timeout=None, json=False)
    site = PathSite(routes)
    code = cli.run_active(argparse.Namespace(**{**base, **kw}), resolver=FakeResolver(ANSWERS),
                          connector=site, clock=FakeClock())
    return code, site


def full_site(**kw):
    """A0.1 uchun www ham javob beradi (apex bilan bir xil sahifa)."""
    routes = https_site(**kw)
    # CLI xato sahifa yo'lini tasodifiy tanlaydi: noma'lum yo'l — xato sahifa javobi
    routes[("https", "example.uz")] = routes[("https", "example.uz", ERROR_PATH)]
    if routes[("https", "example.uz")].status != 404:
        routes[("https", "example.uz")] = page(status=404)
    routes[("https", "www.example.uz")] = page()
    routes[("http", "www.example.uz")] = redirect("https://www.example.uz/")
    return routes


def test_cli_table_shows_family_and_t_cov_with_scope(capsys):
    weak = page(without(GOOD_HEADERS, "Content-Security-Policy", "X-Frame-Options"))
    code, site = cli_scan(full_site(inner={"/a": page(), "/login": weak}))
    out = capsys.readouterr().out
    assert code == 0                                                 # FAIL ham — natija
    assert "aktiv check'lar: a0_1_header_consistency, a0_2_inner_page_headers, " \
           "a0_3_error_page_headers, a0_4_deep_https_redirect, a0_5_cookie_consistency" in out
    assert "PASS  a0.1 header izchilligi: 2 ta variant bir xil (q = 1)" in out
    assert "FAIL  a0.2 ichki sahifalar header'lari (q = 0.71)" in out
    assert "  - /login: zaiflashgan — csp (bosh sahifa: ok → yo'q)" in out
    assert "PASS  a0.3 xato sahifa header'lari (q = 1)" in out
    assert "PASS  a0.4 ichki yo'llarda HTTPS'ga yo'naltirish (q = 1)" in out
    assert "TAALLUQLI EMAS  a0.5 cookie bayroqlari izchilligi" in out
    row = next(l for l in out.splitlines() if "https://example.uz/login" in l and "a0.2" in l)
    assert row.startswith("sahifa") and "200 · q = 0.71 · zaiflashgan: csp, clickjacking" in row
    # T_cov har doim "(page)" ko'lami bilan; c_k — nazorat bo'yicha, alohida qatorda
    t_line = next(l for l in out.splitlines() if l.startswith("T_cov"))
    assert t_line.startswith("T_cov(page) = ") and "ko'lam: faqat sahifa nazoratlari" in t_line
    assert "T_cov =" not in out and "T_cov:" not in out
    assert "c_k (nazorat bo'yicha, 3 ta variant): csp 0.667 (2/3), clickjacking 0.667 (2/3), " \
           "xcto 1 (3/3)" in out
    assert "So'rovlar: 28/150 · TO'LIQ" in out               # 4 + v0 + xato + 2×2 + A1 (2 + 16)


def test_cli_json_has_survey_and_page_controls_coverage(capsys):
    home = GOOD_HEADERS + [("Set-Cookie", "sid=SECRETVALUE1; Secure; HttpOnly")]
    weak = without(GOOD_HEADERS, "Content-Security-Policy") + [("Set-Cookie", "sid=SECRETVALUE2")]
    code, _ = cli_scan(full_site(home_headers=home, inner={"/login": page(weak, b"MAXFIY-TANA")}),
                       json=True)
    out = capsys.readouterr().out
    doc = json.loads(out)
    assert code == 0 and "SECRETVALUE" not in out and "MAXFIY-TANA" not in out
    cov = doc["coverage"]
    assert (cov["label"], cov["scope"]) == ("T_cov(page)", "page_controls")
    assert set(cov) == {"label", "scope", "profile", "E", "E_act", "t_cov_page", "c", "variants",
                        "reason"}
    assert cov["t_cov_page"] > 0 and cov["c"]["csp"] == {"c": 0.5, "measured": 2, "consistent": 1}
    assert set(doc["survey"]) == {"home", "chain", "error", "links", "pages", "http",
                                  "http_skipped", "options", "cors", "verbose_error", "dirs",
                                  "files", "params", "sqli", "redirects", "traversal", "cmdinj"}
    assert doc["survey"]["params"] is None and doc["survey"]["sqli"] is None   # A2 o'chiq
    assert doc["survey"]["redirects"] is None and doc["survey"]["traversal"] is None
    assert doc["survey"]["cmdinj"] is None
    assert doc["a2_findings"] == []
    assert doc["survey"]["home"]["url"] == "https://example.uz/"
    assert doc["survey"]["pages"][0]["cookies"] == [
        {"name": "sid", "result": ["missing", 0.0],
         "issues": ["cookie'larda birorta ham xavfsizlik bayrog'i yo'q"]}]
    by_id = {f["check_id"]: f for f in doc["findings"]}
    assert by_id["a0_2_inner_page_headers"]["quality"] == 0.86       # sahifa bo'yicha (6/7)
    assert by_id["a0_5_cookie_consistency"]["status"] == "misconfigured"
    assert "T" not in doc and "scores" not in doc                    # passiv T bu yerda yo'q


def test_cli_ctrl_c_during_survey_prints_partial_result(capsys):
    routes = full_site(inner={"/a": page(), "/b": KeyboardInterrupt(), "/c": page()})
    code, site = cli_scan(routes, json=True)
    out, err = capsys.readouterr()
    doc = json.loads(out)
    assert code == 130 and "To'xtatildi (Ctrl+C)" in err
    assert (doc["complete"], doc["stop_reason"]) == (False, "interrupted")
    assert [p["url"] for p in doc["survey"]["pages"]] == ["https://example.uz/a"]   # yig'ilgani
    assert all(f["status"] == "not_measured" and "skan uzildi" in f["issues"][0]
               for f in doc["findings"])                             # qisman natija baholanmaydi
    assert doc["coverage"]["t_cov_page"] is None and "skan uzildi" in doc["coverage"]["reason"]
    assert doc["coverage"]["scope"] == "page_controls"
    assert ("https", "example.uz", "/c") not in site.seen()


def test_cli_budget_exhausted_in_survey_returns_4_and_lists_paths(capsys):
    code, site = cli_scan(full_site(inner={f"/p{i}": page() for i in range(5)}), budget=8)
    out, err = capsys.readouterr()
    assert code == 4 and len(site.calls) == 8
    # A1 ham: budjet yetmadi (a1.4 — ota katalog yo'q: taalluqli emas)
    assert out.count("O'LCHANMADI  a1.") == 4 and "TAALLUQLI EMAS  a1.4" in out
    assert "So'rovlar: 8/8 · TO'LIQ EMAS (sabab: budget_exhausted)" in out
    rows = [l for l in out.splitlines() if "a0.2" in l and "https://example.uz/p" in l]
    assert len(rows) == 5 and sum(l.startswith("o'lchanmadi") for l in rows) == 4
    assert "skan TO'LIQ EMAS" in err
