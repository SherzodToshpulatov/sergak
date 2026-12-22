"""A2.1 reflected XSS signali va A2 payload infratuzilmasi (--active-vuln): soxta sayt,
tarmoqsiz. A2 "XSS topdim" demaydi — signal + ishonch darajasi (AD-16). Payload inert."""
import argparse
import inspect
import json
import re

import pytest

from sergak import target as targets
from sergak.checks.base import Phase, Status
from sergak_active import cli, coverage, links, rules, survey as survey_mod
from sergak_active.checks.a2_1 import ReflectedXssCheck
from sergak_active.scope import Scope, ScopeGate
from sergak_active.survey import Survey, collect
from sergak_active.transport import ActiveTransport, RawResponse

from conftest import FakeClock, FakeResolver, GOOD_HEADERS
from test_a0_family import ANSWERS, PathSite, https_site, page, redirect

HTML = [("Content-Type", "text/html; charset=utf-8")]
MARK = "sgk"              # marker prefiksi


def q(call):
    from urllib.parse import parse_qsl, urlsplit
    return dict(parse_qsl(urlsplit(call["target"]).query, keep_blank_values=True))


def marker_in(call):
    """So'rovdagi inert markerni qaytaradi (sgk+8hex) yoki None."""
    for v in q(call).values():
        if rules.is_inert_marker(v):
            return v
    return None


def html(body, status=200, ctype="text/html; charset=utf-8"):
    return RawResponse(status, [("Content-Type", ctype)], body if isinstance(body, bytes)
                       else body.encode())


# Bosh sahifa: uchta parametrli havola (q — matn, lang — atribut; id; cb — JSON endpoint).
HOME_LINKS = (b'<html><body>'
              b'<a href="/search?q=hi&lang=uz">qidiruv</a>'
              b'<a href="/view?id=7">ko\'rish</a>'
              b'<a href="/api?cb=f">api</a>'
              b'<a href="/static.js?v=2">skript</a>'       # statik: sinalmaydi
              b'<a href="/noparam">param yo\'q</a>'
              b'</body></html>')


def vuln_site(endpoints, home=HOME_LINKS, host="example.uz"):
    """https_site + parametrli endpointlar. `endpoints`: {yo'l: fn(qs)->RawResponse}.
    example.uz ildizi — bosh sahifa; noma'lum yo'l — 404 (xato sahifa)."""
    routes = https_site(host=host)
    routes[("https", host, "/")] = html(home, status=200)

    def dispatch(call):
        from urllib.parse import urlsplit
        path = urlsplit(call["target"]).path
        if path == "/":
            return html(home)
        fn = endpoints.get(path)
        if fn is not None:
            return fn(q(call))
        return html(b"<html>topilmadi</html>", status=404)

    routes[("https", host)] = dispatch
    return routes


def run_vuln(clock, endpoints, *, active_vuln=True, scope="example.uz", budget=None, **kw):
    target = targets.parse("https://example.uz")
    gate = ScopeGate(Scope.parse(scope), FakeResolver(ANSWERS), allow_private=True)
    gate.start(target.host)
    site = PathSite(vuln_site(endpoints, **kw))
    transport = ActiveTransport(gate, clock=clock, connector=site, budget=budget or 150)
    s = collect(transport, target, token="0123456789abcdef", active_vuln=active_vuln)
    return s, transport, site


def by_param(probes):
    return {p.parameter: p for p in probes}


# reflection endpointlari
def reflect_text(qs):        # q matn kontekstida, lang atributda
    return html(f'<html><h1>Natija: {qs.get("q","")}</h1>'
                f'<input name="lang" value="{qs.get("lang","")}"></html>')


def reflect_encoded(qs):     # id HTML-kodlangan
    v = qs.get("id", "").replace("<", "&lt;").replace(">", "&gt;")
    return html(f"<html><p>&lt;b&gt;{v}&lt;/b&gt; ko'rsatildi</p></html>")


def reflect_json(qs):        # cb JSON javobda (text/html EMAS)
    return html(json.dumps({"cb": qs.get("cb", "")}), ctype="application/json")


ENDPOINTS = {"/search": reflect_text, "/view": reflect_encoded, "/api": reflect_json}


# --- infratuzilma: --active-vuln opt-in (AD-18) -----------------------------------

def test_a2_off_by_default_a0_a1_still_run(clock):
    s, t, site = run_vuln(clock, ENDPOINTS, active_vuln=False)
    assert s.params is None                                          # A2 yig'ilmagan
    assert s.home.state == "page" and s.files is not None            # A0/A1 ishlagan
    targets_ = [c["target"] for c in site.calls]
    assert not any("sgk" in u for u in targets_)                     # marker yuborilmagan
    # registratsiya bor, lekin CLI bayroqsiz A2 ni yuritmaydi
    assert ReflectedXssCheck().evaluate(s).status == Status.NOT_MEASURED


def test_a2_runs_with_both_flags(clock):
    s, t, site = run_vuln(clock, ENDPOINTS, active_vuln=True)
    assert s.params is not None and len(s.params) == 4              # q, lang, id, cb
    assert any("sgk" in c["target"] for c in site.calls)


def test_cli_without_flag_skips_a2_but_keeps_a0_a1(capsys):
    code, site = cli_scan(ENDPOINTS, active_vuln=False)
    out = capsys.readouterr().out
    assert code == 0
    assert "ZAIFLIKLAR" not in out and "a2.1" not in out
    assert "a2_1_reflected_xss" not in out                          # ro'yxatda ko'rsatilmaydi
    assert "A2 o'chiq: --active-vuln kerak" in out
    assert "NUQSONLAR (A1" in out                                    # A0/A1 ishlaydi
    assert not any("sgk" in c["target"] for c in site.calls)


def test_cli_with_both_flags_runs_a2(capsys):
    code, site = cli_scan(ENDPOINTS, active_vuln=True)
    out, err = capsys.readouterr()
    assert code == 0
    assert "DIQQAT: --active-vuln yoqildi" in err and "inert XSS belgisi" in err
    # D2: barcha A2 oilalari aytiladi va "hech narsa o'zgarmaydi" da'vosi yo'q
    for family in ("SQL", "kechikish", "open redirect", "path traversal", "sleep/timeout"):
        assert family in cli.VULN_WARNING, family
    assert "o'zgartirmaydi" not in cli.VULN_WARNING
    assert "ruxsat berilgan nishonda" in cli.VULN_WARNING
    assert "ZAIFLIKLAR (A2 — signal + ishonch darajasi" in out
    assert "a2_1_reflected_xss" in out                              # ro'yxatda bor


def test_cli_active_vuln_without_consent_does_not_run_anything(capsys):
    """--active-vuln bor, --i-understand yo'q va terminal emas → rozilik yo'q: skan boshlanmaydi
    (A2 ham, A0 ham). Ikki bayroq kerak (AD-18)."""
    site = PathSite(vuln_site(ENDPOINTS))
    code = cli.run_active(cli_args(active_vuln=True, i_understand=False),
                          resolver=FakeResolver(ANSWERS), confirm=lambda: False,
                          connector=site, clock=FakeClock())
    out, err = capsys.readouterr()
    assert code == 3 and "Rozilik berilmadi" in err
    assert site.calls == [] and "DIQQAT: --active-vuln" in err       # ogohlantirish chiqdi


def cli_args(**kw):
    base = dict(url="https://example.uz", scope="example.uz", allow_private=True,
                i_understand=True, rate=None, budget=None, timeout=None, json=False,
                active_vuln=False)
    return argparse.Namespace(**{**base, **kw})


def cli_scan(endpoints, *, json=False, active_vuln=True, budget=None, **site_kw):
    site = PathSite(vuln_site(endpoints, **site_kw))
    code = cli.run_active(cli_args(active_vuln=active_vuln, json=json, budget=budget),
                          resolver=FakeResolver(ANSWERS), connector=site, clock=FakeClock())
    return code, site


# --- marker inert (AD-19) ----------------------------------------------------------

def test_marker_is_inert_not_markup(clock):
    seen = []
    endpoints = {"/search": lambda qs: seen.append(qs) or reflect_text(qs)}
    run_vuln(clock, endpoints)
    markers = [v for qs in seen for v in qs.values() if rules.is_inert_marker(v)]
    assert markers, seen
    for m in markers:
        assert_inert(m)
    # har so'rovda noyob marker
    assert len(set(markers)) == len(markers)


def assert_inert(m):
    """v2 (prereg §4.3): alfanumerik qism + metabelgilar; teg/atribut/skript hosil qilmaydi."""
    token, suffix = m[:rules.MARKER_TOKEN_LEN], m[rules.MARKER_TOKEN_LEN:]
    assert token.startswith("sgk") and token.isalnum() and len(token) == 11
    assert suffix == rules.MARKER_SUFFIX and set(suffix) == set("<>\"'")
    assert not re.search(r"<[A-Za-z/!?]", m)              # teg ochilmaydi
    assert "=" not in m and not any(c.isspace() for c in m)  # atribut hosil qilmaydi
    assert "script" not in m.lower() and "(" not in m      # skript/chaqiruv yo'q


def test_make_marker_matches_inert_pattern():
    for _ in range(50):
        m = rules.make_marker()
        assert rules.is_inert_marker(m)
        assert_inert(m)
    assert not rules.is_inert_marker("sgk<script>alert(1)</script>")
    assert not rules.is_inert_marker('"><img src=x onerror=1>')
    assert not rules.is_inert_marker("sgk0123abcd")        # v1 shakli endi marker emas


# --- v2 kontekst qoidasi (prereg §4.3): hal qiluvchi belgi XOM bo'lishi kerak ------------

M = "sgk0123abcd" + rules.MARKER_SUFFIX
T = M[:rules.MARKER_TOKEN_LEN]


@pytest.mark.parametrize("body, context", [
    # (a) html_text da xom "<" -> yuqori
    (f"<h1>Natija: {M}</h1>", "html_text"),
    # (b) hammasi escape -> signal yo'q
    (f"<h1>{T}&lt;&gt;&quot;&#39;</h1>", "encoded"),
    # (c) FP-1 shakli: "<" escape, yalang ' xom, HTML matnda -> signal yo'q
    (f"include({T}&lt;&gt;&quot;'): Failed opening '{T}&lt;&gt;&quot;'' for x", "encoded"),
    # (d) FP-2 shakli: <title>/<h2> ichida to'liq escape -> signal yo'q
    (f"<title>Error: Unrecognized target URL for redirect: {T}&lt;&gt;&quot;&#39;</title>"
     f"<h2>Unrecognized target URL for redirect: {T}&lt;&gt;&quot;&#39;</h2>", "encoded"),
    # (e) atribut kontekstida mos qo'shtirnoq xom -> signal (past)
    (f'<input name="q" value="{T}&lt;&gt;"&#39;">', "attribute"),
    (f"<input name='q' value='{T}&lt;&gt;&quot;'>", "attribute"),
    # atributda boshqa (mos bo'lmagan) qo'shtirnoq xom -> signal yo'q
    (f'<input name="q" value="{T}&lt;&gt;&quot;\'">', "encoded"),
    # tirnoqsiz atribut: hal qiluvchi ">"
    (f"<input value={T}&lt;>&quot;&#39;>", "attribute"),
    # script bloki: xom tirnoq yoki "<"
    (f"<script>var a = '{T}&lt;&gt;&quot;'';</script>", "script"),
    (f"<script>var a = '{T}&lt;&gt;&quot;&#39;';</script>", "encoded"),
    # html_text da faqat tirnoqlar xom -> hal qiluvchi emas
    (f"<p>{T}&lt;&gt;\"'</p>", "encoded"),
    ("<p>aks yo'q</p>", "none"),
])
def test_v2_context_rule(body, context):
    assert rules.reflection_context(body, M) == context
    assert rules.CONFIDENCE.get(context) == {"html_text": "high", "attribute": "low",
                                            "script": "high"}.get(context)


def test_v2_escaped_reflection_is_no_signal_end_to_end(clock):
    """(b)/(c): escape qiluvchi endpoint — signal yo'q (low ham emas), check OK."""
    def fp1(qs):
        v = qs.get("q", "").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
        return html(f"<html><b>Warning</b>: include({v}): Failed opening '{v}'</html>")
    s, t, _ = run_vuln(clock, {"/search": fp1})
    q_ = by_param(s.params)["q"]
    assert q_.context == "encoded" and q_.confidence is None
    assert ReflectedXssCheck().evaluate(s).status == Status.OK


# --- kontekst va ishonch darajasi --------------------------------------------------

def test_unfiltered_html_text_is_high_confidence(clock):
    s, t, _ = run_vuln(clock, {"/search": reflect_text})
    params = by_param(s.params)
    assert params["q"].context == "html_text" and params["q"].confidence == "high"
    f = ReflectedXssCheck().evaluate(s)
    assert (f.check_id, f.status, f.quality, f.phase, f.cwe) == (
        "a2_1_reflected_xss", Status.MISCONFIGURED, 0.0, Phase.ACTIVE, "CWE-79")
    assert any("ishonch yuqori" in i and "q" in i for i in f.issues)
    assert t.evidence().budget["complete"]


def test_attribute_own_quote_raw_is_low_confidence_per_prereg(clock):
    s, t, _ = run_vuln(clock, {"/search": reflect_text})
    lang = by_param(s.params)["lang"]
    assert lang.context == "attribute" and lang.confidence == "low"
    f = ReflectedXssCheck().evaluate(s)
    assert f.status == Status.MISCONFIGURED
    assert any("lang" in i and "ishonch past" in i for i in f.issues)


def test_encoded_reflection_is_not_a_vulnerability(clock):
    s, t, _ = run_vuln(clock, {"/view": reflect_encoded})
    vid = by_param(s.params)["id"]
    assert vid.context == "encoded" and vid.confidence is None
    # faqat /view -> faqat id; reflection kodlangan -> signal yo'q -> ok
    f = ReflectedXssCheck().evaluate(s)
    assert (f.status, f.quality, f.issues) == (Status.OK, 1.0, [])


def test_json_response_is_not_xss_even_if_reflected(clock):
    s, t, _ = run_vuln(clock, {"/api": reflect_json})
    cb = by_param(s.params)["cb"]
    assert cb.html is False and cb.context == "non_html" and cb.confidence is None
    assert ReflectedXssCheck().evaluate(s).status == Status.OK       # false-positive emas


def test_not_reflected_is_clean(clock):
    s, t, _ = run_vuln(clock, {"/search": lambda qs: html("<html>statik sahifa, aks yo'q</html>")})
    assert all(p.context == "none" and p.confidence is None for p in s.params)
    assert ReflectedXssCheck().evaluate(s).status == Status.OK


def test_high_and_low_together_report_high_overall(clock, capsys):
    s, t, _ = run_vuln(clock, {"/search": reflect_text})
    f = ReflectedXssCheck().evaluate(s)
    assert [i.split(" ")[0] for i in f.issues] == ["q", "lang"]      # ikkalasi
    code, site = cli_scan({"/search": reflect_text})
    out = capsys.readouterr().out
    assert "SIGNAL  a2.1 aks etgan XSS signali [CWE-79] · ishonch yuqori" in out


def test_no_parameters_is_not_applicable(clock):
    """Bosh sahifada parametrli havola yo'q → A2.1 taalluqli emas."""
    s, t, site = run_vuln(clock, {}, home=b'<html><a href="/about">biz</a></html>')
    assert s.params == []
    f = ReflectedXssCheck().evaluate(s)
    assert f.status == Status.NOT_APPLICABLE and "parametr yo'q" in f.issues[0]
    assert not any("sgk" in c["target"] for c in site.calls)


# --- parametr manbasi: faqat mavjud, yangi o'ylab topilmaydi (AD-17) ----------------

def test_only_existing_parameters_from_links_are_tested(clock):
    s, t, site = run_vuln(clock, ENDPOINTS)
    probes = by_param(s.params)
    assert set(probes) == {"q", "lang", "id", "cb"}                 # havolalardagi aynan shular
    # statik .js?v=2 va parametrsiz /about sinalmaydi; yangi nom (debug, admin...) yo'q
    param_calls = [c for c in site.calls if marker_in(c)]
    tested = {(c["target"].split("?")[0]) for c in param_calls}
    assert tested == {"/search", "/view", "/api"}
    for c in param_calls:
        qs = q(c)
        # faqat bitta parametr markerga almashtirilgan, boshqalari asl qiymatida
        marked = [k for k, v in qs.items() if rules.is_inert_marker(v)]
        assert len(marked) == 1
    # /search ikki marta (q, lang), har biri boshqa parametrni o'zgartirmagan
    searches = [q(c) for c in param_calls if c["target"].startswith("/search")]
    assert {tuple(sorted(d)) for d in searches} == {("lang", "q")}
    assert any(d["lang"] == "uz" for d in searches)                 # q sinalganda lang asl


def test_source_is_separate_from_a0_2_which_stays_path_only(clock):
    """extract_parametrized A2 manbai; A0.2 (extract_paths) hamon yo'l-only, query'siz."""
    s, t, site = run_vuln(clock, ENDPOINTS)
    # A0.2 sahifalari query'siz
    assert all("?" not in p.url for p in s.pages)
    assert "extract_parametrized" in inspect.getsource(survey_mod)
    # A0.2 (extract_paths) query'ni olib tashlaydi: parametrli URL'da ham ?-siz yo'l qaytadi
    body = b'<a href="/x?secret=1">x</a>'
    assert links.extract_paths(body, "https://example.uz/", lambda h: True) == [
        "https://example.uz/x"]


def test_parametrized_url_limit(clock):
    many = b"<html>" + b"".join(
        f'<a href="/p{i}?x=1">p</a>'.encode() for i in range(20)) + b"</html>"
    s, t, site = run_vuln(clock, {f"/p{i}": reflect_text for i in range(20)}, home=many)
    assert len({p.url for p in s.params}) == links.MAX_PARAM_URLS == 10


def test_total_probe_cap(clock):
    # 10 URL × 4 parametr = 40 nomzod, lekin jami ≤ 30
    links10 = b"<html>" + b"".join(
        f'<a href="/p{i}?a=1&b=2&c=3&d=4">p</a>'.encode() for i in range(10)) + b"</html>"
    s, t, site = run_vuln(clock, {f"/p{i}": reflect_text for i in range(10)}, home=links10,
                          budget=200)
    assert len(s.params) == survey_mod.MAX_PARAM_PROBES == 30


# --- AD-7: tana va oyna matni saqlanmaydi ------------------------------------------

def test_response_body_and_window_are_never_stored(clock):
    MARKER_SECRET = "MAXFIYMATN7f3a"

    def leaky(qs):
        # javob tanasida reflection ATROFIDA maxfiy matn (oyna)
        return html(f'<html><h1>{MARKER_SECRET} {qs.get("q","")} {MARKER_SECRET}</h1>'
                    f'<!-- parol: {MARKER_SECRET} --></html>')

    s, t, _ = run_vuln(clock, {"/search": leaky})
    f = ReflectedXssCheck().evaluate(s)
    stored = (json.dumps(s.to_dict(), ensure_ascii=False) + repr(s) + repr(f)
              + json.dumps(t.evidence().probes, ensure_ascii=False) + repr(t.probes))
    assert MARKER_SECRET not in stored                              # oyna matni ham yo'q
    # saqlangan maydonlar: aynan shular, tana yo'q
    probe = by_param(s.params)["q"]
    assert set(probe.to_dict()) == {"url", "parameter", "state", "measured", "status", "html",
                                    "context", "confidence", "reason", "probe_ids"}
    assert not [a for a in vars(probe) if a in ("body", "window", "text", "snippet")]
    assert "body" not in json.dumps(t.evidence().probes)            # jurnalda faqat hajm
    assert probe.context == "html_text"                             # kontekst natijasi saqlangan


def test_param_probe_has_no_body_field():
    fields = set(survey_mod.ParamProbe.__dataclass_fields__)
    assert fields == {"url", "parameter", "state", "status", "html", "context", "confidence",
                      "reason", "probe_ids"}
    assert "body" not in inspect.getsource(survey_mod.ParamProbe)


def test_cli_json_and_table_never_leak_body(clock, capsys):
    SECRET = "OYNADAGI9SIR"
    endpoints = {"/search": lambda qs: html(
        f'<p>{SECRET}</p><h1>{qs.get("q","")}</h1><p>{SECRET}</p>')}
    for as_json in (False, True):
        cli_scan(endpoints, json=as_json)
        out, err = capsys.readouterr()
        assert SECRET not in out and SECRET not in err
        if as_json:
            doc = json.loads(out)
            assert SECRET not in json.dumps(doc)
            assert doc["a2_findings"][0]["reflections"][0]["context"] == "html_text"


# --- --json struktura --------------------------------------------------------------

def test_json_a2_findings_are_separate_with_signal_confidence_context(clock, capsys):
    code, site = cli_scan(ENDPOINTS, json=True)
    doc = json.loads(capsys.readouterr().out)
    assert code == 0
    assert list(doc).index("a2_findings") == list(doc).index("a1_findings") + 1
    assert len(doc["findings"]) == 5 and len(doc["a1_findings"]) == 5    # A0/A1 o'zgarmagan
    assert [f["check_id"] for f in doc["a2_findings"]] == [
        "a2_1_reflected_xss", "a2_2_sql_injection", "a2_3_open_redirect", "a2_4_path_traversal",
        "a2_5_command_injection"]
    a2 = doc["a2_findings"][0]
    assert (a2["check_id"], a2["status"], a2["cwe"], a2["phase"], a2["confidence"]) == (
        "a2_1_reflected_xss", "misconfigured", "CWE-79", "active", "high")
    assert [(r["parameter"], r["context"], r["confidence"]) for r in a2["reflections"]] == [
        ("q", "html_text", "high"), ("lang", "attribute", "low")]
    assert all(r["url"].startswith("https://example.uz/search") for r in a2["reflections"])
    assert doc["active_rules_version"] == "active-rules-v6"
    # survey.params ham strukturaviy (tana yo'q)
    assert [(p["parameter"], p["context"]) for p in doc["survey"]["params"]] == [
        ("q", "html_text"), ("lang", "attribute"), ("id", "encoded"), ("cb", "non_html")]
    journal = {p["id"] for p in doc["active"]["probes"]}
    assert all(set(f.get("probe_ids", [])) <= journal for f in doc["a2_findings"])


# --- AD-9: A2 P/E/T va T_cov(page) ga kirmaydi -------------------------------------

def test_a2_findings_do_not_change_coverage(clock, monkeypatch):
    clean, _, _ = run_vuln(clock, {"/search": lambda qs: html("<html>aks yo'q</html>")})
    dirty, _, _ = run_vuln(clock, {"/search": reflect_text})
    assert ReflectedXssCheck().evaluate(clean).status == Status.OK
    assert ReflectedXssCheck().evaluate(dirty).status == Status.MISCONFIGURED
    assert coverage.for_survey(clean) == coverage.for_survey(dirty)  # E, E_act, T_cov(page)

    seen = []
    real = coverage.score_effectiveness
    monkeypatch.setattr(coverage, "score_effectiveness",
                        lambda fs, pr: seen.append(fs) or real(fs, pr))
    coverage.for_survey(dirty)
    assert not {f.check_id for fs in seen for f in fs if f.check_id.startswith("a2_")}
    src = inspect.getsource(coverage)
    assert "params" not in src and "a2_" not in src and "xss" not in src


def test_cli_a2_does_not_touch_a0_findings_or_coverage(capsys):
    cli_scan({"/search": lambda qs: html("<html>toza</html>")}, json=True)
    clean = json.loads(capsys.readouterr().out)
    cli_scan({"/search": reflect_text}, json=True)
    dirty = json.loads(capsys.readouterr().out)
    assert clean["coverage"] == dirty["coverage"]
    strip = lambda fs: [{k: v for k, v in f.items() if k != "observed"} for f in fs]
    assert strip(clean["findings"]) == strip(dirty["findings"])     # A0 o'zgarmagan (token tasodifiy)
    assert clean["a2_findings"][0]["status"] == "ok"
    assert dirty["a2_findings"][0]["status"] == "misconfigured"
    assert "a2" not in json.dumps(clean["coverage"])


# --- budjet -------------------------------------------------------------------------

def test_default_budget_fits_a0_a1_a2():
    """A0 (79) + A2.1 (≤30) = 109 ≤ 150."""
    from sergak_active import transport as tr
    a0_a1 = 4 + (tr.MAX_REDIRECTS + 1) + 1 + 20 * 2 + 2 + 1 + rules.MAX_PARENT_DIRS + \
        rules.MAX_EXPOSED_PATHS
    assert a0_a1 + survey_mod.MAX_PARAM_PROBES == 109 <= tr.DEFAULT_BUDGET


def test_budget_exhaustion_marks_params_not_measured(clock):
    # budjetni A2 boshlanishidan oldin tugatamiz
    s, t, site = run_vuln(clock, ENDPOINTS, budget=6)
    assert t.evidence().budget["complete"] is False
    assert t.evidence().budget["stop_reason"] == "budget_exhausted"
    assert s.params is not None and all(not p.measured for p in s.params)
    assert all("budget_exhausted" in p.reason for p in s.params)
    f = ReflectedXssCheck().evaluate(s)
    assert f.status == Status.NOT_MEASURED and "o'lchanmadi" in f.issues[0]
    assert f.probe_ids and set(f.probe_ids) <= {p["id"] for p in t.probes}
    unsent = [p for p in t.probes if not p["sent"] and "sgk" in p["url"]]
    assert unsent and {p["outcome"] for p in unsent} == {"budget_exhausted"}   # jim kesilmagan


def test_partial_a2_measurement_still_reports_signal(clock):
    # A2 dan oldingi so'rovlar sonini aniqlab, +1 budjet beramiz: faqat q o'lchanadi
    full, ft, _ = run_vuln(clock, {"/search": reflect_text})
    before = next(i for i, p in enumerate(ft.probes) if "sgk" in p["url"])
    s, t, site = run_vuln(FakeClock(), {"/search": reflect_text}, budget=before + 1)
    measured = [p for p in s.params if p.measured]
    assert len(measured) == 1 and measured[0].confidence == "high"   # q o'lchandi
    assert all(not p.measured for p in s.params[1:])                 # qolgani budjetdan keyin
    f = ReflectedXssCheck().evaluate(s)
    assert f.status == Status.MISCONFIGURED and not t.evidence().budget["complete"]


# --- saqlangan dalildan baholanmaydi ----------------------------------------------

def test_run_without_transport_is_unmeasured():
    from sergak.evidence import Evidence
    f = ReflectedXssCheck().run(Evidence("https://example.uz/", "https://example.uz/", 200, []))
    assert f.status == Status.NOT_MEASURED and f.phase is Phase.ACTIVE
    assert ReflectedXssCheck().evaluate(Survey()).status == Status.NOT_MEASURED   # A2 o'chiq/bo'sh


# --- 127.0.0.1 stend: haqiqiy soket, marker simdan o'tadi --------------------------

def test_a2_over_a_real_socket_is_inert_and_detects_context(monkeypatch, capsys):
    import http.server
    import socketserver
    import threading
    from urllib.parse import parse_qsl, urlsplit

    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_GET(self):
            parts = urlsplit(self.path)
            qs = dict(parse_qsl(parts.query, keep_blank_values=True))
            seen.append((self.command, parts.path, parts.query))
            if parts.path == "/":
                body = (b'<html><a href="/s?q=hi&lang=uz">s</a>'
                        b'<a href="/j?cb=f">j</a></html>')
                ct = "text/html"
            elif parts.path == "/s":
                body = (f'<h1>{qs.get("q","")}</h1>'
                        f'<input value="{qs.get("lang","")}">').encode()
                ct = "text/html"
            elif parts.path == "/j":
                body = json.dumps({"cb": qs.get("cb", "")}).encode()
                ct = "application/json"
            else:
                body, ct = b"<html>404</html>", "text/html"
            self.send_response(200 if parts.path in ("/", "/s", "/j") else 404)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            seen.append(("POST", self.path, ""))
            self.send_error(405)

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    monkeypatch.setattr(cli, "system_resolver", lambda host: ["127.0.0.1"])
    port = srv.server_address[1]
    try:
        from sergak.cli import main
        code = main(["active", f"http://example.uz:{port}", "--scope", "example.uz",
                     "--allow-private", "--i-understand", "--active-vuln", "--rate", "5", "--json"])
        out, err = capsys.readouterr()
    finally:
        srv.shutdown()
        srv.server_close()
    doc = json.loads(out)
    assert code == 0
    # marker haqiqatan simdan query parametr sifatida o'tdi (URL-kodlangan), INERT
    param_hits = [(p, q) for m, p, q in seen if "sgk" in q]
    assert param_hits and all("<" not in q and ">" not in q for _, q in param_hits)
    markers = [v for _, q in param_hits for k, v in parse_qsl(q) if rules.is_inert_marker(v)]
    assert markers
    for m in markers:
        assert_inert(m)
    assert "POST" not in {m for m, *_ in seen}                       # faqat GET
    # q -> html matn (yuqori), lang -> atribut (past), cb -> JSON (signal yo'q)
    ctx = {p["parameter"]: (p["context"], p["confidence"]) for p in doc["survey"]["params"]}
    assert ctx["q"] == ("html_text", "high") and ctx["lang"] == ("attribute", "low")
    assert ctx["cb"] == ("non_html", None)
    xss = next(f for f in doc["a2_findings"] if f["check_id"] == "a2_1_reflected_xss")
    assert xss["status"] == "misconfigured" and xss["confidence"] == "high"
