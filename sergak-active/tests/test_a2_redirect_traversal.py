"""A2.3 open redirect + A2.4 path traversal: deterministik, mock yoki 127.0.0.1.
A2 "topdim" demaydi — signal + ishonch (AD-16). XAVFSIZLIK: probe domenga so'rov yo'q;
fayl mazmuni saqlanmaydi; faqat o'qish payloadlari."""
import inspect
import json

import pytest

from sergak import target as targets
from sergak.checks.base import Phase, Status
from sergak_active import cli, coverage, rules, survey as survey_mod
from sergak_active.checks.a2_3 import OpenRedirectCheck
from sergak_active.checks.a2_4 import PathTraversalCheck
from sergak_active.scope import Scope, ScopeGate
from sergak_active.survey import Survey, collect
from sergak_active.transport import ActiveTransport, RawResponse

from conftest import FakeClock, FakeResolver, GOOD_HEADERS
from test_a0_family import ANSWERS, PathSite, https_site
from test_a2 import cli_args

HTML = [("Content-Type", "text/html")]
PROBE = rules.OPEN_REDIRECT_PROBE_HOST       # sgk-probe.invalid


def html(body, status=200, headers=None):
    return RawResponse(status, list(headers or HTML), body if isinstance(body, bytes)
                       else body.encode())


def redirect(location, status=302):
    return RawResponse(status, [("Location", location)], b"")


def links(*hrefs):
    return (b"<html>" + b"".join(f'<a href="{h}">x</a>'.encode() for h in hrefs)
            + b"</html>")


def site(handlers, clock, home_links, host="example.uz", guard_probe=True):
    routes = https_site(host=host)
    routes[("https", host, "/")] = html(links(*home_links))

    def dispatch(call):
        from urllib.parse import parse_qsl, urlsplit
        if guard_probe and PROBE in call["host"]:
            raise AssertionError("probe domenga SO'ROV yuborildi!")
        parts = urlsplit(call["target"])
        if parts.path == "/":
            return html(links(*home_links))
        fn = handlers.get(parts.path)
        if fn is None:
            return html(b"<html>404</html>", status=404)
        qs = parse_qsl(parts.query, keep_blank_values=True)
        return fn(qs[0][1] if qs else "", clock)

    routes[("https", host)] = dispatch
    return routes


def run(clock, handlers, home_links, *, budget=None, guard_probe=True, **kw):
    target = targets.parse("https://example.uz")
    gate = ScopeGate(Scope.parse("example.uz"), FakeResolver(ANSWERS), allow_private=True)
    gate.start(target.host)
    s = PathSite(site(handlers, clock, home_links, guard_probe=guard_probe))
    transport = ActiveTransport(gate, clock=clock, connector=s, budget=budget or 200, **kw)
    survey = collect(transport, target, token="0123456789abcdef", active_vuln=True)
    return survey, transport, s


def by_param(probes):
    return {p.parameter: p for p in probes}


# =================== A2.3 open redirect ===================

def h_location(value, clock):        # Location probe domenga -> yuqori
    if PROBE in value:
        return redirect(value)
    return redirect("/home")


def h_meta(value, clock):            # meta-refresh probe domenga -> o'rta
    if PROBE in value:
        return html(f'<html><meta http-equiv="refresh" content="0;url={value}"></html>')
    return html(b"<html>ok</html>")


def h_own(value, clock):             # o'z domeniga -> signal yo'q
    return redirect("/dashboard")


def h_ignored(value, clock):         # parametr e'tiborsiz -> signal yo'q
    return html(b"<html>asl sahifa</html>")


def test_location_to_probe_is_high_confidence(clock):
    s, t, _ = run(clock, {"/go": h_location}, ["/go?next=/x"])
    p = by_param(s.redirects)["next"]
    assert p.mechanism == "location" and p.confidence == "high"
    f = OpenRedirectCheck().evaluate(s)
    assert (f.check_id, f.status, f.quality, f.phase, f.cwe) == (
        "a2_3_open_redirect", Status.MISCONFIGURED, 0.0, Phase.ACTIVE, "CWE-601")
    assert "server-tomon" in f.issues[0] and "ishonch yuqori" in f.issues[0]


def test_location_high_stops_after_first_probe(clock):
    s, t, site_ = run(clock, {"/go": h_location}, ["/go?next=/x"])
    # Location birinchi (absolyut) probe da tasdiqlandi -> protokol-nisbiy yuborilmagan
    probe_calls = [c for c in site_.calls if PROBE in c["target"]]
    assert len(probe_calls) == 1                             # faqat absolyut; // yuborilmagan
    assert "https%3A%2F%2Fsgk-probe.invalid" in probe_calls[0]["target"] \
        or "https://sgk-probe.invalid" in probe_calls[0]["target"]


def test_meta_refresh_to_probe_is_medium_confidence(clock):
    s, t, _ = run(clock, {"/m": h_meta}, ["/m?url=/x"])
    p = by_param(s.redirects)["url"]
    assert p.mechanism == "meta_js" and p.confidence == "medium"
    f = OpenRedirectCheck().evaluate(s)
    assert f.status == Status.MISCONFIGURED and "klient-tomon" in f.issues[0] and "o'rta" in f.issues[0]


def test_js_redirect_to_probe_is_medium(clock):
    def h_js(value, clock):
        if PROBE in value:
            return html(f'<script>window.location.href="{value}"</script>'.encode())
        return html(b"ok")
    s, t, _ = run(clock, {"/j": h_js}, ["/j?redirect=/x"])
    assert by_param(s.redirects)["redirect"].confidence == "medium"


def test_own_domain_redirect_is_not_a_signal(clock):
    s, t, _ = run(clock, {"/s": h_own}, ["/s?next=/x"])
    p = by_param(s.redirects)["next"]
    assert p.confidence is None and p.mechanism is None
    assert OpenRedirectCheck().evaluate(s).status == Status.OK


def test_ignored_parameter_is_not_a_signal(clock):
    s, t, _ = run(clock, {"/i": h_ignored}, ["/i?url=/x"])
    assert by_param(s.redirects)["url"].confidence is None
    assert OpenRedirectCheck().evaluate(s).status == Status.OK


def test_probe_domain_is_never_requested(clock):
    """XAVFSIZLIK: probe domen MAVJUD EMAS — redirect ergashilmaydi, unga so'rov yo'q."""
    s, t, site_ = run(clock, {"/go": h_location, "/m": h_meta},
                      ["/go?next=/x", "/m?url=/y"])          # guard_probe=True: so'rov -> AssertionError
    assert all(PROBE not in c["host"] for c in site_.calls)
    # probe qiymati faqat o'z-domen so'rovida parametr sifatida ketdi
    assert all(c["host"] == "example.uz" for c in site_.calls)
    # transport jurnalida ham probe domeniga ulanish yo'q
    assert all(PROBE not in (p.get("host") or "") for p in t.probes)


def test_redirect_candidate_selection(clock):
    """Faqat nomzod nom yoki URL-shaklli qiymat sinaladi; oddiy parametr emas."""
    home = ["/a?next=/x", "/b?q=salom", "/c?back=https://ext.uz", "/d?page=about"]
    handlers = {"/a": h_own, "/b": h_own, "/c": h_own, "/d": h_own}
    s, t, _ = run(clock, handlers, home)
    tested = {p.parameter for p in s.redirects}
    assert "next" in tested                                  # nomzod nom
    assert "back" in tested                                  # qiymati https:// -> URL shakli
    assert "q" not in tested                                 # oddiy qiymat
    # page=about: 'page' REDIRECT_PARAMS da emas, 'about' URL emas -> sinalmaydi
    assert "page" not in tested


def test_no_redirect_params_is_not_applicable(clock):
    s, t, _ = run(clock, {"/x": h_own}, ["/x?q=1"])
    assert s.redirects == []
    f = OpenRedirectCheck().evaluate(s)
    assert f.status == Status.NOT_APPLICABLE and "redirect-nomzod parametr yo'q" in f.issues[0]


# =================== A2.4 path traversal ===================

PASSWD = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = b"; for 16-bit app support\n[fonts]\n[extensions]\n"


def h_passwd(value, clock):          # Linux traversal -> passwd imzosi
    if "etc/passwd" in value or "etc%2fpasswd" in value.lower():
        return html(PASSWD)
    return html(b"<html>hujjat</html>")


def h_winini(value, clock):          # Windows traversal -> win.ini imzosi
    if "win.ini" in value.lower():
        return html(WININI)
    return html(b"<html>sahifa</html>")


def h_nested(value, clock):          # faqat ....// bypass ishlaydi
    if value.startswith("....//"):
        return html(PASSWD)
    return html(b"<html>bloklandi</html>", status=200)


def h_reflect(value, clock):         # payloadni matn sifatida aks ettiradi (fayl o'qimaydi)
    return html(f"<html>So'ralgan fayl: {value}</html>".encode())


def h_404(value, clock):
    return html(b"<html>topilmadi</html>", status=404)


def test_passwd_signature_is_high_confidence(clock):
    s, t, _ = run(clock, {"/r": h_passwd}, ["/r?file=a.txt"])
    p = by_param(s.traversal)["file"]
    assert p.matched and p.signature == "passwd" and p.confidence == "high"
    f = PathTraversalCheck().evaluate(s)
    assert (f.check_id, f.status, f.quality, f.phase, f.cwe) == (
        "a2_4_path_traversal", Status.MISCONFIGURED, 0.0, Phase.ACTIVE, "CWE-22")
    assert "/etc/passwd" in f.issues[0] and "Fayl mazmuni saqlanmadi" in f.issues[0]


def test_win_ini_signature_is_high(clock):
    s, t, _ = run(clock, {"/r": h_winini}, ["/r?file=a.txt"])
    p = by_param(s.traversal)["file"]
    assert p.matched and p.signature == "win_ini"
    assert PathTraversalCheck().evaluate(s).status == Status.MISCONFIGURED


def test_nested_bypass_payload_finds_it(clock):
    s, t, site_ = run(clock, {"/r": h_nested}, ["/r?file=a.txt"])
    p = by_param(s.traversal)["file"]
    assert p.matched and p.signature == "passwd"
    # oddiy ../ ishlamadi, ....// bypass topdi: bir nechta payload yuborilgan
    payloads = [c["target"] for c in site_.calls if "/r" in c["target"]]
    from urllib.parse import unquote
    assert any("....//" in unquote(pl) for pl in payloads)   # nested bypass yuborilgan


def test_no_signature_is_not_a_signal(clock):
    s, t, _ = run(clock, {"/r": lambda v, c: html(b"<html>oddiy hujjat</html>")}, ["/r?file=a.txt"])
    assert not by_param(s.traversal)["file"].matched
    assert PathTraversalCheck().evaluate(s).status == Status.OK


def test_404_is_not_a_signal(clock):
    s, t, _ = run(clock, {"/r": h_404}, ["/r?file=a.txt"])
    assert not by_param(s.traversal)["file"].matched
    assert PathTraversalCheck().evaluate(s).status == Status.OK


def test_reflected_payload_without_file_read_is_not_a_signal(clock):
    """Sayt payloadni matn sifatida aks ettiradi, lekin fayl o'qimaydi -> imzo yo'q."""
    s, t, _ = run(clock, {"/r": h_reflect}, ["/r?file=a.txt"])
    p = by_param(s.traversal)["file"]
    assert not p.matched and p.signature is None
    assert PathTraversalCheck().evaluate(s).status == Status.OK


def test_traversal_candidate_selection(clock):
    home = ["/a?file=x.txt", "/b?q=salom", "/c?path=/var/log", "/d?page=about"]
    handlers = {k: (lambda v, c: html(b"ok")) for k in ("/a", "/b", "/c", "/d")}
    s, t, _ = run(clock, handlers, home)
    tested = {p.parameter for p in s.traversal}
    assert "file" in tested and "path" in tested             # nomzod nom
    assert "q" not in tested                                 # oddiy qiymat
    # page=about: 'page' FILE_PARAMS da BOR -> sinaladi (nom bo'yicha)
    assert "page" in tested
    # lekin 'about' qiymati looks_like_path EMAS (nuance): page faqat nom bo'yicha kirgan
    assert not rules.looks_like_path("about")


# =================== XAVFSIZLIK: tana saqlanmaydi, faqat o'qish ===================

def test_file_content_is_never_stored(clock):
    SECRET = b"MAXFIY_PAROL_root:x:0:0:root:/root:/bin/bash\nsir=QWERTY123"

    def h_leak(value, c):
        if "etc/passwd" in value or "etc%2fpasswd" in value.lower():
            return html(SECRET)
        return html(b"ok")

    s, t, _ = run(clock, {"/r": h_leak}, ["/r?file=a.txt"])
    f = PathTraversalCheck().evaluate(s)
    stored = (json.dumps(s.to_dict(), ensure_ascii=False) + repr(s) + repr(f)
              + json.dumps(t.evidence().probes, ensure_ascii=False) + repr(t.probes))
    assert "QWERTY123" not in stored and "MAXFIY_PAROL" not in stored   # fayl mazmuni yo'q
    p = by_param(s.traversal)["file"]
    assert set(p.to_dict()) == {"url", "parameter", "state", "measured", "status", "matched",
                                "signature", "confidence", "reason", "probe_ids"}
    assert p.matched and p.signature == "passwd"            # faqat imzo natijasi
    assert "body" not in json.dumps(t.evidence().probes)


def test_traversal_probe_has_no_body_field():
    assert "body" not in inspect.getsource(survey_mod.TraversalProbe)
    fields = set(survey_mod.TraversalProbe.__dataclass_fields__)
    assert fields == {"url", "parameter", "state", "status", "matched", "signature",
                      "confidence", "reason", "probe_ids"}


def test_traversal_payloads_are_read_only_no_write_tokens():
    """Payloadlar faqat O'QISH: yozish/o'chirish/exec belgilari yo'q."""
    for name, payload in rules.TRAVERSAL_PAYLOADS:
        for tok in rules.FORBIDDEN_WRITE_TOKENS:
            assert tok not in payload, (payload, tok)
        # faqat passwd/win.ini o'qiladi
        assert "passwd" in payload or "win.ini" in payload
    # o'zgartiruvchi SQL/komanda kalit so'zlari ham yo'q
    joined = " ".join(p for _, p in rules.TRAVERSAL_PAYLOADS).upper()
    for kw in ("DROP", "DELETE", "INSERT", "UPDATE", "RM ", "MV ", "CHMOD"):
        assert kw not in joined


def _depth(name, payload):
    unit = {"linux": "../", "linux_encoded": "%2e%2e%2f", "windows": "..\\",
            "nested_bypass": "....//"}[name]
    return payload.lower().count(unit)


def test_v2_traversal_payload_set_depth_8_and_one_absolute():
    """v2 prereg §4.4: nisbiy variantlar chuqurligi 8 (eski 4 yo'q), bitta absolyut yo'l,
    kodlash/aylanib o'tish variantlari saqlangan."""
    names = [n for n, _ in rules.TRAVERSAL_PAYLOADS]
    assert names == ["linux", "linux_encoded", "windows", "nested_bypass", "linux_absolute"]
    assert rules.TRAVERSAL_DEPTH == 8
    for name, payload in rules.TRAVERSAL_PAYLOADS[:4]:
        assert _depth(name, payload) == 8, (name, payload)
    absolute = [p for n, p in rules.TRAVERSAL_PAYLOADS if n == "linux_absolute"]
    assert len(absolute) == 1 and absolute[0].startswith("/") and ".." not in absolute[0]
    assert not any(n != "linux_absolute" and _depth(n, p) == 4 for n, p in rules.TRAVERSAL_PAYLOADS)


def test_v2_traversal_sends_five_replacing_requests_without_signature(clock):
    """Imzo bo'lmasa — prereg'dagi 5 so'rov; payload asl qiymatni ALMASHTIRADI
    (survey.py: set_param(url, parameter, payload))."""
    from urllib.parse import parse_qsl, urlsplit
    s, t, site_ = run(clock, {"/r": lambda v, c: html(b"<html>oddiy hujjat</html>")},
                      ["/r?file=a.txt"])
    probe = by_param(s.traversal)["file"]
    journal = {e["id"]: e for e in t.evidence().probes}
    sent = [dict(parse_qsl(urlsplit(journal[i]["url"]).query))["file"] for i in probe.probe_ids]
    assert sent == [p for _, p in rules.TRAVERSAL_PAYLOADS]          # 5 ta, tartibda, almashtirilgan
    assert not probe.matched


def test_v2_traversal_reaches_root_from_depth_five_and_by_absolute_path(clock):
    """Ildizgacha 5 daraja kerak bo'lgan katalog (v1 FN-1 shakli) chuqurlik 8 bilan,
    faqat absolyut yo'lni qabul qiladigan ilova absolyut variant bilan topiladi."""
    def needs_five(value, clock):
        ok = value.count("../") >= 5 and value.endswith("etc/passwd")
        return html(PASSWD if ok else b"<html>Warning: failed to open stream</html>")

    def absolute_only(value, clock):
        return html(PASSWD if value == "/etc/passwd" else b"<html>not found</html>")

    for handler, sig_variant in ((needs_five, "linux"), (absolute_only, "linux_absolute")):
        s, t, site_ = run(clock, {"/r": handler}, ["/r?page=include.php"])
        p = by_param(s.traversal)["page"]
        assert p.matched and p.signature == "passwd" and p.confidence == "high", sig_variant


def test_redirect_probe_has_no_body_field():
    assert "body" not in inspect.getsource(survey_mod.RedirectProbe)
    fields = set(survey_mod.RedirectProbe.__dataclass_fields__)
    assert fields == {"url", "parameter", "state", "status", "mechanism", "confidence",
                      "reason", "probe_ids"}


# =================== AD-9: coverage ga kirmaydi ===================

def test_a2_3_a2_4_do_not_change_coverage(clock, monkeypatch):
    clean, _, _ = run(FakeClock(), {"/r": lambda v, c: html(b"ok"), "/s": h_own},
                      ["/r?file=a.txt", "/s?next=/x"])
    dirty, _, _ = run(FakeClock(), {"/r": h_passwd, "/go": h_location},
                      ["/r?file=a.txt", "/go?next=/x"])
    assert OpenRedirectCheck().evaluate(dirty).status == Status.MISCONFIGURED
    assert PathTraversalCheck().evaluate(dirty).status == Status.MISCONFIGURED
    assert coverage.for_survey(clean) == coverage.for_survey(dirty)
    seen = []
    real = coverage.score_effectiveness
    monkeypatch.setattr(coverage, "score_effectiveness",
                        lambda fs, pr: seen.append(fs) or real(fs, pr))
    coverage.for_survey(dirty)
    assert not {f.check_id for fs in seen for f in fs if f.check_id.startswith("a2_")}
    src = inspect.getsource(coverage)
    assert "redirect" not in src and "traversal" not in src


# =================== budjet ===================

def test_budget_exhaustion_marks_not_measured(clock):
    s, t, _ = run(clock, {"/go": h_location, "/r": h_passwd},
                  ["/go?next=/x", "/r?file=a.txt"], budget=6)
    assert t.evidence().budget["complete"] is False
    assert s.redirects is not None and all(not p.measured for p in s.redirects)
    assert all(not p.measured for p in s.traversal)
    assert OpenRedirectCheck().evaluate(s).status == Status.NOT_MEASURED
    assert PathTraversalCheck().evaluate(s).status == Status.NOT_MEASURED


def test_default_budget_fits_a_small_scan():
    from sergak_active import transport as tr
    a0 = 4 + (tr.MAX_REDIRECTS + 1) + 1 + 20 * 2 + 2 + 1 + rules.MAX_PARENT_DIRS + \
        rules.MAX_EXPOSED_PATHS
    a2 = 1 + 2 + rules.TIME_BASELINE_REQUESTS + 9 + 2 + len(rules.TRAVERSAL_PAYLOADS)
    assert a0 + a2 <= tr.DEFAULT_BUDGET      # bitta shubhali parametr barcha A2 check'da


# =================== CLI ===================

def cli_run(handlers, clock, home_links, *, json=False, budget=None):
    s = PathSite(site(handlers, clock, home_links))
    code = cli.run_active(cli_args(active_vuln=True, json=json, budget=budget),
                          resolver=FakeResolver(ANSWERS), connector=s, clock=clock)
    return code, s


def test_cli_table_shows_a2_3_a2_4(clock, capsys):
    code, _ = cli_run({"/go": h_location, "/r": h_passwd}, clock,
                      ["/go?next=/x", "/r?file=a.txt"])
    out = capsys.readouterr().out
    assert code == 0
    assert "SIGNAL  a2.3 open redirect signali [CWE-601] · ishonch yuqori" in out
    assert "SIGNAL  a2.4 path traversal signali [CWE-22] · ishonch yuqori" in out
    assert "server-tomon" in out and "/etc/passwd" in out


def test_cli_json_a2_3_a2_4(clock, capsys):
    code, _ = cli_run({"/go": h_location, "/r": h_passwd}, clock,
                      ["/go?next=/x", "/r?file=a.txt"], json=True)
    doc = json.loads(capsys.readouterr().out)
    assert code == 0
    red = next(f for f in doc["a2_findings"] if f["check_id"] == "a2_3_open_redirect")
    trav = next(f for f in doc["a2_findings"] if f["check_id"] == "a2_4_path_traversal")
    assert (red["status"], red["cwe"], red["confidence"]) == ("misconfigured", "CWE-601", "high")
    assert red["redirects"][0]["mechanism"] == "location"
    assert (trav["status"], trav["cwe"], trav["confidence"]) == ("misconfigured", "CWE-22", "high")
    assert trav["traversals"][0]["signature"] == "passwd"
    assert doc["active_rules_version"] == "active-rules-v6-dev"
    assert "a2" not in json.dumps(doc["coverage"])
    journal = {p["id"] for p in doc["active"]["probes"]}
    assert all(set(f.get("probe_ids", [])) <= journal for f in doc["a2_findings"])


def test_run_without_transport_is_unmeasured():
    from sergak.evidence import Evidence
    ev = Evidence("https://example.uz/", "https://example.uz/", 200, [])
    for check in (OpenRedirectCheck, PathTraversalCheck):
        assert check().run(ev).status == Status.NOT_MEASURED
        assert check().evaluate(Survey()).status == Status.NOT_MEASURED


# =================== 127.0.0.1 stend: haqiqiy soket ===================

def test_a2_3_a2_4_over_a_real_socket(monkeypatch, capsys):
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
            seen.append((parts.path, self.headers.get("Host", "")))
            qs = dict(parse_qsl(parts.query, keep_blank_values=True))
            if parts.path == "/":
                body, st, hdrs = links("/go?next=/x", "/read?file=a.txt"), 200, []
            elif parts.path == "/go" and PROBE in qs.get("next", ""):
                body, st, hdrs = b"", 302, [("Location", qs["next"])]      # open redirect
            elif parts.path == "/read" and ("etc/passwd" in qs.get("file", "")
                                            or "etc%2fpasswd" in qs.get("file", "").lower()):
                body, st, hdrs = b"root:x:0:0:root:/root:/bin/bash\n", 200, []
            else:
                body, st, hdrs = b"<html>ok</html>", 200, []
            self.send_response(st)
            for k, v in hdrs:
                self.send_header(k, v)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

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
        out, _ = capsys.readouterr()
    finally:
        srv.shutdown()
        srv.server_close()
    doc = json.loads(out)
    assert code == 0
    red = next(f for f in doc["a2_findings"] if f["check_id"] == "a2_3_open_redirect")
    trav = next(f for f in doc["a2_findings"] if f["check_id"] == "a2_4_path_traversal")
    assert red["status"] == "misconfigured" and red["redirects"][0]["mechanism"] == "location"
    assert trav["status"] == "misconfigured" and trav["traversals"][0]["signature"] == "passwd"
    # XAVFSIZLIK: probe domen (sgk-probe.invalid) ga HECH QACHON ulanilmagan
    assert all(host.split(":")[0] in ("example.uz", "") for _, host in seen)
    assert "body" not in json.dumps(doc["active"]["probes"])        # fayl mazmuni jurnalda yo'q
    assert "root:x:0:0" not in out                                  # passwd mazmuni chiqmagan
