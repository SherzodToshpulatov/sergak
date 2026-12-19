"""D5: A2 probe'i faqat REJALASHTIRILGAN bosqichlarning hammasi o'lchanganda "o'lchangan".

Probe darajasi (survey.settle): signal yo'q va biror rejadagi so'rov o'lchanmagan ->
not_measured (sabab D6 formatida). O'lchangan javobdan topilgan signal keyingi
o'lchanmagan so'rov tufayli bekor qilinmaydi. Ataylab o'tkazib yuborilgan bosqich
(shubhasiz parametrda SQLi time) rejada yo'q — probe to'liq o'lchangan.

Check darajasi (A2.1–A2.5 bir xil ustuvorlik):
  1) biror parametrda signal          -> misconfigured (boshqalari not_measured bo'lsa ham);
  2) signal yo'q, biror not_measured  -> NOT_MEASURED;
  3) hammasi to'liq o'lchangan, signal yo'q -> ok."""
import pytest

from sergak.checks.base import Status
from sergak_active.checks.a2_1 import ReflectedXssCheck
from sergak_active.checks.a2_2 import SqlInjectionCheck
from sergak_active.checks.a2_3 import OpenRedirectCheck
from sergak_active.checks.a2_4 import PathTraversalCheck
from sergak_active.checks.a2_5 import CommandInjectionCheck
from sergak_active.survey import (CmdInjProbe, ParamProbe, RedirectProbe, SqliProbe,
                                  TraversalProbe, http_label)

from test_a2_cmdinj import h_safe, run as run_cmd
from test_a2_redirect_traversal import PROBE, h_meta, h_own, html as rt_html, run as run_rt
from test_a2_reasons import _timeout, failing
from test_a2_sqli import h_boolean, h_clean, run_sqli

RESPONSE = "response"


def responses_of(probe, transport):
    by_id = {e["id"]: e for e in transport.probes}
    return [by_id[i]["outcome"] for i in probe.probe_ids]


# --- discrepancies.md D5 ning ikki ssenariysi (regressiya) ------------------------------

def test_d5_sqli_boolean_handler_budget_24_is_not_measured(clock):
    """D5 (asl): h_boolean, budget 24 — probe birinchi so'rovlardan keyin 'o'lchangan',
    boolean bosqichi budjet tufayli to'liq emas edi, natija 'ok' chiqardi."""
    s, t, _ = run_sqli(clock, {"/s": h_boolean}, budget=24)
    p = s.sqli[0]
    assert RESPONSE in responses_of(p, t)                       # qisman o'lchangan
    assert not p.measured and not p.methods and p.confidence is None
    assert p.reason.startswith("budget_exhausted:")
    f = SqlInjectionCheck().evaluate(s)
    assert f.status == Status.NOT_MEASURED
    assert "to'liq o'lchanmadi" in f.issues[0]


def test_d5_cmdinj_safe_handler_budget_36_is_not_measured(clock):
    """D5 (asl): h_safe, budget 36 — baseline o'lchangan, payload yuborilmagan, natija
    'ok' va observed 'HTTP None: kechikish yo'q' edi."""
    s, t, _ = run_cmd(clock, {"/ping": h_safe}, ["/ping?host=1.1.1.1"], budget=36)
    p = s.cmdinj[0]
    assert RESPONSE in responses_of(p, t)                       # baseline o'lchangan
    assert not p.measured and p.reason.startswith("budget_exhausted:")
    f = CommandInjectionCheck().evaluate(s)
    assert f.status == Status.NOT_MEASURED
    assert not any("None" in o for o in f.observed)            # "HTTP None" yo'q
    assert any("o'lchanmadi: budget_exhausted" in o for o in f.observed)


# --- to'liq o'lchangan -> ok ------------------------------------------------------------

def test_sqli_not_suspicious_skips_time_and_is_fully_measured(clock):
    """Error ham, boolean ham signal bermadi -> time bosqichi ATAYLAB o'tkazib yuboriladi.
    Bu to'liq o'lchov: ok, not_measured emas."""
    s, t, site = run_sqli(clock, {"/p": h_clean})
    p = s.sqli[0]
    assert not p.suspicious and not p.methods
    assert not any(k in c["target"] for c in site.calls
                   for k in ("SLEEP", "pg_sleep", "WAITFOR"))  # time yuborilmagan
    assert p.measured and p.reason is None
    assert t.complete
    assert SqlInjectionCheck().evaluate(s).status == Status.OK


def test_cmdinj_fully_measured_clean_is_ok(clock):
    s, _, _ = run_cmd(clock, {"/ping": h_safe}, ["/ping?host=1.1.1.1"])
    p = s.cmdinj[0]
    assert p.measured and p.reason is None and p.status == 200
    f = CommandInjectionCheck().evaluate(s)
    assert f.status == Status.OK
    assert any("HTTP 200: kechikish yo'q" in o for o in f.observed)


# --- A2.3 / A2.4: shu naqsh -------------------------------------------------------------

def test_redirect_second_probe_timeout_is_not_measured(clock):
    handler = failing(h_own, lambda v: v.startswith("//"), _timeout)
    s, _, _ = run_rt(clock, {"/login": handler}, ["/login?next=/home"])
    p = s.redirects[0]
    assert p.status is not None                                  # 1-probe javob bergan
    assert not p.measured and p.reason.startswith("timeout: probe 2/2 o'lchanmadi")
    assert OpenRedirectCheck().evaluate(s).status == Status.NOT_MEASURED


def test_redirect_signal_survives_later_unmeasured_probe(clock):
    """meta_js (o'rta) signali 1-probe'da; 2-probe timeout — signal bekor qilinmaydi."""
    handler = failing(h_meta, lambda v: v.startswith("//"), _timeout)
    s, _, _ = run_rt(clock, {"/login": handler}, ["/login?next=/home"])
    p = s.redirects[0]
    assert p.measured and p.confidence == "medium" and p.reason is None
    assert OpenRedirectCheck().evaluate(s).status == Status.MISCONFIGURED


def h_file_clean(value, clock):
    return rt_html(b"<html>fayl topilmadi</html>")


def test_traversal_third_payload_timeout_is_not_measured(clock):
    handler = failing(h_file_clean, lambda v: "win.ini" in v, _timeout)
    s, _, _ = run_rt(clock, {"/view": handler}, ["/view?file=report.pdf"])
    p = s.traversal[0]
    assert p.status == 200 and not p.matched
    assert not p.measured and p.reason.startswith("timeout: payload (windows) o'lchanmadi")
    assert PathTraversalCheck().evaluate(s).status == Status.NOT_MEASURED


def test_traversal_fully_measured_clean_is_ok(clock):
    s, _, _ = run_rt(clock, {"/view": h_file_clean}, ["/view?file=report.pdf"])
    p = s.traversal[0]
    assert p.measured and p.reason is None
    assert PathTraversalCheck().evaluate(s).status == Status.OK


# --- check darajasi: ustuvorlik (A2.1–A2.5 bir xil) -------------------------------------

U = "https://example.uz/q?a=1"


def _xss(kind, name):
    if kind == "signal":
        return ParamProbe(U, name, state=RESPONSE, status=200, html=True,
                          context="html_text", confidence="high")
    if kind == "clean":
        return ParamProbe(U, name, state=RESPONSE, status=200, html=True, context="none")
    return ParamProbe(U, name, reason="timeout: o'lchanmadi")


def _sqli(kind, name):
    if kind == "signal":
        return SqliProbe(U, name, state=RESPONSE, status=500, suspicious=True,
                         confidence="medium", methods=["error"], error_signature="mysql")
    if kind == "clean":
        return SqliProbe(U, name, state=RESPONSE, status=200)
    return SqliProbe(U, name, status=200, reason="timeout: boolean-based o'lchanmadi")


def _redirect(kind, name):
    if kind == "signal":
        return RedirectProbe(U, name, state=RESPONSE, status=302, mechanism="location",
                             confidence="high")
    if kind == "clean":
        return RedirectProbe(U, name, state=RESPONSE, status=302)
    return RedirectProbe(U, name, status=302, reason="timeout: probe 2/2 o'lchanmadi")


def _traversal(kind, name):
    if kind == "signal":
        return TraversalProbe(U, name, state=RESPONSE, status=200, matched=True,
                              signature="passwd", confidence="high")
    if kind == "clean":
        return TraversalProbe(U, name, state=RESPONSE, status=200)
    return TraversalProbe(U, name, status=200, reason="tls_error: payload (linux) o'lchanmadi")


def _cmdinj(kind, name):
    if kind == "signal":
        return CmdInjProbe(U, name, state=RESPONSE, status=200, suspicious=True,
                           confidence="medium", variant="semicolon", baseline_ms=20,
                           payload_ms=3020)
    if kind == "clean":
        return CmdInjProbe(U, name, state=RESPONSE, status=200, baseline_ms=20)
    return CmdInjProbe(U, name, baseline_ms=20, reason="budget_exhausted: payload o'lchanmadi")


CHECKS = [("params", _xss, ReflectedXssCheck), ("sqli", _sqli, SqlInjectionCheck),
          ("redirects", _redirect, OpenRedirectCheck),
          ("traversal", _traversal, PathTraversalCheck),
          ("cmdinj", _cmdinj, CommandInjectionCheck)]


@pytest.fixture
def base_survey(clock):
    """Bosh sahifasi o'lchangan haqiqiy survey; A2 ro'yxatlari testda almashtiriladi."""
    s, _, _ = run_rt(clock, {}, [])
    assert s.home is not None and s.home.measured
    return s


@pytest.mark.parametrize("kinds,expected", [
    (("signal", "unmeasured", "clean"), Status.MISCONFIGURED),   # 1) signal ustun
    (("signal", "unmeasured"), Status.MISCONFIGURED),
    (("clean", "unmeasured", "clean"), Status.NOT_MEASURED),     # 2) signal yo'q + not_measured
    (("unmeasured",), Status.NOT_MEASURED),
    (("clean", "clean"), Status.OK),                             # 3) hammasi to'liq, toza
], ids=["signal+unmeasured+clean", "signal+unmeasured", "clean+unmeasured",
        "only-unmeasured", "all-clean"])
@pytest.mark.parametrize("attr,make,check", CHECKS, ids=[c[0] for c in CHECKS])
def test_check_level_priority(base_survey, attr, make, check, kinds, expected):
    probes = [make(k, f"p{i}") for i, k in enumerate(kinds)]
    setattr(base_survey, attr, probes)
    f = check().evaluate(base_survey)
    assert f.status == expected, (f.status, f.issues)
    assert len(f.observed) == len(probes)                       # har parametr ko'rinadi
    assert not any("None" in o for o in f.observed)
    if expected == Status.NOT_MEASURED:
        n_un = kinds.count("unmeasured")
        assert f.issues[0].startswith(f"{n_un}/{len(kinds)} parametr to'liq o'lchanmadi")


def test_http_label_never_prints_none():
    assert http_label(None) == "javob" and http_label(404) == "HTTP 404"
