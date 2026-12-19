"""D6: A2.2 / A2.5 o'lchanmagan so'rov sababi ajratiladi — budget_exhausted / timeout /
tls_error / blocked / throttled (skan oldin to'xtagan bo'lsa — transport.stopped, u bo'sh
bo'lsa "stopped"). Sleep payload --timeout dan oshsa — "timeout", signal EMAS.
D6 faqat reason va observed matniga tegadi; D5 dan keyin to'liq o'lchanmagan probe —
not_measured (test_a2_partial.py)."""
import ssl
from types import SimpleNamespace

import pytest

from sergak.checks.base import Status
from sergak_active import survey as survey_mod
from sergak_active.checks.a2_2 import SqlInjectionCheck
from sergak_active.checks.a2_5 import CommandInjectionCheck
from sergak_active.survey import (SLEEP_TIMEOUT_NOTE, SLEEP_TIMEOUT_PREFIX, _stage_reason,
                                  unmeasured_cause)
from sergak_active.transport import RawResponse

from test_a2_cmdinj import SLEEP_RE, h_vuln, run as run_cmd
from test_a2_sqli import h_time, html, run_sqli

SQL_SLEEP = ("SLEEP", "pg_sleep", "WAITFOR")


# --- nosozlik turlari: (kod, handler javobi yoki istisno) ----------------------------

def _timeout():
    raise TimeoutError("timed out")


def _tls():
    raise ssl.SSLError("tlsv1 alert internal error")


def _blocked():                       # WAF imzosi -> transport BLOCKED, skan to'xtaydi
    return RawResponse(200, [("Content-Type", "text/html"), ("X-Sucuri-Block", "1")],
                       b"<html>blocked</html>")


def _throttled():                     # 429 x3 -> THROTTLED, skan to'xtaydi
    return RawResponse(429, [("Retry-After", "1")], b"")


FAILURES = {"timeout": _timeout, "tls_error": _tls, "blocked": _blocked,
            "throttled": _throttled}


def failing(base, when, failure):
    """`when(value)` rost bo'lgan so'rovda nosozlik, qolganida asl handler."""
    def handler(value, clock):
        if when(value):
            clock.t += 0.02
            return failure()
        return base(value, clock)
    return handler


def is_sql_sleep(value):
    return any(k in value for k in SQL_SLEEP)


def is_cmd_sleep(value):
    return bool(SLEEP_RE.search(value))


# --- A2.2 SQLi ------------------------------------------------------------------------

def test_sqli_sleep_payload_over_timeout_is_timeout_not_budget(clock):
    """D6 ning asl holati: SLEEP payload --timeout dan oshadi -> 'timeout', budjet emas."""
    s, t, _ = run_sqli(clock, {"/p": failing(h_time, is_sql_sleep, _timeout)})
    p = s.sqli[0]
    assert p.reason.startswith("timeout")
    assert p.reason.startswith(SLEEP_TIMEOUT_PREFIX) and "--timeout (10 s)" in p.reason
    assert "budjet" not in p.reason and "budget" not in p.reason
    assert t.used < t.budget and t.stopped is None          # budjet haqiqatan tugamagan
    assert not p.measured and p.confidence is None and not p.methods   # signal EMAS (D5)


@pytest.mark.parametrize("code", sorted(FAILURES))
def test_sqli_time_payload_reason_names_the_real_cause(clock, code):
    s, t, _ = run_sqli(clock, {"/p": failing(h_time, is_sql_sleep, FAILURES[code])})
    p = s.sqli[0]
    assert p.reason.startswith(f"{code}:"), p.reason
    assert "budjet" not in p.reason
    assert p.confidence is None and not p.methods


@pytest.mark.parametrize("code", sorted(FAILURES))
def test_sqli_boolean_stage_reason_names_the_real_cause(clock, code):
    s, _, _ = run_sqli(clock, {"/p": failing(h_time, lambda v: "1'='" in v, FAILURES[code])})
    p = s.sqli[0]
    assert p.reason.startswith(f"{code}: boolean-based o'lchanmadi"), p.reason
    assert "budjet" not in p.reason


def test_sqli_budget_exhaustion_reason_is_budget_exhausted(clock):
    s, t, _ = run_sqli(clock, {"/p": h_time}, budget=6)
    assert t.stopped == "budget_exhausted"
    assert s.sqli and all(p.reason.startswith("budget_exhausted:") for p in s.sqli)


# --- A2.5 command injection -------------------------------------------------------------

def test_cmdinj_sleep_payload_over_timeout_is_timeout_not_budget(clock):
    s, t, _ = run_cmd(clock, {"/ping": failing(h_vuln, is_cmd_sleep, _timeout)},
                      ["/ping?host=1.1.1.1"])
    p = s.cmdinj[0]
    assert p.reason.startswith(SLEEP_TIMEOUT_PREFIX) and "--timeout (10 s)" in p.reason
    assert "budjet" not in p.reason
    assert t.used < t.budget and t.stopped is None
    assert not p.measured and not p.suspicious and p.confidence is None   # D5


@pytest.mark.parametrize("code", sorted(FAILURES))
def test_cmdinj_payload_reason_names_the_real_cause(clock, code):
    s, _, _ = run_cmd(clock, {"/ping": failing(h_vuln, is_cmd_sleep, FAILURES[code])},
                      ["/ping?host=1.1.1.1"])
    p = s.cmdinj[0]
    assert p.reason.startswith(f"{code}:"), p.reason
    assert "budjet" not in p.reason
    assert p.confidence is None


def test_cmdinj_baseline_timeout_reason(clock):
    s, _, _ = run_cmd(clock, {"/ping": failing(h_vuln, lambda v: v == "1.1.1.1", _timeout)},
                      ["/ping?host=1.1.1.1"])
    p = s.cmdinj[0]
    assert not p.measured
    assert p.reason.startswith("timeout: baseline o'lchanmadi"), p.reason
    assert "budjet" not in p.reason


def test_cmdinj_budget_exhaustion_reason_is_budget_exhausted(clock):
    s, t, _ = run_cmd(clock, {"/ping": h_vuln}, ["/ping?host=1.1.1.1"], budget=6)
    assert t.stopped == "budget_exhausted"
    assert s.cmdinj and all(p.reason.startswith("budget_exhausted:") for p in s.cmdinj)


def test_probe_after_throttle_halt_is_throttled_not_stopped(clock):
    """Transport 429 sabab OLDIN to'xtagan: keyingi probe so'rovi 'stopped' outcome oladi,
    reason esa haqiqiy sabab — 'throttled' — bilan boshlanadi."""
    s, t, _ = run_cmd(clock, {"/ping": failing(h_vuln, is_cmd_sleep, _throttled),
                              "/dig": h_vuln},
                      ["/ping?host=1.1.1.1", "/dig?host=8.8.8.8"])
    assert t.stopped == "throttled"
    ping = next(p for p in s.cmdinj if "/ping" in p.url)
    dig = next(p for p in s.cmdinj if "/dig" in p.url)
    assert ping.reason.startswith("throttled:")
    stopped_ids = {e["id"] for e in t.probes if e["outcome"] == "stopped"}
    assert set(dig.probe_ids) & stopped_ids                 # so'rov rostdan 'stopped' bo'lgan
    assert dig.reason.startswith("throttled:"), dig.reason
    assert not dig.reason.startswith("stopped")


# --- yordamchilar: fallback ------------------------------------------------------------

def test_stopped_without_transport_reason_falls_back_to_stopped():
    ex = SimpleNamespace(outcome="stopped", error="skan to'xtagan (None)")
    assert unmeasured_cause(ex, SimpleNamespace(stopped=None)) == "stopped"
    assert unmeasured_cause(ex, object()) == "stopped"           # stopped atributi yo'q
    assert _stage_reason(ex, SimpleNamespace(stopped=None), "payload").startswith(
        "stopped: payload o'lchanmadi")


def test_stopped_uses_transport_stop_reason():
    ex = SimpleNamespace(outcome="stopped", error=None)
    assert unmeasured_cause(ex, SimpleNamespace(stopped="blocked")) == "blocked"
    assert _stage_reason(ex, SimpleNamespace(stopped="blocked"), "baseline") == \
        "blocked: baseline o'lchanmadi"


def test_non_sleep_timeout_is_plain_timeout_reason():
    ex = SimpleNamespace(outcome="timeout", error="timeout (10 s): timed out")
    r = _stage_reason(ex, SimpleNamespace(stopped=None, timeout=10.0), "baseline")
    assert r == "timeout: baseline o'lchanmadi — timeout (10 s): timed out"
    assert not r.startswith(SLEEP_TIMEOUT_PREFIX)


# --- observed izohi: faqat kuzatuv; status D5 bo'yicha NOT_MEASURED, confidence yo'q ------

def test_cmdinj_payload_timeout_adds_manual_check_note_only(clock):
    s, _, _ = run_cmd(clock, {"/ping": failing(h_vuln, is_cmd_sleep, _timeout)},
                      ["/ping?host=1.1.1.1"])
    f = CommandInjectionCheck().evaluate(s)
    line = next(o for o in f.observed if "host" in o)
    assert SLEEP_TIMEOUT_NOTE in line and "o'lchanmadi: timeout" in line
    assert f.status == Status.NOT_MEASURED and "to'liq o'lchanmadi" in f.issues[0]   # D5
    assert all(p.confidence is None for p in s.cmdinj)


def test_sqli_payload_timeout_adds_manual_check_note_only(clock):
    s, _, _ = run_sqli(clock, {"/p": failing(h_time, is_sql_sleep, _timeout)})
    f = SqlInjectionCheck().evaluate(s)
    line = next(o for o in f.observed if "(" in o)
    assert SLEEP_TIMEOUT_NOTE in line
    assert f.status == Status.NOT_MEASURED and "to'liq o'lchanmadi" in f.issues[0]


def test_non_timeout_failure_has_no_manual_check_note(clock):
    s, _, _ = run_cmd(clock, {"/ping": failing(h_vuln, is_cmd_sleep, _tls)},
                      ["/ping?host=1.1.1.1"])
    f = CommandInjectionCheck().evaluate(s)
    assert not any(SLEEP_TIMEOUT_NOTE in o for o in f.observed)
    assert any("o'lchanmadi: tls_error" in o for o in f.observed)


def test_old_budget_texts_are_gone():
    import inspect
    src = inspect.getsource(survey_mod)
    assert "skan budjeti tugadi" not in src
    assert "payload o'lchanmadi (budjet tugadi)" not in src
    assert "budjet yoki tarmoq xatosi" not in src
