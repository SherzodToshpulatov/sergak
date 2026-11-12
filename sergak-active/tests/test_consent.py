"""Rozilik va `sergak active` oqimi: scope -> rozilik -> ScopeGate (tarmoqsiz)."""
import argparse
import io

import pytest

from sergak.cli import main
from sergak_active import checks as plugin
from sergak_active.scope import Scope

from conftest import FakeResolver

ARGV = ["active", "https://example.uz/login?x=1", "--scope", "example.uz"]


def args(**kw):
    base = dict(url="https://example.uz", scope="example.uz", allow_private=False,
                i_understand=False)
    return argparse.Namespace(**{**base, **kw})


def boom(*a, **k):
    raise AssertionError("chaqirilmasligi kerak")


def ok_resolver():
    return FakeResolver({"example.uz": ["93.184.216.34"]})


# --- rozilik -----------------------------------------------------------------

def test_no_flag_and_no_confirmation_does_not_start(capsys):
    r = ok_resolver()
    assert plugin.run_active(args(), resolver=r, confirm=lambda: False) == 3
    out, err = capsys.readouterr()
    assert plugin.WARNING in err and "Rozilik berilmadi: skan boshlanmadi" in err
    assert "--i-understand" in err
    assert r.calls == [] and "mahkamlandi" not in out          # DNS rozilikdan oldin so'ralmaydi


def test_warning_text():
    assert "Aktiv skan nishonga so'rov yuboradi" in plugin.WARNING
    assert "Faqat o'zingizga tegishli yoki ruxsat berilgan saytlarni skanerlang" in plugin.WARNING


def test_flag_starts_gate_then_not_implemented(capsys):
    r = ok_resolver()
    assert plugin.run_active(args(i_understand=True), resolver=r, confirm=boom) == 3
    out, err = capsys.readouterr()
    assert plugin.WARNING in err                                # bayroq bilan ham ko'rsatiladi
    assert "mahkamlandi: example.uz -> 93.184.216.34" in out
    assert "transport: 2 so'rov/s, budjet 150, timeout 10 s" in out
    assert "aktiv check'lar hali yo'q: so'rov yuborilmadi" in err
    assert "Rozilik berilmadi" not in err
    assert r.calls == ["example.uz"]


def test_confirmation_starts_gate(capsys):
    r = ok_resolver()
    assert plugin.run_active(args(), resolver=r, confirm=lambda: True) == 3
    assert "mahkamlandi: example.uz -> 93.184.216.34" in capsys.readouterr().out


def test_begin_scan_raises_not_implemented():
    scope = Scope.parse("example.uz")
    with pytest.raises(NotImplementedError, match="DNS so'ralmadi"):
        plugin.begin_scan(scope, "example.uz")                  # haqiqiy CLI: resolver yo'q
    r = ok_resolver()
    with pytest.raises(NotImplementedError, match="check'lar hali yo'q: so'rov yuborilmadi"):
        plugin.begin_scan(scope, "example.uz", resolver=r)
    assert r.calls == ["example.uz"]


@pytest.mark.parametrize("typed,expected", [("ha\n", True), (" HA \n", True), ("yo'q\n", False),
                                            ("\n", False), ("y\n", False), ("", False)])
def test_terminal_prompt(monkeypatch, typed, expected):
    stdin = io.StringIO(typed)
    stdin.isatty = lambda: True
    monkeypatch.setattr("sys.stdin", stdin)
    assert plugin.ask_on_terminal() is expected


def test_non_interactive_stdin_is_not_consent(monkeypatch):
    stdin = io.StringIO("ha\n")                                 # quvur: so'ralmaydi
    monkeypatch.setattr("sys.stdin", stdin)
    assert plugin.ask_on_terminal() is False


def test_consent_is_not_stored(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    plugin.run_active(args(i_understand=True), resolver=ok_resolver())
    assert list(tmp_path.rglob("*")) == []                      # diskka hech narsa yozilmaydi
    r = ok_resolver()
    assert plugin.run_active(args(), resolver=r, confirm=lambda: False) == 3
    assert r.calls == []                                        # har safar qayta so'raladi


# --- scope va siyosat xatolari: baland ovozda, kod 2 -------------------------

def test_scope_error_before_consent(capsys):
    r = ok_resolver()
    assert plugin.run_active(args(scope="*.uz", i_understand=True), resolver=r, confirm=boom) == 2
    out, err = capsys.readouterr()
    assert "public suffix" in err and "Skan boshlanmadi" in err
    assert plugin.WARNING not in err and r.calls == []


def test_target_out_of_scope_before_consent(capsys):
    r = ok_resolver()
    a = args(url="https://www.example.uz/", i_understand=True)
    assert plugin.run_active(a, resolver=r, confirm=boom) == 2
    err = capsys.readouterr().err
    assert "nishon scope ichida emas: www.example.uz" in err and "avtomatik kirmaydi" in err
    assert r.calls == []


def test_invalid_target(capsys):
    assert plugin.run_active(args(url="ftp://example.uz", i_understand=True),
                             resolver=ok_resolver()) == 2
    assert "yaroqsiz nishon" in capsys.readouterr().err


def test_private_ip_refused_unless_allowed(capsys):
    private = FakeResolver({"example.uz": ["192.168.1.10"]})
    assert plugin.run_active(args(i_understand=True), resolver=private) == 2
    out, err = capsys.readouterr()
    assert "ichki tarmoq manzili bloklandi: example.uz -> 192.168.1.10" in err
    assert "mahkamlandi" not in out
    assert plugin.run_active(args(i_understand=True, allow_private=True), resolver=private) == 3
    assert "mahkamlandi: example.uz -> 192.168.1.10" in capsys.readouterr().out


def test_resolution_error_refused(capsys):
    r = FakeResolver({"example.uz": OSError("NXDOMAIN")})
    assert plugin.run_active(args(i_understand=True), resolver=r) == 2
    err = capsys.readouterr().err
    assert "example.uz ni resolve qilib bo'lmadi" in err and "Skan boshlanmadi" in err
    assert plugin.run_active(args(i_understand=True), resolver=FakeResolver()) == 2


# --- haqiqiy CLI (`sergak active`): bu bosqichda DNS yo'q --------------------

def test_cli_without_flag_returns_3_without_dns(capsys):
    assert main(ARGV) == 3                                      # stdin terminal emas
    out, err = capsys.readouterr()
    assert "plagin topildi" in out and plugin.WARNING in err
    assert "Rozilik berilmadi" in err


def test_cli_with_flag_reaches_not_implemented_without_dns(capsys):
    # conftest: har qanday DNS so'rovi testni yiqitadi — bu yerda so'rov yo'q.
    assert main(ARGV + ["--i-understand"]) == 3
    out, err = capsys.readouterr()
    assert "scope: example.uz" in out and "mahkamlandi" not in out
    assert "aktiv check'lar hali yo'q: DNS so'ralmadi, so'rov yuborilmadi" in err
    assert main(ARGV + ["--i-understand", "--allow-private"]) == 3
    assert main(ARGV + ["--i-understand", "--rate", "5", "--budget", "500",
                        "--timeout", "30"]) == 3


@pytest.mark.parametrize("flags,why", [
    (["--rate", "5.5"], "rate 5.5"), (["--rate", "0"], "rate 0"),
    (["--budget", "501"], "budget 501"), (["--budget", "0"], "budget 0"),
    (["--timeout", "31"], "timeout 31"),
])
def test_cli_limits_above_cap_are_refused_not_clamped(capsys, flags, why):
    assert main(ARGV + ["--i-understand"] + flags) == 2
    err = capsys.readouterr().err
    assert why in err and "Skan boshlanmadi" in err


def test_limits_are_checked_after_consent(capsys):
    assert main(ARGV + ["--rate", "99"]) == 3                   # rozilik yo'q — avval shu
    assert "Rozilik berilmadi" in capsys.readouterr().err


def test_limits_reach_transport(capsys):
    r = ok_resolver()
    a = args(i_understand=True, rate=4.0, budget=20, timeout=5.0, url="http://example.uz:8080/")
    assert plugin.run_active(a, resolver=r) == 3
    assert "transport: 4 so'rov/s, budjet 20, timeout 5 s" in capsys.readouterr().out


def test_cli_passes_flags_to_plugin(monkeypatch):
    seen = []
    monkeypatch.setattr(plugin, "run_active", lambda a: seen.append(a) or 0)
    assert main(ARGV + ["--allow-private", "--i-understand"]) == 0
    assert main(ARGV) == 0
    assert [(a.allow_private, a.i_understand, a.scope) for a in seen] == \
        [(True, True, "example.uz"), (False, False, "example.uz")]
    assert (seen[1].rate, seen[1].budget, seen[1].timeout) == (None, None, None)


def test_cli_bad_scope_returns_2(capsys):
    assert main(["active", "https://example.uz", "--scope", "https://example.uz"]) == 2
    assert "sxemasiz" in capsys.readouterr().err
    assert main(["active", "https://www.example.uz", "--scope", "example.uz",
                 "--i-understand"]) == 2
