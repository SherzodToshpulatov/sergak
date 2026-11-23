"""`sergak active` (URL'siz) — interaktiv rejim. Javoblar va TTY soxta (mock):
terminal ham, tarmoq ham kerak emas."""
import argparse
import shlex

import pytest

from sergak.cli import build_parser, main
from sergak_active import cli, interactive

from conftest import FakeClock, FakeResolver, Site
from test_cli import ANSWERS, SITE


class Answers:
    """Navbatdagi javoblar; Exception klassi/obyekti — o'sha joyda ko'tariladi."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.prompts = []

    def __call__(self, prompt):
        self.prompts.append(prompt)
        if not self.answers:
            raise AssertionError(f"kutilmagan savol: {prompt!r}")
        answer = self.answers.pop(0)
        if isinstance(answer, type) and issubclass(answer, BaseException) \
                or isinstance(answer, BaseException):
            raise answer
        return answer


def tty():
    return True


def flow(*answers, launch=None):
    """(kod, ishga tushgan args yoki None, Answers)."""
    launched = []
    ask = Answers(*answers)

    def fake_launch(args):
        launched.append(args)
        return 0

    code = interactive.run(ask=ask, is_terminal=tty, launch=launch or fake_launch)
    assert ask.answers == [], f"ishlatilmagan javoblar: {ask.answers}"
    return code, (launched[0] if launched else None), ask


def shown_command(out):
    lines = out.splitlines()
    return lines[lines.index("Ishga tushiriladigan buyruq:") + 1].strip()


def assert_runs_what_it_shows(out, args):
    """Ko'rsatilgan buyruq = ishga tushgan args (foydalanuvchi qo'lda yozganda)."""
    command = shown_command(out)
    assert command.startswith("sergak ")
    assert build_parser().parse_args(shlex.split(command)[1:]) == args


# ------------------------------------------------------------- to'liq oqim

# URL, scope, tur, umumiy rozilik, [A2 rozilik], lokal, budjet, JSON, yakuniy tasdiq
@pytest.mark.parametrize("answers,expected", [
    (("https://example.uz", "", "", "ha", "", "", "", ""),
     "sergak active https://example.uz --scope example.uz --i-understand"),
    (("https://example.uz", "example.uz,www.example.uz", "1", "ha", "n", "150", "n", "y"),
     "sergak active https://example.uz --scope example.uz,www.example.uz --i-understand"),
    (("https://example.uz", "example.uz", "2", "ha", "ha", "", "500", "", ""),
     "sergak active https://example.uz --scope example.uz --active-vuln --i-understand "
     "--budget 500"),
    (("http://localhost:3000", "", "2", "ha", "ha", "y", "500", "", ""),
     "sergak active http://localhost:3000 --scope localhost --allow-private --active-vuln "
     "--i-understand --budget 500"),
    (("https://example.uz", "", "", "ha", "", "", "y", ""),
     "sergak active https://example.uz --scope example.uz --i-understand --json"),
    (("https://example.uz", "example.uz, *.example.uz", "", "ha", "", "200", "", ""),
     "sergak active https://example.uz --scope 'example.uz,*.example.uz' --i-understand "
     "--budget 200"),
])
def test_flow_builds_shows_and_runs_command(capsys, answers, expected):
    code, args, _ = flow(*answers)
    out = capsys.readouterr().out
    assert code == 0 and shown_command(out) == expected
    assert_runs_what_it_shows(out, args)
    assert args.i_understand is True                    # rozilik so'rovda berildi


def test_command_args_are_exactly_what_manual_typing_produces(capsys):
    _, args, _ = flow("https://example.uz/login?x=1", "example.uz,www.example.uz", "2", "ha",
                      "ha", "", "500", "y", "")
    assert args == build_parser().parse_args(
        ["active", "https://example.uz/login?x=1", "--scope", "example.uz,www.example.uz",
         "--active-vuln", "--i-understand", "--budget", "500", "--json"])
    assert isinstance(args, argparse.Namespace) and args.func.__name__ == "_cmd_active"


def test_scope_suggestion_and_wildcard_are_explained(capsys):
    flow("https://example.uz", "", "", "ha", "", "", "", "")
    out = capsys.readouterr().out
    assert "Taklif: example.uz,www.example.uz" in out
    assert "*.example.uz" in out and "www va subdomenlar avtomatik KIRMAYDI" in out
    assert "Bo'sh qoldirsangiz — faqat example.uz" in out


@pytest.mark.parametrize("host,suggestion", [
    ("example.uz", "example.uz,www.example.uz"), ("www.example.uz", "example.uz,www.example.uz"),
    ("localhost", None), ("127.0.0.1", None), ("192.168.1.5", None)])
def test_scope_suggestion(host, suggestion):
    assert interactive.scope_suggestion(host) == suggestion


# ------------------------------------------------------------- rozilik

@pytest.mark.parametrize("answer", ["", "yo'q", "y", "yes", "h"])
def test_general_consent_required(capsys, answer):
    code, args, _ = flow("https://example.uz", "", "", answer)
    out, err = capsys.readouterr()
    assert code == 3 and args is None
    assert cli.WARNING in out and "Rozilik berilmadi: skan boshlanmadi" in err
    assert "Ishga tushiriladigan buyruq" not in out


def test_general_consent_is_asked_for_a0_a1_too(capsys):
    _, _, ask = flow("https://example.uz", "", "1", "ha", "", "", "", "")
    assert any("'ha' deb yozing" in p for p in ask.prompts)


def test_a2_consent_enables_active_vuln(capsys):
    code, args, ask = flow("https://example.uz", "", "2", "ha", "ha", "", "", "", "")
    out = capsys.readouterr().out
    assert code == 0 and args.active_vuln is True and "--active-vuln" in shown_command(out)
    assert interactive.A2_WARNING in out
    assert sum("'ha' deb yozing" in p for p in ask.prompts) == 2      # umumiy + A2 alohida


@pytest.mark.parametrize("answer", ["", "y", "yo'q"])
def test_a2_declined_runs_a0_a1_with_consent(capsys, answer):
    """Eng ko'p yo'l: umumiy 'ha' bor, A2 'ha' yo'q -> --i-understand bor, --active-vuln yo'q."""
    code, args, _ = flow("https://example.uz", "", "2", "ha", answer, "", "", "", "")
    out = capsys.readouterr().out
    assert code == 0 and args.active_vuln is False and args.i_understand is True
    assert interactive.A2_WARNING in out and "A2 o'chirildi" in out
    command = shown_command(out)
    assert "--active-vuln" not in command and "--i-understand" in command
    assert "A2 uchun 500 tavsiya" not in out


def test_a2_budget_recommendation_shown(capsys):
    _, _, ask = flow("https://example.uz", "", "2", "ha", "ha", "", "", "", "")
    assert any("A2 uchun 500 tavsiya" in p for p in ask.prompts)


def test_private_warning(capsys):
    flow("http://192.168.1.5", "", "", "ha", "y", "", "", "")
    out = capsys.readouterr().out
    assert "lokal/xususiy manzilga o'xshaydi" in out and interactive.PRIVATE_WARNING in out


# ------------------------------------------------------------- validatsiya

def test_invalid_answers_are_asked_again(capsys):
    code, args, ask = flow(
        "", "ftp://example.uz", "example.uz", "https://exa mple.uz", "https://u:p@example.uz",
        "https://example.uz",
        "other.uz", "https://example.uz", "example.uz",                  # scope
        "3", "1", "ha",
        "x", "n",                                                          # lokal
        "0", "501", "abc", "1.5", "300",                                   # budjet
        "", "", )
    out = capsys.readouterr().out
    assert code == 0 and args.url == "https://example.uz" and args.budget == 300
    assert sum(p.startswith("Nishon URL") for p in ask.prompts) == 6
    assert ask.prompts.count("> ") == 3
    assert out.count("1..500 oralig'idagi butun son") == 4
    for message in ("URL kerak", "Sxema bilan yozing", "Yaroqsiz nishon", "bo'shliq",
                    "bu scope ichida emas", "Yaroqsiz scope", "1 yoki 2 ni tanlang",
                    "'y' (ha) yoki 'n' (yo'q)"):
        assert message in out, message


# ------------------------------------------------------------- yakuniy tasdiq

def test_final_no_cancels_and_keeps_command(capsys):
    code, args, _ = flow("https://example.uz", "", "", "ha", "", "", "", "n")
    out = capsys.readouterr().out
    assert code == 3 and args is None
    assert shown_command(out) == "sergak active https://example.uz --scope example.uz --i-understand"
    assert "Keyingi safar shu buyruqni o'zingiz yozishingiz mumkin" in out


@pytest.mark.parametrize("answer", ["", "Y", "y", "ha"])
def test_final_yes_launches(capsys, answer):
    code, args, _ = flow("https://example.uz", "", "", "ha", "", "", "", answer)
    assert code == 0 and args is not None


# ------------------------------------------------------------- bekor qilish

INTERRUPT_STEPS = 9      # A2 oqimidagi savollar soni (URL ... yakuniy tasdiq)
A2_ANSWERS = ["https://example.uz", "", "2", "ha", "ha", "", "", "", ""]


@pytest.mark.parametrize("step", range(INTERRUPT_STEPS))
def test_ctrl_c_at_any_step_exits_130_without_scan(capsys, step):
    resolver, site = FakeResolver(ANSWERS), Site(SITE)
    ask = Answers(*A2_ANSWERS[:step], KeyboardInterrupt)
    code = interactive.run(ask=ask, is_terminal=tty, resolver=resolver, connector=site,
                           clock=FakeClock())
    out, err = capsys.readouterr()
    assert code == 130 and "Bekor qilindi (Ctrl+C): skan boshlanmadi" in err
    assert "Traceback" not in out + err
    assert resolver.calls == [] and site.calls == []


@pytest.mark.parametrize("step", range(INTERRUPT_STEPS))
def test_eof_at_any_step_exits_3_without_scan(capsys, step):
    resolver, site = FakeResolver(ANSWERS), Site(SITE)
    ask = Answers(*A2_ANSWERS[:step], EOFError)
    code = interactive.run(ask=ask, is_terminal=tty, resolver=resolver, connector=site,
                           clock=FakeClock())
    assert code == 3 and "kirish tugadi" in capsys.readouterr().err
    assert resolver.calls == [] and site.calls == []


# ------------------------------------------------------------- terminal yo'q

def test_no_tty_does_not_prompt(capsys):
    code = interactive.run(ask=Answers(), is_terminal=lambda: False)
    assert code == 2 and "interaktiv rejim terminal talab qiladi" in capsys.readouterr().err


def test_main_without_args_and_without_tty_exits_2(monkeypatch, capsys):
    def no_input(*a):
        raise AssertionError("savol berilmasligi kerak")
    monkeypatch.setattr("builtins.input", no_input)
    assert main(["active"]) == 2                     # pytest: stdin terminal emas
    out, err = capsys.readouterr()
    assert "interaktiv rejim terminal talab qiladi" in err and "argumentlar bilan" in err


def test_main_without_args_on_tty_enters_interactive(monkeypatch, capsys):
    monkeypatch.setattr(interactive, "_is_terminal", lambda: True)
    monkeypatch.setattr("builtins.input", Answers("https://example.uz", "", "", "yo'q"))
    assert main(["active"]) == 3                     # rozilik yo'q -> bekor
    assert "interaktiv rejim" in capsys.readouterr().out


@pytest.mark.parametrize("flags", [["--json"], ["--scope", "example.uz"], ["--i-understand"],
                                   ["--active-vuln"], ["--budget", "10"]])
def test_flags_without_url_are_refused(capsys, flags):
    with pytest.raises(SystemExit) as e:
        main(["active", *flags])
    assert e.value.code == 2
    assert "URL'siz (interaktiv rejimda) bayroq berilmaydi" in capsys.readouterr().err


def test_url_without_scope_is_still_an_argparse_error(capsys):
    with pytest.raises(SystemExit) as e:
        main(["active", "https://example.uz"])
    assert e.value.code == 2
    assert "the following arguments are required: --scope" in capsys.readouterr().err


# ------------------------------------------------------------- himoya: oxirigacha

def test_end_to_end_through_real_scope_gate(capsys):
    """Haqiqiy run_active: WARNING, ScopeGate (mahkamlash), transport — soxta tarmoq."""
    resolver, site = FakeResolver(ANSWERS), Site(SITE)
    ask = Answers("https://example.uz", "example.uz,www.example.uz", "", "ha", "", "", "", "")
    code = interactive.run(ask=ask, is_terminal=tty, resolver=resolver, connector=site,
                           confirm=lambda: pytest.fail("rozilik --i-understand orqali"),
                           clock=FakeClock())
    out, err = capsys.readouterr()
    assert code == 0 and len(site.calls) == 24       # test_cli bilan bir xil skan
    assert cli.WARNING in err                         # run_active ham ogohlantiradi
    assert "mahkamlandi: example.uz -> 93.184.216.34" in out
    assert sorted(resolver.calls) == ["example.uz", "www.example.uz"]


def test_end_to_end_private_target_still_blocked_without_allow_private(capsys):
    """Interaktiv rejim ScopeGate'ni chetlab o'tmaydi: 'n' -> ichki manzil rad etiladi."""
    resolver, site = FakeResolver({"intranet.uz": ["10.0.0.5"]}), Site({})
    ask = Answers("https://intranet.uz", "", "", "ha", "n", "", "", "")
    code = interactive.run(ask=ask, is_terminal=tty, resolver=resolver, connector=site,
                           clock=FakeClock())
    assert code == 2 and site.calls == []
    assert "--allow-private" in capsys.readouterr().err


def test_end_to_end_out_of_scope_hosts_never_contacted(capsys):
    """Scope faqat example.uz: www variantiga so'rov ketmaydi (ScopeGate)."""
    resolver, site = FakeResolver(ANSWERS), Site(SITE)
    ask = Answers("https://example.uz", "", "", "ha", "", "", "", "")
    interactive.run(ask=ask, is_terminal=tty, resolver=resolver, connector=site,
                    clock=FakeClock())
    capsys.readouterr()
    assert resolver.calls == ["example.uz"]
    assert site.calls and {call["host"] for call in site.calls} == {"example.uz"}
