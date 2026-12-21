"""sergak-active O'RNATILGAN muhitda: plagin entry_points orqali topiladi.

Bu testlar yadro testlaridan (tests/) alohida muhitda yuguradi: plagin
o'rnatilgan joyda API testlari ataylab yiqiladi (server qo'riqlashi)."""
from importlib.metadata import entry_points, version

import pytest

import sergak
import sergak_active
from sergak import registry
from sergak.checks.base import Phase, Status
from sergak.cli import main
from sergak.engine import Engine, PolicyViolation
from sergak.evidence import Evidence

EVIDENCE = Evidence("https://t.example", "https://t.example", 200, [])


def test_entry_point_is_the_only_wiring():
    eps = entry_points(group=registry.ENTRY_POINT_GROUP)
    assert [(ep.name, ep.value) for ep in eps] == [("active", "sergak_active.checks")]
    assert version("sergak-active") == sergak_active.__version__
    assert version("sergak") == sergak.__version__              # pin bajarilgan


def test_active_check_is_registered_by_loading_the_plugin():
    checks = {c.check_id: c for c in registry.available_checks()}
    assert checks["a0_1_header_consistency"].phase is Phase.ACTIVE
    assert [c.check_id for c in checks.values() if c.phase is Phase.ACTIVE] == [
        "a0_1_header_consistency", "a0_2_inner_page_headers", "a0_3_error_page_headers",
        "a0_4_deep_https_redirect", "a0_5_cookie_consistency",
        "a1_1_http_methods", "a1_2_cors", "a1_3_exposed_files", "a1_4_directory_listing",
        "a1_5_verbose_errors", "a2_1_reflected_xss", "a2_2_sql_injection",
        "a2_3_open_redirect", "a2_4_path_traversal", "a2_5_command_injection"]   # 5+5+5 = 15
    assert len([c for c in checks.values() if c.phase is Phase.ACTIVE]) == 15
    import sergak_active.checks as plugin
    assert registry.plugins() == {"active": plugin}


def test_active_check_is_not_evaluated_from_stored_evidence():
    """Yadro dvigateli chaqirsa (transportsiz): o'lchanmadi — tarmoqqa chiqmaydi."""
    f = registry._REGISTRY["a0_1_header_consistency"]().run(EVIDENCE)
    assert (f.status, f.quality, f.phase) == (Status.NOT_MEASURED, 0.0, Phase.ACTIVE)
    assert "sergak active" in f.issues[0] and f.probe_ids == []


def test_passive_engine_does_not_run_plugin():
    rep = Engine().analyze(EVIDENCE)
    assert "a0_1_header_consistency" not in {f.check_id for f in rep.findings}
    assert all(f.phase is Phase.PASSIVE for f in rep.findings)
    assert rep.to_dict()["schema_version"] == 4


def test_passive_guard_refuses_plugin():
    with pytest.raises(PolicyViolation, match="a0_1_header_consistency"):
        Engine().assert_passive_only()


def test_cli_hands_control_to_plugin(monkeypatch, capsys):
    import sergak_active.checks as plugin
    seen = []
    real = plugin.run_active
    monkeypatch.setattr(plugin, "run_active", lambda args: seen.append(args) or real(args))
    assert main(["active", "https://t.example", "--scope", "t.example"]) == 3
    assert [(a.url, a.scope) for a in seen] == [("https://t.example", "t.example")]
    out, err = capsys.readouterr()
    assert f"sergak-active {sergak_active.__version__}: plagin topildi" in out
    assert "a0_1_header_consistency" in out
    # bayroqsiz va terminalsiz: rozilik yo'q — skan boshlanmaydi (test_consent.py)
    assert "Rozilik berilmadi" in err and "pip install sergak-active" not in err


def test_remaining_skeleton_modules_have_no_logic():
    """scope, transport, checks/a0_1 — haqiqiy; probe va qoidalar hali skelet."""
    from sergak_active import probes, rules  # noqa: F401
    assert sergak_active.__version__ == "0.13.0.dev0"
    assert rules.ACTIVE_RULES_VERSION == "active-rules-v6-dev"      # A2 qoidalari (teg: muallif)
    assert not [n for n in vars(probes) if not n.startswith("__")]


@pytest.mark.parametrize("first", ["sergak_active.cli", "sergak_active.checks",
                                   "sergak_active.checks.a0_1", "sergak_active.transport",
                                   "sergak_active.resolver", "sergak_active.scope",
                                   "sergak_active.survey", "sergak_active.core_rules",
                                   "sergak_active.coverage", "sergak_active.links",
                                   "sergak_active.checks.a0_2", "sergak_active.checks.a0_5",
                                   "sergak_active.checks.a1_1", "sergak_active.checks.a1_2",
                                   "sergak_active.checks.a1_3", "sergak_active.checks.a1_5",
                                   "sergak_active.checks.a2_1", "sergak_active.checks.a2_3",
                                   "sergak_active.checks.a2_4", "sergak_active.checks.a2_5",
                                   "sergak_active.rules"])
def test_modules_import_in_any_order(first):
    """Har bir modul toza jarayonda birinchi bo'lib import qilinadi (aylanma import yo'q)."""
    import subprocess
    import sys
    p = subprocess.run([sys.executable, "-c",
                        f"import {first}; import sergak_active.checks as c; "
                        f"import sergak_active.cli as cli; assert callable(c.run_active)"],
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
