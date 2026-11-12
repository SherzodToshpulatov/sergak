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


def test_placeholder_is_registered_by_loading_the_plugin():
    checks = {c.check_id: c for c in registry.available_checks()}
    assert checks["active_placeholder"].phase is Phase.ACTIVE
    assert [c.check_id for c in checks.values() if c.phase is Phase.ACTIVE] == ["active_placeholder"]
    import sergak_active.checks as plugin
    assert registry.plugins() == {"active": plugin}


def test_placeholder_measures_nothing():
    f = registry._REGISTRY["active_placeholder"]().run(EVIDENCE)
    assert (f.status, f.quality, f.phase) == (Status.NOT_MEASURED, 0.0, Phase.ACTIVE)
    assert f.issues == ["hali tatbiq etilmagan"] and f.probe_ids == []


def test_passive_engine_does_not_run_plugin():
    rep = Engine().analyze(EVIDENCE)
    assert "active_placeholder" not in {f.check_id for f in rep.findings}
    assert all(f.phase is Phase.PASSIVE for f in rep.findings)
    assert rep.to_dict()["schema_version"] == 4


def test_passive_guard_refuses_plugin():
    with pytest.raises(PolicyViolation, match="active_placeholder"):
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
    assert "active_placeholder" in out
    # bayroqsiz va terminalsiz: rozilik yo'q — skan boshlanmaydi (test_consent.py)
    assert "Rozilik berilmadi" in err and "pip install sergak-active" not in err


def test_skeleton_modules_have_no_logic():
    """scope.py va transport.py endi haqiqiy (test_scope*.py, test_transport*.py);
    probe va qoidalar hali skelet."""
    from sergak_active import probes, rules  # noqa: F401
    assert sergak_active.__version__ == "0.3.0"
    assert rules.ACTIVE_RULES_VERSION is None
    assert not [n for n in vars(probes) if not n.startswith("__")]
