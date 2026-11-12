"""Image tekshiruvi: sergak_active o'rnatilmagan, aktiv plagin yo'q."""
import sys
import types

import pytest

from sergak_api import passive
from sergak_api.cli import main


def test_image_is_passive_only(capsys):
    assert passive.check_image() == []
    with pytest.raises(ModuleNotFoundError):
        import sergak_active  # noqa: F401
    assert main(["check-image"]) == 0


def test_detects_sergak_active(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "sergak_active", types.ModuleType("sergak_active"))
    problems = passive.check_image()
    assert any("sergak_active" in p for p in problems)
    assert main(["check-image"]) == 1
    assert "XATO" in capsys.readouterr().err


def test_detects_entry_point_plugin(monkeypatch):
    fake = types.SimpleNamespace(value="sergak_active.checks")
    monkeypatch.setattr(passive, "entry_points", lambda group: [fake])
    assert any("plaginlari" in p for p in passive.check_image())


def test_server_environment_has_only_passive_checks():
    """Server muhiti (API testlari yuguradigan muhit): plagin yo'q, hammasi passiv."""
    import importlib.util
    from importlib.metadata import entry_points

    from sergak import registry
    from sergak.checks.base import Phase

    assert importlib.util.find_spec("sergak_active") is None
    with pytest.raises(ModuleNotFoundError):
        import sergak_active.checks  # noqa: F401
    assert list(entry_points(group=registry.ENTRY_POINT_GROUP)) == []
    checks = registry.available_checks()
    assert checks and all(c.phase is Phase.PASSIVE for c in checks)
    assert registry.plugins() == {}
    passive.assert_passive()
