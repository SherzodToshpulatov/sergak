"""sergak-active plagini ulanishi — yadro tomoni, plagin O'RNATILMAGAN muhit.

Plagin o'rnatilgan holat sergak-active/tests/ da (alohida muhit) tekshiriladi."""
import ast
import importlib.util
import sys
from pathlib import Path

import pytest

import sergak
from sergak import registry
from sergak.checks.base import Check, Phase
from sergak.cli import main

if sys.version_info >= (3, 11):
    import tomllib
else:                                    # Python 3.10
    import tomli as tomllib

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "sergak-active"
ARGV = ["active", "https://t.example", "--scope", "t.example"]

pytestmark = pytest.mark.skipif(
    importlib.util.find_spec("sergak_active") is not None,
    reason="sergak-active o'rnatilgan: bu testlar plaginsiz muhit uchun")


def toml(path):
    return tomllib.loads(path.read_text(encoding="utf-8"))


def test_cli_without_plugin_says_how_to_install(capsys):
    assert registry.plugins() == {}
    assert main(ARGV) == 3
    out, err = capsys.readouterr()
    assert out == ""
    assert err == "Aktiv skan uchun plagin o'rnatilmagan: pip install sergak-active\n"


class FakeActive(Check):
    check_id, name, phase = "fake_active", "Aktiv", Phase.ACTIVE

    def run(self, evidence):
        return self.unmeasured("soxta")


def test_cli_hands_control_to_loaded_plugin(monkeypatch, capsys):
    """Yadro plaginni faqat registr orqali ko'radi: run_active yuklangan obyektdan olinadi."""
    registry.available_checks()
    monkeypatch.setitem(registry._REGISTRY, "fake_active", FakeActive)
    seen = []

    class Plugin:
        @staticmethod
        def run_active(args):
            seen.append((args.url, args.scope))
            return 7

    monkeypatch.setitem(registry._PLUGINS, "active", Plugin)
    assert main(ARGV) == 7
    assert seen == [("https://t.example", "t.example")]
    assert capsys.readouterr().err == ""


def test_cli_active_check_without_runner_keeps_old_message(monkeypatch, capsys):
    registry.available_checks()
    monkeypatch.setitem(registry._REGISTRY, "fake_active", FakeActive)
    assert main(ARGV) == 3
    assert "hali tatbiq etilmagan" in capsys.readouterr().err


def test_plugin_pins_exact_core_version():
    core, plugin = toml(ROOT / "pyproject.toml"), toml(PLUGIN / "pyproject.toml")
    assert core["project"]["version"] == sergak.__version__
    assert plugin["project"]["name"] == "sergak-active"
    assert plugin["project"]["dependencies"] == [f"sergak=={sergak.__version__}"]


def test_plugin_declares_single_entry_point():
    plugin = toml(PLUGIN / "pyproject.toml")
    assert plugin["project"]["entry-points"] == {
        registry.ENTRY_POINT_GROUP: {"active": "sergak_active.checks"}}
    assert "scripts" not in plugin["project"]              # CLI — faqat `sergak active`
    assert "entry-points" not in toml(ROOT / "pyproject.toml")["project"]


def test_core_never_imports_plugin_by_name():
    files = sorted((ROOT / "sergak").rglob("*.py"))
    assert files
    for f in files:
        text = f.read_text(encoding="utf-8")
        assert "sergak_active" not in text, f               # satr sifatida ham yo'q
        for node in ast.walk(ast.parse(text)):
            names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                     else [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
            assert not any(n.split(".")[0] == "sergak_active" for n in names), f


def test_core_package_excludes_plugin_and_image_does_not_ship_it():
    find = toml(ROOT / "pyproject.toml")["tool"]["setuptools"]["packages"]["find"]
    assert find["include"] == ["sergak", "sergak.*"]
    assert "sergak-active" in (ROOT / ".dockerignore").read_text().split()
    copies = [line for line in (ROOT / "Dockerfile").read_text().splitlines()
              if line.startswith(("COPY", "ADD"))]
    assert copies and not any("active" in line for line in copies)
