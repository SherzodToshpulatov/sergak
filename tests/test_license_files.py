"""LICENSE/NOTICE: ildizdagi nusxa yagona manba.

api/ va sergak-active/ alohida paketlar: setuptools license-files yo'li paket
papkasidan tashqariga chiqolmaydi, shuning uchun ularda nusxa turadi. Nusxalar
ildizdagidan farq qilmasligi va har bir pyproject ularni sdist/wheel'ga
kiritishi shu yerda tekshiriladi."""
from pathlib import Path

import pytest

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = [ROOT, ROOT / "api", ROOT / "sergak-active"]


@pytest.mark.parametrize("name", ["LICENSE", "NOTICE"])
@pytest.mark.parametrize("pkg", PACKAGES[1:], ids=lambda p: p.name)
def test_copies_match_root(pkg, name):
    assert (pkg / name).read_bytes() == (ROOT / name).read_bytes()


@pytest.mark.parametrize("pkg", PACKAGES, ids=lambda p: p.name)
def test_pyproject_declares_apache(pkg):
    project = tomllib.loads((pkg / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["license"] == "Apache-2.0"
    assert project["license-files"] == ["LICENSE", "NOTICE"]
