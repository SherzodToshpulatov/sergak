"""CITATION.cff README'dagi BibTeX va pyproject.toml bilan mos.

CFF sodda YAML (bitta muallif, satr qiymatlar) — PyYAML'siz o'qiladi."""
import re
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[1]


def _cff(key):
    m = re.search(rf'^\s*(?:- )?{key}: "?(.*?)"?$', (ROOT / "CITATION.cff").read_text(encoding="utf-8"), re.M)
    assert m, key
    return m.group(1)


def _bibtex(key):
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    block = re.search(r"@software\{sergak,(.*?)\n\}", readme, re.S).group(1)
    return re.search(rf"^\s*{key}\s*=\s*\{{(.*)\}},?$", block, re.M).group(1)


def test_cff_matches_pyproject_and_readme():
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    assert _cff("version") == version
    assert _cff("type") == "software"
    assert _cff("license") == "Apache-2.0"
    assert _cff("title") == _bibtex("title")
    assert f'{_cff("family-names")}, {_cff("given-names")}' == _bibtex("author")
    assert _cff("affiliation") == _bibtex("note")
    assert _cff("url") == _bibtex("url") == _cff("repository-code")
    assert _cff("date-released")[:4] == _bibtex("year")
