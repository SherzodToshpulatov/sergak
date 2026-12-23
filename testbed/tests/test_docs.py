"""Markdown in testbed/: relative links and anchors resolve, referenced files and test
names exist, the documented commands match the code, and the README status matches the
experiments in published/."""
from __future__ import annotations

import json
import re
import unicodedata

import pytest

import run_experiment as rx
from conftest import TESTBED

DOCS = sorted(TESTBED.rglob("*.md"))
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


def slug(heading: str) -> str:
    """GitHub-style anchor of a Markdown heading."""
    text = unicodedata.normalize("NFKD", heading.strip().lower())
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(path):
    text = re.sub(r"```.*?```", "", path.read_text(encoding="utf-8"), flags=re.S)
    return {slug(m.group(1)) for m in re.finditer(r"^#{1,6}\s+(.+)$", text, re.M)}


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: str(p.relative_to(TESTBED)))
def test_relative_links_resolve(doc):
    text = re.sub(r"```.*?```", "", doc.read_text(encoding="utf-8"), flags=re.S)
    for target in LINK.findall(text):
        if re.match(r"^[a-z]+:", target):
            continue
        file_part, _, anchor = target.partition("#")
        dest = (doc.parent / file_part).resolve() if file_part else doc
        assert dest.exists(), f"{doc.name}: broken link {target}"
        if anchor:
            assert anchor in anchors(dest), f"{doc.name}: missing anchor {target}"


def test_referenced_tests_exist():
    for doc in DOCS:
        for path, name in re.findall(r"tests/(test_\w+\.py)::(test_\w+)",
                                     doc.read_text(encoding="utf-8")):
            source = (TESTBED / "tests" / path).read_text(encoding="utf-8")
            assert f"def {name}(" in source, (doc.name, path, name)


def test_documented_scan_commands_match_the_runner(gt):
    readme = (TESTBED / "README.md").read_text(encoding="utf-8")
    plan = {s["url"]: s for s in rx.plan_scans(gt, {t["group"] for t in gt["targets"].values()},
                                                {"direct", "seeded"})}
    documented = re.findall(r"^sergak active (\S+) --scope (\S+) (.*?)(?:\s+#.*)?$", readme, re.M)
    assert len(documented) >= 8
    for url, scope, rest in documented:
        assert url in plan, url
        assert scope == plan[url]["scope"], url
        assert ("--active-vuln" in rest) == plan[url]["active_vuln"], url
        assert "--allow-private" in rest and "--budget 500" in rest


# --- README status == testbed/published/ ----------------------------------------------

def published_experiments() -> dict:
    """Directory (relative to published/) -> metadata.json, nested runs included."""
    root = TESTBED / "published"
    return {str(p.parent.relative_to(root)): json.loads(p.read_text(encoding="utf-8"))
            for p in sorted(root.rglob("metadata.json"))}


def table(header: str) -> list[list[str]]:
    """Cells of the only README table whose header row starts with `header`."""
    lines = (TESTBED / "README.md").read_text(encoding="utf-8").splitlines()
    starts = [i for i, line in enumerate(lines) if line.startswith(header)]
    assert len(starts) == 1, f"{header!r}: {len(starts)} tables"
    rows = []
    for line in lines[starts[0] + 2:]:
        if not line.startswith("|"):
            break
        rows.append([c.strip() for c in line.strip("|").split("|")])
    assert rows, header
    return rows


def code(cell: str) -> list[str]:
    return re.findall(r"`([^`]+)`", cell)


def test_published_experiments_table_matches_metadata():
    published = published_experiments()
    assert published
    rows = table("| Experiment | Experiment ID |")
    documented = {}
    for name, exp_id, groups, plugin, active, core in rows:
        assert LINK.findall(name) == [f"published/{code(name)[0]}/"], name
        documented[code(name)[0]] = (code(exp_id), code(groups), plugin, code(active), code(core))
    assert len(documented) == len(rows), "duplicate experiment"
    assert documented == {
        d: ([m["experiment_id"]], sorted(m["scan_configuration"]["groups"]),
            m["scanner"]["plugin_version"], [m["scanner"]["active_rules_version"]],
            [m["scanner"]["rules_version"]])
        for d, m in published.items()}


def test_every_published_directory_is_an_experiment_with_results():
    root = TESTBED / "published"
    published = published_experiments()
    assert {p.name for p in root.iterdir() if p.is_dir()} == {d for d in published if "/" not in d}
    for d in published:
        for name in ("summary.md", "evaluation.json", "scans.tar.gz"):
            assert (root / d / name).is_file(), f"{d}/{name}"


def test_target_group_status_matches_published_experiments(gt):
    runs: dict = {t["group"]: [] for t in gt["targets"].values()}
    for d, m in published_experiments().items():
        for group in m["scan_configuration"]["groups"]:
            runs.setdefault(group, []).append(d)
    documented = {}
    for group, status, experiments in table("| Target group | Status |"):
        assert status in ("Run", "**NOT RUN**"), (group, status)
        assert (status == "Run") == bool(code(experiments)), group
        documented[code(group)[0]] = sorted(code(experiments))
    assert documented == {g: sorted(d) for g, d in runs.items()}


def test_readme_does_not_deny_the_published_results():
    readme = " ".join((TESTBED / "README.md").read_text(encoding="utf-8").split())
    assert published_experiments()
    for stale in ("No experimental results exist yet", "No live run has been performed",
                  "NOT RUN — Docker unavailable"):
        assert stale not in readme, stale


def test_current_version_matches_the_code():
    """Read from the sources: the plugin need not be installed."""
    def constant(path, name):
        text = (TESTBED.parent / path).read_text(encoding="utf-8")
        return re.search(rf'^{name} = "([^"]+)"', text, re.M).group(1)

    core = constant("sergak/__init__.py", "__version__")
    rules = constant("sergak/__init__.py", "RULES_VERSION")
    plugin = constant("sergak-active/sergak_active/__init__.py", "__version__")
    active = constant("sergak-active/sergak_active/rules/__init__.py", "ACTIVE_RULES_VERSION")
    readme = " ".join((TESTBED / "README.md").read_text(encoding="utf-8").split())
    assert (f"plugin `sergak-active` {plugin} (`{active}`), "
            f"core `sergak` {core} (`{rules}`)") in readme
    assert (f"Current: core `sergak` {core} (`{rules}`) and "
            f"`sergak-active` {plugin} (`{active}`)") in readme
