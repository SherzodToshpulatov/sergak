"""Markdown in testbed/: relative links and anchors resolve, referenced files and test
names exist, and the documented commands match the code."""
from __future__ import annotations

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


def test_division_of_work_is_explicit():
    readme = (TESTBED / "README.md").read_text(encoding="utf-8")
    assert readme.count("NOT RUN — Docker unavailable") >= 3
    assert "No experimental results exist yet" in readme
