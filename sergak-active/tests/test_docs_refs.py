"""docs/active-scanner havolalari kod bilan mos: har bir `fayl.py::nom` da fayl mavjud va
nom unda aniqlangan (funksiya, klass, klass a'zosi yoki modul darajasidagi o'zgaruvchi);
har bir nisbiy Markdown havolasi mavjud faylga, #langar esa mavjud sarlavhaga olib boradi.
Hujjat koddan orqada qolsa (nom o'zgardi, test o'chirildi) — CI shu yerda yiqiladi."""
import ast
import re
from functools import lru_cache
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs" / "active-scanner"
# Hujjatlar qisqa yo'l ishlatadi (`survey.py`, `tests/test_a2.py`): shu ildizlardan izlanadi.
SEARCH_ROOTS = (ROOT, ROOT / "sergak-active", ROOT / "sergak-active" / "sergak_active",
                ROOT / "sergak-active" / "tests", ROOT / "testbed")

CODE_RE = re.compile(r"`([^`\n]+)`")
REF_RE = re.compile(r"^([A-Za-z0-9_./-]+\.py)?::([A-Za-z_][A-Za-z0-9_.]*)")
LINK_RE = re.compile(r"\]\(([^)\s]+)\)")


def doc_files():
    return sorted(DOCS.rglob("*.md"))


def test_docs_exist():
    assert DOCS.is_dir() and len(doc_files()) >= 10


def resolve(path: str) -> Path | None:
    for base in SEARCH_ROOTS:
        candidate = base / path
        if candidate.is_file():
            return candidate
    return None


@lru_cache(maxsize=None)
def defined_names(path: Path) -> frozenset:
    """Modul darajasidagi nomlar va 'Klass.a'zo' juftlari."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = set()

    def targets(node):
        if isinstance(node, ast.Assign):
            return [t for t in node.targets]
        if isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            return [node.target]
        return []

    def flat(t):
        if isinstance(t, ast.Name):
            yield t.id
        elif isinstance(t, (ast.Tuple, ast.List)):
            for e in t.elts:
                yield from flat(e)

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        names.add(f"{node.name}.{item.name}")
                    for t in targets(item):
                        names.update(f"{node.name}.{n}" for n in flat(t))
        for t in targets(node):
            names.update(flat(t))
    return frozenset(names)


def code_refs():
    """(hujjat, qator, fayl, nom, klass). '::nom' (faylsiz) — shu qatordagi oldingi faylga;
    oldingi havola 'Klass.a'zo' bo'lsa, '::nom' shu klass a'zosi ham bo'lishi mumkin."""
    out = []
    for doc in doc_files():
        for lineno, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            current, owner = None, None
            for span in CODE_RE.findall(line):
                m = REF_RE.match(span.strip())
                if not m:
                    continue
                path, name = m.group(1) or current, m.group(2)
                if m.group(1) or "." in name:
                    owner = name.split(".")[0] if "." in name else None
                current = path
                if path is not None:
                    out.append((doc.relative_to(DOCS).as_posix(), lineno, path, name,
                                None if m.group(1) else owner))
    return out


REFS = code_refs()


def test_there_are_references_to_check():
    assert len(REFS) > 50


@pytest.mark.parametrize("doc,line,path,name,owner", REFS,
                         ids=[f"{d}:{n}:{p}::{s}" for d, n, p, s, _ in REFS])
def test_code_reference_resolves(doc, line, path, name, owner):
    target = resolve(path)
    assert target is not None, f"{doc}:{line}: {path} topilmadi"
    names = defined_names(target)
    assert name in names or (owner and f"{owner}.{name}" in names), \
        f"{doc}:{line}: {path}::{name} aniqlanmagan"


def slug(heading: str) -> str:
    """GitHub sarlavha langari: kichik harf, belgilar olib tashlanadi, bo'shliq -> '-'."""
    text = re.sub(r"`", "", heading.strip().lower())
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


@lru_cache(maxsize=None)
def anchors(path: Path) -> frozenset:
    out, fenced = set(), False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("```"):
            fenced = not fenced
        elif not fenced and line.startswith("#"):
            out.add(slug(line.lstrip("#")))
    return frozenset(out)


def links():
    out = []
    for doc in doc_files():
        for lineno, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            for href in LINK_RE.findall(line):
                if re.match(r"^[a-z]+:", href):          # http:, mailto: — tashqi
                    continue
                out.append((doc, lineno, href))
    return out


LINKS = links()


@pytest.mark.parametrize("doc,line,href", LINKS,
                         ids=[f"{d.relative_to(DOCS).as_posix()}:{n}:{h}" for d, n, h in LINKS])
def test_relative_link_resolves(doc, line, href):
    path, _, anchor = href.partition("#")
    target = (doc.parent / path).resolve() if path else doc
    where = f"{doc.relative_to(DOCS).as_posix()}:{line}"
    assert target.exists(), f"{where}: {href} — fayl yo'q"
    if anchor and target.suffix == ".md":
        assert anchor in anchors(target), f"{where}: #{anchor} sarlavhasi yo'q"
