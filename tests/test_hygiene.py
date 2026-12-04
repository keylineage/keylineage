"""Repository hygiene invariants: top-level imports, top-of-file constants, and mutation-check exclusion."""

from __future__ import annotations

import ast
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXCLUDED_FILES = frozenset({"scripts/mutation_check.py"})
UPPERCASE_NAME = re.compile(r"^_?[A-Z][A-Z0-9_]*$")


def _iter_python_files(*globs: str) -> list[Path]:
    paths: list[Path] = []
    for pattern in globs:
        for path in sorted(ROOT.glob(pattern)):
            rel = path.relative_to(ROOT).as_posix()
            if rel not in EXCLUDED_FILES:
                paths.append(path)
    return paths


def _assigned_names(stmt: ast.stmt) -> list[str]:
    if isinstance(stmt, ast.Assign):
        return [target.id for target in stmt.targets if isinstance(target, ast.Name)]
    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
        return [stmt.target.id]
    return []


def test_no_inline_imports() -> None:
    violations: list[str] = []
    for path in _iter_python_files("src/keylineage/**/*.py", "tests/**/*.py", "scripts/**/*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        top_level_ids = {id(stmt) for stmt in tree.body}
        rel = path.relative_to(ROOT).as_posix()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)) and id(node) not in top_level_ids:
                violations.append(f"{rel}:{node.lineno}")
    assert violations == []


def test_pure_constants_are_defined_at_top_of_source_modules() -> None:
    violations: list[str] = []
    for path in _iter_python_files("src/keylineage/**/*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        rel = path.relative_to(ROOT).as_posix()
        seen_def = False
        local_defs: set[str] = set()
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                seen_def = True
                local_defs.add(stmt.name)
                continue
            if not seen_def:
                continue
            names = _assigned_names(stmt)
            if not names:
                continue
            value = getattr(stmt, "value", None)
            referenced = (
                {node.id for node in ast.walk(value) if isinstance(node, ast.Name)}
                if value is not None
                else set()
            )
            if referenced & local_defs:
                local_defs.update(names)
                continue
            for name in names:
                if UPPERCASE_NAME.match(name):
                    violations.append(f"{rel}:{stmt.lineno} ({name})")
    assert violations == []


def test_mutation_check_is_omitted_from_hygiene_tooling() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    ruff_exclude = pyproject["tool"]["ruff"]["extend-exclude"]
    mypy_files = pyproject["tool"]["mypy"]["files"]
    deptry_exclude = pyproject["tool"]["deptry"]["exclude"]
    pre_commit = (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")

    assert "scripts/mutation_check.py" in ruff_exclude
    assert mypy_files == ["src/keylineage"]
    assert "scripts" in deptry_exclude
    assert "scripts/mutation_check\\.py" in pre_commit
