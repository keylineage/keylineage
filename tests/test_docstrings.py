"""Every public function says what its arguments and its return value are.

A public function is one whose name, and whose module's and class's names, do not start with `_`, and
which the module exports when it sets `__all__`: the same rule ruff applies to the docstring checks.
A function that takes arguments has an `Args:` section that names each of them. A function that
returns a value has a `Returns:` section. Nested functions, classes and lambdas are not checked, and
a function's own `return` is what counts, not one inside a nested function.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parent.parent / "src" / "keylineage"


def _own_returns_value(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    stack = list(node.body)
    while stack:
        current = stack.pop()
        if isinstance(current, ast.Return) and current.value is not None:
            return True
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(current))
    return False


def _parameters(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    names = [a.arg for a in node.args.args + node.args.kwonlyargs if a.arg not in ("self", "cls")]
    if node.args.vararg:
        names.append("*" + node.args.vararg.arg)
    if node.args.kwarg:
        names.append("**" + node.args.kwarg.arg)
    return names


def _walk(
    body: list[ast.stmt], prefix: str, class_public: bool, exported: set[str] | None
) -> Iterator[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    for node in body:
        if isinstance(node, ast.ClassDef):
            inner_public = class_public and not node.name.startswith("_")
            yield from _walk(node.body, f"{prefix}{node.name}.", inner_public, exported)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not class_public or node.name.startswith("_"):
                continue
            if not prefix and exported is not None and node.name not in exported:
                continue
            yield f"{prefix}{node.name}", node


def _public_functions() -> Iterator[tuple[str, str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    for path in sorted(SOURCE.rglob("*.py")):
        if path.stem.startswith("_"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        exported: set[str] | None = None
        for node in tree.body:
            is_all = isinstance(node, ast.Assign) and any(
                getattr(t, "id", "") == "__all__" for t in node.targets
            )
            if is_all and isinstance(node.value, (ast.List, ast.Tuple)):
                exported = {e.value for e in node.value.elts if isinstance(e, ast.Constant)}
        shown = str(path.relative_to(SOURCE.parent.parent))
        for name, node in _walk(tree.body, "", True, exported):
            yield shown, name, node


CASES = list(_public_functions())


@pytest.mark.parametrize(("file", "name", "node"), CASES, ids=[f"{f}::{n}" for f, n, _ in CASES])
def test_a_public_function_documents_every_argument_and_its_return(file, name, node):
    doc = ast.get_docstring(node) or ""
    params = _parameters(node)
    if params:
        assert "Args:" in doc, f"{file}:{name} takes {params} and has no Args section"
        for param in params:
            assert re.search(rf"^\s+{re.escape(param)}: \S", doc, re.MULTILINE), (
                f"{file}:{name} has no Args entry for {param}"
            )
    if _own_returns_value(node):
        assert "Returns:" in doc, f"{file}:{name} returns a value and has no Returns section"


def test_the_walk_reaches_the_public_entry_points():
    # Guard against the walk silently checking nothing: these entry points must be among the cases.
    names = {name for _, name, _ in CASES}
    assert {"scan", "audit", "link", "to_json", "apply_plan"} <= names
