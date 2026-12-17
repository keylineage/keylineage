from __future__ import annotations

import ast
import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

_SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"


def _load_script(name: str) -> ModuleType:
    path = _SCRIPTS_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ast_mutation = _load_script("ast_mutation")
mutation_check = _load_script("mutation_check")


def test_generate_and_apply_all_operator_families() -> None:
    source = """from typing import TYPE_CHECKING

if TYPE_CHECKING:
    x: int = 1 + 2

def evaluate(a: int, b: int, items: list[int], flag: bool) -> bool:
    annotated: dict[str, int] = {"n": a + 1}
    total = annotated["n"] - 2
    if not flag:
        return False
    if a == b and a < b or total in items:
        return True
    chosen = a if a is not None else b
    return chosen >= 0
"""
    mutants = ast_mutation.generate_mutants(source, "src/keylineage/sample.py")
    kinds = {m.kind for m in mutants}
    assert kinds == {"compare", "boolop", "condition", "binop", "return"}
    # TYPE_CHECKING block (lines 3-4) must be completely skipped
    assert all(m.lineno >= 6 for m in mutants)
    # Every generated mutant must unparse into syntactically valid Python different from original
    for mutant in mutants:
        mutated = ast_mutation.apply_mutant(source, mutant)
        ast.parse(mutated)
        assert mutated != source

    # Spot-check semantic flip: `return False` -> `return True`
    ret_mutants = [m for m in mutants if m.kind == "return" and "False -> True" in m.description]
    assert len(ret_mutants) == 1
    ns: dict[str, object] = {}
    exec(ast_mutation.apply_mutant(source, ret_mutants[0]), ns)  # noqa: S102
    fn = ns["evaluate"]
    assert callable(fn)
    assert fn(1, 2, [], False) is True


def test_generate_mutants_line_scoping_and_typing_attr_guard() -> None:
    source = """import typing

if typing.TYPE_CHECKING:
    flag = 1 == 2

def f(x: int) -> int:
    if x > 0:
        return x + 1
    return x - 1
"""
    all_mutants = ast_mutation.generate_mutants(source, "src/keylineage/mod.py")
    assert all(m.lineno >= 6 for m in all_mutants)

    scoped = ast_mutation.generate_mutants(source, "src/keylineage/mod.py", lines={8})
    assert len(scoped) == 1
    assert scoped[0].kind == "binop"
    assert scoped[0].op == "add_to_sub"
    assert scoped[0].lineno == 8


def test_generate_mutants_skips_icontract_decorators() -> None:
    source = """import icontract

@icontract.invariant(lambda self: self.value >= 0)
class Counter:
    @icontract.require(lambda delta: delta > 0)
    @icontract.ensure(lambda self, result: result >= 1)
    def bump(self, delta: int) -> int:
        return self.value + 1
"""
    mutants = ast_mutation.generate_mutants(source, "src/keylineage/counter.py")
    assert len(mutants) == 1
    assert mutants[0].lineno == 8
    assert mutants[0].kind == "binop"
    assert mutants[0].op == "add_to_sub"


def test_apply_mutant_error_paths() -> None:
    source = "x = 1 == 2\n"
    mutants = ast_mutation.generate_mutants(source, "src/keylineage/m.py")
    assert len(mutants) == 1

    out_of_range = ast_mutation.Mutant("src/keylineage/m.py", 1, "compare", "eq_to_neq", "x", 999)
    with pytest.raises(IndexError):
        ast_mutation.apply_mutant(source, out_of_range)

    wrong_op = ast_mutation.Mutant(
        "src/keylineage/m.py", 1, "compare", "lt_to_lte", "x", mutants[0].node_index
    )
    with pytest.raises(ValueError, match="compare op mismatch"):
        ast_mutation.apply_mutant(source, wrong_op)

    wrong_kind = ast_mutation.Mutant(
        "src/keylineage/m.py", 1, "return", "flip_return_bool", "x", mutants[0].node_index
    )
    with pytest.raises(ValueError, match="cannot apply mutant"):
        ast_mutation.apply_mutant(source, wrong_kind)


def test_parse_unified_diff_filters_prefix_and_counts() -> None:
    diff_text = """diff --git a/README.md b/README.md
+++ b/README.md
@@ -1,2 +1,3 @@
diff --git a/src/keylineage/a.py b/src/keylineage/a.py
+++ b/src/keylineage/a.py
@@ -10,0 +11,3 @@
@@ -25,2 +28,0 @@
@@ -40 +41 @@
diff --git a/src/keylineage/data.json b/src/keylineage/data.json
+++ b/src/keylineage/data.json
@@ -1 +1,2 @@
diff --git a/tests/test_a.py b/tests/test_a.py
+++ b/tests/test_a.py
@@ -1 +1,5 @@
"""
    changed = ast_mutation.parse_unified_diff(diff_text)
    assert changed == {"src/keylineage/a.py": {11, 12, 13, 41}}


def test_changed_lines_from_git_on_temp_repo(tmp_path: Path) -> None:
    def git(*args: str) -> None:
        subprocess.run(
            ["git", "-C", str(tmp_path), *args],
            check=True,
            capture_output=True,
            text=True,
        )

    git("init", "-q")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Test")
    mod = tmp_path / "src" / "keylineage" / "demo.py"
    mod.parent.mkdir(parents=True)
    mod.write_text("def check(x: int) -> bool:\n    return x > 0\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-q", "-m", "initial")
    base = subprocess.run(
        ["git", "-C", str(tmp_path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    # Modify line 2 and add line 3
    mod.write_text(
        "def check(x: int) -> bool:\n    if x == 0:\n        return False\n    return x > 0\n",
        encoding="utf-8",
    )
    changed = ast_mutation.changed_lines_from_git(tmp_path, base)
    assert changed == {"src/keylineage/demo.py": {2, 3}}

    mutants = ast_mutation.collect_repo_mutants(tmp_path, diff_base=base)
    assert {m.lineno for m in mutants} == {2, 3}

    with pytest.raises(RuntimeError, match="git diff"):
        ast_mutation.changed_lines_from_git(tmp_path, "nonexistent-ref-xyz")


def test_select_mutants_deterministic_stride() -> None:
    items = [
        ast_mutation.Mutant("src/keylineage/a.py", i, "compare", "eq_to_neq", "d", i)
        for i in range(10)
    ]
    assert ast_mutation.select_mutants(items, 0) == items
    assert ast_mutation.select_mutants(items, 20) == items
    sampled = ast_mutation.select_mutants(items, 4)
    assert len(sampled) == 4
    assert [m.lineno for m in sampled] == [0, 2, 5, 7]


def test_run_mutants_catches_and_detects_survivor(tmp_path: Path) -> None:
    src_dir = tmp_path / "src" / "keylineage"
    src_dir.mkdir(parents=True)
    (src_dir / "__init__.py").write_text("", encoding="utf-8")
    (src_dir / "tiny.py").write_text(
        "def is_positive(n: int) -> bool:\n"
        "    return n > 0\n\n"
        "def untested(n: int) -> bool:\n"
        "    return n == 42\n",
        encoding="utf-8",
    )
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_tiny.py").write_text(
        "from keylineage.tiny import is_positive\n\n"
        "def test_positive() -> None:\n"
        "    assert is_positive(1) is True\n"
        "    assert is_positive(0) is False\n",
        encoding="utf-8",
    )
    mutants = ast_mutation.collect_repo_mutants(tmp_path, files=["src/keylineage/tiny.py"])
    assert len(mutants) == 2

    caught, survived, errors = ast_mutation.run_mutants(
        tmp_path, mutants, jobs=1, tests=["tests/test_tiny.py"]
    )
    assert errors == []
    assert [m.lineno for m in caught] == [2]
    assert [m.lineno for m in survived] == [5]


def test_mutation_check_delegates_to_ast_mode(capsys: pytest.CaptureFixture[str]) -> None:
    rc = mutation_check.main(
        ["--files", "src/keylineage/risk.py", "--max-mutants", "5", "--dry-run"]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "AST mutation dry-run: 5 valid mutants across 1 file(s)" in out


def test_ast_mutation_cli_subprocess_dry_run() -> None:
    run = subprocess.run(
        [
            sys.executable,
            "scripts/mutation_check.py",
            "--files",
            "src/keylineage/risk.py",
            "--max-mutants",
            "3",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0
    assert "3 valid mutants" in run.stdout
