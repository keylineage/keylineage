"""AST-based mutation testing engine with git diff-scoped PR execution.

Replaces brittle literal-string patching with Python `ast` rewrites (`ast.parse` + `ast.unparse`)
that survive formatting and refactoring changes, and scopes PR execution to the exact lines
modified since a base commit (`--diff BASE`).

Examples:
    # Dry-run: generate and syntax-verify AST mutants for changed lines since origin/main
    uv run python scripts/ast_mutation.py --diff origin/main --dry-run

    # Execute diff-scoped AST mutants in CI (capped at 40 mutants)
    uv run python scripts/ast_mutation.py --diff origin/main --max-mutants 40

    # Mutate specific source files against targeted tests
    uv run python scripts/ast_mutation.py --files src/keylineage/risk.py --tests tests/test_risk.py
"""

from __future__ import annotations

import argparse
import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from pathlib import Path
from queue import Empty, Queue

REPO = Path(__file__).resolve().parent.parent
SRC_PREFIX = "src/keylineage/"
PYTEST = [
    sys.executable,
    "-B",
    "-m",
    "pytest",
    "-q",
    "-x",
    "-p",
    "no:cacheprovider",
    "--no-header",
    "--tb=no",
]

_DIFF_FILE = re.compile(r"^\+\+\+ b/(.+)$")
_DIFF_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

_COMPARE_FLIPS: dict[type[ast.cmpop], tuple[str, type[ast.cmpop], str]] = {
    ast.Eq: ("eq_to_neq", ast.NotEq, "== -> !="),
    ast.NotEq: ("neq_to_eq", ast.Eq, "!= -> =="),
    ast.Lt: ("lt_to_lte", ast.LtE, "< -> <="),
    ast.LtE: ("lte_to_lt", ast.Lt, "<= -> <"),
    ast.Gt: ("gt_to_gte", ast.GtE, "> -> >="),
    ast.GtE: ("gte_to_gt", ast.Gt, ">= -> >"),
    ast.In: ("in_to_not_in", ast.NotIn, "in -> not in"),
    ast.NotIn: ("not_in_to_in", ast.In, "not in -> in"),
    ast.Is: ("is_to_is_not", ast.IsNot, "is -> is not"),
    ast.IsNot: ("is_not_to_is", ast.Is, "is not -> is"),
}


@dataclass(frozen=True)
class Mutant:
    """One deterministic AST mutation targeting a specific node in a Python source file."""

    rel: str
    lineno: int
    kind: str
    op: str
    description: str
    node_index: int

    @property
    def label(self) -> str:
        return f"{self.rel}:{self.lineno} [{self.kind}] {self.description}"


def _is_int_literal(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    )


def _is_bool_literal(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, bool)


def _is_type_checking_guard(node: ast.If) -> bool:
    test = node.test
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    return isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"


def _is_contract_decorator(node: ast.expr) -> bool:
    """Return whether `node` is an `icontract` runtime contract decorator."""
    target = node.func if isinstance(node, ast.Call) else node
    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
        return target.value.id == "icontract" and target.attr in (
            "require",
            "ensure",
            "invariant",
        )
    if isinstance(target, ast.Name):
        return target.id in ("require", "ensure", "invariant")
    return False


def _iter_executable_nodes(tree: ast.AST) -> list[ast.AST]:
    """Deterministic preorder traversal of executable AST nodes (skipping annotations, contracts & TYPE_CHECKING)."""
    ordered: list[ast.AST] = []

    def visit(node: ast.AST) -> None:
        ordered.append(node)
        if isinstance(node, ast.If) and _is_type_checking_guard(node):
            return
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            for dec in node.decorator_list:
                if not _is_contract_decorator(dec):
                    visit(dec)
            for default in (
                *node.args.defaults,
                *(d for d in node.args.kw_defaults if d is not None),
            ):
                visit(default)
            for stmt in node.body:
                visit(stmt)
            return
        if isinstance(node, ast.ClassDef):
            for dec in node.decorator_list:
                if not _is_contract_decorator(dec):
                    visit(dec)
            for base in node.bases:
                visit(base)
            for kw in node.keywords:
                visit(kw)
            for stmt in node.body:
                visit(stmt)
            return
        if isinstance(node, ast.AnnAssign):
            visit(node.target)
            if node.value is not None:
                visit(node.value)
            return
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(tree)
    return ordered


def generate_mutants(
    source: str,
    rel: str,
    *,
    lines: Collection[int] | None = None,
) -> list[Mutant]:
    """Generate deterministic AST mutants for `source`, optionally scoped to `lines`."""
    tree = ast.parse(source)
    nodes = _iter_executable_nodes(tree)
    mutants: list[Mutant] = []
    wanted = set(lines) if lines is not None else None

    for idx, node in enumerate(nodes):
        lineno = getattr(node, "lineno", 0)
        if lineno <= 0 or (wanted is not None and lineno not in wanted):
            continue

        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            spec = _COMPARE_FLIPS.get(type(node.ops[0]))
            if spec is not None:
                op_code, _, desc = spec
                mutants.append(Mutant(rel, lineno, "compare", op_code, desc, idx))
        elif isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                mutants.append(Mutant(rel, lineno, "boolop", "and_to_or", "and -> or", idx))
            elif isinstance(node.op, ast.Or):
                mutants.append(Mutant(rel, lineno, "boolop", "or_to_and", "or -> and", idx))
        elif isinstance(node, ast.If | ast.IfExp):
            if isinstance(node, ast.If) and _is_type_checking_guard(node):
                continue
            desc = (
                "unwrap not condition"
                if isinstance(node.test, ast.UnaryOp) and isinstance(node.test.op, ast.Not)
                else "negate condition"
            )
            mutants.append(Mutant(rel, lineno, "condition", "negate_test", desc, idx))
        elif isinstance(node, ast.BinOp) and (
            _is_int_literal(node.left) or _is_int_literal(node.right)
        ):
            if isinstance(node.op, ast.Add):
                mutants.append(Mutant(rel, lineno, "binop", "add_to_sub", "+ -> -", idx))
            elif isinstance(node.op, ast.Sub):
                mutants.append(Mutant(rel, lineno, "binop", "sub_to_add", "- -> +", idx))
        elif (
            isinstance(node, ast.Return) and node.value is not None and _is_bool_literal(node.value)
        ):
            assert isinstance(node.value, ast.Constant)
            desc = "return True -> False" if node.value.value else "return False -> True"
            mutants.append(Mutant(rel, lineno, "return", "flip_return_bool", desc, idx))

    return mutants


def apply_mutant(source: str, mutant: Mutant) -> str:
    """Apply `mutant` to `source` via AST rewrite and return valid unparsed Python source."""
    tree = ast.parse(source)
    nodes = _iter_executable_nodes(tree)
    if mutant.node_index >= len(nodes):
        raise IndexError(f"node_index {mutant.node_index} out of range for {mutant.rel}")
    node = nodes[mutant.node_index]

    if mutant.kind == "compare" and isinstance(node, ast.Compare) and len(node.ops) == 1:
        spec = _COMPARE_FLIPS.get(type(node.ops[0]))
        if spec is None or spec[0] != mutant.op:
            raise ValueError(f"compare op mismatch at {mutant.label}")
        node.ops[0] = spec[1]()
    elif mutant.kind == "boolop" and isinstance(node, ast.BoolOp):
        node.op = ast.Or() if mutant.op == "and_to_or" else ast.And()
    elif mutant.kind == "condition" and isinstance(node, ast.If | ast.IfExp):
        if isinstance(node.test, ast.UnaryOp) and isinstance(node.test.op, ast.Not):
            node.test = node.test.operand
        else:
            node.test = ast.UnaryOp(op=ast.Not(), operand=node.test)
    elif mutant.kind == "binop" and isinstance(node, ast.BinOp):
        node.op = ast.Sub() if mutant.op == "add_to_sub" else ast.Add()
    elif (
        mutant.kind == "return"
        and isinstance(node, ast.Return)
        and node.value is not None
        and _is_bool_literal(node.value)
    ):
        assert isinstance(node.value, ast.Constant)
        node.value = ast.Constant(value=not node.value.value)
    else:
        raise ValueError(f"cannot apply mutant {mutant.label} to {type(node).__name__}")

    ast.fix_missing_locations(tree)
    mutated = ast.unparse(tree) + "\n"
    ast.parse(mutated)
    return mutated


def parse_unified_diff(diff_text: str, *, include_prefix: str = SRC_PREFIX) -> dict[str, set[int]]:
    """Parse `git diff -U0` text into `{rel_path: set_of_added_or_modified_lines}`."""
    changed: dict[str, set[int]] = {}
    current_file = ""
    for raw_line in diff_text.splitlines():
        file_match = _DIFF_FILE.match(raw_line)
        if file_match is not None:
            path = file_match.group(1)
            current_file = path if path.startswith(include_prefix) and path.endswith(".py") else ""
            continue
        if not current_file:
            continue
        hunk_match = _DIFF_HUNK.match(raw_line)
        if hunk_match is not None:
            start = int(hunk_match.group(1))
            count = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
            if count > 0:
                changed.setdefault(current_file, set()).update(range(start, start + count))
    return changed


def changed_lines_from_git(
    repo: Path, base: str, *, include_prefix: str = SRC_PREFIX
) -> dict[str, set[int]]:
    """Run `git diff -U0` against `base` and return modified `.py` lines under `include_prefix`."""
    mb = subprocess.run(
        ["git", "-C", str(repo), "merge-base", base, "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if mb.returncode == 0 and mb.stdout.strip():
        run = subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "diff",
                "-U0",
                "--no-color",
                mb.stdout.strip(),
                "--",
                include_prefix,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    else:
        run = subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "diff",
                "-U0",
                "--no-color",
                base,
                "HEAD",
                "--",
                include_prefix,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    if run.returncode != 0:
        raise RuntimeError(f"git diff against {base!r} failed: {run.stderr.strip()}")
    return parse_unified_diff(run.stdout, include_prefix=include_prefix)


def select_mutants(mutants: Sequence[Mutant], max_mutants: int) -> list[Mutant]:
    """Deterministically cap `mutants` to `max_mutants` via even stride sampling."""
    if max_mutants <= 0 or len(mutants) <= max_mutants:
        return list(mutants)
    step = len(mutants) / max_mutants
    return [mutants[int(i * step)] for i in range(max_mutants)]


def _verdict(run: subprocess.CompletedProcess[str]) -> str:
    if run.returncode == 0:
        return "missed"
    if run.returncode == 1:
        return "caught"
    if run.returncode == 2 and (
        ("error" in run.stdout and "during collection" in run.stdout)
        or re.search(r"\b[0-9]+ failed\b", run.stdout) is not None
    ):
        return "caught"
    return "error"


def _candidate_tests_for(repo: Path, rel: str) -> list[str]:
    """Fast heuristic mapping `src/keylineage/<stem>.py` to likely matching test files."""
    stem = Path(rel).stem
    tests_dir = repo / "tests"
    if not tests_dir.is_dir():
        return []
    matches = sorted(
        f"tests/{p.name}"
        for p in tests_dir.glob("test_*.py")
        if stem in p.stem or p.stem.removeprefix("test_") in stem
    )
    return matches


def run_mutants(
    repo: Path,
    mutants: Sequence[Mutant],
    *,
    jobs: int = 0,
    tests: Sequence[str] = (),
    timeout: int = 120,
) -> tuple[list[Mutant], list[Mutant], list[str]]:
    """Execute `mutants` in isolated repository copies and return `(caught, survived, errors)`."""
    if not mutants:
        return [], [], []
    workers = jobs or max(1, min(os.cpu_count() or 1, len(mutants), 4))
    each = max(1, (os.cpu_count() or 1) // workers)
    per_run = ["-n", str(each) if each > 1 else "0"]
    env = {**os.environ, "KEYLINEAGE_FUZZ_CASES": "10", "PYTHONDONTWRITEBYTECODE": "1"}
    ignore_pat = shutil.ignore_patterns(
        ".venv", ".git", "__pycache__", ".pytest_cache", ".coverage*"
    )

    caught: list[Mutant] = []
    survived: list[Mutant] = []
    errors: list[str] = []
    lock = threading.Lock()
    done = [0]

    with tempfile.TemporaryDirectory() as scratch:
        base = Path(scratch) / "base"
        shutil.copytree(repo, base, ignore=ignore_pat)

        queue: Queue[Mutant] = Queue()
        for item in mutants:
            queue.put(item)

        def worker(index: int) -> None:
            tree = Path(scratch) / f"tree{index}"
            shutil.copytree(base, tree, ignore=ignore_pat)
            src_path = str(tree / "src")
            existing_pp = env.get("PYTHONPATH", "")
            worker_env = {
                **env,
                "PYTHONPATH": f"{src_path}{os.pathsep}{existing_pp}" if existing_pp else src_path,
            }
            while True:
                try:
                    mutant = queue.get_nowait()
                except Empty:
                    return
                target = tree / mutant.rel
                original = target.read_text(encoding="utf-8")
                mutated = apply_mutant(original, mutant)
                target.write_text(mutated, encoding="utf-8")
                try:
                    selected = list(tests) or _candidate_tests_for(tree, mutant.rel)
                    verdict = "missed"
                    how = "all"
                    if selected:
                        how = f"{len(selected)} file(s)"
                        try:
                            run = subprocess.run(
                                [*PYTEST, *per_run, *selected],
                                cwd=tree,
                                env=worker_env,
                                capture_output=True,
                                text=True,
                                timeout=timeout,
                            )
                            verdict = "missed" if run.returncode in (4, 5) else _verdict(run)
                        except subprocess.TimeoutExpired:
                            verdict = "caught"
                    if verdict == "missed" and not tests:
                        how = f"{how}, then all" if selected else "all"
                        try:
                            run = subprocess.run(
                                [*PYTEST, *per_run],
                                cwd=tree,
                                env=worker_env,
                                capture_output=True,
                                text=True,
                                timeout=timeout * 3,
                            )
                            verdict = _verdict(run)
                        except subprocess.TimeoutExpired:
                            verdict = "caught"
                finally:
                    target.write_text(original, encoding="utf-8")

                with lock:
                    done[0] += 1
                    if verdict == "caught":
                        caught.append(mutant)
                    elif verdict == "missed":
                        survived.append(mutant)
                    else:
                        errors.append(f"{mutant.label} (exit code {run.returncode})")
                    tag = {"caught": "caught  ", "missed": "SURVIVED", "error": "ERROR   "}[verdict]
                    print(f"{tag}  {mutant.label}  ({how}; {done[0]}/{len(mutants)})", flush=True)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    return caught, survived, errors


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ast_mutation.py",
        description="AST-based mutation testing engine with git diff-scoped execution.",
    )
    parser.add_argument(
        "--diff",
        default="",
        metavar="BASE",
        help="only mutate Python lines under src/keylineage/ added or modified since git commit BASE",
    )
    parser.add_argument(
        "--files",
        nargs="*",
        default=[],
        metavar="FILE",
        help="specific relative Python files under src/keylineage/ to mutate",
    )
    parser.add_argument(
        "--max-mutants",
        type=int,
        default=0,
        metavar="N",
        help="deterministically sample at most N mutants (0 for unlimited)",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=0,
        metavar="N",
        help="parallel worker processes/trees",
    )
    parser.add_argument(
        "--tests",
        nargs="*",
        default=[],
        metavar="TEST",
        help="explicit pytest test files/nodeids to run against each mutant",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="generate and syntax-verify mutants without running pytest",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=120,
        metavar="SECONDS",
        help="per-mutant pytest timeout in seconds (default: %(default)s)",
    )
    return parser


def collect_repo_mutants(
    repo: Path,
    *,
    diff_base: str = "",
    files: Sequence[str] = (),
    max_mutants: int = 0,
) -> list[Mutant]:
    """Collect AST mutants across `repo` scoped by `diff_base` and/or explicit `files`."""
    mutants: list[Mutant] = []
    if diff_base:
        changed = changed_lines_from_git(repo, diff_base)
        for rel in sorted(changed):
            if files and rel not in files:
                continue
            path = repo / rel
            if path.is_file():
                mutants.extend(
                    generate_mutants(path.read_text(encoding="utf-8"), rel, lines=changed[rel])
                )
    else:
        targets = (
            sorted(files)
            if files
            else sorted(
                p.relative_to(repo).as_posix() for p in (repo / "src" / "keylineage").rglob("*.py")
            )
        )
        for rel in targets:
            path = repo / rel
            if path.is_file():
                mutants.extend(generate_mutants(path.read_text(encoding="utf-8"), rel))
    return select_mutants(mutants, max_mutants)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    started = time.monotonic()
    mutants = collect_repo_mutants(
        REPO,
        diff_base=args.diff,
        files=args.files,
        max_mutants=args.max_mutants,
    )
    if args.dry_run:
        # Verify every generated mutant parses cleanly via apply_mutant + ast.parse
        by_file: dict[str, list[Mutant]] = {}
        for m in mutants:
            by_file.setdefault(m.rel, []).append(m)
        for rel, file_mutants in sorted(by_file.items()):
            source = (REPO / rel).read_text(encoding="utf-8")
            for m in file_mutants:
                apply_mutant(source, m)
        print(f"AST mutation dry-run: {len(mutants)} valid mutants across {len(by_file)} file(s)")
        return 0

    if not mutants:
        print("AST mutation: 0 mutants in scope; nothing to run.")
        return 0

    caught, survived, errors = run_mutants(
        REPO,
        mutants,
        jobs=args.jobs,
        tests=args.tests,
        timeout=args.timeout,
    )
    elapsed = time.monotonic() - started
    if survived:
        print("\nSURVIVED:\n" + "\n".join(f"  {m.label}" for m in survived))
    if errors:
        print("\nERROR:\n" + "\n".join(f"  {line}" for line in errors))
    print(
        f"\nAST mutation summary: {len(caught)}/{len(mutants)} caught, "
        f"{len(survived)} survived, {len(errors)} errors in {elapsed:.1f}s"
    )
    return 1 if (survived or errors) else 0


if __name__ == "__main__":
    sys.exit(main())
