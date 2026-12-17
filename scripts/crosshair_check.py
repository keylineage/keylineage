"""CrossHair symbolic execution verifier for pure `keylineage` contracts.

Runs Z3-backed symbolic execution (`crosshair check`) against pure functions and classes
annotated with `icontract` preconditions, postconditions, and invariants (`@require`,
`@ensure`, `@invariant`), optionally scoped to files modified since a git base commit.

Examples:
    # Verify all contracted pure targets
    uv run python scripts/crosshair_check.py

    # Verify with verbose path confirmation output
    uv run python scripts/crosshair_check.py --report-all

    # Scope symbolic checks to files changed since origin/main
    uv run python scripts/crosshair_check.py --diff origin/main
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SRC_DIR = REPO / "src"

CROSSHAIR_TARGETS: tuple[str, ...] = (
    "keylineage.lines.LineIndex",
    "keylineage.risk.validate_tier",
    "keylineage.risk.tier_of",
    "keylineage.risk.meets_min_risk",
    "keylineage.risk.score_finding",
    "keylineage.risk.sort_key",
    "keylineage.model.unshown",
    "keylineage.model.bounded",
    "keylineage.model.scrubbed",
    "keylineage.model.literal_shape",
    "keylineage.model.ends_as_key",
    "keylineage.model.is_non_secret_name",
    "keylineage.model.attrs",
    "keylineage.copies.label",
    "keylineage.copies.kind_of",
    "keylineage.copies._provider_of_host",
    "keylineage.naming.policy.normalize_segment",
    "keylineage.naming.policy.provider_segment",
    "keylineage.naming.policy.assemble",
    "keylineage.naming.spans._line_starts",
    "keylineage.naming.spans.text_lines",
    "keylineage.naming.spans._line_of_byte",
    "keylineage.naming.spans.apply_spans",
    "keylineage.ignore.Rule.is_expired",
    "keylineage.ignore.apply",
    "keylineage.sarif._rule_name",
    "keylineage.sarif._normalize_uri",
    "keylineage.sarif._physical_location",
    "keylineage.sarif._fingerprint",
    "keylineage.evidence._validate_day",
    "keylineage.evidence._csv_safe",
    "keylineage.evidence._positive_int",
    "keylineage.rotate.argv.refused_at",
    "keylineage.rotate.argv.refusal",
    "keylineage.rotate.guard._bare",
    "keylineage.rotate.guard._same",
    "keylineage.diff._group",
    "keylineage.diff.diff",
)


def module_for_rel(rel: str) -> str:
    """Convert a `src/keylineage/...` relative path to its dotted Python module name."""
    cleaned = rel.removeprefix("src/").removesuffix(".py")
    if cleaned.endswith("/__init__"):
        cleaned = cleaned.removesuffix("/__init__")
    return cleaned.replace("/", ".")


def changed_modules_from_git(repo: Path, base: str) -> set[str]:
    """Return dotted `keylineage.*` module names modified since git commit `base`."""
    mb = subprocess.run(
        ["git", "-C", str(repo), "merge-base", base, "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if mb.returncode == 0 and mb.stdout.strip():
        cmd = [
            "git",
            "-C",
            str(repo),
            "diff",
            "--name-only",
            mb.stdout.strip(),
            "--",
            "src/keylineage/",
        ]
    else:
        cmd = [
            "git",
            "-C",
            str(repo),
            "diff",
            "--name-only",
            base,
            "HEAD",
            "--",
            "src/keylineage/",
        ]
    run = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if run.returncode != 0:
        raise RuntimeError(f"git diff against {base!r} failed: {run.stderr.strip()}")
    return {
        module_for_rel(line.strip())
        for line in run.stdout.splitlines()
        if line.strip().endswith(".py")
    }


def select_targets(
    targets: Sequence[str] = CROSSHAIR_TARGETS,
    *,
    diff_modules: set[str] | None = None,
) -> list[str]:
    """Filter `targets` to those whose module matches `diff_modules` when scoped."""
    if diff_modules is None:
        return list(targets)
    return [
        target
        for target in targets
        if any(target == mod or target.startswith(mod + ".") for mod in diff_modules)
    ]


def run_crosshair(
    targets: Sequence[str],
    *,
    per_condition_timeout: float = 1.0,
    per_path_timeout: float = 0.5,
    max_uninteresting_iterations: int = 5,
    report_all: bool = False,
    list_targets: bool = False,
    pythonpath: Path = SRC_DIR,
) -> subprocess.CompletedProcess[str]:
    """Execute `crosshair check` on `targets` and return the completed process."""
    cmd = [
        sys.executable,
        "-m",
        "crosshair",
        "check",
        f"--per_condition_timeout={per_condition_timeout}",
        f"--per_path_timeout={per_path_timeout}",
        f"--max_uninteresting_iterations={max_uninteresting_iterations}",
    ]
    if report_all:
        cmd.append("--report_all")
    if list_targets:
        cmd.append("--list_targets")
    cmd.extend(targets)

    existing_pp = os.environ.get("PYTHONPATH", "")
    src_str = str(pythonpath)
    env = {
        **os.environ,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": f"{src_str}{os.pathsep}{existing_pp}" if existing_pp else src_str,
    }
    return subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crosshair_check.py",
        description="Run CrossHair (Z3) symbolic verification on contracted keylineage functions.",
    )
    parser.add_argument(
        "--targets",
        nargs="*",
        default=[],
        metavar="TARGET",
        help="explicit dotted module/class/function targets (defaults to CROSSHAIR_TARGETS)",
    )
    parser.add_argument(
        "--diff",
        default="",
        metavar="BASE",
        help="only check targets in Python modules modified since git commit BASE",
    )
    parser.add_argument(
        "--per-condition-timeout",
        type=float,
        default=1.0,
        metavar="SECONDS",
        help="CrossHair per-condition CPU timeout in seconds (default: %(default)s)",
    )
    parser.add_argument(
        "--per-path-timeout",
        type=float,
        default=0.5,
        metavar="SECONDS",
        help="CrossHair per-path CPU timeout in seconds (default: %(default)s)",
    )
    parser.add_argument(
        "--max-uninteresting-iterations",
        type=int,
        default=5,
        metavar="N",
        help="CrossHair max consecutive uninteresting iterations (default: %(default)s)",
    )
    parser.add_argument(
        "--report-all",
        action="store_true",
        help="report every checked postcondition (including Confirmed / Not confirmed)",
    )
    parser.add_argument(
        "--list-targets",
        action="store_true",
        help="list symbolic execution targets without running Z3",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    base_targets = args.targets or CROSSHAIR_TARGETS
    diff_modules = changed_modules_from_git(REPO, args.diff) if args.diff else None
    targets = select_targets(base_targets, diff_modules=diff_modules)
    if not targets:
        print("CrossHair check: 0 targets in scope; nothing to verify.")
        return 0
    if args.list_targets:
        for target in targets:
            print(target)
        return 0

    result = run_crosshair(
        targets,
        per_condition_timeout=args.per_condition_timeout,
        per_path_timeout=args.per_path_timeout,
        max_uninteresting_iterations=args.max_uninteresting_iterations,
        report_all=args.report_all,
    )
    if result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    if result.stderr:
        print(result.stderr, file=sys.stderr, end="" if result.stderr.endswith("\n") else "\n")

    if result.returncode == 0:
        print(f"CrossHair check: verified {len(targets)} target(s) with 0 counterexamples.")
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
