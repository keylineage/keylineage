"""Tests for CrossHair symbolic verification and icontract runtime contract enforcement."""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import icontract
import pytest

from keylineage.evidence import _csv_safe, _positive_int
from keylineage.lines import LineIndex
from keylineage.naming.spans import _line_of_byte
from keylineage.risk import tier_of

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
crosshair_check = _load_script("crosshair_check")


def test_crosshair_targets_resolve_to_existing_symbols() -> None:
    for target in crosshair_check.CROSSHAIR_TARGETS:
        parts = target.split(".")
        mod = None
        split = len(parts)
        while split > 0:
            try:
                mod = importlib.import_module(".".join(parts[:split]))
                break
            except ModuleNotFoundError:
                split -= 1
        assert mod is not None, target
        obj: object = mod
        for attr in parts[split:]:
            obj = getattr(obj, attr)
        assert obj is not None


def test_crosshair_check_confirms_risk_tier_of_over_all_paths(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = crosshair_check.main(["--targets", "keylineage.risk.tier_of", "--report-all"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Confirmed over all paths." in out
    assert "verified 1 target(s) with 0 counterexamples" in out


def test_crosshair_catches_subtle_off_by_one_bug(tmp_path: Path) -> None:
    buggy = tmp_path / "buggy_thresholds.py"
    buggy.write_text(
        "import icontract\n\n"
        "@icontract.ensure(lambda score, result: score < 90 or result == 'critical')\n"
        "def tier_of(score: int) -> str:\n"
        "    if score > 90:\n"
        "        return 'critical'\n"
        "    return 'high'\n",
        encoding="utf-8",
    )
    run = crosshair_check.run_crosshair(
        ["buggy_thresholds.tier_of"],
        pythonpath=tmp_path,
    )
    assert run.returncode == 1
    assert "tier_of(90)" in run.stdout


def test_crosshair_check_diff_scoping_and_list_targets(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert crosshair_check.module_for_rel("src/keylineage/risk.py") == "keylineage.risk"
    assert (
        crosshair_check.module_for_rel("src/keylineage/naming/__init__.py") == "keylineage.naming"
    )

    rc = crosshair_check.main(["--list-targets"])
    assert rc == 0
    listed = capsys.readouterr().out.splitlines()
    assert "keylineage.risk.tier_of" in listed

    def git(*args: str) -> str:
        res = subprocess.run(
            ["git", "-C", str(tmp_path), *args],
            check=True,
            capture_output=True,
            text=True,
        )
        return res.stdout.strip()

    git("init", "-q")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Test")
    mod = tmp_path / "src" / "keylineage" / "risk.py"
    mod.parent.mkdir(parents=True)
    mod.write_text("x = 1\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-q", "-m", "base")
    base = git("rev-parse", "HEAD")

    mod.write_text("x = 2\n", encoding="utf-8")
    diff_mods = crosshair_check.changed_modules_from_git(tmp_path, base)
    assert diff_mods == {"keylineage.risk"}
    scoped = crosshair_check.select_targets(diff_modules=diff_mods)
    assert scoped and all(t.startswith("keylineage.risk.") for t in scoped)

    empty = crosshair_check.select_targets(diff_modules={"keylineage.nonexistent"})
    assert empty == []

    monkeypatch.setattr(crosshair_check, "changed_modules_from_git", lambda _repo, _base: set())
    assert crosshair_check.main(["--diff", "HEAD"]) == 0
    assert "0 targets in scope" in capsys.readouterr().out


def test_icontract_preconditions_and_postconditions_kill_invalid_calls_and_mutants(
    tmp_path: Path,
) -> None:
    index = LineIndex("alpha\nbeta")
    with pytest.raises(icontract.ViolationError):
        index.line_of(-1)
    with pytest.raises(icontract.ViolationError):
        index.start_of(0)
    with pytest.raises(icontract.ViolationError):
        index.start_of(3)
    with pytest.raises(icontract.ViolationError):
        _line_of_byte([0], -1)

    assert _csv_safe("=SUM(A1)") == "'=SUM(A1)"
    assert _positive_int(True) == 0
    assert tier_of(90) == "critical"

    # Mutate `risk.py`'s `score >= 90` into `score > 90` via AST mutation: the `@ensure`
    # postcondition kills the mutant immediately when `tier_of(90)` executes, before any
    # external test assertion runs.
    risk_src = Path(crosshair_check.SRC_DIR / "keylineage" / "risk.py").read_text(encoding="utf-8")
    _, tier_start = inspect.getsourcelines(tier_of)
    tier_lines, _ = inspect.getsourcelines(tier_of)
    tier_end = tier_start + len(tier_lines) - 1
    mutants = [
        m
        for m in ast_mutation.generate_mutants(
            risk_src, "src/keylineage/risk.py", lines=range(tier_start, tier_end + 1)
        )
        if m.kind == "compare" and m.op == "gte_to_gt"
    ]
    assert len(mutants) == 4, mutants
    mutated_src = ast_mutation.apply_mutant(risk_src, mutants[0])
    mutated_file = tmp_path / "mutated_risk.py"
    mutated_file.write_text(mutated_src, encoding="utf-8")
    ns: dict[str, object] = {}
    exec(compile(mutated_src, str(mutated_file), "exec"), ns)  # noqa: S102
    mutated_tier_of = ns["tier_of"]
    assert callable(mutated_tier_of)
    # Call with the exact boundary value (90, 70, 45, or 20) matching the mutated branch:
    # the contract violation fires directly inside the mutated function without needing asserts.
    with pytest.raises(icontract.ViolationError):
        for boundary in (90, 70, 45, 20):
            mutated_tier_of(boundary)
