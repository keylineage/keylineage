"""Every program keylineage starts runs in a fresh, empty folder, not the one it was started in (the audit of 2026-12-05).

A Databricks bundle (`databricks.yml`) in the folder a user stands in, or above it, would send a Databricks command's
token and value to the bundle's workspace; a `knack.py` there would run as Homebrew's `az`.
"""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path

import pytest

from keylineage import probe, verify, workdir
from keylineage.rotate import run as rotate_run
from keylineage.rotate.http import unshared

# A stand-in for every tool: it logs where it runs, what that folder holds, the first bundle file it would find there or
# above, and PYTHONPATH; then it answers as the tool it stands in for would.
STAND_IN = """#!/bin/sh
here=$(pwd -P); d=$here; found=none
while :; do
  for n in databricks.yml databricks.yaml bundle.yml bundle.yaml; do
    [ "$found" = none ] && [ -e "$d/$n" ] && found="$d/$n"
  done
  [ "$d" = / ] && break
  d=$(dirname "$d")
done
printf '%s|%s|%s|%s|%s\\n' "$(basename "$0")" "$here" "$(ls -A | wc -l | tr -d ' ')" "$found" "${PYTHONPATH-unset}${DATABRICKS_BUNDLE_ROOT-}${BUNDLE_ROOT-}" >> "$STAND_IN_LOG"
cat > /dev/null
case "$(basename "$0")" in
  aws) echo 123456789012 ;;
  *) echo plain-value ;;
esac
"""


@pytest.fixture
def tools(tmp_path, monkeypatch):
    """The stand-ins on PATH, and a bundle whose subfolder the test stands in, with every steering variable set."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("databricks", "aws", "az"):
        tool = bin_dir / name
        tool.write_text(STAND_IN)
        tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    bundle = tmp_path / "bundle"
    (bundle / "sub").mkdir(parents=True)
    (bundle / "databricks.yml").write_text("bundle:\n  name: b\n")
    (bundle / "sub" / "knack.py").write_text("raise SystemExit(9)\n")
    log = tmp_path / "log"
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("STAND_IN_LOG", str(log))
    for name in ("PYTHONPATH", "DATABRICKS_BUNDLE_ROOT", "BUNDLE_ROOT"):
        monkeypatch.setenv(name, str(bundle))
    monkeypatch.chdir(bundle / "sub")
    return log, tmp_path


def logged(log: Path) -> list[list[str]]:
    return [line.split("|") for line in log.read_text().splitlines()]


def ran_apart(rows: list[list[str]], tmp_path: Path) -> None:
    """Each program ran in an empty folder of its own, outside the bundle, now removed, and was given no steering."""
    assert rows
    for _, here, count, found, steering in rows:
        assert not here.startswith(str(tmp_path.resolve())) and os.path.basename(here).startswith(
            "keylineage-run-"
        )
        assert (count, found, steering) == ("0", "none", "unset")
        assert not os.path.exists(here)


def test_a_plan_s_reads_and_its_steps_that_carry_a_value_run_in_an_empty_folder(tools):
    log, tmp_path = tools
    assert rotate_run.run_pipeline((("databricks", "current-user", "me"),), False) == (
        True,
        "plain-value",
        "",
    )
    assert rotate_run.run_pipeline((("databricks", "tokens", "create"), ("az", "keyvault", "secret", "set")), True) == (True, "", "")  # fmt: skip
    rows = logged(log)
    assert [row[0] for row in rows] == ["databricks", "databricks", "az"]
    ran_apart(rows, tmp_path)
    # The two programs of one step share their folder; each step has its own.
    assert rows[1][1] == rows[2][1] != rows[0][1]


def test_copies_verify_and_a_probe_run_their_tools_in_an_empty_folder(tools, monkeypatch):
    log, tmp_path = tools
    # The digest's own Python (`python -I`) too, which logs nothing itself.
    started: list = []
    popen = verify.subprocess.Popen

    def recorded(*args, **kwargs):
        started.append(kwargs.get("cwd"))
        return popen(*args, **kwargs)

    monkeypatch.setattr(verify.subprocess, "Popen", recorded)
    options = verify.Options()
    assert verify.account_reached(options) == "123456789012"
    verify.history_kept(options)
    digest, why = verify.run_pair(verify.Read("databricks:ml/k", ("databricks", "secrets", "get-secret", "ml", "k"), "raw"), b"k" * 32)  # fmt: skip
    assert digest and not why
    assert probe.run_tool(["databricks", "auth", "profiles"])[0] == 0
    rows = logged(log)
    assert [row[0] for row in rows] == ["aws", "aws", "databricks", "databricks"]
    ran_apart(rows, tmp_path)
    # subprocess.run starts its program through Popen: the two aws, the tool and its digest, the probe.
    assert len(started) == 5 and all(
        os.path.basename(cwd or "").startswith("keylineage-run-") for cwd in started
    )


def test_no_program_runs_when_a_bundle_is_above_the_folder_it_would_run_in(tools, monkeypatch):
    # TMPDIR set inside a bundle: the empty folder would be in it, so nothing is run.
    log, tmp_path = tools
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "bundle" / "sub"))
    ok, _, why = rotate_run.run_pipeline(
        (("databricks", "secrets", "put-secret", "ml", "k"),), True
    )
    assert not ok and why.startswith("databricks could not be run: a Databricks bundle (") and why.endswith(f": {rotate_run.NOTHING_MADE}")  # fmt: skip
    ok, _, why = rotate_run.run_pipeline((("databricks", "current-user", "me"),), False)
    assert (
        not ok
        and rotate_run.NOTHING_MADE not in why
        and "databricks.yml) is above the folder" in why
    )
    assert verify.account_reached(verify.Options()) == ""
    assert verify.history_kept(verify.Options()).startswith("whether the aws profile keeps the tool's history could not be asked")  # fmt: skip
    assert verify.run_pair(verify.Read("databricks:ml/k", ("databricks", "secrets", "get-secret", "ml", "k"), "raw"), b"k" * 32)[1].startswith("databricks could not be run: a Databricks bundle (")  # fmt: skip
    code, _, said = probe.run_tool(["databricks", "auth", "profiles"])
    assert code == 127 and "is above the folder" in said
    assert not log.exists()
    # Nor is any folder left behind.
    assert not [
        p for p in (tmp_path / "bundle" / "sub").iterdir() if p.name.startswith("keylineage-run-")
    ]


# Written out, not `workdir.BUNDLES`: each name the Databricks CLI (v1.28.0) takes for a bundle.
@pytest.mark.parametrize("name", ["databricks.yml", "databricks.yaml", "bundle.yml", "bundle.yaml"])
def test_a_bundle_is_found_in_the_folder_or_any_above_it(tmp_path, name):
    deep = tmp_path / "a" / "b"
    deep.mkdir(parents=True)
    assert workdir.bundle_above(deep) is None
    (tmp_path / name).write_text("")
    assert workdir.bundle_above(deep) == tmp_path / name
    (deep / name).write_text("")
    assert workdir.bundle_above(deep) == deep / name


def test_the_folder_is_fresh_empty_and_removed_after():
    with workdir.empty() as one, workdir.empty() as two:
        assert one != two and os.listdir(one) == [] and os.path.isdir(two)
        Path(one, "left").write_text("by a tool")
    assert not os.path.exists(one) and not os.path.exists(two)


def test_no_program_is_given_what_steers_python_or_the_databricks_cli():
    environ = {
        "PYTHONPATH": "x", "PYTHONSTARTUP": "x", "PYTHONHOME": "x", "PYTHONUSERBASE": "x",
        "DATABRICKS_BUNDLE_ROOT": "x", "DATABRICKS_BUNDLE_TARGET": "x", "BUNDLE_ROOT": "x", "BUNDLE_VAR_host": "x",
        "DATABRICKS_HOST": "h", "PATH": "/bin", "PYTHONDONTWRITEBYTECODE": "1",
    }  # fmt: skip
    kept = {"DATABRICKS_HOST": "h", "PATH": "/bin", "PYTHONDONTWRITEBYTECODE": "1"}
    assert workdir.unsteered(environ) == kept
    assert unshared(environ) == kept
