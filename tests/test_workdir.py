"""Every program keylineage starts runs in `/`, not the folder it was started in (the argv audit of 2026-12-05).

A Databricks bundle (`databricks.yml`) in the folder a user stands in, or above it, would send a Databricks command's
token and value to the bundle's workspace; a `knack.py` there would run as Homebrew's `az`. A fresh temporary folder
would not do: `TMPDIR` can be a link into a bundle, or `/tmp`, which any user writes (the reviews of #30).
"""

from __future__ import annotations

import ast
import os
import stat
from pathlib import Path

import pytest

from keylineage import probe, verify, workdir
from keylineage.rotate import run as rotate_run
from keylineage.rotate.http import unshared

SRC = Path(__file__).resolve().parents[1] / "src" / "keylineage"
# A stand-in for every tool: it logs where it runs, the first bundle file it would find there or above, what steers
# it, its PWD, and the first line of the file its relative config variable names; then it answers as its tool would.
STAND_IN = """#!/bin/sh
here=$(pwd -P); d=$here; found=none
while :; do
  for n in databricks.yml databricks.yaml bundle.yml bundle.yaml; do
    [ "$found" = none ] && [ -e "$d/$n" ] && found="$d/$n"
  done
  [ "$d" = / ] && break
  d=$(dirname "$d")
done
case "$(basename "$0")" in
  aws) config=$AWS_CONFIG_FILE ;;
  databricks) config=$DATABRICKS_CONFIG_FILE ;;
  gh) config=$GH_CONFIG_DIR/config.yml ;;
  *) config=${KUBECONFIG%%:*} ;;
esac
read -r line < "$config" || line=unread
printf '%s|%s|%s|%s|%s|%s\\n' "$(basename "$0")" "$here" "$found" "${PYTHONPATH-unset}${DATABRICKS_BUNDLE_ROOT-}${BUNDLE_ROOT-}" "$PWD" "$line" >> "$STAND_IN_LOG"
cat > /dev/null
case "$(basename "$0")" in
  aws) echo 123456789012 ;;
  *) echo plain-value ;;
esac
"""


@pytest.fixture
def tools(tmp_path, monkeypatch):
    """The stand-ins on PATH; the test stands in a bundle's subfolder, with every steering variable set, and config
    variables relative to it."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("databricks", "aws", "az", "gh"):
        tool = bin_dir / name
        tool.write_text(STAND_IN)
        tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    bundle = tmp_path / "bundle"
    sub = bundle / "sub"
    (sub / "conf" / "gh").mkdir(parents=True)
    (bundle / "databricks.yml").write_text("bundle:\n  name: b\n")
    (sub / "knack.py").write_text("raise SystemExit(9)\n")
    for name in ("aws", "databricks", "kube", "gh/config.yml"):
        (sub / "conf" / name).write_text(f"read-{name.split('/')[0]}\n")
    log = tmp_path / "log"
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("STAND_IN_LOG", str(log))
    monkeypatch.setenv("PWD", str(sub))
    for name in ("PYTHONPATH", "DATABRICKS_BUNDLE_ROOT", "BUNDLE_ROOT"):
        monkeypatch.setenv(name, str(bundle))
    # Relative to where keylineage was started, as direnv and per-repository setups give them (the review of #30, F1).
    for name, path in (
        ("AWS_CONFIG_FILE", "conf/aws"),
        ("DATABRICKS_CONFIG_FILE", "conf/databricks"),
        ("GH_CONFIG_DIR", "conf/gh"),
        ("KUBECONFIG", f"conf/kube{os.pathsep}/nowhere"),
    ):
        monkeypatch.setenv(name, path)
    monkeypatch.chdir(sub)
    return log, tmp_path


def logged(log: Path) -> list[list[str]]:
    return [line.split("|") for line in log.read_text().splitlines()]


def ran_at_root(rows: list[list[str]]) -> None:
    """Each program ran in `/`, found no bundle, was given no steering, and read the config its variable names."""
    assert rows
    for tool, here, found, steering, pwd, line in rows:
        assert (here, found, steering, pwd) == ("/", "none", "unset", "/")
        assert line == {"aws": "read-aws", "databricks": "read-databricks", "gh": "read-gh"}.get(
            tool, "read-kube"
        )


def test_a_plan_s_reads_and_its_steps_that_carry_a_value_run_in_root(tools):
    log, _ = tools
    assert rotate_run.run_pipeline((("databricks", "current-user", "me"),), False) == (
        True,
        "plain-value",
        "",
    )
    assert rotate_run.run_pipeline((("gh", "secret", "list"),), False)[0]
    assert rotate_run.run_pipeline((("databricks", "tokens", "create"), ("az", "keyvault", "secret", "set")), True) == (True, "", "")  # fmt: skip
    rows = logged(log)
    assert [row[0] for row in rows] == ["databricks", "gh", "databricks", "az"]
    ran_at_root(rows)


def test_copies_verify_and_a_probe_run_their_tools_in_root(tools, monkeypatch):
    log, _ = tools
    # The digest's own Python (`python -I`) too, which logs nothing itself.
    started: list = []
    popen = verify.subprocess.Popen

    def recorded(*args, **kwargs):
        started.append((kwargs.get("cwd"), kwargs["env"].get("PWD")))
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
    ran_at_root(rows)
    # subprocess.run starts its program through Popen: the two aws, the tool and its digest, the probe.
    assert started == [("/", "/")] * 5


def test_no_program_runs_when_a_bundle_is_in_root(tools, monkeypatch):
    log, tmp_path = tools
    # Only root could put it there; a stand-in root shows what keylineage would do.
    monkeypatch.setattr(workdir, "ROOT", str(tmp_path / "bundle"))
    said = f"a Databricks bundle ({tmp_path / 'bundle' / 'databricks.yml'}) is in {tmp_path / 'bundle'}, where keylineage runs its tools"  # fmt: skip
    ok, _, why = rotate_run.run_pipeline(
        (("databricks", "secrets", "put-secret", "ml", "k"),), True
    )
    assert not ok and why.startswith(f"databricks could not be run: {said}") and why.endswith(f": {rotate_run.NOTHING_MADE}")  # fmt: skip
    ok, _, why = rotate_run.run_pipeline((("databricks", "current-user", "me"),), False)
    assert not ok and rotate_run.NOTHING_MADE not in why and said in why
    assert verify.account_reached(verify.Options()) == ""
    assert verify.history_kept(verify.Options()).startswith("whether the aws profile keeps the tool's history could not be asked")  # fmt: skip
    assert verify.run_pair(verify.Read("databricks:ml/k", ("databricks", "secrets", "get-secret", "ml", "k"), "raw"), b"k" * 32)[1].startswith("databricks could not be run: a Databricks bundle (")  # fmt: skip
    code, _, why = probe.run_tool(["databricks", "auth", "profiles"])
    assert code == 127 and said in why
    assert not log.exists()


# Written out, not `workdir.BUNDLES`: each name the Databricks CLI (v1.28.0) takes for a bundle.
@pytest.mark.parametrize("name", ["databricks.yml", "databricks.yaml", "bundle.yml", "bundle.yaml"])
def test_each_bundle_name_in_root_is_found(tmp_path, monkeypatch, name):
    monkeypatch.setattr(workdir, "ROOT", str(tmp_path))
    assert workdir.root() == str(tmp_path)
    (tmp_path / name).write_text("")
    with pytest.raises(workdir.BundleAbove, match=f"a Databricks bundle .*{name}"):
        workdir.root()


def test_root_is_slash():
    assert workdir.ROOT == "/" and workdir.root() == "/"


def test_each_path_the_shell_gave_relative_to_where_keylineage_was_started_is_made_absolute(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    here = os.getcwd()
    given = {name: "rel/x" for name in workdir.PATHS} | {
        "KUBECONFIG": os.pathsep.join(("a/config", "/abs/config", "~/.kube/config", "")),
        "AWS_CONFIG_FILE": "~/.aws/config",
        "SSL_CERT_FILE": "/etc/ssl/cert.pem",
        "VAULT_CACERT": "",
        "OTHER": "rel/x",
        "PWD": here,
    }
    made = workdir.anchored(given)
    assert made["KUBECONFIG"] == os.pathsep.join(
        (f"{here}/a/config", "/abs/config", "~/.kube/config", "")
    )
    # A path the tool expands itself, an absolute one, an empty one, and a variable that names no path, as they are.
    assert (made["AWS_CONFIG_FILE"], made["SSL_CERT_FILE"], made["VAULT_CACERT"], made["OTHER"]) == (
        "~/.aws/config", "/etc/ssl/cert.pem", "", "rel/x",
    )  # fmt: skip
    for name in workdir.PATHS - {"AWS_CONFIG_FILE", "SSL_CERT_FILE", "VAULT_CACERT"}:
        assert made[name] == f"{here}/rel/x"
    # Go takes `PWD` for its folder when it names the same one: it names `/`.
    assert made["PWD"] == "/" and workdir.anchored({})["PWD"] == "/"
    assert given["GH_CONFIG_DIR"] == "rel/x"  # the environment given is left as it was


def test_no_program_is_given_what_steers_python_or_the_databricks_cli():
    environ = {
        "PYTHONPATH": "x", "PYTHONSTARTUP": "x", "PYTHONHOME": "x", "PYTHONUSERBASE": "x",
        "DATABRICKS_BUNDLE_ROOT": "x", "DATABRICKS_BUNDLE_TARGET": "x", "BUNDLE_ROOT": "x", "BUNDLE_VAR_host": "x",
        "DATABRICKS_HOST": "h", "PATH": "/bin", "PYTHONDONTWRITEBYTECODE": "1",
    }  # fmt: skip
    kept = {"DATABRICKS_HOST": "h", "PATH": "/bin", "PYTHONDONTWRITEBYTECODE": "1"}
    assert workdir.unsteered(environ) == kept
    assert unshared(environ) == kept


def _starts(tree: ast.AST):
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("run", "Popen", "call", "check_call", "check_output")
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "subprocess"
        ):
            yield node


def test_every_program_keylineage_starts_is_given_its_folder():
    # So a merge that drops a `cwd=` fails here. `git` and `gh` (`remote/`) act on the repository they are given.
    found = {}
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        assert not any(
            isinstance(node, ast.Attribute) and node.attr in ("system", "popen", "execv", "execvp", "spawnv")
            and isinstance(node.value, ast.Name) and node.value.id == "os"
            for node in ast.walk(tree)
        ), path  # fmt: skip
        for call in _starts(tree):
            cwd = next((ast.unparse(k.value) for k in call.keywords if k.arg == "cwd"), None)
            found[f"{path.relative_to(SRC)}:{call.lineno}"] = cwd
    assert found and all(cwd is not None for cwd in found.values()), found
    elsewhere = {place: cwd for place, cwd in found.items() if not place.startswith("remote/")}
    assert len(elsewhere) >= 7 and set(elsewhere.values()) <= {
        "root()",
        "workdir.root()",
        "folder",
    }, elsewhere
    assert {cwd for place, cwd in found.items() if place.startswith("remote/")} == {"cwd"}
