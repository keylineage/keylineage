"""Every program keylineage starts runs in `/`, not the folder it was started in (the argv audit of 2026-12-05).

A Databricks bundle (`databricks.yml`) in the folder a user stands in, or above it, would send a Databricks command's
token and value to the bundle's workspace; a `knack.py` there would run as Homebrew's `az`. A fresh temporary folder
would not do: `TMPDIR` can be a link into a bundle, or `/tmp`, which any user writes (the reviews of #30).
"""

from __future__ import annotations

import ast
import collections
import os
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

from keylineage import (
    aws_probe,
    azure_probe,
    gcp_probe,
    github_probe,
    probe,
    vault_probe,
    verify,
    workdir,
)
from keylineage import tools as tool_states
from keylineage.model import bounded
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
    # The program never started, so it is flagged (`NothingRan`), not judged by its words (#27).
    assert not ok and why.startswith(f"databricks could not be run: {said}") and isinstance(why, rotate_run.NothingRan)  # fmt: skip
    ok, _, why = rotate_run.run_pipeline((("databricks", "current-user", "me"),), False)
    assert not ok and rotate_run.NOTHING_MADE not in why and said in why
    assert verify.account_reached(verify.Options()) == ""
    asked = verify.history_kept(verify.Options())
    assert "could not be asked" in asked and "a Databricks bundle (" in asked
    assert verify.run_pair(verify.Read("databricks:ml/k", ("databricks", "secrets", "get-secret", "ml", "k"), "raw"), b"k" * 32)[1].startswith("databricks could not be run: a Databricks bundle (")  # fmt: skip
    code, _, why = probe.run_tool(["databricks", "auth", "profiles"])
    # Not a missing tool: its own result, and its own words, in `keylineage tools` and a probe (review-30-contract 1).
    assert code == probe.REFUSED and why == f"{said}: remove it first"
    shown, _ = tool_states.report(probe.run_tool)
    # Each tool's line says it, shortened as every line is (this stand-in root's path is long; `/databricks.yml` is not).
    assert "not installed" not in shown
    assert shown.count("not run: a Databricks bundle (") == len(tool_states.TOOLS)
    problems = probe.probe_scopes("", probe.run_tool, NOW, SLEEP, 0, 10, "")["problems"]
    assert problems == [f"databricks was not run: {bounded(f'{said}: remove it first')}"]
    assert not log.exists()


GONE = (
    "the folder keylineage was started in is gone, and AWS_CONFIG_FILE is relative to it: start keylineage in an "
    "existing folder, or make the path absolute"
)


def test_a_deleted_start_folder_is_said_not_taken_for_a_missing_tool(tools, monkeypatch):
    # A relative path is made absolute against keylineage's own folder, which `os.getcwd` cannot give once it is
    # deleted: nothing is run, and each runner says so, naming the first relative variable (review-30-contract 2).
    log, tmp_path = tools
    gone = tmp_path / "gone"
    gone.mkdir()
    monkeypatch.chdir(gone)
    gone.rmdir()
    with pytest.raises(FileNotFoundError):
        os.getcwd()
    with pytest.raises(workdir.StartFolderGone) as raised:
        workdir.anchored(dict(os.environ))
    assert raised.value.strerror == GONE
    digest, why = verify.run_pair(verify.Read("databricks:ml/k", ("databricks", "secrets", "get-secret", "ml", "k"), "raw"), b"k" * 32)  # fmt: skip
    assert not digest and why == f"databricks could not be run: {GONE}"
    ok, _, why = rotate_run.run_pipeline((("databricks", "current-user", "me"),), False)
    assert not ok and why == f"databricks could not be run: {GONE}"
    assert probe.run_tool(["databricks", "auth", "profiles"]) == (probe.REFUSED, b"", GONE)
    # aws's settings, asked before a copy is read or a plan runs: not asked, and why (review-30-contract 4).
    assert rotate_run.ask_setting("", "cli_history") == (None, "", f"aws could not be run: {GONE}")
    asked = verify.history_kept(verify.Options())
    assert "could not be asked" in asked and asked.endswith(f"aws could not be run: {GONE}")
    shown, _ = tool_states.report(probe.run_tool)
    assert "not installed" not in shown and f"not run: {GONE}" in shown
    assert not log.exists()
    # With no relative path to make absolute, the folder is not asked for, and the tools run.
    for name in ("AWS_CONFIG_FILE", "DATABRICKS_CONFIG_FILE", "GH_CONFIG_DIR", "KUBECONFIG"):
        monkeypatch.delenv(name)
    assert rotate_run.run_pipeline((("databricks", "current-user", "me"),), False)[0]


def test_a_program_named_bare_is_looked_for_on_path_and_one_with_a_folder_is_made_absolute(
    tmp_path, monkeypatch
):
    # gcloud runs `$CLOUDSDK_PYTHON`: `python3` is found on `PATH`, `.venv/bin/python` is a path.
    monkeypatch.chdir(tmp_path)
    assert workdir.anchored({"CLOUDSDK_PYTHON": "python3"})["CLOUDSDK_PYTHON"] == "python3"
    assert (
        workdir.anchored({"CLOUDSDK_PYTHON": ".venv/bin/python"})["CLOUDSDK_PYTHON"]
        == f"{tmp_path}/.venv/bin/python"
    )


NOW, SLEEP = (lambda: datetime(2026, 12, 6, tzinfo=UTC)), (lambda seconds: None)
PROBES = {
    "databricks": lambda run: probe.probe_scopes("", run, NOW, SLEEP, 0, 10, ""),
    "databricks profile": lambda run: probe.probe_scopes("w", run, NOW, SLEEP, 0, 10, "p"),
    "gh": lambda run: github_probe.probe_github("github.com", ["acme/api"], run, NOW, SLEEP),
    "aws": lambda run: aws_probe.probe_aws("default", [], run, NOW, SLEEP),
    "gcloud": lambda run: gcp_probe.probe_gcp("", [], run, NOW, SLEEP, 0),
    "az": lambda run: azure_probe.probe_azure(run, NOW, SLEEP, 0),
    "vault": lambda run: vault_probe.probe_vault("prod", run, NOW, SLEEP),
}


@pytest.mark.parametrize("name", sorted(PROBES))
def test_a_probe_says_why_its_tool_was_not_run_and_what_to_do(name, monkeypatch):
    monkeypatch.delenv("DATABRICKS_HOST", raising=False)
    tool = name.split()[0]
    refused = PROBES[name](
        lambda argv: (probe.REFUSED, b"", "a Databricks bundle (/databricks.yml) is in /")
    )
    assert refused["problems"] == [
        f"{tool} was not run: a Databricks bundle (/databricks.yml) is in /"
    ]
    assert PROBES[name](lambda argv: (127, b"", "No such file"))["problems"] == [f"{tool} is not installed or cannot be run"]  # fmt: skip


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


# Written out, not `workdir.PATHS`: each variable a tool reads a file or a folder from (the reviews of #30, F1 and N1).
NAMED = (
    "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CA_BUNDLE", "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "DATABRICKS_CONFIG_FILE", "DATABRICKS_OIDC_TOKEN_FILEPATH", "DATABRICKS_CACHE_DIR", "DATABRICKS_LOG_FILE",
    "GH_CONFIG_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME",
    "VAULT_CACERT", "VAULT_CAPATH", "VAULT_CLIENT_CERT", "VAULT_CLIENT_KEY", "VAULT_CONFIG_PATH",
    "SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE",
    "CLOUDSDK_CONFIG", "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE", "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE",
    "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE", "CLOUDSDK_PYTHON", "GOOGLE_APPLICATION_CREDENTIALS",
    "AZURE_CONFIG_DIR", "AZURE_FEDERATED_TOKEN_FILE", "AZURE_CLIENT_CERTIFICATE_PATH",
)  # fmt: skip


def test_each_path_the_shell_gave_relative_to_where_keylineage_was_started_is_made_absolute(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    here = os.getcwd()
    given = dict.fromkeys(NAMED, "rel/x") | {
        "KUBECONFIG": os.pathsep.join(("a/config", "/abs/config", "~/.kube/config", "")),
        "SSL_CERT_DIR": os.pathsep.join(("/etc/ssl/certs", "certs")),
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
    assert made["SSL_CERT_DIR"] == os.pathsep.join(("/etc/ssl/certs", f"{here}/certs"))
    # A path the tool expands itself, an absolute one, an empty one, and a variable that names no path, as they are.
    assert (made["AWS_CONFIG_FILE"], made["SSL_CERT_FILE"], made["VAULT_CACERT"], made["OTHER"]) == (
        "~/.aws/config", "/etc/ssl/cert.pem", "", "rel/x",
    )  # fmt: skip
    for name in set(NAMED) - {"AWS_CONFIG_FILE", "SSL_CERT_FILE", "VAULT_CACERT"}:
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


# The calls that start a program, by the module they are named from.
STARTS = {
    "subprocess": {
        "run",
        "Popen",
        "call",
        "check_call",
        "check_output",
        "getoutput",
        "getstatusoutput",
    },
    "os": {"system", "popen", "fork", "forkpty"}
    | {f"exec{s}" for s in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")}
    | {f"spawn{s}" for s in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")}
    | {"posix_spawn", "posix_spawnp"},
    "asyncio": {"create_subprocess_exec", "create_subprocess_shell"},
    "pty": {"spawn", "fork"},
}
# What may only start a program with `cwd=` and an environment made for it: the rest are not used at all.
WITH_FOLDER = {"run", "Popen", "call", "check_call", "check_output"}
ANCHORED = {"anchored", "workdir.anchored"}


def _functions(tree: ast.AST):
    """Each function, with the calls in its own body (not in a function inside it)."""
    for function in ast.walk(tree):
        if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            inner = {
                id(node)
                for other in ast.walk(function)
                if other is not function
                and isinstance(other, (ast.FunctionDef, ast.AsyncFunctionDef))
                for node in ast.walk(other)
            }
            yield function, [node for node in ast.walk(function) if id(node) not in inner]


def _assigned(nodes, name: str) -> list[str]:
    """What a name is set to in a function's body, in the order written."""
    assigns = sorted(
        (node for node in nodes if isinstance(node, ast.Assign)), key=lambda node: node.lineno
    )
    return [
        ast.unparse(node.value)
        for node in assigns
        if any(isinstance(target, ast.Name) and target.id == name for target in node.targets)
    ]


def _returns_anchored(tree: ast.AST, name: str) -> bool:
    """Whether the module's function of that name returns only an environment made by `anchored`."""
    for function, nodes in _functions(tree):
        if function.name == name:
            returns = [node.value for node in nodes if isinstance(node, ast.Return)]
            return bool(returns) and all(
                isinstance(r, ast.Call) and ast.unparse(r.func) in ANCHORED for r in returns
            )
    return False


def _sources(value: ast.expr):
    """The expressions an environment's spread takes its variables from: each branch of a choice, and what
    `aws_environment` (which only drops and adds variables) is given."""
    if isinstance(value, ast.IfExp):
        yield from _sources(value.body)
        yield from _sources(value.orelse)
    elif (
        isinstance(value, ast.Call)
        and ast.unparse(value.func) == "aws_environment"
        and len(value.args) == 1
    ):
        yield from _sources(value.args[0])
    else:
        yield value


# The calls that change a dict in place.
CHANGES = {
    "update",
    "setdefault",
    "pop",
    "popitem",
    "clear",
    "__setitem__",
    "__delitem__",
    "__ior__",
}
# Where each program keylineage starts is started: a site that vanishes from the scan is named by its file.
SITES = {
    "probe.py": 1,
    "rotate/run.py": 2,
    "verify.py": 4,
    "remote/api.py": 1,
    "remote/fetch.py": 1,
}


def _changed_after(nodes, name: str) -> list[int]:
    """The lines that change a name's dict in place after the line that last set it (`x[k] = v`, `x |= y`,
    `x.update(y)`, `del x[k]`)."""
    sets = [
        node.lineno
        for node in nodes
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == name for t in node.targets)
    ]
    after = max(sets, default=0)

    def on_name(target: ast.expr) -> bool:
        while isinstance(target, ast.Subscript):
            target = target.value
        return isinstance(target, ast.Name) and target.id == name

    return sorted(
        node.lineno
        for node in nodes
        if getattr(node, "lineno", 0) > after
        and (
            (isinstance(node, ast.AugAssign) and on_name(node.target))
            or (isinstance(node, (ast.Assign, ast.Delete)) and any(
                isinstance(t, ast.Subscript) and on_name(t) for t in getattr(node, "targets", ())
            ))
            or (isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Subscript) and on_name(node.target))
            or (
                isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in CHANGES and on_name(node.func.value)
            )
        )
    )  # fmt: skip


def _env_anchored(tree: ast.AST, nodes, env: ast.expr) -> bool:
    """Whether an environment is made by `anchored`: directly, by a function of the module that returns only such, or
    as a dict whose every spread comes from names the function last set to one, and changed in place no more after."""
    if isinstance(env, ast.Call) and ast.unparse(env.func) in ANCHORED:
        return True
    if isinstance(env, ast.Call) and isinstance(env.func, ast.Name):
        return _returns_anchored(tree, env.func.id)
    if not isinstance(env, ast.Dict):
        return False
    sources = [
        source
        for key, value in zip(env.keys, env.values, strict=True)
        if key is None
        for source in _sources(value)
    ]
    return bool(sources) and all(
        isinstance(source, ast.Name)
        and _assigned(nodes, source.id)[-1:] != []
        and _assigned(nodes, source.id)[-1].startswith("anchored(")
        and not _changed_after(nodes, source.id)
        for source in sources
    )


def test_every_program_keylineage_starts_is_given_its_folder_and_an_anchored_environment():
    # So a merge that drops a `cwd=` or an `anchored`, or starts a program another way, fails here (the reviews of #30,
    # N3). `git` and `gh` (`remote/`) act on the repository they are given, in its folder.
    found = {}
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        place = str(path.relative_to(SRC))
        # Each mention of a call that starts a program, called or not, in a function or not; a type named is none.
        annotations = [
            annotation
            for node in ast.walk(tree)
            for annotation in (
                getattr(node, "annotation", None),
                node.returns if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else None,
            )
            if annotation is not None
        ]
        typed = {id(node) for annotation in annotations for node in ast.walk(annotation)}
        named = {
            id(node): f"{place}:{node.lineno}"
            for node in ast.walk(tree)
            if id(node) not in typed
            and isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.attr in STARTS.get(node.value.id, ())
        }
        checked = set()
        for node in ast.walk(tree):
            # Each such module is used by its name: no `from subprocess import run`, no `import subprocess as sp`.
            # Nor is a call that starts a program fetched by its name.
            # (`getattr(os, "O_NONBLOCK", 0)` is no such call: its name is written out, and starts nothing).
            if (
                isinstance(node, ast.Call)
                and ast.unparse(node.func) == "getattr"
                and len(node.args) >= 2
            ):
                module, attribute = ast.unparse(node.args[0]), node.args[1]
                assert module not in STARTS or (
                    isinstance(attribute, ast.Constant) and attribute.value not in STARTS[module]
                ), f"{place}:{node.lineno}"
            if isinstance(node, ast.ImportFrom):
                assert node.module not in STARTS, f"{place}:{node.lineno}"
            if isinstance(node, ast.Import):
                assert all(a.asname is None for a in node.names if a.name in STARTS), (
                    f"{place}:{node.lineno}"
                )
        for _, nodes in _functions(tree):
            for call in nodes:
                if not (
                    isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Attribute)
                    and isinstance(call.func.value, ast.Name)
                    and call.func.attr in STARTS.get(call.func.value.id, ())
                ):
                    continue
                at = f"{place}:{call.lineno}"
                checked.add(id(call.func))
                assert call.func.attr in WITH_FOLDER and call.func.value.id == "subprocess", at
                given = {k.arg: k.value for k in call.keywords}
                assert "cwd" in given and "env" in given, at
                cwd = ast.unparse(given["cwd"])
                found[at] = cwd
                if place.startswith("remote/"):
                    assert cwd == "cwd", at
                    continue
                # `/`, or a name the same function set to it.
                assert cwd in ("root()", "workdir.root()") or (
                    _assigned(nodes, cwd)
                    and set(_assigned(nodes, cwd)) <= {"root()", "workdir.root()"}
                ), at
                assert _env_anchored(tree, nodes, given["env"]), at
        # Only as a function's own call, checked above.
        assert set(named) <= checked, sorted(named[n] for n in set(named) - checked)
    assert collections.Counter(at.rsplit(":", 1)[0] for at in found) == SITES, found


def test_the_scan_finds_what_it_looks_for():
    # Each environment the scan above takes, and each it does not.
    def scanned(source: str) -> bool:
        tree = ast.parse(source)
        for _, nodes in _functions(tree):
            for call in nodes:
                if isinstance(call, ast.Call) and ast.unparse(call.func) == "subprocess.run":
                    return _env_anchored(
                        tree, nodes, next(k.value for k in call.keywords if k.arg == "env")
                    )
        raise AssertionError(source)

    run = "subprocess.run(a, env="
    made = "def made():\n    return anchored(e)\n"
    assert scanned(f"def f():\n    {run}anchored(e))")
    assert scanned(f"def f():\n    {run}workdir.anchored(e))")
    assert scanned(f"{made}def f():\n    {run}made())")
    assert scanned(f"def f():\n    p = dict(e)\n    p = anchored(p)\n    {run}{{**p, 'K': 'v'}})")
    assert scanned(
        f"def f():\n    p = anchored(e)\n    {run}{{**(aws_environment(p) if x else p)}})"
    )
    assert not scanned(f"def f():\n    p = anchored(e)\n    p = dict(e)\n    {run}{{**p}})")
    # Changed in place after it was anchored: not; before, it was anchored after.
    for change in (
        "p['AWS_CONFIG_FILE'] = 'rel'",
        "p |= other",
        "p['A'] += 'x'",
        "p.update(other)",
        "del p['PWD']",
        "p.setdefault('A', 'rel')",
    ):
        assert not scanned(f"def f():\n    p = anchored(e)\n    {change}\n    {run}{{**p}})"), (
            change
        )
    assert scanned(
        f"def f():\n    p = dict(e)\n    p['A'] = 'rel'\n    p = anchored(p)\n    {run}{{**p}})"
    )
    assert scanned(
        f"def f():\n    p = anchored(e)\n    q = dict(e)\n    q['A'] = 'rel'\n    {run}{{**p}})"
    )
    assert not scanned(f"def f():\n    p = anchored(e)\n    {run}{{**(p if x else q)}})")
    assert not scanned(f"def f():\n    p = anchored(e)\n    {run}{{**dict(p)}})")
    assert not scanned(f"def f():\n    {run}{{**aws_environment(os.environ)}})")
    assert not scanned(f"def f():\n    {run}{{'K': 'v'}})")
    assert not scanned(f"def f():\n    {run}os.environ)")
    assert not scanned(f"def made():\n    return dict(e)\ndef f():\n    {run}made())")
    assert not scanned(f"def f():\n    {run}missing())")
