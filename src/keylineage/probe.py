"""Probing a Databricks workspace's secret scopes: which ones this login can read, asked slowly.

A workspace is the one a profile of the `databricks` tool names (`--profile`, or the tool's default
profile), and the record keeps its host: the URL is what tells one workspace from another, so a
scan can join several probes, one for each workspace. The host and workspace id are read from
`databricks auth profiles --skip-validate`, which prints no token, and every later command is
given `--profile` so that it asks that workspace. When `DATABRICKS_HOST` is set, the tool takes it
over any profile, so the probe records it as the host and gives no `--profile`.

The probe lists the scopes, then asks each one for its key names, one request at a time with a
pause between. Every scope gets a record, readable or not: when it was asked, with which command,
and what the tool said. "It exists and I cannot read it" is part of the map.

Only names and times are read: `list-scopes` and `list-secrets` return no values, and no command
here can. What the tool says on a refusal is recorded as it said it and not interpreted, because
its wording is not a contract. The one exception is slowing down: text that names a rate limit
stops the probe at once.

The commands are as the tool's own help gives them (Databricks CLI 1.28.0), and the probe was run
against a workspace on 2026-11-28.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Any

from .model import MARKER_KEY, PROBE_NAME, bounded, read_json
from .rotate.http import (
    ENTERPRISE_TOKENS,
    GITHUB_TOKENS,
    asked_environment,
    aws_environment,
    unshared,
)
from .workdir import NotRun, anchored, root

PROBE_SCHEMA = "1.0"  # the probes of other stores, which share it
SCHEMA = "1.1"  # 1.1: the host, workspace id and profile of the workspace asked
KIND = "databricks-secret-scopes"
DEFAULT_PAUSE_SECONDS = 2.0
DEFAULT_MAX_SCOPES = 500
TOOL_TIMEOUT_SECONDS = 60
MAX_OUTPUT_BYTES = 16 * 1024 * 1024
# The code `run_tool` gives when keylineage did not start the program (`workdir.NotRun`: a Databricks bundle in `/`, or
# the folder keylineage was started in gone), why being its error: no program exits with it (0 to 255, or a signal's
# negative). 127 stays a program that could not be found or run.
REFUSED = 1000
# What `run_tool` gives when a tool gave no answer at all: it timed out, was not found, or was not started. Such a
# request says nothing of what the login may list, so it is a problem of the probe (it is not complete), never a refusal.
NO_ANSWER = (124, 127, REFUSED)

NAME = PROBE_NAME
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
# a profile's name as ~/.databrickscfg allows one, which is often an email address; never an option
PROFILE = re.compile(r"[A-Za-z0-9_@][A-Za-z0-9_@.+-]{0,127}")
# a workspace's host: a DNS name, lower case
HOST = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
)
_SLOW_DOWN = ("RESOURCE_EXHAUSTED", "Too Many Requests", "rate limit")

# argv -> exit code, standard output, standard error
Runner = Callable[[Sequence[str]], tuple[int, bytes, str]]


# What a probe's `gh` is not given, as a plan's is not (`rotate.run.GH_UNSET`): the host and repository it asks are on
# its command line, and the CAs it trusts are the system's (the contract re-check of #25).
GH_UNSET = frozenset({"SSL_CERT_FILE", "SSL_CERT_DIR", "GH_HOST", "GH_REPO"})


def _environment(argv: Sequence[str]) -> dict[str, str]:
    """A probe's tool's environment: no admin key, and no GitHub token but to `gh`, which asks GitHub with it.

    Of `aws`, AWS's own endpoint, as a plan's, but the CA this shell gives it (`AWS_CA_BUNDLE`), as a probe sends and
    reads no value (`aws_environment`); and no instance metadata service for a question of its settings
    (`asked_environment`). `gh` is given an enterprise token only for a command naming a
    host other than github.com with `--hostname`: the probe asks only a host the settings list (`cli`), so that is
    one of them. Both scrubs hold: #24's for aws, #25's for every tool but gh (their merge).
    """
    plain = {**unshared(os.environ), "NO_COLOR": "1"}
    if tuple(argv[:1]) != ("gh",):
        others = {name: value for name, value in plain.items() if name not in GITHUB_TOKENS}
        return (
            asked_environment(argv, aws_environment(others, values=False))
            if tuple(argv[:1]) == ("aws",)
            else others
        )
    words = list(argv)
    at = words.index("--hostname") + 1 if "--hostname" in words else len(words)
    enterprise = at < len(words) and words[at] != "github.com"
    unset = GH_UNSET | (frozenset() if enterprise else ENTERPRISE_TOKENS)
    return {name: value for name, value in plain.items() if name not in unset}


def run_tool(argv: Sequence[str]) -> tuple[int, bytes, str]:
    """Run an external CLI tool with bounded stdout capture and timeout.

    Args:
        argv: Command and arguments executed directly without a shell.

    Returns:
        Tuple of `(returncode, stdout_bytes, stderr_text)`.
    """
    try:
        done = subprocess.run(
            list(argv), stdin=subprocess.DEVNULL, capture_output=True, env=anchored(_environment(argv)),
            timeout=TOOL_TIMEOUT_SECONDS, check=False, cwd=root(),
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        return 124, b"", "no answer in time"
    except NotRun as err:
        return REFUSED, b"", err.strerror or str(err)
    except OSError as err:
        return 127, b"", err.strerror or str(err)
    return (
        done.returncode,
        done.stdout[: MAX_OUTPUT_BYTES + 1],
        done.stderr.decode("utf-8", "replace"),
    )


def not_run(tool: str, code: int, error: str) -> str:
    """Why a tool gave no answer at all (`code` 124, 127 or `REFUSED`), as a probe says it.

    Args:
        tool: The tool's name.
        code: What `run_tool` gave.
        error: Its error text.

    Returns:
        Why keylineage did not start it, and what to do; or that it is not installed or cannot be run.
    """
    if code == REFUSED:
        return f"{tool} was not run: {bounded(error)}"
    if code == 124:
        return f"{tool} gave no answer in time for a request: run the probe again"
    return f"{tool} is not installed or cannot be run"


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _said(error: str, code: int) -> str:
    lines = error.strip().splitlines()
    return bounded(lines[0]) if lines else f"exit code {code}"


def _listing(output: bytes, key: str) -> list[Any] | None:
    """The tool's JSON list, whether it printed the list itself or an object that holds it."""
    if len(output) > MAX_OUTPUT_BYTES:
        return None
    try:
        found = json.loads(output)
    except (ValueError, RecursionError):
        return None
    if isinstance(found, dict):
        found = found.get(key, [])
    return found if isinstance(found, list) else None


def host_of(url: object) -> str:
    """The host of a workspace URL, lower case, as a probe records it. Empty when it is not a plain https or http URL of a host.

    Args:
        url: A workspace URL, as the tool printed it.

    Returns:
        The lower-case host, or an empty string when the URL is not a plain http or https URL of a host.
    """
    if not isinstance(url, str):
        return ""
    found = re.fullmatch(r"(?:https?://)?([A-Za-z0-9.-]{1,253})(?::443)?/?", url.strip())
    host = found[1].lower() if found else ""
    return host if HOST.fullmatch(host) else ""


def _workspace(run: Runner, profile: str, environ: Mapping[str, str]) -> tuple[str, str, str, str]:
    """The profile to give every command, the workspace's host and its id, and the problem when they cannot be told."""
    if environ.get("DATABRICKS_HOST"):
        if profile:
            return (
                "",
                "",
                "",
                "DATABRICKS_HOST is set, and the tool takes it over any profile: unset it to ask the profile's workspace",
            )
        host = host_of(environ["DATABRICKS_HOST"])
        return "", host, "", "" if host else "DATABRICKS_HOST is not the URL of a workspace"
    # With no --profile the tool takes DATABRICKS_CONFIG_PROFILE before the one marked default.
    profile = profile or environ.get("DATABRICKS_CONFIG_PROFILE", "")
    code, output, error = run(
        ("databricks", "auth", "profiles", "--skip-validate", "--output", "json")
    )
    if code in (127, REFUSED):
        return "", "", "", not_run("databricks", code, error)
    listed = _listing(output, "profiles") if code == 0 else None
    if listed is None:
        return "", "", "", f"the tool's profiles could not be listed ({_said(error, code)})"
    named = [
        item
        for item in listed
        if isinstance(item, dict)
        and (item.get("name") == profile if profile else item.get("default") is True)
    ]
    if len(named) != 1:
        return (
            "",
            "",
            "",
            f"no profile named {bounded(profile)!r}; run: databricks auth login --profile NAME"
            if profile
            else "no default profile; give --profile, or run: databricks auth login",
        )
    name, host = str(named[0].get("name", "")), host_of(named[0].get("host"))
    if not PROFILE.fullmatch(name) or not host:
        return (
            "",
            "",
            "",
            "the profile's name or host is not plain, so it was not put on a command line",
        )
    workspace_id = str(named[0].get("workspace_id", ""))
    return (
        name,
        host,
        workspace_id if workspace_id.isdigit() and len(workspace_id) <= 32 else "",
        "",
    )


def probe_scopes(
    workspace: str,
    run: Runner,
    now: Callable[[], datetime],
    sleep: Callable[[float], None],
    pause_seconds: float = DEFAULT_PAUSE_SECONDS,
    max_scopes: int = DEFAULT_MAX_SCOPES,
    profile: str = "",
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Ask the workspace a profile of the `databricks` tool names, and give the record of what it answered.

    `workspace` is a short label for it; empty, it is the first part of the workspace's host.

    Args:
        workspace: A short label for the workspace; empty for the first part of its host.
        run: Runs one command and returns its exit code, standard output and standard error.
        now: Returns the current time, for the record.
        sleep: Waits this many seconds, between requests.
        pause_seconds: Seconds to wait between requests.
        max_scopes: The most scopes asked about before stopping.
        profile: The profile of the `databricks` tool to ask with; the tool's default when empty.
        environ: The environment the tool runs in; this process's by default.

    Returns:
        The record of what the workspace answered about its scopes.
    """
    if workspace and not _LABEL.fullmatch(workspace):
        raise ValueError("workspace must be a short plain label for the workspace that was asked")
    if profile and not PROFILE.fullmatch(profile):
        raise ValueError("profile must be the plain name of a profile in ~/.databrickscfg")
    if not 0 <= pause_seconds <= 3600 or not 1 <= max_scopes <= 100_000:
        raise ValueError(
            "pause must be between 0 and 3600 seconds, and max-scopes between 1 and 100000"
        )
    document: dict[str, Any] = {
        MARKER_KEY: "probe",
        "schema": SCHEMA,
        "kind": KIND,
        "workspace": workspace,
        "host": "",
        "workspace_id": "",
        "profile": "",
        "as": "",
        "started_at": _stamp(now()),
        "pause_seconds": pause_seconds,
        "scopes": [],
        "problems": [],
    }

    def finish() -> dict[str, Any]:
        document["finished_at"] = _stamp(now())
        document["complete"] = not document["problems"]
        return document

    chosen, host, workspace_id, problem = _workspace(
        run, profile, os.environ if environ is None else environ
    )
    if problem:
        document["problems"].append(problem)
        return finish()
    document.update(
        host=host,
        workspace_id=workspace_id,
        profile=chosen,
        workspace=workspace or host.split(".", 1)[0][:64],
    )
    given = ("--profile", chosen) if chosen else ()

    code, output, error = run(("databricks", "current-user", "me", "--output", "json", *given))
    if code in (127, REFUSED):
        document["problems"].append(not_run("databricks", code, error))
        return finish()
    try:
        who = json.loads(output) if code == 0 and len(output) <= 64 * 1024 else None
    except (ValueError, RecursionError):
        who = None
    login = who.get("userName") if isinstance(who, dict) else None
    if not isinstance(login, str) or not login or login != bounded(login):
        document["problems"].append(
            f"could not tell who is logged in ({_said(error, code)}); run: databricks auth login"
        )
        return finish()
    document["as"] = login

    command = ("databricks", "secrets", "list-scopes", "--output", "json", *given)
    code, output, error = run(command)
    listed = _listing(output, "scopes") if code == 0 else None
    if listed is None:
        document["problems"].append(f"the scopes could not be listed ({_said(error, code)})")
        return finish()

    scopes: dict[str, dict[str, Any]] = {}
    for item in listed:
        name = item.get("name") if isinstance(item, dict) else None
        if not isinstance(name, str):
            document["problems"].append("an entry in the scope list has no name")
            continue
        metadata = item.get("keyvault_metadata")
        metadata = metadata if isinstance(metadata, dict) else {}
        scopes.setdefault(
            name,
            {
                "scope": bounded(name),
                "backend_type": bounded(str(item.get("backend_type") or "")),
                "keyvault_dns_name": bounded(str(metadata.get("dns_name") or "")),
                "keyvault_resource_id": bounded(str(metadata.get("resource_id") or "")),
                "outcome": "not-asked",
                "keys": [],
                "keys_not_plain": 0,
                "said": "",
                "asked_at": "",
                "command": [],
                "exit_code": None,
            },
        )

    asked = 0
    stopped = ""
    for name in sorted(scopes):
        entry = scopes[name]
        document["scopes"].append(entry)
        if stopped:
            entry["said"] = stopped
            continue
        if not NAME.fullmatch(name):
            entry["said"] = "the scope's name is not plain, so it was not put on a command line"
            continue
        if asked >= max_scopes:
            stopped = f"over the bound of {max_scopes} scopes"
            entry["said"] = stopped
            document["problems"].append(
                f"stopped at max-scopes ({max_scopes}); the rest were not asked"
            )
            continue
        if asked:
            sleep(pause_seconds)
        asked += 1
        command = ("databricks", "secrets", "list-secrets", name, "--output", "json", *given)
        entry["asked_at"], entry["command"] = _stamp(now()), list(command)
        code, output, error = run(command)
        entry["exit_code"] = code
        if code in NO_ANSWER:
            entry["said"] = _said(error, code)
            if (problem := not_run("databricks", code, error)) not in document["problems"]:
                document["problems"].append(problem)
            continue
        if code != 0:
            entry["said"] = _said(error, code)
            if any(word.lower() in error.lower() for word in _SLOW_DOWN):
                stopped = "not asked: the workspace said to slow down"
                document["problems"].append(
                    "stopped: the workspace said to slow down; the rest were not asked"
                )
            else:
                entry["outcome"] = "not-readable"
            continue
        keys = _listing(output, "secrets")
        if keys is None:
            entry["outcome"], entry["said"] = "not-readable", "the tool's reply is not a list"
            continue
        entry["outcome"] = "readable"
        found: dict[str, int | None] = {}
        for item in keys:
            key = item.get("key") if isinstance(item, dict) else None
            if not isinstance(key, str) or not NAME.fullmatch(key):
                entry["keys_not_plain"] += 1
                continue
            updated = item.get("last_updated_timestamp")
            found[key] = (
                updated if isinstance(updated, int) and not isinstance(updated, bool) else None
            )
        entry["keys"] = [{"key": key, "last_updated_ms": found[key]} for key in sorted(found)]
    return finish()


def summary(document: dict[str, Any]) -> str:
    """Format a human-readable summary of a Databricks secret-scopes probe document.

    Args:
        document: Validated `databricks-secret-scopes` probe record.

    Returns:
        Multi-line summary of workspace scopes, key counts, and any problems.
    """
    scopes = document["scopes"]
    counts = {
        outcome: sum(1 for s in scopes if s["outcome"] == outcome)
        for outcome in ("readable", "not-readable", "not-asked")
    }
    who = f" as {document['as']}" if document["as"] else ""
    at = f" at {document['host']}" if document.get("host") else ""
    lines = [
        f"{document['workspace'] or 'a workspace'}{at} ({document['kind']}){who}: {len(scopes)} scopes, "
        f"{counts['readable']} readable, {counts['not-readable']} not readable, {counts['not-asked']} not asked"
    ]
    lines += [f"  problem: {problem}" for problem in document["problems"]]
    for scope in scopes:
        detail = f"{len(scope['keys'])} keys" if scope["outcome"] == "readable" else scope["said"]
        lines.append(f"  {scope['outcome']:12} {scope['scope']}: {detail}")
    return "\n".join(lines) + "\n"


def load(path: str) -> dict[str, Any]:
    """A probe document read back and checked for shape. Its file name goes with it, as its evidence.

    Args:
        path: The probe file to read.

    Returns:
        The probe document, checked for its shape, with its file name kept as its evidence.
    """
    document = read_json(path, MAX_OUTPUT_BYTES, "probe")
    if (
        not isinstance(document, dict)
        or document.get(MARKER_KEY) != "probe"
        or document.get("kind") != KIND
    ):
        raise ValueError("this is not a keylineage probe of Databricks secret scopes")
    if str(document.get("schema", "")).split(".", 1)[0] != SCHEMA.split(".", 1)[0]:
        raise ValueError(
            f"the probe has schema {document.get('schema')!r}; this build reads {SCHEMA}"
        )
    scopes = document.get("scopes")
    if not isinstance(scopes, list) or not all(
        isinstance(s, dict)
        and isinstance(s.get("scope"), str)
        and s.get("outcome") in ("readable", "not-readable", "not-asked")
        and isinstance(s.get("keys"), list)
        and all(
            isinstance(k, dict) and isinstance(k.get("key"), str) and NAME.fullmatch(k["key"])
            for k in s["keys"]
        )
        for s in scopes
    ):
        raise ValueError("the probe's scopes are not as keylineage writes them")
    if document.get("host", "") and not (
        isinstance(document["host"], str) and HOST.fullmatch(document["host"])
    ):
        raise ValueError("the probe's host is not the name of a workspace")
    return document | {"file": bounded(os.path.basename(path))}
