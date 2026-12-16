"""Probing GitHub Actions secrets: which ones each repository, its environments and its organisation store, by name.

The probe asks through `gh`, with the login `gh` holds, one request at a time with a pause
between: for each repository, its Actions secrets, its deployment environments and the secrets
of each; then the Actions secrets of each organisation the repositories belong to. Every listing
gets a record, made or not: when it was asked, the command, the exit code and what the tool said.

Only names and update times are read. GitHub never returns a secret's value through its API,
and `gh secret list` asks for none. Listing an organisation's secrets needs an organisation
administrator or the `admin:org` scope; a login without it is refused, the refusal is recorded,
and a secret a workflow names that the repository does not store is then "not visible", never
"missing": it may be the organisation's.

The commands and their JSON fields are from `gh secret list --help` (gh, read 2026-11-27) and were
run that day against github.com: a repository's listing is a JSON list of `name` and `updatedAt`,
a repository with none answers `[]`, and an organisation listing without the scope answers
`HTTP 403: You must be an org admin or have the actions secrets fine-grained permission.` with a
non-zero exit code. Environment secrets were not met that day: no repository asked had an
environment.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Any

from .model import MARKER_KEY, bounded, read_json
from .probe import MAX_OUTPUT_BYTES, NO_ANSWER, PROBE_SCHEMA, REFUSED, Runner, _stamp, not_run
from .readers.actions import AUTOMATIC, SECRET_NAME

KIND = "github-actions-secrets"
DEFAULT_PAUSE_SECONDS = 1.0
DEFAULT_MAX_REQUESTS = 1000
OUTCOMES = ("listed", "not-listed", "not-asked")

HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
OWNER = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9_-]{0,38})"
)  # `_` is in an Enterprise Managed User login
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]{1,100}")
ENVIRONMENT = re.compile(
    r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}"
)  # never one that starts with a dash: it goes on a command line
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z")
_SLOW_DOWN = ("rate limit", "HTTP 429", "secondary rate")
VISIBILITIES = ("all", "private", "selected", "")


def _said(error: str, code: int) -> str:
    said = " ".join(line.strip() for line in error.splitlines() if line.strip())
    return bounded(said) if said else f"exit code {code}"


def _secrets(output: bytes) -> list[Any] | None:
    if len(output) > MAX_OUTPUT_BYTES:
        return None
    try:
        found = json.loads(output)
    except (ValueError, RecursionError):
        return None
    return found if isinstance(found, list) else None


def _when(value: object) -> str:
    return value if isinstance(value, str) and _TIME.fullmatch(value) else ""


def split(repository: str) -> tuple[str, str]:
    """`OWNER/NAME` as its two parts, each checked plain. A ValueError otherwise."""
    owner, _, name = repository.partition("/")
    if (
        not OWNER.fullmatch(owner)
        or not REPOSITORY.fullmatch(name)
        or name in (".", "..")
        or name.lower().endswith(".git")
    ):
        raise ValueError(f"{bounded(repository)!r} is not a plain OWNER/NAME")
    return owner, name


def from_inventory(path: str, host: str) -> list[str]:
    """The repositories an inventory of `keylineage repos fetch` holds for one host, as OWNER/NAME."""
    document = read_json(path, MAX_OUTPUT_BYTES, "inventory")
    if (
        not isinstance(document, dict)
        or document.get(MARKER_KEY) != "inventory"
        or not isinstance(document.get("repositories"), list)
    ):
        raise ValueError("this is not an inventory keylineage wrote")
    found = [
        str(entry.get("path", ""))
        for entry in document["repositories"]
        if isinstance(entry, dict) and str(entry.get("host", "")).lower() == host.lower()
    ]
    return [path for path in found if path.count("/") == 1]


def probe_github(
    host: str,
    repositories: Sequence[str],
    run: Runner,
    now: Callable[[], datetime],
    sleep: Callable[[float], None],
    pause_seconds: float = DEFAULT_PAUSE_SECONDS,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Ask the host `gh` is logged in to, and give the record of what it answered. `environ` is the shell gh runs in: by default this one.

    Args:
        host: The host `gh` is logged in to, such as `github.com`.
        repositories: The repositories to ask about, as `OWNER/NAME`.
        run: Runs one command and returns its exit code, standard output and standard error.
        now: Returns the current time, for the record.
        sleep: Waits this many seconds, between requests.
        pause_seconds: Seconds to wait between requests.
        max_requests: The most requests made before stopping.
        environ: The environment `gh` runs in; this process's by default.

    Returns:
        The record of what each repository's secrets, and the organisations', answered.
    """
    environ = os.environ if environ is None else environ
    if not HOST.fullmatch(host) or "." not in host:
        raise ValueError("host must be a plain host name, such as github.com")
    if not 0 <= pause_seconds <= 3600 or not 1 <= max_requests <= 1_000_000:
        raise ValueError(
            "pause must be between 0 and 3600 seconds, and max-requests between 1 and 1000000"
        )
    if not repositories:
        raise ValueError(
            "name at least one repository, with --repository OWNER/NAME or --inventory FILE"
        )
    chosen = sorted({repository for repository in repositories if split(repository)}, key=str.lower)
    document: dict[str, Any] = {
        MARKER_KEY: "probe",
        "schema": PROBE_SCHEMA,
        "kind": KIND,
        "host": host.lower(),
        "as": "",
        "started_at": _stamp(now()),
        "pause_seconds": pause_seconds,
        "requests": 0,
        "repositories": [],
        "organisations": [],
        "problems": [],
    }

    def finish() -> dict[str, Any]:
        document["finished_at"] = _stamp(now())
        document["complete"] = not document["problems"]
        return document

    code, output, error = run(("gh", "api", "--hostname", host, "user", "--jq", ".login"))
    if code in (127, REFUSED):
        document["problems"].append(not_run("gh", code, error))
        return finish()
    login = output.decode("utf-8", "replace").strip() if code == 0 and len(output) <= 256 else ""
    if not OWNER.fullmatch(login):
        document["problems"].append(
            f"could not tell who is logged in ({_said(error, code)}); run: gh auth login --hostname {host}"
        )
        return finish()
    document["as"] = login
    stopped = ""

    def ask(command: tuple[str, ...], record: dict[str, Any]) -> bytes | None:
        nonlocal stopped
        if not stopped and document["requests"] >= max_requests:
            stopped = f"over the bound of {max_requests} requests"
            document["problems"].append(
                f"stopped at max-requests ({max_requests}); the rest were not asked"
            )
        if stopped:
            record["said"] = stopped
            return None
        if document["requests"]:
            sleep(pause_seconds)
        document["requests"] += 1
        record["asked_at"], record["command"] = _stamp(now()), list(command)
        code, output, error = run(command)
        record["exit_code"] = code
        if code == 0:
            return output
        record["said"] = _said(error, code)
        if code in NO_ANSWER:
            if (problem := not_run("gh", code, error)) not in document["problems"]:
                document["problems"].append(problem)
            return None
        if any(word.lower() in error.lower() for word in _SLOW_DOWN):
            stopped = "not asked: the host said to slow down"
            document["problems"].append(
                "stopped: the host said to slow down; the rest were not asked"
            )
        return None

    def listing(command: tuple[str, ...], fields: tuple[str, ...]) -> dict[str, Any]:
        record: dict[str, Any] = {
            "outcome": "not-asked",
            "said": "",
            "asked_at": "",
            "command": [],
            "exit_code": None,
            "secrets": [],
            "names_not_plain": 0,
        }
        answer = ask(command, record)
        found = _secrets(answer) if answer is not None else None
        if answer is None:
            # Asked and refused, or asked and told to slow down, is not listed; never asked is not asked.
            record["outcome"] = (
                "not-listed" if record["exit_code"] not in (None, *NO_ANSWER) else "not-asked"
            )
            return record
        if found is None:
            record["outcome"], record["said"] = "not-listed", "the tool's reply is not a list"
            return record
        record["outcome"] = "listed"
        for item in found:
            name = item.get("name") if isinstance(item, dict) else None
            if not isinstance(name, str) or not SECRET_NAME.fullmatch(name):
                record["names_not_plain"] += 1
                continue
            entry = {"name": name.upper(), "updated_at": _when(item.get("updatedAt"))}
            if "visibility" in fields:
                visibility = item.get("visibility")
                entry["visibility"] = visibility if visibility in VISIBILITIES else ""
            record["secrets"].append(entry)
        record["secrets"].sort(key=lambda entry: entry["name"])
        return record

    for repository in chosen:
        where = f"{host}/{repository}"
        entry = {"repository": repository} | listing(
            (
                "gh",
                "secret",
                "list",
                "--repo",
                where,
                "--app",
                "actions",
                "--json",
                "name,updatedAt",
            ),
            ("name", "updatedAt"),
        )
        environments: dict[str, Any] = {
            "outcome": "not-asked",
            "said": "",
            "asked_at": "",
            "command": [],
            "exit_code": None,
            "names": [],
        }
        answer = ask(
            (
                "gh",
                "api",
                "--hostname",
                host,
                "--paginate",
                f"repos/{repository}/environments",
                "--jq",
                ".environments[].name",
            ),
            environments,
        )
        if answer is not None and len(answer) > MAX_OUTPUT_BYTES:
            # Cut at the bound: the names past it would go unasked (the second audit, L8).
            environments["outcome"], environments["said"] = (
                "not-listed",
                f"the reply is larger than {MAX_OUTPUT_BYTES} bytes",
            )
        elif answer is not None:
            environments["outcome"] = "listed"
            names = [
                line.strip()
                for line in answer.decode("utf-8", "replace").splitlines()
                if line.strip()
            ]
            environments["names"] = sorted(name for name in names if ENVIRONMENT.fullmatch(name))
            environments["names_not_plain"] = len(names) - len(environments["names"])
        elif environments["exit_code"] not in (None, *NO_ANSWER):
            environments["outcome"] = "not-listed"
        entry["environments"] = environments
        entry["environment_secrets"] = [
            {"environment": name}
            | listing(
                (
                    "gh",
                    "secret",
                    "list",
                    "--repo",
                    where,
                    "--env",
                    name,
                    "--json",
                    "name,updatedAt",
                ),
                ("name", "updatedAt"),
            )
            for name in environments["names"]
        ]
        document["repositories"].append(entry)

    # `gh secret list --org` takes no host: it asks the one GH_HOST names, or else github.com. Only github.com
    # is asked, and only when GH_HOST names no other, so as to be sure which one answered.
    elsewhere = environ.get("GH_HOST", "").lower() not in ("", "github.com")
    for owner in sorted({split(repository)[0] for repository in chosen}, key=str.lower):
        if host.lower() != "github.com" or elsewhere:
            said = (
                "organisations are asked of github.com only"
                if host.lower() != "github.com"
                else "GH_HOST names another host, which gh would ask instead"
            )
            document["organisations"].append(
                {
                    "owner": owner,
                    "outcome": "not-asked",
                    "said": said,
                    "asked_at": "",
                    "command": [],
                    "exit_code": None,
                    "secrets": [],
                    "names_not_plain": 0,
                }
            )
            continue
        document["organisations"].append(
            {"owner": owner}
            | listing(
                (
                    "gh",
                    "secret",
                    "list",
                    "--org",
                    owner,
                    "--app",
                    "actions",
                    "--json",
                    "name,updatedAt,visibility",
                ),
                ("name", "updatedAt", "visibility"),
            )
        )
    return finish()


def summary(document: dict[str, Any]) -> str:
    """Format a human-readable summary of a GitHub Actions secrets probe document.

    Args:
        document: Validated `github-actions-secrets` probe record.

    Returns:
        Multi-line summary of probed repositories, environments, organisations, and problems.
    """
    who = f" as {document['as']}" if document["as"] else ""
    repositories, organisations = document["repositories"], document["organisations"]
    lines = [
        f"{document['host']} ({document['kind']}){who}: {len(repositories)} repositories, {sum(len(r['secrets']) for r in repositories)} repository secrets, {len(organisations)} organisations"
    ]
    lines += [f"  problem: {problem}" for problem in document["problems"]]
    for entry in repositories:
        environments = entry["environments"]
        stored = sum(len(e["secrets"]) for e in entry["environment_secrets"])
        lines.append(
            f"  {entry['repository']}: {entry['outcome']}, {len(entry['secrets'])} secrets; environments {environments['outcome']}, {len(environments['names'])} with {stored} secrets"
        )
        named = [
            ("secrets", entry),
            ("environments", environments),
            *((f"environment {e['environment']}", e) for e in entry["environment_secrets"]),
        ]
        lines += [
            f"    {record['outcome']} {what}: {record['said']}"
            for what, record in named
            if record["outcome"] != "listed" and record["said"]
        ]
    for entry in organisations:
        lines.append(
            f"  organisation {entry['owner']}: {entry['outcome']}, {len(entry['secrets'])} secrets"
            + (f": {entry['said']}" if entry["outcome"] != "listed" else "")
        )
    return "\n".join(lines) + "\n"


def _record_ok(record: object, fields: tuple[str, ...] = ()) -> bool:
    return (
        isinstance(record, dict)
        and record.get("outcome") in OUTCOMES
        and isinstance(
            record.get("secrets"), list
        )  # always written, and read by the join (the second audit, contracts)
        and all(
            isinstance(s, dict)
            and isinstance(s.get("name"), str)
            and SECRET_NAME.fullmatch(s["name"])
            for s in record["secrets"]
        )
        and all(isinstance(record.get(field), str) for field in fields)
    )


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
        raise ValueError("this is not a keylineage probe of GitHub Actions secrets")
    if str(document.get("schema", "")).split(".", 1)[0] != PROBE_SCHEMA.split(".", 1)[0]:
        raise ValueError(
            f"the probe has schema {document.get('schema')!r}; this build reads {PROBE_SCHEMA}"
        )
    repositories, organisations = document.get("repositories"), document.get("organisations")
    if not (
        isinstance(document.get("host"), str)
        and HOST.fullmatch(document["host"])
        and isinstance(repositories, list)
        and isinstance(organisations, list)
        and all(
            _record_ok(r, ("repository",))
            and isinstance(r.get("environments"), dict)
            and r["environments"].get("outcome") in OUTCOMES
            and isinstance(r["environments"].get("names"), list)
            and all(
                isinstance(n, str) and ENVIRONMENT.fullmatch(n) for n in r["environments"]["names"]
            )
            and isinstance(r.get("environment_secrets"), list)
            and all(
                _record_ok(e, ("environment",)) and ENVIRONMENT.fullmatch(e["environment"])
                for e in r["environment_secrets"]
            )
            for r in repositories
        )
        and all(_record_ok(o, ("owner",)) for o in organisations)
    ):
        raise ValueError("the probe's listings are not as keylineage writes them")
    for entry in repositories:
        split(entry["repository"])
    return document | {"file": bounded(os.path.basename(path))}


__all__ = ["AUTOMATIC", "KIND", "load", "probe_github", "summary"]
