"""Probing Google Secret Manager: which secrets one project holds, by name.

The probe asks through the `gcloud` tool, with the login it holds, one request at a time with a
pause between:
- the project it is set to (`gcloud config get-value project`), unless one is given;
- who it is logged in as;
- the project's number (`gcloud projects describe`): a secret's name may carry the number where a
  reference writes the id, and both are the same project;
- the project's secrets (`gcloud secrets list`), globally and in each location given, since a
  regional secret is listed only in its own location.

Each listing gets a record, made or not.

Only names and dates are read. "This command only returns the secret's names, not their secret
data" (`gcloud secrets list`, read 2026-11-29). Each command asks with `--format` for named fields
alone, so a secret's labels and annotations, which people write things in, are never printed.

Secret Manager keeps no date a secret was last read: that is in the project's audit logs. Nor does
it keep a deleted secret: "This action is irreversible" (`gcloud secrets delete`, read the same
day). So `clean` plans no removal of one.

gcloud was not installed here when this was written; the probe is tested against a stand-in tool.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from datetime import datetime
from typing import Any

from .aws_probe import when
from .model import MARKER_KEY, bounded, read_json, texts
from .probe import MAX_OUTPUT_BYTES, NO_ANSWER, PROBE_SCHEMA, REFUSED, Runner, _stamp, not_run
from .readers.written import GCP_LOCATION, GCP_PROJECT, GCP_SECRET

KIND = "gcp-secrets"
MAX_LOCATIONS = 64  # Google has about 40 regions; a location is one request
DEFAULT_PAUSE_SECONDS = 1.0
OUTCOMES = ("listed", "not-listed", "not-asked")
PROJECT_ID = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
PROJECT_NUMBER = re.compile(r"[0-9]{1,20}")
# The name a listing gives: `projects/*/secrets/*`, or under `locations/*/` for a regional secret.
LISTED_NAME = re.compile(
    r"projects/(?P<project>"
    + GCP_PROJECT.pattern
    + r")/(?:locations/(?P<location>[a-z][a-z0-9-]{0,62})/)?secrets/(?P<name>[A-Za-z0-9_-]{1,255})"
)
# What Google says when throttling.
_SLOW_DOWN = ("RESOURCE_EXHAUSTED", "Quota exceeded", "rateLimitExceeded", "Too Many Requests")

SECRETS_FORMAT = "json(name,createTime,expireTime)"
PROJECT_FORMAT = "json(projectId,projectNumber)"


def _said(error: str, code: int) -> str:
    said = " ".join(line.strip() for line in error.splitlines() if line.strip())
    return bounded(said) if said else f"exit code {code}"


def _json(output: bytes) -> object:
    if len(output) > MAX_OUTPUT_BYTES:
        return None
    try:
        return json.loads(output)
    except (ValueError, RecursionError):
        return None


def _line(output: bytes) -> str:
    lines = output.decode("utf-8", "replace").strip().splitlines()
    return lines[0].strip() if len(lines) == 1 else ""


def probe_gcp(
    project: str,
    locations: list[str],
    run: Runner,
    now: Callable[[], datetime],
    sleep: Callable[[float], None],
    pause_seconds: float = DEFAULT_PAUSE_SECONDS,
) -> dict[str, Any]:
    """Ask one project what secrets it holds, and give the record of what it answered.

    Args:
        project: The Google Cloud project to list.
        locations: Regions whose secrets are listed too, beside the global ones.
        run: Runs one command and returns its exit code, standard output and standard error.
        now: Returns the current time, for the record.
        sleep: Waits this many seconds, between requests.
        pause_seconds: Seconds to wait between requests.

    Returns:
        The record of what the project answered.
    """
    if not 0 <= pause_seconds <= 3600:
        raise ValueError("pause must be between 0 and 3600 seconds")
    if project and not PROJECT_ID.fullmatch(project):
        raise ValueError(f"{bounded(project)!r} is not a project id")
    if len(set(locations)) > MAX_LOCATIONS:
        raise ValueError(
            f"at most {MAX_LOCATIONS} locations are asked: one request each (the second audit, L8)"
        )
    bad = [where for where in locations if not GCP_LOCATION.fullmatch(where)]
    if bad:
        raise ValueError(f"{bounded(bad[0])!r} is not a location")
    document: dict[str, Any] = {
        MARKER_KEY: "probe",
        "schema": PROBE_SCHEMA,
        "kind": KIND,
        "project": "",
        "project_number": "",
        "as": "",
        "started_at": _stamp(now()),
        "pause_seconds": pause_seconds,
        "locations": [],
        "problems": [],
    }

    def finish() -> dict[str, Any]:
        document["finished_at"] = _stamp(now())
        document["complete"] = not document["problems"]
        return document

    requests = 0
    stopped = ""

    def call(command: tuple[str, ...]) -> tuple[int, bytes, str]:
        nonlocal requests
        if requests:
            sleep(pause_seconds)
        requests += 1
        return run(command)

    code, output, error = call(("gcloud", "config", "get-value", "project"))
    if code in (127, REFUSED):
        document["problems"].append(not_run("gcloud", code, error))
        return finish()
    if not project:
        project = _line(output) if code == 0 else ""
        if not PROJECT_ID.fullmatch(project):
            document["problems"].append(
                f"could not tell which project is set ({_said(error, code)}); run: gcloud config set project PROJECT, or give --project"
            )
            return finish()
    document["project"] = project
    code, output, error = call(("gcloud", "config", "get-value", "account"))
    document["as"] = bounded(_line(output)) if code == 0 else ""

    code, output, error = call(
        ("gcloud", "projects", "describe", project, f"--format={PROJECT_FORMAT}")
    )
    described = _json(output) if code == 0 else None
    number = (
        str(described.get("projectNumber") or "")
        if isinstance(described, dict) and described.get("projectId") == project
        else ""
    )
    if PROJECT_NUMBER.fullmatch(number):
        document["project_number"] = number
    else:
        document["problems"].append(
            f"could not learn the project's number ({_said(error, code) if code else 'the reply did not give it'}); a secret listed by number is not joined"
        )

    for location in ["", *dict.fromkeys(locations)]:
        record: dict[str, Any] = {
            "location": location,
            "outcome": "not-asked",
            "said": "",
            "asked_at": "",
            "command": [],
            "exit_code": None,
            "entries": [],
            "names_not_plain": 0,
        }
        document["locations"].append(record)
        if stopped:
            record["said"] = stopped
            continue
        command = (
            "gcloud",
            "secrets",
            "list",
            f"--project={project}",
            *((f"--location={location}",) if location else ()),
            f"--format={SECRETS_FORMAT}",
        )
        record["asked_at"], record["command"] = _stamp(now()), list(command)
        code, output, error = call(command)
        record["exit_code"] = code
        if code in NO_ANSWER:
            record["said"] = _said(error, code)
            if (problem := not_run("gcloud", code, error)) not in document["problems"]:
                document["problems"].append(problem)
            continue
        if code != 0:
            record["outcome"], record["said"] = "not-listed", _said(error, code)
            # The tool's own words, whole and in any case: `said` is cut at MAX_TEXT, and a warning may come first (L8).
            if any(word.lower() in error.lower() for word in _SLOW_DOWN):
                stopped = "not asked: Google said to slow down"
                document["problems"].append(
                    "stopped: Google said to slow down; the rest were not asked"
                )
            continue
        listed = _json(output)
        if not isinstance(listed, list):
            record["outcome"], record["said"] = "not-listed", "the tool's reply is not a list"
            continue
        record["outcome"] = "listed"
        if not document["project_number"]:
            # Without `projects.get`, the number is in the listing's names: when every name gives the same one, it is the
            # project's (the second audit of 2026-11-29, L5).
            numbers = {
                found["project"]
                for item in listed
                if isinstance(item, dict) and isinstance(item.get("name"), str)
                for found in [LISTED_NAME.fullmatch(item["name"])]
                if found and PROJECT_NUMBER.fullmatch(found["project"])
            }
            if len(numbers) == 1:
                document["project_number"] = numbers.pop()
                document["number_from"] = "the listing"
                document["problems"] = [
                    problem
                    for problem in document["problems"]
                    if not problem.startswith("could not learn the project's number")
                ]
        mine = {project, document["project_number"]} - {""}
        for item in listed:
            name = (
                LISTED_NAME.fullmatch(item.get("name", ""))
                if isinstance(item, dict) and isinstance(item.get("name"), str)
                else None
            )
            # A name of another project or location than the one asked is not this listing's.
            if name is None or name["project"] not in mine or (name["location"] or "") != location:
                record["names_not_plain"] += 1
                continue
            record["entries"].append(
                {
                    "name": name["name"],
                    "created": when(item.get("createTime")),
                    "expires": when(item.get("expireTime")),
                }
            )
        record["entries"].sort(key=lambda found: found["name"])
    return finish()


def summary(document: dict[str, Any]) -> str:
    """Format a human-readable summary of a GCP Secret Manager probe document.

    Args:
        document: Validated `gcp-secrets` probe record.

    Returns:
        Multi-line summary of probed locations, secret counts, and problems.
    """
    who = f" as {document['as']}" if document["as"] else ""
    number = f" ({document['project_number']})" if document["project_number"] else ""
    lines = [f"project {document['project'] or 'not known'}{number} ({document['kind']}){who}"]
    lines += [f"  problem: {problem}" for problem in document["problems"]]
    for record in document["locations"]:
        where = record["location"] or "global"
        lines.append(
            f"  {where}: secrets {record['outcome']}, {len(record['entries'])}"
            + (f": {record['said']}" if record["outcome"] != "listed" else "")
        )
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
        raise ValueError("this is not a keylineage probe of Google Secret Manager")
    if str(document.get("schema", "")).split(".", 1)[0] != PROBE_SCHEMA.split(".", 1)[0]:
        raise ValueError(
            f"the probe has schema {document.get('schema')!r}; this build reads {PROBE_SCHEMA}"
        )
    locations = document.get("locations")
    if not (
        isinstance(document.get("project"), str)
        and PROJECT_ID.fullmatch(document["project"])
        and isinstance(document.get("project_number"), str)
        and (
            document["project_number"] == "" or PROJECT_NUMBER.fullmatch(document["project_number"])
        )
        and isinstance(locations, list)
        and all(
            isinstance(record, dict)
            and isinstance(record.get("location"), str)
            and (record["location"] == "" or GCP_LOCATION.fullmatch(record["location"]))
            and record.get("outcome") in OUTCOMES
            and isinstance(record.get("entries"), list)
            and all(
                isinstance(e, dict)
                and isinstance(e.get("name"), str)
                and GCP_SECRET.fullmatch(e["name"])
                and texts(e, "created", "expires")
                for e in record["entries"]
            )
            for record in locations
        )
    ):
        raise ValueError("the probe's listings are not as keylineage writes them")
    return document | {"file": bounded(os.path.basename(path))}
