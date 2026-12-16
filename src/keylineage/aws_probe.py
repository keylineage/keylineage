"""Probing AWS Secrets Manager and Parameter Store: which entries exist, by name, and when each was last read.

The probe asks through the `aws` tool, with the login it holds, one request at a time with a
pause between: for each region of a profile, the Secrets Manager secrets (those scheduled for
deletion too) and the Systems Manager parameters. Every listing gets a record, made or not.

Only names, ARNs, types and dates are read. `list-secrets` and `describe-parameters` return no
value, and each is asked with `--query` for those fields alone, so a secret's description and
tags, which people write things in, are never printed either. The one tag asked for is
`keylineage-credential`, which says which credential a secret is a copy of (`copies.py`); its value
is kept only when it is a plain label.

AWS is the one store here that says, to an ordinary login, whether an entry is still read: a
secret's `LastAccessedDate` is "the date that the secret was last accessed in the Region", and it
is "omitted if the secret has never been retrieved in the Region" (the tool's own help, aws-cli
2.42.1, read 2026-11-27). So "stored, referenced by nothing read, and never retrieved" is a far
stronger line than any other store can give. A parameter has no such date.

The commands were run on 2026-11-27 against one account in us-east-1, which held no secret and no
parameter: what an answer with entries in it looks like is from the tool's help, not seen.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any

from .copies import label
from .model import AWS_SECRET_NAME, MARKER_KEY, bounded, read_json, texts
from .probe import MAX_OUTPUT_BYTES, NO_ANSWER, PROBE_SCHEMA, REFUSED, Runner, _stamp, not_run

KIND = "aws-secrets"
DEFAULT_PAUSE_SECONDS = 1.0
OUTCOMES = ("listed", "not-listed", "not-asked")

PROFILE = re.compile(r"[A-Za-z0-9_.@+=-]{1,64}")
REGION = re.compile(r"[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-[0-9]")

SECRET_NAME = AWS_SECRET_NAME
ARN = re.compile(
    r"arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]{1,512}"
)
PARAMETER = re.compile(r"[A-Za-z0-9_./][A-Za-z0-9_./-]{0,2047}")
TYPES = ("String", "StringList", "SecureString")
ACCOUNT = re.compile(r"arn:aws[a-z-]*:(?:iam|sts)::([0-9]{12}):")
_SLOW_DOWN = ("ThrottlingException", "TooManyRequests", "Rate exceeded")

SECRETS_QUERY = "SecretList[].{name:Name,arn:ARN,changed:LastChangedDate,accessed:LastAccessedDate,deleted:DeletedDate,credential:Tags[?Key=='keylineage-credential'].Value}"
PARAMETERS_QUERY = "Parameters[].{name:Name,type:Type,modified:LastModifiedDate}"


def _said(error: str, code: int) -> str:
    said = " ".join(line.strip() for line in error.splitlines() if line.strip())
    return bounded(said) if said else f"exit code {code}"


def when(value: object) -> str:
    """A date the tool printed, as UTC text: ISO 8601 with any offset (the tool's default) or seconds since 1970. Empty for anything else.

    Args:
        value: What the tool printed for a date: text, a number, or anything else.

    Returns:
        The date as UTC text, or an empty string when the value is not a date.
    """
    if isinstance(value, int | float) and not isinstance(value, bool) and 0 < value < 4_102_444_800:
        return datetime.fromtimestamp(value, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, str) and len(value) <= 40:
        try:
            moment = datetime.fromisoformat(value)
        except ValueError:
            return ""
        if moment.tzinfo is not None:
            return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return ""


def _listing(output: bytes) -> list[Any] | None:
    if len(output) > MAX_OUTPUT_BYTES:
        return None
    try:
        found = json.loads(output)
    except (ValueError, RecursionError):
        return None
    return [] if found is None else found if isinstance(found, list) else None


def profile_words(profile: str) -> tuple[str, ...]:
    """The `aws` words that name a profile: none when none was chosen, so the tool's own credential chain applies.

    An explicit `--profile` makes the tool ignore credentials held in the environment, so one is passed only where
    the user named one (`--profile`, or `AWS_PROFILE`).

    Args:
        profile: The chosen profile, or an empty string.

    Returns:
        `--profile` and the name, or nothing.
    """
    return ("--profile", profile) if profile else ()


def enabled_regions(profile: str, run: Runner) -> list[str]:
    """Every region the account has enabled, as `ec2 describe-regions` lists them (it lists only those, by default).

    Args:
        profile: The AWS profile to ask with.
        run: Runs one command and returns its exit code, standard output and standard error.

    Returns:
        The names of the regions the account has enabled.
    """
    if profile and (not PROFILE.fullmatch(profile) or profile.startswith("-")):
        raise ValueError("profile must be a plain profile name")
    code, output, error = run(
        (
            "aws",
            *profile_words(profile),
            "--output",
            "json",
            "ec2",
            "describe-regions",
            "--query",
            "Regions[].RegionName",
        )
    )
    found = _listing(output) if code == 0 else None
    regions = sorted(
        region for region in found or [] if isinstance(region, str) and REGION.fullmatch(region)
    )
    if not regions:
        raise ValueError(
            f"could not list the account's regions ({_said(error, code) if code else 'none were given back'}); name them with --region"
        )
    return regions


def probe_aws(
    profile: str,
    regions: Sequence[str],
    run: Runner,
    now: Callable[[], datetime],
    sleep: Callable[[float], None],
    pause_seconds: float = DEFAULT_PAUSE_SECONDS,
) -> dict[str, Any]:
    """Ask the account a profile of the `aws` tool is logged in to, region by region, and give the record of what it answered.

    Args:
        profile: The AWS profile to ask with.
        regions: The regions to list, one after another.
        run: Runs one command and returns its exit code, standard output and standard error.
        now: Returns the current time, for the record.
        sleep: Waits this many seconds, between requests.
        pause_seconds: Seconds to wait between requests.

    Returns:
        The record of what each region answered, and when it was asked.
    """
    if profile and (not PROFILE.fullmatch(profile) or profile.startswith("-")):
        raise ValueError("profile must be a plain profile name")
    if not 0 <= pause_seconds <= 3600:
        raise ValueError("pause must be between 0 and 3600 seconds")
    for region in regions:
        if not REGION.fullmatch(region):
            raise ValueError(f"{bounded(region)!r} is not a region name")
    document: dict[str, Any] = {
        MARKER_KEY: "probe",
        "schema": PROBE_SCHEMA,
        "kind": KIND,
        "profile": profile,
        "account": "",
        "as": "",
        "started_at": _stamp(now()),
        "pause_seconds": pause_seconds,
        "regions": [],
        "problems": [],
    }

    def finish() -> dict[str, Any]:
        document["finished_at"] = _stamp(now())
        document["complete"] = not document["problems"]
        return document

    base = ("aws", *profile_words(profile), "--output", "json")
    code, output, error = run((*base, "sts", "get-caller-identity", "--query", "Arn"))
    if code in (127, REFUSED):
        document["problems"].append(not_run("aws", code, error))
        return finish()
    found = _listing(b"[" + output + b"]") if code == 0 else None
    arn = found[0] if found and isinstance(found[0], str) else ""
    account = ACCOUNT.match(arn)
    if account is None:
        document["problems"].append(
            f"could not tell who is logged in ({_said(error, code)}); run: aws login, or aws sso login{' --profile ' + profile if profile else ''}"
        )
        return finish()
    document["account"], document["as"] = account[1], bounded(arn)
    chosen = sorted(set(regions))
    if not chosen:
        code, output, error = run(("aws", *profile_words(profile), "configure", "get", "region"))
        region = output.decode("utf-8", "replace").strip()
        if code != 0 or not REGION.fullmatch(region):
            document["problems"].append(
                "no region was named and the profile has none; name one with --region"
            )
            return finish()
        chosen = [region]
    stopped = ""
    requests = 0

    def ask(command: tuple[str, ...], record: dict[str, Any]) -> list[Any] | None:
        nonlocal stopped, requests
        if stopped:
            record["said"] = stopped
            return None
        if requests:
            sleep(pause_seconds)
        requests += 1
        record["asked_at"], record["command"] = _stamp(now()), list(command)
        code, output, error = run(command)
        record["exit_code"] = code
        if code in NO_ANSWER:
            record["said"] = _said(error, code)
            if (problem := not_run("aws", code, error)) not in document["problems"]:
                document["problems"].append(problem)
            return None
        if code != 0:
            record["outcome"], record["said"] = "not-listed", _said(error, code)
            if any(word.lower() in error.lower() for word in _SLOW_DOWN):
                stopped = "not asked: AWS said to slow down"
                document["problems"].append(
                    "stopped: AWS said to slow down; the rest were not asked"
                )
            return None
        found = _listing(output)
        if found is None:
            record["outcome"], record["said"] = "not-listed", "the tool's reply is not a list"
            return None
        record["outcome"] = "listed"
        return found

    for region in chosen:
        secrets: dict[str, Any] = {
            "outcome": "not-asked",
            "said": "",
            "asked_at": "",
            "command": [],
            "exit_code": None,
            "entries": [],
            "names_not_plain": 0,
        }
        for item in (
            ask(
                (
                    *base,
                    "--region",
                    region,
                    "secretsmanager",
                    "list-secrets",
                    "--include-planned-deletion",
                    "--query",
                    SECRETS_QUERY,
                ),
                secrets,
            )
            or []
        ):
            name = item.get("name") if isinstance(item, dict) else None
            secret_arn = item.get("arn") if isinstance(item, dict) else None
            if (
                not isinstance(name, str)
                or not SECRET_NAME.fullmatch(name)
                or not isinstance(secret_arn, str)
                or not ARN.fullmatch(secret_arn)
            ):
                secrets["names_not_plain"] += 1
                continue
            tagged = item.get("credential")
            tagged = tagged[0] if isinstance(tagged, list) and len(tagged) == 1 else None
            secrets["entries"].append(
                {
                    "name": name,
                    "arn": secret_arn,
                    "changed": when(item.get("changed")),
                    "accessed": when(item.get("accessed")),
                    "deleted": when(item.get("deleted")),
                    "credential": label(tagged),
                }
            )
        parameters: dict[str, Any] = {
            "outcome": "not-asked",
            "said": "",
            "asked_at": "",
            "command": [],
            "exit_code": None,
            "entries": [],
            "names_not_plain": 0,
        }
        for item in (
            ask(
                (
                    *base,
                    "--region",
                    region,
                    "ssm",
                    "describe-parameters",
                    "--query",
                    PARAMETERS_QUERY,
                ),
                parameters,
            )
            or []
        ):
            name = item.get("name") if isinstance(item, dict) else None
            if not isinstance(name, str) or not PARAMETER.fullmatch(name):
                parameters["names_not_plain"] += 1
                continue
            kind = item.get("type")
            parameters["entries"].append(
                {
                    "name": name,
                    "type": kind if kind in TYPES else "",
                    "modified": when(item.get("modified")),
                }
            )
        secrets["entries"].sort(key=lambda entry: entry["arn"])
        parameters["entries"].sort(key=lambda entry: entry["name"])
        document["regions"].append({"region": region, "secrets": secrets, "parameters": parameters})
    return finish()


def summary(document: dict[str, Any]) -> str:
    """Format a human-readable summary of an AWS secrets/SSM probe document.

    Args:
        document: Validated `aws-secrets` probe record.

    Returns:
        Multi-line summary of probed regions, counts, and any problems.
    """
    who = f" as {document['as']}" if document["as"] else ""
    lines = [
        f"{document['profile'] or 'the environment'} ({document['kind']}, account {document['account'] or 'not known'}){who}: {len(document['regions'])} regions"
    ]
    lines += [f"  problem: {problem}" for problem in document["problems"]]
    for region in document["regions"]:
        secrets, parameters = region["secrets"], region["parameters"]
        never = sum(1 for entry in secrets["entries"] if not entry["accessed"])
        lines.append(
            f"  {region['region']}: secrets {secrets['outcome']}, {len(secrets['entries'])} ({never} never retrieved); parameters {parameters['outcome']}, {len(parameters['entries'])}"
        )
        lines += [
            f"    {what} {record['outcome']}: {record['said']}"
            for what, record in (("secrets", secrets), ("parameters", parameters))
            if record["outcome"] != "listed"
        ]
    return "\n".join(lines) + "\n"


def _record_ok(record: object, name: re.Pattern[str], told: tuple[str, ...]) -> bool:
    """A listing's shape, and each entry's fields the join reads (`told`) as text."""
    return (
        isinstance(record, dict)
        and record.get("outcome") in OUTCOMES
        and isinstance(record.get("entries"), list)
        and all(
            isinstance(e, dict)
            and isinstance(e.get("name"), str)
            and name.fullmatch(e["name"])
            and texts(e, *told)
            for e in record["entries"]
        )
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
        raise ValueError("this is not a keylineage probe of AWS secrets")
    if str(document.get("schema", "")).split(".", 1)[0] != PROBE_SCHEMA.split(".", 1)[0]:
        raise ValueError(
            f"the probe has schema {document.get('schema')!r}; this build reads {PROBE_SCHEMA}"
        )
    # The profile goes on a command line again when an entry is removed (`clean.py`): as plain as when it was asked.
    profile = document.get("profile")
    if not isinstance(profile, str) or (
        profile and (not PROFILE.fullmatch(profile) or profile.startswith("-"))
    ):
        raise ValueError("the probe's profile is not a plain profile name")
    regions = document.get("regions")
    if not (
        isinstance(regions, list)
        and all(
            isinstance(r, dict)
            and isinstance(r.get("region"), str)
            and REGION.fullmatch(r["region"])
            and _record_ok(r.get("secrets"), SECRET_NAME, ("arn", "changed", "accessed", "deleted"))
            and all(
                isinstance(e.get("arn"), str) and ARN.fullmatch(e["arn"])
                for e in r["secrets"]["entries"]
            )
            and _record_ok(r.get("parameters"), PARAMETER, ("type", "modified"))
            for r in regions
        )
    ):
        raise ValueError("the probe's listings are not as keylineage writes them")
    return document | {"file": bounded(os.path.basename(path))}
