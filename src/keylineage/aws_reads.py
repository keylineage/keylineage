"""Who read each Secrets Manager secret, from CloudTrail: the consumers no file shows.

The probe asks `aws cloudtrail lookup-events` for `GetSecretValue` events in each region, over the
days given, through the `aws` tool with the profile given. It records, for each secret read, how
many times, when first and last, and by whom: the principal's ARN and the address the call came
from.

What the documentation says (the AWS CLI reference for `lookup-events`, read 2026-11-29): "You can
look up events that occurred in a Region within the last 90 days"; "The rate of lookup requests is
limited to two per second, per account, per Region"; the operation is paginated (at most 50 events
per page). Keylineage requests one page at a time (`--no-paginate --max-results`), so each page has
its own tool timeout and a timeout or error on a later page keeps the events already read. What an
event holds was read from this account's own events on 2026-11-29: a `GetSecretValue` event is a
management event, its `requestParameters` holds `secretId` (as the caller wrote it: a name or an
ARN), and its `responseElements` is null: no value is in it.

Only these are taken from an event: its time, region, error code, `requestParameters.secretId`,
the caller's ARN (`userIdentity.arn`) and `sourceIPAddress`. A call that failed (`errorCode`) read
nothing, and is not counted. `BatchGetSecretValue` is not asked.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from typing import Any

from .aws_probe import ACCOUNT, ARN, PROFILE, REGION, SECRET_NAME, profile_words, when
from .model import MARKER_KEY, bounded, read_json
from .probe import MAX_OUTPUT_BYTES, NO_ANSWER, PROBE_SCHEMA, TOOL_TIMEOUT_SECONDS, Runner, _stamp

KIND = "aws-secret-reads"
DEFAULT_DAYS = 90
# CloudTrail's `LookupEvents` returns at most 50 events per page (`MaxResults` max 50). Keylineage
# pages one request at a time so each page has its own `TOOL_TIMEOUT_SECONDS` budget and a timeout
# on a later page keeps the events already read.
PAGE_SIZE = 50
DEFAULT_MAX_EVENTS = 2_500
MAX_TOKEN_BYTES = 4096
MAX_READERS = 20
DEFAULT_PAUSE_SECONDS = 1.0
_SLOW_DOWN = ("ThrottlingException", "Rate exceeded")
OUTCOMES = ("listed", "not-listed", "not-asked")


def _valid_token(value: object) -> str:
    """Return a usable CloudTrail pagination token, or an empty string when unusable."""
    if not isinstance(value, str) or not value or len(value) > MAX_TOKEN_BYTES:
        return ""
    return "" if any(ord(ch) < 32 or ord(ch) == 127 for ch in value) else value


def _json(output: bytes) -> object:
    if len(output) > MAX_OUTPUT_BYTES:
        return None
    try:
        return json.loads(output)
    except (ValueError, RecursionError):
        return None


def _said(error: str, code: int) -> str:
    said = " ".join(line.strip() for line in error.splitlines() if line.strip())
    return bounded(said) if said else f"exit code {code}"


def probe_reads(
    profile: str,
    regions: Sequence[str],
    run: Runner,
    now: Callable[[], datetime],
    sleep: Callable[[float], None],
    days: int = DEFAULT_DAYS,
    max_events: int = DEFAULT_MAX_EVENTS,
    pause_seconds: float = DEFAULT_PAUSE_SECONDS,
) -> dict[str, Any]:
    """Ask CloudTrail, region by region, which secrets were read in the last `days`, and by whom.

    Args:
        profile: The AWS profile to ask with.
        regions: The regions to read, one after another.
        run: Runs one command and returns its exit code, standard output and standard error.
        now: Returns the current time, to know how far back `days` reaches.
        sleep: Waits this many seconds, between requests.
        days: How many days back to ask CloudTrail for reads; at most 90.
        max_events: The most events read in one region before stopping.
        pause_seconds: Seconds to wait between requests.

    Returns:
        The record of which secrets were read, how often, when, and by whom.
    """
    if (
        (profile and not PROFILE.fullmatch(profile))
        or not all(REGION.fullmatch(region) for region in regions)
        or not regions
    ):
        raise ValueError(
            "give a profile's plain name (or none) and one or more regions (us-east-1)"
        )
    if not 1 <= days <= 90 or not 1 <= max_events <= 1_000_000 or not 0 <= pause_seconds <= 3600:
        raise ValueError(
            "days must be between 1 and 90, max-events between 1 and 1000000, and the pause between 0 and 3600 seconds"
        )
    started = now()
    document: dict[str, Any] = {
        MARKER_KEY: "probe",
        "schema": PROBE_SCHEMA,
        "kind": KIND,
        "profile": profile,
        "days": days,
        "started_at": _stamp(started),
        "regions": [],
        "secrets": [],
        "problems": [],
    }
    # The account the profile reaches, as the Secrets Manager probe asks it: with several probes of Secrets
    # Manager, a read is joined to the one of this account. Not said if it cannot be told; the reads still are.
    code, output, _ = run(
        (
            "aws",
            *profile_words(profile),
            "--output",
            "json",
            "sts",
            "get-caller-identity",
            "--query",
            "Arn",
        )
    )
    try:
        arn = json.loads(output) if code == 0 else ""
    except ValueError:
        arn = ""
    account = ACCOUNT.match(arn) if isinstance(arn, str) else None
    if account is not None:
        document["account"] = account[1]
    start_time = _stamp(started - timedelta(days=days))
    found: dict[tuple[str, str], dict[str, Any]] = {}
    stopped = ""
    asked = 0
    for region in dict.fromkeys(regions):
        record: dict[str, Any] = {
            "region": region,
            "outcome": "not-asked",
            "said": "",
            "events": 0,
            "events_not_read": 0,
            "command": [],
        }
        document["regions"].append(record)
        if stopped:
            record["said"] = stopped
            continue
        collected: list[object] = []
        next_token = ""
        seen_tokens: set[str] = set()
        pages = 0
        while True:
            if asked:
                sleep(pause_seconds)
            asked += 1
            page_size = min(PAGE_SIZE, max_events - len(collected))
            command = (
                "aws",
                "cloudtrail",
                "lookup-events",
                *profile_words(profile),
                "--region",
                region,
                "--lookup-attributes",
                "AttributeKey=EventName,AttributeValue=GetSecretValue",
                "--start-time",
                start_time,
                "--no-paginate",
                "--max-results",
                str(page_size),
                *((f"--next-token={next_token}",) if next_token else ()),
                "--output",
                "json",
            )
            if not record["command"]:
                record["command"] = list(command)
            code, output, error = run(command)
            if code != 0:
                reason = _said(error, code)
                if code == NO_ANSWER[0]:
                    reason += f" (page timed out after {TOOL_TIMEOUT_SECONDS} seconds)"
                if pages == 0:
                    record["outcome"], record["said"] = "not-listed", reason
                else:
                    record["said"] = reason
                    document["problems"].append(
                        f"{region}: stopped after {len(collected)} events ({reason}); the rest were not read"
                    )
                if any(word in error for word in _SLOW_DOWN):
                    stopped = "not asked: AWS said to slow down"
                    document["problems"].append(
                        "stopped: AWS said to slow down; the rest were not asked"
                    )
                break
            listed = _json(output)
            events = listed.get("Events") if isinstance(listed, dict) else None
            if not isinstance(events, list):
                reason = "the tool's reply is not a list of events"
                if pages == 0:
                    record["outcome"], record["said"] = "not-listed", reason
                else:
                    record["said"] = reason
                    document["problems"].append(
                        f"{region}: stopped after {len(collected)} events ({reason}); the rest were not read"
                    )
                break
            assert isinstance(listed, dict)
            pages += 1
            record["outcome"] = "listed"
            remaining = max_events - len(collected)
            truncated = len(events) > remaining
            collected.extend(events[:remaining])
            raw_token = listed.get("NextToken")
            if len(collected) >= max_events:
                if truncated or raw_token:
                    document["problems"].append(
                        f"{region}: more than {max_events} events; the rest were not read"
                    )
                break
            if not raw_token:
                break
            token = _valid_token(raw_token)
            if not token or token in seen_tokens:
                document["problems"].append(
                    f"{region}: stopped after {len(collected)} events (unusable NextToken); the rest were not read"
                )
                break
            seen_tokens.add(token)
            next_token = token
        if record["outcome"] != "listed":
            continue
        record["events"] = len(collected)
        for event in collected:
            detail = (
                _json(event.get("CloudTrailEvent", "").encode())
                if isinstance(event, dict) and isinstance(event.get("CloudTrailEvent"), str)
                else None
            )
            parameters = detail.get("requestParameters") if isinstance(detail, dict) else None
            secret_id = parameters.get("secretId") if isinstance(parameters, dict) else None
            if (
                not isinstance(detail, dict)
                or not isinstance(secret_id, str)
                or not (SECRET_NAME.fullmatch(secret_id) or ARN.fullmatch(secret_id))
            ):
                record["events_not_read"] += 1
                continue
            if detail.get("errorCode"):
                continue  # a call that failed read nothing
            moment = when(detail.get("eventTime"))
            raw_identity = detail.get("userIdentity")
            identity = raw_identity if isinstance(raw_identity, dict) else {}
            who, address = (
                bounded(str(identity.get("arn") or identity.get("type") or "")),
                bounded(str(detail.get("sourceIPAddress") or "")),
            )
            item = found.setdefault(
                (region, secret_id),
                {
                    "region": region,
                    "secret_id": secret_id,
                    "reads": 0,
                    "first": "",
                    "last": "",
                    "readers": [],
                },
            )
            item["reads"] += 1
            if moment and (not item["first"] or moment < item["first"]):
                item["first"] = moment
            if moment and moment > item["last"]:
                item["last"] = moment
            reader = next(
                (r for r in item["readers"] if (r["name"], r["address"]) == (who, address)), None
            )
            if reader is None and len(item["readers"]) < MAX_READERS:
                reader = {"name": who, "address": address, "reads": 0, "last": ""}
                item["readers"].append(reader)
            if reader is not None:
                reader["reads"] += 1
                if moment and moment > reader["last"]:
                    reader["last"] = moment
        if record["events_not_read"]:
            document["problems"].append(
                f"{region}: {record['events_not_read']} events name no secret plainly, and were not read"
            )
    for item in found.values():
        item["readers"].sort(
            key=lambda reader: (reader["name"], reader["address"])
        )  # not the events' order (contracts)
    document["secrets"] = sorted(
        found.values(), key=lambda item: (item["region"], item["secret_id"])
    )
    document["finished_at"] = _stamp(now())
    document["complete"] = not document["problems"] and all(
        r["outcome"] == "listed" for r in document["regions"]
    )
    return document


def summary(document: dict[str, Any]) -> str:
    """Format a human-readable summary of an AWS CloudTrail secret-reads record.

    Args:
        document: Validated `aws-secret-reads` probe record.

    Returns:
        Multi-line summary of read counts per region and any problems.
    """
    reads = sum(item["reads"] for item in document["secrets"])
    lines = [
        f"profile {document['profile'] or 'from the environment'} ({document['kind']}), the last {document['days']} days: {reads} reads of {len(document['secrets'])} secrets"
    ]
    lines += [f"  problem: {problem}" for problem in document["problems"]]
    for record in document["regions"]:
        lines.append(
            f"  {record['region']}: events {record['outcome']}, {record['events']}"
            + (f": {record['said']}" if record["outcome"] != "listed" else "")
        )
    return "\n".join(lines) + "\n"


def load(path: str) -> dict[str, Any]:
    """A record read back and checked for shape. Its file name goes with it, as its evidence.

    Args:
        path: The record file to read.

    Returns:
        The record, checked for its shape, with its file name kept as its evidence.
    """
    document = read_json(path, MAX_OUTPUT_BYTES, "probe")
    if (
        not isinstance(document, dict)
        or document.get(MARKER_KEY) != "probe"
        or document.get("kind") != KIND
    ):
        raise ValueError("this is not a keylineage record of CloudTrail's secret reads")
    if str(document.get("schema", "")).split(".", 1)[0] != PROBE_SCHEMA.split(".", 1)[0]:
        raise ValueError(
            f"the record has schema {document.get('schema')!r}; this build reads {PROBE_SCHEMA}"
        )
    secrets = document.get("secrets")
    if not (
        isinstance(secrets, list)
        and all(
            isinstance(item, dict)
            and isinstance(item.get("region"), str)
            and REGION.fullmatch(item["region"])
            and isinstance(item.get("secret_id"), str)
            and (SECRET_NAME.fullmatch(item["secret_id"]) or ARN.fullmatch(item["secret_id"]))
            and isinstance(item.get("reads"), int)
            and not isinstance(item["reads"], bool)
            and item["reads"] > 0
            and isinstance(item.get("readers"), list)
            and all(
                isinstance(r, dict)
                and isinstance(r.get("name"), str)
                and isinstance(r.get("address"), str)
                and isinstance(r.get("reads"), int)
                for r in item["readers"]
            )
            for item in secrets
        )
    ):
        raise ValueError("the record's secrets are not as keylineage writes them")
    return document | {"file": bounded(os.path.basename(path))}
