"""Who read each Vault secret, from a file audit device's log: the consumers no file shows.

Static reading gives the place a secret is named; it cannot see a program that reads a secret by a
path it computes, or one in a repository no one fetched. Vault's audit device sees every read. This
reads a log a file audit device wrote (`vault audit enable file file_path=...`), and records, for
each KV secret read, how many times, when first and last, and by whom: the token's display name
and the address it came from.

What the documentation says (developer.hashicorp.com, "Audit devices" and "Audit log schema", read
2026-11-29): "Vault logs audit entries as individual JSON objects separated by line breaks"; an
entry's `type` is `request` or `response`; and "by default, Vault only writes a keyed hash
(HMAC-SHA256) of most string values". The request's path, its operation, the mount it reached and
the token's display name are written plainly. Read here against a dev server's log, 2026-11-29: a
read of a secret that does not exist is a `response` with no `data`.

Only these are taken from an entry: its type, time, the request's operation, path, mount point and
mount type, the remote address, and the token's display name. A response's `data` is looked at for
whether it is there, and nothing in it is read: its values are HMACs, and they stay in the log.

A read is a `response` to a `read` of a KV mount, with `data` and no `error`:
`MOUNT/data/KEY` on a version 2 mount, or `MOUNT/KEY` on a version 1 mount. A read of
`metadata/`, `delete/`, `destroy/`, `undelete/`, `subkeys/` or `config` holds no value, and is not
one.
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any

from .aws_probe import when
from .model import MARKER_KEY, PROBE_NAME, bounded, open_regular, read_json
from .probe import MAX_OUTPUT_BYTES, PROBE_SCHEMA, _stamp
from .vault_probe import MOUNT

KIND = "vault-audit"
MAX_LOG_BYTES = 1024 * 1024 * 1024
MAX_LINE_BYTES = 1024 * 1024
MAX_READERS = 20  # the readers kept for each secret; the count is of all of them
MAX_SECRETS = 20_000  # the paths kept, so that a record stays one `load` reads


def _holds_data(response: dict[str, Any]) -> bool:
    """Whether a read's response holds the secret's data: a KV version 2 one whose `data` is null holds none (a deleted version)."""
    data = response.get("data")
    if not isinstance(data, dict):
        return False
    return (
        isinstance(data.get("data"), dict) if "metadata" in data and "data" in data else bool(data)
    )


def read_log(path: str, now: datetime) -> dict[str, Any]:
    """The record of a file audit device's log: each KV secret read, how often, when, and by whom.

    Args:
        path: The audit log file.
        now: The time the probe runs, for its record.

    Returns:
        The record of each KV secret read: how often, when, and by whom.
    """
    document: dict[str, Any] = {
        MARKER_KEY: "probe",
        "schema": PROBE_SCHEMA,
        "kind": KIND,
        "log": bounded(os.path.basename(path)),
        "read_at": _stamp(now),
        "lines": 0,
        "lines_not_read": 0,
        "secrets": [],
        "problems": [],
    }
    found: dict[tuple[str, str, str], dict[str, Any]] = {}
    read = 0
    # A regular file only, read a bounded line at a time: a line longer than any entry is skipped in blocks, never held (S5).
    with open_regular(path) as handle:
        while True:
            raw = handle.readline(MAX_LINE_BYTES + 1)
            if not raw:
                break
            read += len(raw)
            whole = len(raw) <= MAX_LINE_BYTES
            while not raw.endswith(b"\n") and read <= MAX_LOG_BYTES:
                rest = handle.readline(MAX_LINE_BYTES + 1)
                if not rest:
                    break
                read += len(rest)
                raw = rest
            if read > MAX_LOG_BYTES:
                document["problems"].append(
                    f"the log is larger than {MAX_LOG_BYTES} bytes; only its first {MAX_LOG_BYTES} were read"
                )
                break
            document["lines"] += 1
            try:
                entry = json.loads(raw) if whole else None
            except (ValueError, RecursionError):
                entry = None
            if not isinstance(entry, dict):
                document["lines_not_read"] += 1
                continue
            request, response, auth = entry.get("request"), entry.get("response"), entry.get("auth")
            # Only a response holds `response`: a request entry is passed over here.
            if (
                entry.get("error")
                or not isinstance(request, dict)
                or not isinstance(response, dict)
                or not _holds_data(response)
            ):
                continue
            mount, where = str(request.get("mount_point") or ""), str(request.get("path") or "")
            if (
                request.get("operation") != "read"
                or request.get("mount_type") != "kv"
                or not mount.endswith("/")
                or not where.startswith(mount)
            ):
                continue
            if not MOUNT.fullmatch(mount.rstrip("/")):
                continue
            path = where[len(mount) :]
            if (
                not path
                or len(path) > 1024
                or not all(PROBE_NAME.fullmatch(part) for part in path.split("/"))
            ):
                continue  # read as the mount's version says, at the join; a part that is not plain is no secret's
            raw_space = request.get("namespace")
            space = raw_space if isinstance(raw_space, dict) else {}
            namespace = str(space.get("path") or "").strip("/")
            if namespace and not MOUNT.fullmatch(namespace):
                continue
            moment = when(entry.get("time"))
            record = found.setdefault(
                (namespace, mount.rstrip("/"), path),
                {
                    "namespace": namespace,
                    "mount": mount.rstrip("/"),
                    "path": path,
                    "reads": 0,
                    "first": "",
                    "last": "",
                    "readers": [],
                },
            )
            record["reads"] += 1
            if moment and (not record["first"] or moment < record["first"]):
                record["first"] = moment
            if moment and moment > record["last"]:
                record["last"] = moment
            who = bounded(str(auth.get("display_name") or "")) if isinstance(auth, dict) else ""
            address = bounded(str(request.get("remote_address") or ""))
            reader = next(
                (r for r in record["readers"] if (r["name"], r["address"]) == (who, address)), None
            )
            if reader is None and len(record["readers"]) < MAX_READERS:
                reader = {"name": who, "address": address, "reads": 0, "last": ""}
                record["readers"].append(reader)
            if reader is not None:
                reader["reads"] += 1
                if moment and moment > reader["last"]:
                    reader["last"] = moment
    if document["lines_not_read"]:
        document["problems"].append(
            f"{document['lines_not_read']} lines are not JSON entries, and were not read"
        )
    if len(found) > MAX_SECRETS:
        document["problems"].append(
            f"more than {MAX_SECRETS} paths were read; the rest are not kept"
        )
    for item in found.values():
        item["readers"].sort(
            key=lambda reader: (reader["name"], reader["address"])
        )  # not the log's order (contracts)
    document["secrets"] = sorted(
        found.values(), key=lambda item: (item["namespace"], item["mount"], item["path"])
    )[:MAX_SECRETS]
    document["finished_at"] = document["read_at"]
    document["complete"] = not document["problems"]
    return document


def summary(document: dict[str, Any]) -> str:
    """Format a human-readable summary of a Vault audit-log record.

    Args:
        document: Validated `vault-audit` probe record.

    Returns:
        Multi-line summary of log lines, per-secret read counts, and problems.
    """
    reads = sum(item["reads"] for item in document["secrets"])
    lines = [
        f"{document['log']} ({document['kind']}): {document['lines']} lines; {reads} reads of {len(document['secrets'])} KV secrets"
    ]
    lines += [f"  problem: {problem}" for problem in document["problems"]]
    lines += [
        f"  {item['namespace'] + '/' if item['namespace'] else ''}{item['mount']}/{item['path']}: {item['reads']} reads, last {item['last'] or 'at a time not given'}"
        for item in document["secrets"]
    ]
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
        raise ValueError("this is not a keylineage record of a Vault audit log")
    if str(document.get("schema", "")).split(".", 1)[0] != PROBE_SCHEMA.split(".", 1)[0]:
        raise ValueError(
            f"the record has schema {document.get('schema')!r}; this build reads {PROBE_SCHEMA}"
        )
    secrets = document.get("secrets")
    if not (
        isinstance(secrets, list)
        and all(
            isinstance(item, dict)
            and isinstance(item.get("mount"), str)
            and MOUNT.fullmatch(item["mount"])
            and isinstance(item.get("path"), str)
            and 0 < len(item["path"]) <= 1024
            and all(PROBE_NAME.fullmatch(part) for part in item["path"].split("/"))
            and isinstance(item.get("namespace"), str)
            and (item["namespace"] == "" or MOUNT.fullmatch(item["namespace"]))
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
