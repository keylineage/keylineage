"""Which old store entries may be purged once their references have moved to a standardized twin (`naming purgeable`).

A log, and nothing more: no entry is deleted, and nothing here can delete one. For each old entry
of a credential that has a standardized twin (`naming/entries.py`), it says:

- **eligible**: nothing in the files scanned refers to it any more. The command a person would run
  to remove it is shown as text, to be read before it is run.
- **held**: each thing that keeps it, with its file and line: a reference that still names it, one
  that cannot be moved, or a twin that cannot be relied on.

What it cannot see is said too. Only the files scanned and the probes given are read: a program in
another repository, or one that computes the name, is not seen. Neither store in scope keeps a
read log that names an entry: Vault's audit log records a read of a secret, never of one of its
fields, and no read log of Databricks is read. A read of the secret that an audit log shows is
listed with each entry, as something to check: the log does not say which field was read.
"""

from __future__ import annotations

import json
import shlex
from collections.abc import Sequence
from typing import Any

from ..model import MARKER_KEY, bounded
from . import entries as entries_module
from .entries import Entry
from .policy import Policy

KIND = "naming-purgeable"
SCHEMA = "1.0"
NOT_SEEN = (
    "Only the files scanned and the probes given were read: a reader in another repository, "
    "or one that computes the entry's name, is not seen."
)
DATABRICKS_LOG = (
    "Databricks keeps no read log keylineage reads: only the files scanned say it is unread."
)
VAULT_VERSIONS = (
    "The command removes the field from the latest version only: earlier versions of the secret keep "
    "it until they are destroyed (vault kv destroy)."
)


class PurgeError(ValueError):
    """A log that cannot be made: a credential named that has no copies."""


def _command(entry: Entry) -> str:
    """The command a person would run to remove an entry, as text: never run here."""
    if entry.kind == "databricks":
        host, scope = entry.place
        command = shlex.join(["databricks", "secrets", "delete-secret", scope, entry.name])
        return f"{command}  # in the workspace {host}" if host else command
    _, mount, key = entry.place
    patch = shlex.quote(json.dumps({entry.name: None}))
    # A JSON merge patch removes a field it sets to null and keeps the rest (KV version 2).
    return (
        f"printf '%s' {patch} | {shlex.join(['vault', 'kv', 'patch', f'-mount={mount}', key, '-'])}"
    )


def _runtime_reads(document: dict[str, Any], entry: Entry) -> list[str]:
    """For a Vault field, each runtime read of its secret that an audit log shows: by whom, how often, and when last."""
    if entry.kind != "vault":
        return []
    _, mount, key = entry.place
    secrets = {
        str(node.get("id"))
        for node in document.get("nodes", [])
        if node.get("kind") == "vault"
        and (attrs := node.get("attrs") or {}).get("mount") == mount
        and attrs.get("key") == key
        and not attrs.get("field")
    }
    found: list[str] = []
    for edge in document.get("edges", []):
        if edge.get("kind") == "read-at-runtime" and str(edge.get("dst")) in secrets:
            told = edge.get("attrs") or {}
            last = f", last {told['last']}" if told.get("last") else ""
            found.append(
                bounded(
                    f"its secret is read at runtime by {edge.get('src')} ({told.get('reads', '?')} times{last}); "
                    "the audit log does not say which field: check that it reads the twin"
                )
            )
    return sorted(found)


def _not_read(document: dict[str, Any], entry: Entry) -> list[dict[str, Any]]:
    """What the scan could not read in full and may refer to an entry: each file, or kustomization, the graph names for it."""
    nodes = entries_module.stored(document, entry)
    found: list[dict[str, Any]] = []
    for gap in document.get("gaps", []):
        if str(gap.get("node", "")) not in nodes:
            continue
        if gap.get("kind") == "file-not-read":
            found += [
                {
                    "file": bounded(str(rel)),
                    "line": 0,
                    "why": "not read in full: it may refer to it",
                }
                for rel in gap.get("files") or ()
            ]
        elif gap.get("kind") == "kustomization-not-applied":
            found.append(
                {
                    "file": bounded(str(gap.get("kustomization", ""))),
                    "line": 0,
                    "why": "not applied in full: it may refer to it",
                }
            )
    return found


def purgeable(
    root: str, document: dict[str, Any], policy: Policy, labels: Sequence[str] = ()
) -> dict[str, Any]:
    """The log: each old entry with a standardized twin, eligible to be purged or held, and why.

    Args:
        root: The tree the graph was made from.
        document: A graph made with the statement of copies and the probes.
        policy: The naming policy a standardized name follows.
        labels: Only these credentials; empty for every credential the statement gives.

    Returns:
        The log, as a JSON-compatible dictionary.
    """
    stated = sorted(
        {
            str(edge["dst"]).removeprefix("credential:")
            for edge in document.get("edges", [])
            if edge.get("kind") == "copy-of" and str(edge.get("dst", "")).startswith("credential:")
        }
    )
    unknown = [label for label in labels if label not in stated]
    if unknown:
        raise PurgeError(
            f"no entry is a copy of {bounded(unknown[0])}: give the statement of copies that lists it (--copies FILE)"
        )
    found: list[dict[str, Any]] = []
    for label in labels or stated:
        pairs, skipped = entries_module.twins(document, label, policy)
        for item in skipped:
            if item["status"] == "blocked":
                found.append(
                    {
                        "credential": label,
                        "old": item["name"],
                        "twin": "",
                        "status": "held",
                        "held_by": [{"file": "", "line": 0, "why": item["detail"]}],
                        "notes": [],
                        "purge": "",
                    }
                )
        for old, twin in pairs:
            spans, manual = entries_module.edits(root, document, old, twin)
            held_by = [
                {"file": span.rel, "line": span.line, "why": "still names it"} for span in spans
            ] + [{"file": hit.file, "line": hit.line, "why": hit.excerpt} for hit in manual]
            held_by += _not_read(document, old)
            notes = _runtime_reads(document, old) + (
                [DATABRICKS_LOG] if old.kind == "databricks" else [VAULT_VERSIONS]
            )
            found.append(
                {
                    "credential": label,
                    "old": old.spec,
                    "twin": twin.spec,
                    "status": "held" if held_by else "eligible",
                    "held_by": sorted(held_by, key=lambda h: (h["file"], h["line"], h["why"])),
                    "notes": notes,
                    "purge": "" if held_by else _command(old),
                }
            )
    found.sort(key=lambda e: (e["credential"], e["status"], e["old"]))
    return {
        MARKER_KEY: KIND,
        "schema": SCHEMA,
        "eligible": sum(e["status"] == "eligible" for e in found),
        "held": sum(e["status"] == "held" for e in found),
        "not_seen": NOT_SEEN,
        "entries": found,
    }


def render(log: dict[str, Any]) -> str:
    """The log as text: each entry, eligible or held, with why and, for an eligible one, the command that would remove it.

    Args:
        log: The log `purgeable` made.

    Returns:
        The log as text.
    """
    lines = [
        f"keylineage naming purgeable: {log['eligible']} eligible, {log['held']} held. Nothing was deleted.",
        log["not_seen"],
    ]
    for entry in log["entries"]:
        twin = f"  (twin {entry['twin']})" if entry["twin"] else ""
        lines += ["", f"{entry['status']:<9} {entry['old']}{twin}  [{entry['credential']}]"]
        for held in entry["held_by"]:
            where = (
                f"{held['file']}:{held['line']}  "
                if held["file"] and held["line"]
                else f"{held['file']}  "
                if held["file"]
                else ""
            )
            lines.append(f"  {where}{held['why']}")
        lines += [f"  note: {note}" for note in entry["notes"]]
        if entry["purge"]:
            lines.append(f"  to remove it (check it first): {entry['purge']}")
    if not log["entries"]:
        lines += [
            "",
            "No old entry has a standardized twin stated as a copy of the same credential.",
        ]
    return "\n".join(lines) + "\n"
