"""What a person said of a read `who-uses` lists as "possibly also": that it holds the key of an entry, or another key.

`who-uses` lists, apart from an entry's consumers, each read that may hold the same key and
that nothing read ties to the entry. Whether it does is a person's to say, and the team keeps
the answer in a file, so the same question is not put twice:

    [same]
    "aws-sm:prod/shared/stripe" = ["env:worker:STRIPE_SECRET_KEY"]

    [other]
    "aws-sm:prod/shared/stripe" = ["env:web:STRIPE_SECRET_KEY"]

Each key is a store entry as the audit names one; each value lists reads as `who-uses` names
them (a name code reads, `env:REPOSITORY:NAME`, or a repository's GitHub secret,
`gh-secret:REPOSITORY:NAME`). `[same]` says the read holds that entry's key, `[other]` that it
holds another. The graph keeps the statement under `stated`, and `who-uses` shows it as what a
person said: it makes no edge, changes no group of the audit, and is counted nowhere.
"""

from __future__ import annotations

import os
import tomllib
from typing import Any

from .copies import MAX_BYTES, MAX_ENTRY, kind_of
from .model import bounded, open_regular, unshown

TABLES = (("same", True), ("other", False))
# What a read is named by: a name code reads, a name an MCP server is given, a repository's own GitHub secret.
READS = ("env:", "shell-env:", "gh-secret:")


def _plain(text: object) -> bool:
    """Whether text can be an id of the graph: a string of a bounded length (a mark no terminal shows is refused first)."""
    return isinstance(text, str) and 0 < len(text) <= MAX_ENTRY


def _unshown(where: str, text: object) -> None:
    """Refuse a value that holds a character no terminal shows, saying so."""
    if isinstance(text, str) and len(text) <= MAX_ENTRY and unshown(text):
        raise ValueError(f"{where}: an entry {unshown(text)}")


def load(path: str) -> dict[str, Any]:
    """A statement read and checked: its file name, and each (entry, read, same or other, line) it states.

    Args:
        path: The statement file to read.

    Returns:
        The statement, read and checked.
    """
    name = bounded(os.path.basename(path))
    with open_regular(path) as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"{name} is larger than a statement can be")
    try:
        text = data.decode("utf-8")
        found = tomllib.loads(text)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as err:
        raise ValueError(f"{name} is not TOML: {bounded(str(err))}") from None
    tables = {key: found.get(key, {}) for key, _ in TABLES}
    if not any(tables.values()) or not all(isinstance(table, dict) for table in tables.values()):
        raise ValueError(
            "a statement of reads has a [same] table, an [other] table, or both: under each, a store entry and the reads that hold its key, or another"
        )
    lines = text.split("\n")
    reads: list[dict[str, Any]] = []
    seen: dict[tuple[str, str], str] = {}
    for key, same in TABLES:
        for entry, stated in tables[key].items():
            _unshown(f"[{key}]", entry)
            if not _plain(entry) or not kind_of(entry) or not entry.split(":", 1)[1].strip():
                raise ValueError(
                    f"[{key}]: {bounded(str(entry))!r} is not a store entry as the audit names one"
                )
            if not isinstance(stated, list) or not stated:
                raise ValueError(f"[{key}] {bounded(entry)}: the reads are written as a list")
            for read in stated:
                _unshown(f"[{key}] {bounded(entry)}", read)
                if (
                    not _plain(read)
                    or not read.startswith(READS)
                    or not read.split(":", 1)[1].strip()
                ):
                    raise ValueError(
                        f"[{key}] {bounded(entry)}: {bounded(str(read))!r} is not a read as who-uses names one ({', '.join(READS)})"
                    )
                if (entry, read) in seen:
                    raise ValueError(
                        f"{bounded(read)} is stated of {bounded(entry)} under [{seen[(entry, read)]}] and under [{key}]: say it once"
                    )
                seen[(entry, read)] = key
                # The line the read is written on, as its evidence: the first that holds it in quotes.
                line = next(
                    (
                        number
                        for number, written in enumerate(lines, 1)
                        if f'"{read}"' in written or f"'{read}'" in written
                    ),
                    1,
                )
                reads.append({"entry": entry, "read": read, "same": same, "line": line})
    return {"file": name, "reads": reads}
