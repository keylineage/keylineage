"""The inventory: the sources asked, the repositories chosen, what was left out, and where each was put."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from ..model import MARKER_KEY
from .discover import Discovery
from .fetch import Fetched

INVENTORY_SCHEMA = "1.0"
INVENTORY_FILE = "keylineage-inventory.json"


def to_document(
    discoveries: Sequence[Discovery], fetched: Sequence[Fetched] = (), unlisted: Sequence[str] = ()
) -> dict[str, Any]:
    """The inventory as a plain document, sorted. It holds no token.

    `fetched` adds where each repository was put and the commit that was read. `unlisted` names
    clones already in the work folder that this run did not choose: a scan of the folder still
    reads them.

    Args:
        discoveries: What each source host answered.
        fetched: What was fetched, with where each repository was put.
        unlisted: Clones already in the work folder that this run did not choose.

    Returns:
        The inventory as a plain document, sorted; it holds no token.
    """
    placed = {(item.host, item.path): item for item in fetched}
    repositories = []
    for repository in sorted(r for found in discoveries for r in found.repositories):
        entry: dict[str, object] = {
            "host": repository.host,
            "path": repository.path,
            "default_branch": repository.default_branch,
            "selected_by": repository.selected_by,
            "fork": repository.fork,
        }
        result = placed.get((repository.host, repository.path))
        if result is not None:
            entry |= {
                "directory": result.directory,
                "commit": result.commit,
                "status": result.status,
                "detail": result.detail,
            }
        repositories.append(entry)
    return {
        MARKER_KEY: "inventory",
        "schema": INVENTORY_SCHEMA,
        "sources": [
            {
                "kind": found.source.kind,
                "host": found.source.host,
                "select": found.source.select,
                "owners": list(found.source.owners),
                "login": found.login,
                "basis": found.basis,
                "left_out": dict(sorted(found.counts.items())),
                "problems": list(found.problems),
                "complete": found.complete,
            }
            for found in sorted(discoveries, key=lambda d: d.source.host.lower())
        ],
        "repositories": repositories,
        "unlisted": sorted(unlisted),
        "skipped": [
            {"host": item.host, "path": item.path, "reason": item.reason}
            for item in sorted(s for found in discoveries for s in found.skipped)
        ],
    }


def complete(document: dict[str, Any]) -> bool:
    """Every source answered in full and every chosen repository that was fetched arrived.

    Args:
        document: An inventory document, as `to_document` made it.

    Returns:
        True when every source answered in full and every chosen repository arrived.
    """
    return all(source["complete"] for source in document["sources"]) and not any(
        repository.get("status") == "failed" for repository in document["repositories"]
    )


def summary(document: dict[str, Any]) -> str:
    """Format a human-readable summary of a remote repository inventory document.

    Args:
        document: Inventory document produced by `to_document()`.

    Returns:
        Multi-line summary of discovered sources, repositories, and skipped entries.
    """
    lines: list[str] = []
    for source in document["sources"]:
        chosen = sum(1 for r in document["repositories"] if r["host"] == source["host"])
        who = f" as {source['login']}" if source["login"] else ""
        lines.append(f"{source['host']} ({source['kind']}){who}: {chosen} repositories")
        if source["basis"]:
            lines.append(f"  chosen by: {source['basis']}")
        if source["left_out"]:
            counted = ", ".join(f"{reason} {count}" for reason, count in source["left_out"].items())
            lines.append(f"  left out: {counted}")
        for problem in source["problems"]:
            lines.append(f"  problem: {problem}")
    if document["repositories"]:
        lines.append("")
    for repository in document["repositories"]:
        line = f"  {repository['host']}/{repository['path']}  {repository['default_branch']}"
        if "status" in repository:
            line += f"  {repository['status']}"
            line += f" {repository['commit'][:12]}" if repository["commit"] else ""
            line += f": {repository['detail']}" if repository["detail"] else ""
        lines.append(line)
    if document["unlisted"]:
        lines += [
            "",
            f"In the work folder but not chosen this time ({len(document['unlisted'])}); a scan still reads them",
        ]
        lines += [f"  {directory}" for directory in document["unlisted"]]
    if document["skipped"]:
        lines += ["", f"Skipped ({len(document['skipped'])})"]
        lines += [f"  {s['host']}/{s['path']}: {s['reason']}" for s in document["skipped"]]
    return "\n".join(lines) + "\n"
