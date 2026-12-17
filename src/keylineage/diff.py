"""What changed between two graphs: what is new, what is gone, and what became broken, dead or fixed.

Both graphs are documents `keylineage scan --json` wrote, read as they are; nothing is scanned again.
A fact is the same in both when its kind, its ends and the name it carries are the same: where it was
read (file and line) may move without the fact changing, so evidence is not compared. Gaps are compared by their
kind, the node they are about, and, for a binding, the name it binds and the repository it is in:
one entry can be bound under several names.

Graphs of two schema versions may name the same thing two ways (schema 1.2 names a Databricks key
by its workspace; schema 1.5 names a Kustomize base's Secrets and workloads by each overlay that
takes the base in), so a change between them can be a rename; the diff says so first.
"""

from __future__ import annotations

from datetime import date
from typing import Any

import icontract

from . import ignore, risk
from .audit import BROKEN, DEAD, NOT_KNOWN
from .link import RECORD_READERS
from .model import MARKER_KEY, SCHEMA, bounded, scrubbed
from .report import _show, files_read

# what a change is told by: the facts that say something reads, fills, binds or sends a secret
FACTS = (
    "reads",
    "sent-to",
    "bound-to",
    "env",
    "env-from",
    "mount",
    "image-pull",
    "synced-from",
    "csi-object",
    "value-in-file",
    "sealed-in-file",
    "mentions",
    "value-in-code",
    "calls",
    "served-by",
    "sets",
    "set-in",
    "manages",
    "copied-from",
    "read-at-runtime",
    "copy-of",
)
GROUPS = (("broken", BROKEN), ("dead", DEAD), ("not known", NOT_KNOWN))


MARKER = "<!-- keylineage pr-check -->"  # the first line of a comment this writes: what finds the comment to update it
PR_KINDS = ("no-binding-read", "not-in-store", "bound-not-named")
MAX_ROWS = 50
MAX_PLACES = 3


def _facts(document: dict[str, Any]) -> set[tuple[str, str, str, str]]:
    return {
        (
            str(e.get("kind", "")),
            str(e.get("src", "")),
            str(e.get("dst", "")),
            str(e.get("name", "")),
        )
        for e in document.get("edges", [])
        if e.get("kind") in FACTS
    }


Gap = tuple[str, str, str, str]  # kind, node, the name a binding binds, its repository


def _gaps(document: dict[str, Any]) -> dict[Gap, str]:
    return {
        (
            str(g.get("kind", "")),
            str(g.get("node", "")),
            str(g.get("name", "")),
            str(g.get("repository", "")),
        ): str(g.get("detail", ""))
        for g in document.get("gaps", [])
    }


def _named(gap: Gap, bound: bool) -> str:
    """A finding on one line; with `bound`, the name a binding binds and where, which a gap's detail otherwise says."""
    kind, node, name, repository = gap
    said = (
        f" as {_show(name)}" + (f" in {_show(repository)}" if repository not in ("", ".") else "")
        if bound and name
        else ""
    )
    return f"{_group(kind):9} {_show(kind)}  {_show(node)}{said}"


@icontract.ensure(lambda result: result in ("broken", "dead", "not known", "other"))
def _group(kind: str) -> str:
    return next((name for name, kinds in GROUPS if kind in {entry[0] for entry in kinds}), "other")


@icontract.ensure(lambda result: result.startswith("keylineage diff: ") and result.endswith("\n"))
def diff(old: dict[str, Any], new: dict[str, Any]) -> str:
    """The changes from `old` to `new`, as text: one line for each, grouped, most pressing first.

    Args:
        old: The earlier graph document.
        new: The later graph document.

    Returns:
        The changes from `old` to `new`, one line each, grouped and most pressing first.
    """
    old_facts, new_facts = _facts(old), _facts(new)
    old_gaps, new_gaps = _gaps(old), _gaps(new)
    added, removed = sorted(new_facts - old_facts), sorted(old_facts - new_facts)
    opened = sorted(
        new_gaps.keys() - old_gaps.keys(),
        key=lambda found: (["broken", "dead", "not known", "other"].index(_group(found[0])), found),
    )
    closed = sorted(old_gaps.keys() - new_gaps.keys())
    lines = [
        f"keylineage diff: {len(added)} facts added, {len(removed)} removed; {len(opened)} findings new, {len(closed)} gone",
        f"  from {_show(old.get('files', {}).get('read', 0))} files read to {_show(new.get('files', {}).get('read', 0))}",
    ]
    schemas = (str(old.get("schema", "")), str(new.get("schema", "")))
    if schemas[0] != schemas[1]:
        lines.append(
            f"  the graphs are of schema {_show(schemas[0])} and {_show(schemas[1])} (this build writes {SCHEMA}): some changes may be one thing named two ways. Scan both again to compare like with like."
        )
    if old.get("projected") or new.get("projected"):
        which = (
            "both graphs are projections"
            if old.get("projected") and new.get("projected")
            else (
                "the new graph is a projection"
                if new.get("projected")
                else "the old graph is a projection"
            )
        )
        lines.append(f"  {which} (naming plan --end-state): twins named in it may not exist yet")
    if opened:
        lines += ["", f"New findings ({len(opened)})"]
        lines += [f"  {_named(gap, False)}: {_show(new_gaps[gap])}" for gap in opened]
    if closed:
        lines += ["", f"Findings gone ({len(closed)})"]
        lines += [f"  {_named(gap, True)}" for gap in closed]
    names: dict[tuple[str, str, str], set[str]] = {}
    for kind, src, dst, name in old_facts | new_facts:
        names.setdefault((kind, src, dst), set()).add(name)
    for title, found in (("Added", added), ("Removed", removed)):
        if found:
            lines += ["", f"{title} ({len(found)})"]
            lines += [
                f"  {_show(src)}  {_show(kind)}  {_show(dst)}"
                + (f" as {_show(name)}" if len(names[kind, src, dst]) > 1 else "")
                for kind, src, dst, name in found
            ]
    if not (opened or closed or added or removed):
        lines.append("  nothing changed")
    return "\n".join(lines) + "\n"


def overlay(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Structured diff data between `old` and `new` for the interactive UI diff overlay.

    Compares nodes by id, edges by `(kind, src, dst)`, facts by `FACTS`, and findings by
    `(kind, node, name, repository)` so the HTML page can highlight additions, render removed
    ghost nodes/edges from `old`, and list opened/closed findings.

    Args:
        old: The earlier (base) graph document.
        new: The later (head) graph document.

    Returns:
        Structured diff payload with summary counts, added/removed nodes and edges, and
        opened/closed findings.
    """
    old_nodes = {str(n.get("id", "")): n for n in old.get("nodes", [])}
    new_nodes = {str(n.get("id", "")): n for n in new.get("nodes", [])}
    added_nodes = sorted(new_nodes.keys() - old_nodes.keys())
    removed_node_ids = sorted(old_nodes.keys() - new_nodes.keys())
    removed_nodes = [old_nodes[node_id] for node_id in removed_node_ids]

    def edge_map(document: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
        found: dict[tuple[str, str, str], dict[str, Any]] = {}
        for edge in document.get("edges", []):
            key = (str(edge.get("kind", "")), str(edge.get("src", "")), str(edge.get("dst", "")))
            found.setdefault(key, edge)
        return found

    old_edges = edge_map(old)
    new_edges = edge_map(new)
    added_edge_keys = sorted(new_edges.keys() - old_edges.keys())
    removed_edge_keys = sorted(old_edges.keys() - new_edges.keys())
    added_edges = [[kind, src, dst] for kind, src, dst in added_edge_keys]
    removed_edges = [old_edges[key] for key in removed_edge_keys]

    old_facts, new_facts = _facts(old), _facts(new)
    old_gaps, new_gaps = _gaps(old), _gaps(new)
    rank = ["broken", "dead", "not known", "other"]
    opened_keys = sorted(
        new_gaps.keys() - old_gaps.keys(),
        key=lambda found: (rank.index(_group(found[0])), found),
    )
    closed_keys = sorted(
        old_gaps.keys() - new_gaps.keys(),
        key=lambda found: (rank.index(_group(found[0])), found),
    )
    opened_findings = [
        {
            "group": _group(gap[0]),
            "kind": gap[0],
            "node": gap[1],
            "name": gap[2],
            "repository": gap[3],
            "detail": new_gaps[gap],
        }
        for gap in opened_keys
    ]
    closed_findings = [
        {
            "group": _group(gap[0]),
            "kind": gap[0],
            "node": gap[1],
            "name": gap[2],
            "repository": gap[3],
            "detail": old_gaps[gap],
        }
        for gap in closed_keys
    ]

    changed: set[str] = set(added_nodes) | set(removed_node_ids)
    for _, src, dst in (*added_edge_keys, *removed_edge_keys):
        changed.add(src)
        changed.add(dst)
    for finding_item in (*opened_findings, *closed_findings):
        if finding_item["node"]:
            changed.add(finding_item["node"])

    schemas = (str(old.get("schema", "")), str(new.get("schema", "")))
    schema_mismatch = (
        f"Base graph schema {schemas[0]} differs from head graph schema {schemas[1]} "
        f"(this build writes {SCHEMA}): some changes may be one thing named two ways."
        if schemas[0] != schemas[1]
        else ""
    )
    return {
        "summary": {
            "facts_added": len(new_facts - old_facts),
            "facts_removed": len(old_facts - new_facts),
            "nodes_added": len(added_nodes),
            "nodes_removed": len(removed_nodes),
            "edges_added": len(added_edges),
            "edges_removed": len(removed_edges),
            "findings_opened": len(opened_findings),
            "findings_closed": len(closed_findings),
            "files_old": files_read(old),
            "files_new": files_read(new),
            "schema_mismatch": schema_mismatch,
        },
        "base_repositories": sorted(
            str(repo) for repo in old.get("repositories", []) if isinstance(repo, str)
        ),
        "added_nodes": added_nodes,
        "removed_nodes": removed_nodes,
        "added_edges": added_edges,
        "removed_edges": removed_edges,
        "opened_findings": opened_findings,
        "closed_findings": closed_findings,
        "changed_nodes": sorted(changed),
    }


def _code(text: object) -> str:
    """Text as one Markdown code span in a table cell: nothing in it is a link, a mention or a column."""
    shown = _show(text).replace("`", "'").replace("|", "/").replace("\n", " ")
    return f"`{shown}`" if shown else ""


def _gap_places(
    document: dict[str, Any],
    gap: Gap,
    limit: int | None = MAX_PLACES,
    *,
    exclude_records: bool = False,
) -> list[tuple[str, int]]:
    """Where a finding is written as `(file, line)` pairs, a binding's own place first."""
    _kind, node, name, _repository = gap
    found: list[tuple[int, str, int]] = []
    for edge in document.get("edges", []):
        if node not in (edge.get("src"), edge.get("dst")):
            continue
        own = 0 if name and edge.get("name") == name else 1
        for e in edge.get("evidence", []):
            if not isinstance(e, dict) or not isinstance(e.get("file"), str):
                continue
            if exclude_records and e.get("reader") in RECORD_READERS:
                continue
            line_no = e.get("line")
            line = (
                line_no
                if isinstance(line_no, int) and not isinstance(line_no, bool) and line_no > 0
                else 0
            )
            found.append((own, str(e["file"]), line))
    seen: list[tuple[str, int]] = []
    for _, file, line in sorted(found):
        pair = (file, line)
        if pair not in seen:
            seen.append(pair)
    return seen if limit is None else seen[:limit]


def places(document: dict[str, Any], gap: Gap, limit: int = MAX_PLACES) -> list[str]:
    """Where a finding is written: the places of the edges at its node, a binding's own first.

    Args:
        document: The graph document the finding is in.
        gap: The finding to place.
        limit: The most places to list.

    Returns:
        Where the finding is written, as text lines; a binding's own place comes first.
    """
    return [f"{file}:{line}" if line else file for file, line in _gap_places(document, gap, limit)]


def pr_findings(
    old: dict[str, Any],
    new: dict[str, Any],
    kinds: tuple[str, ...] = PR_KINDS,
    base: str = "",
    *,
    ignore_file: ignore.IgnoreFile | None = None,
    as_of: date | None = None,
) -> dict[str, Any]:
    """Structured pull-request findings introduced between `old` and `new` for `kinds`.

    Args:
        old: The earlier (base) graph document.
        new: The later (head) graph document.
        kinds: The kinds of finding to report.
        base: Optional base revision identifier recorded in the output.
        ignore_file: Optional loaded `.keylineage-ignore.toml` suppression file.
        as_of: Optional reference date for checking suppression `expires` dates.

    Returns:
        A structured `pr-check` document with counts and per-finding locations.
    """
    old_gaps, new_gaps = _gaps(old), _gaps(new)
    opened = sorted(gap for gap in new_gaps.keys() - old_gaps.keys() if gap[0] in kinds)
    rest = [gap for gap in new_gaps.keys() - old_gaps.keys() if gap[0] not in kinds]
    broken = sum(1 for gap in rest if _group(gap[0]) == "broken")
    node_kinds = {
        str(n.get("id", "")): str(n.get("kind", ""))
        for n in new.get("nodes", [])
        if isinstance(n, dict)
    }
    active_nodes = risk.active_exposure_nodes(new)
    local_nodes = risk.local_env_nodes(new)
    items: list[dict[str, object]] = []
    for gap in opened:
        kind, node, name, repository = gap
        group = _group(kind)
        item: dict[str, object] = {
            "group": group.replace(" ", "-"),
            "kind": kind,
            "severity": "error" if group == "broken" else "warning",
            "node": bounded(node),
            "node_kind": node_kinds.get(node, ""),
            "name": bounded(name),
            "repository": bounded(repository),
            "detail": scrubbed(bounded(new_gaps[gap])),
            "places": [
                {"file": file, "line": line}
                for file, line in _gap_places(new, gap, limit=None, exclude_records=True)
            ],
        }
        tier, score, reasons = risk.score_finding(
            item, active_nodes=active_nodes, local_nodes=local_nodes
        )
        item["risk"] = tier
        item["risk_score"] = score
        item["risk_reasons"] = reasons
        items.append(item)
    evaluation = ignore.apply(items, ignore_file, as_of=as_of)
    return {
        MARKER_KEY: "pr-check",
        "schema": "1.0",
        "base": bounded(base),
        "kinds": list(kinds),
        "count": len(evaluation.active),
        "suppressed_count": len(evaluation.suppressed),
        "expired_suppressions": len(evaluation.expired_rules),
        "other_broken": broken,
        "other_findings": len(rest) - broken,
        "findings": evaluation.active,
        "suppressed": evaluation.suppressed,
    }


def comment(
    old: dict[str, Any],
    new: dict[str, Any],
    kinds: tuple[str, ...] = PR_KINDS,
    *,
    ignore_file: ignore.IgnoreFile | None = None,
    as_of: date | None = None,
) -> tuple[str, int]:
    """A pull request's comment: the findings of `kinds` the change makes, each with where it is written. And how many there are.

    Args:
        old: The earlier graph document.
        new: The later graph document.
        kinds: The kinds of finding to report.
        ignore_file: Optional loaded `.keylineage-ignore.toml` suppression file.
        as_of: Optional reference date for checking suppression `expires` dates.

    Returns:
        The pull request comment, and how many findings it reports.
    """
    old_gaps, new_gaps = _gaps(old), _gaps(new)
    opened = sorted(gap for gap in new_gaps.keys() - old_gaps.keys() if gap[0] in kinds)
    rest = [gap for gap in new_gaps.keys() - old_gaps.keys() if gap[0] not in kinds]
    others = len(rest)
    suppressed_count = 0
    expired_count = 0
    if ignore_file is not None:
        report = pr_findings(old, new, kinds, ignore_file=ignore_file, as_of=as_of)
        kept_keys = {
            (str(it["kind"]), str(it["node"]), str(it["name"]), str(it["repository"]))
            for it in report["findings"]
        }
        opened = [
            gap
            for gap in opened
            if (gap[0], bounded(gap[1]), bounded(gap[2]), bounded(gap[3])) in kept_keys
        ]
        suppressed_count = int(report["suppressed_count"])
        expired_count = int(report["expired_suppressions"])
    broken = sum(1 for gap in rest if _group(gap[0]) == "broken")
    lines = [MARKER]
    if not opened:
        # Said of the kinds this check reports, never of all: another broken kind may have been added (the second audit, contracts).
        lines.append(
            f"**keylineage**: this change adds none of the findings this check reports ({', '.join(kinds)})."
        )
    else:
        lines += [
            f"**keylineage**: this change adds {len(opened)} {'finding' if len(opened) == 1 else 'findings'} about secrets. No value is read or shown: names and places only.",
            "",
            "| Finding | Entry or name | What keylineage found | Where |",
            "|---|---|---|---|",
        ]
        for gap in opened[:MAX_ROWS]:
            kind, node, name, _ = gap
            shown = f"{_code(node)} as {_code(name)}" if name else _code(node)
            lines.append(
                f"| {_code(kind)} | {shown} | {_code(new_gaps[gap])} | {', '.join(_code(place) for place in places(new, gap)) or ''} |"
            )
        if len(opened) > MAX_ROWS:
            lines.append(f"| | | and {len(opened) - MAX_ROWS} more: run `keylineage diff` | |")
    if suppressed_count and ignore_file is not None:
        lines += [
            "",
            f"Suppressed {suppressed_count} {'finding' if suppressed_count == 1 else 'findings'} via `{ignore_file.source}`.",
        ]
    if expired_count and ignore_file is not None:
        lines += [
            "",
            f"{expired_count} suppression {'rule' if expired_count == 1 else 'rules'} in `{ignore_file.source}` expired and {'was' if expired_count == 1 else 'were'} not applied.",
        ]
    if broken:
        lines += [
            "",
            f"It adds {broken} other broken {'reference' if broken == 1 else 'references'} of other kinds: `keylineage diff` lists {'it' if broken == 1 else 'them'}.",
        ]
    if others - broken:
        lines += [
            "",
            f"{others - broken} other new {'finding' if others - broken == 1 else 'findings'} of other kinds: `keylineage diff` lists every one.",
        ]
    lines += [
        "",
        "<sub>keylineage pr-check: the base and the head of this change, each scanned and compared. Nothing was run.</sub>",
    ]
    return "\n".join(lines) + "\n", len(opened)
