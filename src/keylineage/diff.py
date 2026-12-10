"""What changed between two graphs: what is new, what is gone, and what became broken, dead or fixed.

Both graphs are documents `keylineage scan --json` wrote, read as they are; nothing is scanned again.
A fact is the same in both when its kind and its ends are the same: where it was read (file and
line) may move without the fact changing, so evidence is not compared. Gaps are compared by their
kind, the node they are about, and, for a binding, the name it binds and the repository it is in:
one entry can be bound under several names.

Graphs of two schema versions may name the same thing two ways (schema 1.2 names a Databricks key
by its workspace; schema 1.5 names a Kustomize base's Secrets and workloads by each overlay that
takes the base in), so a change between them can be a rename; the diff says so first.
"""

from __future__ import annotations

from .audit import BROKEN, DEAD, NOT_KNOWN
from .link import RECORD_READERS
from .model import MARKER_KEY, SCHEMA, bounded, scrubbed
from .report import _show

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


def _facts(document: dict) -> set[tuple[str, str, str]]:
    return {
        (str(e.get("kind", "")), str(e.get("src", "")), str(e.get("dst", "")))
        for e in document.get("edges", [])
        if e.get("kind") in FACTS
    }


Gap = tuple[str, str, str, str]  # kind, node, the name a binding binds, its repository


def _gaps(document: dict) -> dict[Gap, str]:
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


def _group(kind: str) -> str:
    return next((name for name, kinds in GROUPS if kind in {entry[0] for entry in kinds}), "other")


def diff(old: dict, new: dict) -> str:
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
    for title, found in (("Added", added), ("Removed", removed)):
        if found:
            lines += ["", f"{title} ({len(found)})"]
            lines += [f"  {_show(src)}  {_show(kind)}  {_show(dst)}" for kind, src, dst in found]
    if not (opened or closed or added or removed):
        lines.append("  nothing changed")
    return "\n".join(lines) + "\n"


def _code(text: object) -> str:
    """Text as one Markdown code span in a table cell: nothing in it is a link, a mention or a column."""
    shown = _show(text).replace("`", "'").replace("|", "/").replace("\n", " ")
    return f"`{shown}`" if shown else ""


def _gap_places(
    document: dict, gap: Gap, limit: int | None = MAX_PLACES, *, exclude_records: bool = False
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


def places(document: dict, gap: Gap, limit: int = MAX_PLACES) -> list[str]:
    """Where a finding is written: the places of the edges at its node, a binding's own first.

    Args:
        document: The graph document the finding is in.
        gap: The finding to place.
        limit: The most places to list.

    Returns:
        Where the finding is written, as text lines; a binding's own place comes first.
    """
    return [f"{file}:{line}" if line else file for file, line in _gap_places(document, gap, limit)]


def pr_findings(old: dict, new: dict, kinds: tuple[str, ...] = PR_KINDS, base: str = "") -> dict:
    """Structured pull-request findings introduced between `old` and `new` for `kinds`.

    Args:
        old: The earlier (base) graph document.
        new: The later (head) graph document.
        kinds: The kinds of finding to report.
        base: Optional base revision identifier recorded in the output.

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
    items = []
    for gap in opened:
        kind, node, name, repository = gap
        group = _group(kind)
        items.append(
            {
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
        )
    return {
        MARKER_KEY: "pr-check",
        "schema": "1.0",
        "base": bounded(base),
        "kinds": list(kinds),
        "count": len(items),
        "other_broken": broken,
        "other_findings": len(rest) - broken,
        "findings": items,
    }


def comment(old: dict, new: dict, kinds: tuple[str, ...] = PR_KINDS) -> tuple[str, int]:
    """A pull request's comment: the findings of `kinds` the change makes, each with where it is written. And how many there are.

    Args:
        old: The earlier graph document.
        new: The later graph document.
        kinds: The kinds of finding to report.

    Returns:
        The pull request comment, and how many findings it reports.
    """
    old_gaps, new_gaps = _gaps(old), _gaps(new)
    opened = sorted(gap for gap in new_gaps.keys() - old_gaps.keys() if gap[0] in kinds)
    rest = [gap for gap in new_gaps.keys() - old_gaps.keys() if gap[0] not in kinds]
    others = len(rest)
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
