"""What repositories share, as the page shows it for the ones a person ticks (item 42).

Worked out from the graph and from `who-uses` (`whouses.every`), which already follows each store
entry to its consumers, repository by repository, through Secrets, workloads, `--deploys` and
what a person stated. Nothing joins across repositories by a name alone: a name read in two
repositories is listed only as a question, apart.

`shared` lists everything shared by two or more repositories of the graph, once. `among` keeps
what two or more of the chosen ones share, by the same rules as the page's own script
(`sharedAmong` in `ui.py`), which a test runs against this one:

1. **The same store entry** two or more of them use. An entry `who-uses` finds in no repository
   counts for none, and references no consumer uses are not a use. A field (`aws-sm:x#key`) is
   listed under its whole secret where the secret is shared by the same repositories; a
   reference that points at an entry several probes list (`in-secret`) is not listed beside it.
2. **The same credential under different entries** (`--copies`): kept where two different
   entries are each used by one of them, and the uses span two of them.
3. **The same name, bound differently**: an environment name read in two or more of them, bound
   to an entry in at least one, and not to the same entries in each. A name marked non-secret is
   left out, and names that differ in case are different names.
4. **Calls between them** (`--serves`): a route of one that another calls, with a key mismatch
   where the graph found one.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from .walk import repository_of

MAX_HOW = 3  # what in a repository uses an entry, at most this many, the first `who-uses` gives
NO_REPOSITORY = ""
UNITS = frozenset({"workload", "k8s-secret", "external"})


def _repository(node: dict[str, Any], repositories: frozenset[str]) -> str:
    """The repository a node is in, as the page's `repositoryOf` has it; "" for a shared node.

    What it says, else the one its file's path lies in, else the one its unit lies in (a workload,
    a Kubernetes Secret, an External Secrets store). A path in no repository of the graph is the
    tree's top where that is a repository (`.`), else in none.
    """
    found = node.get("attrs") or {}
    if found.get("repository"):
        return str(found["repository"])
    if node.get("kind") == "file" and found.get("path"):
        place = str(found["path"])
    elif node.get("kind") in UNITS and "unit" in found:
        place = (
            f"{found['unit'] or '.'}/_"  # a file in the unit, so the unit itself is inside the walk
        )
    else:
        return NO_REPOSITORY
    inside = repository_of(place, repositories)
    return inside if inside in repositories else NO_REPOSITORY


def shared(
    document: dict[str, Any], who: dict[str, dict[str, Any]]
) -> dict[str, list[dict[str, Any]]]:
    """Everything two or more repositories of the graph share, by the four rules above.

    Args:
        document: A graph document.
        who: What `who-uses` says of each store entry, by entry id (from `whouses.every`).

    Returns:
        The entries two or more repositories share, by the rules in this module, each with the repositories that use it.
    """
    repositories = frozenset(str(name) for name in document.get("repositories", []))
    nodes = {str(node.get("id", "")): node for node in document.get("nodes", [])}
    edges = document.get("edges", [])

    uses: dict[str, dict[str, dict[str, Any]]] = {}
    for entry, said in sorted(who.items()):
        by: dict[str, dict[str, Any]] = {}
        for group in said.get("uses") or []:
            repository = str(group.get("repository", ""))
            if repository == NO_REPOSITORY:
                continue
            # What in the repository uses it: not what it is sent to, which is in none.
            rows = [
                row
                for row in group.get("rows") or []
                if _repository(nodes.get(str(row.get("node", "")), {}), repositories) == repository
            ]
            by[repository] = {
                "how": [str(row["node"]) for row in rows[:MAX_HOW]],
                "more": max(0, len(rows) - MAX_HOW),
                "stated": False,
            }
        for item in said.get("stated") or []:
            node = nodes.get(str(item.get("node", "")))
            repository = _repository(node, repositories) if node else NO_REPOSITORY
            if item.get("same") is True and repository and repository not in by:
                by[repository] = {"how": [str(item["node"])], "more": 0, "stated": True}
        uses[entry] = by

    listed = {entry for entry, by in uses.items() if len(by) >= 2}
    # A reference that points at an entry listed in its place (several probes of its kind) is that entry's.
    pointing = {
        str(edge.get("src", ""))
        for edge in edges
        if edge.get("kind") == "in-secret" and str(edge.get("dst", "")) in listed
    }
    entries: list[dict[str, Any]] = []
    fields: dict[str, list[str]] = defaultdict(list)
    for entry in sorted(listed - pointing):
        whole = entry.split("#", 1)[0]
        if whole != entry and whole in listed and set(uses[entry]) <= set(uses[whole]):
            fields[whole].append(entry)
            continue
        entries.append({"entry": entry, "repositories": uses[entry]})
    for item in entries:
        item["fields"] = sorted(fields.get(item["entry"], []))

    credentials = []
    by_credential: dict[str, dict[str, list[str]]] = defaultdict(dict)
    for entry, said in sorted(who.items()):
        for copy in said.get("copies") or []:
            label = str(copy.get("credential", ""))
            by_credential[label][entry] = sorted(uses.get(entry, {}))
            by_credential[label][str(copy.get("entry", ""))] = sorted(
                uses.get(str(copy.get("entry", "")), {})
            )
    for label, held in sorted(by_credential.items()):
        spread = {repository for found in held.values() for repository in found}
        if len(spread) >= 2 and sum(1 for found in held.values() if found) >= 2:
            credentials.append(
                {
                    "credential": label,
                    "entries": [
                        {"entry": entry, "repositories": found}
                        for entry, found in sorted(held.items())
                    ],
                }
            )

    bound: dict[str, set[str]] = defaultdict(set)  # a name read, by node: the entries it reaches
    for entry, said in who.items():
        for group in said.get("uses") or []:
            for row in group.get("rows") or []:
                bound[str(row.get("node", ""))].add(entry)
    by_name: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for node_id, node in nodes.items():
        found = node.get("attrs") or {}
        if node.get("kind") != "env" or found.get("non_secret") == "yes":
            continue
        repository = _repository(node, repositories)
        if repository and found.get("name"):
            by_name[str(found["name"])][repository] |= bound.get(node_id, set())
    names = [
        {
            "name": name,
            "repositories": {repository: sorted(held) for repository, held in sorted(by.items())},
        }
        for name, by in sorted(by_name.items())
        if len(by) >= 2 and any(by.values())
    ]

    calls = []
    for edge in edges:
        if edge.get("kind") != "served-by":
            continue
        endpoint, route = str(edge.get("src", "")), str(edge.get("dst", ""))
        serves = _repository(nodes.get(route, {}), repositories)
        callers = sorted(
            {
                found
                for call in edges
                if call.get("kind") == "calls"
                and call.get("dst") == endpoint
                and (found := _repository(nodes.get(str(call.get("src", "")), {}), repositories))
                and found != serves
            }
        )
        if serves and callers:
            mismatch = sorted(
                str(gap.get("detail", ""))
                for gap in document.get("gaps", [])
                if gap.get("kind") == "key-mismatch" and gap.get("node") == endpoint
            )
            calls.append(
                {
                    "endpoint": endpoint,
                    "route": route,
                    "serves": serves,
                    "callers": callers,
                    "mismatch": mismatch,
                }
            )
    calls.sort(key=lambda item: (item["serves"], item["route"], item["endpoint"]))
    return {"entries": entries, "credentials": credentials, "names": names, "calls": calls}


def among(
    found: dict[str, list[dict[str, Any]]], chosen: Iterable[str]
) -> dict[str, list[dict[str, Any]]]:
    """What two or more of the chosen repositories share, from `shared`: each list kept to them alone.

    Args:
        found: The result of `shared`.
        chosen: The repositories to keep.

    Returns:
        What two or more of the chosen repositories share, each list kept to those repositories alone.
    """
    picked = set(chosen)
    entries = []
    for item in found.get("entries", []):
        mine = {
            repository: how
            for repository, how in item["repositories"].items()
            if repository in picked
        }
        if len(mine) >= 2:
            entries.append(item | {"repositories": mine})
    credentials = []
    for item in found.get("credentials", []):
        held = [
            {"entry": one["entry"], "repositories": [r for r in one["repositories"] if r in picked]}
            for one in item["entries"]
        ]
        used = [one for one in held if one["repositories"]]
        spread = {repository for one in used for repository in one["repositories"]}
        if len(used) >= 2 and len(spread) >= 2:
            credentials.append(item | {"entries": used})
    names = []
    for item in found.get("names", []):
        mine = {
            repository: held
            for repository, held in item["repositories"].items()
            if repository in picked
        }
        sets = [tuple(held) for held in mine.values()]
        if len(mine) >= 2 and len(set(sets)) > 1:  # sets that differ have one bound
            names.append(item | {"repositories": mine})
    calls = []
    for item in found.get("calls", []):
        callers = [repository for repository in item["callers"] if repository in picked]
        if item["serves"] in picked and callers:
            calls.append(item | {"callers": callers})
    return {"entries": entries, "credentials": credentials, "names": names, "calls": calls}
