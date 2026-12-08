"""Which repository serves an endpoint, as the operator states it, and whether the keys agree.

`--serves HOST[/BASE]=REPOSITORY` says that what the code calls at `https://HOST/BASE/...` is
served by that repository's routes. keylineage never infers it: a host's name says nothing sure of
the code behind it. With the statement, an endpoint on that host is joined to the one route of
that repository whose method and path match (`served-by`). A route's method matches the call's,
or either is `*`. A path is compared segment by segment, after the base: a written segment
matches the same text; a route's parameter (`{id}`, `:id`, `<id>`, `<int:id>`, `[id]`) matches
any one segment; the call's computed part (`{}`) matches only a parameter, since what it holds
at run time is not known. Two routes that both match join neither.

Then the keys. The key the call carries (the `key` of a route's `calls` edge, or what is `sent-to`
the endpoint) and the keys the route reads are compared: the same name in the same repository is
the same key; otherwise each is followed to the store entries it is bound to, and two entries are
one key where a statement of copies says so. Different entries on the two sides is a broken
reference (`key-mismatch`). A side that is traced to no entry, or to one whose vault, project or
mount is not written (it may be the other side's), is not known (`key-not-traced`), and
so is a route that reads no key (`served-unchecked`): a check in middleware is not read.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Sequence

from .model import Edge, Facts, attrs

# The kinds of node a store entry is: what an environment name is followed to (`audit.ENTRY_KINDS`).
ENTRY_KINDS = frozenset(
    {
        "vault",
        "aws-secretsmanager",
        "aws-ssm",
        "azure-keyvault",
        "databricks",
        "avp",
        "external",
        "github-actions-secret",
        "gcp-secretmanager",
        "sops",
    }
)
_FOLLOW = frozenset({"bound-to", "synced-from", "in-secret", "part-of"})
_PARAMETER = re.compile(
    r"\{[^{}/]+\}|:[A-Za-z_][A-Za-z0-9_]*|<(?:[a-z]+:)?[A-Za-z_][A-Za-z0-9_]*>|\[[^\]/]+\]"
)
HOST = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*(?::[0-9]{1,5})?"
)
MAX_DEPTH = 6


def parse(stated: str) -> tuple[str, str, str]:
    """`HOST[/BASE]=REPOSITORY` as (host, base path, repository); ValueError if it is not that.

    Args:
        stated: `HOST[/BASE]=REPOSITORY`, as given on the command line.

    Returns:
        The host, the base path and the repository.
    """
    address, equals, repository = stated.partition("=")
    host, slash, base = address.partition("/")
    host = host.lower()
    if not equals or not repository or not HOST.fullmatch(host):
        raise ValueError(
            f"--serves takes HOST[/BASE]=REPOSITORY (api.example.com/v1=github.com/acme/api), not {stated!r}"
        )
    base = f"/{base.strip('/')}" if slash and base.strip("/") else ""
    return host, base, repository


def _segments(path: str) -> list[str]:
    return [part for part in path.split("/") if part]


def _matches(call: list[str], route: list[str]) -> bool:
    if len(call) != len(route):
        return False
    for asked, served in zip(call, route, strict=True):
        if _PARAMETER.fullmatch(served):
            continue  # a parameter takes any one segment, a computed one too
        if asked == "{}" or asked != served:
            return False
    return True


def _placed(facts: Facts, node_id: str) -> bool:
    """Whether an entry says where it is: not a secret in a vault, project or mount the text does not write."""
    node = facts.nodes[node_id]
    found = dict(node.attrs)
    if node.kind == "azure-keyvault":
        return bool(found.get("vault"))
    if node.kind == "gcp-secretmanager":
        return bool(found.get("project"))
    return node.kind != "vault" or found.get("form") != "mount-key" or bool(found.get("mount"))


def _entries(facts: Facts, out: dict[str, list[Edge]], start: str) -> frozenset[str]:
    """The store entries a name is bound to, followed through Secrets and listings; with each entry's copies."""
    found: set[str] = set()
    frontier, seen = [start], {start}
    for _ in range(MAX_DEPTH):
        following: list[str] = []
        for node_id in frontier:
            for edge in out.get(node_id, []):
                if edge.kind not in _FOLLOW or edge.dst in seen:
                    continue
                seen.add(edge.dst)
                if facts.nodes[edge.dst].kind in ENTRY_KINDS:
                    found.add(edge.dst)
                following.append(edge.dst)
        frontier = following
    return frozenset(found)


def join(facts: Facts, serves: Sequence[tuple[str, str, str]]) -> list[dict[str, str]]:
    """Join each stated host's endpoints to the routes that serve them, and say where the keys do not agree.

    Args:
        facts: The facts of the tree.
        serves: The (host, base, repository) triples the operator stated.

    Returns:
        Each endpoint whose keys do not agree with its route, as a dictionary.
    """
    if not serves:
        return []
    out: dict[str, list[Edge]] = defaultdict(list)
    for edge in facts.edges:
        out[edge.src].append(edge)
    copies: dict[str, set[str]] = defaultdict(set)
    for edge in facts.edges:
        if edge.kind == "copy-of":
            copies[edge.src].add(edge.dst)
    routes: dict[str, list[tuple[str, str, list[str]]]] = defaultdict(list)
    for node in facts.nodes.values():
        if node.kind == "route":
            found = dict(node.attrs)
            routes[found["repository"]].append((node.id, found["method"], _segments(found["path"])))
    callers: dict[str, set[str]] = defaultdict(
        set
    )  # by endpoint: the names whose keys are sent to it
    for edge in facts.edges:
        if edge.kind == "calls" and dict(edge.attrs).get("key"):
            callers[edge.dst].add(dict(edge.attrs)["key"])
        elif edge.kind == "sent-to" and facts.nodes[edge.src].kind == "env":
            callers[edge.dst].add(edge.src)

    gaps: list[dict[str, str]] = []
    for node in sorted(facts.nodes.values()):
        if node.kind != "endpoint":
            continue
        found = dict(node.attrs)
        path = _segments(found["path"])
        for host, base, repository in serves:
            prefix = _segments(base)
            if found["host"] != host or path[: len(prefix)] != prefix:
                continue
            served = [
                route_id
                for route_id, method, route_path in routes.get(repository, [])
                if "*" in (method, found["method"]) or method == found["method"]
                if _matches(path[len(prefix) :], route_path)
            ]
            if len(served) != 1:
                continue
            (route_id,) = served
            facts.edge(Edge(node.id, route_id, "served-by", "", attrs(stated="serves")))
            gaps += _compare(facts, out, copies, node.id, route_id, sorted(callers[node.id]))
    return gaps


def _compare(
    facts: Facts,
    out: dict[str, list[Edge]],
    copies: dict[str, set[str]],
    endpoint: str,
    route: str,
    sent: list[str],
) -> list[dict[str, str]]:
    checked = sorted(edge.dst for edge in out.get(route, []) if edge.kind == "reads")
    if not sent:
        return []
    if not checked:
        return [
            {
                "kind": "served-unchecked",
                "node": endpoint,
                "detail": f"called with a key, and served by {route}, which reads none here (a check in middleware is not read)",
            }
        ]
    gaps: list[dict[str, str]] = []
    held = {name: _entries(facts, out, name) for name in checked}
    for name in sent:
        if name in checked:
            continue
        mine = _entries(facts, out, name)
        theirs = frozenset().union(*held.values())
        if not mine or not theirs:
            gaps.append(
                {
                    "kind": "key-not-traced",
                    "node": endpoint,
                    "name": name,
                    "detail": f"called with {name}, and {route} reads {', '.join(checked)}: one side is bound to no store entry read, so whether they are one key is not known",
                }
            )
            continue
        one = mine & theirs or {
            a for a in mine for b in theirs if copies.get(a, set()) & copies.get(b, set())
        }
        if not one and not all(_placed(facts, entry) for entry in mine | theirs):
            gaps.append(
                {
                    "kind": "key-not-traced",
                    "node": endpoint,
                    "name": name,
                    "detail": f"called with {name} ({', '.join(sorted(mine))}), and {route} reads {', '.join(checked)} ({', '.join(sorted(theirs))}): an entry does not write its vault, project or mount, so whether they are one key is not known",
                }
            )
        elif not one:
            gaps.append(
                {
                    "kind": "key-mismatch",
                    "node": endpoint,
                    "name": name,
                    "detail": f"called with {name} ({', '.join(sorted(mine))}), and {route} reads {', '.join(checked)} ({', '.join(sorted(theirs))}): different entries, and no statement of copies says they hold one key",
                }
            )
    return gaps
