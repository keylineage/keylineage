"""Who uses a key: what reaches one store entry and its copies, what each sends it to, and, apart, what may hold it too.

Works from the graph document, as the audit does, so a saved graph answers the same. It is the
question to settle before a rotation: the costly mistake there is a consumer left out.

- **Uses it.** What the files show, link by link: the Kubernetes Secret the entry fills, the
  workloads that take that Secret, the names code reads that are bound to it (through
  `--deploys` too, so a deployment kept in a repository of its own leads to the code it
  deploys), each file and route that reads such a name, and what the name is sent to. A file
  that reads the entry itself, a workflow that names it, a module that manages it and a read
  its store's own log shows are consumers as well. Every line has its file and line. A link
  that is one of several places a name is set says so.
- **References nothing read uses.** A reference through a Secret no workload reads, or a
  binding to a name no code holds: listed, and no consumer.
- **Its copies.** A rotation replaces every copy of a credential, so each copy is asked the
  same question.
- **Possibly also.** A read that may hold the same key and that nothing read ties to the
  entry: the same name, sent to the same provider or host, and traced to no store entry at
  all. For a GitHub secret: the same name in another repository of the organisation, where
  the listings could not settle whose it is. Each says why it is listed. This is not a join:
  it makes no edge, changes no group of the audit, and is counted nowhere. Nothing joins
  across repositories by name.
- **Stated.** What a person said of such a read, in a file the team keeps (`samekey.py`): that
  it holds this key, or that it holds another. A statement is shown as one, and is no finding.
"""

from __future__ import annotations

import posixpath
from collections import defaultdict
from typing import Any

from .audit import ENTRY_KINDS, _at, _Uses
from .link import CONSUMES
from .providers import vendor_product_key
from .report import MAX_PLACES, _Index, _show
from .walk import repository_of

MAX_NAMED = 10  # the entries listed when what was asked for fits more than one
NAMES = ("env", "shell-env")
QUERYABLE_KINDS = ENTRY_KINDS | {"kms-key"}
NOT_SEEN = ("not-visible", "not-probed")  # a GitHub secret stored nowhere that was listed
NO_USE = "nothing that was read"
POSSIBLY = "may hold the same key; not joined to this entry, and counted nowhere"
UNUSED = "listed, and no consumer"


def entries(document: dict[str, Any]) -> list[str]:
    """Every store entry of a graph, by id: what `who-uses` can be asked about.

    Args:
        document: A graph document.

    Returns:
        Every store entry of the graph, by id.
    """
    return sorted(
        str(node.get("id", ""))
        for node in document.get("nodes", [])
        if node.get("kind") in QUERYABLE_KINDS
        and (node.get("attrs") or {}).get("automatic") != "yes"
    )


def resolve(document: dict[str, Any], name: str) -> str:
    """The one store entry a name means: its id in full, or text that only one entry's id contains. A ValueError otherwise.

    Args:
        document: A graph document.
        name: An entry's id, or text that only one entry's id contains.

    Returns:
        The id of the entry the name means.
    """
    found = entries(document)
    if name in found:
        return name
    held = [entry for entry in found if name and name in entry]
    if len(held) == 1:
        return held[0]
    if not held:
        raise ValueError(f"no store entry's id contains {_show(name)!r}")
    more = f" (+{len(held) - MAX_NAMED} more)" if len(held) > MAX_NAMED else ""
    raise ValueError(
        f"{_show(name)!r} is in the id of {len(held)} store entries; name one in full: {', '.join(map(_show, held[:MAX_NAMED]))}{more}"
    )


def _where(edges: list[dict[str, Any]]) -> str:
    """The files and lines a link was read at, each once, no more of them than any other line lists."""
    found = sorted({_at(place) for edge in edges for place in edge.get("evidence", [])})
    shown = [f"{_show(file)}:{line}" for file, line in found[:MAX_PLACES]]
    if len(found) > MAX_PLACES:
        shown.append(f"+{len(found) - MAX_PLACES} more")
    return ", ".join(shown)


def _row(
    depth: int, what: str, node: str, note: str = "", edges: tuple[dict[str, Any], ...] = ()
) -> dict[str, Any]:
    return {"depth": depth, "what": what, "node": node, "note": note, "places": _where(list(edges))}


class _Walk:
    """One graph, indexed to follow a key from the entry that holds it to what reads it and where it is sent."""

    def __init__(self, document: dict[str, Any]) -> None:
        self.document = document
        self.index = _Index(document)
        self.repositories = frozenset(str(name) for name in document.get("repositories", []))
        self.uses = _Uses(document, self.index, self.repositories)
        self.calls: dict[str, list[dict[str, Any]]] = defaultdict(list)  # by the key a call carries
        self.fields: dict[str, set[str]] = defaultdict(
            set
        )  # by entry: a node of its kind named `ENTRY#key`
        for node_id, found in self.index.nodes.items():
            whole = str(node_id).split("#", 1)[0]
            if whole != node_id and self.index.nodes.get(whole, {}).get("kind") == found.get(
                "kind"
            ):
                self.fields[whole].add(str(node_id))
        for edge in document.get("edges", []):
            key = (edge.get("attrs") or {}).get("key")
            if edge.get("kind") == "calls" and key:
                self.calls[str(key)].append(edge)

    def kind(self, node_id: str) -> str:
        return str(self.index.nodes.get(node_id, {}).get("kind", ""))

    def told(self, node_id: str) -> dict[str, Any]:
        found = self.index.nodes.get(node_id, {}).get("attrs")
        return found if isinstance(found, dict) else {}

    def related(self, entry: str) -> list[str]:
        """An entry and each field of it a reference may name (`#key`)."""
        fields = {
            str(edge.get("src", ""))
            for edge in self.index.into.get(entry, [])
            if edge.get("kind") == "in-secret"
        }
        # A reference to one field of the entry (`#key`) is joined to it by a probe alone; without one it is still a field.
        return [entry, *sorted(fields | self.fields.get(entry, set()))]

    def repository(self, node_id: str, edges: tuple[dict[str, Any], ...] = ()) -> str:
        """The repository a consumer is of: the one it says (a name is its code's), or that of the file its link was read in."""
        told = self.told(node_id)
        if told.get("repository"):
            return str(told["repository"])
        places = sorted({_at(place) for edge in edges for place in edge.get("evidence", [])})
        return repository_of(places[0][0], self.repositories) if places else ""

    def sinks(self, node_id: str) -> set[str]:
        """Where a name or an entry is sent: each provider or host, whichever of its operations or endpoints it is sent to."""
        found = set()
        for edge in self.index.out.get(node_id, []):
            if edge.get("kind") == "sent-to":
                target = str(edge.get("dst", ""))
                found.add(
                    next(
                        (
                            str(on.get("dst", ""))
                            for on in self.index.out.get(target, [])
                            if on.get("kind") == "on"
                        ),
                        target,
                    )
                )
        return found

    def sent(self, depth: int, node_id: str) -> list[dict[str, Any]]:
        """What a name or an entry is sent to, and each route of ours that makes such a call with it."""
        rows: list[dict[str, Any]] = []
        for edge in self.index.out.get(node_id, []):
            if edge.get("kind") != "sent-to":
                continue
            dst = str(edge.get("dst", ""))
            rows.append(_row(depth, "sent to", dst, "", (edge,)))
            if self.kind(dst) == "entra-app":
                for allow in self.index.out.get(dst, []):
                    if allow.get("kind") != "allows":
                        continue
                    perm = str(allow.get("dst", ""))
                    rows.append(_row(depth + 1, "allows", perm, "", (allow,)))
                    for ep in self.index.out.get(perm, []):
                        if ep.get("kind") == "allows":
                            rows.append(
                                _row(depth + 2, "allows", str(ep.get("dst", "")), "", (ep,))
                            )
        rows += [
            _row(
                depth,
                "called by",
                str(edge.get("src", "")),
                f" -> {_show(edge.get('dst', ''))}",
                (edge,),
            )
            for edge in self.calls.get(node_id, [])
        ]
        return rows

    def name(self, env_id: str, bindings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """A name code reads, with how it is bound, each file and route that reads it, and what it is sent to."""
        notes = []
        for edge in bindings:
            told = edge.get("attrs") or {}
            if told.get("binding") == "one-of-several":
                where = f": {_show(told['where'])}" if told.get("where") else ""
                notes.append(f"[one of several{where}]")
            if told.get("stated"):
                notes.append(f"(stated: {_show(told['stated'])})")
        note = "".join(f" {said}" for said in dict.fromkeys(notes))
        rows = [_row(0, "read as", env_id, note, tuple(bindings))]
        # Every edge into a name is a read of it: by a file, or by a route of ours (and how the route reaches it).
        for edge in self.index.into.get(env_id, []):
            how = (edge.get("attrs") or {}).get("how", "")
            rows.append(
                _row(
                    1,
                    "read by",
                    str(edge.get("src", "")),
                    f" ({_show(how)})" if how else "",
                    (edge,),
                )
            )
        return rows + self.sent(1, env_id)

    def consumers(
        self, entry: str
    ) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]], dict[str, str]]:
        """What uses an entry, by repository; the references nothing read uses; and each name bound to it, with its repository."""
        by_repository: dict[str, list[dict[str, Any]]] = defaultdict(list)
        unused: list[dict[str, Any]] = []
        names: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for related_id in self.related(entry):
            for edge in self.index.into.get(related_id, []):
                kind, src = str(edge.get("kind", "")), str(edge.get("src", ""))
                if kind == "in-secret":
                    continue
                label = f"{kind} {edge['name']}" if edge.get("name") else kind
                if src in self.uses.unread or self.uses._unnamed(edge):
                    unused.append(_row(0, label, src, "", (edge,)))
                elif self.kind(src) in NAMES and kind == "bound-to":
                    names[src].append(edge)
                elif self.kind(src) == "k8s-secret":
                    if kind == "encrypted-with":
                        by_repository[self.repository("", (edge,))].append(
                            _row(0, "encrypts", src, "", (edge,))
                        )
                        sops_names: dict[str, list[dict[str, Any]]] = defaultdict(list)
                        self.through(src, by_repository, sops_names)
                        for env_id, bindings in sorted(sops_names.items()):
                            by_repository[self.repository(env_id)] += self.name(env_id, bindings)
                    else:
                        by_repository[self.repository("", (edge,))].append(
                            _row(0, "fills", src, "", (edge,))
                        )
                        self.through(src, by_repository, names)
                elif self.kind(src) == "sops" and kind == "encrypted-with":
                    by_repository[self.repository(src, (edge,))].append(
                        _row(0, "encrypts", src, "", (edge,))
                    )
                    for b_edge in self.index.into.get(src, []):
                        b_src = str(b_edge.get("src", ""))
                        if b_edge.get("kind") == "bound-to" and self.kind(b_src) in NAMES:
                            by_repository[self.repository(b_src)] += self.name(b_src, [b_edge])
                else:
                    by_repository[self.repository(src, (edge,))].append(
                        _row(0, label, src, "", (edge,))
                    )
            last_repo = ""
            for row in self.sent(0, related_id):
                # Code that reads the entry itself and sends it on: said where the code is.
                if row["depth"] == 0:
                    last_repo = repository_of(row["places"].split(":", 1)[0], self.repositories)
                by_repository[last_repo].append(row)
        for env_id, bindings in sorted(names.items()):
            by_repository[self.repository(env_id)] += self.name(env_id, bindings)
        return by_repository, unused, {env_id: self.repository(env_id) for env_id in names}

    def through(
        self,
        secret: str,
        by_repository: dict[str, list[dict[str, Any]]],
        names: dict[str, list[dict[str, Any]]],
    ) -> None:
        """What reads a Kubernetes Secret an entry fills: the workloads that take it, and the names bound to it.

        A key is read through itself and through its whole Secret; a whole Secret, through each key too.
        """
        whole = next(
            (
                str(edge.get("dst", ""))
                for edge in self.index.out.get(secret, [])
                if edge.get("kind") == "part-of"
            ),
            secret,
        )
        keys = (
            {
                str(edge.get("src", ""))
                for edge in self.index.into.get(secret, [])
                if edge.get("kind") == "part-of"
            }
            if whole == secret
            else set()
        )
        for target in sorted({secret, whole, *keys}):
            for edge in self.index.into.get(target, []):
                kind, src = str(edge.get("kind", "")), str(edge.get("src", ""))
                if kind == "bound-to" and self.kind(src) in NAMES:
                    names[src].append(edge)
                elif kind in CONSUMES:
                    label = f"{kind} {edge['name']}" if edge.get("name") else kind
                    unnamed = (
                        " (bound to a name its code never holds)"
                        if self.uses._unnamed(edge)
                        else ""
                    )
                    by_repository[self.repository(src, (edge,))].append(
                        _row(0, label, src, unnamed, (edge,))
                    )

    def traced(self, env_id: str) -> bool:
        """Whether a name is bound to a store entry, or to a Secret that something read fills: its key is then known."""
        for edge in self.index.out.get(env_id, []):
            target = str(edge.get("dst", ""))
            if edge.get("kind") == "bound-to" and (
                self.kind(target) in ENTRY_KINDS
                or (self.kind(target) == "k8s-secret" and self.index.sources(target))
            ):
                return True
        return False

    def untraced(self, env_id: str) -> str:
        """Why a name is traced to no entry: what it is bound to that nothing fills, the files that set it, or nothing."""
        out = self.index.out.get(env_id, [])
        bound = sorted({str(e.get("dst", "")) for e in out if e.get("kind") == "bound-to"})
        if bound:
            return f"bound to {', '.join(map(_show, bound))}, which nothing read fills"
        places = sorted(
            {
                f"{_show(_at(place)[0])} ({_show((edge.get('attrs') or {}).get('how', ''))})"
                for edge in out
                if edge.get("kind") == "set-in"
                for place in edge.get("evidence", [])
            }
        )
        base = f"set only in {', '.join(places)}" if places else "nothing read binds it"
        product = vendor_product_key(str(self.told(env_id).get("name", "")))
        return f"default key name for {product.provider}; {base}" if product is not None else base

    def same_name(self, proven: dict[str, str]) -> list[dict[str, Any]]:
        """Reads of a name an entry's consumers read, sent to the same provider or host, and traced to no store entry."""
        sinks: dict[str, set[str]] = defaultdict(set)
        for env_id in proven:
            sinks[str(self.told(env_id).get("name", ""))] |= self.sinks(env_id)
        found = []
        for node_id in sorted(self.index.nodes):
            name = str(self.told(node_id).get("name", ""))
            shared = sorted(self.sinks(node_id) & sinks.get(name, set()))
            # A consumer of the entry is bound to it, and so is traced: only a read tied to no entry is left.
            if self.kind(node_id) not in NAMES or not shared or self.traced(node_id):
                continue
            found.append(
                {
                    "node": node_id,
                    "repository": self.repository(node_id),
                    "why": f"the same name, sent to the same place ({', '.join(map(_show, shared))}); {self.untraced(node_id)}",
                    "rows": self.name(node_id, [])[1:],
                }
            )
        return found

    def same_secret(self, entry: str) -> list[dict[str, Any]]:
        """For a GitHub secret: the nodes of the same name that the listings could not tell from it.

        For an organisation's: a repository's own node of that name, which says the organisation
        holds it too (the repository stores one itself, or its own listings were not all made).
        For a repository's that is stored nowhere listed: the same name, as unseen, in another
        repository of the same owner, which may be one secret of the organisation's.
        """
        told = self.told(entry)
        unseen = {
            str(gap.get("node", ""))
            for gap in self.document.get("gaps", [])
            if gap.get("kind") in NOT_SEEN
        }
        owner = posixpath.dirname(str(told.get("repository", "")))
        found = []
        for node_id in sorted(self.index.nodes):
            other = self.told(node_id)
            if (
                node_id == entry
                or self.kind(node_id) != "github-actions-secret"
                or other.get("name") != told.get("name")
            ):
                continue
            if told.get("level") == "organisation":
                level = f"organisation {told.get('organisation', '')}"
                held = any(
                    edge.get("kind") == "in-store"
                    and (edge.get("attrs") or {}).get("level") == level
                    and self.told(str(edge.get("dst", ""))).get("host") == told.get("host")
                    for edge in self.index.out.get(node_id, [])
                )
                why = "a repository's own secret of this name, which its organisation holds too: a job there may be given this one"
            else:
                held = (
                    "/" in owner
                    and entry in unseen
                    and node_id in unseen
                    and posixpath.dirname(str(other.get("repository", ""))) == owner
                )
                why = f"the same name in another repository of {_show(owner)}, and where either is stored could not be seen: it may be one secret of the organisation's"
            if held:
                rows = [
                    _row(
                        1,
                        f"{edge['kind']} {edge['name']}"
                        if edge.get("name")
                        else str(edge.get("kind", "")),
                        str(edge.get("src", "")),
                        "",
                        (edge,),
                    )
                    for edge in self.index.into.get(node_id, [])
                ]
                found.append(
                    {
                        "node": node_id,
                        "repository": str(other.get("repository", "")),
                        "why": why,
                        "rows": rows + self.sent(1, node_id),
                    }
                )
        return found


def _copies(walk: _Walk, entry: str) -> list[tuple[str, str]]:
    """Each other entry stated or tagged as a copy of the credential this one holds, with the credential's label."""
    mine = {entry, entry.split("#", 1)[0], *walk.related(entry)}
    credentials = sorted(
        {
            str(edge.get("dst", ""))
            for held in mine
            for edge in walk.index.out.get(held, [])
            if edge.get("kind") == "copy-of"
        }
    )
    return sorted(
        {
            (credential.removeprefix("credential:"), str(edge.get("src", "")))
            for credential in credentials
            for edge in walk.index.into.get(credential, [])
            if edge.get("kind") == "copy-of" and str(edge.get("src", "")) not in mine
        }
    )


def every(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Who uses each store entry of a graph that anything is said of: what a page holds, to show for the entry picked.

    Args:
        document: A graph document.

    Returns:
        The answer for each store entry that anything is said of, by entry id.
    """
    walk = _Walk(document)
    found = {entry: who_uses(document, entry, walk) for entry in entries(document)}
    return {
        entry: said
        for entry, said in found.items()
        if any(said[part] for part in ("uses", "unused", "copies", "possibly", "stated"))
    }


def who_uses(document: dict[str, Any], entry: str, walk: _Walk | None = None) -> dict[str, Any]:
    """Who uses one store entry, as data: its consumers by repository, its copies', and what may also hold the key.

    `entry` is the id of a node of the graph (`resolve` finds it from part of one). `walk` is the
    graph already indexed, when more than one entry is asked about.

    Args:
        document: A graph document.
        entry: The id of a node of the graph.
        walk: The graph already indexed, when several entries are asked about; None to index it here.

    Returns:
        Who uses the entry, as data: its consumers by repository, its copies' consumers, and what may also hold the key.
    """
    walk = walk or _Walk(document)
    by_repository, unused, proven = walk.consumers(entry)
    copies = []
    for label, other in _copies(walk, entry):
        theirs, _, names = walk.consumers(other)
        proven |= names
        copies.append({"credential": label, "entry": other, "uses": _grouped(theirs)})
    stated = (document.get("stated") or {}).get("same_key") or {}
    said = {
        str(item.get("read", "")): item
        for item in stated.get("reads") or []
        if str(item.get("entry", "")) == entry
    }
    possibly = [
        found
        for found in [*walk.same_name(proven), *walk.same_secret(entry)]
        if found["node"] not in said
    ]
    return {
        "entry": entry,
        "kind": walk.kind(entry),
        "gaps": [
            {"kind": str(gap.get("kind", "")), "detail": str(gap.get("detail", ""))}
            for gap in document.get("gaps", [])
            if gap.get("node") == entry
        ],
        "uses": _grouped(by_repository),
        "unused": unused,
        "copies": copies,
        "possibly": possibly,
        "stated": [
            {
                "node": node_id,
                "same": item.get("same") is True,
                "file": str(stated.get("file", "")),
                "line": item.get("line") if isinstance(item.get("line"), int) else 0,
                "known": node_id in walk.index.nodes,
                "rows": walk.name(node_id, [])[1:] if node_id in walk.index.nodes else [],
            }
            for node_id, item in sorted(said.items())
        ],
    }


def _grouped(by_repository: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    return [
        {"repository": repository, "rows": rows}
        for repository, rows in sorted(by_repository.items())
        if rows
    ]


def _line(row: dict[str, Any], indent: str) -> str:
    where = f"   {row['places']}" if row["places"] else ""
    return f"{indent}{'  ' * row['depth']}{_show(row['what'])}  {_show(row['node'])}{row['note']}{where}"


def _uses_lines(groups: list[dict[str, Any]], indent: str) -> list[str]:
    lines = []
    for group in groups:
        lines.append(f"{indent}{_show(group['repository']) or 'in no repository'}")
        lines += [_line(row, f"{indent}  ") for row in group["rows"]]
    return lines


def _heading(groups: list[dict[str, Any]]) -> str:
    names = [_show(group["repository"]) for group in groups if group["repository"]]
    count = f"{len(names)} {'repository' if len(names) == 1 else 'repositories'}"
    return f"{count} ({', '.join(names)})" if names else (NO_USE if not groups else "a record")


def lists(found: dict[str, Any]) -> list[str]:
    """The answer as lines: who uses the entry, what references it to no use, its copies, and what may also hold the key.

    Args:
        found: The answer from `who_uses`.

    Returns:
        The answer as lines of text.
    """
    lines = [f"Uses it: {_heading(found['uses'])}", *_uses_lines(found["uses"], "  ")]
    if found["unused"]:
        lines.append(f"References nothing read uses ({len(found['unused'])}): {UNUSED}")
        lines += [_line(row, "  ") for row in found["unused"]]
    for copy in found["copies"]:
        lines.append(
            f"Copy of {_show(copy['credential'])}, {_show(copy['entry'])}: {_heading(copy['uses'])}"
        )
        lines += _uses_lines(copy["uses"], "  ")
    for same, title in ((True, "Stated to hold this key"), (False, "Stated to hold another key")):
        said = [item for item in found["stated"] if item["same"] is same]
        if said:
            lines.append(f"{title} ({len(said)}): what a person said, not what the files show")
        for item in said:
            gone = "" if item["known"] else "   no such read is in this graph"
            lines.append(f"  {_show(item['node'])}   {_show(item['file'])}:{item['line']}{gone}")
            lines += [_line(row, "  ") for row in item["rows"]]
    if found["possibly"]:
        lines.append(f"Possibly also ({len(found['possibly'])}): {POSSIBLY}")
    for item in found["possibly"]:
        lines.append(f"  {_show(item['node'])}   {item['why']}")
        lines += [_line(row, "  ") for row in item["rows"]]
    return lines


def render(found: dict[str, Any]) -> str:
    """The answer as text for a terminal.

    Args:
        found: The answer from `who_uses`.

    Returns:
        The answer as text for a terminal.
    """
    lines = [f"keylineage who-uses: {_show(found['entry'])}  ({_show(found['kind'])})"]
    lines += [f"  {_show(gap['kind'])}: {_show(gap['detail'])}" for gap in found["gaps"]]
    return "\n".join([*lines, "", *lists(found)]) + "\n"
