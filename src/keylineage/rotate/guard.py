"""What a graph says against rotating a store in place: Terraform writes it, or where it is kept is not pinned.

Two rules of item 12 (decision ai, 2026-12-01), checked when a plan is given a graph (`rotate plan
--graph`), each a refusal with why, before any plan is made:

- **Rotated at its source.** An entry a Terraform resource writes the value of (a secret's
  version, a parameter, a Key Vault secret: the resources whose value argument the Terraform
  reader reads, `terraform.WRITES`) is put back by the next `terraform apply` to the value the
  module gives it. A new value written into it in place lasts until then. So it is refused, with
  the resource that writes it and the entries its value is `copied-from`, which are where to
  rotate it; or the module is changed. A resource that only makes the entry (a secret with no
  version resource) does not write its value, and is not refused.
- **Its owner pinned.** A plan writes with the profile, account or workspace it is run under.
  Where the graph says the entry is held under that name by more than one (several probes of
  its kind, `aws-sm:[ACCOUNT/REGION]NAME`, `databricks:[HOST]SCOPE/KEY`), or which one a
  reference reads is not stated (`account-not-stated`, `server-not-stated`,
  `workspace-not-stated`), rotating it in the wrong one is worse than not rotating: refused.
  A Vault secret a probe listed is written only from a shell that asks the server and namespace
  that probe asked (`vault_probe.elsewhere`): the same path on another server is another secret.

Without a graph neither can be told, and the plan says so over its hash. With one, the reads of a
parameter the plan writes that name one version of it are listed over the plan, not refused
(`pinned`): each keeps the old value until its reference is changed.
A repository's GitHub secret the plan writes is named over the plan too, where the graph cannot say
no environment of the repository holds the name (`environments_unlisted`).
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

import icontract

from ..model import bounded
from ..readers.terraform import READER_RESOURCE, WRITES
from ..vault_probe import elsewhere

NOT_PINNED = frozenset({"account-not-stated", "server-not-stated", "workspace-not-stated"})
_RESOURCE = re.compile(r"resource (?P<type>[a-z0-9_]+)\.")
NOT_CHECKED = (
    "Not checked, as no --graph was given: whether Terraform writes a store's value, "
    "and whether which account or workspace holds it is pinned."
)


@icontract.ensure(lambda node_id, result: ":" in result or ":" not in node_id)
def _bare(node_id: str) -> str:
    """An id with the scope a probe puts in it taken out: `aws-sm:[A/R]x` is `aws-sm:x`."""
    head, _, rest = node_id.partition(":")
    return f"{head}:{rest.split(']', 1)[-1]}" if rest.startswith("[") else node_id


@icontract.ensure(
    lambda node_id, result: (not node_id.startswith("azure-kv:")) or result == node_id.lower()
)
def _same(node_id: str) -> str:
    """An id as its store tells entries apart: Key Vault tells no vault or secret names apart by case, so neither does this."""
    return node_id.lower() if node_id.startswith("azure-kv:") else node_id


def _gcp_aliases(edges: Sequence[dict[str, Any]], store: str) -> set[str]:
    """Graph aliases (`in-secret` sources, such as project-number or unplaced nodes) for a `gcp-sm:` store."""
    if not store.startswith("gcp-sm:"):
        return set()
    return {
        str(edge["src"])
        for edge in edges
        if edge.get("kind") == "in-secret"
        and edge.get("dst") == store
        and str(edge.get("src", "")).startswith("gcp-sm:")
    }


def _place(evidence: dict[str, Any]) -> str:
    """Where a piece of evidence is written, in brackets; nothing where a saved graph does not say: a graph is a file like any other."""
    file, line = evidence.get("file"), evidence.get("line")
    if not isinstance(file, str) or not file:
        return ""
    return f" ({file}:{line})" if isinstance(line, int) and line else f" ({file})"


class Lookup:
    """A graph indexed once, for asking `refusals` of many stores: each is then asked of its own records alone."""

    def __init__(self, document: dict[str, Any]) -> None:
        self._projected = bool(document.get("projected"))
        self._writers: dict[str, list[dict[str, Any]]] = defaultdict(
            list
        )  # `manages` edges, by the entry
        self._sources: dict[str, list[dict[str, Any]]] = defaultdict(
            list
        )  # `copied-from` edges, by the copy
        self._aliases: dict[str, set[str]] = defaultdict(
            set
        )  # GCP `in-secret` aliases, by listed secret
        self._held: dict[str, list[dict[str, Any]]] = defaultdict(
            list
        )  # nodes, by their id without a scope
        self._gaps: dict[str, list[dict[str, Any]]] = defaultdict(list)  # gaps, by their node
        for edge in document.get("edges", []):
            if edge["kind"] == "manages":
                self._writers[_same(edge["dst"])].append(edge)
            elif edge["kind"] == "copied-from":
                self._sources[_same(edge["src"])].append(edge)
            elif edge["kind"] == "in-secret" and str(edge.get("src", "")).startswith("gcp-sm:"):
                self._aliases[str(edge["dst"])].add(str(edge["src"]))
        for node in document.get("nodes", []):
            self._held[_bare(node["id"])].append(node)
        for gap in document.get("gaps", []):
            self._gaps[gap["node"]].append(gap)

    def refusals(self, store: str) -> list[str]:
        """What `refusals` says of one store by the graph alone, the shell not asked.

        Args:
            store: The store, as its spec.

        Returns:
            The reasons the store may not be rotated in place; empty when there are none.
        """
        aliases = sorted(self._aliases.get(store, ()))
        named = sorted({_same(store), _same(_bare(store)), *aliases})
        about = {
            "projected": self._projected,
            "edges": [
                edge
                for name in named
                for index in (self._writers, self._sources)
                for edge in index.get(name, [])
            ]
            + [{"kind": "in-secret", "src": alias, "dst": store} for alias in aliases],
            "nodes": self._held.get(store, []),
            "gaps": self._gaps.get(store, []),
        }
        return refusals(about, [store], check_shell=False)


def refusals(
    document: dict[str, Any],
    stores: Sequence[str],
    environ: Mapping[str, str] | None = None,
    *,
    check_shell: bool = True,
) -> list[str]:
    """Why each store a plan writes to may not be rotated in place, by what the graph says; empty if nothing.

    Args:
        document: A graph document.
        stores: The stores the plan writes to, as their specs.
        environ: The environment the plan's Vault commands take their server from; this process's when None.
        check_shell: Whether to check the shell's Vault environment against probed mounts.

    Returns:
        The reason each store may not be rotated in place; empty when none may not.
    """
    if document.get("projected"):
        return [
            "this graph is a projection (naming plan --end-state) and names twins that may not exist yet; rotate plan --graph requires a graph from `keylineage scan`"
        ]
    edges = document.get("edges", [])
    gaps = document.get("gaps", [])
    ids = [node["id"] for node in document.get("nodes", [])]
    found: list[str] = []
    for store in dict.fromkeys(stores):
        # A Terraform module names a secret without the scope a probe puts in its id: what it writes is the bare name's.
        named = {_same(store), _same(_bare(store))}
        named |= _gcp_aliases(edges, store)
        writers = sorted(
            {
                f"{text}{_place(evidence)}"
                for edge in edges
                if edge["kind"] == "manages" and _same(edge["dst"]) in named
                for evidence in edge.get("evidence", [])
                if evidence.get("reader") == READER_RESOURCE
                and isinstance(text := evidence.get("text"), str)
                and (written := _RESOURCE.match(text)) is not None
                and written["type"] in WRITES
            }
        )
        if writers:
            sources = sorted(
                {
                    edge["dst"]
                    for edge in edges
                    if edge["kind"] == "copied-from" and _same(edge["src"]) in named
                }
            )
            # Each part from the graph bounded on its own: the sentence is keylineage's, and is said whole.
            found.append(
                f"{bounded(store)} is written by Terraform, {bounded(writers[0])}"
                + (f" and {len(writers) - 1} more" if len(writers) > 1 else "")
                + ": the next `terraform apply` puts its value back. Rotate it at its source"
                + (
                    f", {', '.join(bounded(source) for source in sources)}"
                    if sources
                    else ", the module"
                )
            )
        held = sorted({node_id for node_id in ids if node_id != store and _bare(node_id) == store})
        unstated = sorted(
            {gap["kind"] for gap in gaps if gap["node"] == store and gap["kind"] in NOT_PINNED}
        )
        if check_shell and store.startswith("vault:"):
            why = elsewhere(document, {store, store.split("#", 1)[0]}, environ)
            if why:
                found.append(f"{bounded(store)}: {why}")
        if len(held) > 1 or unstated:
            found.append(
                f"{bounded(store)}: which account or workspace holds it is not pinned"
                + (
                    f" ({len(held)} hold it under that name: {', '.join(bounded(one) for one in held)})"
                    if len(held) > 1
                    else ""
                )
                + (f" ({', '.join(unstated)})" if unstated else "")
                + "; a plan writes with the profile it is run under"
            )
    return found


def pinned(document: dict[str, Any], stores: Sequence[str]) -> list[str]:
    """The reads of a parameter or Google secret the plan writes that name one version of it: each keeps the old value.

    A write makes a new version, and a reader of `NAME:VERSION` (`{{resolve:ssm-secure:NAME:3}}`, or a Secret Manager
    version other than `latest`) keeps the one it names; what moves it on is a change to the reference, by hand. A label
    does not move with a write either, and no reader the graph has names one.

    Args:
        document: A graph document.
        stores: The stores the plan writes to, as their specs.

    Returns:
        Lines to print over the plan: a heading and each read, or none.
    """
    lines: list[str] = []
    for store in dict.fromkeys(stores):
        if not store.startswith(("aws-ssm:", "gcp-sm:")):
            continue
        named = {store, _bare(store)}
        named |= _gcp_aliases(document.get("edges", []), store)
        for edge in document.get("edges", []):
            version = (edge.get("attrs") or {}).get("version")
            if edge.get("dst") not in named or not isinstance(version, str) or not version:
                continue
            if store.startswith("gcp-sm:") and version == "latest":
                continue
            places = sorted({_place(evidence) for evidence in edge.get("evidence", [])}) or [""]
            lines += [
                f"  {bounded(str(edge.get('src', '')))}{bounded(place)} reads {bounded(store)} at version {bounded(version)}"
                for place in places
            ]
    if not lines:
        return []
    return [
        "Read at one version, so kept on the old value until the reference is changed by hand (not part of the plan):",
        *lines,
    ]


def environments_unlisted(document: dict[str, Any], stores: Sequence[str]) -> list[str]:
    """The repository secrets a plan writes whose repository's environments the graph has not all listed. No part of the plan.

    A job is given an environment's secret before the repository's, and a plan writes the repository's alone: a copy
    an environment is listed as holding is refused (`fanout.stores_of`). Where an environment's listing was not made,
    or no probe listed the repository, the graph cannot say none holds the name, so it is said here.

    Args:
        document: A graph document; empty when no graph was given, which lists none.
        stores: The stores the plan writes to, as their specs.

    Returns:
        Lines to print over the plan: a heading and each such secret, or none.
    """
    nodes = {str(node.get("id", "")): node for node in document.get("nodes", [])}
    lines: list[str] = []
    for store in dict.fromkeys(stores):
        if not store.startswith("gh-secret:"):
            continue
        repository = store.removeprefix("gh-secret:").rsplit(":", 1)[0]
        node = nodes.get(f"gh-store:{repository}")
        how = ((node or {}).get("attrs") or {}).get("environments")
        if how == "listed":
            continue
        if not document:
            why = "no --graph was given"
        elif node is None:
            why = "no probe listed its repository"
        elif how is None:
            why = (
                "its repository was probed before keylineage recorded its environments: probe again"
            )
        else:
            why = f"its repository's environments were not all listed ({bounded(str(how))})"
        lines.append(f"  {bounded(store)}: {why}")
    if not lines:
        return []
    return [
        "Check that no environment holds the name: a job there is given that one, which keeps the old value (not part of the plan):",
        *lines,
    ]
