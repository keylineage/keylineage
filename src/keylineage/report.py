"""The graph as text for a terminal. Works from the graph document, so a saved one reads the same."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .link import FILLS
from .model import bounded

STORE_KINDS = (
    "vault",
    "aws-secretsmanager",
    "aws-ssm",
    "aws-store",
    "azure-keyvault",
    "azure-vault",
    "gcp-secretmanager",
    "gcp-store",
    "databricks",
    "databricks-scope",
    "vault-mount",
    "github-actions-secret",
    "github-store",
    "avp",
    "external",
    "sops",
    "kms-key",
    "provider",
    "host",
    "action",
    "mcp-server",
)
MAX_PLACES = 5


def _show(value: object) -> str:
    return bounded(str(value))


def files_read(document: dict[str, Any]) -> int:
    """How many files the graph says were read: a number, whatever a graph read back from a file holds there.

    Args:
        document: A graph document.

    Returns:
        The number of files the graph says were read, as a whole number.
    """
    files = document.get("files")
    read = files.get("read", 0) if isinstance(files, dict) else 0
    return read if isinstance(read, int) and not isinstance(read, bool) and read >= 0 else 0


def _places(edge: dict[str, Any]) -> str:
    found = [
        f"{_show(e.get('file', ''))}:{_show(e.get('line', ''))}" for e in edge.get("evidence", [])
    ]
    if len(found) > MAX_PLACES:
        found = [*found[:MAX_PLACES], f"+{len(found) - MAX_PLACES} more"]
    return ", ".join(found)


def _label(edge: dict[str, Any]) -> str:
    name = edge.get("name", "")
    return f"{_show(edge.get('kind', ''))} {_show(name)}" if name else _show(edge.get("kind", ""))


def _binding_note(edge: dict[str, Any]) -> str:
    """Format the multi-binding annotation for a `bound-to` edge, or empty string."""
    told = edge.get("attrs") or {}
    if told.get("binding") != "one-of-several":
        return ""
    where = told.get("where", "")
    same = f", all of {_show(told['leads_to'])}" if told.get("leads_to") else ""
    return f" [one of several{same}: {_show(where)}]" if where else f" [one of several{same}]"


class _Index:
    def __init__(self, document: dict[str, Any]) -> None:
        self.nodes = {n.get("id", ""): n for n in document.get("nodes", [])}
        self.out: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.into: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for edge in document.get("edges", []):
            self.out[edge.get("src", "")].append(edge)
            self.into[edge.get("dst", "")].append(edge)

    def sources(self, node_id: str) -> list[str]:
        """What fills a Kubernetes Secret: its own sources, the whole Secret's, or its keys'."""
        # A key points at its whole Secret with a `part-of` edge; ids are never parsed.
        whole = next(
            (e.get("dst", "") for e in self.out.get(node_id, []) if e.get("kind") == "part-of"),
            node_id,
        )
        related = {node_id, whole}
        if node_id == whole:
            related |= {
                e.get("src", "") for e in self.into.get(whole, []) if e.get("kind") == "part-of"
            }
        return sorted(
            {
                e.get("dst", "")
                for related_id in related
                for e in self.out.get(related_id, [])
                if e.get("kind") in FILLS
            }
        )


def summary(document: dict[str, Any]) -> str:
    """Format a human-readable overview of a scanned secrets graph.

    Args:
        document: Linked graph JSON document.

    Returns:
        Multi-line summary of stores, workloads, gaps, and unresolved items.
    """
    index = _Index(document)
    nodes, edges = document.get("nodes", []), document.get("edges", [])
    gaps, unresolved = document.get("gaps", []), document.get("unresolved", [])
    notes = document.get("notes", [])
    lines = [
        f"keylineage: {files_read(document)} files read, {len(nodes)} nodes, "
        f"{len(edges)} edges, {len(gaps)} gaps, {len(unresolved)} unresolved"
    ]

    stores = [n for n in nodes if n.get("kind") in STORE_KINDS]
    if stores:
        lines += ["", "Stores"]
        for node in stores:
            lines.append(f"  {_show(node['id'])}")
            for edge in index.into.get(node["id"], []):
                lines.append(
                    f"      {_label(edge)}  <-  {_show(edge['src'])}{_binding_note(edge)}   {_places(edge)}"
                )

    credentials = [n for n in nodes if n.get("kind") == "credential"]
    if credentials:
        lines += ["", "Copies of one credential"]
        for node in credentials:
            lines.append(f"  {_show(node['id'])}")
            for edge in index.into.get(node["id"], []):
                lines.append(f"      copy      <-  {_show(edge['src'])}   {_places(edge)}")

    routes = [n for n in nodes if n.get("kind") == "route"]
    if routes:
        lines += ["", "Our routes"]
        for node in routes:
            lines.append(f"  {_show(node['id'])}")
            for edge in index.out.get(node["id"], []):
                found = edge.get("attrs") or {}
                how, key = found.get("how", ""), found.get("key", "")
                carried = f"  with {_show(key)}" if key else ""
                via = "" if how in ("", "handler") else f" ({_show(how)})"
                lines.append(
                    f"      {_show(edge.get('kind', '')):6} {_show(edge['dst'])}{carried}{via}   {_places(edge)}"
                )

    called = [
        n
        for n in nodes
        if n.get("kind") in ("endpoint", "operation", "pinecone-index", "azure-scope")
    ]
    if called:
        lines += ["", "Endpoints and the keys sent to each"]
        for node in called:
            lines.append(f"  {_show(node['id'])}")
            for edge in index.into.get(node["id"], []):
                if edge.get("kind") in ("sent-to", "value-in-code", "allows"):
                    lines.append(
                        f"      {_show(edge['kind']):13} <-  {_show(edge['src'])}   {_places(edge)}"
                    )

    entra_nodes = [n for n in nodes if n.get("kind") in ("entra-app", "azure-permission")]
    if entra_nodes:
        lines += ["", "Entra ID identities and permissions"]
        for node in entra_nodes:
            lines.append(f"  {_show(node['id'])}")
            for edge in index.out.get(node["id"], []):
                if edge.get("kind") == "allows":
                    lines.append(f"      allows        ->  {_show(edge['dst'])}   {_places(edge)}")
            for edge in index.into.get(node["id"], []):
                if edge.get("kind") in ("sent-to", "allows"):
                    lines.append(
                        f"      {_show(edge['kind']):13} <-  {_show(edge['src'])}   {_places(edge)}"
                    )

    workloads = [n for n in nodes if n.get("kind") in ("workload", "nomad-task")]
    if workloads:
        lines += ["", "Workloads"]
        for node in workloads:
            lines.append(f"  {_show(node['id'])}")
            for edge in index.out.get(node["id"], []):
                chain = "".join(f"  ->  {_show(s)}" for s in index.sources(edge["dst"]))
                lines.append(
                    f"      {_label(edge)}  ->  {_show(edge['dst'])}{chain}   {_places(edge)}"
                )

    keys = [n for n in nodes if n.get("kind") == "env"]
    if keys:
        lines += ["", "Keys read by code"]
        for node in keys:
            lines.append(f"  {_show(node['id'])}")
            for edge in index.into.get(node["id"], []):
                lines.append(f"      read by   {_show(edge['src'])}   {_places(edge)}")
            for edge in index.out.get(node["id"], []):
                said = {"bound-to": "bound to ", "sent-to": "sent to  ", "set-in": "set in   "}.get(
                    edge.get("kind", ""), _label(edge)
                )
                lines.append(
                    f"      {said} {_show(edge['dst'])}{_binding_note(edge)}   {_places(edge)}"
                )

    if gaps:
        lines += ["", f"Gaps ({len(gaps)})"]
        for gap in gaps:
            lines.append(
                f"  {_show(gap.get('kind', ''))}  {_show(gap.get('node', ''))}: {_show(gap.get('detail', ''))}"
            )

    if unresolved:
        lines += ["", f"Unresolved ({len(unresolved)})"]
        for item in unresolved:
            lines.append(
                f"  {_show(item.get('file', ''))}:{_show(item.get('line', ''))}  {_show(item.get('reader', ''))}: "
                f"{_show(item.get('reason', ''))}: {_show(item.get('text', ''))}"
            )
            for candidate in item.get("candidates", []):
                lines.append(f"      candidate {_show(candidate)}")

    if notes:
        lines += ["", f"Notes ({len(notes)})"]
        for note in notes:
            detail = f": {_show(note['detail'])}" if note.get("detail") else ""
            lines.append(f"  {_show(note.get('file', ''))}  {_show(note.get('kind', ''))}{detail}")

    return "\n".join(lines) + "\n"


def explain(document: dict[str, Any], name: str) -> str | None:
    """Every node whose id contains `name`, with what it reads and what reads it. None when nothing matches.

    Args:
        document: A graph document.
        name: Text that the node ids must contain.

    Returns:
        The explanation as text, or None when no node matches.
    """
    index = _Index(document)
    matches = sorted(node_id for node_id in index.nodes if name in node_id)
    if not matches:
        return None
    lines: list[str] = []
    for node_id in matches:
        lines.append(f"{_show(node_id)}  ({_show(index.nodes[node_id].get('kind', ''))})")
        for edge in index.out.get(node_id, []):
            lines.append(
                f"    {_label(edge)}  ->  {_show(edge['dst'])}{_binding_note(edge)}   {_places(edge)}"
            )
        for edge in index.into.get(node_id, []):
            lines.append(
                f"    {_label(edge)}  <-  {_show(edge['src'])}{_binding_note(edge)}   {_places(edge)}"
            )
        filled = index.sources(node_id) if index.nodes[node_id].get("kind") == "k8s-secret" else []
        for source in filled:
            lines.append(f"    filled from  {_show(source)}")
    return "\n".join(lines) + "\n"
