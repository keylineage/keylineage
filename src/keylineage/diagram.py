"""The graph as a Mermaid flowchart inside a Markdown page, to keep in a repository.

The page says what reads what and where it is stored. It is made from the graph document, so it
holds what the graph holds: names, paths and lines, never a value. The same graph gives the same
page.
"""

from __future__ import annotations

import re
from typing import Any

from .model import bounded
from .report import files_read

# Mermaid refuses a chart over these by default; the page says so instead of failing to draw.
MERMAID_MAX_EDGES = 500
MERMAID_MAX_TEXT = 50_000
MAX_LISTED = 50

GROUPS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("readers", "Reads a secret", ("workload", "nomad-task", "file", "route")),
    ("runtime", "Read at runtime (an audit log, CloudTrail)", ("runtime-reader",)),
    ("env", "Environment variables", ("env",)),
    ("k8s", "Kubernetes Secrets", ("k8s-secret",)),
    ("vault", "Vault", ("vault",)),
    ("aws_sm", "AWS Secrets Manager", ("aws-secretsmanager",)),
    ("aws_ssm", "AWS Parameter Store", ("aws-ssm",)),
    ("aws_stores", "AWS stores", ("aws-store",)),
    ("azure", "Azure Key Vault", ("azure-keyvault",)),
    ("azure_vaults", "Azure Key Vaults", ("azure-vault",)),
    ("gcp", "Google Secret Manager", ("gcp-secretmanager",)),
    ("gcp_stores", "Google projects", ("gcp-store",)),
    ("databricks", "Databricks", ("databricks",)),
    ("databricks_scopes", "Databricks secret scopes", ("databricks-scope",)),
    ("vault_mounts", "Vault KV mounts", ("vault-mount",)),
    ("github", "GitHub Actions secrets", ("github-actions-secret", "github-store")),
    ("avp", "Argo vault plugin (backend not named)", ("avp",)),
    ("sops", "SOPS-encrypted entries", ("sops",)),
    ("kms", "Encryption keys (KMS, age, PGP)", ("kms-key",)),
    ("external", "Store not read", ("external",)),
    ("credentials", "Copies of one credential", ("credential",)),
    (
        "called",
        "Endpoints and operations",
        ("endpoint", "operation", "pinecone-index", "azure-scope"),
    ),
    ("shell_env", "The developer's shell", ("shell-env",)),
    ("entra_apps", "Microsoft Entra ID applications", ("entra-app",)),
    ("azure_permissions", "Azure Entra & RBAC permissions", ("azure-permission",)),
    ("sent", "Sent to", ("provider", "host", "action", "mcp-server")),
)

STORE_ENTRIES = (
    "vault",
    "aws-secretsmanager",
    "aws-ssm",
    "azure-keyvault",
    "gcp-secretmanager",
    "databricks",
    "github-actions-secret",
    "avp",
    "sops",
    "external",
)

_ENTITIES = {"#": "#35;", '"': "#quot;", "<": "#lt;", ">": "#gt;", "`": "#96;", "&": "#38;"}


_MARKDOWN = re.compile(r"([\\`*_\[\]()!<>#|~&{}])")


def span(text: object) -> str:
    """Format a bounded identifier as a safe Markdown inline code span.

    Replaces backticks with `'` rather than Mermaid entities so outside-fence text
    cannot break out of the span into Markdown or HTML.

    Args:
        text: Text from the graph, bounded or not.

    Returns:
        The text as a Markdown code span, with backticks replaced so it cannot break out of the span.
    """
    text = bounded(str(text)).replace("`", "'")
    return f"`{text}`" if text.strip() else ""


def prose(text: object) -> str:
    """Escape bounded prose for Markdown outside fenced blocks.

    Backslash-escapes CommonMark punctuation that could open links, images, HTML,
    entities, emphasis, or code spans while leaving `;` and `.` intact.

    Args:
        text: Text from the graph, bounded or not.

    Returns:
        The text escaped for Markdown outside a fenced block.
    """
    return _MARKDOWN.sub(r"\\\1", bounded(str(text)))


def label(text: object) -> str:
    """Text for inside a quoted Mermaid label: bounded, and with nothing Mermaid would read as syntax.

    Args:
        text: Text from the graph, bounded or not.

    Returns:
        The text, safe inside a quoted Mermaid label.
    """
    return "".join(_ENTITIES.get(char, char) for char in bounded(str(text)))


def _node_label(node: dict[str, Any]) -> str:
    attrs, kind = node.get("attrs", {}), node.get("kind", "")
    if kind == "workload":
        where = "" if attrs.get("unit", ".") == "." else f" ({attrs.get('unit')})"
        return f"{attrs.get('workload_kind', '')} {attrs.get('name', '')}{where}"
    if kind == "nomad-task":
        where = "" if attrs.get("repository", ".") == "." else f" ({attrs.get('repository')})"
        return f"Nomad task {attrs.get('job', '')}/{attrs.get('group', '')}/{attrs.get('task', '')}{where}"
    if kind == "sops":
        return f"{attrs.get('key', '')} ({attrs.get('file', '')})"
    if kind == "file":
        return str(attrs.get("path", node.get("id", "")))
    if kind == "k8s-secret":
        key = f" · {attrs['key']}" if attrs.get("key") else ""
        where = "" if attrs.get("unit", ".") == "." else f" ({attrs.get('unit')})"
        return f"{attrs.get('name', '')}{key}{where}"
    if kind == "env":
        where = "" if attrs.get("repository", ".") == "." else f" ({attrs.get('repository')})"
        return f"{attrs.get('name', '')}{where}"
    if kind == "route":
        where = "" if attrs.get("repository", ".") == "." else f" ({attrs.get('repository')})"
        return f"{attrs.get('method', '')} {attrs.get('path', '')}{where}"
    if kind == "endpoint":
        return f"{attrs.get('method', '')} {attrs.get('host', '')}{attrs.get('path', '')}"
    if kind == "runtime-reader":
        where = f" from {attrs['address']}" if attrs.get("address") else ""
        return f"{attrs.get('name', '') or 'someone'}{where}"
    if kind == "operation":
        return f"{attrs.get('provider', '')}: {attrs.get('call', '')}"
    if kind == "pinecone-index":
        return f"pinecone index {attrs.get('host') or attrs.get('name', '')}"
    if kind == "entra-app":
        return str(attrs.get("display_name") or attrs.get("app_id", ""))
    if kind == "azure-scope":
        return str(attrs.get("scope", ""))
    if kind == "azure-permission":
        return f"{attrs.get('auth_kind', '')}: {attrs.get('permission', '')} on {attrs.get('resource', '')}"
    if kind == "databricks-scope":
        readable = (
            "" if attrs.get("outcome") == "readable" else f" ({attrs.get('outcome', 'not asked')})"
        )
        return f"{attrs.get('scope', '')}{readable}"
    if kind == "vault-mount":
        listed = (
            "" if attrs.get("outcome") == "listed" else f" ({attrs.get('outcome', 'not asked')})"
        )
        return f"{attrs.get('mount', '')}{listed}"
    return str(node.get("id", "")).split(":", 1)[-1]


def mermaid(document: dict[str, Any]) -> str:
    """The flowchart. Nodes are numbered in id order, so the text does not depend on anything else.

    Args:
        document: A graph document.

    Returns:
        The Mermaid flowchart, as source text.
    """
    nodes = sorted(document.get("nodes", []), key=lambda node: node.get("id", ""))
    names = {node.get("id", ""): f"n{number}" for number, node in enumerate(nodes, 1)}
    lines = ["flowchart LR"]
    for group, title, kinds in GROUPS:
        members = [node for node in nodes if node.get("kind") in kinds]
        if not members:
            continue
        lines.append(f'  subgraph {group}["{label(title)}"]')
        lines += [
            f'    {names[node.get("id", "")]}["{label(_node_label(node))}"]' for node in members
        ]
        lines.append("  end")
    for edge in document.get("edges", []):
        src, dst = names.get(edge.get("src", "")), names.get(edge.get("dst", ""))
        if src is None or dst is None:
            continue
        if edge.get("kind") in ("part-of", "in-scope", "in-mount", "in-secret", "in-store"):
            lines.append(f"  {src} -.-> {dst}")
            continue
        text = f"{edge.get('kind', '')} {edge.get('name', '')}".strip()
        lines.append(f'  {src} -->|"{label(text)}"| {dst}')
    return "\n".join(lines) + "\n"


def _listed(items: list[str]) -> list[str]:
    extra = [f"- and {len(items) - MAX_LISTED} more"] if len(items) > MAX_LISTED else []
    return items[:MAX_LISTED] + extra


def markdown(
    document: dict[str, Any], title: str = "Where secrets are referenced and stored"
) -> str:
    """A page for a repository: the chart, then what joined to nothing and what could not be read.

    Args:
        document: A graph document.
        title: The page's title.

    Returns:
        The Markdown page: the chart, then what joined to nothing and what could not be read.
    """
    chart = mermaid(document)
    edges = len(document.get("edges", []))
    stores = sum(1 for node in document.get("nodes", []) if node.get("kind") in STORE_ENTRIES)
    gaps, unresolved = document.get("gaps", []), document.get("unresolved", [])
    lines = [
        "<!-- Generated by keylineage. Do not edit by hand: run `keylineage diagram` again. -->",
        "",
        f"# {bounded(title)}",
        "",
        f"{files_read(document)} files read, {stores} store entries, "
        f"{len(gaps)} gaps, {len(unresolved)} unresolved. Names and locations only: no secret value is in this page.",
        "",
    ]
    if edges > MERMAID_MAX_EDGES or len(chart) > MERMAID_MAX_TEXT:
        lines += [
            f"> This chart has {edges} links and {len(chart)} characters. Mermaid draws up to "
            f"{MERMAID_MAX_EDGES} links and {MERMAID_MAX_TEXT} characters by default, so it may not render; "
            "scan a smaller directory for a chart that does.",
            "",
        ]
    lines += ["```mermaid", chart.rstrip("\n"), "```", ""]
    lines += ["A dotted line joins one key to its Secret or its scope.", ""]
    if gaps:
        lines += ["## Gaps", ""]
        lines += _listed(
            [f"- {span(gap.get('node', ''))}: {prose(gap.get('detail', ''))}" for gap in gaps]
        )
        lines.append("")
    if unresolved:
        lines += ["## Not resolved", ""]
        lines += _listed(
            [
                f"- {span(str(item.get('file', '')) + ':' + str(item.get('line', '')))}: {prose(item.get('reason', ''))}"
                for item in unresolved
            ]
        )
        lines.append("")
    return "\n".join(lines)
