"""Go / Consul Template / Vault Agent template reader: maps Vault fields to bound environment variables.

Reads `{{ with secret "path" }}` / `{{ range secret "path" }}` blocks and `{{ $s := secret "path" }}`
assignments across single-line and multi-line Go templates (`.template`, `.tmpl`, `.tpl`, `.ctmpl`,
`.gotmpl`, compound `*.env.*` templates, and embedded templates in YAML/HCL).

When a line assigns a Vault field (`.Data.data.FIELD`, `.Data.FIELD`, `index .Data.data "FIELD"`,
or `$s.Data.data.FIELD`) to an environment-style name (`SENSITIVE_VAR=...`, `export VAR=...`,
`VAR: ...`), records a `mentions` edge carrying that variable name to `vault:<path>#<field>`.
Nothing of any default or surrounding literal value is ever quoted.
"""

from __future__ import annotations

import re

from ..lines import LineIndex
from ..model import Edge, Evidence, Facts, Unresolved, bounded, file_node, scrubbed, vault_path
from .written import _VAULT_PATH, MAX_LINE_CONTEXT, NOT_ONE_ADDRESS

READER_BINDING = "vault.template-binding"
READER_TEMPLATE = "vault.template-secret"

_ACTION = re.compile(r"\{\{-?(?P<body>.*?)-?\}\}", re.DOTALL)
_VAULT_PATH_RE = re.compile(rf"(?:{_VAULT_PATH})")
_LITERAL_STR = re.compile(r"""^\s*(?:"([^"\\\n]+)"|`([^`\n]+)`)""")
_BLOCK_SECRET = re.compile(r"^(?:with|range)\s+\(?\s*secret\b(?P<rest>.*)", re.DOTALL)
_VAR_SECRET = re.compile(
    r"^\$(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*\(?\s*secret\b(?P<rest>.*)", re.DOTALL
)
_OPENS_IF = re.compile(r"^if\b")
_OPENS_OTHER = re.compile(r"^(?:with|range|define|block)\b")
_ENDS = re.compile(r"^end\b")
_DOT_FIELD = re.compile(
    r"(?:(?P<var>\$[A-Za-z_][A-Za-z0-9_]*)|(?<![A-Za-z0-9_$]))"
    r"\.Data(?:\.data\.(?P<v2>[A-Za-z0-9_-]{1,200})|\.(?!data\b)(?P<v1>[A-Za-z0-9_-]{1,200}))"
    r"(?![A-Za-z0-9_.-])"
)
_INDEX_FIELD = re.compile(
    r"\b(?:index|get)\s+(?P<var>\$[A-Za-z_][A-Za-z0-9_]*)?\.Data(?:\.data)?"
    r"""\s+(?:"(?P<dq>[A-Za-z0-9_.-]{1,200})"|`(?P<bq>[A-Za-z0-9_.-]{1,200})`)"""
)
_ENV_BIND = re.compile(
    r"""[ \t]*(?:-[ \t]+)?(?:export[ \t]+)?["']?(?P<name>[A-Z][A-Z0-9_]{1,127})["']?[ \t]*[:=][ \t]*(?P<rhs>.*)"""
)


def _literal_path(rest: str) -> str | None:
    """Extract a plain Vault path literal from the argument list following `secret`, or None."""
    found = _LITERAL_STR.match(rest)
    if found is None:
        return None
    path = found[1] if found[1] is not None else found[2]
    return path if _VAULT_PATH_RE.fullmatch(path) else None


def _line_binding(text: str, index: LineIndex, pos: int) -> str:
    """Return the environment-style variable name assigned on `pos`'s line when `pos` sits in its value."""
    line_start = index.start_of(index.line_of(pos))
    line_end = text.find("\n", line_start)
    line_end = len(text) if line_end == -1 else line_end
    if line_end - line_start > MAX_LINE_CONTEXT * 2:
        return ""
    matched = _ENV_BIND.fullmatch(text, line_start, line_end)
    if matched is None or pos < matched.start("rhs"):
        return ""
    return matched["name"]


def _field_refs(body: str) -> list[tuple[str, str]]:
    """Return `(var_name_or_empty, field_name)` pairs read from `.Data` or `$var.Data` in `body`."""
    found: list[tuple[str, str]] = []
    for match in _INDEX_FIELD.finditer(body):
        var = (match["var"] or "").lstrip("$")
        field = match["dq"] if match["dq"] is not None else match["bq"]
        found.append((var, field))
    for match in _DOT_FIELD.finditer(body):
        var = (match["var"] or "").lstrip("$")
        field = match["v2"] if match["v2"] is not None else match["v1"]
        found.append((var, field))
    return found


def read(rel: str, text: str, index: LineIndex, facts: Facts) -> None:
    """Scan `text` for Go/Consul/Vault template secret blocks and bind their fields to env vars.

    Args:
        rel: Repository-relative POSIX file path.
        text: Raw file text to scan.
        index: Precomputed `LineIndex` for `text`.
        facts: Shared `Facts` accumulator mutated with discovered nodes, edges, and unresolved items.
    """
    if "{{" not in text or "secret" not in text:
        return
    source = file_node(rel)
    # Stack of (active_secret_path, {var_name: path}) lexical frames.
    frames: list[tuple[str, dict[str, str]]] = [("", {})]
    var_defs: list[tuple[str, str, int]] = []
    bound_vars: set[tuple[str, str]] = set()

    def lookup(var: str) -> str:
        for _, bindings in reversed(frames):
            if var in bindings:
                return bindings[var]
        return ""

    for action in _ACTION.finditer(text):
        body = action["body"].strip()
        if not body or body.startswith("/*"):
            continue
        if _ENDS.match(body):
            if len(frames) > 1:
                frames.pop()
            continue
        block_secret = _BLOCK_SECRET.match(body)
        if block_secret is not None:
            path = _literal_path(block_secret["rest"]) or ""
            frames.append((path, {}))
            continue
        var_secret = _VAR_SECRET.match(body)
        if var_secret is not None:
            var_path = _literal_path(var_secret["rest"])
            if var_path is None:
                quoted = action.group(0).split("\n", 1)[0]
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        index.line_of(action.start()),
                        READER_TEMPLATE,
                        NOT_ONE_ADDRESS,
                        scrubbed(quoted),
                    )
                )
            else:
                frames[-1][1][var_secret["var"]] = var_path
                var_defs.append((var_secret["var"], var_path, action.start()))
            continue
        if _OPENS_IF.match(body):
            frames.append((frames[-1][0], {}))
            continue
        if _OPENS_OTHER.match(body):
            frames.append(("", {}))
            continue
        refs = _field_refs(body)
        if not refs:
            continue
        env_name = _line_binding(text, index, action.start())
        if not env_name:
            continue
        line = index.line_of(action.start())
        for var, field in refs:
            resolved = lookup(var) if var else frames[-1][0]
            if not resolved:
                continue
            if var:
                bound_vars.add((var, resolved))
            facts.node(source)
            facts.edge(
                Edge(source.id, facts.node(vault_path(resolved, field)), "mentions", env_name),
                Evidence(rel, line, READER_BINDING, bounded(f"{env_name} <- {resolved}#{field}")),
            )

    for var, path, start in var_defs:
        if (var, path) not in bound_vars:
            facts.node(source)
            facts.edge(
                Edge(source.id, facts.node(vault_path(path)), "mentions", ""),
                Evidence(
                    rel,
                    index.line_of(start),
                    READER_TEMPLATE,
                    bounded(f'${var} := secret "{path}"'),
                ),
            )
