"""Go / Consul Template / Vault Agent / Nomad template reader: maps Vault and Nomad fields to env vars.

Reads `{{ with secret "path" }}` / `{{ range secret "path" }}` blocks, `{{ $s := secret "path" }}`
assignments, and (when enabled for Nomad) `{{ with nomadVar "path" }}` / `{{ $v := nomadVar "path" }}`
across single-line and multi-line Go templates (`.template`, `.tmpl`, `.tpl`, `.ctmpl`,
`.gotmpl`, compound `*.env.*` templates, Vault Agent HCL, and Nomad jobspecs).

When a line assigns a Vault or Nomad field to an environment-style name (`SENSITIVE_VAR=...`,
`export VAR=...`, `VAR: ...`), or when `env_template` supplies a forced variable name, records a
`mentions` edge carrying that variable name. Nothing of any default or surrounding literal value
is ever quoted.
"""

from __future__ import annotations

import re

from ..lines import LineIndex
from ..model import (
    Attrs,
    Edge,
    Evidence,
    Facts,
    Node,
    Place,
    Unresolved,
    bounded,
    external,
    file_node,
    literal_shape,
    scrubbed,
    vault_path,
)
from .written import _VAULT_PATH, MAX_LINE_CONTEXT, NOT_ONE_ADDRESS

READER_BINDING = "vault.template-binding"
READER_TEMPLATE = "vault.template-secret"
READER_PLACE = "vault.template-place"

_ACTION = re.compile(r"\{\{-?(?P<body>.*?)-?\}\}", re.DOTALL)
_VAULT_PATH_RE = re.compile(rf"(?:{_VAULT_PATH})")
_LITERAL_STR = re.compile(r"""^\s*(?:"([^"\\\n]+)"|`([^`\n]+)`)""")
_BLOCK_SECRET = re.compile(r"^(?:with|range)\s+\(?\s*secret\b(?P<rest>.*)", re.DOTALL)
_VAR_SECRET = re.compile(
    r"^\$(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*\(?\s*secret\b(?P<rest>.*)", re.DOTALL
)
_BLOCK_NOMAD_VAR = re.compile(r"^(?:with|range)\s+\(?\s*nomadVar\b(?P<rest>.*)", re.DOTALL)
_VAR_NOMAD_VAR = re.compile(
    r"^\$(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*\(?\s*nomadVar\b(?P<rest>.*)", re.DOTALL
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
_NOMAD_DOT_FIELD = re.compile(
    r"(?:(?P<var>\$[A-Za-z_][A-Za-z0-9_]*)|(?<![A-Za-z0-9_$.]))"
    r"\.(?!Data\b|Metadata\b|Keys\b|Values\b|Tuples\b|Items\b)(?P<field>[A-Za-z0-9_-]{1,200})"
    r"(?![A-Za-z0-9_.-])"
)
_NOMAD_INDEX_FIELD = re.compile(
    r"\b(?:index|get)\s+(?:(?P<var>\$[A-Za-z_][A-Za-z0-9_]*)|\.)"
    r"""\s+(?:"(?P<dq>[A-Za-z0-9_.-]{1,200})"|`(?P<bq>[A-Za-z0-9_.-]{1,200})`)"""
)
_ENV_BIND = re.compile(
    r"""(?:[ \t]*\{\{.*?\}\}[ \t]*)*(?:[ \t]*-[ \t]+)?[ \t]*(?:export[ \t]+)?["']?(?P<name>[A-Z][A-Z0-9_]{1,127})["']?[ \t]*[:=][ \t]*(?P<rhs>.*)"""
)
_INTERP = re.compile(r"\$(?:\{|[A-Za-z_])")


def _action_pattern(delimiters: tuple[str, str]) -> re.Pattern[str]:
    if delimiters == ("{{", "}}"):
        return _ACTION
    left, right = re.escape(delimiters[0]), re.escape(delimiters[1])
    return re.compile(rf"{left}-?(?P<body>.*?)-?{right}", re.DOTALL)


def _literal_path(rest: str) -> str | None:
    """Extract a plain Vault or Nomad path literal from the argument list, or None."""
    found = _LITERAL_STR.match(rest)
    if found is None:
        return None
    path = (found[1] if found[1] is not None else found[2]).strip("/")
    return path if path and _VAULT_PATH_RE.fullmatch(path) else None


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


def _nomad_field_refs(body: str) -> list[tuple[str, str]]:
    """Return `(var_name_or_empty, field_name)` pairs read inside a `nomadVar` scope."""
    found: list[tuple[str, str]] = []
    for match in _NOMAD_INDEX_FIELD.finditer(body):
        var = (match["var"] or "").lstrip("$")
        field = match["dq"] if match["dq"] is not None else match["bq"]
        found.append((var, field))
    for match in _NOMAD_DOT_FIELD.finditer(body):
        var = (match["var"] or "").lstrip("$")
        found.append((var, match["field"]))
    return found


def _store_node(store_kind: str, repository: str, path: str, field: str = "") -> Node:
    if store_kind == "nomad-var":
        return external(repository, "nomad-variables", "nomad", path, field)
    return vault_path(path, field)


def read_block(
    rel: str,
    text: str,
    index: LineIndex,
    facts: Facts,
    *,
    source: Node | None = None,
    line_offset: int = 0,
    fixed_line: int = 0,
    env_mode: str = "line",
    forced_env: str = "",
    record_unbound_fields: bool = False,
    allow_nomad_var: bool = False,
    repository: str = ".",
    edge_attrs: Attrs = (),
    reader_binding: str = READER_BINDING,
    reader_whole: str = READER_TEMPLATE,
    delimiters: tuple[str, str] = ("{{", "}}"),
    emit_block_unresolved: bool = False,
) -> None:
    """Parse a template body and record secret field bindings and mentions into `facts`.

    Args:
        rel: Repository-relative POSIX file path.
        text: Template text to scan.
        index: `LineIndex` built over `text`.
        facts: Shared `Facts` accumulator.
        source: Consumer node (`file_node(rel)` when `None`, or a `nomad_task` node).
        line_offset: 0-based line delta added to `index.line_of(pos)`.
        fixed_line: Exact 1-based line override when `text` came from a single-line escaped string.
        env_mode: `'line'` (`VAR=...`), `'none'` (file-only, no env binding), or `'forced'` (`forced_env`).
        forced_env: Environment variable name bound when `env_mode == 'forced'`.
        record_unbound_fields: Whether field reads without a line env binding still emit an unnamed mention.
        allow_nomad_var: Whether Nomad `nomadVar` template calls are recognized.
        repository: Repository identifier used for `nomad-variables` external nodes and `Place` items.
        edge_attrs: Sorted attribute pairs attached to emitted `mentions` edges.
        reader_binding: Evidence reader ID for field bindings.
        reader_whole: Evidence reader ID for whole-secret mentions and unresolved actions.
        delimiters: Opening and closing template action delimiters.
        emit_block_unresolved: Emit `Unresolved` on dynamic `with`/`range` secret paths directly.
    """
    left = delimiters[0]
    if left not in text:
        if env_mode == "forced" and forced_env:
            raw = text.strip()
            how = "handed-in" if _INTERP.search(raw) else ("literal" if raw else "empty")
            at_line = fixed_line or (1 + line_offset)
            facts.places.add(
                Place(
                    repository,
                    forced_env,
                    how,
                    Evidence(rel, at_line, READER_PLACE, bounded(f"{forced_env}=<{how}>")),
                    literal_shape(raw) if how == "literal" else "",
                )
            )
        return
    if "secret" not in text and not (allow_nomad_var and "nomadVar" in text):
        return

    src_node = source or file_node(rel)
    pattern = _action_pattern(delimiters)

    def line_at(pos: int) -> int:
        return fixed_line if fixed_line > 0 else index.line_of(pos) + line_offset

    # Stack of ((store_kind, active_path), {var_name: (store_kind, path)}) lexical frames.
    frames: list[tuple[tuple[str, str], dict[str, tuple[str, str]]]] = [(("", ""), {})]
    var_defs: list[tuple[str, str, str, int]] = []
    block_defs: list[tuple[str, str, int]] = []
    bound_targets: set[tuple[str, str]] = set()

    def lookup(var: str) -> tuple[str, str]:
        for _, bindings in reversed(frames):
            if var in bindings:
                return bindings[var]
        return "", ""

    for action in pattern.finditer(text):
        body = action["body"].strip()
        if not body or body.startswith("/*"):
            continue
        if _ENDS.match(body):
            if len(frames) > 1:
                frames.pop()
            continue
        block_secret = _BLOCK_SECRET.match(body)
        if block_secret is not None:
            path = _literal_path(block_secret["rest"])
            if path is None:
                if emit_block_unresolved or delimiters != ("{{", "}}"):
                    quoted = action.group(0).split("\n", 1)[0]
                    facts.unresolved.add(
                        Unresolved(
                            rel,
                            line_at(action.start()),
                            reader_whole,
                            NOT_ONE_ADDRESS,
                            scrubbed(quoted),
                        )
                    )
                frames.append((("", ""), {}))
            else:
                frames.append((("vault", path), {}))
                block_defs.append(("vault", path, action.start()))
            continue
        if allow_nomad_var and (block_nv := _BLOCK_NOMAD_VAR.match(body)) is not None:
            nv_path = _literal_path(block_nv["rest"])
            if nv_path is None:
                quoted = action.group(0).split("\n", 1)[0]
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        line_at(action.start()),
                        reader_whole,
                        NOT_ONE_ADDRESS,
                        scrubbed(quoted),
                    )
                )
                frames.append((("", ""), {}))
            else:
                frames.append((("nomad-var", nv_path), {}))
                block_defs.append(("nomad-var", nv_path, action.start()))
            continue
        var_secret = _VAR_SECRET.match(body)
        if var_secret is not None:
            var_path = _literal_path(var_secret["rest"])
            if var_path is None:
                quoted = action.group(0).split("\n", 1)[0]
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        line_at(action.start()),
                        reader_whole,
                        NOT_ONE_ADDRESS,
                        scrubbed(quoted),
                    )
                )
            else:
                frames[-1][1][var_secret["var"]] = ("vault", var_path)
                var_defs.append((var_secret["var"], "vault", var_path, action.start()))
            continue
        if allow_nomad_var and (var_nv := _VAR_NOMAD_VAR.match(body)) is not None:
            nv_var_path = _literal_path(var_nv["rest"])
            if nv_var_path is None:
                quoted = action.group(0).split("\n", 1)[0]
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        line_at(action.start()),
                        reader_whole,
                        NOT_ONE_ADDRESS,
                        scrubbed(quoted),
                    )
                )
            else:
                frames[-1][1][var_nv["var"]] = ("nomad-var", nv_var_path)
                var_defs.append((var_nv["var"], "nomad-var", nv_var_path, action.start()))
            continue
        if _OPENS_IF.match(body):
            frames.append((frames[-1][0], {}))
            continue
        if _OPENS_OTHER.match(body):
            frames.append((("", ""), {}))
            continue

        candidates: list[tuple[str, str, str]] = [
            ("vault", var, field) for var, field in _field_refs(body)
        ]
        if allow_nomad_var:
            candidates.extend(("nomad-var", var, field) for var, field in _nomad_field_refs(body))
        if not candidates:
            continue

        if env_mode == "forced":
            env_name = forced_env
        elif env_mode == "none":
            env_name = ""
        else:
            env_name = _line_binding(text, index, action.start())
            if not env_name and not record_unbound_fields:
                continue

        line = line_at(action.start())
        for wanted_kind, var, field in candidates:
            store_kind, resolved = lookup(var) if var else frames[-1][0]
            if not resolved or store_kind != wanted_kind:
                continue
            bound_targets.add((store_kind, resolved))
            if var:
                bound_targets.add((f"var:{var}", resolved))
            target = _store_node(store_kind, repository, resolved, field)
            facts.node(src_node)
            shown = f"{env_name} <- {resolved}#{field}" if env_name else f"{resolved}#{field}"
            facts.edge(
                Edge(src_node.id, facts.node(target), "mentions", env_name, edge_attrs),
                Evidence(rel, line, reader_binding, bounded(shown)),
            )

    if env_mode == "forced" and forced_env and not bound_targets and block_defs:
        for store_kind, path, start in block_defs:
            bound_targets.add((store_kind, path))
            target = _store_node(store_kind, repository, path)
            facts.node(src_node)
            facts.edge(
                Edge(src_node.id, facts.node(target), "mentions", forced_env, edge_attrs),
                Evidence(rel, line_at(start), reader_binding, bounded(f"{forced_env} <- {path}")),
            )
    elif record_unbound_fields or env_mode == "none":
        for store_kind, path, start in block_defs:
            if (store_kind, path) not in bound_targets:
                target = _store_node(store_kind, repository, path)
                facts.node(src_node)
                facts.edge(
                    Edge(src_node.id, facts.node(target), "mentions", "", edge_attrs),
                    Evidence(rel, line_at(start), reader_whole, bounded(f'secret "{path}"')),
                )

    for var, store_kind, path, start in var_defs:
        if (f"var:{var}", path) not in bound_targets:
            target = _store_node(store_kind, repository, path)
            facts.node(src_node)
            fn_word = "nomadVar" if store_kind == "nomad-var" else "secret"
            facts.edge(
                Edge(src_node.id, facts.node(target), "mentions", "", edge_attrs),
                Evidence(
                    rel,
                    line_at(start),
                    reader_whole,
                    bounded(f'${var} := {fn_word} "{path}"'),
                ),
            )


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
    read_block(rel, text, index, facts)
