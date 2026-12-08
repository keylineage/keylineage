"""Vault Agent and Consul Template HCL reader: `vault`, `template`, `env_template`, and `exec` blocks.

Reads standalone Vault Agent and Consul Template `.hcl` configuration files without reading or
recording any secret values or tokens:

- **`vault {}` scope:** extracts plain `address` and `namespace` attributes and attaches them to
  template bindings; a computed `namespace` is recorded as `Unresolved`.
- **`template {}` blocks:** parses inline `contents` (string literal or heredoc) and links external
  `source` template files (`renders`), propagating `vault` scope and `destination` metadata.
- **`env_template "<VAR>" {}` blocks:** binds `<VAR>` directly to the Vault secret field(s) read in
  `contents` (marking `exec="yes"` when supervised by a top-level `exec {}` block).
- **`exec {}` blocks:** recognizes Vault Agent process supervisor `exec` and Consul Template
  `exec.env.custom` variable assignments (recording transient `literal_shape` only, never values).
"""

from __future__ import annotations

import posixpath
import re
import textwrap
from collections.abc import Callable

import tree_sitter_hcl
from tree_sitter import Language, Parser
from tree_sitter import Node as Syntax

from ..lines import LineIndex
from ..model import (
    Edge,
    Evidence,
    Facts,
    Node,
    Note,
    Place,
    TemplateLink,
    Unresolved,
    attrs,
    bounded,
    file_node,
    is_sops_ciphertext,
    literal_shape,
    scrubbed,
)
from ..walk import is_nomad
from . import vault_template
from .python import _ENV_NAME
from .terraform import is_terraform, is_tfvars

READER_TEMPLATE = "vault.agent-template"
READER_ENV_TEMPLATE = "vault.agent-env-template"
READER_CONFIG = "vault.agent-config"
READER_EXEC_ENV = "vault.agent-exec-env"

_HCL = Language(tree_sitter_hcl.language())
_TRIGGER = re.compile(r"\b(?:template|env_template|vault|auto_auth|exec)\b")
_SERVER = re.compile(r"[A-Za-z0-9_.:/-]{1,200}")
_NAMESPACE = re.compile(
    r"(?!\.\.?(?:/|\Z))[A-Za-z0-9_.-]{1,64}(?:/(?!\.\.?(?:/|\Z))[A-Za-z0-9_.-]{1,64}){0,7}"
)
_DEST = re.compile(r"[A-Za-z0-9_./:-]{1,400}")
_INTERP = re.compile(r"\$(?:\{|[A-Za-z_])|\{\{")
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
_AGENT_BLOCK_KINDS = frozenset(
    {
        "vault",
        "auto_auth",
        "template",
        "env_template",
        "exec",
        "cache",
        "listener",
        "template_config",
    }
)
_TEMPLATE_ATTRS = frozenset(
    {
        "source",
        "destination",
        "contents",
        "command",
        "perms",
        "error_on_missing_key",
        "left_delimiter",
        "right_delimiter",
        "sandbox_path",
        "wait",
    }
)


def is_candidate(rel: str, text: str) -> bool:
    """Return whether `rel` is an HCL file that may hold Vault Agent or Consul Template blocks.

    Args:
        rel: Repository-relative POSIX file path.
        text: Raw file text.

    Returns:
        True when `rel` is a non-Nomad, non-Terraform, non-Packer `.hcl` file matching `_TRIGGER`.
    """
    lower = rel.lower()
    if (
        not lower.endswith(".hcl")
        or is_nomad(rel)
        or is_terraform(rel)
        or is_tfvars(rel)
        or lower.endswith((".terraform.lock.hcl", ".pkr.hcl", "terragrunt.hcl"))
    ):
        return False
    return _TRIGGER.search(text) is not None


def _node_text(data: bytes, node: Syntax) -> str:
    return data[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _unescape_hcl_string(raw: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(raw):
        if raw[i] == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            out.append(_ESCAPES.get(nxt, raw[i : i + 2]))
            i += 2
        else:
            out.append(raw[i])
            i += 1
    return "".join(out)


def hcl_label(data: bytes, node: Syntax) -> str | None:
    """Extract a plain block label from an `identifier` or `string_lit` syntax node.

    Args:
        data: UTF-8 source bytes.
        node: Label syntax node.

    Returns:
        Plain label text, or `None` when interpolated.
    """
    if node.type == "identifier":
        return _node_text(data, node)
    raw = "".join(
        _node_text(data, child) for child in node.named_children if child.type == "template_literal"
    )
    if any(child.type == "template_interpolation" for child in node.named_children) or "${" in raw:
        return None
    return _unescape_hcl_string(raw)


def hcl_body_items(
    data: bytes, body: Syntax | None
) -> tuple[dict[str, Syntax], list[tuple[str, tuple[str | None, ...], Syntax, Syntax | None]]]:
    """Extract direct attributes and child blocks from an HCL `body` node.

    Args:
        data: UTF-8 source bytes.
        body: HCL `body` syntax node, or `None`.

    Returns:
        Tuple of `(attributes_by_name, blocks)` where each block is `(kind, labels, block_node, inner_body)`.
    """
    attributes: dict[str, Syntax] = {}
    blocks: list[tuple[str, tuple[str | None, ...], Syntax, Syntax | None]] = []
    if body is None:
        return attributes, blocks
    for child in body.named_children:
        if child.type == "attribute" and len(child.named_children) >= 2:
            name_node = child.named_children[0]
            attributes[_node_text(data, name_node)] = child.named_children[-1]
        elif child.type == "block" and child.named_children:
            children = child.named_children
            kind = _node_text(data, children[0])
            labels = tuple(
                hcl_label(data, item)
                for item in children[1:]
                if item.type in ("identifier", "string_lit", "quoted_template")
            )
            inner = next((item for item in children if item.type == "body"), None)
            blocks.append((kind, labels, child, inner))
    return attributes, blocks


def hcl_string(
    data: bytes,
    expr: Syntax | None,
    symbols: dict[str, str | None] | None = None,
) -> tuple[str | None, bool]:
    """Evaluate an HCL expression as a plain string or variable lookup.

    Args:
        data: UTF-8 source bytes.
        expr: HCL `expression` syntax node, or `None`.
        symbols: Optional `var.X` / `local.X` lookup table (`None` value means computed).

    Returns:
        Tuple `(value, is_present)`: `(str, True)` when plain, `(None, True)` when computed,
        or `(None, False)` when `expr` is `None`.
    """
    if expr is None:
        return None, False
    ref = _var_or_local_ref(data, expr)
    if ref is not None:
        if symbols is not None and ref in symbols and symbols[ref] is not None:
            return symbols[ref], True
        return None, True
    inner = expr.named_children[0] if expr.type == "expression" and expr.named_children else expr
    if inner.type == "literal_value" and inner.named_children:
        lit = inner.named_children[0]
        if lit.type == "string_lit":
            raw = "".join(
                _node_text(data, c) for c in lit.named_children if c.type == "template_literal"
            )
            return _unescape_hcl_string(raw), True
        if lit.type in ("numeric_lit", "bool_lit"):
            return _node_text(data, lit), True
    return None, True


def hcl_template_body(
    data: bytes,
    expr: Syntax | None,
    symbols: dict[str, str | None] | None = None,
) -> tuple[str | None, int, int]:
    """Extract a template body from an HCL `string_lit` or `heredoc_template` with line mapping.

    Args:
        data: UTF-8 source bytes.
        expr: HCL `expression` syntax node, or `None`.
        symbols: Optional `var.X` / `local.X` string lookup table.

    Returns:
        Tuple `(body_text_or_none, line_offset, fixed_line)`. Returns `(None, 0, 0)` when computed/absent.
    """
    if expr is None:
        return None, 0, 0
    inner = expr.named_children[0] if expr.type == "expression" and expr.named_children else expr
    if inner.type == "template_expr" and inner.named_children:
        tmpl = inner.named_children[0]
        if tmpl.type == "heredoc_template":
            ids = [c for c in tmpl.named_children if c.type == "heredoc_identifier"]
            starts = [c for c in tmpl.named_children if c.type == "heredoc_start"]
            nl = data.find(b"\n", ids[0].end_byte, ids[-1].start_byte)
            raw = data[nl + 1 : ids[-1].start_byte].decode("utf-8", "replace").removesuffix("\n")
            if starts and _node_text(data, starts[0]) == "<<-":
                raw = textwrap.dedent(raw)
            return raw, ids[0].start_point[0] + 1, 0
    plain, present = hcl_string(data, expr, symbols)
    if not present or plain is None:
        return None, 0, 0
    return plain, 0, expr.start_point[0] + 1


def hcl_bool(
    data: bytes,
    expr: Syntax | None,
    symbols: dict[str, str | None] | None = None,
) -> bool | None:
    """Evaluate an HCL expression as a boolean (`True`, `False`, or `None` when computed).

    Args:
        data: UTF-8 source bytes.
        expr: HCL `expression` syntax node.
        symbols: Optional `var.X` / `local.X` table.

    Returns:
        `True`, `False`, or `None` when not a static boolean.
    """
    val, present = hcl_string(data, expr, symbols)
    if not present:
        return False
    if val == "true":
        return True
    if val == "false":
        return False
    return None


def hcl_string_list(
    data: bytes,
    expr: Syntax | None,
    symbols: dict[str, str | None] | None = None,
) -> tuple[list[str], bool]:
    """Extract plain string items from an HCL tuple/list expression.

    Args:
        data: UTF-8 source bytes.
        expr: HCL `expression` syntax node, or `None`.
        symbols: Optional `var.X` / `local.X` table.

    Returns:
        Tuple `(plain_strings, had_computed_element)`.
    """
    if expr is None:
        return [], False
    inner = expr.named_children[0] if expr.type == "expression" and expr.named_children else expr
    if inner.type == "collection_value" and inner.named_children:
        coll = inner.named_children[0]
        if coll.type == "tuple":
            items: list[str] = []
            computed = False
            for elem in coll.named_children:
                if elem.type == "expression":
                    val, _ = hcl_string(data, elem, symbols)
                    if val is None or _INTERP.search(val):
                        computed = True
                    else:
                        items.append(val)
            return items, computed
    return [], True


def _var_or_local_ref(data: bytes, expr: Syntax) -> str | None:
    children = expr.named_children if expr.type == "expression" else [expr]
    if (
        len(children) == 2
        and children[0].type == "variable_expr"
        and children[1].type == "get_attr"
    ):
        head = _node_text(data, children[0])
        tail = _node_text(data, children[1]).lstrip(".")
        if head in ("var", "local") and tail:
            return f"{head}.{tail}"
    return None


def _delimiters(
    rel: str,
    data: bytes,
    attrs_map: dict[str, Syntax],
    facts: Facts,
) -> tuple[str, str] | None:
    left_expr, right_expr = attrs_map.get("left_delimiter"), attrs_map.get("right_delimiter")
    left, left_present = hcl_string(data, left_expr)
    right, right_present = hcl_string(data, right_expr)
    if (left_present and not left) or (right_present and not right):
        at = left_expr or right_expr
        line = at.start_point[0] + 1 if at is not None else 1
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                READER_CONFIG,
                "template delimiter is computed or empty",
                "left_delimiter / right_delimiter",
            )
        )
        return None
    return (left or "{{", right or "}}")


def read(rel: str, text: str, repository: str, facts: Facts) -> bool:
    """Parse a Vault Agent or Consul Template HCL file and record secret bindings into `facts`.

    Args:
        rel: Repository-relative POSIX file path.
        text: Raw HCL text.
        repository: Repository identifier.
        facts: Shared `Facts` accumulator.

    Returns:
        True when the file held Vault Agent / Consul Template template blocks (claiming template parsing).
    """
    data = text.encode("utf-8")
    root = Parser(_HCL).parse(data).root_node
    body = next((c for c in root.named_children if c.type == "body"), None)
    top_attrs, blocks = hcl_body_items(data, body)

    has_agent_block = any(
        kind in ("env_template", "auto_auth", "template_config")
        or (kind in ("vault", "exec") and not labels)
        or (
            kind == "template"
            and not labels
            and bool(set(hcl_body_items(data, inner)[0]) & _TEMPLATE_ATTRS)
        )
        for kind, labels, _, inner in blocks
    )
    if not has_agent_block and not (root.has_error and not top_attrs and _TRIGGER.search(text)):
        return False

    if root.has_error:
        facts.notes.add(
            Note(
                rel,
                "hcl-partly-parsed",
                "the HCL parser did not accept all of it; read where it recovered",
            )
        )

    server = ""
    vault_ns = ""
    has_supervisor = False
    for kind, labels, _, inner in blocks:
        if kind == "vault" and not labels:
            v_attrs, _ = hcl_body_items(data, inner)
            if "token" in v_attrs:
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        v_attrs["token"].start_point[0] + 1,
                        READER_CONFIG,
                        "an inline Vault token in configuration is not read",
                        "vault.token",
                    )
                )
            addr_expr = v_attrs.get("address")
            addr_val, addr_present = hcl_string(data, addr_expr)
            if addr_present:
                if addr_val and not _INTERP.search(addr_val) and _SERVER.fullmatch(addr_val):
                    server = addr_val
                else:
                    line = addr_expr.start_point[0] + 1 if addr_expr is not None else 1
                    facts.unresolved.add(
                        Unresolved(
                            rel,
                            line,
                            READER_CONFIG,
                            "the Vault server address is computed or not plain",
                            "vault.address",
                        )
                    )
            ns_expr = v_attrs.get("namespace")
            ns_val, ns_present = hcl_string(data, ns_expr)
            if ns_present:
                cleaned = (ns_val or "").strip("/")
                if (
                    ns_val is None
                    or _INTERP.search(cleaned)
                    or (cleaned and not _NAMESPACE.fullmatch(cleaned))
                ):
                    line = ns_expr.start_point[0] + 1 if ns_expr is not None else 1
                    facts.unresolved.add(
                        Unresolved(
                            rel,
                            line,
                            READER_CONFIG,
                            "the Vault namespace is computed or not plain",
                            "vault.namespace",
                        )
                    )
                else:
                    vault_ns = cleaned
        elif kind == "exec" and not labels:
            has_supervisor = True
            _read_exec_env(rel, repository, data, inner, facts)

    claimed = False
    for kind, labels, block_node, inner in blocks:
        line = block_node.start_point[0] + 1
        if kind == "template" and not labels:
            t_attrs, t_subblocks = hcl_body_items(data, inner)
            if (
                t_attrs
                and not (set(t_attrs) & _TEMPLATE_ATTRS)
                and not any(sk == "exec" for sk, _, _, _ in t_subblocks)
            ):
                continue
            claimed = True
            for sk, slabels, _, sinner in t_subblocks:
                if sk == "exec" and not slabels:
                    _read_exec_env(rel, repository, data, sinner, facts)
            delims = _delimiters(rel, data, t_attrs, facts)
            if delims is None:
                continue
            dest_expr = t_attrs.get("destination")
            dest_val, dest_present = hcl_string(data, dest_expr)
            plain_dest = (
                dest_val
                if dest_val and not _INTERP.search(dest_val) and _DEST.fullmatch(dest_val)
                else ""
            )
            if dest_present and not plain_dest:
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        dest_expr.start_point[0] + 1 if dest_expr is not None else line,
                        READER_CONFIG,
                        "the template destination path is computed or not plain",
                        "template.destination",
                    )
                )
            src_expr, contents_expr = t_attrs.get("source"), t_attrs.get("contents")
            if src_expr is not None and contents_expr is not None:
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        line,
                        READER_CONFIG,
                        "a template block sets both source and contents",
                        "template { source, contents }",
                    )
                )
                continue
            if contents_expr is not None:
                tmpl_text, line_offset, fixed_line = hcl_template_body(data, contents_expr)
                if tmpl_text is None:
                    facts.unresolved.add(
                        Unresolved(
                            rel,
                            contents_expr.start_point[0] + 1,
                            READER_CONFIG,
                            "template contents is computed",
                            "template.contents",
                        )
                    )
                    continue
                vault_template.read_block(
                    rel,
                    tmpl_text,
                    LineIndex(tmpl_text),
                    facts,
                    line_offset=line_offset,
                    fixed_line=fixed_line,
                    env_mode="line",
                    record_unbound_fields=True,
                    repository=repository,
                    edge_attrs=attrs(destination=plain_dest, namespace=vault_ns, server=server),
                    reader_binding=READER_TEMPLATE,
                    reader_whole=READER_TEMPLATE,
                    delimiters=delims,
                )
            elif src_expr is not None:
                src_val, _ = hcl_string(data, src_expr)
                src_line = src_expr.start_point[0] + 1
                if not src_val or _INTERP.search(src_val):
                    facts.unresolved.add(
                        Unresolved(
                            rel,
                            src_line,
                            READER_CONFIG,
                            "the template source path is computed or empty",
                            scrubbed(f"source = {src_val or '...'}"),
                        )
                    )
                    continue
                facts.template_links.append(
                    TemplateLink(
                        kind="vault-agent",
                        file=rel,
                        line=src_line,
                        repository=repository,
                        source=src_val,
                        destination=plain_dest,
                        server=server,
                        namespace=vault_ns,
                        policies="",
                        role="",
                        env_mode="line",
                        delimiters=delims,
                    )
                )
            else:
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        line,
                        READER_CONFIG,
                        "a template block states neither source nor contents",
                        "template {}",
                    )
                )
        elif kind == "env_template":
            claimed = True
            if len(labels) != 1 or labels[0] is None or not _ENV_NAME.fullmatch(labels[0]):
                shown_label = labels[0] if labels and labels[0] else "..."
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        line,
                        READER_ENV_TEMPLATE,
                        "env_template variable name is computed, missing, or invalid",
                        bounded(f"env_template {shown_label}"),
                    )
                )
                continue
            var_name = labels[0]
            e_attrs, _ = hcl_body_items(data, inner)
            delims = _delimiters(rel, data, e_attrs, facts)
            if delims is None:
                continue
            contents_expr = e_attrs.get("contents")
            tmpl_text, line_offset, fixed_line = hcl_template_body(data, contents_expr)
            if tmpl_text is None:
                at_line = contents_expr.start_point[0] + 1 if contents_expr is not None else line
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        at_line,
                        READER_ENV_TEMPLATE,
                        "env_template contents is missing or computed",
                        bounded(f"env_template {var_name}"),
                    )
                )
                continue
            vault_template.read_block(
                rel,
                tmpl_text,
                LineIndex(tmpl_text),
                facts,
                line_offset=line_offset,
                fixed_line=fixed_line,
                env_mode="forced",
                forced_env=var_name,
                repository=repository,
                edge_attrs=attrs(
                    exec="yes" if has_supervisor else "",
                    namespace=vault_ns,
                    server=server,
                ),
                reader_binding=READER_ENV_TEMPLATE,
                reader_whole=READER_ENV_TEMPLATE,
                delimiters=delims,
            )

    return claimed


def _read_exec_env(
    rel: str, repository: str, data: bytes, exec_body: Syntax | None, facts: Facts
) -> None:
    _, subblocks = hcl_body_items(data, exec_body)
    for kind, labels, _, inner in subblocks:
        if kind == "env" and not labels:
            env_attrs, _ = hcl_body_items(data, inner)
            custom_expr = env_attrs.get("custom")
            if custom_expr is None:
                continue
            entries, _ = hcl_string_list(data, custom_expr)
            line = custom_expr.start_point[0] + 1
            for entry in entries:
                name, eq, value = entry.partition("=")
                if not eq or not _ENV_NAME.fullmatch(name) or is_sops_ciphertext(value):
                    continue
                how = "handed-in" if _INTERP.search(value) else ("literal" if value else "empty")
                facts.places.add(
                    Place(
                        repository,
                        name,
                        how,
                        Evidence(rel, line, READER_EXEC_ENV, bounded(f"{name}=<{how}>")),
                        literal_shape(value) if how == "literal" else "",
                    )
                )


def _resolve_source_path(
    config_rel: str, repository: str, raw_source: str, tree_text: Callable[[str], str | None]
) -> tuple[str, str] | None:
    cleaned = raw_source.strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned or cleaned.startswith("/"):
        return None
    candidates: list[str] = []
    config_dir = posixpath.dirname(config_rel)
    for base in (config_dir, "" if repository == "." else repository, ""):
        joined = posixpath.normpath(posixpath.join(base, cleaned) if base else cleaned)
        if joined != "." and not joined.startswith("..") and joined not in candidates:
            candidates.append(joined)
    for candidate in candidates:
        found = tree_text(candidate)
        if found is not None:
            return candidate, found
    return None


def _drop_unscoped_template_edges(facts: Facts, target_rel: str) -> None:
    file_id = file_node(target_rel).id
    standalone_readers = {vault_template.READER_BINDING, vault_template.READER_TEMPLATE}
    for edge in [
        e for e in facts.edges if e.src == file_id and e.kind == "mentions" and not e.attrs
    ]:
        kept = {
            ev
            for ev in facts.edges[edge]
            if not (ev.file == target_rel and ev.reader in standalone_readers)
        }
        if kept:
            facts.edges[edge] = kept
        else:
            del facts.edges[edge]


def resolve_template_links(facts: Facts, tree_text: Callable[[str], str | None]) -> None:
    """Resolve cross-file `template { source = ... }` references from Vault Agent and Nomad.

    Args:
        facts: Shared `Facts` accumulator after worker chunks have merged.
        tree_text: Lookup returning UTF-8 text for a repository-tree relative path, or `None`.
    """
    if not facts.template_links:
        return
    resolved_items: list[tuple[TemplateLink, str, str]] = []
    claimed_targets: set[str] = set()
    for item in sorted(set(facts.template_links)):
        reader = READER_TEMPLATE if item.kind == "vault-agent" else "nomad.template"
        found = _resolve_source_path(item.file, item.repository, item.source, tree_text)
        if found is None:
            facts.unresolved.add(
                Unresolved(
                    item.file,
                    item.line,
                    reader,
                    "the template source file is not in the scanned tree",
                    bounded(f"source = {item.source}"),
                )
            )
            continue
        target_rel, target_text = found
        claimed_targets.add(target_rel)
        resolved_items.append((item, target_rel, target_text))

    for target_rel in sorted(claimed_targets):
        _drop_unscoped_template_edges(facts, target_rel)

    for item, target_rel, target_text in resolved_items:
        target_file = file_node(target_rel)
        if item.kind == "vault-agent":
            owner: Node = file_node(item.file)
            edge_meta = attrs(
                destination=item.destination,
                namespace=item.namespace,
                server=item.server,
            )
            facts.edge(
                Edge(facts.node(owner), facts.node(target_file), "renders", "", edge_meta),
                Evidence(
                    item.file,
                    item.line,
                    READER_TEMPLATE,
                    bounded(f"template source {item.source}"),
                ),
            )
            vault_template.read_block(
                target_rel,
                target_text,
                LineIndex(target_text),
                facts,
                source=target_file,
                env_mode=item.env_mode,
                record_unbound_fields=True,
                repository=item.repository,
                edge_attrs=edge_meta,
                reader_binding=READER_TEMPLATE,
                reader_whole=READER_TEMPLATE,
                delimiters=item.delimiters,
            )
        else:
            task_node = item.nomad_node or file_node(item.file)
            edge_meta = attrs(
                destination=item.destination,
                namespace=item.namespace,
                policies=item.policies,
                role=item.role,
            )
            facts.edge(
                Edge(facts.node(task_node), facts.node(target_file), "renders", "", edge_meta),
                Evidence(
                    item.file,
                    item.line,
                    "nomad.template",
                    bounded(f"template source {item.source}"),
                ),
            )
            vault_template.read_block(
                target_rel,
                target_text,
                LineIndex(target_text),
                facts,
                source=task_node,
                env_mode=item.env_mode,
                record_unbound_fields=True,
                allow_nomad_var=True,
                repository=item.repository,
                edge_attrs=edge_meta,
                reader_binding="nomad.template",
                reader_whole="nomad.template",
                delimiters=item.delimiters,
            )
