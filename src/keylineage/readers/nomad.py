"""HashiCorp Nomad jobspec reader (`.nomad`, `.nomad.hcl`).

Parses `job` -> `group` -> `task` hierarchies, `vault {}` stanzas (`policies`, `namespace`, `role`),
`env {}` stanzas, and `template {}` stanzas (`data`, `source`, `destination`, `env = true`),
associating secret bindings directly with their `nomad-task` workload node rather than only a flat
file mention. Preserves zero-custody: plain `env {}` values record only transient `literal_shape`
metadata, and dynamic/interpolated expressions become `Unresolved`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from tree_sitter import Node as Syntax
from tree_sitter import Parser

from ..lines import LineIndex
from ..model import (
    Evidence,
    Facts,
    Note,
    Place,
    TemplateLink,
    Unresolved,
    attrs,
    bounded,
    is_sops_ciphertext,
    literal_shape,
    nomad_task,
    scrubbed,
)
from . import vault_template
from .python import _ENV_NAME
from .vault_agent import (
    _DEST,
    _HCL,
    _INTERP,
    _NAMESPACE,
    hcl_body_items,
    hcl_bool,
    hcl_string,
    hcl_string_list,
    hcl_template_body,
)

READER_TEMPLATE = "nomad.template"
READER_JOB = "nomad.jobspec"
READER_ENV = "nomad.env"

_NOMAD_IDENT = re.compile(r"[A-Za-z0-9._-]{1,128}")
_ROLE = re.compile(r"[A-Za-z0-9._@-]{1,128}")


@dataclass(frozen=True)
class _VaultScope:
    namespace: str = ""
    policies: tuple[str, ...] = ()
    role: str = ""

    @property
    def policies_csv(self) -> str:
        return ",".join(self.policies)


def _collect_symbols(
    data: bytes,
    blocks: list[tuple[str, tuple[str | None, ...], Syntax, Syntax | None]],
) -> dict[str, str | None]:
    symbols: dict[str, str | None] = {}
    local_bodies: list[Syntax | None] = []
    for kind, labels, _, inner in blocks:
        if kind == "variable" and len(labels) == 1 and labels[0]:
            v_attrs, _ = hcl_body_items(data, inner)
            if "default" in v_attrs:
                val, _ = hcl_string(data, v_attrs["default"])
                symbols[f"var.{labels[0]}"] = val
            else:
                symbols[f"var.{labels[0]}"] = None
        elif kind == "locals" and not labels:
            local_bodies.append(inner)
    for _ in range(2):
        for inner in local_bodies:
            l_attrs, _ = hcl_body_items(data, inner)
            for name, expr in l_attrs.items():
                val, _ = hcl_string(data, expr, symbols)
                symbols[f"local.{name}"] = val
    return symbols


def _merge_vault_scope(
    rel: str,
    data: bytes,
    blocks: list[tuple[str, tuple[str | None, ...], Syntax, Syntax | None]],
    parent: _VaultScope,
    symbols: dict[str, str | None],
    facts: Facts,
) -> _VaultScope:
    scope = parent
    for kind, labels, _, inner in blocks:
        if kind != "vault" or labels:
            continue
        v_attrs, _ = hcl_body_items(data, inner)
        ns = scope.namespace
        if "namespace" in v_attrs:
            ns_expr = v_attrs["namespace"]
            ns_val, _ = hcl_string(data, ns_expr, symbols)
            cleaned = (ns_val or "").strip("/")
            if (
                ns_val is None
                or _INTERP.search(cleaned)
                or (cleaned and not _NAMESPACE.fullmatch(cleaned))
            ):
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        ns_expr.start_point[0] + 1,
                        READER_JOB,
                        "the Vault namespace is computed or not plain",
                        "vault.namespace",
                    )
                )
                ns = ""
            else:
                ns = cleaned
        policies = scope.policies
        if "policies" in v_attrs:
            pol_expr = v_attrs["policies"]
            pol_list, computed = hcl_string_list(data, pol_expr, symbols)
            if computed or not all(_NOMAD_IDENT.fullmatch(p) for p in pol_list):
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        pol_expr.start_point[0] + 1,
                        READER_JOB,
                        "vault policies list contains computed or non-plain names",
                        "vault.policies",
                    )
                )
            policies = tuple(sorted({p for p in pol_list if _NOMAD_IDENT.fullmatch(p)}))
        role = scope.role
        if "role" in v_attrs:
            r_expr = v_attrs["role"]
            r_val, _ = hcl_string(data, r_expr, symbols)
            if r_val is None or _INTERP.search(r_val) or (r_val and not _ROLE.fullmatch(r_val)):
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        r_expr.start_point[0] + 1,
                        READER_JOB,
                        "vault role is computed or not plain",
                        "vault.role",
                    )
                )
                role = ""
            else:
                role = r_val or ""
        scope = _VaultScope(namespace=ns, policies=policies, role=role)
    return scope


def _read_env_blocks(
    rel: str,
    repository: str,
    data: bytes,
    blocks: list[tuple[str, tuple[str | None, ...], Syntax, Syntax | None]],
    symbols: dict[str, str | None],
    facts: Facts,
) -> None:
    for kind, labels, _, inner in blocks:
        if kind != "env" or labels:
            continue
        e_attrs, _ = hcl_body_items(data, inner)
        for name, expr in e_attrs.items():
            if not _ENV_NAME.fullmatch(name):
                continue
            val, _ = hcl_string(data, expr, symbols)
            line = expr.start_point[0] + 1
            if val is None:
                how, shape = "handed-in", ""
            elif is_sops_ciphertext(val):
                continue
            elif _INTERP.search(val):
                how, shape = "handed-in", ""
            elif val:
                how, shape = "literal", literal_shape(val)
            else:
                how, shape = "empty", ""
            facts.places.add(
                Place(
                    repository,
                    name,
                    how,
                    Evidence(rel, line, READER_ENV, bounded(f"{name}=<{how}>")),
                    shape,
                )
            )


def _delimiters(
    rel: str,
    data: bytes,
    t_attrs: dict[str, Syntax],
    symbols: dict[str, str | None],
    facts: Facts,
) -> tuple[str, str] | None:
    left_expr, right_expr = t_attrs.get("left_delimiter"), t_attrs.get("right_delimiter")
    left, left_present = hcl_string(data, left_expr, symbols)
    right, right_present = hcl_string(data, right_expr, symbols)
    if (left_present and not left) or (right_present and not right):
        at = left_expr or right_expr
        line = at.start_point[0] + 1 if at is not None else 1
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                READER_TEMPLATE,
                "template delimiter is computed or empty",
                "left_delimiter / right_delimiter",
            )
        )
        return None
    return (left or "{{", right or "}}")


def _read_task(
    rel: str,
    repository: str,
    data: bytes,
    job_name: str,
    job_ns: str,
    group_name: str,
    labels: tuple[str | None, ...],
    task_syntax: Syntax,
    inner: Syntax | None,
    parent_vault: _VaultScope,
    symbols: dict[str, str | None],
    facts: Facts,
) -> None:
    line = task_syntax.start_point[0] + 1
    if len(labels) != 1 or not labels[0] or not _NOMAD_IDENT.fullmatch(labels[0]):
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                READER_JOB,
                "task name is computed, missing, or not plain",
                bounded(f"task {labels[0] if labels and labels[0] else '...'}"),
            )
        )
        return
    task_name = labels[0]
    _, subblocks = hcl_body_items(data, inner)
    vault_scope = _merge_vault_scope(rel, data, subblocks, parent_vault, symbols, facts)
    _read_env_blocks(rel, repository, data, subblocks, symbols, facts)
    task_node = nomad_task(
        repository,
        job_name,
        group_name,
        task_name,
        job_ns,
        vault_namespace=vault_scope.namespace,
        vault_policies=vault_scope.policies_csv,
        vault_role=vault_scope.role,
    )

    for kind, t_labels, t_syntax, t_inner in subblocks:
        if kind != "template" or t_labels:
            continue
        t_line = t_syntax.start_point[0] + 1
        t_attrs, _ = hcl_body_items(data, t_inner)
        delims = _delimiters(rel, data, t_attrs, symbols, facts)
        if delims is None:
            continue
        env_flag = hcl_bool(data, t_attrs.get("env"), symbols)
        if env_flag is None:
            env_expr = t_attrs["env"]
            facts.unresolved.add(
                Unresolved(
                    rel,
                    env_expr.start_point[0] + 1,
                    READER_TEMPLATE,
                    "template env attribute is computed",
                    "template.env",
                )
            )
            continue
        env_mode = "line" if env_flag else "none"
        dest_expr = t_attrs.get("destination")
        dest_val, dest_present = hcl_string(data, dest_expr, symbols)
        plain_dest = (
            dest_val
            if dest_val and not _INTERP.search(dest_val) and _DEST.fullmatch(dest_val)
            else ""
        )
        if dest_present and not plain_dest:
            facts.unresolved.add(
                Unresolved(
                    rel,
                    dest_expr.start_point[0] + 1 if dest_expr is not None else t_line,
                    READER_TEMPLATE,
                    "the template destination path is computed or not plain",
                    "template.destination",
                )
            )
        data_expr = t_attrs.get("data") or t_attrs.get("embedded_tmpl") or t_attrs.get("contents")
        src_expr = t_attrs.get("source")
        if data_expr is not None and src_expr is not None:
            facts.unresolved.add(
                Unresolved(
                    rel,
                    t_line,
                    READER_TEMPLATE,
                    "a template block sets both source and data",
                    "template { source, data }",
                )
            )
            continue
        if data_expr is not None:
            tmpl_text, line_offset, fixed_line = hcl_template_body(data, data_expr, symbols)
            if tmpl_text is None:
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        data_expr.start_point[0] + 1,
                        READER_TEMPLATE,
                        "template data is computed",
                        "template.data",
                    )
                )
                continue
            vault_template.read_block(
                rel,
                tmpl_text,
                LineIndex(tmpl_text),
                facts,
                source=task_node,
                line_offset=line_offset,
                fixed_line=fixed_line,
                env_mode=env_mode,
                record_unbound_fields=True,
                allow_nomad_var=True,
                repository=repository,
                edge_attrs=attrs(
                    destination=plain_dest,
                    namespace=vault_scope.namespace,
                    policies=vault_scope.policies_csv,
                    role=vault_scope.role,
                ),
                reader_binding=READER_TEMPLATE,
                reader_whole=READER_TEMPLATE,
                delimiters=delims,
            )
        elif src_expr is not None:
            src_val, _ = hcl_string(data, src_expr, symbols)
            src_line = src_expr.start_point[0] + 1
            if not src_val or _INTERP.search(src_val):
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        src_line,
                        READER_TEMPLATE,
                        "the template source path is computed or empty",
                        scrubbed(f"source = {src_val or '...'}"),
                    )
                )
                continue
            facts.template_links.append(
                TemplateLink(
                    kind="nomad",
                    file=rel,
                    line=src_line,
                    repository=repository,
                    source=src_val,
                    destination=plain_dest,
                    server="",
                    namespace=vault_scope.namespace,
                    policies=vault_scope.policies_csv,
                    role=vault_scope.role,
                    env_mode=env_mode,
                    delimiters=delims,
                    nomad_node=task_node,
                )
            )
        else:
            facts.unresolved.add(
                Unresolved(
                    rel,
                    t_line,
                    READER_TEMPLATE,
                    "a template block states neither source nor data",
                    "template {}",
                )
            )


def read(rel: str, text: str, repository: str, facts: Facts) -> None:
    """Parse a HashiCorp Nomad jobspec (`.nomad` / `.nomad.hcl`) into `facts`.

    Args:
        rel: Repository-relative POSIX file path.
        text: Raw jobspec HCL text.
        repository: Repository identifier.
        facts: Shared `Facts` accumulator.
    """
    data = text.encode("utf-8")
    root = Parser(_HCL).parse(data).root_node
    if root.has_error:
        facts.notes.add(
            Note(
                rel,
                "hcl-partly-parsed",
                "the HCL parser did not accept all of it; read where it recovered",
            )
        )
    body = next((c for c in root.named_children if c.type == "body"), None)
    _, blocks = hcl_body_items(data, body)
    symbols = _collect_symbols(data, blocks)

    for kind, labels, job_syntax, job_inner in blocks:
        if kind != "job":
            continue
        j_line = job_syntax.start_point[0] + 1
        if len(labels) != 1 or not labels[0] or not _NOMAD_IDENT.fullmatch(labels[0]):
            facts.unresolved.add(
                Unresolved(
                    rel,
                    j_line,
                    READER_JOB,
                    "job name is computed, missing, or not plain",
                    bounded(f"job {labels[0] if labels and labels[0] else '...'}"),
                )
            )
            continue
        job_name = labels[0]
        j_attrs, j_blocks = hcl_body_items(data, job_inner)
        job_ns = ""
        if "namespace" in j_attrs:
            ns_expr = j_attrs["namespace"]
            ns_val, _ = hcl_string(data, ns_expr, symbols)
            if (
                ns_val is None
                or _INTERP.search(ns_val)
                or (ns_val and not _NOMAD_IDENT.fullmatch(ns_val))
            ):
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        ns_expr.start_point[0] + 1,
                        READER_JOB,
                        "job namespace is computed or not plain",
                        "job.namespace",
                    )
                )
            else:
                job_ns = ns_val or ""
        job_vault = _merge_vault_scope(rel, data, j_blocks, _VaultScope(), symbols, facts)
        for sub_kind, sub_labels, sub_syntax, sub_inner in j_blocks:
            if sub_kind == "group":
                g_line = sub_syntax.start_point[0] + 1
                if (
                    len(sub_labels) != 1
                    or not sub_labels[0]
                    or not _NOMAD_IDENT.fullmatch(sub_labels[0])
                ):
                    facts.unresolved.add(
                        Unresolved(
                            rel,
                            g_line,
                            READER_JOB,
                            "group name is computed, missing, or not plain",
                            bounded(
                                f"group {sub_labels[0] if sub_labels and sub_labels[0] else '...'}"
                            ),
                        )
                    )
                    continue
                group_name = sub_labels[0]
                _, g_blocks = hcl_body_items(data, sub_inner)
                group_vault = _merge_vault_scope(rel, data, g_blocks, job_vault, symbols, facts)
                _read_env_blocks(rel, repository, data, g_blocks, symbols, facts)
                for t_kind, t_labels, t_syntax, t_inner in g_blocks:
                    if t_kind == "task":
                        _read_task(
                            rel,
                            repository,
                            data,
                            job_name,
                            job_ns,
                            group_name,
                            t_labels,
                            t_syntax,
                            t_inner,
                            group_vault,
                            symbols,
                            facts,
                        )
            elif sub_kind == "task":
                _read_task(
                    rel,
                    repository,
                    data,
                    job_name,
                    job_ns,
                    "_",
                    sub_labels,
                    sub_syntax,
                    sub_inner,
                    job_vault,
                    symbols,
                    facts,
                )
