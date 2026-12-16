"""Evaluate every `env` node in a `keylineage` graph against a `naming.toml` policy.

Nothing is guessed: `provider` comes only from proven `sent-to` edges (or explicit `naming.toml`
overrides), `workspace`/`instance` comes only from a single proven host/probe binding listed in
`[naming.instances.<provider>]`, and `project` defaults only from explicit `[naming.projects]`.
Already-compliant names are recognized deterministically without requiring a `[naming.keys]` entry.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from ..model import CONFIG_SHAPES, MARKER_KEY, bounded, says_key
from ..providers import vendor_product_key
from ..readers.python import KEY_HEADERS
from ..readers.shell import SHELL_OWN
from ..walk import (
    Root,
    is_go,
    is_java,
    is_javascript,
    is_python,
    is_rust,
    is_shell,
    read_text,
    repository_of,
    walk,
    walk_roots,
)
from .policy import (
    _CAMEL_A,
    _CAMEL_B,
    _NON_ALNUM,
    MAX_NAME_LENGTH,
    KeyRule,
    Policy,
    PolicyError,
    Schema,
    assemble,
    default_policy,
    load_policy_bytes,
    normalize_segment,
    provider_id_for_segment,
    provider_segment,
    schema_for,
)

DERIVED_POLICY_HEADER = "# derived from default naming policy\n"

_IN_WORKSPACE = re.compile(r"databricks:\[([^\]]+)\]")
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

STATUS_ORDER = (
    "rename",
    "wrong-provider",
    "collision",
    "blocked",
    "needs-metadata",
    "ambiguous-provider",
    "missing-provider",
    "not-proven",
    "compliant",
)

# Where a name's value is kept, when a name is bound to one: a store, or a Kubernetes Secret. A binding proves a secret.
SECRET_STORES = frozenset(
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
        "k8s-secret",
        "sops",
    }
)


def collect_repo_words(
    root: str | Sequence[Root], exclude: Sequence[str] = ()
) -> dict[str, set[str]]:
    """Collect casefolded identifier words from source files per repository (matching `scan.py`).

    Args:
        root: The tree to read, or several roots read as one tree, each under its `as`, as `scan`
            reads a workspace's (`walk.Root`): the words are named as the graph names repositories.
        exclude: Path globs to leave out.

    Returns:
        The casefolded identifier words of each repository's source files.
    """
    if isinstance(root, str):
        files, _, repositories = walk(root, exclude)
        places = {rel: (root, rel) for rel in files}
    else:
        files, _, repositories, where = walk_roots(list(root), exclude)
        places = where
    words: dict[str, set[str]] = {}
    for rel in files:
        if not (
            is_python(rel)
            or is_javascript(rel)
            or is_rust(rel)
            or is_go(rel)
            or is_java(rel)
            or is_shell(rel)
        ):
            continue
        base, inner = places[rel]
        text = read_text(base, rel, inner)
        if not isinstance(text, str):
            continue
        repo = repository_of(rel, repositories)
        words.setdefault(repo, set()).update(word.casefold() for word in _WORD.findall(text))
    return words


def _is_reserved(name: str) -> bool:
    upper = name.upper()
    return upper in SHELL_OWN or upper.startswith("GITHUB_")


def _closures(document: dict[str, Any]) -> dict[str, frozenset[str]]:
    """Connected components of repositories linked by `stated.deploys`."""
    repos = {str(r) for r in document.get("repositories", [])}
    for node in document.get("nodes", []):
        repo = str((node.get("attrs") or {}).get("repository", ""))
        if repo:
            repos.add(repo)
    neighbors: dict[str, set[str]] = {repo: {repo} for repo in repos}
    ordered_repos = sorted(repos, key=len, reverse=True)

    def _repo_of_dir(directory: str) -> str:
        for repo in ordered_repos:
            if repo != "." and (directory == repo or directory.startswith(f"{repo}/")):
                return repo
        return "." if "." in repos else ""

    pairs = [
        (str(pair.get("directory", "")), str(pair.get("code", "")))
        for pair in (document.get("stated") or {}).get("deploys", [])
        if isinstance(pair, dict)
    ]
    # The repositories a statement of their own covers whole: the top of the tree (`.`) says nothing of these (`serves`).
    own = {
        repo
        for repo in repos
        for directory, _ in pairs
        if repo != "." and (repo == directory or repo.startswith(f"{directory}/"))
    }
    for directory, dst_repo in pairs:
        for src_repo in sorted(repos - own) if directory == "." else [_repo_of_dir(directory)]:
            if src_repo in neighbors and dst_repo in neighbors:
                neighbors[src_repo].add(dst_repo)
                neighbors[dst_repo].add(src_repo)

    result: dict[str, frozenset[str]] = {}
    for repo in sorted(repos):
        if repo in result:
            continue
        seen = {repo}
        stack = [repo]
        while stack:
            for nxt in neighbors[stack.pop()] - seen:
                seen.add(nxt)
                stack.append(nxt)
        frozen = frozenset(seen)
        for member in frozen:
            result[member] = frozen
    return result


def _graph_index(
    document: dict[str, Any],
) -> tuple[
    dict[str, dict[str, Any]],
    dict[str, set[str]],
    dict[str, set[str]],
    dict[str, set[str]],
    dict[tuple[str, str], set[str]],
]:
    """Build lookups for nodes, proven `sent-to` providers per env node, proven hosts per env node, existing names per repo, and bound-only bindings."""
    nodes = {
        str(node["id"]): node
        for node in document.get("nodes", [])
        if isinstance(node, dict) and "id" in node
    }
    edges = [edge for edge in document.get("edges", []) if isinstance(edge, dict)]

    on_provider = {
        str(edge.get("src", "")): str(edge["dst"]).removeprefix("provider:")
        for edge in edges
        if edge.get("kind") == "on" and str(edge.get("dst", "")).startswith("provider:")
    }

    sent_providers: dict[str, set[str]] = {}
    env_hosts: dict[str, set[str]] = {}
    bound_targets: dict[str, set[str]] = {}
    in_scope: dict[str, set[str]] = {}
    binding_edges: dict[tuple[str, str], set[str]] = {}

    repos = sorted({str(r) for r in document.get("repositories", [])}, key=len, reverse=True)

    def _repo_of_node(node_id: str) -> str:
        node = nodes.get(node_id) or {}
        attrs = node.get("attrs") or {}
        if attrs.get("repository"):
            return str(attrs["repository"])
        unit = str(attrs.get("unit") or attrs.get("path") or "")
        for r in repos:
            if r != "." and (unit == r or unit.startswith(f"{r}/")):
                return r
        return "." if "." in repos else (repos[0] if repos else ".")

    for edge in edges:
        kind = edge.get("kind")
        src = str(edge.get("src", ""))
        dst = str(edge.get("dst", ""))
        if kind == "sent-to":
            if dst.startswith("provider:"):
                sent_providers.setdefault(src, set()).add(dst.removeprefix("provider:"))
            elif dst in on_provider:
                sent_providers.setdefault(src, set()).add(on_provider[dst])
            host = str(((nodes.get(dst) or {}).get("attrs") or {}).get("host", ""))
            if host:
                env_hosts.setdefault(src, set()).add(host)
        elif kind == "bound-to":
            bound_targets.setdefault(src, set()).add(dst)
        elif kind == "in-scope":
            in_scope.setdefault(src, set()).add(dst)
        elif kind in ("env", "mentions", "sets") and edge.get("name"):
            binding_edges.setdefault((_repo_of_node(src), str(edge["name"])), set()).add(dst)

    for env_id, targets in bound_targets.items():
        for target in targets:
            match = _IN_WORKSPACE.match(target)
            if match:
                env_hosts.setdefault(env_id, set()).add(match[1])
            for scope_id in in_scope.get(target, ()):
                scope_attrs = (nodes.get(scope_id) or {}).get("attrs") or {}
                env_hosts.setdefault(env_id, set()).update(
                    v for k in ("host", "workspace") if (v := str(scope_attrs.get(k, "")))
                )

    # Map each store/k8s-secret target to the proven providers of env nodes bound to it
    providers_by_target: dict[str, set[str]] = {}
    for env_id, targets in bound_targets.items():
        for target in targets:
            providers_by_target.setdefault(target, set()).update(sent_providers.get(env_id, set()))
    for env_id, targets in bound_targets.items():
        if env_id not in sent_providers:
            inherited = {p for target in targets for p in providers_by_target.get(target, ())}
            if inherited:
                sent_providers[env_id] = inherited

    existing_by_repo: dict[str, set[str]] = {}
    for node in nodes.values():
        attrs = node.get("attrs") or {}
        if (
            node.get("kind") in ("env", "shell-env", "github-actions-secret")
            and attrs.get("repository")
            and attrs.get("name")
        ):
            existing_by_repo.setdefault(str(attrs["repository"]), set()).add(str(attrs["name"]))
    for repo, name in binding_edges:
        existing_by_repo.setdefault(repo, set()).add(name)

    # Also collect inherited providers/hosts for bound-only `(repo, name)` pairs via shared store/k8s-secret targets
    for (repo, name), targets in binding_edges.items():
        syn_id = f"env:{repo}:{name}"
        inherited = {p for target in targets for p in providers_by_target.get(target, ())}
        for target in targets:
            if match := _IN_WORKSPACE.match(target):
                env_hosts.setdefault(syn_id, set()).add(match[1])
        if inherited:
            sent_providers.setdefault(syn_id, set()).update(inherited)

    return nodes, sent_providers, env_hosts, existing_by_repo, binding_edges


def _credential(edge: dict[str, Any]) -> bool:
    """Return whether a `sent-to` edge sends its value to a credential sink.

    Code readers emit `sent-to` only for credential sinks; MCP server entries count
    only when passing through a known auth header.
    """
    through = str((edge.get("attrs") or {}).get("through", ""))
    if not through.startswith("mcp "):
        return True
    field, _, item = through[len("mcp ") :].partition(" ")
    return field == "headers" and item.lower() in KEY_HEADERS


def secret_proof(document: dict[str, Any]) -> tuple[dict[str, str], set[str]]:
    """Classify each env node by secret proof and configuration-only literal shape.

    Returns `(proof_by_node, config_shaped_nodes)` where proof is `'bound'` or
    `'sent'` and literal shapes come from reader metadata rather than raw values.

    Args:
        document: A graph document.

    Returns:
        Each env node's proof, `bound` or `sent`, and the nodes whose literal values are configuration-shaped.
    """
    kinds = {
        str(node.get("id", "")): node.get("kind")
        for node in document.get("nodes", [])
        if isinstance(node, dict) and (node.get("attrs") or {}).get("non_secret") != "yes"
    }
    proof: dict[str, str] = {}
    shapes: dict[str, set[str]] = {}
    for edge in document.get("edges", []):
        if not isinstance(edge, dict):
            continue
        kind, src, dst = edge.get("kind"), str(edge.get("src", "")), str(edge.get("dst", ""))
        if kind == "bound-to" and src in kinds and kinds.get(dst) in SECRET_STORES:
            proof[src] = "bound"
        elif kind == "sent-to" and _credential(edge) and proof.get(src) != "bound":
            proof[src] = "sent"
        elif kind == "set-in" and (edge.get("attrs") or {}).get("how") == "literal":
            shapes.setdefault(src, set()).add(str((edge.get("attrs") or {}).get("shape", "")))
    configuration = {node for node, found in shapes.items() if found <= CONFIG_SHAPES}
    return proof, configuration


def _parse_compliant(
    policy: Policy, name: str, proven_provider: str
) -> tuple[str, Schema, dict[str, str]] | None:
    """Return `(claimed_provider, schema, segments)` if `name` is syntactically compliant with `policy`."""
    parts = name.split(policy.separator)
    if len(parts) < 2 or any(not part for part in parts):
        return None
    for part in parts:
        try:
            if normalize_segment(part) != part:
                return None
        except PolicyError:
            return None
    leading = parts[0]
    claimed = provider_id_for_segment(policy, leading)
    if claimed is None and proven_provider and provider_segment(policy, proven_provider) == leading:
        claimed = proven_provider
    if claimed is None:
        return None
    schema = schema_for(policy, claimed)
    max_parts = len(schema.segments) + len(schema.optional)
    if policy.separator == "__":
        if not (len(schema.segments) <= len(parts) <= max_parts):
            return None
        fields = (*schema.segments, *schema.optional)
        parsed = {fields[i]: parts[i] for i in range(len(parts))}
        return claimed, schema, parsed
    if len(parts) < len(schema.segments):
        return None
    parsed = {"provider": parts[0]}
    return claimed, schema, parsed


def _infer_instance(policy: Policy, provider: str, hosts: set[str]) -> str:
    """Return a single canonical instance/workspace alias if proven hosts map unambiguously."""
    mapping = policy.instance_map(provider)
    if not mapping or not hosts:
        return ""
    matched = {mapping[host.casefold()] for host in hosts if host.casefold() in mapping}
    return next(iter(matched)) if len(matched) == 1 else ""


def evaluate(
    document: dict[str, Any],
    policy: Policy,
    repository: str = "",
    extra_words: Mapping[str, set[str]] | None = None,
    allow_existing_targets: bool = False,
    include_bound_only: bool = False,
    all_names: bool = False,
) -> dict[str, Any]:
    """Classify each `env` node that holds a secret against `policy`, and detect cross-closure collisions.

    A name is checked when the graph proves it holds a secret (a store binds it, or it is sent where a credential goes),
    or `naming.toml` lists it in `[naming.keys]`. A name that only says it holds a key is `not-proven`, and no rename is
    planned for it. Any other name is not checked, and is counted; `all_names` checks every name, as before.

    Args:
        document: A graph document.
        policy: The naming policy, from `naming.toml`.
        repository: Only this repository; empty for all.
        extra_words: Identifier words of each repository beyond the graph's own, for collision checks; None for none.
        allow_existing_targets: Whether a target name that already exists is accepted, as in a retire, or a code-only introduce.
        include_bound_only: Whether names that are bound to a store and never read are checked too.
        all_names: Whether every name is checked, not only those proven to hold a secret.

    Returns:
        The report: each checked name with its status, the names not checked, and the collisions found.
    """
    nodes, sent_providers, env_hosts, existing_by_repo, binding_edges = _graph_index(document)
    proof, configuration = secret_proof(document)
    not_checked: list[dict[str, Any]] = []
    closures = _closures(document)
    projects = policy.project_map()
    word_map = extra_words or {}

    env_nodes = [node for node in nodes.values() if node.get("kind") == "env"]
    if include_bound_only:
        seen_pairs = {
            (
                str((n.get("attrs") or {}).get("repository", "")),
                str((n.get("attrs") or {}).get("name", "")),
            )
            for n in env_nodes
        }
        # A name a repository of the closure reads is that variable already: one read in `app` and
        # bound in `deploy` (`--deploys`) is one variable, not a second one bound only.
        read_in = {
            (closure, name)
            for repo, name in seen_pairs
            for closure in [closures.get(repo, frozenset({repo}))]
        }
        for repo, name in sorted(binding_edges):
            if (repo, name) not in seen_pairs and (
                closures.get(repo, frozenset({repo})),
                name,
            ) not in read_in:
                env_nodes.append(
                    {
                        "id": f"env:{repo}:{name}",
                        "kind": "env",
                        "attrs": {"repository": repo, "name": name},
                    }
                )
                proof.setdefault(
                    f"env:{repo}:{name}", "bound"
                )  # it is here only because a binding names it
    env_nodes.sort(
        key=lambda n: (
            str((n.get("attrs") or {}).get("repository", "")),
            str((n.get("attrs") or {}).get("name", "")),
        )
    )

    items: list[dict[str, Any]] = []
    for node in env_nodes:
        node_id = str(node["id"])
        attrs = node.get("attrs") or {}
        repo = str(attrs.get("repository", ""))
        name = str(attrs.get("name", ""))
        rule = policy.key_rule(repo, name)
        proven = sorted(sent_providers.get(node_id, ()))
        unique_proven = proven[0] if len(proven) == 1 else ""
        explicit_provider = rule.provider if rule and rule.provider else ""

        # Step 0: only a secret is checked. A name that says it holds a key, with nothing to prove it, is said so.
        if not all_names and rule is None and name.upper() in policy.non_secrets:
            not_checked.append(
                {
                    "node": node_id,
                    "repository": repo,
                    "name": name,
                    "why": "listed as non-secret configuration in naming.toml",
                }
            )
            continue
        if not all_names and node_id not in proof and rule is None:
            if _parse_compliant(policy, name, "") is not None:
                pass  # it already follows the policy: compliant, whatever it holds
            elif says_key(name) and node_id not in configuration:
                product = vendor_product_key(name)
                why_unproven = (
                    f"default key name for {product.provider}, and nothing proves it is used as a secret here: no store binds it, and it is sent where no credential goes; list it in [naming.keys] to name it"
                    if product is not None
                    else "the name says it holds a key, and nothing proves it: no store binds it, and it is sent where no credential goes; list it in [naming.keys] to name it"
                )
                items.append(
                    _item(
                        node_id,
                        repo,
                        name,
                        "not-proven",
                        "",
                        "",
                        {},
                        [],
                        why_unproven,
                    )
                )
                continue
            else:
                why = (
                    "every value written for it is configuration (a number, a yes or no, an email address, a duration, a log level, a region, a domain, an origin)"
                    if node_id in configuration
                    else "no store binds it, it is sent where no credential goes, and its name does not say it holds a key"
                )
                not_checked.append({"node": node_id, "repository": repo, "name": name, "why": why})
                continue

        parsed = _parse_compliant(policy, name, unique_proven)
        if parsed is not None:
            claimed_provider, _claimed_schema, claimed_segments = parsed
            if (
                not explicit_provider
                and unique_proven
                and provider_segment(policy, unique_proven)
                != provider_segment(policy, claimed_provider)
            ):
                target, segments, missing = _compute_target(
                    policy, unique_proven, repo, projects, env_hosts.get(node_id, set()), rule
                )
                items.append(
                    _item(
                        node_id,
                        repo,
                        name,
                        "wrong-provider",
                        unique_proven,
                        target,
                        segments,
                        missing,
                        f"name starts with {provider_segment(policy, claimed_provider)} but sent-to proves {unique_proven}",
                    )
                )
                continue
            # Without an explicit key rule overriding it, an already schema-valid name stays compliant.
            if rule is None:
                items.append(
                    _item(
                        node_id,
                        repo,
                        name,
                        "compliant",
                        unique_proven or claimed_provider,
                        name,
                        claimed_segments,
                        [],
                        "conforms to schema",
                    )
                )
                continue

        # Explicit policy rules take precedence over inferred `sent-to` providers,
        # which in turn take precedence over reviewed vendor-catalog defaults.
        provider_source = ""
        if explicit_provider:
            active_provider = explicit_provider
        elif len(proven) > 1:
            items.append(
                _item(
                    node_id,
                    repo,
                    name,
                    "ambiguous-provider",
                    "",
                    "",
                    {},
                    [],
                    f"sent-to proves multiple providers ({', '.join(proven)}); set provider in naming.toml",
                )
            )
            continue
        elif unique_proven:
            active_provider = unique_proven
        elif (node_id in proof or rule is not None) and (
            catalog_entry := vendor_product_key(name)
        ) is not None:
            # Only resolve via catalog when the policy recognizes the provider segment (ensuring `naming apply`
            # remains idempotent once renamed without a `sent-to` edge).
            if (
                provider_id_for_segment(policy, provider_segment(policy, catalog_entry.provider))
                is not None
            ):
                active_provider = catalog_entry.provider
                provider_source = "catalog"
            else:
                items.append(
                    _item(
                        node_id,
                        repo,
                        name,
                        "missing-provider",
                        "",
                        "",
                        {},
                        [],
                        f"default key name for {catalog_entry.provider} (catalog), but {catalog_entry.provider} is not declared in [naming.providers] and no sent-to proves it; declare it in [naming.providers] or set provider in naming.toml",
                    )
                )
                continue
        else:
            items.append(
                _item(
                    node_id,
                    repo,
                    name,
                    "missing-provider",
                    "",
                    "",
                    {},
                    [],
                    "no sent-to provider proven and no provider in naming.toml",
                )
            )
            continue

        target, segments, missing = _compute_target(
            policy, active_provider, repo, projects, env_hosts.get(node_id, set()), rule
        )
        source_note = " (catalog default)" if provider_source == "catalog" else ""
        if missing:
            items.append(
                _item(
                    node_id,
                    repo,
                    name,
                    "needs-metadata",
                    active_provider,
                    "",
                    segments,
                    missing,
                    f"missing required segment(s): {', '.join(missing)}{source_note}",
                    provider_source,
                )
            )
        elif target == name:
            items.append(
                _item(
                    node_id,
                    repo,
                    name,
                    "compliant",
                    active_provider,
                    target,
                    segments,
                    [],
                    f"conforms to schema{source_note}",
                    provider_source,
                )
            )
        else:
            items.append(
                _item(
                    node_id,
                    repo,
                    name,
                    "rename",
                    active_provider,
                    target,
                    segments,
                    [],
                    f"rename to {target}{source_note}",
                    provider_source,
                )
            )

    # Run collision checks across full deployment closures before filtering to a single repository.
    _mark_collisions(items, closures, existing_by_repo, word_map, allow_existing_targets)
    _mark_overlaps(document, items, closures)
    if repository:
        items = [item for item in items if item["repository"] == repository]
        not_checked = [item for item in not_checked if item["repository"] == repository]

    return _summarize(items, policy.policy_sha256) | {"not_checked": not_checked}


def _compute_target(
    policy: Policy,
    provider: str,
    repo: str,
    projects: dict[str, str],
    hosts: set[str],
    rule: KeyRule | None,
) -> tuple[str, dict[str, str], list[str]]:
    schema = schema_for(policy, provider)
    values: dict[str, str] = {"provider": provider}
    if "project" in (*schema.segments, *schema.optional) and repo in projects:
        values["project"] = projects[repo]
    inferred_inst = _infer_instance(policy, provider, hosts)
    if inferred_inst:
        for field in ("workspace", "instance"):
            if field in (*schema.segments, *schema.optional):
                values[field] = inferred_inst
    if rule is not None:
        for field, val in rule.values:
            values[field] = val
    missing = [field for field in schema.segments if not values.get(field)]
    if missing:
        normalized_partial = {
            k: (provider_segment(policy, v) if k == "provider" else normalize_segment(v))
            for k, v in sorted(values.items())
            if v
        }
        return "", normalized_partial, missing
    target = assemble(policy, schema, values)
    segments: dict[str, str] = {}
    for field in schema.segments:
        segments[field] = (
            provider_segment(policy, values[field])
            if field == "provider"
            else normalize_segment(values[field])
        )
    for field in schema.optional:
        if values.get(field):
            segments[field] = normalize_segment(values[field])
    return target, segments, []


def _item(
    node: str,
    repository: str,
    name: str,
    status: str,
    provider: str,
    target: str,
    segments: dict[str, str],
    missing_fields: list[str],
    detail: str,
    provider_source: str = "",
) -> dict[str, Any]:
    item = {
        "node": node,
        "repository": repository,
        "name": name,
        "status": status,
        "compliant": status == "compliant",
        "provider": provider,
        "target": target,
        "segments": segments,
        "missing_fields": missing_fields,
        "detail": bounded(detail),
    }
    if provider_source:
        item["provider_source"] = provider_source
    return item


def _mark_collisions(
    items: list[dict[str, Any]],
    closures: dict[str, frozenset[str]],
    existing_by_repo: dict[str, set[str]],
    word_map: Mapping[str, set[str]],
    allow_existing_targets: bool = False,
) -> None:
    """Fail closed on reserved names, existing names/words in the closure, or duplicate targets."""
    by_closure_target: dict[tuple[frozenset[str], str], list[dict[str, Any]]] = {}
    for item in items:
        if item["status"] not in ("rename", "wrong-provider") or not item["target"]:
            continue
        closure = closures.get(item["repository"], frozenset({item["repository"]}))
        by_closure_target.setdefault((closure, item["target"]), []).append(item)

    for (closure, target), group in by_closure_target.items():
        if len(group) > 1:
            names = ", ".join(sorted(entry["name"] for entry in group))
            for entry in group:
                entry["status"] = "collision"
                entry["compliant"] = False
                entry["detail"] = bounded(
                    f"target {target} collides with another rename ({names}); add a disambiguator in naming.toml"
                )
            continue
        entry = group[0]
        if _is_reserved(target):
            entry["status"] = "collision"
            entry["compliant"] = False
            entry["detail"] = bounded(
                f"target {target} collides with a reserved shell or runner variable"
            )
            continue
        if allow_existing_targets:
            continue
        existing: set[str] = set()
        words: set[str] = set()
        for repo in closure:
            existing |= existing_by_repo.get(repo, set())
            words |= word_map.get(repo, set())
        if target in existing and target != entry["name"]:
            entry["status"] = "collision"
            entry["compliant"] = False
            entry["detail"] = bounded(f"target {target} already exists in the deployment closure")
            continue
        if target.casefold() in words and target.casefold() != entry["name"].casefold():
            entry["status"] = "collision"
            entry["compliant"] = False
            entry["detail"] = bounded(f"target {target} already appears as an identifier in code")


def _read_lines(document: dict[str, Any]) -> dict[tuple[str, str], set[tuple[str, int]]]:
    """Where code reads each name: `(repository, name)` -> its `(file, line)`s."""
    names = {
        str(n.get("id", "")): (
            str((n.get("attrs") or {}).get("repository", "")),
            str((n.get("attrs") or {}).get("name", "")),
        )
        for n in document.get("nodes", [])
        if n.get("kind") == "env"
    }
    found: dict[tuple[str, str], set[tuple[str, int]]] = {}
    for edge in document.get("edges", []):
        dst = str(edge.get("dst", ""))
        if (
            edge.get("kind") == "reads"
            and dst in names
            and str(edge.get("src", "")).startswith("file:")
        ):
            found.setdefault(names[dst], set()).update(
                (str(ev.get("file", "")), int(ev.get("line", 0))) for ev in edge.get("evidence", [])
            )
    return found


def _mark_overlaps(
    document: dict[str, Any], items: list[dict[str, Any]], closures: dict[str, frozenset[str]]
) -> None:
    """Say so where a name collides with its target because the rename is under way.

    After `naming plan --mode introduce`, code reads the new name and falls back to the old on the
    same line, so the old name's target exists: that is the overlap, and `retire` is the next step.
    """
    reads = _read_lines(document)
    for item in items:
        target = item["target"]
        if item["status"] != "collision" or not target or "already exists" not in item["detail"]:
            continue
        closure = closures.get(item["repository"], frozenset({item["repository"]}))
        old = set().union(*(reads.get((repo, item["name"]), set()) for repo in closure))
        new = set().union(*(reads.get((repo, target), set()) for repo in closure))
        if old and old <= new:
            # The names are in the message, so it is kept short: a long name would cut the advice off.
            item["detail"] = bounded(
                f"rename under way: code reads {target} first, falling back; retire {item['name']} once nothing sets it"
            )


def _summarize(items: list[dict[str, Any]], policy_sha256: str) -> dict[str, Any]:
    by_status: dict[str, int] = {}
    for item in items:
        by_status[item["status"]] = by_status.get(item["status"], 0) + 1
    compliant = by_status.get("compliant", 0)
    total = len(items)
    return {
        MARKER_KEY: "naming-check",
        "policy_sha256": policy_sha256,
        "counts": {
            "total": total,
            "compliant": compliant,
            "non_compliant": total - compliant,
            "by_status": dict(sorted(by_status.items())),
        },
        "items": items,
    }


def check_text(report: dict[str, Any]) -> str:
    """Render a `naming check` report as deterministic, human-readable text.

    Args:
        report: A `naming check` report, from `evaluate`.

    Returns:
        The report as deterministic text, as `keylineage naming check` prints it.
    """
    counts = report["counts"]
    lines = [
        f"keylineage naming check: {counts['compliant']} compliant, {counts['non_compliant']} non-compliant ({counts['total']} total)",
    ]
    by_status: dict[str, list[dict[str, Any]]] = {}
    for item in report["items"]:
        by_status.setdefault(item["status"], []).append(item)
    for status in STATUS_ORDER:
        group = by_status.get(status, [])
        if not group:
            continue
        lines.append("")
        lines.append(f"{status} ({len(group)}):")
        for item in group:
            prefix = (
                f"{item['repository']}:{item['name']}"
                if item["repository"] not in ("", ".")
                else item["name"]
            )
            arrow = (
                f" -> {item['target']}" if item["target"] and item["target"] != item["name"] else ""
            )
            lines.append(f"  {prefix}{arrow}  [{item['detail']}]")
    skipped = report.get("not_checked", [])
    if skipped:
        lines += [
            "",
            f"not checked ({len(skipped)}): nothing shows they hold a secret; --all-names checks them too",
        ]
        lines += [
            f"  {item['repository']}:{item['name']}"
            if item["repository"] not in ("", ".")
            else f"  {item['name']}"
            for item in skipped
        ]
    return "\n".join(lines) + "\n"


def check_json(report: dict[str, Any]) -> str:
    """Render a `naming check` report as deterministic canonical JSON.

    Args:
        report: A `naming check` report, from `evaluate`.

    Returns:
        The report as deterministic, canonical JSON text.
    """
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _safe_segment(raw: str, fallback: str) -> str:
    """Normalize `raw` into a valid UPPER_SNAKE segment, falling back to `fallback` when empty."""
    text = _CAMEL_B.sub(r"\1_\2", _CAMEL_A.sub(r"\1_\2", raw.strip()))
    text = re.sub(r"_+", "_", _NON_ALNUM.sub("_", text).strip("_").upper())
    if not text:
        return fallback
    if text[0].isdigit():
        text = f"{fallback}_{text}"
    return text[:64].rstrip("_")


def _derive_instance(repository: str) -> str:
    """Derive a default instance segment from `repository`, falling back to `DEFAULT`."""
    tail = repository.rsplit("/", 1)[-1] if repository not in ("", ".") else ""
    return _safe_segment(tail, "DEFAULT")[:32].rstrip("_")


def _derive_role(name: str, provider_seg: str, max_len: int) -> str:
    """Derive a role segment from `name` after stripping its `provider_seg` tokens."""
    tokens = _safe_segment(name, "KEY").split("_")
    prov_tokens = provider_seg.split("_")
    span = len(prov_tokens)
    for idx in range(len(tokens) - span + 1):
        if tokens[idx : idx + span] == prov_tokens:
            tokens = tokens[:idx] + tokens[idx + span :]
            break
    return _safe_segment("_".join(tokens), "KEY")[:max_len].rstrip("_")


def _toml_string(text: str) -> str:
    """`text` as a TOML basic string: a character outside the BMP as itself, where JSON would write a surrogate pair TOML refuses."""
    escaped = "".join(
        "\\\\"
        if ch == "\\"
        else '\\"'
        if ch == '"'
        else f"\\u{ord(ch):04x}"
        if ord(ch) < 0x20 or ord(ch) == 0x7F
        else ch
        for ch in text
    )
    return f'"{escaped}"'


def derive_default_policy(document: dict[str, Any], include_bound_only: bool = False) -> Policy:
    """Derive a deterministic naming policy from a scanned graph using the default schema.

    Starts from `default_policy()` (`PROVIDER__INSTANCE__ROLE`, optional `__SUB_CATEGORY`).
    For every secret env var with a proven provider that is missing required segments, derives
    `instance` (from repository name, or `DEFAULT`) and `role` (from the existing env var
    name with its provider tokens stripped), and materializes them into valid, hash-sealed
    TOML so plans built without `--policy` can be previewed with `--end-state` and verified
    and applied with `naming apply`.

    Args:
        document: A scanned keylineage graph.
        include_bound_only: Whether to include env vars bound in config with no live code read (`retire`).

    Returns:
        A validated `Policy` whose `raw_toml` encodes the derived providers and key rules.
    """
    base = default_policy()
    report = evaluate(document, base, include_bound_only=include_bound_only)
    providers: dict[str, str] = {}
    key_rules: dict[str, tuple[str, str, str, str]] = {}

    for item in report["items"]:
        provider = item["provider"]
        if not provider:
            continue
        prov_seg = provider_segment(base, provider)
        providers[provider] = prov_seg
        if item["status"] not in ("needs-metadata", "wrong-provider"):
            continue
        repo = item["repository"]
        name = item["name"]
        fallback_instance = _derive_instance(repo)
        parts = name.split(base.separator)
        sub = ""
        if item["status"] == "wrong-provider":
            instance = _safe_segment(parts[1], fallback_instance)[:32].rstrip("_")
            # The optional sub-category is the name's too: `OPENAI__PROD__CHAT__V2` keeps its `V2`.
            if len(parts) > 3:
                sub = _safe_segment(base.separator.join(parts[3:]), "SUB")[:32].rstrip("_")
            max_role = (
                MAX_NAME_LENGTH - len(prov_seg) - len(instance) - 4 - (len(sub) + 2 if sub else 0)
            )
            role = _safe_segment(parts[2], "KEY")[:max_role].rstrip("_")
        else:
            instance = fallback_instance
            max_role = MAX_NAME_LENGTH - len(prov_seg) - len(instance) - 4
            role = _derive_role(name, prov_seg, max_role)
        # Always by repository, the top of the tree's too: a bare name's rule is every repository's.
        key_rules[f"{repo}:{name}" if repo else name] = (provider, instance, role, sub)

    if not providers:
        return base

    lines = [DERIVED_POLICY_HEADER.rstrip("\n"), "[naming]", "", "[naming.providers]"]
    for prov_id, prov_seg in sorted(providers.items()):
        lines.append(f"{_toml_string(prov_id)} = {_toml_string(prov_seg)}")
    for key_label, (prov_id, instance, role, sub) in sorted(key_rules.items()):
        lines += [
            "",
            f"[naming.keys.{_toml_string(key_label)}]",
            f"provider = {_toml_string(prov_id)}",
            f"instance = {_toml_string(instance)}",
            f"role = {_toml_string(role)}",
            *([f"sub_category = {_toml_string(sub)}"] if sub else []),
        ]
    return load_policy_bytes(("\n".join(lines) + "\n").encode("utf-8"))
