"""Dry run of the naming policy's end state: every key renamed, every store-entry twin, and the projected graph (`naming plan --end-state`).

Nothing on disk is written and no vendor tool is run. From the files, probes and statements given,
this computes:

1. Each key code reads: its current name and its name once `introduce` and `retire` have both run
   (or why it would not change, and any non-AST references left for manual review).
2. Each old Vault field or Databricks key: its standardized twin from the policy, whether that twin
   exists (Databricks probe), is stated (`--copies`), or is projected, and how `naming purgeable`
   would list the old entry once references move.
3. The projected graph, built by scanning an edited copy of the tree in a temporary directory with
   projected twins included, marked `"projected": True` so `clean plan` and `rotate plan --graph`
   refuse it while `ui` and `diff` read it.
4. The ordered commands that plan each step against the tree as it is then.
"""

from __future__ import annotations

import copy
import json
import os
import shlex
import tempfile
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from .. import diff as diff_module
from .. import scan as scan_module
from ..model import MARKER_KEY, bounded
from ..progress import QUIET, Progress
from ..walk import walk
from . import entries as entries_module
from . import purge
from .apply import _check_parsed
from .check import _closures, collect_repo_words, derive_default_policy, evaluate
from .entries import Entry
from .plan import NamingPlanError, _planned_files
from .policy import Policy
from .spans import EditSpan, apply_spans, collect_key_plan_edits

KIND = "naming-end-state"
SCHEMA = "1.0"


@dataclass(frozen=True)
class EndState:
    """The projected end state of applying a naming policy, and the projected graph.

    Attributes:
        document: The JSON-compatible summary, keys, entries, purgeable items, diff, and steps.
        projected_graph: The scanned graph of the edited copy, marked `"projected": True`.
    """

    document: dict[str, Any]
    projected_graph: dict[str, Any]


def _prefix(repository: str, name: str) -> str:
    return f"{repository}:{name}" if repository not in ("", ".") else name


def _entry_key_without_host(entry: Entry) -> tuple[str, ...]:
    if entry.kind == "databricks":
        return ("databricks", entry.place[1], entry.name)
    return ("vault", entry.place[1], entry.place[2], entry.name)


def _store_links(
    document: dict[str, Any],
) -> tuple[
    dict[str, set[str]],
    dict[str, set[str]],
    dict[str, set[str]],
    dict[str, list[str]],
    set[tuple[str, str, str]],
]:
    """Index env-to-store links, `copy-of` credentials, `in-secret` placements, and Databricks probe keys."""
    nodes = {str(n["id"]): n for n in document.get("nodes", [])}
    edges = list(document.get("edges", []))

    k8s_stores: dict[str, set[str]] = defaultdict(set)
    in_secret: dict[str, set[str]] = defaultdict(set)
    cred_of: dict[str, set[str]] = defaultdict(set)
    env_to_k8s: dict[str, set[str]] = defaultdict(set)
    env_to_store: dict[str, set[str]] = defaultdict(set)

    for edge in edges:
        kind = edge.get("kind")
        src, dst = str(edge.get("src", "")), str(edge.get("dst", ""))
        if kind in ("synced-from", "csi-object"):
            k8s_stores[src].add(dst)
        elif kind == "in-secret":
            in_secret[src].add(dst)
        elif kind == "copy-of" and dst.startswith("credential:"):
            cred_of[src].add(dst.removeprefix("credential:"))
        elif kind == "bound-to":
            dst_kind = (nodes.get(dst) or {}).get("kind")
            if dst_kind == "k8s-secret":
                env_to_k8s[src].add(dst)
            else:
                env_to_store[src].add(dst)

    store_envs: dict[str, set[str]] = defaultdict(set)
    for env_id, targets in env_to_store.items():
        for target in targets:
            store_envs[target].add(env_id)
    for env_id, k8s_ids in env_to_k8s.items():
        for k8s_id in k8s_ids:
            for target in k8s_stores.get(k8s_id, ()):
                store_envs[target].add(env_id)

    vault_mounts = {
        nid
        for nid, n in nodes.items()
        if n.get("kind") == "vault" and not (n.get("attrs") or {}).get("field") and "[" in nid
    }

    # Propagate env links across same-entry `in-secret` aliases (e.g. `databricks:scope/key` <->
    # `databricks:[ws]scope/key`), never through a multi-field Vault secret container.
    for src, dsts in sorted(in_secret.items()):
        same_entry_dsts = [dst for dst in sorted(dsts) if dst not in vault_mounts]
        envs = set(store_envs.get(src, ())) | {
            e for dst in same_entry_dsts for e in store_envs.get(dst, ())
        }
        if envs and same_entry_dsts:
            store_envs[src].update(envs)
            for dst in same_entry_dsts:
                store_envs[dst].update(envs)

    # Propagate env links across copies of the same credential.
    cred_envs: dict[str, set[str]] = defaultdict(set)
    for node_id, labels in cred_of.items():
        if node_id in store_envs:
            for label in labels:
                cred_envs[label].update(store_envs[node_id])
    for node_id, labels in cred_of.items():
        for label in labels:
            if cred_envs.get(label):
                store_envs[node_id].update(cred_envs[label])

    in_secret_vault: dict[str, list[str]] = {}
    for src, dsts in sorted(in_secret.items()):
        mounts = sorted(dst for dst in dsts if dst in vault_mounts)
        if mounts:
            in_secret_vault[src] = mounts

    listed_dbx = {
        (str(attrs.get("workspace")), str(attrs.get("scope")), str(attrs.get("key")))
        for n in nodes.values()
        if n.get("kind") == "databricks" and (attrs := n.get("attrs") or {}).get("workspace")
    }
    return store_envs, cred_of, in_secret, in_secret_vault, listed_dbx


def _collect_store_candidates(
    document: dict[str, Any],
    policy: Policy,
    avp_backend: str,
    store_envs: dict[str, set[str]],
    cred_of: dict[str, set[str]],
    in_secret: dict[str, set[str]],
    in_secret_vault: dict[str, list[str]],
) -> tuple[list[tuple[Entry, set[str], set[str]]], list[dict[str, Any]]]:
    """Discover old Vault fields and Databricks keys from `--copies` and graph references."""
    nodes = {str(n["id"]): n for n in document.get("nodes", [])}
    # Referenced nodes in the graph (avoid unreferenced probe-only entries unless stated in --copies).
    referenced_ids: set[str] = set()
    for edge in document.get("edges", []):
        kind = edge.get("kind")
        if kind in ("reads", "mentions", "synced-from", "csi-object", "bound-to"):
            referenced_ids.add(str(edge.get("dst", "")))

    candidates: dict[str, tuple[Entry, set[str], set[str]]] = {}
    by_bare: dict[tuple[str, ...], list[str]] = defaultdict(list)
    hostless_meta: dict[tuple[str, ...], tuple[set[str], set[str]]] = {}
    unplaced: list[dict[str, Any]] = []

    def _add(entry: Entry, envs: set[str], creds: set[str]) -> None:
        if entries_module._standardized(policy, entry.name):
            return
        if entry.spec in candidates:
            _, prev_envs, prev_creds = candidates[entry.spec]
            prev_envs.update(envs)
            prev_creds.update(creds)
            return
        bare = _entry_key_without_host(entry)
        existing_specs = by_bare.get(bare, [])
        if not entry.place[0]:
            h_envs, h_creds = hostless_meta.setdefault(bare, (set(), set()))
            h_envs.update(envs)
            h_creds.update(creds)
            if existing_specs:
                for existing_spec in existing_specs:
                    _, prev_envs, prev_creds = candidates[existing_spec]
                    prev_envs.update(envs)
                    prev_creds.update(creds)
                return
        else:
            merged_envs = set(envs)
            merged_creds = set(creds)
            if bare in hostless_meta:
                h_envs, h_creds = hostless_meta[bare]
                merged_envs.update(h_envs)
                merged_creds.update(h_creds)
            # Upgrade any hostless placeholder to this host-qualified entry while keeping distinct hosts separate.
            hostless_specs = [s for s in existing_specs if not candidates[s][0].place[0]]
            for hostless_spec in hostless_specs:
                _, prev_envs, prev_creds = candidates.pop(hostless_spec)
                merged_envs.update(prev_envs)
                merged_creds.update(prev_creds)
                existing_specs.remove(hostless_spec)
            envs = merged_envs
            creds = merged_creds
        candidates[entry.spec] = (entry, set(envs), set(creds))
        by_bare[bare].append(entry.spec)

    # 1. Stated entries in `--copies` always stay in scope.
    for node_id, labels in sorted(cred_of.items()):
        if (entry := entries_module.parse_entry(node_id)) is not None:
            _add(entry, set(store_envs.get(node_id, ())), set(labels))

    # 2. Referenced Databricks nodes (unified across `in-secret` to probed `[ws]` entries).
    for node_id in sorted(referenced_ids):
        node = nodes.get(node_id)
        if not node or node.get("kind") != "databricks":
            continue
        envs = set(store_envs.get(node_id, ()))
        creds = set(cred_of.get(node_id, ()))
        targets = sorted(t for t in in_secret.get(node_id, ()) if t.startswith("databricks:["))
        if targets:
            for target_id in targets:
                entry = entries_module.parse_entry(target_id)
                assert entry is not None
                _add(
                    entry,
                    envs | store_envs.get(target_id, set()),
                    creds | cred_of.get(target_id, set()),
                )
        else:
            entry = entries_module.parse_entry(node_id)
            assert entry is not None
            _add(entry, envs, creds)

    # 3. Vault fields (and AVP fields when `avp_backend == "vault"`).
    deferred_paths: list[tuple[str, dict[str, Any], str]] = []
    for node_id in sorted(nodes):
        node = nodes[node_id]
        kind = node.get("kind")
        attrs = node.get("attrs") or {}
        if kind == "vault" and attrs.get("field"):
            if attrs.get("form") == "mount-key" and attrs.get("mount") and attrs.get("key"):
                mount, key, field = str(attrs["mount"]), str(attrs["key"]), str(attrs["field"])
                server = str(attrs.get("server", ""))
                spec = (
                    f"vault:[{server}][{mount}]{key}#{field}"
                    if server
                    else f"vault:[{mount}]{key}#{field}"
                )
                entry = entries_module.parse_entry(spec)
                assert entry is not None
                _add(entry, set(store_envs.get(node_id, ())), set(cred_of.get(node_id, ())))
            else:
                deferred_paths.append((node_id, attrs, str(attrs["field"])))
        elif kind == "avp" and avp_backend == "vault" and attrs.get("path") and attrs.get("key"):
            deferred_paths.append((node_id, attrs, str(attrs["key"])))

    for node_id, attrs, field in deferred_paths:
        if entries_module._standardized(policy, field):
            continue
        if node_id in in_secret_vault:
            for mount_id in in_secret_vault[node_id]:
                entry = entries_module.parse_entry(f"{mount_id}#{field}")
                assert entry is not None
                _add(entry, set(store_envs.get(node_id, ())), set(cred_of.get(node_id, ())))
            continue
        path = str(attrs["path"])
        matched = [
            spec
            for spec, (e, _, _) in candidates.items()
            if e.kind == "vault"
            and e.name == field
            and entries_module._vault_path_of(path, e.place[1], e.place[2]) is not None
        ]
        if matched:
            for spec in matched:
                candidates[spec][1].update(store_envs.get(node_id, ()))
                candidates[spec][2].update(cred_of.get(node_id, ()))
            continue
        unplaced.append(
            {
                "credential": ",".join(sorted(cred_of.get(node_id, ()))),
                "old": node_id,
                "twin": "",
                "status": "not-projected",
                "detail": "Vault mount is not known without a Vault probe (--probe)",
                "manual_review": [],
                "_envs": set(store_envs.get(node_id, ())),
            }
        )

    ordered = sorted(candidates.values(), key=lambda item: item[0].spec)
    return ordered, unplaced


def _resolve_twin_name(
    entry: Entry,
    envs: set[str],
    creds: set[str],
    copies_twins: dict[tuple[str, str, tuple[str, ...]], list[Entry]],
    env_end_targets: dict[str, tuple[str, str, str]],
) -> tuple[str, str, str]:
    """Determine `(twin_name, credential_label, blocker_reason)` for `entry` without guessing."""
    ordered_creds = sorted(creds)
    if len(ordered_creds) > 1:
        return (
            "",
            ",".join(ordered_creds),
            f"entry belongs to several credentials ({', '.join(ordered_creds)})",
        )
    label = ordered_creds[0] if ordered_creds else ""
    stated_name = ""
    if label:
        group = copies_twins.get((label, entry.kind, entry.place), ())
        if not group and entry.place[0]:
            group = copies_twins.get((label, entry.kind, ("", *entry.place[1:])), ())
        if len(group) > 1:
            specs = ", ".join(e.spec for e in group)
            return (
                "",
                label,
                f"several entries of the same secret/scope have standardized names: {specs}",
            )
        if len(group) == 1:
            stated_name = group[0].name

    policy_targets: set[str] = set()
    env_blockers: list[str] = []
    for env_id in sorted(envs):
        info = env_end_targets.get(env_id)
        if info is None:
            continue
        target, status, detail = info
        if target:
            policy_targets.add(target)
        else:
            env_blockers.append(f"{env_id}: {status} ({detail})")

    if len(policy_targets) > 1:
        return (
            "",
            label,
            f"linked environment variables resolve to different names: {', '.join(sorted(policy_targets))}",
        )
    if stated_name and policy_targets and stated_name not in policy_targets:
        p_name = next(iter(policy_targets))
        return (
            "",
            label,
            f"stated twin {stated_name} differs from policy target {p_name}",
        )
    if stated_name:
        return stated_name, label, ""
    if env_blockers:
        return "", label, env_blockers[0]
    if policy_targets:
        return next(iter(policy_targets)), label, ""
    return "", label, "no environment name or stated twin gives its standardized name"


def _twin_spec(old: Entry, twin_name: str) -> Entry:
    if old.kind == "databricks":
        host, scope = old.place
        spec = (
            f"databricks:[{host}]{scope}/{twin_name}" if host else f"databricks:{scope}/{twin_name}"
        )
        return Entry(spec, "databricks", old.place, twin_name)
    server, mount, key = old.place
    spec = (
        f"vault:[{server}][{mount}]{key}#{twin_name}"
        if server
        else f"vault:[{mount}]{key}#{twin_name}"
    )
    return Entry(spec, "vault", old.place, twin_name)


def _twin_status(
    twin: Entry,
    listed_dbx: set[tuple[str, str, str]],
    stated_vault: set[tuple[str, str, str, str]],
) -> str:
    if twin.kind == "databricks":
        host, scope = twin.place
        exists = any(
            (not host or ws == host) and (scope, twin.name) == (s, k) for ws, s, k in listed_dbx
        )
        return "exists" if exists else "projected"
    server, mount, key = twin.place
    stated = (server, mount, key, twin.name) in stated_vault or (
        bool(server) and ("", mount, key, twin.name) in stated_vault
    )
    return "stated" if stated else "projected"


def _project_probes_and_copies(
    probes: Sequence[dict[str, Any]],
    copies: dict[str, Any] | None,
    moved_pairs: Sequence[tuple[Entry, Entry, str]],
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Clone probes and copies, adding projected twins so scanning the edited copy joins them."""
    projected_probes = copy.deepcopy(list(probes))
    for old, twin, _ in moved_pairs:
        if old.kind != "databricks":
            continue
        host, scope = twin.place
        for probe in projected_probes:
            if probe.get("kind") != "databricks-secret-scopes":
                continue
            p_host = str(probe.get("host") or probe.get("workspace") or "")
            if host and p_host != host:
                continue
            for entry in probe.get("scopes", []):
                if entry.get("scope") != scope or entry.get("outcome") != "readable":
                    continue
                keys = entry.setdefault("keys", [])
                if any(k.get("key") == old.name for k in keys) and not any(
                    k.get("key") == twin.name for k in keys
                ):
                    keys.append({"key": twin.name})

    projected_copies = copy.deepcopy(copies) if copies is not None else None
    if projected_copies is not None:
        rows: list[tuple[str, str, int]] = list(projected_copies.get("copies") or [])
        present_pairs = {(lbl, spec) for lbl, spec, _ in rows}
        for _, twin, label in moved_pairs:
            if label and (label, twin.spec) not in present_pairs:
                rows.append((label, twin.spec, 0))
                present_pairs.add((label, twin.spec))
        projected_copies["copies"] = rows
    return projected_probes, projected_copies


def _shared_flags(
    policy_display: str,
    exclude: Sequence[str],
    probe_displays: Sequence[str],
    avp_backend: str,
    deploys: Sequence[tuple[str, str]],
    copies_display: str,
    names: Sequence[str],
    include_copies: bool = True,
) -> list[str]:
    flags = ["--policy", policy_display] if policy_display else []
    for pat in exclude:
        flags.extend(["--exclude", pat])
    for p in probe_displays:
        flags.extend(["--probe", p])
    if avp_backend:
        flags.extend(["--avp-backend", avp_backend])
    for d, c in deploys:
        flags.extend(["--deploys", f"{d}={c}"])
    if include_copies and copies_display:
        flags.extend(["--copies", copies_display])
    for n in names:
        flags.extend(["--name", n])
    return flags


def _build_steps(
    root_display: str,
    policy_display: str,
    exclude: Sequence[str],
    probe_displays: Sequence[str],
    avp_backend: str,
    deploys: Sequence[tuple[str, str]],
    copies_display: str,
    names: Sequence[str],
    rewrite_default_reads: bool,
    rename_globals: bool,
    repositories: frozenset[str],
    has_introduce: bool,
    has_retire: bool,
    moved_entries: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Ordered planning commands to reach the projected end state."""
    steps: list[dict[str, Any]] = []
    base = _shared_flags(
        policy_display,
        exclude,
        probe_displays,
        avp_backend,
        deploys,
        copies_display,
        names,
    )
    copies_arg = copies_display or "<COPIES>"

    def _add(summary: str, argv: Sequence[str]) -> None:
        steps.append({"order": len(steps) + 1, "summary": summary, "command": shlex.join(argv)})

    if moved_entries:
        with_refs = [e for e in moved_entries if e["references"] > 0]
        if with_refs:
            if any(e["twin_status"] == "projected" for e in with_refs):
                steps.append(
                    {
                        "order": len(steps) + 1,
                        "summary": "Create the projected twin entries in Vault or Databricks (for Pinecone keys, `rotate plan pinecone-api-key --phase introduce --link-names` writes them) and state them in `--copies`",
                        "command": "",
                    }
                )
            labels = sorted({e["credential"] or "<LABEL>" for e in with_refs})
            entries_base = _shared_flags(
                policy_display,
                exclude,
                probe_displays,
                avp_backend,
                deploys,
                copies_arg,
                (),
            )
            for label in labels:
                _add(
                    f"Plan moving store references for {label} to standardized twins",
                    [
                        "keylineage",
                        "naming",
                        "plan",
                        root_display,
                        *entries_base,
                        "--entries",
                        "--credential",
                        label,
                        "--out",
                        f"entries-{label.replace('/', '-')}-plan.json"
                        if label != "<LABEL>"
                        else "entries-plan.json",
                    ],
                )

    if has_introduce:
        extra: list[str] = []
        if rewrite_default_reads:
            extra.append("--rewrite-default-reads")
        if rename_globals:
            extra.append("--rename-globals")
        if len(repositories) > 1 or deploys:
            _add(
                "Plan dual-binding the new environment names in config first",
                [
                    "keylineage",
                    "naming",
                    "plan",
                    root_display,
                    *base,
                    "--mode",
                    "introduce",
                    "--scope",
                    "config",
                    "--out",
                    "introduce-config-plan.json",
                ],
            )
            _add(
                "Plan switching code to read the new environment names with fallback to the old",
                [
                    "keylineage",
                    "naming",
                    "plan",
                    root_display,
                    *base,
                    "--mode",
                    "introduce",
                    "--scope",
                    "code",
                    *extra,
                    "--out",
                    "introduce-code-plan.json",
                ],
            )
        else:
            _add(
                "Plan introducing the new environment names (dual-bind in config, fallback in code)",
                [
                    "keylineage",
                    "naming",
                    "plan",
                    root_display,
                    *base,
                    "--mode",
                    "introduce",
                    *extra,
                    "--out",
                    "introduce-plan.json",
                ],
            )

    if has_introduce or has_retire:
        _add(
            "Plan retiring the old environment names once the new names are deployed",
            [
                "keylineage",
                "naming",
                "plan",
                root_display,
                *base,
                "--mode",
                "retire",
                "--out",
                "retire-plan.json",
            ],
        )

    if moved_entries:
        purge_base = _shared_flags(
            policy_display,
            exclude,
            probe_displays,
            avp_backend,
            deploys,
            copies_arg,
            (),
        )
        _add(
            "Verify which old store entries have zero remaining references and may be purged",
            ["keylineage", "naming", "purgeable", root_display, *purge_base],
        )
    return steps


def build_end_state(
    root: str,
    policy: Policy,
    policy_toml: str,
    names: Sequence[str] = (),
    exclude: Sequence[str] = (),
    probes: Sequence[dict[str, Any]] = (),
    avp_backend: str = "",
    deploys: Sequence[tuple[str, str]] = (),
    copies: dict[str, Any] | None = None,
    progress: Progress = QUIET,
    rewrite_default_reads: bool = False,
    rename_globals: bool = False,
    root_display: str = "",
    policy_display: str = "naming.toml",
    probe_displays: Sequence[str] = (),
    copies_display: str = "",
    derive_default: bool = False,
) -> EndState:
    """Project the end state of all policy renames and standardized twins without modifying any file.

    Args:
        root: The directory to scan and project edits for.
        policy: The parsed naming policy.
        policy_toml: The raw policy text (kept for symmetry with `build_plan`).
        names: Optional `NAME` or `repository:NAME` filter; empty for all.
        exclude: Path globs to leave out of the scan.
        probes: Loaded probe records to join to the scan.
        avp_backend: Stated argocd-vault-plugin backend, or empty.
        deploys: Stated `(directory, repository)` deployment pairs.
        copies: Statement of copies dictionary, or None.
        progress: Progress reporter.
        rewrite_default_reads: Pass keys explicitly to Python SDK default reads when projecting.
        rename_globals: Rename module-level globals holding keys when projecting.
        root_display: Tree path shown in generated step commands; defaults to `root`.
        policy_display: Policy path shown in generated step commands.
        probe_displays: Probe paths shown in generated step commands.
        copies_display: Statement of copies path shown in generated step commands.
        derive_default: Derive missing default-schema segments from the scanned graph instead of requiring a `naming.toml`.

    Returns:
        An `EndState` containing the structured report document and the `"projected": True` graph.
    """
    _ = policy_toml
    abs_root = os.path.abspath(root)
    shown_root = root_display or root

    before_doc = scan_module.scan(
        abs_root,
        exclude,
        probes,
        avp_backend,
        deploys,
        copies,
        policy.non_secrets,
        progress=progress,
    )
    if derive_default:
        policy = derive_default_policy(before_doc)
    progress.stage("checking names")
    extra_words = collect_repo_words(abs_root, exclude)
    report = evaluate(
        before_doc,
        policy,
        extra_words=extra_words,
        allow_existing_targets=False,
        include_bound_only=False,
    )
    closures = _closures(before_doc)
    files_list, _, repositories = walk(abs_root, exclude)

    wanted = set(names)
    items = report["items"]
    if wanted:
        present = {item["name"] for item in items} | {
            f"{item['repository']}:{item['name']}" for item in items
        }
        unknown = sorted(n for n in wanted if n not in present)
        not_checked = {item["name"] for item in report.get("not_checked", [])} | {
            f"{item['repository']}:{item['name']}" for item in report.get("not_checked", [])
        }
        if any(n in not_checked for n in unknown):
            name = next(n for n in unknown if n in not_checked)
            raise NamingPlanError(
                f"{bounded(name)!r} is not checked: nothing shows it holds a secret (no store binds it, it is sent where no credential goes, and its name does not say it holds a key); list it in [naming.keys] to name it"
            )
        if unknown:
            raise NamingPlanError(
                f"unknown environment variable {bounded(unknown[0])!r} in scanned tree"
            )

    spans_by_file: dict[str, list[EditSpan]] = {}
    keys_out: list[dict[str, Any]] = []
    not_changed_out: list[dict[str, Any]] = []
    manual_review_out: list[dict[str, Any]] = []
    env_end_targets: dict[str, tuple[str, str, str]] = {}
    selected_env_ids: set[str] = set()
    has_introduce = False
    has_retire = False
    already_compliant = 0
    would_rename = 0

    for item in progress.track("projecting key renames", items):
        repo = item["repository"]
        old_name = item["name"]
        node_id = item["node"]
        in_progress = item["status"] == "collision" and str(item["detail"]).startswith(
            "rename under way:"
        )
        if wanted and old_name not in wanted and f"{repo}:{old_name}" not in wanted:
            if item["status"] == "compliant":
                env_end_targets[node_id] = (old_name, "compliant", "already compliant")
            elif item["status"] in ("rename", "wrong-provider") or in_progress:
                env_end_targets[node_id] = (item["target"], item["status"], item["detail"])
            else:
                env_end_targets[node_id] = ("", item["status"], item["detail"])
            continue
        selected_env_ids.add(node_id)

        if item["status"] == "compliant":
            already_compliant += 1
            env_end_targets[node_id] = (old_name, "compliant", "already compliant")
            keys_out.append(
                {
                    "repository": repo,
                    "before": old_name,
                    "after": old_name,
                    "status": "already-compliant",
                    "provider": item["provider"],
                    "files": [],
                    "manual_review": [],
                }
            )
            continue

        if item["status"] not in ("rename", "wrong-provider") and not in_progress:
            env_end_targets[node_id] = ("", item["status"], item["detail"])
            not_changed_out.append(
                {
                    "repository": repo,
                    "name": old_name,
                    "status": item["status"],
                    "target": item["target"],
                    "missing_fields": list(item.get("missing_fields", [])),
                    "detail": item["detail"],
                }
            )
            continue

        new_name = item["target"]
        mode = "retire" if in_progress else "atomic"
        closure_repos = closures.get(repo, frozenset({repo}))
        key_spans, blockers, manual_hits = collect_key_plan_edits(
            abs_root,
            before_doc,
            node_id,
            repo,
            old_name,
            new_name,
            mode,
            "all",
            closure_repos,
            exclude,
            rewrite_default_reads,
            rename_globals,
        )
        if blockers:
            detail = bounded("; ".join(blockers))
            env_end_targets[node_id] = (new_name, "blocked", detail)
            not_changed_out.append(
                {
                    "repository": repo,
                    "name": old_name,
                    "status": "blocked",
                    "target": new_name,
                    "missing_fields": [],
                    "detail": detail,
                }
            )
            continue
        if not key_spans:
            detail = f"no editable all sites found for {mode}"
            env_end_targets[node_id] = ("", "skipped", detail)
            not_changed_out.append(
                {
                    "repository": repo,
                    "name": old_name,
                    "status": "skipped",
                    "target": new_name,
                    "missing_fields": [],
                    "detail": detail,
                }
            )
            continue

        if in_progress:
            has_retire = True
        else:
            has_introduce = True
        would_rename += 1
        env_end_targets[node_id] = (new_name, "would-rename", f"rename to {new_name}")
        for span in key_spans:
            spans_by_file.setdefault(span.rel, []).append(span)
        hits_dicts = [hit.to_dict() for hit in manual_hits]
        for hit in manual_hits:
            manual_review_out.append(
                {
                    "repository": repo,
                    "name": old_name,
                    "file": hit.file,
                    "line": hit.line,
                    "excerpt": hit.excerpt,
                }
            )
        keys_out.append(
            {
                "repository": repo,
                "before": old_name,
                "after": new_name,
                "status": "retire" if in_progress else "would-rename",
                "provider": item["provider"],
                "files": sorted({span.rel for span in key_spans}),
                "manual_review": hits_dicts,
            }
        )

    # Store entries -> standardized twins.
    store_envs, cred_of, in_secret, in_secret_vault, listed_dbx = _store_links(before_doc)
    copies_twins: dict[tuple[str, str, tuple[str, ...]], list[Entry]] = defaultdict(list)
    stated_vault: set[tuple[str, str, str, str]] = set()
    for node_id, labels in sorted(cred_of.items()):
        parsed = entries_module.parse_entry(node_id)
        if parsed is None:
            continue
        if entries_module._standardized(policy, parsed.name):
            for label in labels:
                copies_twins[(label, parsed.kind, parsed.place)].append(parsed)
            if parsed.kind == "vault":
                stated_vault.add((parsed.place[0], parsed.place[1], parsed.place[2], parsed.name))

    candidates, unplaced_entries = _collect_store_candidates(
        before_doc,
        policy,
        avp_backend,
        store_envs,
        cred_of,
        in_secret,
        in_secret_vault,
    )

    entries_out: list[dict[str, Any]] = []
    entries_not_moved_out: list[dict[str, Any]] = []
    purgeable_out: list[dict[str, Any]] = []
    moved_pairs: list[tuple[Entry, Entry, str]] = []

    for item_unplaced in unplaced_entries:
        if wanted and not (item_unplaced["_envs"] & selected_env_ids):
            continue
        entries_not_moved_out.append({k: v for k, v in item_unplaced.items() if k != "_envs"})

    for old, envs, creds in candidates:
        if wanted and not (envs & selected_env_ids):
            continue
        twin_name, label, reason = _resolve_twin_name(
            old, envs, creds, copies_twins, env_end_targets
        )
        if reason:
            entries_not_moved_out.append(
                {
                    "credential": label,
                    "old": old.spec,
                    "twin": "",
                    "status": "not-projected",
                    "detail": bounded(reason),
                    "manual_review": [],
                }
            )
            continue

        twin = _twin_spec(old, twin_name)
        t_status = _twin_status(twin, listed_dbx, stated_vault)
        spans, manual = entries_module.edits(abs_root, before_doc, old, twin)
        notes = purge._runtime_reads(before_doc, old) + (
            [purge.DATABRICKS_LOG] if old.kind == "databricks" else [purge.VAULT_VERSIONS]
        )

        if manual:
            manual_dicts = [hit.to_dict() for hit in manual]
            detail = f"{len(manual)} reference(s) cannot be moved to {twin.spec}: listed for review"
            entries_not_moved_out.append(
                {
                    "credential": label,
                    "old": old.spec,
                    "twin": twin.spec,
                    "status": "blocked",
                    "detail": bounded(detail),
                    "manual_review": manual_dicts,
                }
            )
            for hit in manual:
                manual_review_out.append(
                    {
                        "repository": "",
                        "name": old.spec,
                        "file": hit.file,
                        "line": hit.line,
                        "excerpt": hit.excerpt,
                    }
                )
            held_by = sorted(
                [{"file": s.rel, "line": s.line, "why": "still names it"} for s in spans]
                + [{"file": h.file, "line": h.line, "why": h.excerpt} for h in manual],
                key=lambda h: (h["file"], h["line"], h["why"]),
            )
            purgeable_out.append(
                {
                    "credential": label,
                    "old": old.spec,
                    "twin": twin.spec,
                    "status": "held",
                    "held_by": held_by,
                    "notes": notes,
                    "purge": "",
                }
            )
            continue

        for span in spans:
            spans_by_file.setdefault(span.rel, []).append(span)
        if spans or t_status == "projected":
            moved_pairs.append((old, twin, label))
        entries_out.append(
            {
                "credential": label,
                "old": old.spec,
                "twin": twin.spec,
                "twin_status": t_status,
                "references": len(spans),
                "files": sorted({span.rel for span in spans}),
            }
        )
        purgeable_out.append(
            {
                "credential": label,
                "old": old.spec,
                "twin": twin.spec,
                "status": "eligible",
                "held_by": [],
                "notes": notes,
                "purge": purge._command(old),
            }
        )

    # Combine all spans and scan the projected temporary tree.
    planned_files = _planned_files(abs_root, spans_by_file, repositories)
    patched_by_rel: dict[str, bytes] = {}
    for pf in planned_files:
        path = os.path.join(abs_root, *pf.rel.split("/"))
        with open(path, "rb") as handle:
            patched_by_rel[pf.rel] = apply_spans(handle.read(), pf.spans)

    projected_probes, projected_copies = _project_probes_and_copies(probes, copies, moved_pairs)

    with tempfile.TemporaryDirectory(prefix="keylineage-naming-end-state-") as tmp_root:
        for repo in repositories:
            marker_dir = tmp_root if repo == "." else os.path.join(tmp_root, *repo.split("/"))
            os.makedirs(os.path.join(marker_dir, ".git"), exist_ok=True)
        for rel in files_list:
            dest = os.path.join(tmp_root, *rel.split("/"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            if rel in patched_by_rel:
                raw = patched_by_rel[rel]
            else:
                with open(os.path.join(abs_root, *rel.split("/")), "rb") as handle:
                    raw = handle.read()
            with open(dest, "wb") as handle:
                handle.write(raw)
        with progress.within("projecting the graph"):
            projected_graph = scan_module.scan(
                tmp_root,
                exclude,
                projected_probes,
                avp_backend,
                deploys,
                projected_copies,
                policy.non_secrets,
                progress=progress,
            )
    _check_parsed(before_doc, projected_graph)
    projected_graph["projected"] = True

    diff_text = diff_module.diff(before_doc, projected_graph)
    old_facts, new_facts = diff_module._facts(before_doc), diff_module._facts(projected_graph)
    old_gaps, new_gaps = diff_module._gaps(before_doc), diff_module._gaps(projected_graph)

    steps = _build_steps(
        shown_root,
        policy_display,
        exclude,
        probe_displays,
        avp_backend,
        deploys,
        copies_display,
        names,
        rewrite_default_reads,
        rename_globals,
        repositories,
        has_introduce,
        has_retire,
        entries_out,
    )

    keys_out.sort(key=lambda item: (item["repository"], item["before"]))
    not_changed_out.sort(key=lambda item: (item["repository"], item["name"]))
    entries_out.sort(key=lambda item: (item["credential"], item["old"]))
    entries_not_moved_out.sort(key=lambda item: (item["credential"], item["old"]))
    purgeable_out.sort(key=lambda item: (item["credential"], item["status"], item["old"]))
    manual_review_out.sort(key=lambda item: (item["file"], item["line"], item["name"]))

    total_keys = already_compliant + would_rename + len(not_changed_out)
    compliant_end = already_compliant + would_rename
    projected_twins = sum(e["twin_status"] == "projected" for e in entries_out)
    document = {
        MARKER_KEY: KIND,
        "schema": SCHEMA,
        "policy_sha256": policy.policy_sha256,
        "summary": {
            "total_keys": total_keys,
            "compliant_end": compliant_end,
            "already_compliant": already_compliant,
            "would_rename": would_rename,
            "not_changed": len(not_changed_out),
            "store_entries_total": len(entries_out) + len(entries_not_moved_out),
            "store_entries_moved": len(entries_out),
            "store_entries_not_moved": len(entries_not_moved_out),
            "projected_twins": projected_twins,
            "manual_review": len(manual_review_out),
            "purgeable_eligible": sum(e["status"] == "eligible" for e in purgeable_out),
            "purgeable_held": sum(e["status"] == "held" for e in purgeable_out),
        },
        "keys": keys_out,
        "not_changed": not_changed_out,
        "manual_review": manual_review_out,
        "entries": entries_out,
        "entries_not_moved": entries_not_moved_out,
        "purgeable": purgeable_out,
        "diff": {
            "facts_added": len(new_facts - old_facts),
            "facts_removed": len(old_facts - new_facts),
            "findings_new": len(new_gaps.keys() - old_gaps.keys()),
            "findings_gone": len(old_gaps.keys() - new_gaps.keys()),
            "text": diff_text,
        },
        "steps": steps,
    }
    return EndState(document=document, projected_graph=projected_graph)


def end_state_to_json(result: EndState) -> str:
    """Serialize an `EndState` report as deterministic canonical JSON.

    Args:
        result: The projected end-state result.

    Returns:
        The end-state report as deterministic JSON text (with no `plan_hash`).
    """
    return json.dumps(result.document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def render_end_state(result: EndState) -> str:
    """Render a deterministic human-readable preview of the naming end state.

    Args:
        result: The projected end-state result.

    Returns:
        The end-state summary, keys, store twins, unprojected items, diff, and ordered steps.
    """
    doc = result.document
    s = doc["summary"]
    headline = (
        f"keylineage naming plan --end-state: {s['compliant_end']} of {s['total_keys']} keys would follow the policy "
        f"({s['already_compliant']} already compliant, {s['would_rename']} would rename, {s['not_changed']} would not change)"
    )
    if s["store_entries_total"]:
        headline += (
            f"; {s['store_entries_moved']} of {s['store_entries_total']} store "
            f"entr{'y' if s['store_entries_total'] == 1 else 'ies'} would move to twins "
            f"({s['projected_twins']} projected)"
        )
    lines = [
        headline,
        "Nothing was written, no vendor tool was run, and this is not a plan to apply.",
    ]

    if doc["keys"]:
        lines += ["", "Keys (before -> after):"]
        for k in doc["keys"]:
            shown = _prefix(k["repository"], k["before"])
            if k["status"] == "already-compliant":
                lines.append(f"  {shown}  (already compliant)")
            else:
                tag = "retire in-progress rename, " if k["status"] == "retire" else ""
                lines.append(
                    f"  {shown} -> {k['after']}  ({tag}provider={k['provider']}, {len(k['files'])} file(s))"
                )

    if doc["entries"]:
        lines += ["", "Store entries -> twins (old entries stay in place):"]
        for e in doc["entries"]:
            cred = f" [{e['credential']}]" if e["credential"] else ""
            lines.append(
                f"  {e['old']} -> {e['twin']}  [{e['twin_status']}]  ({e['references']} reference(s)){cred}"
            )

    if doc["not_changed"]:
        lines += ["", f"Would not change ({len(doc['not_changed'])}):"]
        for item in doc["not_changed"]:
            shown = _prefix(item["repository"], item["name"])
            lines.append(f"  {shown}  [{item['status']}] {item['detail']}")

    if doc["entries_not_moved"]:
        lines += ["", f"Store entries not moved ({len(doc['entries_not_moved'])}):"]
        for item in doc["entries_not_moved"]:
            cred = f" [{item['credential']}]" if item["credential"] else ""
            lines.append(f"  {item['old']}  [{item['status']}] {item['detail']}{cred}")

    if doc["manual_review"]:
        lines += [
            "",
            f"Manual review ({len(doc['manual_review'])} non-AST occurrence(s), not edited):",
        ]
        for hit in doc["manual_review"]:
            lines.append(f"  [ ] {hit['file']}:{hit['line']} ({hit['name']})  {hit['excerpt']}")

    if doc["purgeable"]:
        lines += ["", "Old store entries after moving (as `naming purgeable` would list them):"]
        for entry in doc["purgeable"]:
            cred = f"  [{entry['credential']}]" if entry["credential"] else ""
            lines.append(f"  {entry['status']:<9} {entry['old']}  (twin {entry['twin']}){cred}")
            for held in entry["held_by"]:
                lines.append(f"    {held['file']}:{held['line']}  {held['why']}")
            for note in entry["notes"]:
                lines.append(f"    note: {note}")
            if entry["purge"]:
                lines.append(f"    to remove it (check it first): {entry['purge']}")

    lines += ["", "Projected graph diff:"]
    lines += [f"  {line}" for line in doc["diff"]["text"].rstrip("\n").splitlines()]

    if doc["steps"]:
        lines += ["", "Steps to get there (each planned against the tree as it is then):"]
        for step in doc["steps"]:
            lines.append(f"  {step['order']}. {step['summary']}")
            if step["command"]:
                lines.append(f"     {step['command']}")
    return "\n".join(lines) + "\n"
