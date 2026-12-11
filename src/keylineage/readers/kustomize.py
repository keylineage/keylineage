"""Kustomize planning: follow in-tree `resources`/`bases` and flag unfollowed or unapplied overlays.

Reads only files already scanned in memory (never opens new paths). Clean overlays pull their
bases into the overlay's Kubernetes unit; unfollowed resources or unapplied transforms mark the
affected unit uncertain so downstream linking never emits a false join or false dead candidate.
"""

from __future__ import annotations

import posixpath
import re
from collections import deque
from collections.abc import Collection, Mapping, Sequence

import yaml

from ..lines import LineIndex
from ..model import Facts, Note, Unresolved, bounded, scrubbed
from ..walk import repository_of, unit_of
from .k8s import compose as compose_yaml

READER = "kustomize"
RESOURCE_KEYS = ("resources", "bases")
UNAPPLIED_TRANSFORMS = frozenset(
    {
        "namePrefix",
        "nameSuffix",
        "namespace",
        "patches",
        "patchesStrategicMerge",
        "patchesJson6902",
        "secretGenerator",
        "components",
        "generators",
        "transformers",
        "replacements",
        "configurations",
        "helmCharts",
        "helmChartInflationGenerator",
    }
)
# Transforms that rename or move every resource of a unit together, references included: a Secret's name in
# a workload's `secretKeyRef` is rewritten with the Secret's own, so a join read from the files is still the
# join Kustomize builds. A binding under nothing else that is uncertain is kept.
RENAMES = frozenset({"namePrefix", "nameSuffix"})
CONSISTENT = frozenset({"namePrefix", "nameSuffix", "namespace", "secretGenerator"})
# Transforms that may introduce or rewrite store-backed ExternalSecret / Store definitions.
STORE_TRANSFORMS = frozenset(
    {
        "patches",
        "patchesStrategicMerge",
        "patchesJson6902",
        "components",
        "generators",
        "transformers",
        "replacements",
        "configurations",
        "helmCharts",
        "helmChartInflationGenerator",
    }
)
# A namespace a kustomization may give its objects: a plain DNS label, as Kubernetes takes it.
_NAMESPACE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_REMOTE_PREFIXES = (
    "git::",
    "gh:",
    "github.com/",
    "gitlab.com/",
    "bitbucket.org/",
    "raw.githubusercontent.com/",
)


class _Parsed:
    """Intermediate parsed state for a single kustomization directory."""

    def __init__(self, rel: str, repo: str) -> None:
        self.rel = rel
        self.repo = repo
        self.child_dirs: list[tuple[str, str, int]] = []
        self.direct_files: list[str] = []
        self.reasons: set[str] = set()
        self.store_risk = False
        # Its `namespace:`, when that is plain: applied to every object it takes in, as Kustomize does.
        self.namespace = ""
        # Its `namePrefix` and `nameSuffix`, which rename every object it takes in: not applied here.
        self.renames: set[str] = set()


def _is_non_empty(node: yaml.Node) -> bool:
    """Return whether a Kustomize YAML field value is non-empty and not null."""
    if isinstance(node, yaml.ScalarNode):
        return node.tag != "tag:yaml.org,2002:null" and bool(node.value.strip())
    return bool(getattr(node, "value", None))


def _is_remote(raw: str) -> bool:
    """Return whether a Kustomize `resources`/`bases` entry names a remote or query URL."""
    if "://" in raw or "?" in raw or raw.startswith(_REMOTE_PREFIXES):
        return True
    before_colon, sep, _after = raw.partition(":")
    return bool(sep and "@" in before_colon)


def _resolve_local(
    kdir: str, raw: str, repo: str, repositories: frozenset[str]
) -> tuple[str | None, str]:
    """Resolve a local Kustomize path inside the scanned tree and same repository.

    Returns:
        `(normalized_path, error_reason)` where `normalized_path` is `None` when unsafe or
        escaping the scanned tree / repository.
    """
    if any(ch in raw for ch in ("\0", "\n", "\r", "\\")):
        return None, "kustomize resource path is invalid"
    if _is_remote(raw):
        return None, "remote kustomize resource cannot be fetched"
    if raw.startswith("/"):
        return None, "kustomize resource lies outside the scanned tree"
    base_parts = [] if kdir == "." else kdir.split("/")
    parts = list(base_parts)
    for segment in raw.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if not parts:
                return None, "kustomize resource lies outside the scanned tree"
            parts.pop()
        else:
            parts.append(segment)
    target = "/".join(parts) or "."
    if repository_of(posixpath.join(target, "_"), repositories) != repo:
        return None, "kustomize resource lies outside this repository"
    return target, ""


def _parse_entry(
    info: _Parsed,
    raw: str,
    line: int,
    kdir: str,
    all_kdirs: Mapping[str, _Parsed],
    yaml_files: Mapping[str, object],
    repositories: frozenset[str],
    facts: Facts,
    kustomized: Collection[str] = frozenset(),
) -> None:
    """Validate and classify a single `resources` or `bases` entry for `info`.

    `kustomized` are the kustomization files, as the scan found them (`walk.kustomization_files`).
    """
    target, err = _resolve_local(kdir, raw, info.repo, repositories)
    if target is None:
        facts.unresolved.add(Unresolved(info.rel, line, READER, err, scrubbed(raw)))
        info.reasons.add("unfollowed resources")
        info.store_risk = True
        return
    if target == kdir:
        facts.unresolved.add(
            Unresolved(info.rel, line, READER, "kustomize resources form a cycle", scrubbed(raw))
        )
        info.reasons.add("cycle in resources")
        info.store_risk = True
        return
    if target in all_kdirs:
        info.child_dirs.append((target, raw, line))
        return
    if target in yaml_files:
        if target in kustomized:
            facts.unresolved.add(
                Unresolved(
                    info.rel,
                    line,
                    READER,
                    "kustomize resource names a kustomization file instead of its directory",
                    scrubbed(raw),
                )
            )
            info.reasons.add("unfollowed resources")
            info.store_risk = True
            return
        info.direct_files.append(target)
        return
    facts.unresolved.add(
        Unresolved(
            info.rel,
            line,
            READER,
            "referenced kustomize resource was not read in the scan",
            scrubbed(raw),
        )
    )
    info.reasons.add("unfollowed resources")
    info.store_risk = True


def _parse_kustomization(
    kdir: str,
    entries: list[tuple[str, str, str, LineIndex]],
    all_kdirs: Mapping[str, _Parsed],
    yaml_files: Mapping[str, object],
    repositories: frozenset[str],
    facts: Facts,
    kustomized: Collection[str] = frozenset(),
) -> _Parsed:
    """Parse one kustomization directory into `_Parsed` dependency and uncertainty state."""
    rel, text, repo, index = entries[0]
    info = _Parsed(rel, repo)
    if len(entries) > 1:
        for dup_rel, _, _, _ in entries[1:]:
            facts.unresolved.add(
                Unresolved(
                    dup_rel,
                    1,
                    READER,
                    "more than one kustomization file in this directory",
                    bounded(posixpath.basename(dup_rel)),
                )
            )
        info.reasons.add("multiple kustomization files")
        info.store_risk = True
    docs, problem = compose_yaml(text)
    if problem:
        facts.notes.add(Note(rel, problem, "kustomization not read past the error"))
        info.reasons.add(problem)
        info.store_risk = True
        return info
    if not docs:
        return info
    if len(docs) > 1 or not isinstance(docs[0], yaml.MappingNode):
        facts.unresolved.add(
            Unresolved(rel, 1, READER, "kustomization file is not a YAML mapping", bounded(rel))
        )
        info.reasons.add("malformed kustomization")
        info.store_risk = True
        return info

    for key_node, value_node in docs[0].value:
        if not isinstance(key_node, yaml.ScalarNode):
            continue
        key = key_node.value
        key_line = index.line_of(key_node.start_mark.index)
        if (
            key == "namespace"
            and isinstance(value_node, yaml.ScalarNode)
            and _NAMESPACE.fullmatch(value_node.value)
        ):
            info.namespace = value_node.value
        elif key in UNAPPLIED_TRANSFORMS and _is_non_empty(value_node):
            facts.unresolved.add(
                Unresolved(rel, key_line, READER, "kustomize transform is not applied", key)
            )
            info.reasons.add(f"unapplied: {key}")
            if key in RENAMES:
                info.renames.add(key)
            if key in STORE_TRANSFORMS:
                info.store_risk = True
        elif key in RESOURCE_KEYS:
            if isinstance(value_node, yaml.ScalarNode) and not _is_non_empty(value_node):
                continue
            if not isinstance(value_node, yaml.SequenceNode):
                facts.unresolved.add(
                    Unresolved(rel, key_line, READER, f"kustomize {key} is not a list", key)
                )
                info.reasons.add("unfollowed resources")
                info.store_risk = True
                continue
            for item in value_node.value:
                item_line = index.line_of(item.start_mark.index)
                if not isinstance(item, yaml.ScalarNode) or not item.value.strip():
                    facts.unresolved.add(
                        Unresolved(
                            rel,
                            item_line,
                            READER,
                            "kustomize resource entry is empty or not a string",
                            key,
                        )
                    )
                    info.reasons.add("unfollowed resources")
                    info.store_risk = True
                    continue
                _parse_entry(
                    info,
                    item.value.strip(),
                    item_line,
                    kdir,
                    all_kdirs,
                    yaml_files,
                    repositories,
                    facts,
                    kustomized,
                )
    return info


def _mark_cycles(parsed: Mapping[str, _Parsed], facts: Facts) -> set[tuple[str, str]]:
    """Detect cycles across kustomization `resources` edges, recording unresolved entries.

    Depth first, with a stack of its own rather than Python's: a chain of kustomizations as long as
    a tree may hold never runs out of recursion (the audit of #57, 2026-11-30).
    """
    state: dict[
        str, int
    ] = {}  # 1 while a directory's children are being walked, 2 once they all are
    cycle_edges: set[tuple[str, str]] = set()

    for start in sorted(parsed):
        if state.get(start, 0):
            continue
        state[start] = 1
        stack = [(start, iter(parsed[start].child_dirs))]
        while stack:
            u, children = stack[-1]
            step = next(children, None)
            if step is None:
                state[u] = 2
                stack.pop()
                continue
            v, raw, line = step
            v_state = state.get(v, 0)
            if v_state == 1:
                cycle_edges.add((u, v))
                facts.unresolved.add(
                    Unresolved(
                        parsed[u].rel,
                        line,
                        READER,
                        "kustomize resources form a cycle",
                        scrubbed(raw),
                    )
                )
                parsed[u].reasons.add("cycle in resources")
                parsed[u].store_risk = True
            elif v_state == 0:
                state[v] = 1
                stack.append((v, iter(parsed[v].child_dirs)))
    return cycle_edges


def _apply_namespaces(
    top: str, parsed: Mapping[str, _Parsed], cycle_edges: set[tuple[str, str]], facts: Facts
) -> set[str]:
    """The namespace each file a top-level kustomization takes in is given, as Kustomize gives it.

    A kustomization's `namespace:` is set on every object it takes in, its bases' included, after
    theirs: so the outermost one on the way down from `top` wins. A file taken in under two namespaces
    is given neither, and is listed as not applied: then the unit's reasons for doubt are returned.
    """
    given: dict[str, set[str]] = {}
    seen: set[tuple[str, str]] = set()
    queue: deque[tuple[str, str]] = deque([(top, parsed[top].namespace)])
    while queue:
        directory, namespace = queue.popleft()
        if (directory, namespace) in seen:
            continue
        seen.add((directory, namespace))
        info = parsed[directory]
        for file_rel in info.direct_files:
            given.setdefault(file_rel, set()).add(namespace)
        for child_dir, _, _ in info.child_dirs:
            if (directory, child_dir) not in cycle_edges:
                queue.append((child_dir, namespace or parsed[child_dir].namespace))
    reasons: set[str] = set()
    for file_rel, namespaces in sorted(given.items()):
        if len(namespaces) == 1:
            if namespace := next(iter(namespaces)):
                facts.kustomize_namespaces[(top, file_rel)] = namespace
            continue
        facts.unresolved.add(
            Unresolved(
                parsed[top].rel,
                1,
                READER,
                "kustomize namespace is not applied: the file is taken in under two namespaces",
                bounded(file_rel),
            )
        )
        reasons.add("unapplied: namespace")
    return reasons


def _apply_renames(
    top: str, parsed: Mapping[str, _Parsed], cycle_edges: set[tuple[str, str]], facts: Facts
) -> None:
    """The renames each file a top-level kustomization takes in is given on some way down from `top`.

    A kustomization's `namePrefix` and `nameSuffix` rename every object it takes in, its bases'
    included. keylineage does not apply them, so each file renamed so is marked: its objects' names
    in the cluster are not the file's.
    """
    seen: set[tuple[str, frozenset[str]]] = set()
    queue: deque[tuple[str, frozenset[str]]] = deque([(top, frozenset(parsed[top].renames))])
    while queue:
        directory, renames = queue.popleft()
        if (directory, renames) in seen:
            continue
        seen.add((directory, renames))
        info = parsed[directory]
        if renames:
            for file_rel in info.direct_files:
                before = facts.kustomize_renamed.get((top, file_rel), "")
                facts.kustomize_renamed[(top, file_rel)] = " and ".join(
                    sorted(set(before.split(" and ")) - {""} | renames)
                )
        for child_dir, _, _ in info.child_dirs:
            if (directory, child_dir) not in cycle_edges:
                queue.append((child_dir, renames | parsed[child_dir].renames))


def keeps_bindings(reasons: Sequence[str]) -> bool:
    """Whether a unit's bindings, as its files write them, are the ones Kustomize builds.

    True when all that is uncertain is a transform that renames or moves the whole unit together
    (`CONSISTENT`) or a resource that is not followed, which may add a binding but changes none
    read here. A patch, a component, a generator or transformer, or a kustomization not read in
    full may rewrite any binding, and then none is kept.

    Args:
        reasons: The reasons the unit is uncertain, as text; empty when it is not.

    Returns:
        True when the unit's bindings, as its files write them, are the ones Kustomize builds.
    """
    return all(
        reason == "unfollowed resources"
        or (reason.startswith("unapplied: ") and reason.removeprefix("unapplied: ") in CONSISTENT)
        for reason in reasons
    )


def plan_units(
    kustomize_files: Sequence[tuple[str, str, str, LineIndex]],
    yaml_files: Mapping[str, tuple[str, str, LineIndex]],
    roots: frozenset[str],
    repositories: frozenset[str],
    facts: Facts,
) -> dict[str, tuple[str, ...]]:
    """Resolve Kustomize `resources`/`bases` and return `(unit, ...)` for each YAML file.

    Also populates `facts.kustomize_uncertain` for any top-level unit that uses unfollowed
    resources or unapplied Kustomize transforms, and records `Unresolved`/`Note` diagnostics.

    Args:
        kustomize_files: The kustomization files, each with its text and its line index.
        yaml_files: The other YAML files, by path.
        roots: The root directories of the trees read.
        repositories: The repositories read, by name.
        facts: The facts to record in; the uncertain units are marked in it.

    Returns:
        The unit or units each YAML file belongs to, by path.
    """
    by_dir: dict[str, list[tuple[str, str, str, LineIndex]]] = {}
    for item in sorted(kustomize_files):
        kdir = posixpath.dirname(item[0]) or "."
        by_dir.setdefault(kdir, []).append(item)

    if not by_dir:
        return {
            rel: (unit_of(rel, roots, repo),) for rel, (_, repo, _) in sorted(yaml_files.items())
        }

    placeholders: dict[str, _Parsed] = {
        kdir: _Parsed(entries[0][0], entries[0][2]) for kdir, entries in by_dir.items()
    }
    # The kustomization files, as the scan found them, under another name too: a resource naming one is refused.
    kustomized = frozenset(item[0] for item in kustomize_files)
    parsed: dict[str, _Parsed] = {
        kdir: _parse_kustomization(
            kdir, entries, placeholders, yaml_files, repositories, facts, kustomized
        )
        for kdir, entries in sorted(by_dir.items())
    }
    cycle_edges = _mark_cycles(parsed, facts)

    in_degree: dict[str, int] = {kdir: 0 for kdir in parsed}
    for u, info in parsed.items():
        for v, _, _ in info.child_dirs:
            if (u, v) not in cycle_edges:
                in_degree[v] += 1

    # Top-level kustomizations are those not taken in as bases by another overlay; pure cycles
    # unreachable from any top-level kustomization stay standalone and flagged uncertain.
    roots_only = [kdir for kdir in sorted(parsed) if in_degree[kdir] == 0]
    reachable: set[str] = set(roots_only)
    walk_queue: deque[str] = deque(roots_only)
    while walk_queue:
        curr = walk_queue.popleft()
        for child_dir, _, _ in parsed[curr].child_dirs:
            if child_dir not in reachable:
                reachable.add(child_dir)
                walk_queue.append(child_dir)
    top_levels = sorted(set(roots_only) | (set(parsed) - reachable))
    for kdir, info in parsed.items():
        if info.child_dirs:
            facts.kustomize_takes[kdir] = {child for child, _, _ in info.child_dirs}

    pulling_units: dict[str, list[str]] = {}
    for top in top_levels:
        seen_dirs: set[str] = {top}
        queue: deque[str] = deque([top])
        reasons: set[str] = _apply_namespaces(top, parsed, cycle_edges, facts)
        _apply_renames(top, parsed, cycle_edges, facts)
        store_risk = False
        while queue:
            curr = queue.popleft()
            info = parsed[curr]
            reasons |= info.reasons
            store_risk = store_risk or info.store_risk
            for file_rel in info.direct_files:
                _, file_repo, _ = yaml_files[file_rel]
                own_unit = unit_of(file_rel, roots, file_repo)
                if own_unit != top:
                    pulling_units.setdefault(file_rel, []).append(top)
            for child_dir, _, _ in info.child_dirs:
                if child_dir not in seen_dirs:
                    seen_dirs.add(child_dir)
                    queue.append(child_dir)
        if reasons:
            facts.kustomize_uncertain[top] = (
                parsed[top].rel,
                tuple(sorted(reasons)),
                store_risk,
            )

    units_by_file: dict[str, tuple[str, ...]] = {}
    for rel, (_, repo, _) in sorted(yaml_files.items()):
        pulled = pulling_units.get(rel)
        if pulled:
            units_by_file[rel] = tuple(sorted(dict.fromkeys(pulled)))
        else:
            units_by_file[rel] = (unit_of(rel, roots, repo),)
    return units_by_file


__all__ = [
    "CONSISTENT",
    "READER",
    "RESOURCE_KEYS",
    "STORE_TRANSFORMS",
    "UNAPPLIED_TRANSFORMS",
    "keeps_bindings",
    "plan_units",
]
