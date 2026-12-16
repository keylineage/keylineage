"""One pass over a directory: walk, route, read, link."""

from __future__ import annotations

import concurrent.futures
import importlib
import json
import os
import re
from collections.abc import Callable, Sequence
from typing import Any, TypeVar

from . import deadcode, rendered, serving
from .lines import LineIndex
from .link import SEVERAL, link, vault_scope
from .model import (
    MARKER_KEY,
    MARKER_PREFIX,
    Edge,
    Evidence,
    Facts,
    Note,
    Unresolved,
    attrs,
    bounded,
    file_node,
)
from .progress import QUIET, Progress
from .readers import (
    actions,
    appsettings,
    buildkite,
    cpp,
    ecs,
    go,
    java,
    javascript,
    k8s,
    kustomize,
    mcp,
    nomad,
    places,
    python,
    rust,
    shell,
    sops,
    summon,
    teller,
    terraform,
    tsconfig,
    vault_agent,
    vault_template,
    written,
)
from .walk import (
    MAX_FILE_BYTES,
    Root,
    gitignored_dotenvs,
    is_buildkite_hook,
    is_c_family,
    is_compose,
    is_dockerfile,
    is_dotenv,
    is_envrc,
    is_go,
    is_java,
    is_javascript,
    is_kustomization,
    is_nomad,
    is_python,
    is_rust,
    is_shell,
    is_skill_md,
    is_spring_config,
    is_summon,
    is_teller,
    is_yaml,
    kustomization_files,
    kustomizations,
    read_text,
    repository_of,
    routed,
    unit_roots,
    walk_roots,
)

_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_EXPANSION = re.compile(r"\$\(([A-Za-z_][A-Za-z0-9_]{0,255})\)")

DEFAULT_MAX_JOBS = 16
MAX_JOBS = 64
PARALLEL_MIN_FILES = 32
PARALLEL_MIN_K8S = 32

_T = TypeVar("_T")
_R = TypeVar("_R")
_FileItem = tuple[str, str, str]
_ChunkOutput = tuple[
    Facts,
    int,
    list[tuple[str, str]],
    list[tuple[str, str, str]],
    list[tuple[str, str, str]],
]
_K8sTask = tuple[str, str, str, tuple[tuple[str, str, str], ...], bool]


AVP_BACKENDS = ("", "vault")
DATABRICKS_KIND = "databricks-secret-scopes"  # named here, not imported: the scan loads no code that runs a program


# What keylineage writes, by the value of its marker. A file is set aside as one only when the whole of it is one
# of these: a file of a repository that only starts as one would be set aside unread, and what it reads unseen.
WRITTEN = frozenset(
    {
        "graph",
        "probe",
        "inventory",
        "rotation-plan",
        "naming-plan",
        "naming-check",
        "suggestions",
        "audit",
        "pr-check",
        "evidence",
    }
)


def scan(
    root: str | Sequence[Root],
    exclude: Sequence[str] = (),
    probes: Sequence[dict[str, Any]] = (),
    avp_backend: str = "",
    deploys: Sequence[tuple[str, str]] = (),
    copies: dict[str, Any] | None = None,
    non_secrets: Sequence[str] = (),
    addresses: Sequence[tuple[str, str]] = (),
    same_key: dict[str, Any] | None = None,
    serves: Sequence[str] = (),
    progress: Progress = QUIET,
    probe_for: Sequence[tuple[str, int]] = (),
    renders: Sequence[rendered.Render] = (),
    var_files: Sequence[terraform.VarFile] = (),
    github_owners: Sequence[tuple[str, str]] = (),
    jobs: int | None = None,
) -> dict[str, Any]:
    """The graph of a directory. Reads files only; opens no connection and changes nothing.

    `root` is the directory, or several roots read as one tree (`walk.Root`): each under its `as`,
    which the graph keeps under `stated.roots` with the repositories picked, never a path.

    `probes` are probe documents already loaded (`keylineage.probes.load`): what a store itself said
    it holds, joined to what the files reference. One probe of each kind at most, since a
    reference in a file does not say which server or account it means; except Databricks, of
    which there may be one probe for each workspace, told apart by its host; and AWS and Vault,
    of which there may be one for each account and each server and namespace.

    `probe_for` states which of several probes of AWS or Vault holds what is read under a
    directory, or in a file: (directory, the probe's place in `probes`). A reference read under it means that
    probe alone, by the longest stated directory above it; one under none means every probe of
    its kind (`link._apply_several`).

    `avp_backend` states where argocd-vault-plugin placeholders in this tree read from. The
    plugin is configured outside the files that use it, so this is the operator's to say:
    `"vault"`, or nothing.

    `copies` is a statement of copies already loaded (`keylineage.copies.load`): which store entries
    hold the same credential under different names.

    `same_key` is a statement of reads already loaded (`keylineage.samekey.load`): what a person said
    of a read that may hold an entry's key. It joins nothing; the graph keeps it under `stated`.

    `serves` states which repository serves a host's API: `HOST[/BASE]=REPOSITORY`, as the
    command line gives it (`serving.parse`). An endpoint on that host is joined to the route that
    matches it, and the keys on the two sides are compared.

    `github_owners` states the organisation a root module's GitHub provider manages:
    (directory, organisation), as `--github-owner DIR=ORG` gives it. It pins the owner of each
    organisation secret the module manages, before what the files say (`terraform._github_owners`).

    `var_files` are variables files stated for root modules (`terraform.load_var_file`), read as
    Terraform's `-var-file` reads them. The graph keeps each module's directory and the file's
    SHA-256, in the order given.

    `renders` are rendered copies of charts in the tree, already loaded (`keylineage.rendered.load`):
    each document is read as the manifest of the template it came from (`rendered.py`).

    `progress` is told each part of the work as it starts and each file as it is read. It changes
    nothing in the graph.

    `deploys` states which code a directory of deployment files is for: pairs of a directory in
    the tree and the repository whose code it deploys. A name bound under that directory then
    joins the code of that repository, and is compared with it. Without a statement, a binding
    is for the code of the repository it is written in, and nothing joins across repositories.

    Args:
        root: The directory to read, or several roots read as one tree.
        exclude: Path globs to leave unread.
        probes: Probe records, already loaded.
        avp_backend: The store the operator stated argocd-vault-plugin placeholders read from; empty when not stated.
        deploys: The (directory, repository) pairs: the repository whose code each directory of deployment files deploys.
        copies: The copies statement, already loaded, or None.
        non_secrets: Store entry or environment names the operator stated are configuration.
        addresses: The (directory, repository) pairs stating which repository a directory is.
        same_key: The same-key statement, already loaded, or None.
        serves: The `HOST[/BASE]=REPOSITORY` statements, as given on the command line.
        progress: Told each part of the work as it starts, and each file as it is read.
        probe_for: The (directory, probe position) pairs stating which of several probes a directory reads.
        renders: The rendered charts, already loaded.
        var_files: The Terraform variables files stated for root modules.
        github_owners: The (directory, organisation) pairs stating the organisation a root module's GitHub provider manages.
        jobs: Worker process count for file parsing (`1` to `MAX_JOBS`), or `None` for automatic sizing.

    Returns:
        The graph, as a plain document.
    """
    workers = _effective_workers(jobs)
    explicit_parallel = jobs is not None and workers > 1
    kinds = [str(probe.get("kind", "")) for probe in probes]
    kinds = [
        f"{kind} {probe.get('host') or probe.get('workspace')}" if kind == DATABRICKS_KIND else kind
        for kind, probe in zip(kinds, probes, strict=True)
    ]
    counts = {kind: kinds.count(kind) for kind in kinds}
    for at, (kind, probe) in enumerate(zip(list(kinds), probes, strict=True)):
        if kind in SEVERAL and counts[kind] > 1:
            scope = str(probe.get("account") or "") if kind == "aws-secrets" else vault_scope(probe)
            if not scope:
                raise ValueError(
                    f"{bounded(str(probe.get('file', '')))} records no {'account' if kind == 'aws-secrets' else 'server address'}, so it cannot be told apart from another probe of its kind"
                )
            kinds[at] = f"{kind} {scope}"
    if len(set(kinds)) != len(kinds):
        raise ValueError(
            "give one probe of each kind at most; of Databricks one for each workspace, of AWS one for each account (with all its regions), "
            "and of Vault one for each server and namespace: a reference does not name its server or its account"
        )
    if avp_backend not in AVP_BACKENDS:
        raise ValueError("the argocd-vault-plugin backend can be stated as vault, or not stated")
    progress.stage("listing files")
    several = not isinstance(root, str)
    roots = [Root(root)] if isinstance(root, str) else list(root)
    files, walk_notes, repositories, where = walk_roots(roots, exclude)

    known_repositories = repositories or {"."}
    if any(routed(rel) and repository_of(rel, repositories) == "." for rel in files):
        known_repositories = repositories | {"."}

    def _check_repository(code: str) -> None:
        if code not in known_repositories:
            raise ValueError(
                f"{bounded(code)!r} is not a repository in this tree; they are: {', '.join(sorted(known_repositories))}"
            )

    def _plain_dir(directory: str) -> str:
        return re.sub(r"^(?:\./+)+", "", directory.strip("/"))

    stated: list[tuple[str, str]] = []
    for directory, code in deploys:
        directory = _plain_dir(directory)
        if (
            not directory
            or directory.startswith("../")
            or "/../" in f"/{directory}/"
            or not any(directory == "." or rel.startswith(f"{directory}/") for rel in files)
        ):
            raise ValueError(
                f"nothing was read under {bounded(directory)!r}: state a directory inside the tree that was scanned"
            )
        _check_repository(code)
        stated.append((directory, code))
    probes_for: dict[tuple[str, str], int] = {}
    for directory, at in probe_for:
        # A directory, or a file (one deployment file for each environment, side by side), that something was
        # read under: so never one above the tree's top.
        directory = _plain_dir(directory)
        if not directory or not any(
            directory == "." or rel == directory or rel.startswith(f"{directory}/") for rel in files
        ):
            raise ValueError(
                f"nothing was read under {bounded(directory)!r}: state a directory inside the tree that was scanned"
            )
        kind = str(probes[at].get("kind"))
        if kind not in SEVERAL:
            raise ValueError(
                "--probe-for states which of several AWS or Vault probes holds what a directory reads"
            )
        if probes_for.get((directory, kind), at) != at:
            raise ValueError(
                f"{bounded(directory)!r} is stated for two probes of {kind}: which one it reads is not known"
            )
        probes_for[(directory, kind)] = at
    serving_stated = [serving.parse(item) for item in serves]
    for _, _, code in serving_stated:
        _check_repository(code)
    # Which files kustomize finds under another name: each folder asked once, here.
    kustomized = kustomization_files(files, where)
    ignored_dotenvs = gitignored_dotenvs(files, where, repositories)
    units = unit_roots(files, kustomized)
    routed_files = [rel for rel in files if routed(rel, kustomized)]
    facts = Facts()
    facts.notes.update(walk_notes)
    files_read = 0
    hcl: list[tuple[str, str]] = []  # Terraform's files, read by module once all are in
    yaml_files: dict[str, tuple[str, str, LineIndex]] = {}
    kustomize_files: list[tuple[str, str, str, LineIndex]] = []
    pool: concurrent.futures.Executor | None = None
    pool_unavailable = False
    try:
        use_parallel_files = workers > 1 and (
            (explicit_parallel and len(routed_files) >= 2)
            or len(routed_files) >= PARALLEL_MIN_FILES
        )
        ran_parallel_files = False
        if use_parallel_files:
            file_items = [(rel, *where[rel]) for rel in routed_files]
            file_chunks = _partition_chunks(
                file_items, [_file_weight(item) for item in file_items], workers
            )
            order = sorted(
                range(len(file_chunks)), key=lambda idx: file_chunks[idx][1], reverse=True
            )
            chunk_args: list[tuple[object, ...]] = [
                (chunk, repositories, kustomized, ignored_dotenvs) for chunk, _ in file_chunks
            ]
            pool_workers = min(workers, len(file_chunks))
            max_in_flight = pool_workers * 2
            started = _open_and_submit(
                pool, pool_workers, _read_files_chunk, chunk_args, order, max_in_flight
            )
            if started is None:
                pool_unavailable = True
            else:
                pool, pending, cursor = started
                progress.stage("reading files", len(routed_files))

                def _advance_chunk(idx: int) -> None:
                    for _ in file_chunks[idx][0]:
                        progress.advance()

                def _merge_file_chunk(_idx: int, output: _ChunkOutput) -> None:
                    nonlocal files_read
                    chunk_facts, chunk_read, chunk_hcl, chunk_yaml, chunk_kustomize = output
                    _merge_facts(facts, chunk_facts)
                    files_read += chunk_read
                    hcl.extend(chunk_hcl)
                    for rel, text, repository in chunk_yaml:
                        yaml_files[rel] = (text, repository, LineIndex(text))
                    for rel, text, repository in chunk_kustomize:
                        index = yaml_files[rel][2] if rel in yaml_files else LineIndex(text)
                        kustomize_files.append((rel, text, repository, index))

                _drain_pending(
                    pool,
                    _read_files_chunk,
                    chunk_args,
                    order,
                    pending,
                    cursor,
                    max_in_flight,
                    _advance_chunk,
                    _merge_file_chunk,
                )
                ran_parallel_files = True
        if not ran_parallel_files:
            yaml_raw: list[tuple[str, str, str]] = []
            kustomize_raw: list[tuple[str, str, str]] = []
            for rel in progress.track("reading files", routed_files):
                base, inner = where[rel]
                files_read += _read_file(
                    rel,
                    base,
                    inner,
                    repositories,
                    kustomized,
                    ignored_dotenvs,
                    facts,
                    hcl,
                    yaml_raw,
                    kustomize_raw,
                )
            for rel, text, repository in yaml_raw:
                yaml_files[rel] = (text, repository, LineIndex(text))
            for rel, text, repository in kustomize_raw:
                index = yaml_files[rel][2] if rel in yaml_files else LineIndex(text)
                kustomize_files.append((rel, text, repository, index))
        units_by_file = kustomize.plan_units(
            kustomize_files, yaml_files, units, frozenset(repositories), facts
        )
        planned = _plan_renders(renders, yaml_files, facts)
        through_render = {document.template for _, document in planned}
        k8s_tasks: list[_K8sTask] = []
        for rel, (text, repository, _index) in sorted(yaml_files.items()):
            if rel in through_render:
                continue
            unit_specs = tuple(
                (
                    unit,
                    facts.kustomize_namespaces.get((unit, rel), ""),
                    facts.kustomize_renamed.get((unit, rel), ""),
                )
                for unit in units_by_file[rel]
            )
            k8s_tasks.append((rel, text, repository, unit_specs, False))
        for render, document in planned:
            rel = f"{document.template}{render.tag}"
            unit_specs = tuple(
                (
                    unit,
                    facts.kustomize_namespaces.get((unit, document.template), ""),
                    facts.kustomize_renamed.get((unit, document.template), ""),
                )
                for unit in units_by_file[document.template]
            )
            k8s_tasks.append(
                (rel, document.text, yaml_files[document.template][1], unit_specs, True)
            )
        use_parallel_k8s = (
            workers > 1
            and not pool_unavailable
            and len(k8s_tasks) >= 2
            and (pool is not None or explicit_parallel or len(k8s_tasks) >= PARALLEL_MIN_K8S)
        )
        ran_parallel_k8s = False
        if use_parallel_k8s:
            k8s_weights = [max(1, len(task[1])) * max(1, len(task[3])) for task in k8s_tasks]
            k8s_chunks = _partition_chunks(k8s_tasks, k8s_weights, workers)
            k8s_order = sorted(
                range(len(k8s_chunks)), key=lambda idx: k8s_chunks[idx][1], reverse=True
            )
            k8s_args: list[tuple[object, ...]] = [(chunk,) for chunk, _ in k8s_chunks]
            k8s_workers = min(workers, len(k8s_chunks))
            k8s_in_flight = k8s_workers * 2
            k8s_started = _open_and_submit(
                pool, k8s_workers, _read_k8s_chunk, k8s_args, k8s_order, k8s_in_flight
            )
            if k8s_started is not None:
                pool, k8s_pending, k8s_cursor = k8s_started
                _drain_pending(
                    pool,
                    _read_k8s_chunk,
                    k8s_args,
                    k8s_order,
                    k8s_pending,
                    k8s_cursor,
                    k8s_in_flight,
                    lambda _idx: None,
                    lambda _idx, chunk_facts: _merge_facts(facts, chunk_facts),
                )
                ran_parallel_k8s = True
        if not ran_parallel_k8s and k8s_tasks:
            _merge_facts(facts, _read_k8s_chunk(k8s_tasks))
    finally:
        if pool is not None:
            pool.shutdown(wait=True, cancel_futures=True)
    by_directory = terraform.modules(hcl)
    terraform.read_modules(
        by_directory,
        lambda directory: repository_of(by_directory[directory][0][0], repositories),
        facts,
        sorted(repositories),
        progress,
        var_files,
        github_owners,
        lambda rel: _tree_text(rel, where),
    )
    progress.stage("linking what was read")
    cpp.resolve(
        facts
    )  # a C or C++ read whose name is another file's constant, once every file is read
    k8s.resolve_configmaps(facts)
    vault_agent.resolve_template_links(facts, lambda rel: _tree_text(rel, where))
    summon.resolve(facts)
    files_read += _read_skill_markdown(files, where, repositories, facts)
    graph = link(
        facts,
        files_read,
        sorted(repositories),
        probes,
        avp_backend,
        stated,
        copies,
        non_secrets,
        addresses,
        same_key,
        serving_stated,
        sorted((directory, at) for (directory, _), at in probes_for.items()),
        sorted({(render.chart, render.sha256) for render in renders}),
    )
    if github_owners:
        graph["stated"]["github_owners"] = [
            {"directory": directory, "owner": owner} for directory, owner in sorted(github_owners)
        ]
    if var_files:
        # Each file by its digest, never its path, in the order given: the order is what Terraform reads.
        graph["stated"]["var_files"] = [
            {"directory": item.directory, "sha256": item.sha256} for item in var_files
        ]
    # Which folders are kustomizations, so a plan that takes in folders knows its overlays without the tree.
    graph["kustomizations"] = kustomizations(files, walk_notes, roots, kustomized)
    graph["kustomization_resources"] = {
        folder: sorted(taken) for folder, taken in sorted(facts.kustomize_takes.items())
    }
    if several:
        graph["stated"]["roots"] = [
            {"as": item.name, "repositories": sorted(item.repositories)}
            for item in sorted(roots, key=lambda item: item.name)
        ]
    return graph


def _tree_text(rel: str, where: dict[str, tuple[str, str]]) -> str | None:
    """A file of the tree, for Terraform's `file()`: its text, or None if no such file was walked or it cannot be read."""
    if rel not in where:
        return None
    base, inner = where[rel]
    text = read_text(base, rel, inner)
    return text if isinstance(text, str) else None


def _read_skill_markdown(
    files: Sequence[str],
    where: dict[str, tuple[str, str]],
    repositories: frozenset[str],
    facts: Facts,
) -> int:
    """Search agent skill Markdown files (e.g. `.github/skills/*/SKILL.md`) for matches of already-ingested env vars.

    Each match is evidence by the reader `skill.markdown`, and its text is the env name alone, never
    the line it is on: prose in a skill is free to quote a value next to the name (`export KEY=...`),
    and the graph, and every page made from it, must not carry that value.
    """
    skill_files = [rel for rel in files if is_skill_md(rel)]
    if not skill_files:
        return 0
    env_by_repo: dict[str, set[str]] = {}
    for node in facts.nodes.values():
        if node.kind == "env":
            na = dict(node.attrs)
            env_by_repo.setdefault(na.get("repository", "."), set()).add(na["name"])
    for edge, evidences in facts.edges.items():
        if edge.kind in ("env", "mentions", "sets") and edge.name:
            for ev in evidences:
                env_by_repo.setdefault(repository_of(ev.file, repositories), set()).add(edge.name)
    read_count = 0
    for rel in skill_files:
        text = _tree_text(rel, where)
        if text is None:
            continue
        read_count += 1
        repo = repository_of(rel, repositories)
        known = env_by_repo.get(repo)
        if not known:
            continue
        source = file_node(rel)
        for line_no, line in enumerate(text.splitlines(), 1):
            seen_on_line: set[str] = set()
            for word in _WORD.findall(line):
                if word in known and word not in seen_on_line:
                    seen_on_line.add(word)
                    facts.edge(
                        Edge(
                            facts.node(source),
                            facts.node(python.env(repo, word)),
                            "reads",
                            "",
                            attrs(how="skill-markdown"),
                        ),
                        Evidence(rel, line_no, "skill.markdown", bounded(word)),
                    )
    return read_count


def _plan_renders(
    renders: Sequence[rendered.Render],
    yaml_files: dict[str, tuple[str, str, LineIndex]],
    facts: Facts,
) -> list[tuple[rendered.Render, rendered.Document]]:
    """Each render's documents to read, by the template each came from; what cannot be placed is unresolved.

    A template a document is read for is read through the render instead of as it is written: read
    both ways, what it defines would be defined twice, and a store defined twice is no one store.
    One render of a chart: two (two environments) would define one store differently in one unit.
    """
    charts = [render.chart for render in renders]
    if len(set(charts)) != len(charts):
        raise ValueError(
            "--rendered: one render of each chart at most; read another environment's in a scan of its own"
        )
    planned: list[tuple[rendered.Render, rendered.Document]] = []
    for render in renders:
        chart = yaml_files.get(f"{render.chart}/Chart.yaml")
        if chart is None:
            raise ValueError(
                f"--rendered: {bounded(render.chart)} is not a chart read in this tree (no Chart.yaml there)"
            )
        documents, _ = k8s.compose(chart[0])
        name = k8s.scalar(k8s.child(documents[0], "name")) if documents else ""
        found, problems = rendered.documents(render, name)
        place = f"{render.chart}/Chart.yaml{render.tag}"
        for line, why, text in problems:
            facts.unresolved.add(Unresolved(place, line, rendered.READER, why, bounded(text)))
        for document in found:
            if document.template not in yaml_files:
                facts.unresolved.add(
                    Unresolved(
                        place,
                        document.line,
                        rendered.READER,
                        "its template is not one read in this tree",
                        bounded(document.template),
                    )
                )
            elif not document.hidden:  # `--hide-secret`: nothing of it is in the render
                planned.append((render, document))
    return planned


def _written_by_keylineage(text: str) -> bool:
    """Whether a file is a document keylineage wrote, with whichever line endings it was saved."""
    if not text.replace("\r\n", "\n").startswith(MARKER_PREFIX):
        return False
    try:
        document = json.loads(text)
    except (
        ValueError,
        RecursionError,
    ):  # one that nests too deeply is read as any other file (the second audit, S5)
        return False
    # A marker that is not text (a list, an object) is no kind keylineage writes, and cannot be looked for in a set.
    marker = document.get(MARKER_KEY) if isinstance(document, dict) else None
    return isinstance(marker, str) and marker in WRITTEN


def validate_jobs(jobs: int | None) -> int | None:
    """Validate a requested worker count for parallel scanning.

    Args:
        jobs: Requested worker count (`1` to `MAX_JOBS`), or `None` for automatic sizing.

    Returns:
        The validated worker count, or `None` when automatic sizing was requested.
    """
    if jobs is None:
        return None
    if isinstance(jobs, bool) or not isinstance(jobs, int) or jobs < 1 or jobs > MAX_JOBS:
        raise ValueError(f"--jobs must be a whole number from 1 to {MAX_JOBS}")
    return jobs


def _effective_workers(jobs: int | None) -> int:
    """Return the bounded worker count for `jobs` (`None` picks up to `DEFAULT_MAX_JOBS`)."""
    validated = validate_jobs(jobs)
    if validated is not None:
        return validated
    return max(1, min(os.cpu_count() or 1, DEFAULT_MAX_JOBS))


def _file_weight(item: _FileItem) -> int:
    """Bounded byte weight for a routed file without following symlinks."""
    rel, base, inner = item
    path = os.path.join(base, *(inner or rel).split("/"))
    try:
        size = os.lstat(path).st_size
    except OSError:
        return 1
    return max(1, min(size, MAX_FILE_BYTES))


def _partition_chunks(
    items: Sequence[_T],
    weights: Sequence[int],
    workers: int,
) -> list[tuple[list[_T], int]]:
    """Partition non-empty `items` into contiguous slices balanced by weight and item count."""
    target_chunks = min(len(items), max(workers * 4, workers))
    max_items = (len(items) + target_chunks - 1) // target_chunks
    target_weight = max(1, sum(weights) // target_chunks)
    chunks: list[tuple[list[_T], int]] = []
    current: list[_T] = []
    current_weight = 0
    for item, weight in zip(items, weights, strict=True):
        if current and (len(current) >= max_items or current_weight + weight > target_weight):
            chunks.append((current, current_weight))
            current = []
            current_weight = 0
        current.append(item)
        current_weight += weight
    chunks.append((current, current_weight))
    return chunks


def _create_pool(max_workers: int) -> concurrent.futures.Executor:
    """Create a spawn-based `ProcessPoolExecutor` lazily so importing `scan` stays clean."""
    mp_context = importlib.import_module("multiprocessing").get_context("spawn")
    return concurrent.futures.ProcessPoolExecutor(max_workers=max_workers, mp_context=mp_context)


def _open_and_submit(
    pool: concurrent.futures.Executor | None,
    pool_workers: int,
    fn: Callable[..., _R],
    chunk_args: Sequence[tuple[object, ...]],
    order: Sequence[int],
    max_in_flight: int,
) -> tuple[concurrent.futures.Executor, dict[concurrent.futures.Future[_R], int], int] | None:
    """Ensure a worker pool exists and submit the initial batch; return None if OS blocks spawning."""
    created = False
    pending: dict[concurrent.futures.Future[_R], int] = {}
    cursor = 0
    try:
        if pool is None:
            pool = _create_pool(pool_workers)
            created = True
        while cursor < len(order) and len(pending) < max_in_flight:
            idx = order[cursor]
            pending[pool.submit(fn, *chunk_args[idx])] = idx
            cursor += 1
        return pool, pending, cursor
    except (PermissionError, OSError):
        for future in pending:
            future.cancel()
        if created and pool is not None:
            pool.shutdown(wait=True, cancel_futures=True)
        return None


def _drain_pending(
    pool: concurrent.futures.Executor,
    fn: Callable[..., _R],
    chunk_args: Sequence[tuple[object, ...]],
    order: Sequence[int],
    pending: dict[concurrent.futures.Future[_R], int],
    cursor: int,
    max_in_flight: int,
    on_done: Callable[[int], None],
    on_merge: Callable[[int, _R], None],
) -> None:
    """Wait for submitted chunks, submit remaining ones with bounded concurrency, and merge in order."""
    completed: dict[int, _R] = {}
    next_merge = 0
    try:
        while pending:
            done, _ = concurrent.futures.wait(
                pending, return_when=concurrent.futures.FIRST_COMPLETED
            )
            for future in done:
                idx = pending.pop(future)
                completed[idx] = future.result()
                on_done(idx)
                while cursor < len(order) and len(pending) < max_in_flight:
                    next_idx = order[cursor]
                    pending[pool.submit(fn, *chunk_args[next_idx])] = next_idx
                    cursor += 1
                while next_merge in completed:
                    on_merge(next_merge, completed.pop(next_merge))
                    next_merge += 1
    except BaseException:
        for future in pending:
            future.cancel()
        raise


def _read_file(
    rel: str,
    base: str,
    inner: str,
    repositories: frozenset[str],
    kustomized: frozenset[str],
    ignored_dotenvs: frozenset[str],
    facts: Facts,
    hcl: list[tuple[str, str]],
    yaml_raw: list[tuple[str, str, str]],
    kustomize_raw: list[tuple[str, str, str]],
) -> int:
    """Read one routed file into `facts` and collector lists; return 1 if read, else 0."""
    text = read_text(base, rel, inner)
    if isinstance(text, Note):
        facts.notes.add(text)
        return 0
    if _written_by_keylineage(text):
        facts.notes.add(
            Note(rel, "keylineage-output", "a document keylineage wrote; not read as input")
        )
        return 0
    index = LineIndex(text)
    repository = repository_of(rel, repositories)
    if is_yaml(rel):
        yaml_raw.append((rel, text, repository))
    if is_kustomization(rel, kustomized):
        kustomize_raw.append((rel, text, repository))
    if actions.is_workflow(rel, repository):
        actions.read(rel, text, repository, facts, index)
    if actions.is_action(rel):
        actions.read_action(rel, text, repository, facts, index)
    if buildkite.is_pipeline(rel, repository):
        buildkite.read(rel, text, repository, facts, index)
    if is_python(rel):
        python.read(rel, text, repository, facts, index)
    if is_javascript(rel):
        javascript.read(rel, text, repository, facts)
    if is_rust(rel):
        rust.read(rel, text, repository, facts)
    if is_go(rel):
        go.read(rel, text, repository, facts)
    if is_java(rel):
        java.read(rel, text, repository, facts)
    if is_c_family(rel):
        cpp.read(rel, text, repository, facts)
    if is_shell(rel) or is_envrc(rel) or buildkite.is_hook(rel, repository):
        shell.read(rel, text, repository, facts)
    if is_compose(rel):
        places.read_compose(rel, text, repository, facts, index)
    if is_dockerfile(rel):
        places.read_dockerfile(rel, text, repository, facts)
    if is_dotenv(rel):
        places.read_dotenv(rel, text, repository, facts, gitignored=rel in ignored_dotenvs)
    if is_spring_config(rel):
        java.config(rel, text, repository, facts, index)
    if ecs.is_candidate(rel, text):
        ecs.read(rel, text, facts, index, repository)
    if appsettings.is_candidate(rel, text):
        appsettings.read(rel, text, facts, index, repository)
    if mcp.kind_of(rel) is not None:
        mcp.read(rel, text, repository, facts, index)
    if tsconfig.is_config(rel):
        tsconfig.read(rel, text, facts)
    if terraform.is_terraform(rel) or terraform.is_tfvars(rel):
        hcl.append((rel, text))
    if rel.rsplit("/", 1)[-1] == "Cargo.toml":
        rust.cargo(rel, text, facts)
    claimed_template = False
    if is_nomad(rel):
        nomad.read(rel, text, repository, facts)
        claimed_template = True
    elif vault_agent.is_candidate(rel, text):
        claimed_template = vault_agent.read(rel, text, repository, facts)
    if is_teller(rel):
        teller.read(rel, text, repository, facts, index)
    if is_summon(rel):
        summon.read(rel, text, repository, facts, index)
    if sops.is_candidate(rel, text):
        sops.read(rel, text, repository, facts, index)
    if (
        is_shell(rel)
        or is_envrc(rel)
        or is_dockerfile(rel)
        or is_dotenv(rel)
        or actions.is_workflow(rel, repository)
        or actions.is_action(rel)
        or buildkite.is_pipeline(rel, repository)
        or buildkite.is_hook(rel, repository)
    ):
        summon.collect_provider_hints(text, repository, facts)
    if (
        is_python(rel)
        or is_javascript(rel)
        or is_rust(rel)
        or is_go(rel)
        or is_java(rel)
        or is_c_family(rel)
        or is_shell(rel)
        or is_buildkite_hook(rel)
    ):
        # From the text, not the syntax tree: a file the parser refuses still names what it names.
        file_words = {word.casefold() for word in _WORD.findall(text)}
        facts.words.setdefault(repository, set()).update(file_words)
        facts.file_words[(repository, rel)] = file_words
        deadcode.analyze_file(rel, text, repository, facts)
    else:
        facts.config_words.setdefault(repository, set()).update(
            word.casefold() for word in _WORD.findall(text)
        )
    expanded = set(_EXPANSION.findall(text))
    if expanded:
        facts.expansions[rel] = expanded
    written.read(rel, text, index, facts)
    if not claimed_template:
        vault_template.read(rel, text, index, facts)
    return 1


def _read_files_chunk(
    items: Sequence[_FileItem],
    repositories: frozenset[str],
    kustomized: frozenset[str],
    ignored_dotenvs: frozenset[str] = frozenset(),
) -> _ChunkOutput:
    """Read a contiguous slice of routed files into a fresh `Facts` container."""
    chunk_facts = Facts()
    files_read = 0
    hcl: list[tuple[str, str]] = []
    yaml_raw: list[tuple[str, str, str]] = []
    kustomize_raw: list[tuple[str, str, str]] = []
    for rel, base, inner in items:
        files_read += _read_file(
            rel,
            base,
            inner,
            repositories,
            kustomized,
            ignored_dotenvs,
            chunk_facts,
            hcl,
            yaml_raw,
            kustomize_raw,
        )
    return chunk_facts, files_read, hcl, yaml_raw, kustomize_raw


def _read_k8s_chunk(tasks: Sequence[_K8sTask]) -> Facts:
    """Parse a contiguous slice of Kubernetes YAML tasks into a fresh `Facts` container."""
    chunk_facts = Facts()
    for rel, text, repository, unit_specs, run_written in tasks:
        index = LineIndex(text)
        for unit, given, renamed in unit_specs:
            k8s.read(rel, text, unit, repository, chunk_facts, index, given, renamed)
            sops.read_k8s_secret_sops(rel, text, unit, given, chunk_facts, index)
        if run_written:
            written.read(rel, text, index, chunk_facts)
            vault_template.read(rel, text, index, chunk_facts)
    return chunk_facts


def _merge_facts(target: Facts, source: Facts) -> None:
    """Merge a worker's `Facts` into `target`, preserving sequential first-writer and list order."""
    for node_id, node in source.nodes.items():
        target.nodes.setdefault(node_id, node)
    for edge, evidence in source.edges.items():
        target.edges.setdefault(edge, set()).update(evidence)
    target.unresolved.update(source.unresolved)
    target.notes.update(source.notes)
    target.stores.extend(source.stores)
    target.remote_refs.extend(source.remote_refs)
    for repository, words in source.words.items():
        target.words.setdefault(repository, set()).update(words)
    target.file_words.update(source.file_words)
    for repository, words in source.config_words.items():
        target.config_words.setdefault(repository, set()).update(words)
    target.expansions.update(source.expansions)
    target.inherits.update(source.inherits)
    target.unnamed_secret_reads.update(source.unnamed_secret_reads)
    target.places.update(source.places)
    target.workflow_envs.extend(source.workflow_envs)
    target.workflow_usage.update(source.workflow_usage)
    target.dead_reads.extend(source.dead_reads)
    target.dynamic_settings_repos.update(source.dynamic_settings_repos)
    target.crates.update(source.crates)
    target.rust_wrappers.update(source.rust_wrappers)
    target.rust_calls.extend(source.rust_calls)
    for repository, constants in source.cpp_constants.items():
        dst_repo = target.cpp_constants.setdefault(repository, {})
        for name, values in constants.items():
            dst_repo.setdefault(name, set()).update(values)
    target.cpp_reads.extend(source.cpp_reads)
    target.kustomize_uncertain.update(source.kustomize_uncertain)
    target.kustomize_namespaces.update(source.kustomize_namespaces)
    target.kustomize_renamed.update(source.kustomize_renamed)
    for folder, taken in source.kustomize_takes.items():
        target.kustomize_takes.setdefault(folder, set()).update(taken)
    target.clients_made.extend(source.clients_made)
    target.client_uses.extend(source.client_uses)
    target.sessions_made.extend(source.sessions_made)
    target.session_uses.extend(source.session_uses)
    target.header_helpers_made.extend(source.header_helpers_made)
    target.header_helper_uses.extend(source.header_helper_uses)
    target.handed_on.update(source.handed_on)
    target.ir_bindings.extend(source.ir_bindings)
    target.ir_sink_calls.extend(source.ir_sink_calls)
    target.ir_method_calls.extend(source.ir_method_calls)
    target.ir_http_refs.extend(source.ir_http_refs)
    target.generic_sdk_calls.extend(source.generic_sdk_calls)
    target.module_paths.update(source.module_paths)
    target.terraform_runs.extend(source.terraform_runs)
    for cm_id, entries in source.k8s_configmaps.items():
        dst_cm = target.k8s_configmaps.setdefault(cm_id, {})
        for key, cm_values in entries.items():
            dst_cm.setdefault(key, set()).update(cm_values)
    target.k8s_configmap_refs.extend(source.k8s_configmap_refs)
    target.k8s_secret_uncertain.extend(source.k8s_secret_uncertain)
    target.template_links.extend(source.template_links)
    for repository, providers in source.summon_providers.items():
        target.summon_providers.setdefault(repository, set()).update(providers)
    target.summon_vars.extend(source.summon_vars)
    for repository, loaders in source.local_env_loaders.items():
        target.local_env_loaders.setdefault(repository, set()).update(loaders)
    target.suppressed_defaults.update(source.suppressed_defaults)


def to_json(document: dict[str, Any]) -> str:
    """The graph as text. Sorted keys and a fixed layout: the same graph is the same bytes.

    Args:
        document: A graph document.

    Returns:
        The graph as text. The same graph is the same bytes.
    """
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
