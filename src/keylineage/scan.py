"""One pass over a directory: walk, route, read, link."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence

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
    places,
    python,
    rust,
    shell,
    terraform,
    tsconfig,
    vault_template,
    written,
)
from .walk import (
    Root,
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
    is_python,
    is_rust,
    is_shell,
    is_skill_md,
    is_spring_config,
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


AVP_BACKENDS = ("", "vault")
DATABRICKS_KIND = "databricks-secret-scopes"  # named here, not imported: the scan loads no code that runs a program


# What keylineage writes, by the value of its marker. A file is set aside as one only when the whole of it is one
# of these: a file of a repository that only starts as one would be set aside unread, and what it reads unseen.
WRITTEN = frozenset(
    {"graph", "probe", "inventory", "rotation-plan", "naming-plan", "naming-check", "suggestions"}
)


def scan(
    root: str | Sequence[Root],
    exclude: Sequence[str] = (),
    probes: Sequence[dict] = (),
    avp_backend: str = "",
    deploys: Sequence[tuple[str, str]] = (),
    copies: dict | None = None,
    non_secrets: Sequence[str] = (),
    addresses: Sequence[tuple[str, str]] = (),
    same_key: dict | None = None,
    serves: Sequence[str] = (),
    progress: Progress = QUIET,
    probe_for: Sequence[tuple[str, int]] = (),
    renders: Sequence[rendered.Render] = (),
    var_files: Sequence[terraform.VarFile] = (),
    github_owners: Sequence[tuple[str, str]] = (),
) -> dict:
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

    Returns:
        The graph, as a plain document.
    """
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
    units = unit_roots(files, kustomized)
    facts = Facts()
    facts.notes.update(walk_notes)
    files_read = 0
    hcl: list[tuple[str, str]] = []  # Terraform's files, read by module once all are in
    yaml_files: dict[str, tuple[str, str, LineIndex]] = {}
    kustomize_files: list[tuple[str, str, str, LineIndex]] = []
    for rel in progress.track("reading files", [rel for rel in files if routed(rel, kustomized)]):
        base, inner = where[rel]
        text = read_text(base, rel, inner)
        if isinstance(text, Note):
            facts.notes.add(text)
            continue
        if _written_by_keylineage(text):
            facts.notes.add(
                Note(rel, "keylineage-output", "a document keylineage wrote; not read as input")
            )
            continue
        files_read += 1
        index = LineIndex(text)
        repository = repository_of(rel, repositories)
        if is_yaml(rel):
            yaml_files[rel] = (text, repository, index)
        if is_kustomization(rel, kustomized):
            kustomize_files.append((rel, text, repository, index))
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
            places.read_dotenv(rel, text, repository, facts)
        if is_spring_config(rel):
            java.config(rel, text, repository, facts, index)
        if ecs.is_candidate(rel, text):
            ecs.read(rel, text, facts, index)
        if appsettings.is_candidate(rel, text):
            appsettings.read(rel, text, facts, index)
        if mcp.kind_of(rel) is not None:
            mcp.read(rel, text, repository, facts, index)
        if tsconfig.is_config(rel):
            tsconfig.read(rel, text, facts)
        if terraform.is_terraform(rel) or terraform.is_tfvars(rel):
            hcl.append((rel, text))
        if rel.rsplit("/", 1)[-1] == "Cargo.toml":
            rust.cargo(rel, text, facts)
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
        vault_template.read(rel, text, index, facts)
    units_by_file = kustomize.plan_units(
        kustomize_files, yaml_files, units, frozenset(repositories), facts
    )
    planned = _plan_renders(renders, yaml_files, facts)
    through_render = {document.template for _, document in planned}
    for rel, (text, repository, index) in sorted(yaml_files.items()):
        if rel in through_render:
            continue
        for unit in units_by_file[rel]:
            given = facts.kustomize_namespaces.get((unit, rel), "")
            renamed = facts.kustomize_renamed.get((unit, rel), "")
            k8s.read(rel, text, unit, repository, facts, index, given, renamed)
    for render, document in planned:
        rel = f"{document.template}{render.tag}"
        index = LineIndex(document.text)
        for unit in units_by_file[document.template]:
            given = facts.kustomize_namespaces.get((unit, document.template), "")
            renamed = facts.kustomize_renamed.get((unit, document.template), "")
            k8s.read(
                rel,
                document.text,
                unit,
                yaml_files[document.template][1],
                facts,
                index,
                given,
                renamed,
            )
        written.read(rel, document.text, index, facts)
        vault_template.read(rel, document.text, index, facts)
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
    """Search agent skill Markdown files (e.g. `.github/skills/*/SKILL.md`) for matches of already-ingested env vars."""
    skill_files = [rel for rel in files if is_skill_md(rel)]
    if not skill_files:
        return 0
    env_by_repo: dict[str, set[str]] = {}
    for node in facts.nodes.values():
        if node.kind == "env":
            na = dict(node.attrs)
            name = na.get("name", "")
            if name:
                env_by_repo.setdefault(na.get("repository", "."), set()).add(name)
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
                        Evidence(rel, line_no, line, "skill.markdown"),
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


def to_json(document: dict) -> str:
    """The graph as text. Sorted keys and a fixed layout: the same graph is the same bytes.

    Args:
        document: A graph document.

    Returns:
        The graph as text. The same graph is the same bytes.
    """
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
