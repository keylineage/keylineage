"""The command line."""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import dataclasses
import errno
import hashlib
import json
import os
import posixpath
import secrets
import signal
import stat
import sys
import time
from collections.abc import Iterator, Sequence
from datetime import UTC, date, datetime
from typing import Any

from . import (
    __version__,
    aws_probe,
    aws_reads,
    azure_entra_probe,
    azure_probe,
    clean,
    copyfind,
    evidence,
    gcp_probe,
    github_probe,
    init_workspace,
    naming,
    prcheck,
    probes,
    rendered,
    samekey,
    sarif,
    settings,
    suggest,
    tools,
    unbind,
    vault_audit,
    vault_probe,
    verify,
    whouses,
    workspace,
)
from . import classify as classify_module
from . import copies as copies_module
from . import ignore as ignore_module
from . import probe as probe_module
from . import risk as risk_module
from . import schemas as schemas_module
from .audit import audit, structured
from .diagram import markdown
from .diff import PR_KINDS, diff
from .link import apply_value_shapes
from .model import (
    _NOT_SHOWN,
    MARKER_KEY,
    SCHEMA,
    bounded,
    open_regular,
    open_to_append,
    open_to_write,
    read_json,
)
from .naming import end_state, purge
from .progress import Progress
from .readers import terraform as terraform_reader
from .remote import api as remote_api
from .remote import config as remote_config
from .remote import fetch as remote_fetch
from .remote import inventory
from .remote.discover import discover
from .report import explain, summary
from .rotate import azure, datadog, fanout, guard, http, kubernetes, recipes
from .rotate import plan as rotate_plan
from .rotate import run as rotate_run
from .scan import AVP_BACKENDS, scan, to_json, validate_jobs
from .ui import page as ui_page
from .walk import Root

INCOMPLETE = 3
BROKEN_PIPE = 141
WORKER_DIED = "a worker process ended abruptly (killed, or out of memory); run again, or with -j 1"
AUDIT_FORMATS = ("text", "json", "sarif", "csv", "otel")
EVIDENCE_FORMATS = ("json", "csv", "otel")

MAX_GRAPH_BYTES = 256 * 1024 * 1024

# The kinds of probe that take each option, by its name in the parsed arguments: any other kind is refused one.
_ALL_ASKED = (
    probe_module.KIND,
    vault_probe.KIND,
    github_probe.KIND,
    aws_probe.KIND,
    azure_probe.KIND,
    azure_entra_probe.KIND,
    gcp_probe.KIND,
    aws_reads.KIND,
)
_PROBE_OPTIONS: dict[str, tuple[str, tuple[str, ...]]] = {
    "pause": ("--pause", _ALL_ASKED),
    "workspace": ("--workspace", (probe_module.KIND,)),
    "max_scopes": ("--max-scopes", (probe_module.KIND,)),
    "server": ("--server", (vault_probe.KIND,)),
    "mount": ("--mount", (vault_probe.KIND,)),
    "metadata": ("--metadata", (vault_probe.KIND,)),
    "max_requests": ("--max-requests", (vault_probe.KIND, github_probe.KIND)),
    "host": ("--host", (github_probe.KIND,)),
    "profile": ("--profile", (probe_module.KIND, aws_probe.KIND, aws_reads.KIND)),
    "max_vaults": ("--max-vaults", (azure_probe.KIND,)),
    "max_apps": ("--max-apps", (azure_entra_probe.KIND,)),
    "region": ("--region", (aws_probe.KIND, aws_reads.KIND)),
    "all_regions": ("--all-regions", (aws_probe.KIND, aws_reads.KIND)),
    "days": ("--days", (aws_reads.KIND,)),
    "max_events": ("--max-events", (aws_reads.KIND,)),
    "log": ("--log", (vault_audit.KIND,)),
    "project": ("--project", (gcp_probe.KIND,)),
    "location": ("--location", (gcp_probe.KIND,)),
    "repository": ("--repository", (github_probe.KIND,)),
    "inventory": ("--inventory", (github_probe.KIND,)),
}
# Why a run's log cannot be opened, said plainly: what is at its place is not a file to append to.
NOT_A_LOG = {
    errno.ELOOP: "it is a link, which is not followed",
    errno.ENXIO: "it is a FIFO",
    errno.EISDIR: "it is a folder",
}


ALREADY_MADE = (
    "a probe and what you state are joined when a directory is read; this graph was already made"
)
NOT_LEFT_OUT = "--exclude leaves files unread when a directory is read; this graph was already made"

# Said before any value is read, by `copies verify` and `copies find`.
READING = "keylineage: reading each copy's value into a keyed digest. A store records the read: Secrets Manager's last-retrieved date becomes today.\n"
# Said before any value is read, by `classify --read-values`.
CLASSIFYING = (
    "keylineage: reading each remote entry's value into an isolated shape classifier. "
    "A store records the read: Secrets Manager's last-retrieved date becomes today, "
    "and Vault audit logs record the access.\n"
)
# What an option says of itself wherever a command takes it: one wording, so `--help` and the command reference agree.
HELP_EXCLUDE = "a path glob to leave unread (`**` crosses directories); may be repeated"
HELP_EXCLUDE_TREE = (
    HELP_EXCLUDE + ". Taken when a directory is read, and refused with a saved graph"
)
HELP_PROBE = (
    "a probe written by `keylineage probe`, to join with what the files reference; may be repeated"
)
HELP_AVP = "where argocd-vault-plugin placeholders in this tree read from, when you know"
HELP_DEPLOYS = (
    "a directory of deployment files, and the repository whose code it deploys; may be repeated"
)
HELP_COPIES = (
    "a statement of which store entries hold the same credential under different names (TOML)"
)
HELP_SAME_KEY = "a statement of which reads hold an entry's key, or another: what was said of what `who-uses` lists as possible (TOML)"
HELP_TITLE = "the heading of the page written (default: %(default)s)"
HELP_JOBS = (
    "worker processes to scan files with (default: automatic, up to 16; 1 for single-process)"
)

# What the progress line says while a command that has its graph makes what it prints.
MAKING = {
    "audit": "making the audit",
    "who-uses": "finding who uses it",
    "explain": "finding it in the graph",
    "diagram": "drawing the chart",
    "ui": "making the page",
}


def _load_graph(path: str, *, allow_projected: bool = True) -> dict[str, Any]:
    document = read_json(path, MAX_GRAPH_BYTES, "graph")
    # A probe record, an inventory or a plan is a keylineage document too, and none of them is a graph.
    if not isinstance(document, dict) or document.get(MARKER_KEY) != "graph":
        raise ValueError("the graph file is not a keylineage graph")
    if "projected" in document and not isinstance(document["projected"], bool):
        raise ValueError("the graph file's projected field must be true or false")
    if not allow_projected and document.get("projected"):
        raise ValueError(
            "this graph is a projection (naming plan --end-state) and names twins that may not exist yet; a real scan graph is required"
        )
    major = str(document.get("schema", "")).split(".", 1)[0]
    if major != SCHEMA.split(".", 1)[0]:
        raise ValueError(
            f"the graph file has schema {document.get('schema')!r}; this build reads {SCHEMA}"
        )

    def records(key: str, text_fields: tuple[str, ...]) -> list[Any]:
        found = document.get(key, [])
        if not isinstance(found, list) or not all(
            isinstance(item, dict)
            and all(isinstance(item.get(field), str) for field in text_fields)
            for item in found
        ):
            raise ValueError(f"the graph file's {key} are not as keylineage writes them")
        return found

    for item in [*records("nodes", ("id", "kind")), *records("edges", ("src", "dst", "kind"))]:
        if not isinstance(item.get("attrs", {}), dict):
            raise ValueError("the graph file's attrs are not as keylineage writes them")
        evidence = item.get("evidence", [])
        if not isinstance(evidence, list) or not all(isinstance(place, dict) for place in evidence):
            raise ValueError("the graph file's evidence is not as keylineage writes it")
        if not all(isinstance(place.get("reader", ""), str) for place in evidence):
            raise ValueError("the graph file's evidence is not as keylineage writes it")
    gaps = records("gaps", ("kind", "node"))
    if not all(
        isinstance(gap.get("code") or [], list) and isinstance(gap.get("visibility", ""), str)
        for gap in gaps
    ):
        raise ValueError("the graph file's gaps are not as keylineage writes them")
    for key in ("unresolved", "notes", "probes"):
        records(key, ())
    if not all(isinstance(note.get("kind", ""), str) for note in document.get("notes", [])):
        raise ValueError("the graph file's notes are not as keylineage writes them")
    if not isinstance(document.get("files", {}), dict):
        raise ValueError("the graph file's files are not as keylineage writes them")
    repositories = document.get("repositories", [])
    if not isinstance(repositories, list) or not all(
        isinstance(name, str) for name in repositories
    ):
        raise ValueError("the graph file's repositories are not as keylineage writes them")
    stated = document.get("stated", {})
    deploys = stated.get("deploys", []) if isinstance(stated, dict) else None
    if not isinstance(deploys, list) or not all(isinstance(pair, dict) for pair in deploys):
        raise ValueError("the graph file's stated links are not as keylineage writes them")
    same_key = stated.get("same_key") or {}
    reads = same_key.get("reads") or [] if isinstance(same_key, dict) else None
    if not isinstance(reads, list) or not all(isinstance(item, dict) for item in reads):
        raise ValueError("the graph file's stated links are not as keylineage writes them")
    return document


def _repos(args: argparse.Namespace) -> int:
    """Ask each source which repositories to read; with `fetch`, bring them into the work folder.

    Each host is asked through its own tool (`gh`, `glab`), and git takes credentials from a
    credential helper. No credential passes through this process.
    """
    sources = remote_config.load(args.config)
    fetched: list[remote_fetch.Fetched] = []
    unlisted: list[str] = []
    with Progress(sys.stderr) as progress:
        progress.stage("listing repositories", unit="requests")
        run = progress.counted(remote_api.run_cli)
        discoveries = [
            discover(source, remote_api.cli_transport(source, run)) for source in sources
        ]
        if args.repos_command == "fetch":
            os.makedirs(args.into, exist_ok=True)
            helpers = {source.host: remote_fetch.helper_for(source) for source in sources}
            chosen = [repository for found in discoveries for repository in found.repositories]
            fetched = remote_fetch.fetch_all(
                chosen, args.into, helpers, remote_fetch.run_git, progress
            )
    if args.repos_command == "fetch":
        unlisted = sorted(
            set(remote_fetch.clones_under(args.into)) - {item.directory for item in fetched}
        )
    document = inventory.to_document(discoveries, fetched, unlisted)
    if args.repos_command == "fetch":
        with open_to_write(os.path.join(args.into, inventory.INVENTORY_FILE)) as handle:
            handle.write(to_json(document))
    if args.json == "-":
        sys.stdout.write(to_json(document))
    else:
        if args.json:
            with open_to_write(args.json) as handle:
                handle.write(to_json(document))
        sys.stdout.write(inventory.summary(document))
    return 0 if inventory.complete(document) else INCOMPLETE


def _verify(args: argparse.Namespace) -> int:
    """0: every credential's copies agree; 1: one holds another value; 2: an error, nothing compared; 3: one could not be compared.

    An error is never 1, which says the copies differ (the second audit, contracts).
    """
    try:
        return _verify_copies(args)
    except (OSError, ValueError) as err:
        sys.stderr.write(f"keylineage: {err}\n")
        return 2


def _read_options(args: argparse.Namespace, known: dict[str, str] | None = None) -> verify.Options:
    """How copies are read, as `copies verify` and `copies find` are told: the aws profile and region, and each workspace's profile.

    `known` is each Databricks workspace's profile where a graph records the one its probe asked with: one given here is taken over it.
    """
    for name, value in (("aws-profile", args.aws_profile), ("aws-region", args.aws_region)):
        if value and not verify.PROFILE.fullmatch(value):
            raise ValueError(f"--{name} must be a plain name")
    profiles: dict[str, str] = {}
    for pair in args.databricks_profile:
        host, separator, profile = pair.partition("=")
        if (
            not separator
            or not verify.HOST.fullmatch(host)
            or not verify.PROFILE.fullmatch(profile)
        ):
            raise ValueError(
                "--databricks-profile is HOST=PROFILE: a workspace's host, and a profile's plain name"
            )
        profiles[host] = profile
    return verify.Options(args.aws_profile, args.aws_region, {**(known or {}), **profiles})


def _find_copies(args: argparse.Namespace) -> int:
    """The copies of one credential nobody stated, found by what they hold. 0: every candidate was compared; 3: one could not be."""
    if args.show_part and not args.read_values:
        raise ValueError("--show-part shows a part of each value read: give --read-values with it")
    with Progress(sys.stderr) as progress:
        if os.path.isdir(args.source) or workspace.is_workspace(args.source):
            document, _ = _scan(args.source, args, progress)
        else:
            progress.stage("reading the graph")
            document = _load_graph(args.source, allow_projected=False)
        found = copyfind.candidates(document, args.provider, args.entry, args.all)
    options = _read_options(args, copyfind.profiles(document))
    if not found:
        sys.stdout.write(
            "No store entry in the graph is a candidate: none is sent to that provider or named for it. "
            "Name one with --entry, or give --all.\n"
        )
        return 0
    if not args.read_values:
        sys.stdout.write(
            copyfind.plan(found, options)
            + "Nothing was read. Give --read-values to compare: each value goes from its store's tool to a digest, and not through keylineage.\n"
        )
        return 0
    sys.stderr.write(READING)
    if args.show_part:
        sys.stderr.write(
            "keylineage: --show-part: a part of each value is printed below, for you alone; it is written to no file.\n"
        )
    readable = sum(not isinstance(copyfind.how_to_read(one, options), str) for one in found)
    with Progress(sys.stderr) as progress:
        progress.stage("comparing candidates", readable)
        text, code = copyfind.find(
            found,
            options,
            copyfind.stated_copies(document),
            args.provider,
            args.show_part,
            progress.counted(copyfind.run_each),
        )
    sys.stdout.write(text)
    return code


def _verify_copies(args: argparse.Namespace) -> int:
    if args.copies_command == "find":
        return _find_copies(args)
    options = _read_options(args)
    stated = copies_module.load(args.copies)["copies"]
    if args.label:
        unknown = sorted(set(args.label) - {label for label, _, _ in stated})
        if unknown:
            raise ValueError(f"{unknown[0]!r} is not a credential the statement names")
        stated = [item for item in stated if item[0] in args.label]
    if not args.read_values:
        sys.stdout.write(
            verify.plan(stated, options)
            + "Nothing was read. Give --read-values to compare: each value goes from its store's tool to a digest, and not through keylineage.\n"
        )
        return 0
    sys.stderr.write(READING)
    # A copy with no command to read it by is said so at once: only the others are waited for.
    readable = sum(
        not isinstance(verify.how_to_read(entry, options), str) for _, entry, _ in stated
    )
    with Progress(sys.stderr) as progress:
        progress.stage("comparing copies", readable)
        text, code = verify.verify(stated, options, progress.counted(verify.run_pair))
    sys.stdout.write(text)
    return code


def _classify(args: argparse.Namespace) -> int:
    """0: every candidate was classified (or dry-run plan printed); 2: an error; 3: one could not be classified."""
    try:
        return _classify_values(args)
    except (OSError, ValueError) as err:
        sys.stderr.write(f"keylineage: {err}\n")
        return 2


def _classify_values(args: argparse.Namespace) -> int:
    if args.json and not args.read_values:
        raise ValueError(
            "--json writes classified remote shapes into a graph: give --read-values with it"
        )
    with Progress(sys.stderr) as progress:
        if os.path.isdir(args.source) or workspace.is_workspace(args.source):
            document, _ = _scan(args.source, args, progress)
        else:
            progress.stage("reading the graph")
            document = _load_graph(args.source, allow_projected=False)
        found = classify_module.candidates(document, args.entry, args.all)
    options = _read_options(args, classify_module.profiles(document))
    if not found:
        if args.json == "-":
            sys.stdout.write(to_json(document))
            return 0
        if args.json:
            with open_to_write(args.json) as handle:
                handle.write(to_json(document))
        sys.stdout.write(
            "No remote store entry in the graph is an ambiguous candidate. "
            "Name one with --entry, or give --all.\n"
        )
        return 0
    if not args.read_values:
        sys.stdout.write(
            classify_module.plan(found, options)
            + "Nothing was read. Give --read-values to classify: each value goes from its store's tool to an isolated classifier, and not through keylineage.\n"
        )
        return 0
    sys.stderr.write(CLASSIFYING)
    readable = sum(not isinstance(classify_module.how_to_read(one, options), str) for one in found)
    with Progress(sys.stderr) as progress:
        progress.stage("classifying remote values", readable)
        shapes, text, code = classify_module.classify(
            found,
            options,
            progress.counted(classify_module.run_classify),
        )
    if args.json:
        updated = apply_value_shapes(document, shapes)
        if args.json == "-":
            sys.stdout.write(to_json(updated))
            return code
        with open_to_write(args.json) as handle:
            handle.write(to_json(updated))
    sys.stdout.write(text)
    return code


def _resolve_ignore(source: str, args: argparse.Namespace) -> ignore_module.IgnoreFile | None:
    """Resolve the active `.keylineage-ignore.toml` from flags, workspace, or root auto-discovery."""
    explicit = getattr(args, "ignore", "")
    disabled = getattr(args, "no_ignore", False)
    if disabled:
        if explicit:
            raise ValueError("--ignore and --no-ignore cannot be used together")
        return None
    ws_ignore = ""
    auto_root = ""
    if workspace.is_workspace(source):
        loaded = workspace.load(source)
        ws_ignore = loaded.ignore
        if not ws_ignore and loaded.root:
            auto_root = loaded.root
    elif os.path.isdir(source):
        auto_root = source
    if ws_ignore and explicit:
        raise ValueError("--ignore is given by the workspace and on the command line: say it once")
    chosen = explicit or ws_ignore or (ignore_module.discover(auto_root) if auto_root else "")
    return ignore_module.load(chosen) if chosen else None


def _resolve_as_of(
    args: argparse.Namespace, ignore_file: ignore_module.IgnoreFile | None
) -> date | None:
    """Resolve the calendar date used for checking suppression expiry dates."""
    raw = getattr(args, "as_of", "")
    if raw:
        return ignore_module.validate_day(raw, "--as-of")
    if ignore_file is not None and any(r.expires_date is not None for r in ignore_file.rules):
        return datetime.now(UTC).date()
    return None


def _init(args: argparse.Namespace) -> int:
    """Auto-discover a workspace, optional Helm renders, and optional baseline file."""
    if not os.path.isdir(args.root):
        raise ValueError(f"{bounded(args.root)} is not a directory")
    root_abs = os.path.abspath(args.root)
    stdout_only = args.out == "-"
    if stdout_only and args.baseline:
        raise ValueError("--out - cannot be combined with --baseline")
    out_path = (
        ""
        if (args.dry_run or stdout_only)
        else (args.out or os.path.join(args.root, init_workspace.DEFAULT_WORKSPACE))
    )
    out_dir = os.path.dirname(os.path.abspath(out_path)) if out_path else root_abs
    if out_path and os.path.lexists(out_path) and not args.force:
        raise ValueError(
            f"{bounded(out_path)} already exists: pass --force to overwrite, or choose another path with --out"
        )
    baseline_path = ""
    if args.baseline:
        baseline_path = args.baseline_out or os.path.join(out_dir, ignore_module.DEFAULT_NAME)
        if not args.dry_run and os.path.lexists(baseline_path) and not args.force:
            raise ValueError(
                f"{bounded(baseline_path)} already exists: pass --force to overwrite, or choose another path with --baseline-out"
            )
    if args.min_risk:
        risk_module.validate_tier(args.min_risk)
    if args.baseline_expires:
        ignore_module.validate_day(args.baseline_expires, "--baseline-expires")

    with Progress(sys.stderr) as progress:
        progress.stage("discovering workspace")
        found = init_workspace.discover(
            args.root,
            out_dir=out_dir,
            exclude=args.exclude,
            include_suggestions=not args.no_suggestions,
            render_helm=args.render_helm,
            renders_dir=args.renders_dir,
            runner=probe_module.run_tool,
        )
        progress.stage("scanning discovered workspace")
        loaded_renders = [
            rendered.load(f"{chart}={os.path.normpath(os.path.join(out_dir, path))}")
            for chart, path in found.rendered
        ]
        loaded_probes = [
            probes.load(os.path.normpath(os.path.join(out_dir, path))) for path in found.probes
        ]
        loaded_vars = [
            terraform_reader.load_var_file(
                f"{tf_dir}={os.path.normpath(os.path.join(out_dir, path))}"
            )
            for tf_dir, path in found.var_files
        ]
        loaded_copies = (
            _copies(os.path.normpath(os.path.join(out_dir, found.copies))) if found.copies else None
        )
        loaded_same = (
            _same_key(os.path.normpath(os.path.join(out_dir, found.same_key)))
            if found.same_key
            else None
        )
        document = scan(
            root_abs,
            found.exclude,
            loaded_probes,
            deploys=_deploys([stmt for stmt, _ in found.deploys]),
            copies=loaded_copies,
            addresses=_addresses([f"{d}={a}" for d, a in found.addresses]),
            same_key=loaded_same,
            serves=[stmt for stmt, _ in found.serves],
            progress=progress,
            renders=loaded_renders,
            var_files=loaded_vars,
            jobs=args.jobs,
        )
        recommended = init_workspace.recommend_probes(document)
        baseline_count = 0
        baseline_text = ""
        ignore_rel = found.ignore
        if args.baseline:
            report = structured(document, min_risk=args.min_risk)
            baseline_count = len(report["findings"])
            baseline_text = ignore_module.render_baseline(
                report["findings"],
                reason=args.baseline_reason,
                expires=args.baseline_expires,
            )
            ignore_rel = init_workspace._rel_posix(os.path.abspath(baseline_path), out_dir)
        found = dataclasses.replace(
            found,
            ignore=ignore_rel,
            recommended_probes=recommended,
        )
        toml_text = init_workspace.render_toml(found)
        if not args.dry_run and not stdout_only:
            with open_to_write(out_path) as handle:
                handle.write(toml_text)
            workspace.load(out_path)
            if args.baseline:
                with open_to_write(baseline_path) as handle:
                    handle.write(baseline_text)
                ignore_module.load(baseline_path)

    if stdout_only:
        sys.stdout.write(toml_text)
        return 0
    sys.stdout.write(
        init_workspace.render_summary(
            found,
            workspace_path=out_path or os.path.join(args.root, init_workspace.DEFAULT_WORKSPACE),
            baseline_path=baseline_path if (args.baseline and not args.dry_run) else "",
            baseline_count=baseline_count,
            dry_run=args.dry_run,
        )
    )
    if args.dry_run:
        sys.stdout.write("\n" + toml_text)
    return 0


def _pr_check(args: argparse.Namespace) -> int:
    """0: the change makes no finding of the kinds asked; 1: it makes one or more; 2: the check could not be made."""
    try:
        ignore_file = _resolve_ignore(args.root, args)
        as_of = _resolve_as_of(args, ignore_file)
        # A root that is no repository fails where git is asked to check out the base in it.
        with Progress(sys.stderr) as progress:
            text, found = prcheck.check(
                args.root,
                args.base,
                tuple(args.kind) or PR_KINDS,
                [probes.load(path) for path in args.probe],
                addresses=_addresses(args.address),
                progress=progress,
                output_format=args.format,
                ignore_file=ignore_file,
                as_of=as_of,
            )
        if args.out:
            with open_to_write(args.out) as handle:
                handle.write(text)
    except (prcheck.CheckError, OSError, ValueError) as err:
        sys.stderr.write(f"keylineage: {err}\n")
        return 2
    sys.stdout.write(text)
    return 1 if found else 0


def _naming_policy(path: str | None) -> naming.Policy:
    """Load `path`, or return the default naming policy and confirm it on stderr."""
    if path is not None:
        return naming.load_policy(path)
    policy = naming.default_policy()
    schema = policy.separator.join(s.upper() for s in policy.default_schema.segments)
    optional = ", ".join(f"{policy.separator}{s.upper()}" for s in policy.default_schema.optional)
    sys.stderr.write(f"keylineage: using default naming policy: {schema} (optional {optional})\n")
    return policy


def _workspace_not_taken(path: str) -> ValueError:
    """The refusal of a workspace file by `naming plan`, `purgeable` and `apply`.

    The three name the files of one repository: a plan's edits, what may be purged, and where they
    are applied. A workspace names a tree to read, of one root or several, and is not taken in its place.
    """
    return ValueError(
        f"{bounded(path)} is a workspace file, which is not taken here: give the directory of one repository"
    )


def _naming(args: argparse.Namespace) -> int:
    """Check naming compliance, build a deterministic rename plan, or apply an approved plan."""
    if args.naming_command == "check":
        tree = os.path.isdir(args.source) or workspace.is_workspace(args.source)
        with Progress(sys.stderr) as progress:
            if tree:
                policy = _naming_policy(args.policy)
                root, given = _inputs(args.source, args)
                # `[naming].non_secrets` names configuration its keys never hold: the scan is told too.
                given["non_secret"] += [*policy.non_secrets]
                document, _ = _read_tree(root, given, args, progress)
                progress.stage("checking names")
                words = naming.collect_repo_words(root, given["exclude"])
            else:
                if args.probe or args.avp_backend or args.deploys or args.copies or args.non_secret:
                    raise ValueError(ALREADY_MADE)
                if args.exclude:
                    raise ValueError(NOT_LEFT_OUT)
                policy = _naming_policy(args.policy)
                progress.stage("reading the graph")
                document = _load_graph(args.source)
                words = None
                progress.stage("checking names")
            report = naming.evaluate(
                document, policy, args.repository, extra_words=words, all_names=args.all_names
            )
        sys.stdout.write(
            naming.check_json(report) if args.format == "json" else naming.check_text(report)
        )
        return 0
    if args.naming_command == "purgeable":
        if workspace.is_workspace(args.root):
            raise _workspace_not_taken(args.root)
        if not os.path.isdir(args.root):
            raise ValueError(f"{args.root} is not a directory")
        policy = _naming_policy(args.policy)
        loaded = [probes.load(path) for path in args.probe]
        with Progress(sys.stderr) as progress:
            document = scan(
                args.root,
                args.exclude,
                loaded,
                args.avp_backend,
                _deploys(args.deploys),
                _copies(args.copies),
                progress=progress,
            )
            if args.policy is None:
                # As `plan --entries` without --policy: the providers the scan proves are declared, so a twin it moved to is one here.
                policy = naming.derive_default_policy(document)
            progress.stage("finding what refers to each old entry")
            log = purge.purgeable(os.path.abspath(args.root), document, policy, args.credential)
        if args.out:
            with open_to_write(args.out) as handle:
                handle.write(json.dumps(log, indent=2, sort_keys=True) + "\n")
        sys.stdout.write(
            json.dumps(log, indent=2, sort_keys=True) + "\n"
            if args.format == "json"
            else purge.render(log)
        )
        return 0
    if args.naming_command == "plan":
        if workspace.is_workspace(args.root):
            raise _workspace_not_taken(args.root)
        if not os.path.isdir(args.root):
            raise ValueError(f"{args.root} is not a directory")
        if args.end_state:
            if (
                args.entries
                or args.credential
                or args.mode is not None
                or args.scope is not None
                or args.out
            ):
                raise ValueError(
                    "--end-state shows the projected end state and writes no plan: --entries, --credential, --mode, --scope and --out do not apply"
                )
            policy = _naming_policy(args.policy)
            loaded = [probes.load(path) for path in args.probe]
            with Progress(sys.stderr) as progress:
                projected = end_state.build_end_state(
                    args.root,
                    policy,
                    policy.raw_toml,
                    names=args.name,
                    exclude=args.exclude,
                    probes=loaded,
                    avp_backend=args.avp_backend,
                    deploys=_deploys(args.deploys),
                    copies=_copies(args.copies),
                    progress=progress,
                    rewrite_default_reads=args.rewrite_default_reads,
                    rename_globals=args.rename_globals,
                    root_display=args.root,
                    policy_display=args.policy or "",
                    probe_displays=args.probe,
                    copies_display=args.copies,
                    derive_default=(args.policy is None),
                )
            if args.graph_out:
                with open_to_write(args.graph_out) as handle:
                    handle.write(to_json(projected.projected_graph))
            fmt = args.format or "text"
            sys.stdout.write(
                end_state.end_state_to_json(projected)
                if fmt == "json"
                else end_state.render_end_state(projected)
            )
            return 0
        if args.graph_out or args.format is not None:
            raise ValueError("--graph-out and --format are only for --end-state")
        if args.entries != bool(args.credential):
            raise ValueError(
                "--entries needs --credential LABEL, the credential whose entries' references move; --credential is only for --entries"
            )
        if args.entries and (
            args.name
            or args.mode is not None
            or args.scope is not None
            or args.rewrite_default_reads
            or args.rename_globals
        ):
            raise ValueError(
                "--entries moves references to store entries, not names: --name, --mode, --scope, --rewrite-default-reads and --rename-globals do not apply"
            )
        mode = args.mode or "introduce"
        scope = args.scope or "all"
        policy = _naming_policy(args.policy)
        loaded = [probes.load(path) for path in args.probe]
        with Progress(sys.stderr) as progress:
            plan = (
                naming.build_entries_plan(
                    args.root,
                    policy,
                    policy.raw_toml,
                    args.credential,
                    exclude=args.exclude,
                    probes=loaded,
                    avp_backend=args.avp_backend,
                    deploys=_deploys(args.deploys),
                    copies=_copies(args.copies),
                    progress=progress,
                    derive_default=(args.policy is None),
                )
                if args.entries
                else None
            ) or naming.build_plan(
                args.root,
                policy,
                policy.raw_toml,
                names=args.name,
                mode=mode,
                scope=scope,
                exclude=args.exclude,
                probes=loaded,
                avp_backend=args.avp_backend,
                deploys=_deploys(args.deploys),
                copies=_copies(args.copies),
                progress=progress,
                rewrite_default_reads=args.rewrite_default_reads,
                rename_globals=args.rename_globals,
                derive_default=(args.policy is None),
            )
        if args.out:
            with open_to_write(args.out) as handle:
                handle.write(naming.plan_to_json(plan))
        sys.stdout.write(naming.render_plan(args.root, plan, args.out or "rename-plan.json"))
        return 0
    if workspace.is_workspace(args.root):
        raise _workspace_not_taken(args.root)
    plan = naming.load_plan(args.plan)
    loaded = [probes.load(path) for path in args.probe]
    with Progress(sys.stderr) as progress:
        result = naming.apply_plan(
            plan,
            approve=args.approve,
            root=args.root,
            probes=loaded,
            copies=_copies(args.copies),
            create_pr=args.pr,
            base=args.base,
            draft=args.draft,
            progress=progress,
        )
    sys.stdout.write(
        f"keylineage naming apply: updated {len(result.files_written)} file(s) (verified, plan {result.plan_hash})\n"
    )
    for rel in result.files_written:
        sys.stdout.write(f"  {rel}\n")
    for pr in result.pull_requests:
        sys.stdout.write(f"  PR ({pr.repository}, {pr.branch}): {pr.url}\n")
    return 0


def _load_plan(path: str) -> rotate_plan.Plan:
    return rotate_plan.from_document(read_json(path, MAX_GRAPH_BYTES, "plan"))


def _aws_profile(args: argparse.Namespace) -> tuple[str, str]:
    """Determine the AWS profile for a probe and where it came from.

    Resolves `--profile`, then `AWS_PROFILE`. With neither the profile is empty and the `aws` CLI is given none,
    since a profile named explicitly makes it ignore credentials held in the environment.
    """
    if args.profile:
        return args.profile, "--profile"
    if os.environ.get("AWS_PROFILE"):
        return os.environ["AWS_PROFILE"], "AWS_PROFILE"
    return "", "environment"


def _own_options(args: argparse.Namespace) -> None:
    """Refuse an option the kind of probe asked for does not take, as `rotate plan` does, before anything is asked."""
    for dest, (flag, kinds) in _PROBE_OPTIONS.items():
        if getattr(args, dest) != args.probe_defaults[dest] and args.what not in kinds:
            raise ValueError(
                f"{flag} is not an option of probe {args.what}; it is for {', '.join(kinds)}"
            )
    if args.all_regions and args.region:
        raise ValueError("--region and --all-regions are two ways to name the regions: give one")
    if args.what == vault_audit.KIND and args.log and _same_file(args.log, args.out):
        raise ValueError(
            "--out names the same file as --log: the record would overwrite the log it reads"
        )


def _same_file(first: str, second: str) -> bool:
    """Whether two paths name one file (a link or a second name for it too); false when either is not there."""
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def _probe(args: argparse.Namespace) -> int:
    """Ask a store what it holds that this login can see, slowly, and write down every answer."""
    _own_options(args)
    if (
        args.what != vault_audit.KIND
    ):  # a log is read, not asked: and its record may be written over the log's name
        _can_write(
            args.out
        )  # before the first request: a record that cannot be written is not worth asking for
    with Progress(sys.stderr) as progress:
        if args.what == vault_audit.KIND:  # a log is read: no tool is run
            progress.stage("reading the log")
        else:
            progress.stage(f"asking {args.what}", unit="tool calls")
        document, shown = _ask(args, progress.counted(probe_module.run_tool))
    with open_to_write(args.out) as handle:
        handle.write(to_json(document))
    sys.stdout.write(shown)
    return 0 if document["complete"] else INCOMPLETE


def _can_write(path: str) -> None:
    """Refuse a file that cannot be written as `open_to_write` would open it, without emptying it."""
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), 0o644
    )
    os.close(descriptor)


def _aws_place(profile: str, run_tool: probe_module.Runner, services: tuple[str, ...]) -> str:
    """Refuse an aws probe before its first aws command where this shell or the profile names an endpoint.

    The probe's aws goes to AWS's own endpoint (`http.aws_environment`): where its user names a stand-in, AWS itself
    is not asked unawares (`http.aws_place_refusal`). A CA bundle refuses no probe, which sends and reads no value:
    the line returned says the probe trusts one, for the summary; empty where it trusts none.
    """
    if profile and (not aws_probe.PROFILE.fullmatch(profile) or profile.startswith("-")):
        raise ValueError("profile must be a plain profile name")

    missing = False

    def ask(asked: str, setting: str) -> tuple[int | None, str, str]:
        nonlocal missing
        code, out, error = run_tool(http.aws_setting(asked, setting))
        missing = (
            missing or code in probe_module.NO_ANSWER[1:]
        )  # aws is not there, or was not started
        first = next(iter(error.strip().splitlines()), "")
        return code, out.decode("utf-8", "replace").strip(), bounded(first) or f"exit code {code}"

    refused = http.aws_place_refusal([profile], ask, os.environ, services, values=False)
    # No aws command runs where aws is missing: the probe says so itself, in its record, as every other tool's does.
    if refused and not missing:
        raise ValueError(refused)
    if refused:
        return ""
    if os.environ.get(http.AWS_CA):
        given = f"the CA bundle in {http.AWS_CA}"
    else:
        setting, _ = http.AWS_CA_SETTING
        code, said, _ = ask(profile, setting)
        # A question with no plain answer names no CA here: it refuses nothing, and no line is written.
        if code != 0 or not said:
            return ""
        which = f"the aws profile {profile}" if profile else "the aws profile this shell selects"
        given = f"the CA bundle {which} names ({setting})"
    return (
        f"note: aws trusted {given}, as behind a proxy that intercepts TLS: whoever holds that CA "
        "could read what this probe lists, and change it. No value was sent or read.\n"
    )


def _ask(args: argparse.Namespace, run_tool: probe_module.Runner) -> tuple[dict[str, Any], str]:
    """The record of the probe asked for, and its summary as text."""

    def now() -> datetime:
        return datetime.now(UTC)

    if args.what == aws_reads.KIND:
        pause = aws_reads.DEFAULT_PAUSE_SECONDS if args.pause is None else args.pause
        profile, chosen = _aws_profile(args)
        trusted = _aws_place(profile, run_tool, ("CLOUDTRAIL", "EC2", "STS"))
        regions = aws_probe.enabled_regions(profile, run_tool) if args.all_regions else args.region
        if not regions:
            raise ValueError(
                "aws-secret-reads asks CloudTrail region by region: give --region, or --all-regions"
            )
        document = aws_reads.probe_reads(
            profile,
            regions,
            run_tool,
            now,
            time.sleep,
            args.days,
            args.max_events,
            pause,
        ) | {"profile_from": chosen}
        shown = aws_reads.summary(document) + trusted
    elif args.what == vault_audit.KIND:
        if not args.log:
            raise ValueError("vault-audit reads the log a file audit device wrote: give --log FILE")
        document = vault_audit.read_log(args.log, now())
        shown = vault_audit.summary(document)
    elif args.what == vault_probe.KIND:
        pause = vault_probe.DEFAULT_PAUSE_SECONDS if args.pause is None else args.pause
        bound = vault_probe.DEFAULT_MAX_REQUESTS if args.max_requests is None else args.max_requests
        document = vault_probe.probe_vault(
            args.server,
            run_tool,
            now,
            time.sleep,
            args.mount,
            pause,
            bound,
            args.metadata,
        )
        shown = vault_probe.summary(document)
    elif args.what == azure_probe.KIND:
        pause = azure_probe.DEFAULT_PAUSE_SECONDS if args.pause is None else args.pause
        document = azure_probe.probe_azure(run_tool, now, time.sleep, pause, args.max_vaults)
        shown = azure_probe.summary(document)
    elif args.what == azure_entra_probe.KIND:
        pause = azure_entra_probe.DEFAULT_PAUSE_SECONDS if args.pause is None else args.pause
        document = azure_entra_probe.probe_azure_entra(
            run_tool, now, time.sleep, pause, args.max_apps
        )
        shown = azure_entra_probe.summary(document)
    elif args.what == gcp_probe.KIND:
        pause = gcp_probe.DEFAULT_PAUSE_SECONDS if args.pause is None else args.pause
        document = gcp_probe.probe_gcp(
            args.project, args.location, run_tool, now, time.sleep, pause
        )
        shown = gcp_probe.summary(document)
    elif args.what == aws_probe.KIND:
        pause = aws_probe.DEFAULT_PAUSE_SECONDS if args.pause is None else args.pause
        profile, chosen = _aws_profile(args)
        trusted = _aws_place(profile, run_tool, ("EC2", "SECRETS_MANAGER", "SSM", "STS"))
        regions = aws_probe.enabled_regions(profile, run_tool) if args.all_regions else args.region
        document = aws_probe.probe_aws(profile, regions, run_tool, now, time.sleep, pause) | {
            "profile_from": chosen
        }
        shown = aws_probe.summary(document) + trusted
    elif args.what == github_probe.KIND:
        pause = github_probe.DEFAULT_PAUSE_SECONDS if args.pause is None else args.pause
        bound = (
            github_probe.DEFAULT_MAX_REQUESTS if args.max_requests is None else args.max_requests
        )
        repositories = [
            *args.repository,
            *(
                one
                for path in args.inventory
                for one in github_probe.from_inventory(path, args.host)
            ),
        ]
        # gh sends GH_ENTERPRISE_TOKEN to any host but github.com's: one is probed only once the settings list it, as
        # a plan's is (the contract re-check of #25).
        host = args.host.lower()
        if host != settings.GITHUB and host not in settings.github_hosts():
            raise ValueError(
                f"{bounded(args.host)} is not github.com, nor a host listed in keylineage's settings ([github] hosts "
                f"in {settings.shown()}): a GitHub Enterprise Server host is probed only once listed there"
            )
        # Its gh is given no GH_HOST (`probe._environment`); the probe reads the shell's to say why it asks no
        # organisation where the shell's gh would ask another host.
        document = github_probe.probe_github(
            args.host, repositories, run_tool, now, time.sleep, pause, bound, environ=os.environ
        )
        shown = github_probe.summary(document)
    else:
        pause = probe_module.DEFAULT_PAUSE_SECONDS if args.pause is None else args.pause
        document = probe_module.probe_scopes(
            args.workspace,
            run_tool,
            now,
            time.sleep,
            pause,
            args.max_scopes,
            args.profile or "",
        )
        shown = probe_module.summary(document)
    return document, shown


def _addresses(stated: Sequence[str]) -> list[tuple[str, str]]:
    """Parse `DIR=HOST/OWNER/NAME` repository-address overrides from CLI flags.

    Maps a local directory (such as `.` in CI) to its remote GitHub repository so a
    probe record can join against it.
    """
    pairs = []
    for item in stated:
        directory, equals, address = item.partition("=")
        parts = address.split("/")
        if (
            not equals or not directory or directory.startswith("/") or ".." in directory.split("/") or len(parts) != 3
            or not github_probe.HOST.fullmatch(parts[0]) or "." not in parts[0] or not github_probe.OWNER.fullmatch(parts[1]) or not github_probe.REPOSITORY.fullmatch(parts[2])
        ):  # fmt: skip
            raise ValueError(
                f"--address takes DIR=HOST/OWNER/NAME (.=github.com/acme/api), not {item!r}"
            )
        pairs.append((directory.strip("/") or ".", address))
    return pairs


def _deploys(stated: Sequence[str]) -> list[tuple[str, str]]:
    """`DIR=REPOSITORY` pairs as the command line gave them."""
    pairs = []
    for item in stated:
        directory, equals, code = item.partition("=")
        if not equals or not directory or not code:
            raise ValueError(f"--deploys takes DIR=REPOSITORY, not {item!r}")
        pairs.append((directory, code))
    return pairs


def _inputs(source: str, args: argparse.Namespace) -> tuple[str | tuple[Root, ...], dict[str, Any]]:
    """The tree to read and the inputs of its scan: a workspace file's with the flags beside it, or the flags alone.

    The tree is a directory, or a workspace's several roots.
    """
    given: dict[str, Any] = {key: list(getattr(args, key, [])) for key in workspace.LISTS} | {
        key: getattr(args, key, "") for key in ("avp_backend", "copies", "same_key")
    }
    if not workspace.is_workspace(source):
        return source, given
    found = workspace.load(source)
    for key in workspace.LISTS:
        given[key] = [*getattr(found, key), *given[key]]
    for key in ("avp_backend", "copies", "same_key"):
        if getattr(found, key) and given[key]:
            raise ValueError(
                f"--{key.replace('_', '-')} is given by the workspace and on the command line: say it once"
            )
        given[key] = given[key] or getattr(found, key)
    if given["avp_backend"] not in AVP_BACKENDS:
        raise ValueError(
            f"the workspace's avp_backend is one of {', '.join(b for b in AVP_BACKENDS if b)}"
        )
    return found.root or found.roots, given


def _scan(
    source: str, args: argparse.Namespace, progress: Progress
) -> tuple[dict[str, Any], list[rendered.Render]]:
    """Read a tree, or a workspace's, with every input the command was given; and the renders read with it."""
    root, given = _inputs(source, args)
    return _read_tree(root, given, args, progress)


def _read_tree(
    root: str | tuple[Root, ...],
    given: dict[str, Any],
    args: argparse.Namespace,
    progress: Progress,
) -> tuple[dict[str, Any], list[rendered.Render]]:
    """Read the tree the inputs name, with every input beside them; and the renders read with it.

    A command that has read the inputs already, so that it may add to them, takes this rather than `_scan`.
    """
    for path in [root] if isinstance(root, str) else [item.path for item in root]:
        if not os.path.isdir(path):
            raise ValueError(f"{path} is not a directory")
    written = getattr(args, "json", "")
    if written and written != "-":
        for path in [*given["probe"], given["copies"]]:
            if path and _same_file(path, written):
                raise ValueError(
                    f"--json names the same file as an input, {bounded(path)}: the graph would overwrite it"
                )
    renders = [rendered.load(stated) for stated in given["rendered"]]
    found = [probes.load(path) for path in given["probe"]]
    return scan(
        root,
        given["exclude"],
        found,
        given["avp_backend"],
        _deploys(given["deploys"]),
        _copies(given["copies"]),
        given["non_secret"],
        _addresses(given["address"]),
        _same_key(given["same_key"]),
        given["serves"],
        progress=progress,
        renders=renders,
        probe_for=_probe_for(given["probe_for"], given["probe"]),
        var_files=[terraform_reader.load_var_file(stated) for stated in given["var_file"]],
        github_owners=[_github_owner(stated) for stated in given["github_owner"]],
        jobs=getattr(args, "jobs", None),
    ), renders


def _github_owner(stated: str) -> tuple[str, str]:
    """`DIR=ORG` as given: a root module's directory in the tree, and the organisation its GitHub provider manages."""
    directory, equals, owner = stated.rpartition("=")
    directory = posixpath.normpath(directory.strip() or ".").strip("/") or "."
    if (
        not equals
        or not terraform_reader._ORGANISATION.fullmatch(owner)
        or directory.startswith("..")
    ):
        raise ValueError(
            f"--github-owner takes DIR=ORG, a root module's directory and an organisation's login, not {bounded(stated)!r}"
        )
    return directory, owner


def _probe_for(stated: Sequence[str], given: Sequence[str]) -> list[tuple[str, int]]:
    """`DIR=FILE` pairs as given, each FILE by its place among the probes given with --probe."""
    places = {os.path.realpath(path): at for at, path in enumerate(given)}
    pairs = []
    for item in stated:
        directory, equals, path = item.rpartition("=")
        if not equals or not directory or not path:
            raise ValueError(f"--probe-for takes DIR=FILE, not {bounded(item)!r}")
        at = places.get(os.path.realpath(path))
        if at is None:
            raise ValueError(
                f"{bounded(path)} is not a probe given with --probe: give it there too, and state here which directory reads it"
            )
        pairs.append((directory, at))
    return pairs


def _copies(path: str) -> dict[str, Any] | None:
    """The statement of copies a command was given, read and checked; None when it was given none."""
    return copies_module.load(path) if path else None


def _same_key(path: str) -> dict[str, Any] | None:
    """The statement of reads a command was given, read and checked; None when it was given none."""
    return samekey.load(path) if path else None


def _who_uses(document: dict[str, Any], entries: Sequence[str]) -> list[str]:
    """What a graph says of who uses each entry a plan touches, to print over the plan's hash. No part of the plan."""
    lines: list[str] = []
    known = set(whouses.entries(document))
    for entry in dict.fromkeys(entries):
        lines.append(f"Who uses {entry} (not part of the plan):")
        found = (
            whouses.lists(whouses.who_uses(document, entry))
            if entry in known
            else ["no such entry is in the graph given"]
        )
        lines += [f"  {line}" for line in found]
    return lines


def _clean(args: argparse.Namespace) -> int:
    """Plan the removal of dead store entries; check or run a plan, as `rotate` does, once its hash is approved."""
    if args.clean_command == "bindings":
        if not os.path.isdir(args.root):
            raise ValueError(
                f"{args.root} is not a directory: a patch is of files, so a tree is scanned, not a saved graph"
            )
        with Progress(sys.stderr) as progress:
            document = scan(
                args.root, args.exclude, deploys=_deploys(args.deploys), progress=progress
            )
            progress.stage("writing the patch")
            text, refused = unbind.patch(args.root, document, args.name)
        if args.out:
            with open_to_write(args.out) as handle:
                handle.write(text)
        else:
            sys.stdout.write(text)
        for line in refused:
            sys.stderr.write(f"keylineage: {line}\n")
        if not text:
            sys.stderr.write("keylineage: no binding to remove that a patch can remove exactly\n")
        return 0
    if args.clean_command != "plan":
        args.rotate_command = args.clean_command
        return _rotate(args, cleanup=True)
    with Progress(sys.stderr) as progress:
        if os.path.isdir(args.source):
            document = scan(
                args.source,
                args.exclude,
                [probes.load(path) for path in args.probe],
                args.avp_backend,
                _deploys(args.deploys),
                _copies(args.copies),
                same_key=_same_key(args.same_key),
                progress=progress,
            )
        elif args.probe or args.avp_backend or args.deploys or args.copies or args.same_key:
            raise ValueError(ALREADY_MADE)
        elif args.exclude:
            raise ValueError(NOT_LEFT_OUT)
        else:
            progress.stage("reading the graph")
            document = _load_graph(args.source, allow_projected=False)
        progress.stage("making the plan")
        plan, bindings = clean.plan(
            document,
            args.entry,
            args.unread_since,
            remove_copies=args.remove_copy,
            accept_unread=args.accept_unread,
        )
        above = _who_uses(document, args.entry)
    if args.out:
        with open_to_write(args.out) as handle:
            handle.write(to_json(plan.document()))
    sys.stdout.write(rotate_plan.render(plan, above))
    held = clean.copies(document, args.entry)
    if held:
        sys.stdout.write(
            "\nCopies of a credential this plan removes one of, and where each is (not part of the plan):\n"
            + "".join(f"  {line}\n" for line in held)
        )
    if bindings:
        sys.stdout.write(
            "\nBindings nothing reads, to remove in a pull request (not part of the plan):\n"
            + "".join(f"  {line}\n" for line in bindings)
        )
    return 0


# Why a log cannot be opened, said plainly: what is where the log goes.
def _render_digest(env: str, path: str, shown: str, here: str) -> str:
    """A render's SHA-256, as a scan of it records it; no link is followed. `shown` is how it is named.

    A render is down from the workspace file's directory, `here`, and a linked folder may not lead out of it.
    """
    inside = os.path.realpath(here)
    if os.path.commonpath([os.path.realpath(path), inside]) != inside:
        raise ValueError(
            f"environment {env}'s renders: {shown} is not down from the workspace file's directory: a linked folder leads out of it"
        )
    try:
        with open_regular(path, follow=False) as handle:
            data = handle.read(rendered.MAX_BYTES + 1)
    except (OSError, ValueError) as error:
        why = error.strerror if isinstance(error, OSError) and error.strerror else str(error)
        if isinstance(error, OSError) and error.errno == errno.ELOOP:
            why = "it is a link, which is not followed: name the file itself"
        raise ValueError(f"environment {env}'s renders: {shown} cannot be read ({why})") from None
    if len(data) > rendered.MAX_BYTES:
        raise ValueError(f"environment {env}'s renders: {shown} is larger than a render can be")
    return hashlib.sha256(data).hexdigest()


def _environments(args: argparse.Namespace) -> list[tuple[workspace.Environment, str]]:
    """The environments `--env` names, in its order, each with the namespace of each of its plans."""
    if not args.env:
        if args.workspace:
            raise ValueError(
                "--workspace is read for the environments it declares: give --env NAME"
            )
        return []
    if not args.workspace:
        raise ValueError(
            "--env names environments a workspace file declares: give --workspace FILE"
        )
    declared = {env.name: env for env in workspace.load(args.workspace).environments}
    names = args.env.split(",")
    unknown = [name for name in names if name not in declared]
    if unknown:
        raise ValueError(
            f"the workspace declares no environment {bounded(unknown[0])!r}; it declares "
            + (", ".join(declared) or "none")
        )
    if len(set(names)) != len(names):
        raise ValueError("--env names each environment once, in the order its plans run")
    chosen = [declared[name] for name in names]
    differs = [env for env in chosen if args.context and env.context != args.context]
    if differs:
        raise ValueError(
            f"--context {bounded(args.context)} is not environment {differs[0].name}'s context, {differs[0].context}: "
            "give one of the two, or both the same"
        )
    lacking = [env for env in chosen if args.namespace and args.namespace not in env.namespaces]
    if lacking:
        raise ValueError(
            f"environment {lacking[0].name} has no namespace {bounded(args.namespace)}: "
            f"it has {', '.join(lacking[0].namespaces)}"
        )
    plans = [
        (env, namespace)
        for env in chosen
        for namespace in env.namespaces
        if not args.namespace or namespace == args.namespace
    ]
    if len(plans) > 1 and (args.external_secret or args.workload):
        raise ValueError(
            "named targets are one cluster's: with --external-secret or --workload, give one environment and one namespace"
        )
    return plans


def _graphs(args: argparse.Namespace, plans: list[Any], declared: Sequence[str]) -> dict[str, str]:
    """The graph each plan is found in, by its environment's name: "" for a plan of none, or for every one.

    One scan reads one render of a chart, so the environments of a chart are found each in a graph of
    its own: `--graph dev=g.dev.json --graph prod=g.prod.json`. A plain `--graph G` is every other's.
    """
    if not plans:
        if len(args.graph) > 1:
            raise ValueError(
                "--graph is given once: only with --env, once for each environment as --graph ENV=FILE"
            )
        return {"": args.graph[0]} if args.graph else {}
    planned = {env.name for env, _ in plans}
    found: dict[str, str] = {}
    for value in args.graph:
        name, equals, path = value.partition("=")
        key = name if equals and name in declared else ""
        if key and key not in planned:
            raise ValueError(
                f"--graph {bounded(value)} is for environment {key}, which --env does not plan"
            )
        if key in found:
            raise ValueError(
                f"--graph is given twice for {f'environment {key}' if key else 'every environment'}: give it once"
            )
        found[key] = path if key else value
    lacking = [name for name in planned if name not in found and "" not in found]
    if args.credential and lacking:
        raise ValueError(
            f"--credential finds what each environment reads in a graph: give --graph FILE, or --graph {sorted(lacking)[0]}=FILE"
        )
    return found


def _env_out(out: str, env: str, namespace: str, several: bool) -> str:
    """Where a plan of an environment is written: `sync.json` gives `sync.prod.json`, or `sync.prod.ml.json`."""
    stem = out.removesuffix(".json")
    return f"{stem}.{env}.{namespace}.json" if several else f"{stem}.{env}.json"


def _kubernetes_sync(args: argparse.Namespace) -> int:
    """Plan the refresh of ExternalSecrets and the restart of what reads their Secrets, found by name or in a graph.

    With `--env`, one plan for each environment and namespace, in order: each after the first names the
    one before it, and is not applied until that one has been.
    """
    if args.store or args.by_hand:
        raise ValueError(
            f"{kubernetes.RECIPE} writes to no store: it brings what a rotation wrote into a cluster; give no --store or --by-hand"
        )
    if args.credential and not args.graph:
        raise ValueError(
            "--credential finds the ExternalSecrets and workloads that read it in a graph: give --graph"
        )
    plans = _environments(args)
    # The plan's own force-sync value: an ExternalSecret refreshes only when its annotations change.
    force_sync = datetime.now(UTC).strftime("keylineage-%Y%m%dT%H%M%SZ")
    declared = workspace.load(args.workspace).environments if plans else ()
    # A render is named as the workspace file names it: from the file's directory.
    here = os.path.dirname(os.path.abspath(args.workspace)) if plans else ""
    digests = {
        env.name: [
            _render_digest(env.name, path, bounded(os.path.relpath(path, here)), here)
            for path in env.renders
        ]
        for env in declared
    }
    # Every environment the workspace declares: what one takes in is its cluster's, never another's plan's.
    scopes = {
        env.name: kubernetes.Scope(
            env.name,
            env.paths + tuple(glob for _, globs in env.mapped for glob in globs),
            frozenset(digest[: rendered.SHOWN] for digest in digests[env.name]),
        )
        for env in declared
    }
    graphs = _graphs(args, plans, list(scopes))
    loaded: dict[str, dict[str, Any]] = {}
    made: list[tuple[str, rotate_plan.Plan, list[str], workspace.Environment | None, str]] = []
    chain: list[tuple[workspace.Environment | None, str]] = [*plans] or [(None, args.namespace)]
    # Each namespace of an environment with nothing of the credential in it, and what it lists.
    empty: list[tuple[workspace.Environment, str, list[str]]] = []
    # Each namespace that holds objects of it no plan may take, and nothing a plan may.
    blocked: list[tuple[workspace.Environment, str, list[str], list[str]]] = []
    names = list(dict.fromkeys(env.name for env, _ in plans))
    # The environments the workspace declares that a chain leaves out: each may still hold the old key.
    outside = [env.name for env in declared if env.name not in names] if len(names) > 1 else []
    after = ""
    for env, namespace in chain:
        path = graphs.get(env.name if env else "", graphs.get("", ""))
        if args.credential and path not in loaded:
            loaded[path] = _load_graph(path, allow_projected=False)
            schema = str(loaded[path].get("schema", ""))
            minor = schema.partition(".")[2]
            # An older scan names renamed objects as their files do, and planned them so; and one before 1.9 does
            # not record which folders are kustomizations, so a glob two environments name cannot be judged:
            # that is asked only when two or more environments are compared.
            compared = len(scopes) > 1
            unnamed = not minor.isdigit() or int(minor) < 8
            if unnamed or (compared and (1, int(minor)) < kubernetes.GRAPH_SCHEMA):
                lacks = [
                    *([f"record which folders hold a kustomization (the workspace declares {len(scopes)} environments)"] if compared else []),
                    *(["list what a kustomization's namePrefix or nameSuffix renames, nor apply its namespace"] if unnamed else []),
                ]  # fmt: skip
                raise ValueError(
                    f"{bounded(path)} was scanned by an earlier keylineage (schema {bounded(schema)}): it does not "
                    f"{', nor '.join(lacks)}: scan again"
                )
            folders, taking = (
                loaded[path].get("kustomizations"),
                loaded[path].get("kustomization_resources"),
            )
            if compared and not (
                isinstance(folders, list)
                and all(isinstance(folder, str) for folder in folders)
                and isinstance(taking, dict)
                and all(
                    isinstance(taken, list) and all(isinstance(folder, str) for folder in taken)
                    for taken in taking.values()
                )
            ):
                raise ValueError(
                    f"{bounded(path)} does not record which folders hold a kustomization, and which kustomizations "
                    f"each takes in, as a graph of schema {bounded(schema)} does (the workspace declares "
                    f"{len(scopes)} environments): scan again"
                )
            overlap = kubernetes.overlapping(loaded[path], list(scopes.values()))
            if overlap:
                raise ValueError(overlap)
        graph = loaded.get(path) if args.credential else None
        if graph is not None and env:
            scanned = {
                str(item.get("sha256", ""))
                for item in graph.get("stated", {}).get("rendered", [])
                if isinstance(item, dict)
            }
            for render, digest in zip(env.renders, digests[env.name], strict=True):
                if digest not in scanned:
                    raise ValueError(
                        f"environment {env.name} deploys {bounded(os.path.relpath(render, here))}, which {bounded(path)} was not "
                        "scanned with: scan with --rendered CHART=FILE for that render, and plan from that graph"
                    )
        context = env.context if env else args.context
        options = vars(args) | {
            "force_sync": force_sync,
            "context": context,
            "namespace": namespace,
            "env": env.name if env else "",
            "after": after,
        }
        above = [
            f"Manifests do not say which cluster they are deployed to: every command names the context {context or 'given'}."
        ]
        if after:
            above.append(
                f"It runs after the plan {after}: `rotate apply` refuses it until an apply log beside it shows that plan "
                "applied with every step ok. That is what the log says: not that the cluster is still as it left it."
            )
        if graph is not None:
            scope = _scope_of(scopes, env, namespace) if env else None
            others = [scope for name, scope in scopes.items() if env and name != env.name]
            held: set[tuple[str, str, str]] = set()
            unmapped: list[str] = []
            synced, workloads, not_handled = kubernetes.from_graph(
                graph,
                args.credential,
                namespace,
                scope,
                others,
                env.namespaces if env else (),
                held,
                unmapped,
            )
            if not synced and not args.external_secret and env and held:
                # What it holds is renamed, states no namespace, or is written another way: never left out unsaid.
                blocked.append((env, namespace, not_handled, unmapped))
                continue
            if not synced and not args.external_secret and env:
                # Nothing of the credential is there: left out only if its environment has another plan.
                empty.append((env, namespace, not_handled))
                continue
            if not synced and not args.external_secret:
                raise ValueError(
                    f"the graph shows no ExternalSecret in {f'environment {env.name}, ' if env else ''}namespace {namespace} "
                    f"that copies {bounded(args.credential)}: nothing for this plan to refresh"
                    + "".join(f"\n  not handled: {line}" for line in not_handled)
                )
            options |= {
                "external_secret": [*args.external_secret, *synced],
                "workload": [*args.workload, *workloads],
                "not_handled": not_handled,
            }
            if scope is not None:
                options["shared"] = kubernetes.shared(graph, scope, others)
                options["folded"] = kubernetes.folds(graph, scope, others)
            if options.get("shared"):
                above.append(
                    "What another environment's plan has too is listed above as shared: it is deployed to both clusters."
                )
            if options.get("folded"):
                above.append(
                    "What is taken as a base of the kustomization taking it in is listed above as folded: "
                    "if it is deployed on its own too, name it by a glob of its own in each environment."
                )
        else:
            above.append(
                "Named by hand: what else reads the credential is not known here (--credential LABEL --graph FILE finds it)."
            )
        if outside:
            # Sealed with each plan of the chain: its retire line is not read as covering them.
            options["not_handled"] = [
                *(options.get("not_handled") or []),
                f"{_some(outside, 'environment', 'environments')}, which the workspace declares, "
                f"{'is' if len(outside) == 1 else 'are'} not in this chain: refresh what holds the credential there "
                "before the old key is retired",
            ]
        if options.get("not_handled"):
            above.append(
                "What reads the credential another way is listed above as not_handled: bring the new key to each of those by hand."
            )
        plan = recipes.build(args.recipe, args.phase or "sync", options)
        above.append(
            "It shows each ExternalSecret refreshed and wrote its Secret, not that the value is the new one: run it only after "
            "introduce succeeded against the store, server, namespace and region each SecretStore reads."
            if options["external_secret"]
            else "No ExternalSecret is refreshed: this plan only restarts. Run it only once a refresh has written the new key."
        )
        out = (
            _env_out(args.out, env.name, namespace, len(env.namespaces) > 1)
            if env and args.out
            else args.out
        )
        made.append((out, plan, above, env, namespace))
        after = plan.hash if env else ""
    for env, namespace, not_handled, unmapped in blocked[:1]:
        _not_handled(env.name, not_handled)
        if unmapped:
            raise ValueError(
                f"environment {env.name} has {_some(list(env.namespaces), 'namespace', 'namespaces')}, and objects of "
                f"{bounded(args.credential)} that state none (listed above): map their manifests under "
                f"[environments.{env.name}.namespaces], or state their namespace"
            )
        plannable = [ns for _, _, _, made_env, ns in made if made_env and made_env.name == env.name]
        raise ValueError(
            f"environment {env.name} holds objects of {bounded(args.credential)} keylineage does not plan "
            f"in namespace {namespace} (listed above): refresh them by hand"
            + _leave_out(env.name, names)
            + (
                f" ({_some(plannable, 'its namespace', 'its namespaces')} can be planned with --env {env.name} "
                f"--namespace {plannable[0] if len(plannable) == 1 else 'NAME'})"
                if plannable
                else ""
            )
        )
    planned = {made_env.name for _, _, _, made_env, _ in made if made_env}
    for name in names:
        if name in planned:
            continue
        # An environment the chain would skip whole still holds the old key: the chain is refused.
        nothing = [namespace for env, namespace, _ in empty if env.name == name]
        lines = kubernetes.at_most(
            [line for env, _, listed in empty if env.name == name for line in listed]
        )
        _not_handled(name, lines)
        raise ValueError(
            f"environment {name} gets no plan: the graph shows no ExternalSecret that copies {bounded(args.credential)} "
            f"in {_some(nothing, 'namespace', 'namespaces')}{' (what it does not plan is listed above)' if lines else ''}: "
            "check that its paths take in its manifests; or refresh it by hand"
            + _leave_out(name, names)
        )
    if args.namespace and graphs and args.credential:
        _narrowed(args, plans, scopes, graphs, loaded)
    left_out = [
        f"Environment {env.name}, namespace {namespace}: the graph shows nothing there that copies "
        f"{bounded(args.credential)}, so no plan is made for it."
        for env, namespace, _ in empty
    ]
    for number, (_, _, above, made_env, namespace) in enumerate(made, 1):
        if made_env:
            above.insert(
                0,
                f"Environment {made_env.name}: context {made_env.context}, namespace {namespace}; plan {number} of {len(made)}.",
            )
        # In a chain, a later cluster still holds the old key when this plan has run.
        last_env, last_namespace = made[-1][3], made[-1][4]
        until = (
            f"the last plan of the chain ({last_env.name}"
            + (f", namespace {last_namespace}" if len(last_env.namespaces) > 1 else "")
            + ")"
            if last_env and number < len(made)
            else "this plan"
        )
        beyond = (
            f", and {_some(outside, '', '')}, not in this chain, {'is' if len(outside) == 1 else 'are'} refreshed"
            if outside
            else ""
        )
        above.insert(
            len(above) - 1,
            f"Retire the old key only once {until} has run to its end{beyond}: until then, a pod may still hold it. "
            "keylineage does not stop a retire plan that is run anyway.",
        )
    _write_whole([(out, to_json(plan.document())) for out, plan, *_ in made if out])
    for line in left_out:
        sys.stdout.write(f"{line}\n")
    for _, plan, above, *_ in made:
        sys.stdout.write(rotate_plan.render(plan, above))
    return 0


def _not_handled(env: str, lines: list[str]) -> None:
    """Say what an environment holds that no plan of a refused chain will list."""
    for line in lines:
        sys.stderr.write(f"keylineage: not handled in environment {env}: {line}\n")


def _leave_out(env: str, names: list[str]) -> str:
    """How to make the chain without an environment, when others are in it: refreshing it by hand goes with it."""
    rest = [name for name in names if name != env]
    return f" and leave {env} out with --env {','.join(rest)}" if rest else ""


def _some(names: list[str], one: str, many: str) -> str:
    """`namespace a`, or `namespaces a, b`: at most `kubernetes.MAX_NAMES` names, then a count of the rest."""
    shown = ", ".join(names[: kubernetes.MAX_NAMES])
    if len(names) > kubernetes.MAX_NAMES:
        shown += f" and {len(names) - kubernetes.MAX_NAMES} more"
    said = one if len(names) == 1 else many
    return f"{said} {shown}" if said else shown


def _scope_of(
    scopes: dict[str, kubernetes.Scope], env: workspace.Environment, namespace: str
) -> kubernetes.Scope:
    """An environment's scope as one namespace's plan sees it: that namespace's globs its own."""
    return dataclasses.replace(
        scopes[env.name],
        own=env.globs(namespace),
        siblings=tuple(glob for name, globs in env.mapped if name != namespace for glob in globs),
        several=len(env.namespaces) > 1,
    )


def _narrowed(
    args: argparse.Namespace,
    plans: list[tuple[workspace.Environment, str]],
    scopes: dict[str, kubernetes.Scope],
    graphs: dict[str, str],
    loaded: dict[str, dict[str, Any]],
) -> None:
    """Say each namespace `--namespace` leaves out of a chain that holds anything of the credential, and what."""
    for env in dict.fromkeys(env for env, _ in plans):
        graph = loaded[graphs.get(env.name, graphs.get("", ""))]
        others = [scope for name, scope in scopes.items() if name != env.name]
        for namespace in env.namespaces:
            if namespace == args.namespace:
                continue
            held: set[tuple[str, str, str]] = set()
            synced, _, not_handled = kubernetes.from_graph(
                graph,
                args.credential,
                namespace,
                _scope_of(scopes, env, namespace),
                others,
                env.namespaces,
                held,
            )
            if synced or held:
                sys.stderr.write(
                    f"keylineage: environment {env.name}, namespace {namespace}, is left out by --namespace "
                    f"{bounded(args.namespace)}, and holds objects of {bounded(args.credential)}: plan it too before "
                    "the old key is retired\n"
                )
                _not_handled(env.name, not_handled)


def _write_whole(files: list[tuple[str, str]]) -> None:
    """Write each file, all or none: each is checked, then written beside itself, then each put in its place.

    A link or a non-file where one goes is refused before any is written; a file written beside its place
    and renamed over it is never seen half-written, and a link is replaced, not written through.
    """
    for out, _ in files:
        try:
            mode = os.lstat(out).st_mode
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(mode):
            raise ValueError(
                f"{bounded(out)} is there and is not a regular file: nothing is written"
            )
    written: list[tuple[str, str]] = []
    try:
        for out, text in files:
            beside = os.path.join(
                os.path.dirname(out) or ".", f".{os.path.basename(out)}.{secrets.token_hex(4)}.tmp"
            )
            with open_to_write(beside) as handle:
                written.append((beside, out))
                handle.write(text)
    except BaseException:
        for beside, _ in written:
            os.unlink(beside)
        raise
    for beside, out in written:
        os.replace(beside, out)


def _rotate(args: argparse.Namespace, cleanup: bool = False) -> int:
    """Make a rotation plan, check it, run it once its hash is approved, or export compliance evidence."""
    if args.rotate_command == "evidence":
        doc = evidence.collect_plan_evidence(
            args.source,
            category="cleanup" if cleanup else "rotation",
            since=args.since,
            until=args.until,
            include_checks=args.include_checks,
        )
        if args.format == "csv":
            exported = evidence.evidence_csv(doc)
        elif args.format == "otel":
            exported = evidence.evidence_otel(doc)
        else:
            exported = evidence.evidence_json(doc)
        if args.out:
            with open_to_write(args.out) as handle:
                handle.write(exported)
        else:
            sys.stdout.write(exported)
        return 0
    if args.rotate_command == "plan" and args.recipe != datadog.RECIPE:
        given = [
            option
            for option, value in (
                ("--dd-site", args.dd_site),
                ("--dd-remote-config", args.dd_remote_config),
                ("--dd-category", args.dd_category),
            )
            if value
        ]
        if given:
            raise ValueError(f"{given[0]} is {datadog.RECIPE}'s: {args.recipe} takes no {given[0]}")
    if args.rotate_command == "plan" and args.recipe != azure.APP:
        given = [
            option
            for option, value in (
                ("--azure-tenant", args.azure_tenant),
                ("--azure-cloud", args.azure_cloud),
                ("--check-permissions", args.check_permissions),
            )
            if value
        ]
        if given:
            raise ValueError(f"{given[0]} is {azure.APP}'s: {args.recipe} takes no {given[0]}")
    if args.rotate_command == "plan" and args.recipe == kubernetes.RECIPE:
        return _kubernetes_sync(args)
    if args.rotate_command == "plan":
        given = [
            option
            for option, value in (
                ("--env", args.env),
                ("--workspace", args.workspace),
                ("--context", args.context),
                ("--namespace", args.namespace),
                ("--external-secret", args.external_secret),
                ("--workload", args.workload),
                ("--sync-timeout", args.sync_timeout is not None),
                ("--rollout-timeout", args.rollout_timeout is not None),
            )
            if value
        ]
        if given:
            raise ValueError(
                f"{given[0]} is {kubernetes.RECIPE}'s: {args.recipe} takes no {given[0]}"
            )
        args.graph = _graphs(args, [], ()).get("", "")
        if args.credential and (args.store or not args.graph):
            raise ValueError(
                "--credential takes the stores from a graph's copies of it: give --graph, and no --store"
            )
        if args.by_hand and not args.credential:
            raise ValueError("--by-hand names a copy of the credential --credential names")
        graph = _load_graph(args.graph, allow_projected=False) if args.graph else None
        options = vars(args)
        by_hand: list[str] = []
        listed: list[str] = []
        if args.credential and graph is not None:
            written, by_hand = fanout.stores_of(graph, args.credential, args.by_hand)
            listed = [*written, *by_hand]
            options = options | {"store": written}
            # A workspace's key is asked by the profile its probe used, unless one is named here.
            hosts = {
                spec.split("]")[0].removeprefix("databricks:[")
                for spec in written
                if spec.startswith("databricks:[")
            }
            known = copyfind.profiles(graph)
            if len(hosts) == 1 and not args.databricks_profile and known.get(next(iter(hosts))):
                options["databricks_profile"] = known[next(iter(hosts))]
        plan = recipes.build(args.recipe, args.phase or "introduce", options)
        # Who uses each store the new credential is written to, when a graph is given: what to restart or check after.
        stores = [spec for spec in dict(plan.inputs).get("stores", "").split(", ") if spec]
        twins = [
            pair.split(" -> ")[1]
            for pair in dict(plan.inputs).get("links", "none").split(", ")
            if pair != "none"
        ]
        # A twin is written too, so it is guarded as every store is: Terraform may write it, or not say where it is.
        refused = guard.refusals(graph, [*stores, *twins]) if graph is not None else []
        if refused:
            raise ValueError("not rotated in place:\n  " + "\n  ".join(refused))
        above = (
            [
                *_who_uses(graph, stores),
                *guard.pinned(graph, stores),
                *guard.environments_unlisted(graph, stores),
            ]
            if graph is not None
            # Nor which environments hold a repository's secret (the contract re-check of #20, B).
            else ([guard.NOT_CHECKED, *guard.environments_unlisted({}, stores)] if stores else [])
        )
        if args.credential:
            # A copy left out though a plan could write it is said so: the approver sees what the plan does not do.
            could = fanout.written_by_hand(graph, by_hand) if by_hand and graph is not None else []
            above += [
                *(
                    [f"Copies of {args.credential} replaced by hand (not part of the plan):"]
                    + [
                        f"  {entry}" + (", though a plan could write it" if entry in could else "")
                        for entry in by_hand
                    ]
                    if by_hand
                    else []
                ),
                f"Once it has run, check every copy holds the new value: keylineage copies verify --copies FILE --label {args.credential} --read-values",
            ]
        if twins:
            # The credential's whole list, its copies and their twins: it takes the place of the one the statement has.
            above += [
                "Once it has run, state the twins as copies of the credential: in the statement of copies (--copies FILE), this list takes the place of its own:",
                "  [copies]",
                f"  {args.credential or 'LABEL'} = [",
                *(f'    "{entry}",' for entry in [*(listed or stores), *twins]),
                "  ]",
            ]
        if args.out:
            with open_to_write(args.out) as handle:
                handle.write(to_json(plan.document()))
        sys.stdout.write(rotate_plan.render(plan, above))
        return 0
    plan = _load_plan(args.plan)
    if cleanup and plan.recipe != clean.RECIPE:
        raise ValueError("this is a rotation plan, not a cleanup plan: use `keylineage rotate`")
    if not cleanup and plan.recipe == clean.RECIPE:
        raise ValueError("this is a cleanup plan, not a rotation plan: use `keylineage clean`")
    reads_only = args.rotate_command == "check"
    if not reads_only and args.approve != plan.hash:
        raise ValueError(f"not approved: this plan's hash is {plan.hash}")
    after = dict(plan.inputs).get("after", "")
    here = os.path.dirname(os.path.abspath(args.plan))
    if after and not reads_only:
        done, skipped = rotate_run.applied(after, here)
        if not done:
            unread = f" (not read: {'; '.join(skipped)})" if skipped else ""
            moved = rotate_run.moved(after)
            raise ValueError(
                f"this plan runs after the plan {after}, and no apply log in {bounded(here)} shows that plan applied with "
                + (
                    f"every step ok: {moved}"
                    if moved in skipped
                    else f"every step ok{unread}: apply it first, here, and this one after it"
                )
            )
    # Each run is logged beside its plan, a line a step, so what ran and how it ended outlasts the terminal.
    # A link planted where the log goes is refused, not written through: a later plan's order is read from it.
    # It is opened before anything runs: a run that could not be logged is not started.
    log = f"{args.plan}.log"
    try:
        logged = open_to_append(log)
    except (OSError, ValueError) as error:
        why = error.strerror if isinstance(error, OSError) and error.strerror else str(error)
        if isinstance(error, OSError):
            why = NOT_A_LOG.get(error.errno or 0, why)
        raise ValueError(
            f"the log {bounded(log)} cannot be opened ({why}): nothing was run"
        ) from None
    # What the plan leaves to be done by hand, shares with another environment's, or takes as a base, was sealed with it: said again here.
    for name, value in plan.inputs:
        if name.startswith(("not_handled_", "shared_", "folded_")):
            shown = _NOT_SHOWN.sub(" ", value)
            sys.stderr.write(f"keylineage: {name.rsplit('_', 1)[0].replace('_', ' ')}: {shown}\n")
    # Where the plan sends each value it makes or copies: what a person approving a plan handed to them reads.
    for where in rotate_plan.destinations(plan):
        sys.stderr.write(f"keylineage: writes the value to: {_NOT_SHOWN.sub(' ', where)}\n")
    results: list[rotate_run.StepResult] = []
    with logged as handle, _as_interrupt():
        try:
            with Progress(sys.stderr) as progress:
                rotate_run.execute(plan, reads_only, rotate_run.run_pipeline, progress, results)
            interrupted = False
        except BaseException as stopped:
            # A run cut short, or ended by an error nobody caught, still leaves a line for each step that finished.
            interrupted = isinstance(stopped, KeyboardInterrupt)
            if not interrupted:
                handle.write(_log_of(plan, results, reads_only))
                raise
        sys.stdout.write(rotate_run.render(plan, results))
        handle.write(_log_of(plan, results, reads_only))
    if interrupted:
        sys.stderr.write(
            f"keylineage: interrupted: the steps that finished are shown and logged to {log}; "
            "the step that was running may have changed something: check before running again\n"
        )
        return 130
    sys.stderr.write(f"keylineage: logged to {log}\n")
    return 0 if rotate_run.succeeded(results, reads_only) else 1


def _log_of(plan: rotate_plan.Plan, results: list[rotate_run.StepResult], reads_only: bool) -> str:
    """The log lines of the steps that ended, stamped now, with an id of this run."""
    return rotate_run.log_lines(
        plan,
        results,
        reads_only,
        datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        secrets.token_hex(8),
    )


@contextlib.contextmanager
def _as_interrupt() -> Iterator[None]:
    """For a run, a hangup or a termination is an interrupt, so that the run's log and report are still written."""

    def stop(number: int, frame: object) -> None:
        raise KeyboardInterrupt

    before = {}
    try:
        for number in (signal.SIGTERM, signal.SIGHUP):
            before[number] = signal.signal(number, stop)
    except ValueError:  # not the main thread: signals are not ours to take
        pass
    try:
        yield
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)


def _view(args: argparse.Namespace, document: dict[str, Any]) -> str | None:
    """What a command makes of a graph, as text; None when `explain` finds no such node."""
    if args.command == "audit":
        min_risk = risk_module.validate_tier(getattr(args, "min_risk", ""))
        ignore_file = _resolve_ignore(args.source, args)
        as_of = _resolve_as_of(args, ignore_file)
        if getattr(args, "write_baseline", ""):
            baseline_report = structured(
                document,
                args.repository,
                args.include_non_secrets,
                min_risk=min_risk,
            )
            baseline_text = ignore_module.render_baseline(
                baseline_report["findings"],
                reason=args.baseline_reason,
                expires=args.baseline_expires,
            )
            with open_to_write(args.write_baseline) as handle:
                handle.write(baseline_text)
            sys.stderr.write(
                f"keylineage: wrote baseline to {args.write_baseline} "
                f"({len(baseline_report['findings'])} findings)\n"
            )
        sort_by = "risk" if getattr(args, "by_risk", False) else "group"
        show_suppressed = getattr(args, "show_suppressed", False)
        if args.format == "sarif":
            return sarif.dumps(
                sarif.audit_sarif(
                    document,
                    args.repository,
                    args.include_non_secrets,
                    ignore_file=ignore_file,
                    as_of=as_of,
                    min_risk=min_risk,
                    show_suppressed=show_suppressed,
                )
            )
        if args.format == "json":
            return evidence.audit_json(
                document,
                args.repository,
                args.include_non_secrets,
                ignore_file=ignore_file,
                as_of=as_of,
                min_risk=min_risk,
                sort_by=sort_by,
            )
        if args.format == "csv":
            return evidence.audit_csv(
                document,
                args.repository,
                args.include_non_secrets,
                ignore_file=ignore_file,
                as_of=as_of,
                min_risk=min_risk,
                sort_by=sort_by,
            )
        if args.format == "otel":
            return evidence.audit_otel(
                document,
                args.repository,
                args.include_non_secrets,
                ignore_file=ignore_file,
                as_of=as_of,
                min_risk=min_risk,
                sort_by=sort_by,
            )
        return audit(
            document,
            args.repository,
            args.include_non_secrets,
            ignore_file=ignore_file,
            as_of=as_of,
            by_risk=getattr(args, "by_risk", False),
            min_risk=min_risk,
            show_suppressed=show_suppressed,
        )
    if args.command == "who-uses":
        entry = whouses.resolve(document, args.entry)
        return whouses.render(whouses.who_uses(document, entry))
    if args.command == "diagram":
        return markdown(document, args.title)
    if args.command == "ui":
        loaded_policy = naming.load_policy(args.policy) if args.policy else None
        base_document = _load_graph(args.diff) if args.diff else None
        return ui_page(
            document,
            args.title,
            loaded_policy,
            args.policy or "naming.toml",
            base=base_document,
        )
    return explain(document, args.name)


def _add_evidence_parser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser], help_text: str
) -> None:
    """Attach the shared `evidence` subcommand parser to `rotate` and `clean`."""
    ev_parser = subparsers.add_parser("evidence", help=help_text)
    ev_parser.add_argument(
        "source",
        help="a plan JSON file, or a directory containing plan JSON files and their .log files",
    )
    ev_parser.add_argument(
        "--format",
        default="json",
        choices=EVIDENCE_FORMATS,
        help="output format: structured JSON, compliance CSV, or OpenTelemetry OTLP/JSON (default: %(default)s)",
    )
    ev_parser.add_argument(
        "--out",
        default="",
        metavar="FILE",
        help="write the evidence export to FILE instead of printing it",
    )
    ev_parser.add_argument(
        "--since",
        default="",
        metavar="DATE",
        help="only include runs executed on or after this date (YYYY-MM-DD)",
    )
    ev_parser.add_argument(
        "--until",
        default="",
        metavar="DATE",
        help="only include runs executed on or before this date (YYYY-MM-DD)",
    )
    ev_parser.add_argument(
        "--include-checks",
        action="store_true",
        help="include dry-run check executions alongside apply runs",
    )


def build_parser() -> argparse.ArgumentParser:
    """The command-line parser: every command, its arguments and its help, in one place.

    Kept apart from `main` so that the documentation can be generated from the same definitions.

    Returns:
        The `keylineage` argument parser.
    """
    parser = argparse.ArgumentParser(
        prog="keylineage",
        description="Map where secrets are referenced and stored, from the files you can read.",
    )
    parser.add_argument("--version", action="version", version=f"keylineage {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan_parser = commands.add_parser("scan", help="read a directory and print what it references")
    scan_parser.add_argument("root", help="the directory to read, or a workspace file (.toml)")
    scan_parser.add_argument(
        "--json",
        metavar="FILE",
        help="write the graph as JSON to FILE; `-` prints it and nothing else",
    )
    scan_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="a path glob to leave unread (`**` crosses directories); may be repeated",
    )
    init_parser = commands.add_parser(
        "init",
        help="auto-discover workspace layout, Helm renders, Terraform var files, and write keylineage.toml",
    )
    init_parser.add_argument(
        "root",
        nargs="?",
        default=".",
        help="the directory to inspect (default: here)",
    )
    init_parser.add_argument(
        "--out",
        default="",
        metavar="FILE",
        help="where to write the workspace file (default: <root>/keylineage.toml); `-` prints TOML to stdout",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        help="overwrite an existing workspace or baseline file",
    )
    init_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print discovered summary and generated TOML without writing any files",
    )
    init_parser.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help=HELP_EXCLUDE
    )
    init_parser.add_argument(
        "--render-helm",
        action="store_true",
        help="invoke `helm template` locally (read-only) for unrendered Helm charts and wire their renders",
    )
    init_parser.add_argument(
        "--renders-dir",
        default=init_workspace.DEFAULT_RENDERS_DIR,
        metavar="DIR",
        help="directory where --render-helm writes rendered YAML files (default: %(default)s)",
    )
    init_parser.add_argument(
        "--no-suggestions",
        action="store_true",
        help="do not include inferred deploys and serves statements from `suggest`",
    )
    init_parser.add_argument(
        "--baseline",
        action="store_true",
        help="also scan the discovered workspace and write a .keylineage-ignore.toml baseline wired into keylineage.toml",
    )
    init_parser.add_argument(
        "--baseline-out",
        default="",
        metavar="FILE",
        help="where to write the baseline file with --baseline (default: .keylineage-ignore.toml beside keylineage.toml)",
    )
    init_parser.add_argument(
        "--baseline-reason",
        default="Baselined existing finding",
        metavar="TEXT",
        help="reason recorded on each generated baseline suppression (default: %(default)s)",
    )
    init_parser.add_argument(
        "--baseline-expires",
        default="",
        metavar="DATE",
        help="optional YYYY-MM-DD expiry date recorded on each generated baseline suppression",
    )
    init_parser.add_argument(
        "--min-risk",
        default="",
        choices=risk_module.TIERS,
        help="with --baseline, only baseline findings at or above this risk tier",
    )
    suggest_parser = commands.add_parser(
        "suggest",
        help="list the --deploys and --serves statements the files suggest, each with its evidence; applies none",
    )
    suggest_parser.add_argument("root", help="the directory to read, or a workspace file (.toml)")
    suggest_parser.add_argument(
        "--json",
        metavar="FILE",
        help="write the suggestions as JSON to FILE; `-` prints them and nothing else",
    )
    suggest_parser.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help=HELP_EXCLUDE
    )
    tools_parser = commands.add_parser(
        "tools", help="say which vendor tools are installed and logged in, and what each is for"
    )
    tools_parser.add_argument(
        "--for",
        dest="wanted",
        default="",
        metavar="COMMAND",
        help='one keylineage command, such as "probe vault-kv": exit 1 when what it needs is not ready',
    )
    diff_parser = commands.add_parser(
        "diff", help="say what changed between two graphs saved by `scan --json`"
    )
    diff_parser.add_argument("old", help="the earlier graph")
    diff_parser.add_argument("new", help="the later graph")
    copies_parser = commands.add_parser(
        "copies",
        help="compare the copies of each credential a statement names, or find the copies nobody stated",
    )
    copies_commands = copies_parser.add_subparsers(dest="copies_command", required=True)
    verify_parser = copies_commands.add_parser(
        "verify",
        help="whether each credential's copies hold the same value, by keyed digests; no value passes through keylineage",
    )
    verify_parser.add_argument(
        "--copies",
        required=True,
        metavar="FILE",
        help="the statement of copies (TOML) whose entries to compare",
    )
    verify_parser.add_argument(
        "--label", action="append", default=[], help="only this credential; may be repeated"
    )
    find_parser = copies_commands.add_parser(
        "find",
        help="which store entries hold one value, and so are copies nobody stated, by keyed digests; no value passes through keylineage",
    )
    find_parser.add_argument(
        "source",
        help="a graph written by `scan --json`, a workspace file (.toml), or a directory to read",
    )
    find_parser.add_argument(
        "--provider",
        default="",
        metavar="NAME",
        help="the provider whose key is looked for, as the graph names it (pinecone): entries sent to it, or named for it, are compared",
    )
    find_parser.add_argument(
        "--entry",
        action="append",
        default=[],
        metavar="ID",
        help="a store entry to compare whatever the graph says of it, as the audit names one; may be repeated",
    )
    find_parser.add_argument(
        "--all",
        action="store_true",
        help="compare every entry of a store whose values can be read. Each is read, and its store records the read",
    )
    find_parser.add_argument(
        "--show-part",
        action="store_true",
        help="with --read-values, also print a part of each value: the public label a vendor puts in its keys, or the last four characters of one of twenty or more. Printed here and written nowhere",
    )
    for reads in (verify_parser, find_parser):
        reads.add_argument(
            "--read-values",
            action="store_true",
            help="read each copy's value into its digest. Without it, the commands are printed and nothing is read",
        )
        reads.add_argument(
            "--aws-profile",
            default="",
            help="the aws tool's profile for Secrets Manager and Parameter Store copies",
        )
        reads.add_argument(
            "--aws-region",
            default="",
            help="the region of those copies; one that names its own, aws-sm:[ACCOUNT/REGION]NAME, is read there",
        )
        reads.add_argument(
            "--databricks-profile",
            action="append",
            default=[],
            metavar="HOST=PROFILE",
            help="the profile in ~/.databrickscfg that asks a workspace's host; may be repeated",
        )
    classify_parser = commands.add_parser(
        "classify",
        help="classify whether ambiguous remote store entries hold plain configuration or known credentials via an isolated pipe; reads nothing unless --read-values is given",
    )
    classify_parser.add_argument(
        "source",
        help="a graph written by `scan --json`, a workspace file (.toml), or a directory to read",
    )
    classify_parser.add_argument(
        "--entry",
        action="append",
        default=[],
        metavar="ID",
        help="a store entry (or ID#FIELD) to classify regardless of its name or current status; may be repeated",
    )
    classify_parser.add_argument(
        "--all",
        action="store_true",
        help="classify every store entry in the graph, not only ambiguous ones. Each readable entry is read, and its store records the read",
    )
    classify_parser.add_argument(
        "--read-values",
        action="store_true",
        help="read each candidate's value through its store's tool into the isolated shape classifier. Without it, the commands are printed and nothing is read",
    )
    classify_parser.add_argument(
        "--json",
        default="",
        metavar="FILE",
        help="with --read-values, write the graph annotated with classified value shapes as JSON to FILE; `-` prints JSON and nothing else",
    )
    classify_parser.add_argument(
        "--aws-profile",
        default="",
        help="the aws tool's profile for Secrets Manager and Parameter Store entries",
    )
    classify_parser.add_argument(
        "--aws-region",
        default="",
        help="the region of those entries; one that names its own, aws-sm:[ACCOUNT/REGION]NAME, is read there",
    )
    classify_parser.add_argument(
        "--databricks-profile",
        action="append",
        default=[],
        metavar="HOST=PROFILE",
        help="the profile in ~/.databrickscfg that asks a workspace's host; may be repeated",
    )
    check_parser = commands.add_parser(
        "pr-check",
        help="say what a change adds: scan its base and the tree as it is, and write the comment for its pull request",
    )
    check_parser.add_argument(
        "--base",
        required=True,
        metavar="COMMIT",
        help="the commit the change is made on (the pull request's base)",
    )
    check_parser.add_argument(
        "--root", default=".", help="the repository, checked out at the change (default: here)"
    )
    check_parser.add_argument(
        "--kind",
        action="append",
        default=[],
        choices=PR_KINDS,
        help="a kind of finding to report; may be repeated (default: all three)",
    )
    check_parser.add_argument(
        "--format",
        default="markdown",
        choices=prcheck.FORMATS,
        help="output format: markdown PR comment, SARIF 2.1.0 for GitHub Code Scanning, or structured JSON (default: %(default)s)",
    )
    check_parser.add_argument(
        "--out", default="", metavar="FILE", help="also write the output to FILE"
    )
    check_parser.add_argument(
        "--probe",
        action="append",
        default=[],
        metavar="FILE",
        help="a probe record, joined to both trees: what a store holds, so a reference to an entry it lacks is found; may be repeated",
    )
    check_parser.add_argument(
        "--address",
        action="append",
        default=[],
        metavar="DIR=HOST/OWNER/NAME",
        help="which repository the checkout is, for a GitHub probe (.=github.com/$GITHUB_REPOSITORY)",
    )
    check_parser.add_argument(
        "--ignore",
        default="",
        metavar="FILE",
        help="baseline/suppression file (.keylineage-ignore.toml); auto-discovered in --root when omitted",
    )
    check_parser.add_argument(
        "--no-ignore",
        action="store_true",
        help="ignore any auto-discovered .keylineage-ignore.toml file",
    )
    check_parser.add_argument(
        "--as-of",
        default="",
        metavar="DATE",
        help="reference date (YYYY-MM-DD) for evaluating suppression expiry dates",
    )
    audit_parser = commands.add_parser(
        "audit", help="say what nothing uses, what is broken and what is in use"
    )
    audit_parser.add_argument(
        "source",
        help="a directory to read, a graph written by `scan --json`, or a workspace file (.toml)",
    )
    audit_parser.add_argument(
        "--repository",
        default="",
        metavar="NAME",
        help="only what is about this one repository, as the graph names it",
    )
    audit_parser.add_argument(
        "--include-non-secrets",
        action="store_true",
        help="include non-secret config entries stored in secret stores in normal audit sections",
    )
    audit_parser.add_argument(
        "--format",
        default="text",
        choices=AUDIT_FORMATS,
        help="output format: human text, structured JSON, SARIF 2.1.0, compliance CSV, or OpenTelemetry OTLP/JSON (default: %(default)s)",
    )
    audit_parser.add_argument(
        "--out",
        default="",
        metavar="FILE",
        help="write the output to FILE instead of printing it",
    )
    audit_parser.add_argument(
        "--ignore",
        default="",
        metavar="FILE",
        help="baseline/suppression file (.keylineage-ignore.toml); auto-discovered in the scanned root or workspace when omitted",
    )
    audit_parser.add_argument(
        "--no-ignore",
        action="store_true",
        help="ignore any .keylineage-ignore.toml file in the scanned root or workspace",
    )
    audit_parser.add_argument(
        "--show-suppressed",
        action="store_true",
        help="list suppressed findings in a Suppressed section (text) or with SARIF suppression metadata",
    )
    audit_parser.add_argument(
        "--as-of",
        default="",
        metavar="DATE",
        help="reference date (YYYY-MM-DD) for evaluating suppression expiry dates",
    )
    audit_parser.add_argument(
        "--by-risk",
        action="store_true",
        help="group and sort findings by risk tier (Critical to Info) with risk reasons",
    )
    audit_parser.add_argument(
        "--min-risk",
        default="",
        choices=risk_module.TIERS,
        help="only show findings at or above this risk tier (critical, high, medium, low, info)",
    )
    audit_parser.add_argument(
        "--write-baseline",
        default="",
        metavar="FILE",
        help="write current audit findings to FILE as a .keylineage-ignore.toml baseline",
    )
    audit_parser.add_argument(
        "--baseline-reason",
        default="Baselined existing finding",
        metavar="TEXT",
        help="reason recorded on each rule written by --write-baseline (default: %(default)s)",
    )
    audit_parser.add_argument(
        "--baseline-expires",
        default="",
        metavar="DATE",
        help="optional YYYY-MM-DD expiry date recorded on each rule written by --write-baseline",
    )
    audit_parser.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help=HELP_EXCLUDE_TREE
    )
    who_parser = commands.add_parser(
        "who-uses",
        help="say what reaches one store entry and its copies, and what may hold the same key",
    )
    who_parser.add_argument(
        "source",
        help="a directory to read, a graph written by `scan --json`, or a workspace file (.toml)",
    )
    who_parser.add_argument(
        "entry", help="a store entry's id, or text that the id of one entry alone contains"
    )
    who_parser.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help=HELP_EXCLUDE_TREE
    )
    for with_probes in (scan_parser, audit_parser, who_parser):
        with_probes.add_argument(
            "--probe",
            action="append",
            default=[],
            metavar="FILE",
            help="a probe written by `keylineage probe`, to join with what the files reference; one of each kind, or of AWS one for each account and of Vault one for each server",
        )
        with_probes.add_argument(
            "--probe-for",
            action="append",
            default=[],
            metavar="DIR=FILE",
            help="of several AWS or Vault probes, the one (given with --probe) that holds what is read under a directory; may be repeated",
        )
        with_probes.add_argument(
            "--avp-backend",
            default="",
            choices=[b for b in AVP_BACKENDS if b],
            help="where argocd-vault-plugin placeholders in this tree read from, when you know",
        )
        with_probes.add_argument(
            "--deploys",
            action="append",
            default=[],
            metavar="DIR=REPOSITORY",
            help="a directory of deployment files, and the repository whose code it deploys; may be repeated",
        )
        with_probes.add_argument(
            "--copies",
            default="",
            metavar="FILE",
            help="a statement of which store entries hold the same credential under different names (TOML)",
        )
        with_probes.add_argument(
            "--same-key",
            default="",
            metavar="FILE",
            help="a statement of which reads hold an entry's key, or another: what was said of what `who-uses` lists as possible (TOML)",
        )
        with_probes.add_argument(
            "--non-secret",
            action="append",
            default=[],
            metavar="NAME",
            help="treat this store entry or environment name as non-secret configuration; may be repeated",
        )
        with_probes.add_argument(
            "--serves",
            action="append",
            default=[],
            metavar="HOST[/BASE]=REPOSITORY",
            help="which repository serves the API at a host (api.acme.com/v1=github.com/acme/api): its endpoints are joined to that repository's routes and the keys compared; may be repeated",
        )
        with_probes.add_argument(
            "--github-owner",
            action="append",
            default=[],
            metavar="DIR=ORG",
            help="the organisation the GitHub provider of the Terraform root module at DIR manages: the owner of each organisation secret it manages; may be repeated",
        )
        with_probes.add_argument(
            "--var-file",
            action="append",
            default=[],
            metavar="DIR=FILE",
            help="a Terraform variables file for the root module at DIR in this tree, as `terraform -var-file` takes it: over its auto-loaded .tfvars, in the order given; may be repeated",
        )
        with_probes.add_argument(
            "--rendered",
            action="append",
            default=[],
            metavar="CHART=FILE",
            help="what `helm template` wrote for the chart at CHART in this tree: its documents are read as the templates' manifests; may be repeated",
        )
        with_probes.add_argument(
            "--address",
            action="append",
            default=[],
            metavar="DIR=HOST/OWNER/NAME",
            help="which repository a directory is, where its path does not say (.=github.com/acme/api); may be repeated",
        )

    explain_parser = commands.add_parser(
        "explain", help="show one secret or workload and its links"
    )
    explain_parser.add_argument(
        "source",
        help="a directory to read, a graph written by `scan --json`, or a workspace file (.toml)",
    )
    explain_parser.add_argument("name", help="text an id must contain")
    explain_parser.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help=HELP_EXCLUDE_TREE
    )

    diagram_parser = commands.add_parser(
        "diagram", help="write the graph as a Mermaid chart in a Markdown page"
    )
    diagram_parser.add_argument(
        "source",
        help="a directory to read, a graph written by `scan --json`, or a workspace file (.toml)",
    )
    diagram_parser.add_argument(
        "--out", metavar="FILE", help="write the page to FILE instead of printing it"
    )
    diagram_parser.add_argument(
        "--title", default="Where secrets are referenced and stored", help=HELP_TITLE
    )
    diagram_parser.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help=HELP_EXCLUDE_TREE
    )

    ui_parser = commands.add_parser("ui", help="write the graph as one page to open in a browser")
    ui_parser.add_argument(
        "source",
        help="a directory to read, a graph written by `scan --json`, or a workspace file (.toml)",
    )
    ui_parser.add_argument(
        "--out", required=True, metavar="FILE", help="the page to write; open it in a browser"
    )
    ui_parser.add_argument(
        "--title", default="Where secrets are referenced and stored", help=HELP_TITLE
    )
    ui_parser.add_argument(
        "--policy",
        default="",
        metavar="FILE",
        help="naming policy (TOML) to evaluate and enable key-naming filters in the page",
    )
    ui_parser.add_argument(
        "--non-secret",
        action="append",
        default=[],
        metavar="NAME",
        help="treat this store entry or environment name as non-secret configuration; may be repeated",
    )
    ui_parser.add_argument(
        "--diff",
        default="",
        metavar="BASE",
        help="an earlier graph saved by `scan --json` to diff against `source` and overlay changes in the page (e.g. `keylineage ui --diff base.json head.json --out diff.html`)",
    )
    ui_parser.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help=HELP_EXCLUDE_TREE
    )
    for with_jobs in (
        init_parser,
        scan_parser,
        audit_parser,
        who_parser,
        explain_parser,
        diagram_parser,
        ui_parser,
    ):
        with_jobs.add_argument(
            "-j",
            "--jobs",
            type=int,
            default=None,
            metavar="N",
            help=HELP_JOBS,
        )

    naming_parser = commands.add_parser(
        "naming", help="check secret env-var naming compliance and plan/apply AST-safe renames"
    )
    naming_commands = naming_parser.add_subparsers(dest="naming_command", required=True)
    naming_check = naming_commands.add_parser(
        "check",
        help="check env-var names against a naming policy (or the default); changes nothing",
    )
    naming_check.add_argument(
        "source",
        help="a directory to read, a graph written by `scan --json`, or a workspace file (.toml)",
    )
    naming_check.add_argument(
        "--policy",
        default=None,
        metavar="FILE",
        help="naming policy (TOML); uses the default policy if not given",
    )
    naming_check.add_argument(
        "--repository", default="", metavar="NAME", help="only this one repository"
    )
    naming_check.add_argument(
        "--format",
        default="text",
        choices=("text", "json"),
        help="how the report is printed (default: %(default)s)",
    )
    naming_check.add_argument(
        "--all-names",
        action="store_true",
        help="check every name read from the environment, not only those the graph shows hold a secret",
    )
    naming_check.add_argument(
        "--non-secret",
        action="append",
        default=[],
        metavar="NAME",
        help="treat this store entry or environment name as non-secret configuration; may be repeated",
    )
    naming_check.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help=HELP_EXCLUDE_TREE
    )
    naming_check.add_argument(
        "--probe", action="append", default=[], metavar="FILE", help=HELP_PROBE
    )
    naming_check.add_argument(
        "--avp-backend", default="", choices=[b for b in AVP_BACKENDS if b], help=HELP_AVP
    )
    naming_check.add_argument(
        "--deploys", action="append", default=[], metavar="DIR=REPOSITORY", help=HELP_DEPLOYS
    )
    naming_check.add_argument("--copies", default="", metavar="FILE", help=HELP_COPIES)

    naming_plan = naming_commands.add_parser(
        "plan", help="build a deterministic, hash-approved rename plan; changes nothing"
    )
    naming_plan.add_argument("root", help="the directory to scan and plan edits for")
    naming_plan.add_argument(
        "--policy",
        default=None,
        metavar="FILE",
        help="naming policy (TOML); uses the default policy if not given",
    )
    naming_plan.add_argument(
        "--name",
        action="append",
        default=[],
        help="only this env var (or REPO:NAME); may be repeated",
    )
    naming_plan.add_argument(
        "--mode",
        default=None,
        choices=naming.MODES,
        help="introduce (dual-bind; code reads the new name and falls back to the old), retire (remove old), or atomic (single-PR) (default: introduce)",
    )
    naming_plan.add_argument(
        "--scope",
        default=None,
        choices=naming.SCOPES,
        help="which sites to edit: all, config, or code (default: all)",
    )
    naming_plan.add_argument("--out", metavar="FILE", help="write the plan JSON to FILE")
    naming_plan.add_argument(
        "--end-state",
        action="store_true",
        help="dry run of the end state: show every key renamed, every store-entry twin (projected where absent), the projected graph diff, and ordered steps; writes no plan",
    )
    naming_plan.add_argument(
        "--format",
        default=None,
        choices=("text", "json"),
        help="with --end-state: how the output is printed (default: text)",
    )
    naming_plan.add_argument(
        "--graph-out",
        metavar="FILE",
        help="with --end-state: write the projected graph JSON to FILE for `ui` and `diff` to read",
    )
    naming_plan.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help=HELP_EXCLUDE
    )
    naming_plan.add_argument(
        "--probe", action="append", default=[], metavar="FILE", help=HELP_PROBE
    )
    naming_plan.add_argument(
        "--avp-backend", default="", choices=[b for b in AVP_BACKENDS if b], help=HELP_AVP
    )
    naming_plan.add_argument(
        "--deploys", action="append", default=[], metavar="DIR=REPOSITORY", help=HELP_DEPLOYS
    )
    naming_plan.add_argument("--copies", default="", metavar="FILE", help=HELP_COPIES)
    naming_plan.add_argument(
        "--rewrite-default-reads",
        action="store_true",
        help="give a Python client that reads the key by its own default (Pinecone()) the key instead, so the name it reads can change",
    )
    naming_plan.add_argument(
        "--rename-globals",
        action="store_true",
        help="give a module-level Python name assigned straight from the key's variable the variable's new name, with its uses and the files of the same repository that import it",
    )
    naming_plan.add_argument(
        "--entries",
        action="store_true",
        help="with --credential and --copies: move what refers to the credential's old Vault fields and Databricks keys to their standardized twins, the entries of the same secret or scope whose names follow the policy",
    )
    naming_plan.add_argument(
        "--credential",
        default="",
        metavar="LABEL",
        help="with --entries: the credential, as the statement of copies labels it",
    )

    naming_purgeable = naming_commands.add_parser(
        "purgeable",
        help="list the old Vault fields and Databricks keys that may be removed, now their references have moved to standardized twins; deletes nothing",
    )
    naming_purgeable.add_argument("root", help="the directory to scan")
    naming_purgeable.add_argument(
        "--policy",
        default=None,
        metavar="FILE",
        help="naming policy (TOML); uses the default policy if not given",
    )
    naming_purgeable.add_argument("--copies", required=True, metavar="FILE", help=HELP_COPIES)
    naming_purgeable.add_argument(
        "--credential",
        action="append",
        default=[],
        metavar="LABEL",
        help="only this credential, as the statement of copies labels it; may be repeated (default: every one)",
    )
    naming_purgeable.add_argument(
        "--probe", action="append", default=[], metavar="FILE", help=HELP_PROBE
    )
    naming_purgeable.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help=HELP_EXCLUDE_TREE
    )
    naming_purgeable.add_argument(
        "--avp-backend", default="", choices=[b for b in AVP_BACKENDS if b], help=HELP_AVP
    )
    naming_purgeable.add_argument(
        "--deploys", action="append", default=[], metavar="DIR=REPOSITORY", help=HELP_DEPLOYS
    )
    naming_purgeable.add_argument(
        "--format",
        default="text",
        choices=("text", "json"),
        help="how the log is printed (default: %(default)s)",
    )
    naming_purgeable.add_argument(
        "--out", metavar="FILE", help="also write the log to FILE, kept as JSON"
    )

    naming_apply = naming_commands.add_parser(
        "apply", help="verify and apply an approved rename plan (optionally opening PRs)"
    )
    naming_apply.add_argument("plan", help="a plan written by `naming plan --out`")
    naming_apply.add_argument(
        "--approve", required=True, metavar="HASH", help="the plan hash that `naming plan` printed"
    )
    naming_apply.add_argument(
        "--root",
        default=".",
        help="the directory the plan was made from, checked out anywhere (default: the current one)",
    )
    naming_apply.add_argument(
        "--probe",
        action="append",
        default=[],
        metavar="FILE",
        help="a probe the plan was made with: the edited tree is scanned with it again, to check the graph is the same but for the names; may be repeated",
    )
    naming_apply.add_argument(
        "--copies",
        default="",
        metavar="FILE",
        help="the statement of copies (TOML) the plan was made with, for the same check",
    )
    naming_apply.add_argument(
        "--pr",
        action="store_true",
        help="also branch, commit, push, and open PR/MR via ambient gh/glab",
    )
    naming_apply.add_argument(
        "--base", default="main", help="target base branch for --pr (default: main)"
    )
    naming_apply.add_argument(
        "--draft", action="store_true", help="open pull/merge requests as drafts"
    )

    repos_parser = commands.add_parser(
        "repos", help="find the repositories to read on each source host"
    )
    repos_commands = repos_parser.add_subparsers(dest="repos_command", required=True)
    list_parser = repos_commands.add_parser(
        "list", help="say which repositories would be read; fetch nothing"
    )
    fetch_parser = repos_commands.add_parser(
        "fetch", help="clone or update each repository under a work folder"
    )
    for sub_parser in (list_parser, fetch_parser):
        sub_parser.add_argument("config", help="the sources file (TOML)")
        sub_parser.add_argument(
            "--json",
            metavar="FILE",
            help="write the inventory as JSON to FILE; `-` prints it and nothing else",
        )
    fetch_parser.add_argument(
        "--into", required=True, metavar="DIR", help="the work folder to fetch into"
    )

    probe_parser = commands.add_parser(
        "probe", help="ask a store what it holds that this login can read"
    )
    probe_parser.add_argument(
        "what",
        choices=[
            probe_module.KIND,
            vault_probe.KIND,
            github_probe.KIND,
            aws_probe.KIND,
            azure_probe.KIND,
            azure_entra_probe.KIND,
            gcp_probe.KIND,
            vault_audit.KIND,
            aws_reads.KIND,
        ],
        help="what to ask: a store, for the names of what it holds; or who read each secret, "
        "from a Vault audit device's log file (vault-audit) or from CloudTrail (aws-secret-reads)",
    )
    probe_parser.add_argument(
        "--out", required=True, metavar="FILE", help="where to write the probe's record"
    )
    probe_parser.add_argument(
        "--pause",
        type=float,
        default=None,
        metavar="SECONDS",
        help="how long to wait between requests (2 for Databricks, 1 for Vault and GitHub)",
    )
    probe_parser.add_argument(
        "--workspace",
        default="",
        help="databricks: a short label for the workspace; without it, the first part of its host",
    )
    probe_parser.add_argument(
        "--max-scopes",
        type=int,
        default=probe_module.DEFAULT_MAX_SCOPES,
        help="databricks: stop asking after this many scopes",
    )
    probe_parser.add_argument(
        "--server",
        default="default",
        help="vault: a short label for the server the vault tool is logged in to",
    )
    probe_parser.add_argument(
        "--mount",
        action="append",
        default=[],
        metavar="NAME",
        help="vault: a KV mount to list; may be repeated. Without it, every KV mount this login can see",
    )
    probe_parser.add_argument(
        "--metadata",
        action="store_true",
        help="vault: also ask each KV v2 secret when it was last written (one more request per secret)",
    )
    probe_parser.add_argument(
        "--max-requests",
        type=int,
        default=None,
        help="vault and github: stop asking after this many requests (2000 for Vault, 1000 for GitHub)",
    )
    probe_parser.add_argument(
        "--host", default="github.com", help="github: the host gh is logged in to"
    )
    probe_parser.add_argument(
        "--profile",
        default=None,
        help="aws: the profile of the aws tool to ask with (default: AWS_PROFILE, else none, so the tool's own credentials apply); databricks: the profile in ~/.databrickscfg that names the workspace (default: the tool's default profile)",
    )
    probe_parser.add_argument(
        "--max-vaults",
        type=int,
        default=azure_probe.DEFAULT_MAX_VAULTS,
        help="azure: stop asking after this many vaults",
    )
    probe_parser.add_argument(
        "--max-apps",
        type=int,
        default=azure_entra_probe.DEFAULT_MAX_APPS,
        help="azure-entra: stop asking after this many Entra applications",
    )
    probe_parser.add_argument(
        "--region",
        action="append",
        default=[],
        help="aws: a region to list; may be repeated. Without it, the profile's own region",
    )
    probe_parser.add_argument(
        "--all-regions",
        action="store_true",
        help="aws and aws-secret-reads: every region the account has enabled (ec2 describe-regions)",
    )
    probe_parser.add_argument(
        "--days",
        type=int,
        default=aws_reads.DEFAULT_DAYS,
        help="aws-secret-reads: how many days back to ask CloudTrail (at most 90)",
    )
    probe_parser.add_argument(
        "--max-events",
        type=int,
        default=aws_reads.DEFAULT_MAX_EVENTS,
        help="aws-secret-reads: stop reading a region's events after this many (the aws tool has 60 seconds for a region, about 50 events a page: a busier region needs a lower number)",
    )
    probe_parser.add_argument(
        "--log",
        default="",
        metavar="FILE",
        help="vault-audit: the log a file audit device wrote; read, never asked of Vault",
    )
    probe_parser.add_argument(
        "--project", default="", help="gcp: the project to list (default: the one gcloud is set to)"
    )
    probe_parser.add_argument(
        "--location",
        action="append",
        default=[],
        help="gcp: a location whose regional secrets to list too; may be repeated. Without it, the global secrets alone",
    )
    probe_parser.add_argument(
        "--repository",
        action="append",
        default=[],
        metavar="OWNER/NAME",
        help="github: a repository to ask about; may be repeated",
    )
    probe_parser.add_argument(
        "--inventory",
        action="append",
        default=[],
        metavar="FILE",
        help="github: every repository of this host in an inventory `keylineage repos fetch` wrote",
    )
    probe_parser.set_defaults(
        probe_defaults={dest: probe_parser.get_default(dest) for dest in _PROBE_OPTIONS}
    )

    clean_parser = commands.add_parser(
        "clean", help="plan, check and run the recoverable removal of dead store entries"
    )
    clean_commands = clean_parser.add_subparsers(dest="clean_command", required=True)
    clean_plan = clean_commands.add_parser(
        "plan", help="print the steps and their hash; changes nothing"
    )
    clean_plan.add_argument("source", help="a directory to scan, or a graph saved by `scan --json`")
    clean_plan.add_argument(
        "--entry",
        action="append",
        default=[],
        metavar="NODE_ID",
        help="a dead store entry to remove, as the audit names it; may be repeated",
    )
    clean_plan.add_argument(
        "--unread-since",
        default="",
        metavar="DATE",
        help="refuse an AWS secret retrieved on or after this date (2026-01-01)",
    )
    clean_plan.add_argument(
        "--remove-copy",
        action="append",
        default=[],
        metavar="NODE_ID",
        help="remove this --entry although another copy of its credential is in use; may be repeated",
    )
    clean_plan.add_argument(
        "--accept-unread",
        action="append",
        default=[],
        metavar="NODE_ID",
        help="remove this --entry although files that may reference it could not be read in full; may be repeated",
    )
    clean_plan.add_argument(
        "--out", metavar="FILE", help="also write the plan to FILE, for `check` and `apply`"
    )
    clean_plan.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help=HELP_EXCLUDE_TREE
    )
    clean_plan.add_argument("--probe", action="append", default=[], metavar="FILE", help=HELP_PROBE)
    clean_plan.add_argument(
        "--avp-backend", default="", choices=[b for b in AVP_BACKENDS if b], help=HELP_AVP
    )
    clean_plan.add_argument(
        "--deploys", action="append", default=[], metavar="DIR=REPOSITORY", help=HELP_DEPLOYS
    )
    clean_plan.add_argument("--copies", default="", metavar="FILE", help=HELP_COPIES)
    clean_plan.add_argument("--same-key", default="", metavar="FILE", help=HELP_SAME_KEY)
    clean_bindings = clean_commands.add_parser(
        "bindings",
        help="write a patch that removes each binding nothing names (bound-not-named); changes nothing",
    )
    clean_bindings.add_argument("root", help="the directory to scan, whose files the patch edits")
    clean_bindings.add_argument(
        "--name", action="append", default=[], help="only bindings of this name; may be repeated"
    )
    clean_bindings.add_argument(
        "--out", metavar="FILE", help="write the patch to FILE instead of printing it"
    )
    clean_bindings.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help=HELP_EXCLUDE
    )
    clean_bindings.add_argument(
        "--deploys", action="append", default=[], metavar="DIR=REPOSITORY", help=HELP_DEPLOYS
    )
    for name, said in (
        ("check", "run the plan's read steps only; changes nothing"),
        ("apply", "run the plan, if its hash is approved"),
    ):
        parser_for = clean_commands.add_parser(name, help=said)
        parser_for.add_argument("plan", help="a plan written by `clean plan --out`")
        if name == "apply":
            parser_for.add_argument(
                "--approve",
                required=True,
                metavar="HASH",
                help="the plan hash that `clean plan` printed",
            )
    _add_evidence_parser(
        clean_commands,
        "export structured JSON, CSV, or OpenTelemetry compliance evidence from dead-secret cleanup plans and logs",
    )
    rotate_parser = commands.add_parser(
        "rotate", help="plan, check and run the replacement of a credential"
    )
    rotate_commands = rotate_parser.add_subparsers(dest="rotate_command", required=True)
    plan_parser = rotate_commands.add_parser(
        "plan", help="print the steps and their hash; changes nothing"
    )
    plan_parser.add_argument(
        "recipe",
        choices=sorted(recipes.RECIPES),
        help="the kind of credential to rotate; or kubernetes-sync, which brings a key introduce wrote into the Kubernetes clusters that read it",
    )
    plan_parser.add_argument(
        "--phase",
        default=None,
        choices=recipes.PHASES,
        help="which part of the rotation to plan: introduce the new credential beside the old (the default); "
        "retire the old one once consumers have picked the new one up; remove, for aws-iam-key and gcp-service-account-key, deletes the key retired; "
        "create, for pinecone-api-key alone, makes a name's first key (__V1), which replaces none, and stores it; "
        "sync, for kubernetes-sync alone and its default, refreshes ExternalSecrets and restarts what reads their Secrets",
    )
    plan_parser.add_argument(
        "--store",
        action="append",
        default=[],
        metavar="STORE",
        help="where the credential is kept: aws-sm:SECRET_ID, aws-ssm:NAME (a SecureString), azure-kv:VAULT/NAME, databricks:[HOST]SCOPE/KEY, gcp-sm:PROJECT/NAME (or gcp-sm:PROJECT@LOCATION/NAME), gh-secret:HOST/OWNER/REPO:NAME (a repository's GitHub Actions secret, written to and never copied from) or vault:[MOUNT]KEY#FIELD; may be repeated",
    )
    plan_parser.add_argument(
        "--credential",
        default="",
        metavar="LABEL",
        help="write to every copy of this credential the --graph knows (a statement of copies, or a store's tag), in place of --store; "
        "kubernetes-sync: refresh the ExternalSecrets that copy it, and restart what reads their Secrets",
    )
    plan_parser.add_argument(
        "--by-hand",
        action="append",
        default=[],
        metavar="ENTRY",
        help="with --credential: a copy replaced another way, and left out of the plan; each copy no recipe writes to must be named; may be repeated",
    )
    plan_parser.add_argument(
        "--old-key",
        default="",
        help="the id of the key, secret or token being replaced (aws-iam-key, azure-app-secret, databricks-token, datadog-api-key, gcp-service-account-key, langsmith-api-key, openai-api-key, pinecone-api-key); for gcp-service-account-key, the account's newest user-managed key",
    )
    plan_parser.add_argument(
        "--new-key",
        default="",
        help="the id the introduce phase gave, for retire (and gcp-service-account-key's remove)",
    )
    plan_parser.add_argument("--user", default="", help="aws-iam-key: the IAM user")
    plan_parser.add_argument(
        "--id-field", default="access_key_id", help="aws-iam-key: the stored field for the key id"
    )
    plan_parser.add_argument(
        "--secret-field",
        default="secret_access_key",
        help="aws-iam-key: the stored field for the secret",
    )
    plan_parser.add_argument("--resource-group", default="", help="azure-storage-key, azure-ai-key")
    plan_parser.add_argument(
        "--account", default="", help="azure-storage-key, azure-ai-key: the account's name"
    )
    plan_parser.add_argument(
        "--in-use",
        default="",
        help="azure-storage-key, azure-ai-key: key1 or key2, the one consumers have today",
    )
    plan_parser.add_argument("--app-id", default="", help="azure-app-secret: the application's id")
    plan_parser.add_argument(
        "--azure-tenant",
        default="",
        metavar="TENANT_ID",
        help="azure-app-secret: pin the Entra tenant id (a GUID) checked before any change",
    )
    plan_parser.add_argument(
        "--azure-cloud",
        default="",
        metavar="CLOUD",
        help="azure-app-secret: pin the Azure CLI cloud name (AzureCloud, AzureUSGovernment, AzureChinaCloud, AzureGermanCloud) checked before any change",
    )
    plan_parser.add_argument(
        "--check-permissions",
        action="store_true",
        help="azure-app-secret: verify Entra application and service principal readability in Microsoft Graph during check and before apply",
    )
    plan_parser.add_argument(
        "--project",
        default="",
        help="openai-api-key, pinecone-api-key: the id of the project the key is in; gcp-service-account-key: the id of the project the service account is in",
    )
    plan_parser.add_argument(
        "--service-account",
        default="",
        metavar="ACCOUNT",
        help="openai-api-key, introduce: the id of the project's service account the new key is made for (svc_acct_...); gcp-service-account-key: the service account's email",
    )
    plan_parser.add_argument(
        "--link-names",
        action="store_true",
        help="pinecone-api-key, create or introduce: also write the new key under its standardized name (--name without __V<n>) beside each store: the same Vault secret's field, the same scope's key, the same Key Vault's secret (- for _), the secret or parameter on the same AWS path, the same repository's GitHub secret",
    )
    plan_parser.add_argument(
        "--organization",
        default="",
        metavar="ORG_ID",
        help="pinecone-api-key: the id of the organization the project is in (pc auth whoami --json); write --organization=ORG_ID, since an id may start with -; "
        "langsmith-api-key: the organization's id (a lower-case UUID), sent with every request as X-Organization-Id",
    )
    # LangSmith's own options share one prefix that no other option starts with, so that every abbreviation
    # that named an option before (`--org` for --organization, `--re` for --resource-group) names the same one still.
    plan_parser.add_argument(
        "--langsmith-region",
        default="",
        metavar="REGION",
        help="langsmith-api-key: the region whose API is asked, us (the default), eu, apac, aws-us or azure-us",
    )
    plan_parser.add_argument(
        "--langsmith-role-id",
        default="",
        metavar="ID",
        help="langsmith-api-key: the id of the old key's workspace role (role_id in the key listing); introduce gives it to the new key, retire finds it on both",
    )
    plan_parser.add_argument(
        "--langsmith-org-role-id",
        default="",
        metavar="ID",
        help="langsmith-api-key: the id of the old key's organization role (org_role_id in the key listing); introduce gives it to the new key, retire finds it on both",
    )
    # Datadog's options start `--dd-`, its own prefix (`DD_SITE`, `DD-API-KEY`): `--da`, `--dat` and `--data` name
    # --databricks-profile still, as they did before.
    plan_parser.add_argument(
        "--dd-site",
        default="",
        metavar="SITE",
        help="datadog-api-key: the Datadog site whose API is asked, as DD_SITE names it: datadoghq.com (the default), us3.datadoghq.com, us5.datadoghq.com, datadoghq.eu, ap1.datadoghq.com, ap2.datadoghq.com, uk1.datadoghq.com, ddog-gov.com or us2.ddog-gov.com",
    )
    plan_parser.add_argument(
        "--dd-remote-config",
        default="",
        metavar="TRUE_OR_FALSE",
        help="datadog-api-key: whether the old key serves Remote Configuration, true or false (remote_config_read_enabled in the key listing); introduce makes the new key so, retire finds it on the new key",
    )
    plan_parser.add_argument(
        "--dd-category",
        default="",
        metavar="CATEGORY",
        help="datadog-api-key: the old key's category (category in the key listing); introduce makes the new key in it, retire finds it on the new key. Without it, the new key takes Datadog's default",
    )
    plan_parser.add_argument(
        "--name",
        default="",
        help="datadog-api-key, langsmith-api-key, openai-api-key, pinecone-api-key: the new key's name, by the naming policy then its generation (OPENAI__PROD__SEARCH__V1, PINECONE__PROJECT__PROJECT_EDITOR__V1, LANGSMITH__PROD__TRACING__V1, DATADOG__PROD__AGENT__V1)",
    )
    plan_parser.add_argument(
        "--policy",
        default="",
        metavar="FILE",
        help="datadog-api-key, langsmith-api-key, openai-api-key, pinecone-api-key: the naming policy (TOML) --name follows; the default policy if not given",
    )
    plan_parser.add_argument(
        "--years",
        type=int,
        default=1,
        help="azure-app-secret: how long the new secret is valid, 1 or 2",
    )
    plan_parser.add_argument(
        "--databricks-profile",
        default="",
        metavar="NAME",
        help="the profile in ~/.databrickscfg every databricks command asks with; needed for a store named with its workspace's host",
    )
    plan_parser.add_argument(
        "--lifetime-days",
        type=int,
        default=90,
        help="databricks-token: how long the new token is valid",
    )
    plan_parser.add_argument(
        "--context",
        default="",
        metavar="NAME",
        help="kubernetes-sync: the context in your kubeconfig every command names; given, or taken from --env, since manifests do not say which cluster they are deployed to",
    )
    plan_parser.add_argument(
        "--namespace",
        default="",
        metavar="NAME",
        help="kubernetes-sync: the namespace every command names; a manifest that states none is taken to be in it. With --env, one of its namespaces, for one plan",
    )
    plan_parser.add_argument(
        "--env",
        default="",
        metavar="NAME[,NAME...]",
        help="kubernetes-sync: the environments --workspace declares, in the order their plans run: one plan for each "
        "environment and namespace, each after the first not applied until the one before it has been",
    )
    plan_parser.add_argument(
        "--workspace",
        default="",
        metavar="FILE",
        help="kubernetes-sync: the workspace file whose [environments.NAME] tables --env names",
    )
    plan_parser.add_argument(
        "--external-secret",
        action="append",
        default=[],
        metavar="NAME",
        help="kubernetes-sync: an ExternalSecret to refresh; may be repeated, and is found in a graph with --credential",
    )
    plan_parser.add_argument(
        "--workload",
        action="append",
        default=[],
        metavar="KIND/NAME",
        help="kubernetes-sync: a deployment, statefulset or daemonset to restart once the refresh is done; may be repeated",
    )
    plan_parser.add_argument(
        "--sync-timeout",
        type=int,
        # None when not given: another recipe refuses it given; the plan's default is the recipe's.
        default=None,
        metavar="SECONDS",
        help="kubernetes-sync: how long to wait for each ExternalSecret to refresh, 1 to 3600 seconds (default 120)",
    )
    plan_parser.add_argument(
        "--rollout-timeout",
        type=int,
        default=None,
        metavar="SECONDS",
        help="kubernetes-sync: how long to wait for each workload's rollout, 1 to 3600 seconds (default 600)",
    )
    plan_parser.add_argument(
        "--graph",
        action="append",
        default=[],
        metavar="FILE",
        help="a graph written by `scan --json`: who uses each --store is printed over the plan's hash, and a store Terraform writes, or one whose account is not pinned, is refused; kubernetes-sync: where --credential finds the ExternalSecrets and workloads, and with --env, ENV=FILE for one environment's graph (a chart's render is read one to a scan), repeated",
    )
    plan_parser.add_argument(
        "--out", metavar="FILE", help="also write the plan to FILE, for `check` and `apply`"
    )
    check_parser = rotate_commands.add_parser(
        "check", help="run the plan's read steps only; changes nothing"
    )
    check_parser.add_argument("plan", help="a plan written by `rotate plan --out`")
    apply_parser = rotate_commands.add_parser("apply", help="run the plan, if its hash is approved")
    apply_parser.add_argument("plan", help="a plan written by `rotate plan --out`")
    apply_parser.add_argument(
        "--approve", required=True, metavar="HASH", help="the plan hash that `rotate plan` printed"
    )
    _add_evidence_parser(
        rotate_commands,
        "export structured JSON, CSV, or OpenTelemetry compliance evidence from rotation plans and logs",
    )

    schema_parser = commands.add_parser(
        "schema", help="inspect and validate versioned JSON Schemas for keylineage documents"
    )
    schema_commands = schema_parser.add_subparsers(dest="schema_command", required=True)
    schema_commands.add_parser("list", help="list all bundled versioned JSON Schemas")
    schema_show = schema_commands.add_parser(
        "show", help="print a bundled Draft 2020-12 JSON Schema"
    )
    schema_show.add_argument(
        "name",
        choices=tuple(schemas_module.SCHEMAS),
        help="schema name to print",
    )
    schema_show.add_argument(
        "--out",
        default="",
        metavar="FILE",
        help="write the schema JSON to FILE instead of printing it",
    )
    schema_validate = schema_commands.add_parser(
        "validate", help="validate a JSON or TOML file against a bundled keylineage schema"
    )
    schema_validate.add_argument(
        "name",
        choices=tuple(schemas_module.SCHEMAS),
        help="schema name to validate against",
    )
    schema_validate.add_argument("file", help="path to the JSON or TOML file to validate")

    return parser


def _schema(args: argparse.Namespace) -> int:
    if args.schema_command == "list":
        for info in schemas_module.list_schemas():
            sys.stdout.write(f"{info.name:<15} v{info.version:<6} {info.schema_id}\n")
        return 0
    if args.schema_command == "show":
        text = schemas_module.schema_json(args.name)
        if args.out:
            with open_to_write(args.out) as handle:
                handle.write(text)
        else:
            sys.stdout.write(text)
        return 0
    errors = schemas_module.validate_file(args.name, args.file)
    if errors:
        for err in errors:
            sys.stderr.write(f"keylineage: {args.file}: {err}\n")
        return 1
    sys.stdout.write(f"{args.file}: valid ({args.name})\n")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the `keylineage` command-line interface.

    Args:
        argv: Optional argument sequence; defaults to `sys.argv[1:]`.

    Returns:
        Process exit code (`0` on success, `INCOMPLETE` for partial probes, non-zero on error). A closed
        standard-output pipe (`keylineage ... | head`) ends quietly with `141`, as a process killed by SIGPIPE does.
    """
    try:
        code = _main(argv)
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Point stdout at the null device so the flush at interpreter exit cannot fail again (exit 120).
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return BROKEN_PIPE


def _main(argv: Sequence[str] | None) -> int:
    args = build_parser().parse_args(argv)
    try:
        validate_jobs(getattr(args, "jobs", None))
        if args.command == "rotate":
            return _rotate(args)
        if args.command == "clean":
            return _clean(args)
        if args.command == "naming":
            return _naming(args)
        if args.command == "probe":
            return _probe(args)
        if args.command == "repos":
            return _repos(args)
        if args.command == "init":
            return _init(args)
        if args.command == "schema":
            return _schema(args)
        if args.command == "scan":
            with Progress(sys.stderr) as progress:
                document, renders = _scan(args.root, args, progress)
                progress.stage("writing the results")
                if args.json and args.json != "-":
                    with open_to_write(args.json) as handle:
                        handle.write(to_json(document))
                shown = (
                    to_json(document)
                    if args.json == "-"
                    else rendered.shown(summary(document), renders)
                )
            sys.stdout.write(shown)
            return 0

        if args.command == "suggest":
            root, given = _inputs(args.root, args)
            for path in [root] if isinstance(root, str) else [item.path for item in root]:
                if not os.path.isdir(path):
                    raise ValueError(f"{path} is not a directory")
            with Progress(sys.stderr) as progress:
                progress.stage("reading the files")
                found = suggest.suggest(root, given["exclude"])
            if args.json and args.json != "-":
                with open_to_write(args.json) as handle:
                    handle.write(suggest.to_json(found))
            sys.stdout.write(suggest.to_json(found) if args.json == "-" else suggest.text(found))
            return 0
        if args.command == "tools":
            with Progress(sys.stderr) as progress:
                progress.stage("asking each tool", unit="calls")
                text, able = tools.report(progress.counted(probe_module.run_tool), args.wanted)
            sys.stdout.write(text)
            return 0 if able or not args.wanted else 1
        if args.command == "diff":
            with Progress(sys.stderr) as progress:
                progress.stage("comparing the graphs")
                text = diff(_load_graph(args.old), _load_graph(args.new))
            sys.stdout.write(text)
            return 0
        if args.command == "pr-check":
            return _pr_check(args)
        if args.command == "copies":
            return _verify(args)
        if args.command == "classify":
            return _classify(args)
        tree = os.path.isdir(args.source) or workspace.is_workspace(args.source)
        if (
            args.command in ("audit", "who-uses")
            and not tree
            and (
                args.probe
                or args.avp_backend
                or args.deploys
                or args.copies
                or args.non_secret
                or args.address
                or args.same_key
                or args.serves
                or args.probe_for
                or args.rendered
                or args.var_file
                or args.github_owner
            )
        ):
            raise ValueError(ALREADY_MADE)
        if args.command == "ui" and not tree and args.non_secret:
            raise ValueError(ALREADY_MADE)
        if not tree and args.exclude:
            raise ValueError(NOT_LEFT_OUT)
        with Progress(sys.stderr) as progress:
            renders = []
            if tree:
                document, renders = _scan(args.source, args, progress)
            else:
                progress.stage("reading the graph")
                document = _load_graph(args.source)
            progress.stage(MAKING[args.command])
            made = _view(args, document)
            # What is printed for a person names a render by the file given on this run. A page or a chart is kept and
            # passed on: it names no file of this run, and is the same bytes as one made from the saved graph.
            if (
                made is not None
                and args.command not in ("ui", "diagram")
                and not (args.command == "audit" and args.format != "text")
            ):
                made = rendered.shown(made, renders)
        if made is None:
            sys.stderr.write(f"keylineage: no node id contains {args.name!r}\n")
            return 1
        if args.command in ("audit", "diagram", "ui") and args.out:
            with open_to_write(args.out) as handle:
                handle.write(made)
        else:
            sys.stdout.write(made)
        return 0
    except BrokenPipeError:
        raise
    except concurrent.futures.BrokenExecutor:
        sys.stderr.write(f"keylineage: {WORKER_DIED}\n")
        return 1
    except (OSError, ValueError, remote_api.RemoteError) as err:
        sys.stderr.write(f"keylineage: {err}\n")
        return 1
