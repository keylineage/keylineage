"""Deterministic rename planning, canonical plan hashing, serialization, and unified diff rendering."""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from ..model import MARKER_KEY, bounded, read_json, scrubbed
from ..progress import QUIET, Progress
from ..scan import scan
from ..walk import repository_of, walk
from . import entries as entries_module
from .check import _closures, collect_repo_words, derive_default_policy, evaluate
from .entries import PlannedEntry
from .policy import Policy, load_policy_bytes
from .spans import EditSpan, ManualHit, apply_spans, collect_key_plan_edits

PLAN_SCHEMA = "2.1"
# A plan that moves references from a credential's old store entries to their twins (`--entries`).
ENTRIES_SCHEMA = "2.2"
MODES = ("introduce", "retire", "atomic")
SCOPES = ("all", "config", "code")
# What an edit does: the first three change text in place; the rest are named for what `fallback` writes.
SPAN_KINDS = (
    "replace",
    "insert",
    "delete",
    "fallback",
    "collapse",
    "argument",
    "import",
    "global",
    entries_module.KIND,
)
MAX_PLAN_BYTES = 32 * 1024 * 1024
# Said beside an added line that reads like a removed one once both are scrubbed: what changed is in what is hidden.
CHANGED_UNSHOWN = "  [changed where the line is not shown]"


class NamingPlanError(ValueError):
    """A naming rename plan that cannot be built, parsed, verified, or applied."""


@dataclass(frozen=True)
class PlannedRename:
    """One environment variable rename included in a `NamingPlan`.

    Attributes:
        repository: Repository owning the environment variable.
        old_name: Current environment variable name.
        new_name: Target compliant environment variable name.
        provider: Canonical provider identifier for the secret.
        segments: Sorted `(segment, value)` pairs that produced `new_name`.
        manual_review: Non-AST occurrences flagged for human review.
        fallbacks: The reads written to fall back to `old_name` (`introduce`).
        through_names: The clients that read the key by default and are now given it through a module-level name.
    """

    repository: str
    old_name: str
    new_name: str
    provider: str
    segments: tuple[tuple[str, str], ...]
    manual_review: tuple[ManualHit, ...]
    fallbacks: int = 0
    through_names: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize this planned rename into a JSON-compatible dictionary.

        Returns:
            The rename as a JSON-compatible dictionary.
        """
        return {
            "repository": self.repository,
            "old_name": self.old_name,
            "new_name": self.new_name,
            "provider": self.provider,
            "segments": dict(self.segments),
            "manual_review": [hit.to_dict() for hit in self.manual_review],
            "fallbacks": self.fallbacks,
            "through_names": self.through_names,
        }


@dataclass(frozen=True)
class PlannedFile:
    """Byte-verified edits planned for a single repository file.

    Attributes:
        repository: Repository owning `rel`.
        rel: Repository-relative POSIX file path.
        base_sha256: Expected SHA-256 digest of the file before edits.
        patched_sha256: Expected SHA-256 digest after applying `spans`.
        spans: Sorted, non-overlapping `EditSpan` operations.
    """

    repository: str
    rel: str
    base_sha256: str
    patched_sha256: str
    spans: tuple[EditSpan, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this planned file into a JSON-compatible dictionary.

        Returns:
            The file's edits as a JSON-compatible dictionary.
        """
        return {
            "repository": self.repository,
            "rel": self.rel,
            "base_sha256": self.base_sha256,
            "patched_sha256": self.patched_sha256,
            "spans": [span.to_dict() for span in self.spans],
        }


@dataclass(frozen=True)
class NamingPlan:
    """Self-contained, hash-sealed plan for renaming environment variables.

    The plan names no place on disk: every file is given relative to the tree it was made from, so
    the same tree checked out anywhere gives the same plan and the same hash, and `apply_plan` is
    told where the tree is.

    Attributes:
        mode: Rename mode (`atomic`, `introduce`, or `retire`).
        scope: Edit scope (`all`, `code`, or `config`).
        policy_sha256: SHA-256 digest of `policy_toml`.
        policy_toml: Embedded naming policy text.
        exclude: Glob patterns excluded during scanning.
        avp_backend: Stated argocd-vault-plugin backend, if any.
        deploys: Stated `(directory, code_repo)` deployment pairs.
        renames: Planned variable renames.
        files: Planned per-file byte edits.
        skipped: Variables skipped or blocked during planning.
        rewrite_default_reads: Whether clients that read the key by default are given it.
        rename_globals: Whether module-level names that hold the key take its new name.
        credential: For a plan of entries (`--entries`), the credential whose entries' references move; else empty.
        entries: For a plan of entries, each old entry whose references move to its twin.
        entries_review: For a plan of entries, the references no edit is made for: each keeps its entry from being planned.
    """

    mode: str
    scope: str
    policy_sha256: str
    policy_toml: str
    exclude: tuple[str, ...]
    avp_backend: str
    deploys: tuple[tuple[str, str], ...]
    renames: tuple[PlannedRename, ...]
    files: tuple[PlannedFile, ...]
    skipped: tuple[dict[str, Any], ...]
    rewrite_default_reads: bool = False
    rename_globals: bool = False
    credential: str = ""
    entries: tuple[PlannedEntry, ...] = ()
    entries_review: tuple[ManualHit, ...] = ()

    def body_document(self) -> dict[str, Any]:
        """Build the canonical plan dictionary prior to adding `plan_hash`.

        Returns:
            The plan without its hash, as a dictionary in canonical form.
        """
        # A plan of names keeps schema 2.1, and so the hash it had; only a plan of entries says more.
        more = (
            {
                "schema": ENTRIES_SCHEMA,
                "credential": self.credential,
                "entries": [entry.to_dict() for entry in self.entries],
                "entries_review": [hit.to_dict() for hit in self.entries_review],
            }
            if self.credential
            else {"schema": PLAN_SCHEMA}
        )
        return more | {
            MARKER_KEY: "naming-plan",
            "mode": self.mode,
            "scope": self.scope,
            "rewrite_default_reads": self.rewrite_default_reads,
            "rename_globals": self.rename_globals,
            "policy_sha256": self.policy_sha256,
            "policy_toml": self.policy_toml,
            "exclude": list(self.exclude),
            "avp_backend": self.avp_backend,
            "deploys": [{"directory": d, "code": c} for d, c in self.deploys],
            "renames": [r.to_dict() for r in self.renames],
            "files": [f.to_dict() for f in self.files],
            "skipped": list(self.skipped),
        }

    def digest(self) -> str:
        """Compute the deterministic SHA-256 hex digest of `body_document()`.

        Returns:
            The SHA-256 digest of the plan's body, as hex text.
        """
        canonical = json.dumps(
            self.body_document(), sort_keys=True, ensure_ascii=True, separators=(",", ":")
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def to_document(self) -> dict[str, Any]:
        """Build the complete `naming-plan` JSON document including `plan_hash`.

        Returns:
            The complete plan document, with its hash.
        """
        doc = self.body_document()
        doc["plan_hash"] = self.digest()
        return doc


def _plain_rel(rel: str) -> bool:
    return (
        bool(rel)
        and not rel.startswith("/")
        and "\\" not in rel
        and ".." not in rel.split("/")
        and "\x00" not in rel
    )


def _file_sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def build_plan(
    root: str,
    policy: Policy,
    policy_toml: str,
    names: Sequence[str] = (),
    mode: str = "introduce",
    scope: str = "all",
    exclude: Sequence[str] = (),
    probes: Sequence[dict[str, Any]] = (),
    avp_backend: str = "",
    deploys: Sequence[tuple[str, str]] = (),
    copies: dict[str, Any] | None = None,
    progress: Progress = QUIET,
    rewrite_default_reads: bool = False,
    rename_globals: bool = False,
    derive_default: bool = False,
) -> NamingPlan:
    """Scan `root`, evaluate naming compliance, collect exact AST/structured spans, and build a deterministic plan.

    Args:
        root: The tree to plan for.
        policy: The parsed naming policy.
        policy_toml: The policy's text, as read.
        names: Only these names to plan for, as `NAME` or `repository:NAME`; empty for all.
        mode: How the rename is made: `introduce`, `retire` or `atomic`.
        scope: Which files change: `all`, `config` or `code`.
        exclude: Path globs to leave out of the scan.
        probes: Probe records to join to the scan.
        avp_backend: The store the operator stated argocd-vault-plugin placeholders read from; empty when not stated.
        deploys: The (directory, repository) pairs the operator stated.
        copies: The copies statement, or None.
        progress: Reports progress as the work runs.
        rewrite_default_reads: Give a Python client that reads the key by its own default the key instead.
        rename_globals: Give a module-level name that holds the key the key's new name, where it is used too.
        derive_default: Derive missing default-schema segments from the scanned graph instead of requiring a `naming.toml`.

    Returns:
        The plan: its renames, its edits, and what needs a person's review.
    """
    if mode not in MODES:
        raise NamingPlanError(f"mode must be one of {', '.join(MODES)}")
    if scope not in SCOPES:
        raise NamingPlanError(f"scope must be one of {', '.join(SCOPES)}")
    if mode == "retire" and scope == "code":
        raise NamingPlanError(
            "retire mode only removes config bindings; use --scope config or --scope all"
        )
    if (rewrite_default_reads or rename_globals) and (mode == "retire" or scope == "config"):
        raise NamingPlanError(
            "--rewrite-default-reads and --rename-globals change code as a rename starts: use them with --mode introduce or atomic, and --scope all or code"
        )

    abs_root = os.path.abspath(root)
    document = scan(abs_root, exclude, probes, avp_backend, deploys, copies, progress=progress)
    if derive_default:
        policy = derive_default_policy(document, include_bound_only=(mode == "retire"))
        policy_toml = policy.raw_toml
    progress.stage("checking names")
    extra_words = collect_repo_words(abs_root, exclude)
    report = evaluate(
        document,
        policy,
        extra_words=extra_words,
        allow_existing_targets=(mode == "retire" or (mode == "introduce" and scope == "code")),
        include_bound_only=(mode == "retire"),
    )
    closures = _closures(document)
    _, _, repositories = walk(abs_root, exclude)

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

    planned_renames: list[PlannedRename] = []
    spans_by_file: dict[str, list[EditSpan]] = {}
    skipped: list[dict[str, Any]] = []

    for item in progress.track("finding where each name is written", items):
        repo = item["repository"]
        old_name = item["name"]
        if wanted and old_name not in wanted and f"{repo}:{old_name}" not in wanted:
            continue
        if item["status"] == "compliant":
            if wanted:
                skipped.append(
                    {
                        "repository": repo,
                        "name": old_name,
                        "status": "compliant",
                        "detail": "already compliant",
                    }
                )
            continue
        if item["status"] not in ("rename", "wrong-provider") or not item["target"]:
            skipped.append(
                {
                    "repository": repo,
                    "name": old_name,
                    "status": item["status"],
                    "detail": item["detail"],
                }
            )
            continue
        new_name = item["target"]
        closure_repos = closures.get(repo, frozenset({repo}))
        key_spans, blockers, manual_hits = collect_key_plan_edits(
            abs_root,
            document,
            item["node"],
            repo,
            old_name,
            new_name,
            mode,
            scope,
            closure_repos,
            exclude,
            rewrite_default_reads,
            rename_globals,
        )
        if blockers:
            skipped.append(
                {
                    "repository": repo,
                    "name": old_name,
                    "status": "blocked",
                    "detail": bounded("; ".join(blockers)),
                }
            )
            continue
        if not key_spans:
            skipped.append(
                {
                    "repository": repo,
                    "name": old_name,
                    "status": "skipped",
                    "detail": f"no editable {scope} sites found for {mode}",
                }
            )
            continue
        for span in key_spans:
            spans_by_file.setdefault(span.rel, []).append(span)
        planned_renames.append(
            PlannedRename(
                repository=repo,
                old_name=old_name,
                new_name=new_name,
                provider=item["provider"],
                segments=tuple(sorted(item["segments"].items())),
                manual_review=tuple(manual_hits),
                fallbacks=sum(span.kind == "fallback" for span in key_spans),
                through_names=sum(span.kind == "argument" for span in key_spans),
            )
        )

    planned_files = _planned_files(abs_root, spans_by_file, repositories)
    return NamingPlan(
        mode=mode,
        scope=scope,
        policy_sha256=policy.policy_sha256,
        policy_toml=policy_toml,
        exclude=tuple(exclude),
        avp_backend=avp_backend,
        deploys=tuple(deploys),
        renames=tuple(planned_renames),
        files=planned_files,
        skipped=tuple(sorted(skipped, key=lambda s: (s["repository"], s["name"], s["status"]))),
        rewrite_default_reads=rewrite_default_reads,
        rename_globals=rename_globals,
    )


def _planned_files(
    abs_root: str, spans_by_file: dict[str, list[EditSpan]], repositories: frozenset[str]
) -> tuple[PlannedFile, ...]:
    """Each file's edits, checked to combine, with the file's digest before and after."""
    planned_files: list[PlannedFile] = []
    for rel, raw_spans in sorted(spans_by_file.items()):
        path = os.path.join(abs_root, *rel.split("/"))
        with open(path, "rb") as handle:
            original = handle.read()
        dedup_spans = tuple(sorted(set(raw_spans)))
        try:
            patched = apply_spans(original, dedup_spans)
        except ValueError as err:
            raise NamingPlanError(f"cannot combine edits in {rel}: {err}") from None
        planned_files.append(
            PlannedFile(
                repository=repository_of(rel, repositories),
                rel=rel,
                base_sha256=_file_sha256(original),
                patched_sha256=_file_sha256(patched),
                spans=dedup_spans,
            )
        )
    return tuple(planned_files)


def build_entries_plan(
    root: str,
    policy: Policy,
    policy_toml: str,
    credential: str,
    exclude: Sequence[str] = (),
    probes: Sequence[dict[str, Any]] = (),
    avp_backend: str = "",
    deploys: Sequence[tuple[str, str]] = (),
    copies: dict[str, Any] | None = None,
    progress: Progress = QUIET,
    derive_default: bool = False,
) -> NamingPlan:
    """Plan the move of every reference to a credential's old store entries to their standardized twins.

    Both entries hold the same value, so the plan is one step (`atomic`): no fallback is written,
    and no old entry is removed (`naming/entries.py`).

    Args:
        root: The tree to plan for.
        policy: The naming policy a standardized name follows.
        policy_toml: The policy's text, as read.
        credential: The credential's label, as the statement of copies gives it.
        exclude: Path globs to leave out of the scan.
        probes: Probe records to join to the scan: a Databricks twin must be one a probe listed.
        avp_backend: The store the operator stated argocd-vault-plugin placeholders read from; empty when not stated.
        deploys: The (directory, repository) pairs the operator stated.
        copies: The statement of copies that gives the credential's entries and their twins.
        progress: Reports progress as the work runs.
        derive_default: Derive proven providers from the scanned graph into the default policy.

    Returns:
        The plan: each entry's move, its edits, and what needs a person's review.
    """
    if not copies:
        raise NamingPlanError(
            "--entries needs the statement of copies that lists the credential's entries and their twins (--copies FILE)"
        )
    abs_root = os.path.abspath(root)
    document = scan(abs_root, exclude, probes, avp_backend, deploys, copies, progress=progress)
    if derive_default:
        policy = derive_default_policy(document)
        policy_toml = policy.raw_toml
    _, _, repositories = walk(abs_root, exclude)
    try:
        pairs, skipped = entries_module.twins(document, credential, policy)
    except entries_module.EntryPlanError as err:
        raise NamingPlanError(str(err)) from None
    planned: list[PlannedEntry] = []
    review: list[ManualHit] = []
    spans_by_file: dict[str, list[EditSpan]] = {}
    for old, new in progress.track("finding where each entry is read", pairs):
        spans, manual = entries_module.edits(abs_root, document, old, new)
        if manual:
            review.extend(
                ManualHit(hit.file, hit.line, bounded(f"{old.spec}: {hit.excerpt}"))
                for hit in manual
            )
            detail = f"{len(manual)} reference(s) to it cannot be moved to {new.spec}: each is listed for review"
            skipped.append(
                {"repository": "", "name": old.spec, "status": "blocked", "detail": bounded(detail)}
            )
            continue
        if not spans:
            skipped.append(
                {
                    "repository": "",
                    "name": old.spec,
                    "status": "skipped",
                    "detail": "nothing in the files refers to it",
                }
            )
            continue
        for span in spans:
            spans_by_file.setdefault(span.rel, []).append(span)
        planned.append(PlannedEntry(credential, old.spec, new.spec, len(spans)))
    return NamingPlan(
        mode="atomic",
        scope="all",
        policy_sha256=policy.policy_sha256,
        policy_toml=policy_toml,
        exclude=tuple(exclude),
        avp_backend=avp_backend,
        deploys=tuple(deploys),
        renames=(),
        files=_planned_files(abs_root, spans_by_file, repositories),
        skipped=tuple(sorted(skipped, key=lambda s: (s["name"], s["status"]))),
        credential=credential,
        entries=tuple(planned),
        entries_review=tuple(sorted(review, key=lambda h: (h.file, h.line, h.excerpt))),
    )


def plan_to_json(plan: NamingPlan) -> str:
    """Serialize a naming plan as deterministic canonical JSON.

    Args:
        plan: The naming plan.

    Returns:
        The plan as deterministic, canonical JSON text.
    """
    return json.dumps(plan.to_document(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def plan_from_document(doc: object) -> NamingPlan:
    """Validate and deserialize a `naming-plan` JSON document, checking its recorded `plan_hash`.

    Args:
        doc: A decoded JSON document.

    Returns:
        The plan, after its recorded hash has been checked against its contents.
    """
    if not isinstance(doc, dict) or doc.get(MARKER_KEY) != "naming-plan":
        raise NamingPlanError("the plan file is not a keylineage naming plan")
    if doc.get("schema") not in (PLAN_SCHEMA, ENTRIES_SCHEMA):
        raise NamingPlanError(f"unsupported naming plan schema {doc.get('schema')!r}")
    of_entries = doc["schema"] == ENTRIES_SCHEMA
    allowed = {
        MARKER_KEY,
        "schema",
        "mode",
        "scope",
        "rewrite_default_reads",
        "rename_globals",
        "policy_sha256",
        "policy_toml",
        "exclude",
        "avp_backend",
        "deploys",
        "renames",
        "files",
        "skipped",
        "plan_hash",
    } | ({"credential", "entries", "entries_review"} if of_entries else set())
    extra = set(doc) - allowed
    if extra:
        raise NamingPlanError(f"naming plan has unknown field {sorted(extra)[0]!r}")
    credential, planned_entries, entries_review = _entries_of(doc) if of_entries else ("", (), ())
    mode, scope = doc.get("mode"), doc.get("scope")
    if mode not in MODES or scope not in SCOPES:
        raise NamingPlanError("naming plan has invalid mode or scope")
    flags = (doc.get("rewrite_default_reads"), doc.get("rename_globals"))
    if not all(isinstance(flag, bool) for flag in flags):
        raise NamingPlanError(
            "naming plan rewrite_default_reads and rename_globals must be true or false"
        )
    policy_sha256 = doc.get("policy_sha256")
    policy_toml = doc.get("policy_toml")
    avp_backend = doc.get("avp_backend", "")
    recorded_hash = doc.get("plan_hash")
    if not (
        isinstance(policy_sha256, str)
        and isinstance(policy_toml, str)
        and isinstance(avp_backend, str)
        and isinstance(recorded_hash, str)
    ):
        raise NamingPlanError("naming plan header fields must be strings")
    policy = load_policy_bytes(policy_toml.encode("utf-8"))
    if policy.policy_sha256 != policy_sha256:
        raise NamingPlanError("naming plan policy_sha256 does not match embedded policy_toml")
    exclude_raw = doc.get("exclude", [])
    if not isinstance(exclude_raw, list) or not all(isinstance(x, str) for x in exclude_raw):
        raise NamingPlanError("naming plan exclude must be a list of strings")
    deploys_raw = doc.get("deploys", [])
    if not isinstance(deploys_raw, list) or not all(
        isinstance(p, dict)
        and isinstance(p.get("directory"), str)
        and isinstance(p.get("code"), str)
        for p in deploys_raw
    ):
        raise NamingPlanError("naming plan deploys are not valid")

    renames_raw = doc.get("renames", [])
    if not isinstance(renames_raw, list):
        raise NamingPlanError("naming plan renames must be a list")
    renames: list[PlannedRename] = []
    for entry in renames_raw:
        if not isinstance(entry, dict):
            raise NamingPlanError("naming plan rename entry must be an object")
        segs = entry.get("segments", {})
        hits_raw = entry.get("manual_review", [])
        if (
            not all(
                isinstance(entry.get(k), str)
                for k in ("repository", "old_name", "new_name", "provider")
            )
            or not isinstance(segs, dict)
            or not all(isinstance(k, str) and isinstance(v, str) for k, v in segs.items())
            or not isinstance(hits_raw, list)
            or not all(
                isinstance(h, dict)
                and isinstance(h.get("file"), str)
                and isinstance(h.get("line"), int)
                and isinstance(h.get("excerpt"), str)
                for h in hits_raw
            )
            or not all(
                type(entry.get(k)) is int and entry[k] >= 0 for k in ("fallbacks", "through_names")
            )
        ):
            raise NamingPlanError("naming plan rename entry is malformed")
        renames.append(
            PlannedRename(
                repository=entry["repository"],
                old_name=entry["old_name"],
                new_name=entry["new_name"],
                provider=entry["provider"],
                segments=tuple(sorted(segs.items())),
                manual_review=tuple(
                    ManualHit(h["file"], h["line"], h["excerpt"]) for h in hits_raw
                ),
                fallbacks=entry["fallbacks"],
                through_names=entry["through_names"],
            )
        )

    files_raw = doc.get("files", [])
    if not isinstance(files_raw, list):
        raise NamingPlanError("naming plan files must be a list")
    files: list[PlannedFile] = []
    for entry in files_raw:
        if not isinstance(entry, dict) or not all(
            isinstance(entry.get(k), str)
            for k in ("repository", "rel", "base_sha256", "patched_sha256")
        ):
            raise NamingPlanError("naming plan file entry is malformed")
        if not _plain_rel(entry["rel"]):
            raise NamingPlanError(
                f"naming plan file path {bounded(entry['rel'])!r} is not a safe relative path"
            )
        raw_spans = entry.get("spans", [])
        if not isinstance(raw_spans, list):
            raise NamingPlanError("naming plan file spans must be a list")
        spans: list[EditSpan] = []
        for s in raw_spans:
            if not isinstance(s, dict) or not all(
                k in s
                for k in (
                    "rel",
                    "start_byte",
                    "end_byte",
                    "old_text",
                    "new_text",
                    "line",
                    "role",
                    "kind",
                )
            ):
                raise NamingPlanError("naming plan span is malformed")
            if not (
                all(type(s[k]) is int and s[k] >= 0 for k in ("start_byte", "end_byte", "line"))
                and all(
                    isinstance(s[k], str) for k in ("rel", "old_text", "new_text", "role", "kind")
                )
            ):
                raise NamingPlanError("naming plan span is malformed")
            span = EditSpan.from_dict(s)
            if (
                span.rel != entry["rel"]
                or span.role not in ("code", "config")
                or span.kind not in SPAN_KINDS
            ):
                raise NamingPlanError("naming plan span has invalid rel, role, or kind")
            spans.append(span)
        files.append(
            PlannedFile(
                repository=entry["repository"],
                rel=entry["rel"],
                base_sha256=entry["base_sha256"],
                patched_sha256=entry["patched_sha256"],
                spans=tuple(spans),
            )
        )

    skipped_raw = doc.get("skipped", [])
    if not isinstance(skipped_raw, list) or not all(
        isinstance(s, dict)
        and all(isinstance(s.get(k), str) for k in ("repository", "name", "status", "detail"))
        for s in skipped_raw
    ):
        raise NamingPlanError("naming plan skipped entries are malformed")

    plan = NamingPlan(
        mode=mode,
        scope=scope,
        policy_sha256=policy_sha256,
        policy_toml=policy_toml,
        exclude=tuple(exclude_raw),
        avp_backend=avp_backend,
        deploys=tuple((p["directory"], p["code"]) for p in deploys_raw),
        renames=tuple(renames),
        files=tuple(files),
        skipped=tuple(skipped_raw),
        rewrite_default_reads=flags[0] is True,
        rename_globals=flags[1] is True,
        credential=credential,
        entries=planned_entries,
        entries_review=entries_review,
    )
    if plan.digest() != recorded_hash:
        raise NamingPlanError(
            "naming plan hash does not match its contents (the plan file was edited)"
        )
    return plan


def _hits(raw: object) -> tuple[ManualHit, ...] | None:
    if not isinstance(raw, list) or not all(
        isinstance(h, dict)
        and isinstance(h.get("file"), str)
        and isinstance(h.get("line"), int)
        and isinstance(h.get("excerpt"), str)
        for h in raw
    ):
        return None
    return tuple(ManualHit(h["file"], h["line"], h["excerpt"]) for h in raw)


def _entries_of(doc: dict[str, Any]) -> tuple[str, tuple[PlannedEntry, ...], tuple[ManualHit, ...]]:
    """A plan of entries' credential, its entries' moves and its references for review, checked."""
    credential, raw = doc.get("credential"), doc.get("entries")
    review = _hits(doc.get("entries_review"))
    if (
        not isinstance(credential, str)
        or not credential
        or not isinstance(raw, list)
        or review is None
        or not all(
            isinstance(entry, dict)
            and set(entry) == {"credential", "old", "new", "references"}
            and entry["credential"] == credential
            and isinstance(entry["old"], str)
            and isinstance(entry["new"], str)
            and type(entry["references"]) is int
            and entry["references"] > 0
            for entry in raw
        )
    ):
        raise NamingPlanError("naming plan entries are malformed")
    if doc.get("mode") != "atomic" or doc.get("scope") != "all" or doc.get("renames"):
        raise NamingPlanError(
            "a naming plan of entries is atomic, of every scope, and renames no name"
        )
    moves = tuple(PlannedEntry(credential, e["old"], e["new"], e["references"]) for e in raw)
    return credential, moves, review


def load_plan(path: str) -> NamingPlan:
    """Load and validate a saved `naming-plan` JSON file from disk.

    Args:
        path: The plan file to read.

    Returns:
        The plan, after its hash has been checked.
    """
    try:
        doc = read_json(path, MAX_PLAN_BYTES, "naming plan")
    except (OSError, ValueError) as err:
        raise NamingPlanError(str(err)) from None
    return plan_from_document(doc)


def _shown_diff(rel: str, before: list[str], after: list[str]) -> str:
    """A unified diff of a file's lines as they are, each then scrubbed: a change in what is hidden is still a change."""
    shown: list[str] = []
    removed: set[str] = set()
    for number, line in enumerate(
        difflib.unified_diff(before, after, fromfile=f"a/{rel}", tofile=f"b/{rel}", lineterm="")
    ):
        if number < 2 or line.startswith("@@"):
            removed.clear()
            shown.append(line)
            continue
        mark, text = line[0], scrubbed(line[1:])
        if mark == "-":
            removed.add(text)
        elif mark == "+" and text in removed:
            text += CHANGED_UNSHOWN
        shown.append(mark + text)
    return "".join(f"{line}\n" for line in shown)


def render_diff(root: str, plan: NamingPlan) -> str:
    """Render unified diffs for every file in `plan`, scrubbing any context lines.

    Args:
        root: The tree the plan was made from.
        plan: The plan to show.

    Returns:
        The unified diffs of every changed file, as text.
    """
    chunks: list[str] = []
    for pf in plan.files:
        path = os.path.join(root, *pf.rel.split("/"))
        with open(path, "rb") as handle:
            original = handle.read()
        patched = apply_spans(original, pf.spans)
        chunks.append(
            _shown_diff(
                pf.rel,
                original.decode("utf-8", "replace").splitlines(),
                patched.decode("utf-8", "replace").splitlines(),
            )
        )
    return "".join(chunks)


def render_plan(root: str, plan: NamingPlan, out_path: str = "rename-plan.json") -> str:
    """Render a deterministic human-readable plan preview with hash, diffs, and manual checklist.

    `root` is the tree the plan was made from, as the caller gave it; the apply command printed
    names it, since the plan itself names no place.

    Args:
        root: The tree the plan was made from, as the caller gave it.
        plan: The plan to show.
        out_path: The file the plan is written to, named in the instructions.

    Returns:
        The preview: the hash, the renames, the diffs, and the manual review list.
    """
    digest = plan.digest()
    if plan.credential:
        return _render_entries(root, plan, out_path, digest)
    chosen = "".join(
        f", {flag}"
        for flag, given in (
            ("rewrite-default-reads", plan.rewrite_default_reads),
            ("rename-globals", plan.rename_globals),
        )
        if given
    )
    lines = [
        f"keylineage naming plan ({plan.mode}, scope={plan.scope}{chosen}): {len(plan.renames)} rename(s), {len(plan.files)} file(s)",
        f"plan hash: {digest}",
    ]
    if plan.renames:
        lines.append("")
        lines.append("Renames:")
        for r in plan.renames:
            prefix = f"{r.repository}:" if r.repository not in ("", ".") else ""
            counts = "".join(
                f", {count} {what}"
                for count, what in (
                    (r.fallbacks, "read(s) falling back to the old name"),
                    (r.through_names, "client(s) given the key through a module-level name"),
                )
                if count
            )
            lines.append(f"  {prefix}{r.old_name} -> {r.new_name}  (provider={r.provider}{counts})")
    direct = sorted(
        {
            f"{span.rel}:{span.line}"
            for pf in plan.files
            for span in pf.spans
            if span.role == "code" and span.kind == "replace"
        }
    )
    if plan.mode == "introduce" and direct:
        lines.append("")
        lines.append(
            f"Switched directly, with no fallback to the old name ({len(direct)}): set the new name wherever these run before applying"
        )
        lines.extend(f"  {site}" for site in direct)
    manual = [(r.old_name, hit) for r in plan.renames for hit in r.manual_review]
    if manual:
        lines.append("")
        lines.append(f"Manual review ({len(manual)} non-AST occurrence(s), not edited):")
        for old_name, hit in manual:
            lines.append(f"  [ ] {hit.file}:{hit.line} ({old_name})  {hit.excerpt}")
    if plan.skipped:
        lines.append("")
        lines.append(f"Skipped / blocked ({len(plan.skipped)}):")
        for s in plan.skipped:
            prefix = f"{s['repository']}:" if s["repository"] not in ("", ".") else ""
            lines.append(f"  {prefix}{s['name']}  [{s['status']}] {s['detail']}")
    diff = render_diff(root, plan)
    if diff:
        lines.append("")
        lines.append(diff.rstrip("\n"))
    if plan.files:
        lines.append("")
        lines.append(_apply_line(root, out_path, digest))
    return "\n".join(lines) + "\n"


def _apply_line(root: str, out_path: str, digest: str) -> str:
    return (
        f"To apply: keylineage naming apply {shlex.quote(out_path)} --approve {digest}"
        f" --root={shlex.quote(root)}"
    )


def _render_entries(root: str, plan: NamingPlan, out_path: str, digest: str) -> str:
    """A plan of entries shown: each entry's move, what is left for review, the diffs and how to apply it."""
    lines = [
        f"keylineage naming plan (entries of {plan.credential}): {len(plan.entries)} entr{'y' if len(plan.entries) == 1 else 'ies'}, {len(plan.files)} file(s)",
        f"plan hash: {digest}",
    ]
    if plan.entries:
        lines += [
            "",
            "References moved to the standardized twin (both hold the same value; the old entry stays):",
        ]
        lines += [f"  {e.old} -> {e.new}  ({e.references} reference(s))" for e in plan.entries]
    if any(e.new.startswith("vault:") for e in plan.entries):
        lines += [
            "",
            "A Vault twin is taken as stated: a probe cannot list a secret's fields without reading their values. "
            "Apply this once the rotation that wrote the twins (--link-names) has run.",
        ]
    if plan.entries_review:
        lines += [
            "",
            f"Review ({len(plan.entries_review)} reference(s) not edited; each keeps its entry from being planned):",
        ]
        lines += [f"  [ ] {hit.file}:{hit.line}  {hit.excerpt}" for hit in plan.entries_review]
    if plan.skipped:
        lines += ["", f"Skipped / blocked ({len(plan.skipped)}):"]
        lines += [f"  {s['name']}  [{s['status']}] {s['detail']}" for s in plan.skipped]
    # The diff hides values, and a reference is often a value's whole: each edit is named here too.
    edits = [(pf.rel, span) for pf in plan.files for span in pf.spans]
    if edits:
        lines += ["", f"Edits ({len(edits)}):"]
        lines += [f"  {rel}:{span.line}  {span.old_text} -> {span.new_text}" for rel, span in edits]
    diff = render_diff(root, plan)
    if diff:
        lines += ["", diff.rstrip("\n")]
    if plan.files:
        lines += ["", _apply_line(root, out_path, digest)]
    return "\n".join(lines) + "\n"
