"""Hash-approved plan application, post-edit `scan()` graph-isomorphism verification, and hardened PR creation."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import tempfile
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..model import bounded
from ..progress import QUIET, Progress
from ..remote.api import run_cli as _run_remote_cli
from ..remote.fetch import _HARDENING, GitRunner, run_git
from ..scan import scan
from ..walk import walk
from . import entries as entries_module
from .check import DERIVED_POLICY_HEADER, _closures, evaluate
from .plan import NamingPlan, NamingPlanError, PlannedFile
from .policy import DEFAULT_POLICY_TOML, load_policy_bytes
from .spans import apply_spans

CliRunner = Callable[[Sequence[str], str], tuple[int, str, str]]

_PLAIN_BRANCH = re.compile(r"[A-Za-z0-9._/-]{1,128}")


@dataclass(frozen=True)
class PullRequest:
    """Metadata for a pull request opened after applying a naming plan.

    Attributes:
        repository: Repository identifier where the PR was opened.
        branch: Source branch pushed for the rename changes.
        url: Pull request URL returned by the hosting CLI.
        tool: CLI used to create the pull request (`gh` or `glab`).
    """

    repository: str
    branch: str
    url: str
    tool: str


@dataclass(frozen=True)
class ApplyResult:
    """Outcome returned by `apply_plan`.

    Attributes:
        files_written: Repository-relative paths written to disk.
        plan_hash: SHA-256 digest of the applied plan.
        verified: Whether post-edit re-scan verification succeeded.
        pull_requests: Pull requests opened when `create_pr=True`.
    """

    files_written: tuple[str, ...]
    plan_hash: str
    verified: bool
    pull_requests: tuple[PullRequest, ...] = ()


@dataclass(frozen=True)
class _EnvSummary:
    present: bool
    reads_count: int
    bound_targets: frozenset[str]
    providers: frozenset[str]


def run_pr_cli(argv: Sequence[str], cwd: str) -> tuple[int, str, str]:
    """Run ambient `gh` or `glab` via `remote.api.run_cli` without custody of any token.

    Args:
        argv: The command and its arguments, starting with `gh` or `glab`.
        cwd: The directory to run it in.

    Returns:
        The exit code, standard output and standard error.
    """
    code, out, err = _run_remote_cli(argv, cwd=cwd)
    return code, out.decode("utf-8", "replace"), err


def _has_symlink(root: str, rel: str) -> bool:
    current = root
    for part in rel.split("/"):
        current = os.path.join(current, part)
        if os.path.islink(current):
            return True
    return False


def _env_summary(
    document: dict[str, Any],
    repository: str,
    name: str,
    closure_repos: frozenset[str] = frozenset(),
) -> _EnvSummary:
    """Summarize one `(repository, name)` env variable's reads, bound targets (active or bound-only), and proven providers."""
    nodes = {
        str(n["id"]): n for n in document.get("nodes", []) if isinstance(n, dict) and "id" in n
    }
    repos = sorted({str(r) for r in document.get("repositories", [])}, key=len, reverse=True)
    allowed_repos = closure_repos or frozenset({repository})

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

    env_id = ""
    for nid, node in nodes.items():
        attrs = node.get("attrs") or {}
        if (
            node.get("kind") == "env"
            and str(attrs.get("repository", "")) in allowed_repos
            and str(attrs.get("name", "")) == name
        ):
            env_id = nid
            break

    edges = [e for e in document.get("edges", []) if isinstance(e, dict)]
    on_provider = {
        str(e.get("src", "")): str(e["dst"]).removeprefix("provider:")
        for e in edges
        if e.get("kind") == "on" and str(e.get("dst", "")).startswith("provider:")
    }
    reads_count = 0
    bound_targets: set[str] = set()
    providers: set[str] = set()
    for edge in edges:
        kind = edge.get("kind")
        src, dst = str(edge.get("src", "")), str(edge.get("dst", ""))
        if env_id and kind == "reads" and dst == env_id and src.startswith("file:"):
            reads_count += max(1, len(edge.get("evidence", [])))
        elif (env_id and kind == "bound-to" and src == env_id) or (
            kind in ("env", "mentions", "sets")
            and str(edge.get("name", "")) == name
            and _repo_of_node(src) in allowed_repos
        ):
            bound_targets.add(dst)
        elif env_id and kind == "sent-to" and src == env_id:
            if dst.startswith("provider:"):
                providers.add(dst.removeprefix("provider:"))
            elif dst in on_provider:
                providers.add(on_provider[dst])
    return _EnvSummary(
        bool(env_id) or bool(bound_targets),
        reads_count,
        frozenset(bound_targets),
        frozenset(providers),
    )


def _parse_notes(document: dict[str, Any]) -> set[tuple[str, str]]:
    return {
        (str(n.get("file", "")), str(n.get("kind", "")))
        for n in document.get("notes", [])
        if isinstance(n, dict)
        and str(n.get("kind", "")).endswith(("-not-parsed", "-partly-parsed"))
    }


def _gap_keys(document: dict[str, Any], kind: str) -> set[tuple[str, str]]:
    return {
        (str(g.get("node", "")), str(g.get("name", "")))
        for g in document.get("gaps", [])
        if isinstance(g, dict) and g.get("kind") == kind
    }


def _verify_in_memory(
    target_root: str,
    plan: NamingPlan,
    patched_by_rel: Mapping[str, bytes],
    probes: Sequence[dict[str, Any]],
    copies: dict[str, Any] | None,
    progress: Progress = QUIET,
) -> None:
    """Re-scan a patched temporary copy of the tree and assert parse safety, graph isomorphism, and idempotency."""
    with progress.within("before the rename"):
        before_doc = scan(
            target_root,
            plan.exclude,
            probes,
            plan.avp_backend,
            plan.deploys,
            copies,
            progress=progress,
        )
    progress.stage("copying the tree to verify the rename")
    files_list, _, repositories = walk(target_root, plan.exclude)

    with tempfile.TemporaryDirectory(prefix="keylineage-naming-verify-") as tmp_root:
        for repo in repositories:
            marker_dir = tmp_root if repo == "." else os.path.join(tmp_root, *repo.split("/"))
            os.makedirs(os.path.join(marker_dir, ".git"), exist_ok=True)
        for rel in files_list:
            dest = os.path.join(tmp_root, *rel.split("/"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            if rel in patched_by_rel:
                raw = patched_by_rel[rel]
            else:
                src_path = os.path.join(target_root, *rel.split("/"))
                with open(src_path, "rb") as handle:
                    raw = handle.read()
            with open(dest, "wb") as handle:
                handle.write(raw)
        with progress.within("after the rename"):
            after_doc = scan(
                tmp_root,
                plan.exclude,
                probes,
                plan.avp_backend,
                plan.deploys,
                copies,
                progress=progress,
            )
        progress.stage("comparing before and after")
        _check_parsed(before_doc, after_doc)
        if plan.credential:
            _verify_entries(plan, before_doc, after_doc, target_root, tmp_root)
            return

    # 2. Exact graph isomorphism per planned rename
    closures = _closures(before_doc)
    for r in plan.renames:
        closure = closures.get(r.repository, frozenset({r.repository}))
        b_old = _env_summary(before_doc, r.repository, r.old_name, closure)
        b_new = _env_summary(before_doc, r.repository, r.new_name, closure)
        a_old = _env_summary(after_doc, r.repository, r.old_name, closure)
        a_new = _env_summary(after_doc, r.repository, r.new_name, closure)
        if plan.mode == "atomic":
            if a_old.present or not a_new.present:
                raise NamingPlanError(
                    f"verification failed: {r.old_name} -> {r.new_name} did not replace cleanly in graph"
                )
            if (a_new.reads_count, a_new.bound_targets, a_new.providers) != (
                b_old.reads_count - r.through_names,
                b_old.bound_targets,
                b_old.providers,
            ):
                raise NamingPlanError(
                    f"verification failed: graph edges changed for {r.old_name} -> {r.new_name}"
                )
        elif plan.mode == "introduce":
            if not a_new.present:
                raise NamingPlanError(f"verification failed: {r.new_name} was not created in graph")
            if plan.scope in ("all", "config") and (
                a_old.bound_targets != b_old.bound_targets
                or a_new.bound_targets != b_old.bound_targets
            ):
                raise NamingPlanError(
                    f"verification failed: dual-bind targets do not match for {r.old_name} and {r.new_name}"
                )
            # A fallback reads both names on one line; the scan counts a line's identical reads once.
            if plan.scope in ("all", "code") and (
                a_new.reads_count != b_old.reads_count - r.through_names
                or a_new.providers != b_old.providers
                or a_old.reads_count > r.fallbacks
            ):
                raise NamingPlanError(
                    f"verification failed: code reads did not switch cleanly from {r.old_name} to {r.new_name}"
                )
        else:  # retire
            if a_old.present or not a_new.present or a_new != b_new:
                raise NamingPlanError(
                    f"verification failed: retiring {r.old_name} altered {r.new_name} or left {r.old_name} present"
                )

    # 3. Zero new audit regressions. A read that had no binding under the old name has none under the
    # new one either: it is the same finding, by the variable's new node.
    moved = {
        f"env:{repository}:{r.old_name}": f"env:{repository}:{r.new_name}"
        for r in plan.renames
        for repository in closures.get(r.repository, frozenset({r.repository}))
    }
    broken_before = _gap_keys(before_doc, "no-binding-read")
    broken_before |= {(moved[node], name) for node, name in broken_before if node in moved}
    new_broken = _gap_keys(after_doc, "no-binding-read") - broken_before
    if new_broken:
        raise NamingPlanError(
            f"verification failed: rename introduced broken reference {sorted(new_broken)[0]}"
        )
    allowed_dead_names: set[str] = set()
    if plan.mode == "introduce":
        if plan.scope in ("all", "code"):
            allowed_dead_names |= {r.old_name for r in plan.renames}
        if plan.scope == "config":
            allowed_dead_names |= {r.new_name for r in plan.renames}
    new_dead = {
        g
        for g in (
            _gap_keys(after_doc, "bound-not-named") - _gap_keys(before_doc, "bound-not-named")
        )
        if g[1] not in allowed_dead_names
    }
    if new_dead:
        raise NamingPlanError(
            f"verification failed: rename introduced dead binding {sorted(new_dead)[0]}"
        )

    # 4. Idempotency: every renamed key is now compliant in its deployment closure
    policy = load_policy_bytes(plan.policy_toml.encode("utf-8"))
    after_check = evaluate(
        after_doc, policy, include_bound_only=(plan.mode == "introduce" and plan.scope == "config")
    )
    by_key = {(item["repository"], item["name"]): item for item in after_check["items"]}
    for r in plan.renames:
        closure = closures.get(r.repository, frozenset({r.repository}))
        checked = next(
            (by_key[(rep, r.new_name)] for rep in sorted(closure) if (rep, r.new_name) in by_key),
            None,
        )
        if checked is None or not checked["compliant"]:
            status = checked["status"] if checked else "missing"
            raise NamingPlanError(
                f"verification failed: {r.new_name} is not compliant after apply ({status})"
            )


def _check_parsed(before_doc: dict[str, Any], after_doc: dict[str, Any]) -> None:
    """No file the edits touched fails to parse where it parsed before."""
    new_parse_errors = _parse_notes(after_doc) - _parse_notes(before_doc)
    if new_parse_errors:
        file_name, note_kind = sorted(new_parse_errors)[0]
        raise NamingPlanError(
            f"verification failed: patched file {file_name} produced parse error {note_kind}"
        )


def _file_edges(
    document: dict[str, Any], renamed: Mapping[str, str]
) -> set[tuple[str, str, str, str, int]]:
    """Each edge a file shows, by its kind, ends, file and line: an old entry's node by the id it has once moved.

    The statement of copies is left out: it names the old entries and their twins alike, and the move changes neither.
    """
    return {
        (
            str(edge.get("kind")),
            renamed.get(str(edge.get("src")), str(edge.get("src"))),
            renamed.get(str(edge.get("dst")), str(edge.get("dst"))),
            str(evidence.get("file")),
            int(evidence.get("line") or 0),
        )
        for edge in document.get("edges", [])
        if edge.get("kind") != "copy-of"
        for evidence in edge.get("evidence", [])
        if evidence.get("file")
    }


def _verify_entries(
    plan: NamingPlan,
    before_doc: dict[str, Any],
    after_doc: dict[str, Any],
    before_root: str,
    after_root: str,
) -> None:
    """After the edits, nothing refers to an old entry, its twin gains exactly the references moved, and nothing else changed."""
    renamed: dict[str, str] = {}
    left_unread: set[str] = (
        set()
    )  # an old entry nothing reads now: the finding the move is made for
    for planned in plan.entries:
        old = entries_module.parse_entry(planned.old)
        new = entries_module.parse_entry(planned.new)
        if old is None or new is None:
            raise NamingPlanError(
                f"verification failed: {planned.old} -> {planned.new} is not a Vault field or a Databricks key"
            )
        left, unmoved = entries_module.edits(after_root, after_doc, old, new)
        if left or unmoved:
            where = (left[0].rel, left[0].line) if left else (unmoved[0].file, unmoved[0].line)
            raise NamingPlanError(
                f"verification failed: {planned.old} is still referred to at {where[0]}:{where[1]}"
            )
        had, had_review = entries_module.edits(before_root, before_doc, new, new)
        has, has_review = entries_module.edits(after_root, after_doc, new, new)
        if len(has) != len(had) + planned.references or has_review != had_review:
            raise NamingPlanError(
                f"verification failed: the references to {planned.new} are not the ones moved to it"
            )
        left_unread |= entries_module.stored(after_doc, old)
        for reference in entries_module.references(before_doc, old):
            if reference.renamed:
                renamed[reference.node] = reference.renamed + new.name
    before, after = _file_edges(before_doc, renamed), _file_edges(after_doc, {})
    if before != after:
        changed = sorted(before ^ after)[0]
        raise NamingPlanError(
            f"verification failed: the graph changed beyond the references moved, at {changed[3]}:{changed[4]} ({changed[0]} {changed[1]} -> {changed[2]})"
        )
    gaps_before = {
        (
            str(g.get("kind")),
            renamed.get(str(g.get("node")), str(g.get("node"))),
            str(g.get("name")),
        )
        for g in before_doc.get("gaps", [])
    }
    new_gaps = {
        (str(g.get("kind")), str(g.get("node")), str(g.get("name")))
        for g in after_doc.get("gaps", [])
    } - gaps_before
    new_gaps = {
        gap for gap in new_gaps if not (gap[0] == "no-reference-read" and gap[1] in left_unread)
    }
    if new_gaps:
        kind, node, _ = sorted(new_gaps)[0]
        raise NamingPlanError(f"verification failed: the move made a new finding, {kind} on {node}")


def _repo_dir(target_root: str, repository: str) -> str:
    return (
        target_root
        if repository in ("", ".")
        else os.path.join(target_root, *repository.split("/"))
    )


def _repo_rel(repository: str, rel: str) -> str:
    if repository in ("", "."):
        return rel
    return rel[len(repository) + 1 :] if rel.startswith(f"{repository}/") else rel


def _ordered_repos(plan: NamingPlan) -> list[str]:
    """Order affected repositories so deploy/config repos come before code repos."""
    affected = sorted({pf.repository for pf in plan.files})
    deploy_sources: set[str] = set()
    for directory, code in plan.deploys:
        for repo in affected:
            if directory == ".":  # the top of the tree: every repository but the one it deploys
                if repo != code:
                    deploy_sources.add(repo)
            elif repo != "." and (directory == repo or directory.startswith(f"{repo}/")):
                deploy_sources.add(repo)
    return sorted(affected, key=lambda r: (0 if r in deploy_sources else 1, r))


def _check_git_ready(repo_dir: str, branch: str, git: GitRunner) -> str:
    """Verify `.git` is a real directory, working tree is clean, branch does not exist, and return origin URL."""
    git_dir = os.path.join(repo_dir, ".git")
    if os.path.islink(git_dir) or not os.path.isdir(git_dir):
        raise NamingPlanError(f"{repo_dir}: .git is not a real directory")
    env = {"GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": ""}
    code, status_out, err = git([*_HARDENING, "-C", repo_dir, "status", "--porcelain"], env, None)
    if code != 0:
        raise NamingPlanError(f"{repo_dir}: git status failed: {bounded(err)}")
    if status_out.strip():
        raise NamingPlanError(
            f"{repo_dir}: working tree is not clean; commit or stash changes before --pr"
        )
    code, _, _ = git(
        [*_HARDENING, "-C", repo_dir, "show-ref", "--verify", "--quiet", f"refs/heads/{branch}"],
        env,
        None,
    )
    if code == 0:
        raise NamingPlanError(f"{repo_dir}: branch {branch!r} already exists")
    code, origin_url, err = git(
        [*_HARDENING, "-C", repo_dir, "config", "--local", "--get", "remote.origin.url"], env, None
    )
    if code != 0 or not origin_url.strip():
        raise NamingPlanError(f"{repo_dir}: remote.origin.url is not configured: {bounded(err)}")
    return origin_url.strip()


def _pr_body(
    plan: NamingPlan,
    repo: str,
    repo_files: Sequence[PlannedFile],
    linked_prs: Sequence[PullRequest],
) -> str:
    if plan.credential:
        return _entries_pr_body(plan, repo, repo_files)
    renames = [r for r in plan.renames if r.repository == repo] or list(plan.renames)
    lines = [
        f"## Standardized Key Naming (`{plan.mode}`, scope `{plan.scope}`)",
        "",
        "| Old Name | New Name | Provider |",
        "| --- | --- | --- |",
    ]
    for r in renames:
        lines.append(f"| `{r.old_name}` | `{r.new_name}` | `{r.provider}` |")
    lines.extend(
        [
            "",
            "### Files Edited",
            *[f"- `{_repo_rel(repo, pf.rel)}` ({len(pf.spans)} span(s))" for pf in repo_files],
            "",
            "### Verification",
            f"- Plan hash: `{plan.digest()}`",
            "- Post-edit in-memory `keylineage scan` passed: 0 new parse errors, exact graph isomorphism, and naming compliance verified.",
        ]
    )
    if linked_prs:
        lines.extend(["", "### Rollout Order (Deploy Config First)"])
        for prior in linked_prs:
            lines.append(f"- Merge and deploy `{prior.repository}` first: {prior.url}")
    manual = [(r.old_name, h) for r in renames for h in r.manual_review]
    if manual:
        lines.extend(["", "### Manual Review Checklist (Non-AST Occurrences, Not Edited)"])
        for old_name, hit in manual:
            lines.append(f"- [ ] `{hit.file}:{hit.line}` (`{old_name}`): `{hit.excerpt}`")
    if plan.mode == "introduce":
        is_default = plan.policy_toml == DEFAULT_POLICY_TOML or plan.policy_toml.startswith(
            DERIVED_POLICY_HEADER
        )
        policy_flag = "" if is_default else " --policy naming.toml"
        lines.extend(
            [
                "",
                "### Next Step (Phase 2 Retire)",
                "After deploying this change and confirming `keylineage audit` reports zero code reads on the old name(s), run:",
                "```sh",
                f"keylineage naming plan <DIR>{policy_flag} --mode retire --out retire-plan.json",
                "```",
            ]
        )
    return "\n".join(lines) + "\n"


def _entries_pr_body(plan: NamingPlan, repo: str, repo_files: Sequence[PlannedFile]) -> str:
    lines = [
        f"## Standardized store entries for `{plan.credential}`",
        "",
        "The references below move to each entry's standardized twin. Both hold the same value; the old entry stays.",
        "",
        "| Old entry | Standardized entry | References |",
        "| --- | --- | --- |",
        *[f"| `{e.old}` | `{e.new}` | {e.references} |" for e in plan.entries],
        "",
        "### Files Edited",
        *[f"- `{_repo_rel(repo, pf.rel)}` ({len(pf.spans)} span(s))" for pf in repo_files],
        "",
        "### Verification",
        f"- Plan hash: `{plan.digest()}`",
        "- Post-edit in-memory `keylineage scan` passed: 0 new parse errors, no reference left to an old entry, and the graph otherwise unchanged.",
    ]
    return "\n".join(lines) + "\n"


def _is_gitlab_url(origin_url: str) -> bool:
    """Detect GitLab solely from the remote URL's hostname (never from a repository path like github.com/org/gitlab-tool)."""
    if "://" in origin_url:
        host = urllib.parse.urlparse(origin_url).hostname or ""
    else:
        host = origin_url.split(":", 1)[0].rsplit("@", 1)[-1]
    return "gitlab" in host.lower()


def _create_pr_for_repo(
    plan: NamingPlan,
    repo: str,
    repo_dir: str,
    repo_files: Sequence[PlannedFile],
    branch: str,
    base: str,
    draft: bool,
    origin_url: str,
    linked_prs: Sequence[PullRequest],
    git: GitRunner,
    cli: CliRunner,
) -> PullRequest:
    env = {"GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": ""}
    renames = [r for r in plan.renames if r.repository == repo] or list(plan.renames)
    title = (
        f"keylineage naming (entries of {plan.credential}): move references to {len(plan.entries)} standardized entr{'y' if len(plan.entries) == 1 else 'ies'}"
        if plan.credential
        else f"keylineage naming ({plan.mode}): standardize {len(renames)} secret env var(s)"
    )
    body = _pr_body(plan, repo, repo_files, linked_prs)
    rel_paths = [_repo_rel(repo, pf.rel) for pf in repo_files]

    for argv in (
        [*_HARDENING, "-C", repo_dir, "checkout", "-b", branch],
        [*_HARDENING, "-C", repo_dir, "add", "--", *rel_paths],
        [*_HARDENING, "-C", repo_dir, "commit", "-m", title, "-m", f"Plan hash: {plan.digest()}"],
        [*_HARDENING, "-C", repo_dir, "push", "-u", "origin", branch],
    ):
        code, _, err = git(argv, env, None)
        if code != 0:
            raise NamingPlanError(
                f"{repo_dir}: git {argv[len(_HARDENING) + 2]} failed: {bounded(err)}"
            )

    is_gitlab = _is_gitlab_url(origin_url)
    if is_gitlab:
        pr_argv = [
            "glab",
            "mr",
            "create",
            "--source-branch",
            branch,
            "--target-branch",
            base,
            "--title",
            title,
            "--description",
            body,
        ]
        if draft:
            pr_argv.append("--draft")
        tool = "glab"
    else:
        pr_argv = [
            "gh",
            "pr",
            "create",
            "--base",
            base,
            "--head",
            branch,
            "--title",
            title,
            "--body",
            body,
        ]
        if draft:
            pr_argv.append("--draft")
        tool = "gh"

    code, out, err = cli(pr_argv, repo_dir)
    if code != 0:
        raise NamingPlanError(
            f"{repo_dir}: {tool} failed (commits remain on branch {branch}): {bounded(err or out)}"
        )
    url = bounded(out.strip().splitlines()[-1]) if out.strip() else ""
    return PullRequest(repository=repo, branch=branch, url=url, tool=tool)


def _stage(full: str, content: bytes, mode: int) -> str:
    """`content` written to a new temporary file beside `full`, with `full`'s mode: its path."""
    fd, tmp_path = tempfile.mkstemp(prefix=".keylineage-naming-", dir=os.path.dirname(full))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
        os.chmod(tmp_path, mode)
    except OSError:
        os.unlink(tmp_path)
        raise
    return tmp_path


def _write_all(
    target_root: str,
    rels: Sequence[str],
    contents: Mapping[str, bytes],
    originals: Mapping[str, bytes],
    modes: Mapping[str, int],
) -> None:
    """Every file written, or none.

    Each file's new text is written beside it first; only once all are written is each put in place.
    Should putting one in place fail, those already in place get their old text back, so the same
    plan can be applied once the cause is fixed.
    """
    fulls = {rel: os.path.join(target_root, *rel.split("/")) for rel in rels}
    staged: list[tuple[str, str]] = []
    try:
        for rel in rels:
            staged.append((rel, _stage(fulls[rel], contents[rel], modes[rel])))
    except OSError as err:
        for _, tmp_path in staged:
            os.unlink(tmp_path)
        raise NamingPlanError(
            f"{rel}: cannot write file: {err.strerror or err}; no file was changed"
        ) from None
    for at, (rel, tmp_path) in enumerate(staged):
        try:
            os.replace(tmp_path, fulls[rel])
        except OSError as err:
            for _, rest in staged[at:]:
                os.unlink(rest)
            kept: list[str] = []
            for done, _ in staged[:at]:
                try:
                    os.replace(_stage(fulls[done], originals[done], modes[done]), fulls[done])
                except OSError:
                    kept.append(done)
            left = f"; still changed: {', '.join(kept)}" if kept else "; no file was changed"
            raise NamingPlanError(
                f"{rel}: cannot write file: {err.strerror or err}{left}"
            ) from None


def apply_plan(
    plan: NamingPlan,
    approve: str,
    root: str,
    probes: Sequence[dict[str, Any]] = (),
    copies: dict[str, Any] | None = None,
    create_pr: bool = False,
    base: str = "main",
    draft: bool = False,
    git: GitRunner = run_git,
    cli: CliRunner = run_pr_cli,
    progress: Progress = QUIET,
) -> ApplyResult:
    """Verify hash, file digests, and post-edit graph isomorphism, then atomically write files (and optionally open PRs).

    `root` is the tree to edit: the plan names no place, so any checkout whose files are the
    ones planned (each file's base SHA-256 is checked) can take it.

    Args:
        plan: The naming plan to apply.
        approve: The plan hash the operator approved; it must match the plan's.
        root: The tree to edit. The plan names no place, so any checkout whose files match can be used.
        probes: Probe records to join to the scan of the edited tree.
        copies: The copies statement, or None.
        create_pr: Whether to open a pull request for each repository changed.
        base: The base branch of the pull requests.
        draft: Whether to open the pull requests as drafts.
        git: Runs one git command, for the checks and the commits.
        cli: Runs one `gh` or `glab` command, for opening pull requests.
        progress: Reports progress as the work runs.

    Returns:
        The outcome: the files written, the plan hash, whether verification passed, and any pull requests opened.
    """
    digest = plan.digest()
    # As bytes: compare_digest refuses a str with a character outside ASCII.
    if not hmac.compare_digest(approve.strip().encode("utf-8"), digest.encode("ascii")):
        raise NamingPlanError(f"approval hash does not match plan hash {digest}")
    if not plan.files:
        raise NamingPlanError("naming plan has no file edits to apply")
    if create_pr and (not _PLAIN_BRANCH.fullmatch(base) or base.startswith("-")):
        raise NamingPlanError(f"base branch {bounded(base)!r} is not a plain branch name")

    target_root = os.path.abspath(root)
    patched_by_rel: dict[str, bytes] = {}
    originals_by_rel: dict[str, bytes] = {}
    modes_by_rel: dict[str, int] = {}

    for pf in plan.files:
        if _has_symlink(target_root, pf.rel):
            raise NamingPlanError(f"{pf.rel}: path crosses a symbolic link")
        full = os.path.join(target_root, *pf.rel.split("/"))
        try:
            st = os.stat(full)
            with open(full, "rb") as handle:
                original = handle.read()
        except OSError as err:
            raise NamingPlanError(f"{pf.rel}: cannot read file: {err.strerror or err}") from None
        if hashlib.sha256(original).hexdigest() != pf.base_sha256:
            raise NamingPlanError(
                f"{pf.rel}: file changed on disk since plan was created (base SHA-256 mismatch)"
            )
        patched = apply_spans(original, pf.spans)
        if hashlib.sha256(patched).hexdigest() != pf.patched_sha256:
            raise NamingPlanError(f"{pf.rel}: patched SHA-256 mismatch")
        patched_by_rel[pf.rel] = patched
        originals_by_rel[pf.rel] = original
        modes_by_rel[pf.rel] = st.st_mode & 0o7777

    # Pre-check git cleanliness & branch availability before modifying the working tree.
    branch = f"keylineage/naming-{plan.mode}-{digest[:12]}"
    ordered_repos = _ordered_repos(plan)
    origin_urls: dict[str, str] = {}
    if create_pr:
        for repo in progress.track("checking each repository is ready", ordered_repos):
            origin_urls[repo] = _check_git_ready(_repo_dir(target_root, repo), branch, git)

    _verify_in_memory(target_root, plan, patched_by_rel, probes, copies, progress)

    progress.stage("writing the files")
    _write_all(
        target_root, [pf.rel for pf in plan.files], patched_by_rel, originals_by_rel, modes_by_rel
    )
    written = [pf.rel for pf in plan.files]

    prs: list[PullRequest] = []
    if create_pr:
        by_repo: dict[str, list[PlannedFile]] = {}
        for pf in plan.files:
            by_repo.setdefault(pf.repository, []).append(pf)
        for repo in progress.track("opening pull requests", ordered_repos):
            pr = _create_pr_for_repo(
                plan,
                repo,
                _repo_dir(target_root, repo),
                by_repo[repo],
                branch,
                base,
                draft,
                origin_urls[repo],
                prs,
                git,
                cli,
            )
            prs.append(pr)

    return ApplyResult(
        files_written=tuple(written), plan_hash=digest, verified=True, pull_requests=tuple(prs)
    )
