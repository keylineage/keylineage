"""A pull request's check: what the change adds, by scanning the tree at its base and as it is.

The base is checked out beside the tree with `git worktree add`, read as a scan reads any tree, and
removed again; the tree as it is is read in place. Nothing in either is run. The two graphs are
compared as `keylineage diff` compares them, and the findings of the kinds asked, which a change makes,
are written as a comment for the pull request: a name code reads that nothing binds
(`no-binding-read`, which the audit files under not known), a broken reference (`not-in-store`) or
a binding nothing names (`bound-not-named`), each with where it is written.

keylineage posts nothing itself. The CI that runs this posts the comment, with its own token
(`ci/github/action.yml`, `ci/gitlab/keylineage.gitlab-ci.yml`).
"""

from __future__ import annotations

import os
import re
import tempfile
from collections.abc import Callable, Mapping, Sequence
from datetime import date
from typing import Any

from . import ignore, sarif
from .diff import PR_KINDS, comment, pr_findings
from .model import bounded
from .progress import QUIET, Progress
from .remote.fetch import _HARDENING, run_git
from .scan import scan, to_json

FORMATS = ("markdown", "sarif", "json")

# What git is given here: fetch.py's hardening, no submodule followed, nothing smudged, nothing asked for (the second
# audit of 2026-11-29, S3). A pull request's files can set no hook or config, but a clone's own config could.
HARDENING = (*_HARDENING, "-c", "submodule.recurse=false")
ENV = {"GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "", "GIT_LFS_SKIP_SMUDGE": "1"}
BASE_REF = "refs/keylineage/pr-check-base"
# A commit as a CI gives it, or a name git can resolve: never an option.
REVISION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/~^-]{0,199}")

Git = Callable[[Sequence[str], Mapping[str, str], str | None], tuple[int, str, str]]


class CheckError(Exception):
    """The check could not be made: the base could not be checked out."""


def check(
    root: str,
    base: str,
    kinds: Sequence[str] = PR_KINDS,
    probes: Sequence[dict[str, Any]] = (),
    git: Git = run_git,
    addresses: Sequence[tuple[str, str]] = (),
    progress: Progress = QUIET,
    output_format: str = "markdown",
    ignore_file: ignore.IgnoreFile | None = None,
    as_of: date | None = None,
) -> tuple[str, int]:
    """The report for a change from `base` to the tree at `root`, and how many findings of `kinds` it makes.

    `probes` are probe records already loaded, joined to both trees alike: what a store holds is the
    same for the base and the head, and only with one is a reference to an entry it lacks `not-in-store`.

    Args:
        root: The tree at the change, checked out.
        base: The base commit or branch the change is made on.
        kinds: The kinds of finding to count.
        probes: Probe records, already loaded, joined to both trees alike.
        git: Runs one git command.
        addresses: The (directory, repository) pairs stating which repository a directory is.
        progress: Reports progress as the work runs.
        output_format: Output format: `"markdown"`, `"sarif"`, or `"json"`.
        ignore_file: Optional loaded `.keylineage-ignore.toml` suppression file.
        as_of: Optional reference date for checking suppression `expires` dates.

    Returns:
        The formatted report for the change, and how many findings of `kinds` it makes.
    """
    if output_format not in FORMATS:
        raise CheckError(
            f"{bounded(output_format)!r} is not a supported pr-check format: {', '.join(FORMATS)}"
        )
    if not REVISION.fullmatch(base) or ".." in base:
        raise CheckError(f"{bounded(base)!r} is not a commit or a branch name")
    unknown = sorted(set(kinds) - set(PR_KINDS))
    if unknown:
        raise CheckError(
            f"{bounded(unknown[0])!r} is not one of the kinds a pull request is checked for: {', '.join(PR_KINDS)}"
        )
    # A root below the repository's top is compared with the same directory of the base (L8).
    code, prefix, _ = git([*HARDENING, "-C", root, "rev-parse", "--show-prefix"], ENV, None)
    prefix = prefix.strip() if code == 0 else ""
    progress.stage("checking out the base")

    def fork_point(ref: str) -> str:
        """Where the change left `ref`: what the base has gained since is not the change's to answer for.

        Falls back to `ref` itself when no common ancestor can be found (a shallow clone, unrelated histories).
        """
        found_code, found, _ = git(
            [*HARDENING, "-C", root, "merge-base", f"{ref}^{{commit}}", "HEAD"], ENV, None
        )
        found = found.strip()
        return found if found_code == 0 and re.fullmatch(r"[0-9a-f]{40,64}", found) else ref

    with tempfile.TemporaryDirectory() as scratch:
        tree = os.path.join(scratch, "base")
        code, _, said = git(
            [
                *HARDENING,
                "-C",
                root,
                "worktree",
                "add",
                "--detach",
                tree,
                f"{fork_point(base)}^{{commit}}",
            ],
            ENV,
            None,
        )
        fetched = False
        if code != 0:
            # A shallow clone may not hold the base: fetch that one commit into a ref of its own (a branch name fetched
            # lands in FETCH_HEAD alone), and try again (L8).
            fetched = (
                git(
                    [
                        *HARDENING,
                        "-C",
                        root,
                        "fetch",
                        "--no-tags",
                        "--depth=1",
                        "origin",
                        f"+{base}:{BASE_REF}",
                    ],
                    ENV,
                    None,
                )[0]
                == 0
            )
            code, _, said = git(
                [
                    *HARDENING,
                    "-C",
                    root,
                    "worktree",
                    "add",
                    "--detach",
                    tree,
                    f"{fork_point(BASE_REF if fetched else base)}^{{commit}}",
                ],
                ENV,
                None,
            )
        try:
            if code != 0:
                raise CheckError(
                    f"the base {bounded(base)} could not be checked out: {bounded(said.strip())}"
                )
            try:
                with progress.within("base"):
                    old = scan(
                        os.path.join(tree, prefix),
                        probes=probes,
                        addresses=addresses,
                        progress=progress,
                    )
            finally:
                git([*HARDENING, "-C", root, "worktree", "remove", "--force", tree], ENV, None)
        finally:
            if fetched:
                git([*HARDENING, "-C", root, "update-ref", "-d", BASE_REF], ENV, None)
    with progress.within("change"):
        new = scan(root, probes=probes, addresses=addresses, progress=progress)
    progress.stage("comparing the two")
    if output_format == "sarif":
        doc, count = sarif.pr_check_sarif(
            old, new, tuple(kinds), base=base, ignore_file=ignore_file, as_of=as_of
        )
        return sarif.dumps(doc), count
    if output_format == "json":
        report = pr_findings(
            old, new, tuple(kinds), base=base, ignore_file=ignore_file, as_of=as_of
        )
        return to_json(report), int(report["count"])
    return comment(old, new, tuple(kinds), ignore_file=ignore_file, as_of=as_of)
