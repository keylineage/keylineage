"""Fetching: a shallow copy of each chosen repository's default branch, in a work folder.

Each repository goes to `<into>/<host>/<path>`, so `keylineage scan <into>` reads them all and the
`.git` entry in each marks where one repository ends. git is run as a program with fixed
arguments, and it gets credentials the way the operator's own git does: from a credential
helper. keylineage holds no token, so none is on a command line, in a URL, or in a clone's
configuration. Hooks, submodules, symbolic links and large-file downloads are off.
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from ..model import bounded
from ..progress import QUIET, Progress
from ..rotate.http import GITHUB_TOKENS, unshared
from .config import _HOST, Source
from .discover import Repository, plain_branch, plain_path

GIT_TIMEOUT_SECONDS = 600
# The credential helper a GitHub host is fetched with: gh's own (`gh auth setup-git` installs it).
GITHUB_HELPER = "!gh auth git-credential"

# argv after `git`, extra environment, working directory -> exit code, stdout, stderr
GitRunner = Callable[[Sequence[str], Mapping[str, str], str | None], tuple[int, str, str]]

_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_HARDENING = (
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.symlinks=false",
    "-c", "core.fsmonitor=false",
)  # fmt: skip


MAX_WORK_DEPTH = 24


def run_git(
    argv: Sequence[str], env: Mapping[str, str], cwd: str | None = None
) -> tuple[int, str, str]:
    """Run `git` with inherited `GIT_*` environment variables stripped.

    Strips `GIT_DIR`, `GIT_WORK_TREE`, and `GIT_CONFIG_PARAMETERS` so ambient shell
    settings cannot redirect or alter repository operations.

    Args:
        argv: The git arguments.
        env: The environment to run git in; its `GIT_` variables that steer repositories are removed.
        cwd: The directory to run it in; this process's when None.

    Returns:
        The exit code, standard output and standard error.
    """
    # gh, as git's credential helper for a GitHub host (`helper_for`), finds its token where gh does: GH_TOKEN and the
    # rest first. So the GitHub tokens are given to git only where that helper is; the host it asks is git's, never
    # GH_HOST's, and neither GH_HOST nor GH_REPO is given (the security re-check of #25).
    github = GITHUB_HELPER in env.values()
    inherited = {
        name: value
        for name, value in unshared(os.environ).items()
        if not name.startswith("GIT_")
        and name not in ("GH_HOST", "GH_REPO")
        and (github or name not in GITHUB_TOKENS)
    }
    try:
        done = subprocess.run(
            ["git", *argv],
            env={**inherited, **env},
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return 124, "", f"git did not finish in {GIT_TIMEOUT_SECONDS} seconds"
    except OSError as err:
        return 127, "", f"git could not be run: {err.strerror or err}"
    return done.returncode, done.stdout, done.stderr


@dataclass(frozen=True, order=True)
class Fetched:
    """Outcome of cloning or updating a single discovered repository.

    Attributes:
        host: Remote hostname.
        path: Repository POSIX path on `host`.
        directory: Local checkout directory path.
        commit: Checked-out commit SHA, or `""` on failure.
        status: One of `cloned`, `updated`, or `failed`.
        detail: Optional error or status detail.
    """

    host: str
    path: str
    directory: str
    commit: str
    status: str  # "cloned", "updated" or "failed"
    detail: str = ""


def helper_for(source: Source) -> str:
    """The credential helper git is told to use for this host, for this one run.

    GitHub: `gh` itself, the helper `gh auth setup-git` installs. GitLab: none is added; git
    uses what the operator set up (`glab auth login --setup-git-credential-helper` does it).

    Args:
        source: The host.

    Returns:
        The credential helper git is told to use for the host, for this run; empty when none is added.
    """
    return GITHUB_HELPER if source.kind == "github" else ""


def setup_hint(source: Source) -> str:
    """What to run when git cannot authenticate to this host.

    Args:
        source: The host git cannot authenticate to.

    Returns:
        The command to run to set up git's login for the host.
    """
    if source.kind == "github":
        return f"gh auth login --hostname {source.host}"
    return f"glab auth login --hostname {source.host} --setup-git-credential-helper"


def directory_of(repository: Repository) -> str:
    """Where a repository goes under the work folder, as a relative POSIX path.

    Args:
        repository: The repository.

    Returns:
        The repository's directory under the work folder, as a relative POSIX path.
    """
    return f"{repository.host.replace(':', '_')}/{repository.path}"


def _environment(repository: Repository, helper: str, protocols: str) -> dict[str, str]:
    env = {
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "",  # set and empty: no askpass program is consulted, the operator's included
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_ALLOW_PROTOCOL": protocols,
    }
    if helper:
        key = f"credential.https://{repository.host}.helper"
        # The empty value first clears any helper inherited for this host; then ours is the only one.
        env |= {
            "GIT_CONFIG_COUNT": "2",
            "GIT_CONFIG_KEY_0": key,
            "GIT_CONFIG_VALUE_0": "",
            "GIT_CONFIG_KEY_1": key,
            "GIT_CONFIG_VALUE_1": helper,
        }
    return env


def _has_symlink(into: str, parts: Sequence[str]) -> bool:
    """Whether any existing directory component from `into` down to `target` is a symbolic link."""
    current = into
    for part in parts:
        current = os.path.join(current, part)
        if os.path.islink(current):
            return True
    return False


def fetch_one(
    repository: Repository,
    into: str,
    helper: str = "",
    run: GitRunner = run_git,
    url: str | None = None,
    protocols: str = "https",
) -> Fetched:
    """Clone one repository, or bring an existing clone of it to the branch's newest commit.

    Args:
        repository: The repository to fetch.
        into: The work folder.
        helper: The credential helper for the host; empty for none.
        run: Runs one git command and returns its exit code, standard output and standard error.
        url: The clone URL; the repository's own when None.
        protocols: The transport protocols git may use.

    Returns:
        What was fetched, and where it was put.
    """
    directory = directory_of(repository)

    def result(status: str, commit: str = "", detail: str = "") -> Fetched:
        return Fetched(
            repository.host, repository.path, directory, commit, status, bounded(detail.strip())
        )

    # Checked again here: this function may be handed a Repository that discovery did not make.
    if (
        not _HOST.fullmatch(repository.host)
        or not plain_path(repository.path, 2, 21)
        or not plain_branch(repository.default_branch)
    ):
        return result("failed", detail="the repository path or branch is not plain")
    address = url or repository.clone_url
    parts = directory.split("/")
    if _has_symlink(into, parts):
        return result("failed", detail="the target path crosses a symbolic link")
    target = os.path.join(into, *parts)
    env = _environment(repository, helper, protocols)
    branch = repository.default_branch

    git_dir = os.path.join(target, ".git")
    if os.path.lexists(git_dir):
        if os.path.islink(git_dir) or not os.path.isdir(git_dir):
            return result("failed", detail="the directory's .git is not a real directory")
        code, origin, error = run(
            [*_HARDENING, "-C", target, "config", "--local", "--get", "remote.origin.url"],
            env,
            None,
        )
        if code != 0 or origin.strip() != address:
            return result("failed", detail="the directory holds a clone of something else")
        steps = [
            [*_HARDENING, "-C", target, "fetch", "--quiet", "--depth", "1", "--no-tags",
             "--no-recurse-submodules", "origin", f"+refs/heads/{branch}:refs/remotes/origin/{branch}"],
            [*_HARDENING, "-C", target, "checkout", "--quiet", "--force", "--detach",
             f"refs/remotes/origin/{branch}"],
        ]  # fmt: skip
        status = "updated"
    elif os.path.lexists(target):
        return result("failed", detail="the directory exists and is not a clone")
    else:
        try:
            os.makedirs(os.path.dirname(target), exist_ok=True)
        except OSError as err:
            return result("failed", detail=f"cannot make the directory: {err.strerror or err}")
        steps = [
            [*_HARDENING, "clone", "--quiet", "--depth", "1", "--single-branch", "--no-tags",
             "--no-recurse-submodules", f"--branch={branch}", "--", address, target],
        ]  # fmt: skip
        status = "cloned"

    for argv in steps:
        code, _, error = run(argv, env, None)
        if code != 0:
            return result("failed", detail=error or f"git exited with {code}")
    code, head, error = run([*_HARDENING, "-C", target, "rev-parse", "HEAD"], env, None)
    commit = head.strip()
    if code != 0 or not _COMMIT.fullmatch(commit):
        return result("failed", detail=error or "git did not name the commit it checked out")
    return result(status, commit=commit)


def clones_under(into: str) -> list[str]:
    """Every directory under the work folder that holds a `.git` entry, as sorted relative POSIX paths.

    It never looks inside a clone and never follows a link.

    Args:
        into: The work folder.

    Returns:
        The clones under the folder, as sorted relative POSIX paths.
    """
    found: list[str] = []
    stack: list[tuple[str, str, int]] = [(into, "", 0)]
    while stack:
        directory, rel, depth = stack.pop()
        try:
            entries = list(os.scandir(directory))
        except OSError:
            continue
        if any(entry.name == ".git" for entry in entries):
            found.append(rel or ".")
            continue
        if depth >= MAX_WORK_DEPTH:
            continue
        for entry in entries:
            if entry.is_dir(follow_symlinks=False):
                stack.append((entry.path, f"{rel}/{entry.name}" if rel else entry.name, depth + 1))
    return sorted(found)


def fetch_all(
    repositories: Sequence[Repository],
    into: str,
    helpers: Mapping[str, str],
    run: GitRunner = run_git,
    progress: Progress = QUIET,
) -> list[Fetched]:
    """Fetch each repository in order, with the credential helper for its host. One failure does not stop the rest.

    Args:
        repositories: The repositories to fetch, in order.
        into: The work folder.
        helpers: The credential helper for each host, by host name.
        run: Runs one git command and returns its exit code, standard output and standard error.
        progress: Reports progress as the work runs.

    Returns:
        What was fetched, in the order the repositories were given.
    """
    return [
        fetch_one(repository, into, helpers.get(repository.host, ""), run)
        for repository in progress.track(
            "fetching repositories", sorted(repositories), lambda repository: repository.path
        )
    ]
