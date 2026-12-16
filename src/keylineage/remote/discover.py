"""Which repositories to read: what each source host says the logged-in user can see or has worked on.

Archived repositories are left out. A reply is untrusted: a name reaches a path or a command
only when it is plain, a clone address is built from the configured host and never taken from a
reply, and a repository whose state the host did not state is skipped by name, not assumed.

"Contributed" is what each host can answer exactly, and the two differ:
- GitHub: at least one commit on the default branch authored by the logged-in user (one request
  per repository the user can see).
- GitLab: a contribution in the past year, as GitLab's own list of contributed projects has it.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, TypeGuard

from ..model import bounded
from .api import MAX_PAGES, Client, RateLimit, RemoteError, Transport, decode, describe, login_hint
from .config import Source

_SEGMENT = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9._-]{0,99}")
_BRANCH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._/+@-]{0,199}")
_LOGIN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,254}")

MAX_CHECK_FAILURES = 5


def plain_path(path: object, least: int, most: int) -> TypeGuard[str]:
    """A repository path that is safe as directories and inside a URL: plain segments, no dot names.

    Args:
        path: The repository path to check.
        least: The fewest segments the path may have.
        most: The most segments the path may have.

    Returns:
        True when the path is safe as directories and inside a URL: plain segments, no dot names.
    """
    if not isinstance(path, str):
        return False
    parts = path.split("/")
    return least <= len(parts) <= most and all(
        _SEGMENT.fullmatch(part) and part not in (".", "..") and part.lower() != ".git"
        for part in parts
    )


def plain_branch(branch: object) -> TypeGuard[str]:
    """A branch name that cannot be read as an option or a ref expression.

    Args:
        branch: The branch name, as the operator wrote it.

    Returns:
        True when the name is safe to fetch as a branch: it cannot be read as an option or a ref expression.
    """
    return (
        isinstance(branch, str)
        and _BRANCH.fullmatch(branch) is not None
        and ".." not in branch
        and "//" not in branch
        and not branch.endswith(("/", ".", ".lock"))
    )


@dataclass(frozen=True, order=True)
class Repository:
    """Discovered remote repository eligible for shallow checkout and scanning.

    Attributes:
        host: Remote hostname.
        path: Validated owner/repository POSIX path.
        default_branch: Validated default branch name.
        selected_by: Selection criterion that matched this repository.
        fork: Whether the host reported this repository as a fork.
    """

    host: str
    path: str
    default_branch: str
    selected_by: str
    fork: bool = False

    @property
    def clone_url(self) -> str:
        """HTTPS clone URL constructed strictly from `host` and `path`.

        Returns:
            The HTTPS clone URL for the repository's host and path.
        """
        return f"https://{self.host}/{self.path}.git"


@dataclass(frozen=True, order=True)
class Skipped:
    """A repository left out for a reason a person may need to look at."""

    host: str
    path: str
    reason: str


@dataclass
class Discovery:
    """Accumulated result of discovering repositories on one remote `Source`.

    Attributes:
        source: Source configuration queried.
        login: Authenticated username reported by the host.
        basis: Human-readable explanation of the selection query.
        repositories: Selected repositories to clone.
        skipped: Repositories excluded with an operator-visible reason.
        counts: Aggregate counts of silently filtered repositories (archived, disabled, etc.).
        problems: Non-fatal discovery errors or truncation warnings.
    """

    source: Source
    login: str = ""
    basis: str = ""
    repositories: list[Repository] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    counts: Counter[str] = field(default_factory=Counter)
    problems: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        """Nothing stopped early and every candidate was checked.

        Returns:
            True when nothing stopped early and every candidate was checked.
        """
        return not self.problems and not any(
            item.reason.startswith("not-checked") for item in self.skipped
        )


def _object(client: Client, path: str) -> dict[str, Any]:
    reply = client.get(client.url(path))
    limit = client.limited(reply)
    if limit:
        raise RemoteError(describe(limit))
    if reply.status == 401:
        raise RemoteError(f"the login was refused (HTTP 401); run: {login_hint(client.source)}")
    if reply.status != 200:
        raise RemoteError(f"HTTP {reply.status} from {path}")
    found = decode(reply)
    if not isinstance(found, dict):
        raise RemoteError(f"the reply from {path} is not an object")
    return found


def _list(
    client: Client, path: str, params: dict[str, str], limit: int, found: Discovery
) -> list[dict[str, Any]]:
    """Fetch items across paginated API responses up to `limit`.

    Stops and records a problem on any unreadable page while preserving earlier items.
    """
    items: list[dict[str, Any]] = []
    url: str | None = client.url(path, params)
    seen_urls: set[str] = set()
    for _ in range(MAX_PAGES):
        if url is None:
            return items
        if url in seen_urls:
            found.problems.append("listing stopped: repeated page link")
            return items
        seen_urls.add(url)
        try:
            reply = client.get(url)
            limited = client.limited(reply)
            if limited:
                found.problems.append(f"listing stopped: {describe(limited)}")
                return items
            if reply.status != 200:
                found.problems.append(f"listing stopped: HTTP {reply.status} from {path}")
                return items
            page = decode(reply)
        except RemoteError as err:
            found.problems.append(f"listing stopped: {err}")
            return items
        if not isinstance(page, list):
            found.problems.append(f"listing stopped: the reply from {path} is not a list")
            return items
        if not page:
            return items
        for item in page:
            if len(items) >= limit:
                found.problems.append(f"listing stopped at max_repositories ({limit})")
                return items
            if isinstance(item, dict):
                items.append(item)
            else:
                found.counts["malformed"] += 1
        url = client.next_url(reply, url)
    found.problems.append("listing stopped: too many pages")
    return items


def _owned(path: str, owners: Sequence[str]) -> bool:
    lowered = path.lower()
    return any(lowered.startswith(owner.lower() + "/") for owner in owners)


def _candidate(
    found: Discovery, item: dict[str, Any], path_key: str, most: int
) -> Repository | None:
    source = found.source
    path = item.get(path_key)
    if not plain_path(path, 2, most):
        found.skipped.append(Skipped(source.host, bounded(str(path)), "name-not-plain"))
        return None
    archived = item.get("archived")
    if archived is True:
        found.counts["archived"] += 1
        return None
    if archived is not False:
        found.skipped.append(Skipped(source.host, path, "archived-not-stated"))
        return None
    if item.get("disabled") is True:
        found.counts["disabled"] += 1
        return None
    if source.owners and not _owned(path, source.owners):
        found.counts["outside-owners"] += 1
        return None
    if item.get("empty_repo") is True:
        found.skipped.append(Skipped(source.host, path, "empty"))
        return None
    branch = item.get("default_branch")
    if not plain_branch(branch):
        found.skipped.append(Skipped(source.host, path, "default-branch-not-plain"))
        return None
    return Repository(source.host, path, branch, source.select, item.get("fork") is True)


def _candidates(
    found: Discovery, items: list[dict[str, Any]], path_key: str, most: int
) -> list[Repository]:
    unique: dict[str, Repository] = {}
    for item in items:
        repository = _candidate(found, item, path_key, most)
        if repository is not None:
            unique.setdefault(repository.path.lower(), repository)
    return list(unique.values())


def _github(found: Discovery, client: Client) -> None:
    source = found.source
    login = _object(client, "/user").get("login")
    if not isinstance(login, str) or not _LOGIN.fullmatch(login):
        raise RemoteError("the host did not say who is logged in")
    found.login = login
    contributed = source.select == "contributed"
    also = len(source.author_emails)
    found.basis = (
        f"a commit on the default branch that the host attributes to {login}"
        + (f", or written under one of {also} listed author emails" if also else "")
        if contributed
        else "every repository the login can see as owner, collaborator or organisation member"
    )
    listed = _list(
        client,
        "/user/repos",
        {"per_page": "100", "sort": "pushed", "direction": "desc"},
        source.max_repositories,
        found,
    )
    candidates = _candidates(found, listed, "full_name", 2)
    if not contributed:
        found.repositories = candidates
        return
    authors = (login, *source.author_emails)
    failures = 0
    for index, repository in enumerate(candidates):
        outcome = _contribution(client, repository, authors)
        if isinstance(outcome, RateLimit):
            found.problems.append(f"contribution checks stopped: {describe(outcome)}")
            found.skipped += [
                Skipped(source.host, left.path, "not-checked: rate limited")
                for left in candidates[index:]
            ]
            return
        if isinstance(outcome, RemoteError):
            found.skipped.append(
                Skipped(source.host, repository.path, f"not-checked: {bounded(str(outcome))}")
            )
            failures += 1
            if failures >= MAX_CHECK_FAILURES:
                found.problems.append(
                    f"contribution checks stopped after {failures} failures in a row"
                )
                found.skipped += [
                    Skipped(source.host, left.path, "not-checked: stopped")
                    for left in candidates[index + 1 :]
                ]
                return
            continue
        failures = 0
        if outcome is True:
            found.repositories.append(repository)
        elif outcome is False:
            found.counts["not-contributed"] += 1
        else:
            found.skipped.append(Skipped(source.host, repository.path, outcome))


def _contribution(
    client: Client, repository: Repository, authors: Sequence[str]
) -> bool | str | RateLimit | RemoteError:
    """Whether the default branch has a commit by any of `authors`, asked one author at a time.

    True or False when the host answered; a reason when this repository could not be judged; the
    rate limit or the error when the host could not be asked. Later authors are asked only when
    the earlier ones have no commit, so a login that matches costs one request.
    """
    for author in authors:
        try:
            reply = client.get(
                client.url(f"/repos/{repository.path}/commits", {"author": author, "per_page": "1"})
            )
            commits = decode(reply) if reply.status == 200 else None
        except RemoteError as err:
            return err
        limited = client.limited(reply)
        if limited:
            return limited
        if reply.status == 409:
            return "empty"
        if reply.status != 200:
            return f"not-checked: HTTP {reply.status}"
        if not isinstance(commits, list):
            return "not-checked: the reply is not a list"
        if commits:
            return True
    return False


def _gitlab(found: Discovery, client: Client) -> None:
    source = found.source
    user = _object(client, "/user")
    user_id, username = user.get("id"), user.get("username")
    if (
        not isinstance(user_id, int)
        or isinstance(user_id, bool)
        or user_id <= 0
        or not isinstance(username, str)
        or not _LOGIN.fullmatch(username)
    ):
        raise RemoteError("the host did not say who is logged in")
    found.login = username
    if source.select == "contributed":
        path = f"/users/{user_id}/contributed_projects"
        params = {"per_page": "100", "order_by": "id", "sort": "asc"}
        found.basis = "a contribution in the past year, as GitLab counts one"
    else:
        path = "/projects"
        params = {
            "membership": "true",
            "archived": "false",
            "order_by": "id",
            "sort": "asc",
            "pagination": "keyset",
            "per_page": "100",
        }
        found.basis = "every project the logged-in user is a member of"
    listed = _list(client, path, params, source.max_repositories, found)
    found.repositories = _candidates(found, listed, "path_with_namespace", 21)


def discover(source: Source, transport: Transport) -> Discovery:
    """Ask one source host. A failure part way is recorded, and what was learned is kept.

    Args:
        source: The host to ask.
        transport: How to ask the host, through its tool.

    Returns:
        What was learned from the host, with any failure part way recorded.
    """
    found = Discovery(source)
    client = Client(source, transport)
    try:
        (_github if source.kind == "github" else _gitlab)(found, client)
    except RemoteError as err:
        found.problems.append(str(err))
    found.repositories.sort()
    found.skipped.sort()
    return found
