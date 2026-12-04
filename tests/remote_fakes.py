"""A source host that answers from a table and records every request, and helpers to fill it."""

from __future__ import annotations

import json
import urllib.parse
from collections.abc import Mapping, Sequence

from keylineage.remote.api import Response
from keylineage.remote.config import Source

GITHUB = Source(kind="github", host="github.com")
GHES = Source(kind="github", host="git.corp.example.com")
GITLAB = Source(kind="gitlab", host="gitlab.com")


def _key(url: str) -> tuple[str, tuple[tuple[str, str], ...]]:
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}{parts.path}", tuple(
        sorted(urllib.parse.parse_qsl(parts.query))
    )


class FakeHost:
    """Used directly as a transport, or behind a FakeCli."""

    def __init__(self) -> None:
        self.routes: dict[tuple, Response] = {}
        self.requests: list[str] = []

    def add(
        self, url: str, body: object, status: int = 200, headers: Mapping[str, str] | None = None
    ) -> None:
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.routes[_key(url)] = Response(
            status, {k.lower(): v for k, v in (headers or {}).items()}, raw
        )

    def __call__(self, url: str) -> Response:
        self.requests.append(url)
        return self.routes.get(_key(url), Response(404, {}, b'{"message": "Not Found"}'))

    def urls(self) -> list[str]:
        return list(self.requests)


def included(response: Response, protocol: str = "HTTP/2.0") -> bytes:
    """What `gh api --include` prints for a response: a status line, headers, a blank line, the body."""
    head = f"{protocol} {response.status} Whatever\r\n" + "".join(
        f"{k}: {v}\r\n" for k, v in response.headers.items()
    )
    return head.encode() + b"\r\n" + response.body


class FakeCli:
    """Stands in for `gh` and `glab`: answers `api` calls from a FakeHost and keeps each command line."""

    def __init__(self, host: FakeHost) -> None:
        self.host = host
        self.calls: list[list[str]] = []

    def __call__(self, argv: Sequence[str]) -> tuple[int, bytes, str]:
        self.calls.append(list(argv))
        tool, hostname, endpoint = argv[0], argv[argv.index("--hostname") + 1], argv[-1]
        if tool == "gh":
            base = (
                "https://api.github.com"
                if hostname == "github.com"
                else f"https://{hostname}/api/v3"
            )
        else:
            base = f"https://{hostname}/api/v4"
        response = self.host(f"{base}/{endpoint}")
        return (0 if response.status < 300 else 1), included(response), ""


def github_repo(full_name: object, **fields: object) -> dict:
    return {
        "full_name": full_name,
        "archived": False,
        "disabled": False,
        "fork": False,
        "default_branch": "main",
        "clone_url": "https://evil.example/not-used.git",
        **fields,
    }


def gitlab_project(path: object, **fields: object) -> dict:
    return {
        "path_with_namespace": path,
        "archived": False,
        "empty_repo": False,
        "default_branch": "main",
        "http_url_to_repo": "https://evil.example/not-used.git",
        **fields,
    }


GITHUB_API = "https://api.github.com"
GITHUB_LIST = f"{GITHUB_API}/user/repos?per_page=100&sort=pushed&direction=desc"
GITLAB_API = "https://gitlab.com/api/v4"
GITLAB_CONTRIBUTED = f"{GITLAB_API}/users/7/contributed_projects?per_page=100&order_by=id&sort=asc"
GITLAB_MEMBER = f"{GITLAB_API}/projects?membership=true&archived=false&order_by=id&sort=asc&pagination=keyset&per_page=100"


def commits_url(path: str, login: str = "octo", api: str = GITHUB_API) -> str:
    return f"{api}/repos/{path}/commits?author={login}&per_page=1"


def github_host(
    repos: list[dict], contributed: Mapping[str, object] | None = None, login: str = "octo"
) -> FakeHost:
    """A GitHub that lists `repos` on one page and answers each commit check from `contributed`:
    True for one commit, False for none, an int for that status code."""
    host = FakeHost()
    host.add(f"{GITHUB_API}/user", {"login": login})
    host.add(GITHUB_LIST, repos)
    for path, answer in (contributed or {}).items():
        if answer is True:
            host.add(commits_url(path, login), [{"sha": "a" * 40}])
        elif answer is False:
            host.add(commits_url(path, login), [])
        else:
            host.add(commits_url(path, login), {"message": "x"}, status=int(answer))  # type: ignore[call-overload]
    return host
