"""A source host's API, asked through that host's own command-line tool.

keylineage opens no connection and holds no token. `gh api` and `glab api` make each request with
the credentials the operator gave those tools, and this module reads what they print. Every
request is a GET, to one host, under that host's API path; a link that points anywhere else is
refused before the tool is run.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from ..model import bounded
from ..rotate.http import GITHUB_TOKENS, unshared
from ..workdir import anchored, root
from .config import Source

MAX_BODY_BYTES = 16 * 1024 * 1024
MAX_PAGES = 2000
CLI_TIMEOUT_SECONDS = 60

_BLANK_LINE = re.compile(rb"\r?\n\r?\n")
_NEXT_LINK = re.compile(
    r'<([^<>\s]{1,2000})>\s*;[^,]{0,200}?\brel=(?:"next"|next(?![A-Za-z0-9_-]))'
)
_PLAIN_TAIL = re.compile(r"[A-Za-z0-9_.~%/?&=+,@-]{1,4000}")
_STATUS_LINE = re.compile(r"HTTP/[0-9.]{1,5} ([0-9]{3})(?: .*)?")


class RemoteError(Exception):
    """A source host could not be asked, or did not answer as its API documents."""


@dataclass(frozen=True)
class Response:
    """HTTP response parsed from a vendor CLI `--include` output.

    Attributes:
        status: Numeric HTTP status code.
        headers: Lowercase header name to value mapping.
        body: Raw response payload bytes.
    """

    status: int
    headers: Mapping[str, str]
    body: bytes

    def header(self, name: str) -> str:
        """Return the value of response header `name` (case-insensitive), or `""`.

        Args:
            name: The header's name, in any letter case.

        Returns:
            The header's value, or an empty string when the reply has none.
        """
        return self.headers.get(name.lower(), "")


Transport = Callable[[str], Response]

# argv -> exit code, standard output, standard error
CliRunner = Callable[[Sequence[str]], tuple[int, bytes, str]]


def run_cli(argv: Sequence[str], cwd: str | None = None) -> tuple[int, bytes, str]:
    """Run a vendor tool with prompting off and nothing on its standard input.

    Args:
        argv: The command and its arguments.
        cwd: The directory to run it in; `/` when None, with the environment's paths made absolute.

    Returns:
        The exit code, standard output and standard error.
    """
    # Only gh is given a GitHub token: glab has no use for one (the security re-check of #25).
    plain = unshared(os.environ)
    if tuple(argv[:1]) != ("gh",):
        plain = {name: value for name, value in plain.items() if name not in GITHUB_TOKENS}
    env = {
        **plain,
        "GH_PROMPT_DISABLED": "1",
        "GH_NO_UPDATE_NOTIFIER": "1",
        "NO_PROMPT": "1",
        "GLAB_NO_PROMPT": "1",
    }
    try:
        # Where no folder is asked for, in `/`, with each path the shell gave made absolute: as every other tool is run.
        if cwd is None:
            cwd, env = root(), anchored(env)
        done = subprocess.run(
            list(argv),
            env=env,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=CLI_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return 124, b"", "no answer in time"
    except OSError as err:
        return 127, b"", err.strerror or str(err)
    return done.returncode, done.stdout, done.stderr.decode("utf-8", "replace")


def parse_included(output: bytes) -> Response | None:
    """What `gh api --include` or `glab api --include` printed: a status line, headers, a body.

    None when the output does not start with a status line, which is how a tool that never
    reached the host looks. No status is ever assumed.

    Args:
        output: What the tool printed, as bytes.

    Returns:
        The parsed reply, or None when the output does not start with a status line.
    """
    # The headers end at the first blank line, whichever line ending it has: a body may hold the other kind.
    blank = _BLANK_LINE.search(output)
    head, body = (output[: blank.start()], output[blank.end() :]) if blank else (output, b"")
    lines = head.decode("utf-8", "replace").splitlines()
    status = _STATUS_LINE.fullmatch(lines[0].strip()) if lines else None
    if status is None:
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if colon:
            key = name.strip().lower()
            headers[key] = f"{headers[key]}, {value.strip()}" if key in headers else value.strip()
    return Response(int(status.group(1)), headers, body)


def login_hint(source: Source) -> str:
    """Return the CLI login command hint for `source`.

    Args:
        source: The source host.

    Returns:
        The command that logs in to the host, for a message.
    """
    return f"{source.tool} auth login --hostname {source.host}"


def cli_transport(source: Source, run: CliRunner = run_cli) -> Transport:
    """A transport that asks `source` through its tool. The tool adds the credentials; this never sees them.

    Args:
        source: The source host.
        run: Runs one command of the vendor tool and returns its exit code, standard output and standard error.

    Returns:
        A transport that asks the host through its tool.
    """

    def transport(url: str) -> Response:
        argv = [source.tool, "api", "--hostname", source.host, "--include", "--method", "GET"]
        if source.kind == "github":
            argv += [
                "-H", "Accept: application/vnd.github+json",
                "-H", f"X-GitHub-Api-Version: {source.api_version}",
            ]  # fmt: skip
        argv.append(url.removeprefix(source.api_base + "/"))
        code, output, error = run(argv)
        if code == 127:
            raise RemoteError(f"{source.tool} is not installed or cannot be run")
        if code == 124:
            raise RemoteError(f"{source.tool} gave no answer from {source.host} in time")
        if len(output) > MAX_BODY_BYTES:
            raise RemoteError(f"the reply from {source.host} is too large")
        response = parse_included(output)
        if response is None:
            said = bounded(error.strip().splitlines()[0]) if error.strip() else f"exit {code}"
            raise RemoteError(
                f"{source.tool} got no reply from {source.host} ({said}); "
                f"if it is not logged in, run: {login_hint(source)}"
            )
        return response

    return transport


@dataclass(frozen=True)
class RateLimit:
    """The host said to stop, with what it gave: seconds to wait, or the epoch second of the reset."""

    retry_after: str = ""
    reset: str = ""


class Client:
    """One source's API. Every URL it will ask starts with that API's base."""

    def __init__(self, source: Source, transport: Transport) -> None:
        self.source = source
        self._transport = transport

    def url(self, path: str, params: Mapping[str, str] | None = None) -> str:
        """Build a percent-encoded API URL under this source's `api_base`.

        Args:
            path: The API path, under the source's base.
            params: The query parameters; None for none.

        Returns:
            The full URL, percent-encoded.
        """
        query = f"?{urllib.parse.urlencode(params)}" if params else ""
        return f"{self.source.api_base}{urllib.parse.quote(path, safe='/')}{query}"

    def get(self, url: str) -> Response:
        """Send a validated GET request restricted to this source's `api_base`.

        Args:
            url: The URL to ask; it must start with the source's API base.

        Returns:
            The reply.
        """
        if not url.startswith(self.source.api_base + "/"):
            raise RemoteError(f"refusing a link outside {self.source.api_base}")
        # The rest is handed to a tool as one argument. It must not read as an option, and must
        # hold none of the characters gh (`{name}`) or glab (`:name`) would expand.
        tail = url[len(self.source.api_base) + 1 :]
        if tail.startswith("-") or not _PLAIN_TAIL.fullmatch(tail):
            raise RemoteError(f"refusing a link under {self.source.api_base} that is not plain")
        path_part = tail.partition("?")[0]
        if path_part.startswith("/") or any(
            segment in ("", ".", "..") for segment in urllib.parse.unquote(path_part).split("/")
        ):
            raise RemoteError(f"refusing a link under {self.source.api_base} that escapes its path")
        return self._transport(url)

    def limited(self, reply: Response) -> RateLimit | None:
        """Return a `RateLimit` descriptor if `reply` indicates API rate limiting, else `None`.

        Args:
            reply: The reply to check.

        Returns:
            The rate limit the reply reports, or None when it reports none.
        """
        if self.source.kind == "github":
            if reply.status in (403, 429) and (
                reply.header("x-ratelimit-remaining") == "0" or reply.header("retry-after")
            ):
                return RateLimit(reply.header("retry-after"), reply.header("x-ratelimit-reset"))
        elif reply.status == 429:
            return RateLimit(reply.header("retry-after"), reply.header("ratelimit-reset"))
        return None

    def next_url(self, reply: Response, current: str) -> str | None:
        """The next page: the `link` header's `rel="next"`, else GitLab's `x-next-page` number.

        Args:
            reply: The reply for the current page.
            current: The URL of the current page.

        Returns:
            The URL of the next page, or None when this is the last.
        """
        found = _NEXT_LINK.search(reply.header("link"))
        if found:
            return found.group(1)
        page = reply.header("x-next-page")
        if page.isascii() and page.isdigit():
            parts = urllib.parse.urlsplit(current)
            query = [(k, v) for k, v in urllib.parse.parse_qsl(parts.query) if k != "page"]
            query.append(("page", page))
            return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))
        return None


def decode(reply: Response) -> object:
    """The reply's JSON. A reply that is not JSON is an error, never an empty answer.

    Args:
        reply: The reply to decode.

    Returns:
        The reply's JSON value.
    """
    try:
        return json.loads(reply.body)
    except (ValueError, RecursionError):
        raise RemoteError("the reply is not JSON") from None


def _number(text: str) -> str:
    return text if text.isascii() and text.isdigit() and len(text) <= 12 else ""


def describe(limit: RateLimit) -> str:
    """The limit in words. Only digits from the host's headers reach the text.

    Args:
        limit: The rate limit to describe.

    Returns:
        The limit, in words.
    """
    if _number(limit.retry_after):
        return f"rate limited; the host says to retry after {limit.retry_after} seconds"
    if _number(limit.reset):
        return f"rate limited; the limit resets at epoch second {limit.reset}"
    return "rate limited"
