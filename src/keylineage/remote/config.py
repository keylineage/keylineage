"""Which source hosts to ask, read from a TOML file.

There is no token in the file and none is read by keylineage. Each host is asked through its own
command-line tool (`gh` for GitHub and GitHub Enterprise Server, `glab` for GitLab), which holds
the operator's login.

    [[source]]
    kind = "github"                # "github" (github.com or GitHub Enterprise Server) or "gitlab"
    host = "github.com"
    owners = ["acme-corp"]         # optional: only repositories under these organisations or groups
    select = "contributed"         # or "accessible"
    author_emails = ["me@example.com"]   # optional, GitHub only: also count commits written under these
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass

from ..model import open_regular

KINDS = ("github", "gitlab")
TOOLS = {"github": "gh", "gitlab": "glab"}
SELECTIONS = ("contributed", "accessible")
DEFAULT_MAX_REPOSITORIES = 2000
MAX_REPOSITORIES = 100_000
MAX_CONFIG_BYTES = 64 * 1024
DEFAULT_GITHUB_API_VERSION = "2022-11-28"

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOST = re.compile(rf"(?=.{{1,253}}\Z){_LABEL}(?:\.{_LABEL})*(?::[0-9]{{1,5}})?")
_SEGMENT = r"[A-Za-z0-9_][A-Za-z0-9._-]{0,99}"
_OWNER = re.compile(rf"{_SEGMENT}(?:/{_SEGMENT}){{0,19}}")
_API_VERSION = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")

_EMAIL = re.compile(
    r"(?=.{3,254}\Z)[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"
)
MAX_AUTHOR_EMAILS = 10

_KEYS = frozenset(
    {"kind", "host", "owners", "select", "max_repositories", "api_version", "author_emails"}
)


class ConfigError(ValueError):
    """The sources file cannot be used."""


@dataclass(frozen=True)
class Source:
    """Configured remote Git hosting source (`github` or `gitlab`).

    Attributes:
        kind: Host type (`github` or `gitlab`).
        host: Hostname without scheme or path.
        select: Repository selection mode (`contributed` or `visible`).
        owners: Optional allow-list of organisation or group names.
        max_repositories: Maximum repositories to discover from this source.
        api_version: GitHub REST API version header value.
        author_emails: Optional extra author emails for GitHub contribution checks.
    """

    kind: str
    host: str
    select: str = "contributed"
    owners: tuple[str, ...] = ()
    max_repositories: int = DEFAULT_MAX_REPOSITORIES
    api_version: str = DEFAULT_GITHUB_API_VERSION
    author_emails: tuple[str, ...] = ()

    @property
    def tool(self) -> str:
        """The command-line tool that speaks to this kind of host.

        Returns:
            The command-line tool that speaks to this kind of host.
        """
        return TOOLS[self.kind]

    @property
    def api_base(self) -> str:
        """The base every request and every followed link must start with.

        Returns:
            The base every request and every followed link must start with.
        """
        if self.kind == "github":
            if self.host.lower() == "github.com":
                return "https://api.github.com"
            return f"https://{self.host}/api/v3"
        return f"https://{self.host}/api/v4"


def _source(index: int, table: object) -> Source:
    where = f"source {index + 1}"
    if not isinstance(table, dict):
        raise ConfigError(f"{where}: expected a table")
    unknown = sorted(set(table) - _KEYS)
    if unknown:
        raise ConfigError(f"{where}: unknown key {unknown[0]!r}")

    def text(key: str, pattern: re.Pattern[str], what: str, default: str | None = None) -> str:
        value = table.get(key, default)
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise ConfigError(f"{where}: {key} must be {what}")
        return value

    kind = table.get("kind")
    if kind not in KINDS:
        raise ConfigError(f"{where}: kind must be one of {', '.join(KINDS)}")
    select = table.get("select", "contributed")
    if select not in SELECTIONS:
        raise ConfigError(f"{where}: select must be one of {', '.join(SELECTIONS)}")
    owners = table.get("owners", [])
    if not isinstance(owners, list) or not all(
        isinstance(o, str) and _OWNER.fullmatch(o) for o in owners
    ):
        raise ConfigError(f"{where}: owners must be a list of organisation or group names")
    emails = table.get("author_emails", [])
    if (
        not isinstance(emails, list)
        or len(emails) > MAX_AUTHOR_EMAILS
        or not all(isinstance(e, str) and _EMAIL.fullmatch(e) for e in emails)
    ):
        raise ConfigError(
            f"{where}: author_emails must be a list of up to {MAX_AUTHOR_EMAILS} email addresses"
        )
    if emails and kind != "github":
        raise ConfigError(f"{where}: author_emails applies to github sources only")
    limit = table.get("max_repositories", DEFAULT_MAX_REPOSITORIES)
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_REPOSITORIES:
        raise ConfigError(f"{where}: max_repositories must be between 1 and {MAX_REPOSITORIES}")
    return Source(
        kind=kind,
        host=text("host", _HOST, "a host name, with no scheme and no path"),
        select=select,
        owners=tuple(sorted(set(owners), key=lambda owner: (owner.lower(), owner))),
        max_repositories=limit,
        api_version=text(
            "api_version", _API_VERSION, "a date such as 2022-11-28", DEFAULT_GITHUB_API_VERSION
        ),
        author_emails=tuple(sorted(set(emails))),
    )


def parse(text: str) -> tuple[Source, ...]:
    """Parse and validate a TOML remote-sources configuration string.

    Args:
        text: Raw TOML document containing one or more `[[source]]` tables.

    Returns:
        Tuple of validated `Source` objects with unique hosts.
    """
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as err:
        raise ConfigError(f"not valid TOML: {err}") from None
    unknown = sorted(set(document) - {"source"})
    if unknown:
        raise ConfigError(f"unknown key {unknown[0]!r}")
    tables = document.get("source")
    if not isinstance(tables, list) or not tables:
        raise ConfigError("expected at least one [[source]]")
    sources = tuple(_source(index, table) for index, table in enumerate(tables))
    seen: set[str] = set()
    for source in sources:
        if source.host.lower() in seen:
            raise ConfigError(f"host {source.host} is listed twice")
        seen.add(source.host.lower())
    return sources


def load(path: str) -> tuple[Source, ...]:
    """Read and validate a remote-sources TOML file from `path`.

    Args:
        path: The remote-sources TOML file to read.

    Returns:
        The sources, validated.
    """
    try:
        # A FIFO or a device would block or never end: only a regular file is read.
        with open_regular(path) as handle:
            data = handle.read(MAX_CONFIG_BYTES + 1)
        text = data.decode("utf-8") if len(data) <= MAX_CONFIG_BYTES else ""
    except (OSError, ValueError) as err:  # ValueError: not a regular file, or not UTF-8
        raise ConfigError(f"cannot read {path}: {err}") from None
    if len(data) > MAX_CONFIG_BYTES:
        raise ConfigError(f"{path} is too large")
    return parse(text)
