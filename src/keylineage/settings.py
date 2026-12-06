"""keylineage's own settings: what only the person who runs it may say, in a file no plan or graph holds.

The file is `$XDG_CONFIG_HOME/keylineage/config.toml`, or `~/.config/keylineage/config.toml` when
that variable is not set, or is not an absolute path (as the XDG spec says). It is optional: without
it, only github.com is asked. It holds one table today:

    [github]
    hosts = ["ghe.example.com"]   # GitHub Enterprise Server hosts a plan may reach

A plan, a graph and a probe are files anyone may hand over, and `rotate check` runs a plan's reads
unapproved. `gh` sends `GH_ENTERPRISE_TOKEN` to every host but github.com (and its subdomains,
`*.ghe.com` and `github.localhost`), and asks a host for
the public key it seals a secret with. So which hosts a `gh` command may name is said here, by the
person running keylineage, and nowhere a plan can reach: github.com, and each host listed. `gh`'s
own `hosts.yml` is not read, since it holds the tokens.

As ssh treats its own files, the file is read only when it is a regular file, not a link, owned by
the user running keylineage and written by no one else (no group or other write), and at most
`MAX_BYTES` long: a file another could change, or a link into a repository, would let them list a
host.
"""

from __future__ import annotations

import os
import re
import stat
import tomllib
from collections.abc import Mapping
from pathlib import Path

GITHUB = "github.com"
# A host as `gh --hostname` takes one: lower case, with a dot, no port, no scheme.
HOST = re.compile(r"[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+")
KNOWN = {"github": {"hosts"}}
MAX_BYTES = 65536


def path(environ: Mapping[str, str] | None = None) -> Path:
    """Where the settings file is: under `$XDG_CONFIG_HOME`, or `~/.config`.

    Args:
        environ: The environment; this process's when None.

    Returns:
        The file's path, whether or not it exists.
    """
    environ = os.environ if environ is None else environ
    base = environ.get("XDG_CONFIG_HOME", "")
    # A relative one is ignored, as the XDG spec says: it would name a file of whatever folder keylineage runs in.
    if not os.path.isabs(base):
        base = str(Path(environ.get("HOME", "~")).expanduser() / ".config")
    return Path(base) / "keylineage" / "config.toml"


def _read(found: Path) -> str:
    """The settings file's text; refused unless it is a regular file, not a link, the user's own, and short."""
    try:
        descriptor = os.open(found, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        raise
    except OSError as err:
        raise ValueError(
            f"{found}: could not be read ({err.strerror or err}; a link is not followed)"
        ) from None
    with os.fdopen(descriptor, "rb") as opened:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode):
            raise ValueError(f"{found}: not a regular file")
        if status.st_uid != os.geteuid() or status.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ValueError(
                f"{found}: owned by another user, or writable by its group or others: "
                "it must be yours alone (chmod go-w)"
            )
        text = opened.read(MAX_BYTES + 1)
    if len(text) > MAX_BYTES:
        raise ValueError(f"{found}: longer than {MAX_BYTES} bytes")
    try:
        return text.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{found}: not UTF-8") from None


def github_hosts(environ: Mapping[str, str] | None = None) -> frozenset[str]:
    """The hosts a `gh` command keylineage runs may name: github.com, and each the settings list.

    Args:
        environ: The environment, which says where the settings file is; this process's when None.

    Returns:
        The hosts.

    Raises:
        ValueError: The settings file is there and is not as this describes.
    """
    found = path(environ)
    try:
        text = _read(found)
    except FileNotFoundError:
        return frozenset({GITHUB})
    try:
        settings = tomllib.loads(text)
    except tomllib.TOMLDecodeError as err:
        raise ValueError(f"{found}: not TOML ({err})") from None
    for table, value in settings.items():
        if table not in KNOWN or not isinstance(value, dict):
            raise ValueError(
                f"{found}: [{table}] is not a table keylineage knows; it knows [github] hosts"
            )
        unknown = sorted(set(value) - KNOWN[table])
        if unknown:
            raise ValueError(
                f"{found}: [{table}] {unknown[0]} is not a setting keylineage knows; it knows [github] hosts"
            )
    hosts = settings.get("github", {}).get("hosts", [])
    if not isinstance(hosts, list) or not all(
        isinstance(h, str) and HOST.fullmatch(h) for h in hosts
    ):
        raise ValueError(
            f"{found}: [github] hosts is a list of hosts, each lower case with a dot and no port or scheme"
        )
    return frozenset({GITHUB, *hosts})
