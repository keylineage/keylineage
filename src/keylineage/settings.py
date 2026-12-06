"""keylineage's own settings: what only the person who runs it may say, in a file no plan or graph holds.

The file is `$XDG_CONFIG_HOME/keylineage/config.toml`, or `~/.config/keylineage/config.toml` when
that variable is not set. It is optional, and holds one table today:

    [github]
    hosts = ["ghe.example.com"]   # GitHub Enterprise Server hosts a plan may reach

A plan, a graph and a probe are files anyone may hand over, and `rotate check` runs a plan's reads
unapproved. `gh` sends `GH_ENTERPRISE_TOKEN` to any host that is not github.com, and asks a host for
the public key it seals a secret with. So which hosts a `gh` command may name is said here, by the
person running keylineage, and nowhere a plan can reach: github.com, and each host listed. `gh`'s
own `hosts.yml` is not read, since it holds the tokens.
"""

from __future__ import annotations

import errno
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


def path(environ: Mapping[str, str] | None = None) -> Path:
    """Where the settings file is: under `$XDG_CONFIG_HOME`, or `~/.config`.

    Args:
        environ: The environment; this process's when None.

    Returns:
        The file's path, whether or not it exists.
    """
    environ = os.environ if environ is None else environ
    base = environ.get("XDG_CONFIG_HOME") or str(
        Path(environ.get("HOME", "~")).expanduser() / ".config"
    )
    return Path(base) / "keylineage" / "config.toml"


def _read(found: Path) -> str:
    """The settings file's text. A FIFO or a device is not waited on: it is not opened to block, and is refused."""
    handle = os.open(found, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(handle, "rb") as opened:
        if not stat.S_ISREG(os.fstat(opened.fileno()).st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        return opened.read().decode("utf-8")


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
    except OSError as err:
        raise ValueError(f"{found}: could not be read ({err.strerror or err})") from None
    try:
        settings = tomllib.loads(text)
    except tomllib.TOMLDecodeError as err:
        raise ValueError(f"{found}: not TOML ({err})") from None
    for table, value in settings.items():
        if table not in KNOWN or not isinstance(value, dict) or set(value) - KNOWN[table]:
            raise ValueError(
                f"{found}: [{table}] is not a setting keylineage knows; it knows [github] hosts"
            )
    hosts = settings.get("github", {}).get("hosts", [])
    if not isinstance(hosts, list) or not all(
        isinstance(h, str) and HOST.fullmatch(h) for h in hosts
    ):
        raise ValueError(
            f"{found}: [github] hosts is a list of hosts, each lower case with a dot and no port or scheme"
        )
    return frozenset({GITHUB, *hosts})
