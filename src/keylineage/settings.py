"""keylineage's own settings: what only the person who runs it may say, in a file no plan or graph holds.

The file is `$XDG_CONFIG_HOME/keylineage/config.toml`, or `~/.config/keylineage/config.toml` when
that variable is not set, or is not an absolute path (as the XDG spec says). `~` is `$HOME` when it
is an absolute path, else the user's home folder in the password database; with neither, no
settings are read. It is optional: without it, only github.com is asked. It holds one table today:

    [github]
    hosts = ["ghe.example.com"]   # GitHub Enterprise Server hosts a plan may reach

A plan, a graph and a probe are files anyone may hand over, and `rotate check` runs a plan's reads
unapproved. `gh` sends `GH_ENTERPRISE_TOKEN` to every host but github.com (and its subdomains,
`*.ghe.com` and `github.localhost`), and asks a host for
the public key it seals a secret with. So which hosts a `gh` command may name is said here, by the
person running keylineage, and nowhere a plan can reach: github.com, and each host listed. `gh`'s
own `hosts.yml` is not read, since it holds the tokens.

Much as ssh treats its own files (but the folders above it are not checked, which its StrictModes does), the file is read only when it is a regular file owned by the user
running keylineage and written by no one else (no group or other write), and at most `MAX_BYTES`
long: a file another could change would let them list a host. It may be a link to such a file, or
to one of root's (home-manager's, in `/nix/store`): a link into a repository the user cloned leads to
a file the user owns, which another may have written, so a link is to a file kept as carefully.
"""

from __future__ import annotations

import os
import pwd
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
# The user a linked file may also belong to: home-manager's targets in /nix/store are root's.
ROOT = 0
_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)


def _home(environ: Mapping[str, str]) -> str:
    """The user's home folder: `$HOME` when it is an absolute path, else the password database's; empty for neither.

    An empty or relative `$HOME` would name a file of whatever folder keylineage runs in, which a repository could hold
    (the security re-check of #25).
    """
    home = environ.get("HOME", "")
    if os.path.isabs(home):
        return home
    try:
        home = pwd.getpwuid(os.geteuid()).pw_dir
    except KeyError:  # no entry for this user
        return ""
    return home if os.path.isabs(home) else ""


def path(environ: Mapping[str, str] | None = None) -> Path | None:
    """Where the settings file is: under `$XDG_CONFIG_HOME`, or `~/.config`.

    Args:
        environ: The environment; this process's when None.

    Returns:
        The file's path, whether or not it exists; None where there is no absolute folder to find it in.
    """
    environ = os.environ if environ is None else environ
    base = environ.get("XDG_CONFIG_HOME", "")
    # A relative one is ignored, as the XDG spec says: it would name a file of whatever folder keylineage runs in.
    if not os.path.isabs(base):
        home = _home(environ)
        if not home:
            return None
        base = os.path.join(home, ".config")
    return Path(base) / "keylineage" / "config.toml"


def shown(environ: Mapping[str, str] | None = None) -> str:
    """The settings file's path as a message names it.

    Args:
        environ: The environment; this process's when None.

    Returns:
        The path, or what stands for it where there is no home folder to find it in.
    """
    found = path(environ)
    return (
        str(found)
        if found is not None
        else "~/.config/keylineage/config.toml, which needs an absolute HOME"
    )


def _followed(found: Path) -> tuple[int, str]:
    """A link's target, opened without following another link, and checked to be the file the link names; and its name."""
    target = os.path.realpath(found)
    named = f"{found} (a link to {target})"
    try:
        descriptor = os.open(target, _FLAGS)
    except OSError as err:
        raise ValueError(f"{named}: could not be read ({err.strerror or err})") from None
    opened = os.fstat(descriptor)
    try:
        linked = os.stat(found)
    except OSError:
        linked = None
    if linked is None or (linked.st_dev, linked.st_ino) != (opened.st_dev, opened.st_ino):
        os.close(descriptor)
        raise ValueError(f"{named}: the link was changed while it was read")
    return descriptor, named


def _read(found: Path) -> str:
    """The settings file's text; refused unless it is a regular file, the user's own, written by no one else, and short.

    One kind of link is followed, as stow, chezmoi and home-manager make one: to a file that is the user's or root's
    (home-manager's is in `/nix/store`), and that holds to the same rules. Its target is opened without following a
    link, and must be the very file the link names when it is read (the regression re-check of #25, R1).
    """
    owners = {os.geteuid()}
    named = str(found)
    try:
        descriptor = os.open(found, _FLAGS)
    except FileNotFoundError:
        raise
    except OSError as err:
        if not os.path.islink(found):
            raise ValueError(f"{found}: could not be read ({err.strerror or err})") from None
        descriptor = -1
    if descriptor < 0:
        descriptor, named = _followed(found)
        owners.add(ROOT)
    # Asked of the open file before it is read as one: a folder fails at once, named, and the file is closed.
    status = os.fstat(descriptor)
    refused = ""
    if not stat.S_ISREG(status.st_mode):
        refused = "not a regular file"
    elif status.st_uid not in owners:
        # Each cause named alone, with what mends it: chmod cannot give a file to its reader (contract re-check d, 5).
        refused = "owned by another user: copy it in as your own"
    elif status.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        whose = "yours or root's" if ROOT in owners else "yours"
        refused = f"writable by its group or others: it must be {whose} alone (chmod 600)"
    if refused:
        os.close(descriptor)
        raise ValueError(f"{named}: {refused}")
    with os.fdopen(descriptor, "rb") as opened:
        text = opened.read(MAX_BYTES + 1)
    if len(text) > MAX_BYTES:
        raise ValueError(f"{named}: longer than {MAX_BYTES} bytes")
    try:
        return text.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{named}: not UTF-8") from None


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
    if found is None:
        return frozenset({GITHUB})
    try:
        text = _read(found)
    except FileNotFoundError:
        return frozenset({GITHUB})
    try:
        settings = tomllib.loads(text)
    except tomllib.TOMLDecodeError as err:
        raise ValueError(f"{found}: not TOML ({err})") from None
    for table, value in settings.items():
        if not isinstance(value, dict):
            raise ValueError(
                f"{found}: {table} is outside any table; keylineage knows hosts in [github]"
            )
        if table not in KNOWN:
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
