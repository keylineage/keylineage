"""A vendor's HTTP API, asked through `curl`, for the recipes whose vendor has no command-line tool of its own.

Every request is one shape, written here and nowhere else, and a plan read back holds a `curl` command
only if it is exactly that shape for a host listed here (`refusal`): a plan is a file like any other, and
`curl` with any other option could write a file, read one, or send to another host.

- **No config file of the user's is read.** `--disable` comes first, the one place curl honours it: a
  `.curlrc` (`$CURL_HOME`, `$XDG_CONFIG_HOME`, `$HOME`) could otherwise add any option to the shape
  checked here, and send the request elsewhere or trace it to a file. The environment `curl` runs in is
  narrowed too (`run._environment`).

- **The vendor's admin key never reaches keylineage.** `curl` reads it from the environment itself
  (`--variable %NAME`, then `--expand-header`, curl 8.3 or later), so it is on no command line, in no
  plan, and in nothing keylineage prints. A variable not set stops `curl` before it sends anything.
  No other program a plan runs is given it.
- **Only HTTPS** (`--proto =https`), to the one host each vendor is listed with, with a time limit.
- **A request body is a JSON object of plain strings**, given whole (`--json`), never read from a file.
- **A check runs only a `GET`** to a path the vendor's recipe writes (`read_refusal`): a check runs a
  plan's reads unapproved.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass

from ..model import bounded

PROGRAM = "curl"
MAX_SECONDS = "60"
METHODS = ("GET", "POST", "DELETE")
# Where a program would write its TLS session keys, with which a capture of its traffic is read: curl, and the Python
# tools (aws-cli's botocore, az) too. No program keylineage starts is given it: some carry a secret's value.
KEY_LOG = "SSLKEYLOGFILE"
# What a path may hold: the recipes write ids and fixed words, a value a run fills in (`<<orphan_key>>`, a plain
# id once filled), and a query of plain pairs. No `..`, no `%`, no space.
_SEGMENT = r"(?:[A-Za-z0-9_-]+|<<[a-z][a-z0-9_]{0,31}>>)"
_PATH = re.compile(
    rf"/{_SEGMENT}(?:/{_SEGMENT})*(?:\?[A-Za-z0-9_]+=[A-Za-z0-9_-]+(?:&[A-Za-z0-9_]+=[A-Za-z0-9_-]+)*)?"
)
# A body's string: a key's name is the policy's (128 characters at most) and its generation (`__V` and 6 digits).
_PLAIN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_ .-]{0,199}")


@dataclass(frozen=True)
class Vendor:
    """A vendor's API: its one host, how its admin key is sent, and the reads a check may run.

    Attributes:
        host: The host every request goes to, over HTTPS.
        variable: The environment variable `curl` reads the admin key from.
        header: The header that carries it, with `{{variable}}` where the key goes.
        reads: Patterns of the paths a check may `GET`, each matched in full.
    """

    host: str
    variable: str
    header: str
    reads: tuple[str, ...]


VENDORS = {
    "openai": Vendor(
        host="api.openai.com",
        variable="OPENAI_ADMIN_KEY",
        header="Authorization: Bearer {{OPENAI_ADMIN_KEY}}",
        reads=(
            r"/v1/organization/projects/[A-Za-z0-9_-]+",
            r"/v1/organization/projects/[A-Za-z0-9_-]+/service_accounts/[A-Za-z0-9_-]+",
            r"/v1/organization/projects/[A-Za-z0-9_-]+/api_keys/[A-Za-z0-9_-]+",
            r"/v1/organization/projects/[A-Za-z0-9_-]+/api_keys/[A-Za-z0-9_-]+\?include_disabled=true",
            r"/v1/organization/projects/[A-Za-z0-9_-]+/api_keys\?limit=(?:99|100)",
        ),
    ),
}
_BY_HOST = {f"https://{vendor.host}": name for name, vendor in VENDORS.items()}
# The variables that hold a vendor's admin key: only the `curl` command that names one is given it.
ADMIN_KEYS = frozenset(vendor.variable for vendor in VENDORS.values())


def unshared(environ: Mapping[str, str]) -> dict[str, str]:
    """An environment without any vendor's admin key or a TLS key log, for a program keylineage starts.

    Only the `curl` command that sends an admin key is given it, by `run._environment`.

    Args:
        environ: The environment the program would be given.

    Returns:
        The environment without the variables in `ADMIN_KEYS` and `KEY_LOG`.
    """
    return {
        name: value for name, value in environ.items() if name not in ADMIN_KEYS and name != KEY_LOG
    }


def request(
    vendor: str, method: str, path: str, body: dict[str, str] | None = None
) -> tuple[str, ...]:
    """The `curl` command for one request to a vendor's API.

    Args:
        vendor: The vendor, as `VENDORS` names it.
        method: `GET`, `POST` or `DELETE`.
        path: The path and any query, from `/`.
        body: For a `POST`: a JSON object of plain strings.

    Returns:
        The command, as a tuple.
    """
    found = VENDORS[vendor]
    if method not in METHODS or not _PATH.fullmatch(path):
        raise ValueError(f"not a request keylineage writes: {bounded(method)} {bounded(path)}")
    if (body is not None) != (method == "POST") or (
        body is not None
        and not all(
            _PLAIN.fullmatch(key) and _PLAIN.fullmatch(value) for key, value in body.items()
        )
    ):
        raise ValueError("a POST, and only a POST, has a body of plain strings")
    sent = ("--json", json.dumps(body, separators=(",", ":"))) if body is not None else ()
    return (
        PROGRAM,
        "--disable",  # first, or curl reads the user's .curlrc
        "--silent",
        "--show-error",
        "--fail",
        "--proto",
        "=https",
        "--max-time",
        MAX_SECONDS,
        "--variable",
        f"%{found.variable}",
        "--expand-header",
        found.header,
        "--request",
        method,
        *sent,
        f"https://{found.host}{path}",
    )


def _parsed(command: tuple[str, ...]) -> tuple[str, str, str, dict[str, str] | None] | None:
    """The vendor, method, path and body a command names, read loosely: `refusal` then rebuilds it exactly."""
    words = list(command)
    vendor = next(
        (
            name
            for prefix, name in _BY_HOST.items()
            if words[-1:] and words[-1].startswith(prefix + "/")
        ),
        "",
    )
    if not vendor or words[:1] != [PROGRAM] or "--request" not in words[:-2]:
        return None
    method = words[words.index("--request") + 1]
    body: dict[str, str] | None = None
    if "--json" in words[:-2]:
        try:
            loaded = json.loads(words[words.index("--json") + 1])
        except ValueError:
            return None
        if not isinstance(loaded, dict) or not all(
            isinstance(key, str) and isinstance(value, str) for key, value in loaded.items()
        ):
            return None
        body = loaded
    return vendor, method, words[-1].removeprefix(f"https://{VENDORS[vendor].host}"), body


def _checked(
    command: tuple[str, ...],
) -> tuple[str, tuple[str, str, str, dict[str, str] | None] | None]:
    """Why a command is not one `request` writes, and what it asks when it is."""
    found = _parsed(command)
    if found is None:
        return "it is not a request to a vendor's API as keylineage writes one", None
    try:
        written = request(*found)
    except ValueError as err:
        return str(err), None
    if written != tuple(command):
        return "it is not a request to a vendor's API as keylineage writes one", None
    return "", found


def refusal(command: tuple[str, ...]) -> str:
    """Why a `curl` command is not one keylineage writes; empty when it is exactly that.

    Args:
        command: A command from a plan.

    Returns:
        Why it is refused, or an empty string.
    """
    return _checked(command)[0]


def read_refusal(command: tuple[str, ...]) -> str:
    """Why a `curl` command is not a read a check may run unapproved; empty when it is.

    Args:
        command: A read step's command.

    Returns:
        Why it is refused, or an empty string.
    """
    why, found = _checked(command)
    if found is None:
        return why
    vendor, method, path, _ = found
    if method != "GET":
        return f"a {method} changes what the vendor holds: a check sends only a GET"
    if not any(re.fullmatch(pattern, path) for pattern in VENDORS[vendor].reads):
        return f"{bounded(path)} is not a path keylineage reads from {VENDORS[vendor].host}"
    return ""
