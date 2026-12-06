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
  No other program a plan runs is given it. A vendor that asks for two keys on every request (Datadog's
  API key and application key) is sent both the same way, each from its own variable.
- **Only HTTPS** (`--proto =https`), to the one host each vendor is listed with, with a time limit.
- **A request body is a JSON object of plain strings**, given whole (`--json`), never read from a file. A
  vendor whose API wraps a request (Datadog's) is sent it in that one shape and no other,
  `{"data": {"type": ..., "attributes": {...}}}`, whose attributes may hold a `true` or `false` too.
- **A vendor that is told which organization a request is about** (LangSmith's `X-Organization-Id`) is
  sent one more header, its name fixed here and its value an id of one shape (`SCOPE`): nothing else
  can be written in a header.
- **A `GET` is only to a path the vendor's recipe reads** (`Vendor.reads`), at apply as at check, and a
  check runs only a `GET` (`read_refusal`): a check runs a plan's reads unapproved. A path whose `GET`
  answers with a key's value (Datadog's one key) is never asked at all.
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
# id once filled), and a query of plain pairs. No `..`, no space, and no `%`; for a vendor whose API wraps a request
# (Datadog's), a `%` only as `%5B` and `%5D` around a part of a query's name: `page[size]`, written as Datadog's own
# client sends it, since `curl` reads a bare `[` as a pattern.
_SEGMENT = r"(?:[A-Za-z0-9_-]+|<<[a-z][a-z0-9_]{0,31}>>)"
_PLACEHOLDER = re.compile(r"<<[a-z][a-z0-9_]{0,31}>>")
_PAIR = r"[A-Za-z0-9_]+=[A-Za-z0-9_-]+"
_WRAPPED_PAIR = r"[A-Za-z0-9_]+(?:%5B[A-Za-z0-9_]+%5D)?=[A-Za-z0-9_-]+"
_PATH = re.compile(rf"/{_SEGMENT}(?:/{_SEGMENT})*(?:\?{_PAIR}(?:&{_PAIR})*)?")
_WRAPPED_PATH = re.compile(
    rf"/{_SEGMENT}(?:/{_SEGMENT})*(?:\?{_WRAPPED_PAIR}(?:&{_WRAPPED_PAIR})*)?"
)
# A body's string: a key's name is the policy's (128 characters at most) and its generation (`__V` and 6 digits).
_PLAIN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_ .-]{0,199}")
# The one value a vendor's scope header carries: a UUID, in lower case as the vendor writes it.
SCOPE = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_SCOPE = re.compile(SCOPE)


@dataclass(frozen=True)
class Vendor:
    """A vendor's API: its one host, how its admin key is sent, and the reads a check may run.

    Attributes:
        host: The host every request goes to, over HTTPS.
        variable: The environment variable `curl` reads the admin key from.
        header: The header that carries it, with `{{variable}}` where the key goes.
        reads: Patterns of the paths a plan may `GET`, each matched in full; a check runs only these.
        creates: Patterns of the paths keylineage sends a POST to, which makes a key and is answered with it.
        deletes: Patterns of the paths keylineage sends a DELETE to, which deletes a key and gives back none.
        scope: The header that names, on every request, the organization it is about; none when empty.
        also: For a vendor that asks for a second key on every request: its variable and its header, as above.
        wrapped: Whether the vendor's API wraps a request, `{"data": {"type": ..., "attributes": {...}}}`, and so its
            body is that shape (`_plain_body`), its query may name `page%5Bsize%5D`, and a plan may pick a field
            inside the objects it lists (`plan.Step`).
        values: Patterns of the paths whose `GET` answers with a key's value: never asked, however a plan is edited.
    """

    host: str
    variable: str
    header: str
    reads: tuple[str, ...]
    creates: tuple[str, ...] = ()
    deletes: tuple[str, ...] = ()
    scope: str = ""
    also: tuple[tuple[str, str], ...] = ()
    wrapped: bool = False
    values: tuple[str, ...] = ()

    @property
    def keys(self) -> tuple[tuple[str, str], ...]:
        """Each variable an admin key is read from, and the header that sends it.

        Returns:
            The pairs, in the order they are sent: `variable` and `header` first, then `also`.
        """
        return ((self.variable, self.header), *self.also)


def _langsmith(host: str) -> Vendor:
    """LangSmith's API in one region: each region is its own host, and a plan names one."""
    return Vendor(
        host=host,
        variable="LANGSMITH_ADMIN_KEY",
        header="X-API-Key: {{LANGSMITH_ADMIN_KEY}}",
        reads=(r"/api/v1/platform/orgs/current/info", r"/api/v1/orgs/current/service-keys"),
        creates=(r"/api/v1/orgs/current/service-keys",),
        deletes=(r"/api/v1/orgs/current/service-keys/[A-Za-z0-9_-]+",),
        scope="X-Organization-Id",
    )


def _datadog(site: str) -> Vendor:
    """Datadog's API on one site: each site is its own host, `api.` and the site, and a plan names one.

    Every request sends an API key and an application key (Datadog's `apiKeyAuth` and `appKeyAuth`). The application
    key holds the permissions; the API key may be any of the organization's, but not the one being rotated, which
    retire deletes. The listing is read a page of 100 at a time, by name, and its second page (of 99 or 100) is read to
    prove the first holds every key. The `GET` of one key answers with its value (`FullAPIKey`).
    """
    return Vendor(
        host=f"api.{site}",
        variable="DATADOG_ADMIN_API_KEY",
        header="DD-API-KEY: {{DATADOG_ADMIN_API_KEY}}",
        reads=(
            r"/api/v2/api_keys\?page%5Bsize%5D=100&sort=name",
            r"/api/v2/api_keys\?page%5Bnumber%5D=1&page%5Bsize%5D=(?:99|100)&sort=name",
        ),
        creates=(r"/api/v2/api_keys",),
        deletes=(r"/api/v2/api_keys/[A-Za-z0-9_-]+",),
        also=(("DATADOG_ADMIN_APP_KEY", "DD-APPLICATION-KEY: {{DATADOG_ADMIN_APP_KEY}}"),),
        wrapped=True,
        values=(r"/api/v2/api_keys/[^/?]+(?:\?.*)?",),
    )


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
        creates=(
            r"/v1/organization/projects/[A-Za-z0-9_-]+/service_accounts/[A-Za-z0-9_-]+/api_keys",
        ),
        deletes=(r"/v1/organization/projects/[A-Za-z0-9_-]+/api_keys/[A-Za-z0-9_-]+",),
    ),
    # LangSmith's regions, as its documentation lists their API hosts (`langsmith.py`).
    "langsmith-us": _langsmith("api.smith.langchain.com"),
    "langsmith-eu": _langsmith("eu.api.smith.langchain.com"),
    "langsmith-apac": _langsmith("apac.api.smith.langchain.com"),
    "langsmith-aws-us": _langsmith("aws.api.smith.langchain.com"),
    "langsmith-azure-us": _langsmith("azure.api.smith.langchain.com"),
    # Datadog's sites, as its documentation lists them (`datadog.py`).
    "datadog-us1": _datadog("datadoghq.com"),
    "datadog-us3": _datadog("us3.datadoghq.com"),
    "datadog-us5": _datadog("us5.datadoghq.com"),
    "datadog-eu1": _datadog("datadoghq.eu"),
    "datadog-ap1": _datadog("ap1.datadoghq.com"),
    "datadog-ap2": _datadog("ap2.datadoghq.com"),
    "datadog-uk1": _datadog("uk1.datadoghq.com"),
    "datadog-us1-fed": _datadog("ddog-gov.com"),
    "datadog-us2-fed": _datadog("us2.ddog-gov.com"),
}
_BY_HOST = {f"https://{vendor.host}": name for name, vendor in VENDORS.items()}
# The variables that hold a vendor's admin key: only the `curl` command that names one is given it.
ADMIN_KEYS = frozenset(variable for vendor in VENDORS.values() for variable, _ in vendor.keys)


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


def _flat(body: object, flags: bool) -> bool:
    """Whether a body is a JSON object of plain names, each holding a plain string, or a boolean where `flags`."""
    return isinstance(body, dict) and all(
        isinstance(key, str)
        and _PLAIN.fullmatch(key)
        and (
            (isinstance(value, str) and _PLAIN.fullmatch(value))
            or (flags and isinstance(value, bool))
        )
        for key, value in body.items()
    )


def _plain_body(body: object, wrapped: bool) -> bool:
    """Whether a body is one keylineage writes for a vendor: a JSON object of plain names, each holding a plain string.

    For a vendor whose API wraps a request (`Vendor.wrapped`), exactly that wrapping and nothing beside it:
    `{"data": {"type": TYPE, "attributes": ATTRIBUTES}}`, whose attributes may hold a boolean too. A name a find looks
    for is then at one place, `data.attributes` (`plan._gives`).
    """
    if not wrapped:
        return _flat(body, False)
    data = body.get("data") if isinstance(body, dict) and set(body) == {"data"} else None
    return (
        isinstance(data, dict)
        and set(data) == {"type", "attributes"}
        and isinstance(data["type"], str)
        and bool(_PLAIN.fullmatch(data["type"]))
        and _flat(data["attributes"], True)
    )


def wrapped(command: tuple[str, ...]) -> bool:
    """Whether a command is a `curl` to a vendor whose API wraps what it takes and lists (`Vendor.wrapped`).

    Args:
        command: A command from a plan.

    Returns:
        True when the command's program is `curl` and its URL is that vendor's.
    """
    return command[:1] == (PROGRAM,) and any(
        command[-1].startswith(f"https://{vendor.host}/")
        for vendor in VENDORS.values()
        if vendor.wrapped
    )


def request(
    vendor: str, method: str, path: str, body: Mapping[str, object] | None = None, scope: str = ""
) -> tuple[str, ...]:
    """The `curl` command for one request to a vendor's API.

    Args:
        vendor: The vendor, as `VENDORS` names it.
        method: `GET`, `POST` or `DELETE`.
        path: The path and any query, from `/`.
        body: For a `POST`: a JSON object of plain strings, or of booleans and objects as `_plain_body` takes.
        scope: For a vendor with a scope header, and only for one: the id it names, a UUID.

    Returns:
        The command, as a tuple.
    """
    found = VENDORS[vendor]
    if method not in METHODS or not (_WRAPPED_PATH if found.wrapped else _PATH).fullmatch(path):
        raise ValueError(f"not a request keylineage writes: {bounded(method)} {bounded(path)}")
    if method == "GET" and any(re.fullmatch(pattern, path) for pattern in found.values):
        raise ValueError(
            f"a GET of {bounded(path)} answers with a key's value: keylineage never asks for one"
        )
    if (body is not None) != (method == "POST") or (
        body is not None and not _plain_body(body, found.wrapped)
    ):
        raise ValueError("a POST, and only a POST, has a body of plain strings")
    if bool(found.scope) != bool(scope) or (scope and not _SCOPE.fullmatch(scope)):
        raise ValueError(
            f"a request to {found.host} names {found.scope or 'no organization'}"
            + (", a UUID" if found.scope else "")
        )
    sent = ("--json", json.dumps(body, separators=(",", ":"))) if body is not None else ()
    named = ("--header", f"{found.scope}: {scope}") if scope else ()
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
        *(
            word
            for variable, header in found.keys
            for word in ("--variable", f"%{variable}", "--expand-header", header)
        ),
        *named,
        "--request",
        method,
        *sent,
        f"https://{found.host}{path}",
    )


def _parsed(
    command: tuple[str, ...],
) -> tuple[str, str, str, dict[str, object] | None, str] | None:
    """The vendor, method, path, body and scope a command names, read loosely: `refusal` then rebuilds it exactly."""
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
    body: dict[str, object] | None = None
    if "--json" in words[:-2]:
        try:
            loaded = json.loads(words[words.index("--json") + 1])
        except ValueError:
            return None
        # Read as any vendor's body may be: `request`, rebuilding the command, refuses one this vendor's may not be.
        if not (_plain_body(loaded, False) or _plain_body(loaded, True)):
            return None
        body = loaded
    scope = (
        words[words.index("--header") + 1].partition(": ")[2] if "--header" in words[:-2] else ""
    )
    path = words[-1].removeprefix(f"https://{VENDORS[vendor].host}")
    return vendor, method, path, body, scope


def _checked(
    command: tuple[str, ...],
) -> tuple[str, tuple[str, str, str, dict[str, object] | None, str] | None]:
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
    vendor, method, path, _, _ = found
    # A value a run fills in is a plain id (`run._filled`): read as one here, it is checked again once filled.
    if method == "GET" and not any(
        re.fullmatch(pattern, _PLACEHOLDER.sub("x", path)) for pattern in VENDORS[vendor].reads
    ):
        return f"{bounded(path)} is not a path keylineage reads from {VENDORS[vendor].host}", None
    return "", found


def refusal(command: tuple[str, ...]) -> str:
    """Why a `curl` command is not one keylineage writes; empty when it is exactly that.

    Args:
        command: A command from a plan.

    Returns:
        Why it is refused, or an empty string.
    """
    return _checked(command)[0]


def posts(command: tuple[str, ...]) -> bool:
    """Whether a command is a `curl` that sends a POST. Every POST keylineage writes makes a key, and is answered with it.

    Args:
        command: A command from a plan.

    Returns:
        Whether the command is `curl` with `POST` among its words.
    """
    return command[:1] == (PROGRAM,) and "POST" in command[1:]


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
    method = found[1]
    if method != "GET":
        return f"a {method} changes what the vendor holds: a check sends only a GET"
    return ""


def _sent(command: tuple[str, ...], methods: tuple[str, ...]) -> str:
    """Why a `curl` command is not one keylineage writes, sending one of `methods` to a path it sends that to."""
    why, found = _checked(command)
    if found is None:
        return why
    vendor, method, path, _, _ = found
    if method not in methods:
        return (
            "a POST makes a key, and is answered with it"
            if method == "POST"
            else f"a {method} is not sent here"
        )
    # A GET's path is held to the vendor's reads already (`_checked`).
    paths = {"POST": VENDORS[vendor].creates, "DELETE": VENDORS[vendor].deletes}.get(
        method, (".*",)
    )
    if not any(re.fullmatch(pattern, _PLACEHOLDER.sub("x", path)) for pattern in paths):
        return f"{bounded(path)} is not a path keylineage sends a {method} to on {VENDORS[vendor].host}"
    return ""


def quiet_refusal(command: tuple[str, ...]) -> str:
    """Why a `curl` command is not one that prints no value: a GET of a path keylineage reads, or a DELETE of a key.

    A POST makes a key and is answered with it; a GET of another path may be answered with what is not shown.

    Args:
        command: A command from a plan.

    Returns:
        Why it is refused, or an empty string.
    """
    return _sent(command, ("GET", "DELETE"))


def make_refusal(command: tuple[str, ...]) -> str:
    """Why a `curl` command is not one keylineage sends to make a key: a POST to a path that makes one.

    Args:
        command: A command from a plan.

    Returns:
        Why it is refused, or an empty string.
    """
    return _sent(command, ("POST",))
