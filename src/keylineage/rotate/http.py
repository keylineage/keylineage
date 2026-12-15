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

import configparser
import json
import os
import pwd
import re
import shlex
import stat
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass

from ..model import bounded
from ..workdir import unsteered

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
# The variables `gh` takes a token from: github.com's (and its tenancies'), then every other host's. No other program a
# plan runs is given any, and `gh` is given the enterprise ones only for a host the settings list (`run._environment`).
GITHUB_TOKENS = frozenset(
    {"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"}
)
ENTERPRISE_TOKENS = frozenset({"GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"})
# What moves where the aws tool sends a request, or whom it trusts: an endpoint, a CA, or a folder of its own data,
# whose endpoint rule sets may name any host (`AWS_DATA_PATH`).
AWS_PLACES = re.compile(r"AWS_ENDPOINT_URL(?:_[A-Z0-9_]+)?|AWS_CA_BUNDLE|AWS_DATA_PATH")
# The CA the aws tool is given in this shell. A command that sends or reads a value is not given it; a metadata probe
# is (`aws_environment`).
AWS_CA = "AWS_CA_BUNDLE"
# The variables that name an endpoint for the aws tool: set, keylineage's aws commands are refused (`aws_place_refusal`).
ENDPOINT_SET = re.compile(r"AWS_ENDPOINT_URL(?:_[A-Z0-9_]+)?")
# The aws tool's command for a service, and the service's id in `AWS_ENDPOINT_URL_<ID>` (the SDKs' service-specific
# endpoints): only the variables of the services keylineage's aws commands call refuse them (the regression re-check of
# #24, R1), so an `AWS_ENDPOINT_URL_S3` left in the shell refuses no plan. A command not here is refused by any.
AWS_SERVICE_IDS = {
    "cloudtrail": "CLOUDTRAIL",
    "ec2": "EC2",
    "iam": "IAM",
    "secretsmanager": "SECRETS_MANAGER",
    "ssm": "SSM",
    "sts": "STS",
}
# The services the tool may call to find a profile's credentials (a role's, or a login's): called wherever a profile is
# used, whatever the commands call (the security re-check of #24, 4).
CREDENTIAL_SERVICES = frozenset({"STS", "SSO", "SSO_OIDC", "SIGNIN"})
# The aws tool's own options (`awscli/data/cli.json`), taken anywhere on its command line, and abbreviated too (argparse):
# a plan's aws command may give only those that do not say where it goes or whom it trusts (the security re-check of
# #24, 1). `--endpoint-url`, `--ca-bundle` and `--no-verify-ssl` would send a value elsewhere, `--debug` print it.
AWS_GLOBAL_OPTIONS = frozenset(
    {
        "ca-bundle", "cli-auto-prompt", "cli-binary-format", "cli-connect-timeout", "cli-error-format",
        "cli-read-timeout", "color", "debug", "endpoint-url", "help", "no-cli-auto-prompt", "no-cli-pager",
        "no-paginate", "no-sign-request", "no-verify-ssl", "output", "profile", "query", "region", "version",
    }
)  # fmt: skip
AWS_OPTIONS_GIVEN = frozenset({"profile", "region", "output", "query"})
# What a question of the aws tool's settings is given: it asks no instance metadata service (IMDS) for a region, which
# behind a proxy fails and elsewhere waits out its time (the logic re-check of #24, 1).
QUESTION_ENVIRONMENT = {"AWS_EC2_METADATA_DISABLED": "true"}
# The most of `~/.aws/cli/alias` read. The tool reads the whole file, so a longer one is refused, never cut: an alias
# past the cut would go unseen and run (the security re-check of #24, d1).
ALIAS_BYTES = 1 << 20
# What a profile may say that sends the aws tool elsewhere than AWS's own endpoint, each asked with `configure get`:
# an endpoint, a `services` section of an endpoint for each service, or a data path, whose endpoint rule sets may
# name any host. The tool is told to ignore the first two (`aws_environment`), so a profile that names one is one
# whose user means a stand-in, not AWS (the re-checks of #24).
AWS_ENDPOINT_SETTINGS = (
    ("endpoint_url", "an endpoint"),
    ("services", "a services section of endpoints"),
    ("data_path", "a data path, whose endpoint rule sets may name any host"),
)
# A CA bundle the profile names, which the tool trusts in place of its own CAs: the holder of that CA (a proxy that
# intercepts TLS) can read what is sent and answered. Refused where a value is sent or read (the security re-check of
# #24, 4a67515, 5). A metadata probe sends and reads no value, and SigV4 never sends the secret key, so it goes on under
# one: behind a corporate proxy the aws tool has no other way to trust its CA.
AWS_CA_SETTING = ("ca_bundle", "a CA bundle, which the tool trusts in place of its own CAs")
AWS_PLACE_SETTINGS = (*AWS_ENDPOINT_SETTINGS, AWS_CA_SETTING)
# Asks a profile's setting: its exit code (None when it did not end), what it printed, and what went wrong.
Asker = Callable[[str, str], tuple[int | None, str, str]]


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
        lags: Whether the vendor's listing may not show a key just made: a plan's find of that key by its name may then
            be asked again (`plan.Plan`). Datadog says a change takes a few seconds to reach all of it; OpenAI, that a
            listing filtered by status may take time to show one, and nothing of the unfiltered listing a plan reads.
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
    lags: bool = False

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
        lags=True,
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
        lags=True,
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
        The environment without the variables in `ADMIN_KEYS` and `KEY_LOG`, nor those that make a program run other
        code, or read a Databricks bundle, first (`workdir.unsteered`).
    """
    return unsteered(
        {
            name: value
            for name, value in environ.items()
            if name not in ADMIN_KEYS and name != KEY_LOG
        }
    )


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


def _asks(command: tuple[str, ...]) -> Vendor | None:
    """The vendor a `curl` command asks, by its URL's host; None for any other command."""
    if command[:1] != (PROGRAM,):
        return None
    return next(
        (
            vendor
            for vendor in VENDORS.values()
            if command[-1].startswith(f"https://{vendor.host}/")
        ),
        None,
    )


def wrapped(command: tuple[str, ...]) -> bool:
    """Whether a command is a `curl` to a vendor whose API wraps what it takes and lists (`Vendor.wrapped`).

    Args:
        command: A command from a plan.

    Returns:
        True when the command's program is `curl` and its URL is that vendor's.
    """
    vendor = _asks(command)
    return vendor is not None and vendor.wrapped


def lags(command: tuple[str, ...]) -> bool:
    """Whether a command is a `curl` to a vendor whose listing may not show a key just made (`Vendor.lags`).

    Args:
        command: A command from a plan.

    Returns:
        True when the command's program is `curl` and its URL is that vendor's.
    """
    vendor = _asks(command)
    return vendor is not None and vendor.lags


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


def aws_environment(environ: Mapping[str, str], values: bool = True) -> dict[str, str]:
    """The environment an `aws` command is run in: its endpoint is AWS's, and its CA too, whatever this shell sets.

    Args:
        environ: The environment it would otherwise be given.
        values: Whether the command may send or read a value. A metadata probe's may not, and keeps `AWS_CA_BUNDLE`
            (`AWS_CA_SETTING`).

    Returns:
        That environment, without the variables that move an endpoint (or a CA, where `values`), and with configured
        endpoints ignored.
    """
    kept = {
        name: value
        for name, value in environ.items()
        if not AWS_PLACES.fullmatch(name) or (not values and name == AWS_CA)
    }
    # Whatever a profile says, the tool keeps no history of what it sends and is answered: a value read or written
    # would be in it (`history_kept` asks too, and says so, for a profile that keeps one).
    return {
        **kept,
        "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
        "AWS_CLI_HISTORY_FILE": os.devnull,
    }


def aws_setting(profile: str = "", setting: str = "cli_history") -> tuple[str, ...]:
    """The command that prints a profile's setting: no secret, and nothing sent.

    Args:
        profile: The profile asked; the one the environment selects when empty.
        setting: The setting asked: `cli_history`, or one of `AWS_PLACE_SETTINGS`.

    Returns:
        The command, for the `aws` tool.
    """
    return ("aws", *(("--profile", profile) if profile else ()), "configure", "get", setting)


def unset(code: int | None, said: str) -> bool:
    """Whether `configure get` says a setting is not set: it prints nothing and ends with 0 or 1, whatever its stderr.

    A tool that warns on every command (a Python deprecation) still says a setting is not set (the logic re-check of
    #24, 2).

    Args:
        code: Its exit code; None when it did not end.
        said: What it printed.

    Returns:
        Whether the setting is not set.
    """
    return code in (0, 1) and not said


def aws_services(commands: Iterable[Sequence[str]]) -> frozenset[str] | None:
    """The ids of the services some aws commands call (`AWS_SERVICE_IDS`); None when one calls a service not there.

    Args:
        commands: Commands; those that are not `aws` are passed over, and so is `aws configure`, which calls none.

    Returns:
        The services' ids, or None.
    """
    called: set[str] = set()
    for command in commands:
        if tuple(command[:1]) != ("aws",):
            continue
        words = list(command[1:])
        while words and words[0].startswith("-"):
            # An option before the service, with its value unless it is given as `--option=value`.
            del words[: 1 if "=" in words[0] else 2]
        service = words[0] if words else ""
        if service == "configure":
            continue
        if service not in AWS_SERVICE_IDS:
            return None
        called.add(AWS_SERVICE_IDS[service])
    return frozenset(called)


def aws_option_refusal(command: Sequence[str]) -> str:
    """Why an aws command may not run: it gives one of the tool's own options but those that say no place.

    Args:
        command: A command; one that is not `aws` is never refused.

    Returns:
        Why, or an empty string.
    """
    if tuple(command[:1]) != ("aws",):
        return ""
    for word in command[1:]:
        name = word[2:].split("=", 1)[0] if word.startswith("--") else ""
        if not name or name in AWS_OPTIONS_GIVEN:
            continue
        # Given whole only: `--prof` is the tool's `--profile`, which a check of the profile would not see.
        taken = sorted(option for option in AWS_GLOBAL_OPTIONS if option.startswith(name))
        if not taken:
            continue
        # Said as the tool takes it: whole, a prefix of one option, or one of several, which argparse refuses as
        # ambiguous (the contract re-check of #24, d3).
        if name in taken:
            gives = f"gives the tool's own --{name}"
        elif len(taken) == 1:
            gives = f"gives --{bounded(name)}, which the tool takes as its own --{taken[0]}"
        else:
            gives = f"gives --{bounded(name)}, which begins the tool's own " + ", ".join(
                f"--{o}" for o in taken
            )
        return (
            f"its aws command {gives}: a plan's aws command gives the tool only --profile, --region, --output and "
            "--query, so that it goes to AWS's own endpoint and trusts its own CAs"
        )
    return ""


def is_question(command: Sequence[str]) -> bool:
    """Whether a command is a question of the aws tool's settings (`aws_setting`), which asks no service.

    Args:
        command: A command.

    Returns:
        Whether it is `aws [--profile P] configure get SETTING`.
    """
    return tuple(command[:1]) == ("aws",) and tuple(command[-3:-1]) == ("configure", "get")


def asked_environment(command: Sequence[str], environ: Mapping[str, str]) -> dict[str, str]:
    """The environment a command is run in: a question of the tool's settings asks no instance metadata service.

    Args:
        command: The command.
        environ: The environment it would otherwise be given.

    Returns:
        That environment, with `QUESTION_ENVIRONMENT` for a question (`is_question`).
    """
    return {**environ, **QUESTION_ENVIRONMENT} if is_question(command) else dict(environ)


def _aws_home(environ: Mapping[str, str]) -> str:
    """The folder the aws tool takes as `~`: `$HOME` as it is, else the password database's (`os.path.expanduser`)."""
    if "HOME" in environ:
        return environ["HOME"].rstrip("/")
    try:
        return pwd.getpwuid(os.getuid()).pw_dir.rstrip("/")
    except KeyError:  # no entry for this user: no folder, and nothing there
        return ""


def _regular_text(path: str) -> str:
    """A file's text, read only when it is a regular file (a FIFO would hold the read open) of `ALIAS_BYTES` at most."""
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise OSError(f"not a regular file: {path}")
    with os.fdopen(descriptor, "rb") as opened:
        data = opened.read(ALIAS_BYTES + 1)
    if len(data) > ALIAS_BYTES:
        raise OSError("longer than 1 MiB")
    return data.decode("utf-8")


def aws_files_refusal(services: Collection[str] | None, environ: Mapping[str, str]) -> str:
    """Why no aws command is run: the user's alias file or models change what the commands called do, or say nothing.

    `~/.aws/cli/alias` may name an alias for a service keylineage calls (a top-level one, or a `[command SERVICE]`
    section), which the tool runs in place of the command; `~/.aws/models` may hold a model whose endpoint rules
    name any host (the security re-check of #24, 2 and 3). Both are `~`'s, whatever `AWS_CONFIG_FILE` says.

    Args:
        services: The ids of the services called (`aws_services`); None for any.
        environ: The environment the tool runs in.

    Returns:
        Why, or an empty string.
    """
    home = _aws_home(environ)
    words = {"configure"} | {
        word for word, id_ in AWS_SERVICE_IDS.items() if services is None or id_ in services
    }
    alias = f"{home}/.aws/cli/alias"
    if os.path.lexists(alias):
        parsed = configparser.RawConfigParser(strict=False)
        try:
            parsed.read_string(_regular_text(alias))
        except (OSError, UnicodeDecodeError, configparser.Error) as err:
            return f"{alias} could not be read as a regular file of aliases the way the aws tool reads it ({bounded(str(err).splitlines()[0])}): it may name an alias for a command keylineage runs: move it aside to act on AWS"
        named = [
            f"[toplevel] {word}"
            for word in (parsed.options("toplevel") if parsed.has_section("toplevel") else [])
            if services is None or word in words
        ] + [
            f"[{section}]"
            for section in parsed.sections()
            if section.split()[:1] == ["command"]
            and (services is None or section.split()[1:2] in ([word] for word in words))
        ]
        if named:
            return (
                f"{alias} names an alias the aws tool would run in place of a command keylineage runs ({bounded(named[0])}): "
                "move the file aside to act on AWS"
            )
    # Any model there, a service's or one at its root (`partitions.json`, whose DNS suffix moves every service), may
    # name any host: the folder is refused whole (the security re-check of #24, 4a67515).
    models = f"{home}/.aws/models"
    if os.path.lexists(models):
        return f"{models} is there: the aws tool reads models from it, whose endpoint rules may name any host: move it aside to act on AWS"
    return ""


def aws_place_refusal(
    profiles: Sequence[str],
    ask: Asker,
    environ: Mapping[str, str],
    services: Collection[str] | None = None,
    values: bool = True,
) -> str:
    """Why keylineage runs no aws command here: this shell, or a profile, sends the tool elsewhere than AWS; empty when not.

    Every `aws` command keylineage runs goes to AWS's own endpoint (`aws_environment`). Where an endpoint is named, as for
    LocalStack or moto, that is not where its user means a plan to act, nor a read to read: it is refused, not run
    against AWS unawares. Asked before the first aws command of a plan, a check, `copies verify`, `copies find
    --read-values`, and the `aws-secrets` and `aws-secret-reads` probes.

    Args:
        profiles: The profiles the aws commands run under; empty for the one the environment selects.
        ask: Asks a profile's setting (`verify.ask_aws`).
        environ: The shell's environment.
        services: The ids of the services the aws commands call (`aws_services`): only `AWS_ENDPOINT_URL` and their
            own variables refuse them. None: any `AWS_ENDPOINT_URL_<ID>` does. A `services` section of the profile
            is refused whatever services it names: which it names is not asked.
        values: Whether the aws commands send or read a value. Where not (a metadata probe), a profile's CA bundle
            is not asked, and refuses nothing (`AWS_CA_SETTING`).

    Returns:
        Why no aws command is run, or an empty string.
    """
    if services is not None:
        services = {*services, *CREDENTIAL_SERVICES}
    own = None if services is None else {f"AWS_ENDPOINT_URL_{service}" for service in services}
    named = sorted(
        name
        for name, value in environ.items()
        if value
        and ENDPOINT_SET.fullmatch(name)
        and (own is None or name == "AWS_ENDPOINT_URL" or name in own)
    )
    if named:
        return (
            f"{named[0]} is set: keylineage's aws commands go only to AWS's own endpoint, never to one this shell "
            "names (a stand-in such as LocalStack is not asked); unset it to act on AWS"
        )
    files = aws_files_refusal(services, environ)
    if files:
        return files
    for profile in profiles:
        which = f"the aws profile {profile}" if profile else "the aws profile this shell selects"
        for setting, what in AWS_PLACE_SETTINGS if values else AWS_ENDPOINT_SETTINGS:
            code, said, detail = ask(profile, setting)
            if code == 0 and said:
                return (
                    f"{which} names {what} ({setting}): keylineage's aws commands go only to AWS's own endpoint; "
                    "use a profile that names none to act on AWS"
                )
            if not unset(code, said):
                asked = shlex.join(aws_setting(profile, setting))
                return f"whether {which} names {what} could not be asked ({asked}): {detail}"
    return ""
