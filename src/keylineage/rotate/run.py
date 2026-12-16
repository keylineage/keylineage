"""Running a plan: one step at a time, stopping at the first that fails.

This is the only place a rotation starts a program. A step that carries a secret is two programs
joined by a pipe: the first one's output is the second one's input, the operating system moves
the bytes, and this process holds neither end open. Everything either program prints about that
step is discarded, because a tool's error text can quote what it was given.
"""

from __future__ import annotations

import dataclasses
import fcntl
import json
import mmap
import os
import re
import shlex
import subprocess
import sys
import tempfile
import termios
import time
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import IO

from .. import entra, settings, workdir
from ..model import _NOT_SHOWN, bounded, open_regular, scrubbed
from ..progress import QUIET, Progress
from ..vault_probe import asked as vault_asked
from ..verify import (
    _TRACES,
    ACCOUNT,
    HISTORY_ENABLED,
    PROFILE,
    Options,
    account_command,
    ask_aws,
    aws_environment,
    history_command,
)
from . import argv, gcp_iam, http, kubectl
from . import stores as store_module
from .http import Asker, aws_place_refusal, aws_services, unset
from .plan import (
    FLAGS,
    KEY_QUERIES,
    TOOLS,
    VAULT_METADATA,
    Plan,
    PlanError,
    Step,
    capturable,
    choose,
    fill,
    follows_a_file,
    named,
    placeholders,
    prints_no_value,
    scoped_aws,
)
from .stores import (
    SM_KEY_QUERY,
    SM_NAME_FILTER,
    SM_PUT,
    SM_VERSION_QUERY,
    SSM_FILTER,
    SSM_KEY,
    sm_query,
    sm_versions,
    ssm_query,
)

STEP_TIMEOUT_SECONDS = 120
MAX_OUTPUT_BYTES = 64 * 1024
# How long a read that waits (`Step.waits`) rests before it is run again.
WAIT_SECONDS = 5.0
# The apply logs read for a plan that runs after another: at most this many, each at most this large.
MAX_LOGS = 256
MAX_LOG_BYTES = 16 * 1024 * 1024
# A plan beside a log is read to learn its hash and steps: one larger is not a plan keylineage wrote.
MAX_PLAN_BYTES = 1024 * 1024
# What `curl`, making a value, may say of its own failure: its error line, holding no URL and never the value (its
# output goes down the pipe). An HTTP status is shown as the host's answer; a failed connect (7) or a timeout (28) as
# its code and fixed words, since curl's own line names the host and port; any other line only when it is plain words.
_CURL_STATUS = re.compile(r"curl: \(\d{1,3}\) The requested URL returned error: (\d{3})")
_CURL_FIXED = (
    (
        re.compile(
            r"curl: \(7\) Failed to connect to [A-Za-z0-9.:\[\]-]{1,255} port \d{1,5}"
            r"(?: after \d{1,10} ms)?: [A-Za-z ,'.]{1,100}"
        ),
        "curl: (7) could not connect",
    ),
    (
        re.compile(
            r"curl: \(28\) (?:(?:Operation|Connection|Resolving|SSL connection) timed out after \d{1,10} milliseconds"
            r"(?: with -?\d{1,20}(?: out of -?\d{1,20})? bytes received)?"
            r"|Failed to connect to [A-Za-z0-9.:\[\]-]{1,255} port \d{1,5}(?: after \d{1,10} ms)?: [A-Za-z ,'.]{1,100})"
        ),
        "curl: (28) timed out",
    ),
)
_CURL_PLAIN = re.compile(r"curl: \(\d{1,3}\) [A-Za-z ,.:'-]{1,100}")
# GitHub's answer as gh gives it in its first line of complaint (`HTTP 422: …`, or `… (HTTP 422)`). Only a 4xx is
# taken as GitHub having answered the write: gh exits 1 on a refused proxy, a connection reset after its PUT, or a
# 5xx from GitHub's edge too, where the write may have landed (the logic re-check of #25, d2).
_GH_ANSWERED = re.compile(r"(?<![\w.])HTTP (4\d\d)\b")

# What `curl` is not given (`http.py`): a config file's place, a file to write TLS session keys to, and a CA that a
# machine-in-the-middle could hold. Each changes what the request does, or who can read it, in a way the plan's
# command does not show. curl then checks the vendor's certificate against its default CA store only: a proxy that
# intercepts TLS with a CA given through one of these is refused, one whose CA is in that store is not, and a proxy
# named in HTTPS_PROXY is still used (docs/configuration.md).
# What `execute` asks a profile's settings with, when set: the tests set a stand-in, as no test runs the real `aws`.
# Unset, it is `ask_setting`.
ASK: Asker | None = None
CURL_UNSET = ("CURL_HOME", "SSLKEYLOGFILE", "CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR")
# What `gh` is not given, for the same reason: a CA that a machine-in-the-middle could hold, which Go takes from these
# on Linux. gh seals a secret with the public key the host gives it, so who answers for the host can read the secret.
# A proxy named in HTTPS_PROXY is still used (docs/configuration.md). Nor a host or repository of the shell's, which
# gh takes where a command names none (the logic re-check of #20): every gh command a plan runs names both.
GH_UNSET = ("SSL_CERT_FILE", "SSL_CERT_DIR", "GH_HOST", "GH_REPO")
AZ_UNSET = (
    "AZURE_CLI_DISABLE_CONNECTION_VERIFICATION",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "AZURE_HTTP_LOGGING_ENABLE",
)
# The GitHub hosts this run's settings list, read once, before any step, by `github_refusal`: `_environment` gives gh
# the enterprise tokens only for one of them, and reads the settings no more.
LISTED: set[str] = set()
# What a value filled into a step that changes something, or into `curl`, may be: a plain id, never `.`, `/`, `@` or `:`,
# which can change where a command acts (`_filled`).
_PLAIN_FILLED = re.compile(r"[A-Za-z0-9_-]{1,200}")
# What a value an earlier step took may be instead, by the `matches` of the read that took it: a closed table, so every
# other such value must be a plain id. A parameter's KMS key is an alias or an ARN, with `/` and `:` (`alias/aws/ssm`,
# `arn:aws:kms:...:key/...`), and is filled into `put-parameter --key-id`: never an option, a file or a URL
# (`stores.SSM_KEY`, which the read that takes it `matches`).
FILLED_SHAPES: dict[str, re.Pattern[str]] = {SSM_KEY: re.compile(SSM_KEY)}
# The options that name where a step acts (a tool's profile, region, subscription, vault, project or account): no recipe
# fills them, since they are written into the plan when it is made, so a value an earlier step took may not either.
_WHERE = ("--profile", "--region", "--subscription", "--vault-name", "--project", "--account")

# What a check runs unapproved. A plan read back is a file like any other, and that a step is a "read"
# is only what the file says: so a check runs a read step only when it is one keylineage writes. Each is
# named by its tool's words, and may carry only the options keylineage gives it, each as `--option value`.
READS: dict[str, set[tuple[str, ...]]] = {
    "aws": {
        ("sts", "get-caller-identity"),
        ("iam", "list-access-keys"),
        ("iam", "get-access-key-last-used"),
        ("secretsmanager", "describe-secret"),
        ("secretsmanager", "list-secrets"),
        ("secretsmanager", "list-secret-version-ids"),
        ("ssm", "describe-parameters"),
    },
    "az": {
        ("account", "show"),
        ("cloud", "show"),
        ("ad", "app", "show"),
        ("ad", "sp", "show"),
        ("ad", "app", "credential", "list"),
        ("keyvault", "secret", "list"),
        ("storage", "account", "keys", "list"),
        ("cognitiveservices", "account", "keys", "list"),
    },
    "databricks": {("current-user", "me"), ("tokens", "list"), ("auth", "profiles")},
    # Admin API reads: none prints a key's value, and none makes a key for the tool's own use (`pinecone.py`;
    # `project describe` was run against a live project, 2026-12-03, and its keys were the same after).
    "pc": {
        ("auth", "whoami"),
        ("api-key", "describe"),
        ("api-key", "list"),
        ("project", "describe"),
    },
}
# Options a read is given with no value (`databricks auth profiles --skip-validate`): the audit of 2026-11-29, R1.
READ_FLAGS = {"databricks": {"--skip-validate"}, "pc": {"--json"}}
READ_OPTIONS = {
    "aws": {
        "--profile",
        "--region",
        "--query",
        "--output",
        "--user-name",
        "--access-key-id",
        "--secret-id",
        "--parameter-filters",
        "--filters",
    },
    "az": {
        "--query",
        "--output",
        "--subscription",
        "--vault-name",
        "--resource-group",
        "--account-name",
        "--name",
        "--id",
    },
    "databricks": {"--output", "--profile"},
    "pc": {"--id"},
}
LEADING = {"aws": {"--profile", "--region"}}  # options written before the tool's words
_ID = r"'[A-Za-z0-9-]{1,128}'"
# Every query a recipe or a cleanup gives a read, as a shape (the audit of 2026-11-29, S7): a query that would print
# a description, a tag or a policy is none of these.
QUERIES = re.compile(
    r"Account|Arn|Name|tenantId|name|appId|AccessKeyLastUsed\.LastUsedDate"
    rf"|AccessKeyMetadata\[\?AccessKeyId(?:!=|==){_ID}\]\.(?:AccessKeyId|Status) \| \[0\]"
    r"|join\(',', (?:sort\()?AccessKeyMetadata\[\]\.AccessKeyId\)?\)"
    rf"|\[\?displayName=={_ID}(?: \|\| displayName=={_ID})?\]\.keyId \| \[0\]"
    rf"|\[\?displayName=={_ID}\]\.keyId"
    rf"|length\(\[\?displayName=={_ID}(?: \|\| displayName=={_ID})?\]\)"
    rf"|length\(\[\?keyId=={_ID}(?: \|\| keyId=={_ID})*\]\)"
    r"|join\(' in ', \[user\.name, name\]\)|join\(',', sort\(\[\]\.keyName\)\)|length\(@\)"
    rf"|\[\?name=={_ID}\]\.name \| \[0\]"
    rf"|{re.escape(SM_KEY_QUERY)}"
    rf"|{re.escape(SM_VERSION_QUERY)}"
)
# Any other value a read is given: a name, an id, an ARN, a region. Never a URL or a file, which the aws tool would follow
# and send (the audit of 2026-11-29, S1): `file://`, `fileb://`, `http://`, `https://`.
PLAIN_VALUE = re.compile(r"(?!.*://)(?!fileb?:)[A-Za-z0-9_][A-Za-z0-9_.@:/+=,-]{0,511}")


# An AWS secret named by its ARN: the account is the ARN's, whatever account this shell's aws reaches.
_ARN = re.compile(r"arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:(?P<account>[0-9]{12}):secret:.+")
# A program whose output fills the pipe waits for a reader, and its reader starts only once it has ended.
# The bytes waiting in the pipe are counted, never read: when at least a pipe's worth waits unchanged while the
# program runs, it is stuck, and the step fails at once (the review of 2026-11-29). A pipe's worth is asked of the pipe
# where the system says (Linux's F_GETPIPE_SZ, 64 KB by default), so a slow program holding less is not stopped (the
# second audit, L8); elsewhere it is macOS's 16 KB. Linux keeps a pipe's bytes in page-sized slots, and a slot a
# short write left part-used stays so: such a pipe is full one page short of its size (64,932 bytes of 65,536 after
# a 100-byte write, Ubuntu 26.04), so within a page of its size counts as full there.
TOO_LARGE = "printed more than a pipe holds"  # what a step's detail says when its value could not be carried
# What a step's detail says when the first program of a secret step, the one that makes the value, failed: it is taken
# to have made nothing, though it ran. Or, when that program was stopped for giving no answer in time, or was curl that sent its
# request and had no full answer (its time limit, 28; a connection lost, 52, 56; a partial answer, 18; an HTTP/2
# error, 16, 92; a failed send, which may come after the request went out, 55): it may have made its value. Either
# way it is not known that it did, and the vendor may have acted with its answer lost. What follows hangs on how the
# step's undo finds what was made (`Step.by_name`), since another run of the same plan may have made a value just then:
# - by the name the plan gave it: the find runs, and reports what it finds, and the delete is not run. A value of that
#   name could be the other run's.
# - otherwise (by a time, or as "the other key"): the undo is not run, and the detail gives the command that looks.
# After a later program failed, or the first printed too much, the value was made: the undo runs (the reviews of
# PR #11).
NOTHING_MADE = "the first program failed, so it is taken to have made nothing"
# What a step's detail says when nothing of it ran: it was refused before its first program started (a value not filled
# in, a filled read not as keylineage writes it), or that program could not be started. It surely made nothing, so no
# undo step runs, not even a find by name: what that finds can only be another run's (the reviews of PRs #13 and #17).
NOTHING_RUN = "nothing was run, so nothing is undone"
MAYBE_MADE = "it may have made its value"
# What is shown and logged in place of what a step that may print a value printed (`_unshown`).
NOT_SHOWN = "(output not shown)"
# What a step's detail says when the write to a store that keeps no old value (`stores.NO_HISTORY`) gave no answer in
# time: the write may have landed, so the store may hold the new value and nothing else. The value is then not undone,
# since deleting it could leave the store holding a key that no longer works (the logic review of PR #16).
MAYBE_WRITTEN = "the store may now hold the new value"
MAYBE_STORED = f"{MAYBE_WRITTEN}, and keeps no history of it"
# aws's exit code for a request the service answered with an error: the write was answered, which no timeout is.
AWS_SERVICE_ERROR = 254
NO_ANSWER = {"curl": (16, 18, 28, 52, 55, 56, 92)}
NOT_OF_FORM = "the output is not of the expected form"
# What a find by name says when, after a step not known to have made its value, it answered and listed no value of that
# name: there is nothing to undo now, which is not a failed undo (status ok). The listing may lag, or not reach the key
# (OpenAI's lists 100), so it gives the command to look again. A find that finds a key, or could not answer (its tool
# failed, or printed what is not a list), fails: a key may be left (the reviews of PR #11).
NOTHING_TO_UNDO = "nothing to undo: no key of that name is listed now (a listing can lag)"
# A find by name that fails, after a step that made its value, is asked again until this many seconds have passed: a
# listing can lag the change it should show, and two of the name fail the find. A find by time is asked once, since
# asked again it could find a value someone else made meanwhile. AWS's find of "the other key" is asked again too
# (`Step.retry`): once this run's key is made, IAM's limit of two keys makes it the only other one.
UNDO_WAIT_SECONDS = 90.0
UNDO_POLL_SECONDS = 10.0
# A store's write cut off, or answered with an error, may still have landed: gh exits 1 on a connection lost after its
# PUT. The read after it is asked again for this long while it says unchanged, before the new key is deleted.
SETTLE_SECONDS = 30.0
UNCHANGED = "unchanged: it is still"
FULL_PIPE_BYTES = 16 * 1024
STUCK_SECONDS = 2.0
PAGE_BYTES = mmap.PAGESIZE
POLL_SECONDS = 0.1


def _unwritten(command: tuple[str, ...], here: tuple[str, str | None]) -> str:
    """Why a read step's command is not one a check may run unapproved; empty when it is."""
    tool, words = command[0], list(command[1:])
    if tool == "vault":
        # The one Vault read keylineage writes: a metadata field, on the server and namespace this shell already sends its token to.
        # `vault_refusal` has already stopped a plan where this shell's address or namespace is not plain.
        address, namespace = here
        if words[:-1] != [
            "read",
            f"-address={address}",
            f"-agent-address={address}",
            f"-namespace={namespace}",
            "-field=current_version",
            "--",
        ] or not VAULT_METADATA.fullmatch(words[-1]):
            return "it is not a read of a version number, on the Vault server and namespace this shell asks"
        return ""
    if tool == http.PROGRAM:
        return http.read_refusal(command)
    if tool == "gcloud":
        # Its options are `--option=value`, and a read names the service account as a word of its own: each read is
        # taken only in the one shape `gcp_iam.py` writes it.
        return gcp_iam.read_refusal(command)
    if tool == kubectl.PROGRAM:
        return kubectl.read_refusal(command)
    if tool == "gh":
        return store_module.github_read_refusal(command)
    if tool not in READS:
        return f"{bounded(tool)} runs no read keylineage writes"
    options: dict[str, str] = {}
    while len(words) >= 2 and words[0] in LEADING.get(tool, set()) and words[0] not in options:
        options[words[0]] = words[1]
        words = words[2:]
    path = []
    while words and not words[0].startswith("-"):
        path.append(words.pop(0))
    if tuple(path) not in READS[tool]:
        return f"{bounded(' '.join((tool, *path)))} is not a read keylineage writes"
    while words:
        if words[0] in READ_FLAGS.get(tool, set()) and words[0] not in options:
            options[words[0]] = ""
            words = words[1:]
            continue
        if len(words) < 2 or words[0] not in READ_OPTIONS[tool] or words[0] in options:
            return f"{bounded(words[0])} is not an option keylineage gives this read"
        options[words[0]] = words[1]
        words = words[2:]
    # One parameter, by its exact name: unfiltered, `describe-parameters` lists them all. The filter is given no other read.
    parameters = path == ["ssm", "describe-parameters"]
    if "--parameter-filters" in options and not parameters:
        return "--parameter-filters is not an option keylineage gives this read"
    if parameters and (
        (asked := SSM_FILTER.fullmatch(options.get("--parameter-filters", ""))) is None
        or options.get("--query") != ssm_query(asked["name"])
        or options.get("--output") != "json"
    ):
        return "a read of Parameter Store is of one parameter, by its exact name, for its KMS key and tier as JSON"
    # Whether one secret is listed, by its exact name: unfiltered, `list-secrets` lists them all, with their tags.
    secrets = path == ["secretsmanager", "list-secrets"]
    if "--filters" in options and not secrets:
        return "--filters is not an option keylineage gives this read"
    if secrets and (
        (listed := SM_NAME_FILTER.fullmatch(options.get("--filters", ""))) is None
        or options.get("--query") != sm_query(listed["name"])
        or options.get("--output") != "json"
    ):
        return "a list of Secrets Manager secrets is of one, by its exact name, for its name alone as JSON"
    if path[-2:] == ["keys", "list"] and options.get("--query") not in KEY_QUERIES:
        return (
            "a list of keys without the query that keeps only their names or number prints the keys"
        )
    for name, value in options.items():
        # A parameter's query, or a list of secrets', was checked above, whole: it is given no other read.
        if name == "--query" and not (parameters or secrets) and not QUERIES.fullmatch(value):
            return f"its query {bounded(value)!r} is not one a recipe writes"
        if (
            name not in ("--query", "--parameter-filters", "--filters")
            and value
            and not PLAIN_VALUE.fullmatch(value)
        ):
            return f"its {bounded(name)} {bounded(value)!r} is not a plain value: a URL or a file would be followed"
    return ""


def checkable(plan: Plan, environ: dict[str, str] | None = None) -> None:
    """Refuse a check of a plan with a read step keylineage does not write: a check runs its reads unapproved.

    Args:
        plan: The plan to check.
        environ: The environment the checks run in; this process's when None.
    """
    here = vault_asked(environ)
    # A plan asks one cluster: an edited one cannot send its reads to the other contexts of a kubeconfig.
    contexts = {
        kubectl.context_of(command)
        for step in plan.steps
        for command in step.pipeline
        if command[0] == kubectl.PROGRAM
    } - {""}
    if len(contexts) > 1:
        raise PlanError(
            f"the plan's kubectl commands name {len(contexts)} contexts: a plan asks one cluster"
        )
    for step in plan.steps:
        if step.effect == "read":
            why = _unwritten(step.pipeline[0], here)
            if why:
                raise PlanError(
                    f"step {step.id}: a check runs reads unapproved, and this one is not as keylineage writes a read: {why}"
                )


# pipeline, carries_secret -> succeeded, what it printed (never for a secret step), what went wrong
Runner = Callable[[tuple[tuple[str, ...], ...], bool], tuple[bool, str, str]]


def _aws_profiles(plan: Plan, every: bool = False) -> list[str]:
    """The aws profiles a plan's steps run under: each `--profile` named, or the one the environment selects.

    Of the steps that carry a value; or, with `every`, of all its steps and their undo steps.
    """
    profiles: set[str] = set()
    for step in (s for top in plan.steps for s in ((top, *top.undo) if every else (top,))):
        for command in step.pipeline if step.carries_secret or every else ():
            if command[0] != "aws":
                continue
            named_here = [
                word.removeprefix("--profile=")
                for at, word in enumerate(command)
                if word.startswith("--profile=")
            ] + [command[at + 1] for at, word in enumerate(command[:-1]) if word == "--profile"]
            profiles.update(named_here or [""])
    return sorted(profiles)


def ask_setting(profile: str, setting: str) -> tuple[int | None, str, str]:
    """Ask a profile's setting, in the environment a plan's aws steps run in: no secret, and nothing sent.

    Args:
        profile: The profile asked; the one the environment selects when empty.
        setting: The setting asked (`http.aws_setting`).

    Returns:
        Its exit code, what it printed, and what went wrong (`http.ask_aws`).
    """
    command = history_command(profile, setting)
    # Its environment is made where a failure to make it is answered: a gone start folder says so (`anchored`).
    try:
        environ = _environment(command)
    except OSError as err:
        return None, "", f"aws could not be run: {err.strerror or err}"
    return ask_aws(command, environ)


def endpoint_refusal(plan: Plan, ask: Asker) -> str:
    """Why a plan is not run: this shell, or a profile its aws commands run under, names an endpoint; empty when none does.

    Every `aws` command a plan runs goes to AWS's own endpoint (`http.aws_environment`). Where an endpoint is named, as
    for LocalStack or moto, that is not where its user means the plan to act: it is refused, not run against AWS
    unawares (the regression review of PR #15, N2; `http.aws_place_refusal`). Asked before any step runs, in a check too.

    Args:
        plan: The plan to run.
        ask: Asks a profile's setting (`ask_setting`).

    Returns:
        Why the plan is not run, or an empty string.
    """
    profiles = _aws_profiles(plan, every=True)
    if not profiles:
        return ""
    # A profile filled in from an earlier step's value is refused where it would be filled (`_filled`).
    asked = [p for p in profiles if "<<" not in p]
    odd = next((p for p in asked if p and not PROFILE.fullmatch(p)), None)
    if odd is not None:
        return f"the aws profile {bounded(odd)!r} is not a plain name"
    commands = (c for top in plan.steps for step in (top, *top.undo) for c in step.pipeline)
    return aws_place_refusal(asked, ask, os.environ, aws_services(commands))


def history_refusal(plan: Plan, ask: Asker) -> str:
    """Why a plan is not run: an aws profile its values pass through keeps the tool's history; empty when none does.

    The aws tool keeps every request and answer, a key's value in them, in `~/.aws/cli/history/history.db` when the
    profile says `cli_history = enabled`: outside every store, and after the rotation. Each profile is asked before any
    step runs, in a check too, in the environment the steps are run in (`ask_setting`).

    Args:
        plan: The plan to run.
        ask: Asks a profile's setting (`ask_setting`).

    Returns:
        Why the plan is not run, or an empty string.
    """
    for profile in _aws_profiles(plan):
        if profile and not PROFILE.fullmatch(profile):
            return f"the aws profile {bounded(profile)!r} is not a plain name"
        command = history_command(profile)
        code, said, detail = ask(profile, "cli_history")
        which = f"the aws profile {profile}" if profile else "the aws profile this shell selects"
        if code == 0 and said == HISTORY_ENABLED:
            return (
                f"{which} keeps a history of what the aws tool sends and is answered (cli_history = enabled), "
                f"which would keep the new key's value in ~/.aws/cli/history: turn it off "
                f"(aws {'--profile ' + profile + ' ' if profile else ''}configure set cli_history disabled) and run this again"
            )
        # Set otherwise, or not set: `configure get` prints nothing and ends with 1, whatever it writes to stderr.
        if code != 0 and not unset(code, said):
            return f"whether {which} keeps the aws tool's history could not be asked ({shlex.join(command)}): {detail}"
    return ""


def _commands(plan: Plan) -> list[tuple[str, tuple[str, ...]]]:
    """Each command of a plan, its undo steps' too, with the id of the step it is in."""
    return [
        (step.id, command)
        for step in plan.steps
        for inner in (step, *step.undo)
        for command in inner.pipeline
    ]


def vault_refusal(plan: Plan, here: tuple[str, str | None]) -> str:
    """Why a plan is not run: a `vault` command in it asks a server or namespace this shell does not.

    A plan is a file anyone may hand over, and says where its `vault` commands go: `vault` sends them this shell's token,
    and a writer the new value. So each goes only to the server and namespace this shell asks (`vault_probe.asked`),
    as `recipes.build` pins them, in a check too (the second security review of PR #29).

    Args:
        plan: The plan to run.
        here: The Vault address and namespace this shell asks.

    Returns:
        Why the plan is not run, or an empty string.
    """
    address, namespace = here
    pins = (f"-address={address}", f"-agent-address={address}", f"-namespace={namespace}")
    for step_id, command in _commands(plan):
        if command[0] != "vault":
            continue
        if not address or namespace is None:
            return f"step {step_id}: its vault command asks a server, and this shell's Vault address or namespace is not plain"
        named = tuple(
            word
            for word in command
            if word.startswith(("-address=", "-agent-address=", "-namespace="))
        )
        if named != pins:
            return (
                f"step {step_id}: its vault command asks {bounded(' '.join(named)) or 'no server of its own'}, and "
                f"this shell asks {address} in the namespace {namespace or '(root)'}: a plan reads and writes Vault "
                "only where the shell that runs it does (VAULT_ADDR, VAULT_NAMESPACE)"
            )
    return ""


def account_refusal(plan: Plan, run: Runner) -> str:
    """Why a plan is not run: an AWS secret it names is in an account this shell's aws does not reach.

    A plan is a file anyone may hand over: a secret named by its ARN may be another account's, which the profile could
    write to, if that account allows it. A secret or parameter named `[ACCOUNT/REGION]NAME` is shown to the person
    approving the plan as in that account, but its commands carry only the region and the name, and aws writes them in
    the account it reaches. So the account of each is the one this shell's aws reaches, asked of AWS
    (`verify.account_command`) under the profile the command names, before any step runs, in a check too.

    Args:
        plan: The plan to run.
        run: Runs one pipeline, as `execute` is given it.

    Returns:
        Why the plan is not run, or an empty string.
    """
    reached: dict[str, str] = {}
    scoped = scoped_aws(plan)
    for step_id, command in _commands(plan):
        if command[0] != "aws":
            continue
        claims = [
            (word, found["account"])
            for word in command
            if (found := _ARN.fullmatch(word)) is not None
        ]
        for account, region, name in scoped:
            at = [
                i
                for i, word in enumerate(command[:-1])
                if word == "--region" and command[i + 1] == region
            ]
            if at and any(word == name or word.endswith(f"Values={name}") for word in command):
                claims.append((f"{name} in {region}", account))
        for word, account in claims:
            profile = command[2] if command[1:2] == ("--profile",) and len(command) > 2 else ""
            if profile not in reached:
                asked = account_command(Options(aws_profile=profile))
                ok, said, _ = run((asked,), False)
                reached[profile] = said.strip() if ok and ACCOUNT.fullmatch(said.strip()) else ""
            if reached[profile] != account:
                return (
                    f"step {step_id}: it names the secret {bounded(word)}, of the AWS account {account}, and "
                    + (
                        f"this shell's aws reaches {reached[profile]}"
                        if reached[profile]
                        else f"which account this shell's aws reaches could not be asked ({shlex.join(asked)})"
                    )
                    + ": a plan writes AWS only in the account the shell that runs it reaches"
                )
    return ""


def _github_unset(command: tuple[str, ...]) -> set[str]:
    """What a command is not given of GitHub's: no token but to `gh`; to `gh`, no CA of the shell's.

    Nor the enterprise tokens, unless the host it asks is one this run's settings list (`LISTED`) and not github.com:
    `gh` sends them to any host but github.com.
    """
    if command[:1] != ("gh",):
        return set(store_module.GITHUB_TOKENS)
    host = store_module.github_host(command)
    enterprise = host != settings.GITHUB and host in LISTED
    return set(GH_UNSET) | (set() if enterprise else set(store_module.ENTERPRISE_TOKENS))


def github_refusal(plan: Plan) -> str:
    """Why a plan is not run: a `gh` command in it is not one keylineage writes, whole, or asks an unlisted host.

    A plan is a file anyone may hand over: the host its `gh` commands ask is the plan's to say, and which hosts may be
    asked is the person running it's (`settings.py`). Each gh command, a write or a read, in a step or an undo, must
    be what its store makes (`stores.github_store`). Asked before any step runs, in a check too; the settings are read
    once, and only for a plan that runs gh.

    Args:
        plan: The plan to run.

    Returns:
        Why the plan is not run, or an empty string.

    Raises:
        PlanError: keylineage's settings could not be read.
    """
    asked = [
        (step, command)
        for step in plan.steps
        for command in (c for inner in (step, *step.undo) for c in inner.pipeline)
        if command[0] == "gh"
    ]
    allowed = store_module.github_hosts() if asked else frozenset()
    LISTED.clear()
    LISTED.update(allowed)
    for step, command in asked:
        store = store_module.github_store(command)
        if store is None:
            return f"step {step.id}: its gh command is not one keylineage writes: a plan runs gh only to write a repository's secret, or read its name or when it was written"
        host = store.github[0]
        if host not in allowed:
            return (
                f"step {step.id}: its gh command asks {bounded(host)}, which is not github.com, nor a "
                f"host listed in keylineage's settings ([github] hosts in {settings.shown()})"
            )
    return ""


def azure_refusal(plan: Plan, environ: Mapping[str, str] | None = None) -> str:
    """Refuse to run `az` commands when `AZURE_AUTHORITY_HOST` points outside Microsoft Entra authority hosts.

    Args:
        plan: Rotation plan to inspect for `az` commands.
        environ: Optional environment mapping; defaults to `os.environ`.

    Returns:
        Refusal message if an ambient authority host variable is unsafe, else empty string.
    """
    has_az = any(
        command[0] == "az"
        for step in plan.steps
        for command in (c for inner in (step, *step.undo) for c in inner.pipeline)
    )
    if not has_az:
        return ""
    env = os.environ if environ is None else environ
    for var in ("AZURE_AUTHORITY_HOST", "AZURE_IDENTITY_AUTHORITY_HOST"):
        raw = env.get(var, "").strip()
        if not raw:
            continue
        parsed = urllib.parse.urlparse(raw if "://" in raw else f"https://{raw}")
        host = (parsed.hostname or "").lower()
        if parsed.scheme.lower() != "https" or host not in entra.AUTHORITY_HOSTS:
            return (
                f"{var} names {bounded(raw)}: keylineage runs az only against Microsoft Entra "
                "authority endpoints; unset it or point it at a Microsoft Entra cloud host"
            )
    return ""


def _environment(command: tuple[str, ...] = ()) -> dict[str, str]:
    """Build the subprocess environment for a rotation step command.

    Strips `DATABRICKS_*` variables (except `DATABRICKS_CONFIG_FILE`) when a Databricks
    command explicitly names `--profile` so ambient variables cannot redirect it.

    A vendor's admin key (`http.VENDORS`) is given only to the `curl` command that names it: no
    other program a plan runs (a store's tool, `sed`, `grep`) needs it, and one that logs its
    environment would log the key.
    """
    curl = command[:1] == (http.PROGRAM,)
    az = command[:1] == ("az",)
    given = {name for name in http.ADMIN_KEYS if curl and f"%{name}" in command}
    # No program a run starts writes TLS session keys (`http.KEY_LOG`).
    unset = (
        (http.ADMIN_KEYS - given)
        | {http.KEY_LOG}
        | (set(CURL_UNSET) if curl else set())
        | (set(AZ_UNSET) if az else set())
    )
    unset |= _github_unset(command)
    # No trace of a tool's HTTP traffic, which would hold the value it carries, as `copies verify` runs its tools.
    # Nor what makes a program run other code, or read a Databricks bundle, first (`workdir.unsteered`).
    environ = {
        name: value
        for name, value in workdir.unsteered(os.environ).items()
        if name not in unset and not _TRACES.search(name)
    }
    if command[:1] == ("databricks",) and "--profile" in command:
        environ = {
            name: value
            for name, value in environ.items()
            if not name.startswith("DATABRICKS_") or name == "DATABRICKS_CONFIG_FILE"
        }
    if command[:1] == (kubectl.PROGRAM,):
        # A user's kuberc can set a command's options or name aliases: it is left unread, so the command runs as written
        # (kubernetes.io/docs/reference/kubectl/kuberc: `KUBERC=off`, or the feature gate `KUBECTL_KUBERC=false`).
        environ |= {"KUBERC": "off", "KUBECTL_KUBERC": "false"}
    if command[:1] == ("aws",):
        environ = aws_environment(environ)
    # gcloud's `--log-http` option comes before both the variable and the configuration below: no plan may give it
    # (`argv.tool_refusal`, at load and again once filled in).
    # gcloud with `core/log_http` set in its configuration writes every HTTP answer to its log files: a new key's, made
    # by `keys create`, too. The variable comes before the configuration.
    # The program runs in `/` (`workdir.root`): a path the shell gave relative to where keylineage was started is made
    # absolute first (`workdir.anchored`).
    return workdir.anchored(
        {
            **environ,
            "AWS_PAGER": "",
            "AWS_CLI_AUTO_PROMPT": "off",
            "NO_COLOR": "1",
            "CLOUDSDK_CORE_LOG_HTTP": "false",
        }
    )


def _read_step(command: tuple[str, ...]) -> tuple[bool, str, str]:
    """One program whose output is not a secret: what it printed, or the first line of its complaint."""
    try:
        done = subprocess.run(
            list(command),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_environment(command),
            timeout=STEP_TIMEOUT_SECONDS,
            check=False,
            cwd=workdir.root(),
        )
    except subprocess.TimeoutExpired:
        return False, "", f"no answer in {STEP_TIMEOUT_SECONDS} seconds"
    except OSError as err:
        return False, "", NothingRan(f"{command[0]} could not be run: {err.strerror or err}")
    if done.returncode != 0:
        said = done.stderr.decode("utf-8", "replace").strip().splitlines()
        if not said:
            return False, "", f"exit code {done.returncode}"
        # gh's words said as gh's, so that a GitHub read's complaint never reads as keylineage's ("unchanged: …"),
        # beside the texts the run gives of that read (the logic re-check of #25, d3).
        line = bounded(said[0])
        return False, "", f"gh said: {line}" if command[0] == "gh" else line
    return True, done.stdout[:MAX_OUTPUT_BYTES].decode("utf-8", "replace").strip(), ""


def _waiting(stream: object) -> int:
    """How many bytes wait in a pipe, asked of the kernel; nothing is read. -1 where it cannot be asked."""
    try:
        found = fcntl.ioctl(stream.fileno(), termios.FIONREAD, b"\0\0\0\0")  # type: ignore[attr-defined]
    except (OSError, ValueError):
        return -1
    return int.from_bytes(found, sys.byteorder, signed=True)


def _capacity(stream: object) -> int:
    """How many bytes a full pipe holds at least: within a page of its size where the system can say, else FULL_PIPE_BYTES."""
    asked = getattr(fcntl, "F_GETPIPE_SZ", None)
    if asked is None:
        return FULL_PIPE_BYTES
    try:
        size = int(fcntl.fcntl(stream.fileno(), asked))  # type: ignore[attr-defined]
    except (OSError, ValueError):
        return FULL_PIPE_BYTES
    return size - PAGE_BYTES


def _wait(process: subprocess.Popen[bytes], output: object | None) -> int | None:
    """The program's exit code once it ends; None when its output fills the pipe and it can go no further."""
    deadline = time.monotonic() + STEP_TIMEOUT_SECONDS
    held, since = -1, time.monotonic()
    while True:
        try:
            return process.wait(timeout=POLL_SECONDS)
        except subprocess.TimeoutExpired:
            now = time.monotonic()
            if now >= deadline:
                raise
        if output is not None:
            waiting = _waiting(output)
            # Asked each time: a program may make its pipe larger as it writes (uutils' `head`, Ubuntu 26.04's).
            full = _capacity(output)
            if waiting != held:
                held, since = waiting, now
            elif held >= full and now - since >= STUCK_SECONDS:
                return None


def _curl_said(command: tuple[str, ...], said: bytes) -> str:
    """What a `curl` that made nothing said of why, as `_CURL_STATUS`, `_CURL_FIXED` or `_CURL_PLAIN` take it; empty for anything else."""
    lines = said.decode("utf-8", "replace").strip().splitlines()
    if len(lines) != 1:
        return ""
    status = _CURL_STATUS.fullmatch(lines[0])
    if status:
        return f"{command[-1].split('/')[2]} answered {status[1]}"
    for shape, words in _CURL_FIXED:
        if shape.fullmatch(lines[0]):
            return words
    # Never a line that reads as what decides the undo (`execute`): curl's own words, which these are not.
    if _CURL_PLAIN.fullmatch(lines[0]) and not any(
        said in lines[0] for said in (NOTHING_MADE, MAYBE_MADE, NOTHING_RUN, MAYBE_WRITTEN)
    ):
        return lines[0]
    return ""


def _gh_answered(said: bytes) -> str:
    """The 4xx status GitHub answered a gh write with, from gh's first line of complaint; empty for anything else."""
    lines = said.decode("utf-8", "replace").strip().splitlines()
    found = _GH_ANSWERED.search(lines[0]) if lines else None
    return found[1] if found else ""


def _secret_step(pipeline: tuple[tuple[str, ...], ...]) -> tuple[bool, str, str]:
    # The programs whose error line is kept: a `curl` that makes the value, whose line says why it made nothing, and
    # a gh that writes a secret last, whose line says whether GitHub answered. Their files are made only for them,
    # before anything runs: if one cannot be, nothing is run.
    curl = pipeline[0][0] == http.PROGRAM
    gh = len(pipeline) > 1 and pipeline[-1][:3] == store_module.NO_HISTORY["gh-secret"]
    if not curl and not gh:
        return _joined(pipeline, None)
    whose = ["curl's"] * curl + ["gh's"] * gh
    made: list[IO[bytes]] = []
    try:
        for _ in whose:
            made.append(tempfile.TemporaryFile())  # noqa: SIM115 - closed below, once made
    except OSError as err:
        for opened in made:
            opened.close()
        which = whose[len(made)]
        unmade = (
            f"no file could be made for {which} error line ({err.strerror or type(err).__name__})"
        )
        return False, "", NothingRan(unmade)
    try:
        return _joined(pipeline, made[0] if curl else None, made[-1] if gh else None)
    finally:
        for opened in made:
            opened.close()


def _joined(
    pipeline: tuple[tuple[str, ...], ...],
    errors: IO[bytes] | None,
    answers: IO[bytes] | None = None,
) -> tuple[bool, str, str]:
    """Programs joined so that each one's output is the next one's input, with none of it read here.

    Each program runs to its end before the next one starts, and the next starts only if it
    succeeded: a tool that failed must never hand an empty value on to be stored. Until then the
    operating system holds the bytes in the pipe. Nothing any of them prints is kept, but for the error line
    of a `curl` that makes the value (`errors`, read by `_curl_said`): curl writes the value to the pipe, never there;
    and that of a gh that writes a secret last (`answers`, read by `_gh_answered`), which reads the value and prints
    none of it.
    """
    upstream = None
    try:
        for position, command in enumerate(pipeline):
            last = position == len(pipeline) - 1
            try:
                process = subprocess.Popen(
                    list(command),
                    stdin=upstream if upstream is not None else subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL if last else subprocess.PIPE,
                    stderr=errors
                    if position == 0 and errors is not None
                    else answers
                    if last and answers is not None
                    else subprocess.DEVNULL,
                    env=_environment(command),
                    cwd=workdir.root(),
                )
            except OSError as err:
                # The program that makes the value never started: nothing ran, and it made nothing.
                unrun = f"{command[0]} could not be run: {err.strerror or err}"
                return False, "", NothingRan(unrun) if position == 0 else unrun
            if upstream is not None:
                upstream.close()  # this process's copy of the pipe: the data is never read here
            upstream = process.stdout
            try:
                code = _wait(process, None if last else upstream)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                stopped = f"{command[0]} gave no answer in {STEP_TIMEOUT_SECONDS} seconds"
                if position == 0:
                    return False, "", f"{stopped}: {MAYBE_MADE}"
                if last and command[:3] in store_module.NO_HISTORY.values():
                    return False, "", f"{stopped}: {MAYBE_STORED}"
                if last and position and command[:3] == SM_PUT:
                    return False, "", f"{stopped}: {MAYBE_WRITTEN}"
                return False, "", stopped
            if code is None:
                process.kill()
                process.wait()
                return (
                    False,
                    "",
                    f"{command[0]} {TOO_LARGE}, which nothing reads until it has ended: a value this large is not carried; replace it by hand",
                )
            if code != 0:
                failed = f"{command[0]} {command[1] if len(command) > 1 else ''} failed (exit code {code})".replace(
                    "  ", " "
                )
                unanswered = code in NO_ANSWER.get(os.path.basename(command[0]), ())
                # An error may come after the write reached the store (the logic re-check of #20, N1a).
                if last and position and command[:3] in store_module.NO_HISTORY.values():
                    if answers is not None:
                        answers.seek(0)
                        status = _gh_answered(answers.read(512))
                        if status:
                            return (
                                False,
                                "",
                                Answered(
                                    f"{failed} (GitHub answered HTTP {status}): {MAYBE_STORED}"
                                ),
                            )
                    return False, "", f"{failed}: {MAYBE_STORED}"
                # Secrets Manager keeps the old version, but a write that failed may have landed, and the read of its
                # current version says (`_proof`). A request it answered with an error (254) did not.
                if last and position and command[:3] == SM_PUT:
                    maybe = f"{failed}: {MAYBE_WRITTEN}"
                    return False, "", Answered(maybe) if code == AWS_SERVICE_ERROR else maybe
                if position:
                    return False, "", failed
                if errors is not None:
                    errors.seek(0)
                    why = _curl_said(command, errors.read(512))
                    failed += f" ({why})" if why else ""
                return False, "", f"{failed}: {MAYBE_MADE if unanswered else NOTHING_MADE}"
        return True, "", ""
    finally:
        if upstream is not None:
            upstream.close()


def run_pipeline(
    pipeline: tuple[tuple[str, ...], ...], carries_secret: bool
) -> tuple[bool, str, str]:
    """Execute a step's command pipeline, keeping secret payloads inside kernel pipes.

    Args:
        pipeline: Sequence of argv tuples to execute.
        carries_secret: When `True`, connects commands directly without capturing output.

    Returns:
        Tuple of `(ok, output, error_detail)`.
    """
    return _secret_step(pipeline) if carries_secret else _read_step(pipeline[0])


class NothingRan(str):
    """What a runner says when no program of a step started: the first could not be. It is the text, and a flag.

    `execute` keys on the flag (`StepResult.nothing_ran`), never on the words: no text a program prints, a vendor's
    `fails` or a tool's complaint, can make a step that ran pass for one that did not (the contract review of PR #27).
    """


class Answered(str):
    """A failed gh write's detail where GitHub answered it with a 4xx: made only here, never read from words."""


@dataclass(frozen=True)
class StepResult:
    """Outcome of running or skipping one rotation `Step`.

    Attributes:
        id: Step identifier (prefixed with `<step>/undo/` for rollback steps).
        effect: Step effect class (`read`, `create`, `write`, or `delete`).
        status: One of `ok`, `failed`, or `not-run`.
        output: Bounded non-secret stdout captured from a `read` step.
        detail: Optional failure or skip explanation.
        nothing_ran: The step failed before any of its programs started, so it made nothing (`NOTHING_RUN`). It
            decides anything only for a step with an undo: what `execute` then does (no undo step runs). A step with no
            undo ends the run the same way either way.
        answered: Whether GitHub answered a gh write that failed with a 4xx (`Answered`), so that it was not written:
            from gh's first line of complaint, as `_gh_answered` takes it, never from a detail's words.
        unchanged: Whether a read failed because what it printed is what an earlier read kept (`differs`). Set only
            by `_checked`, never read from the words of a detail, which hold what a tool wrote (the logic re-check
            of #27, 2).
        told: What the plan says of the step's failure (`Step.fails`), when it failed: shown after `detail`, never in it.
    """

    id: str
    effect: str
    status: str  # "ok", "failed" or "not-run"
    output: str = ""
    detail: str = ""
    nothing_ran: bool = False
    answered: bool = False
    unchanged: bool = False
    # Kept apart from `detail`, which what is undone is decided by: the words a plan gives never steer it.
    told: str = ""


def _shape(name: str, takers: Mapping[str, str] | None) -> re.Pattern[str]:
    """What the value of a placeholder may be filled in as: by the `matches` of the read that took it, a plain id."""
    return FILLED_SHAPES.get((takers or {}).get(name, ""), _PLAIN_FILLED)


def _filled(
    step: Step,
    filled: tuple[tuple[str, ...], ...],
    captured: dict[str, str],
    takers: dict[str, str] | None = None,
) -> str:
    """Why a step's commands, filled in, may not run; empty when they may.

    A plan read back is checked before its values are filled in, and a value an earlier step took from a vendor's
    answer could change what a command does: `..` in a path climbs out of it (curl sends `/a/b/../../c` as `/c`), and
    a tool may read a full resource name (`projects/-/.../keys/ID`) over the options that name where it acts. So in a
    step that changes something, and in any `curl` command, a value filled in must be a plain id. A `curl` command,
    filled in, is checked again too, at a check and at apply, whatever the step does. A read of another tool given
    a value is checked by `_unwritten` instead, at apply as at a check (`_one`): its shape decides what the value may
    be (an aws value is never `file://`), so it may be given one that is not an id, such as a time. In no step is an
    option that names where it acts (`_WHERE`: a profile, a region, a vault, ...) filled in.
    """
    for before, after in zip(step.pipeline, filled, strict=True):
        where = next(
            (
                arg.split("=", 1)[0]
                for arg, value in zip(before, (*before[1:], ""), strict=True)
                if arg.split("=", 1)[0] in _WHERE and placeholders((arg if "=" in arg else value,))
            ),
            "",
        )
        if where:
            return (
                f"{where} names where the step acts: it is written into the plan, never filled in"
            )
        curl = after[0] == http.PROGRAM
        if step.effect != "read" or curl:
            unplain = [
                name
                for name in placeholders(before)
                if not _shape(name, takers).fullmatch(captured[name])
            ]
            if unplain:
                return f"<<{unplain[0]}>> is not a plain id (letters, digits, _ and -), so it is not filled in"
        why = http.refusal(after) if curl else ""
        if why:
            return f"filled in, it is not a request keylineage writes: {why}"
        why = http.aws_option_refusal(after)
        if why:
            return f"filled in, {why}"
    # A value filled in is one word, but it could be an option (`--log-file`), or a tool's value start with `-`.
    at, why = argv.refused_at(filled, step.carries_secret)
    if why:
        # The value that broke the rule: the one that, written as a plain word, leaves the command as keylineage gives
        # it; each of the command's when no one alone does.
        names = list(dict.fromkeys(placeholders(step.pipeline[at])))
        broke = [
            name
            for name in names
            if not argv.tool_refusal(fill(step.pipeline[at], {**captured, name: "x"}))
        ] or names
        given = ", ".join(f"<<{name}>> as {bounded(captured[name])!r}" for name in broke)
        return f"filled in ({given}), it is not a command keylineage writes: {why}"
    return ""


def _one(
    step: Step,
    captured: dict[str, str],
    run: Runner,
    prefix: str = "",
    here: tuple[str, str | None] | None = None,
    takers: dict[str, str] | None = None,
) -> StepResult:
    """Execute one rotation step after substituting captured placeholders.

    Every read, filled in, is checked against the allow-list before it runs (`_unwritten`), at apply too: what a
    failed read says is shown and logged (the second security review of PR #29). A read that waits is run again, every
    `WAIT_SECONDS`, until it passes or its `waits` seconds are over, or fails in a way asking again
    cannot change (`kubectl.lasting`). A check runs every read once: what a read waits for is a
    change the check does not make.
    A read given a value an earlier step took has its value checked by the read's own shape there, not as an id.
    """
    name = prefix + step.id
    try:
        pipeline = tuple(fill(command, captured) for command in step.pipeline)
    except PlanError as err:
        return _refused(step, name, str(err))
    why = _filled(step, pipeline, captured, takers)
    if why:
        return _refused(step, name, why)
    # Every read of a program a plan may run (`plan.TOOLS`, `curl`, `kubectl`): a plan read back runs no other.
    ours = pipeline[0][0] in (*TOOLS, http.PROGRAM, kubectl.PROGRAM)
    why = (
        _unwritten(pipeline[0], here if here is not None else vault_asked(None))
        if step.effect == "read"
        and (here is not None or ours or bool(placeholders(step.pipeline[0])))
        else ""
    )
    if why:
        filled = "filled in, " if placeholders(step.pipeline[0]) else ""
        return _refused(step, name, f"{filled}it is not a read keylineage writes: {why}")
    # Every command of a step that carries no secret, filled in, at apply too: it gives no tool a file or a URL to read,
    # which a failed command could say back in what is shown and logged (the third security review of PR #29). A step
    # that carries one runs only commands compared whole with keylineage's when the plan was read back.
    given = next((command for command in pipeline if follows_a_file(command)), None)
    if not step.carries_secret and given is not None:
        return _refused(
            step, name, f"its {given[0]} is given a file or a URL to read, which it could say back"
        )
    if step.differs and step.differs not in captured:
        return _refused(
            step, name, f"needs <<{step.differs}>>, which no earlier step that ran has given"
        )
    waits = step.waits if here is None else 0
    deadline = time.monotonic() + waits
    while True:
        result = _checked(step, name, pipeline, captured, run, {} if takers is None else takers)
        if result.status == "ok" or kubectl.lasting(result.detail):
            return result
        if time.monotonic() >= deadline:
            break
        time.sleep(WAIT_SECONDS)
    if waits:
        return dataclasses.replace(
            result, detail=f"{result.detail}; still so after {waits} seconds"
        )
    return result


def _refused(step: Step, name: str, why: str) -> StepResult:
    """A step refused before its first program started: nothing ran, so it made nothing, and nothing is undone.

    A step with an undo says so (`NOTHING_RUN`), since what `execute` does after it hangs on it.
    """
    return StepResult(
        name,
        step.effect,
        "failed",
        detail=f"{why}; {NOTHING_RUN}" if step.undo else why,
        nothing_ran=True,
    )


def _checked(
    step: Step,
    name: str,
    pipeline: tuple[tuple[str, ...], ...],
    captured: dict[str, str],
    run: Runner,
    takers: dict[str, str],
) -> StepResult:
    """Run a step's commands once, and check what they printed as the step says; keep what it takes, and its shape."""
    ok, output, detail = run(pipeline, step.carries_secret)
    if not ok:
        # No program started: a step with an undo says that none of it runs (`execute`).
        unrun = isinstance(detail, NothingRan)
        said = f"{detail}: {NOTHING_RUN}" if unrun and step.undo else detail
        answered = step.carries_secret and isinstance(detail, Answered)
        return StepResult(
            name, step.effect, "failed", detail=said, nothing_ran=unrun, answered=answered
        )
    if step.select:
        try:
            output = choose(output, step.select, flag=step.expect in FLAGS)
        except PlanError as err:
            return StepResult(name, step.effect, "failed", detail=str(err))
    shown = bounded(output)
    if step.expect is not None and output != step.expect:
        return StepResult(
            name, step.effect, "failed", shown, f"expected {step.expect or 'nothing'}"
        )
    if step.matches and not re.fullmatch(step.matches, output):
        return StepResult(name, step.effect, "failed", shown, NOT_OF_FORM)
    if step.differs and output == captured[step.differs]:
        # The value itself, as the read that kept it gave it: evidence is what was compared, not its name.
        kept = bounded(captured[step.differs])
        return StepResult(
            name,
            step.effect,
            "failed",
            shown,
            f"{UNCHANGED} {kept} (kept as {step.differs})",
            unchanged=True,
        )
    if step.capture:
        # A value of a shape in the table is judged by that shape (`matches`, checked above), not as a plain id: a KMS
        # key's alias ARN may be longer than an id is (the logic re-check of PR #15, A).
        if (step.matches or "") not in FILLED_SHAPES and not capturable(output):
            return StepResult(
                name,
                step.effect,
                "failed",
                shown,
                "the output is not plain enough to use in a later step",
            )
        captured[step.capture] = output
        takers[step.capture] = step.matches or ""
    return StepResult(name, step.effect, "ok", shown)


def _find(step: Step, captured: dict[str, str]) -> str:
    """The undo's find, as this run filled it in, for a person to run: the first read of the undo finds what was made."""
    look = next((u.pipeline[0] for u in step.undo if u.effect == "read"), None)
    try:
        return shlex.join(fill(look, captured)) if look else ""
    except PlanError:
        return ""


def _look(step: Step, captured: dict[str, str]) -> str:
    find = _find(step, captured)
    return f": look with {find}" if find else ""


def _undo(
    step: Step,
    inner: Step,
    captured: dict[str, str],
    run: Runner,
    takers: dict[str, str] | None = None,
) -> StepResult:
    """One of the undo steps of a step that made its value: a find by name, or one marked `retry`, is asked again."""
    deadline = time.monotonic() + (UNDO_WAIT_SECONDS if inner.by_name or inner.retry else 0.0)
    undone = _one(inner, captured, run, prefix=f"{step.id}/undo/", takers=takers)
    while undone.status == "failed" and inner.effect == "read" and time.monotonic() < deadline:
        time.sleep(UNDO_POLL_SECONDS)
        undone = _one(inner, captured, run, prefix=f"{step.id}/undo/", takers=takers)
    if undone.status == "ok":
        return undone
    return _may_remain(step, undone, captured)


def _may_remain(step: Step, undone: StepResult, captured: dict[str, str]) -> StepResult:
    return replace(
        undone, detail=f"{undone.detail}; what was made may still be there{_look(step, captured)}"
    )


def _reported(
    step: Step,
    find: Step,
    captured: dict[str, str],
    run: Runner,
    takers: dict[str, str] | None = None,
) -> StepResult:
    """After a step not known to have made its value, its find by name, asked once: what it finds is reported, not deleted.

    A value of that name may be another run's, of the same plan, made at the same time.
    """
    found = _one(find, captured, run, prefix=f"{step.id}/undo/", takers=takers)
    if found.status == "ok":
        later = [u.pipeline[0] for u in step.undo if u is not find]
        try:
            shown = " and ".join(shlex.join(fill(command, captured)) for command in later)
        except PlanError:  # a later undo step needs what no step gave: nothing to show
            shown = ""
        delete = f": if this run made it, delete it with {shown}" if shown else ""
        # Failed, though the find did as asked: a key may be left, which a scan of the log for failures must see.
        return replace(
            found,
            status="failed",
            detail=f"a key named {named(find)} exists (id {found.output}){delete}",
        )
    if not found.output and found.detail == NOT_OF_FORM:
        # The find just ran, filled in from what this run captured: it fills in again.
        again = f"; look again with {_find(step, captured)} in a minute"
        return replace(found, status="ok", detail=f"{NOTHING_TO_UNDO}{again}")
    return _may_remain(step, found, captured)


def _undone(
    step: Step, captured: dict[str, str], run: Runner, takers: dict[str, str]
) -> list[StepResult]:
    """A step's undo steps, in order, to the first that fails."""
    results = []
    for inner in step.undo:
        results.append(_undo(step, inner, captured, run, takers))
        if results[-1].status == "failed":
            break
    return results


def _proof(plan: Plan, step: Step) -> Step | None:
    """The read after a step that says whether the secret its last program writes was written.

    For a GitHub secret that is its `updated_at`, against the one kept before anything was made
    (`recipes._github_checks`); for a Secrets Manager secret, its current version's id (`recipes._secret_checks`).
    Found by the write, for a first store and a later one alike.
    """
    last = step.pipeline[-1]
    if last[:3] == SM_PUT:
        read = sm_versions(last)
    elif last[:3] == store_module.NO_HISTORY["gh-secret"] and (
        store := store_module.github_store(last)
    ):
        read = store.described(".updated_at")
    else:
        return None
    at = next((at for at, s in enumerate(plan.steps) if s == step), len(plan.steps))
    later = plan.steps[at + 1 :]
    return next((s for s in later if s.pipeline == (read,) and s.differs), None)


def _asked_again(
    owner: Step, proof: Step, captured: dict[str, str], run: Runner, takers: dict[str, str]
) -> StepResult:
    """The read that says whether a secret was written, asked again for a while as long as it says it was not.

    A read that fails otherwise (a 502) is asked once more, at once after a pause, whatever the time.
    """
    deadline = time.monotonic() + SETTLE_SECONDS
    said = _one(proof, captured, run, prefix=f"{owner.id}/asked/", takers=takers)
    once = True
    while said.status == "failed":
        if said.unchanged:
            if time.monotonic() >= deadline:
                break
        elif once:
            once = False
        else:
            break
        time.sleep(UNDO_POLL_SECONDS)
        said = _one(proof, captured, run, prefix=f"{owner.id}/asked/", takers=takers)
    return said


def _how_to_look(
    step: Step, proof: Step | None, captured: dict[str, str], started: float
) -> tuple[str, str]:
    """How a person tells whether the store at the end of a step was written: the command, and what says it was not."""
    if proof is not None:
        read = shlex.join(fill(proof.pipeline[0], captured))
        return f"look with {read}", f"it still prints {captured[proof.differs]}"
    writer = step.pipeline[-1]
    began = int(started)
    store = store_module.github_store(writer) if writer[0] == "gh" else None
    if store is not None:
        # A plan made before the read of when the secret was written: the same read, against when the step began
        # (the regression re-check of #25, R2).
        when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(began))
        return (
            f"look with {shlex.join(store.described('.updated_at'))}",
            f"the time it prints is earlier than {when}, when this step began by this machine's clock",
        )
    listing = shlex.join((*writer[:2], "list-secrets", writer[3], *writer[5:], "-o", "json"))
    return (
        f"look with {listing}",
        f"its last_updated_timestamp for {writer[4]} (milliseconds since the epoch) is earlier than "
        f"{int(started * 1000)}, when this step began by this machine's clock",
    )


def _not_known(
    step: Step,
    proof: Step | None,
    captured: dict[str, str],
    run: Runner,
    takers: dict[str, str],
    started: float,
) -> list[StepResult]:
    """After a write that may have landed, and no read that says whether it did: nothing is deleted, the key is named.

    This run made the key: the step reached the store's write. So the person is told to look first, and to delete the
    key only where the store was not written (the logic re-check of #25, B).
    """
    look, unwritten = _how_to_look(step, proof, captured, started)
    done = "keep it: introduce is then done (retire once what reads the store uses the new key)"
    find = next((inner for inner in step.undo if inner.effect == "read"), None)
    if find is None or not find.by_name:
        return [
            StepResult(
                f"{step.id}/undo",
                "read",
                "failed",
                detail=f"nothing is deleted, and the store may hold the new key: {look}; if {unwritten}, the store was "
                f"not written: delete the key{_look(step, captured).replace(': look with', ', found with')}, and run "
                f"this plan again; if not, {done}",
            )
        ]
    found_captured = dict(captured)
    found = _one(find, found_captured, run, prefix=f"{step.id}/undo/", takers=takers)
    if found.status != "ok":
        unknown = _may_remain(step, found, captured)
        return [
            replace(
                unknown,
                detail=f"{unknown.detail}; nothing is deleted, and the store may hold the new key: {look}; if "
                f"{unwritten}, delete the key and run this plan again; if not, {done}",
            )
        ]
    try:
        delete = " and ".join(
            shlex.join(fill(u.pipeline[0], found_captured)) for u in step.undo if u is not find
        )
    except PlanError:  # a later undo step needs what no step gave: nothing to show
        delete = ""
    with_ = f" with {delete}" if delete else ""
    return [
        replace(
            found,
            status="failed",
            detail=f"nothing is deleted: this run made the key {named(find)} (id {found.output}), and the store may "
            f"hold it: {look}; if {unwritten}, delete it{with_} and run this plan again; if not, {done}",
        )
    ]


def _copied_again(writer: Step, captured: dict[str, str]) -> str:
    """The command that copies the new key again from the first store, as the step did: it holds no value."""
    try:
        return " | ".join(shlex.join(fill(command, captured)) for command in writer.pipeline)
    except PlanError:  # a value no step gave: the step's commands as the plan has them
        return " | ".join(shlex.join(command) for command in writer.pipeline)


def _after_written(
    writer: Step,
    proof: Step,
    failed: StepResult,
    answered: bool,
    captured: dict[str, str],
    run: Runner,
    takers: dict[str, str],
    started: float,
) -> tuple[bool, list[StepResult]]:
    """After a write to a GitHub or Secrets Manager secret that failed or said it was done, and which did not say it was written.

    The read that says so is asked again. Written: the step is done, and the run goes on. Otherwise, a later store is
    copied again by hand from the first, which holds the key. A first store's new key is deleted only where GitHub
    answered the write with an error (`answered`) and still says unchanged; then read once more. After no answer, or
    a write `gh` said was done, or a read that failed, nothing is deleted and the key is named: an unchanged read is
    weaker evidence than either (the logic re-check of #25, A).
    """
    who = "AWS" if writer.pipeline[-1][:3] == SM_PUT else "GitHub"
    said = _asked_again(writer, proof, captured, run, takers)
    if said.status == "ok":
        if failed.id == writer.id:
            kept = f"{failed.detail}; {who} says the secret was written since the plan read it: it holds the new key, which is kept"
            return True, [replace(failed, status="ok", detail=kept), said]
        return True, [replace(said, id=proof.id, detail="written, at a later asking")]
    unchanged = said.unchanged
    if not writer.undo:
        why = (
            f"{who} says the secret was not written"
            if unchanged
            else f"whether {who} holds it could not be read"
        )
        again = f"{why}; the first store holds the new key: copy it again from there with {_copied_again(writer, captured)}"
        return False, [replace(failed, detail=f"{failed.detail}; {again}"), said]
    if unchanged and answered:
        deleted = f"{failed.detail}; {who} answered with an error and says the secret was not written: it keeps the old key, and the new one is deleted"
        undone = _undone(writer, dict(captured), run, takers)
        results = [replace(failed, detail=deleted), said, *undone]
        if undone and all(r.status == "ok" for r in undone):
            after = _one(proof, captured, run, prefix=f"{writer.id}/after/", takers=takers)
            if after.status == "ok":
                results.append(
                    replace(
                        after,
                        status="failed",
                        detail="the secret was written after all, and holds the key just deleted: run introduce again",
                    )
                )
        return False, results
    return False, [failed, said, *_not_known(writer, proof, captured, run, takers, started)]


def _after_failure(
    plan: Plan,
    step: Step,
    result: StepResult,
    captured: dict[str, str],
    run: Runner,
    takers: dict[str, str],
    started: float = 0.0,
) -> tuple[bool, list[StepResult]]:
    """What follows a step that failed in a run: whether the run goes on, and the results in place of the step's.

    A store's write that failed may have landed (`MAYBE_STORED`), and the read after a write that said it was done may
    fail: for a GitHub secret, its `updated_at` read decides (`_after_written`). A Databricks key has no such read:
    as a first store nothing is deleted, the key is named, and how to look is said; as a later store, the command
    that copies it again is (the logic re-checks of #20, N1, and #25).
    """
    # First, for a step with an undo: a step none of whose programs started made nothing, so nothing of it is undone,
    # whatever its detail says (#27). Not for one without: a proof read whose gh could not start still goes to its
    # writer's branch, which names the key (the logic review of #25's merge, finding 1).
    if result.nothing_ran and step.undo:
        return False, [result]
    unsure = any(said in result.detail for said in (NOTHING_MADE, MAYBE_MADE))
    # Only joined programs, a step that carries a secret, say the store may hold the value: a read's detail is its
    # tool's own words, which must not send it down the path of a store's write (the security re-check of #25, d).
    # `unsure` only ever holds back an undo, and only a step with one has it read.
    stored = step.carries_secret and MAYBE_STORED in result.detail
    # A Secrets Manager write keeps its old version, and says it may have landed only where a read of its current
    # version can tell (a plan made before that read has none, and undoes a failed write as it did).
    if step.carries_secret and step.pipeline[-1][:3] == SM_PUT and MAYBE_WRITTEN in result.detail:
        stored = _proof(plan, step) is not None
        if not stored:
            result = replace(result, detail=result.detail.removesuffix(f": {MAYBE_WRITTEN}"))
    find = next((inner for inner in step.undo if inner.effect == "read"), None)
    writer = next(
        (earlier for earlier in reversed(plan.steps) if _proof(plan, earlier) == step), None
    )
    if writer is not None:
        return _after_written(writer, step, result, False, captured, run, takers, started)
    proof = _proof(plan, step) if stored else None
    if proof is not None:
        return _after_written(step, proof, result, result.answered, captured, run, takers, started)
    if stored and step.undo:
        return False, [result, *_not_known(step, None, captured, run, takers, started)]
    if stored:
        again = f"the first store holds the new key: copy it again from there with {_copied_again(step, captured)}"
        return False, [replace(result, detail=f"{result.detail}; {again}")]
    if unsure and find is not None and find.by_name:
        return False, [result, _reported(step, find, dict(captured), run, takers)]
    if unsure and step.undo:
        return False, [
            replace(result, detail=f"{result.detail}; nothing is undone{_look(step, captured)}")
        ]
    return False, [result, *_undone(step, dict(captured), run, takers)]


def _unset_keys(plan: Plan) -> list[str]:
    """The admin-key variables the plan's `curl` commands send that are not set, or are empty, here."""
    sent = {
        variable
        for top in plan.steps
        for step in (top, *top.undo)
        for command in step.pipeline
        if command[:1] == (http.PROGRAM,)
        for variable in http.ADMIN_KEYS
        if f"%{variable}" in command
    }
    return sorted(variable for variable in sent if not os.environ.get(variable))


def execute(
    plan: Plan,
    reads_only: bool,
    run: Runner = run_pipeline,
    progress: Progress = QUIET,
    results: list[StepResult] | None = None,
) -> list[StepResult]:
    """Run the plan's steps in order. A check (`reads_only`) runs the read steps and changes nothing.

    A real run stops at the first step that fails, after running that step's undo steps. A check
    goes on past a failed read, so that every read before the first change is shown; a read that
    comes after a change would only report the change not having been made, so it is not run.

    Args:
        plan: The plan whose steps are run.
        reads_only: Whether this is a check: only the read steps run, and nothing changes.
        run: Runs one step's pipeline and returns whether it succeeded, its output, and the detail of any failure.
        progress: Reports progress as the work runs.
        results: A list the results are added to as each step ends, so that a caller whose run is cut short
            (an interrupt, an uncaught error) still holds what the finished steps did; a new list when None.

    Returns:
        The result of each step that ran, or was skipped.
    """
    # Before anything else, a check's read too: a host the person running this has not listed is never asked.
    elsewhere = github_refusal(plan)
    if elsewhere:
        raise PlanError(elsewhere)
    elsewhere = azure_refusal(plan)
    if elsewhere:
        raise PlanError(elsewhere)
    elsewhere = vault_refusal(plan, vault_asked(None))
    if elsewhere:
        raise PlanError(elsewhere)
    here = vault_asked(None) if reads_only else None
    if reads_only:
        checkable(plan)
    unset = _unset_keys(plan)
    if unset:
        raise PlanError(
            f"{unset[0]} is not set (or is empty), and the plan's curl sends it: "
            f'read -rs {unset[0]}, then run {unset[0]}="${unset[0]}" keylineage ...'
        )
    ask = ASK or ask_setting
    kept = endpoint_refusal(plan, ask) or history_refusal(plan, ask) or account_refusal(plan, run)
    if kept:
        raise PlanError(kept)
    # By the name of each value taken, the `matches` of the read that took it, kept as it is taken: what the value
    # may be filled in as hangs on it (`_shape`), and a later read of the same name takes it with its own.
    takers: dict[str, str] = {}
    captured: dict[str, str] = {}
    results = [] if results is None else results
    past_a_change = False
    for step in progress.track("running steps", plan.steps, lambda step: step.id):
        if reads_only and step.effect != "read":
            past_a_change = True
            results.append(
                StepResult(step.id, step.effect, "not-run", detail="a check changes nothing")
            )
            continue
        if reads_only and past_a_change:
            results.append(
                StepResult(
                    step.id,
                    step.effect,
                    "not-run",
                    detail="it follows a change, which a check does not make",
                )
            )
            continue
        started = time.time()
        result = _one(step, captured, run, here=here, takers=takers)
        results.append(result)
        at = len(results) - 1
        if result.status == "failed" and not reads_only:
            go_on, results[-1:] = _after_failure(plan, step, result, captured, run, takers, started)
            if go_on:
                continue
            # After the undo is decided, so that the words a plan gives never change what is undone (#22's merge).
            _told(results, at, step)
            done = {r.id for r in results}
            results += [
                StepResult(later.id, later.effect, "not-run", detail="an earlier step failed")
                for later in plan.steps
                if later.id not in done
            ]
            break
        _told(results, at, step)
    return results


def _told(results: list[StepResult], at: int, step: Step) -> None:
    """Give a failed step's result what its plan says of its failure (`Step.fails`).

    It is given once the step's undo is decided, and kept apart from the detail that decision reads, so that the words
    a plan gives never change what is undone.
    """
    # Not after a step none of whose programs started: what its plan says of its failure is of a step that ran.
    if results[at].status == "failed" and step.fails and not results[at].nothing_ran:
        results[at] = replace(results[at], told=_NOT_SHOWN.sub(" ", step.fails))


def succeeded(results: list[StepResult], reads_only: bool) -> bool:
    """Return whether every executed step succeeded (allowing `not-run` in check mode).

    Args:
        results: The results of the steps.
        reads_only: Whether this was a check.

    Returns:
        True when every step that ran succeeded; in a check, steps not run are allowed.
    """
    return all(r.status == "ok" or (reads_only and r.status == "not-run") for r in results)


def applied(plan_hash: str, directory: str) -> tuple[bool, list[str]]:
    """Whether a plan's own apply log in `directory` shows it applied: every one of its steps, ok.

    `rotate apply` writes `PLAN.json.log` beside `PLAN.json`, a line for each step of a run, each line
    with the run's id. A log is read only when the plan beside it is the plan of `plan_hash`, and a run
    counts only when it has an `ok` line for every step of that plan and no other: so a run cut short,
    or one whose wait failed, does not. Any one such run will do: a rerun that changes nothing may fail.
    A log of an older keylineage has no run id, and its runs are told apart by their time.

    What it shows is what the log says, and no more. It is a guard against applying plans out of
    order by mistake, not a control: anyone who can write the directory can write a log, and the
    cluster may have been changed by hand since. No link is followed. When logs are there and no plan
    beside one is that plan, that is said: a plan moved, renamed or remade after it ran.

    Args:
        plan_hash: The hash of the plan that must have run.
        directory: Where the plans and their logs are.

    Returns:
        Whether some apply run of that plan logged every step ok; and what was not read, and why.
    """
    found = os.listdir(directory)
    names = sorted(name for name in found if name.endswith(".json.log"))
    skipped: list[str] = []
    read = 0
    for name in names:
        steps, unread = _steps_of(os.path.join(directory, name.removesuffix(".log")), plan_hash)
        if unread:
            skipped.append(unread)
        if steps is None:
            continue
        # Only the logs of that plan are read, and at most so many: a log may be large.
        read += 1
        if read > MAX_LOGS:
            skipped.append(f"its logs past the first {MAX_LOGS}")
            break
        try:
            with open_regular(os.path.join(directory, name), follow=False) as handle:
                data = handle.read(MAX_LOG_BYTES + 1)
        except (OSError, ValueError):
            skipped.append(f"{bounded(name)}, which cannot be read")
            continue
        if len(data) > MAX_LOG_BYTES:
            skipped.append(
                f"{bounded(name)}, which is larger than {MAX_LOG_BYTES // (1024 * 1024)} MiB"
            )
            continue
        runs: dict[str, list[tuple[object, object]]] = {}
        for line in data.decode("utf-8", "replace").splitlines():
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if (
                isinstance(entry, dict)
                and entry.get("plan") == plan_hash
                and entry.get("run") == "apply"
            ):
                run = str(entry.get("run_id") or entry.get("at"))
                runs.setdefault(run, []).append((entry.get("step"), entry.get("status")))
        for lines in runs.values():
            if all(status == "ok" for _, status in lines) and steps <= {step for step, _ in lines}:
                return True, skipped
    if not read and not skipped and any(name.endswith(".log") for name in found):
        # A log whose plan was moved away cannot show that plan ran: say so, not just no.
        skipped.append(moved(plan_hash))
    return False, skipped


def moved(plan_hash: str) -> str:
    """What `applied` says when logs are there and no plan beside one is the plan of `plan_hash`.

    Args:
        plan_hash: The hash of the plan that must have run.

    Returns:
        The line, naming the hash and what to do.
    """
    return (
        f"no plan file with hash {bounded(plan_hash)} sits beside a log here (moved, renamed or remade?): "
        "keep each plan beside its log"
    )


def _steps_of(path: str, plan_hash: str) -> tuple[set[object] | None, str]:
    """The ids of the steps of the plan at `path`, when it is the plan of `plan_hash`; and why it was not read.

    A plan that is not there, or is another plan, is passed over without a word. One that cannot be
    read, is too large, or holds that hash and no steps is named: it may be the plan that ran.
    """
    name = bounded(os.path.basename(path))
    try:
        with open_regular(path, follow=False) as handle:
            data = handle.read(MAX_PLAN_BYTES + 1)
    except FileNotFoundError:
        return None, ""
    except (OSError, ValueError):
        return None, f"{name}, which cannot be read"
    if len(data) > MAX_PLAN_BYTES:
        return None, f"{name}, which is larger than {MAX_PLAN_BYTES // (1024 * 1024)} MiB"
    try:
        document = json.loads(data)
    except ValueError:
        return None, f"{name}, which is not a plan"
    if not isinstance(document, dict) or document.get("hash") != plan_hash:
        return None, ""
    steps = document.get("steps")
    if not isinstance(steps, list) or not steps:
        return None, f"{name}, which holds that plan's hash and no steps"
    return {step.get("id") if isinstance(step, dict) else None for step in steps}, ""


def _unshown(plan: Plan) -> dict[str, bool]:
    """The steps, and undo steps, that run a command that may print a value, by id: what they print is not shown.

    Neither shown nor logged, not even a bare value `scrubbed` would keep: in its place, `NOT_SHOWN`. Each id says
    whether the step carries a secret: if not, what it says when it fails is a line its program printed (`_read_step`),
    and that is not shown either. A step that carries one says only keylineage's own words, and prints nothing.

    When it can fire: a command that is not one keylineage writes to print no value (`plan.prints_no_value`) is a create,
    or a read of a store. A plan that loads runs it only first in a step that carries what it prints to a store
    (`plan.value_refusal`), whose output is always empty. So for a plan read back it never hides anything; it holds for a
    plan made some other way, were one to run such a command alone.
    """
    return {
        (f"{step.id}/undo/{inner.id}" if inner is not step else step.id): inner.carries_secret
        for step in plan.steps
        for inner in (step, *step.undo)
        if not all(prints_no_value(command) for command in inner.pipeline)
    }


def _shown(result: StepResult, unshown: dict[str, bool]) -> tuple[str, str]:
    """What of a step's result is shown and logged: `NOT_SHOWN` in place of what may hold a value."""
    if result.id not in unshown:
        return result.output, result.detail
    own = unshown[result.id]
    hidden = bool(result.output) or (bool(result.detail) and not own)
    return (NOT_SHOWN if hidden else "", result.detail if own else "")


def log_lines(
    plan: Plan, results: list[StepResult], reads_only: bool, at: str, run_id: str = ""
) -> str:
    """One JSON line for each step of a run: when, which plan, which step, and how it ended. Never a value.

    What a step printed is in its line only as the run showed it: a value taken from a step is checked
    plain before it is kept (an account, a key's id), and a step that carries a secret prints nothing.

    Args:
        plan: The plan that was run.
        results: The results of the steps.
        reads_only: Whether this was a check.
        at: The time of the run, as UTC text.
        run_id: What tells this run apart from another of the same plan; none when empty.

    Returns:
        The log lines, one JSON object per step; empty when there are no steps.
    """
    lines = []
    unshown = _unshown(plan)
    for result in results:
        entry = {
            "at": at,
            "plan": plan.hash,
            "recipe": plan.recipe,
            "run": "check" if reads_only else "apply",
            "step": result.id,
            "effect": result.effect,
            "status": result.status,
            "output": scrubbed(bounded(_shown(result, unshown)[0])),
            # The step's own detail is bounded; what its plan says of the failure is logged whole, as the plan holds it.
            "detail": scrubbed(bounded(_shown(result, unshown)[1]))
            + (f"; {_NOT_SHOWN.sub(' ', result.told)}" if result.told else ""),
        }
        if run_id:
            entry["run_id"] = run_id
        if TOO_LARGE in result.detail:
            entry["reason"] = "too-large-for-a-pipe"
        lines.append(json.dumps(entry, sort_keys=True))
    return "\n".join(lines) + "\n" if lines else ""


def render(plan: Plan, results: list[StepResult]) -> str:
    """Format a human-readable line-by-line report of `StepResult` entries.

    Args:
        plan: The plan that was run.
        results: The results of the steps.

    Returns:
        The report, one line per step.
    """
    lines = []
    unshown = _unshown(plan)
    for result in results:
        line = f"{result.status:8} {result.id} [{result.effect}]"
        output, detail = _shown(result, unshown)
        line += f": {output}" if output else ""
        said = "; ".join(part for part in (detail, result.told) if part)
        line += f" ({said})" if said else ""
        lines.append(line)
    return "\n".join(lines) + "\n"
