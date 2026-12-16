"""A rotation plan: steps, each a command line for a vendor tool or `curl` (`http.py`), and the hash that approves it."""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import shlex
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from ..model import _NOT_SHOWN, MARKER_KEY, bounded
from . import argv, http, kubectl
from . import stores as store_module
from .base import NOT_EMPTY as NOT_EMPTY
from .base import STRIP_NEWLINES as STRIP_NEWLINES
from .base import PlanError as PlanError

PLAN_SCHEMA = "1.0"
# A plan with a step that has any of these fields is 1.1: a build that reads only 1.0 refuses it by its
# schema, before it could ignore a field it does not know. Every other plan stays 1.0, and keeps its hash.
PLAN_SCHEMA_1_1 = "1.1"
FIELDS_1_1 = ("waits", "differs", "by_name", "retry", "fails")
# The commands a plan of schema 1.1 alone runs: a Parameter Store's. A build before them (0.1.0) would apply such a
# plan of 1.0 without asking about the aws tool's history or the endpoint (the contract re-check of PR #15, A).
COMMANDS_1_1 = (("aws", "ssm"),)
EFFECTS = ("read", "create", "write", "disable", "delete")
# The tools a step may run, and the only other commands it may join to them: the filters the recipes
# write (`stores.py`, `databricks.py`, `pinecone.py`, `openai.py`), each exactly so. `check` runs a plan's reads
# unapproved, and `sed` with any script can write a file (its `w`), so a plan read back may hold nothing else.
# `curl` is the one other program, and only in the shape `http.request` writes (`_disallowed`).
TOOLS = frozenset({"aws", "az", "databricks", "gcloud", "gh", "pc", "vault"})
# The lists a vendor's API leaves out when they are empty, answering `{}`: Databricks' token list, with no token
# (`choose`). Any other listing that answers `{}` is no listing, so a find after a create that may have made its key
# fails, and says where to look, rather than finding nothing to undo.
LEFT_OUT_WHEN_EMPTY = frozenset({"token_infos"})
TOKEN_VALUE = (
    "sed",
    "-n",
    's/.*"token_value": *"\\([^"]*\\)".*/\\1/p',
)  # from `{"token_value": "..."}`, only the value
# From Pinecone's new key, printed as indented JSON: only the line that starts with `"value"`, the key's own field
# at the top of the object (`{"key": {...}, "value": "..."}`). The key's name, which keylineage gives it, is on another.
KEY_VALUE = (
    "sed",
    "-n",
    's/^ *"value": *"\\([^"]*\\)".*/\\1/p',
)
# From a vendor's JSON answer, indented or on one line: the first field named `value` that holds a secret key
# (`sk-...`, as OpenAI's new key does, the reference's example included), and no later one, nested or not; an earlier
# `value` of another shape is passed over, so the order of OpenAI's fields does not matter. That one is marked `""=`,
# which no JSON holds (of two quotes in a row, one closes a string, and what follows that is `,`, `:`, `}`, `]` or a
# space), and the line is cut to what follows the mark; then sed stops. Only a key is taken: `sk-` then 20 or more
# letters, digits, `_` and `-`. Anything else (`sk-` alone, an escaped quote, a backslash) gives nothing, so the step
# fails at `grep .`, never storing part of it, and the undo deletes the key. A key's listing names its
# value `redacted_value`, which this does not take: the quote must come straight before `value`. BSD's and GNU's sed
# both run it as written.
JSON_VALUE = (
    "sed",
    "-n",
    's/"value" *: *"sk-/""=sk-/;/""=/{s/^.*""=\\(sk-[A-Za-z0-9_-]\\{20,\\}\\)".*$/\\1/p;q;}',
)
# From LangSmith's new key, indented or on one line: the field named `key`. Its `short_key`, the key's few characters
# a listing shows, is not taken: the quote must come straight before `key`, and inside a JSON string a quote is
# escaped, so no text of a string can look like that field. LangSmith's answer has its `key` last, so neither the
# first nor the last match is sure to be the one: a line with two `"key":` gives nothing, and two lines with one each
# are refused by `ONE_LINE` after it. A value holding an escaped quote gives nothing, never a part of it. BSD's and
# GNU's sed both run it as written.
JSON_KEY = (
    "sed",
    "-n",
    '/"key" *:.*"key" *:/d;s/^.*"key" *: *"\\([^"\\\\]*\\)".*$/\\1/p',
)
# Exactly one line through, or nothing and a failure: what a filter took more than once is no one value. The line is
# printed only at the end, once it is known to be the only one.
ONE_LINE = ("awk", "NR == 1 { line = $0 } END { if (NR != 1) exit 1; print line }")
# What a step that expects one of these takes a JSON true or false as (`choose`).
FLAGS = ("true", "false")
FILTERS = frozenset(
    {STRIP_NEWLINES, NOT_EMPTY, TOKEN_VALUE, KEY_VALUE, JSON_VALUE, JSON_KEY, ONE_LINE}
)
# What a step that carries no secret may run: the commands keylineage writes that print no value, each by its tool's
# words (after `aws`'s `--profile` and `--region`). Everything else a plan runs, a create or a read of a store, prints a
# value, so it runs only first in a step that carries what it prints to a store (`value_refusal`). A command missed here
# is refused, not shown (the security review of PR #29). Some print a value unless given the options keylineage gives
# them; those are taken only so (`_quiet_as_written`).
QUIET: dict[str, tuple[tuple[str, ...], ...]] = {
    "aws": (
        ("sts", "get-caller-identity"),
        ("iam", "list-access-keys"),
        ("iam", "get-access-key-last-used"),
        ("iam", "update-access-key"),
        ("iam", "delete-access-key"),
        ("secretsmanager", "describe-secret"),
        ("secretsmanager", "list-secrets"),
        ("secretsmanager", "list-secret-version-ids"),
        ("secretsmanager", "delete-secret"),
        ("ssm", "describe-parameters"),
    ),
    "az": (
        ("account", "show"),
        ("cloud", "show"),
        ("ad", "app", "show"),
        ("ad", "sp", "show"),
        ("ad", "app", "credential", "list"),
        ("ad", "app", "credential", "delete"),
        ("keyvault", "secret", "list"),
        ("keyvault", "secret", "delete"),
        ("storage", "account", "keys", "list"),
        ("storage", "account", "keys", "renew"),
        ("cognitiveservices", "account", "keys", "list"),
        ("cognitiveservices", "account", "keys", "regenerate"),
    ),
    "databricks": (
        ("current-user", "me"),
        ("auth", "profiles"),
        ("tokens", "list"),
        ("tokens", "delete"),
    ),
    "gcloud": (
        ("config", "get-value", "account"),
        ("config", "get-value", "auth/impersonate_service_account"),
        ("iam", "service-accounts", "describe"),
        ("iam", "service-accounts", "keys", "list"),
        ("iam", "service-accounts", "keys", "disable"),
        ("iam", "service-accounts", "keys", "delete"),
    ),
    "pc": (
        ("auth", "whoami"),
        ("project", "describe"),
        ("api-key", "list"),
        ("api-key", "describe"),
        ("api-key", "delete"),
    ),
}
# A list of keys prints the keys, unless its query keeps only their names or their number.
KEY_QUERIES = {"join(',', sort([].keyName))", "length(@)"}
# The Azure commands that print a value unless told not to: a list of keys prints them, a renew or a regenerate the
# new ones, and the delete of a secret the secret. Each is taken only with the options keylineage gives it, once each.
_AZ_LOUD = (
    ("keys", "list"),
    ("keys", "renew"),
    ("keys", "regenerate"),
    ("secret", "delete"),
    ("credential", "list"),
    ("app", "show"),
)
# Of an app's credentials, Graph gives the first characters of each secret (`hint`): a list keeps only their ids, or
# their number, by the display name or ids keylineage gives them (`_BY_DISPLAY_NAME`, a find's count).
_ONE_ID = r"[A-Za-z0-9_-]{1,128}"
_CREDENTIAL_QUERIES = re.compile(
    rf"\[\?displayName=='{_ONE_ID}'\]\.keyId(?: \| \[0\])?"
    rf"|length\(\[\?(?:displayName|keyId)=='{_ONE_ID}'(?: \|\| (?:displayName|keyId)=='{_ONE_ID}')*\]\)"
)
_AZ_OPTIONS = frozenset(
    {
        "--resource-group",
        "--account-name",
        "--name",
        "--key",
        "--key-name",
        "--query",
        "--output",
        "--subscription",
        "--vault-name",
        "--id",
    }
)
# A value keylineage writes into a command: a name, an id, a number. Never a file or a URL that a tool would read and
# send or print (aws's `file://` and `fileb://`, az's `@FILE`), which a failed command could put in what it says.
PLAIN = re.compile(r"(?!.*://)(?!fileb?:)(?!.*=@)[A-Za-z0-9_][A-Za-z0-9_.@:/+=,-]{0,511}")
_DIGITS = re.compile(r"[0-9]{1,10}")
# What makes a value, and prints it, as keylineage writes it: only first in a step that carries the value to one of the
# plan's stores (`value_refusal`). Each option in this order, once, with a value of this shape (None: a flag).
_MAKERS: dict[tuple[str, ...], tuple[tuple[str, re.Pattern[str] | None], ...]] = {
    ("aws", "iam", "create-access-key"): (
        ("--user-name", PLAIN),
        (
            "--query",
            re.compile(
                r"\{[A-Za-z_][A-Za-z0-9_]{0,63}: AccessKey\.AccessKeyId, "
                r"[A-Za-z_][A-Za-z0-9_]{0,63}: AccessKey\.SecretAccessKey\}"
            ),
        ),
        ("--output", re.compile("json")),
    ),
    ("az", "ad", "app", "credential", "reset"): (
        ("--id", PLAIN),
        ("--append", None),
        ("--display-name", PLAIN),
        ("--years", _DIGITS),
        ("--query", re.compile("password")),
        ("--output", re.compile("tsv")),
    ),
    ("az", "storage", "account", "keys", "renew"): (
        ("--resource-group", PLAIN),
        ("--account-name", PLAIN),
        ("--key", re.compile("key[12]")),
        ("--query", re.compile(r"\[\?keyName=='key[12]'\]\.value \| \[0\]")),
        ("--output", re.compile("tsv")),
    ),
    ("az", "cognitiveservices", "account", "keys", "regenerate"): (
        ("--resource-group", PLAIN),
        ("--name", PLAIN),
        ("--key-name", re.compile("Key[12]")),
        ("--query", re.compile("key[12]")),
        ("--output", re.compile("tsv")),
    ),
    ("databricks", "tokens", "create"): (
        ("--comment", PLAIN),
        ("--lifetime-seconds", _DIGITS),
        ("--output", re.compile("json")),
    ),
    ("pc", "api-key", "create"): (
        ("--id", PLAIN),
        ("--name", PLAIN),
        ("--roles", PLAIN),
        ("--json", None),
    ),
}
# gcloud's options are `--option=value`: a service account's key, in a project. The account is one made in a project,
# or a default one (`gcp_iam.EMAIL`, which cannot be imported here: `gcp_iam` imports this module).
_GCP_PROJECT = r"[a-z][a-z0-9-]{4,28}[a-z0-9]"
_GCP_KEY_CREATE = re.compile(
    r"iam service-accounts keys create - --iam-account=[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    rf"@(?:{_GCP_PROJECT}\.iam|developer|appspot)\.gserviceaccount\.com --key-file-type=json --project={_GCP_PROJECT}"
)
# A KV version 2 metadata path: a mount, one `metadata` segment, a key. No part is `.` or `..`, and no part before
# `metadata` is `data` or `metadata`: `kv/data/metadata/x` would read a secret's data (the audit of 2026-11-29, S2).
_PART = r"(?!\.\.?(?:/|$))(?!(?:data|metadata)(?:/|$))[^/]+"
VAULT_METADATA = re.compile(
    rf"{_PART}(?:/{_PART})*/metadata/(?!\.\.?(?:/|$))[^/]+(?:/(?!\.\.?(?:/|$))[^/]+)*"
)
# Where keylineage pins a `vault` command (`recipes.build`): the server and namespace, in this order, each once.
_PINS = ("-address=", "-agent-address=", "-namespace=")
# An AWS ARN's account: a secret named by its ARN is in that account, whatever account the shell's aws reaches.
_ARN_ACCOUNT = re.compile(r"^arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(?P<account>[0-9]{12}):")
# A secret named with its account and region (`aws-sm:[ACCOUNT/REGION]NAME`): the account a probe found it in.
_AWS_SCOPED_ACCOUNT = re.compile(r"^\[(?P<account>[0-9]{12})/")
# What aws reads a parameter's value from, in any case: a file, or a URL it fetches (`follows_a_file`).
_AWS_FILES = ("file://", "fileb://", "http://", "https://")
# How each refusal of a plan that could show a value ends (`value_refusal`).
SHOWN = "keylineage never runs a step that could show a value"
MAX_STEPS = 64
MAX_ARGUMENT = 4096
# The longest a read step may be run again until it passes: an hour.
MAX_WAIT_SECONDS = 3600
# The fields a step's document may hold: one this build does not know is refused, not dropped.
STEP_FIELDS = frozenset(
    {
        "id",
        "says",
        "effect",
        "pipeline",
        "carries_secret",
        "expect",
        "matches",
        "capture",
        "select",
        "undo",
        "by_name",
        "retry",
        "waits",
        "differs",
        "fails",
    }
)
# The longest a step's `fails` may be: a line printed after the step's own failure.
MAX_FAILS = 300


_NAME = re.compile(r"[a-z][a-z0-9_-]{0,47}")
_PLACEHOLDER = re.compile(r"<<([a-z][a-z0-9_]{0,31})>>")
# What a captured value may be. It goes into a later command line, so it must be plain.
_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
# A field a `select` picks by or takes may be inside objects of the item, named by the fields to it, joined by dots: an
# API that wraps what it lists (Datadog's `{"id": ..., "attributes": {"name": ...}}`) holds a key's name there. Only a
# read from such an API (`http.wrapped`) names one. A build before this refuses a plan with one at its select check,
# so none reads it as some other field.
_FIELD_PATH = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}(?:\.[A-Za-z_][A-Za-z0-9_]{0,63}){0,3}")
# A find by name (`Step.by_name`) picks the item whose name, description or comment is the name the plan gives the new
# key, one of these inputs: never any other field or value. Or, for Azure, an exact `--query` by display name, which
# prints every match, so that two fail the find's pattern.
NAME_FIELDS = ("name", "description", "comment", "attributes.name")
NAME_INPUTS = ("name", "comment", "display_name")
# A find that may be asked again (`Step.retry`) without being by name: AWS's find of a user's other key, after the plan
# checked the user had only the old one. IAM allows two keys, so once this run's key is made, the other key is it.
_OTHER_KEY = re.compile(
    r"AccessKeyMetadata\[\?AccessKeyId!='([A-Z0-9]{16,128})'\]\.AccessKeyId \| \[0\]"
)
_BY_DISPLAY_NAME = re.compile(r"\[\?displayName=='([A-Za-z0-9_-]{1,128})'\]\.keyId")
_CAPTURED = re.compile(r"[A-Za-z0-9_+=,.@/:][A-Za-z0-9_+=,.@/:-]{0,199}")


def _no_controls(text: str) -> bool:
    return all(ord(c) >= 32 and ord(c) != 127 for c in text)


@dataclass(frozen=True)
class Step:
    """Single validated command or secret-carrying pipeline step inside a `Plan`.

    Attributes:
        id: Unique step identifier within the plan.
        says: One-line operator-facing description of the step.
        effect: Step effect class (`read`, `create`, `write`, or `delete`).
        pipeline: Sequence of argv tuples; multiple commands pipe secrets directly.
        carries_secret: Whether stdout/stdin between commands carries a secret value.
        expect: Exact expected output for a `read` step, if checked.
        matches: Regex pattern a `read` step's output must fully match.
        capture: Variable name to capture a `read` step's validated output under.
        select: Optional `(list_key, field, value, take)` JSON selector tuple.
        undo: Rollback steps executed in order if this step fails.
        by_name: An undo's read that finds what was made by a name the plan chose, which nothing else has.
        retry: An undo's read, not by name, that may still be asked again after its step surely made its value.
        waits: Seconds a `read` step is run again, until its checks pass; 0 runs it once.
        differs: Name of an earlier capture a `read` step's output must not equal.
        fails: What a person is told when the step fails: what that may mean, and what to do.
    """

    id: str
    says: str
    effect: str
    pipeline: tuple[tuple[str, ...], ...]
    # The data between this step's commands is a secret. keylineage joins them and reads nothing.
    carries_secret: bool = False
    expect: str | None = None  # a read step's output must be exactly this
    matches: str = ""  # a read step's output must fully match this pattern
    capture: str = ""  # a read step's output is kept under this name for later steps
    # For a tool that prints JSON and cannot pick a field itself: (list key, field, value, take).
    # The output becomes `take` of the one item whose `field` is `value`, or of the whole object
    # when `field` is empty. It is applied before expect, matches and capture. `field` and `take` may name a field
    # inside the item's objects (`attributes.name`).
    select: tuple[str, ...] = ()
    undo: tuple[Step, ...] = ()  # run in order if this step fails
    # An undo's read finds what its step made by the name the plan gave it (`named`), and fails on two: so it may be
    # asked again while a listing lags, and after a step that may have made nothing it is still asked, to report what it
    # finds (`run.execute`). A find by a time, or as "the other key", leaves this false. Written in the plan only when
    # true, so a plan without it keeps its hash; accepted only on a find that is by the plan's own name (`Plan`).
    by_name: bool = False
    # An undo's read that is not by name, but that only this run's value can answer once the value is made (`other_key`):
    # asked again, after a step that surely made its value, while a listing lags. Not after a step that may have made
    # nothing, when it could find another's. Written only when true; accepted only on such a find (`Plan`).
    retry: bool = False
    # For a read that waits for something to happen (a refresh, a rollout): it is run again, every few
    # seconds, until its checks pass or this many seconds have gone by.
    waits: int = 0
    # A read's output must not be what an earlier step kept under this name: what it waits for is a change.
    differs: str = ""
    # Told after the step's own failure, at check and apply, once its undo is decided: what the failure may mean (a key
    # already gone, a name still held) and what to do, worded as "if", since it cannot know which failure it follows.
    # It never changes what is run or undone, and nothing is told when the step passes. Written only when given, and
    # held to the plain text an input is (no character a quoted line may not hold), since it is printed.
    fails: str = ""

    def __post_init__(self) -> None:
        if not _NAME.fullmatch(self.id):
            raise PlanError(f"step id {bounded(self.id)!r} is not a plain name")
        if self.effect not in EFFECTS:
            raise PlanError(f"step {self.id}: effect must be one of {', '.join(EFFECTS)}")
        # Nor two spaces in a row, with which a line printed after the step's could be pushed onto a row of its own.
        if not self.says or self.says != bounded(self.says) or "  " in self.says:
            raise PlanError(f"step {self.id}: says must be one short line")
        if not self.pipeline or not all(
            command
            and all(
                isinstance(a, str) and a and len(a) <= MAX_ARGUMENT and _no_controls(a)
                for a in command
            )
            for command in self.pipeline
        ):
            raise PlanError(f"step {self.id}: every command needs a program and plain arguments")
        if (len(self.pipeline) > 1) != self.carries_secret:
            raise PlanError(
                f"step {self.id}: commands are joined only to carry a secret, and a secret only between two commands"
            )
        if self.carries_secret and self.effect not in ("create", "write"):
            raise PlanError(f"step {self.id}: only a create or write step carries a secret")
        if self.effect != "read" and (
            self.expect is not None
            or self.matches
            or self.capture
            or self.select
            or self.waits
            or self.differs
        ):
            raise PlanError(f"step {self.id}: only a read step checks or keeps its output")
        if (self.expect is not None and not _no_controls(self.expect)) or (
            self.matches and not _no_controls(self.matches)
        ):
            raise PlanError(f"step {self.id}: expect and matches must be plain text")
        if self.select and not (
            len(self.select) == 4
            and all(isinstance(part, str) and part == bounded(part) for part in self.select)
            and (_FIELD.fullmatch(self.select[0]) or not self.select[0])
            and (_FIELD_PATH.fullmatch(self.select[1]) or not self.select[1])
            and _FIELD_PATH.fullmatch(self.select[3])
        ):
            raise PlanError(
                f"step {self.id}: select is a list key, a field, a value and the field to take"
            )
        if (
            self.select
            and any("." in part for part in (self.select[1], self.select[3]))
            and not (self.pipeline and http.wrapped(self.pipeline[0]))
        ):
            raise PlanError(
                f"step {self.id}: only a read from an API that wraps what it lists picks a field inside an item"
            )
        if self.capture and not _PLACEHOLDER.fullmatch(f"<<{self.capture}>>"):
            raise PlanError(f"step {self.id}: capture must be a plain name")
        if (
            not isinstance(self.fails, str)
            or len(self.fails) > MAX_FAILS
            or _NOT_SHOWN.search(self.fails)
            or "  " in self.fails
        ):
            raise PlanError(
                f"step {self.id}: fails must be one line of plain text, at most {MAX_FAILS} characters, with no two"
                " spaces in a row"
            )
        if self.differs and not _PLACEHOLDER.fullmatch(f"<<{self.differs}>>"):
            raise PlanError(f"step {self.id}: differs must be a plain name")
        if isinstance(self.waits, bool) or not 0 <= self.waits <= MAX_WAIT_SECONDS:
            raise PlanError(
                f"step {self.id}: waits is a number of seconds, at most {MAX_WAIT_SECONDS}"
            )
        if self.matches:
            try:
                re.compile(self.matches)
            except re.error:
                raise PlanError(f"step {self.id}: matches is not a pattern") from None
        if self.by_name and self.effect != "read":
            raise PlanError(f"step {self.id}: only a read step finds by name")
        if self.retry and self.effect != "read":
            raise PlanError(f"step {self.id}: only a read step is asked again")
        if any(inner.undo for inner in self.undo):
            raise PlanError(f"step {self.id}: an undo step has no undo of its own")
        if any(inner.fails for inner in self.undo):
            raise PlanError(
                f"step {self.id}: an undo step's failure is told by its step, not by itself"
            )


def fitting(texts: Iterable[str]) -> str:
    """The first of these that fits what a step tells on failure (`MAX_FAILS`); the last, shortest, else.

    Args:
        texts: What the step would tell, longest and fullest first.

    Returns:
        The first that fits, or the last.
    """
    found = list(texts)
    return next((text for text in found if len(text) <= MAX_FAILS), found[-1])


def step_document(step: Step) -> dict[str, Any]:
    """Serialize a `Step` (and any `undo` steps) into a JSON-compatible dictionary.

    Args:
        step: The step to serialize.

    Returns:
        The step as a JSON-compatible dictionary, with any undo steps.
    """
    document: dict[str, object] = {
        "id": step.id,
        "says": step.says,
        "effect": step.effect,
        "pipeline": [list(command) for command in step.pipeline],
        "carries_secret": step.carries_secret,
    }
    if step.expect is not None:
        document["expect"] = step.expect
    if step.matches:
        document["matches"] = step.matches
    if step.capture:
        document["capture"] = step.capture
    if step.select:
        document["select"] = list(step.select)
    if step.waits:
        document["waits"] = step.waits
    if step.differs:
        document["differs"] = step.differs
    if step.fails:
        document["fails"] = step.fails
    if step.undo:
        document["undo"] = [step_document(inner) for inner in step.undo]
    if step.by_name:
        document["by_name"] = True
    if step.retry:
        document["retry"] = True
    return document


def _step_from(found: object) -> Step:
    if not isinstance(found, dict):
        raise PlanError("a step is not as keylineage writes it")
    if set(found) - STEP_FIELDS:
        raise PlanError(f"a step has an unknown field {sorted(set(found) - STEP_FIELDS)[0]!r}")
    pipeline, undo, select = found.get("pipeline"), found.get("undo", []), found.get("select", [])
    if (
        not isinstance(pipeline, list)
        or not all(isinstance(c, list) for c in pipeline)
        or not isinstance(undo, list)
        or not isinstance(select, list)
    ):
        raise PlanError("a step's commands are not as keylineage writes them")
    text = {
        key: found.get(key, default)
        for key, default in (
            ("id", ""),
            ("says", ""),
            ("effect", ""),
            ("matches", ""),
            ("capture", ""),
            ("differs", ""),
            ("fails", ""),
        )
    }
    expect, secret = found.get("expect"), found.get("carries_secret", False)
    by_name, retry = found.get("by_name", False), found.get("retry", False)
    waits = found.get("waits", 0)
    if (
        not all(isinstance(v, str) for v in text.values())
        or not isinstance(secret, bool)
        or not isinstance(by_name, bool)
        or not isinstance(retry, bool)
        or not isinstance(expect, str | None)
        or not isinstance(waits, int)
    ):
        raise PlanError("a step's fields are not as keylineage writes them")
    return Step(
        id=text["id"],
        says=text["says"],
        effect=text["effect"],
        pipeline=tuple(tuple(command) for command in pipeline),
        carries_secret=secret,
        expect=expect,
        matches=text["matches"],
        capture=text["capture"],
        select=tuple(select),
        undo=tuple(_step_from(inner) for inner in undo),
        by_name=by_name,
        retry=retry,
        waits=waits,
        differs=text["differs"],
        fails=text["fails"],
    )


@dataclass(frozen=True)
class Plan:
    """Hash-sealed secret rotation or cleanup plan composed of validated `Step` objects.

    Attributes:
        recipe: Recipe identifier (e.g. `aws-iam-key`, `clean`).
        phase: Plan phase (e.g. `introduce`, `retire`, `delete`).
        inputs: Sorted `(key, value)` plan input pairs.
        steps: Ordered tuple of validated `Step` definitions.
    """

    recipe: str
    phase: str
    inputs: tuple[tuple[str, str], ...]
    steps: tuple[Step, ...]

    def __post_init__(self) -> None:
        if not _NAME.fullmatch(self.recipe) or not _NAME.fullmatch(self.phase):
            raise PlanError("a plan needs a plain recipe name and phase")
        names = {value for key, value in self.inputs if key in NAME_INPUTS and value}
        for step in self.steps:
            if step.by_name or step.retry:
                raise PlanError(
                    f"step {step.id}: only an undo's find finds by name or is asked again"
                )
            for inner in step.undo:
                if inner.by_name and not _by_own_name(inner, step, names):
                    raise PlanError(
                        f"step {step.id}: {inner.id} finds by name only by the name this plan gives its step, in a name"
                        " field, and keeps the one id it finds"
                    )
                # A find by name is never AWS's find of the other key: by_name and retry never meet.
                if inner.retry and (
                    other_key(inner) != dict(self.inputs).get("old_key") or not _keeps_one(inner)
                ):
                    raise PlanError(
                        f"step {step.id}: {inner.id} is asked again only as the find of a user's other key, not the plan's"
                        " old one, and keeps the one id it finds"
                    )
        # An input is shown at plan, check and apply: nothing in it may reorder or hide what a terminal shows.
        if any(_NOT_SHOWN.search(k) or _NOT_SHOWN.search(v) for k, v in self.inputs):
            raise PlanError("a plan's inputs must be plain text")
        if not 1 <= len(self.steps) <= MAX_STEPS:
            raise PlanError(f"a plan has between 1 and {MAX_STEPS} steps")
        ids = [step.id for step in self.steps]
        if len(set(ids)) != len(ids):
            raise PlanError("two steps share an id")
        for position, step in enumerate(self.steps):
            if step.differs and step.differs not in {s.capture for s in self.steps[:position]}:
                raise PlanError(
                    f"step {step.id}: differs names <<{step.differs}>>, which no earlier step keeps"
                )
        # A read run again and again is one that waits on a change keylineage made: never any other read. That is a refresh
        # or a rollout, or, after a step that makes a key, the find of that key by the name the plan gives it, which only
        # the key made can answer, from an API whose listing may lag its create (`http.lags`: Datadog's and OpenAI's):
        # no other recipe's find waits.
        for position, step in enumerate(
            (*self.steps, *(inner for s in self.steps for inner in s.undo))
        ):
            if step.waits and not (
                (len(step.pipeline) == 1 and kubectl.waitable(step.pipeline[0]))
                or (
                    position < len(self.steps)
                    and http.lags(step.pipeline[0])
                    and any(made.effect == "create" for made in self.steps[:position])
                    and named(step) in names
                    and _keeps_one(step)
                )
            ):
                raise PlanError(
                    f"step {step.id}: only a refresh or a rollout is waited for, or the find by its name of the key a step"
                    " made: no other read is run again"
                )

    @property
    def schema(self) -> str:
        """The plan's schema: 1.1 when a step, or an undo, has a field of `FIELDS_1_1` or runs one of `COMMANDS_1_1`, else 1.0.

        Returns:
            The schema this plan's document names.
        """
        steps = (*self.steps, *(inner for s in self.steps for inner in s.undo))
        newer = any(getattr(s, field) for s in steps for field in FIELDS_1_1) or any(
            command[:2] in COMMANDS_1_1 for s in steps for command in s.pipeline
        )
        return PLAN_SCHEMA_1_1 if newer else PLAN_SCHEMA

    def _body(self) -> dict[str, Any]:
        return {
            MARKER_KEY: "rotation-plan",
            "schema": self.schema,
            "recipe": self.recipe,
            "phase": self.phase,
            "inputs": dict(self.inputs),
            "steps": [step_document(step) for step in self.steps],
        }

    @property
    def hash(self) -> str:
        """SHA-256 over the plan's canonical text. Any change to any step changes it.

        Returns:
            The SHA-256 of the plan's canonical text, as hex. Any change to any step changes it.
        """
        text = json.dumps(self._body(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(text.encode("ascii")).hexdigest()

    def document(self) -> dict[str, Any]:
        """Return the complete `rotation-plan` JSON document including `hash`.

        Returns:
            The complete rotation plan document, with its hash.
        """
        return self._body() | {"hash": self.hash}


def _disallowed(step: Step, name: str = "") -> str:
    """The step, as a run names it (an undo as `STEP/undo/UNDO`), and the program of it that a plan may not run; empty when none."""
    name = name or step.id
    for command in step.pipeline:
        if not (
            command[0] in TOOLS
            or tuple(command) in FILTERS
            # `curl` only as `http.request` writes it: to a vendor's own host, sending nothing from a file.
            or (command[0] == http.PROGRAM and not http.refusal(command))
            # `kubectl` only in the shapes `kubectl.py` writes: one context and namespace, no Secret, no file.
            or (command[0] == kubectl.PROGRAM and not kubectl.refusal(command))
        ):
            return f"step {name} runs {bounded(shlex.join(command))}"
    return next(
        filter(None, (_disallowed(inner, f"{name}/undo/{inner.id}") for inner in step.undo)), ""
    )


def at_server(command: tuple[str, ...], where: tuple[str, ...]) -> tuple[str, ...]:
    """A `vault` command with the server and namespace written in front of its own options; any other as it is.

    Args:
        command: A command of a plan.
        where: The `-address=`, `-agent-address=` and `-namespace=` words, in that order.

    Returns:
        The command, pinned there if it is `vault`.
    """
    if command[0] != "vault":
        return command
    at = next(i for i, word in enumerate(command) if word.startswith("-"))
    return (*command[:at], *where, *command[at:])


def _pinned(words: tuple[str, ...]) -> bool:
    """Whether three words are a `vault` command's server and namespace, as `at_server` writes them: one server."""
    return (
        len(words) == len(_PINS)
        and all(word.startswith(pin) for word, pin in zip(words, _PINS, strict=True))
        and words[0].removeprefix(_PINS[0]) == words[1].removeprefix(_PINS[1])
    )


def _az_loud(path: tuple[str, ...], rest: tuple[str, ...]) -> str | None:
    """Of an Azure command that prints a value unless told not to: what makes it; None when given only keylineage's."""
    named = rest[::2]
    unknown = next((word for word in named if word not in _AZ_OPTIONS), None)
    if len(rest) % 2 or unknown is not None or len(set(named)) != len(named):
        return (
            f"with {bounded(unknown or ' '.join(named))}"
            if unknown
            else "with an option given twice, or none"
        )
    options = dict(zip(rest[::2], rest[1::2], strict=True))
    query = options.get("--query", "")
    if path[-2:] == ("app", "show"):
        return None if query == "appId" else f"with --query {bounded(query) or '(none)'}"
    if path[-2:] == ("credential", "list"):  # it keeps only the credentials' ids, or their number
        return (
            None
            if _CREDENTIAL_QUERIES.fullmatch(query)
            else f"with --query {bounded(query) or '(none)'}"
        )
    if path[-1] == "list":  # it keeps only the keys' names, or their number
        return None if query in KEY_QUERIES else f"with --query {bounded(query) or '(none)'}"
    if "--query" in options:
        return f"with --query {bounded(query)}"
    return None if options.get("--output") == "none" else "with no --output none"


def _vault_loud(words: tuple[str, ...]) -> str | None:
    """Of a `vault` command: what of it is not the read of a version number or the delete keylineage writes."""
    if words[:1] == ("read",):
        # The one Vault read keylineage writes: the version number in a secret's metadata, never its data.
        if len(words) != 7 or words[5] != "--":
            return "with other words than keylineage's read of a version number"
        if not _pinned(words[1:4]):
            return "not pinned to one server and namespace"
        if words[4] != "-field=current_version":
            return f"with {bounded(words[4])}"
        return None if VAULT_METADATA.fullmatch(words[6]) else f"of {bounded(words[6])}"
    # The delete of a secret's latest version (`clean.py`): it prints that it was deleted.
    if words[:2] == ("kv", "delete"):
        if len(words) != 8 or not words[5].startswith("-mount=") or words[6] != "--":
            return "with other words than keylineage's delete"
        return None if _pinned(words[2:5]) else "not pinned to one server and namespace"
    return ""


def loudness(command: tuple[str, ...]) -> str | None:
    """What of a command may print a value: None for one keylineage writes that prints none.

    Args:
        command: A command of a plan.

    Returns:
        None when it is on `QUIET` (as its options are written, where those matter), a `vault` read of a version number
        or `clean`'s delete, a `gh` read of a secret's name or time (`Store.described`), a `curl` GET or DELETE of a
        path keylineage sends it to, or a `kubectl` command as keylineage writes. Else the option, path or field that
        makes it print one, or an empty string for a command not on the list at all.
    """
    tool, words = command[0], command[1:]
    if tool == "vault":
        return _vault_loud(words)
    if tool == "gh":
        # A read of whether a repository holds a secret, by its name or when it was written, as `Store.described`
        # writes it, whole. GitHub never gives a value.
        if not store_module.github_read_refusal(command):
            return None
        asked = words[words.index("--jq") + 1] if "--jq" in words[:-1] else ""
        return (
            f"with --jq {bounded(asked)}"
            if asked and asked not in store_module.GITHUB_FIELDS
            else ""
        )
    if tool == http.PROGRAM:
        # A GET of a path keylineage reads, or a DELETE of a key: never a POST, which makes a key and is answered with it.
        why = http.quiet_refusal(command)
        return f"({why})" if why else None
    if tool == kubectl.PROGRAM:
        why = kubectl.refusal(command)
        return f"({why})" if why else None
    while tool == "aws" and len(words) >= 2 and words[0] in ("--profile", "--region"):
        words = words[2:]
    path = next((path for path in QUIET.get(tool, ()) if words[: len(path)] == path), None)
    if path is None:
        return ""
    if tool == "az" and path[-2:] in _AZ_LOUD:
        return _az_loud(path, words[len(path) :])
    return None


def prints_no_value(command: tuple[str, ...]) -> bool:
    """Whether a command is one keylineage writes that prints no value: what a step that carries no secret may run.

    Args:
        command: A command of a plan.

    Returns:
        Whether it is (`loudness`).
    """
    return loudness(command) is None


def makes_a_value(command: tuple[str, ...], profile: str = "") -> bool:
    """Whether a command makes a value and prints it as keylineage writes one: a POST that makes a key, or `_MAKERS`.

    Args:
        command: The first command of a step that carries a secret.
        profile: The plan's Databricks profile, which every `databricks` command of it is given last; empty for none.

    Returns:
        Whether it is one keylineage writes.
    """
    if command[0] == http.PROGRAM:
        return not http.make_refusal(command)
    if command[0] == "gcloud":
        return bool(_GCP_KEY_CREATE.fullmatch(" ".join(command[1:])))
    if command[0] == "databricks" and profile:
        if command[-2:] != ("--profile", profile):
            return False
        command = command[:-2]
    path = next((path for path in _MAKERS if command[: len(path)] == path), None)
    if path is None:
        return False
    words, at = command[len(path) :], 0
    for option, value in _MAKERS[path]:
        if words[at : at + 1] != (option,):
            return False
        if value is not None and (len(words) <= at + 1 or not value.fullmatch(words[at + 1])):
            return False
        at += 1 if value is None else 2
    return at == len(words)


def follows_a_file(command: tuple[str, ...]) -> bool:
    """Whether a command gives its tool a file or a URL to read: aws's `file://`, `fileb://` or a URL, az's `@FILE`.

    The tool reads it, and sends it, or says it back when the value is wrong: what a failed step says is shown and
    logged (the second security review of PR #29). No command keylineage writes does so, but a writer's
    `file:///dev/stdin`, which is compared whole with the store's (`Store.writers`).

    Args:
        command: A command of a plan.

    Returns:
        Whether it does.
    """
    if command[0] == "az":
        return any(word.startswith("@") or "=@" in word for word in command[1:])
    if command[0] == "aws":
        # A value is a word of its own, or follows the first `=` of an option given as one word: `--user-name=file://F`
        # is read as the file too (the third security review of PR #29).
        return any(
            value.lower().startswith(_AWS_FILES)
            for word in command[1:]
            for value in ((word, word.partition("=")[2]) if word.startswith("--") else (word,))
        )
    return False


@dataclass(frozen=True)
class Places:
    """What a plan may do with the stores it names, each command as `recipes.build` writes it there.

    Attributes:
        writers: Each command that writes a value to one, with where it goes, for a person to read.
        reads: Each command that prints one's value: run only first in a step that carries it to a store.
        described: Each read of whether a GitHub repository holds a secret: by its name, or when it was written.
        untaken: Each writer, or read of whether it is there, of a store the plan names that this keylineage does not
            take (a GitHub host not in its settings), with the store and why.
        hosted: Each writer of a Databricks store in a workspace the plan names, with the workspace's check, which the
            plan runs first (`workspace_check`).
    """

    writers: dict[tuple[str, ...], str]
    reads: frozenset[tuple[str, ...]]
    described: frozenset[tuple[str, ...]]
    untaken: dict[tuple[str, ...], tuple[str, str]]
    hosted: dict[tuple[str, ...], Step]


def workspace_check(profile: str, host: str) -> Step:
    """The read that checks a Databricks profile asks the workspace a plan's store names: first in the plan.

    Args:
        profile: The plan's Databricks profile.
        host: The workspace's host, as the store names it (`databricks:[HOST]SCOPE/KEY`).

    Returns:
        The step.
    """
    return Step(
        id="workspace-is-the-one-named",
        says=f"Check that the profile {profile} asks the workspace {host}",
        effect="read",
        pipeline=(("databricks", "auth", "profiles", "--skip-validate", "--output", "json"),),
        select=("profiles", "name", profile, "host"),
        matches=rf"(?i)https://{re.escape(host)}(?::443)?/?",
    )


def _twin_of(link: str) -> tuple[store_module.Store | None, str]:
    """The twin a link names, with its entry's address (`Store.like`), or why the link is not one keylineage writes."""
    old, _, twin = link.partition(" -> ")
    try:
        source, beside = store_module.parse(old), store_module.parse(twin)
    except PlanError as err:
        return None, str(err)
    if beside.kind == source.kind:
        name = (
            beside.secret[2]
            if beside.kind == "vault"
            else beside.address.rpartition("/")[2]
            if beside.kind == "databricks"
            else beside.address.split("/")[1].replace("-", "_")
            if beside.kind == "azure-kv"
            else beside.github[3]
            if beside.kind == "gh-secret"
            else beside.parameter[1].rpartition("/")[2]
            if beside.kind == "aws-ssm"
            else beside.aws_name[1].rpartition("/")[2]
        )
        expected = store_module.standardized(source, name)
        if expected is not None and expected.spec == beside.spec:
            return expected, ""
    return None, (
        f"the link {bounded(link)} does not name a twin beside its store: a twin is the same Vault secret's field, "
        "Databricks scope's key, Key Vault's secret, AWS path's secret or parameter, or repository's GitHub secret"
    )


def _twin_refusal(link: str) -> str:
    """Why a link is not one keylineage writes: a twin beside the store it links, in a store the plan names."""
    return _twin_of(link)[1]


def _links(plan: Plan) -> list[str]:
    return [link for link in dict(plan.inputs).get("links", "").split(", ") if " -> " in link]


def places(plan: Plan) -> Places:
    """Where a plan writes and reads values, rebuilt from the stores it names (`stores.py`), as `recipes.build` writes.

    Each store the plan names (`stores`, and the twins `links` writes beside them) gives its writers (`Store.writers`),
    the read of its value (`Store.get`) and, of a GitHub secret, the reads of its name and time (`Store.described`).
    Each `vault` command is pinned to the plan's server and namespace, and each `databricks` one given its profile, as
    the plan was. A store the plan does not name is written to by no step; nor is one this keylineage does not take (a
    GitHub host not in its settings), and why is kept. A link's twin not beside its store is no store of the plan's.

    Args:
        plan: A plan read back.

    Returns:
        Its places.
    """
    inputs = dict(plan.inputs)
    specs = [spec for spec in inputs.get("stores", "").split(", ") if spec]
    linked = [twin for link in _links(plan) if (twin := _twin_of(link)[0]) is not None]
    where = (
        f"{_PINS[0]}{inputs.get('vault_address', '')}",
        f"{_PINS[1]}{inputs.get('vault_address', '')}",
        f"{_PINS[2]}{inputs.get('vault_namespace', '')}",
    )
    profile = inputs.get("databricks_profile", "")

    def there(command: tuple[str, ...]) -> tuple[str, ...]:
        if command[0] == "vault" and "vault_address" in inputs:
            return at_server(command, where)
        if command[0] == "databricks" and profile:
            return (*command, "--profile", profile)
        return command

    writers: dict[tuple[str, ...], str] = {}
    reads: set[tuple[str, ...]] = set()
    described: set[tuple[str, ...]] = set()
    untaken: dict[tuple[str, ...], tuple[str, str]] = {}
    hosted: dict[tuple[str, ...], Step] = {}
    parsed: list[store_module.Store] = []
    for spec in specs:
        try:
            parsed.append(store_module.parse(spec))
        except PlanError as err:
            # Its writer as it would be, to say which step writes a store this keylineage does not take, and why.
            kind, _, address = spec.partition(":")
            with contextlib.suppress(PlanError, ValueError):
                taken_as = store_module.Store(kind, address)
                asked = store_module.GITHUB_FIELDS if kind == "gh-secret" else ()
                untaken.update(
                    (command, (spec, str(err)))
                    for command in (
                        *map(there, taken_as.writers()),
                        *map(taken_as.described, asked),
                    )
                )
    for store in (*parsed, *linked):
        for writer in store.writers():
            writers[there(writer)] = _destination(store, inputs)
            if store.kind == "databricks" and store.address.startswith("["):
                hosted[there(writer)] = workspace_check(
                    profile, store.address[1:].partition("]")[0]
                )
        if store.kind not in ("databricks", "gh-secret"):  # these give no value back
            reads.add(there(store.get()))
        if store.kind == "gh-secret":
            described.update(store.described(field) for field in store_module.GITHUB_FIELDS)
    return Places(writers, frozenset(reads), frozenset(described), untaken, hosted)


def scoped_aws(plan: Plan) -> list[tuple[str, str, str]]:
    """The AWS secrets and parameters a plan names with an account and region, as (account, region, name).

    `aws-sm:[ACCOUNT/REGION]NAME` is written wherever this shell's aws reaches, and the plan's commands carry only the
    region and the name: the account is a claim of the spec, shown to a person approving the plan (`_destination`).

    Args:
        plan: A plan read back.

    Returns:
        One entry for each such store the plan names, its twins too.
    """
    specs = [spec for spec in dict(plan.inputs).get("stores", "").split(", ") if spec]
    found: list[tuple[str, str, str]] = []
    twins = [twin for link in _links(plan) if (twin := _twin_of(link)[0]) is not None]
    parsed: list[store_module.Store] = []
    for spec in specs:
        with contextlib.suppress(PlanError):
            parsed.append(store_module.parse(spec))
    for store in (*parsed, *twins):
        account, region = store.scope
        if account:
            name = store.aws_name[1] if store.kind == "aws-sm" else store.parameter[1]
            found.append((account, region, name))
    return found


def _destination(store: store_module.Store, inputs: dict[str, str]) -> str:
    """Where a writer sends a value, as a person approving the plan reads it."""
    if store.kind == "vault":
        namespace = inputs.get("vault_namespace", "")
        return (
            f"{store.spec}, on the Vault server {inputs.get('vault_address', 'this shell asks')}"
            + (f" in the namespace {namespace}" if namespace else "")
        )
    if store.kind == "databricks" and inputs.get("databricks_profile"):
        return f"{store.spec}, in the workspace of the Databricks profile {inputs['databricks_profile']}"
    if store.kind in ("aws-sm", "aws-ssm"):
        account = _ARN_ACCOUNT.search(store.address) or _AWS_SCOPED_ACCOUNT.search(store.address)
        return f"{store.spec}, in the AWS account " + (
            account["account"] if account else "this shell's aws reaches"
        )
    if store.kind == "gh-secret":
        host, owner, repository, name = store.github
        return f"{store.spec}: the secret {name} of the repository {host}/{owner}/{repository}"
    if store.kind == "gcp-sm":
        project, location, _ = store.gcp
        return f"{store.spec}, in Google Cloud project {project}" + (
            f" (location {location})" if location else ""
        )
    return store.spec


def destinations(plan: Plan) -> list[str]:
    """Where each step that carries a value writes it, in the plan's order, once each: for a person to read.

    Args:
        plan: A plan read back.

    Returns:
        A line for each place.
    """
    found = places(plan).writers
    said: list[str] = []
    for step in plan.steps:
        for inner in (step, *step.undo):
            where = found.get(inner.pipeline[-1]) if inner.carries_secret else None
            if where and where not in said:
                said.append(where)
    return said


def _what(command: tuple[str, ...]) -> str:
    """A command, as a refusal names it: its tool's words, or for `curl` its method."""
    if command[0] == http.PROGRAM:
        return next((f"curl {word}" for word in command if word in http.METHODS), "curl")
    words = command[1:]
    while command[0] == "aws" and len(words) >= 2 and words[0] in ("--profile", "--region"):
        words = words[2:]
    named = next((at for at, word in enumerate(words) if word.startswith("-")), len(words))
    return bounded(" ".join((command[0], *words[: min(named, 4)])))


def _nearest(command: tuple[str, ...], writers: Sequence[tuple[str, ...]]) -> str:
    """Of the writers a plan's stores give, the one most like a command, as a refusal shows it."""
    if not writers:
        return "the plan names no store this keylineage writes to"

    def alike(writer: Sequence[str]) -> tuple[int, int]:
        same = next(
            (at for at, (a, b) in enumerate(zip(command, writer, strict=False)) if a != b),
            min(len(command), len(writer)),
        )
        return same, -abs(len(command) - len(writer))

    nearest: tuple[str, ...] = max(writers, key=alike)
    return f"the nearest the plan's stores give: {bounded(shlex.join(nearest))}"


def _step_shows(step: Step, found: Places, profile: str, name: str) -> str:
    """Why a step could show a value; empty when it cannot. Each of its undo steps is asked the same."""
    first, last = step.pipeline[0], step.pipeline[-1]
    if untaken := found.untaken.get(last) or found.untaken.get(first):
        spec, why = untaken
        touches = "writes" if step.carries_secret else "reads"
        return f"step {name} {touches} {spec}, which this keylineage does not take: {why}"
    if not step.carries_secret:
        loud = loudness(first)
        if loud is not None:
            return (
                f"step {name} carries no secret, and runs {_what(first)}{f' {loud}' if loud else ''}, which is not a "
                "command keylineage writes that prints no value: what prints one runs only first in a step that "
                f"carries it to a store: {SHOWN}"
            )
        if first[0] == "gh" and first not in found.described:
            return (
                f"step {name} reads a GitHub secret that is not one of the plan's stores: {SHOWN}"
            )
        if follows_a_file(first):
            return f"step {name} gives {_what(first)} a file or a URL to read, which it could say back: {SHOWN}"
    elif not (makes_a_value(first, profile) or first in found.reads):
        return (
            f"step {name} carries a secret from {_what(first)}, which is not a command keylineage writes that makes "
            f"a value, nor the read of one of the plan's stores: {SHOWN}"
        )
    elif filtered := next((c for c in step.pipeline[1:-1] if c not in FILTERS), None):
        return (
            f"step {name} carries a secret through {bounded(shlex.join(filtered))}, which is not a filter keylineage "
            f"writes: {SHOWN}"
        )
    elif last not in found.writers:
        return (
            f"step {name} carries a secret, and ends in {bounded(shlex.join(last))}, which is not the write to one of "
            f"the plan's stores as keylineage writes it ({_nearest(last, list(found.writers))}): {SHOWN}"
        )
    return next(
        filter(
            None,
            (_step_shows(inner, found, profile, f"{name}/undo/{inner.id}") for inner in step.undo),
        ),
        "",
    )


def value_refusal(plan: Plan) -> str:
    """Why a plan could show a value it makes or reads, which keylineage prints and logs as a step prints it; empty when none.

    A step that carries no secret runs only a command that prints no value (`prints_no_value`), and gives it no file to
    read (`follows_a_file`). A step that carries one starts with what makes a value as keylineage writes it
    (`makes_a_value`) or the read of one of the plan's stores, and passes it only through filters, to the write to one
    of the plan's stores, as keylineage writes it (`places`): so a value goes there and nowhere else. A plan edited to
    leave the writer out, to give it another option, to send the vendor's create alone, to read a store back as a step
    of its own, or to carry what it was not made for, is refused (finding 1 of the second security review of PR #22,
    and the security reviews of PR #29). So is one that writes to a Databricks workspace it names without first checking
    that its profile asks that workspace (`workspace_check`), and one that writes a store this keylineage does not take,
    which says so.

    Args:
        plan: A plan read back.

    Returns:
        Why it is refused, or an empty string.
    """
    twin = next(filter(None, (_twin_refusal(link) for link in _links(plan))), "")
    if twin:
        return f"{twin}: {SHOWN}"
    found = places(plan)
    profile = dict(plan.inputs).get("databricks_profile", "")
    refused = next(
        filter(None, (_step_shows(step, found, profile, step.id) for step in plan.steps)), ""
    )
    if refused:
        return refused
    for step in plan.steps:
        for inner in (step, *step.undo):
            check = found.hosted.get(inner.pipeline[-1]) if inner.carries_secret else None
            if check is not None and plan.steps[:1] != (check,):
                return (
                    f"step {step.id} writes to a Databricks workspace the plan names, and the plan does not first "
                    f"check that the profile {profile} asks it, as keylineage writes that check ({check.id}): {SHOWN}"
                )
    return ""


def from_document(document: object) -> Plan:
    """A plan read back from its document. A document whose hash no longer fits its steps is refused.

    Args:
        document: A decoded JSON document.

    Returns:
        The plan, after its recorded hash has been checked against its steps.
    """
    if not isinstance(document, dict) or document.get(MARKER_KEY) != "rotation-plan":
        raise PlanError("this is not a keylineage rotation plan")
    if document.get("schema") not in (PLAN_SCHEMA, PLAN_SCHEMA_1_1):
        raise PlanError(
            f"the plan has schema {document.get('schema')!r}; this build reads {PLAN_SCHEMA} and {PLAN_SCHEMA_1_1}"
        )
    inputs, steps = document.get("inputs"), document.get("steps")
    if (
        not isinstance(inputs, dict)
        or not all(isinstance(k, str) and isinstance(v, str) for k, v in inputs.items())
        or not isinstance(steps, list)
        or not isinstance(document.get("recipe"), str)
        or not isinstance(document.get("phase"), str)
    ):
        raise PlanError("the plan is not as keylineage writes it")
    plan = Plan(
        recipe=document["recipe"],
        phase=document["phase"],
        inputs=tuple(sorted(inputs.items())),
        steps=tuple(_step_from(step) for step in steps),
    )
    if document["schema"] != plan.schema:
        raise PlanError(
            f"the plan has schema {document['schema']}, but its steps are those of schema {plan.schema}: "
            "make the plan again with this keylineage"
        )
    # vault, databricks, az, gcloud and pc only with the commands and options keylineage gives them (`argv.py`),
    # databricks with the profile the plan was made with (or none), and aws with none of its global options.
    profile = dict(plan.inputs).get("databricks_profile", "")
    for step in plan.steps:
        for inner in (step, *step.undo):
            why = argv.refusal(inner.pipeline, inner.carries_secret, profile)
            if not why:
                why = next(filter(None, (http.aws_option_refusal(c) for c in inner.pipeline)), "")
            if why:
                name = step.id if inner is step else f"{step.id}/undo/{inner.id}"
                raise PlanError(f"step {name}: {why}")
    disallowed = next(filter(None, (_disallowed(step) for step in plan.steps)), "")
    if disallowed:
        raise PlanError(
            f"{disallowed}: a step runs a program keylineage does not run, or joins a command keylineage does not "
            "write (or a command an older or a newer keylineage writes: make the plan again with this one)"
        )
    # An undo is written only for a step that makes a value and carries it to a store: such a step tells a program that
    # never started from one that ran (`run.NothingRan`), so none of its undo runs when nothing of it did (the security
    # review of PR #27).
    loose = next((step.id for step in plan.steps if step.undo and not step.carries_secret), "")
    if loose:
        raise PlanError(
            f"step {loose} has an undo, but carries no secret: keylineage writes an undo only for a step that makes a value"
        )
    if document.get("hash") != plan.hash:
        raise PlanError("the plan's hash does not fit its steps: it was changed after it was made")
    refused = value_refusal(plan)
    if refused:
        raise PlanError(refused)
    return plan


def fill(command: tuple[str, ...], captured: dict[str, str]) -> tuple[str, ...]:
    """A command with each `<<name>>` replaced by the value an earlier step captured. Never the program: that is written out.

    Args:
        command: A command, with `<<name>>` placeholders.
        captured: The values earlier steps captured, by name.

    Returns:
        The command with each placeholder filled. The program is never filled in.
    """
    if _PLACEHOLDER.search(command[0]):
        raise PlanError("a program is written out, never filled in from an earlier step")

    def value(match: re.Match[str]) -> str:
        if match.group(1) not in captured:
            raise PlanError(f"needs <<{match.group(1)}>>, which no earlier step that ran has given")
        return captured[match.group(1)]

    return tuple(_PLACEHOLDER.sub(value, argument) for argument in command)


def placeholders(command: tuple[str, ...]) -> list[str]:
    """The names of the `<<name>>` placeholders in a command, in order.

    Args:
        command: A command, with `<<name>>` placeholders.

    Returns:
        The placeholders' names, as often as each is written.
    """
    return [found for argument in command for found in _PLACEHOLDER.findall(argument)]


def choose(output: str, select: tuple[str, ...], flag: bool = False) -> str:
    """One value out of a tool's JSON output, as a step's `select` says. Empty when no item matches.

    A JSON `true` or `false` is taken only as a flag (`flag`, for a step that expects one of `FLAGS`), and then
    written as JSON writes it; nothing else is a flag. Anywhere else it is no value: an id that is a boolean is
    no id, and a step that keeps one would fill `True` into a later command.

    Args:
        output: A tool's JSON output.
        select: The path of the item to take, as the step writes it.
        flag: Whether the value taken must be a JSON `true` or `false`.

    Returns:
        The chosen value, or an empty string when no item matches.
    """
    list_key, field, value, take = select

    def at(item: object, path: str) -> object:
        """The field a dotted path names, inside the item's objects; None when any of them is missing."""
        for part in path.split("."):
            item = item.get(part) if isinstance(item, dict) else None
        return item

    try:
        found = json.loads(output)
    except ValueError:
        raise PlanError("the output is not JSON") from None
    if field:
        if isinstance(found, dict):
            # An API that leaves an empty list out answers `{}` (`LEFT_OUT_WHEN_EMPTY`). An answer without the list
            # (an error, another object, or `{}` from any other API) is no listing, and is not read as empty.
            if list_key not in found and (found or list_key not in LEFT_OUT_WHEN_EMPTY):
                raise PlanError("the output holds no list to choose from")
            found = found.get(list_key, [])
        if not isinstance(found, list):
            raise PlanError("the output holds no list to choose from")
        matching = [
            item
            for item in found
            if isinstance(item, dict)
            and (str(found_at) if (found_at := at(item, field)) is not None else "") == value
        ]
        if not matching:
            return ""
        if len(matching) > 1:
            raise PlanError(f"more than one item has that {field}")
        found = matching[0]
    taken = at(found, take)
    if flag:
        if not isinstance(taken, bool):
            raise PlanError(f"the output has no {take} that is true or false")
        return FLAGS[0] if taken else FLAGS[1]
    # A list of plain words (a key's roles) is taken as one, in order, joined by commas: as a tool takes such a list back.
    if (
        isinstance(taken, list)
        and taken
        and all(isinstance(item, str) and _FIELD.fullmatch(item) for item in taken)
    ):
        return ",".join(sorted(taken))
    if isinstance(taken, bool) or not isinstance(taken, str | int):
        raise PlanError(f"the output has no {take}")
    return str(taken)


def capturable(output: str) -> bool:
    """Return whether `output` is a plain identifier safe to capture for later plan steps.

    Args:
        output: A tool's output.

    Returns:
        True when the output is a plain identifier, safe to keep for later steps.
    """
    return _CAPTURED.fullmatch(output) is not None


def _by_own_name(find: Step, step: Step, names: set[str]) -> bool:
    """Whether a find is by the name the plan gives the key its step makes, and keeps the one id it finds.

    The name is a name input of the plan, and the step's own commands give it whole (`_gives`): databricks' comment,
    `--display-name`, a JSON body's name.
    """
    name = named(find)
    field = find.select[1] if find.select else ""
    return (
        name in names
        and any(_gives(argument, name, field) for command in step.pipeline for argument in command)
        and _keeps_one(find)
    )


def _gives(argument: str, name: str, field: str = "") -> bool:
    """Whether a command's argument gives this name whole: as itself, as `--option=name`, or as a JSON body's value.

    A find by a dotted field (`attributes.name`) reads back a wrapped request's body (`http.Vendor.wrapped`): the name is
    given at that field under `data`, Datadog's `{"data": {"attributes": {"name": ...}}}`, and nowhere else. A part of a
    URL or of another value (`api_keys`, `V2`) is no name given.
    """
    if name in (argument, argument.partition("=")[2]):
        return True
    try:
        body = json.loads(argument)
    except ValueError:
        return False
    if not isinstance(body, dict):
        return False
    if "." not in field:
        return name in body.values()
    at: object = body
    for part in ("data", *field.split(".")):
        at = at.get(part) if isinstance(at, dict) else None
    return at == name


def _one_query(command: Sequence[str]) -> bool:
    """Whether a command gives `--query` once, as the whole word, and no other word that could be one.

    az and aws take the last query given, `--query=X` and an abbreviation (`--quer X`) among them, which need not be
    the one read here.
    """
    return [word for word in command if word.startswith("--q")] == ["--query"]


def _keeps_one(find: Step) -> bool:
    """Whether a find keeps what it finds (`capture`) under a pattern that refuses an empty answer, one listing nothing.

    No pattern is an empty one. So a find that lists two lines, or none, fails rather than keep one or nothing.
    """
    return bool(find.capture) and re.fullmatch(find.matches, "") is None


def named(step: Step) -> str:
    """The name a find picks its item by: a name field's value in its `select`, or an Azure display name; else empty.

    Args:
        step: A read step.

    Returns:
        The name, or an empty string when the step does not pick by one.
    """
    if step.select:
        return step.select[2] if step.select[1] in NAME_FIELDS else ""
    command = step.pipeline[0]
    if command[:5] == ("az", "ad", "app", "credential", "list") and _one_query(command):
        found = _BY_DISPLAY_NAME.fullmatch(command[command.index("--query") + 1])
        return found[1] if found else ""
    return ""


def other_key(step: Step) -> str:
    """The old key an AWS find of a user's other key leaves out; else empty.

    Args:
        step: A read step.

    Returns:
        The old key's id, or an empty string when the step is no such find.
    """
    command = step.pipeline[0]
    if command[:3] != ("aws", "iam", "list-access-keys") or not _one_query(command):
        return ""
    found = _OTHER_KEY.fullmatch(command[command.index("--query") + 1])
    return found[1] if found else ""


def _lines(step: Step, number: str, indent: str) -> list[str]:
    lines = [f"{indent}{number} [{step.effect}] {step.says}"]
    lines.append(
        f"{indent}    "
        + "\n".join(shlex.join(c) for c in step.pipeline).replace("\n", f" |\n{indent}      ")
    )
    if step.carries_secret:
        lines.append(
            f"{indent}    carries a secret: the programs are joined directly; keylineage reads and prints nothing of it"
        )
    if step.select:
        which = f" of the item whose {step.select[1]} is {step.select[2]}" if step.select[1] else ""
        lines.append(f"{indent}    from its JSON output, {step.select[3]}{which} is taken")
    if step.expect is not None:
        lines.append(
            f"{indent}    must print exactly: {step.expect}"
            if step.expect
            else f"{indent}    must find nothing"
        )
    if step.matches:
        lines.append(f"{indent}    must match the pattern: {step.matches}")
    if step.differs:
        lines.append(f"{indent}    must not print what <<{step.differs}>> was")
    if step.waits:
        lines.append(f"{indent}    run again until it passes, for up to {step.waits} seconds")
    if step.fails:
        lines.append(f"{indent}    if it fails: {_NOT_SHOWN.sub(' ', step.fails)}")
    if step.capture:
        lines.append(f"{indent}    its output is kept as <<{step.capture}>>")
    if step.by_name:
        lines.append(
            f"{indent}    found by its name, {named(step)}: asked again for a while; if the step may have made nothing,"
            " it is only reported, and nothing is deleted"
        )
    if step.retry:
        lines.append(
            f"{indent}    the user's key other than {other_key(step)}: asked again for a while if the step made its key,"
            " which a user's limit of two makes the only other; not asked if the step may have made nothing"
        )
    for position, inner in enumerate(step.undo, 1):
        lines += _lines(inner, f"if this fails, {position}:", indent + "    ")
    return lines


def render(plan: Plan, above: Sequence[str] = ()) -> str:
    """The plan for a person to read before approving it.

    `above` is printed over the hash, to be read before it is approved: what a graph says of who
    uses the entries the plan touches. It is no part of the plan, and the hash does not cover it.

    Args:
        plan: The plan to show.
        above: Lines printed above the hash, to read before approving.

    Returns:
        The plan as text for a person to read before approving it.
    """
    lines = [f"{plan.recipe}: {plan.phase}"]
    lines += [f"  {name} = {value}" for name, value in plan.inputs]
    lines.append("")
    for number, step in enumerate(plan.steps, 1):
        lines += _lines(step, f"{number}.", "")
    lines += ["", *above, *([""] if above else []), f"plan hash: {plan.hash}"]
    return "\n".join(lines) + "\n"
