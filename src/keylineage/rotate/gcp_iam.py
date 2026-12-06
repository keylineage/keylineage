r"""Rotating a Google Cloud service account's key, through the `gcloud` tool, in three phases.

    introduce  make a new key and put its key file in each store; the old key keeps working
    retire     once consumers have picked the new key up: disable the old key (it can be enabled again)
    remove     once nothing has broken: delete the old key, which cannot be undone

A service account may have up to 10 keys, which is what gives the overlap. The plan counts only the
user-managed ones: Google does not say whether its own keys count too. If they do, the create step
fails and nothing is made; counting them could refuse an account that has room.

The first store receives the new key file straight from `gcloud iam service-accounts keys create -`,
and the key file is never written to disk. Google's reference documents OUTPUT-FILE only as a path,
and does not mention `-`; it is what Cloud SDK 594.0.1 does. Its output-file check takes `-` as
standard output, writable (lib/googlecloudsdk/command_lib/iam/iam_util.py:1476-1478); `keys create`
(lib/surface/iam/service_accounts/keys/create.py:85) calls `log.WriteToFileOrStdout`, which writes the
bytes to standard output for `-` (lib/googlecloudsdk/core/log.py:902-919). The line "created key [ID]
of type [json] as [-] for [ACCOUNT]" goes to `log.status`, standard error (log.py:880), which a step
that carries a secret discards, so standard output is the key file alone. A gcloud that did not take
`-` so would write the key to a file named `-`. Each further store is copied from the first.

The value is the whole JSON key file, as `GOOGLE_APPLICATION_CREDENTIALS` and the client libraries
read it. On its way it loses its newlines (`tr -d '\n'`, as every value does) and is the same JSON
after: the line breaks in `private_key` are written in the file as `\n`, two characters, and `grep .`
passes every line of it, since none is empty.

A key has no name to find it by, so the plan goes by when keys were made (`validAfterTime`, which
gcloud's own `--created-before` compares, and which gcloud's `--filter` compares as times). It keeps
when the old key was made, refusing an old key dated in the future (an uploaded key's certificate may
be), and checks that no user-managed key was made after it: so `--old-key` must be the account's
newest user-managed key, and a plan already run stops before anything is made. After the create, the
new key is the one key made after the old one. A key someone else makes in between gives two, and the
step fails with nothing deleted. Retire and remove take `--new-key` only for a key made after the old
one.

That `validAfterTime` is when Google made the key is not documented: gcloud's `--created-before`
reads it so, and nothing says Google dates it back. The first real run should confirm it, against
the time of its `CreateServiceAccountKey` entry in the audit log.

Google says a new key may need 60 seconds or more before another operation with it; that listing is
such an operation is keylineage's inference. If the list does not show the new key yet, its id is not
found after the key is stored, and `gcloud iam service-accounts keys list` gives it. The undo's search
is by time, so it is asked once and never again (`run.py`): asked again, it could find a key someone
made meanwhile. When it fails, it says the key may be there and gives the command that looks.

Every command that asks the IAM API names the project (`--project`): `keys disable` and `keys enable`
take the key as a resource of a project and fail without one, and the others do not use it. gcloud
runs with `CLOUDSDK_CORE_LOG_HTTP=false` (`run.py`): with `core/log_http` set, it writes every HTTP
answer, the new key's included, to its log files.

Commands and what they print are as Google's reference gives them (read 2026-12-04) and as the
source of Cloud SDK 594.0.1 has them (`keys create`'s output file, `--filter`'s comparison of times);
no key has yet been made through this recipe. Not checked before anything is made: an organisation
policy that forbids new keys (`iam.disableServiceAccountKeyCreation`, enforced by default in an
organisation made on or after 3 May 2024). The create step then fails (FAILED_PRECONDITION) and the
plan stops there. A create whose gcloud fails is taken to have made nothing, and its undo is not run (`run.py`): a
search by time could find another's key. Its detail gives the command that looks, since gcloud can fail after Google
made the key (an answer lost on its way back). One whose gcloud cannot start ran nothing: it says so, and no more.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from ..model import bounded
from . import stores as store_module
from .aws_iam import copies
from .plan import Plan, PlanError, Step

RECIPE = "gcp-service-account-key"
PHASES = ("introduce", "retire", "remove")
# A key's id: everything after `keys/` in its name, and a key file's `private_key_id`. Google documents no form for
# it; its examples are hexadecimal, 40 digits in a key file and 21 in gcloud's help, so any length near those is taken.
KEY_ID = r"[0-9a-f]{16,64}"
# A project's id: 6 to 30 small letters, digits and hyphens, starting with a letter and not ending with a hyphen.
PROJECT = r"[a-z][a-z0-9-]{4,28}[a-z0-9]"
# A service account's email: one made in a project (`NAME@PROJECT.iam.gserviceaccount.com`), or a default one
# (Compute Engine's `NUMBER-compute@developer...`, App Engine's `PROJECT@appspot...`). It never starts with `-`.
EMAIL = (
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    rf"@(?:{PROJECT}\.iam|developer|appspot)\.gserviceaccount\.com"
)
# When a key was made, as the API gives it: RFC 3339, in UTC, with 0 to 9 digits of a second.
MADE = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z"

_KEY_ID = re.compile(KEY_ID)
_PROJECT = re.compile(PROJECT)
_EMAIL = re.compile(EMAIL)
_IN_PROJECT = re.compile(rf"[^@]+@(?P<project>{PROJECT})\.iam\.gserviceaccount\.com")

# What a read prints of each key: its id, when it was made, or whether it is disabled. Never more of it.
_IDS = "--format=value(name.scope(keys))"
_MADE_AT = "--format=value(validAfterTime)"
_STATUS = "--format=value(disabled.yesno(yes=disabled,no=enabled))"
# The keys made after the old one. gcloud compares the two as times, not as text.
_NEWER = "--filter=validAfterTime><<old_made>>"
# One key, by its id; `-PT0S` is now, so a key dated in the future is not found.
_BEFORE_NOW = " AND validAfterTime<-PT0S"
_MADE_LATER = " AND validAfterTime><<old_made>>"
_ACCOUNT = ("gcloud", "config", "get-value", "account")
_IMPERSONATED = ("gcloud", "config", "get-value", "auth/impersonate_service_account")

_WHO = (
    Step(
        id="who",
        says="Show which Google account gcloud is logged in as",
        effect="read",
        pipeline=(_ACCOUNT,),
    ),
    # gcloud acts as this service account instead, if one is set (in the configuration or the environment), and
    # says so only on standard error: the account above is then not who makes the changes.
    Step(
        id="acting-as",
        says="Show the service account gcloud acts as instead, if it impersonates one: empty when it does not",
        effect="read",
        pipeline=(_IMPERSONATED,),
    ),
)

# What `rotate check` may run of gcloud unapproved: the reads this recipe writes, each in its one shape. gcloud has
# options that read or write files or act as someone else (`--flags-file`, `--configuration`, `--log-http`,
# `--impersonate-service-account`), and projections that print any field: each option is taken only as written here.
_TIME = rf"(?:{MADE}|<<old_made>>)"
_LIST_OPTION = re.compile(
    "|".join(
        (
            rf"--iam-account={EMAIL}",
            "--managed-by=user",
            rf"--project={PROJECT}",
            rf"--filter=name~/keys/{KEY_ID}\$(?:{re.escape(_BEFORE_NOW)}| AND validAfterTime>{_TIME})?",
            rf"--filter=validAfterTime>{_TIME}",
            re.escape(_IDS),
            re.escape(_MADE_AT),
            re.escape(_STATUS),
        )
    )
)
_LIST_NEEDS = {"--iam-account", "--managed-by", "--project", "--format"}


def read_refusal(command: tuple[str, ...]) -> str:
    """Why a gcloud command is not a read this recipe writes; empty when it is one.

    Args:
        command: The command, starting with `gcloud`.

    Returns:
        Why a check may not run it unapproved, or an empty string.
    """
    words = list(command[1:])
    if tuple(command) in (_ACCOUNT, _IMPERSONATED):
        return ""
    if words[:3] == ["iam", "service-accounts", "describe"]:
        if (
            len(words) == 6
            and _EMAIL.fullmatch(words[3])
            and re.fullmatch(rf"--project={PROJECT}", words[4])
            and words[5] == "--format=value(projectId)"
        ):
            return ""
        return "a description of a service account is read only for its project"
    if words[:4] != ["iam", "service-accounts", "keys", "list"]:
        return f"gcloud {bounded(' '.join(words[:4]))} is not a read keylineage writes"
    options = words[4:]
    names = [option.partition("=")[0] for option in options]
    if len(set(names)) != len(names) or not set(names) >= _LIST_NEEDS:
        return "a list of keys names the account, its user-managed keys, the project and what to print, each once"
    refused = next((option for option in options if not _LIST_OPTION.fullmatch(option)), None)
    if refused is not None:
        return f"{bounded(refused)} is not an option keylineage gives this read"
    return ""


def _keys(account: str, project: str, *shape: str) -> tuple[str, ...]:
    """A list of the account's user-managed keys, as `shape` picks and prints them: never a key's private part."""
    return (
        "gcloud",
        "iam",
        "service-accounts",
        "keys",
        "list",
        f"--iam-account={account}",
        "--managed-by=user",
        f"--project={project}",
        *shape,
    )


def _old_made(account: str, project: str, old_key: str) -> Step:
    """When the old key was made, kept as `<<old_made>>`: it must be one of the account's user-managed keys, made before now."""
    return Step(
        id="old-key-made",
        says=f"Show when {old_key}, one of the account's user-managed keys, was made: before now",
        effect="read",
        pipeline=(
            _keys(account, project, f"--filter=name~/keys/{old_key}${_BEFORE_NOW}", _MADE_AT),
        ),
        matches=MADE,
        capture="old_made",
    )


def _status(
    step_id: str, says: str, account: str, project: str, key: str, expect: str, later: str = ""
) -> Step:
    """A check that the key is one of the account's user-managed keys, and enabled or disabled: empty when it is none."""
    return Step(
        id=step_id,
        says=says,
        effect="read",
        pipeline=(_keys(account, project, f"--filter=name~/keys/{key}${later}", _STATUS),),
        expect=expect,
    )


def _made(step_id: str, says: str, account: str, project: str, capture: str) -> Step:
    """The id of the one key made after the old one: it fails if there is none, or more than one."""
    return Step(
        id=step_id,
        says=says,
        effect="read",
        pipeline=(_keys(account, project, _NEWER, _IDS),),
        matches=KEY_ID,
        capture=capture,
    )


def _change(verb: str, key: str, account: str, project: str, *more: str) -> tuple[str, ...]:
    return (
        "gcloud",
        "iam",
        "service-accounts",
        "keys",
        verb,
        key,
        f"--iam-account={account}",
        f"--project={project}",
        *more,
    )


def plan(
    account: str,
    project: str,
    old_key: str,
    phase: str = "introduce",
    stores: Sequence[str] = (),
    new_key: str = "",
) -> Plan:
    """Build a Google Cloud service account key rotation plan (`introduce`, `retire` or `remove`).

    Args:
        account: The service account's email.
        project: The id of the project the service account is in.
        old_key: The id of the key being replaced (an id, never the key file).
        phase: Rotation phase (`introduce`, `retire` or `remove`).
        stores: The stores the new key file is written to during `introduce`; the first is written from gcloud.
        new_key: The id of the key made in `introduce`, for `retire` and `remove`.

    Returns:
        The plan, ready to print, check or run.
    """
    if phase not in PHASES:
        raise PlanError(f"phase must be one of {', '.join(PHASES)}")
    if not _EMAIL.fullmatch(account):
        raise PlanError(
            "service-account must be the service account's email (NAME@PROJECT.iam.gserviceaccount.com)"
        )
    if not _PROJECT.fullmatch(project):
        raise PlanError("project must be the id of the project the service account is in")
    named = _IN_PROJECT.fullmatch(account)
    if named and named["project"] != project:
        raise PlanError(
            f"service-account {account} is in the project {named['project']}, not {project}"
        )
    if not _KEY_ID.fullmatch(old_key):
        raise PlanError(
            "old-key must be the id of the key being replaced (hexadecimal digits), not the key file"
        )
    inputs = {"service_account": account, "project": project, "old_key": old_key}
    steps = [
        *_WHO,
        Step(
            id="service-account",
            says=f"Check that the service account {account} is in the project {project}",
            effect="read",
            pipeline=(
                (
                    "gcloud",
                    "iam",
                    "service-accounts",
                    "describe",
                    account,
                    f"--project={project}",
                    "--format=value(projectId)",
                ),
            ),
            expect=project,
        ),
        _old_made(account, project, old_key),
    ]

    if phase == "introduce":
        targets = store_module.parse_all(stores)
        inputs["stores"] = ", ".join(t.spec for t in targets)
        steps += [
            # User-managed keys only, and 10 or more stop the plan: whether Google's own keys count is not documented.
            Step(
                id="room-for-a-key",
                says="Check that the account has at most 9 user-managed keys: a service account may have 10",
                effect="read",
                pipeline=(_keys(account, project, _IDS),),
                matches=rf"(?:{KEY_ID}\s+){{0,8}}{KEY_ID}",
            ),
            # The new key is found as the one key made after the old one, so there must be none yet. This also stops a
            # plan run again: the key its first run made is there.
            Step(
                id="not-already-made",
                says="Check that no key was made after the old one: this plan has not already been run",
                effect="read",
                pipeline=(_keys(account, project, _NEWER, _IDS),),
                expect="",
            ),
            Step(
                id="create-and-store",
                # The store is in the command: with a long secret id, the line would be too long to name both.
                says=f"Make a key for {account}, and store its key file in the first store",
                effect="create",
                pipeline=store_module.write_from(
                    (
                        "gcloud",
                        "iam",
                        "service-accounts",
                        "keys",
                        "create",
                        "-",
                        f"--iam-account={account}",
                        "--key-file-type=json",
                        f"--project={project}",
                    ),
                    targets[0],
                ),
                carries_secret=True,
                undo=(
                    _made(
                        "find-the-new-key",
                        "Find the key that was made but could not be stored",
                        account,
                        project,
                        "orphan_key",
                    ),
                    Step(
                        id="delete-the-new-key",
                        says="Delete that key: its key file was never kept anywhere",
                        effect="delete",
                        pipeline=(
                            _change("delete", "<<orphan_key>>", account, project, "--quiet"),
                        ),
                    ),
                ),
            ),
            # The new id is shown before any copy is made: a copy that fails stops the run, and retire needs the id.
            _made(
                "new-key-id",
                "Show the new key's id (an id, not a secret): the retire phase needs it",
                account,
                project,
                "new_key",
            ),
            *copies(targets),
        ]
        return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))

    if not _KEY_ID.fullmatch(new_key) or new_key == old_key:
        raise PlanError(f"{phase} needs new-key, the id of the key made in the introduce phase")
    inputs["new_key"] = new_key
    steps.append(
        _status(
            "new-key-is-enabled",
            f"Check that the new key {new_key} was made after the old one, and is enabled",
            account,
            project,
            new_key,
            "enabled",
            _MADE_LATER,
        )
    )
    if phase == "retire":
        steps += [
            _status(
                "old-key-is-enabled",
                f"Check that {old_key} is one of the account's keys, and enabled",
                account,
                project,
                old_key,
                "enabled",
            ),
            Step(
                id="disable-the-old-key",
                says=f"Disable {old_key}. It is not deleted: gcloud iam service-accounts keys enable switches it back on",
                effect="disable",
                pipeline=(_change("disable", old_key, account, project),),
            ),
        ]
        return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))

    steps += [
        _status(
            "old-key-is-disabled",
            f"Check that {old_key} is disabled, so nothing can be using it",
            account,
            project,
            old_key,
            "disabled",
        ),
        Step(
            id="delete-the-old-key",
            says=f"Delete {old_key}. This cannot be undone",
            effect="delete",
            pipeline=(_change("delete", old_key, account, project, "--quiet"),),
        ),
    ]
    return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))
