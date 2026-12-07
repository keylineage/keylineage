"""Rotating an OpenAI API key through OpenAI's Administration API, asked with `curl` (`http.py`).

`introduce` makes a new key for a project's service account and stores it; `retire` deletes the old
key. Both work during the change, which gives the overlap. A key of a service account is the one kind
the Administration API can make: a person's own key is made only in the dashboard. An old key a person
made is replaced by one of the service account, so the code that read it reads a key no person owns.

The admin key (`OPENAI_ADMIN_KEY`, made in the dashboard's admin keys) is read by `curl` from the
environment: it is on no command line and in no plan, keylineage never reads it, and no other program keylineage
starts is given it (`run._environment`, `http.unshared`).

What each request takes and gives is from OpenAI's API reference, read 2026-12-04
(developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/projects):

- `POST /v1/organization/projects/{project}/service_accounts/{account}/api_keys` makes a key and gives
  it once, in the answer's top-level `value` (`{"id": "key_...", "name": ..., "value": "sk-..."}`). `sed`
  takes the first `value` that begins `sk-`, as the reference's example does, out on the way to the store
  (`JSON_VALUE`); keylineage reads none of it.
- `GET .../api_keys/{key}` describes a key (its `id`, `name`, `status`); with `?include_disabled=true` a
  revoked key too, as `inactive`. `GET .../api_keys` lists the project's keys under `data`, at most 100 at a
  time, with `has_more` when there are more, never with their value: a listing gives `redacted_value` only.
- `DELETE .../api_keys/{key}` deletes a key, and not its service account.

The new key is named as Pinecone's is (`names.py`): the policy's name for the key, then its generation,
`OPENAI__PROD__ADMIN__V2`. The plan proves the old key is the generation before, or, for `V1`, no
generation of this name.

**What the new key may do.** It is made with its name alone: no `scopes`, no spend limit and no expiry. A key's
description shows its spend limit and expiry but not its scopes, so the old key's cannot be carried over, and the
reference does not say what a key made without `scopes` may do. Restrict it in the dashboard, or with the API's
update of a key, right after `introduce`, which stores and copies it, before anything reads the stores again.

**A project of 100 keys or more is refused** before anything is made (`fewer-than-100-keys`): every later read
finds a key by name in one listing of 100, and the new key must be in it, so the project must hold 99 at most.
Keys someone else makes between that read and the create can still push the new key past 100: then `new-key-id`
finds nothing (the key is stored in the first store only), or the undo's find misses it, as below.

**A listing just after the create.** OpenAI says "status-filtered lists may take time to reflect changes"; the
plan's listings are not filtered, and nothing is said of them, so they are taken to lag too (`http.Vendor.lags`).
`new-key-id` asks again for a minute (`waits`) while it finds no key of the new name. If it still finds none, the key
was made and stored in the first store only, since the copies come after it, and the step says so: look again in a
minute, copy it to the others, and give its id to retire. The undo's `find-the-new-key` is asked again for 90 seconds
after a key surely made (`run.UNDO_WAIT_SECONDS`); after a create that may have made nothing it is asked once, and
says "no key of that name is listed now (a listing can lag)" with the command to look again in a minute.
`not-already-made` cannot wait: a listing that has yet to show a key would pass it. After a run that failed, wait a
minute before running the plan again, or a second key of the name is made (OpenAI's names need not be unique).

**Retire, run again.** The old key is read with `include_disabled=true`, so a revoked one can still be deleted.
After a retire that deleted it, a 404 at that read or at the delete means the old key is already gone.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import replace

from ..naming.policy import Policy
from . import http
from . import stores as store_module
from .aws_iam import copies
from .names import generation
from .plan import JSON_VALUE, Plan, PlanError, Step, fitting

RECIPE = "openai-api-key"
PHASES = ("introduce", "retire")
LISTED = 100  # the most keys one listing gives
# How long `new-key-id` asks again for the key it made, while the listing may not show it yet.
LISTED_WITHIN = 60
# A project's, a service account's and a key's id: `proj_...`, `svc_acct_...`, `key_...` in the reference's examples.
# A project's and a key's prefix is required. A service account's is not, since only the examples show it; it may not
# start `sk-`, as a secret key does, so a key given where an id goes is refused and never printed.
ID = r"(?!sk-)[A-Za-z0-9][A-Za-z0-9_-]{2,63}"
PROJECT_ID = r"proj_[A-Za-z0-9_-]{1,59}"
KEY_ID = r"key_[A-Za-z0-9_-]{1,60}"

_ID, _PROJECT_ID, _KEY_ID = re.compile(ID), re.compile(PROJECT_ID), re.compile(KEY_ID)


def _get(
    step_id: str, says: str, path: str, take: str, *, expect: str | None = None, matches: str = ""
) -> Step:
    """A read of one of OpenAI's objects, taking one of its fields: never a key's value."""
    return Step(
        id=step_id,
        says=says,
        effect="read",
        pipeline=(http.request("openai", "GET", path),),
        select=("", "", "", take),
        expect=expect,
        matches=matches,
    )


def _listed(
    step_id: str,
    says: str,
    project: str,
    name: str,
    *,
    expect: str | None = None,
    matches: str = "",
    capture: str = "",
) -> Step:
    """A read of the project's keys, taking the id of the one with this name: empty when none has it."""
    return Step(
        id=step_id,
        says=says,
        effect="read",
        pipeline=(
            http.request(
                "openai", "GET", f"/v1/organization/projects/{project}/api_keys?limit={LISTED}"
            ),
        ),
        select=("data", "name", name, "id"),
        expect=expect,
        matches=matches,
        capture=capture,
    )


def plan(
    project: str,
    account: str,
    old_key: str,
    phase: str = "introduce",
    stores: Sequence[str] = (),
    new_key: str = "",
    name: str = "",
    policy: Policy | None = None,
) -> Plan:
    """Build an OpenAI API key rotation plan (`introduce` or `retire`).

    Args:
        project: The id of the project the key is in.
        account: The id of the project's service account the new key is made for; for `introduce`.
        old_key: The id of the key being replaced (an id, never the key itself).
        phase: Rotation phase (`introduce` or `retire`).
        stores: The stores the new key is written to during `introduce`; the first is written from the API.
        new_key: The id of the key made in `introduce`, for `retire`.
        name: The new key's name, for `introduce`: the naming policy's name, then `__V<n>`.
        policy: The naming policy the name follows; for `introduce`.

    Returns:
        The plan, ready to print, check or run.
    """
    if phase not in PHASES:
        raise PlanError(f"phase must be one of {', '.join(PHASES)}")
    if not _PROJECT_ID.fullmatch(project):
        raise PlanError("project must be the id of the project the key is in (proj_...)")
    if not _KEY_ID.fullmatch(old_key):
        raise PlanError(
            "old-key must be the id of the key being replaced (key_...), not the key itself"
        )
    keys = f"/v1/organization/projects/{project}/api_keys"
    inputs = {"project": project, "old_key": old_key}
    reached = _get(
        "project",
        f"Check that the admin key (OPENAI_ADMIN_KEY) reaches the project {project}",
        f"/v1/organization/projects/{project}",
        "id",
        expect=project,
    )
    # Retire reads a revoked key too: it can still be deleted.
    in_project = _get(
        "old-key-is-in-the-project",
        f"Check that the key {old_key} is in the project {project}",
        f"{keys}/{old_key}" + ("?include_disabled=true" if phase == "retire" else ""),
        "id",
        expect=old_key,
    )

    if phase == "introduce":
        if not _ID.fullmatch(account):
            raise PlanError(
                "introduce needs service-account, the id of the service account the new key is made for (svc_acct_...)"
            )
        if policy is None:
            raise PlanError("introduce needs the naming policy the new key's name follows")
        base, number, _, _ = generation(name, policy, "openai")
        targets = store_module.parse_all(stores)
        inputs |= {
            "service_account": account,
            "name": name,
            "stores": ", ".join(t.spec for t in targets),
        }
        before = (
            {"expect": f"{base}__V{number - 1}"}
            if number > 1
            else {"matches": f"(?!{re.escape(base)}__V[0-9]+$).*"}
        )
        steps = [
            reached,
            _get(
                "service-account",
                f"Check that the service account {account} is in the project {project}",
                f"/v1/organization/projects/{project}/service_accounts/{account}",
                "id",
                expect=account,
            ),
            in_project,
            _get(
                "old-key-generation",
                f"Check that the old key is generation {number - 1} of {base}"
                if number > 1
                else f"Check that the old key is no generation of {base}: the new key is its first",
                f"{keys}/{old_key}",
                "name",
                **before,
            ),
            # Every later read finds a key by name in one listing; the new key, made after this, must be in it too.
            Step(
                id="fewer-than-100-keys",
                says=f"Check that the project holds fewer than {LISTED} keys: one listing must show them all",
                effect="read",
                pipeline=(http.request("openai", "GET", f"{keys}?limit={LISTED - 1}"),),
                select=("", "", "", "has_more"),
                expect="false",
            ),
            _listed(
                "not-already-made",
                f"Check that no key is named {name}: this plan has not run before",
                project,
                name,
                expect="",
            ),
            # Made with its name alone (see above). The service account and the store are in the plan's inputs and the
            # commands: a name of the policy's longest, and its generation, must fit in one line here.
            Step(
                id="create-and-store",
                says=f"Make the key {name} (no scopes, spend limit or expiry) and store it",
                effect="create",
                pipeline=store_module.write_from(
                    http.request(
                        "openai",
                        "POST",
                        f"/v1/organization/projects/{project}/service_accounts/{account}/api_keys",
                        {"name": name},
                    ),
                    targets[0],
                    JSON_VALUE,
                ),
                carries_secret=True,
                undo=(
                    # Found by the key's name, which no key had before (`not-already-made`); two fail the find. Even
                    # so, a key of that name could be another run's: after a create that may have made nothing, the
                    # find runs and reports, and nothing is deleted (`run.py`).
                    replace(
                        _listed(
                            "find-the-new-key",
                            "Find the key that was made but could not be stored",
                            project,
                            name,
                            matches=KEY_ID,
                            capture="orphan_key",
                        ),
                        by_name=True,
                    ),
                    Step(
                        id="delete-the-new-key",
                        says="Delete that key: its value was never kept anywhere",
                        effect="delete",
                        pipeline=(http.request("openai", "DELETE", f"{keys}/<<orphan_key>>"),),
                    ),
                ),
            ),
            # The new id is shown before any copy is made: a copy that fails stops the run, and retire needs the id. Asked
            # again while the listing has yet to show the key.
            replace(
                _listed(
                    "new-key-id",
                    "Show the new key's id (an id, not a secret): the retire phase needs it",
                    project,
                    name,
                    matches=KEY_ID,
                    capture="new_key",
                ),
                waits=LISTED_WITHIN,
                fails=fitting(
                    f"if no key of that name is listed now (a listing can lag): it was made and stored in {store}, not "
                    f"copied; look again with {look} in a minute, then copy it and plan retire with its id"
                    for store, look in (
                        (
                            targets[0].spec,
                            f"curl … GET https://api.openai.com{keys}?limit={LISTED}",
                        ),
                        (
                            "the first store",
                            f"curl … GET https://api.openai.com{keys}?limit={LISTED}",
                        ),
                        ("the first store", "the listing of the project's keys"),
                    )
                ),
            ),
            *copies(targets),
        ]
        return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))

    if not _KEY_ID.fullmatch(new_key) or new_key == old_key:
        raise PlanError(
            "retire needs new-key, the id of the key made in the introduce phase (key_...)"
        )
    inputs["new_key"] = new_key
    steps = [
        reached,
        in_project,
        _get(
            "new-key-is-in-the-project",
            f"Check that the new key {new_key} is in the project {project}",
            f"{keys}/{new_key}",
            "id",
            expect=new_key,
        ),
        _get(
            "new-key-is-active",
            f"Check that the new key {new_key} is active",
            f"{keys}/{new_key}",
            "status",
            expect="active",
        ),
        Step(
            id="delete-the-old-key",
            says=f"Delete the key {old_key}. Anything still using it stops working. This cannot be undone",
            effect="delete",
            pipeline=(http.request("openai", "DELETE", f"{keys}/{old_key}"),),
        ),
    ]
    return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))
