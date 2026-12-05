"""Rotating an OpenAI API key through OpenAI's Administration API, asked with `curl` (`http.py`).

`introduce` makes a new key for a project's service account and stores it; `retire` deletes the old
key. Both work during the change, which gives the overlap. A key of a service account is the one kind
the Administration API can make: a person's own key is made only in the dashboard. An old key a person
made is replaced by one of the service account, so the code that read it reads a key no person owns.

The admin key (`OPENAI_ADMIN_KEY`, made in the dashboard's admin keys) is read by `curl` from the
environment: it is on no command line and in no plan, and keylineage never reads it.

What each request takes and gives is from OpenAI's API reference, read 2026-12-04:

- `POST /v1/organization/projects/{project}/service_accounts/{account}/api_keys` makes a key and gives
  it once, in the answer's top-level `value` (`{"id": "key_...", "name": ..., "value": "sk-..."}`). `sed`
  takes the value out on the way to the store (`JSON_VALUE`); keylineage reads none of it.
- `GET .../api_keys/{key}` describes a key (its `id`, `name`, `status`), and `GET .../api_keys` lists the
  project's keys under `data`, never with their value: a listing gives `redacted_value` only.
- `DELETE .../api_keys/{key}` deletes a key, and not its service account.

The new key is named as Pinecone's is (`names.py`): the policy's name for the key, then its generation,
`OPENAI__PROD__ADMIN__V2`. The plan proves the old key is the generation before, or, for `V1`, no
generation of this name.

Not checked: whether more than 100 keys are in the project. A listing gives the first 100; a key of the
new name past them would not stop a second run.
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
from .plan import JSON_VALUE, Plan, PlanError, Step

RECIPE = "openai-api-key"
PHASES = ("introduce", "retire")
# A project's, a service account's or a key's id: `proj_...`, `svc_acct_...`, `key_...` in the reference's examples.
ID = r"[A-Za-z0-9][A-Za-z0-9_-]{2,63}"

_ID = re.compile(ID)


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
                "openai", "GET", f"/v1/organization/projects/{project}/api_keys?limit=100"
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
    if not _ID.fullmatch(project):
        raise PlanError("project must be the id of the project the key is in (proj_...)")
    if not _ID.fullmatch(old_key):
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
    in_project = _get(
        "old-key-is-in-the-project",
        f"Check that the key {old_key} is in the project {project}",
        f"{keys}/{old_key}",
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
            _listed(
                "not-already-made",
                f"Check that no key named {name} is among the project's first 100 keys: this plan has not already been run",
                project,
                name,
                expect="",
            ),
            Step(
                id="create-and-store",
                says=f"Make the key {name} for the service account {account}, and store it in the first store",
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
                            matches=ID,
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
            # The new id is shown before any copy is made: a copy that fails stops the run, and retire needs the id.
            _listed(
                "new-key-id",
                "Show the new key's id (an id, not a secret): the retire phase needs it",
                project,
                name,
                matches=ID,
                capture="new_key",
            ),
            *copies(targets),
        ]
        return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))

    if not _ID.fullmatch(new_key) or new_key == old_key:
        raise PlanError("retire needs new-key, the id of the key made in the introduce phase")
    inputs["new_key"] = new_key
    steps = [
        reached,
        in_project,
        _get(
            "new-key-is-active",
            f"Check that the new key {new_key} is in the project {project}, and active",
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
