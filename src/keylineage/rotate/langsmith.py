"""Rotating a LangSmith service key through LangSmith's API, asked with `curl` (`http.py`).

`introduce` makes a new service key for the organization and stores it; `retire` deletes the old key.
Both work during the change, which gives the overlap. A service key is the kind LangSmith asks code to
use; a person's own key (a personal access token) is made only as that person, and is not rotated here.

The admin key (`LANGSMITH_ADMIN_KEY`: a service key or a token with the Organization Admin role, which
LangSmith asks of whoever makes a key of the whole organization) is read by `curl` from the environment:
it is on no command line and in no plan, and keylineage never reads it. Every request names the organization (`X-Organization-Id`), so
an admin key of another organization is refused by LangSmith rather than asked about its keys.

What each request takes and gives is from LangSmith's API reference (its OpenAPI document), read 2026-12-04:

- `POST /api/v1/orgs/current/service-keys` makes a key (`APIKeyCreateRequest`) and gives it once, in the
  answer's `key` (`{"id": ..., "short_key": ..., "description": ..., "key": "lsv2_sk_..."}`). `sed` takes
  the value out on the way to the store (`JSON_KEY`); keylineage reads none of it. A key made with no
  `workspaces` is the whole organization's.
- `GET /api/v1/orgs/current/service-keys` lists the organization's service keys as a bare JSON array, all
  of them (it has no pages), each with its `id`, `description`, `access_scope`, `role_id` and
  `org_role_id`, never with its value. There is no read of one key by its id, so each check reads the
  listing, and a description two keys share stops the check that looks for it.
- `DELETE /api/v1/orgs/current/service-keys/{id}` deletes a key. A service key cannot be deactivated.
- `GET /api/v1/platform/orgs/current/info` describes the organization, with its `id`.

Only a key of the whole organization is rotated: a key of some workspaces would need a list in the
request, and a body here is plain strings. The plan proves the old key is the whole organization's, and
that its roles are the ones named (`--role-id`, `--org-role-id`, as the listing gives them), and makes the
new key with those roles. Left to LangSmith, a key's workspace role is Admin: a rotation that did not
name it could widen what the key may do.

The new key is named as OpenAI's is (`names.py`): its `description` is the policy's name for the key, then
its generation, `LANGSMITH__PROD__TRACING__V2`. The plan proves the old key is the generation before, or,
for `V1`, no generation of this name.

Not checked against a live organization: that every key lists a `role_id` and an `org_role_id`. One that
lists none stops the plan at its check of that role, before anything is made. A key's expiry is not
carried over: the new key has none.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from ..naming.policy import Policy
from . import http
from . import stores as store_module
from .aws_iam import copies
from .names import generation
from .plan import JSON_KEY, Plan, PlanError, Step

RECIPE = "langsmith-api-key"
PHASES = ("introduce", "retire")
# Each region's API is its own host (`http.VENDORS`); `us` is LangSmith's default.
REGIONS = {
    "us": "langsmith-us",
    "eu": "langsmith-eu",
    "apac": "langsmith-apac",
    "aws-us": "langsmith-aws-us",
    "azure-us": "langsmith-azure-us",
}
# An organization's, a role's or a key's id: a UUID, in lower case, as LangSmith writes one.
ID = http.SCOPE
KEYS = "/api/v1/orgs/current/service-keys"

_ID = re.compile(ID)


def _listed(
    vendor: str,
    organization: str,
    step_id: str,
    says: str,
    field: str,
    value: str,
    take: str,
    *,
    expect: str | None = None,
    matches: str = "",
    capture: str = "",
) -> Step:
    """A read of the organization's service keys, taking one field of the key whose `field` is `value`: never its value."""
    return Step(
        id=step_id,
        says=says,
        effect="read",
        pipeline=(http.request(vendor, "GET", KEYS, scope=organization),),
        select=("", field, value, take),
        expect=expect,
        matches=matches,
        capture=capture,
    )


def plan(
    organization: str,
    old_key: str,
    phase: str = "introduce",
    stores: Sequence[str] = (),
    new_key: str = "",
    name: str = "",
    policy: Policy | None = None,
    role: str = "",
    org_role: str = "",
    region: str = "us",
) -> Plan:
    """Build a LangSmith service key rotation plan (`introduce` or `retire`).

    Args:
        organization: The id of the organization the key is in.
        old_key: The id of the service key being replaced (an id, never the key itself).
        phase: Rotation phase (`introduce` or `retire`).
        stores: The stores the new key is written to during `introduce`; the first is written from the API.
        new_key: The id of the key made in `introduce`, for `retire`.
        name: The new key's description, for `introduce`: the naming policy's name, then `__V<n>`.
        policy: The naming policy the name follows; for `introduce`.
        role: The id of the old key's workspace role, which the new key is given; for `introduce`.
        org_role: The id of the old key's organization role, which the new key is given; for `introduce`.
        region: The LangSmith region whose API is asked (`REGIONS`).

    Returns:
        The plan, ready to print, check or run.
    """
    if phase not in PHASES:
        raise PlanError(f"phase must be one of {', '.join(PHASES)}")
    if region not in REGIONS:
        raise PlanError(f"region must be one of {', '.join(REGIONS)}")
    if not _ID.fullmatch(organization):
        raise PlanError("organization must be the id of the organization the key is in (a UUID)")
    if not _ID.fullmatch(old_key):
        raise PlanError(
            "old-key must be the id of the service key being replaced (a UUID), not the key itself"
        )
    vendor = REGIONS[region]
    host = http.VENDORS[vendor].host
    inputs = {"organization": organization, "old_key": old_key, "region": region}
    reached = Step(
        id="organization",
        says=f"Check that the admin key (LANGSMITH_ADMIN_KEY) reaches the organization {organization} at {host}",
        effect="read",
        pipeline=(
            http.request(vendor, "GET", "/api/v1/platform/orgs/current/info", scope=organization),
        ),
        select=("", "", "", "id"),
        expect=organization,
    )
    in_organization = _listed(
        vendor,
        organization,
        "old-key-is-in-the-organization",
        f"Check that the service key {old_key} is in the organization",
        "id",
        old_key,
        "id",
        expect=old_key,
    )

    if phase == "introduce":
        if not _ID.fullmatch(role) or not _ID.fullmatch(org_role):
            raise PlanError(
                "introduce needs role-id and org-role-id, the ids of the old key's workspace and organization roles, "
                "which the new key is given"
            )
        if policy is None:
            raise PlanError("introduce needs the naming policy the new key's name follows")
        base, number, _, _ = generation(name, policy, "langsmith")
        targets = store_module.parse_all(stores)
        inputs |= {
            "name": name,
            "role": role,
            "org_role": org_role,
            "stores": ", ".join(t.spec for t in targets),
        }
        before = (
            {"expect": f"{base}__V{number - 1}"}
            if number > 1
            else {"matches": f"(?!{re.escape(base)}__V[0-9]+$).*"}
        )
        # No `workspaces`: the new key is the whole organization's, as the old one is proven to be.
        body = {"description": name, "role_id": role, "org_role_id": org_role}

        def old(step_id: str, says: str, take: str, expect: str) -> Step:
            return _listed(vendor, organization, step_id, says, "id", old_key, take, expect=expect)

        steps = [
            reached,
            in_organization,
            _listed(
                vendor,
                organization,
                "old-key-generation",
                f"Check that the old key is generation {number - 1} of {base}"
                if number > 1
                else f"Check that the old key is no generation of {base}: the new key is its first",
                "id",
                old_key,
                "description",
                **before,
            ),
            old(
                "old-key-scope",
                "Check that the old key is the whole organization's: a key of some workspaces is not rotated here",
                "access_scope",
                "organization",
            ),
            old(
                "old-key-role",
                f"Check that the old key's workspace role is {role}",
                "role_id",
                role,
            ),
            old(
                "old-key-org-role",
                f"Check that the old key's organization role is {org_role}",
                "org_role_id",
                org_role,
            ),
            _listed(
                vendor,
                organization,
                "not-already-made",
                f"Check that no service key is named {name}: this plan has not already been run",
                "description",
                name,
                "id",
                expect="",
            ),
            Step(
                id="create-and-store",
                says=f"Make the service key {name}, with the old key's scope and roles, and store it in the first store",
                effect="create",
                pipeline=store_module.write_from(
                    http.request(vendor, "POST", KEYS, body, scope=organization),
                    targets[0],
                    JSON_KEY,
                ),
                carries_secret=True,
                undo=(
                    _listed(
                        vendor,
                        organization,
                        "find-the-new-key",
                        "Find the key that was made but could not be stored",
                        "description",
                        name,
                        "id",
                        matches=ID,
                        capture="orphan_key",
                    ),
                    Step(
                        id="delete-the-new-key",
                        says="Delete that key: its value was never kept anywhere",
                        effect="delete",
                        pipeline=(
                            http.request(
                                vendor, "DELETE", f"{KEYS}/<<orphan_key>>", scope=organization
                            ),
                        ),
                    ),
                ),
            ),
            # The new id is shown before any copy is made: a copy that fails stops the run, and retire needs the id.
            _listed(
                vendor,
                organization,
                "new-key-id",
                "Show the new key's id (an id, not a secret): the retire phase needs it",
                "description",
                name,
                "id",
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
        in_organization,
        _listed(
            vendor,
            organization,
            "new-key-is-there",
            f"Check that the new key {new_key} is in the organization",
            "id",
            new_key,
            "id",
            expect=new_key,
        ),
        Step(
            id="delete-the-old-key",
            says=f"Delete the service key {old_key}. Anything still using it stops working within a minute. This cannot be undone",
            effect="delete",
            pipeline=(http.request(vendor, "DELETE", f"{KEYS}/{old_key}", scope=organization),),
        ),
    ]
    return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))
