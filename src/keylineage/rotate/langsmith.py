"""Rotating a LangSmith service key through LangSmith's API, asked with `curl` (`http.py`).

`introduce` makes a new service key for the organization and stores it; `retire` deletes the old key.
Both are expected to work during the change (LangSmith documents nothing that revokes the old key). A service key is the kind LangSmith asks code to
use; a person's own key (a personal access token) is made only as that person, and is not rotated here.

The admin key (`LANGSMITH_ADMIN_KEY`: a service key or a token with the Organization Admin role, which
LangSmith asks of whoever makes a key of the whole organization) is read by `curl` from the environment:
it is on no command line and in no plan, and keylineage never reads it. Every request names the
organization (`X-Organization-Id`), and the plan's first read proves the organization answering is that one.

What each request takes and gives is from LangSmith's API reference (its OpenAPI document), read 2026-12-04:

- `POST /api/v1/orgs/current/service-keys` makes a key (`APIKeyCreateRequest`) and gives it once, in the
  answer's `key` (`{"id": ..., "short_key": ..., "description": ..., "key": "lsv2_sk_..."}`). `sed` takes
  the value out on the way to the store (`JSON_KEY`, then `ONE_LINE`: an answer with two `key` fields gives
  nothing); keylineage reads none of it. A key made with no `workspaces` is the whole organization's.
- `GET /api/v1/orgs/current/service-keys` lists the organization's service keys as a bare JSON array, all
  of them (it has no pages), each with its `id`, `description`, `access_scope`, `role_id` and
  `org_role_id`, never with its value. There is no read of one key by its id, so each check reads the
  listing, and a description two keys share stops the check that looks for it.
- `DELETE /api/v1/orgs/current/service-keys/{id}` deletes a key. A service key cannot be deactivated.
- `GET /api/v1/platform/orgs/current/info` describes the organization, with its `id` and whether it lets API
  keys make keys (`api_key_creation_from_api_keys_enabled`, a boolean); introduce stops unless it is `true`.

Only a key of the whole organization is rotated: a key of some workspaces would need a list in the
request, and a body here is plain strings. The plan proves the old key is the whole organization's, and
that its roles are the ones named (`--langsmith-role-id`, `--langsmith-org-role-id`, as the listing gives
them), and makes the new key with those roles; retire proves the same of the new key before it deletes the
old one. Left to LangSmith, a key's workspace role is Admin: a rotation that did not name it could widen
what the key may do.

The new key is named as OpenAI's is (`names.py`): its `description` is the policy's name for the key, then
its generation, `LANGSMITH__PROD__TRACING__V2`. Both phases prove the old key is the generation before, or,
for `V1`, no generation of this name, and retire proves the new key is described by the name itself: a
`--new-key` naming any other key, even one of the same scope and roles, deletes nothing.

Not checked against a live organization: that every key lists a `role_id` and an `org_role_id`. One that
lists none stops the plan at its check of that role, before anything is made. A key's expiry is not
carried over: the new key has none. How long LangSmith keeps taking a deleted service key is not
documented (a personal token's, about a minute).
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
from .plan import JSON_KEY, ONE_LINE, Plan, PlanError, Step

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
        name: The new key's description: the naming policy's name, then `__V<n>`. Retire finds it on the new key.
        policy: The naming policy the name follows.
        role: The id of the old key's workspace role, which the new key is given, and retire finds on both.
        org_role: The id of the old key's organization role, which the new key is given, and retire finds on both.
        region: The LangSmith region whose API is asked (`REGIONS`).

    Returns:
        The plan, ready to print, check or run.
    """
    if phase not in PHASES:
        raise PlanError(f"phase must be one of {', '.join(PHASES)}")
    if region not in REGIONS:
        raise PlanError(f"langsmith-region must be one of {', '.join(REGIONS)}")
    if not _ID.fullmatch(organization):
        raise PlanError(
            "organization must be the id of the organization the key is in (a lower-case UUID)"
        )
    if not _ID.fullmatch(old_key):
        raise PlanError(
            "old-key must be the id of the service key being replaced (a lower-case UUID), not the key itself"
        )
    # Both phases prove the roles: introduce gives them to the new key, retire finds them on both keys.
    if not _ID.fullmatch(role) or not _ID.fullmatch(org_role):
        raise PlanError(
            "langsmith-role-id and langsmith-org-role-id must be the ids of the old key's workspace and "
            "organization roles (lower-case UUIDs), as the key listing gives them"
        )
    vendor = REGIONS[region]
    host = http.VENDORS[vendor].host
    inputs = {
        "organization": organization,
        "old_key": old_key,
        "region": region,
        "role": role,
        "org_role": org_role,
    }

    def listed(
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
        return _listed(
            vendor,
            organization,
            step_id,
            says,
            field,
            value,
            take,
            expect=expect,
            matches=matches,
            capture=capture,
        )

    def scoped(which: str, key: str) -> list[Step]:
        """The key is the whole organization's, with the roles named: read from the listing, field by field."""
        return [
            listed(
                f"{which}-key-scope",
                f"Check that the {which} key is the whole organization's: a key of some workspaces is not rotated here",
                "id",
                key,
                "access_scope",
                expect="organization",
            ),
            listed(
                f"{which}-key-role",
                f"Check that the {which} key's workspace role is {role}",
                "id",
                key,
                "role_id",
                expect=role,
            ),
            listed(
                f"{which}-key-org-role",
                f"Check that the {which} key's organization role is {org_role}",
                "id",
                key,
                "org_role_id",
                expect=org_role,
            ),
        ]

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
    in_organization = listed(
        "old-key-is-in-the-organization",
        f"Check that the service key {old_key} is in the organization",
        "id",
        old_key,
        "id",
        expect=old_key,
    )

    if policy is None:
        raise PlanError(f"{phase} needs the naming policy the new key's name follows")
    base, number, _, _ = generation(name, policy, "langsmith")
    inputs["name"] = name
    before = (
        {"expect": f"{base}__V{number - 1}"}
        if number > 1
        else {"matches": f"(?!{re.escape(base)}__V[0-9]+$).*"}
    )
    # Both phases: the old key is the generation before the new key's name, or, for `V1`, none of that name's.
    old_generation = listed(
        "old-key-generation",
        f"Check that the old key is generation {number - 1} of {base}"
        if number > 1
        else f"Check that the old key is no generation of {base}: the new key is its first",
        "id",
        old_key,
        "description",
        **before,
    )

    if phase == "introduce":
        targets = store_module.parse_all(stores)
        inputs["stores"] = ", ".join(t.spec for t in targets)
        # No `workspaces`: the new key is the whole organization's, as the old one is proven to be.
        body = {"description": name, "role_id": role, "org_role_id": org_role}
        # The texts that hold the name are short: a name of the policy's longest (128 characters, then `__V` and six
        # digits) still fits a step's one line.
        steps = [
            reached,
            # An organization may block API keys from making keys, and the admin key is one: the create would be
            # refused. A JSON `true` only (`FLAGS`); a field missing, `false` or anything else stops the plan here.
            Step(
                id="keys-may-make-keys",
                says="Check that the organization lets API keys make keys",
                effect="read",
                pipeline=(
                    http.request(
                        vendor, "GET", "/api/v1/platform/orgs/current/info", scope=organization
                    ),
                ),
                select=("", "", "", "api_key_creation_from_api_keys_enabled"),
                expect="true",
            ),
            in_organization,
            old_generation,
            *scoped("old", old_key),
            listed(
                "not-already-made",
                f"Check that no key is named {name}: this plan has not run before",
                "description",
                name,
                "id",
                expect="",
            ),
            Step(
                id="create-and-store",
                says=f"Make the key {name} with the old key's roles, and store it",
                effect="create",
                # One `key` field, on one line: an answer with two gives nothing, and the step fails before a store.
                pipeline=store_module.write_from(
                    http.request(vendor, "POST", KEYS, body, scope=organization),
                    targets[0],
                    JSON_KEY,
                    ONE_LINE,
                ),
                carries_secret=True,
                undo=(
                    # Found by the key's description, its name, which no key had before (`not-already-made`). After a
                    # create taken to have made nothing, the find runs and reports what it finds, and deletes nothing.
                    replace(
                        listed(
                            "find-the-new-key",
                            "Find the key that was made but could not be stored",
                            "description",
                            name,
                            "id",
                            matches=ID,
                            capture="orphan_key",
                        ),
                        by_name=True,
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
            listed(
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
    # The new key must be the one introduce made: described by the plan's name, the generation after the old key, and
    # like the old key in scope and roles. A mistyped id naming any other key stops here, before the delete.
    steps = [
        reached,
        in_organization,
        old_generation,
        *scoped("old", old_key),
        listed(
            "new-key-is-there",
            f"Check that the new key {new_key} is in the organization",
            "id",
            new_key,
            "id",
            expect=new_key,
        ),
        listed(
            "new-key-name",
            f"Check that the new key is named {name}",
            "id",
            new_key,
            "description",
            expect=name,
        ),
        *scoped("new", new_key),
        Step(
            id="delete-the-old-key",
            says=f"Delete the service key {old_key}: what uses it stops working. LangSmith caches keys for a short "
            "while; for service keys how long is not documented. This cannot be undone",
            effect="delete",
            pipeline=(http.request(vendor, "DELETE", f"{KEYS}/{old_key}", scope=organization),),
        ),
    ]
    return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))
