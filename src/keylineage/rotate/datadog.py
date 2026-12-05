"""Rotating a Datadog API key through Datadog's API, asked with `curl` (`http.py`).

`introduce` makes a new API key and stores it; `retire` deletes the old key. Both keys work during the change: an
organization may hold many API keys, and an API key has no permissions of its own to carry over. An application key
is not rotated here.

Every request sends two keys, each read by `curl` from the environment: an API key of the organization
(`DATADOG_ADMIN_API_KEY`, sent as `DD-API-KEY`) and an application key whose user or service account may manage API
keys (`DATADOG_ADMIN_APP_KEY`, as `DD-APPLICATION-KEY`; the permissions `api_keys_read`, `api_keys_write` and
`api_keys_delete`). Neither is on a command line or in a plan, and keylineage never reads them. The API key sent must
not be the one being rotated: retire deletes it.

What each request takes and gives is from Datadog's API reference (its OpenAPI document, v2), read 2026-12-05:

- `POST /api/v2/api_keys` makes a key (`APIKeyCreateRequest`: `{"data": {"type": "api_keys", "attributes": {"name":
  ..., "remote_config_read_enabled": ...}}}`) and gives it in the answer's `data.attributes.key`, with its `id`, `name`
  and `last4`. `sed` takes the value out on the way to the store (`JSON_KEY`, then `ONE_LINE`); keylineage reads none
  of it.
- `GET /api/v2/api_keys` lists the organization's keys (`PartialAPIKey`): each with its `id` and, in `attributes`, its
  `name`, `last4` and `remote_config_read_enabled`, never its value. It lists by pages, 10 keys unless asked for more,
  at most 100 (`page[size]`), so every read asks for 100, and the plan's first read stops it when the organization
  has more keys than that (`meta.page.total_filtered_count`). An organization holds 50 API keys unless Datadog has
  raised its limit.
- `DELETE /api/v2/api_keys/{id}` deletes a key.
- `GET /api/v2/api_keys/{id}` gives one key, its value included (`FullAPIKey`): no plan reads it.

Datadog's documentation (API and Application Keys) says key names are unique in an organization, and that a key made
or revoked takes a few seconds to reach all of Datadog. Each site is its own host (`SITES`), and a key is its
organization's on one site.

The new key is named as OpenAI's is (`names.py`): its name is the policy's name for the key, then its generation,
`DATADOG__PROD__AGENT__V2`. Both phases prove the old key is the generation before, or, for `V1`, no generation of
this name, and retire proves the new key has the name itself: a `--new-key` naming any other key deletes nothing.
Whether the key serves Remote Configuration is carried over: the plan is told what the old key's is
(`--dd-remote-config`, as the listing gives it), proves it, makes the new key so, and retire proves both.

Not checked against a live organization: that ids are lower-case UUIDs as the reference's examples are (one that is
not stops the plan before it is made), and that a listing gives `remote_config_read_enabled` for every key (a key
without it stops the plan at that check, before anything is made). A key's category and whether it may enroll a
Private Action Runner are not carried over. Whether a key deleted by the API is one Datadog's UI can still restore
(it keeps a revoked key 7 days) is not documented.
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
from .plan import FLAGS, JSON_KEY, ONE_LINE, Plan, PlanError, Step

RECIPE = "datadog-api-key"
PHASES = ("introduce", "retire")
# Each site's API is its own host, `api.` and the site (`http.VENDORS`), named here as Datadog's site parameter is
# (`DD_SITE`); `datadoghq.com` (US1) is Datadog's default.
SITES = {
    "datadoghq.com": "datadog-us1",
    "us3.datadoghq.com": "datadog-us3",
    "us5.datadoghq.com": "datadog-us5",
    "datadoghq.eu": "datadog-eu1",
    "ap1.datadoghq.com": "datadog-ap1",
    "ap2.datadoghq.com": "datadog-ap2",
    "uk1.datadoghq.com": "datadog-uk1",
    "ddog-gov.com": "datadog-us1-fed",
    "us2.ddog-gov.com": "datadog-us2-fed",
}
# A key's id: a UUID, in lower case, as Datadog's reference writes one.
ID = http.SCOPE
KEYS = "/api/v2/api_keys"
# Every listing asks for Datadog's largest page; `keys-on-one-page` proves it holds them all.
LISTING = f"{KEYS}?page%5Bsize%5D=100"
# A count of keys one page holds: 0 to 100.
ONE_PAGE = "[0-9]|[1-9][0-9]|100"
NAME = "attributes.name"
REMOTE_CONFIG = "attributes.remote_config_read_enabled"

_ID = re.compile(ID)


def plan(
    old_key: str,
    phase: str = "introduce",
    stores: Sequence[str] = (),
    new_key: str = "",
    name: str = "",
    policy: Policy | None = None,
    remote_config: str = "",
    site: str = "datadoghq.com",
) -> Plan:
    """Build a Datadog API key rotation plan (`introduce` or `retire`).

    Args:
        old_key: The id of the API key being replaced (an id, never the key itself).
        phase: Rotation phase (`introduce` or `retire`).
        stores: The stores the new key is written to during `introduce`; the first is written from the API.
        new_key: The id of the key made in `introduce`, for `retire`.
        name: The new key's name: the naming policy's name, then `__V<n>`. Retire finds it on the new key.
        policy: The naming policy the name follows.
        remote_config: Whether the old key serves Remote Configuration, `true` or `false`, as the listing gives it.
        site: The Datadog site whose API is asked (`SITES`).

    Returns:
        The plan, ready to print, check or run.
    """
    if phase not in PHASES:
        raise PlanError(f"phase must be one of {', '.join(PHASES)}")
    if site not in SITES:
        raise PlanError(f"dd-site must be one of {', '.join(SITES)}")
    if not _ID.fullmatch(old_key):
        raise PlanError(
            "old-key must be the id of the API key being replaced (a lower-case UUID), not the key itself"
        )
    if remote_config not in FLAGS:
        raise PlanError(
            "dd-remote-config must be true or false: whether the old key serves Remote Configuration, "
            "as the key listing gives it (remote_config_read_enabled)"
        )
    if policy is None:
        raise PlanError(f"{phase} needs the naming policy the new key's name follows")
    vendor = SITES[site]
    host = http.VENDORS[vendor].host
    base, number, _, _ = generation(name, policy, "datadog")
    inputs = {
        "old_key": old_key,
        "site": site,
        "remote_config": remote_config,
        "name": name,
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
        """A read of the organization's API keys, taking one field of the key whose `field` is `value`: never its value."""
        return Step(
            id=step_id,
            says=says,
            effect="read",
            pipeline=(http.request(vendor, "GET", LISTING),),
            select=("data", field, value, take),
            expect=expect,
            matches=matches,
            capture=capture,
        )

    def serves(which: str, key: str) -> Step:
        return listed(
            f"{which}-key-remote-config",
            f"Check that the {which} key {'serves' if remote_config == FLAGS[0] else 'does not serve'} Remote "
            f"Configuration (remote_config_read_enabled is {remote_config})",
            "id",
            key,
            REMOTE_CONFIG,
            expect=remote_config,
        )

    # Every other read takes one page of the listing: it must hold every key, or a key on a later page would be missed,
    # and a name the plan checks no key has could be on it.
    one_page = Step(
        id="keys-on-one-page",
        says=f"Check that the organization's API keys at {host} fit on one page of the listing (100)",
        effect="read",
        pipeline=(http.request(vendor, "GET", LISTING),),
        select=("", "", "", "meta.page.total_filtered_count"),
        matches=ONE_PAGE,
    )
    # The old key's id is found only in the organization the admin keys reach: this proves it is that one.
    in_organization = listed(
        "old-key-is-in-the-organization",
        f"Check that the API key {old_key} is in the organization the admin keys reach at {host}",
        "id",
        old_key,
        "id",
        expect=old_key,
    )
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
        NAME,
        **before,
    )

    if phase == "introduce":
        targets = store_module.parse_all(stores)
        inputs["stores"] = ", ".join(t.spec for t in targets)
        body = {
            "data": {
                "type": "api_keys",
                "attributes": {
                    "name": name,
                    "remote_config_read_enabled": remote_config == FLAGS[0],
                },
            }
        }
        # The texts that hold the name are short: a name of the policy's longest (128 characters, then `__V` and six
        # digits) still fits a step's one line.
        steps = [
            one_page,
            in_organization,
            old_generation,
            serves("old", old_key),
            listed(
                "not-already-made",
                f"Check that no key is named {name}: this plan has not run before",
                NAME,
                name,
                "id",
                expect="",
            ),
            Step(
                id="create-and-store",
                says=f"Make the key {name} as the old key is, and store it",
                effect="create",
                # One `key` field, on one line: an answer with two gives nothing, and the step fails before a store.
                pipeline=store_module.write_from(
                    http.request(vendor, "POST", KEYS, body), targets[0], JSON_KEY, ONE_LINE
                ),
                carries_secret=True,
                undo=(
                    # Found by the key's name, which no key had before (`not-already-made`) and Datadog lets no two keys
                    # share. After a create taken to have made nothing, the find runs and reports what it finds, and
                    # deletes nothing.
                    replace(
                        listed(
                            "find-the-new-key",
                            "Find the key that was made but could not be stored",
                            NAME,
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
                        pipeline=(http.request(vendor, "DELETE", f"{KEYS}/<<orphan_key>>"),),
                    ),
                ),
            ),
            # The new id is shown before any copy is made: a copy that fails stops the run, and retire needs the id.
            listed(
                "new-key-id",
                "Show the new key's id (an id, not a secret): the retire phase needs it",
                NAME,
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
    # The new key must be the one introduce made: named by the plan's name, the generation after the old key, and
    # serving Remote Configuration as the old key does. A mistyped id naming any other key stops here, before the delete.
    steps = [
        one_page,
        in_organization,
        old_generation,
        serves("old", old_key),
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
            NAME,
            expect=name,
        ),
        serves("new", new_key),
        Step(
            id="delete-the-old-key",
            says=f"Delete the API key {old_key}: what uses it stops working once Datadog has the change, in a few "
            "seconds. This cannot be undone",
            effect="delete",
            pipeline=(http.request(vendor, "DELETE", f"{KEYS}/{old_key}"),),
        ),
    ]
    return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))
