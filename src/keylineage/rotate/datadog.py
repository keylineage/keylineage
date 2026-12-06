"""Rotating a Datadog API key through Datadog's API, asked with `curl` (`http.py`).

`introduce` makes a new API key and stores it; `retire` deletes the old key. Both keys work during the change: an
organization may hold many API keys, and an API key has no permissions of its own to carry over. An application key
is not rotated here.

Every request sends two keys, each read by `curl` from the environment: an API key of the organization
(`DATADOG_ADMIN_API_KEY`, sent as `DD-API-KEY`) and an application key whose user or service account may manage API
keys (`DATADOG_ADMIN_APP_KEY`, as `DD-APPLICATION-KEY`; the permissions `api_keys_read`, `api_keys_write` and
`api_keys_delete`). Neither is on a command line or in a plan, and keylineage never reads them. `api_keys_read` lets
its holder read every key's value: keylineage asks only for the listing, which holds none. The API key sent must not
be the one being rotated: retire deletes it, and its step says so.

What each request takes and gives is from Datadog's API reference (its OpenAPI document, v2), read 2026-12-05:

- `POST /api/v2/api_keys` makes a key (`APIKeyCreateRequest`: `{"data": {"type": "api_keys", "attributes": {"name":
  ..., "remote_config_read_enabled": ..., "category": ...}}}`) and gives it in the answer's `data.attributes.key`, with
  its `id`, `name` and `last4`. `sed` takes the value out on the way to the store (`JSON_KEY`, then `ONE_LINE`);
  keylineage reads none of it.
- `GET /api/v2/api_keys` lists the organization's keys (`PartialAPIKey`): each with its `id` and, in `attributes`, its
  `name`, `last4`, `category` and `remote_config_read_enabled`, never its value. It lists by pages, 10 keys unless
  asked for more, at most 100 (`page[size]`), from page 0 (`page[number]`), sorted by name unless asked otherwise. So
  every read asks for 100 by name, and the plan's first Datadog reads stop it when one page would not hold every key:
  the count Datadog gives (`meta.page.total_filtered_count`, which its reference calls an application key count, so it
  is not trusted alone) and the page after, which must be empty. Introduce leaves room for the key it makes, 99 at
  most. An organization holds as many API keys as `meta.max_allowed` says (50 unless Datadog has raised it).
- `DELETE /api/v2/api_keys/{id}` deletes a key.
- `GET /api/v2/api_keys/{id}` gives one key, its value included (`FullAPIKey`): never asked (`http.Vendor.values`).

Datadog's documentation (API and Application Keys) says key names are unique in an organization, and that a key made
or revoked takes a few seconds to reach all of Datadog: `new-key-id` asks again for a minute. A key revoked in its UI
stays listed for 7 days. Each site is its own host (`SITES`), and a key is its organization's on one site.

The new key is named as OpenAI's is (`names.py`): its name is the policy's name for the key, then its generation,
`DATADOG__PROD__AGENT__V2`. Both phases prove the old key is an earlier generation of that name, or, for `V1`, no
generation of it, and retire proves the new key has the name itself: a `--new-key` naming any other key deletes
nothing. Any earlier generation, not only the one before: if Datadog holds a deleted key's name, a run whose key was
deleted (by its undo, or by hand) is followed by the next generation. Whether the key serves Remote Configuration is
carried over: the plan is told what the old key's is (`--dd-remote-config`, as the listing gives it), proves it, makes
the new key so, and retire proves the new key's. Its category is carried over the same way when `--dd-category` names
it; without it, Datadog gives the new key its default.

Not checked against a live organization: that ids are lower-case UUIDs as the reference's examples are (one that is
not stops the plan before it is made); that a listing gives `remote_config_read_enabled` for every key (a key without
it stops the plan at that check, before anything is made); which categories Datadog uses; whether a key deleted by the
API is revoked (kept 7 days, and restorable in the UI) or removed; and whether a revoked key's name may be used again
before then. Whether a key may enroll a Private Action Runner is not carried over: Datadog does not take it at create.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import replace

from ..naming.policy import Policy
from . import http
from . import stores as store_module
from .aws_iam import copies
from .names import generation
from .plan import FLAGS, JSON_KEY, MAX_FAILS, ONE_LINE, Plan, PlanError, Step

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
# Every listing asks for Datadog's largest page, in an order it names rather than its default; `keys-on-one-page` and
# `no-second-page` prove it holds them all.
PAGE = 100
LISTING = f"{KEYS}?page%5Bsize%5D={PAGE}&sort=name"
# A count of keys one page holds, 0 to 100; or 0 to 99, leaving room on it for the key introduce makes.
ONE_PAGE = "[0-9]|[1-9][0-9]|100"
ROOM_ON_PAGE = "[0-9]|[1-9][0-9]"
NAME = "attributes.name"
REMOTE_CONFIG = "attributes.remote_config_read_enabled"
CATEGORY = "attributes.category"
# How long `new-key-id` asks again for the key it made: Datadog says a key made takes a few seconds to reach all of it.
LISTED_WITHIN = 60

# What a failure may mean, told after it (`Step.fails`). A step cannot know why it failed, so each says "if".
GONE = "it may already be deleted"
HELD = "Datadog may hold a deleted key's name for 7 days: plan the next generation"
CROWDED = (
    "if this fails, the organization has more API keys than one page of 100 holds (introduce needs room for one "
    "more): delete unused keys first"
)

_ID = re.compile(ID)
# A key's category, as the listing gives it: the values Datadog uses are not documented, so any plain word.
_CATEGORY = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}")


def _fit(texts: Iterable[str]) -> str:
    """The first of these that fits what a step tells on failure (`MAX_FAILS`); the last, shortest, else."""
    found = list(texts)
    return next((text for text in found if len(text) <= MAX_FAILS), found[-1])


def earlier(number: int) -> str:
    """A pattern matching the numbers 1 to `number - 1`, written without a leading zero, as a generation's is.

    Args:
        number: The new key's generation, 2 or more.

    Returns:
        The pattern, an alternation of digit ranges.
    """
    top = str(number - 1)
    parts = [f"[1-9][0-9]{{{width - 1}}}" if width > 1 else "[1-9]" for width in range(1, len(top))]
    for at, digit in enumerate(top):
        low, high = (1 if at == 0 else 0), int(digit) - 1
        if low <= high:
            rest = len(top) - at - 1
            parts.append(f"{top[:at]}[{low}-{high}]" + (f"[0-9]{{{rest}}}" if rest else ""))
    parts.append(top)
    return "|".join(parts)


def plan(
    old_key: str,
    phase: str = "introduce",
    stores: Sequence[str] = (),
    new_key: str = "",
    name: str = "",
    policy: Policy | None = None,
    remote_config: str = "",
    site: str = "datadoghq.com",
    category: str = "",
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
        category: The old key's category, as the listing gives it, to make the new key in; none when empty.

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
    if category and not _CATEGORY.fullmatch(category):
        raise PlanError(
            "dd-category must be the old key's category as the key listing gives it (attributes.category): a plain word"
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
    if category:
        inputs["category"] = category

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

    def of_category(which: str, key: str) -> Step:
        return listed(
            f"{which}-key-category",
            f"Check that the {which} key's category is {category}",
            "id",
            key,
            CATEGORY,
            expect=category,
        )

    # Every other read takes one page of the listing: it must hold every key, or a key on a later page would be missed,
    # and a name the plan checks no key has could be on it. Introduce leaves room on it for the key it makes. The count
    # Datadog gives is read, and the page after is read empty, so that neither alone is trusted.
    room = phase == "introduce"
    size = PAGE - 1 if room else PAGE
    one_page = Step(
        id="keys-on-one-page",
        says=f"Check that the organization's API keys at {host} fit on one page of the listing ({PAGE})"
        + (", with room for the new key" if room else ""),
        effect="read",
        pipeline=(http.request(vendor, "GET", LISTING),),
        select=("", "", "", "meta.page.total_filtered_count"),
        matches=ROOM_ON_PAGE if room else ONE_PAGE,
        fails=CROWDED,
    )
    # Each key listed is of the type `api_keys`: one gives its type, and two fail the select.
    no_second_page = Step(
        id="no-second-page",
        says=f"Check that a listing of {size} keys a page has no second page",
        effect="read",
        pipeline=(
            http.request(
                vendor, "GET", f"{KEYS}?page%5Bnumber%5D=1&page%5Bsize%5D={size}&sort=name"
            ),
        ),
        select=("data", "type", "api_keys", "type"),
        expect="",
        fails=CROWDED,
    )
    # The old key's id is found only in the organization the admin keys reach: this proves it is that one.
    in_organization = replace(
        listed(
            "old-key-is-in-the-organization",
            f"Check that the API key {old_key} is in the organization the admin keys reach at {host}",
            "id",
            old_key,
            "id",
            expect=old_key,
        ),
        fails=f"if the old key is no longer listed, {GONE}; or the admin keys reach another organization or site",
    )
    # Any earlier generation, not only the one before: Datadog may hold a deleted key's name for 7 days, so a run whose
    # key was deleted (by its undo, or by hand) is followed by the next generation, not the same one.
    before = (
        f"{re.escape(base)}__V(?:{earlier(number)})"
        if number > 1
        else f"(?!{re.escape(base)}__V[0-9]+$).*"
    )
    # Both phases: the old key is an earlier generation than the new key's name, or, for `V1`, none of that name's.
    old_generation = listed(
        "old-key-generation",
        f"Check that the old key is an earlier generation of {base} than {number}"
        if number > 1
        else f"Check that the old key is no generation of {base}: the new key is its first",
        "id",
        old_key,
        NAME,
        matches=before,
    )

    if phase == "introduce":
        targets = store_module.parse_all(stores)
        inputs["stores"] = ", ".join(t.spec for t in targets)
        # Each says what to do in full where it fits what a step tells (`MAX_FAILS`), and is shortened where a long name
        # or store's place would not.
        held = [f"{HELD} (--name {shown}__V{number + 1})" for shown in (base, "…")]
        look = f"curl … GET https://{host}{LISTING}"
        unlisted = [
            f"the key was made and is stored in {store}; its id is the one named {named} in the listing ({look}). "
            "No copy was made: copy it, then plan retire"
            for store, named in (
                (targets[0].spec, name),
                (targets[0].spec, "by --name"),
                ("the first store", "by --name"),
            )
        ]
        body = {
            "data": {
                "type": "api_keys",
                "attributes": {
                    "name": name,
                    "remote_config_read_enabled": remote_config == FLAGS[0],
                    **({"category": category} if category else {}),
                },
            }
        }
        # The texts that hold the name are short: a name of the policy's longest (128 characters, then `__V` and six
        # digits) still fits a step's one line.
        steps = [
            one_page,
            no_second_page,
            in_organization,
            old_generation,
            serves("old", old_key),
            *([of_category("old", old_key)] if category else []),
            replace(
                listed(
                    "not-already-made",
                    f"Check that no key is named {name}: this plan has not run before",
                    NAME,
                    name,
                    "id",
                    expect="",
                ),
                fails=_fit(
                    "if this plan ran before and made its key, plan retire with --new-key and the id shown; if that "
                    f"key was deleted, {h}"
                    for h in held
                ),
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
                fails=_fit(
                    f"if the create was refused for its name, or the undo deleted the key, {h}"
                    for h in held
                ),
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
            # The new id is shown before any copy is made: a copy that fails stops the run, and retire needs the id. Asked
            # again while the listing has yet to show the key.
            replace(
                listed(
                    "new-key-id",
                    "Show the new key's id (an id, not a secret): the retire phase needs it",
                    NAME,
                    name,
                    "id",
                    matches=ID,
                    capture="new_key",
                ),
                waits=LISTED_WITHIN,
                fails=_fit(unlisted),
            ),
            *copies(targets),
        ]
        return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))

    if not _ID.fullmatch(new_key) or new_key == old_key:
        raise PlanError("retire needs new-key, the id of the key made in the introduce phase")
    inputs["new_key"] = new_key
    # The new key must be the one introduce made: named by the plan's name, a later generation than the old key, and
    # serving Remote Configuration (and in the category, when one is given) as the plan says. A mistyped id naming any
    # other key stops here, before the delete.
    # The old key's Remote Configuration is not checked again: it is about to be deleted, and a setting changed since
    # introduce would leave no input both keys pass.
    steps = [
        one_page,
        no_second_page,
        in_organization,
        old_generation,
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
        *([of_category("new", new_key)] if category else []),
        Step(
            id="delete-the-old-key",
            says=f"Delete the API key {old_key}, never the one DATADOG_ADMIN_API_KEY holds: what uses it stops "
            "working in a few seconds. keylineage cannot undo this",
            effect="delete",
            fails=f"if this answered 404, the old key is no longer there: {GONE}",
            pipeline=(http.request(vendor, "DELETE", f"{KEYS}/{old_key}"),),
        ),
    ]
    return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))
