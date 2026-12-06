"""Rotating an AWS IAM user's access key, through the `aws` tool, in three phases.

    introduce  make a second key and put it in each store entry; the old key keeps working
    retire     once consumers have picked the new key up: switch the old key off (it can be switched back on)
    remove     once nothing has broken: delete the old key

An IAM user may have two access keys, which is what gives the overlap. The first store entry
receives the new key straight from `aws iam create-access-key`; each further entry is copied
from the first. The entry's text is a JSON object with the key id and the secret under two field
names the operator chooses to fit what the consumers read. A store with no kind in front of its
name is a Secrets Manager secret.

Commands and options are as `aws <service> <command> help` gives them in AWS CLI 2.42.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from . import stores as store_module
from .plan import Plan, PlanError, Step

RECIPE = "aws-iam-key"
PHASES = ("introduce", "retire", "remove")
KEY_ID = r"[A-Z0-9]{16,128}"

_USER = re.compile(r"[A-Za-z0-9+=,.@_][A-Za-z0-9+=,.@_-]{0,63}")
_KEY_ID = re.compile(KEY_ID)
_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")

_WHO = Step(
    id="who",
    says="Show which AWS identity will make these changes",
    effect="read",
    pipeline=(("aws", "sts", "get-caller-identity", "--query", "Arn", "--output", "text"),),
)


def _keys(user: str, query: str) -> tuple[str, ...]:
    return (
        "aws",
        "iam",
        "list-access-keys",
        "--user-name",
        user,
        "--query",
        query,
        "--output",
        "text",
    )


def copies(targets: Sequence[store_module.Store]) -> list[Step]:
    """One step per further store: the new value, copied from the first store.

    Args:
        targets: The stores the new key is written to; the first is the source.

    Returns:
        One step for each store after the first, copying the new value from the first.
    """
    return [
        Step(
            id=f"copy-to-store-{position}",
            says=f"Copy the new value from {targets[0].shown} to {target.shown}",
            effect="write",
            pipeline=store_module.copy(targets[0], target),
            carries_secret=True,
        )
        for position, target in enumerate(targets[1:], 2)
    ]


def plan(
    user: str,
    old_key: str,
    phase: str = "introduce",
    stores: Sequence[str] = (),
    new_key: str = "",
    id_field: str = "access_key_id",
    secret_field: str = "secret_access_key",  # noqa: S107
) -> Plan:
    """Build an AWS IAM access-key rotation plan (`introduce` or `retire`).

    Args:
        user: IAM username owning the access key.
        old_key: Existing access key ID being replaced.
        phase: Rotation phase (`introduce` or `retire`).
        stores: Target secret stores for the new key during `introduce`.
        new_key: Replacement access key ID required during `retire`.
        id_field: JSON key name used when storing the access key ID.
        secret_field: JSON key name used when storing the secret access key.

    Returns:
        Validated `Plan` ready for rendering, checking, or execution.
    """
    if phase not in PHASES:
        raise PlanError(f"phase must be one of {', '.join(PHASES)}")
    if not _USER.fullmatch(user):
        raise PlanError("user must be an IAM user name")
    if not _KEY_ID.fullmatch(old_key):
        raise PlanError("old-key must be an access key id")
    inputs = {"user": user, "old_key": old_key}

    if phase == "introduce":
        targets = store_module.parse_all(stores, "aws-sm")
        if (
            not _FIELD.fullmatch(id_field)
            or not _FIELD.fullmatch(secret_field)
            or id_field == secret_field
        ):
            raise PlanError("id-field and secret-field must be two different plain field names")
        inputs |= {
            "stores": ", ".join(s.spec for s in targets),
            "id_field": id_field,
            "secret_field": secret_field,
        }
        other_key = f"AccessKeyMetadata[?AccessKeyId!='{old_key}'].AccessKeyId | [0]"
        steps = [
            _WHO,
            Step(
                id="only-the-old-key",
                says=f"Check that {user} has exactly one access key and it is {old_key}: a second key needs the free slot",
                effect="read",
                pipeline=(_keys(user, "join(',', AccessKeyMetadata[].AccessKeyId)"),),
                expect=old_key,
            ),
            Step(
                id="create-and-store",
                says=f"Make a second access key for {user} and put it in {targets[0].shown}",
                effect="create",
                pipeline=store_module.write_from(
                    (
                        "aws",
                        "iam",
                        "create-access-key",
                        "--user-name",
                        user,
                        "--query",
                        f"{{{id_field}: AccessKey.AccessKeyId, {secret_field}: AccessKey.SecretAccessKey}}",
                        "--output",
                        "json",
                    ),
                    targets[0],
                ),
                carries_secret=True,
                undo=(
                    # The user had only the old key, and may have two: once this run's key is made, it is the other one,
                    # so the find may be asked again while IAM's list lags. Not after a create that may have made
                    # nothing: the other key could then be someone else's.
                    Step(
                        id="find-the-new-key",
                        says="Find the key that was made but could not be stored",
                        effect="read",
                        pipeline=(_keys(user, other_key),),
                        matches=KEY_ID,
                        capture="orphan_key",
                        retry=True,
                    ),
                    Step(
                        id="delete-the-new-key",
                        says="Delete that key: its secret was never kept anywhere",
                        effect="delete",
                        pipeline=(
                            (
                                "aws",
                                "iam",
                                "delete-access-key",
                                "--user-name",
                                user,
                                "--access-key-id",
                                "<<orphan_key>>",
                            ),
                        ),
                    ),
                ),
            ),
        ]
        # The new id is shown before any copy is made: a copy that fails stops the run, and retire needs the id.
        steps.append(
            Step(
                id="new-key-id",
                says="Show the new key's id (an id, not a secret): the retire phase needs it",
                effect="read",
                pipeline=(_keys(user, other_key),),
                matches=KEY_ID,
                capture="new_key",
            )
        )
        steps += copies(targets)
        return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))

    if phase == "retire":
        if not _KEY_ID.fullmatch(new_key) or new_key == old_key:
            raise PlanError("retire needs new-key, the id of the key made in the introduce phase")
        inputs["new_key"] = new_key

        def last_used(key: str) -> tuple[str, ...]:
            return (
                "aws",
                "iam",
                "get-access-key-last-used",
                "--access-key-id",
                key,
                "--query",
                "AccessKeyLastUsed.LastUsedDate",
                "--output",
                "text",
            )

        steps = [
            _WHO,
            Step(
                id="both-keys",
                says=f"Check that {user} has exactly the old key and the new key",
                effect="read",
                pipeline=(_keys(user, "join(',', sort(AccessKeyMetadata[].AccessKeyId))"),),
                expect=",".join(sorted((old_key, new_key))),
            ),
            Step(
                id="new-key-last-used",
                says="Show when the new key was last used. None means nothing has picked it up yet",
                effect="read",
                pipeline=(last_used(new_key),),
            ),
            Step(
                id="old-key-last-used",
                says="Show when the old key was last used. If that is recent, something still depends on it",
                effect="read",
                pipeline=(last_used(old_key),),
            ),
            Step(
                id="switch-off-the-old-key",
                says=f"Switch {old_key} off. It is not deleted: --status Active switches it back on",
                effect="disable",
                pipeline=(
                    (
                        "aws",
                        "iam",
                        "update-access-key",
                        "--user-name",
                        user,
                        "--access-key-id",
                        old_key,
                        "--status",
                        "Inactive",
                    ),
                ),
            ),
        ]
        return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))

    steps = [
        _WHO,
        Step(
            id="old-key-is-off",
            says=f"Check that {old_key} is switched off, so nothing can be using it",
            effect="read",
            pipeline=(_keys(user, f"AccessKeyMetadata[?AccessKeyId=='{old_key}'].Status | [0]"),),
            expect="Inactive",
        ),
        Step(
            id="delete-the-old-key",
            says=f"Delete {old_key}. This cannot be undone",
            effect="delete",
            pipeline=(
                (
                    "aws",
                    "iam",
                    "delete-access-key",
                    "--user-name",
                    user,
                    "--access-key-id",
                    old_key,
                ),
            ),
        ),
    ]
    return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))
