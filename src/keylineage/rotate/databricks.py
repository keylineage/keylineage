"""Rotating a Databricks personal access token through the `databricks` tool.

`introduce` makes a second token and stores it; `retire` deletes the old one. A token cannot be
switched off, only deleted. Both exist during the change, which gives the overlap.

The tool prints a new token inside a JSON object and has no option to print one field, so `sed`
takes the value out on the way to the store. keylineage still reads none of it. Where a step must
choose one item from the tool's JSON (a token's id, never its value), the step says which.

Commands and what they print are from the Databricks documentation, not from the tool: it was
not installed where this was written. Run `keylineage rotate check` before the first real use.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import replace

from . import stores as store_module
from .aws_iam import copies
from .plan import TOKEN_VALUE, Plan, PlanError, Step

RECIPE = "databricks-token"
PHASES = ("introduce", "retire")
TOKEN_ID = r"[0-9a-f]{16,128}"  # noqa: S105
DEFAULT_LIFETIME_DAYS = 90
MAX_LIFETIME_DAYS = 730

_TOKEN_ID = re.compile(TOKEN_ID)

_LIST = ("databricks", "tokens", "list", "--output", "json")
_WHO = Step(
    id="who",
    says="Show which Databricks user will make these changes",
    effect="read",
    pipeline=(("databricks", "current-user", "me", "--output", "json"),),
    select=("", "", "", "userName"),
)


def _token(
    step_id: str,
    says: str,
    field: str,
    value: str,
    *,
    expect: str | None = None,
    matches: str = "",
    capture: str = "",
) -> Step:
    return Step(
        id=step_id,
        says=says,
        effect="read",
        pipeline=(_LIST,),
        select=("token_infos", field, value, "token_id"),
        expect=expect,
        matches=matches,
        capture=capture,
    )


def plan(
    old_token: str,
    phase: str = "introduce",
    stores: Sequence[str] = (),
    new_token: str = "",
    lifetime_days: int = DEFAULT_LIFETIME_DAYS,
) -> Plan:
    """Build a Databricks personal access token rotation plan (`introduce` or `retire`).

    Args:
        old_token: Existing token ID (never the secret value) being replaced.
        phase: Rotation phase (`introduce` or `retire`).
        stores: Target secret stores for the new token during `introduce`.
        new_token: Replacement token ID required during `retire`.
        lifetime_days: Validity period in days for the new token.

    Returns:
        Validated `Plan` ready for rendering, checking, or execution.
    """
    if phase not in PHASES:
        raise PlanError(f"phase must be one of {', '.join(PHASES)}")
    if not _TOKEN_ID.fullmatch(old_token):
        raise PlanError(
            "old-key must be the id of the token being replaced (an id, not the token itself)"
        )
    inputs = {"old_token": old_token}

    if phase == "introduce":
        if (
            not isinstance(lifetime_days, int)
            or isinstance(lifetime_days, bool)
            or not 1 <= lifetime_days <= MAX_LIFETIME_DAYS
        ):
            raise PlanError(f"lifetime-days must be between 1 and {MAX_LIFETIME_DAYS}")
        targets = store_module.parse_all(stores)
        # A comment no other token has, so the new one can be found again by it.
        name = "keylineage-" + hashlib.sha256(old_token.encode()).hexdigest()[:12]
        inputs |= {
            "stores": ", ".join(t.spec for t in targets),
            "comment": name,
            "lifetime_days": str(lifetime_days),
        }
        steps = [
            _WHO,
            _token(
                "old-token-is-there",
                f"Check that the token {old_token} exists",
                "token_id",
                old_token,
                expect=old_token,
            ),
            _token(
                "not-already-made",
                f"Check that no token with the comment {name} exists yet: this plan has not already been run",
                "comment",
                name,
                expect="",
            ),
            Step(
                id="create-and-store",
                says=f"Make a second token, valid {lifetime_days} days, and put it in {targets[0].shown}",
                effect="create",
                pipeline=store_module.write_from(
                    (
                        "databricks",
                        "tokens",
                        "create",
                        "--comment",
                        name,
                        "--lifetime-seconds",
                        str(lifetime_days * 86400),
                        "--output",
                        "json",
                    ),
                    targets[0],
                    TOKEN_VALUE,
                ),
                carries_secret=True,
                undo=(
                    # Found by the token's comment, which no token had before (`not-already-made`); two fail the find. Even
                    # so, a key of that name could be another run's: after a create that may have made nothing, the
                    # find runs and reports, and nothing is deleted (`run.py`).
                    replace(
                        _token(
                            "find-the-new-token",
                            "Find the token that was made but could not be stored",
                            "comment",
                            name,
                            matches=TOKEN_ID,
                            capture="orphan_token",
                        ),
                        by_name=True,
                    ),
                    Step(
                        id="delete-the-new-token",
                        says="Delete that token: its value was never kept anywhere",
                        effect="delete",
                        pipeline=(("databricks", "tokens", "delete", "<<orphan_token>>"),),
                    ),
                ),
            ),
            # The new id is shown before any copy is made: a copy that fails stops the run, and retire needs the id.
            _token(
                "new-token-id",
                "Show the new token's id (an id, not a secret): the retire phase needs it",
                "comment",
                name,
                matches=TOKEN_ID,
                capture="new_token",
            ),
            *copies(targets),
        ]
        return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))

    if not _TOKEN_ID.fullmatch(new_token) or new_token == old_token:
        raise PlanError("retire needs new-key, the id of the token made in the introduce phase")
    inputs["new_token"] = new_token
    steps = [
        _WHO,
        _token(
            "old-token-is-there",
            f"Check that the old token {old_token} exists",
            "token_id",
            old_token,
            expect=old_token,
        ),
        _token(
            "new-token-is-there",
            f"Check that the new token {new_token} exists",
            "token_id",
            new_token,
            expect=new_token,
        ),
        Step(
            id="delete-the-old-token",
            says=f"Delete the token {old_token}. Anything still using it stops working. This cannot be undone",
            effect="delete",
            pipeline=(("databricks", "tokens", "delete", old_token),),
        ),
    ]
    return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))
