"""Rotating a Pinecone API key through the `pc` tool.

`introduce` makes a second key in the same project, with the same role as the old one, and stores
it; `retire` deletes the old one. A key cannot be switched off, only deleted. Both work during the
change, which gives the overlap. `create` makes a name's first key, `__V1`, which replaces none, and
stores it as `introduce` does: what a key kept so far by hand, or not at all, starts from.

The new key is named by the naming policy (`naming.toml`, decision h): its schema for `pinecone`,
then the key's generation, `__V<n>` (`PINECONE__DEFAULT__PROJECT_EDITOR__V1`). Only the key's name in
Pinecone carries the generation: no code reads it, so the stores and the names the code reads keep
one name across rotations. The name is given (`--name`) and sealed in the plan, and the plan's reads
prove what the name says before anything is made: the old key's one role is the name's role, and the
old key is the generation before (`__V<n-1>`), or, for `V1`, follows no generation of this name.

The tool prints a new key once, inside a JSON object (`{"key": {"id", "name", "project_id", "roles"},
"value": "..."}`), and has no option to print one field, so `sed` takes the value out on the way to
the store. keylineage still reads none of it. Where a step must choose one item from the tool's
JSON (a key's id or roles, never its value), the step says which.

What each command takes and prints is from the tool's source, `pinecone-io/cli` v1.0.1 (its
`api-key` commands, and the SDK's `APIKey` and `APIKeyWithSecret`), and each flag is as v1.0.1's
own help gives it; no key has yet been made through it. Run `keylineage rotate check` before the
first real use. Three things in that source the plan relies on:

- `api-key` commands use the Admin API, through a user login (`pc auth login`) or a service
  account (`pc auth configure`); an API key cannot run them. Unlike the commands that ask an index,
  they make no key of their own for the CLI to use.
- `api-key create` needs the organisation the tool targets (`pc target -o ORG`; a login targets one
  of its own, "Defaulted to organization ID"); it is given the project by its id, so the project
  targeted is not used. `--store` is never given: it would keep the new key in the tool's own files.
  So the plan is given the organisation too (`--organization`), and checks before anything is done
  that the login acts in it (`pc auth whoami` gives the organisation it acts in) and that the project
  is in it. An organisation's id may start with `-` (`-P7w...`): it is only ever compared with what the
  tool prints, never given to it, so it is never taken for an option.
- With `--json`, `api-key delete` asks nothing, and messages go to standard error, so standard
  output is the JSON alone.

With `link`, `introduce` also writes the new key under its standardized name, the name without its
generation, beside each store: the same Vault secret's field of that name, the same scope's key of
that name (`stores.standardized`). The old entry and its twin then hold the same key, so the
references to the old one can be renamed (part 3b) and the old one purged once nothing reads it. A
twin is written whatever its field or key held: it is checked by no read, since only a read of its
value could check it, and the name is the policy's name for this key alone.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from ..model import bounded
from ..naming.policy import Policy, PolicyError, normalize_segment, provider_segment, schema_for
from . import stores as store_module
from .aws_iam import copies
from .plan import KEY_VALUE, Plan, PlanError, Step

RECIPE = "pinecone-api-key"
PHASES = ("create", "introduce", "retire")
# A key's or a project's id, as the Admin API gives one (a UUID, in its documentation's examples).
ID = r"[0-9A-Za-z][0-9A-Za-z-]{7,63}"

_ID = re.compile(ID)
# An organisation's id, as the Admin API gives one: 20 characters in its examples and in use, of
# letters, digits, `-` and `_`, and it may start with `-`.
_ORGANIZATION = re.compile(r"[A-Za-z0-9_-]{8,64}")
_WORD_EDGE = "[^A-Za-z0-9]*"
# Between two words of a name: a run of other characters, or a capital after a small letter.
_WORD_BREAK = "(?:[^A-Za-z0-9]+|(?<=[a-z])(?=[A-Z]))"
# The roles a key can hold (Pinecone's documentation, "Projects overview"), by the segment that names each.
ROLES = {
    normalize_segment(role): role
    for role in (
        "ProjectEditor",
        "ProjectViewer",
        "ControlPlaneEditor",
        "ControlPlaneViewer",
        "DataPlaneEditor",
        "DataPlaneViewer",
    )
}
_GENERATION = re.compile(r"(?P<base>.+)__V(?P<n>[1-9][0-9]{0,5})")


_WHO = Step(
    id="who",
    says="Show which Pinecone login will make these changes",
    effect="read",
    pipeline=(("pc", "auth", "whoami", "--json"),),
    select=("", "", "", "email"),
)


def spelled(segment: str) -> str:
    """A pattern for the names that normalize to `segment`, as a person writes them.

    Each word is in capitals, in small letters, or with a capital first (`Default`, `DEFAULT`,
    `default`); between words, any run of other characters (`my-project`, `my project`), or a capital
    after a small letter (`myProject`). Every name it matches normalizes to `segment`
    (`normalize_segment`); a few that do are not matched (`HTTPServer`), and the check then fails,
    saying what it expected.

    Args:
        segment: A segment of a name, in UPPER_SNAKE_CASE.

    Returns:
        The pattern, for a step's `matches`.
    """
    words = []
    for word in segment.split("_"):
        forms = dict.fromkeys((word, word.lower(), word[0] + word[1:].lower()))
        words.append("(?:" + "|".join(re.escape(form) for form in forms) + ")")
    return _WORD_EDGE + _WORD_BREAK.join(words) + _WORD_EDGE


def _organization(organization: str) -> Step:
    """A check that the login acts in the organisation the plan was made for: where `pc` makes and deletes keys."""
    return Step(
        id="login-organization",
        says=f"Check that the login acts in the organization {organization}, where keys are made and deleted",
        effect="read",
        pipeline=(("pc", "auth", "whoami", "--json"),),
        select=("", "", "", "organization_id"),
        expect=organization,
    )


def _project(
    step_id: str,
    says: str,
    project: str,
    take: str,
    *,
    expect: str | None = None,
    matches: str = "",
) -> Step:
    """A read of the project's description: its name or its organisation."""
    return Step(
        id=step_id,
        says=says,
        effect="read",
        pipeline=(("pc", "project", "describe", "--id", project, "--json"),),
        select=("", "", "", take),
        expect=expect,
        matches=matches,
    )


def named(name: str, policy: Policy) -> tuple[str, int, str]:
    """What a new key's name says: the name without its generation, the generation, and the role.

    Args:
        name: The name given, `<policy's name>__V<n>`.
        policy: The naming policy the name follows.

    Returns:
        The name without its generation, the generation, and the Pinecone role it names.
    """
    if policy.separator != "__":
        raise PlanError(
            "a key's role and generation are read from its name, whose separator must be __"
        )
    schema = schema_for(policy, "pinecone")
    if "role" not in schema.segments:
        raise PlanError("the naming policy's schema for pinecone has no role segment")
    found = _GENERATION.fullmatch(name)
    parts = found["base"].split("__") if found else []
    try:
        valid = bool(parts) and all(normalize_segment(part) == part for part in parts)
    except PolicyError:
        valid = False
    if not (
        found
        and valid
        and len(schema.segments) <= len(parts) <= len(schema.segments) + len(schema.optional)
        and parts[0] == provider_segment(policy, "pinecone")
    ):
        raise PlanError(
            f"name must follow the naming policy's schema for pinecone, {'__'.join(s.upper() for s in schema.segments)}, "
            f"then the key's generation, __V1, __V2, ...: {bounded(name)!r} does not"
        )
    role = parts[schema.segments.index("role")]
    if role not in ROLES:
        raise PlanError(
            f"the name's role, {bounded(role)}, is not a role a Pinecone key holds: {', '.join(sorted(ROLES))}"
        )
    return found["base"], int(found["n"]), ROLES[role]


def _key(
    step_id: str, says: str, key: str, take: str, *, expect: str | None = None, matches: str = ""
) -> Step:
    """A read of one key's description: its project, roles or name, never its value."""
    return Step(
        id=step_id,
        says=says,
        effect="read",
        pipeline=(("pc", "api-key", "describe", "--id", key, "--json"),),
        select=("", "", "", take),
        expect=expect,
        matches=matches,
    )


def _in_project(old_key: str, project: str) -> Step:
    """A check that the old key is in the project: a key of another would be no key of this one."""
    return _key(
        "old-key-is-in-the-project",
        f"Check that the key {old_key} is in the project {project}",
        old_key,
        "project_id",
        expect=project,
    )


def _named(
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
        pipeline=(("pc", "api-key", "list", "--id", project, "--json"),),
        select=("", "name", name, "id"),
        expect=expect,
        matches=matches,
        capture=capture,
    )


def _links(
    targets: Sequence[store_module.Store], base: str
) -> tuple[list[tuple[store_module.Store, store_module.Store]], list[str]]:
    """Each store's standardized twin to write, once each, and the stores that have none here."""
    have = {target.spec for target in targets}
    links: list[tuple[store_module.Store, store_module.Store]] = []
    unlinked: list[str] = []
    for target in targets:
        try:
            twin = store_module.standardized(target, base)
        except PlanError:
            raise PlanError(
                f"--link-names: {base} cannot name a twin of {target.spec}: a Vault field or a Databricks key is at most 128 characters"
            ) from None
        if twin is None:
            unlinked.append(target.spec)
        elif twin.spec not in have:
            # Two keys of one scope, or two fields of one secret, share one twin: it is written once.
            have.add(twin.spec)
            links.append((target, twin))
    return links, unlinked


def plan(
    project: str,
    old_key: str,
    phase: str = "introduce",
    stores: Sequence[str] = (),
    new_key: str = "",
    name: str = "",
    policy: Policy | None = None,
    organization: str = "",
    link: bool = False,
) -> Plan:
    """Build a Pinecone API key rotation plan (`create`, `introduce` or `retire`).

    Args:
        project: The id of the project the key is in.
        old_key: The id of the key being replaced (an id, never the key itself); none for `create`.
        phase: Rotation phase (`create`, `introduce` or `retire`).
        stores: The stores the new key is written to by `create` or `introduce`; the first is written from the tool.
        new_key: The id of the key made in `introduce`, for `retire`.
        name: The new key's name, for `create` or `introduce`: the naming policy's name, then `__V<n>`.
        policy: The naming policy the name follows; for `create` or `introduce`.
        organization: The id of the organisation the project is in.
        link: For `create` or `introduce`: also write the new key under its standardized name, beside each Vault or Databricks store.

    Returns:
        The plan, ready to print, check or run.
    """
    if phase not in PHASES:
        raise PlanError(f"phase must be one of {', '.join(PHASES)}")
    if not _ID.fullmatch(project):
        raise PlanError("project must be the id of the project the key is in")
    if phase == "create":
        if old_key:
            raise PlanError("create makes a first key, which replaces none: give no old-key")
    elif not _ID.fullmatch(old_key):
        raise PlanError(
            "old-key must be the id of the key being replaced (an id, not the key itself)"
        )
    if not _ORGANIZATION.fullmatch(organization):
        raise PlanError(
            "organization must be the id of the organisation the project is in (pc auth whoami --json gives the one "
            "the login acts in); an id may start with -, so write it --organization=ID"
        )
    inputs = {"organization": organization, "project": project}
    if phase != "create":
        inputs["old_key"] = old_key
    where = (
        _organization(organization),
        _project(
            "project-organization",
            f"Check that the project {project} is in the organization {organization}",
            project,
            "organization_id",
            expect=organization,
        ),
    )

    if phase != "retire":
        if policy is None:
            raise PlanError(f"{phase} needs the naming policy the new key's name follows")
        base, generation, role = named(name, policy)
        if phase == "create" and generation != 1:
            raise PlanError(
                f"create makes a name's first key, {base}__V1: a later generation replaces the one before (introduce)"
            )
        targets = store_module.parse_all(stores)
        inputs |= {"stores": ", ".join(t.spec for t in targets), "name": name}
        links, unlinked = _links(targets, base) if link else ([], [])
        if links and targets[0].kind == "databricks":
            raise PlanError(
                "--link-names copies each twin from the first store, and a Databricks scope cannot be read back: "
                "the key needs a copy in another store (Vault, AWS or Azure) to write its twins from"
            )
        if link:
            inputs |= {
                "links": ", ".join(f"{old.spec} -> {twin.spec}" for old, twin in links) or "none",
                "not_linked": ", ".join(unlinked) or "none",
            }
        # The old key is the generation before; for the first, it is named some other way.
        before = (
            {"expect": f"{base}__V{generation - 1}"}
            if generation > 1
            else {"matches": f"(?!{re.escape(base)}__V[0-9]+$).*"}
        )
        segment = (
            name.split("__")[schema_for(policy, "pinecone").segments.index("project")]
            if "project" in schema_for(policy, "pinecone").segments
            else ""
        )
        steps = [
            _WHO,
            *where,
            *(
                [
                    _project(
                        "project-name",
                        f"Check that the project's name is {segment}, the project the new key's name gives",
                        project,
                        "name",
                        matches=spelled(segment),
                    )
                ]
                if segment
                else []
            ),
            # A first key replaces none: there is no old key to read.
            *(
                [
                    _in_project(old_key, project),
                    _key(
                        "old-key-roles",
                        f"Check that the old key's one role is {role}, the role the new key's name gives it",
                        old_key,
                        "roles",
                        expect=role,
                    ),
                    _key(
                        "old-key-generation",
                        f"Check that the old key is generation {generation - 1} of {base}"
                        if generation > 1
                        else f"Check that the old key is no generation of {base}: the new key is its first",
                        old_key,
                        "name",
                        **before,
                    ),
                ]
                if phase == "introduce"
                else []
            ),
            _named(
                "not-already-made",
                f"Check that no key named {name} exists yet: this plan has not already been run",
                project,
                name,
                expect="",
            ),
            Step(
                id="create-and-store",
                # The store is in the command: with a 128-character name, the line would be too long to name both.
                says=f"Make the key {name}, with the role {role}, and store it in the first store",
                effect="create",
                pipeline=store_module.write_from(
                    (
                        "pc",
                        "api-key",
                        "create",
                        "--id",
                        project,
                        "--name",
                        name,
                        "--roles",
                        role,
                        "--json",
                    ),
                    targets[0],
                    KEY_VALUE,
                ),
                carries_secret=True,
                undo=(
                    _named(
                        "find-the-new-key",
                        "Find the key that was made but could not be stored",
                        project,
                        name,
                        matches=ID,
                        capture="orphan_key",
                    ),
                    Step(
                        id="delete-the-new-key",
                        says="Delete that key: its value was never kept anywhere",
                        effect="delete",
                        pipeline=(("pc", "api-key", "delete", "--id", "<<orphan_key>>", "--json"),),
                    ),
                ),
            ),
            # The new id is shown before any copy is made: a copy that fails stops the run, and retire needs the id.
            _named(
                "new-key-id",
                "Show the new key's id (an id, not a secret): the retire phase needs it",
                project,
                name,
                matches=ID,
                capture="new_key",
            ),
            *copies(targets),
            # The twins last: each is copied from the first store, as every further copy is.
            *(
                Step(
                    id=f"link-{position}",
                    says=f"Write the new value under its standardized name, {twin.spec}, beside {old.spec}",
                    effect="write",
                    pipeline=store_module.copy(targets[0], twin),
                    carries_secret=True,
                )
                for position, (old, twin) in enumerate(links, 1)
            ),
        ]
        return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))

    if link:
        raise PlanError(
            "--link-names writes the new key's twins in create or introduce; retire writes nothing"
        )
    if not _ID.fullmatch(new_key) or new_key == old_key:
        raise PlanError("retire needs new-key, the id of the key made in the introduce phase")
    inputs["new_key"] = new_key
    steps = [
        _WHO,
        *where,
        _in_project(old_key, project),
        _key(
            "new-key-is-in-the-project",
            f"Check that the new key {new_key} is in the project {project}",
            new_key,
            "project_id",
            expect=project,
        ),
        Step(
            id="delete-the-old-key",
            says=f"Delete the key {old_key}. Anything still using it stops working. This cannot be undone",
            effect="delete",
            pipeline=(("pc", "api-key", "delete", "--id", old_key, "--json"),),
        ),
    ]
    return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(steps))
