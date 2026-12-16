"""Every copy of one credential, as the stores a rotation writes to (`rotate plan --credential LABEL`).

A statement of copies, or a store's tag, says which entries hold one credential (`copies.py`), and
`copies find` finds them by what they hold. A rotation of that credential replaces it in every one:
a copy missed keeps the old value, and breaks when the old key is deleted. So the stores of the
plan are taken from the graph, not typed one by one, and a copy no recipe can write to is not left
out without a word. It is named, with why, and the plan is refused until `--by-hand ENTRY` says
each such copy is replaced another way. Any copy may be named so, one a plan could write too: it
is then left out of the plan, and listed with what is replaced by hand.

The copies a value can be read back from are written first, since every further copy is copied
from the first store: a Databricks scope gives a value back only encoded, and GitHub never gives one.
Among those, the kinds a plan wrote before Parameter Store come first, as they did: a parameter is
the first store only when no other copy can be read back.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from ..model import bounded
from . import stores as store_module
from .plan import PlanError

WHY_NOT = {
    "gh-secret": "a GitHub Actions secret of a repository not named HOST/OWNER/REPO: clone it as HOST/OWNER/NAME, or state --address DIR=HOST/OWNER/NAME, and scan again",
    "gh-org-secret": "an organisation's GitHub Actions secret: a write names the repositories it is given to, which a plan does not change",
    "vault": "a Vault secret named without its field: a plan writes one field (vault:[MOUNT]KEY#FIELD), on a KV version 2 mount",
}


# Where a kind of store comes among a credential's stores: last, a Databricks scope or a GitHub secret,
# which cannot be copied from; before them, a parameter; every other kind first, in the order of their names.
LATER = {"aws-ssm": 1, "databricks": 2, "gh-secret": 2}


def _gcp_why_not(entry: str) -> str:
    """Why a Google Secret Manager entry cannot be written to by a recipe."""
    address = entry.removeprefix("gcp-sm:")
    if "/" not in address or address.startswith("@"):
        return "a Google Secret Manager secret whose project is not stated: name it gcp-sm:PROJECT/NAME (or probe the project) and scan again"
    project = address.rpartition("/")[0].split("@", 1)[0]
    if project.isdigit():
        return "a Google Secret Manager secret named by its project's number: name it by its project id (gcp-sm:PROJECT/NAME), or probe the project and scan again"
    return "a Google Secret Manager secret not named plainly (gcp-sm:PROJECT/NAME, with a project id and a name not starting with -)"


def _why_not(
    entry: str,
    node: dict[str, Any],
    levels: Sequence[str],
    types: set[str],
    github: tuple[dict[str, Any] | None, set[str]] = (None, set()),
) -> str:
    """Why no recipe writes to this entry; empty when one does.

    `levels` and `types` are as a probe listed it. `github` is, of a GitHub secret, its repository's store node (None
    where no probe listed the repository) and the environments of the jobs that read it.
    """
    kind = entry.split(":", 1)[0]
    attrs = node.get("attrs") or {}
    if node.get("kind") == "azure-keyvault" and attrs.get("object_type", "secret") != "secret":
        return f"a Key Vault {attrs.get('object_type')}, which no recipe writes"
    if kind == "gh-secret":
        why = _github_why_not(levels, *github)
        if why:
            return why
    other = sorted(types - {"SecureString"})
    if kind == "aws-ssm" and other:
        return f"a {other[0]} parameter: a plan writes only a SecureString, keeping its key"
    try:
        store_module.parse(entry)
    except PlanError as err:
        # A GitHub host the settings do not list is said so: listing it is how a plan comes to write there. Settings
        # that could not be read are said as they are: a scan again would not mend them.
        if isinstance(err, store_module.SettingsError) or (
            kind == "gh-secret" and str(err).startswith(f"{entry}: ")
        ):
            return str(err).removeprefix(f"{entry}: ")
        if kind == "gcp-sm":
            return _gcp_why_not(entry)
        return WHY_NOT.get(kind, "a kind of store no recipe writes to")
    return ""


def _github_why_not(
    levels: Sequence[str], store: dict[str, Any] | None, environments: set[str]
) -> str:
    """Why a repository's GitHub secret is not written: what a probe listed, or a job that reads it, says another is."""
    # A job is given an environment's secret before the repository's: a plan writes the repository's alone.
    held = sorted(level for level in levels if level.startswith("environment "))
    if held:
        too = " too" if "repository" in levels else ""
        return f"a GitHub Actions secret an environment holds{too} ({bounded(held[0])}): a job there is given that one, which a plan does not write"
    # A probe asked the repository, and its own listing does not hold the name: the plan's first read would fail.
    # Only a listing that was made says so; one that was not says nothing of the name (the logic re-check of #20, N3).
    found = (store or {}).get("attrs") or {}
    if store is not None and "repository" not in levels and found.get("outcome") != "listed":
        return (
            f"this login could not list the repository's secrets ({bounded(str(found.get('outcome')))}): name it "
            "--by-hand, or probe with a login that can"
        )
    if store is not None and "repository" not in levels:
        when = f" when probed ({bounded(str(found['asked_at']))})" if found.get("asked_at") else ""
        return f"the repository did not hold it{when}: it is an organisation's, or one added since: probe again"
    listed = store is not None and (store.get("attrs") or {}).get("environments") == "listed"
    unlisted = sorted(environments) if not listed else []
    if unlisted:
        return (
            f"a GitHub Actions secret a job reads in the environment {bounded(unlisted[0])}, whose secrets no probe "
            "listed: the job is given that environment's secret of the name, where it holds one"
        )
    return ""


def _unwritable(document: dict[str, Any], copies: Sequence[str]) -> dict[str, str]:
    """Of these copies, those no recipe writes to, with why, as the graph tells it."""
    nodes = {str(node.get("id", "")): node for node in document.get("nodes", [])}
    levels: dict[str, list[str]] = {}
    for edge in document.get("edges", []):
        if edge.get("kind") == "in-store":
            levels.setdefault(str(edge.get("src", "")), []).append(
                str((edge.get("attrs") or {}).get("level", ""))
            )
    # A parameter's type, as the probe listed it: on its `in-store` edge.
    types: dict[str, set[str]] = {}
    for edge in document.get("edges", []):
        if edge.get("kind") == "in-store" and (listed := (edge.get("attrs") or {}).get("type")):
            types.setdefault(str(edge.get("src", "")), set()).add(str(listed))
    # Of a GitHub secret: the environments of the jobs that read it, as the workflow reader recorded them.
    environments: dict[str, set[str]] = {}
    for edge in document.get("edges", []):
        if edge.get("kind") == "reads" and (where := (edge.get("attrs") or {}).get("environment")):
            environments.setdefault(str(edge.get("dst", "")), set()).add(str(where))
    return {
        entry: why
        for entry in copies
        if (
            why := _why_not(
                entry,
                nodes.get(entry, {}),
                levels.get(entry, ()),
                types.get(entry, set()),
                (
                    nodes.get(f"gh-store:{entry.removeprefix('gh-secret:').rsplit(':', 1)[0]}"),
                    environments.get(entry, set()),
                ),
            )
        )
    }


def written_by_hand(document: dict[str, Any], by_hand: Sequence[str]) -> list[str]:
    """Of the copies named `--by-hand`, those a plan could write: the approver is told each is left out all the same.

    Args:
        document: A graph document.
        by_hand: The copies named `--by-hand`.

    Returns:
        Those of them a recipe writes to.
    """
    unwritable = _unwritable(document, by_hand)
    return [entry for entry in by_hand if entry not in unwritable]


def stores_of(
    document: dict[str, Any], label: str, by_hand: Sequence[str] = ()
) -> tuple[list[str], list[str]]:
    """The stores a rotation of a credential writes to, readable ones first; and the copies replaced by hand.

    Args:
        document: A graph document.
        label: The credential's label, as a statement or a tag gives it.
        by_hand: The copies said to be replaced another way: each a copy of the credential, left out of the plan.

    Returns:
        The stores, as `rotate plan --store` names them; and the copies replaced by hand, as given.
    """
    credential = f"credential:{label}"
    copies = sorted(
        {
            str(edge.get("src", ""))
            for edge in document.get("edges", [])
            if edge.get("kind") == "copy-of" and edge.get("dst") == credential
        }
    )
    if not copies:
        raise PlanError(
            f"no copy of the credential {bounded(label)!r} is in the graph: state its copies (--copies), or tag them, and scan again"
        )
    unwritable = _unwritable(document, copies)
    named = list(dict.fromkeys(by_hand))
    stray = [entry for entry in named if entry not in copies]
    if stray:
        raise PlanError(
            f"--by-hand {bounded(stray[0])}: not a copy of {bounded(label)} in the graph"
        )
    left = [entry for entry in unwritable if entry not in named]
    if left:
        raise PlanError(
            f"no plan writes to every copy of {bounded(label)}:\n  "
            + "\n  ".join(f"{bounded(entry)}: {unwritable[entry]}" for entry in left)
            + "\nreplace each another way and name it with --by-hand ENTRY, so that none is left with the old value"
        )
    writable = [entry for entry in copies if entry not in unwritable and entry not in named]
    if not writable:
        raise PlanError(
            f"no copy of {bounded(label)} is one a plan writes to"
            + (", other than those replaced by hand" if named else "")
        )
    # The first store is written from the tool that makes the value, and copied from: one whose value can be read back.
    # A parameter comes after the kinds a plan wrote before it, so a credential's first store is the one it was.
    ordered = sorted(writable, key=lambda entry: LATER.get(entry.split(":", 1)[0], 0))
    if len(ordered) > 1 and ordered[0].split(":", 1)[0] in store_module.NO_HISTORY:
        raise PlanError(
            f"no copy of {bounded(label)} a plan writes to gives its value back, and each store after the first is "
            f"copied from it: {', '.join(bounded(entry) for entry in ordered)}; replace all but one of them another way "
            "and name each with --by-hand ENTRY, or rotate with --store, naming first a store that gives its value back"
        )
    return ordered, named
