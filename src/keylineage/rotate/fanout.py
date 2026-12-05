"""Every copy of one credential, as the stores a rotation writes to (`rotate plan --credential LABEL`).

A statement of copies, or a store's tag, says which entries hold one credential (`copies.py`), and
`copies find` finds them by what they hold. A rotation of that credential replaces it in every one:
a copy missed keeps the old value, and breaks when the old key is deleted. So the stores of the
plan are taken from the graph, not typed one by one, and a copy no recipe can write to is not left
out without a word. It is named, with why, and the plan is refused until `--by-hand ENTRY` says
each such copy is replaced another way.

The copies a value can be read back from are written first, since every further copy is copied
from the first store: a Databricks scope gives a value back only encoded, and GitHub never gives one.
"""

from __future__ import annotations

from collections.abc import Sequence

from ..model import bounded
from . import stores as store_module
from .plan import PlanError

WHY_NOT = {
    "gh-secret": "a GitHub Actions secret of a repository not named HOST/OWNER/REPO: clone it as HOST/OWNER/NAME, or state --address DIR=HOST/OWNER/NAME, and scan again",
    "gh-org-secret": "an organisation's GitHub Actions secret: a write names the repositories it is given to, which a plan does not change",
    "vault": "a Vault secret named without its field: a plan writes one field (vault:[MOUNT]KEY#FIELD), on a KV version 2 mount",
}


def _why_not(entry: str, node: dict, levels: Sequence[str] = ()) -> str:
    """Why no recipe writes to this entry; empty when one does. `levels` are where a probe listed it."""
    kind = entry.split(":", 1)[0]
    attrs = node.get("attrs") or {}
    if node.get("kind") == "azure-keyvault" and attrs.get("object_type", "secret") != "secret":
        return f"a Key Vault {attrs.get('object_type')}, which no recipe writes"
    # A job is given an environment's secret before the repository's: a plan writes the repository's alone.
    held = sorted(level for level in levels if level.startswith("environment "))
    if kind == "gh-secret" and held:
        return f"a GitHub Actions secret an environment holds too ({bounded(held[0])}): a job there is given that one, which a plan does not write"
    try:
        store_module.parse(entry)
    except PlanError:
        return WHY_NOT.get(kind, "a kind of store no recipe writes to")
    return ""


def stores_of(
    document: dict, label: str, by_hand: Sequence[str] = ()
) -> tuple[list[str], list[str]]:
    """The stores a rotation of a credential writes to, readable ones first; and the copies replaced by hand.

    Args:
        document: A graph document.
        label: The credential's label, as a statement or a tag gives it.
        by_hand: The copies said to be replaced another way: each must be one no recipe writes to.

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
    nodes = {str(node.get("id", "")): node for node in document.get("nodes", [])}
    levels: dict[str, list[str]] = {}
    for edge in document.get("edges", []):
        if edge.get("kind") == "in-store":
            levels.setdefault(str(edge.get("src", "")), []).append(
                str((edge.get("attrs") or {}).get("level", ""))
            )
    unwritable = {
        entry: why
        for entry in copies
        if (why := _why_not(entry, nodes.get(entry, {}), levels.get(entry, ())))
    }
    named = list(dict.fromkeys(by_hand))
    stray = [entry for entry in named if entry not in unwritable]
    if stray:
        raise PlanError(
            f"--by-hand {bounded(stray[0])}: "
            + (
                "a plan writes to it, so it is not replaced by hand"
                if stray[0] in copies
                else f"not a copy of {bounded(label)} in the graph"
            )
        )
    left = [entry for entry in unwritable if entry not in named]
    if left:
        raise PlanError(
            f"no plan writes to every copy of {bounded(label)}:\n  "
            + "\n  ".join(f"{bounded(entry)}: {unwritable[entry]}" for entry in left)
            + "\nreplace each another way and name it with --by-hand ENTRY, so that none is left with the old value"
        )
    writable = [entry for entry in copies if entry not in unwritable]
    if not writable:
        raise PlanError(f"no copy of {bounded(label)} is one a plan writes to")
    # The first store is written from the tool that makes the value, and copied from: one whose value can be read back.
    readable = [entry for entry in writable if not entry.startswith(("databricks:", "gh-secret:"))]
    return [*readable, *(entry for entry in writable if entry not in readable)], named
