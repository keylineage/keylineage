"""An audit of the graph: what nothing uses, what is broken, what could not be seen, what is in use.

Works from the graph document, so a saved one reads the same. Every group says what its claim
rests on, because "dead" here is never more than "nothing that was read uses it": keylineage sees
the repositories it was given and what a probe listed, and a store does not tell a login like
this one who reads from it.

- **Dead candidates.** A name bound for code that never holds it; a Kubernetes
  Secret filled and read by no workload; a store entry a probe listed that nothing read references;
  and a store entry whose every reference is one of the first two, so that nothing reads it in
  the end.
- **Broken references.** Something names an entry that the store, asked, does not have.
- **Not known.** What could not be settled either way, and why.
- **In use.** Each store entry with the repositories that reference it.

Nothing is hidden, and nothing is called a secret. Where a group lists the names code reads, it
lists first those the graph shows in use as a key, then those only spelled like one, then the
rest: an order, so that a key is not lost among `PATH` and the test settings.
"""

from __future__ import annotations

import posixpath
from datetime import date
from typing import Any

from . import __version__, ignore, risk
from .copies import TAG
from .link import CONSUMES, FILLS, NON_UNREAD_NOTES, RECORD_READERS, serves
from .model import MARKER_KEY, SCHEMA, says_key, scrubbed
from .naming.check import secret_proof
from .providers import vendor_key, vendor_not_key, vendor_product_key
from .report import MAX_PLACES, _show
from .report import _Index as _Index
from .walk import repository_of

ENTRY_KINDS = frozenset(
    {
        "vault",
        "aws-secretsmanager",
        "aws-ssm",
        "azure-keyvault",
        "databricks",
        "avp",
        "external",
        "github-actions-secret",
        "gcp-secretmanager",
        "sops",
    }
)
_STORE_NON_SECRET_KINDS = ENTRY_KINDS | {"k8s-secret"}
_CONFIG_STORE_LABEL = {
    "github-actions-secret": "GitHub Actions Secrets",
    "k8s-secret": "Kubernetes Secrets",
    "sops": "SOPS-encrypted files",
}
# A reference that will not resolve breaks what reads it, whether what it names is a key or configuration:
# these are kept for an entry that looks like configuration too.
_BROKEN_REFERENCE = frozenset(
    {
        "not-in-store",
        "scope-not-listed",
        "version-gone",
        "scheduled-deletion",
        "not-usable",
        "no-source-read",
    }
)
# What says the store holds no such entry: one is not "stored in a secret store".
_NOT_HELD = frozenset({"not-in-store", "scope-not-listed"})
PROBED = {
    "vault-kv": ("vault",),
    "databricks-secret-scopes": ("databricks",),
    "github-actions-secrets": ("github-actions-secret",),
    "aws-secrets": ("aws-secretsmanager", "aws-ssm"),
    "azure-keyvault": ("azure-keyvault",),
    "gcp-secrets": ("gcp-secretmanager",),
}
PROBEABLE = (
    "vault",
    "aws-secretsmanager",
    "aws-ssm",
    "azure-keyvault",
    "databricks",
    "github-actions-secret",
    "gcp-secretmanager",
)

# edges that say where a store keeps an entry, not who references it

DEAD = (
    (
        "bound-not-named",
        "Bound to a name that the code it is bound for never names",
        "code in a language that is not read, a name put together in a way that was not seen, or an image built elsewhere, may still read it",
    ),
    (
        "workflow-env-unused",
        "Set in a workflow's env, and referenced by no step or code read",
        "an action or runtime process outside the scanned scripts may still read it; remove the workflow line first, then re-scan",
    ),
    (
        "read-not-used",
        "Read by code, and never used",
        "dynamic dispatch, reflection, or an external caller may still reach it; remove the dead code first, then re-scan before deleting any store secret",
    ),
    (
        "no-consumer-read",
        "Filled, and read by no workload in its unit",
        "a workload defined outside the files read may still read it",
    ),
    (
        "no-reference-read",
        "Stored, and referenced by nothing read",
        "only the repositories read were looked at, and the store does not say here who reads from it",
    ),
)
ONLY_DEAD = (
    "Referenced only by one of the above, so nothing read uses it in the end",
    "the same limits as what references it",
)
BROKEN = (
    ("not-in-store", "Referenced, and the store has no such entry"),
    ("scope-not-listed", "Referenced, and the workspace has no such scope"),
    ("version-gone", "Referenced, and the latest version of the secret is deleted or destroyed"),
    ("retired-credential", "Sent to an endpoint of a credential kind its provider has retired"),
    ("scheduled-deletion", "Referenced, and the secret is deleted or scheduled for deletion"),
    ("not-usable", "Referenced, and the store holds it disabled or past its expiry"),
    (
        "copies-disagree",
        "Stated as a copy of one credential, and tagged in its store as a copy of another",
    ),
    (
        "key-in-file",
        "A key written out in a file, where whoever reads the file has it, not taken from a store",
    ),
    (
        "key-mismatch",
        "Called with one key, and served by a route that reads another (`--serves`)",
    ),
)
NOT_KNOWN = (
    ("bound-not-read", "Bound to a name that code holds, in no form read as a read"),
    ("backend-not-stated", "Stored, and named by a placeholder whose backend was not stated"),
    (
        "mount-not-written",
        "Stored, and possibly meant by a reference that does not write its mount",
    ),
    (
        "vault-not-written",
        "Stored, and possibly meant by a reference that does not write its Key Vault",
    ),
    (
        "name-not-written",
        "Stored, and possibly read by a workflow read that does not write the secret's name",
    ),
    (
        "version-not-known",
        "Stored, and possibly meant by a path under a mount whose KV version is not known",
    ),
    ("not-visible", "Referenced, and not visible to this login"),
    ("not-probed", "Referenced, and not asked by the probe"),
    (
        "workspace-not-stated",
        "Referenced, held in some of the workspaces probed and not in others, and nothing says which it runs in",
    ),
    (
        "account-not-stated",
        "Referenced, held in some of the AWS accounts probed and not in others, and nothing says which it reads",
    ),
    (
        "server-not-stated",
        "Referenced, held in some of the Vault servers probed and not in others, and nothing says which it reads",
    ),
    ("no-source-read", "Read by a workload, and filled by nothing read"),
    ("no-binding-read", "Read by code, and bound by nothing read"),
    (
        "kustomization-not-applied",
        "Read or filled under a kustomization with unfollowed resources or unapplied transforms",
    ),
    ("multiple-bindings", "Read by code, and bound in more than one place"),
    (
        "key-not-traced",
        "Called with a key, served by a route that reads one, and one side is bound to no entry read (`--serves`)",
    ),
    (
        "served-unchecked",
        "Called with a key, and served by a route that reads none here: a check in middleware is not read (`--serves`)",
    ),
    ("set-in-file", "Read by code, and set in a file that names no store"),
    (
        "entra-broad-permission",
        "Entra ID identity holds broad or privileged permissions (RBAC or Graph)",
    ),
    ("file-not-read", "Stored or bound, and a file that may reference it was not read"),
    (
        "organisation-not-named",
        "Stored for an organisation, and named by no workflow read: repositories that were not read may use it",
    ),
)
# The groups that list names code reads, most of which hold no key: these are put in order.
RANKED = frozenset({"no-binding-read", "set-in-file"})
# The order: what the graph shows in use as a key, what is only spelled like one, and the rest.
RANKS = (
    (
        "key",
        "In use as a key",
        "sent where a credential goes, bound to a store entry, or named as its key by a vendor's own package",
    ),
    (
        "spelled",
        "Spelled like a key",
        "placed here by its spelling alone, and nothing read shows what it holds",
    ),
    ("rest", "The rest", ""),
)
# How a file sets a name, as the scan words it, in the order said: a value written out first.
SET_HOW = (
    ("literal", "a literal in"),
    ("computed", "computed in"),
    ("for-later-steps", "written for later steps by"),
    ("build-arg", "a build argument of"),
    ("handed-in", "handed in by"),
    ("empty", "empty in"),
)
# An organisation's secret that only a dead candidate references is no dead candidate itself.
ORGANISATION_ONLY_DEAD = "Stored for an organisation, and referenced only by a dead candidate above: repositories that were not read may use it"
# Which of its repositories an organisation gives a secret to, as GitHub's listing says it.
GIVEN = {
    "all": "given to all its repositories",
    "private": "given to its private repositories",
    "selected": "given to selected repositories",
}
# What the audit says beside an organisation's secret in use, by which repositories its listing says are given it.
GIVEN_TO = {
    "all": "",
    "private": "given to the organisation's private repositories: whether each of these is one was not asked",
    "selected": "given to selected repositories: which ones was not asked",
    "": "which of the organisation's repositories are given it is not known",
}


def _repository(index: _Index, gap: dict[str, Any], repositories: frozenset[str]) -> str:
    """The repository a gap is about; empty for a store entry, which belongs to none."""
    if gap.get("repository"):
        return str(gap["repository"])
    found = index.nodes.get(str(gap.get("node", "")), {}).get("attrs")
    found = found if isinstance(found, dict) else {}
    if "repository" in found:
        return str(found["repository"])
    if "unit" in found:
        return repository_of(posixpath.join(str(found["unit"]), "_"), repositories)
    return ""


def _about(index: _Index, gap: dict[str, Any], repositories: frozenset[str]) -> set[str]:
    """The repositories a gap is about: its own, or for a store entry those whose files reference it."""
    own = _repository(index, gap, repositories)
    if own:
        return {own}
    node = str(gap.get("node", ""))
    related = [
        node,
        *(e.get("src", "") for e in index.into.get(node, []) if e.get("kind") == "in-secret"),
    ]
    return {
        repository_of(_at(place)[0], repositories)
        for related_id in related
        for edge in [*index.into.get(related_id, []), *index.out.get(related_id, [])]
        # A worked-out edge (in-secret, part-of, ...) carries no evidence, and a store's own (in-store, in-mount) cites
        # its probe's record: neither says which repository references an entry.
        for place in edge.get("evidence", [])
        if not _from_a_record(place)
    }


def _earlier(schema: object) -> bool:
    """Whether a graph's schema is of the same major version as this build's and an earlier minor one."""
    mine, theirs = SCHEMA.split("."), str(schema or "").split(".")
    return (
        len(theirs) == 2
        and theirs[0] == mine[0]
        and theirs[1].isdigit()
        and int(theirs[1]) < int(mine[1])
    )


def _from_a_record(place: dict[str, Any]) -> bool:
    """Whether evidence cites a record (a probe's, a statement of copies), not a file of the tree: it is no repository's."""
    return place.get("reader") in RECORD_READERS


def _owner(place: tuple[str, int, str, bool], repositories: frozenset[str]) -> str:
    """The repository a place of use is in; empty for a read a record shows (the second audit, R3)."""
    return "" if place[3] else repository_of(place[0], repositories)


def _owners(
    place: tuple[str, int, str, bool],
    repositories: frozenset[str],
    deploys: tuple[tuple[str, str], ...],
) -> set[str]:
    """Return the repositories a place of use applies to.

    Includes the place's own repository plus any repository whose code is deployed by
    a stated `--deploys` directory containing the place.
    """
    own = _owner(place, repositories)
    return (
        {own, *serves(place[0], deploys)} if own else set()
    )  # a record's place is no repository's


def _at(place: dict[str, Any]) -> tuple[str, int]:
    """The file and line of one piece of evidence, whatever a saved graph put there."""
    line = place.get("line")
    return str(place.get("file", "")), line if isinstance(line, int) and not isinstance(
        line, bool
    ) else 0


def _for(file: str, own: str, deploys: tuple[tuple[str, str], ...]) -> tuple[str, ...]:
    """The repositories whose code a binding written in `file` is for: what was stated, else its own."""
    return serves(file, deploys) or (own,)


def _stated(document: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    stated = document.get("stated") or {}
    return tuple(
        (str(pair.get("directory", "")), str(pair.get("code", "")))
        for pair in stated.get("deploys") or []
    )


def _places(
    index: _Index,
    gap: dict[str, Any],
    repositories: frozenset[str],
    deploys: tuple[tuple[str, str], ...] = (),
) -> str:
    """Where the thing a gap is about is written: the edges at its node, and for a binding only the places that bind it for that code."""
    name, repository, node = (
        str(gap.get("name", "")),
        str(gap.get("repository", "")),
        str(gap.get("node", "")),
    )
    code = tuple(str(one) for one in gap.get("code") or ())
    # How a file sets a name is said apart, with each file (`_set_how`): the same places are not listed twice.
    apart = "set-in" if gap.get("kind") == "set-in-file" else None
    found = sorted(
        {
            _at(e)
            for edge in [*index.into.get(node, []), *index.out.get(node, [])]
            if (not name or edge.get("name") == name) and edge.get("kind") != apart
            for e in edge.get("evidence", [])
            if not repository
            or (
                repository_of(_at(e)[0], repositories) == repository
                and (not code or _for(_at(e)[0], repository, deploys) == code)
            )
        }
    )
    shown = [f"{_show(file)}:{line}" for file, line in found[:MAX_PLACES]]
    if len(found) > MAX_PLACES:
        shown.append(f"+{len(found) - MAX_PLACES} more")
    return ", ".join(shown)


def _set_how(index: _Index, node: str) -> str:
    """How each file sets a name that nothing binds: with a literal, computed, a build argument, handed in, or empty."""
    by_how: dict[tuple[str, bool], set[tuple[str, int]]] = {}
    for edge in index.out.get(node, []):
        if edge.get("kind") == "set-in":
            ea = edge.get("attrs") or {}
            how = str(ea.get("how", ""))
            gitignored = ea.get("gitignored") == "yes"
            by_how.setdefault((how, gitignored), set()).update(
                _at(e) for e in edge.get("evidence", [])
            )
    known = dict(SET_HOW)
    ordered_keys = [
        *(key for how in known for key in ((how, False), (how, True)) if key in by_how),
        *sorted(key for key in by_how if key[0] not in known),
    ]
    said = []
    for how, gitignored in ordered_keys:
        found = sorted(by_how[(how, gitignored)])
        shown = [f"{_show(file)}:{line}" for file, line in found[:MAX_PLACES]]
        if len(found) > MAX_PLACES:
            shown.append(f"+{len(found) - MAX_PLACES} more")
        if gitignored and how == "literal":
            label = "a local .env literal (gitignored; verify untracked) in"
        elif gitignored:
            base = known.get(how, f"{_show(how)} in")
            label = f"{base} (gitignored)"
        else:
            label = known.get(how, f"{_show(how)} in")
        said.append(f"{label} {', '.join(shown)}")
    return f"set: {'; '.join(said)}" if said else ""


def _rank(
    index: _Index, gap: dict[str, Any], proof: dict[str, str], configuration: set[str]
) -> str:
    """Where a name code reads comes in its group: in use as a key, spelled like one, or the rest.

    The first is what the graph shows (`naming.check.secret_proof`: a store binds it, or it is sent
    where a credential goes), or a name a vendor's own package reads as its key (`providers.toml`, reviewed).
    The second is the name alone, unless every value a file gives it is shaped like configuration (a number,
    a yes or no), or the catalog's review settled that it holds no credential (a public key, an identifier).
    Neither the name nor a value says the name holds a secret.
    """
    node = str(gap.get("node", ""))
    if node in proof:
        return "key"
    name = str((index.nodes.get(node, {}).get("attrs") or {}).get("name", ""))
    if vendor_key(name):
        return "key"
    if vendor_not_key(name):
        return "rest"
    return "spelled" if says_key(name) and node not in configuration else "rest"


def _line(
    index: _Index,
    gap: dict[str, Any],
    repositories: frozenset[str],
    several: bool,
    deploys: tuple[tuple[str, str], ...] = (),
) -> str:
    parts = [f"    {_show(gap.get('node', ''))}"]
    if gap.get("name"):
        parts.append(
            f"as {_show(gap['name'])}"
            + (f" in {_show(gap.get('repository', ''))}" if several else "")
        )
    if gap.get("kind") in ("read-not-used", "workflow-env-unused") and gap.get("detail"):
        parts.append(_show(gap["detail"]))
        return "   ".join(parts)
    if gap.get("written"):
        parts.append(f"last written {_show(gap['written'])}")
    if gap.get("retrieved"):
        parts.append(
            "never retrieved"
            if gap["retrieved"] == "never"
            else f"last retrieved {_show(gap['retrieved'])}"
        )
    if gap.get("state"):
        parts.append(f"latest version {_show(gap['state'])}")
    if gap.get("visibility") in GIVEN:
        parts.append(GIVEN[gap["visibility"]])
    if gap.get("kind") == "file-not-read" and isinstance(gap.get("files"), list) and gap["files"]:
        shown = ", ".join(_show(f) for f in gap["files"][:MAX_PLACES])
        more = (
            f" (+{len(gap['files']) - MAX_PLACES} more)" if len(gap["files"]) > MAX_PLACES else ""
        )
        parts.append(f"unread: {shown}{more}")
    if (
        gap.get("kind") == "multiple-bindings"
        and isinstance(gap.get("targets"), list)
        and gap["targets"]
    ):
        shown = ", ".join(_show(t) for t in gap["targets"][:MAX_PLACES])
        more = (
            f" (+{len(gap['targets']) - MAX_PLACES} more)"
            if len(gap["targets"]) > MAX_PLACES
            else ""
        )
        parts.append(f"targets: {shown}{more}")
    if gap.get("kind") == "kustomization-not-applied" and gap.get("kustomization"):
        reasons = gap.get("reasons")
        why = (
            f" ({', '.join(_show(r) for r in reasons[:MAX_PLACES])})"
            if isinstance(reasons, list) and reasons
            else ""
        )
        parts.append(f"kustomization: {_show(gap['kustomization'])}{why}")
    if gap.get("kind") in ("no-binding-read", "set-in-file"):
        raw_vendor = gap.get("vendor_default")
        vendor = raw_vendor if isinstance(raw_vendor, str) else ""
        if not vendor:
            node_name = str(
                (index.nodes.get(str(gap.get("node", "")), {}).get("attrs") or {}).get("name", "")
            )
            product = vendor_product_key(node_name)
            vendor = product.provider if product is not None else ""
        if vendor:
            parts.append(f"default key name for {_show(vendor)}")
        local_signals = gap.get("local_signals")
        if isinstance(local_signals, list) and local_signals:
            parts.append(f"likely local: {', '.join(_show(s) for s in local_signals[:MAX_PLACES])}")
    how_set = _set_how(index, str(gap.get("node", ""))) if gap.get("kind") == "set-in-file" else ""
    if how_set:
        parts.append(how_set)
    places = _places(index, gap, repositories, deploys)
    if places:
        parts.append(places)
    return "   ".join(parts)


def _count(number: int, one: str, many: str) -> str:
    return f"{number} {one if number == 1 else many}"


class _Uses:
    """Who references each store entry, with the references that are themselves unused told apart."""

    def __init__(
        self, document: dict[str, Any], index: _Index, repositories: frozenset[str]
    ) -> None:
        self.index, self.repositories, self.deploys = index, repositories, _stated(document)
        gaps = document.get("gaps", [])
        # A Kubernetes Secret nothing reads, and a name nothing in its repository holds: a
        # reference made through either one uses nothing.
        self.unread = {
            str(gap.get("node", "")) for gap in gaps if gap.get("kind") == "no-consumer-read"
        }
        # A binding is one name, bound to one thing, in one repository, for the code of certain repositories.
        self.unnamed = {
            (
                str(gap.get("node", "")),
                str(gap.get("name", "")),
                str(gap.get("repository", "")),
                tuple(str(one) for one in gap.get("code") or (gap.get("repository", ""),)),
            )
            for gap in gaps
            if gap.get("kind") == "bound-not-named"
        }
        # A key of a Secret is unused as well when every workload that reads it binds it to a
        # name nothing holds. A workload that takes the whole Secret reads every key of it.
        # A Secret taken whole stands for every key of it: it is unused when all that read it, or any key of it, are.
        for node_id, node in index.nodes.items():
            if node.get("kind") != "k8s-secret":
                continue
            whole = next(
                (
                    e.get("dst", "")
                    for e in index.out.get(node_id, [])
                    if e.get("kind") == "part-of"
                ),
                node_id,
            )
            keys = (
                {
                    e.get("src", "")
                    for e in index.into.get(node_id, [])
                    if e.get("kind") == "part-of"
                }
                if whole == node_id
                else set()
            )
            readers = [
                e
                for found in {node_id, whole, *keys}
                for e in index.into.get(found, [])
                if e.get("kind") in CONSUMES
            ]
            if readers and all(self._unnamed(edge) for edge in readers):
                self.unread.add(node_id)
        for node_id, node in index.nodes.items():
            if node.get("kind") != "sops":
                continue
            sops_readers = [e for e in index.into.get(node_id, []) if e.get("kind") == "mentions"]
            if sops_readers and all(self._unnamed(edge) for edge in sops_readers):
                self.unread.add(node_id)
        # What a store, asked, said it does not have is not an entry at all.
        self.absent = {
            str(gap.get("node", ""))
            for gap in gaps
            if gap.get("kind") in ("not-in-store", "scope-not-listed")
        }

    def _unnamed(self, edge: dict[str, Any]) -> bool:
        """Whether every place an edge was written is a binding to a name nothing holds."""
        places = edge.get("evidence", [])
        return bool(places) and all(
            (
                edge.get("dst", ""),
                str(edge.get("name", "")),
                own,
                _for(_at(e)[0], own, self.deploys),
            )
            in self.unnamed
            for e in places
            for own in [repository_of(_at(e)[0], self.repositories)]
        )

    def of(
        self, node_id: str
    ) -> tuple[set[tuple[str, int, str, bool]], set[tuple[str, int, str, bool]]]:
        """The places that reference an entry or a field of it: those something uses, and those nothing does."""
        related = [
            node_id,
            *(
                e.get("src", "")
                for e in self.index.into.get(node_id, [])
                if e.get("kind") == "in-secret"
            ),
        ]
        live: set[tuple[str, int, str, bool]] = set()
        dead: set[tuple[str, int, str, bool]] = set()
        for related_id in related:
            for edge in self.index.into.get(related_id, []):
                unused = edge.get("src", "") in self.unread or self._unnamed(edge)
                for e in edge.get("evidence", []):
                    (dead if unused else live).add(
                        (*_at(e), str(edge.get("src", "")), _from_a_record(e))
                    )
        return live, dead

    def multi_bound(self, node_id: str, repository: str = "") -> bool:
        """Whether a store entry reaches code through a name bound in more than one place."""
        related = [
            node_id,
            *(
                e.get("src", "")
                for e in self.index.into.get(node_id, [])
                if e.get("kind") == "in-secret"
            ),
        ]
        targets: set[str] = set(related)
        for related_id in related:
            for edge in self.index.into.get(related_id, []):
                if edge.get("kind") in FILLS:
                    secret_id = str(edge.get("src", ""))
                    targets.add(secret_id)
                    targets.update(
                        str(e.get("src", ""))
                        for e in self.index.into.get(secret_id, [])
                        if e.get("kind") == "part-of"
                    )
                    targets.update(
                        str(e.get("dst", ""))
                        for e in self.index.out.get(secret_id, [])
                        if e.get("kind") == "part-of"
                    )
        for target in targets:
            for edge in self.index.into.get(target, []):
                if (
                    edge.get("kind") == "bound-to"
                    and (edge.get("attrs") or {}).get("binding") == "one-of-several"
                    and (
                        not repository
                        or any(
                            repository
                            in _owners((*_at(ev), "", False), self.repositories, self.deploys)
                            for ev in edge.get("evidence", [])
                        )
                    )
                ):
                    return True
        return False


def _finding_places(
    index: _Index,
    gap: dict[str, Any],
    repositories: frozenset[str],
    deploys: tuple[tuple[str, str], ...] = (),
) -> list[dict[str, object]]:
    """Repository source locations for a gap, excluding probe and statement records."""
    direct_file = gap.get("file")
    if isinstance(direct_file, str) and direct_file:
        direct_line = gap.get("line")
        line = (
            direct_line
            if isinstance(direct_line, int)
            and not isinstance(direct_line, bool)
            and direct_line > 0
            else 0
        )
        return [{"file": direct_file, "line": line}]
    name, repository, node = (
        str(gap.get("name", "")),
        str(gap.get("repository", "")),
        str(gap.get("node", "")),
    )
    code = tuple(str(one) for one in gap.get("code") or ())
    found = sorted(
        {
            _at(e)
            for edge in [*index.into.get(node, []), *index.out.get(node, [])]
            if not name or edge.get("name") == name
            for e in edge.get("evidence", [])
            if not _from_a_record(e)
            and _at(e)[0]
            and (
                not repository
                or (
                    repository_of(_at(e)[0], repositories) == repository
                    and (not code or _for(_at(e)[0], repository, deploys) == code)
                )
            )
        }
    )
    if not found and gap.get("kind") == "file-not-read" and isinstance(gap.get("files"), list):
        found = [(f, 0) for f in gap["files"] if isinstance(f, str) and f]
    elif (
        not found
        and gap.get("kind") == "kustomization-not-applied"
        and isinstance(gap.get("kustomization"), str)
        and gap["kustomization"]
    ):
        found = [(gap["kustomization"], 0)]
    return [{"file": file, "line": line} for file, line in found]


def _node_places(
    index: _Index, node_id: str, repositories: frozenset[str], repository: str
) -> list[dict[str, object]]:
    """Repository source locations referencing a store node or any of its fields."""
    related = [
        node_id,
        *(e.get("src", "") for e in index.into.get(node_id, []) if e.get("kind") == "in-secret"),
    ]
    found = sorted(
        {
            _at(e)
            for related_id in related
            for edge in [*index.into.get(related_id, []), *index.out.get(related_id, [])]
            for e in edge.get("evidence", [])
            if not _from_a_record(e)
            and _at(e)[0]
            and (not repository or repository_of(_at(e)[0], repositories) == repository)
        }
    )
    return [{"file": file, "line": line} for file, line in found]


def _analyze(
    document: dict[str, Any], repository: str = "", include_non_secrets: bool = False
) -> dict[str, Any]:
    """Shared audit analysis powering both text (`findings`) and structured (`structured`) views."""
    index = _Index(document)
    repositories = frozenset(str(name) for name in document.get("repositories", []))
    if repository and repository not in (repositories or {"."}):
        raise ValueError(
            f"{_show(repository)!r} is not a repository of this graph; they are: {', '.join(_show(name) for name in sorted(repositories)) or '.'}"
        )
    several = len(repositories) > 1 and not repository
    deploys = _stated(document)
    non_secret_ids = (
        set()
        if include_non_secrets
        else {
            str(n["id"])
            for n in document.get("nodes", [])
            if n.get("kind") in _STORE_NON_SECRET_KINDS
            and (n.get("attrs") or {}).get("non_secret") == "yes"
        }
    )
    not_held = {
        str(gap.get("node", "")) for gap in document.get("gaps", []) if gap.get("kind") in _NOT_HELD
    }
    config_in_secrets: list[dict[str, str]] = []
    config_records: list[dict[str, object]] = []
    for n in sorted(document.get("nodes", []), key=lambda x: str(x.get("id", ""))):
        nid = str(n.get("id", ""))
        if nid not in non_secret_ids or nid in not_held:
            continue
        if repository and repository not in _about(index, {"node": nid}, repositories):
            continue
        where = _CONFIG_STORE_LABEL.get(str(n.get("kind", "")), "a secret store")
        config_in_secrets.append(
            {
                "node": nid,
                "line": f"  {_show(nid)}   stored in {where}, looks like non-secret config",
            }
        )
        config_records.append(
            {
                "node": nid,
                "node_kind": str(n.get("kind", "")),
                "detail": f"stored in {where}, looks like non-secret config",
                "places": _node_places(index, nid, repositories, repository),
            }
        )
    gaps = [
        gap
        for gap in document.get("gaps", [])
        if (str(gap.get("node", "")) not in non_secret_ids or gap.get("kind") in _BROKEN_REFERENCE)
        and (not repository or repository in _about(index, gap, repositories))
    ]

    # GitHub's own token for each run is no stored entry: nothing keeps it, and nothing can leave it unused.
    entries = [
        n
        for n in document.get("nodes", [])
        if n.get("kind") in ENTRY_KINDS
        and (n.get("attrs") or {}).get("automatic") != "yes"
        and str(n.get("id", "")) not in non_secret_ids
    ]
    uses = _Uses(document, index, repositories)
    in_use: list[dict[str, str]] = []
    in_use_records: list[dict[str, object]] = []
    only_dead: list[dict[str, str]] = []
    only_dead_records: list[dict[str, object]] = []
    shared_only_dead: list[dict[str, str]] = []  # an organisation's: never a dead candidate
    shared_only_dead_records: list[dict[str, object]] = []
    elsewhere: set[str] = set()  # in use, by a repository other than the one asked about
    for node in entries:
        # A field of a listed secret is counted with that secret, and what a store does not have is not counted.
        if node["id"] in uses.absent or any(
            e.get("kind") == "in-secret" for e in index.out.get(node["id"], [])
        ):
            continue
        live, dead = uses.of(node["id"])
        # An entry set aside as config is not listed, so nothing is called dead through it.
        dead = {place for place in dead if place[2] not in non_secret_ids}
        used_anywhere = bool(live)
        told = node.get("attrs") or {}
        # An organisation's secret, one entry for all its repositories: those not read may use it.
        shared = told.get("level") == "organisation"
        if repository:
            live = {place for place in live if repository in _owners(place, repositories, deploys)}
            dead = {place for place in dead if repository in _owners(place, repositories, deploys)}
        written = max(
            (
                (e.get("attrs") or {}).get("updated_at", "")
                for e in index.out.get(node["id"], [])
                if e.get("kind") in ("in-mount", "in-store")
            ),
            default="",
        )
        accessed = max(
            (
                (e.get("attrs") or {}).get("accessed_at", "")
                for e in index.out.get(node["id"], [])
                if e.get("kind") in ("in-mount", "in-store")
            ),
            default="",
        )
        aws_listed = node.get("kind") == "aws-secretsmanager" and any(
            e.get("kind") == "in-store" for e in index.out.get(node["id"], [])
        )
        retrieved = accessed if accessed else ("never" if aws_listed else "")
        when = f"   last written {_show(written)}" if written else ""
        retrieved_note = (
            f"   last retrieved {_show(accessed)}"
            if accessed
            else ("   never retrieved" if aws_listed else "")
        )
        if live:
            users = sorted(set().union(*(_owners(place, repositories, deploys) for place in live)))
            runtime = any(place[3] for place in live)
            names = ", ".join(
                [*(_show(user) for user in users), *(["read at runtime"] if runtime else [])]
            )
            used_by = (
                f"{_count(len(users), 'repository', 'repositories')} ({names})" if users else names
            )
            multi = uses.multi_bound(node["id"], repository)
            several_bindings = "   one of several bindings" if multi else ""
            visibility = str(told.get("visibility", "")) if shared else ""
            given = GIVEN_TO.get(visibility, "") if shared else ""
            in_use.append(
                {
                    "node": node["id"],
                    "line": f"  {_show(node['id'])}   {used_by}, {_count(len(live), 'place', 'places')}{several_bindings}{'   ' + given if given else ''}{when}",
                }
            )
            in_use_records.append(
                {
                    "node": _show(node["id"]),
                    "node_kind": str(node.get("kind", "")),
                    "repositories": users,
                    "runtime": runtime,
                    "places_count": len(live),
                    "multi_bound": multi,
                    "written": _show(written) if written else "",
                    "retrieved": _show(retrieved) if retrieved else "",
                    "visibility": visibility,
                }
            )
        elif used_anywhere:
            elsewhere.add(node["id"])
        if not live and dead and not used_anywhere:
            # Unused by this repository and in use by another is not unused.
            through = ", ".join(sorted({_show(place[2]) for place in dead}))
            dead_places = [
                {"file": f, "line": ln}
                for f, ln in sorted(
                    {(place[0], place[1]) for place in dead if not place[3] and place[0]}
                )
            ]
            item = {
                "node": node["id"],
                "line": f"    {_show(node['id'])}   through {through}{when}{retrieved_note}",
            }
            record: dict[str, object] = {
                "node": _show(node["id"]),
                "node_kind": str(node.get("kind", "")),
                "detail": f"referenced only through unused {through}",
                "places": dead_places,
                "written": _show(written) if written else "",
                "retrieved": _show(retrieved) if retrieved else "",
                "visibility": str(told.get("visibility", "")) if shared else "",
            }
            if shared:
                shared_only_dead.append(item)
                shared_only_dead_records.append(record)
            else:
                only_dead.append(item)
                only_dead_records.append(record)

    def count(kinds: tuple[tuple[str, ...], ...]) -> int:
        wanted = {kind[0] for kind in kinds}
        return sum(1 for gap in gaps if gap.get("kind") in wanted)

    scope = (
        f"repository {_show(repository)}"
        if repository
        else _count(len(repositories) or 1, "repository", "repositories")
    )
    dead_total = count(DEAD) + len(only_dead)
    broken_total = count(BROKEN)
    not_known_total = count(NOT_KNOWN) + len(shared_only_dead)
    summary = (
        f"keylineage audit: {scope}; {_count(len(in_use), 'store entry', 'store entries')} in use, {_count(dead_total, 'dead candidate', 'dead candidates')}, "
        f"{_count(broken_total, 'broken reference', 'broken references')}, {not_known_total} not known"
    )
    rests_on: list[str] = []
    if _earlier(document.get("schema")):
        rests_on.append(
            f"  this graph was written by an earlier keylineage (schema {_show(document.get('schema', ''))}, now {SCHEMA}): what it could not tell then is not in it. Scan again for a full audit."
        )
    stated = document.get("stated") or {}
    if stated.get("avp_backend"):
        rests_on.append(
            f"  stated: argocd-vault-plugin placeholders read from {_show(stated['avp_backend'])}"
        )
    for pair in stated.get("deploys") or []:
        rests_on.append(
            f"  stated: {_show(pair.get('directory', ''))} deploys the code of {_show(pair.get('code', ''))}"
        )
    if stated.get("copies"):
        rests_on.append(
            f"  stated: which entries hold copies of one credential, in {_show(stated['copies'])}"
        )
    if isinstance(stated.get("same_key"), dict):
        rests_on.append(
            f"  stated: which reads hold an entry's key, or another, in {_show(stated['same_key'].get('file', ''))}: who-uses shows them, and nothing here counts them"
        )
    probed: set[str] = set()
    for probe in document.get("probes", []):
        probed.update(PROBED.get(str(probe.get("kind", "")), ()))
        state = "complete" if probe.get("complete") is True else "NOT complete"
        who = f" as {_show(probe.get('as', ''))}" if probe.get("as") else ""
        rests_on.append(
            f"  probed: {_show(probe.get('kind', ''))} {_show(probe.get('of', ''))}{who}, {_show(probe.get('finished_at', ''))}, {state}"
        )
    unprobed = [
        kind
        for kind in PROBEABLE
        if kind not in probed and any(n.get("kind") == kind for n in entries)
    ]
    if unprobed:
        rests_on.append(
            f"  not probed: {', '.join(unprobed)}. What is stored there and referenced by nothing cannot be seen from files."
        )
    for note in document.get("notes", []):
        if note.get("kind") == "bindings-not-compared" and (
            not repository or note.get("file") == repository
        ):
            rests_on.append(
                f"  not compared: {_show(note.get('file', ''))}: {_show(note.get('detail', ''))}"
            )
    unread = sorted(
        {
            str(note.get("file", ""))
            for note in document.get("notes", [])
            if note.get("kind") not in NON_UNREAD_NOTES
            and note.get("file")
            and (not repository or repository_of(str(note["file"]), repositories) == repository)
        }
    )
    if unread:
        shown = ", ".join(_show(f) for f in unread[:MAX_PLACES])
        more = f" (+{len(unread) - MAX_PLACES} more)" if len(unread) > MAX_PLACES else ""
        rests_on.append(
            f"  not read: {_count(len(unread), 'file', 'files')} could not be read in full ({shown}{more})"
        )

    proof, configuration = secret_proof(document)
    return {
        "index": index,
        "repositories": repositories,
        "several": several,
        "deploys": deploys,
        "gaps": gaps,
        "in_use": in_use,
        "in_use_records": in_use_records,
        "only_dead": only_dead,
        "only_dead_records": only_dead_records,
        "shared_only_dead": shared_only_dead,
        "shared_only_dead_records": shared_only_dead_records,
        "elsewhere": elsewhere,
        "summary": summary,
        "rests_on": rests_on,
        "proof": proof,
        "configuration": configuration,
        "config_in_secrets": config_in_secrets,
        "config_records": config_records,
        "counts": {
            "in_use": len(in_use),
            "dead": dead_total,
            "broken": broken_total,
            "not_known": not_known_total,
            "config_in_secrets": len(config_in_secrets),
        },
        "copies": _copies(index, gaps, in_use, only_dead, repository, elsewhere),
    }


def _build_groups(
    data: dict[str, Any],
    *,
    kept_keys: set[tuple[str, str, str, str]] | None = None,
    repository: str = "",
) -> list[dict[str, Any]]:
    """Assemble text-view audit groups, optionally filtered to `kept_keys`."""
    index = data["index"]
    repositories = data["repositories"]
    several = data["several"]
    deploys = data["deploys"]
    gaps = data["gaps"]
    only_dead = data["only_dead"]
    shared_only_dead = data["shared_only_dead"]
    proof = data["proof"]
    configuration = data["configuration"]

    if kept_keys is not None:
        gaps = [
            gap
            for gap in gaps
            if (
                str(gap.get("kind", "")),
                _show(gap.get("node", "")),
                _show(gap["name"]) if gap.get("name") else "",
                _repository(index, gap, repositories),
            )
            in kept_keys
        ]
        only_dead = [
            item
            for item in only_dead
            if ("only-dead", _show(item["node"]), "", repository) in kept_keys
        ]
        shared_only_dead = [
            item
            for item in shared_only_dead
            if ("organisation-only-dead", _show(item["node"]), "", repository) in kept_keys
        ]

    def count(kinds: tuple[tuple[str, ...], ...]) -> int:
        wanted = {kind[0] for kind in kinds}
        return sum(1 for gap in gaps if gap.get("kind") in wanted)

    groups: list[dict[str, Any]] = []
    for title, kinds in (
        ("Dead candidates", DEAD),
        ("Broken references", BROKEN),
        ("Not known", NOT_KNOWN),
    ):
        total = (
            count(kinds)
            + (len(only_dead) if kinds is DEAD else 0)
            + (len(shared_only_dead) if kinds is NOT_KNOWN else 0)
        )
        if not total:
            continue
        sections: list[dict[str, Any]] = []
        for kind, heading, *caveat in kinds:
            found = [gap for gap in gaps if gap.get("kind") == kind]
            if found:
                said = f": {caveat[0]}" if caveat else ""
                items = [
                    {
                        "node": str(gap.get("node", "")),
                        "line": _line(index, gap, repositories, several, deploys),
                    }
                    for gap in found
                ]
                section: dict[str, Any] = {
                    "kind": kind,
                    "line": f"  {heading} ({len(found)}){said}",
                }
                ranks = (
                    [_rank(index, gap, proof, configuration) for gap in found]
                    if kind in RANKED
                    else []
                )
                if set(ranks) - {"rest"}:
                    # In order, and every one still listed: a group of the rest alone is as it was.
                    by_rank = [
                        (
                            rank,
                            title_of,
                            why,
                            [
                                item | {"line": f"  {item['line']}"}
                                for item, own in zip(items, ranks, strict=True)
                                if own == rank
                            ],
                        )
                        for rank, title_of, why in RANKS
                    ]
                    items = [item for _, _, _, held in by_rank for item in held]
                    section["ranks"] = [
                        {
                            "rank": rank,
                            "line": f"    {title_of} ({len(held)}){': ' + why if why else ''}",
                            "items": held,
                        }
                        for rank, title_of, why, held in by_rank
                        if held
                    ]
                sections.append(section | {"items": items})
        if kinds is DEAD and only_dead:
            sections.append(
                {
                    "kind": "only-dead",
                    "line": f"  {ONLY_DEAD[0]} ({len(only_dead)}): {ONLY_DEAD[1]}",
                    "items": only_dead,
                }
            )
        if kinds is NOT_KNOWN and shared_only_dead:
            sections.append(
                {
                    "kind": "organisation-only-dead",
                    "line": f"  {ORGANISATION_ONLY_DEAD} ({len(shared_only_dead)})",
                    "items": shared_only_dead,
                }
            )
        groups.append({"title": title, "total": total, "sections": sections})
    return groups


def findings(
    document: dict[str, Any], repository: str = "", include_non_secrets: bool = False
) -> dict[str, Any]:
    """The audit as data: its summary line, what it rests on, its groups with a line for each finding, and what is in use.

    Each finding keeps the id of the node it is about, so a page can link to it. `audit` prints this.

    Args:
        document: A graph document, as `scan` writes it.
        repository: Only the findings about this repository, as the graph names it; empty for all.
        include_non_secrets: Whether non-secret configuration in secret stores is listed in the usual groups.

    Returns:
        The audit as a plain document: the summary, what it rests on, its groups, and what is in use.
    """
    data = _analyze(document, repository, include_non_secrets)
    groups = _build_groups(data, repository=repository)
    return {
        "summary": data["summary"],
        "rests_on": data["rests_on"],
        "groups": groups,
        "in_use": data["in_use"],
        "copies": data["copies"],
        "config_in_secrets": data["config_in_secrets"],
    }


def _record_key(rec: dict[str, object]) -> tuple[str, str, str, str]:
    return (
        str(rec.get("kind", "")),
        str(rec.get("node", "")),
        str(rec.get("name", "")),
        str(rec.get("repository", "")),
    )


def _format_summary(
    scope: str,
    in_use: int,
    dead: int,
    broken: int,
    not_known: int,
    *,
    suppressed: int = 0,
    filtered_below: int = 0,
    min_risk: str = "",
) -> str:
    line = (
        f"keylineage audit: {scope}; {_count(in_use, 'store entry', 'store entries')} in use, "
        f"{_count(dead, 'dead candidate', 'dead candidates')}, "
        f"{_count(broken, 'broken reference', 'broken references')}, {not_known} not known"
    )
    if suppressed:
        line += f"; {suppressed} suppressed"
    if filtered_below:
        line += f"; {filtered_below} below {min_risk} omitted"
    return line


def structured(
    document: dict[str, Any],
    repository: str = "",
    include_non_secrets: bool = False,
    *,
    ignore_file: ignore.IgnoreFile | None = None,
    as_of: date | None = None,
    min_risk: str = "",
    sort_by: str = "group",
) -> dict[str, Any]:
    """Structured compliance-friendly audit document for JSON, CSV, SARIF, and OTel exports.

    Args:
        document: A graph document, as `scan` writes it.
        repository: Only the findings about this repository, as the graph names it; empty for all.
        include_non_secrets: Whether non-secret configuration in secret stores is listed in the usual groups.
        ignore_file: Optional loaded `.keylineage-ignore.toml` suppression file.
        as_of: Optional reference date for evaluating suppression `expires` dates.
        min_risk: Optional minimum risk tier (`critical`, `high`, `medium`, `low`, `info`).
        sort_by: Ordering for `findings`: `"group"` (default) or `"risk"` (highest risk first).

    Returns:
        Structured audit document containing counts, probes, risk-scored findings with source
        locations, suppression metadata, in-use store entries, and credential copy inventories.
    """
    threshold = risk.validate_tier(min_risk)
    if sort_by not in ("group", "risk"):
        raise ValueError("sort_by must be 'group' or 'risk'")
    data = _analyze(document, repository, include_non_secrets)
    index = data["index"]
    repositories = data["repositories"]
    deploys = data["deploys"]
    gaps = data["gaps"]
    proof = data["proof"]
    configuration = data["configuration"]

    records: list[dict[str, object]] = []
    for group_slug, default_severity, kinds in (
        ("broken", "error", BROKEN),
        ("dead", "warning", DEAD),
        ("not-known", "note", NOT_KNOWN),
    ):
        for kind, heading, *_caveat in kinds:
            found = [gap for gap in gaps if gap.get("kind") == kind]
            for gap in found:
                node_id = str(gap.get("node", ""))
                node_kind = str(index.nodes.get(node_id, {}).get("kind", ""))
                rank = _rank(index, gap, proof, configuration) if kind in RANKED else ""
                severity = "warning" if rank == "key" else default_severity
                detail = scrubbed(_show(gap.get("detail") or heading))
                records.append(
                    {
                        "group": group_slug,
                        "kind": kind,
                        "severity": severity,
                        "node": _show(node_id),
                        "node_kind": node_kind,
                        "name": _show(gap["name"]) if gap.get("name") else "",
                        "repository": _repository(index, gap, repositories),
                        "rank": rank,
                        "detail": detail,
                        "places": _finding_places(index, gap, repositories, deploys),
                        "written": _show(gap["written"]) if gap.get("written") else "",
                        "retrieved": _show(gap["retrieved"]) if gap.get("retrieved") else "",
                        "state": _show(gap["state"]) if gap.get("state") else "",
                        "visibility": _show(gap["visibility"]) if gap.get("visibility") else "",
                    }
                )
        if group_slug == "dead":
            for rec in data["only_dead_records"]:
                records.append(
                    {
                        "group": "dead",
                        "kind": "only-dead",
                        "severity": "warning",
                        "node": rec["node"],
                        "node_kind": rec["node_kind"],
                        "name": "",
                        "repository": repository,
                        "rank": "",
                        "detail": rec["detail"],
                        "places": rec["places"],
                        "written": rec["written"],
                        "retrieved": rec["retrieved"],
                        "state": "",
                        "visibility": "",
                    }
                )
        if group_slug == "not-known":
            for rec in data["shared_only_dead_records"]:
                records.append(
                    {
                        "group": "not-known",
                        "kind": "organisation-only-dead",
                        "severity": "note",
                        "node": rec["node"],
                        "node_kind": rec["node_kind"],
                        "name": "",
                        "repository": repository,
                        "rank": "",
                        "detail": rec["detail"],
                        "places": rec["places"],
                        "written": rec["written"],
                        "retrieved": rec["retrieved"],
                        "state": "",
                        "visibility": rec["visibility"],
                    }
                )
    for rec in data["config_records"]:
        records.append(
            {
                "group": "config-in-secrets",
                "kind": "config-in-secrets",
                "severity": "note",
                "node": _show(rec["node"]),
                "node_kind": rec["node_kind"],
                "name": "",
                "repository": repository,
                "rank": "",
                "detail": rec["detail"],
                "places": rec["places"],
                "written": "",
                "retrieved": "",
                "state": "",
                "visibility": "",
            }
        )

    active_nodes = risk.active_exposure_nodes(document)
    local_nodes = risk.local_env_nodes(document)
    for rec in records:
        tier, score, reasons = risk.score_finding(
            rec, active_nodes=active_nodes, local_nodes=local_nodes
        )
        rec["risk"] = tier
        rec["risk_score"] = score
        rec["risk_reasons"] = reasons

    evaluation = ignore.apply(records, ignore_file, as_of=as_of)
    kept = [
        rec for rec in evaluation.active if risk.meets_min_risk(str(rec.get("risk", "")), threshold)
    ]
    filtered_below = len(evaluation.active) - len(kept)
    if sort_by == "risk":
        kept.sort(key=risk.sort_key)

    rests_on = [line.strip() for line in data["rests_on"]]
    if ignore_file is not None and evaluation.suppressed:
        rests_on.append(
            f"suppressed: {_count(len(evaluation.suppressed), 'finding', 'findings')} by "
            f"{ignore_file.source} (use --show-suppressed to list, --no-ignore to disable)"
        )
    if ignore_file is not None and evaluation.expired_rules:
        day_note = f" before {as_of.isoformat()}" if as_of is not None else ""
        rests_on.append(
            f"expired suppressions: {_count(len(evaluation.expired_rules), 'rule', 'rules')} in "
            f"{ignore_file.source} expired{day_note} and were not applied"
        )
    if filtered_below:
        rests_on.append(
            f"risk filter: showing {threshold} and above "
            f"({_count(filtered_below, 'lower-risk finding', 'lower-risk findings')} omitted)"
        )

    dead_count = sum(1 for rec in kept if rec["group"] == "dead")
    broken_count = sum(1 for rec in kept if rec["group"] == "broken")
    not_known_count = sum(1 for rec in kept if rec["group"] == "not-known")
    config_count = sum(1 for rec in kept if rec["group"] == "config-in-secrets")
    scope_label = (
        f"repository {_show(repository)}"
        if repository
        else _count(len(repositories) or 1, "repository", "repositories")
    )
    summary_text = (
        _format_summary(
            scope_label,
            len(data["in_use"]),
            dead_count,
            broken_count,
            not_known_count,
            suppressed=len(evaluation.suppressed),
            filtered_below=filtered_below,
            min_risk=threshold,
        )
        if (evaluation.suppressed or filtered_below)
        else data["summary"]
    )

    copies_clean = [
        {
            "credential": _show(cred["node"].removeprefix("credential:")),
            "node": _show(cred["node"]),
            "items": [
                {
                    "node": _show(item["node"]),
                    "state": item["state"],
                    "where": [_show(w) for w in item["where"]],
                }
                for item in cred["items"]
            ],
        }
        for cred in data["copies"]
    ]
    by_risk_counts = {
        tier: sum(1 for rec in kept if rec.get("risk") == tier) for tier in risk.TIERS
    }
    return {
        MARKER_KEY: "audit",
        "schema": "1.0",
        "graph_schema": str(document.get("schema", "")),
        "tool": {"name": "keylineage", "version": __version__},
        "scope": repository or "all",
        "repositories": sorted(repositories) if repositories else ["."],
        "summary": summary_text,
        "rests_on": rests_on,
        "probes": [
            {
                "kind": _show(probe.get("kind", "")),
                "of": _show(probe.get("of", "")),
                "as": _show(probe.get("as", "")) if probe.get("as") else "",
                "finished_at": _show(probe.get("finished_at", "")),
                "complete": probe.get("complete") is True,
            }
            for probe in document.get("probes", [])
        ],
        "counts": {
            "in_use": len(data["in_use"]),
            "dead": dead_count,
            "broken": broken_count,
            "not_known": not_known_count,
            "config_in_secrets": config_count,
            "copies": len(copies_clean),
            "suppressed": len(evaluation.suppressed),
            "filtered_below_min_risk": filtered_below,
            "by_risk": by_risk_counts,
        },
        "suppressions": {
            "source": ignore_file.source if ignore_file is not None else "",
            "suppressed": len(evaluation.suppressed),
            "expired": [
                {
                    "rule_index": rule.index,
                    "kind": rule.kind,
                    "node": rule.node,
                    "expires": rule.expires,
                    "reason": rule.reason,
                }
                for rule in evaluation.expired_rules
            ],
            "filtered_below_min_risk": filtered_below,
        },
        "findings": kept,
        "suppressed": evaluation.suppressed,
        "in_use": data["in_use_records"],
        "copies": copies_clean,
    }


def _copies(
    index: _Index,
    gaps: list[dict[str, Any]],
    in_use: list[dict[str, str]],
    only_dead: list[dict[str, str]],
    repository: str,
    elsewhere: set[str],
) -> list[dict[str, Any]]:
    """Each credential held in more than one entry: its copies, and of each whether it is in use, dead, or seen by no probe.

    A rotation replaces every copy, so the copies are listed together even when only one is in use.
    With `repository`, only the credentials one of whose copies that repository uses.
    """
    used = {item["node"] for item in in_use}
    dead = {
        str(gap.get("node", "")) for gap in gaps if gap.get("kind") in {kind[0] for kind in DEAD}
    } | {item["node"] for item in only_dead}
    found: list[dict[str, Any]] = []
    for credential_id in sorted(
        node_id for node_id, node in index.nodes.items() if node.get("kind") == "credential"
    ):
        edges = sorted(index.into.get(credential_id, []), key=lambda edge: str(edge.get("src", "")))
        if repository and not any(edge.get("src") in used for edge in edges):
            continue
        items = []
        for edge in edges:
            entry = str(edge.get("src", ""))
            readers = {str(e.get("reader", "")) for e in edge.get("evidence", [])}
            how = " and ".join(
                word
                for word, yes in (
                    ("stated", "copies.statement" in readers),
                    ("tagged", any(r.startswith("probe.") for r in readers)),
                )
                if yes
            )
            # A field (`#key`) is of a secret a probe lists by its name alone: listed when that secret is.
            held_in = [
                out
                for held in dict.fromkeys((entry, entry.split("#", 1)[0]))
                for out in index.out.get(held, [])
                if out.get("kind") in ("in-store", "in-scope", "in-mount")
            ]
            listed = any(
                str(e.get("reader", "")).startswith("probe.")
                for out in held_in
                for e in out.get("evidence", [])
            )
            # Where the copy is: the store, scope or mount a probe listed it in, which a copy's own id may not say (an AWS region).
            where = sorted({str(out.get("dst", "")) for out in held_in})
            # A copy written as a field (`#key`), an ARN, or another case is in use when the secret it names is
            # (the second audit of 2026-11-29, L1): else `clean` could remove its sibling.
            named = {
                entry,
                entry.split("#", 1)[0],
                *(
                    str(e.get("dst", ""))
                    for e in index.out.get(entry, [])
                    if e.get("kind") == "in-secret"
                ),
            }
            state = (
                "in use" if named & used else "in use elsewhere" if named & elsewhere
                else "dead candidate" if entry in dead else "listed, not referenced" if listed else "seen by no probe"
            )  # fmt: skip
            place = f"   in {', '.join(map(_show, where))}" if where else ""
            items.append(
                {
                    "node": entry,
                    "state": state,
                    "where": where,
                    "line": f"    {_show(entry)}   {state}   {how}{place}",
                }
            )
        label = _show(credential_id.removeprefix("credential:"))
        tally = {
            state: sum(1 for item in items if item["state"] == state)
            for state in (
                "in use",
                "in use elsewhere",
                "dead candidate",
                "listed, not referenced",
                "seen by no probe",
            )
        }
        counts = ", ".join(
            _count(n, state, "dead candidates") if state == "dead candidate" else f"{n} {state}"
            for state, n in tally.items()
            if n
        )
        found.append(
            {
                "node": credential_id,
                "line": f"  {label}: {_count(len(items), 'copy', 'copies')} ({counts})",
                "items": items,
            }
        )
    return found


def _format_places(places: object) -> str:
    if not isinstance(places, list) or not places:
        return ""
    shown = [
        f"{_show(p['file'])}:{p['line']}" if p.get("line") else _show(p["file"])
        for p in places[:MAX_PLACES]
        if isinstance(p, dict) and p.get("file")
    ]
    if len(places) > MAX_PLACES:
        shown.append(f"+{len(places) - MAX_PLACES} more")
    return ", ".join(shown)


def _format_suppressed_section(suppressed: list[dict[str, object]]) -> list[str]:
    if not suppressed:
        return []
    lines = ["", f"Suppressed ({len(suppressed)})"]
    for item in suppressed:
        sup = item.get("suppression")
        reason = _show(sup.get("reason", "")) if isinstance(sup, dict) else ""
        expires = (
            _show(sup.get("expires", "")) if isinstance(sup, dict) and sup.get("expires") else ""
        )
        suffix = f" (expires {expires})" if expires else ""
        name = f"   as {_show(item['name'])}" if item.get("name") else ""
        lines.append(
            f"  {_show(item.get('kind', ''))}   {_show(item.get('node', ''))}{name}   reason: {reason}{suffix}"
        )
    return lines


def _format_by_risk(
    report: dict[str, Any],
    data: dict[str, Any],
    *,
    show_suppressed: bool = False,
) -> str:
    """Render an audit report grouped by risk tier (`Critical` → `Info`), highest risk first."""
    lines = [report["summary"], *(f"  {line}" for line in report["rests_on"])]
    by_tier: dict[str, list[dict[str, object]]] = {tier: [] for tier in risk.TIERS}
    for rec in report["findings"]:
        if rec.get("group") == "config-in-secrets":
            continue
        by_tier.setdefault(str(rec.get("risk", "info")), []).append(rec)
    for tier in risk.TIERS:
        items = by_tier[tier]
        if not items:
            continue
        lines += ["", f"{risk.TIER_TITLES[tier]} ({len(items)})"]
        for rec in items:
            parts = [
                f"  [{tier} {rec.get('risk_score', 0)}] {_show(rec.get('kind', ''))}",
                _show(rec.get("node", "")),
            ]
            if rec.get("name"):
                parts.append(f"as {_show(rec['name'])}")
            places = _format_places(rec.get("places"))
            if places:
                parts.append(places)
            lines.append("   ".join(parts))
            reasons = rec["risk_reasons"]
            assert isinstance(reasons, list)
            lines.append(f"    why: {'; '.join(_show(r) for r in reasons)}")
    if show_suppressed:
        lines += _format_suppressed_section(report["suppressed"])
    if data["in_use"]:
        lines += [
            "",
            f"In use ({len(data['in_use'])}): something that was read references it",
            *(item["line"] for item in data["in_use"]),
        ]
    if data["copies"]:
        lines += [
            "",
            f"Copies of one credential ({len(data['copies'])}): stated, or tagged {TAG} in their store; a rotation replaces every copy",
        ]
        for credential in data["copies"]:
            lines += [credential["line"], *(item["line"] for item in credential["items"])]
    kept_config_nodes = {
        str(rec["node"]) for rec in report["findings"] if rec.get("group") == "config-in-secrets"
    }
    shown_config = [
        item for item in data["config_in_secrets"] if _show(item["node"]) in kept_config_nodes
    ]
    if shown_config:
        lines += [
            "",
            f"Config in secrets ({len(shown_config)}): stored in secret stores, looks like non-secret configuration; consider moving to plain config or Actions vars.*",
            *(item["line"] for item in shown_config),
        ]
    return "\n".join(lines) + "\n"


def _render_audit_document(
    found: dict[str, Any], suppressed: list[dict[str, object]] | None = None
) -> str:
    """Render an audit dictionary in the standard group layout."""
    lines = [found["summary"], *found["rests_on"]]
    for group in found["groups"]:
        lines += ["", f"{group['title']} ({group['total']})"]
        for section in group["sections"]:
            lines.append(section["line"])
            for rank in section.get("ranks", []):
                lines += [rank["line"], *(item["line"] for item in rank["items"])]
            if not section.get("ranks"):
                lines += [item["line"] for item in section["items"]]
    if suppressed:
        lines += _format_suppressed_section(suppressed)
    if found["in_use"]:
        lines += [
            "",
            f"In use ({len(found['in_use'])}): something that was read references it",
            *(item["line"] for item in found["in_use"]),
        ]
    if found["copies"]:
        lines += [
            "",
            f"Copies of one credential ({len(found['copies'])}): stated, or tagged {TAG} in their store; a rotation replaces every copy",
        ]
        for credential in found["copies"]:
            lines += [credential["line"], *(item["line"] for item in credential["items"])]
    if found["config_in_secrets"]:
        lines += [
            "",
            f"Config in secrets ({len(found['config_in_secrets'])}): stored in secret stores, looks like non-secret configuration; consider moving to plain config or Actions vars.*",
            *(item["line"] for item in found["config_in_secrets"]),
        ]
    return "\n".join(lines) + "\n"


def audit(
    document: dict[str, Any],
    repository: str = "",
    include_non_secrets: bool = False,
    *,
    ignore_file: ignore.IgnoreFile | None = None,
    as_of: date | None = None,
    by_risk: bool = False,
    min_risk: str = "",
    show_suppressed: bool = False,
) -> str:
    """The audit as text. With `repository`, only what is about that one repository.

    Args:
        document: A graph document, as `scan` writes it.
        repository: Only what is about this repository, as the graph names it; empty for all.
        include_non_secrets: Whether non-secret configuration in secret stores is listed in the usual groups.
        ignore_file: Optional loaded `.keylineage-ignore.toml` suppression file.
        as_of: Optional reference date for evaluating suppression `expires` dates.
        by_risk: When True, group and sort findings by risk tier (`Critical` to `Info`).
        min_risk: Optional minimum risk tier (`critical`, `high`, `medium`, `low`, `info`).
        show_suppressed: When True, append a `Suppressed` section listing suppressed findings.

    Returns:
        The audit as text, as `keylineage audit` prints it.
    """
    threshold = risk.validate_tier(min_risk)
    if ignore_file is None and not by_risk and not threshold and not show_suppressed:
        return _render_audit_document(findings(document, repository, include_non_secrets))

    data = _analyze(document, repository, include_non_secrets)
    report = structured(
        document,
        repository,
        include_non_secrets,
        ignore_file=ignore_file,
        as_of=as_of,
        min_risk=threshold,
        sort_by="risk" if by_risk else "group",
    )
    if by_risk:
        return _format_by_risk(report, data, show_suppressed=show_suppressed)

    kept_keys = {_record_key(rec) for rec in report["findings"]}
    groups = _build_groups(data, kept_keys=kept_keys, repository=repository)
    shown_config = [
        item
        for item in data["config_in_secrets"]
        if ("config-in-secrets", _show(item["node"]), "", repository) in kept_keys
    ]
    return _render_audit_document(
        {
            "summary": report["summary"],
            "rests_on": [f"  {line}" for line in report["rests_on"]],
            "groups": groups,
            "in_use": data["in_use"],
            "copies": data["copies"],
            "config_in_secrets": shown_config,
        },
        suppressed=report["suppressed"] if show_suppressed else None,
    )
