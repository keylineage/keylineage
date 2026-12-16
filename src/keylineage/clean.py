"""Removing what is dead, as a reviewed plan: for each store entry you select, the store's own recoverable delete.

A cleanup is a plan like a rotation (`rotate/plan.py`): every command written out, a hash over
all of it, and nothing run until that hash is approved (`keylineage clean apply PLAN --approve HASH`).
What it may remove is narrow on purpose:

- **Only a dead candidate a probe found**: a store entry the audit lists as stored and referenced
  by nothing read (`no-reference-read`). Anything "not known", in use, or not seen by a probe is
  refused, with the reason.
- **Only where the store can undo it.** Secrets Manager's delete keeps the secret for a recovery
  window (30 days here; `restore-secret` brings it back); Key Vault's delete is a soft delete on a
  vault with it on (`secret recover`); a KV version 2 delete marks the latest version deleted
  (`kv undelete`). Parameter Store, Databricks scopes, a KV version 1 mount and GitHub's secrets
  have no undo, and an entry in one is refused: removing it is a checklist for a person.
- **Never what is still read.** With `--unread-since DATE` (a date, 2026-01-01), an AWS secret
  retrieved on or after that date is refused, since the store says something read it; and an
  entry whose store keeps no date it was read (Key Vault, Vault) is refused, since it cannot be told.
- **Only where the probe looked.** Each command names the store the probe listed the entry in: a
  Secrets Manager secret its profile and region (one name listed in two regions is two secrets,
  and refused), a Key Vault secret its subscription, a Vault secret its server's address and namespace (`-address` and `-agent-address`,
  since `VAULT_AGENT_ADDR` outranks `-address`, and `-namespace`). Nothing is left to the tool's
  defaults or to what the shell says when the plan is run.
- **Your token goes nowhere new.** A `check` runs its reads unapproved, and a graph is a file like
  any other: so a Vault entry is planned only when its probe asked the server and namespace this
  shell asks too, and every name and place taken from the graph must be as its probe writes one.
- **Every entry is checked before anything is deleted**: a read step for each confirms it is still
  there by name, and all of them come before the first delete, so a plan made from an old graph
  stops before it deletes anything. No step prints a value: the read asks for the name alone (for
  Vault, the number of its latest version), and each delete is asked to print nothing.

- **Never a copy of a credential in use elsewhere, unless named for it.** When one entry is a copy of
  a credential (`copies.py`) and another copy is in use, the dead one may be a fallback or a copy in
  another region kept on purpose, and nothing in a graph tells that from one left behind. It is
  refused unless `--remove-copy` names it too; then its delete says so, and the hash covers it.

A binding that names something nothing reads (`bound-not-named`) is a line in a repository, not an
entry in a store. It is listed beside the plan, with its file and line, to remove in a pull request.
So is each copy of a credential the plan removes one of: where each copy is, and whether it is in use.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import replace
from datetime import date
from typing import Any

from . import aws_probe, azure_probe, vault_probe
from .audit import _Index, findings
from .model import bounded
from .rotate.plan import Plan, PlanError, Step

RECIPE = "clean"
RECOVERY_DAYS = 30
ACCOUNT = re.compile(r"[0-9]{12}")
COPY_IN_USE = "another copy is in use; removed as --remove-copy asks"
DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
# A moment as the AWS probe writes one (aws_probe.py): compared as text, which orders it, only in this form.
MOMENT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
NO_UNDO = {
    "aws-ssm": "Parameter Store has no recoverable delete",
    "databricks": "a Databricks scope has no recoverable delete",
    "github-actions-secret": "GitHub keeps no deleted secret",
    "gcp-secretmanager": "Secret Manager deletes a secret and its versions irreversibly",
}


UNREAD_FILES = "files that may reference it were not read in full"


def _is_day(text: str) -> bool:
    """Whether text is a calendar date written YYYY-MM-DD: the one form that orders as text against the probe's moments."""
    if not DAY.fullmatch(text):
        return False
    try:
        date.fromisoformat(text)
    except ValueError:  # 2026-02-30
        return False
    return True


def _held_in(index: _Index, node_id: str, kind: str) -> list[dict[str, Any]]:
    """The attributes of each store a probe listed an entry in (`in-store`, `in-mount`), as it found them."""
    stores = {str(e.get("dst", "")) for e in index.out.get(node_id, []) if e.get("kind") == kind}
    return [index.nodes.get(store, {}).get("attrs") or {} for store in sorted(stores)]


def _namespace(namespace: str | None) -> str:
    return (
        "a namespace that is not plain"
        if namespace is None
        else f"namespace {namespace}"
        if namespace
        else "the root namespace"
    )


def _plain(node: dict[str, Any], **found: tuple[str, re.Pattern[str]]) -> None:
    """Refuse an entry when a name or place taken from its graph is not as its probe writes one: it goes on a command line."""
    for what, (value, pattern) in found.items():
        if not pattern.fullmatch(value) or value.startswith("-"):
            raise PlanError(
                f"{bounded(node['id'])}: its {what.replace('_', ' ')} {bounded(value)!r} is not as a probe writes one; scan and probe again"
            )


def _steps(
    index: _Index, node: dict[str, Any], number: int, environ: Mapping[str, str] | None
) -> list[Step]:
    """The check and the recoverable delete for one entry. A PlanError when its store has no undo."""
    kind, attrs = node.get("kind", ""), node.get("attrs") or {}
    step = f"e{number}"
    if kind in NO_UNDO:
        raise PlanError(f"{bounded(node['id'])}: {NO_UNDO[kind]}; remove it by hand if it is to go")
    if kind == "aws-secretsmanager":
        name = str(attrs.get("secret_id", ""))
        _plain(node, name=(name, aws_probe.SECRET_NAME))
        stores = _held_in(index, node["id"], "in-store")
        if len(stores) != 1:
            said = (
                "listed in more than one region, so it is more than one secret"
                if stores
                else "listed by no probe that says its account and region"
            )
            raise PlanError(f"{bounded(node['id'])}: {said}; remove it by hand if it is to go")
        profile, region, account = (
            str(stores[0].get(field, "")) for field in ("profile", "region", "account")
        )
        if not region or "profile" not in stores[0]:
            raise PlanError(
                f"{bounded(node['id'])}: its probe did not record the profile and region it asked; probe again"
            )
        if not profile:
            # A probe run with no profile used the shell's own credentials, which a removal cannot name again.
            raise PlanError(
                f"{bounded(node['id'])}: its probe ran with no profile (the shell's own credentials), so the removal "
                "has none to run under; probe again with --profile"
            )
        _plain(
            node,
            profile=(profile, aws_probe.PROFILE),
            region=(region, aws_probe.REGION),
            account=(account, ACCOUNT),
        )
        where: tuple[str, ...] = ("--profile", profile, "--region", region)
        return [
            # The profile may reach another account by now: the same name there is another secret.
            Step(f"{step}-account", f"Check that profile {profile} still reaches account {account}", "read",
                 (("aws", *where, "sts", "get-caller-identity", "--query", "Account", "--output", "text"),), expect=account),
            Step(f"{step}-there", f"Check that {name} is still there in {region}", "read", (("aws", *where, "secretsmanager", "describe-secret", "--secret-id", name, "--query", "Name", "--output", "text"),), expect=name),
            Step(f"{step}-delete", f"Delete {name} in {region}, recoverable for {RECOVERY_DAYS} days with restore-secret", "delete",
                 (("aws", *where, "secretsmanager", "delete-secret", "--secret-id", name, "--recovery-window-in-days", str(RECOVERY_DAYS), "--query", "Name", "--output", "text"),)),
        ]  # fmt: skip
    if kind == "azure-keyvault" and attrs.get("object_type", "secret") == "secret":
        vault, name = str(attrs.get("vault", "")), str(attrs.get("name", ""))
        _plain(
            node, vault=(vault, azure_probe.VAULT), name=(name, azure_probe.SECRET)
        )  # the name goes into a query, too
        stores = _held_in(index, node["id"], "in-store")
        # Never `az`'s default subscription: the one the probe listed the vault in, or no plan (the second audit, contracts).
        if len(stores) != 1:
            said = (
                "listed in more than one vault listing, so which subscription it is in is not one"
                if stores
                else "listed by no probe that says its subscription"
            )
            raise PlanError(f"{bounded(node['id'])}: {said}; remove it by hand if it is to go")
        subscription = str(stores[0].get("subscription", ""))
        if not subscription:
            raise PlanError(
                f"{bounded(node['id'])}: its probe did not record the subscription it asked; probe again"
            )
        _plain(node, subscription=(subscription, azure_probe.SUBSCRIPTION))
        where = ("--subscription", subscription)
        return [
            Step(f"{step}-there", f"Check that {vault}/{name} is still there", "read", (("az", "keyvault", "secret", "list", *where, "--vault-name", vault, "--query", f"[?name=='{name}'].name | [0]", "--output", "tsv"),), expect=name),
            Step(f"{step}-delete", f"Delete {vault}/{name}: a soft delete, undone with secret recover while the vault keeps it", "delete",
                 (("az", "keyvault", "secret", "delete", *where, "--vault-name", vault, "--name", name, "--output", "none"),)),
        ]  # fmt: skip
    mounts = _held_in(index, node["id"], "in-mount") if kind == "vault" else []
    if (
        kind == "vault"
        and attrs.get("form") == "mount-key"
        and [str(m.get("kv_version", "")) for m in mounts] == ["2"]
    ):
        mount, key = str(attrs.get("mount", "")), str(attrs.get("key", ""))
        address, namespace = str(mounts[0].get("address", "")), str(mounts[0].get("namespace", ""))
        if not address or not namespace:
            raise PlanError(
                f"{bounded(node['id'])}: its probe did not record the server and namespace it asked; probe again"
            )
        namespace = namespace.removesuffix("/")  # as Vault writes one, the root one "/"
        _plain(
            node,
            mount=(mount, vault_probe.MOUNT),
            key=(key, vault_probe.SECRET_PATH),
            address=(address, vault_probe.ADDRESS),
        )
        if namespace:
            _plain(node, namespace=(namespace, vault_probe.NAMESPACE))
        here, here_namespace = vault_probe.asked(environ)
        if (address, namespace) != (here, here_namespace):
            # The token goes wherever a command says. Only where this shell already sends it, and the probe asked.
            shell = f"{here or 'an address that is not plain'} in {_namespace(here_namespace)}"
            raise PlanError(
                f"{bounded(node['id'])}: its probe asked {address} in {_namespace(namespace)}, and this shell asks {shell}; "
                "point VAULT_ADDR (or VAULT_AGENT_ADDR) and VAULT_NAMESPACE at the server probed, then plan again"
            )
        where = (f"-address={address}", f"-agent-address={address}", f"-namespace={namespace}")
        # `vault read -field` prints the one number: `kv metadata get` has no -field, and its whole answer holds the
        # custom metadata, free text the probe does not keep. `--` ends the flags, so no key is taken for one.
        return [
            Step(f"{step}-there", f"Check that {mount}/{key} is still there at {address} in {_namespace(namespace)}", "read",
                 (("vault", "read", *where, "-field=current_version", "--", f"{mount}/metadata/{key}"),), matches=r"[0-9]+"),
            Step(f"{step}-delete", f"Mark the latest version of {mount}/{key} deleted, undone with kv undelete", "delete", (("vault", "kv", "delete", *where, f"-mount={mount}", "--", key),)),
        ]  # fmt: skip
    raise PlanError(
        f"{bounded(node['id'])}: its store, or its kind of entry, has no recoverable delete keylineage knows"
    )


def _mine(item: str, entry: str) -> bool:
    """Whether a copy is the entry itself, or a field of it (`#key`), which goes when the entry does."""
    return item == entry or item.startswith(entry + "#")


def _copies_of(document: dict[str, Any], entries: Iterable[str]) -> list[dict[str, Any]]:
    """Each credential one of the entries is a copy of, as the audit lists it: every copy, where it is, and its state."""
    chosen = list(entries)
    return [
        credential
        for credential in findings(document)["copies"]
        if any(_mine(item["node"], entry) for item in credential["items"] for entry in chosen)
    ]


def _copy(item: dict[str, Any]) -> str:
    """One copy: its id, its state, and the store, scope or mount a probe listed it in (a copy no probe listed is "seen by no probe")."""
    return f"{bounded(item['node'])} ({item['state']}{', in ' + ', '.join(map(bounded, item['where'])) if item['where'] else ''})"


def copies(document: dict[str, Any], entries: list[str]) -> list[str]:
    """Lines to print beside a plan: each credential it removes a copy of, with every copy, where it is, and whether it goes.

    Args:
        document: A graph document.
        entries: The store entries the plan removes.

    Returns:
        One line for each credential a removed entry is a copy of, with every copy and whether it goes.
    """
    lines = []
    for credential in _copies_of(document, entries):
        lines.append(f"{bounded(credential['node'].removeprefix('credential:'))}:")
        for item in credential["items"]:
            going = any(_mine(item["node"], entry) for entry in entries)
            lines.append(f"  {_copy(item)}{'   removed by this plan' if going else ''}")
    return lines


def _in_use_elsewhere(document: dict[str, Any], entry: str, remove_copies: set[str]) -> bool:
    """Whether the entry is a copy of a credential another copy of which is in use. A PlanError when it is and is not named for it."""
    found = False
    for credential in _copies_of(document, [entry]):
        used = [
            item
            for item in credential["items"]
            if item["state"] == "in use" and not _mine(item["node"], entry)
        ]
        if used and entry not in remove_copies:
            raise PlanError(
                f"{bounded(entry)}: a copy of {bounded(credential['node'].removeprefix('credential:'))}, of which another copy is in use: "
                f"{'; '.join(map(_copy, used))}. A copy nothing reads may be kept on purpose (a fallback, another region); "
                "to remove it all the same, name it with --remove-copy as well as --entry"
            )
        found = found or bool(used)
    return found


def plan(
    document: dict[str, Any],
    entries: list[str],
    unread_since: str = "",
    environ: Mapping[str, str] | None = None,
    remove_copies: Iterable[str] = (),
    accept_unread: Iterable[str] = (),
) -> tuple[Plan, list[str]]:
    """The plan that removes the selected entries, and the bindings to remove by hand. A PlanError for any entry refused.

    `environ` is the shell a Vault entry's place is compared with: by default this one. `remove_copies`
    names the entries to remove although another copy of their credential is in use. `accept_unread`
    names the entries to remove although files that may reference them could not be read in full.

    Args:
        document: A graph document.
        entries: The store entries to remove, as the graph names them.
        unread_since: A date (YYYY-MM-DD): an AWS secret read on or after it is refused; empty for no check.
        environ: The environment a Vault entry's place is compared with; this process's by default.
        remove_copies: Entries to remove although another copy of their credential is in use.
        accept_unread: Entries to remove although files that may reference them could not be read in full.

    Returns:
        The plan that removes the entries, and the bindings to remove by hand.
    """
    if document.get("projected"):
        raise PlanError(
            "this graph is a projection (naming plan --end-state) and names twins that may not exist yet; clean plan requires a graph from `keylineage scan`"
        )
    if not entries:
        raise PlanError(
            "name each entry to remove with --entry: a cleanup removes only what was chosen"
        )
    if unread_since and not _is_day(unread_since):
        raise PlanError(
            f"--unread-since takes a date written 2026-01-01, not {bounded(unread_since)!r}"
        )
    deliberate = list(dict.fromkeys(remove_copies))
    for entry in deliberate:
        if entry not in entries:
            raise PlanError(
                f"--remove-copy names {bounded(entry)!r}, which no --entry names: it only lets an entry chosen be removed"
            )
    accepted_unread = list(dict.fromkeys(accept_unread))
    for entry in accepted_unread:
        if entry not in entries:
            raise PlanError(
                f"--accept-unread names {bounded(entry)!r}, which no --entry names: it only lets an entry chosen be removed"
            )
    index = _Index(document)
    dead: dict[str, list[dict[str, Any]]] = {}
    unread_blocked: dict[str, list[dict[str, Any]]] = {}
    dead_code_refs: dict[str, list[str]] = {}
    for gap in document.get("gaps", []):
        gkind = gap.get("kind")
        gnode = str(gap.get("node", ""))
        if gkind == "no-reference-read":
            dead.setdefault(gnode, []).append(gap)
        elif gkind == "file-not-read" and gap.get("was") == "no-reference-read":
            unread_blocked.setdefault(gnode, []).append(gap)
        elif gkind in ("read-not-used", "workflow-env-unused"):
            place = bounded(
                str(gap.get("detail") or f"{gap.get('file', '')}:{gap.get('line', '')}")
            )
            dead_code_refs.setdefault(gnode, []).append(place)
            for edge in index.out.get(gnode, []):
                if edge.get("kind") == "bound-to":
                    dead_code_refs.setdefault(str(edge.get("dst", "")), []).append(place)
    checks: list[Step] = []
    deletes: list[Step] = []
    for number, entry in enumerate(dict.fromkeys(entries), 1):
        node = index.nodes.get(entry)
        if node is None:
            raise PlanError(f"{bounded(entry)!r} is not a node of this graph")
        if refs := dead_code_refs.get(entry):
            raise PlanError(
                f"{bounded(entry)}: still referenced by dead code or an unused workflow binding ({'; '.join(sorted(set(refs)))}); "
                "remove that code or binding first and re-scan before deleting the store entry"
            )
        blocked = unread_blocked.get(entry)
        if blocked and entry not in accepted_unread:
            files = sorted({str(f) for g in blocked for f in (g.get("files") or [])})
            named = ", ".join(bounded(f) for f in files) or "unread files"
            raise PlanError(
                f"{bounded(entry)}: not called dead because {named} could not be read in full; "
                "fix or render those files and re-scan, or name it with --accept-unread as well as --entry to remove it anyway"
            )
        gaps = blocked if blocked else dead.get(entry)
        if not gaps:
            raise PlanError(
                f"{bounded(entry)}: not a dead candidate a probe found; only an entry stored and referenced by nothing read can be removed"
            )
        for gap in gaps:
            retrieved = str(gap.get("retrieved", ""))
            if unread_since and not retrieved:
                raise PlanError(
                    f"{bounded(entry)}: has no last-retrieved date, so --unread-since cannot be checked"
                )
            if unread_since and retrieved != "never" and not MOMENT.fullmatch(retrieved):
                raise PlanError(
                    f"{bounded(entry)}: retrieved {bounded(retrieved)}, which is not a moment keylineage can compare with --unread-since"
                )
            if unread_since and MOMENT.fullmatch(retrieved) and retrieved >= unread_since:
                raise PlanError(
                    f"{bounded(entry)}: retrieved {bounded(retrieved)}, on or after {bounded(unread_since)}: something still reads it"
                )
        elsewhere = _in_use_elsewhere(document, entry, set(deliberate))
        *reads, delete = _steps(index, node, number, environ)
        if elsewhere:  # the copies themselves are listed beside the plan
            delete = replace(delete, says=f"{delete.says}; {COPY_IN_USE}")
        if blocked:
            delete = replace(delete, says=f"{delete.says}; {UNREAD_FILES}")
        checks.extend(reads)
        deletes.append(delete)
    bindings = [
        f"{bounded(str(g.get('name', '')))} bound to {bounded(str(g.get('node', '')))} in {bounded(str(g.get('repository', '')))}: {bounded(str(g.get('detail', '')))}"
        for g in document.get("gaps", [])
        if g.get("kind") in ("bound-not-named", "workflow-env-unused")
    ]
    inputs = (
        ("entries", ", ".join(dict.fromkeys(entries))),
        ("unread_since", unread_since),
        ("remove_copies", ", ".join(deliberate)),
        ("accept_unread", ", ".join(accepted_unread)),
    )
    # Every check before the first delete: `check` runs reads only up to a change, and `apply` stops at the first that fails.
    return Plan(
        RECIPE, "remove", tuple((k, v) for k, v in inputs if v), (*checks, *deletes)
    ), bindings
