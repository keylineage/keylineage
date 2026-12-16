"""Finding the copies of one credential that nobody stated: which store entries hold one value, told by keyed digests.

A statement of copies (`copies.py`) is written by a person, and a store's tag by whoever made the secret. This is the
assessment before either exists. A key a vendor made is kept in a Vault secret and in a Databricks scope under two
names, and nothing in a file says they are one key: only their values do.

- **Candidates, not every secret.** A read needs leave to read and is recorded by the store, so what is read is what is
  likely: an entry the code sends to the provider named (`--provider`), one whose name, or a name bound to it, says
  the provider, and any entry named (`--entry`). Every entry of a store whose values can be read is a candidate only
  when that is asked for (`--all`). Each candidate says why it is one.
- **Nothing is read unless it is asked for** (`--read-values`), as `copies verify`: without it the candidates and
  their commands are printed, and nothing runs.
- **The far end reads the whole value; this process reads what it says of it.** The store's tool prints the value
  into a pipe, and the program at the other end (`verify.HASHER`) sees all of it, which is what makes the report
  right: a keyed digest of it, a second of it trimmed, and the vendor whose keys have its shape. Entries with one
  digest hold one value. No part of a value is among what it prints, and none reaches this process.
- **A part of a value is shown only on a second word** (`--show-part`): for a key whose vendor puts a public label
  in it (Pinecone's `pcsk_LABEL_...`), that label; for any other of twenty characters or more, its last four. It is
  printed for the person at the terminal, and is in no graph, plan, log or file keylineage writes.
- **A Vault secret is read once, and every field of it compared**: which field holds the key is part of what is
  being found out.
- **Read where the probe asked.** A Vault secret a probe listed is read only when this shell asks the server and
  namespace its probe asked: the same path on another server is another secret.

What is found is printed as the entries of each value, and as a `[copies]` table to keep (`--copies`), which
`copies verify` then checks again whenever it is asked.
"""

from __future__ import annotations

import dataclasses
import re
import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from . import copies, vault_probe, verify
from .model import bounded
from .probe import PROFILE as _DATABRICKS_PROFILE

PROVIDER = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
# What the far end says of one value: its field in a Vault secret read whole, two digests, the vendor whose keys have
# its shape, and, only when a part was asked for, that part.
SAID = re.compile(
    r"(?:(?P<field>[A-Za-z0-9_.-]{1,128}) )?(?P<exact>[0-9a-f]{64}) (?P<trimmed>[0-9a-f]{64})"
    r" (?P<shape>[a-z][a-z0-9-]{0,31}|-)(?: (?P<part>[A-Za-z0-9_-]{1,40}|-))?"
)
SHAPES = {"pinecone": "a Pinecone key by its shape"}
NOT_MADE = "the digest could not be made"


@dataclass(frozen=True)
class Candidate:
    """A store entry worth reading, and why: a Vault secret is one candidate, whichever of its fields the graph names."""

    entry: str
    why: tuple[str, ...]
    # Why it is not read though it could be asked for: its probe asked another Vault server than this shell does.
    elsewhere: str = ""


@dataclass(frozen=True)
class Held:
    """One value as the far end told it: where it is held, its digests, its vendor's shape and, if asked for, a part."""

    entry: str
    exact: str
    trimmed: str
    shape: str = ""
    part: str = ""


Runner = Callable[[verify.Read, bytes, bool], tuple[list[Held], str]]


def _plain(text: str) -> str:
    """A name with only its letters and digits, in lower case: `AZURE_OPENAI` and `azure-openai` are one."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


def candidates(
    document: dict[str, Any], provider: str = "", named: Sequence[str] = (), every: bool = False
) -> list[Candidate]:
    """The store entries worth reading to find the copies of one credential, each with why.

    Args:
        document: A graph document.
        provider: The provider whose key is looked for, as the graph names it; empty for none.
        named: Entries to read whatever the graph says of them.
        every: Whether every entry of a store whose values can be read is a candidate.

    Returns:
        The candidates, by entry.
    """
    if provider and not PROVIDER.fullmatch(provider):
        raise ValueError("--provider is a provider's plain name, as the graph names it (pinecone)")
    for entry in named:
        if not copies.kind_of(entry) or not entry.split(":", 1)[1].strip():
            raise ValueError(
                f"{bounded(entry)!r} is not a store entry as the audit names one (vault:[MOUNT]KEY, databricks:SCOPE/KEY, aws-sm:NAME)"
            )
    if not (provider or named or every):
        raise ValueError(
            "say what to look for: --provider NAME (entries sent to it, or named for it), --entry ID, or --all"
        )
    sent = copies.Sent(document)
    # Each entry with the nodes that are it or a field of it: what is read is the entry, once.
    units: dict[str, set[str]] = {}
    for node in document.get("nodes", []):
        node_id = str(node.get("id", ""))
        if node.get("kind") == copies.kind_of(node_id) != "":
            units.setdefault(node_id.split("#", 1)[0], set()).add(node_id)
    for entry in named:
        units.setdefault(entry.split("#", 1)[0], set())
    wanted, asked = _plain(provider), {entry.split("#", 1)[0] for entry in named}
    found = []
    for entry, nodes in sorted(units.items()):
        why = ["named"] if entry in asked else []
        if entry in asked and not nodes:
            why.append("not in the graph")
        if provider:
            if provider in sent.providers(nodes):
                why.append(f"sent to {provider}")
            if wanted in _plain(entry.split(":", 1)[1]):
                why.append(f"its name says {provider}")
            for name in sorted(sent.names(nodes)):
                if wanted in _plain(name.rsplit(":", 1)[-1]):
                    why.append(f"{bounded(name)} is bound to it")
        if not why and every:
            why.append("every entry was asked for")
        if why:
            elsewhere = (
                vault_probe.elsewhere(document, nodes | {entry})
                if entry.startswith("vault:")
                else ""
            )
            found.append(Candidate(entry, tuple(why), elsewhere))
    return found


def profiles(document: dict[str, Any]) -> dict[str, str]:
    """By Databricks workspace host, the profile its probe asked with, where the graph records one.

    Args:
        document: A graph document.

    Returns:
        Each workspace's host and its profile's plain name.
    """
    return {
        str(attrs["host"]): str(attrs["profile"])
        for node in document.get("nodes", [])
        if node.get("kind") == "databricks-scope"
        and (attrs := node.get("attrs") or {}).get("host")
        and _DATABRICKS_PROFILE.fullmatch(str(attrs.get("profile") or ""))
    }


def how_to_read(candidate: Candidate, options: verify.Options) -> verify.Read | str:
    """The command that prints a candidate's value, or why it is not compared: a Vault secret is read whole.

    Args:
        candidate: The candidate.
        options: The options of the comparison.

    Returns:
        The command that prints the candidate's value, or the reason it is not compared.
    """
    if candidate.elsewhere:
        return candidate.elsewhere
    how = verify.how_to_read(candidate.entry, options)
    if not isinstance(how, str) and how.mode == "vault":
        return dataclasses.replace(how, mode="vault-each")
    return how


def run_each(read: verify.Read, key: bytes, show: bool) -> tuple[list[Held], str]:
    """Each value one candidate holds, as the far end of its pipe told it, or why there is none.

    Args:
        read: The command that prints the candidate's value.
        key: The key the digests are made with.
        show: Whether a part of each value is asked for.

    Returns:
        What is held, one for each value, and the reason there is none, or an empty string.
    """
    printed, code, why = verify.piped(read, key, "shape", *(("part",) if show else ()))
    if why:
        return [], why
    if code != 0:
        return [], verify.HASHER_SAYS.get(code, NOT_MADE)
    held = []
    for line in printed.splitlines():
        told = SAID.fullmatch(line)
        # A field is named for a Vault secret read whole, and for nothing else; a part only when one was asked for.
        if (
            told is None
            or (told["field"] is None) != (read.mode != "vault-each")
            or (told["part"] is None) == show
        ):
            return [], NOT_MADE
        held.append(
            Held(
                read.entry + (f"#{told['field']}" if told["field"] else ""),
                told["exact"],
                told["trimmed"],
                "" if told["shape"] == "-" else told["shape"],
                "" if told["part"] in (None, "-") else told["part"],
            )
        )
    return (held, "") if held else ([], NOT_MADE)


def _of(held: Held) -> str:
    """What is said of a value beside where it is held: its vendor by its shape, and the part shown."""
    shape = SHAPES.get(held.shape, "")
    part = (
        f"{held.part}…" if held.part and held.shape else f"ends …{held.part}" if held.part else ""
    )
    return f" ({', '.join(said for said in (shape, part) if said)})" if shape or part else ""


def stated_copies(document: dict[str, Any]) -> dict[str, str]:
    """By entry, the credential a statement or a store's tag already calls it a copy of.

    Args:
        document: A graph document.

    Returns:
        Each entry stated as a copy, and its credential's label.
    """
    return {
        str(edge.get("src", "")): str(edge.get("dst", "")).removeprefix("credential:")
        for edge in document.get("edges", [])
        if edge.get("kind") == "copy-of"
    }


def _said(stated: Mapping[str, str], entry: str) -> str:
    """The credential an entry is stated as a copy of, itself or as the secret its field is in; empty when it is not."""
    return stated.get(entry) or stated.get(entry.split("#", 1)[0], "")


def _label(known: Sequence[str], taken: set[str], hint: str) -> str:
    """The label a value's entries are stated under: the one some already have, else one not yet used."""
    if known:
        return known[0]
    number = 1
    while f"{hint}-{number}" in taken:
        number += 1
    taken.add(f"{hint}-{number}")
    return f"{hint}-{number}"


def find(
    found: Sequence[Candidate],
    options: verify.Options,
    stated: Mapping[str, str],
    provider: str = "",
    show: bool = False,
    run: Runner = run_each,
    key: bytes | None = None,
    reaches: verify.Reaches = verify.account_reached,
    kept: verify.Kept | None = None,
) -> tuple[str, int]:
    """Which candidates hold one value, as text, and the exit code: 0 all were compared, 3 one could not be.

    Args:
        found: The candidates.
        options: The options of the comparison.
        stated: By entry, the credential a statement or a tag already calls it a copy of.
        provider: The provider looked for: what a credential found is labelled by.
        show: Whether a part of each value is shown.
        run: Reads one candidate: runs its command and takes what the far end says of each value.
        key: The key the digests are made with; one is made when None.
        reaches: Says which AWS account the profile reaches; asked once, and only when a candidate names its account.
        kept: Says why the aws tool may not read a value, its history being kept (`verify.history_kept` when None);
            asked once, and only when a candidate is read with `aws`.

    Returns:
        The report as text, and the exit code: 0 when every candidate was compared, 3 when one could not be.
    """
    key = secrets.token_bytes(32) if key is None else key
    reached: str | None = None
    history: str | None = None
    values: dict[str, list[Held]] = {}
    missing: list[tuple[str, str]] = []
    for candidate in found:
        how = how_to_read(candidate, options)
        # Before the first aws command: an endpoint named (`http.aws_place_refusal`), or the tool's history kept, which
        # would keep each value it reads (`get-secret-value`, `get-parameter --with-decryption`).
        if not isinstance(how, str) and how.command[0] == "aws":
            history = (kept or verify.history_kept)(options) if history is None else history
            how = history or how
        if not isinstance(how, str) and how.account:
            reached = reaches(options) if reached is None else reached
            how = how if reached == how.account else verify._elsewhere(how, reached)
        held, why = ([], how) if isinstance(how, str) else run(how, key, show)
        for one in held:
            values.setdefault(one.exact, []).append(one)
        if not held:
            missing.append((candidate.entry, why))
    shared = sorted(
        (group for group in values.values() if len(group) > 1),
        key=lambda group: (-len(group), group[0].entry),
    )
    alone = sorted(
        (group[0] for group in values.values() if len(group) == 1), key=lambda h: h.entry
    )
    lines: list[str] = []
    taken = set(stated.values())
    table: list[tuple[str, list[str]]] = []
    for group in shared:
        members = sorted(one.entry for one in group)
        labels = sorted({said for entry in members if (said := _said(stated, entry))})
        lines.append(f"One value, held by {len(members)} entries{_of(group[0])}:")
        lines += [
            f"  {entry}" + (f"  (stated: {said})" if (said := _said(stated, entry)) else "")
            for entry in members
        ]
        if len(labels) > 1:
            lines.append(
                f"  stated as copies of {' and of '.join(labels)}: they hold one value, so one of the two is said wrongly"
            )
        elif not all(_said(stated, entry) for entry in members):
            hint = provider or group[0].shape or "credential"
            table.append((_label(labels, taken, hint), members))
        else:
            lines.append(f"  all stated already, as {labels[0]}")
    # Values that are one but for white space at their ends: a newline stored with one copy, most often.
    trimmed: dict[str, list[list[str]]] = {}
    for group in values.values():
        trimmed.setdefault(group[0].trimmed, []).append(sorted(one.entry for one in group))
    for near in sorted(sorted(groups) for groups in trimmed.values() if len(groups) > 1):
        lines.append(
            "One value but for white space at its ends (a newline stored with it, most often, which a consumer then sends):"
        )
        lines += [f"  written one way: {', '.join(members)}" for members in near]
    if alone:
        lines.append(f"Held by one candidate alone ({len(alone)}):")
        lines += [f"  {one.entry}{_of(one)}" for one in alone]
    for entry, why in missing:
        lines.append(f"Not compared: {entry}: {why}")
    if not shared:
        lines.append("No two candidates hold one value.")
    if table:
        lines += [
            "",
            "To state what was found, in a statement of copies (--copies FILE):",
            "",
            "[copies]",
        ]
        for name, members in table:
            lines += [f"{name} = [", *(f'  "{entry}",' for entry in members), "]"]
    return "\n".join(lines) + "\n", 3 if missing else 0


def plan(found: Sequence[Candidate], options: verify.Options) -> str:
    """What `find` would run, as text: each candidate, why it is one, and its command. Nothing is run.

    Args:
        found: The candidates.
        options: The options of the comparison.

    Returns:
        What the comparison would run, as text. Nothing is run.
    """
    lines = []
    for candidate in found:
        how = how_to_read(candidate, options)
        lines.append(
            f"{candidate.entry}  ({'; '.join(candidate.why)})\n    "
            + (
                f"not compared: {how}"
                if isinstance(how, str)
                else " ".join(how.command)
                + f"  | digest ({'every field' if how.mode == 'vault-each' else how.mode})"
                + (
                    f"\n    only where the profile reaches account {how.account}: {' '.join(verify.account_command(options))}"
                    if how.account
                    else ""
                )
            )
        )
    return "\n".join(lines) + ("\n" if lines else "")
