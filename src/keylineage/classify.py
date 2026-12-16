"""Opt-in zero-custody remote value shape classification.

When a remote secret store holds non-secret configuration under an ambiguous name, static file and
name analysis alone cannot tell whether the entry holds a credential or plain configuration. This
module reuses the zero-custody pipe in `verify.py` (`verify.piped` and `verify.HASHER` in
`classify` mode): each store's own CLI prints the value straight into an OS pipe to the isolated
classifier program, which prints only a closed-vocabulary shape label (`config:<shape>`,
`credential:<vendor>`, or `unknown:-`) and nothing of the value itself.

- **Nothing is read unless asked (`--read-values`).** Without it, `plan()` prints each candidate,
  why it was selected, and the exact command that would run, and executes nothing.
- **No entropy heuristics.** Values are classified solely by explicit configuration shapes
  (`model.CONFIG_SHAPES`) and known vendor credential formats (`model.CREDENTIAL_SHAPES`). Unmatched
  values classify as `unknown` and are never demoted to `non_secret`.
- **No plaintext custody.** Neither raw values, prefixes, lengths, nor digests return to this
  process in `classify` mode. Every line printed by the far end is validated against a closed
  allowlist regex before it is accepted.
"""

from __future__ import annotations

import dataclasses
import re
import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from . import copies, copyfind, link, vault_probe, verify
from .model import CONFIG_SHAPES, CREDENTIAL_SHAPES, bounded, says_key
from .providers import vendor_key

NOT_CLASSIFIED = "the value could not be classified"
READABLE_KINDS = frozenset(
    {
        "vault",
        "aws-secretsmanager",
        "aws-ssm",
        "azure-keyvault",
        "gcp-secretmanager",
        "databricks",
    }
)
_FIELD_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_DATABRICKS_HOST = re.compile(r"databricks:\[([^\]]+)\]")
CLASS_LABEL = re.compile(
    r"(?:config:(?:"
    + "|".join(sorted(CONFIG_SHAPES))
    + r")|credential:(?:"
    + "|".join(sorted(CREDENTIAL_SHAPES))
    + r")|unknown:-)"
)
CLASSIFIED_LINE = re.compile(
    rf"(?:(?P<kind>value)|(?P<kind_f>field) (?P<field>[A-Za-z0-9_.-]{{1,128}}|-)) (?P<label>{CLASS_LABEL.pattern})"
)
CLASSIFY_SAYS = {
    **verify.HASHER_SAYS,
    4: "a Vault secret of several fields: name the field (vault:[MOUNT]KEY#FIELD)",
    7: "a binary secret (SecretBinary): not classified",
    8: "the latest version is deleted or destroyed: not classified",
}


@dataclass(frozen=True)
class Candidate:
    """One remote store entry selected for shape classification, and why.

    Attributes:
        entry: Base store entry id without `#FIELD`.
        why: Reasons this entry was selected.
        fields: Specific field names requested via `--entry ID#FIELD`; empty for whole entry.
        elsewhere: Reason it cannot be read from this shell (such as a Vault server mismatch).
    """

    entry: str
    why: tuple[str, ...]
    fields: tuple[str, ...] = ()
    elsewhere: str = ""


@dataclass(frozen=True)
class Classified:
    """The closed-vocabulary classification returned by the isolated far end for one store read.

    Attributes:
        entry: Base store entry id, or `entry#field` for a single-field Vault read.
        shape: Normalized `value_shape` label in `model.VALUE_SHAPE_LABELS`.
        fields: For multi-key secrets, sorted `(field_name_or_dash, normalized_shape)` pairs.
    """

    entry: str
    shape: str
    fields: tuple[tuple[str, str], ...] = ()


Runner = Callable[[verify.Read, bytes], tuple[Classified | None, str]]


def _normalize_label(raw: str) -> str:
    return "unknown" if raw == "unknown:-" else raw


def _summarize_bundle(fields: Sequence[tuple[str, str]]) -> str:
    """Summarize a multi-key secret's fields into one parent `value_shape` without risking false demotion."""
    creds = {s.removeprefix("credential:") for _, s in fields if s.startswith("credential:")}
    if creds:
        return f"credential:{next(iter(creds))}" if len(creds) == 1 else "credential:mixed"
    configs = {s.removeprefix("config:") for _, s in fields if s.startswith("config:")}
    unsafe_field = any(
        name == "-" or s == "unknown" or says_key(name) or bool(vendor_key(name))
        for name, s in fields
    )
    if configs and not unsafe_field:
        return f"config:{next(iter(configs))}" if len(configs) == 1 else "config:mixed"
    if configs:
        return "mixed"
    return "unknown"


def _structurally_readable(base: str) -> bool:
    """Whether `base` has a structurally valid readable store address (independent of profile flags)."""
    host_match = _DATABRICKS_HOST.match(base)
    options = (
        verify.Options(databricks_profiles={host_match.group(1): "p"})
        if host_match
        else verify.Options()
    )
    return isinstance(verify.how_to_read(base, options), verify.Read)


def _node_is_ambiguous(node: dict[str, Any], sinks: set[str]) -> bool:
    """Whether a store node has an ambiguous name (not non-secret, not sink, not says_key/vendor_key)."""
    nid = str(node.get("id", ""))
    raw_attrs = node.get("attrs")
    na: dict[str, object] = raw_attrs if isinstance(raw_attrs, dict) else {}
    if na.get("non_secret") == "yes" or nid in sinks:
        return False
    kind = str(node.get("kind", ""))
    if kind == "azure-keyvault" and na.get("object_type", "secret") != "secret":
        return False
    own = link._store_own_name(kind, na, nid)
    if not own:
        own = (
            nid.split("#", 1)[1]
            if "#" in nid
            else nid.split(":", 1)[1].rsplit("/", 1)[-1]
            if ":" in nid
            else ""
        )
    return bool(own) and not says_key(own) and not vendor_key(own)


def candidates(
    document: dict[str, Any], named: Sequence[str] = (), every: bool = False
) -> list[Candidate]:
    """Select remote store entries to classify, grouped by base entry so multi-key secrets are read once.

    By default (when neither `named` nor `every` is given), selects structurally readable remote
    store entries with ambiguous names (not already `non_secret`, not in a credential sink, and not
    matching `says_key` or `vendor_key`).

    Args:
        document: A graph document.
        named: Specific store entries (optionally with `#FIELD`) requested via `--entry`.
        every: Whether to include every store entry in the graph (`--all`).

    Returns:
        Sorted list of `Candidate` records to plan or classify.
    """
    requested_whole: set[str] = set()
    requested_fields: dict[str, set[str]] = {}
    for raw in named:
        base, sep, field = raw.partition("#")
        if not copies.kind_of(base) or not base.split(":", 1)[1].strip():
            raise ValueError(
                f"{bounded(raw)!r} is not a store entry as the audit names one "
                "(vault:[MOUNT]KEY, databricks:SCOPE/KEY, aws-sm:NAME, aws-ssm:NAME, azure-kv:VAULT/NAME, gcp-sm:PROJECT/NAME)"
            )
        if sep and not _FIELD_NAME.fullmatch(field):
            raise ValueError(
                f"{bounded(raw)!r} does not name a plain field after #: letters, digits, '.', '_' and '-'"
            )
        if sep:
            requested_fields.setdefault(base, set()).add(field)
        else:
            requested_whole.add(base)

    sinks = link.credential_sinks(document)
    parents = {
        str(edge.get("dst", ""))
        for edge in document.get("edges", [])
        if isinstance(edge, dict) and edge.get("kind") == "in-secret"
    }
    units: dict[str, list[dict[str, Any]]] = {}
    for node in document.get("nodes", []):
        if not isinstance(node, dict):
            continue
        node_id = str(node.get("id", ""))
        kind = str(node.get("kind", ""))
        if kind == copies.kind_of(node_id) != "":
            units.setdefault(node_id.split("#", 1)[0], []).append(node)

    all_requested = requested_whole | set(requested_fields)
    for base in all_requested:
        units.setdefault(base, [])

    explicit_only = bool(all_requested) and not every
    found: list[Candidate] = []
    for base, nodes in sorted(units.items()):
        why: list[str] = []
        fields: tuple[str, ...] = ()
        if base in all_requested:
            why.append("named")
            if not nodes:
                why.append("not in the graph")
            if base not in requested_whole and not every:
                fields = tuple(sorted(requested_fields.get(base, ())))
        if not explicit_only:
            if every:
                if not why:
                    why.append("every entry was asked for")
            else:
                kind = copies.kind_of(base)
                if kind in READABLE_KINDS and _structurally_readable(base):
                    child_nodes = [n for n in nodes if "#" in str(n.get("id", ""))]
                    to_check = child_nodes if (base in parents and child_nodes) else nodes
                    if any(_node_is_ambiguous(n, sinks) for n in to_check):
                        why.append("ambiguous name")
        if not why:
            continue
        node_ids = {str(n.get("id", "")) for n in nodes}
        elsewhere = (
            vault_probe.elsewhere(document, node_ids | {base}) if base.startswith("vault:") else ""
        )
        found.append(Candidate(base, tuple(why), fields, elsewhere))
    return found


def how_to_read(candidate: Candidate, options: verify.Options) -> verify.Read | str:
    """Build the vendor CLI read command for one candidate, or return why it cannot be read.

    A whole Vault secret is read in `vault-each` mode so every field is classified in a single read;
    a single explicitly named Vault field (`--entry vault:[MOUNT]KEY#FIELD`) uses `vault` mode with
    that field.

    Args:
        candidate: The candidate to read.
        options: Targeting options (`aws_profile`, `aws_region`, `databricks_profiles`).

    Returns:
        A `verify.Read` describing the vendor command and decode mode, or a human-readable refusal.
    """
    if candidate.elsewhere:
        return candidate.elsewhere
    if candidate.entry.startswith("vault:") and len(candidate.fields) == 1:
        return verify.how_to_read(f"{candidate.entry}#{candidate.fields[0]}", options)
    how = verify.how_to_read(candidate.entry, options)
    if not isinstance(how, str) and how.mode == "vault":
        return dataclasses.replace(how, mode="vault-each")
    return how


def run_classify(read: verify.Read, key: bytes) -> tuple[Classified | None, str]:
    """Pipe one store read directly into `verify.HASHER` in `classify` mode and parse closed shape labels.

    Args:
        read: The store command and decode mode.
        key: Ephemeral 32-byte key passed to `verify.piped`.

    Returns:
        A `(Classified, "")` pair on success, or `(None, reason)` when classification failed.
    """
    printed, code, why = verify.piped(read, key, "classify")
    if why:
        return None, why
    if code != 0:
        return None, CLASSIFY_SAYS.get(code, NOT_CLASSIFIED)
    lines = printed.splitlines()
    if not lines:
        return None, NOT_CLASSIFIED
    values: list[str] = []
    fields: list[tuple[str, str]] = []
    for line in lines:
        matched = CLASSIFIED_LINE.fullmatch(line)
        if matched is None:
            return None, NOT_CLASSIFIED
        label = _normalize_label(matched["label"])
        if matched["kind"] == "value":
            values.append(label)
        else:
            fields.append((matched["field"], label))
    if values and fields:
        return None, NOT_CLASSIFIED
    if read.mode == "vault-each":
        if not fields:
            return None, NOT_CLASSIFIED
        return Classified(read.entry, _summarize_bundle(fields), tuple(fields)), ""
    if read.mode == "vault":
        if len(values) != 1:
            return None, NOT_CLASSIFIED
        base = read.entry.split("#", 1)[0]
        target = f"{base}#{read.field}" if read.field else read.entry
        return Classified(target, values[0]), ""
    if values:
        if len(values) != 1:
            return None, NOT_CLASSIFIED
        return Classified(read.entry, values[0]), ""
    return Classified(read.entry, _summarize_bundle(fields), tuple(fields)), ""


def _describe_shape(shape: str) -> str:
    if shape.startswith("config:"):
        detail = shape.removeprefix("config:")
        return "plain configuration (multiple shapes)" if detail == "mixed" else detail
    if shape.startswith("credential:"):
        detail = shape.removeprefix("credential:")
        return "known credentials (multiple kinds)" if detail == "mixed" else detail
    return shape


def classify(
    found: Sequence[Candidate],
    options: verify.Options,
    run: Runner = run_classify,
    key: bytes | None = None,
    reaches: verify.Reaches = verify.account_reached,
    kept: verify.Kept | None = None,
) -> tuple[dict[str, str], str, int]:
    """Classify each candidate via zero-custody pipes and return graph shapes, report text, and exit code.

    Args:
        found: Candidates returned by `candidates()`.
        options: Targeting options (`aws_profile`, `aws_region`, `databricks_profiles`).
        run: Executes one zero-custody read and returns `(Classified | None, reason)`.
        key: Optional ephemeral 32-byte key; generated fresh when None.
        reaches: Resolves the AWS account reached by `options.aws_profile`, asked at most once.
        kept: Checks whether AWS history/endpoint guards refuse reads (`verify.history_kept` when None).

    Returns:
        `(shapes, report_text, exit_code)` where `shapes` maps classified entry/field ids to labels
        in `model.VALUE_SHAPE_LABELS`, and `exit_code` is `0` when every candidate was classified or
        `3` when any could not be.
    """
    key = secrets.token_bytes(32) if key is None else key
    reached: str | None = None
    history: str | None = None
    shapes: dict[str, str] = {}
    reported: list[tuple[str, str, tuple[tuple[str, str], ...]]] = []
    missing: list[tuple[str, str]] = []

    for candidate in found:
        how = how_to_read(candidate, options)
        if not isinstance(how, str) and how.command[0] == "aws":
            history = (kept or verify.history_kept)(options) if history is None else history
            how = history or how
        if not isinstance(how, str) and how.account:
            reached = reaches(options) if reached is None else reached
            how = how if reached == how.account else verify._elsewhere(how, reached)
        if isinstance(how, str):
            targets = (
                [f"{candidate.entry}#{f}" for f in candidate.fields]
                if candidate.fields
                else [candidate.entry]
            )
            for target in targets:
                missing.append((target, how))
            continue

        result, why = run(how, key)
        if result is None:
            targets = (
                [f"{candidate.entry}#{f}" for f in candidate.fields]
                if candidate.fields
                else [candidate.entry]
            )
            for target in targets:
                missing.append((target, why))
            continue

        if candidate.fields:
            if (
                len(candidate.fields) == 1
                and result.entry == f"{candidate.entry}#{candidate.fields[0]}"
            ):
                shapes[result.entry] = result.shape
                reported.append((result.entry, result.shape, ()))
            else:
                by_field = {name: label for name, label in result.fields if name != "-"}
                for field in candidate.fields:
                    target = f"{candidate.entry}#{field}"
                    if field in by_field:
                        shapes[target] = by_field[field]
                        reported.append((target, by_field[field], ()))
                    else:
                        missing.append((target, f"secret has no field {field}"))
        else:
            shapes[result.entry] = result.shape
            reported.append((result.entry, result.shape, result.fields))
            for fname, flabel in result.fields:
                if fname != "-":
                    shapes[f"{result.entry}#{fname}"] = flabel

    configs = sorted((e, s, f) for e, s, f in reported if s.startswith("config:"))
    creds = sorted((e, s, f) for e, s, f in reported if s.startswith("credential:"))
    mixed = sorted((e, s, f) for e, s, f in reported if s == "mixed")
    unknown = sorted((e, s, f) for e, s, f in reported if s == "unknown")

    lines: list[str] = []

    def _bundle_note(fields: tuple[tuple[str, str], ...]) -> str:
        if not fields:
            return ""
        cfg_n = sum(1 for _, fl in fields if fl.startswith("config:"))
        cred_n = sum(1 for _, fl in fields if fl.startswith("credential:"))
        unk_n = sum(1 for _, fl in fields if fl == "unknown")
        parts = [
            f"{n} {word}"
            for n, word in ((cfg_n, "config"), (cred_n, "credential"), (unk_n, "unknown"))
            if n
        ]
        return f" [bundle: {', '.join(parts)}]"

    if configs:
        lines.append(f"Plain configuration ({len(configs)}):")
        for entry, shape, fields in configs:
            lines.append(f"  {entry}  ({_describe_shape(shape)}){_bundle_note(fields)}")
    if creds:
        lines.append(f"Known credentials ({len(creds)}):")
        for entry, shape, fields in creds:
            lines.append(f"  {entry}  ({_describe_shape(shape)}){_bundle_note(fields)}")
    if mixed:
        lines.append(f"Mixed bundles ({len(mixed)}):")
        for entry, _shape, fields in mixed:
            lines.append(f"  {entry}{_bundle_note(fields)}")
    if unknown:
        lines.append(f"Opaque / unknown ({len(unknown)}):")
        for entry, _shape, fields in unknown:
            lines.append(f"  {entry}{_bundle_note(fields)}")
    for entry, why in sorted(missing):
        lines.append(f"Not classified: {entry}: {why}")
    if not lines:
        lines.append("No remote store entries were classified.")
    return shapes, "\n".join(lines) + "\n", 3 if missing else 0


def plan(found: Sequence[Candidate], options: verify.Options) -> str:
    """Render the dry-run classification plan without running any external store command.

    Args:
        found: Candidates returned by `candidates()`.
        options: Targeting options (`aws_profile`, `aws_region`, `databricks_profiles`).

    Returns:
        Human-readable plan listing each candidate, why it was selected, and the exact command and
        safety guards that `--read-values` would execute.
    """
    lines: list[str] = []
    for candidate in found:
        how = how_to_read(candidate, options)
        shown = (
            f"{candidate.entry}#{candidate.fields[0]}"
            if len(candidate.fields) == 1
            else candidate.entry
        )
        if isinstance(how, str):
            detail = f"not classified: {how}"
        else:
            if how.mode == "vault-each":
                mode_text = "every field"
                if candidate.fields:
                    mode_text += f", fields {', '.join(candidate.fields)}"
            elif how.field:
                mode_text = f"{how.mode}, field {how.field}"
            elif candidate.fields:
                mode_text = f"{how.mode}, field {', '.join(candidate.fields)}"
            else:
                mode_text = how.mode
            detail = (
                " ".join(how.command)
                + f"  | classify ({mode_text})"
                + (
                    f"\n    only where the profile reaches account {how.account}: "
                    f"{' '.join(verify.account_command(options))}"
                    if how.account
                    else ""
                )
                + (
                    f"\n    only where the profile keeps no history of the tool's answers: "
                    f"{' '.join(verify.history_command(options.aws_profile))}"
                    if how.command[0] == "aws"
                    else ""
                )
            )
        lines.append(f"{shown}  ({'; '.join(candidate.why)})\n    {detail}")
    return "\n".join(lines) + ("\n" if lines else "")


def profiles(document: dict[str, Any]) -> dict[str, str]:
    """Databricks workspace profiles recorded by probes in `document`, mapped by workspace host.

    Args:
        document: A graph document.

    Returns:
        Mapping of Databricks workspace host to CLI profile name.
    """
    return copyfind.profiles(document)
