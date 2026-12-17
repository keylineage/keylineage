"""Baseline and suppression files (`.keylineage-ignore.toml`) for `audit` and `pr-check`.

Lets teams adopt `keylineage` incrementally without silently hiding findings:
- Every suppression requires an explicit `reason` and at least one concrete selector (`kind`,
  `node`, `name`, `repository`, or `path`); blanket wildcards (`kind = "*"` alone) are refused.
- Optional `expires = "YYYY-MM-DD"` dates automatically stop suppressing once past `as_of` and
  surface as expired suppression notices.
- All pattern matching uses non-backtracking `walk.Glob` automata, all files are opened via
  `open_regular`, and unknown keys or invisible control characters are refused at load time.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from typing import Any

import icontract

from .model import bounded, open_regular, unshown
from .walk import Glob, compile_glob

DEFAULT_NAME = ".keylineage-ignore.toml"
MARKER = "ignore"
VERSION = 1
MAX_BYTES = 256 * 1024
MAX_RULES = 2000
MAX_TEXT = 512
DAY_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")

TOP_KEYS = frozenset({"keylineage", "version", "suppress"})
RULE_KEYS = frozenset({"kind", "node", "name", "repository", "path", "reason", "expires", "owner"})

KNOWN_KINDS = frozenset(
    {
        # Dead candidates
        "bound-not-named",
        "workflow-env-unused",
        "read-not-used",
        "no-consumer-read",
        "no-reference-read",
        "only-dead",
        # Broken references
        "not-in-store",
        "scope-not-listed",
        "version-gone",
        "retired-credential",
        "scheduled-deletion",
        "not-usable",
        "copies-disagree",
        "key-in-file",
        "key-mismatch",
        # Not known
        "bound-not-read",
        "backend-not-stated",
        "mount-not-written",
        "vault-not-written",
        "name-not-written",
        "version-not-known",
        "not-visible",
        "not-probed",
        "workspace-not-stated",
        "account-not-stated",
        "server-not-stated",
        "no-source-read",
        "no-binding-read",
        "kustomization-not-applied",
        "multiple-bindings",
        "key-not-traced",
        "served-unchecked",
        "set-in-file",
        "entra-broad-permission",
        "file-not-read",
        "organisation-not-named",
        "organisation-only-dead",
        # Config in secrets
        "config-in-secrets",
    }
)


@dataclass(frozen=True)
class Rule:
    """One validated `[[suppress]]` rule from a `.keylineage-ignore.toml` file."""

    index: int
    kind: str
    node: str
    name: str
    repository: str
    path: str
    reason: str
    expires: str = ""
    owner: str = ""
    expires_date: date | None = None
    node_glob: Glob | None = None
    name_glob: Glob | None = None
    repository_glob: Glob | None = None
    path_glob: Glob | None = None

    @icontract.ensure(
        lambda self, as_of, result: (
            (not result)
            or (as_of is not None and self.expires_date is not None and self.expires_date < as_of)
        )
    )
    def is_expired(self, as_of: date | None) -> bool:
        """Return whether this rule expired before `as_of`.

        Args:
            as_of: Reference calendar date, or None when expiry cutoff is disabled.

        Returns:
            True when `expires_date` is set and strictly earlier than `as_of`.
        """
        return as_of is not None and self.expires_date is not None and self.expires_date < as_of


@dataclass(frozen=True)
class IgnoreFile:
    """A parsed and validated `.keylineage-ignore.toml` document."""

    source: str
    rules: tuple[Rule, ...]


@dataclass(frozen=True)
class Evaluation:
    """Result of applying an `IgnoreFile` to a sequence of finding records."""

    active: list[dict[str, Any]]
    suppressed: list[dict[str, Any]]
    expired_rules: tuple[Rule, ...]
    unmatched_rules: tuple[Rule, ...]


@icontract.ensure(lambda value, result: result.isoformat() == value)
def validate_day(value: str, label: str) -> date:
    """Parse and validate a strict `YYYY-MM-DD` calendar date string.

    Args:
        value: Date string to parse.
        label: Field or flag name used in error messages.

    Returns:
        Parsed `datetime.date`.
    """
    if not DAY_PATTERN.fullmatch(value):
        raise ValueError(f"{label} takes a date written YYYY-MM-DD, not {bounded(value)!r}")
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise ValueError(f"{label} takes a valid calendar date, not {bounded(value)!r}") from None


def _text(label: str, value: object, *, required: bool = False) -> str:
    if value is None:
        if required:
            raise ValueError(f"{label} is required and must be text of 1 to {MAX_TEXT} characters")
        return ""
    if isinstance(value, str) and len(value) <= MAX_TEXT and unshown(value):
        raise ValueError(f"{label} {unshown(value)}")
    if not isinstance(value, str) or not 0 < len(value) <= MAX_TEXT:
        raise ValueError(f"{label} must be text of 1 to {MAX_TEXT} characters")
    return value


def load(path: str) -> IgnoreFile:
    """Read and validate a `.keylineage-ignore.toml` baseline/suppression file.

    Args:
        path: Path to the TOML suppression file.

    Returns:
        Validated `IgnoreFile`.
    """
    display = bounded(os.path.basename(path))
    with open_regular(path) as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"{display} is larger than an ignore file can be")
    try:
        found = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as err:
        raise ValueError(f"{display} is not TOML: {bounded(str(err))}") from None
    if found.get("keylineage") != MARKER:
        raise ValueError(
            f'{display} is not a keylineage ignore file: it has no line keylineage = "{MARKER}"'
        )
    if found.get("version") != VERSION:
        raise ValueError(
            f"{display} is an ignore file of version {bounded(repr(found.get('version')))}; this build reads {VERSION}"
        )
    unknown = sorted(set(found) - TOP_KEYS)
    if unknown:
        raise ValueError(f"{display}: {bounded(', '.join(unknown))} is not a key of an ignore file")
    raw_rules = found.get("suppress", [])
    if not isinstance(raw_rules, list) or len(raw_rules) > MAX_RULES:
        raise ValueError(f"{display}: suppress is a list of at most {MAX_RULES} [[suppress]] rules")

    rules: list[Rule] = []
    for index, entry in enumerate(raw_rules, start=1):
        prefix = f"{display}: suppress[{index}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{prefix} must be a [[suppress]] table")
        extra = sorted(set(entry) - RULE_KEYS)
        if extra:
            raise ValueError(f"{prefix}: {bounded(', '.join(extra))} is not a key of a rule")
        kind = _text(f"{prefix}.kind", entry.get("kind")) or "*"
        if kind != "*" and kind not in KNOWN_KINDS:
            raise ValueError(
                f"{prefix}.kind: {bounded(kind)!r} is not a known finding kind (or '*')"
            )
        node = _text(f"{prefix}.node", entry.get("node"))
        name = _text(f"{prefix}.name", entry.get("name"))
        repository = _text(f"{prefix}.repository", entry.get("repository"))
        path_pat = _text(f"{prefix}.path", entry.get("path"))
        reason = _text(f"{prefix}.reason", entry.get("reason"), required=True)
        expires = _text(f"{prefix}.expires", entry.get("expires"))
        owner = _text(f"{prefix}.owner", entry.get("owner"))
        expires_date = validate_day(expires, f"{prefix}.expires") if expires else None

        if kind == "*" and not (node or name or repository or path_pat):
            raise ValueError(
                f"{prefix}: a blanket rule with kind = '*' must also specify node, name, repository, or path"
            )
        rules.append(
            Rule(
                index=index,
                kind=kind,
                node=node,
                name=name,
                repository=repository,
                path=path_pat,
                reason=reason,
                expires=expires,
                owner=owner,
                expires_date=expires_date,
                node_glob=compile_glob(node) if node else None,
                name_glob=compile_glob(name) if name else None,
                repository_glob=compile_glob(repository) if repository else None,
                path_glob=compile_glob(path_pat) if path_pat else None,
            )
        )
    return IgnoreFile(source=display, rules=tuple(rules))


def discover(root: str) -> str:
    """Return `<root>/.keylineage-ignore.toml` when it exists as a regular, non-symlink file.

    Args:
        root: Scanned directory root.

    Returns:
        Path to the discovered ignore file, or empty string when none is present.
    """
    if not root or not os.path.isdir(root):
        return ""
    candidate = os.path.join(root, DEFAULT_NAME)
    try:
        info = os.lstat(candidate)
    except OSError:
        return ""
    return candidate if stat.S_ISREG(info.st_mode) else ""


def _place_files(finding: Mapping[str, object]) -> list[str]:
    places = finding.get("places")
    if not isinstance(places, list):
        return []
    found: list[str] = []
    for place in places:
        if isinstance(place, Mapping):
            raw = str(place.get("file", ""))
            if raw:
                found.append(raw.split("#rendered:", 1)[0])
    return found


def rule_matches(rule: Rule, finding: Mapping[str, object]) -> bool:
    """Return whether `rule` matches normalized `finding`.

    Args:
        rule: Validated suppression rule.
        finding: Finding dictionary with `kind`, `node`, `name`, `repository`, and `places`.

    Returns:
        True when every selector specified on `rule` matches `finding`.
    """
    if rule.kind != "*" and str(finding.get("kind", "")) != rule.kind:
        return False
    if rule.node_glob is not None and not rule.node_glob.fullmatch(str(finding.get("node", ""))):
        return False
    if rule.name_glob is not None and not rule.name_glob.fullmatch(str(finding.get("name", ""))):
        return False
    if rule.repository_glob is not None and not rule.repository_glob.fullmatch(
        str(finding.get("repository", ""))
    ):
        return False
    if rule.path_glob is not None:
        files = _place_files(finding)
        if not any(rule.path_glob.fullmatch(file) for file in files):
            return False
    return True


@icontract.ensure(
    lambda findings, result: len(result.active) + len(result.suppressed) == len(findings)
)
@icontract.ensure(
    lambda ignore_file, result: (
        ignore_file is not None
        or (not result.suppressed and not result.expired_rules and not result.unmatched_rules)
    )
)
@icontract.ensure(
    lambda ignore_file, result: (
        ignore_file is None
        or (
            len(result.expired_rules) <= len(ignore_file.rules)
            and len(result.unmatched_rules) <= len(ignore_file.rules)
        )
    )
)
def apply(
    findings: Sequence[dict[str, Any]],
    ignore_file: IgnoreFile | None,
    *,
    as_of: date | None = None,
) -> Evaluation:
    """Partition `findings` into active and suppressed sets under `ignore_file`.

    Args:
        findings: Normalized finding dictionaries.
        ignore_file: Loaded `IgnoreFile`, or None to leave all findings active.
        as_of: Optional calendar date for checking `expires` dates.

    Returns:
        `Evaluation` with active findings, suppressed findings (each annotated with `suppression`),
        expired rules, and unmatched non-expired rules.
    """
    if ignore_file is None:
        return Evaluation(list(findings), [], (), ())
    live_rules = [rule for rule in ignore_file.rules if not rule.is_expired(as_of)]
    expired_rules = tuple(rule for rule in ignore_file.rules if rule.is_expired(as_of))
    matched_indices: set[int] = set()
    active: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []
    for item in findings:
        matched = next((rule for rule in live_rules if rule_matches(rule, item)), None)
        if matched is None:
            active.append(item)
            continue
        matched_indices.add(matched.index)
        annotated = dict(item)
        annotated["suppression"] = {
            "reason": matched.reason,
            "expires": matched.expires,
            "owner": matched.owner,
            "rule_index": matched.index,
            "source": ignore_file.source,
        }
        suppressed.append(annotated)
    unmatched = tuple(rule for rule in live_rules if rule.index not in matched_indices)
    return Evaluation(active, suppressed, expired_rules, unmatched)


def _toml_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def render_baseline(
    findings: Sequence[Mapping[str, object]],
    *,
    reason: str = "Baselined existing finding",
    expires: str = "",
    owner: str = "",
) -> str:
    """Render a deterministic `.keylineage-ignore.toml` baseline capturing `findings`.

    Args:
        findings: Normalized finding dictionaries to baseline.
        reason: Justification recorded on each generated rule.
        expires: Optional `YYYY-MM-DD` expiry date applied to each generated rule.
        owner: Optional owner/ticket tag applied to each generated rule.

    Returns:
        Valid TOML text loadable by `ignore.load`.
    """
    clean_reason = _text("baseline reason", reason, required=True)
    clean_expires = _text("baseline expires", expires or None)
    if clean_expires:
        validate_day(clean_expires, "baseline expires")
    clean_owner = _text("baseline owner", owner or None)

    unique: dict[tuple[str, str, str, str], None] = {}
    for item in findings:
        kind = str(item.get("kind", ""))
        node = str(item.get("node", ""))
        name = str(item.get("name", ""))
        repository = str(item.get("repository", ""))
        if kind not in KNOWN_KINDS or not node:
            continue
        if any(unshown(part) for part in (node, name, repository)):
            continue
        unique[(kind, node, name, repository)] = None

    lines = [
        "# keylineage baseline and suppression file",
        '# Review entries over time; add expires = "YYYY-MM-DD" where temporary.',
        f'keylineage = "{MARKER}"',
        f"version = {VERSION}",
    ]
    for kind, node, name, repository in sorted(unique):
        lines.append("")
        lines.append("[[suppress]]")
        lines.append(f"kind = {_toml_str(kind)}")
        lines.append(f"node = {_toml_str(node)}")
        if name:
            lines.append(f"name = {_toml_str(name)}")
        if repository:
            lines.append(f"repository = {_toml_str(repository)}")
        lines.append(f"reason = {_toml_str(clean_reason)}")
        if clean_expires:
            lines.append(f"expires = {_toml_str(clean_expires)}")
        if clean_owner:
            lines.append(f"owner = {_toml_str(clean_owner)}")
    return "\n".join(lines) + "\n"
