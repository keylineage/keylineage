"""SARIF 2.1.0 output for GitHub Code Scanning, DefectDojo, and IDE viewers.

Produces OASIS SARIF 2.1.0 documents from `keylineage audit` and `keylineage pr-check` findings.
Nothing here reads or emits a secret value: only store identifiers, binding names, and source
file locations, all bounded and scrubbed.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from datetime import date
from typing import Any
from urllib.parse import quote

import icontract

from . import __version__, ignore
from .audit import BROKEN, DEAD, NOT_KNOWN, ONLY_DEAD, ORGANISATION_ONLY_DEAD, structured
from .diff import PR_KINDS, pr_findings
from .model import bounded, scrubbed

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_URI = "https://github.com/keylineage/keylineage"
HELP_URI = (
    "https://github.com/keylineage/keylineage/blob/main/docs/troubleshooting.md#every-kind-by-group"
)

_RENDERED_SUFFIX = re.compile(r" \(rendered [^()]*\)$")
_SECURITY_SEVERITY: dict[str, str] = {
    "key-in-file": "8.5",
    "retired-credential": "7.5",
}
_GROUP_SEVERITY: dict[str, str] = {
    "broken": "7.0",
    "dead": "4.5",
    "not-known": "2.0",
    "not known": "2.0",
    "config-in-secrets": "2.0",
}
_GROUP_LEVEL: dict[str, str] = {
    "broken": "error",
    "dead": "warning",
    "not-known": "note",
    "not known": "note",
    "config-in-secrets": "note",
}
_GROUP_PRECISION: dict[str, str] = {
    "broken": "high",
    "dead": "medium",
    "not-known": "low",
    "not known": "low",
    "config-in-secrets": "medium",
}

_REMEDIATION: dict[str, str] = {
    "bound-not-named": "Confirm no unseen code or image reads this binding, then remove it (`keylineage clean bindings`).",
    "workflow-env-unused": "Remove the unused workflow env binding, then re-scan to confirm no action requires it.",
    "read-not-used": "Remove the dead code read first and re-scan before deleting any backing store entry.",
    "no-consumer-read": "Confirm no external workload reads this Kubernetes Secret, then stop syncing or filling it.",
    "no-reference-read": "Confirm across all repositories and runtime access logs, then plan recoverable removal with `keylineage clean plan`.",
    "only-dead": "Remove the unused bindings or dead consumers first, re-scan, and then plan recoverable store cleanup.",
    "not-in-store": "Create the missing entry in the secret store or fix the reference path.",
    "scope-not-listed": "Create the Databricks secret scope or fix the scope name in the reference.",
    "version-gone": "Write a new secret version, undelete the latest version, or update the reference.",
    "retired-credential": "Migrate to a currently supported credential type issued by the provider.",
    "scheduled-deletion": "Restore the secret from scheduled deletion or remove the reference.",
    "not-usable": "Enable or renew the secret in the store, or update consumers to a valid entry.",
    "copies-disagree": "Reconcile the `--copies` statement with the store's copy tag so rotation covers every copy.",
    "key-in-file": "Move the credential into a secret store, replace the file reference, and rotate the exposed key.",
    "key-mismatch": "Bind caller and serving route to the same store entry, or declare them copies with `--copies`.",
    "no-binding-read": "Bind this name in deployment configuration, or pass `--deploys DIR=REPOSITORY` if manifests live elsewhere.",
    "no-source-read": "Identify what populates this Kubernetes Secret (operator, chart render `--rendered`, or another repository).",
    "multiple-bindings": "Review each listed binding; multiple bindings are expected when separate environments bind the same name.",
    "entra-broad-permission": "Review the Entra ID identity's RBAC and Microsoft Graph permissions and scope them to least privilege.",
    "config-in-secrets": "Move plain non-secret configuration out of the secret store into regular config or Actions variables.",
}


@icontract.ensure(lambda result: bool(result))
def _rule_name(rule_id: str) -> str:
    """Convert a hyphenated finding kind (`not-in-store`) into UpperCamelCase (`NotInStore`)."""
    return "".join(part.capitalize() for part in rule_id.split("-") if part) or "KeylineageFinding"


def _catalog() -> dict[str, tuple[str, str, str]]:
    """Map every known finding kind to `(group, short_description, full_description)`."""
    table: dict[str, tuple[str, str, str]] = {}
    for group, entries in (("dead", DEAD), ("broken", BROKEN), ("not-known", NOT_KNOWN)):
        for kind, heading, *caveat in entries:
            full = f"{heading}. {caveat[0]}." if caveat else f"{heading}."
            table[kind] = (group, heading, full)
    table["only-dead"] = ("dead", ONLY_DEAD[0], f"{ONLY_DEAD[0]}. {ONLY_DEAD[1]}.")
    table["organisation-only-dead"] = (
        "not-known",
        ORGANISATION_ONLY_DEAD,
        f"{ORGANISATION_ONLY_DEAD}.",
    )
    table["config-in-secrets"] = (
        "config-in-secrets",
        "Non-secret configuration stored in a secret store",
        "Entry is stored in a secret store but looks like plain non-secret configuration.",
    )
    return table


_RULES = _catalog()


def _rule_descriptor(rule_id: str, group: str) -> dict[str, Any]:
    """Build one SARIF 2.1.0 `reportingDescriptor` for `rule_id`."""
    known = _RULES.get(rule_id)
    rule_group = known[0] if known else group
    short_desc = known[1] if known else f"keylineage finding: {rule_id}"
    full_desc = known[2] if known else f"keylineage finding of kind {rule_id}."
    help_text = _REMEDIATION.get(
        rule_id, "See keylineage troubleshooting documentation for guidance on this finding kind."
    )
    level = _GROUP_LEVEL.get(rule_group, "note")
    sec_severity = _SECURITY_SEVERITY.get(rule_id, _GROUP_SEVERITY.get(rule_group, "2.0"))
    precision = _GROUP_PRECISION.get(rule_group, "low")
    return {
        "id": rule_id,
        "name": _rule_name(rule_id),
        "shortDescription": {"text": short_desc},
        "fullDescription": {"text": full_desc},
        "helpUri": HELP_URI,
        "help": {"text": help_text},
        "defaultConfiguration": {"level": level},
        "properties": {
            "tags": ["security", "secrets", "keylineage", rule_group.replace(" ", "-")],
            "security-severity": sec_severity,
            "precision": precision,
        },
    }


@icontract.ensure(
    lambda result: (
        not result.startswith(("/", "./", "../"))
        and "/../" not in f"/{result}/"
        and "\n" not in result
    )
)
def _normalize_uri(path: str) -> str:
    """Normalize and RFC 3986 percent-encode a repository-relative path for SARIF `artifactLocation.uri`."""
    cleaned = _RENDERED_SUFFIX.sub("", path).strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    if not cleaned:
        return ""
    norm = posixpath.normpath(cleaned)
    if norm in (".", "", "..") or norm.startswith("../"):
        return ""
    return quote(norm, safe="/-._~")


@icontract.ensure(lambda line, result: (line < 1) == ("region" not in result))
def _physical_location(file: str, line: int) -> dict[str, Any]:
    """Build a SARIF `physicalLocation` object for a repo-relative file and 1-based line."""
    phys: dict[str, Any] = {"artifactLocation": {"uri": file}}
    if line >= 1:
        phys["region"] = {"startLine": line}
    return phys


@icontract.ensure(lambda result: len(result) == 32 and all(c in "0123456789abcdef" for c in result))
def _fingerprint(rule_id: str, node: str, name: str, repository: str, uri: str) -> str:
    """Deterministic fingerprint so GitHub Code Scanning tracks alerts across line shifts."""
    raw = "\0".join((rule_id, node, name, repository, uri)).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def _message_text(item: dict[str, Any]) -> str:
    """Build a bounded, scrubbed human-readable SARIF result message."""
    node = scrubbed(bounded(str(item.get("node", ""))))
    name = scrubbed(bounded(str(item.get("name", ""))))
    detail = scrubbed(bounded(str(item.get("detail", ""))))
    subject = f"{node} (as {name})" if name else node
    return f"{subject}: {detail}" if detail else subject


def _to_sarif(
    items: list[dict[str, Any]],
    *,
    command: str,
    run_properties: dict[str, Any],
) -> dict[str, Any]:
    """Convert normalized finding dictionaries into an OASIS SARIF 2.1.0 log object."""
    rules: list[dict[str, Any]] = []
    rule_indices: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for item in items:
        rule_id = str(item.get("kind", "unknown"))
        group = str(item.get("group", "not-known"))
        if rule_id not in rule_indices:
            rule_indices[rule_id] = len(rules)
            rules.append(_rule_descriptor(rule_id, group))

        node = scrubbed(bounded(str(item.get("node", ""))))
        node_kind = str(item.get("node_kind", "")) or "secret"
        name = scrubbed(bounded(str(item.get("name", ""))))
        repository = scrubbed(bounded(str(item.get("repository", ""))))
        logical = {"name": node, "fullyQualifiedName": node, "kind": node_kind}

        normalized_places: list[tuple[str, int]] = []
        for place in item.get("places", []):
            uri = _normalize_uri(str(place.get("file", "")))
            if not uri:
                continue
            line_val = place.get("line", 0)
            line = (
                line_val
                if isinstance(line_val, int) and not isinstance(line_val, bool) and line_val > 0
                else 0
            )
            pair = (uri, line)
            if pair not in normalized_places:
                normalized_places.append(pair)

        primary_uri = normalized_places[0][0] if normalized_places else ""
        if normalized_places:
            primary_location: dict[str, Any] = {
                "physicalLocation": _physical_location(*normalized_places[0]),
                "logicalLocations": [logical],
            }
        else:
            primary_location = {"logicalLocations": [logical]}

        props: dict[str, Any] = {
            "group": group.replace(" ", "-"),
            "node": node,
            "nodeKind": node_kind,
        }
        for key, prop_key in (
            ("name", "bindingName"),
            ("repository", "repository"),
            ("rank", "rank"),
            ("risk", "risk"),
            ("written", "written"),
            ("retrieved", "retrieved"),
            ("state", "state"),
            ("visibility", "visibility"),
        ):
            val = item.get(key)
            if val:
                props[prop_key] = scrubbed(bounded(str(val)))
        risk_score = item.get("risk_score")
        if isinstance(risk_score, int) and not isinstance(risk_score, bool):
            props["riskScore"] = risk_score
        risk_reasons = item.get("risk_reasons")
        if isinstance(risk_reasons, list) and risk_reasons:
            props["riskReasons"] = [scrubbed(bounded(str(r))) for r in risk_reasons]

        result: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": rule_indices[rule_id],
            "level": str(item.get("severity", "note")),
            "message": {"text": _message_text(item)},
            "locations": [primary_location],
            "partialFingerprints": {
                "keylineage/finding/v1": _fingerprint(rule_id, node, name, repository, primary_uri)
            },
            "properties": props,
        }
        suppression = item.get("suppression")
        if isinstance(suppression, dict):
            result["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": scrubbed(bounded(str(suppression.get("reason", "")))),
                }
            ]
        if len(normalized_places) > 1:
            result["relatedLocations"] = [
                {
                    "id": idx,
                    "physicalLocation": _physical_location(uri, line),
                    "message": {"text": f"Additional reference to {node}"},
                }
                for idx, (uri, line) in enumerate(normalized_places[1:], start=1)
            ]
        results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "keylineage",
                        "version": __version__,
                        "informationUri": TOOL_URI,
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {"command": command},
                    }
                ],
                "results": results,
                "properties": run_properties,
            }
        ],
    }


def audit_sarif(
    document: dict[str, Any],
    repository: str = "",
    include_non_secrets: bool = False,
    *,
    ignore_file: ignore.IgnoreFile | None = None,
    as_of: date | None = None,
    min_risk: str = "",
    show_suppressed: bool = False,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 document from a scanned graph's audit findings.

    Args:
        document: A graph document, as `scan` writes it.
        repository: Only the findings about this repository; empty for all.
        include_non_secrets: Whether non-secret configuration in secret stores is included in normal groups.
        ignore_file: Optional loaded `.keylineage-ignore.toml` suppression file.
        as_of: Optional reference date for checking suppression `expires` dates.
        min_risk: Optional minimum risk tier (`critical`, `high`, `medium`, `low`, `info`).
        show_suppressed: When True, include suppressed findings with SARIF `suppressions` metadata.

    Returns:
        An OASIS SARIF 2.1.0 dictionary suitable for GitHub Code Scanning and DefectDojo.
    """
    report = structured(
        document,
        repository,
        include_non_secrets,
        ignore_file=ignore_file,
        as_of=as_of,
        min_risk=min_risk,
    )
    items = [*report["findings"], *(report["suppressed"] if show_suppressed else ())]
    return _to_sarif(
        items,
        command="audit",
        run_properties={
            "summary": report["summary"],
            "scope": report["scope"],
            "counts": report["counts"],
            "restsOn": report["rests_on"],
            "suppressedCount": report["suppressions"]["suppressed"],
            "expiredSuppressionCount": len(report["suppressions"]["expired"]),
        },
    )


def pr_check_sarif(
    old: dict[str, Any],
    new: dict[str, Any],
    kinds: tuple[str, ...] = PR_KINDS,
    base: str = "",
    *,
    ignore_file: ignore.IgnoreFile | None = None,
    as_of: date | None = None,
) -> tuple[dict[str, Any], int]:
    """Build a SARIF 2.1.0 document for new findings introduced between `old` and `new`.

    Args:
        old: The earlier (base) graph document.
        new: The later (head) graph document.
        kinds: The kinds of finding to report.
        base: Optional base revision identifier recorded in the output.
        ignore_file: Optional loaded `.keylineage-ignore.toml` suppression file.
        as_of: Optional reference date for checking suppression `expires` dates.

    Returns:
        A tuple of `(sarif_document, finding_count)`.
    """
    report = pr_findings(old, new, kinds, base=base, ignore_file=ignore_file, as_of=as_of)
    sarif_doc = _to_sarif(
        report["findings"],
        command="pr-check",
        run_properties={
            "base": report["base"],
            "kinds": report["kinds"],
            "findingCount": report["count"],
            "suppressedCount": report["suppressed_count"],
            "expiredSuppressionCount": report["expired_suppressions"],
            "otherBrokenCount": report["other_broken"],
            "otherFindingsCount": report["other_findings"],
        },
    )
    return sarif_doc, int(report["count"])


def dumps(document: dict[str, Any]) -> str:
    """Serialize a SARIF 2.1.0 document as canonical formatted JSON with a trailing newline.

    Args:
        document: SARIF 2.1.0 dictionary.

    Returns:
        Indented JSON text ending in a newline.
    """
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
