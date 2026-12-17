"""Deterministic risk scoring and prioritization for audit findings.

Scores every finding strictly from facts already in the graph (finding kind, credential proof rank,
active workload/route exposure, probe retrieval metadata, reference breadth, and local/gitignored
development environment signals). Never inspects secret values and never reads the wall clock, so
the same graph always produces byte-identical risk scores and ordering.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import Any

import icontract

TIERS: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
TIER_ORDER: dict[str, int] = {tier: index for index, tier in enumerate(TIERS)}
TIER_TITLES: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}

_BASE_SCORES: dict[str, tuple[int, str]] = {
    "key-in-file": (95, "credential written directly in a file"),
    "retired-credential": (85, "retired credential kind sent to provider endpoint"),
    "not-in-store": (75, "referenced entry missing from probed store"),
    "scope-not-listed": (75, "referenced Databricks scope missing from workspace"),
    "version-gone": (75, "latest secret version deleted or destroyed"),
    "scheduled-deletion": (75, "referenced secret scheduled for deletion"),
    "not-usable": (75, "referenced secret disabled or expired"),
    "entra-broad-permission": (75, "Entra ID identity holds broad or privileged permissions"),
    "key-mismatch": (70, "caller and serving route use different keys"),
    "copies-disagree": (70, "stated copy disagrees with store copy tag"),
    "no-source-read": (50, "workload reads Kubernetes Secret filled by nothing read"),
    "no-reference-read": (45, "stored secret referenced by nothing read"),
    "only-dead": (45, "stored secret referenced only by dead candidates"),
    "key-not-traced": (45, "cross-service call key untraced on one side"),
    "served-unchecked": (45, "cross-service call served by route reading no key"),
    "bound-not-named": (35, "binding not read by target code"),
    "no-consumer-read": (35, "Kubernetes Secret filled with no workload reader"),
    "workflow-env-unused": (35, "workflow env variable unused in steps"),
    "read-not-used": (35, "environment variable read by code and unused"),
    "config-in-secrets": (20, "plain configuration stored in a secret store"),
}

_RANKED_KINDS = frozenset({"no-binding-read", "set-in-file"})
_RANKED_SCORES: dict[str, tuple[int, str]] = {
    "key": (60, "proven in use as a key without a store binding"),
    "spelled": (35, "spelled like a key without a store binding"),
}

_EXPOSURE_KINDS = frozenset(
    {
        "key-in-file",
        "retired-credential",
        "not-in-store",
        "scope-not-listed",
        "version-gone",
        "scheduled-deletion",
        "not-usable",
        "key-mismatch",
        "copies-disagree",
        "no-source-read",
        "no-binding-read",
        "set-in-file",
        "key-not-traced",
        "served-unchecked",
    }
)
_BROKEN_MULTI_KINDS = frozenset(
    {
        "key-in-file",
        "retired-credential",
        "not-in-store",
        "scope-not-listed",
        "version-gone",
        "scheduled-deletion",
        "not-usable",
        "key-mismatch",
        "copies-disagree",
    }
)
_DEAD_STORE_KINDS = frozenset({"no-reference-read", "only-dead"})
_FOLLOW_OUT = frozenset(
    {
        "reads",
        "env",
        "env-from",
        "mount",
        "image-pull",
        "bound-to",
        "synced-from",
        "csi-object",
        "part-of",
        "in-secret",
    }
)
_MAX_HOPS = 6


@icontract.ensure(lambda result: result == "" or result in TIER_ORDER)
@icontract.ensure(lambda tier, result: bool(tier) or result == "")
def validate_tier(tier: str) -> str:
    """Validate a risk tier name and return it normalized in lower case.

    Args:
        tier: Risk tier name (`critical`, `high`, `medium`, `low`, `info`), or empty string.

    Returns:
        Normalized tier name, or empty string when `tier` is empty.

    raises: ValueError
    """
    if not tier:
        return ""
    lower = tier.strip().lower()
    if lower not in TIER_ORDER:
        raise ValueError(f"risk tier must be one of: {', '.join(TIERS)}")
    return lower


@icontract.ensure(lambda result: result in TIER_ORDER)
@icontract.ensure(lambda score, result: (score < 90) or result == "critical")
@icontract.ensure(lambda score, result: not (70 <= score < 90) or result == "high")
@icontract.ensure(lambda score, result: not (45 <= score < 70) or result == "medium")
@icontract.ensure(lambda score, result: not (20 <= score < 45) or result == "low")
@icontract.ensure(lambda score, result: (score >= 20) or result == "info")
def tier_of(score: int) -> str:
    """Map a numeric risk score (`0` to `100`) to its risk tier.

    Args:
        score: Integer risk score.

    Returns:
        One of `critical`, `high`, `medium`, `low`, or `info`.
    """
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 45:
        return "medium"
    if score >= 20:
        return "low"
    return "info"


@icontract.ensure(lambda min_risk, result: bool(min_risk) or result is True)
def meets_min_risk(tier: str, min_risk: str) -> bool:
    """Return whether `tier` is at least as severe as `min_risk`.

    Args:
        tier: Finding's risk tier.
        min_risk: Minimum threshold tier, or empty string for no filter.

    Returns:
        True when `min_risk` is empty or `tier` is at or above `min_risk`.

    raises: ValueError
    """
    threshold = validate_tier(min_risk)
    if not threshold:
        return True
    return TIER_ORDER.get(tier, len(TIERS)) <= TIER_ORDER[threshold]


def active_exposure_nodes(document: dict[str, Any]) -> frozenset[str]:
    """Return node ids reachable from live `workload` or `route` nodes in `document`.

    Follows consumer-to-store edges (`reads`, `env`, `env-from`, `mount`, `image-pull`, `bound-to`,
    `synced-from`, `csi-object`, `part-of`, `in-secret`) from workloads and routes so findings on
    actively consumed credentials rank higher than isolated ones.

    Args:
        document: A graph document, as `scan` writes it.

    Returns:
        Frozenset of node ids reached by at least one workload or route.
    """
    seeds = [
        str(node["id"])
        for node in document.get("nodes", [])
        if node.get("kind") in ("workload", "route") and node.get("id")
    ]
    if not seeds:
        return frozenset()
    out: dict[str, list[str]] = {}
    parts_of: dict[str, list[str]] = {}
    for edge in document.get("edges", []):
        kind = edge.get("kind")
        src = str(edge.get("src", ""))
        dst = str(edge.get("dst", ""))
        if not src or not dst:
            continue
        if kind in _FOLLOW_OUT:
            out.setdefault(src, []).append(dst)
        if kind == "part-of":
            # A workload reading a whole Secret reaches every key that is `part-of` it.
            parts_of.setdefault(dst, []).append(src)
    reached: set[str] = set(seeds)
    frontier: list[tuple[str, int]] = [(node_id, 0) for node_id in seeds]
    while frontier:
        current, depth = frontier.pop()
        if depth >= _MAX_HOPS:
            continue
        for nxt in (*out.get(current, ()), *parts_of.get(current, ())):
            if nxt not in reached:
                reached.add(nxt)
                frontier.append((nxt, depth + 1))
    return frozenset(reached)


def local_env_nodes(document: dict[str, Any]) -> frozenset[str]:
    """Return `env` node ids whose bindings or gap signals indicate a local/gitignored dev file.

    Args:
        document: A graph document, as `scan` writes it.

    Returns:
        Frozenset of node ids classified as local/gitignored development env reads.
    """
    set_in_states: dict[str, list[bool]] = {}
    for edge in document.get("edges", []):
        if edge.get("kind") == "set-in":
            src = str(edge.get("src", ""))
            if src:
                gitignored = (edge.get("attrs") or {}).get("gitignored") == "yes"
                set_in_states.setdefault(src, []).append(gitignored)
    local = {node_id for node_id, flags in set_in_states.items() if flags and all(flags)}
    for gap in document.get("gaps", []):
        if gap.get("kind") in _RANKED_KINDS and gap.get("local_signals"):
            node_id = str(gap.get("node", ""))
            if node_id:
                local.add(node_id)
    return frozenset(local)


@icontract.ensure(
    lambda result: result[0] == tier_of(result[1]) and 0 <= result[1] <= 100 and len(result[2]) >= 1
)
def score_finding(
    record: Mapping[str, object],
    *,
    active_nodes: Collection[str] = frozenset(),
    local_nodes: Collection[str] = frozenset(),
) -> tuple[str, int, list[str]]:
    """Compute `(risk_tier, risk_score, risk_reasons)` for one normalized finding record.

    Args:
        record: Finding record dictionary containing `kind`, `node`, and optional `rank`,
            `places`, and `retrieved` fields.
        active_nodes: Node ids reachable from live workloads or routes (`active_exposure_nodes`).
        local_nodes: Node ids flagged as local/gitignored dev env reads (`local_env_nodes`).

    Returns:
        Tuple of `(tier, score, reasons)` with `score` clamped to `[0, 100]`.
    """
    kind = str(record.get("kind", ""))
    node = str(record.get("node", ""))
    rank = str(record.get("rank", ""))
    if kind in _RANKED_KINDS:
        score, base_reason = _RANKED_SCORES.get(rank, (15, "unproven name without a store binding"))
    else:
        score, base_reason = _BASE_SCORES.get(kind, (25, "unresolved or incomplete visibility"))
    reasons = [base_reason]

    if (
        kind in _EXPOSURE_KINDS
        and node
        and node in active_nodes
        and (kind not in _RANKED_KINDS or rank in ("key", "spelled"))
    ):
        # Unproven plain config names do not get promoted purely for being read by a route.
        score += 10
        reasons.append("reaches active workload or route")

    if kind in _DEAD_STORE_KINDS and str(record.get("retrieved", "")) == "never":
        score += 10
        reasons.append("confirmed never retrieved by store probe")

    places = record.get("places")
    if kind in _BROKEN_MULTI_KINDS and isinstance(places, list) and len(places) >= 3:
        score += 5
        reasons.append("referenced in multiple locations")

    if kind in _RANKED_KINDS and node and node in local_nodes:
        score -= 15
        reasons.append("local/gitignored development env")

    clamped = max(0, min(100, score))
    return tier_of(clamped), clamped, reasons


@icontract.ensure(
    lambda result: (
        isinstance(result[0], int) and not isinstance(result[0], bool) and len(result) == 5
    )
)
def sort_key(record: Mapping[str, object]) -> tuple[int, str, str, str, str]:
    """Deterministic highest-risk-first sort key for finding records.

    Args:
        record: Finding record annotated with `risk_score`.

    Returns:
        Sort tuple ordering highest `risk_score` first, then `(kind, node, name, repository)`.
    """
    raw = record.get("risk_score", 0)
    score = raw if isinstance(raw, int) and not isinstance(raw, bool) else 0
    return (
        -score,
        str(record.get("kind", "")),
        str(record.get("node", "")),
        str(record.get("name", "")),
        str(record.get("repository", "")),
    )
