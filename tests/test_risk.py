"""Tests for deterministic risk-ranked findings (`risk.py`, `audit`, `sarif`, `evidence`)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from keylineage import audit, evidence, risk, sarif, scan
from keylineage.cli import main
from keylineage.model import MARKER_KEY, SCHEMA


def _sample_risk_graph() -> dict:
    """Graph with findings across every risk tier plus workload exposure and local env signals."""
    return {
        MARKER_KEY: "graph",
        "schema": SCHEMA,
        "repositories": ["."],
        "files": {"read": 5},
        "nodes": [
            {"id": "workload:.:api", "kind": "workload", "attrs": {}},
            {"id": "route:.:GET /pay", "kind": "route", "attrs": {}},
            {"id": "k8s-secret:.:_/app", "kind": "k8s-secret", "attrs": {}},
            {"id": "k8s-secret:.:_/app#stripe", "kind": "k8s-secret", "attrs": {}},
            {"id": "aws-sm:prod/stripe", "kind": "aws-secretsmanager", "attrs": {}},
            {"id": "aws-sm:prod/dead-never", "kind": "aws-secretsmanager", "attrs": {}},
            {"id": "aws-sm:prod/dead-used-once", "kind": "aws-secretsmanager", "attrs": {}},
            {"id": "env:.:OPENAI_API_KEY", "kind": "env", "attrs": {"name": "OPENAI_API_KEY"}},
            {"id": "env:.:LOCAL_TOKEN", "kind": "env", "attrs": {"name": "LOCAL_TOKEN"}},
            {"id": "env:.:PLAIN_FLAG", "kind": "env", "attrs": {"name": "PLAIN_FLAG"}},
            {"id": "file:.:hardcoded.py", "kind": "file", "attrs": {}},
            {"id": "provider:openai", "kind": "provider", "attrs": {}},
            {
                "id": "gh-secret:.:LOG_LEVEL",
                "kind": "github-actions-secret",
                "attrs": {"non_secret": "yes"},
            },
        ],
        "edges": [
            {
                "src": "workload:.:api",
                "dst": "k8s-secret:.:_/app",
                "kind": "env-from",
                "evidence": [{"file": "k8s/deploy.yaml", "line": 10, "reader": "k8s"}],
            },
            {
                "src": "k8s-secret:.:_/app#stripe",
                "dst": "k8s-secret:.:_/app",
                "kind": "part-of",
                "evidence": [],
            },
            {
                "src": "k8s-secret:.:_/app#stripe",
                "dst": "aws-sm:prod/stripe",
                "kind": "synced-from",
                "evidence": [
                    {"file": "k8s/es1.yaml", "line": 5, "reader": "k8s"},
                    {"file": "k8s/es2.yaml", "line": 6, "reader": "k8s"},
                    {"file": "k8s/es3.yaml", "line": 7, "reader": "k8s"},
                ],
            },
            {
                "src": "route:.:GET /pay",
                "dst": "env:.:OPENAI_API_KEY",
                "kind": "reads",
                "evidence": [{"file": "app/pay.py", "line": 12, "reader": "python"}],
            },
            {
                "src": "env:.:OPENAI_API_KEY",
                "dst": "provider:openai",
                "kind": "sent-to",
                "evidence": [{"file": "app/pay.py", "line": 13, "reader": "python"}],
            },
            {
                "src": "env:.:LOCAL_TOKEN",
                "dst": "file:.:.env.local",
                "kind": "set-in",
                "attrs": {"how": "literal", "gitignored": "yes"},
                "evidence": [{"file": ".env.local", "line": 1, "reader": "places"}],
            },
            {
                "src": "file:.:app/dev.py",
                "dst": "env:.:LOCAL_TOKEN",
                "kind": "reads",
                "evidence": [{"file": "app/dev.py", "line": 4, "reader": "python"}],
            },
            {
                "src": "file:.:app/flags.py",
                "dst": "env:.:PLAIN_FLAG",
                "kind": "reads",
                "evidence": [{"file": "app/flags.py", "line": 2, "reader": "python"}],
            },
        ],
        "gaps": [
            {
                "kind": "key-in-file",
                "node": "file:.:hardcoded.py",
                "file": "hardcoded.py",
                "line": 3,
                "detail": "hardcoded key literal",
            },
            {
                "kind": "not-in-store",
                "node": "aws-sm:prod/stripe",
                "detail": "missing from store",
            },
            {
                "kind": "no-binding-read",
                "node": "env:.:OPENAI_API_KEY",
                "detail": "read without binding",
            },
            {
                "kind": "set-in-file",
                "node": "env:.:LOCAL_TOKEN",
                "local_signals": [".env.local (gitignored)"],
                "detail": "set in local .env",
            },
            {
                "kind": "no-binding-read",
                "node": "env:.:PLAIN_FLAG",
                "detail": "plain flag",
            },
            {
                "kind": "no-reference-read",
                "node": "aws-sm:prod/dead-never",
                "retrieved": "never",
                "detail": "unused and never retrieved",
            },
            {
                "kind": "no-reference-read",
                "node": "aws-sm:prod/dead-used-once",
                "retrieved": "2026-01-01",
                "detail": "unused store entry",
            },
            {
                "kind": "bound-not-named",
                "node": "aws-sm:prod/dead-used-once",
                "name": "UNUSED_ENV",
                "repository": ".",
                "detail": "bound as UNUSED_ENV",
            },
        ],
        "unresolved": [],
        "notes": [],
        "probes": [],
    }


def test_tier_validation_thresholds_and_sorting():
    assert risk.validate_tier("") == ""
    assert risk.validate_tier(" HIGH ") == "high"
    with pytest.raises(ValueError, match="risk tier must be one of"):
        risk.validate_tier("urgent")

    assert risk.tier_of(95) == "critical"
    assert risk.tier_of(90) == "critical"
    assert risk.tier_of(70) == "high"
    assert risk.tier_of(45) == "medium"
    assert risk.tier_of(20) == "low"
    assert risk.tier_of(19) == "info"

    assert risk.meets_min_risk("info", "") is True
    assert risk.meets_min_risk("high", "medium") is True
    assert risk.meets_min_risk("low", "medium") is False
    assert risk.meets_min_risk("unknown-tier", "info") is False

    assert risk.sort_key({"risk_score": 80, "kind": "a", "node": "n"}) < risk.sort_key(
        {"risk_score": 40, "kind": "a", "node": "n"}
    )
    # Bool is not treated as int score
    assert risk.sort_key({"risk_score": True})[0] == 0


def test_active_exposure_nodes_and_local_env_nodes_edge_cases():
    assert risk.active_exposure_nodes({"nodes": [], "edges": []}) == frozenset()
    assert risk.local_env_nodes({"nodes": [], "edges": [], "gaps": []}) == frozenset()

    # Chain longer than _MAX_HOPS stops cleanly; blank src/dst edges are skipped
    nodes = [{"id": "route:.:r", "kind": "route"}] + [
        {"id": f"n{i}", "kind": "env"} for i in range(10)
    ]
    edges = [
        {"src": "", "dst": "n0", "kind": "reads"},
        {"src": "route:.:r", "dst": "n0", "kind": "reads"},
        {"src": "n0", "dst": "n1", "kind": "unrelated-edge"},
    ] + [{"src": f"n{i}", "dst": f"n{i + 1}", "kind": "bound-to"} for i in range(9)]
    # Add cycle back edge to cover already-visited branch
    edges.append({"src": "n1", "dst": "route:.:r", "kind": "bound-to"})
    reached = risk.active_exposure_nodes({"nodes": nodes, "edges": edges})
    assert "n0" in reached
    assert "n5" in reached
    assert "n6" not in reached

    # Local env: mixed gitignored + tracked is NOT local; blank src/node skipped
    local = risk.local_env_nodes(
        {
            "edges": [
                {"src": "", "dst": "f", "kind": "set-in", "attrs": {"gitignored": "yes"}},
                {
                    "src": "env:.:MIXED",
                    "dst": "f1",
                    "kind": "set-in",
                    "attrs": {"gitignored": "yes"},
                },
                {"src": "env:.:MIXED", "dst": "f2", "kind": "set-in", "attrs": {}},
                {
                    "src": "env:.:ONLY_GITIGNORED",
                    "dst": "f1",
                    "kind": "set-in",
                    "attrs": {"gitignored": "yes"},
                },
            ],
            "gaps": [
                {"kind": "no-binding-read", "node": "", "local_signals": [".env"]},
                {"kind": "no-binding-read", "node": "env:.:GAP_LOCAL", "local_signals": [".env"]},
                {"kind": "not-in-store", "node": "aws-sm:x", "local_signals": ["ignored"]},
            ],
        }
    )
    assert local == frozenset({"env:.:ONLY_GITIGNORED", "env:.:GAP_LOCAL"})


def test_score_finding_modifiers_and_clamping():
    doc = _sample_risk_graph()
    active = risk.active_exposure_nodes(doc)
    local = risk.local_env_nodes(doc)
    assert "aws-sm:prod/stripe" in active
    assert "env:.:OPENAI_API_KEY" in active
    assert "env:.:LOCAL_TOKEN" in local

    # Broken secret reachable from workload + 3 places -> 75 + 10 + 5 = 90 (critical)
    tier, score, reasons = risk.score_finding(
        {
            "kind": "not-in-store",
            "node": "aws-sm:prod/stripe",
            "places": [
                {"file": "a", "line": 1},
                {"file": "b", "line": 2},
                {"file": "c", "line": 3},
            ],
        },
        active_nodes=active,
        local_nodes=local,
    )
    assert tier == "critical" and score == 90
    assert "reaches active workload or route" in reasons
    assert "referenced in multiple locations" in reasons

    # Dead secret confirmed never retrieved -> 45 + 10 = 55 (medium)
    tier2, score2, reasons2 = risk.score_finding(
        {"kind": "no-reference-read", "node": "aws-sm:prod/dead-never", "retrieved": "never"}
    )
    assert tier2 == "medium" and score2 == 55
    assert "confirmed never retrieved by store probe" in reasons2

    # Local dev spelled-like-key env mitigated by -15 -> 35 - 15 = 20 (low)
    tier3, score3, reasons3 = risk.score_finding(
        {"kind": "set-in-file", "node": "env:.:LOCAL_TOKEN", "rank": "spelled"},
        active_nodes=active,
        local_nodes=local,
    )
    assert tier3 == "low" and score3 == 20
    assert "local/gitignored development env" in reasons3

    # Clamping at 100 and 0
    tier_hi, score_hi, _ = risk.score_finding(
        {
            "kind": "key-in-file",
            "node": "file:.:hardcoded.py",
            "places": [{"file": "a", "line": 1}] * 3,
        },
        active_nodes={"file:.:hardcoded.py"},
    )
    assert tier_hi == "critical" and score_hi == 100
    tier_lo, score_lo, _ = risk.score_finding(
        {"kind": "no-binding-read", "node": "env:.:PLAIN", "rank": "rest"},
        active_nodes={"env:.:PLAIN"},
        local_nodes={"env:.:PLAIN"},
    )
    assert tier_lo == "info" and score_lo == 0

    # Unknown kind fallback
    tier_unk, score_unk, _ = risk.score_finding({"kind": "not-probed", "node": "aws-sm:x"})
    assert tier_unk == "low" and score_unk == 25


def test_audit_by_risk_and_min_risk_across_all_formats(tmp_path: Path, capsys):
    doc = _sample_risk_graph()
    # Add in_use and copies so all footer sections of _format_by_risk are exercised
    doc["nodes"] += [
        {"id": "aws-sm:prod/live", "kind": "aws-secretsmanager", "attrs": {}},
        {"id": "vault:[secret]prod/live", "kind": "vault", "attrs": {}},
        {"id": "credential:live-key", "kind": "credential", "attrs": {}},
    ]
    doc["edges"] += [
        {
            "src": "file:.:app/live.py",
            "dst": "aws-sm:prod/live",
            "kind": "mentions",
            "evidence": [{"file": "app/live.py", "line": 1, "reader": "written"}],
        },
        {
            "src": "aws-sm:prod/live",
            "dst": "credential:live-key",
            "kind": "copy-of",
            "evidence": [{"file": "copies.toml", "line": 1, "reader": "copies.statement"}],
        },
        {
            "src": "vault:[secret]prod/live",
            "dst": "credential:live-key",
            "kind": "copy-of",
            "evidence": [{"file": "copies.toml", "line": 1, "reader": "copies.statement"}],
        },
    ]
    graph_path = tmp_path / "graph.json"
    graph_path.write_text(scan.to_json(doc), encoding="utf-8")

    with pytest.raises(ValueError, match="sort_by must be"):
        audit.structured(doc, sort_by="invalid")

    # --by-risk text view
    assert main(["audit", str(graph_path), "--by-risk"]) == 0
    by_risk_out = capsys.readouterr().out
    assert "Critical (" in by_risk_out
    assert "[critical 95] key-in-file" in by_risk_out
    assert "[critical 90] not-in-store" in by_risk_out
    assert "[high 70] no-binding-read" in by_risk_out
    assert "In use (" in by_risk_out
    assert "Copies of one credential (" in by_risk_out
    assert "Config in secrets (" in by_risk_out
    assert by_risk_out.index("Critical (") < by_risk_out.index("High (")

    # --min-risk high drops medium/low/info findings in text, JSON, CSV, SARIF, OTel
    assert main(["audit", str(graph_path), "--min-risk", "high"]) == 0
    min_text = capsys.readouterr().out
    assert "below high omitted" in min_text
    assert "PLAIN_FLAG" not in min_text
    assert "aws-sm:prod/stripe" in min_text

    assert (
        main(["audit", str(graph_path), "--format", "json", "--by-risk", "--min-risk", "high"]) == 0
    )
    parsed = json.loads(capsys.readouterr().out)
    scores = [f["risk_score"] for f in parsed["findings"]]
    assert scores == sorted(scores, reverse=True)
    assert all(f["risk"] in ("critical", "high") for f in parsed["findings"])
    assert parsed["counts"]["filtered_below_min_risk"] > 0

    assert main(["audit", str(graph_path), "--format", "csv", "--by-risk"]) == 0
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert rows[0]["risk"] == "critical"
    assert int(rows[0]["risk_score"]) >= int(rows[-1]["risk_score"])

    assert main(["audit", str(graph_path), "--format", "sarif", "--min-risk", "high"]) == 0
    sarif_doc = json.loads(capsys.readouterr().out)
    results = sarif_doc["runs"][0]["results"]
    assert all(r["properties"]["risk"] in ("critical", "high") for r in results)
    assert all(isinstance(r["properties"]["riskScore"], int) for r in results)
    assert all(r["properties"]["riskReasons"] for r in results)

    assert main(["audit", str(graph_path), "--format", "otel", "--min-risk", "high"]) == 0
    otel_doc = json.loads(capsys.readouterr().out)
    otel_records = otel_doc["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
    first_attrs = {a["key"]: a["value"] for a in otel_records[0]["attributes"]}
    assert "keylineage.risk" in first_attrs
    assert "keylineage.risk.score" in first_attrs

    # Direct sarif._to_sarif tolerates items without risk_score / risk_reasons
    direct = sarif.audit_sarif(doc, min_risk="critical")
    assert len(direct["runs"][0]["results"]) == 2
    assert evidence.audit_json(doc, sort_by="risk")
