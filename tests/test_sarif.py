"""SARIF 2.1.0 output for `keylineage audit` and `keylineage pr-check`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_gcp import gcloud, probed  # noqa: F401
from test_prcheck import change  # noqa: F401

from keylineage import __version__, audit, diff, prcheck, sarif, scan
from keylineage.cli import main
from keylineage.gcp_probe import load as load_gcp_probe
from keylineage.model import MARKER_KEY, MARKER_PREFIX, SCHEMA


def _assert_valid_sarif(doc: dict) -> dict:
    """Assert core OASIS SARIF 2.1.0 and GitHub Code Scanning structural invariants."""
    assert set(doc.keys()) <= {
        "$schema",
        "version",
        "runs",
        "inlineExternalProperties",
        "properties",
    }
    assert MARKER_KEY not in doc
    assert doc["$schema"] == sarif.SARIF_SCHEMA
    assert doc["version"] == "2.1.0"
    assert isinstance(doc["runs"], list) and len(doc["runs"]) == 1
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "keylineage"
    assert driver["version"] == __version__
    assert driver["informationUri"] == sarif.TOOL_URI
    rules = driver["rules"]
    rule_ids = [r["id"] for r in rules]
    assert len(rule_ids) == len(set(rule_ids))
    for rule in rules:
        assert rule["name"]
        assert rule["shortDescription"]["text"]
        assert rule["fullDescription"]["text"]
        assert rule["help"]["text"]
        assert rule["helpUri"] == sarif.HELP_URI
        assert rule["defaultConfiguration"]["level"] in ("error", "warning", "note")
        assert "security" in rule["properties"]["tags"]
        assert float(rule["properties"]["security-severity"]) > 0
    for result in run["results"]:
        assert result["ruleId"] == rules[result["ruleIndex"]]["id"]
        assert result["level"] in ("error", "warning", "note")
        assert result["message"]["text"]
        assert len(result["locations"]) == 1
        assert len(result["partialFingerprints"]["keylineage/finding/v1"]) == 32
    assert run["invocations"][0]["executionSuccessful"] is True
    return run


def test_audit_sarif_covers_broken_dead_not_known_only_dead_and_config_in_secrets():
    document = {
        MARKER_KEY: "graph",
        "schema": SCHEMA,
        "repositories": ["repo-a"],
        "files": {"read": 4},
        "nodes": [
            {"id": "aws-sm:prod/missing", "kind": "aws-secretsmanager", "attrs": {}},
            {"id": "aws-sm:prod/unused-store", "kind": "aws-secretsmanager", "attrs": {}},
            {"id": "aws-sm:prod/only-dead-secret", "kind": "aws-secretsmanager", "attrs": {}},
            {
                "id": "gh-org-secret:github.com/acme:ORG_ONLY_DEAD",
                "kind": "github-actions-secret",
                "attrs": {"level": "organisation", "visibility": "selected"},
            },
            {
                "id": "gh-secret:github.com/acme/repo-a:APP_REGION",
                "kind": "github-actions-secret",
                "attrs": {"non_secret": "yes"},
            },
            {"id": "k8s-secret:repo-a:_/app#dead", "kind": "k8s-secret", "attrs": {}},
            {"id": "env:repo-a:OPENAI_API_KEY", "kind": "env", "attrs": {"name": "OPENAI_API_KEY"}},
            {"id": "env:repo-a:PLAIN_FLAG", "kind": "env", "attrs": {"name": "PLAIN_FLAG"}},
            {"id": "env:repo-a:DEAD_VAR", "kind": "env", "attrs": {"name": "DEAD_VAR"}},
            {"id": "file:repo-a:app.py", "kind": "file", "attrs": {}},
            {"id": "aws-store:123456789012/us-east-1", "kind": "aws-store", "attrs": {}},
        ],
        "edges": [
            {
                "src": "file:repo-a:deploy.yaml",
                "dst": "aws-sm:prod/missing",
                "kind": "mentions",
                "evidence": [
                    {"file": "repo-a/deploy.yaml", "line": 12, "reader": "written", "text": "x"},
                    {"file": "./repo-a/deploy.yaml", "line": 12, "reader": "written", "text": "x"},
                    {"file": "repo-a/worker.yaml", "line": 7, "reader": "written", "text": "x"},
                    {"file": "repo-a/empty.yaml", "line": 0, "reader": "written", "text": "x"},
                    {"file": "aws.json", "line": 0, "reader": "probe.aws-secrets", "text": ""},
                ],
            },
            {
                "src": "aws-sm:prod/unused-store",
                "dst": "aws-store:123456789012/us-east-1",
                "kind": "in-store",
                "attrs": {"updated_at": "2026-01-10T00:00:00Z"},
                "evidence": [{"file": "aws.json", "line": 0, "reader": "probe.aws-secrets"}],
            },
            {
                "src": "k8s-secret:repo-a:_/app#dead",
                "dst": "aws-sm:prod/only-dead-secret",
                "kind": "synced-from",
                "evidence": [
                    {"file": "repo-a/es.yaml", "line": 22, "reader": "k8s", "text": "x"},
                ],
            },
            {
                "src": "aws-sm:prod/only-dead-secret",
                "dst": "aws-store:123456789012/us-east-1",
                "kind": "in-store",
                "attrs": {"updated_at": "2026-01-05T00:00:00Z"},
                "evidence": [{"file": "aws.json", "line": 0, "reader": "probe.aws-secrets"}],
            },
            {
                "src": "file:repo-a:.github/workflows/ci.yml",
                "dst": "gh-org-secret:github.com/acme:ORG_ONLY_DEAD",
                "kind": "mentions",
                "name": "UNUSED_ORG",
                "evidence": [
                    {
                        "file": "repo-a/.github/workflows/ci.yml",
                        "line": 9,
                        "reader": "actions",
                        "text": "x",
                    }
                ],
            },
            {
                "src": "file:repo-a:.github/workflows/ci.yml",
                "dst": "gh-secret:github.com/acme/repo-a:APP_REGION",
                "kind": "mentions",
                "evidence": [
                    {
                        "file": "repo-a/.github/workflows/ci.yml",
                        "line": 15,
                        "reader": "actions",
                        "text": "x",
                    }
                ],
            },
            {
                "src": "file:repo-a:app.py",
                "dst": "env:repo-a:OPENAI_API_KEY",
                "kind": "reads",
                "evidence": [{"file": "repo-a/app.py", "line": 3, "reader": "python", "text": "x"}],
            },
            {
                "src": "file:repo-a:app.py",
                "dst": "env:repo-a:PLAIN_FLAG",
                "kind": "reads",
                "evidence": [{"file": "repo-a/app.py", "line": 4, "reader": "python", "text": "x"}],
            },
        ],
        "gaps": [
            {
                "kind": "not-in-store",
                "node": "aws-sm:prod/missing",
                "detail": "referenced; store has no such entry",
            },
            {
                "kind": "key-in-file",
                "node": "file:repo-a:app.py",
                "detail": "password=super-secret-value written in file",
                "file": "repo-a/app.py",
                "line": 1,
            },
            {
                "kind": "no-reference-read",
                "node": "aws-sm:prod/unused-store",
                "written": "2026-01-10T00:00:00Z",
                "retrieved": "never",
                "detail": "stored and referenced by nothing read",
            },
            {
                "kind": "no-consumer-read",
                "node": "k8s-secret:repo-a:_/app#dead",
                "detail": "filled and read by no workload",
            },
            {
                "kind": "bound-not-named",
                "node": "gh-org-secret:github.com/acme:ORG_ONLY_DEAD",
                "name": "UNUSED_ORG",
                "repository": "repo-a",
                "detail": "bound as UNUSED_ORG; nothing reads it",
            },
            {
                "kind": "read-not-used",
                "node": "env:repo-a:DEAD_VAR",
                "name": "DEAD_VAR",
                "repository": "repo-a",
                "file": "repo-a/dead.py",
                "line": 18,
                "detail": "read in repo-a/dead.py:18 and never used",
            },
            {
                "kind": "no-binding-read",
                "node": "env:repo-a:OPENAI_API_KEY",
                "repository": "repo-a",
                "detail": "code reads it; nothing binds it",
            },
            {
                "kind": "no-binding-read",
                "node": "env:repo-a:PLAIN_FLAG",
                "repository": "repo-a",
                "detail": "code reads it; nothing binds it",
            },
            {
                "kind": "file-not-read",
                "node": "aws-sm:prod/missing",
                "files": ["repo-a/broken.yaml"],
                "detail": "file could not be read",
            },
            {
                "kind": "kustomization-not-applied",
                "node": "k8s-secret:repo-a:_/app#dead",
                "kustomization": "repo-a/kustomize/kustomization.yaml",
                "detail": "transform not applied",
            },
        ],
        "unresolved": [],
        "notes": [],
        "probes": [
            {
                "kind": "aws-secrets",
                "of": "123456789012",
                "as": "arn:aws:iam::123456789012:user/audit",
                "finished_at": "2026-01-12T00:00:00Z",
                "complete": True,
            }
        ],
    }

    doc = sarif.audit_sarif(document)
    run = _assert_valid_sarif(doc)
    by_rule: dict[str, list[dict]] = {}
    for res in run["results"]:
        by_rule.setdefault(res["ruleId"], []).append(res)

    # Broken reference with multiple places -> primary physicalLocation + relatedLocations
    (missing,) = by_rule["not-in-store"]
    assert missing["level"] == "error"
    assert missing["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "repo-a/deploy.yaml"},
        "region": {"startLine": 12},
    }
    assert len(missing["relatedLocations"]) == 2
    assert missing["relatedLocations"][0]["id"] == 1
    assert missing["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "repo-a/empty.yaml"
    )
    assert "region" not in missing["relatedLocations"][0]["physicalLocation"]

    # key-in-file scrubs secrets from detail and uses high security-severity
    (key_in_file,) = by_rule["key-in-file"]
    assert key_in_file["level"] == "error"
    assert "super-secret-value" not in key_in_file["message"]["text"]
    key_rule = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "key-in-file")
    assert key_rule["properties"]["security-severity"] == "8.5"

    # Store-only dead secret has logicalLocations without fabricated physicalLocation
    (unused_store,) = by_rule["no-reference-read"]
    assert unused_store["level"] == "warning"
    assert "physicalLocation" not in unused_store["locations"][0]
    assert unused_store["locations"][0]["logicalLocations"][0]["name"] == "aws-sm:prod/unused-store"
    assert unused_store["properties"]["written"] == "2026-01-10T00:00:00Z"
    assert unused_store["properties"]["retrieved"] == "never"

    # only-dead and organisation-only-dead are emitted with source places
    (only_dead,) = by_rule["only-dead"]
    assert only_dead["level"] == "warning"
    assert (
        only_dead["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "repo-a/es.yaml"
    )
    (org_only_dead,) = by_rule["organisation-only-dead"]
    assert org_only_dead["level"] == "note"
    assert org_only_dead["properties"]["visibility"] == "selected"

    # Ranked no-binding-read promotes proven key to warning while plain stays note
    nbr = {r["properties"]["node"]: r for r in by_rule["no-binding-read"]}
    assert nbr["env:repo-a:OPENAI_API_KEY"]["level"] == "warning"
    assert nbr["env:repo-a:OPENAI_API_KEY"]["properties"]["rank"] == "key"
    assert nbr["env:repo-a:PLAIN_FLAG"]["level"] == "note"

    # read-not-used uses direct file + line
    (dead_code,) = by_rule["read-not-used"]
    assert dead_code["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "repo-a/dead.py"},
        "region": {"startLine": 18},
    }

    # config-in-secrets included with repo location
    (cfg,) = by_rule["config-in-secrets"]
    assert cfg["level"] == "note"
    assert cfg["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "repo-a/.github/workflows/ci.yml"
    )

    # file-not-read and kustomization-not-applied fall back to their gap paths when no edge places match
    doc_fallback = {
        MARKER_KEY: "graph",
        "schema": SCHEMA,
        "repositories": ["repo-a"],
        "files": {"read": 1},
        "nodes": [],
        "edges": [],
        "gaps": [
            {"kind": "file-not-read", "node": "aws-sm:x", "files": ["repo-a/bad.yaml"]},
            {
                "kind": "kustomization-not-applied",
                "node": "k8s-secret:repo-a:_/x",
                "kustomization": "repo-a/kustomization.yaml",
            },
            {"kind": "read-not-used", "node": "env:repo-a:Z", "file": "repo-a/z.py", "line": "bad"},
        ],
        "unresolved": [],
        "notes": [],
        "probes": [],
    }
    fb_run = _assert_valid_sarif(sarif.audit_sarif(doc_fallback))
    fb_by_rule = {r["ruleId"]: r for r in fb_run["results"]}
    assert fb_by_rule["file-not-read"]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ] == ("repo-a/bad.yaml")
    assert fb_by_rule["kustomization-not-applied"]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"] == ("repo-a/kustomization.yaml")
    assert "region" not in fb_by_rule["read-not-used"]["locations"][0]["physicalLocation"]


def test_sarif_uri_normalization_and_unknown_rule_fallback():
    assert sarif._normalize_uri("charts/app/templates/deploy.yaml (rendered abcd1234)") == (
        "charts/app/templates/deploy.yaml"
    )
    assert sarif._normalize_uri("./a\\b\\c.py") == "a%5Cb%5Cc.py"
    assert sarif._normalize_uri("/leading/path.py") == "leading/path.py"
    assert sarif._normalize_uri("deploy/my app/config#1.yaml") == "deploy/my%20app/config%231.yaml"
    assert sarif._normalize_uri("../escape.py") == ""
    assert sarif._normalize_uri("app (copy)/main.py") == "app%20%28copy%29/main.py"
    assert sarif._normalize_uri("..hidden/main.py") == "..hidden/main.py"
    assert sarif._normalize_uri("back\\slash.py") == "back%5Cslash.py"
    assert sarif._normalize_uri("..") == ""
    assert sarif._normalize_uri("   ") == ""
    assert sarif._normalize_uri(".") == ""

    custom = sarif._to_sarif(
        [
            {
                "kind": "custom-check",
                "group": "other",
                "severity": "warning",
                "node": "env:.:FOO",
                "node_kind": "",
                "name": "",
                "repository": "",
                "detail": "",
                "places": [
                    {"file": "../bad.py", "line": 5},
                    {"file": "ok.py", "line": True},
                    {"file": "ok2.py", "line": 2},
                ],
            },
            {
                "kind": "custom-check",
                "group": "other",
                "severity": "warning",
                "node": "env:.:BAR",
                "node_kind": "",
                "name": "",
                "repository": "",
                "detail": "password=direct-unscrubbed-secret",
                "places": [{"file": "ok.py", "line": 9}],
            },
        ],
        command="audit",
        run_properties={},
    )
    run = _assert_valid_sarif(custom)
    assert run["tool"]["driver"]["rules"][0]["name"] == "CustomCheck"
    assert run["results"][0]["message"]["text"] == "env:.:FOO"
    assert "direct-unscrubbed-secret" not in run["results"][1]["message"]["text"]
    assert run["results"][0]["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "ok.py"}
    }
    assert run["results"][0]["relatedLocations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "ok2.py"},
        "region": {"startLine": 2},
    }


def test_sarif_fingerprint_is_stable_across_line_shifts():
    def make_doc(file: str, line: int) -> dict:
        return {
            MARKER_KEY: "graph",
            "schema": SCHEMA,
            "repositories": ["."],
            "files": {"read": 1},
            "nodes": [{"id": "env:.:API_KEY", "kind": "env", "attrs": {"name": "API_KEY"}}],
            "edges": [
                {
                    "src": f"file:.:{file}",
                    "dst": "env:.:API_KEY",
                    "kind": "reads",
                    "evidence": [{"file": file, "line": line, "reader": "python", "text": ""}],
                }
            ],
            "gaps": [{"kind": "no-binding-read", "node": "env:.:API_KEY", "detail": "unbound"}],
            "unresolved": [],
            "notes": [],
            "probes": [],
        }

    r1 = sarif.audit_sarif(make_doc("app.py", 10))["runs"][0]["results"][0]
    r2 = sarif.audit_sarif(make_doc("app.py", 42))["runs"][0]["results"][0]
    r3 = sarif.audit_sarif(make_doc("other.py", 10))["runs"][0]["results"][0]
    assert r1["partialFingerprints"] == r2["partialFingerprints"]
    assert r1["partialFingerprints"] != r3["partialFingerprints"]
    assert r1["locations"][0]["physicalLocation"]["region"]["startLine"] == 10
    assert r2["locations"][0]["physicalLocation"]["region"]["startLine"] == 42


def test_pr_check_sarif_and_json_formats_on_real_git_change(
    change,  # noqa: F811
    gcloud,  # noqa: F811
    tmp_path: Path,
    capsys,
):
    root, base = change
    probe_file = probed(tmp_path)

    # SARIF via CLI with --out
    sarif_out = tmp_path / "pr.sarif"
    code = main(
        [
            "pr-check",
            "--root",
            str(root),
            "--base",
            base,
            "--probe",
            str(probe_file),
            "--format",
            "sarif",
            "--out",
            str(sarif_out),
        ]
    )
    assert code == 1
    stdout_text = capsys.readouterr().out
    assert stdout_text == sarif_out.read_text(encoding="utf-8")
    sarif_doc = json.loads(stdout_text)
    run = _assert_valid_sarif(sarif_doc)
    assert run["properties"]["findingCount"] == 3
    assert run["properties"]["base"] == base
    by_rule = {r["ruleId"]: r for r in run["results"]}
    assert set(by_rule) == {"bound-not-named", "no-binding-read", "not-in-store"}
    assert by_rule["not-in-store"]["level"] == "error"
    assert by_rule["not-in-store"]["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "cloudbuild.yaml"},
        "region": {"startLine": 1},
    }
    assert by_rule["bound-not-named"]["level"] == "warning"
    assert by_rule["bound-not-named"]["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "deploy.yaml"},
        "region": {"startLine": 13},
    }
    assert by_rule["no-binding-read"]["level"] == "warning"
    assert by_rule["no-binding-read"]["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "app.py"},
        "region": {"startLine": 4},
    }

    # JSON via CLI
    json_out = tmp_path / "pr.json"
    code = main(
        [
            "pr-check",
            "--root",
            str(root),
            "--base",
            base,
            "--probe",
            str(probe_file),
            "--format",
            "json",
            "--out",
            str(json_out),
        ]
    )
    assert code == 1
    json_text = capsys.readouterr().out
    assert json_text.startswith(MARKER_PREFIX + '"pr-check"')
    parsed = json.loads(json_text)
    assert parsed["count"] == 3
    assert parsed["other_findings"] == 2
    assert len(parsed["findings"]) == 3
    assert {f["group"] for f in parsed["findings"]} == {"broken", "dead", "not-known"}

    # Clean diff (HEAD) exits 0 with empty SARIF results
    assert main(["pr-check", "--root", str(root), "--base", "HEAD", "--format", "sarif"]) == 0
    clean_doc = json.loads(capsys.readouterr().out)
    clean_run = _assert_valid_sarif(clean_doc)
    assert clean_run["results"] == []

    # Invalid output_format raises CheckError
    with pytest.raises(prcheck.CheckError, match="not a supported pr-check format"):
        prcheck.check(str(root), "HEAD", output_format="xml", probes=[load_gcp_probe(probe_file)])


def test_audit_cli_sarif_format_stdout_and_out_file(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import os\nos.environ['SECRET_API_KEY']\n", encoding="utf-8")

    # Stdout mode
    assert main(["audit", str(repo), "--format", "sarif"]) == 0
    out_text = capsys.readouterr().out
    run = _assert_valid_sarif(json.loads(out_text))
    assert any(r["ruleId"] == "no-binding-read" for r in run["results"])

    # --out mode writes file and prints nothing to stdout
    sarif_file = tmp_path / "audit.sarif"
    assert main(["audit", str(repo), "--format", "sarif", "--out", str(sarif_file)]) == 0
    assert capsys.readouterr().out == ""
    assert json.loads(sarif_file.read_text(encoding="utf-8")) == json.loads(out_text)


def test_pr_findings_excludes_probe_records_from_places():
    old = {"nodes": [], "edges": [], "gaps": []}
    new = {
        "nodes": [{"id": "aws-sm:prod/missing", "kind": "aws-secretsmanager"}],
        "edges": [
            {
                "src": "file:.:app.yaml",
                "dst": "aws-sm:prod/missing",
                "kind": "mentions",
                "evidence": [
                    {"file": "aws.json", "line": 0, "reader": "probe.aws-secrets", "text": ""},
                    {"file": "app.yaml", "line": 5, "reader": "written", "text": ""},
                ],
            }
        ],
        "gaps": [{"kind": "not-in-store", "node": "aws-sm:prod/missing", "detail": "missing"}],
    }
    report = diff.pr_findings(old, new)
    assert report["count"] == 1
    assert report["findings"][0]["places"] == [{"file": "app.yaml", "line": 5}]


def test_structured_audit_respects_repository_and_include_non_secrets_and_scan_skips_saved_outputs(
    tmp_path: Path,
):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import os\nos.environ['DB_PASSWORD']\n", encoding="utf-8")
    doc = scan.scan(str(repo))
    data = audit.structured(doc)
    assert data[MARKER_KEY] == "audit"
    assert data["counts"]["not_known"] >= 1
    with pytest.raises(ValueError, match="not a repository"):
        audit.structured(doc, repository="no-such-repo")

    # Saved audit.json and pr-check.json inside a repo are skipped by scan
    (repo / "audit.json").write_text(
        json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    pr_doc = diff.pr_findings({"gaps": []}, doc)
    (repo / "pr-check.json").write_text(
        json.dumps(pr_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    rescanned = scan.scan(str(repo))
    assert rescanned["files"]["read"] == 1
