"""Narrow non-secret filtering for GitHub Actions `secrets.*`, sink overrides, probes, naming, CLI, and UI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import write_tree

from keylineage.audit import audit, findings
from keylineage.cli import main
from keylineage.model import MARKER_KEY, is_non_secret_name
from keylineage.naming.check import evaluate
from keylineage.naming.policy import load_policy_bytes
from keylineage.scan import scan
from keylineage.ui import page

REPO = "github.com/acme/api"


@pytest.mark.parametrize(
    "name",
    [
        "DOCKER_USERNAME",
        "DOCKER_USER",
        "ALERT_EMAIL",
        "AWS_REGION",
        "AWS_ZONE",
        "APP_PORT",
        "DEPLOY_BUCKET",
        "DOCKER_REGISTRY",
        "GCP_PROJECT_ID",
        "AWS_ACCOUNT_ID",
        "GITHUB_ORG",
        "MY_ORGANIZATION",
        "IMAGE_REPO",
        "APP_REPOSITORY",
        "SERVICE_NAMESPACE",
        "DEPLOY_CLUSTER",
    ],
)
def test_is_non_secret_name_matches_plain_config_names(name: str):
    assert is_non_secret_name(name) is True


@pytest.mark.parametrize(
    "name",
    [
        "DATABASE_URL",
        "REDIS_URI",
        "SENTRY_DSN",
        "SLACK_WEBHOOK_URL",
        "SLACK_WEBHOOK",
        "DB_CONNECTION_STRING",
        "API_ENDPOINT",
        "DATABRICKS_HOST",
        "DOCKER_PASSWORD",
        "API_KEY",
        "TOKEN_USER",
        "SECRET_REGION",
        "PASSWORD_EMAIL",
        "CREDENTIAL_ID",
        "PRIVATE_KEY_NAME",
        "AUTH_USER",
        "GITHUB_TOKEN",
        "___",
    ],
)
def test_is_non_secret_name_never_matches_urls_endpoints_hosts_or_credentials(name: str):
    assert is_non_secret_name(name) is False


def _gh_probe(entries: list[str]) -> dict:
    return {
        MARKER_KEY: "probe",
        "schema": 1,
        "kind": "github-actions-secrets",
        "host": "github.com",
        "as": "octo",
        "started_at": "2026-01-01T00:00:00Z",
        "finished_at": "2026-01-01T00:00:01Z",
        "complete": True,
        "file": "gh.json",
        "repositories": [
            {
                "repository": "acme/api",
                "outcome": "listed",
                "secrets": [{"name": n, "updated_at": "2026-01-01T00:00:00Z"} for n in entries],
                "environments": {"outcome": "listed", "names": []},
                "environment_secrets": [],
            }
        ],
        "organisations": [],
        "problems": [],
    }


def test_actions_non_secret_excluded_by_default_surfaced_in_config_in_secrets_and_never_called_dead_by_probe(
    tmp_path: Path,
):
    workflow = """name: ci
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      DOCKER_USERNAME: ${{ secrets.DOCKER_USERNAME }}
      DATABASE_URL: ${{ secrets.DATABASE_URL }}
      API_TOKEN: ${{ secrets.API_TOKEN }}
    steps:
      - run: echo "$DOCKER_USERNAME $DATABASE_URL $API_TOKEN"
"""
    root = write_tree(
        tmp_path,
        {
            f"{REPO}/.github/workflows/ci.yml": workflow,
            f"{REPO}/.git/HEAD": "ref: refs/heads/main\n",
            "github.com/acme/other/.git/HEAD": "ref: refs/heads/main\n",
            "github.com/acme/other/app.py": "x = 1\n",
        },
    )
    probe = _gh_probe(["DOCKER_USERNAME", "DATABASE_URL", "API_TOKEN"])
    document = scan(root, probes=[probe])

    nodes_by_id = {n["id"]: n for n in document["nodes"]}
    assert nodes_by_id[f"gh-secret:{REPO}:DOCKER_USERNAME"]["attrs"].get("non_secret") == "yes"
    assert nodes_by_id[f"gh-secret:{REPO}:DATABASE_URL"]["attrs"].get("non_secret") is None
    assert nodes_by_id[f"gh-secret:{REPO}:API_TOKEN"]["attrs"].get("non_secret") is None

    # Probe reconciliation stayed intact: DOCKER_USERNAME is NOT reported as dead (no-reference-read)
    assert [g for g in document["gaps"] if g["kind"] == "no-reference-read"] == []

    default_findings = findings(document)
    assert len(default_findings["config_in_secrets"]) == 1
    assert default_findings["config_in_secrets"][0]["node"] == f"gh-secret:{REPO}:DOCKER_USERNAME"
    assert all("DOCKER_USERNAME" not in item["node"] for item in default_findings["in_use"])

    text = audit(document)
    assert "2 store entries in use" in text
    assert "Config in secrets (1):" in text
    assert "DOCKER_USERNAME" in text

    included = audit(document, include_non_secrets=True)
    assert "3 store entries in use" in included
    assert "Config in secrets" not in included

    # Filtering audit to a different repository excludes other repos' config_in_secrets
    other = findings(document, repository="github.com/acme/other")
    assert other["config_in_secrets"] == []


def test_sink_override_keeps_non_secret_looking_name_as_real_secret_when_sent_to_credential_sink(
    tmp_path: Path,
):
    workflow = """name: ci
on: push
jobs:
  login:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/login-action@v3
        with:
          username: ${{ secrets.DOCKER_USERNAME }}
          password: ${{ secrets.DOCKER_USER }}
"""
    document = scan(write_tree(tmp_path, {".github/workflows/ci.yml": workflow}))
    nodes_by_id = {n["id"]: n for n in document["nodes"]}
    # username sink -> stays non_secret
    assert nodes_by_id["gh-secret:.:DOCKER_USERNAME"]["attrs"].get("non_secret") == "yes"
    # password sink -> credential sink overrides non-secret classification!
    assert nodes_by_id["gh-secret:.:DOCKER_USER"]["attrs"].get("non_secret") is None


def test_custom_non_secret_flag_and_naming_policy_exclude_from_compliance(tmp_path: Path, capsys):
    workflow = """name: ci
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      DOCKER_USERNAME: ${{ secrets.DOCKER_USERNAME }}
      CUSTOM_TENANT_CODE: ${{ secrets.CUSTOM_TENANT_CODE }}
      REAL_API_KEY: ${{ secrets.REAL_API_KEY }}
    steps:
      - run: echo "$DOCKER_USERNAME $CUSTOM_TENANT_CODE $REAL_API_KEY"
"""
    root = write_tree(
        tmp_path,
        {
            ".github/workflows/ci.yml": workflow,
            "app.py": (
                "import os\n"
                "def run():\n"
                '    return os.environ["DOCKER_USERNAME"] + os.environ["CUSTOM_TENANT_CODE"] + os.environ["REAL_API_KEY"]\n'
            ),
        },
    )
    document = scan(root, non_secrets=["CUSTOM_TENANT_CODE"])
    nodes_by_id = {n["id"]: n for n in document["nodes"]}
    assert nodes_by_id["gh-secret:.:CUSTOM_TENANT_CODE"]["attrs"].get("non_secret") == "yes"

    # Naming policy: non_secret nodes and [naming].non_secrets are excluded from compliance checks
    policy = load_policy_bytes(
        b'[naming]\nsegments = ["provider", "purpose"]\nnon_secrets = ["CUSTOM_TENANT_CODE"]\n'
    )
    report = evaluate(document, policy)
    checked_names = {item["name"] for item in report["items"]}
    not_checked_names = {item["name"] for item in report["not_checked"]}
    assert "REAL_API_KEY" in checked_names
    assert "DOCKER_USERNAME" not in checked_names
    assert "CUSTOM_TENANT_CODE" not in checked_names
    assert "CUSTOM_TENANT_CODE" in not_checked_names

    # CLI flags: --non-secret on scan/audit/ui and --include-non-secrets on audit
    assert main(["scan", str(root), "--json", "-", "--non-secret", "CUSTOM_TENANT_CODE"]) == 0
    saved = json.loads(capsys.readouterr().out)
    assert any(
        n["attrs"].get("non_secret") == "yes"
        for n in saved["nodes"]
        if n["attrs"].get("name") == "CUSTOM_TENANT_CODE"
    )

    assert main(["audit", str(root), "--non-secret", "CUSTOM_TENANT_CODE"]) == 0
    out_default = capsys.readouterr().out
    assert "Config in secrets (2):" in out_default

    assert (
        main(["audit", str(root), "--non-secret", "CUSTOM_TENANT_CODE", "--include-non-secrets"])
        == 0
    )
    out_all = capsys.readouterr().out
    assert "Config in secrets" not in out_all

    # UI embeds non_secret flag and toggle
    html = page(saved)
    assert 'id="show-non-secrets"' in html
    assert "config_in_secrets" in html
    assert '"non_secret":"yes"' in html

    # Saved graph + --non-secret on `ui` is rejected cleanly (not silently ignored)
    graph_file = tmp_path / "saved.json"
    graph_file.write_text(json.dumps(saved), encoding="utf-8")
    assert (
        main(["ui", str(graph_file), "--non-secret", "X", "--out", str(tmp_path / "p.html")]) == 1
    )
    assert "already" in capsys.readouterr().err.lower()
