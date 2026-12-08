"""Narrow non-secret filtering for GitHub Actions `secrets.*`, sink overrides, probes, naming, CLI, and UI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import write_tree

from keylineage import copies
from keylineage.audit import audit, findings
from keylineage.cli import main
from keylineage.model import (
    MARKER_KEY,
    ends_as_key,
    is_non_secret_name,
    literal_shape,
    may_embed_key,
)
from keylineage.naming.check import evaluate
from keylineage.naming.policy import load_policy_bytes
from keylineage.scan import scan
from keylineage.ui import data as ui_data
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
        "OKTA_DOMAIN",
        "AUTH0_DOMAIN",
        "DB_NAME",
        "DATABASE_NAME",
        "PGDATABASE",
        "POSTGRES_DB",
        "APP_NAME",
        "SERVICE_NAME",
        "LOG_LEVEL",
        "NODE_ENV",
        "APP_ENV",
        "MY_RAILS_ENV",
        "DEPLOY_STAGE",
        "SMOKE_TIMEOUT",
        "RAG_PAGE_SIZE",
        "TENANT_ID",
        "SNOWFLAKE_WAREHOUSE",
        "SQS_QUEUE",
        "KAFKA_TOPIC",
        "ENTERPRISE_URL",
        "API_URL",
        "BASE_URL",
        "REDIRECT_URI",
        "DATABRICKS_HOST",
        "REDIS_HOST",
        "API_HOSTNAME",
        "API_ENDPOINT",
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
        "DOCKER_PASSWORD",
        "API_KEY",
        "TOKEN_USER",
        "SECRET_REGION",
        "PASSWORD_EMAIL",
        "CREDENTIAL_ID",
        "PRIVATE_KEY_NAME",
        "AUTH_USER",
        "AUTH_DOMAIN",
        "OKTA_API_TOKEN",
        "OKTA_CLIENT_SECRET",
        "DB_PASSWORD",
        "SECRET_NAME",
        "TOKEN_TTL",
        "APP_DB",
        # A bare ENV is as often a whole dotenv file of credentials as an environment's name.
        "ENV",
        "PROD_ENV",
        "prod/myapp/env",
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


def test_literal_shape_classifies_domains_origins_regions_and_log_levels():
    assert literal_shape("acme.okta.com") == "domain"
    assert literal_shape("svc.default.svc.cluster.local") == "domain"
    assert literal_shape("https://acme.okta.com") == "origin"
    assert literal_shape("http://localhost:8080/") == "origin"
    assert literal_shape("us-east-1") == "region"
    assert literal_shape("europe-west4") == "region"
    assert literal_shape("DEBUG") == "log-level"
    assert literal_shape("info") == "log-level"
    # Never misclassify webhooks, URLs with auth/query, JWTs, or arbitrary dotted words
    for raw in (
        "https://hooks.slack.com/services/T00/B00/XXXX",
        "https://user:pass@acme.okta.com",
        "https://acme.okta.com?sig=abc",
        "eyJhbGci.eyJzdWI.SflKxw",
        "secret.val",
        "sk-live-abc",
    ):
        assert literal_shape(raw) == ""


def test_plain_env_reads_and_local_config_literals_filtered_from_ui_and_k8s_values_parsed(
    tmp_path: Path,
):
    root = write_tree(
        tmp_path,
        {
            "app.py": (
                "import os\n"
                "def run():\n"
                '    a = os.environ["OKTA_DOMAIN"]\n'
                '    b = os.environ["DB_NAME"]\n'
                '    c = os.environ["AUTH_DOMAIN"]\n'
                '    d = os.environ["OKTA_ISSUER"]\n'
                '    e = os.environ["FEATURE_FLAG"]\n'
                '    f = os.environ["DB_PASSWORD"]\n'
                '    g = os.environ["OPENAI_API_KEY"]\n'
                '    h = os.environ["HANDED_K8S"]\n'
                '    i = os.environ["EMPTY_K8S"]\n'
                '    j = os.environ["CI_DOMAIN"]\n'
                '    k = os.environ["BK_DOMAIN"]\n'
                "    return a + b + c + d + e + f + g + h + i + j + k\n"
            ),
            ".env": "AUTH_DOMAIN=acme.okta.com\nOPENAI_API_KEY=20\n",
            "deploy.yaml": (
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n"
                "  template:\n    spec:\n      containers:\n        - name: api\n          env:\n"
                "            - name: OKTA_ISSUER\n              value: https://acme.okta.com\n"
                "            - name: HANDED_K8S\n              value: $(OTHER)\n"
                "            - name: EMPTY_K8S\n              value: ''\n"
                "            - name: SKIP_HELM\n              value: '{{ .Values.x }}'\n"
                "            - name: FROM_CM\n              valueFrom:\n                configMapKeyRef:\n                  name: cfg\n                  key: k\n"
            ),
            ".github/workflows/ci.yml": (
                "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    env:\n"
                "      CI_DOMAIN: acme.okta.com\n    steps:\n      - run: python app.py\n"
            ),
            ".buildkite/pipeline.yml": (
                "env:\n  BK_DOMAIN: acme.okta.com\nsteps:\n  - command: python app.py\n"
            ),
        },
    )
    document = scan(root)
    nodes_by_id = {n["id"]: n for n in document["nodes"]}

    for name in ("OKTA_DOMAIN", "DB_NAME", "AUTH_DOMAIN", "OKTA_ISSUER", "CI_DOMAIN", "BK_DOMAIN"):
        assert nodes_by_id[f"env:.:{name}"]["attrs"].get("non_secret") == "yes"
    # Real secrets & reviewed vendor keys are never marked non-secret even if given a number in .env
    assert nodes_by_id["env:.:DB_PASSWORD"]["attrs"].get("non_secret") is None
    assert nodes_by_id["env:.:OPENAI_API_KEY"]["attrs"].get("non_secret") is None

    # UI hides both tagged non-secrets and unbound plain config (`FEATURE_FLAG`), keeping secrets visible
    hidden = set(ui_data(document)["non_secrets"])
    assert {
        "env:.:OKTA_DOMAIN",
        "env:.:DB_NAME",
        "env:.:AUTH_DOMAIN",
        "env:.:OKTA_ISSUER",
        "env:.:FEATURE_FLAG",
    } <= hidden
    assert "env:.:DB_PASSWORD" not in hidden
    assert "env:.:OPENAI_API_KEY" not in hidden


def test_secret_store_config_entries_and_bound_envs_tagged_across_stores_with_sink_override(
    tmp_path: Path,
):
    root = write_tree(
        tmp_path,
        {
            "repo-a/.git/HEAD": "ref: refs/heads/main\n",
            "repo-a/app.py": (
                "import os\n"
                "from openai import OpenAI\n"
                "def run():\n"
                '    unused_domain = os.environ["OKTA_DOMAIN"]\n'
                '    sso = os.environ["MY_SSO"]\n'
                '    alias_key = os.environ["MY_API_KEY"]\n'
                '    db = os.environ["DB_NAME"]\n'
                '    pw = os.environ["DB_PASSWORD"]\n'
                '    OpenAI(api_key=os.environ["SNEAKY_DOMAIN"])\n'
                "    return sso + alias_key + db + pw\n"
            ),
            "repo-a/deploy.yaml": (
                "apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata:\n  name: aws\nspec:\n"
                "  provider:\n    aws:\n      service: SecretsManager\n      region: us-east-1\n---\n"
                "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: app\nspec:\n"
                "  secretStoreRef:\n    name: aws\n    kind: SecretStore\n"
                "  target:\n    name: app-secrets\n"
                "  data:\n"
                "    - secretKey: OKTA_DOMAIN\n      remoteRef:\n        key: prod/app\n        property: OKTA_DOMAIN\n"
                "    - secretKey: DB_NAME\n      remoteRef:\n        key: prod/app\n        property: DB_NAME\n"
                "    - secretKey: DB_PASSWORD\n      remoteRef:\n        key: prod/app\n        property: DB_PASSWORD\n"
                "    - secretKey: SNEAKY_DOMAIN\n      remoteRef:\n        key: prod/app\n        property: SNEAKY_DOMAIN\n---\n"
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n"
                "  template:\n    spec:\n      containers:\n        - name: api\n          env:\n"
                "            - name: OKTA_DOMAIN\n              valueFrom:\n                secretKeyRef:\n                  name: app-secrets\n                  key: OKTA_DOMAIN\n"
                "            - name: MY_SSO\n              valueFrom:\n                secretKeyRef:\n                  name: app-secrets\n                  key: OKTA_DOMAIN\n"
                "            - name: MY_API_KEY\n              valueFrom:\n                secretKeyRef:\n                  name: app-secrets\n                  key: OKTA_DOMAIN\n"
                "            - name: DB_NAME\n              valueFrom:\n                secretKeyRef:\n                  name: app-secrets\n                  key: DB_NAME\n"
                "            - name: DB_PASSWORD\n              valueFrom:\n                secretKeyRef:\n                  name: app-secrets\n                  key: DB_PASSWORD\n"
                "            - name: SNEAKY_DOMAIN\n              valueFrom:\n                secretKeyRef:\n                  name: app-secrets\n                  key: SNEAKY_DOMAIN\n"
            ),
            "repo-a/stores.yaml": (
                "ssm: '{{resolve:ssm-secure:/prod/okta_domain}}'\n"
                "kv: '@Microsoft.KeyVault(VaultName=kv-prod;SecretName=okta-domain)'\n"
                "gcp: 'projects/my-proj/secrets/okta-domain/versions/latest'\n"
                "dbx: '{{secrets/app-scope/OKTA_DOMAIN}}'\n"
                "avp: '<path:secret/data/app#OKTA_DOMAIN>'\n"
            ),
            "repo-a/kv.yaml": (
                "apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata:\n  name: az\nspec:\n"
                "  provider:\n    azurekv:\n      vaultUrl: https://kv-prod.vault.azure.net\n---\n"
                "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: az-cert\nspec:\n"
                "  secretStoreRef:\n    name: az\n    kind: SecretStore\n"
                "  target:\n    name: az-cert-sec\n"
                "  data:\n"
                "    - secretKey: CERT\n      remoteRef:\n        key: cert/okta-domain\n"
            ),
            "repo-a/ext.yaml": (
                "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: ext\nspec:\n"
                "  secretStoreRef:\n    name: missing-store\n    kind: SecretStore\n"
                "  target:\n    name: ext-sec\n"
                "  data:\n"
                "    - secretKey: DOM\n      remoteRef:\n        key: prod/okta_domain\n"
                "    - secretKey: DBN\n      remoteRef:\n        key: prod/app\n        property: DB_NAME\n"
            ),
            "repo-a/vault.yaml": (
                "apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata:\n  name: v\nspec:\n"
                "  provider:\n    vault:\n      server: https://vault.example.com\n      path: secret\n      version: v2\n---\n"
                "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: vs\nspec:\n"
                "  secretStoreRef:\n    name: v\n    kind: SecretStore\n"
                "  target:\n    name: v-sec\n"
                "  data:\n"
                "    - secretKey: DOM\n      remoteRef:\n        key: app/okta_domain\n"
                "    - secretKey: DBN\n      remoteRef:\n        key: app/config\n        property: DB_NAME\n"
            ),
            "repo-b/.git/HEAD": "ref: refs/heads/main\n",
            "repo-b/other.py": "x = 1\n",
        },
    )
    document = scan(root)
    nodes_by_id = {n["id"]: n for n in document["nodes"]}

    # Bound non-secret config in K8s Secrets & AWS SM gets tagged; parent Secret & real passwords stay secrets
    assert nodes_by_id["env:repo-a:OKTA_DOMAIN"]["attrs"].get("non_secret") == "yes"
    assert nodes_by_id["env:repo-a:DB_NAME"]["attrs"].get("non_secret") == "yes"
    assert nodes_by_id["env:repo-a:MY_SSO"]["attrs"].get("non_secret") == "yes"
    assert nodes_by_id["env:repo-a:MY_API_KEY"]["attrs"].get("non_secret") is None
    assert (
        nodes_by_id["k8s-secret:repo-a:_/app-secrets#OKTA_DOMAIN"]["attrs"].get("non_secret")
        == "yes"
    )
    assert (
        nodes_by_id["k8s-secret:repo-a:_/app-secrets#DB_NAME"]["attrs"].get("non_secret") == "yes"
    )
    assert nodes_by_id["aws-sm:prod/app#OKTA_DOMAIN"]["attrs"].get("non_secret") == "yes"
    assert nodes_by_id["aws-sm:prod/app#DB_NAME"]["attrs"].get("non_secret") == "yes"
    assert nodes_by_id["k8s-secret:repo-a:_/app-secrets"]["attrs"].get("non_secret") is None
    assert (
        nodes_by_id["k8s-secret:repo-a:_/app-secrets#DB_PASSWORD"]["attrs"].get("non_secret")
        is None
    )
    assert nodes_by_id["aws-sm:prod/app#DB_PASSWORD"]["attrs"].get("non_secret") is None
    assert nodes_by_id["env:repo-a:DB_PASSWORD"]["attrs"].get("non_secret") is None

    # Sink override propagates through bound-to & synced-from: SNEAKY_DOMAIN sent to OpenAI stays a secret!
    assert nodes_by_id["env:repo-a:SNEAKY_DOMAIN"]["attrs"].get("non_secret") is None
    assert (
        nodes_by_id["k8s-secret:repo-a:_/app-secrets#SNEAKY_DOMAIN"]["attrs"].get("non_secret")
        is None
    )
    assert nodes_by_id["aws-sm:prod/app#SNEAKY_DOMAIN"]["attrs"].get("non_secret") is None

    # Other store kinds (SSM, Azure KV secret vs cert, GCP SM, Databricks, AVP, External, Vault)
    assert nodes_by_id["aws-ssm:/prod/okta_domain"]["attrs"].get("non_secret") == "yes"
    assert nodes_by_id["azure-kv:kv-prod/okta-domain"]["attrs"].get("non_secret") == "yes"
    assert (
        nodes_by_id["azure-kv:kv-prod/certificate:okta-domain"]["attrs"].get("non_secret") is None
    )
    assert nodes_by_id["gcp-sm:my-proj/okta-domain"]["attrs"].get("non_secret") == "yes"
    assert nodes_by_id["databricks:app-scope/OKTA_DOMAIN"]["attrs"].get("non_secret") == "yes"
    assert nodes_by_id["avp:secret/data/app#OKTA_DOMAIN"]["attrs"].get("non_secret") == "yes"
    # A whole entry named by a path (Vault, Secrets Manager, a store not read) is not judged by its path's last part
    assert (
        nodes_by_id["external:repo-a:SecretStore/missing-store:prod/okta_domain"]["attrs"].get(
            "non_secret"
        )
        is None
    )
    assert (
        nodes_by_id["external:repo-a:SecretStore/missing-store:prod/app#DB_NAME"]["attrs"].get(
            "non_secret"
        )
        == "yes"
    )
    assert nodes_by_id["vault:[secret]app/okta_domain"]["attrs"].get("non_secret") is None
    assert nodes_by_id["vault:[secret]app/config#DB_NAME"]["attrs"].get("non_secret") == "yes"
    # ... until the operator states it is configuration
    stated = {n["id"]: n for n in scan(root, non_secrets=["okta_domain"])["nodes"]}
    for whole in (
        "external:repo-a:SecretStore/missing-store:prod/okta_domain",
        "vault:[secret]app/okta_domain",
    ):
        assert stated[whole]["attrs"].get("non_secret") == "yes"

    # Unused read of bound non-secret OKTA_DOMAIN is not flagged as dead secret code
    assert all(
        g.get("name") != "OKTA_DOMAIN" for g in document["gaps"] if g["kind"] == "read-not-used"
    )

    # Naming policy excludes bound non-secret env vars from compliance items
    policy = load_policy_bytes(b'[naming]\nsegments = ["provider", "purpose"]\n')
    report = evaluate(document, policy)
    assert "OKTA_DOMAIN" not in {i["name"] for i in report["items"]}
    assert "DB_NAME" not in {i["name"] for i in report["items"]}
    assert "DB_PASSWORD" in {i["name"] for i in report["items"]}

    # Audit surfaces non-secret store entries under config_in_secrets and scopes cleanly by repository
    f_all = findings(document)
    cfg_nodes = {item["node"] for item in f_all["config_in_secrets"]}
    assert {
        "k8s-secret:repo-a:_/app-secrets#OKTA_DOMAIN",
        "aws-sm:prod/app#OKTA_DOMAIN",
    } <= cfg_nodes
    f_a = findings(document, repository="repo-a")
    assert {item["node"] for item in f_a["config_in_secrets"]} >= {
        "k8s-secret:repo-a:_/app-secrets#OKTA_DOMAIN",
        "aws-sm:prod/app#OKTA_DOMAIN",
    }
    f_b = findings(document, repository="repo-b")
    assert f_b["config_in_secrets"] == []


def test_parent_multi_field_vault_and_aws_secrets_are_never_marked_non_secret(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "app.py": (
                "import boto3, hvac\n"
                'boto3.client("secretsmanager").get_secret_value(SecretId="prod/app_domain")["SecretString"]\n'
                'hvac.Client().secrets.kv.v2.read_secret_version(mount_point="secret", path="app/domain")\n'
            ),
            "deploy.yaml": (
                "apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata:\n  name: aws\nspec:\n"
                "  provider:\n    aws:\n      service: SecretsManager\n      region: us-east-1\n---\n"
                "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: a\nspec:\n"
                "  secretStoreRef:\n    name: aws\n    kind: SecretStore\n"
                "  target:\n    name: s\n"
                "  data:\n"
                "    - secretKey: PW\n      remoteRef:\n        key: prod/app_domain\n        property: password\n"
            ),
            "vault.yaml": (
                "apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata:\n  name: v\nspec:\n"
                "  provider:\n    vault:\n      server: https://vault.example.com\n      path: secret\n      version: v2\n---\n"
                "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: vs\nspec:\n"
                "  secretStoreRef:\n    name: v\n    kind: SecretStore\n"
                "  target:\n    name: vs\n"
                "  data:\n"
                "    - secretKey: PW\n      remoteRef:\n        key: app/domain\n        property: password\n"
            ),
        },
    )
    aws_probe = {
        MARKER_KEY: "probe",
        "schema": "1.0",
        "kind": "aws-secrets",
        "account": "123456789012",
        "complete": True,
        "file": "aws.json",
        "regions": [
            {
                "region": "us-east-1",
                "secrets": {
                    "outcome": "listed",
                    "entries": [
                        {
                            "name": "prod/app_domain",
                            "arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/app_domain-AbCdEf",
                            "changed": "2026-01-01T00:00:00Z",
                            "accessed": "",
                            "deleted": "",
                            "credential": "",
                        }
                    ],
                },
                "parameters": {"outcome": "listed", "entries": []},
            }
        ],
        "problems": [],
    }
    vault_probe = {
        MARKER_KEY: "probe",
        "schema": "1.0",
        "kind": "vault-kv",
        "address": "https://vault.example.com",
        "complete": True,
        "file": "vault.json",
        "mounts": [
            {
                "mount": "secret",
                "version": "2",
                "folders": [{"path": "", "outcome": "listed"}],
                "secrets": [{"path": "app/domain", "updated_at": "2026-01-01T00:00:00Z"}],
            }
        ],
        "problems": [],
    }
    document = scan(root, probes=[aws_probe, vault_probe])
    nodes_by_id = {n["id"]: n for n in document["nodes"]}
    # Both parent secrets have `#password` children (`in-secret`), so neither parent is marked non_secret,
    # not even when the operator states its name is configuration
    assert nodes_by_id["aws-sm:prod/app_domain"]["attrs"].get("non_secret") is None
    assert nodes_by_id["vault:[secret]app/domain"]["attrs"].get("non_secret") is None
    stated = scan(root, probes=[aws_probe, vault_probe], non_secrets=["app_domain", "domain"])
    stated_by_id = {n["id"]: n for n in stated["nodes"]}
    assert stated_by_id["aws-sm:prod/app_domain"]["attrs"].get("non_secret") is None
    assert stated_by_id["vault:[secret]app/domain"]["attrs"].get("non_secret") is None


@pytest.mark.parametrize(
    ("name", "ends", "embeds"),
    [
        ("DB_PASSWORD", True, False),
        ("apiKey", True, False),
        ("GITHUBTOKEN", True, False),
        ("BASIC_AUTH", True, False),
        ("AUTH_DOMAIN", False, False),
        ("TOKEN_TTL", False, False),
        ("DATABASE_URL", False, True),
        ("databaseUrl", False, True),
        ("SENTRY_DSN", False, True),
        ("SLACK_WEBHOOK", False, True),
        ("SLACK_WEBHOOK_URL", False, True),
        ("REDIS_HOST", False, False),
        ("DATABRICKS_HOST", False, False),
        ("ENTERPRISE_URL", False, False),
        ("API_ENDPOINT", False, False),
        ("MONGO_URI", False, True),
        ("DB_CONNECTION_STRING", False, True),
        ("dbConnectionString", False, True),
        ("FEATURE_FLAG", False, False),
        ("URL_PREFIX", False, False),
        ("", False, False),
        ("__", False, False),
    ],
)
def test_a_name_that_ends_as_a_key_or_may_carry_one_inside_is_told_apart(
    name: str, ends: bool, embeds: bool
):
    assert ends_as_key(name) is ends
    assert may_embed_key(name) is embeds


def test_a_name_that_may_hold_a_key_is_never_cleared_or_hidden_for_its_spelling_or_a_plain_value(
    tmp_path: Path,
):
    names = [
        "DB_PASSWORD",
        "API_TOKEN",
        "TOKEN_TTL",
        "AUTH_DOMAIN",
        "DATABASE_URL",
        "SENTRY_DSN",
        "SLACK_WEBHOOK_URL",
        "REDIS_HOST",
        "ENTERPRISE_URL",
        "DB_CONNECTION_STRING",
        "BASE_URL",
        "FEATURE_FLAG",
        "LISTED_FLAG",
        # A key a vendor's own package reads, though nothing in its name says so.
        "NEW_RELIC_PROXY_PASS",
    ]
    root = write_tree(
        tmp_path,
        {
            "app.py": "import os\n"
            + "".join(f'v{at} = os.environ["{name}"]\n' for at, name in enumerate(names)),
            ".env": (
                "DB_PASSWORD=123456\n"
                "API_TOKEN=true\n"
                "TOKEN_TTL=3600\n"
                "AUTH_DOMAIN=acme.okta.com\n"
                "DATABASE_URL=postgres://user:pass@host/db\n"
                "BASE_URL=https://acme.okta.com\n"
            ),
        },
    )
    document = scan(root)
    tagged = {
        n["attrs"]["name"]
        for n in document["nodes"]
        if n["kind"] == "env" and n["attrs"].get("non_secret") == "yes"
    }

    # A name that ends as a key is a key though its value is a number or a yes: `123456` is a password too.
    # One that only says key on the way (`TOKEN_TTL`, `AUTH_DOMAIN`) is cleared by a plain value, as are pure URLs/hosts.
    assert tagged == {"TOKEN_TTL", "AUTH_DOMAIN", "BASE_URL", "REDIS_HOST", "ENTERPRISE_URL"}

    hidden = {node.rsplit(":", 1)[-1] for node in ui_data(document)["non_secrets"]}
    # Hidden: what is tagged, and a plain name nothing binds. Shown: a password, and what often carries a key inside it.
    assert hidden == {
        "TOKEN_TTL",
        "AUTH_DOMAIN",
        "BASE_URL",
        "REDIS_HOST",
        "ENTERPRISE_URL",
        "FEATURE_FLAG",
        "LISTED_FLAG",
    }

    # A name the policy lists as a key (`[naming.keys]`) is shown, whatever it is called.
    policy = load_policy_bytes(
        b'[naming]\nsegments = ["provider", "purpose"]\n\n'
        b'[naming.keys."LISTED_FLAG"]\nprovider = "acme"\n'
    )
    with_policy = {node.rsplit(":", 1)[-1] for node in ui_data(document, policy)["non_secrets"]}
    assert with_policy == hidden - {"LISTED_FLAG"}


def test_store_field_url_under_database_parent_stays_secret_while_plain_url_is_non_secret(
    tmp_path: Path,
):
    root = write_tree(
        tmp_path,
        {
            "job.json": (
                "{\n"
                '  "DB_URL": "{{secrets/database/url}}",\n'
                '  "APP_URL": "{{secrets/app/enterprise_url}}"\n'
                "}\n"
            ),
        },
    )
    nodes = {n["id"]: n for n in scan(root)["nodes"]}
    assert nodes["databricks:database/url"]["attrs"].get("non_secret") is None
    assert nodes["databricks:app/enterprise_url"]["attrs"].get("non_secret") == "yes"


def test_a_dotenv_secret_is_not_config_for_ending_in_env(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            ".github/workflows/ci.yml": (
                "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                '      - run: echo "$DOTENV" > .env\n        env:\n'
                "          DOTENV: ${{ secrets.PROD_ENV }}\n"
                "          NODE_ENV: ${{ secrets.NODE_ENV }}\n"
            ),
            "stores.yaml": "ssm: '{{resolve:ssm-secure:/prod/myapp/env}}'\n",
        },
    )
    nodes_by_id = {n["id"]: n for n in scan(root)["nodes"]}

    assert nodes_by_id["gh-secret:.:PROD_ENV"]["attrs"].get("non_secret") is None
    assert nodes_by_id["aws-ssm:/prod/myapp/env"]["attrs"].get("non_secret") is None
    assert nodes_by_id["gh-secret:.:NODE_ENV"]["attrs"].get("non_secret") == "yes"


def test_a_whole_secret_named_by_a_path_is_config_only_when_stated_and_a_copy_of_a_credential_never(
    tmp_path: Path,
):
    root = write_tree(
        tmp_path / "repo",
        {
            "app.py": (
                "import boto3\n"
                'boto3.client("secretsmanager").get_secret_value(SecretId="prod/rds/app-user")["SecretString"]\n'
            ),
            "stores.yaml": (
                "ssm: '{{resolve:ssm-secure:/prod/ci/deploy-user}}'\n"
                "sm: '{{resolve:secretsmanager:prod/app:SecretString:USERNAME}}'\n"
            ),
        },
    )

    def tags(**stated: object) -> dict[str, str | None]:
        document = scan(root, **stated)  # type: ignore[arg-type]
        return {
            n["id"]: n["attrs"].get("non_secret")
            for n in document["nodes"]
            if n["kind"].startswith("aws-")
        }

    # The last part of a path says what a secret is for, not what it holds: `prod/rds/app-user` is a login.
    # A field and a single-value parameter are still judged by name.
    assert tags() == {
        "aws-sm:prod/rds/app-user": None,
        "aws-sm:prod/app#USERNAME": "yes",
        "aws-ssm:/prod/ci/deploy-user": "yes",
    }
    assert tags(non_secrets=["app-user"])["aws-sm:prod/rds/app-user"] == "yes"

    # What the operator states is a copy of a credential is one, with its fields, whatever it is called:
    # the copies are known before anything is tagged.
    statement = tmp_path / "copies.toml"
    statement.write_text(
        '[copies]\niam-deploy = ["aws-ssm:/prod/ci/deploy-user", "aws-sm:prod/app"]\n'
    )
    assert tags(copies=copies.load(str(statement))) == {
        "aws-sm:prod/rds/app-user": None,
        "aws-sm:prod/app": None,
        "aws-sm:prod/app#USERNAME": None,
        "aws-ssm:/prod/ci/deploy-user": None,
    }


def _external_secret(name: str, target: str, rows: list[tuple[str, str]]) -> str:
    return (
        "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n"
        f"  name: {name}\nspec:\n  secretStoreRef:\n    name: aws\n    kind: SecretStore\n"
        f"  target:\n    name: {target}\n  data:\n"
        + "".join(
            f"    - secretKey: {key}\n      remoteRef:\n        key: prod/app\n        property: {field}\n"
            for key, field in rows
        )
        + "---\n"
    )


def _deployment(name: str, rows: list[tuple[str, str, str]]) -> str:
    return (
        f"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {name}\nspec:\n"
        "  template:\n    spec:\n      containers:\n        - name: c\n          env:\n"
        + "".join(
            f"            - name: {env}\n              valueFrom:\n                secretKeyRef:\n"
            f"                  name: {secret}\n                  key: {key}\n"
            for env, secret, key in rows
        )
        + "---\n"
    )


def test_what_is_synced_from_an_entry_sent_as_a_key_is_a_key_under_any_name(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "app.py": (
                "import os\n"
                "from openai import OpenAI\n"
                "def run():\n"
                '    OpenAI(api_key=os.environ["SNEAKY_DOMAIN"])\n'
                '    return os.environ["MY_DOMAIN"] + os.environ["OKTA_DOMAIN"]\n'
            ),
            "deploy.yaml": (
                "apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata:\n  name: aws\nspec:\n"
                "  provider:\n    aws:\n      service: SecretsManager\n      region: us-east-1\n---\n"
                + _external_secret(
                    "a",
                    "app-secrets",
                    [("SNEAKY_DOMAIN", "SNEAKY_DOMAIN"), ("OKTA_DOMAIN", "OKTA_DOMAIN")],
                )
                # The same remote field, synced a second time under a name that looks like configuration.
                + _external_secret("b", "other-secrets", [("PLAIN_DOMAIN", "SNEAKY_DOMAIN")])
                + _deployment(
                    "api",
                    [
                        ("SNEAKY_DOMAIN", "app-secrets", "SNEAKY_DOMAIN"),
                        ("OKTA_DOMAIN", "app-secrets", "OKTA_DOMAIN"),
                    ],
                )
                + _deployment("worker", [("MY_DOMAIN", "other-secrets", "PLAIN_DOMAIN")])
            ),
        },
    )
    tags = {n["id"]: n["attrs"].get("non_secret") for n in scan(root)["nodes"]}

    # SNEAKY_DOMAIN is sent as a key, so the field it comes from is one: what else is synced from that field,
    # and the name bound to it, hold the same key.
    assert tags["aws-sm:prod/app#SNEAKY_DOMAIN"] is None
    assert tags["k8s-secret:.:_/other-secrets#PLAIN_DOMAIN"] is None
    assert tags["env:.:MY_DOMAIN"] is None
    # The field beside it is still configuration.
    assert tags["aws-sm:prod/app#OKTA_DOMAIN"] == "yes"
    assert tags["k8s-secret:.:_/app-secrets#OKTA_DOMAIN"] == "yes"
    assert tags["env:.:OKTA_DOMAIN"] == "yes"


def test_a_reference_that_will_not_resolve_stays_broken_for_an_entry_that_looks_like_config(
    tmp_path: Path,
):
    root = write_tree(
        tmp_path,
        {
            "vault.yaml": (
                "apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata:\n  name: v\nspec:\n"
                "  provider:\n    vault:\n      server: https://vault.example.com\n      path: secret\n      version: v2\n---\n"
                "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: vs\nspec:\n"
                "  secretStoreRef:\n    name: v\n    kind: SecretStore\n"
                "  target:\n    name: v-sec\n"
                "  data:\n"
                "    - secretKey: DBN\n      remoteRef:\n        key: app/config\n        property: DB_NAME\n"
                "    - secretKey: REG\n      remoteRef:\n        key: app/held\n        property: AWS_REGION\n"
            ),
        },
    )
    vault_probe = {
        MARKER_KEY: "probe",
        "schema": "1.0",
        "kind": "vault-kv",
        "address": "https://vault.example.com",
        "complete": True,
        "file": "vault.json",
        "mounts": [
            {
                "mount": "secret",
                "version": "2",
                "folders": [{"path": "", "outcome": "listed"}],
                "secrets": [{"path": "app/held", "updated_at": "2026-01-01T00:00:00Z"}],
            }
        ],
        "problems": [],
    }
    document = scan(root, probes=[vault_probe])
    missing, held = "vault:[secret]app/config#DB_NAME", "vault:[secret]app/held#AWS_REGION"
    tags = {n["id"]: n["attrs"].get("non_secret") for n in document["nodes"]}
    assert tags[missing] == tags[held] == "yes"
    assert [(g["kind"], g["node"]) for g in document["gaps"] if g["node"] == missing] == [
        ("not-in-store", missing)
    ]

    # The store has no `app/config`: the reference is broken at deploy time whatever it would have held,
    # and what the store does not hold is not "stored in a secret store".
    found = findings(document)
    assert [item["node"] for item in found["config_in_secrets"]] == [held]
    text = audit(document)
    assert "Broken references (1)" in text
    assert f"    {missing}   vault.yaml:25" in text
    assert "Config in secrets (1)" in text

    # A finding about how an entry is used, not whether it resolves, is still left out for configuration.
    document["gaps"].append({"kind": "no-reference-read", "node": held, "detail": "x"})
    document["gaps"].append({"kind": "not-usable", "node": held, "detail": "disabled"})
    kinds = {
        (g["kind"], g["node"])
        for g in document["gaps"]
        if (g["kind"], g["node"]) in {("no-reference-read", held), ("not-usable", held)}
    }
    assert len(kinds) == 2
    again = audit(document)
    assert "Broken references (2)" in again
    assert "Referenced, and the store holds it disabled or past its expiry (1)" in again
    assert "Dead candidates (3)" in again
    assert "Config in secrets (1)" in again


def test_a_dead_read_of_configuration_bound_to_a_secret_is_not_flagged_and_a_templated_value_is_no_place(
    tmp_path: Path,
):
    root = write_tree(
        tmp_path,
        {
            "app.py": (
                "import os\n"
                "def run():\n"
                '    unused_name = os.environ["DB_NAME"]\n'
                '    unused_password = os.environ["DB_PASSWORD"]\n'
                '    return os.environ["SKIP_HELM"] + os.environ["LOG_LEVEL"]\n'
            ),
            "deploy.yaml": (
                _deployment("api", [("DB_NAME", "db", "blob"), ("DB_PASSWORD", "db", "blob")])[:-4]
                + "            - name: SKIP_HELM\n              value: '{{ .Values.x }}'\n"
                + "            - name: LOG_LEVEL\n              value: info\n"
            ),
        },
    )
    document = scan(root)
    tags = {n["id"]: n["attrs"].get("non_secret") for n in document["nodes"]}

    # DB_NAME is configuration by its name, though the Secret key it is bound to (`blob`) is not:
    # a read of it nothing uses is no dead read of a secret, and one of the password beside it is.
    assert tags["env:.:DB_NAME"] == "yes"
    assert tags["k8s-secret:.:_/db#blob"] is None
    assert {g["name"] for g in document["gaps"] if g["kind"] == "read-not-used"} == {"DB_PASSWORD"}

    # A value a template fills is not a value written: only the literal is a place the name is set in.
    set_in = {e["src"] for e in document["edges"] if e["kind"] == "set-in"}
    assert set_in == {"env:.:LOG_LEVEL"}
