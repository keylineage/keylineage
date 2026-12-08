"""Tests for the Teller declarative YAML reader (`readers/teller.py`)."""

from __future__ import annotations

from pathlib import Path

from conftest import edges, node_ids, write_tree
from test_invariants import check as check_invariants

from keylineage.audit import audit
from keylineage.lines import LineIndex
from keylineage.model import Facts
from keylineage.readers import teller
from keylineage.scan import scan
from keylineage.whouses import render as render_who_uses
from keylineage.whouses import resolve as resolve_who_uses
from keylineage.whouses import who_uses


def test_teller_all_providers_tera_substitution_and_mapping_directions(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            ".teller.yml": """\
project: billing
opts:
  stage: prod
  region: us-west-2
  vault_ns: finance/
  gcp_project: acme-prod-123

providers:
  hashicorp_vault:
    opts:
      address: https://vault.prod.internal:8200
      namespace: "{{vault_ns}}"
    env:
      STRIPE_SECRET_KEY:
        path: secret/data/{{project}}/{{stage}}/stripe
        field: api_key
      VAULT_SHORT_KEY: secret/data/{{project}}/short#token
    maps:
      - id: db_creds
        path: secret/data/{{project}}/{{stage}}/db
        keys:
          password: DB_PASSWORD
          username: "=="

  aws_secretsmanager:
    opts:
      region: "{{region}}"
    env:
      AWS_SM_PLAIN:
        path: "{{project}}/{{stage}}/jwt"
        field: signing_key
      AWS_SM_ARN_KEY:
        path: arn:aws:secretsmanager:us-east-1:123456789012:secret:shared/api-AbCdEf
        field: token
    env_sync:
      path: "{{project}}/{{stage}}/synced"
      keys:
        remote_secret: SYNCED_SECRET
      remap:
        remapped_src: REMAPPED_TARGET

  aws_ssm:
    opts:
      region: "{{region}}"
    env:
      SSM_TOKEN: /{{project}}/{{stage}}/ssm_token

  google_secretmanager:
    opts:
      project: "{{gcp_project}}"
    env:
      GCP_API_KEY: "{{project}}-api-key"
      GCP_RES_KEY: projects/other-proj-999/secrets/cross-secret/versions/latest

  azure_keyvault:
    opts:
      vault: acme-kv
    env:
      AZURE_SECRET: db-conn
      AZURE_URI_SECRET: https://other-kv.vault.azure.net/secrets/uri-secret

  dotenv:
    env:
      LOCAL_DEV_KEY: .env.local

  cyberark:
    env:
      CYBERARK_TOKEN:
        path: safe/billing/token
        field: password
""",
            "app.py": """\
import os

a = os.environ["STRIPE_SECRET_KEY"]
b = os.environ["VAULT_SHORT_KEY"]
c = os.environ["DB_PASSWORD"]
d = os.environ["username"]
e = os.environ["AWS_SM_PLAIN"]
f = os.environ["AWS_SM_ARN_KEY"]
g = os.environ["SYNCED_SECRET"]
h = os.environ["REMAPPED_TARGET"]
i = os.environ["SSM_TOKEN"]
j = os.environ["GCP_API_KEY"]
k = os.environ["GCP_RES_KEY"]
m = os.environ["AZURE_SECRET"]
n = os.environ["AZURE_URI_SECRET"]
o = os.environ["LOCAL_DEV_KEY"]
p = os.environ["CYBERARK_TOKEN"]
""",
        },
    )
    doc = scan(root)
    check_invariants(doc, root)

    bound = {(e["src"], e["dst"]) for e in edges(doc, "bound-to")}
    assert ("env:.:STRIPE_SECRET_KEY", "vault:secret/data/billing/prod/stripe#api_key") in bound
    assert ("env:.:VAULT_SHORT_KEY", "vault:secret/data/billing/short#token") in bound
    # maps.keys maps remote source key (left) -> target env var (right), with `==` preserving source name!
    assert ("env:.:DB_PASSWORD", "vault:secret/data/billing/prod/db#password") in bound
    assert ("env:.:username", "vault:secret/data/billing/prod/db#username") in bound
    assert ("env:.:AWS_SM_PLAIN", "aws-sm:billing/prod/jwt#signing_key") in bound
    assert (
        "env:.:AWS_SM_ARN_KEY",
        "aws-sm:arn:aws:secretsmanager:us-east-1:123456789012:secret:shared/api-AbCdEf#token",
    ) in bound
    # env_sync.keys and env_sync.remap also map remote source key -> target env var!
    assert ("env:.:SYNCED_SECRET", "aws-sm:billing/prod/synced#remote_secret") in bound
    assert ("env:.:REMAPPED_TARGET", "aws-sm:billing/prod/synced#remapped_src") in bound
    assert ("env:.:SSM_TOKEN", "aws-ssm:/billing/prod/ssm_token") in bound
    assert ("env:.:GCP_API_KEY", "gcp-sm:acme-prod-123/billing-api-key") in bound
    assert ("env:.:GCP_RES_KEY", "gcp-sm:other-proj-999/cross-secret") in bound
    assert ("env:.:AZURE_SECRET", "azure-kv:acme-kv/db-conn") in bound
    assert ("env:.:AZURE_URI_SECRET", "azure-kv:other-kv/uri-secret") in bound
    assert (
        "env:.:CYBERARK_TOKEN",
        "external:.:teller/cyberark:safe/billing/token#password",
    ) in bound

    # dotenv provider emits a Place (`set-in`) rather than a remote store entry.
    set_in = {(e["src"], e["dst"]) for e in edges(doc, "set-in")}
    assert ("env:.:LOCAL_DEV_KEY", "file:.teller.yml") in set_in

    # Unknown provider cyberark emits an explanatory Unresolved item alongside the external node.
    assert len(doc["unresolved"]) == 1
    assert "cyberark" in doc["unresolved"][0]["reason"]

    entry_id = resolve_who_uses(doc, "billing/prod/stripe#api_key")
    assert "env:.:STRIPE_SECRET_KEY" in render_who_uses(who_uses(doc, entry_id))
    assert "store entries in use" in audit(doc)


def test_teller_aws_region_probe_scoping(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            ".teller.yaml": """\
providers:
  aws_secretsmanager:
    opts:
      region: eu-central-1
    env:
      API_KEY:
        path: prod/api
        field: key
""",
        },
    )
    us_only_probe = {
        "keylineage": "probe",
        "kind": "aws-secrets",
        "account": "123456789012",
        "complete": True,
        "finished_at": "2026-01-01T00:00:00Z",
        "regions": [
            {
                "region": "us-east-1",
                "secrets": {"outcome": "listed", "asked_at": "2026-01-01T00:00:00Z", "entries": []},
                "parameters": {
                    "outcome": "listed",
                    "asked_at": "2026-01-01T00:00:00Z",
                    "entries": [],
                },
            }
        ],
    }
    doc = scan(root, probes=[us_only_probe])
    assert any(g["kind"] == "not-probed" and "eu-central-1" in g["detail"] for g in doc["gaps"])


def test_teller_dynamic_sync_unresolved_and_malformed_inputs(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            ".teller.yml": """\
opts:
  bad_tpl: "{{missing_opt}}"
providers:
  not_a_map: "skip"
  vault:
    env:
      MISSING_VAR_PATH: "{{unknown_var}}/secret"
      DYN_ENV_PATH: "$RUNTIME/secret"
      EMPTY_ENTRY: {}
      123_BAD_TARGET:
        path: secret/data/whole_only
      BAD_VAULT_PATH:
        path: "secret/with spaces"
    maps:
      - "not-a-map"
      - path: secret/data/whole_map
      - path: "{{unresolved_map}}/path"
      - path: secret/data/bad_keys
        keys:
          src_bad: "123-invalid-env"
    env_sync:
      - path: secret/data/whole_sync
      - "not-a-map"
  aws_secretsmanager:
    opts:
      region: "INVALID REGION!"
    env:
      BAD_SM: "bad secret spaces"
  aws_ssm:
    env:
      BAD_SSM: "bad ssm spaces"
  gcp_secretmanager:
    opts:
      project: "BAD_PROJECT!"
    env:
      BARE_GCP: my-gcp-secret
      BAD_GCP: "bad gcp spaces"
      UNWRITTEN_PROJ_GCP: projects/-/secrets/unwritten-sec
  azure_keyvault:
    opts:
      vault: "https://url-vault.vault.azure.net/"
    env:
      URL_KV_SEC: valid-secret
      BAD_KV_SEC: "bad_underscore_name"
  azure_kv_bare:
    env:
      EXT_BAD_KEY: "bad spaces"
  dotenv:
    maps:
      - path: .env.shared
        keys:
          SRC_DOT: DST_DOT
    env_sync:
      path: .env.all
""",
        },
    )
    doc = scan(root)
    check_invariants(doc, root)

    # Whole-secret mentions recorded for dynamic maps / env_sync without static keys, and invalid target env name.
    vault_ids = node_ids(doc, "vault")
    assert "vault:secret/data/whole_only" in vault_ids
    assert "vault:secret/data/whole_map" in vault_ids
    assert "vault:secret/data/whole_sync" in vault_ids
    assert "gcp-sm:my-gcp-secret" in node_ids(doc, "gcp-secretmanager")
    assert "gcp-sm:unwritten-sec" in node_ids(doc, "gcp-secretmanager")
    assert "azure-kv:url-vault/valid-secret" in node_ids(doc, "azure-keyvault")

    reasons = {u["reason"] for u in doc["unresolved"]}
    assert any("bulk sync fetches all keys" in r for r in reasons)
    assert any("computed or missing" in r for r in reasons)
    assert any("target environment variable name is computed or invalid" in r for r in reasons)


def test_teller_yaml_errors_and_non_mapping_documents():
    # Empty file, scalar root, YAML syntax error, and overly deep YAML.
    f_empty = Facts()
    teller.read(".teller.yml", "", ".", f_empty)
    assert not f_empty.notes and not f_empty.nodes

    f_scalar = Facts()
    teller.read(".teller.yml", "just-a-string\n", ".", f_scalar, LineIndex("just-a-string\n"))
    assert not f_scalar.notes and not f_scalar.nodes

    f_no_provs = Facts()
    teller.read(".teller.yml", "project: demo\nproviders: []\n", ".", f_no_provs)
    assert not f_no_provs.nodes

    f_err = Facts()
    teller.read(".teller.yml", "providers:\n  :\n    - [\n", ".", f_err)
    assert any(n.kind == "yaml-error" for n in f_err.notes)

    deep = "[" * 1200 + "]" * 1200 + "\n"
    f_deep = Facts()
    teller.read(".teller.yml", deep, ".", f_deep)
    assert any(n.kind == "yaml-too-deep" for n in f_deep.notes)

    # Bare azure_keyvault without vault name, slash vault/secret form, bad field, provider-level dynamic opts,
    # GCP/Azure/SSM maps & whole sync variants, computed provider kind, and non-scalar/non-map env entry.
    f_bare_kv = Facts()
    txt = """\
providers:
  dyn_kind:
    kind: "{{missing_kind}}"
  azure_keyvault:
    opts:
      vault: "{{missing_vault}}"
    env:
      KV_BARE: my-secret
      KV_SLASH: my-vault/slash-secret
      BAD_FIELD:
        path: my-vault/sec
        field: "bad field!"
      SEQ_SPEC: [1, 2]
      123_BAD_KV: "not a valid kv"
    maps:
      - path: https://m-kv.vault.azure.net/
        keys:
          s1: KV_MAP_URL
      - path: https://m-kv.vault.azure.net/secrets/whole-sec
        keys:
          j1: KV_MAP_URI
      - path: m-kv
        keys:
          s2: KV_MAP_VAULT
      - path: sub/prefix
        keys:
          s3: KV_MAP_FALLBACK
      - path: https://m-kv.vault.azure.net/secrets/sync-uri
      - path: m-kv
  google_secretmanager:
    maps:
      - path: projects/my-proj-123/secrets/full-sec
        keys:
          prop1: GCP_MAP_FULL
      - path: projects/my-proj-123/locations/us-east1
        keys:
          sec1: GCP_MAP_PROJ
      - path: bare-prefix
        keys:
          sec2: GCP_MAP_BARE
      - path: projects/my-proj-123
        keys:
          "{{missing_src}}": GCP_MISSING_SRC
  aws_ssm:
    maps:
      - path: /prod/app
        keys:
          tok: SSM_MAPPED
    env_sync:
      path: /prod/bulk
  dotenv:
    env:
      123_BAD_DOT: .env
  vault:
    env_sync:
      path: "bad spaces"
"""
    teller.read(".teller.yml", txt, ".", f_bare_kv)
    assert "azure-kv:my-secret" in f_bare_kv.nodes
    assert "azure-kv:my-vault/slash-secret" in f_bare_kv.nodes
    assert "azure-kv:m-kv/s1" in f_bare_kv.nodes
    assert "azure-kv:m-kv/whole-sec" in f_bare_kv.nodes
    assert "azure-kv:m-kv/s2" in f_bare_kv.nodes
    assert "azure-kv:m-kv/sync-uri" in f_bare_kv.nodes
    assert "gcp-sm:my-proj-123/full-sec" in f_bare_kv.nodes
    assert "gcp-sm:my-proj-123@us-east1/sec1" in f_bare_kv.nodes
    assert "aws-ssm:/prod/app/tok" in f_bare_kv.nodes
