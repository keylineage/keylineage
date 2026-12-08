"""Tests for Go/Consul/Vault template bindings, compound dotenv routing, vals/bank-vaults/sm://, and .envrc store bindings."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import edges, node_ids, places, write_tree

from keylineage.cli import _copies
from keylineage.lines import LineIndex
from keylineage.model import Facts
from keylineage.naming.plan import build_entries_plan
from keylineage.naming.policy import load_policy_bytes
from keylineage.readers import places as places_reader
from keylineage.readers import vault_template
from keylineage.scan import scan
from keylineage.walk import is_dotenv, is_envrc, routed


def test_vault_local_env_template_end_to_end_with_requests_put(tmp_path: Path):
    """The exact `.vault_local.env.template` + `requests.put` flow links Vault -> env -> endpoint."""
    root = write_tree(
        tmp_path,
        {
            ".vault_local.env.template": (
                'SENSITIVE_VAR={{ with secret "path/to/vault"}} {{.Data.data.ENV_VAR_NAME}}{{end}}\n'
                "PLAIN_SETTING=hello\n"
            ),
            "app.py": """\
import os
import requests

BASE_URL = "https://api.example.com"

def sync():
    token = os.environ["SENSITIVE_VAR"]
    requests.put(f"{BASE_URL}/v1/items", headers={"Authorization": f"Bearer {token}"})
""",
        },
    )
    document = scan(root)

    assert "vault:path/to/vault#ENV_VAR_NAME" in node_ids(document, "vault")
    # Single-line bare vault:path/to/vault mention is deduplicated by the field binding on the same line.
    assert "vault:path/to/vault" not in node_ids(document, "vault")
    assert "env:.:SENSITIVE_VAR" in node_ids(document, "env")
    assert ("env:.:SENSITIVE_VAR", "vault:path/to/vault#ENV_VAR_NAME") in [
        (e["src"], e["dst"]) for e in edges(document, "bound-to")
    ]
    assert ("env:.:SENSITIVE_VAR", "endpoint:PUT:api.example.com/v1/items") in [
        (e["src"], e["dst"]) for e in edges(document, "sent-to")
    ]
    assert document["unresolved"] == []


def test_vault_template_multiline_vars_index_kv1_backticks_and_unresolved(tmp_path: Path):
    text = """\
{{/* comment mentioning secret */}}
{{ end }}
{{}}
{{- with secret "secret/data/app" "version=2" -}}
export API_KEY="{{ .Data.data.api_key | trimSpace }}"
DB_PASS={{ index .Data.data "db-pass" }}
{{- if .Data.data.enabled }}
OPT_KEY={{ .Data.data.opt_key }}
{{- end }}
{{- with .Other }}
IGNORED={{ .Data.data.not_a_secret }}
{{- end }}
{{- end -}}
KV1_KEY={{ with secret `kv1/app` }}{{ .Data.token }}{{ end }}
KV1_IDX={{ with secret "kv1/idx" }}{{ get .Data `tok-key` }}{{ end }}
{{- $s := secret "secret/data/from-var" -}}
VAR_KEY={{ $s.Data.data.var_key }}
{{- $unused := secret "secret/data/unused-var" -}}
{{ $unused.Data.data.cert }}
{{- $dyn := secret $runtime_path -}}
MISSING_VAR={{ $unknown.Data.data.x }}
NO_BINDING_LINE
{{ .Data.data.outside }}
{{- with secret "bad path with spaces" -}}
BAD_PATH={{ .Data.data.x }}
{{- end -}}
"""
    root = write_tree(tmp_path, {"config.gotmpl": text})
    document = scan(root)

    mentions = [
        (e["name"], e["dst"], e["evidence"][0]["reader"]) for e in edges(document, "mentions")
    ]
    assert ("API_KEY", "vault:secret/data/app#api_key", "vault.template-binding") in mentions
    assert ("DB_PASS", "vault:secret/data/app#db-pass", "vault.template-binding") in mentions
    assert ("OPT_KEY", "vault:secret/data/app#opt_key", "vault.template-binding") in mentions
    assert ("KV1_KEY", "vault:kv1/app#token", "vault.template-binding") in mentions
    assert ("KV1_IDX", "vault:kv1/idx#tok-key", "vault.template-binding") in mentions
    assert ("VAR_KEY", "vault:secret/data/from-var#var_key", "vault.template-binding") in mentions
    assert ("", "vault:secret/data/unused-var", "vault.template-secret") in mentions
    assert not any(name in ("IGNORED", "MISSING_VAR", "BAD_PATH") for name, _, _ in mentions)
    # Dynamic $dyn := secret $runtime_path is recorded as unresolved.
    assert any(
        u["reader"] == "vault.template-secret" and "$dyn" in u["text"]
        for u in document["unresolved"]
    )


def test_vault_template_long_line_and_unbound_fast_paths():
    facts = Facts()
    # Fast path: no braces or no secret keyword.
    vault_template.read("a.template", "PLAIN=1\n", LineIndex("PLAIN=1\n"), facts)
    assert not facts.edges
    # Very long line skips binding cleanly.
    long_line = (
        'A={{ with secret "secret/data/x" }}' + (" " * 900) + "{{ .Data.data.k }}{{ end }}\n"
    )
    vault_template.read("long.template", long_line, LineIndex(long_line), facts)
    assert not facts.edges
    # Action occurring before rhs of assignment is not bound.
    prefix_line = '{{ with secret "secret/data/x" }}{{ .Data.data.k }}{{ end }} FOO=bar\n'
    vault_template.read("pre.template", prefix_line, LineIndex(prefix_line), facts)
    assert not facts.edges


def test_vault_template_embedded_in_k8s_annotation(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "deploy.yaml": """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    metadata:
      annotations:
        vault.hashicorp.com/agent-inject-secret-app.env: "secret/data/web"
        vault.hashicorp.com/agent-inject-template-app.env: |
          {{- with secret "secret/data/web" -}}
          export WEB_SECRET="{{ .Data.data.web_secret }}"
          {{- end -}}
    spec:
      containers:
        - name: web
          image: example/web:1
""",
            "web.py": 'import os\nx = os.environ["WEB_SECRET"]\n',
        },
    )
    document = scan(root)
    assert ("env:.:WEB_SECRET", "vault:secret/data/web#web_secret") in [
        (e["src"], e["dst"]) for e in edges(document, "bound-to")
    ]


def test_naming_entries_edits_vault_template_binding(tmp_path: Path):
    work = write_tree(
        tmp_path / "work",
        {
            ".vault_local.env.template": (
                'API_KEY={{ with secret "secret/data/ml/pinecone" }} {{ .Data.data.old_key }}{{ end }}\n'
                'KV1_KEY={{ with secret "secret/ml/pinecone" }} {{ .Data.old_key }}{{ end }}\n'
            ),
        },
    )
    (tmp_path / "work" / ".git").mkdir()
    policy_toml = (
        '[naming]\n[naming.schemas.pinecone]\nsegments = ["provider", "project", "role"]\n'
    )
    copies_path = tmp_path / "copies.toml"
    copies_path.write_text(
        "[copies]\n"
        "pinecone = [\n"
        '  "vault:[secret]ml/pinecone#old_key",\n'
        '  "vault:[secret]ml/pinecone#PINECONE__DEFAULT__PROJECT_EDITOR",\n'
        "]\n"
    )
    plan = build_entries_plan(
        str(work),
        load_policy_bytes(policy_toml.encode()),
        policy_toml,
        "pinecone",
        copies=_copies(str(copies_path)),
    )
    edited_lines = sorted(s.line for pf in plan.files for s in pf.spans)
    assert edited_lines == [1, 2]

    work2 = write_tree(
        tmp_path / "work2",
        {
            ".vault_local.env.template": (
                'IDX_KEY={{ with secret "secret/data/ml/pinecone" }} {{ index .Data.data "old_key" }}{{ end }}\n'
            ),
        },
    )
    (tmp_path / "work2" / ".git").mkdir()
    plan2 = build_entries_plan(
        str(work2),
        load_policy_bytes(policy_toml.encode()),
        policy_toml,
        "pinecone",
        copies=_copies(str(copies_path)),
    )
    assert len(plan2.entries_review) == 1
    assert plan2.entries_review[0].line == 1


@pytest.mark.parametrize(
    ("rel", "dotenv", "envrc", "is_routed"),
    [
        (".vault_local.env.template", True, False, True),
        ("prod.env.ctmpl", True, False, True),
        ("local.env.tmpl", True, False, True),
        ("config.env.ts", False, False, True),
        ("settings.env.py", False, False, True),
        ("deploy.env.yaml", False, False, True),
        (".envrc", False, True, True),
        ("sub/.envrc", False, True, True),
        ("app.template", False, False, True),
        ("app.gotmpl", False, False, True),
        ("app.j2", False, False, True),
        ("job.nomad", False, False, True),
        ("service.ini", False, False, True),
        ("service.conf", False, False, True),
    ],
)
def test_routing_of_templates_compound_dotenv_and_envrc(rel, dotenv, envrc, is_routed):
    assert is_dotenv(rel) is dotenv
    assert is_envrc(rel) is envrc
    assert routed(rel) is is_routed


def test_dotenv_template_expressions_are_not_classified_as_literal():
    text = """\
SINGLE_TPL='{{ with secret "a/b" }}{{ .Data.data.k }}{{ end }}'
DOUBLE_TPL="{{ .Values.host }}"
UNQUOTED_TPL={{ with secret "a/b" }}{{ .Data.data.k }}{{ end }}
JINJA_TPL={% if x %}y{% endif %}
ERB_TPL=<%= ENV["X"] %>
SINGLE_DOLLAR='$LITERAL'
PLAIN_LITERAL=hello
"""
    facts = Facts()
    places_reader.read_dotenv(".vault_local.env.template", text, ".", facts)
    by_name = {p.name: p.how for p in facts.places}
    assert by_name == {
        "SINGLE_TPL": "handed-in",
        "DOUBLE_TPL": "handed-in",
        "UNQUOTED_TPL": "handed-in",
        "JINJA_TPL": "handed-in",
        "ERB_TPL": "handed-in",
        "SINGLE_DOLLAR": "literal",
        "PLAIN_LITERAL": "literal",
    }


def test_written_vals_bank_vaults_and_gcp_sm_uris(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "config.yaml": """\
VAULT_VALS: ref+vault://secret/data/app#api_key
VAULT_VALS_WHOLE: ref+vault:///secret/data/whole/
AWS_SM_VALS: ref+awssecrets://prod/db#password
AWS_SSM_VALS: ref+awsssm:///prod/token#field
GCP_VALS: ref+gcpsecrets://my-project-1/db-pass
AZ_VALS: ref+azurekeyvault://my-kv-1/api-key
BANK_VAULT: vault:secret/data/bank#token
GCP_SM: sm://my-project-1/stripe-key#2
GCP_SM_PROJECT_VAR: sm://${PROJECT_ID}/runtime-key
BAD_VALS_VAULT: ref+vault://a@b
BAD_VALS_AWS: ref+awssecrets://bad:colon:name
BAD_VALS_SSM: ref+awsssm://bad:param
BAD_VALS_GCP: ref+gcpsecrets://no-slash
BAD_VALS_AZ: ref+azurekeyvault://no-slash
DYN_VALS: ref+vault://${ENV}/secret
DYN_BANK: vault:secret/data/bank#${KEY}
DYN_SM: sm://${OTHER}/secret
""",
            "app.py": """\
import os
a = os.environ["VAULT_VALS"]
b = os.environ["BANK_VAULT"]
c = os.environ["GCP_SM"]
""",
        },
    )
    document = scan(root)

    assert "vault:secret/data/app#api_key" in node_ids(document, "vault")
    assert "vault:secret/data/whole" in node_ids(document, "vault")
    assert "vault:secret/data/bank#token" in node_ids(document, "vault")
    assert "aws-sm:prod/db#password" in node_ids(document, "aws-secretsmanager")
    assert "aws-ssm:/prod/token" in node_ids(document, "aws-ssm")
    assert "gcp-sm:my-project-1/db-pass" in node_ids(document, "gcp-secretmanager")
    assert "gcp-sm:my-project-1/stripe-key" in node_ids(document, "gcp-secretmanager")
    assert "gcp-sm:runtime-key" in node_ids(document, "gcp-secretmanager")
    assert "azure-kv:my-kv-1/api-key" in node_ids(document, "azure-keyvault")

    bound = {(e["src"], e["dst"]) for e in edges(document, "bound-to")}
    assert ("env:.:VAULT_VALS", "vault:secret/data/app#api_key") in bound
    assert ("env:.:BANK_VAULT", "vault:secret/data/bank#token") in bound
    assert ("env:.:GCP_SM", "gcp-sm:my-project-1/stripe-key") in bound

    bad_readers = {(u["line"], u["reader"]) for u in document["unresolved"]}
    assert (10, "vals.reference") in bad_readers
    assert (11, "vals.reference") in bad_readers
    assert (12, "vals.reference") in bad_readers
    assert (13, "vals.reference") in bad_readers
    assert (14, "vals.reference") in bad_readers
    assert (15, "vals.reference") in bad_readers
    assert (16, "vault.inline-reference") in bad_readers
    assert (17, "gcp.sm-uri") in bad_readers


def test_envrc_and_shell_export_store_command_substitution_binds_env(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            ".envrc": """\
export VAULT_KEY=$(vault kv get -mount=secret -field=key app/prod)
export AWS_KEY="$(aws secretsmanager get-secret-value --secret-id prod/api | jq -r .SecretString)"
export OTHER_CMD=$(echo hello)
export MULTI=$(aws ssm get-parameters --names /a /b --with-decryption)
export PIPED_EMPTY=$(true | cat)
export SUB_IF=$(if true; then echo hi; fi)
export NON_CMD=$((1 + 2))
""",
            "app.py": """\
import os
a = os.environ["VAULT_KEY"]
b = os.environ["AWS_KEY"]
""",
        },
    )
    document = scan(root)
    bound = {(e["src"], e["dst"]) for e in edges(document, "bound-to")}
    assert ("env:.:VAULT_KEY", "vault:[secret]app/prod#key") in bound
    assert ("env:.:AWS_KEY", "aws-sm:prod/api") in bound
    assert places(edges(document, "mentions", "vault:[secret]app/prod#key")[0]) == [
        (".envrc", 1, "shell.store-read")
    ]


def test_security_and_contract_regressions(tmp_path: Path):
    # Plain .env single-quoted literals with {{...}} and mixed literal+template stay literal (`key-in-file`).
    facts = Facts()
    places_reader.read_dotenv(
        ".env",
        "SECRET_A='sk-live-abc{{123}}'\nSECRET_B=\"sk-live-HARDCODED-{{env}}\"\n",
        ".",
        facts,
    )
    assert {p.name: p.how for p in facts.places} == {"SECRET_A": "literal", "SECRET_B": "literal"}

    # Non-dotenv source files with `.env.` in name are not classified as dotenv.
    for non_dotenv in ("config.env.rb", "App.env.kt", "settings.env.php", "schema.env.sql"):
        assert is_dotenv(non_dotenv) is False

    # vals JSONPointer `#/key`, query params, versioned gcp/azure paths, and JSON graph non-collision.
    root = write_tree(
        tmp_path,
        {
            "vals.yaml": (
                "V1: ref+vault://secret/data/app?version=2#/api_key\n"
                "G1: ref+gcpsecrets://my-project-1/db-pass/latest#password\n"
                "A1: ref+azurekeyvault://my-kv-1/api-key/v1#secret\n"
            ),
            "saved_graph.json": '{"id": "vault:secret/data/fake#not_a_ref"}\n',
        },
    )
    document = scan(root)
    assert "vault:secret/data/app#api_key" in node_ids(document, "vault")
    assert "gcp-sm:my-project-1/db-pass" in node_ids(document, "gcp-secretmanager")
    assert "azure-kv:my-kv-1/api-key" in node_ids(document, "azure-keyvault")
    assert "vault:secret/data/fake#not_a_ref" not in node_ids(document, "vault")
    assert document["unresolved"] == []
