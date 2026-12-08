"""Tests for the CyberArk Summon declarative YAML reader (`readers/summon.py`)."""

from __future__ import annotations

from pathlib import Path

from conftest import edges, node_ids, write_tree
from test_invariants import check as check_invariants

from keylineage.lines import LineIndex
from keylineage.model import Facts
from keylineage.readers import summon
from keylineage.scan import scan, to_json
from keylineage.whouses import render as render_who_uses
from keylineage.whouses import resolve as resolve_who_uses
from keylineage.whouses import who_uses


def test_summon_vault_provider_hint_and_environment_sections(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "Dockerfile": """\
FROM python:3.12-slim
ENV SUMMON_PROVIDER=/usr/lib/summon/summon-vault
CMD ["summon", "-e", "production", "python", "app.py"]
""",
            "secrets.yml": """\
common:
  SHARED_TOKEN: !var secret/data/common/auth#token
  CERT_FILE: !var:file secret/data/common/tls#ca_pem
  PLAIN_COMMON: plain-value
  EMPTY_COMMON: ""
  SOPS_SKIP: ENC[AES256_GCM,data:aaaa,type:str]

production:
  DB_PASSWORD: !var secret/data/prod/db#password
  DYNAMIC_KEY: !var secret/data/$ENV/api#key

staging:
  DB_PASSWORD: !var secret/data/staging/db#password
""",
            "app.py": """\
import os

tok = os.environ["SHARED_TOKEN"]
cert = os.environ["CERT_FILE"]
db_pw = os.environ["DB_PASSWORD"]
plain = os.environ["PLAIN_COMMON"]
""",
        },
    )
    doc = scan(root)
    check_invariants(doc, root)

    vault_nodes = node_ids(doc, "vault")
    assert "vault:secret/data/common/auth#token" in vault_nodes
    assert "vault:secret/data/common/tls#ca_pem" in vault_nodes
    assert "vault:secret/data/prod/db#password" in vault_nodes
    assert "vault:secret/data/staging/db#password" in vault_nodes

    # Cert file binding records delivery="file" attribute on its mentions edge.
    cert_mentions = [
        e for e in edges(doc, "mentions") if e["dst"] == "vault:secret/data/common/tls#ca_pem"
    ]
    assert cert_mentions[0]["attrs"]["delivery"] == "file"

    # Production vs staging bindings on DB_PASSWORD report section-qualified `where`!
    db_bounds = [e for e in edges(doc, "bound-to") if e["src"] == "env:.:DB_PASSWORD"]
    wheres = {e["attrs"].get("where") for e in db_bounds}
    assert "secrets.yml (production)" in wheres
    assert "secrets.yml (staging)" in wheres

    # Dynamic $ENV path is recorded as Unresolved.
    assert any(
        u["reader"] == "summon.secret" and "DYNAMIC_KEY" in u["text"] for u in doc["unresolved"]
    )
    # Plain literal in secrets.yml becomes a Place (`set-in`).
    assert ("env:.:PLAIN_COMMON", "file:secrets.yml") in {
        (e["src"], e["dst"]) for e in edges(doc, "set-in")
    }

    entry_id = resolve_who_uses(doc, "common/auth#token")
    assert "env:.:SHARED_TOKEN" in render_who_uses(who_uses(doc, entry_id))


def test_summon_self_identifying_uris_and_zero_custody_literal_file_tag(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "summon.yml": """\
AWS_SM_KEY: !var arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/app-AbCdEf#api_key
AWS_SSM_KEY: !var arn:aws:ssm:us-east-1:123456789012:parameter/prod/ssm/token
GCP_KEY: !var projects/my-gcp-proj/secrets/stripe-key/versions/2
GCP_UNWRITTEN: !var projects/_/secrets/anon-secret
AZURE_KEY: !var https://prod-kv.vault.azure.net/secrets/db-pass
LITERAL_TEMP_FILE: !file SUPER_SECRET_INLINE_PEM_DO_NOT_LEAK
CONJUR_KEY: !file:var prod/conjur/db/password#secret
""",
            "run.sh": """\
#!/usr/bin/env bash
summon --provider summon-conjur ./start.sh
""",
            "app.py": """\
import os
a = os.environ["AWS_SM_KEY"]
b = os.environ["AWS_SSM_KEY"]
c = os.environ["GCP_KEY"]
d = os.environ["AZURE_KEY"]
e = os.environ["LITERAL_TEMP_FILE"]
f = os.environ["CONJUR_KEY"]
""",
        },
    )
    doc = scan(root)
    check_invariants(doc, root)
    raw = to_json(doc)
    assert "SUPER_SECRET_INLINE_PEM_DO_NOT_LEAK" not in raw

    bound = {(e["src"], e["dst"]) for e in edges(doc, "bound-to")}
    assert (
        "env:.:AWS_SM_KEY",
        "aws-sm:arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/app-AbCdEf#api_key",
    ) in bound
    assert ("env:.:AWS_SSM_KEY", "aws-ssm:/prod/ssm/token") in bound
    assert ("env:.:GCP_KEY", "gcp-sm:my-gcp-proj/stripe-key") in bound
    assert ("env:.:AZURE_KEY", "azure-kv:prod-kv/db-pass") in bound
    assert (
        "env:.:CONJUR_KEY",
        "external:.:summon/conjur:prod/conjur/db/password#secret",
    ) in bound
    assert "gcp-sm:anon-secret" in node_ids(doc, "gcp-secretmanager")
    # `!file` without `var` is treated as a literal temp file Place, never leaking its body!
    assert ("env:.:LITERAL_TEMP_FILE", "file:summon.yml") in {
        (e["src"], e["dst"]) for e in edges(doc, "set-in")
    }


def test_summon_provider_variants_and_ordinary_k8s_secrets_yaml_ignored(tmp_path: Path):
    # 1. Ordinary Kubernetes `secrets.yaml` without `!var`/`!file` is NOT claimed by Summon!
    k8s_root = write_tree(
        tmp_path / "k8s",
        {
            "secrets.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: web-secret
stringData:
  API_KEY: <path:secret/data/web#api_key>
""",
        },
    )
    k8s_doc = scan(k8s_root, avp_backend="vault")
    assert "k8s-secret:.:_/web-secret#API_KEY" in node_ids(k8s_doc, "k8s-secret")
    assert node_ids(k8s_doc, "external") == []

    # 2. AWS Secrets Manager provider hint via `-p summon-aws-secrets`.
    aws_sm_root = write_tree(
        tmp_path / "aws_sm",
        {
            ".envrc": "export SUMMON_PROVIDER=summon-aws-secrets\n",
            "secrets.yml": "API_KEY: !var prod/api#token\n",
        },
    )
    aws_sm_doc = scan(aws_sm_root)
    assert "aws-sm:prod/api#token" in node_ids(aws_sm_doc, "aws-secretsmanager")

    # 3. AWS SSM provider hint via `summon -p aws_ssm`.
    ssm_root = write_tree(
        tmp_path / "aws_ssm",
        {
            "deploy.sh": "summon -p summon-aws-ssm ./app\n",
            "summon.yaml": "SSM_PARAM: !var prod/ssm/key\n",
        },
    )
    ssm_doc = scan(ssm_root)
    assert "aws-ssm:prod/ssm/key" in node_ids(ssm_doc, "aws-ssm")

    # 4. GCP Secret Manager provider hint via `.github/workflows/ci.yml`.
    gcp_root = write_tree(
        tmp_path / "gcp",
        {
            ".git": "",
            ".github/workflows/ci.yml": """\
name: ci
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: summon --provider=gcp_secret_manager ./deploy.sh
""",
            "secrets.yml": "GCP_SEC: !var my-secret-id\n",
        },
    )
    gcp_doc = scan(gcp_root)
    assert "gcp-sm:my-secret-id" in node_ids(gcp_doc, "gcp-secretmanager")

    # 5. Multiple conflicting providers in one repo -> fail-closed `external:.:summon/summon:...`!
    ambig_root = write_tree(
        tmp_path / "ambig",
        {
            "a.sh": "summon -p summon-vault ./a\n",
            "b.sh": "summon -p summon-aws-secrets ./b\n",
            "secrets.yml": "AMBIG_KEY: !var shared/path#field\n",
        },
    )
    ambig_doc = scan(ambig_root)
    assert "external:.:summon/default:shared/path#field" in node_ids(ambig_doc, "external")


def test_summon_edge_cases_and_malformed_inputs():
    # Fast path when no `!` tag in text.
    f0 = Facts()
    summon.read("secrets.yml", "FOO: bar\n", ".", f0)
    assert not f0.summon_vars and not f0.places

    # Hint fast path when `summon` / `SUMMON_PROVIDER` absent.
    summon.collect_provider_hints("echo hello\n", ".", f0)
    assert not f0.summon_providers

    # Invalid YAML and overly deep YAML with `!var`.
    f_err = Facts()
    summon.read("secrets.yml", "A: !var x\n  :\n    - [\n", ".", f_err)
    assert any(n.kind == "yaml-error" for n in f_err.notes)

    f_deep = Facts()
    summon.read("secrets.yml", "!var " + ("[" * 1200) + ("]" * 1200) + "\n", ".", f_deep)
    assert any(n.kind == "yaml-too-deep" for n in f_deep.notes)

    # Non-mapping root with `!var` tag.
    f_seq = Facts()
    summon.read("secrets.yml", "- !var a/b\n", ".", f_seq)
    assert not f_seq.summon_vars

    # Empty `!var`, invalid env var name, non-scalar `!var`, unknown custom tag, bad path characters.
    txt = """\
EMPTY_VAR: !var ""
123_BAD_NAME: !var secret/data/ok
SEQ_TAG: !var [a, b]
CUSTOM_TAG: !custom something
BAD_SPACES: !var "path with spaces"
nested_env:
  123_INNER_BAD: !var secret/data/inner
  INNER_EMPTY: !file ""
  INNER_DYN: "${DYN_VAL}"
"""
    f_edge = Facts()
    summon.read("secrets.yml", txt, ".", f_edge, LineIndex(txt))
    summon.resolve(f_edge)
    reasons = {u.reason for u in f_edge.unresolved}
    assert "the Summon secret path has a dynamic substitution or is empty" in reasons
    assert "Summon variable name is not a valid environment variable identifier" in reasons
    assert "the Summon secret path is not plain" in reasons
    assert "Summon tagged entry is not a scalar path" in reasons
    assert any(p.name == "INNER_EMPTY" and p.how == "empty" for p in f_edge.places)
    assert any(p.name == "INNER_DYN" and p.how == "handed-in" for p in f_edge.places)

    # Provider-specific fallback when path fails strict provider grammar (e.g. bad GCP secret name with `/`).
    f_gcp_fallback = Facts()
    f_gcp_fallback.summon_providers["."] = {"gcp"}
    summon.read("secrets.yml", "K: !var folder/subpath\n", ".", f_gcp_fallback)
    summon.resolve(f_gcp_fallback)
    assert "external:.:summon/gcp:folder/subpath" in f_gcp_fallback.nodes

    # Cover YAML anchors/aliases, sequences in _doc_has_summon_tag, dynamic/script/root provider hints,
    # bad ARN fragment, plain invalid/sequence entries, and non-plain environment section names.
    f_more = Facts()
    summon.collect_provider_hints(
        "SUMMON_PROVIDER=$DYN_PROV\nSUMMON_PROVIDER=/\nsummon -p /opt/summon-vault.sh ./run\n",
        ".",
        f_more,
    )
    assert "__dynamic__" in f_more.summon_providers["."]
    assert "vault" in f_more.summon_providers["."]

    anchor_yaml = """\
A_KEY: !var arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/app#bad!frag
"bad section!":
  SEC_KEY: !var secret/data/x
123_plain: hello
shared: &ref
  PLAIN_A: hello
copy: *ref
seq_plain: [x, y]
"""
    summon.read("secrets.yml", anchor_yaml, ".", f_more)
    summon.read("secrets.yml", "K: !custom foo\n", ".", f_more)
    assert any("section name is not plain" in u.reason for u in f_more.unresolved)


def test_summon_skips_plain_yaml_without_tags():
    f_plain = Facts()
    summon.read("secrets.yml", 'PLAIN_KEY: "plain-value!"\nK: !custom foo\n', ".", f_plain)
    assert not f_plain.places
    assert not f_plain.edges
    assert not f_plain.unresolved
