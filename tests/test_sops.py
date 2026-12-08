"""Tests for the SOPS reader (`readers/sops.py`) and cross-reader `ENC[...]` guards."""

from __future__ import annotations

from pathlib import Path

from conftest import edges, node_ids, write_tree
from test_invariants import check as check_invariants

from keylineage.audit import audit, findings
from keylineage.diagram import markdown as diagram_markdown
from keylineage.lines import LineIndex
from keylineage.link import apply_value_shapes, credential_sinks
from keylineage.model import Facts, is_sops_ciphertext, k8s_secret
from keylineage.naming.check import secret_proof
from keylineage.readers import places, sops
from keylineage.report import summary
from keylineage.scan import scan, to_json
from keylineage.ui import page as ui_page
from keylineage.whouses import entries as who_uses_entries
from keylineage.whouses import render as render_who_uses
from keylineage.whouses import resolve as resolve_who_uses
from keylineage.whouses import who_uses

CIPHER_A = "ENC[AES256_GCM,data:SUPERSECRETCIPHERA==,iv:BBBB,tag:CCCC,type:str]"
CIPHER_B = "ENC[AES256_GCM,data:SUPERSECRETCIPHERB==,iv:DDDD,tag:EEEE,type:int]"
AGE_PUB = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
AGE_PRIV = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
PGP_FP = "FBC7B9E2A4F9289AC0C1D4843D16CEE4A27381B4"
KMS_ARN = "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012"
IAM_ROLE = "arn:aws:iam::123456789012:role/SopsDecryptRole"
GCP_KMS = "projects/acme-prod-123/locations/global/keyRings/sops-ring/cryptoKeys/sops-key"


def test_sops_config_creation_rules_and_key_groups(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            ".sops.yaml": f"""\
creation_rules:
  - path_regex: '.*\\.prod\\.enc\\.yaml$'
    kms: "{KMS_ARN}+{IAM_ROLE},arn:aws:kms:us-west-2:123456789012:alias/backup-key"
    aws_profile: prod-sso
    gcp_kms: "{GCP_KMS}/cryptoKeyVersions/1"
    azure_keyvault: https://acme-kv.vault.azure.net/keys/sops-master/0123456789abcdef0123456789abcdef
    hc_vault_transit_uri: https://vault.prod.internal:8200/v1/transit/keys/sops-prod
    age: "{AGE_PUB}"
    pgp: "{PGP_FP}!"
  - path_regex: '.*\\.group\\.enc\\.yaml$'
    key_groups:
      - kms:
          - arn: "{KMS_ARN}"
            role: "{IAM_ROLE}"
            aws_profile: group-prof
        gcp_kms:
          - resource_id: "{GCP_KMS}"
        azure_kv:
          - vaultUrl: https://group-kv.vault.azure.net/
            key: group-key
            version: fedcba9876543210fedcba9876543210
        hc_vault:
          - vault_address: https://vault.prod.internal:8200
            engine_path: custom-transit
            key_name: app-key
        age:
          - "{AGE_PUB}"
        pgp:
          - "{PGP_FP}"
""",
        },
    )
    doc = scan(root)
    check_invariants(doc, root)
    raw = to_json(doc)
    assert "SUPERSECRET" not in raw

    kms_nodes = node_ids(doc, "kms-key")
    assert f"kms:aws:{KMS_ARN}" in kms_nodes
    assert "kms:aws:arn:aws:kms:us-west-2:123456789012:alias/backup-key" in kms_nodes
    assert f"kms:gcp:{GCP_KMS}" in kms_nodes
    assert f"kms:age:{AGE_PUB}" in kms_nodes
    assert f"kms:pgp:{PGP_FP}" in kms_nodes
    assert "azure-kv:acme-kv/key:sops-master" in node_ids(doc, "azure-keyvault")
    assert "azure-kv:group-kv/key:group-key" in node_ids(doc, "azure-keyvault")
    assert "vault:[transit]keys/sops-prod" in node_ids(doc, "vault")
    assert "vault:[custom-transit]keys/app-key" in node_ids(doc, "vault")
    assert doc["unresolved"] == []


def test_sops_encrypted_yaml_json_dotenv_ini_and_zero_custody(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "secrets.enc.yaml": f"""\
OPENAI_API_KEY: {CIPHER_A}
DB_NAME: {CIPHER_B}
PLAIN_REGION_unencrypted: us-east-1
database:
  password: {CIPHER_A}
  host_unencrypted: db.internal
UNUSED_SECRET: {CIPHER_A}
sops:
  kms:
    - arn: {KMS_ARN}
      role: {IAM_ROLE}
  age:
    - recipient: {AGE_PUB}
  mac: {CIPHER_A}
  version: 3.9.0
""",
            "config.enc.json": f"""\
{{
  "STRIPE_SECRET_KEY": "{CIPHER_A}",
  "PUBLIC_MODE": "live",
  "nested": {{
    "items": ["{CIPHER_B}", "plain"]
  }},
  "sops": {{
    "gcp_kms": [{{"resource_id": "{GCP_KMS}"}}],
    "hc_vault": [{{"uri": "https://vault.prod.internal:8200/v1/transit/keys/json-key"}}],
    "version": "3.9.0"
  }}
}}
""",
            "app.enc.env": f"""\
# SOPS encrypted dotenv
DOTENV_TOKEN={CIPHER_A}
DOTENV_PLAIN=enabled
DOTENV_EMPTY=
sops_pgp__list_0__fp={PGP_FP}
sops_mac={CIPHER_A}
sops_version=3.9.0
""",
            "settings.enc.ini": f"""\
[DEFAULT]
INI_DEFAULT_KEY = {CIPHER_A}

[auth]
client_secret = {CIPHER_A}
plain_url = https://auth.example.com

[sops]
kms__list_0__arn = {KMS_ARN}
version = 3.9.0
""",
            "app.py": """\
import os
import openai

client = openai.OpenAI(api_key=os.environ["OPENAI_API_KEY"])
db_name = os.environ["DB_NAME"]
stripe_k = os.environ["STRIPE_SECRET_KEY"]
dotenv_t = os.environ["DOTENV_TOKEN"]
plain_r = os.environ["PLAIN_REGION_unencrypted"]
dotenv_p = os.environ["DOTENV_PLAIN"]
""",
        },
    )
    doc = scan(root)
    check_invariants(doc, root)
    raw = to_json(doc)

    # Zero-custody guarantee: no ENC[...] ciphertext payload appears anywhere in graph output!
    assert "SUPERSECRETCIPHERA" not in raw
    assert "SUPERSECRETCIPHERB" not in raw
    assert "ENC[AES256_GCM" not in raw

    sops_nodes = node_ids(doc, "sops")
    assert "sops:.:secrets.enc.yaml#OPENAI_API_KEY" in sops_nodes
    assert "sops:.:secrets.enc.yaml#DB_NAME" in sops_nodes
    assert "sops:.:secrets.enc.yaml#database.password" in sops_nodes
    assert "sops:.:secrets.enc.yaml#UNUSED_SECRET" in sops_nodes
    assert "sops:.:config.enc.json#STRIPE_SECRET_KEY" in sops_nodes
    assert "sops:.:config.enc.json#nested.items.0" in sops_nodes
    assert "sops:.:app.enc.env#DOTENV_TOKEN" in sops_nodes
    assert "sops:.:settings.enc.ini#INI_DEFAULT_KEY" in sops_nodes
    assert "sops:.:settings.enc.ini#auth.client_secret" in sops_nodes

    # Multi-recipient SOPS file (`kms` + `age`) binds `OPENAI_API_KEY` cleanly to ONE `sops:...` entry (no false multiple-bindings!).
    bound = {(e["src"], e["dst"]) for e in edges(doc, "bound-to")}
    assert ("env:.:OPENAI_API_KEY", "sops:.:secrets.enc.yaml#OPENAI_API_KEY") in bound
    assert ("env:.:STRIPE_SECRET_KEY", "sops:.:config.enc.json#STRIPE_SECRET_KEY") in bound
    assert ("env:.:DOTENV_TOKEN", "sops:.:app.enc.env#DOTENV_TOKEN") in bound
    assert not any(g["kind"] == "multiple-bindings" for g in doc["gaps"])

    # Encrypted-with links each SOPS entry to every master key of its file.
    enc_edges = {(e["src"], e["dst"]) for e in edges(doc, "encrypted-with")}
    assert ("sops:.:secrets.enc.yaml#OPENAI_API_KEY", f"kms:aws:{KMS_ARN}") in enc_edges
    assert ("sops:.:secrets.enc.yaml#OPENAI_API_KEY", f"kms:age:{AGE_PUB}") in enc_edges
    assert ("sops:.:config.enc.json#STRIPE_SECRET_KEY", f"kms:gcp:{GCP_KMS}") in enc_edges
    assert ("sops:.:config.enc.json#STRIPE_SECRET_KEY", "vault:[transit]keys/json-key") in enc_edges
    assert ("sops:.:app.enc.env#DOTENV_TOKEN", f"kms:pgp:{PGP_FP}") in enc_edges

    # Non-secret store classification works on SOPS (`DB_NAME` is non_secret, `OPENAI_API_KEY` is a credential sink!).
    sinks = credential_sinks(doc)
    assert "sops:.:secrets.enc.yaml#OPENAI_API_KEY" in sinks
    db_node = next(n for n in doc["nodes"] if n["id"] == "sops:.:secrets.enc.yaml#DB_NAME")
    assert db_node["attrs"].get("non_secret") == "yes"
    f_doc = findings(doc)
    assert any("SOPS-encrypted files" in item["line"] for item in f_doc["config_in_secrets"])

    # Value shapes helper also resolves leaf key name on `sops` nodes cleanly.
    shaped = apply_value_shapes(doc, {"sops:.:secrets.enc.yaml#DB_NAME": "config:domain"})
    assert shaped is not None

    # Secret proof includes `sops` bindings; audit, summary, UI, diagram, and who-uses all work cleanly!
    proof, _ = secret_proof(doc)
    assert "env:.:STRIPE_SECRET_KEY" in proof
    assert "sops:.:secrets.enc.yaml#OPENAI_API_KEY" in summary(doc)
    assert "SOPS-encrypted entries" in diagram_markdown(doc)
    assert "secrets.enc.yaml" in ui_page(doc)

    # `who-uses` works on both `sops:...` entries AND `kms:...` master keys!
    all_entries = who_uses_entries(doc)
    assert f"kms:aws:{KMS_ARN}" in all_entries
    sops_wu = render_who_uses(
        who_uses(doc, resolve_who_uses(doc, "secrets.enc.yaml#OPENAI_API_KEY"))
    )
    assert "env:.:OPENAI_API_KEY" in sops_wu
    kms_wu = render_who_uses(who_uses(doc, f"kms:aws:{KMS_ARN}"))
    assert "encrypts  sops:.:secrets.enc.yaml#OPENAI_API_KEY" in kms_wu
    assert "References nothing read uses" in kms_wu  # UNUSED_SECRET is marked unread!
    assert "UNUSED_SECRET" in audit(doc)


def test_sops_k8s_secret_and_cross_reader_ciphertext_guards(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "k8s/secret.enc.yaml": f"""\
apiVersion: v1
kind: Secret
metadata:
  name: app-secrets
stringData:
  API_TOKEN: {CIPHER_A}
sops:
  kms:
    - arn: {KMS_ARN}
  version: 3.9.0
""",
            "k8s/deploy.yaml": f"""\
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-cfg
data:
  ENC_VAL: {CIPHER_A}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: app:1
          env:
            - name: API_TOKEN
              valueFrom:
                secretKeyRef:
                  name: app-secrets
                  key: API_TOKEN
            - name: INLINE_SOPS_ENV
              value: {CIPHER_A}
""",
            "docker-compose.yml": f"""\
services:
  web:
    image: app:1
    environment:
      - COMPOSE_SOPS={CIPHER_A}
      - COMPOSE_PLAIN=1
  worker:
    image: app:1
    environment:
      COMPOSE_MAP_SOPS: {CIPHER_A}
""",
            ".env": f"PLAIN_DOTENV_SOPS={CIPHER_A}\n",
            "src/main/resources/application.properties": f"openai.api.key={CIPHER_A}\n",
            "ecs-task.json": f"""\
{{
  "family": "web",
  "containerDefinitions": [
    {{
      "name": "web",
      "image": "app:1",
      "environment": [{{"name": "ECS_SOPS", "value": "{CIPHER_A}"}}]
    }}
  ]
}}
""",
            "appsettings.json": f"""\
{{
  "ConnectionStrings": {{
    "Default": "{CIPHER_A}"
  }},
  "OpenAI": {{
    "ApiKey": "{CIPHER_A}"
  }}
}}
""",
            ".mcp.json": f"""\
{{
  "mcpServers": {{
    "demo": {{
      "command": "npx",
      "env": {{
        "OPENAI_API_KEY": "{CIPHER_A}"
      }}
    }}
  }}
}}
""",
            "app.py": """\
import os
tok = os.environ["API_TOKEN"]
inline_s = os.environ["INLINE_SOPS_ENV"]
compose_s = os.environ["COMPOSE_SOPS"]
dotenv_s = os.environ["PLAIN_DOTENV_SOPS"]
ecs_s = os.environ["ECS_SOPS"]
""",
        },
    )
    doc = scan(root)
    check_invariants(doc, root)
    raw = to_json(doc)

    # Zero-custody: no ENC[...] leaked, and NO false `value-in-file`, `value-in-code`, or `key-in-file`!
    assert "SUPERSECRETCIPHERA" not in raw
    assert edges(doc, "value-in-file") == []
    assert edges(doc, "value-in-code") == []
    assert not any(g["kind"] == "key-in-file" for g in doc["gaps"])

    # K8s Secret uses `sealed-in-file` with `form="sops"` and `encrypted-with` KMS key!
    sealed = edges(doc, "sealed-in-file")
    assert len(sealed) == 1
    assert sealed[0]["src"] == "k8s-secret:k8s:_/app-secrets#API_TOKEN"
    assert sealed[0]["attrs"] == {"form": "sops"}

    enc_with = edges(doc, "encrypted-with")
    assert any(
        e["src"] == "k8s-secret:k8s:_/app-secrets#API_TOKEN" and e["dst"] == f"kms:aws:{KMS_ARN}"
        for e in enc_with
    )

    # `who-uses` on KMS key traces through K8s Secret (`encrypts k8s-secret:...`) to Deployment and `env:.:API_TOKEN`!
    kms_wu = render_who_uses(who_uses(doc, f"kms:aws:{KMS_ARN}"))
    assert "encrypts  k8s-secret:k8s:_/app-secrets#API_TOKEN" in kms_wu
    assert "env:.:API_TOKEN" in kms_wu


def test_sops_private_age_key_scrubbing_unresolved_and_corrupt_files(tmp_path: Path):
    assert is_sops_ciphertext(CIPHER_A)
    assert not is_sops_ciphertext("plain-string")

    root = write_tree(
        tmp_path,
        {
            ".sops.yml": f"""\
creation_rules:
  - "not-a-map"
  - kms: "${{DYN_KMS}}"
    gcp_kms: "bad-gcp-id"
    azure_kv: "https://not-keyvault.example.com"
    hc_vault_transit_uri: "http://[invalid-url"
    age: "{AGE_PRIV}"
    pgp: "NOT_HEX_PGP"
  - key_groups:
      - "not-a-map"
      - hc_vault:
          - vault_address: "ftp://bad-scheme.example.com"
            key_name: "k"
""",
            "orphan.enc.yaml": f"""\
ORPHAN_KEY: {CIPHER_A}
sops:
  version: 3.9.0
""",
            "inplace.json": f"""\
{{
  "INPLACE_KEY": "{CIPHER_A}",
  "sops": {{
    "age": ["{AGE_PUB}"],
    "version": "3.9.0"
  }}
}}
""",
            "broken.enc.json": '{"sops": [broken json',
            "broken.enc.ini": "not-an-ini-header\nsops=ENC[AES256_GCM,data:aa,type:str]\n",
        },
    )
    probe = {
        "keylineage": "probe",
        "kind": "vault-kv",
        "server": "https://vault.example.com",
        "complete": True,
        "finished_at": "2026-01-01T00:00:00Z",
        "mounts": [
            {
                "mount": "secret",
                "version": "2",
                "folders": [{"path": "", "outcome": "listed", "asked_at": "2026-01-01T00:00:00Z"}],
                "secrets": [{"path": "unreferenced", "updated_at": "2026-01-01T00:00:00Z"}],
            }
        ],
    }
    doc_no_probe = scan(root)
    check_invariants(doc_no_probe, root)
    doc = scan(root, probes=[probe])
    raw = to_json(doc)

    # Accidental AGE-SECRET-KEY-... private key is scrubbed and NEVER leaked in unresolved text!
    assert AGE_PRIV not in raw
    assert any("AGE-SECRET-KEY-…" in u["text"] for u in doc["unresolved"])

    reasons = {u["reason"] for u in doc["unresolved"]}
    assert "AWS KMS key ARN is computed or not in ARN form" in reasons
    assert "GCP Cloud KMS resource_id is computed or malformed" in reasons
    assert "Azure Key Vault key reference is computed or malformed" in reasons
    assert "HashiCorp Vault transit key reference is computed or malformed" in reasons
    assert "SOPS age recipient is not a valid public age1... key" in reasons
    assert "SOPS PGP fingerprint is computed or not hexadecimal" in reasons
    assert "encrypted SOPS values found without sops key metadata" in reasons

    # In-place SOPS JSON without `.enc.` filename was detected and parsed cleanly!
    assert "sops:.:inplace.json#INPLACE_KEY" in node_ids(doc, "sops")

    # Broken `.enc.json` and `.enc.ini` emit `sops-not-parsed` notes and downgrade dead probe candidates!
    sops_notes = [n for n in doc["notes"] if n["kind"] == "sops-not-parsed"]
    assert {n["file"] for n in sops_notes} == {"broken.enc.json", "broken.enc.ini"}
    assert any(
        g["kind"] == "file-not-read" and g.get("was") == "no-reference-read" for g in doc["gaps"]
    )

    # Non-SOPS candidate checks.
    assert not sops.is_candidate("plain.json", '{"hello": "world"}')
    f = Facts()
    sops.read("plain.json", '["not-a-dict", "sops", "ENC["]', ".", f)
    assert not f.nodes


def test_parallel_scan_determinism_across_all_five_declarative_loaders(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "vault-agent.hcl": """\
vault {
  address   = "https://vault.prod.internal:8200"
  namespace = "app"
}
template {
  source      = "templates/agent.env.ctmpl"
  destination = "/vault/secrets/agent.env"
}
""",
            "templates/agent.env.ctmpl": """\
{{- with secret "secret/data/agent" -}}
AGENT_KEY={{ .Data.data.key }}
{{- end -}}
""",
            "job.nomad": """\
job "svc" {
  group "g" {
    task "t" {
      template {
        env    = true
        source = "templates/nomad.env.tmpl"
      }
    }
  }
}
""",
            "templates/nomad.env.tmpl": """\
{{- with secret "secret/data/nomad" -}}
NOMAD_KEY={{ .Data.data.key }}
{{- end -}}
""",
            ".teller.yml": """\
providers:
  hashicorp_vault:
    env:
      TELLER_KEY:
        path: secret/data/teller
        field: key
""",
            "Dockerfile": "ENV SUMMON_PROVIDER=summon-vault\n",
            "secrets.yml": "SUMMON_KEY: !var secret/data/summon#key\n",
            "secrets.enc.yaml": f"""\
SOPS_KEY: {CIPHER_A}
sops:
  age:
    - recipient: {AGE_PUB}
  version: 3.9.0
""",
            "k8s/secret.enc.yaml": f"""\
apiVersion: v1
kind: Secret
metadata:
  name: k8s-sops
stringData:
  K8S_KEY: {CIPHER_A}
sops:
  kms:
    - arn: {KMS_ARN}
  version: 3.9.0
""",
            "app.py": """\
import os
a = os.environ["AGENT_KEY"]
b = os.environ["NOMAD_KEY"]
c = os.environ["TELLER_KEY"]
d = os.environ["SUMMON_KEY"]
e = os.environ["SOPS_KEY"]
f = os.environ["K8S_KEY"]
""",
        },
    )
    serial = to_json(scan(root, jobs=1))
    parallel = to_json(scan(root, jobs=4))
    assert serial == parallel


def test_sops_remaining_branches_flat_backends_k8s_json_and_depth():
    assert sops.is_sops_dotenv_text("sops_version=3.9.0\n")
    assert not sops.is_sops_dotenv_text("PLAIN=1\n")
    assert sops.extract_yaml_master_keys("x.yaml", None, Facts(), LineIndex("")) == []

    # K8s Secret helper edge cases: empty targets, missing sops block, non-Secret/bad-name/bad-ns manifests.
    f_k8s = Facts()
    sops.link_k8s_secret_keys("s.yaml", [], None, f_k8s, LineIndex(""))
    sops.link_k8s_secret_keys(
        "s.yaml", [k8s_secret(".", "_", "sec", "K")], None, f_k8s, LineIndex("")
    )
    assert any("without sops key metadata" in u.reason for u in f_k8s.unresolved)

    k8s_edge_yaml = f"""\
- not-a-mapping
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: cm
---
apiVersion: v1
kind: Secret
metadata:
  name: "{{{{bad}}}}"
stringData:
  K: {CIPHER_A}
---
apiVersion: v1
kind: Secret
metadata:
  name: ok-name
  namespace: "{{{{bad-ns}}}}"
stringData:
  K: {CIPHER_A}
---
apiVersion: v1
kind: Secret
metadata:
  name: ok-sec
stringData:
  "bad key!": {CIPHER_A}
"""
    sops.read_k8s_secret_sops("edge.yaml", k8s_edge_yaml, ".", "", f_k8s, LineIndex(k8s_edge_yaml))

    # Malformed `.sops.yaml` YAML error.
    f_cfg_err = Facts()
    sops.read(".sops.yaml", "creation_rules:\n  :\n    - [\n", ".", f_cfg_err)
    assert any(n.kind == "yaml-error" for n in f_cfg_err.notes)

    # Sequence item under master key (`kms: [[nested]]`) & mapping PGP `{fp: ...}` & vault without server.
    f_master = Facts()
    yaml_masters = f"""\
A: {CIPHER_A}
"bad key!": {CIPHER_A}
"bad plain!": plain_val
sops:
  kms:
    - [nested]
  hc_vault:
    - engine_path: transit
      key_name: local-key
  pgp:
    - fp: {PGP_FP}
"""
    sops.read("m.enc.yaml", yaml_masters, ".", f_master)
    assert "vault:[transit]keys/local-key" in f_master.nodes
    assert f"kms:pgp:{PGP_FP}" in f_master.nodes
    assert any("key name is not plain" in u.reason for u in f_master.unresolved)

    # Dotenv: non-assignment line, quoted value, enc/created_at skip, missing master keys, invalid plain var, $ dynamic plain var.
    f_env = Facts()
    dotenv_txt = f"""\
not_an_assignment
QUOTED_SEC="{CIPHER_A}"
DYN_PLAIN=$RUNTIME
123_INVALID=skip
sops_gcp_kms__list_0__map_resource_id={GCP_KMS}
sops_azure_kv__list_0__map_vaultUrl=https://env-kv.vault.azure.net/
sops_azure_kv__list_0__map_name=env-key
sops_hc_vault__list_0__uri=https://vault.example.com:8200/v1/transit/keys/env-k
sops_age__list_0__recipient={AGE_PUB}
sops_pgp__list_0__fp=NOT_HEX_PGP
sops_kms__list_0__map_created_at=2026-01-01
"""
    sops.read("all.enc.env", dotenv_txt, ".", f_env)
    assert f"kms:gcp:{GCP_KMS}" in f_env.nodes
    assert "azure-kv:env-kv/key:env-key" in f_env.nodes
    assert "vault:[transit]keys/env-k" in f_env.nodes
    assert f"kms:age:{AGE_PUB}" in f_env.nodes

    f_env_no_master = Facts()
    sops.read("nomaster.enc.env", f"ONLY_CIPHER={CIPHER_A}\n", ".", f_env_no_master)
    assert any("without sops key metadata" in u.reason for u in f_env_no_master.unresolved)
    sops.read("empty.enc.env", "# nothing\n", ".", f_env_no_master)

    # INI: non-encrypted filename line without `=`, enc/created_at skip, non-plain key, missing sops section, empty ini.
    f_ini = Facts()
    ini_txt = f"""\
; comment
bare_line_on_plain_ini
[sec]
bad key! = {CIPHER_A}
OK_KEY = {CIPHER_A}
[sops]
kms__list_0__map_enc = skip
"""
    sops.read("plain.ini", ini_txt, ".", f_ini)
    assert any("without sops key metadata" in u.reason for u in f_ini.unresolved)
    sops.read("empty.enc.ini", "; empty\n", ".", f_ini)

    # SOPS-encrypted JSON Kubernetes Secret (`secret.enc.json`) both without and with sops block.
    f_k8s_json = Facts()
    k8s_json = f'{{"apiVersion": "v1", "kind": "Secret", "metadata": {{"name": "s"}}, "stringData": {{"K": "{CIPHER_A}"}}}}'
    sops.read("secret.enc.json", k8s_json, ".", f_k8s_json)
    assert "sops:.:secret.enc.json#stringData.K" in f_k8s_json.nodes

    k8s_json_with_sops = f'{{"apiVersion": "v1", "kind": "Secret", "metadata": {{"name": "s"}}, "stringData": {{"K": "{CIPHER_A}"}}, "sops": {{"age": ["{AGE_PUB}"]}}}}'
    sops.read("secret2.enc.json", k8s_json_with_sops, ".", f_k8s_json)
    assert f"kms:age:{AGE_PUB}" in f_k8s_json.nodes

    deep_json = '{"a": ' * 36 + f'"{CIPHER_A}"' + "}" * 36
    f_deep_sops = Facts()
    sops.read("deep.enc.json", deep_json, ".", f_deep_sops)

    # Plain JSON without sops block skipped cleanly.
    f_plain_json = Facts()
    sops.read("plain.json", '{"sops": "scalar", "x": "ENC[not-cipher]"}', ".", f_plain_json)
    assert not f_plain_json.nodes


def test_sops_encrypted_dotenv_is_skipped_by_places_reader(tmp_path: Path):
    env_text = f"""\
API_KEY={CIPHER_A}
PLAIN_UNENCRYPTED=yes
sops_mac={CIPHER_A}
sops_version=3.9.0
"""
    f_places = Facts()
    places.read_dotenv(".env.prod", env_text, ".", f_places)
    assert not f_places.places

    root = write_tree(tmp_path, {".env.prod": env_text})
    doc = scan(root)
    check_invariants(doc, root)
    assert not edges(doc, "set-in")
    assert not edges(doc, "value-in-file")
    assert "sops:.:.env.prod#API_KEY" in node_ids(doc, "sops")
