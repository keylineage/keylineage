"""The written reference forms: each is read exactly, and anything computed is listed, not guessed."""

from __future__ import annotations

import pytest
from conftest import edges, node_ids, places, unresolved, write_tree

from keylineage.model import scrubbed
from keylineage.scan import scan, to_json


def test_key_vault_references_are_read_once_each(tree):
    root = tree(
        {
            "infra/app.bicep": """
            param location string
            var a = '@Microsoft.KeyVault(SecretUri=https://example-kv.vault.azure.net/secrets/pinecone-api-key/)'
            var b = '@Microsoft.KeyVault(VaultName=Example-KV;SecretName=langsmith-key)'
            var c = '@Microsoft.KeyVault(SecretUri=https://example-kv.vault.azure.net/secrets/db/0123456789abcdef0123456789abcdef)'
            """
        }
    )
    document = scan(root)

    assert node_ids(document, "azure-keyvault") == [
        "azure-kv:example-kv/db",
        "azure-kv:example-kv/langsmith-key",
        "azure-kv:example-kv/pinecone-api-key",
    ]
    # The URI inside a reference is the same finding, not a second one.
    for name, line in (("pinecone-api-key", 2), ("langsmith-key", 3), ("db", 4)):
        (edge,) = edges(document, "mentions", f"azure-kv:example-kv/{name}")
        assert places(edge) == [("infra/app.bicep", line, "azure.keyvault-reference")]
    (versioned,) = edges(document, "mentions", "azure-kv:example-kv/db")
    assert versioned["attrs"] == {"version": "0123456789abcdef0123456789abcdef"}
    assert document["unresolved"] == []


def test_a_key_vault_uri_on_its_own_is_read(tree):
    root = tree(
        {
            "appconfig.json": '{\n  "uri": "https://shared-kv.vault.azure.net/secrets/nist-nvd-key"\n}\n'
        }
    )
    document = scan(root)

    (edge,) = edges(document, "mentions", "azure-kv:shared-kv/nist-nvd-key")
    assert places(edge) == [("appconfig.json", 2, "azure.keyvault-uri")]
    assert edge["evidence"][0]["text"] == "https://shared-kv.vault.azure.net/secrets/nist-nvd-key"


def test_a_computed_key_vault_reference_is_listed_unless_only_its_vault_is_computed(tree):
    # A vault computed with the secret's name written is that secret in a vault not written
    # (`tests/test_unwritten_vault.py`); any other computed part leaves the reference unresolved.
    root = tree(
        {
            "infra/app.bicep": """
            var a = '@Microsoft.KeyVault(SecretUri=${kv.properties.vaultUri}secrets/foo/)'
            var b = '@Microsoft.KeyVault(VaultName=${kvName};SecretName=my-secret)'
            var c = 'https://${name}.vault.azure.net/secrets/foo'
            var d = 'https://v-prod.vault.azure.net/secrets/app-${env}'
            """
        }
    )
    document = scan(root)

    assert node_ids(document, "azure-keyvault") == ["azure-kv:my-secret"]
    assert unresolved(document) == [
        ("infra/app.bicep", 1, "azure.keyvault-reference"),
        ("infra/app.bicep", 3, "azure.keyvault-uri"),
        ("infra/app.bicep", 4, "azure.keyvault-uri"),
    ]


def test_cloudformation_dynamic_references(tree):
    root = tree(
        {
            "template.yaml": """
            Resources:
              Db:
                Properties:
                  A: '{{resolve:secretsmanager:prod/db:SecretString:password}}'
                  B: '{{resolve:secretsmanager:arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf:SecretString:token::}}'
                  C: '{{resolve:ssm-secure:/prod/pinecone/key:3}}'
                  D: '{{resolve:ssm:/plain/parameter}}'
                  E: !Sub '{{resolve:secretsmanager:${Env}/db:SecretString:password}}'
            """
        }
    )
    document = scan(root)

    arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf"
    assert node_ids(document, "aws-secretsmanager") == [
        f"aws-sm:{arn}#token",
        "aws-sm:prod/db#password",
    ]
    assert node_ids(document, "aws-ssm") == ["aws-ssm:/prod/pinecone/key"]
    # The ARN inside the dynamic reference is not a second finding.
    (by_arn,) = edges(document, "mentions", f"aws-sm:{arn}#token")
    assert places(by_arn) == [("template.yaml", 5, "aws.cloudformation-dynamic-reference")]
    (parameter,) = edges(document, "mentions", "aws-ssm:/prod/pinecone/key")
    assert parameter["attrs"] == {"version": "3"}
    # A plain `ssm` reference is not a secret and is not read; the `!Sub` one is computed.
    assert unresolved(document) == [("template.yaml", 8, "aws.cloudformation-dynamic-reference")]


def test_secrets_manager_arns_and_patterns(tree):
    root = tree(
        {
            "taskdef.json": """
            {
              "secrets": [
                {"name": "PINECONE_API_KEY",
                 "valueFrom": "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/pinecone-a1b2c3:api_key::"}
              ],
              "policy": "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/*",
              "sub": "arn:aws:secretsmanager:${AWS::Region}:${AWS::AccountId}:secret:prod/db",
              "bucket": "arn:aws:s3:::not-a-secret"
            }
            """
        }
    )
    document = scan(root)

    assert node_ids(document, "aws-secretsmanager") == [
        "aws-sm:arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/pinecone-a1b2c3#api_key"
    ]
    assert unresolved(document) == [
        ("taskdef.json", 6, "aws.secretsmanager-arn"),
        ("taskdef.json", 7, "aws.secretsmanager-arn"),
    ]


def test_databricks_secret_references_in_config_and_python(tree):
    root = tree(
        {
            "jobs/job.json": '{"spark_env_vars": {"PINECONE_API_KEY": "{{secrets/ml-scope/pinecone-key}}"}}\n',
            "jobs/cluster.py": 'ENV = {\n    "LANGSMITH_API_KEY": "{{secrets/ml-scope/langsmith}}",\n    "X": "{{secrets/${scope}/x}}",\n}\n',
        }
    )
    document = scan(root)

    assert node_ids(document, "databricks") == [
        "databricks:ml-scope/langsmith",
        "databricks:ml-scope/pinecone-key",
    ]
    (edge,) = edges(document, "mentions", "databricks:ml-scope/langsmith")
    assert edge["src"] == "file:jobs/cluster.py"
    assert places(edge) == [("jobs/cluster.py", 2, "databricks.secret-reference")]
    assert unresolved(document) == [("jobs/cluster.py", 3, "databricks.secret-reference")]


def test_argocd_vault_plugin_placeholders(tree):
    root = tree(
        {
            "values.yaml": """
            pinecone: <path:secret/data/ml/pinecone#api_key>
            pinned: <path:secret/data/ml/langsmith#api_key#2>
            encoded: <path:secret/data/ml/nist#key | base64encode>
            computed: "<path:secret/data/{{ .Values.env }}/x#key>"
            svg: '<path d="M0 0h24v24H0z"/>'
            """
        }
    )
    document = scan(root)

    assert node_ids(document, "avp") == [
        "avp:secret/data/ml/langsmith#api_key",
        "avp:secret/data/ml/nist#key",
        "avp:secret/data/ml/pinecone#api_key",
    ]
    (pinned,) = edges(document, "mentions", "avp:secret/data/ml/langsmith#api_key")
    assert pinned["attrs"] == {"version": "2"}
    assert unresolved(document) == [("values.yaml", 4, "avp.path-placeholder")]


def test_vault_agent_annotations_and_templates(tree):
    root = tree(
        {
            "values.yaml": """
            podAnnotations:
              vault.hashicorp.com/agent-inject-secret-pinecone: "secret/data/ml/pinecone"
              vault.hashicorp.com/agent-inject-secret-db: database/creds/readonly
              vault.hashicorp.com/agent-inject-secret-tpl: "secret/data/{{ .Values.env }}/x"
            """,
            "config.ctmpl": """
            {{ with secret "secret/data/ml/langsmith" }}{{ .Data.data.api_key }}{{ end }}
            {{- with secret (printf "secret/data/%s" .env) -}}x{{- end }}
            """,
        }
    )
    document = scan(root)

    assert node_ids(document, "vault") == [
        "vault:database/creds/readonly",
        "vault:secret/data/ml/langsmith",
        "vault:secret/data/ml/pinecone",
    ]
    (named,) = edges(document, "mentions", "vault:secret/data/ml/pinecone")
    assert named["name"] == "pinecone"
    assert places(named) == [("values.yaml", 2, "vault.agent-inject-annotation")]
    assert unresolved(document) == [
        ("config.ctmpl", 2, "vault.template-secret"),
        ("values.yaml", 4, "vault.agent-inject-annotation"),
    ]


def test_evidence_quotes_the_reference_and_nothing_beside_it(tree):
    root = tree(
        {
            "job.yaml": """
            password: PLANTED-ONE  # see {{secrets/ml-scope/db}}
            note: token=PLANTED-TWO https://${x}.vault.azure.net/secrets/y
            glued: PLANTED-THREE{{secrets/${scope}/k}}
            glued_url: PLANTED-FOUR,https://${x}.vault.azure.net/secrets/z
            glued_arn: PLANTED-FIVE=arn:aws:secretsmanager:${AWS::Region}:1:secret:x
            """
        }
    )
    document = scan(root)
    text = to_json(document)

    assert "databricks:ml-scope/db" in text
    assert [u["text"] for u in document["unresolved"]] == [
        "https://${x}.vault.azure.net/secrets/y",
        "{{secrets/${scope}/k}}",
        "https://${x}.vault.azure.net/secrets/z",
        "arn:aws:secretsmanager:${AWS::Region}:1:secret:x",
    ]
    for planted in ("ONE", "TWO", "THREE", "FOUR", "FIVE"):
        assert f"PLANTED-{planted}" not in text


def test_text_from_a_file_reaches_the_output_without_control_characters(tree):
    root = tree({"job.yaml": "a: '{{secrets/\x1b[31mred/\x07bell}}'\n"})
    document = scan(root)

    (item,) = document["unresolved"]
    assert "\x1b" not in item["text"] and "\x07" not in item["text"]


@pytest.mark.parametrize(
    ("line", "shown"),
    [
        # What may be a value in a reference not in its written form is never quoted (the review of 2026-11-29).
        (
            "c: https://user:PLANTED@kv-prod.vault.azure.net/secrets/",
            "https://…@kv-prod.vault.azure.net/secrets/",
        ),
        (
            'e: "@Microsoft.KeyVault(SecretUri=https://kv-prod.vault.azure.net/secrets/db?sig=PLANTED)"',
            "@Microsoft.KeyVault(SecretUri=https://kv-prod.vault.azure.net/secrets/db?…)",
        ),
        (
            'f: "@Microsoft.KeyVault(VaultName=kv;SecretName=db;token=PLANTED)"',
            "@Microsoft.KeyVault(VaultName=kv;SecretName=db;token=…)",
        ),
        ('j: "{{ with secret \\"secret/data/db\\" \\"password: PLANTED\\" }}"', "password: …"),
    ],
)
def test_text_of_a_reference_not_in_its_written_form_leaves_out_what_may_be_a_value(
    tmp_path, line, shown
):
    document = scan(write_tree(tmp_path, {"a.yaml": line + "\n"}))
    (text,) = [item["text"] for item in document["unresolved"]]
    assert shown in text and "PLANTED" not in to_json(document)


def test_a_secret_named_in_an_arn_is_quoted_whole():

    assert (
        scrubbed("arn:aws:secretsmanager:us-east-1:1:secret:app/db")
        == "arn:aws:secretsmanager:us-east-1:1:secret:app/db"
    )
    assert (
        scrubbed("password=x secret: y API_KEY = z client-secret=w Token=v")
        == "password=… secret: … API_KEY = … client-secret=… Token=…"
    )
