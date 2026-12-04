"""The Secrets Store CSI Driver: what a SecretProviderClass mounts, and the Secret it syncs.

Each provider's rule is read from its own repository (aws 3.2.0, azure v1.8.2, gcp v1.21.0,
vault v1.8.0; the driver v1.6.2): its objects are YAML inside a parameter, and `secretObjects`
copy mounted files, by file name, into a Secret's keys.
"""

from __future__ import annotations

from conftest import edges, unresolved

from keylineage.diff import diff
from keylineage.scan import scan

AWS = """
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata: {name: aws-db, namespace: shop}
spec:
  provider: aws
  parameters:
    region: us-east-1
    objects: |
      - objectName: "prod/db"
        objectType: "secretsmanager"
        objectAlias: db.json
        jmesPath:
          - path: password
            objectAlias: db-password
      - objectName: "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf"
      - objectName: "/prod/flags"
        objectType: "ssmparameter"
  secretObjects:
    - secretName: db
      type: Opaque
      data:
        - objectName: db-password
          key: password
"""

WORKLOAD = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: shop}
spec:
  template:
    spec:
      containers:
        - name: api
          env:
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef: {name: db, key: password}
"""


def objects(document: dict) -> list[tuple[str, str, dict]]:
    return sorted((e["src"], e["dst"], e["attrs"]) for e in edges(document, "csi-object"))


def test_an_aws_class_mounts_each_object_and_syncs_a_key_into_its_secret(tree):
    document = scan(tree({"k8s/spc.yaml": AWS, "k8s/api.yaml": WORKLOAD}))
    spc = "file:k8s/spc.yaml"

    assert objects(document) == [
        (spc, "aws-sm:arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf",
         {"class": "aws-db", "file": "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf", "region": "us-east-1"}),
        (spc, "aws-sm:prod/db", {"class": "aws-db", "file": "db.json", "region": "us-east-1"}),
        (spc, "aws-sm:prod/db#password", {"class": "aws-db", "file": "db-password", "region": "us-east-1"}),
        (spc, "aws-ssm:/prod/flags", {"class": "aws-db", "file": "/prod/flags", "region": "us-east-1"}),
    ]  # fmt: skip
    (synced,) = edges(document, "synced-from")
    assert (synced["src"], synced["dst"]) == (
        "k8s-secret:k8s:shop/db#password",
        "aws-sm:prod/db#password",
    )
    assert document["gaps"] == []
    # Each object is placed on its own line, and the ARN is not listed again as a bare mention there.
    assert [e["evidence"][0]["line"] for e in sorted(edges(document, "csi-object"), key=lambda e: e["dst"])] == [
        15, 9, 13, 16,
    ]  # fmt: skip
    assert edges(document, "mentions") == []
    assert unresolved(document) == []


def test_the_region_of_a_class_is_where_its_secret_is_looked_for(tree):
    probe = {
        "kind": "aws-secrets",
        "file": "aws.json",
        "account": "123456789012",
        "complete": True,
        "regions": [
            {
                "region": region,
                "secrets": {"outcome": "listed", "entries": entries},
                "parameters": {"outcome": "listed", "entries": []},
            }
            for region, entries in (
                ("us-east-1", []),
                ("eu-west-1", [{"name": "prod/db", "arn": "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db-AbCdEf", "changed": "", "accessed": "", "deleted": ""}]),
            )
        ],
    }  # fmt: skip
    document = scan(tree({"spc.yaml": AWS}), probes=[probe])

    said = {(g["kind"], g["node"]) for g in document["gaps"]}
    # Listed in eu-west-1 only, and the class asks us-east-1: not joined, as for an External Secrets store.
    assert ("not-probed", "aws-sm:prod/db") in said
    (detail,) = [
        g["detail"]
        for g in document["gaps"]
        if (g["kind"], g["node"]) == ("not-probed", "aws-sm:prod/db")
    ]
    assert "us-east-1 was listed and has no such secret (one of its name is in eu-west-1)" in detail


def test_azure_gcp_and_vault_classes(tree):
    document = scan(
        tree(
            {
                "azure.yaml": """
                apiVersion: secrets-store.csi.x-k8s.io/v1
                kind: SecretProviderClass
                metadata: {name: kv}
                spec:
                  provider: azure
                  parameters:
                    keyvaultName: example-kv
                    tenantID: tid
                    objects: |
                      array:
                        - |
                          objectName: openai-key
                          objectAlias: OPENAI
                          objectType: secret
                        - |
                          objectName: tls
                          objectType: cert
                """,
                "gcp.yaml": """
                apiVersion: secrets-store.csi.x-k8s.io/v1
                kind: SecretProviderClass
                metadata: {name: gsm}
                spec:
                  provider: gcp
                  parameters:
                    secrets: |
                      - resourceName: "projects/example-project/secrets/pinecone/versions/latest"
                        path: "pinecone.txt"
                      - resourceName: "projects/$PROJECT_ID/locations/us-central1/secrets/regional/versions/3"
                        fileName: "regional.txt"
                      - resourceName: "projects/p/locations/global/parameters/flags/versions/v1"
                        path: "flags"
                """,
                "vault.yaml": """
                apiVersion: secrets-store.csi.x-k8s.io/v1
                kind: SecretProviderClass
                metadata: {name: vault-db}
                spec:
                  provider: vault
                  parameters:
                    vaultAddress: "https://vault:8200"
                    roleName: db
                    vaultNamespace: team-a
                    objects: |
                      - objectName: "db-password"
                        secretPath: "secret/data/db-pass"
                        secretKey: "password"
                """,
            }
        )
    )

    assert [(dst, a.get("file"), a.get("version", ""), a.get("namespace", "")) for _, dst, a in objects(document)] == [
        ("azure-kv:example-kv/certificate:tls", "tls", "", ""),
        ("azure-kv:example-kv/openai-key", "OPENAI", "", ""),
        ("gcp-sm:@us-central1/regional", "regional.txt", "3", ""),
        ("gcp-sm:example-project/pinecone", "pinecone.txt", "latest", ""),
        ("vault:secret/data/db-pass#password", "db-password", "", "team-a"),
    ]  # fmt: skip
    assert unresolved(document) == [("gcp.yaml", 12, "csi.secret-provider-class")]


def test_what_cannot_be_told_is_unresolved_and_another_group_is_not_read(tree):
    document = scan(
        tree(
            {
                "bad.yaml": """
                apiVersion: secrets-store.csi.x-k8s.io/v1
                kind: SecretProviderClass
                metadata: {name: one}
                spec:
                  provider: conjur
                ---
                apiVersion: secrets-store.csi.x-k8s.io/v1
                kind: SecretProviderClass
                metadata: {name: two}
                spec:
                  provider: aws
                  parameters:
                    objects: "- objectName: [unclosed"
                ---
                apiVersion: secrets-store.csi.x-k8s.io/v1
                kind: SecretProviderClass
                metadata: {name: three}
                spec:
                  provider: aws
                  parameters:
                    objects: |
                      - objectName: "{{ .Values.secret }}"
                        objectType: secretsmanager
                      - objectName: "arn:aws:ssm:us-east-1:123456789012:parameter/x"
                      - objectName: plain-name
                      - objectName: ok
                        objectType: secretsmanager
                        jmesPath:
                          - path: "{{ key }}"
                            objectAlias: k
                  secretObjects:
                    - secretName: "{{ .Values.name }}"
                    - secretName: s
                      data:
                        - {objectName: missing, key: k}
                        - {objectName: ok, key: "{{ k }}"}
                ---
                apiVersion: secrets-store.csi.x-k8s.io/v1
                kind: SecretProviderClass
                metadata: {name: four}
                spec:
                  provider: azure
                  parameters:
                    keyvaultName: "{{ .Values.vault }}"
                    objects: "array: []"
                ---
                apiVersion: secrets-store.csi.x-k8s.io/v1
                kind: SecretProviderClass
                metadata: {name: five}
                spec:
                  provider: azure
                  parameters:
                    keyvaultName: kv-ok
                    objects: |
                      array:
                        - |
                          objectName: x
                          objectType: rsa
                        - "objectName: [unclosed"
                ---
                apiVersion: secrets-store.csi.x-k8s.io/v1
                kind: SecretProviderClass
                metadata: {name: six}
                spec:
                  provider: vault
                  parameters:
                    objects: |
                      - objectName: a
                        secretPath: "{{ path }}"
                      - objectName: b
                        secretPath: secret/data/ok
                        secretKey: "a key"
                ---
                apiVersion: secrets-store.csi.x-k8s.io/v1
                kind: SecretProviderClass
                metadata: {name: seven}
                spec:
                  provider: gcp
                """,
                "other.yaml": """
                apiVersion: example.com/v1
                kind: SecretProviderClass
                metadata: {name: lookalike}
                spec:
                  provider: aws
                  parameters:
                    objects: |
                      - objectName: x
                        objectType: secretsmanager
                """,
            }
        )
    )

    assert [dst for _, dst, _ in objects(document)] == ["aws-sm:ok"]
    assert edges(document, "synced-from") == []
    assert sorted(u["line"] for u in document["unresolved"]) == [
        5, 13, 22, 24, 25, 29, 32, 35, 36, 45, 56, 59, 68, 70,
    ]  # fmt: skip
    reasons = {u["line"]: u["reason"] for u in document["unresolved"]}
    assert reasons[5] == "a provider not read here"
    assert reasons[13] == reasons[59] == "the YAML does not parse"
    assert reasons[35].startswith("objectName is a file no object of the class mounts")
    assert reasons[45] == "keyvaultName is templated or missing"


VAULT_CLASS = """
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata: {name: vault-db}
spec:
  provider: vault
  parameters:
    vaultNamespace: team-a
    objects: |
      - objectName: "db-password"
        secretPath: "secret/data/db-pass"
        secretKey: "password"
"""


def vault_probe(namespace: str) -> dict:
    return {
        "kind": "vault-kv",
        "file": "vault.json",
        "server": "prod",
        "namespace": namespace,
        "complete": True,
        "mounts": [
            {
                "mount": "secret",
                "version": "2",
                "folders": [{"path": "", "outcome": "listed"}],
                "secrets": [{"path": "db-pass"}],
            }
        ],
    }


def test_a_vault_object_joins_the_probe_of_its_namespace_and_no_other(tree):
    root = tree({"spc.yaml": VAULT_CLASS})

    same = scan(root, probes=[vault_probe("team-a")])
    assert same["gaps"] == []  # the listed secret is referenced, through its API path

    other = scan(root, probes=[vault_probe("team-b")])
    assert ("not-probed", "vault:secret/data/db-pass#password") in {
        (g["kind"], g["node"]) for g in other["gaps"]
    }


def test_a_parameter_nested_too_deeply_is_unresolved(tree):
    deep = "[" * 3000 + "]" * 3000
    document = scan(
        tree(
            {
                "deep.yaml": (
                    "apiVersion: secrets-store.csi.x-k8s.io/v1\nkind: SecretProviderClass\n"
                    "metadata: {name: deep}\nspec:\n  provider: aws\n  parameters:\n"
                    f'    objects: "{deep}"\n'
                )
            }
        )
    )

    assert [u["reason"] for u in document["unresolved"]] == ["the YAML is nested too deeply"]


def test_a_google_object_s_path_wins_over_its_file_name_and_a_new_object_is_a_change(tree):
    # `Secret.PathString` (gcp provider v1.21.0, config/config.go): Path when set, else FileName.
    gcp = """
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata: {name: gsm}
spec:
  provider: gcp
  parameters:
    secrets: |
      - resourceName: "projects/example-project/secrets/pinecone/versions/1"
        fileName: "ignored.txt"
        path: "pinecone.txt"
  secretObjects:
    - secretName: pinecone
      data:
        - {objectName: pinecone.txt, key: api-key}
"""
    before = scan(tree({"other.yaml": "a: 1\n"}))
    after = scan(tree({"gcp.yaml": gcp}))

    assert [a["file"] for _, _, a in objects(after)] == ["pinecone.txt"]
    assert [e["src"] for e in edges(after, "synced-from")] == ["k8s-secret:.:_/pinecone#api-key"]
    text = diff(before, after)
    assert "csi-object" in text and "gcp-sm:example-project/pinecone" in text


def test_a_patch_with_no_provider_says_so(tree):
    patch = """
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata: {name: cert}
spec:
  parameters:
    keyvaultName: kv-prod
"""
    document = scan(tree({"overlay/spc.yaml": patch}))

    assert [u["reason"] for u in document["unresolved"]] == [
        "no provider written: a patch, or a class made elsewhere"
    ]
