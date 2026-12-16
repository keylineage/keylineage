"""Kubernetes manifests: workload -> Secret -> store, joined by exact names inside one unit."""

from __future__ import annotations

from conftest import edges, node_ids, places, unresolved

from keylineage.scan import scan, to_json

DEPLOYMENT = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          env:
            - name: PINECONE_API_KEY
              valueFrom:
                secretKeyRef:
                  name: pinecone
                  key: api-key
            - name: LOG_LEVEL
              value: info
          envFrom:
            - secretRef:
                name: langsmith
              prefix: LS_
      volumes:
        - name: tls
          secret:
            secretName: api-tls
      imagePullSecrets:
        - name: registry
"""

EXTERNAL_SECRETS = """
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: pinecone
spec:
  secretStoreRef:
    name: backend
    kind: SecretStore
  data:
    - secretKey: api-key
      remoteRef:
        key: ml/pinecone
        property: api_key
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: langsmith-sync
spec:
  secretStoreRef:
    name: backend
  target:
    name: langsmith
  dataFrom:
    - extract:
        key: ml/langsmith
"""

VAULT_STORE = """
apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata:
  name: backend
spec:
  provider:
    vault:
      server: https://vault.example.internal
      path: secret
      version: v2
"""


def store(kind: str, name: str, provider: str, namespace: str = "") -> str:
    namespace_line = f"\n  namespace: {namespace}" if namespace else ""
    return f"""
apiVersion: external-secrets.io/v1beta1
kind: {kind}
metadata:
  name: {name}{namespace_line}
spec:
  provider:
{provider}
"""


def external_secret(
    name: str, store_name: str, key: str, store_kind: str = "SecretStore", namespace: str = ""
) -> str:
    namespace_line = f"\n  namespace: {namespace}" if namespace else ""
    return f"""
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: {name}{namespace_line}
spec:
  secretStoreRef:
    name: {store_name}
    kind: {store_kind}
  data:
    - secretKey: value
      remoteRef:
        key: {key}
"""


def test_a_workload_is_followed_through_its_secret_to_vault(tree):
    root = tree(
        {
            "chart/Chart.yaml": "name: api\n",
            "chart/templates/deployment.yaml": DEPLOYMENT,
            "chart/templates/externalsecret.yaml": EXTERNAL_SECRETS,
            "chart/templates/secretstore.yaml": VAULT_STORE,
        }
    )
    document = scan(root)
    api = "workload:chart:Deployment/_/api"

    (env,) = edges(document, "env")
    assert (env["src"], env["dst"], env["name"]) == (
        api,
        "k8s-secret:chart:_/pinecone#api-key",
        "PINECONE_API_KEY",
    )
    assert env["attrs"] == {"container": "api"}
    assert places(env) == [("chart/templates/deployment.yaml", 14, "k8s.env-secret-key-ref")]

    (from_vault,) = edges(document, "synced-from", "vault:[secret]ml/pinecone#api_key")
    assert from_vault["src"] == "k8s-secret:chart:_/pinecone#api-key"
    # The ExternalSecret that makes the Secret is named: `rotate plan kubernetes-sync` asks it to refresh.
    assert from_vault["attrs"] == {
        "external_secret": "pinecone",
        "kv_version": "v2",
        "server": "https://vault.example.internal",
    }
    assert places(from_vault) == [
        ("chart/templates/externalsecret.yaml", 12, "eso.external-secret")
    ]

    (env_from,) = edges(document, "env-from")
    assert (env_from["dst"], env_from["attrs"]) == (
        "k8s-secret:chart:_/langsmith",
        {"container": "api", "prefix": "LS_"},
    )
    (whole,) = edges(document, "synced-from", "vault:[secret]ml/langsmith")
    assert whole["src"] == "k8s-secret:chart:_/langsmith"

    assert [e["dst"] for e in edges(document, "mount")] == ["k8s-secret:chart:_/api-tls"]
    assert [e["dst"] for e in edges(document, "image-pull")] == ["k8s-secret:chart:_/registry"]
    # Only the two Secrets nothing here fills are gaps.
    assert [(g["kind"], g["node"]) for g in document["gaps"]] == [
        ("no-source-read", "k8s-secret:chart:_/api-tls"),
        ("no-source-read", "k8s-secret:chart:_/registry"),
    ]
    assert document["unresolved"] == []


def test_each_provider_gives_its_own_kind_of_address(tree):
    root = tree(
        {
            "k/kustomization.yaml": "resources: []\n",
            "k/stores.yaml": "---".join(
                [
                    store(
                        "SecretStore",
                        "aws-sm",
                        "    aws:\n      service: SecretsManager\n      region: eu-west-1",
                    ),
                    store(
                        "SecretStore",
                        "aws-ps",
                        "    aws:\n      service: ParameterStore\n      region: eu-west-1",
                    ),
                    store(
                        "SecretStore",
                        "azure",
                        "    azurekv:\n      vaultUrl: https://Example-KV.vault.azure.net",
                    ),
                    store("SecretStore", "gcp", "    gcpsm:\n      projectID: example-project"),
                    store(
                        "SecretStore",
                        "gcp-east",
                        "    gcpsm:\n      projectID: example-project\n      location: us-east1",
                    ),
                    store("SecretStore", "gcp-own", "    gcpsm:\n      auth: {}"),
                    store(
                        "SecretStore",
                        "gcp-templated",
                        "    gcpsm:\n      projectID: '{{ .Values.project }}'",
                    ),
                    store(
                        "SecretStore",
                        "gcp-place",
                        "    gcpsm:\n      projectID: example-project\n      location: '{{ .Values.region }}'",
                    ),
                    store(
                        "SecretStore",
                        "op",
                        "    onepassword:\n      connectHost: https://op.example",
                    ),
                ]
            ),
            "k/secrets.yaml": "---".join(
                [
                    external_secret("a", "aws-sm", "prod/pinecone"),
                    external_secret("b", "aws-ps", "/prod/langsmith/key"),
                    external_secret("c", "azure", "secret/pinecone-api-key"),
                    external_secret("d", "azure", "cert/tls"),
                    external_secret("e", "gcp", "nist-key"),
                    external_secret("f", "gcp-east", "regional-key"),
                    external_secret("g", "gcp-own", "own-key"),
                    external_secret("h", "gcp", "not/a-secret-id"),
                    external_secret("i", "gcp-templated", "k1"),
                    external_secret("j", "gcp-place", "k2"),
                    external_secret("k", "op", "item"),
                ]
            ),
        }
    )
    document = scan(root)

    assert sorted(e["dst"] for e in edges(document, "synced-from")) == [
        "aws-sm:prod/pinecone",
        "aws-ssm:/prod/langsmith/key",
        "azure-kv:example-kv/certificate:tls",
        "azure-kv:example-kv/pinecone-api-key",
        "external:k:SecretStore/gcp-place:k2",
        "external:k:SecretStore/gcp-templated:k1",
        "external:k:SecretStore/gcp:not/a-secret-id",
        "external:k:SecretStore/op:item",
        "gcp-sm:example-project/nist-key",
        "gcp-sm:example-project@us-east1/regional-key",
        # A store that names no project uses the one its login is in.
        "gcp-sm:own-key",
    ]
    (region,) = edges(document, "synced-from", "aws-sm:prod/pinecone")
    assert region["attrs"] == {"external_secret": "a", "region": "eu-west-1"}
    # A provider this build does not read is said so, and its address stays untyped.
    assert sorted((u["reader"], u["reason"]) for u in document["unresolved"]) == [
        ("eso.external-secret", "provider onepassword is not read yet"),
        ("eso.external-secret", "the remote key is not a Secret Manager secret id"),
        ("eso.external-secret", "the store's location is templated"),
        ("eso.external-secret", "the store's projectID is templated"),
    ]


def test_a_remote_key_that_cannot_name_a_key_vault_object_is_not_given_an_address(tree):
    root = tree(
        {
            "m/store.yaml": store(
                "SecretStore",
                "azure",
                "    azurekv:\n      vaultUrl: https://example-kv.vault.azure.net",
            ),
            "m/es.yaml": external_secret("a", "azure", "ml/pinecone"),
        }
    )
    document = scan(root)

    assert node_ids(document, "azure-keyvault") == []
    assert [u["reason"] for u in document["unresolved"]] == [
        "the remote key is not a Key Vault object name"
    ]


def test_a_store_that_was_not_read_leaves_the_provider_unnamed(tree):
    root = tree({"manifests/es.yaml": external_secret("a", "elsewhere", "ml/pinecone")})
    document = scan(root)

    assert [e["dst"] for e in edges(document, "synced-from")] == [
        "external:manifests:SecretStore/elsewhere:ml/pinecone"
    ]
    assert document["unresolved"] == []


def test_two_stores_with_one_name_are_candidates_not_a_choice(tree):
    vault = "    vault:\n      path: secret"
    root = tree(
        {
            "m/a.yaml": store("SecretStore", "backend", vault),
            "m/b.yaml": store("SecretStore", "backend", "    vault:\n      path: kv"),
            "m/es.yaml": external_secret("a", "backend", "ml/pinecone"),
        }
    )
    document = scan(root)

    assert node_ids(document, "vault") == []
    (item,) = document["unresolved"]
    assert item["reason"] == "more than one store has this name"
    assert item["candidates"] == ["m/a.yaml:7", "m/b.yaml:7"]


def test_a_namespace_written_on_one_side_only_does_not_join(tree):
    vault = "    vault:\n      path: secret"
    root = tree(
        {
            "m/store.yaml": store("SecretStore", "backend", vault),
            "m/es.yaml": external_secret("a", "backend", "ml/pinecone", namespace="prod"),
        }
    )
    document = scan(root)

    assert node_ids(document, "vault") == []
    assert node_ids(document, "external") == ["external:m:SecretStore/backend:ml/pinecone"]


def test_a_cluster_store_is_found_from_another_unit(tree):
    root = tree(
        {
            "platform/store.yaml": store(
                "ClusterSecretStore", "shared", "    vault:\n      path: kv"
            ),
            "app/es.yaml": external_secret(
                "a", "shared", "ml/pinecone", store_kind="ClusterSecretStore"
            ),
        }
    )
    document = scan(root)

    assert node_ids(document, "vault") == ["vault:[kv]ml/pinecone"]


def test_the_same_secret_name_in_two_units_never_links(tree):
    pod = """
    apiVersion: v1
    kind: Pod
    metadata:
      name: p
    spec:
      containers:
        - name: c
          envFrom:
            - secretRef:
                name: app
    """
    root = tree(
        {
            "a/Chart.yaml": "name: a\n",
            "a/templates/pod.yaml": pod,
            "b/Chart.yaml": "name: b\n",
            "b/templates/es.yaml": external_secret("app", "backend", "ml/app"),
        }
    )
    document = scan(root)

    assert [(g["kind"], g["node"]) for g in document["gaps"]] == [
        ("no-source-read", "k8s-secret:a:_/app"),
        ("no-consumer-read", "k8s-secret:b:_/app#value"),
    ]


def test_merge_keys_are_followed(tree):
    root = tree(
        {
            "pod.yaml": """
            apiVersion: v1
            kind: Pod
            metadata:
              name: p
            spec:
              containers:
                - name: a
                  env:
                    - &token
                      name: TOKEN
                      valueFrom:
                        secretKeyRef:
                          name: s
                          key: k
                - name: b
                  env:
                    - <<: *token
                      name: TOKEN_B
            """
        }
    )
    document = scan(root)

    assert [(e["name"], e["attrs"]["container"], e["dst"]) for e in edges(document, "env")] == [
        ("TOKEN", "a", "k8s-secret:.:_/s#k"),
        ("TOKEN_B", "b", "k8s-secret:.:_/s#k"),
    ]


def test_templated_names_are_unresolved_and_a_template_is_still_read_by_line(tree):
    root = tree(
        {
            "quoted.yaml": """
            apiVersion: v1
            kind: Pod
            metadata:
              name: p
            spec:
              containers:
                - name: c
                  env:
                    - name: TOKEN
                      valueFrom:
                        secretKeyRef:
                          name: "{{ .Release.Name }}-secrets"
                          key: token
            """,
            "chart/Chart.yaml": "name: c\n",
            "chart/templates/deployment.yaml": """
            apiVersion: apps/v1
            kind: Deployment
            metadata:
              name: {{ include "c.fullname" . }}
              annotations:
                vault.hashicorp.com/agent-inject-secret-pinecone: "secret/data/ml/pinecone"
            {{- if .Values.enabled }}
            spec: {}
            {{- end }}
            """,
            # A templated file of a kind that is not read is not composed, so it is not noted.
            "chart/templates/configmap.yaml": """
            apiVersion: v1
            kind: ConfigMap
            metadata:
              name: {{ include "c.fullname" . }}
            {{- if .Values.enabled }}
            data: {}
            {{- end }}
            """,
        }
    )
    document = scan(root)

    assert node_ids(document, "k8s-secret") == []
    assert unresolved(document) == [("quoted.yaml", 12, "k8s.env-secret-key-ref")]
    assert [(n["file"], n["kind"]) for n in document["notes"]] == [
        ("chart/templates/deployment.yaml", "template-not-parsed")
    ]
    assert node_ids(document, "vault") == ["vault:secret/data/ml/pinecone"]


def test_a_workload_whose_own_name_is_templated_still_reads_the_secret_it_names(tree):
    root = tree(
        {
            "deploy.yaml": """
            apiVersion: apps/v1
            kind: Deployment
            metadata:
              name: "{{ .Release.Name }}-app"
            spec:
              template:
                spec:
                  containers:
                    - name: app
                      env:
                        - name: PASSWORD
                          valueFrom:
                            secretKeyRef:
                              name: app-secrets
                              key: password
            """,
            "secret.yaml": """
            apiVersion: v1
            kind: Secret
            metadata:
              name: app-secrets
            data:
              password: cGFzc3dvcmQ=
            """,
        }
    )
    document = scan(root)

    # The Deployment has no name the graph can use, but the Secret it reads is literal: the read is
    # kept under an unnamed workload, so the key is not left looking like nothing reads it.
    assert [(e["src"], e["dst"]) for e in edges(document, "env")] == [
        ("workload:.:Deployment/_/(templated)", "k8s-secret:.:_/app-secrets#password")
    ]
    assert [g for g in document["gaps"] if g["kind"] == "no-consumer-read"] == []
    assert unresolved(document) == [("deploy.yaml", 4, "k8s.object")]


def test_an_external_secret_whose_own_name_is_templated_still_reads_its_remote_key(tree):
    root = tree(
        {
            "es.yaml": """
            apiVersion: external-secrets.io/v1
            kind: ExternalSecret
            metadata:
              name: "{{ .Release.Name }}-nist"
              namespace: prod
            spec:
              secretStoreRef: {name: aws, kind: ClusterSecretStore}
              target: {name: nist}
              data:
                - secretKey: password
                  remoteRef: {key: /prod/nist}
            ---
            apiVersion: external-secrets.io/v1
            kind: ClusterSecretStore
            metadata:
              name: aws
            spec:
              provider:
                aws:
                  service: ParameterStore
                  region: us-east-1
            """,
        }
    )
    probe = {
        "$keylineage": "probe",
        "schema": "1.0",
        "kind": "aws-secrets",
        "account": "111122223333",
        "as": "arn:aws:iam::111122223333:user/operator",
        "complete": True,
        "file": "aws.json",
        "profile": "",
        "regions": [
            {
                "region": "us-east-1",
                "secrets": {"outcome": "listed", "entries": []},
                "parameters": {
                    "outcome": "listed",
                    "entries": [
                        {
                            "name": "/prod/nist",
                            "type": "SecureString",
                            "modified": "2026-01-15T12:00:00+00:00",
                        }
                    ],
                },
            }
        ],
        "problems": [],
    }
    document = scan(root, probes=[probe])

    # The ExternalSecret has no name the graph can use, but its remote key is literal: the read is
    # kept under an unnamed ExternalSecret, so the probed entry is not left looking unreferenced.
    assert [(e["src"], e["dst"]) for e in edges(document, "synced-from")] == [
        ("k8s-secret:.:prod/nist#password", "aws-ssm:/prod/nist")
    ]
    assert [g for g in document["gaps"] if g["kind"] == "no-reference-read"] == []


def test_a_list_and_a_cron_job_are_read(tree):
    root = tree(
        {
            "all.yaml": """
            apiVersion: v1
            kind: List
            items:
              - apiVersion: batch/v1
                kind: CronJob
                metadata:
                  name: nightly
                  namespace: jobs
                spec:
                  jobTemplate:
                    spec:
                      template:
                        spec:
                          containers:
                            - name: run
                              env:
                                - name: NIST_API_KEY
                                  valueFrom:
                                    secretKeyRef:
                                      name: nist
                                      key: key
            """
        }
    )
    document = scan(root)

    (env,) = edges(document, "env")
    assert (env["src"], env["dst"]) == (
        "workload:.:CronJob/jobs/nightly",
        "k8s-secret:.:jobs/nist#key",
    )


def test_a_secret_manifest_gives_key_names_and_placeholders_and_never_a_value(tree):
    root = tree(
        {
            "argo/secret.yaml": """
            apiVersion: v1
            kind: Secret
            metadata:
              name: app
              annotations:
                avp.kubernetes.io/path: "secret/data/ml/app"
            stringData:
              pinecone: <path:secret/data/ml/pinecone#api_key>
              langsmith: <api_key>
              literal: PLANTED-VALUE-123
              templated: "{{ .Values.token }}"
            data:
              encoded: UExBTlRFRC1WQUxVRQ==
            """
        }
    )
    document = scan(root)
    app = "k8s-secret:argo:_/app"

    assert sorted((e["src"], e["dst"]) for e in edges(document, "synced-from")) == [
        (f"{app}#langsmith", "avp:secret/data/ml/app#api_key"),
        (f"{app}#pinecone", "avp:secret/data/ml/pinecone#api_key"),
    ]
    # The placeholder the manifest reader placed is not also a bare mention of its line.
    assert edges(document, "mentions") == []
    in_file = edges(document, "value-in-file")
    assert [(e["src"], e["dst"]) for e in in_file] == [
        (f"{app}#encoded", "file:argo/secret.yaml"),
        (f"{app}#literal", "file:argo/secret.yaml"),
    ]
    assert [e["evidence"][0]["text"] for e in in_file] == ["data.encoded", "stringData.literal"]
    assert unresolved(document) == [("argo/secret.yaml", 11, "k8s.secret-manifest")]

    text = to_json(document)
    assert "PLANTED-VALUE-123" not in text
    assert "UExBTlRFRC1WQUxVRQ" not in text
    assert ".Values.token" not in text


def test_a_target_template_fills_the_whole_secret(tree):
    root = tree(
        {
            "es.yaml": """
            apiVersion: external-secrets.io/v1beta1
            kind: ExternalSecret
            metadata:
              name: app
            spec:
              secretStoreRef:
                name: backend
              target:
                template:
                  data:
                    config.json: '{"key": "{{ .raw }}"}'
              data:
                - secretKey: raw
                  remoteRef:
                    key: ml/app
            """
        }
    )
    document = scan(root)

    assert [e["src"] for e in edges(document, "synced-from")] == ["k8s-secret:.:_/app"]


def test_a_workload_with_no_pod_spec_reads_nothing(tree):
    document = scan(
        tree(
            {
                "deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: empty}\nspec: {replicas: 1}\n"
            }
        )
    )

    assert document["nodes"] == [] and document["edges"] == [] and document["unresolved"] == []


def test_a_yaml_null_is_not_written_and_a_quoted_null_is_a_name(tree):
    pod = """
apiVersion: v1
kind: Pod
metadata:
  name: app
  namespace: {namespace}
spec:
  containers:
    - name: c
      envFrom:
        - secretRef:
            name: {name}
  volumes:
    - name: v
      secret:
        secretName: {name}
"""
    for written in ("null", "~"):
        document = scan(tree({"pod.yaml": pod.format(namespace=written, name=written)}))
        assert "null" not in to_json(document)

    quoted = scan(tree({"pod.yaml": pod.format(namespace='"null"', name='"null"')}))
    assert "null" in to_json(quoted)
