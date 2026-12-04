"""The Vault Secrets Operator: each of its secrets fills its destination Secret from Vault.

By the operator's own types and controllers (v1.6.2): `VaultStaticSecret` reads a KV secret at
`mount` and `path` (`kv-v1` or `kv-v2`); `VaultDynamicSecret` a dynamic secret's path; and
`VaultPKISecret` issues a certificate from `mount/[issuer/REF/]issue/ROLE`. The Secret is
`destination.name`, in the resource's own namespace, and holds whatever Vault returns, so the
whole Secret is filled.
"""

from __future__ import annotations

from conftest import edges, unresolved

from keylineage.scan import scan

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
          envFrom:
            - secretRef: {name: pg-creds}
      volumes:
        - name: tls
          secret: {secretName: api-tls}
"""

OPERATOR = """
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultStaticSecret
metadata: {name: db, namespace: shop}
spec:
  type: kv-v2
  mount: secret
  path: shop/db
  version: 3
  namespace: team-a
  destination: {name: db, create: true}
---
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultDynamicSecret
metadata: {name: pg, namespace: shop}
spec:
  mount: database
  path: creds/shop-api
  destination: {name: pg-creds, create: true}
---
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultPKISecret
metadata: {name: tls, namespace: shop}
spec:
  mount: pki
  role: shop-api
  issuerRef: shop-issuer
  commonName: api.shop.example
  destination: {name: api-tls, create: true, type: kubernetes.io/tls}
"""


def probe(*paths: str, namespace: str = "") -> dict:
    return {
        "kind": "vault-kv",
        "file": "vault.json",
        "server": "prod",
        "complete": True,
        **({"namespace": namespace} if namespace else {}),
        "mounts": [
            {
                "mount": "secret",
                "version": "2",
                "folders": [
                    {"path": "", "outcome": "listed"},
                    {"path": "shop/", "outcome": "listed"},
                ],
                "secrets": [{"path": path} for path in paths],
            }
        ],
    }


def test_each_operator_secret_fills_its_destination_from_vault(tree):
    document = scan(tree({"k8s/api.yaml": WORKLOAD, "k8s/vault.yaml": OPERATOR}))

    synced = {e["src"]: (e["dst"], e["attrs"]) for e in edges(document, "synced-from")}
    assert synced == {
        "k8s-secret:k8s:shop/db": (
            "vault:[secret]shop/db",
            {"kv_version": "v2", "namespace": "team-a", "version": "3"},
        ),
        "k8s-secret:k8s:shop/pg-creds": ("vault:[database]creds/shop-api", {"engine": "dynamic"}),
        "k8s-secret:k8s:shop/api-tls": (
            "vault:[pki]issuer/shop-issuer/issue/shop-api",
            {"engine": "pki"},
        ),
    }
    # The whole Secret is filled, so every key the workload reads has a source.
    assert document["gaps"] == []
    assert [e["evidence"][0]["reader"] for e in edges(document, "synced-from")] == [
        "vso.vault-secret"
    ] * 3


def test_a_static_secret_joins_the_vault_probe_and_a_missing_one_is_broken(tree):
    root = tree(
        {"k8s/api.yaml": WORKLOAD, "k8s/vault.yaml": OPERATOR.replace("namespace: team-a\n  ", "")}
    )

    # Listed, and filled into the Secret the workload reads: in use, neither dead nor broken.
    present = scan(root, probes=[probe("shop/db")])
    assert present["gaps"] == []

    absent = scan(root, probes=[probe("shop/other")])
    kinds = {(g["kind"], g["node"]) for g in absent["gaps"]}
    assert ("not-in-store", "vault:[secret]shop/db") in kinds
    # The dynamic and PKI paths are on mounts no KV probe lists: never called missing.
    assert not any("database" in node or "pki" in node for _, node in kinds)


def test_a_secret_asked_in_another_vault_namespace_is_not_this_probes_to_join(tree):
    document = scan(
        tree({"k8s/vault.yaml": OPERATOR}), probes=[probe("shop/other", namespace="team-b")]
    )

    assert [
        (g["kind"], g["node"]) for g in document["gaps"] if g["node"] == "vault:[secret]shop/db"
    ] == [("not-probed", "vault:[secret]shop/db")]


def test_a_certificate_without_an_issuer_and_a_kv_v1_secret(tree):
    document = scan(
        tree(
            {
                "v.yaml": """
                apiVersion: secrets.hashicorp.com/v1beta1
                kind: VaultPKISecret
                metadata: {name: tls}
                spec: {mount: /pki/, role: web, destination: {name: web-tls}}
                ---
                apiVersion: secrets.hashicorp.com/v1beta1
                kind: VaultStaticSecret
                metadata: {name: legacy}
                spec: {type: kv-v1, mount: kv, path: /legacy/app/, destination: {name: legacy}}
                """
            }
        )
    )

    assert sorted(
        (e["src"], e["dst"], e["attrs"].get("kv_version", ""))
        for e in edges(document, "synced-from")
    ) == [
        ("k8s-secret:.:_/legacy", "vault:[kv]legacy/app", "v1"),
        ("k8s-secret:.:_/web-tls", "vault:[pki]issue/web", ""),
    ]


def test_what_cannot_be_told_is_unresolved_and_another_group_is_not_read(tree):
    document = scan(
        tree(
            {
                "bad.yaml": """
                apiVersion: secrets.hashicorp.com/v1beta1
                kind: VaultStaticSecret
                metadata: {name: a}
                spec: {type: kv-v3, mount: secret, path: x, destination: {name: a}}
                ---
                apiVersion: secrets.hashicorp.com/v1beta1
                kind: VaultStaticSecret
                metadata: {name: b}
                spec: {type: kv-v2, mount: secret, path: "{{ .Values.path }}", destination: {name: b}}
                ---
                apiVersion: secrets.hashicorp.com/v1beta1
                kind: VaultDynamicSecret
                metadata: {name: c}
                spec: {mount: database, path: creds/x, destination: {name: "{{ .Values.name }}"}}
                ---
                apiVersion: secrets.hashicorp.com/v1beta1
                kind: VaultPKISecret
                metadata: {name: d}
                spec: {mount: pki, destination: {name: d}}
                ---
                apiVersion: secrets.hashicorp.com/v1beta1
                kind: VaultStaticSecret
                metadata: {name: e}
                spec: {type: kv-v2, mount: secret, path: x, version: latest, destination: {name: e}}
                ---
                apiVersion: secrets.hashicorp.com/v1beta1
                kind: VaultStaticSecret
                metadata: {name: f}
                spec: {type: kv-v2, mount: secret, path: x, namespace: "a b", destination: {name: f}}
                ---
                apiVersion: secrets.hashicorp.com/v1beta1
                kind: VaultStaticSecret
                metadata: {name: g}
                spec: {type: kv-v2, mount: secret, path: x, version: "²", destination: {name: g}}
                """,
                "other.yaml": """
                apiVersion: example.com/v1
                kind: VaultStaticSecret
                metadata: {name: lookalike}
                spec: {type: kv-v2, mount: secret, path: x, destination: {name: z}}
                """,
            }
        )
    )

    assert edges(document, "synced-from") == []
    assert [reader for _, _, reader in unresolved(document)] == ["vso.vault-secret"] * 7
