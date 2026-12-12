"""The less-travelled branches: odd YAML, forms that almost match, files that cannot be read, report text."""

from __future__ import annotations

import os
import runpy
import sys
from pathlib import Path

import pytest
from conftest import edges, node_ids, unresolved, write_tree

from keylineage import cli
from keylineage import walk as walk_module
from keylineage.cli import main
from keylineage.model import Note
from keylineage.report import explain, summary
from keylineage.scan import scan, to_json
from keylineage.walk import read_text, walk

SAMPLE = Path(__file__).parent.parent / "examples" / "sample"
STORES = ("vault", "aws-secretsmanager", "aws-ssm", "azure-keyvault", "databricks", "avp")


def one_line(tmp_path: Path, line: str) -> dict:
    (tmp_path / "f.yaml").write_text(f"k: '{line}'\n", encoding="utf-8")
    return scan(str(tmp_path))


def manifest(tmp_path: Path, text: str, name: str = "m.yaml") -> dict:
    return scan(write_tree(tmp_path, {name: text}))


def store_ids(document: dict) -> list[str]:
    return [n["id"] for n in document["nodes"] if n["kind"] in STORES]


# --- Written forms: every accepted spelling, every near miss ------------------------------------


@pytest.mark.parametrize(
    ("line", "node_id", "attrs"),
    [
        ("@Microsoft.KeyVault(VaultName=kv-prod;SecretName=db;)", "azure-kv:kv-prod/db", {}),
        ("@Microsoft.KeyVault( SecretName = db ; VaultName = KV-Prod )", "azure-kv:kv-prod/db", {}),
        (
            "@Microsoft.KeyVault(VaultName=kv-prod;SecretName=db;SecretVersion=0123456789ABCDEF0123456789abcdef)",
            "azure-kv:kv-prod/db",
            {"version": "0123456789ABCDEF0123456789abcdef"},
        ),
        (
            "@microsoft.keyvault(secreturi=https://KV-Prod.Vault.Azure.Net/secrets/db)",
            "azure-kv:kv-prod/db",
            {},
        ),
        (
            "@Microsoft.KeyVault(SecretUri= https://kv-prod.vault.azure.net/secrets/db/ )",
            "azure-kv:kv-prod/db",
            {},
        ),
        ("https://kv-prod.vault.azure.net:443/secrets/db", "azure-kv:kv-prod/db", {}),
        ("https://kv-prod.vault.usgovcloudapi.net/secrets/db/", "azure-kv:kv-prod/db", {}),
        ("https://kv-prod.vault.azure.net/secrets/db/not-a-version", "azure-kv:kv-prod/db", {}),
        ("{{resolve:secretsmanager:prod/db}}", "aws-sm:prod/db", {}),
        ("{{resolve:secretsmanager:prod/db::password}}", "aws-sm:prod/db#password", {}),
        (
            "{{resolve:secretsmanager:prod/db:SecretString:password:AWSPREVIOUS}}",
            "aws-sm:prod/db#password",
            {"version_stage": "AWSPREVIOUS"},
        ),
        (
            "{{resolve:secretsmanager:prod/db:SecretString:password::8a1b2c3d}}",
            "aws-sm:prod/db#password",
            {"version_id": "8a1b2c3d"},
        ),
        (
            "{{resolve:secretsmanager:arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:x-AbCdEf}}",
            "aws-sm:arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:x-AbCdEf",
            {},
        ),
        ("{{resolve:ssm-secure:name-only}}", "aws-ssm:name-only", {}),
        ("{{resolve:ssm-secure:/a/b:12}}", "aws-ssm:/a/b", {"version": "12"}),
        (
            "arn:aws-cn:secretsmanager:cn-north-1:123456789012:secret:a/b",
            "aws-sm:arn:aws-cn:secretsmanager:cn-north-1:123456789012:secret:a/b",
            {},
        ),
        ("{{secrets/a.b@c/d_e-f}}", "databricks:a.b@c/d_e-f", {}),
        ("<path:kv/data/a#b|base64encode>", "avp:kv/data/a#b", {}),
        ('{{- range secret "kv/data/a" }}', "vault:kv/data/a", {}),
    ],
)
def test_each_accepted_spelling_is_one_address(tmp_path, line, node_id, attrs):
    document = one_line(tmp_path, line.replace("'", "''"))

    assert store_ids(document) == [node_id]
    assert document["unresolved"] == []
    (edge,) = edges(document, "mentions")
    assert edge["attrs"] == attrs


@pytest.mark.parametrize(
    "line",
    [
        "@Microsoft.KeyVault(VaultName=kv-prod)",
        "@Microsoft.KeyVault(SecretName=db)",
        "@Microsoft.KeyVault(VaultName=kv-prod;SecretName=db;Extra=1)",
        "@Microsoft.KeyVault(VaultName=kv-prod;SecretName=db;SecretVersion=latest)",
        "@Microsoft.KeyVault(VaultName=kv-prod;novalue)",
        "@Microsoft.KeyVault(VaultName=kv;SecretName=db)",
        "@Microsoft.KeyVault(VaultName=kv-prod;SecretName=d_b)",
        "@Microsoft.KeyVault(SecretUri=https://kv-prod.vault.azure.net/keys/db)",
        "@Microsoft.KeyVault(SecretUri=https://kv-prod.example.com/secrets/db)",
        "@Microsoft.KeyVault()",
        "@Microsoft.KeyVault(" + "VaultName=kv-prod;" * 30 + ")",
        "@Microsoft.KeyVault(VaultName=kv-prod;SecretName=db",
        "https://kv.vault.azure.net/secrets/db",
        "https://kv-prod.vault.azure.net/secrets/d_b",
        "https://kv-prod.vault.azure.net/secrets/" + "a" * 128,
        "https://kv-prod.vault.azure.net/secrets/",
        "{{resolve:ssm-secure:/a/b:3:extra}}",
        "{{resolve:ssm-secure:/a$b}}",
        "{{resolve:ssm-secure:/a/b:latest}}",
        "{{resolve:ssm-secure:/a/b:\u0663}}",
        "{{resolve:ssm-secure:}}",
        "{{resolve:secretsmanager:arn:aws:secretsmanager:us-east-1}}",
        "{{resolve:secretsmanager:arn:aws:iam:us-east-1:123456789012:secret:x}}",
        "{{resolve:secretsmanager:prod/db:SecretBinary:x}}",
        "{{resolve:secretsmanager:prod/db:SecretString:k:stage:id:extra}}",
        "{{resolve:secretsmanager:prod/db:SecretString:k$y}}",
        "{{resolve:secretsmanager:pr$od/db}}",
        "{{resolve:secretsmanager:prod db}}",
        "{{resolve:secretsmanager:" + "x" * 800 + "}}",
        "arn:aws:secretsmanager:us-east-1:12345:secret:short-account",
        "arn:aws:secretsmanager:us-east-1:123456789012:secret:prefix?",
        "arn:aws:secretsmanager:us-east-1:123456789012:secret:${Name}",
        "arn:aws:secretsmanager:us-east-1:123456789012:secret:",
        "{{secrets/scope}}",
        "{{secrets/scope/key/extra}}",
        "{{secrets/sc ope/key}}",
        "{{secrets/scope/key}",
        "<path:kv/data/a>",
        "<path:kv/data/a#b",
        "<path:#b>",
        "<path:kv data/a#b>",
        "vault.hashicorp.com/agent-inject-secret-x: kv/data/$(ENV)/a",
        "vault.hashicorp.com/agent-inject-secret-{{ .n }}: kv/data/a",
        "vault.hashicorp.com/agent-inject-secret-x kv/data/a",
        '{{ with secret "kv/data/a b" }}',
        "{{ with secret $path }}",
        '{{ range secret "" }}',
    ],
)
def test_a_near_miss_is_listed_once_and_gives_no_address(tmp_path, line):
    document = one_line(tmp_path, line.replace("'", "''"))

    assert store_ids(document) == []
    assert len(document["unresolved"]) == 1, document["unresolved"]
    assert document["unresolved"][0]["line"] == 1


@pytest.mark.parametrize(
    "line",
    [
        "{{resolve:ssm:/plain/parameter}}",
        "{{ secrets/scope/key }}",
        "{{secret/scope/key}}",
        "Microsoft.KeyVault(VaultName=kv-prod;SecretName=db)",
        "https://kv-prod.vault.azure.net/keys/signing",
        "https://kv-prod.vault.azure.net/certificates/tls",
        "https://kv-prod.blob.core.windows.net/secrets/db",
        "arn:aws:s3:::bucket/secret",
        "arn:aws:iam::123456789012:role/secretsmanager",
        "path:kv/data/a#b",
        "vault.hashicorp.com/agent-inject: true",
        "vault.hashicorp.com/agent-inject-template-x: something",
        '{{ with index .Values "secret" }}',
        '{{ secret "kv/data/a" }}',
    ],
)
def test_text_that_only_resembles_a_form_is_not_a_finding(tmp_path, line):
    document = one_line(tmp_path, line.replace("'", "''"))

    assert document["nodes"] == [] and document["unresolved"] == []


def test_an_unresolved_quote_never_reaches_back_across_a_space_to_another_url(tmp_path):
    document = one_line(
        tmp_path, "see https://docs.example.com/x then PLANTED kv.vault.azure.net/secrets/${name}"
    )

    assert [u["text"] for u in document["unresolved"]] == [".vault.azure.net/secrets/${name}"]
    assert "PLANTED" not in to_json(document) and "docs.example.com" not in to_json(document)


def test_a_bare_placeholder_means_nothing_without_the_annotation_that_gives_its_path(tmp_path):
    text = """
apiVersion: v1
kind: Secret
metadata:
  name: s
stringData:
  token: <api_key>
"""
    document = manifest(tmp_path, text)

    # With no `avp.kubernetes.io/path` there is no path to pair it with: it is a value written in the file.
    assert node_ids(document, "avp") == []
    assert [(e["kind"], e["src"]) for e in document["edges"] if e["kind"] != "part-of"] == [
        ("value-in-file", "k8s-secret:.:_/s#token")
    ]
    assert "api_key" not in to_json(document)


def test_the_same_address_on_several_lines_is_one_edge_with_each_place(tmp_path):
    (tmp_path / "f.yaml").write_text(
        "".join(f"k{i}: '{{{{secrets/s/k}}}}'\n" for i in range(7)), encoding="utf-8"
    )
    document = scan(str(tmp_path))

    (edge,) = document["edges"]
    assert [e["line"] for e in edge["evidence"]] == [1, 2, 3, 4, 5, 6, 7]
    assert "f.yaml:1, f.yaml:2, f.yaml:3, f.yaml:4, f.yaml:5, +2 more" in summary(document)


def test_two_forms_on_one_line_are_both_read(tmp_path):
    document = one_line(tmp_path, "{{secrets/s/k}} <path:a/b#c> {{secrets/s/k}}")

    assert store_ids(document) == ["avp:a/b#c", "databricks:s/k"]


def test_very_long_evidence_is_cut_and_marked(tmp_path):
    long_path = "kv/" + "a" * 390
    document = one_line(tmp_path, f"<path:{long_path}#k>")

    (edge,) = document["edges"]
    assert edge["dst"] == f"avp:{long_path}#k"
    assert len(edge["evidence"][0]["text"]) == 200 and edge["evidence"][0]["text"].endswith("…")


# --- Kubernetes manifests: odd but valid YAML ----------------------------------------------------


def test_empty_documents_and_keys_that_are_not_text_are_passed_over(tmp_path):
    document = manifest(
        tmp_path,
        """
        ---
        ---
        apiVersion: v1
        kind: Pod
        metadata:
          name: p
          ? [a, complex, key]
          : value
        spec:
          ? {another: one}
          : value
          imagePullSecrets:
            - name: registry
        ---
        apiVersion: v1
        kind: Secret
        metadata:
          name: s
        stringData:
          ? [not, text]
          : ignored
          ok: <path:a/b#c>
        """,
    )

    assert [e["dst"] for e in edges(document, "image-pull")] == ["k8s-secret:.:_/registry"]
    assert [e["src"] for e in edges(document, "synced-from")] == ["k8s-secret:.:_/s#ok"]
    assert document["unresolved"] == [] and document["notes"] == []


def test_merges_are_searched_in_order_and_a_key_in_none_of_them_is_absent(tmp_path):
    document = manifest(
        tmp_path,
        """
        apiVersion: v1
        kind: Pod
        metadata:
          name: p
        anchors:
          - &named {name: FROM_FIRST}
          - &ref
            valueFrom:
              secretKeyRef: {name: s, key: k}
          - &other {name: FROM_SECOND, valueFrom: {secretKeyRef: {name: t, key: k}}}
        spec:
          containers:
            - name: c
              env:
                - <<: [*named, *ref, *other]
                - <<: [*named]
                - <<: *named
                  value: literal
        """,
    )

    # The first source in a merge list wins for each key: the name from the first, the reference from the second.
    assert [(e["name"], e["dst"]) for e in edges(document, "env")] == [
        ("FROM_FIRST", "k8s-secret:.:_/s#k")
    ]


def test_a_secrets_keys_come_through_merges_and_a_written_key_wins(tmp_path):
    document = manifest(
        tmp_path,
        """
        apiVersion: v1
        kind: Secret
        metadata:
          name: s
        anchors:
          - &base {shared: <path:base/x#shared>, only_base: <path:base/x#only>}
          - &more {shared: <path:more/x#shared>, only_more: <path:more/x#only>}
        stringData:
          <<: [*base, *more]
          shared: <path:own/x#shared>
          own: <path:own/x#own>
        """,
    )

    assert sorted((e["src"].split("#")[1], e["dst"]) for e in edges(document, "synced-from")) == [
        ("only_base", "avp:base/x#only"),
        ("only_more", "avp:more/x#only"),
        ("own", "avp:own/x#own"),
        ("shared", "avp:own/x#shared"),
    ]


def test_a_chain_of_merges_is_followed_only_so_far(tmp_path):
    # m0 holds `deep`; each of m1..m11 merges the one before it and adds a key of its own.
    anchors = "  - &m0 {deep: <path:a/b#deep>}\n" + "".join(
        f"  - &m{i}\n    <<: *m{i - 1}\n    k{i}: <path:a/b#k{i}>\n" for i in range(1, 12)
    )
    text = f"anchors:\n{anchors}apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\nstringData:\n  <<: *m11\n"
    (tmp_path / "m.yaml").write_text(text, encoding="utf-8")
    document = scan(str(tmp_path))

    keys = sorted(e["src"].split("#")[1] for e in edges(document, "synced-from"))
    # Eight levels of merge are followed (m11 down to m4); what lies deeper is not reached.
    assert keys == ["k10", "k11", "k4", "k5", "k6", "k7", "k8", "k9"]
    assert document["unresolved"] == [] and document["notes"] == []


def test_a_merge_that_points_at_itself_ends(tmp_path):
    document = manifest(
        tmp_path,
        """
        apiVersion: v1
        kind: Secret
        metadata:
          name: s
        stringData: &loop
          <<: *loop
          ok: <path:a/b#c>
        """,
    )

    assert [e["src"] for e in edges(document, "synced-from")] == ["k8s-secret:.:_/s#ok"]


def test_templated_names_in_each_position_are_unresolved(tmp_path):
    document = manifest(
        tmp_path,
        """
        apiVersion: v1
        kind: Pod
        metadata:
          name: p
          namespace: "{{ .Release.Namespace }}"
        spec:
          imagePullSecrets:
            - name: lost-with-its-pod
        ---
        apiVersion: v1
        kind: Pod
        metadata:
          name: q
        spec:
          containers:
            - name: "{{ c }}"
              envFrom:
                - secretRef:
                    name: "{{ .Values.secret }}"
                - secretRef:
                    name: ok
                  prefix: "{{ .Values.prefix }}"
                - configMapRef:
                    name: not-a-secret
                - secretRef: {}
          volumes:
            - name: "{{ v }}"
              secret:
                secretName: mounted
            - name: scratch
              emptyDir: {}
            - name: projected
              projected:
                sources:
                  - secret:
                      name: in-projection
                  - configMap:
                      name: not-a-secret
        ---
        apiVersion: v1
        kind: Secret
        metadata:
          name: s
        stringData:
          "{{ key }}": value
        ---
        apiVersion: external-secrets.io/v1beta1
        kind: ExternalSecret
        metadata:
          name: es
        spec:
          target:
            name: "{{ .Values.target }}"
        """,
    )

    assert [(u["line"], u["reader"], u["reason"]) for u in document["unresolved"]] == [
        (5, "k8s.object", "Pod namespace is templated"),
        (19, "k8s.env-from-secret", "secret name is templated or missing"),
        (21, "k8s.env-from-secret", "prefix is templated"),
        (25, "k8s.env-from-secret", "secret name is templated or missing"),
        (45, "k8s.secret-manifest", "key is templated"),
        (53, "eso.external-secret", "target name is templated"),
    ]
    # A name that is not plain is left off the edge; the reference itself is still read.
    assert [(e["kind"], e["name"], e["dst"]) for e in document["edges"]] == [
        ("mount", "projected", "k8s-secret:.:_/in-projection"),
        ("mount", "", "k8s-secret:.:_/mounted"),
    ]
    assert node_ids(document, "workload") == ["workload:.:Pod/_/q"]


def test_a_secret_key_with_no_value_is_not_a_value_in_the_file(tmp_path):
    document = manifest(
        tmp_path,
        """
        apiVersion: v1
        kind: Secret
        metadata:
          name: s
        stringData:
          empty: ""
          blank: "   "
          absent:
          real: something
        """,
    )

    assert [e["src"] for e in edges(document, "value-in-file")] == ["k8s-secret:.:_/s#real"]


def test_a_value_made_of_text_and_placeholders_is_synced_from_each(tmp_path):
    document = manifest(
        tmp_path,
        """
        apiVersion: v1
        kind: Secret
        metadata:
          name: s
        stringData:
          dsn: "postgres://<path:kv/db#user>:<path:kv/db#password>@db:5432/app"
        """,
    )

    # AVP fills each placeholder, so the key is synced from each (the second audit of 2026-11-29, L7); the line reader's
    # mention of the same entries is then the same fact, and is not kept twice.
    assert sorted(e["dst"] for e in edges(document, "synced-from")) == [
        "avp:kv/db#password",
        "avp:kv/db#user",
    ]
    assert edges(document, "value-in-file") == [] and edges(document, "mentions") == []


def test_both_forms_of_data_from_are_read_and_a_pattern_is_unresolved(tmp_path):
    document = manifest(
        tmp_path,
        """
        apiVersion: external-secrets.io/v1alpha1
        kind: ExternalSecret
        metadata:
          name: es
        spec:
          secretStoreRef:
            name: backend
          dataFrom:
            - key: old/form
            - extract:
                key: new/form
            - find:
                name:
                  regexp: ".*"
          data:
            - remoteRef:
                key: no-secret-key
            - secretKey: token
              remoteRef:
                key: "{{ .Values.path }}"
            - secretKey: other
              sourceRef:
                storeRef:
                  name: second
                  kind: ClusterSecretStore
              remoteRef:
                key: from/second
                version: "3"
        """,
    )

    assert sorted((e["src"], e["dst"], e["attrs"]) for e in edges(document, "synced-from")) == [
        ("k8s-secret:.:_/es", "external:.:SecretStore/backend:new/form", {"external_secret": "es"}),
        ("k8s-secret:.:_/es", "external:.:SecretStore/backend:old/form", {"external_secret": "es"}),
        (
            "k8s-secret:.:_/es#other",
            "external:.:ClusterSecretStore/second:from/second",
            {"external_secret": "es", "version": "3"},
        ),
    ]
    assert [(u["line"], u["reason"]) for u in document["unresolved"]] == [
        (12, "dataFrom selects by pattern or generator"),
        (16, "secretKey is templated or missing"),
        (20, "store or remote key is templated or missing"),
    ]


def test_a_store_must_name_exactly_one_plain_provider(tmp_path):
    document = manifest(
        tmp_path,
        """
        apiVersion: external-secrets.io/v1beta1
        kind: SecretStore
        metadata:
          name: two
        spec:
          provider:
            vault: {path: kv}
            aws: {service: SecretsManager}
        ---
        apiVersion: external-secrets.io/v1beta1
        kind: SecretStore
        metadata:
          name: none
        spec: {}
        ---
        apiVersion: external-secrets.io/v1beta1
        kind: SecretStore
        metadata:
          name: odd
        spec:
          provider:
            "{{ .Values.provider }}": {}
        ---
        apiVersion: example.com/v1
        kind: SecretStore
        metadata:
          name: "{{ someone elses kind }}"
        ---
        apiVersion: v2
        kind: Secret
        metadata:
          name: "{{ not the core kind }}"
        """,
    )

    assert [(u["line"], u["reason"]) for u in document["unresolved"]] == [
        (7, "expected exactly one provider"),
        (10, "expected exactly one provider"),
        (22, "provider is templated"),
    ]


@pytest.mark.parametrize(
    ("provider", "reason"),
    [
        ('vault:\n      path: "{{ .Values.mount }}"', "the store's mount path is templated"),
        (
            "aws:\n      region: eu-west-1",
            "the store does not state SecretsManager or ParameterStore",
        ),
        (
            "aws:\n      service: Secrets",
            "the store does not state SecretsManager or ParameterStore",
        ),
        ("azurekv:\n      tenantId: x", "the store's vaultUrl is templated or missing"),
        (
            "azurekv:\n      vaultUrl: https://example.com/",
            "the store's vaultUrl is templated or missing",
        ),
        (
            'azurekv:\n      vaultUrl: "{{ .Values.url }}"',
            "the store's vaultUrl is templated or missing",
        ),
    ],
)
def test_a_store_whose_settings_are_not_plain_gives_no_typed_address(tmp_path, provider, reason):
    text = f"""
apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata:
  name: backend
spec:
  provider:
    {provider}
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: es
spec:
  secretStoreRef:
    name: backend
  data:
    - secretKey: token
      remoteRef:
        key: ml-app
"""
    document = manifest(tmp_path, text)

    assert [u["reason"] for u in document["unresolved"]] == [reason]
    assert [e["dst"] for e in edges(document, "synced-from")] == [
        "external:.:SecretStore/backend:ml-app"
    ]


def test_store_settings_that_are_plain_ride_on_the_edge_and_odd_ones_are_left_off(tmp_path):
    text = """
apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata:
  name: backend
spec:
  provider:
    vault:
      server: "https://vault.example.internal/{{ x }}"
      version: v9
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: es
spec:
  secretStoreRef:
    name: backend
  data:
    - secretKey: token
      remoteRef:
        key: ml/app
"""
    document = manifest(tmp_path, text)

    (edge,) = edges(document, "synced-from")
    # No mount is written, so the key stands alone; the templated server and unknown version are not recorded.
    assert (edge["dst"], edge["attrs"]) == ("vault:[]ml/app", {"external_secret": "es"})


# --- The walk ---------------------------------------------------------------------------------


def test_names_with_control_characters_are_noted_and_not_read(tmp_path):
    write_tree(tmp_path, {"ok.yaml": "a: '{{secrets/s/k}}'\n"})
    (tmp_path / "bad\nname.yaml").write_text("a: '{{secrets/bad/k}}'\n", encoding="utf-8")
    (tmp_path / "bad\x1bdir").mkdir()
    document = scan(str(tmp_path))

    assert node_ids(document, "databricks") == ["databricks:s/k"]
    assert [(n["file"], n["kind"]) for n in document["notes"]] == [
        ("bad dir", "name-has-control-characters"),
        ("bad name.yaml", "name-has-control-characters"),
    ]


def test_names_that_are_not_utf8_are_noted_and_the_rest_is_scanned(tmp_path, monkeypatch):
    write_tree(tmp_path, {"ok.yaml": "a: '{{secrets/s/k}}'\n"})
    (tmp_path / "bad.yaml").write_text("a: '{{secrets/bad/k}}'\n", encoding="utf-8")
    real_scandir = os.scandir

    class Entry:
        """A directory entry whose name is what Python gives a Latin-1 file name on Linux."""

        def __init__(self, entry):
            self._entry = entry
            self.name = "caf\udce9.yaml" if entry.name == "bad.yaml" else entry.name

        def __getattr__(self, attribute):
            return getattr(self._entry, attribute)

    def scandir(path):
        return [Entry(e) for e in real_scandir(path)]

    monkeypatch.setattr(walk_module.os, "scandir", scandir)
    document = scan(str(tmp_path))

    assert node_ids(document, "databricks") == ["databricks:s/k"]
    assert [(n["file"], n["kind"]) for n in document["notes"]] == [
        ("caf\ufffd.yaml", "name-not-utf-8")
    ]
    to_json(document).encode("utf-8")


def test_a_tree_deeper_than_the_bound_is_noted_where_it_stops(tmp_path, monkeypatch):
    monkeypatch.setattr(walk_module, "MAX_DIR_DEPTH", 3)
    write_tree(tmp_path, {"a/b/ok.yaml": "", "a/b/c/d/too-deep.yaml": ""})
    files, notes, _ = walk(str(tmp_path))

    assert files == ["a/b/ok.yaml"]
    assert notes == [Note("a/b/c", "too-deep")]


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read anything")
def test_what_cannot_be_opened_is_noted(tmp_path):
    write_tree(
        tmp_path,
        {
            "ok.yaml": "a: '{{secrets/s/k}}'\n",
            "locked.yaml": "a: '{{secrets/locked/k}}'\n",
            "closed/x.yaml": "",
        },
    )
    (tmp_path / "locked.yaml").chmod(0)
    (tmp_path / "closed").chmod(0)
    try:
        document = scan(str(tmp_path))
    finally:
        (tmp_path / "closed").chmod(0o755)

    assert node_ids(document, "databricks") == ["databricks:s/k"]
    assert [(n["file"], n["kind"], n["detail"]) for n in document["notes"]] == [
        ("closed", "unreadable", "Permission denied"),
        ("locked.yaml", "unreadable", "Permission denied"),
    ]


def test_a_pipe_in_the_tree_is_never_opened(tmp_path):
    write_tree(tmp_path, {"ok.yaml": "a: '{{secrets/s/k}}'\n"})
    os.mkfifo(tmp_path / "pipe.yaml")
    files, notes, _ = walk(str(tmp_path))

    assert files == ["ok.yaml"] and notes == []
    # Even asked for by name, it is refused before any open, which would block.
    assert read_text(str(tmp_path), "pipe.yaml") == Note("pipe.yaml", "not-a-regular-file")
    assert read_text(str(tmp_path), "missing.yaml") == Note(
        "missing.yaml", "unreadable", "No such file or directory"
    )


def test_a_file_that_grows_after_it_was_measured_is_still_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(walk_module, "MAX_FILE_BYTES", 16)
    (tmp_path / "f.yaml").write_text("x" * 17, encoding="utf-8")
    real = os.lstat

    class Small:
        def __init__(self, info):
            self.st_mode, self.st_size = info.st_mode, 1

    monkeypatch.setattr(walk_module.os, "lstat", lambda path: Small(real(path)))

    assert read_text(str(tmp_path), "f.yaml") == Note("f.yaml", "too-large", "over 16 bytes")

    (tmp_path / "f.yaml").write_text("x" * 16, encoding="utf-8")
    assert read_text(str(tmp_path), "f.yaml") == "x" * 16


# --- Report text --------------------------------------------------------------------------------


def test_the_sample_summary_is_the_recorded_text():
    actual = summary(scan(str(SAMPLE)))
    golden = SAMPLE.parent / "sample.summary.txt"
    if os.environ.get("KEYLINEAGE_UPDATE_GOLDEN"):
        golden.write_text(actual, encoding="utf-8")

    assert actual == golden.read_text(encoding="utf-8")


def test_an_empty_graph_is_one_line(tmp_path):
    assert (
        summary(scan(str(tmp_path)))
        == "keylineage: 0 files read, 0 nodes, 0 edges, 0 gaps, 0 unresolved\n"
    )
    assert summary({}) == "keylineage: 0 files read, 0 nodes, 0 edges, 0 gaps, 0 unresolved\n"


def test_a_root_that_is_a_file_reads_nothing_and_says_why(tmp_path):
    (tmp_path / "f.yaml").write_text("a: '{{secrets/s/k}}'\n", encoding="utf-8")
    document = scan(str(tmp_path / "f.yaml"))

    assert document["nodes"] == [] and document["notes"] == [
        {"file": ".", "kind": "unreadable", "detail": "Not a directory"}
    ]


def test_every_section_appears_when_it_has_something(tmp_path):
    write_tree(
        tmp_path,
        {
            "pod.yaml": """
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
            ---
            apiVersion: external-secrets.io/v1beta1
            kind: ExternalSecret
            metadata:
              name: app
            spec:
              secretStoreRef:
                name: a
              data:
                - secretKey: token
                  remoteRef:
                    key: ml/app
            ---
            apiVersion: external-secrets.io/v1beta1
            kind: ExternalSecret
            metadata:
              name: orphan
            spec:
              secretStoreRef:
                name: a
              dataFrom:
                - find: {}
            """,
            "bad.yaml": "a: '{{secrets/${s}/k}}'\n",
        },
    )
    os.symlink(tmp_path / "bad.yaml", tmp_path / "link.yaml")
    document = scan(str(tmp_path))
    text = summary(document)

    assert text == (
        "keylineage: 2 files read, 4 nodes, 3 edges, 0 gaps, 2 unresolved\n"
        "\n"
        "Stores\n"
        "  external:.:SecretStore/a:ml/app\n"
        "      synced-from  <-  k8s-secret:.:_/app#token   pod.yaml:22\n"
        "\n"
        "Workloads\n"
        "  workload:.:Pod/_/p\n"
        # A workload that takes the whole Secret is shown with what fills each of its keys.
        "      env-from  ->  k8s-secret:.:_/app  ->  external:.:SecretStore/a:ml/app   pod.yaml:10\n"
        "\n"
        "Unresolved (2)\n"
        "  bad.yaml:1  databricks.secret-reference: computed, a pattern, or not in the written form: {{secrets/${s}/k}}\n"
        "  pod.yaml:32  eso.external-secret: dataFrom selects by pattern or generator: dataFrom\n"
        "\n"
        "Notes (1)\n"
        "  link.yaml  symlink-not-followed\n"
    )


def test_gaps_and_candidates_and_note_details_are_printed():
    document = {
        "files": {"read": 3},
        "nodes": [],
        "edges": [],
        "gaps": [{"kind": "no-source-read", "node": "k8s-secret:.:_/x", "detail": "nothing fills it"}],
        "unresolved": [
            {"file": "a.yaml", "line": 4, "reader": "eso.external-secret", "reason": "more than one store has this name",
             "text": "remoteRef x", "candidates": ["a.yaml:7", "b.yaml:7"]}
        ],
        "notes": [{"file": "big.yaml", "kind": "too-large", "detail": "over 2097152 bytes"}],
    }  # fmt: skip

    assert summary(document) == (
        "keylineage: 3 files read, 0 nodes, 0 edges, 1 gaps, 1 unresolved\n"
        "\n"
        "Gaps (1)\n"
        "  no-source-read  k8s-secret:.:_/x: nothing fills it\n"
        "\n"
        "Unresolved (1)\n"
        "  a.yaml:4  eso.external-secret: more than one store has this name: remoteRef x\n"
        "      candidate a.yaml:7\n"
        "      candidate b.yaml:7\n"
        "\n"
        "Notes (1)\n"
        "  big.yaml  too-large: over 2097152 bytes\n"
    )


def test_text_from_a_saved_graph_is_cleaned_before_it_is_printed():
    document = {
        "nodes": [{"id": "vault:a\x1b[31mb", "kind": "vault"}],
        "edges": [{"src": "file:x\ny", "dst": "vault:a\x1b[31mb", "kind": "mentions\x07", "name": "n\rm",
                   "evidence": [{"file": "x\ny", "line": "1\x1b", "reader": "r", "text": "t"}]}],
    }  # fmt: skip
    for text in (summary(document), explain(document, "vault")):
        assert text is not None and "\x1b" not in text and "\x07" not in text and "\r" not in text
        assert "x y" in text and text.count("\n") == len(text.splitlines())


def test_explain_shows_both_directions_and_what_fills_a_secret():
    document = scan(str(SAMPLE))

    assert explain(document, "rag-api-db") == (
        "k8s-secret:chart:_/rag-api-db  (k8s-secret)\n"
        "    synced-from  ->  external:chart:ClusterSecretStore/platform-aws:prod/rag-api/db   chart/templates/externalsecret.yaml:29\n"
        "    env-from  <-  workload:chart:Deployment/_/rag-api   chart/templates/deployment.yaml:31\n"
        "    filled from  external:chart:ClusterSecretStore/platform-aws:prod/rag-api/db\n"
    )
    providers = explain(document, "k8s-secret:chart:_/rag-api-providers")
    assert providers is not None
    # The whole Secret lists what fills its keys; each key lists its own source.
    assert (
        "k8s-secret:chart:_/rag-api-providers  (k8s-secret)\n    part-of  <-  k8s-secret:chart:_/rag-api-providers#langsmith"
        in providers
    )
    assert (
        "    filled from  vault:[secret]ml/langsmith#api_key\n    filled from  vault:[secret]ml/pinecone#api_key\n"
        in providers
    )
    assert explain(document, "no-such-thing") is None


# --- The command line's remaining corners ---------------------------------------------------------


def test_a_graph_file_that_is_too_large_or_not_a_graph_is_refused(tmp_path, capsys, monkeypatch):
    graph = tmp_path / "graph.json"
    graph.write_text('["a list, not a graph"]', encoding="utf-8")
    assert main(["explain", str(graph), "x"]) == 1
    assert "is not a keylineage graph" in capsys.readouterr().err

    graph.write_text("{not json", encoding="utf-8")
    assert main(["explain", str(graph), "x"]) == 1
    assert capsys.readouterr().err.startswith("keylineage: ")

    graph.write_text(to_json(scan(str(SAMPLE))), encoding="utf-8")
    monkeypatch.setattr(cli, "MAX_GRAPH_BYTES", 10)
    assert main(["explain", str(graph), "x"]) == 1
    assert "the graph file is too large" in capsys.readouterr().err


def test_scan_writes_the_graph_file_and_still_prints_the_summary(tmp_path, capsys):
    out = tmp_path / "graph.json"
    assert main(["scan", str(SAMPLE), "--json", str(out), "--exclude", "argo/**"]) == 0

    assert capsys.readouterr().out.startswith("keylineage: 22 files read")
    assert out.read_text(encoding="utf-8") == to_json(scan(str(SAMPLE), exclude=["argo/**"]))


def test_the_module_runs_as_a_program(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["keylineage", "--version"])
    with pytest.raises(SystemExit) as stopped:
        runpy.run_module("keylineage", run_name="__main__")

    assert stopped.value.code == 0
    assert capsys.readouterr().out == "keylineage 0.2.1\n"


def test_usage_errors_exit_with_two(capsys):
    for argv in ([], ["scan"], ["repos"], ["repos", "fetch", "sources.toml"], ["nonsense"]):
        with pytest.raises(SystemExit) as stopped:
            main(argv)
        assert stopped.value.code == 2
    capsys.readouterr()


def test_unresolved_helper_reports_file_line_and_reader(tmp_path):
    document = one_line(tmp_path, "{{secrets/${s}/k}}")

    assert unresolved(document) == [("f.yaml", 1, "databricks.secret-reference")]
