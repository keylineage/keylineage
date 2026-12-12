"""Tests for Track 1 Item 36: Kustomize bases, overlays, unapplied transforms, and only-dead retrieval."""

from __future__ import annotations

from collections import deque
from pathlib import Path

import pytest
from conftest import write_tree

from keylineage.audit import audit, findings
from keylineage.clean import PlanError
from keylineage.clean import plan as clean_plan
from keylineage.diff import diff
from keylineage.model import MARKER_KEY, SCHEMA
from keylineage.report import explain
from keylineage.scan import scan, to_json

APP_CODE = """\
import os
from openai import OpenAI

client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
"""

SETTINGS_CODE = """\
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    openai_api_key: str
    other_api_key: str = ""
"""

BASE_DEPLOYMENT = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: example.com/api:latest
          env:
            - name: OPENAI_API_KEY
              valueFrom:
                secretKeyRef:
                  name: api-secrets
                  key: openai
"""

STORE_AND_ES = """\
apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata:
  name: aws-store
spec:
  provider:
    aws:
      service: SecretsManager
      region: us-east-1
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: api-secrets
spec:
  secretStoreRef:
    name: aws-store
    kind: SecretStore
  target:
    name: api-secrets
  data:
    - secretKey: {secret_key}
      remoteRef:
        key: {remote_key}
"""


def _aws_probe(*entries: tuple[str, str, str]) -> dict:
    """Build an AWS Secrets Manager probe listing `(name, changed, accessed)` tuples."""
    return {
        MARKER_KEY: "probe",
        "schema": 1,
        "kind": "aws-secrets",
        "account": "123456789012",
        "profile": "prod",
        "as": "arn:aws:iam::123456789012:user/op",
        "started_at": "2026-11-29T00:00:00Z",
        "finished_at": "2026-11-29T00:00:01Z",
        "complete": True,
        "file": "aws.json",
        "regions": [
            {
                "region": "us-east-1",
                "secrets": {
                    "outcome": "listed",
                    "entries": [
                        {
                            "name": name,
                            "arn": f"arn:aws:secretsmanager:us-east-1:123456789012:secret:{name}-AbCdEf",
                            "accessed": accessed,
                            "changed": changed,
                            "deleted": "",
                        }
                        for name, changed, accessed in entries
                    ],
                },
                "parameters": {"outcome": "listed", "entries": []},
            }
        ],
    }


def _reaches_files(document: dict, store_id: str) -> set[str]:
    """Return all `file:` node IDs reachable backward from `store_id`."""
    incoming: dict[str, list[dict]] = {}
    for edge in document["edges"]:
        incoming.setdefault(edge["dst"], []).append(edge)
    visited: set[str] = {store_id}
    queue: deque[str] = deque([store_id])
    reached: set[str] = set()
    while queue:
        current = queue.popleft()
        for edge in incoming.get(current, []):
            if edge["kind"] not in (
                "synced-from",
                "value-in-file",
                "in-secret",
                "part-of",
                "bound-to",
                "reads",
            ):
                continue
            src = edge["src"]
            if src not in visited:
                visited.add(src)
                if src.startswith("file:"):
                    reached.add(src)
                queue.append(src)
    return reached


def _bound_edges(document: dict) -> list[dict]:
    return [edge for edge in document["edges"] if edge["kind"] == "bound-to"]


def test_base_and_prod_overlay_reach_code_with_no_false_dead_or_base_unit(tmp_path: Path):
    """A prod overlay taking in a base links `aws-sm:prod/openai` to application code."""
    write_tree(
        tmp_path,
        {
            "src/app.py": APP_CODE,
            "k8s/base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
            "k8s/base/deployment.yaml": BASE_DEPLOYMENT,
            "k8s/overlays/prod/kustomization.yaml": ("resources:\n  - ../../base\n  - es.yaml\n"),
            "k8s/overlays/prod/es.yaml": STORE_AND_ES.format(
                secret_key="openai", remote_key="prod/openai"
            ),
        },
    )
    document = scan(
        str(tmp_path),
        probes=[_aws_probe(("prod/openai", "2026-11-01T00:00:00Z", "2026-11-28T00:00:00Z"))],
    )

    assert _reaches_files(document, "aws-sm:prod/openai") == {"file:src/app.py"}
    assert [(e["src"], e["dst"], e["attrs"]) for e in _bound_edges(document)] == [
        ("env:.:OPENAI_API_KEY", "k8s-secret:k8s/overlays/prod:_/api-secrets#openai", {})
    ]
    assert document["gaps"] == []
    assert document["unresolved"] == []
    assert "1 store entry in use, 0 dead candidates, 0 broken references, 0 not known" in audit(
        document
    )


def test_base_shared_by_staging_and_prod_overlays_keeps_both_links(tmp_path: Path):
    """Adding a staging overlay preserves links from both `staging` and `prod` to code."""
    write_tree(
        tmp_path,
        {
            "src/app.py": APP_CODE,
            "k8s/base/Kustomization": "resources:\n  - deployment.yaml\n",
            "k8s/base/deployment.yaml": BASE_DEPLOYMENT,
            "k8s/overlays/prod/kustomization.yaml": ("resources:\n  - ../../base\n  - es.yaml\n"),
            "k8s/overlays/prod/es.yaml": STORE_AND_ES.format(
                secret_key="openai", remote_key="prod/openai"
            ),
            "k8s/overlays/staging/kustomization.yml": (
                "bases:\n  - ../../base\nresources:\n  - es.yaml\n"
            ),
            "k8s/overlays/staging/es.yaml": STORE_AND_ES.format(
                secret_key="openai", remote_key="staging/openai"
            ),
        },
    )
    probe = _aws_probe(
        ("prod/openai", "2026-11-01T00:00:00Z", "2026-11-28T00:00:00Z"),
        ("staging/openai", "2026-11-01T00:00:00Z", "2026-11-27T00:00:00Z"),
    )
    document = scan(str(tmp_path), probes=[probe])

    assert _reaches_files(document, "aws-sm:prod/openai") == {"file:src/app.py"}
    assert _reaches_files(document, "aws-sm:staging/openai") == {"file:src/app.py"}
    assert [(e["src"], e["dst"], e["attrs"]) for e in _bound_edges(document)] == [
        (
            "env:.:OPENAI_API_KEY",
            "k8s-secret:k8s/overlays/prod:_/api-secrets#openai",
            {
                "binding": "one-of-several",
                "where": "workload:k8s/overlays/prod:Deployment/_/api",
            },
        ),
        (
            "env:.:OPENAI_API_KEY",
            "k8s-secret:k8s/overlays/staging:_/api-secrets#openai",
            {
                "binding": "one-of-several",
                "where": "workload:k8s/overlays/staging:Deployment/_/api",
            },
        ),
    ]
    report_text = audit(document)
    assert "0 dead candidates" in report_text
    assert "aws-sm:prod/openai   1 repository (.), 1 place   one of several bindings" in report_text
    assert (
        "aws-sm:staging/openai   1 repository (.), 1 place   one of several bindings" in report_text
    )
    for entry in ("aws-sm:prod/openai", "aws-sm:staging/openai"):
        with pytest.raises(PlanError, match="not a dead candidate"):
            clean_plan(document, [entry])


CLUSTER_STORE = (
    "apiVersion: external-secrets.io/v1beta1\nkind: ClusterSecretStore\nmetadata:\n  name: aws-store\n"
    "spec:\n  provider:\n    aws:\n      service: SecretsManager\n      region: us-east-1\n"
)
CLUSTER_ES = (
    "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: api-secrets\n"
    "spec:\n  secretStoreRef:\n    name: aws-store\n    kind: ClusterSecretStore\n"
    "  target:\n    name: api-secrets\n  data:\n"
    "    - secretKey: openai\n      remoteRef:\n        key: prod/openai\n"
)


def test_a_cluster_store_in_a_base_two_overlays_take_in_is_one_store(tmp_path: Path):
    """The base is read once for each overlay: one definition is one store, and its entry is in use."""
    write_tree(
        tmp_path,
        {
            "src/app.py": APP_CODE,
            "k8s/base/kustomization.yaml": (
                "resources:\n  - deployment.yaml\n  - store.yaml\n  - es.yaml\n"
            ),
            "k8s/base/deployment.yaml": BASE_DEPLOYMENT,
            "k8s/base/store.yaml": CLUSTER_STORE,
            "k8s/base/es.yaml": CLUSTER_ES,
            "k8s/overlays/staging/kustomization.yaml": "resources:\n  - ../../base\n",
            "k8s/overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n",
        },
    )
    probe = _aws_probe(("prod/openai", "2026-11-01T00:00:00Z", "2026-11-28T00:00:00Z"))
    document = scan(str(tmp_path), probes=[probe])

    assert document["unresolved"] == []
    assert sorted(
        (e["src"], e["dst"]) for e in document["edges"] if e["kind"] == "synced-from"
    ) == [
        ("k8s-secret:k8s/overlays/prod:_/api-secrets#openai", "aws-sm:prod/openai"),
        ("k8s-secret:k8s/overlays/staging:_/api-secrets#openai", "aws-sm:prod/openai"),
    ]
    assert _reaches_files(document, "aws-sm:prod/openai") == {"file:src/app.py"}
    assert document["gaps"] == []
    assert "1 store entry in use, 0 dead candidates" in audit(document)
    with pytest.raises(PlanError, match="not a dead candidate"):
        clean_plan(document, ["aws-sm:prod/openai"])


def test_two_files_that_define_one_cluster_store_alike_are_still_two_candidates(tmp_path: Path):
    """Each overlay's own copy of a cluster store is a definition of its own: the name stays ambiguous."""
    write_tree(
        tmp_path,
        {
            "k8s/base/kustomization.yaml": "resources:\n  - es.yaml\n",
            "k8s/base/es.yaml": CLUSTER_ES,
            "k8s/overlays/staging/kustomization.yaml": "resources:\n  - ../../base\n  - store.yaml\n",
            "k8s/overlays/staging/store.yaml": CLUSTER_STORE,
            "k8s/overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n  - store.yaml\n",
            "k8s/overlays/prod/store.yaml": CLUSTER_STORE,
        },
    )
    document = scan(str(tmp_path))

    assert [(u["file"], u["reason"], u["candidates"]) for u in document["unresolved"]] == [
        (
            "k8s/base/es.yaml",
            "more than one store has this name",
            ["k8s/overlays/prod/store.yaml:7", "k8s/overlays/staging/store.yaml:7"],
        )
    ]
    assert [e["dst"] for e in document["edges"] if e["kind"] == "synced-from"] == [
        "external:k8s/overlays/prod:ClusterSecretStore/aws-store:prod/openai",
        "external:k8s/overlays/staging:ClusterSecretStore/aws-store:prod/openai",
    ]


def test_only_dead_shows_last_retrieved_and_never_retrieved_dates(tmp_path: Path):
    """Store entries in `only-dead` display `last retrieved` or `never retrieved` when probed."""
    write_tree(
        tmp_path,
        {
            "k8s/store.yaml": (
                "apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata:\n  name: aws-store\n"
                "spec:\n  provider:\n    aws:\n      service: SecretsManager\n      region: us-east-1\n"
            ),
            "k8s/es.yaml": (
                "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: api-secrets\n"
                "spec:\n  secretStoreRef:\n    name: aws-store\n    kind: SecretStore\n"
                "  target:\n    name: api-secrets\n  data:\n"
                "    - secretKey: used_later\n      remoteRef:\n        key: old/retrieved\n"
                "    - secretKey: never_read\n      remoteRef:\n        key: old/never\n"
            ),
        },
    )
    probe = _aws_probe(
        ("old/retrieved", "2026-11-01T00:00:00Z", "2026-11-28T00:00:00Z"),
        ("old/never", "2026-10-01T00:00:00Z", ""),
    )
    document = scan(str(tmp_path), probes=[probe])
    report_text = audit(document)

    assert (
        "    aws-sm:old/retrieved   through k8s-secret:k8s:_/api-secrets#used_later   last written 2026-11-01T00:00:00Z   last retrieved 2026-11-28T00:00:00Z"
        in report_text
    )
    assert (
        "    aws-sm:old/never   through k8s-secret:k8s:_/api-secrets#never_read   last written 2026-10-01T00:00:00Z   never retrieved"
        in report_text
    )


def test_unfollowed_resources_prevent_false_dead_and_record_unresolved(tmp_path: Path):
    """Remote, out-of-tree, missing, or cross-repo `resources` fail closed into `Not known`."""
    write_tree(
        tmp_path / "external_outside",
        {"deployment.yaml": BASE_DEPLOYMENT},
    )
    root = tmp_path / "scan_root"
    write_tree(
        root,
        {
            "other-repo/.git/HEAD": "ref: refs/heads/main\n",
            "other-repo/base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
            "other-repo/base/deployment.yaml": BASE_DEPLOYMENT,
            "app-repo/.git/HEAD": "ref: refs/heads/main\n",
            "app-repo/src/app.py": APP_CODE,
            "app-repo/base-k/kustomization.yaml": "resources: []\n",
            "app-repo/overlays/prod/kustomization.yaml": (
                "resources:\n"
                "  - https://github.com/org/infra//base?ref=v1\n"
                "  - git::ssh://git@example.com/repo.git\n"
                "  - git@example.com:org/repo\n"
                "  - /etc/passwd\n"
                "  - ../../../../external_outside\n"
                "  - ../../../other-repo/base\n"
                "  - ../../missing\n"
                "  - ../../base-k/kustomization.yaml\n"
                "  - ..\\\\bad\n"
                "  - es.yaml\n"
            ),
            "app-repo/overlays/prod/es.yaml": STORE_AND_ES.format(
                secret_key="openai", remote_key="prod/openai"
            ),
        },
    )
    probe = _aws_probe(
        ("prod/openai", "2026-11-01T00:00:00Z", "2026-11-28T00:00:00Z"),
        ("prod/orphan", "2026-10-01T00:00:00Z", "2026-11-25T00:00:00Z"),
    )
    document = scan(str(root), probes=[probe])

    kustomize_unresolved = [u for u in document["unresolved"] if u["reader"] == "kustomize"]
    reasons = {u["text"]: u["reason"] for u in kustomize_unresolved}
    assert (
        reasons["https://github.com/org/infra//base?…"]
        == "remote kustomize resource cannot be fetched"
    )
    assert (
        reasons["git::ssh://…@example.com/repo.git"]
        == "remote kustomize resource cannot be fetched"
    )
    assert reasons["git@example.com:org/repo"] == "remote kustomize resource cannot be fetched"
    assert reasons["/etc/passwd"] == "kustomize resource lies outside the scanned tree"
    assert (
        reasons["../../../../external_outside"]
        == "kustomize resource lies outside the scanned tree"
    )
    assert reasons["../../../other-repo/base"] == "kustomize resource lies outside this repository"
    assert reasons["../../missing"] == "referenced kustomize resource was not read in the scan"
    assert (
        reasons["../../base-k/kustomization.yaml"]
        == "kustomize resource names a kustomization file instead of its directory"
    )
    assert reasons["..\\\\bad"] == "kustomize resource path is invalid"

    by_node = {g["node"]: g["kind"] for g in document["gaps"]}
    assert (
        by_node["k8s-secret:app-repo/overlays/prod:_/api-secrets#openai"]
        == "kustomization-not-applied"
    )
    assert by_node["aws-sm:prod/orphan"] == "kustomization-not-applied"

    report_text = audit(document)
    assert "0 dead candidates" in report_text
    assert (
        "kustomization: app-repo/overlays/prod/kustomization.yaml (unfollowed resources)"
        in report_text
    )
    assert "last retrieved 2026-11-25T00:00:00Z" in report_text
    for entry in ("aws-sm:prod/openai", "aws-sm:prod/orphan"):
        with pytest.raises(PlanError, match="not a dead candidate"):
            clean_plan(document, [entry])


@pytest.mark.parametrize(
    # `downgrades_orphan` is also whether the transform may rewrite a binding: the four that move or rename a
    # whole unit keep theirs (the audit of #57, 2026-11-30).
    ("extra_yaml", "expected_reason", "downgrades_orphan"),
    [
        ("namePrefix: prod-\n", "unapplied: namePrefix", False),
        ("nameSuffix: -v2\n", "unapplied: nameSuffix", False),
        (
            "secretGenerator:\n  - name: api-secrets\n    literals:\n      - openai=placeholder\n",
            "unapplied: secretGenerator",
            False,
        ),
        (
            "patches:\n  - target:\n      kind: Deployment\n      name: api\n    path: patch.yaml\n",
            "unapplied: patches",
            True,
        ),
        (
            "patchesStrategicMerge:\n  - patch.yaml\n",
            "unapplied: patchesStrategicMerge",
            True,
        ),
        (
            "components:\n  - ../comp\n",
            "unapplied: components",
            True,
        ),
    ],
)
def test_unapplied_transforms_yield_neither_join_nor_dead(
    tmp_path: Path, extra_yaml: str, expected_reason: str, downgrades_orphan: bool
):
    """Overlays with unapplied transforms never join `bound-to` and never emit dead calls."""
    write_tree(
        tmp_path,
        {
            "src/app.py": APP_CODE,
            "k8s/base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
            "k8s/base/deployment.yaml": BASE_DEPLOYMENT,
            "k8s/overlays/prod/kustomization.yaml": (
                f"resources:\n  - ../../base\n  - es.yaml\n{extra_yaml}"
            ),
            "k8s/overlays/prod/es.yaml": (
                "apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata:\n"
                "  name: aws-store\n  namespace: prod\n"
                "spec:\n  provider:\n    aws:\n      service: SecretsManager\n      region: us-east-1\n---\n"
                "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n"
                "  name: api-secrets\n  namespace: prod\n"
                "spec:\n  secretStoreRef:\n    name: aws-store\n    kind: SecretStore\n"
                "  target:\n    name: api-secrets\n  data:\n    - secretKey: openai\n"
                "      remoteRef:\n        key: prod/openai\n"
            ),
        },
    )
    probe = _aws_probe(
        ("prod/openai", "2026-11-01T00:00:00Z", "2026-11-28T00:00:00Z"),
        ("prod/orphan", "2026-10-01T00:00:00Z", "2026-11-20T00:00:00Z"),
    )
    document = scan(str(tmp_path), probes=[probe])

    assert any(
        u["reader"] == "kustomize" and u["reason"] == "kustomize transform is not applied"
        for u in document["unresolved"]
    )
    by_node = {g["node"]: g for g in document["gaps"]}
    if downgrades_orphan:
        assert _bound_edges(document) == []
        assert by_node["env:.:OPENAI_API_KEY"]["kind"] == "kustomization-not-applied"
        assert expected_reason in by_node["env:.:OPENAI_API_KEY"]["reasons"]
    else:
        # Joined as the files write it: to the Secret the workload names, which nothing read here fills.
        assert [(e["src"], e["dst"]) for e in _bound_edges(document)] == [
            ("env:.:OPENAI_API_KEY", "k8s-secret:k8s/overlays/prod:_/api-secrets#openai")
        ]
        assert "env:.:OPENAI_API_KEY" not in by_node
        reasons = by_node["k8s-secret:k8s/overlays/prod:_/api-secrets#openai"]["reasons"]
        assert expected_reason in reasons
    assert (
        by_node["k8s-secret:k8s/overlays/prod:_/api-secrets#openai"]["kind"]
        == "kustomization-not-applied"
    )
    assert (
        by_node["k8s-secret:k8s/overlays/prod:prod/api-secrets#openai"]["kind"]
        == "kustomization-not-applied"
    )

    if downgrades_orphan:
        assert by_node["aws-sm:prod/orphan"]["kind"] == "kustomization-not-applied"
        assert "0 dead candidates" in audit(document)
    else:
        assert by_node["aws-sm:prod/orphan"]["kind"] == "no-reference-read"
        # Neither the k8s secret nor the referenced prod/openai secret is dead.
        dead_nodes = {
            item["node"]
            for grp in findings(document)["groups"]
            if grp["title"] == "Dead candidates"
            for sec in grp["sections"]
            for item in sec["items"]
        }
        assert "k8s-secret:k8s/overlays/prod:prod/api-secrets#openai" not in dead_nodes
        assert "aws-sm:prod/openai" not in dead_nodes


def test_kustomize_case_any_settings_and_empty_transform_fields(tmp_path: Path):
    """Settings `case: any` hits suppressed Kustomize binding, while empty fields stay clean."""
    suppressed = tmp_path / "suppressed"
    write_tree(
        suppressed,
        {
            "src/settings.py": SETTINGS_CODE,
            "k8s/kustomization.yaml": "resources:\n  - deploy.yaml\npatches:\n  - path: patch.yaml\n",
            "k8s/deploy.yaml": BASE_DEPLOYMENT,
        },
    )
    suppressed_doc = scan(str(suppressed))
    assert _bound_edges(suppressed_doc) == []
    by_node = {g["node"]: g for g in suppressed_doc["gaps"]}
    assert by_node["env:.:OPENAI_API_KEY"]["kind"] == "kustomization-not-applied"

    clean = tmp_path / "clean"
    write_tree(
        clean,
        {
            "src/app.py": APP_CODE,
            "shared/deploy.yaml": BASE_DEPLOYMENT,
            "common/a/kustomization.yaml": "resources:\n  - ../../shared/deploy.yaml\n",
            "common/b/kustomization.yaml": "resources:\n  - ../../shared/deploy.yaml\n",
            "overlays/prod/kustomization.yaml": (
                "resources:\n  - ../../common/a\n  - ../../common/b\n  - es.yaml\n"
                "  - ./local.yaml\nnamePrefix: ''\npatches: []\nbases:\n"
            ),
            "overlays/prod/es.yaml": STORE_AND_ES.format(
                secret_key="openai", remote_key="prod/openai"
            ),
            "overlays/prod/local.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n",
        },
    )
    clean_doc = scan(str(clean))
    assert clean_doc["unresolved"] == []
    assert clean_doc["gaps"] == []
    assert _bound_edges(clean_doc) == [
        {
            "src": "env:.:OPENAI_API_KEY",
            "dst": "k8s-secret:overlays/prod:_/api-secrets#openai",
            "kind": "bound-to",
            "name": "",
            "attrs": {},
            "evidence": [
                {
                    "file": "shared/deploy.yaml",
                    "line": 15,
                    "reader": "k8s.env-secret-key-ref",
                    "text": "secretKeyRef api-secrets#openai",
                }
            ],
        }
    ]


def test_kustomize_cycles_malformed_and_duplicate_kustomizations(tmp_path: Path):
    """Cycles, multiple kustomization files, malformed YAML, and bad fields fail closed cleanly."""
    bad = tmp_path / "bad"
    write_tree(
        bad,
        {
            "dup/kustomization.yaml": "resources:\n  - .\n",
            "dup/kustomization.yml": "resources: []\n",
            "bad-yaml/kustomization.yaml": "resources: [\n",
            "deep-yaml/kustomization.yaml": "x: " + "[" * 5000 + "]" * 5000 + "\n",
            "list-doc/kustomization.yaml": "- a\n- b\n",
            "empty-doc/kustomization.yaml": "",
            "multi-doc/kustomization.yaml": "resources: []\n---\nresources: []\n",
            "bad-types/kustomization.yaml": (
                "[nonscalar, key]: 1\n"
                "resources: not-a-list\n"
                "bases:\n  - ''\n  - {nested: 1}\n"
                "labels:\n  app: api\n"
                "configMapGenerator: []\n"
            ),
            "top-cycle/kustomization.yaml": "resources:\n  - ../cyc-a\n",
            "cyc-a/kustomization.yaml": "resources:\n  - ../cyc-b\n",
            "cyc-b/kustomization.yaml": "resources:\n  - ../cyc-a\n",
            "pure-a/kustomization.yaml": "resources:\n  - ../pure-b\n",
            "pure-b/kustomization.yaml": "resources:\n  - ../pure-a\n  - ../pure-a\n",
        },
    )
    document = scan(str(bad))

    reasons = {u["reason"] for u in document["unresolved"] if u["reader"] == "kustomize"}
    assert "more than one kustomization file in this directory" in reasons
    assert "kustomization file is not a YAML mapping" in reasons
    assert "kustomize resources is not a list" in reasons
    assert "kustomize resource entry is empty or not a string" in reasons
    assert "kustomize resources form a cycle" in reasons

    note_kinds = {n["kind"] for n in document["notes"]}
    assert "yaml-error" in note_kinds
    assert "yaml-too-deep" in note_kinds


def test_kustomize_inherited_base_uncertainty_and_mapping_transform(tmp_path: Path):
    """Uncertainty on an included base propagates to overlays, and no-source-read downgrades too."""
    write_tree(
        tmp_path,
        {
            "src/app.py": APP_CODE,
            "k8s/base/kustomization.yaml": (
                "resources:\n  - deployment.yaml\nconfigurations:\n  custom: conf.yaml\n"
            ),
            "k8s/base/deployment.yaml": BASE_DEPLOYMENT,
            "k8s/overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n",
        },
    )
    document = scan(str(tmp_path))

    assert _bound_edges(document) == []
    by_node = {g["node"]: g for g in document["gaps"]}
    assert by_node["env:.:OPENAI_API_KEY"]["kind"] == "kustomization-not-applied"
    assert by_node["k8s-secret:k8s/overlays/prod:_/api-secrets#openai"]["kind"] == (
        "kustomization-not-applied"
    )
    assert by_node["k8s-secret:k8s/overlays/prod:_/api-secrets#openai"]["was"] == ("no-source-read")


AUDIT_STORE = (
    "apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata:\n  name: vault\n"
    "spec:\n  provider:\n    vault:\n      server: https://vault.example.com\n      path: secret\n"
)


@pytest.mark.parametrize(
    ("transform", "joined"),
    [
        ("namespace: prod\n", True),
        ("namePrefix: prod-\n", True),
        ("nameSuffix: -v2\n", True),
        ("secretGenerator:\n  - name: other\n    literals: [a=b]\n", True),
        ("resources:\n  - https://github.com/org/infra//crds?ref=v1\n", True),
        ("patches:\n  - path: patch.yaml\n", False),
        ("replacements:\n  - path: r.yaml\n", False),
        ("components:\n  - ../comp\n", False),
    ],
)
def test_a_transform_that_moves_a_whole_unit_keeps_its_joins_and_a_patch_does_not(
    tmp_path: Path, transform: str, joined: bool
):
    # Kustomize rewrites a Secret's name in every reference to it, so the join the files write is the one it builds.
    overlay = "resources:\n  - ../../base\n" + transform
    if transform.startswith("resources:"):
        overlay = "resources:\n  - ../../base\n" + transform.split("\n", 1)[1]
    write_tree(
        tmp_path,
        {
            "src/app.py": APP_CODE,
            "k8s/base/kustomization.yaml": "resources:\n  - deployment.yaml\n  - es.yaml\n",
            "k8s/base/deployment.yaml": BASE_DEPLOYMENT,
            "k8s/base/es.yaml": STORE_AND_ES.format(secret_key="openai", remote_key="prod/openai"),
            "k8s/overlays/prod/kustomization.yaml": overlay,
        },
    )
    document = scan(str(tmp_path))

    assert bool(_bound_edges(document)) is joined


def test_a_kustomization_not_read_in_full_spares_only_the_stores_its_repository_reaches(
    tmp_path: Path,
):
    # One repository reads Vault through a SecretStore and has a remote base; another has only a remote base of CRDs.
    root = tmp_path / "work"
    write_tree(
        root,
        {
            "infra/.git/HEAD": "ref: refs/heads/main\n",
            "infra/crds/kustomization.yaml": "resources:\n  - https://github.com/x/crds//config?ref=v1\n",
            "app/.git/HEAD": "ref: refs/heads/main\n",
            "app/src/app.py": APP_CODE,
        },
    )
    probe = _aws_probe(("prod/orphan", "2026-10-01T00:00:00Z", "2026-11-20T00:00:00Z"))

    # Neither repository reaches Secrets Manager: the orphan is a dead candidate, as without the remote base.
    by_node = {g["node"]: g for g in scan(str(root), probes=[probe])["gaps"]}
    assert by_node["aws-sm:prod/orphan"]["kind"] == "no-reference-read"

    # Once the repository with the remote base defines a Secrets Manager store, the orphan is not known.
    (root / "infra" / "crds" / "store.yaml").write_text(
        STORE_AND_ES.format(secret_key="k", remote_key="prod/used")
    )
    (root / "infra" / "crds" / "kustomization.yaml").write_text(
        "resources:\n  - store.yaml\n  - https://github.com/x/crds//config?ref=v1\n"
    )
    gap = {g["node"]: g for g in scan(str(root), probes=[probe])["gaps"]}["aws-sm:prod/orphan"]
    assert (gap["kind"], gap["was"], gap["kustomization"]) == (
        "kustomization-not-applied",
        "no-reference-read",
        "infra/crds/kustomization.yaml",
    )

    # A store of a kind it does not define is not spared: Vault here, Secrets Manager there.
    (root / "app" / "deploy").mkdir()
    (root / "app" / "deploy" / "store.yaml").write_text(AUDIT_STORE)
    (root / "app" / "deploy" / "kustomization.yaml").write_text(
        "resources:\n  - store.yaml\npatches:\n  - path: p.yaml\n"
    )
    gap = {g["node"]: g for g in scan(str(root), probes=[probe])["gaps"]}["aws-sm:prod/orphan"]
    assert gap["detail"].endswith("(unfollowed resources)")


def test_a_store_of_a_provider_keylineage_does_not_read_may_hold_any_kind(tmp_path: Path):
    write_tree(
        tmp_path,
        {
            "k8s/store.yaml": (
                "apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata:\n  name: s\n"
                "spec:\n  provider:\n    doppler: {}\n"
            ),
            "k8s/kustomization.yaml": "resources:\n  - store.yaml\n  - ../../gone\n",
        },
    )
    probe = _aws_probe(("prod/orphan", "2026-10-01T00:00:00Z", "2026-11-20T00:00:00Z"))
    gap = {g["node"]: g for g in scan(str(tmp_path), probes=[probe])["gaps"]}["aws-sm:prod/orphan"]

    assert gap["kind"] == "kustomization-not-applied"


def test_two_kustomizations_that_may_add_a_reference_are_both_counted(tmp_path: Path):
    write_tree(
        tmp_path,
        {
            "a/kustomization.yaml": "resources:\n  - es.yaml\n  - ../gone\n",
            "a/es.yaml": STORE_AND_ES.format(secret_key="k", remote_key="prod/used"),
            "b/kustomization.yaml": "resources:\n  - es.yaml\n  - ../gone\n",
            "b/es.yaml": STORE_AND_ES.format(secret_key="k", remote_key="prod/used"),
        },
    )
    probe = _aws_probe(("prod/orphan", "2026-10-01T00:00:00Z", "2026-11-20T00:00:00Z"))
    gap = {g["node"]: g for g in scan(str(tmp_path), probes=[probe])["gaps"]}["aws-sm:prod/orphan"]

    assert (
        "not called dead because a/kustomization.yaml and 1 more (unfollowed resources)"
        in gap["detail"]
    )


def test_a_login_or_query_in_a_resource_never_reaches_the_graph(tmp_path: Path):
    write_tree(
        tmp_path,
        {
            "k/kustomization.yaml": (
                "resources:\n  - https://deploy:ghp_PLANTED@github.com/acme/infra//base?token=PLANTED2\n"
            )
        },
    )
    text = to_json(scan(str(tmp_path)))

    assert "PLANTED" not in text
    assert "https://…@github.com/acme/infra//base?…" in text


def test_a_chain_of_kustomizations_longer_than_python_recurses_is_read(tmp_path: Path):
    files = {f"k{i}/kustomization.yaml": f"resources: [../k{i + 1}]\n" for i in range(1500)}
    files["k1500/kustomization.yaml"] = "resources: [../k0]\n"  # and it closes into a ring
    write_tree(tmp_path, files)
    document = scan(str(tmp_path))

    assert [u["reason"] for u in document["unresolved"]] == ["kustomize resources form a cycle"]


def test_a_store_a_repository_reads_from_its_code_is_one_its_kustomization_may_reach(
    tmp_path: Path,
):
    code = 'import boto3\nboto3.client("secretsmanager").get_secret_value(SecretId="prod/used")\n'
    write_tree(
        tmp_path, {"src/app.py": code, "k8s/kustomization.yaml": "resources:\n  - ../../gone\n"}
    )
    probe = _aws_probe(
        ("prod/used", "2026-10-01T00:00:00Z", "2026-11-20T00:00:00Z"),
        ("prod/orphan", "2026-10-01T00:00:00Z", "2026-11-20T00:00:00Z"),
    )
    gap = {g["node"]: g for g in scan(str(tmp_path), probes=[probe])["gaps"]}["aws-sm:prod/orphan"]

    assert (gap["kind"], gap["kustomization"]) == (
        "kustomization-not-applied",
        "k8s/kustomization.yaml",
    )


# The base's ExternalSecret and store with no namespace written, as the workload has none: they join in a unit.
_ES_NO_NAMESPACE = STORE_AND_ES.format(secret_key="openai", remote_key="{remote_key}").replace(
    "  namespace: prod\n", ""
)
CI_BINDS = (
    "on: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: python src/app.py\n"
    "        env:\n          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}\n"
)


def _overlay_tree(tmp_path: Path, overlays: dict[str, str], with_ci: bool = False) -> dict:
    """A base with a Deployment and the ExternalSecret it reads, and overlays that take the base in."""
    files = {
        "src/app.py": APP_CODE,
        "k8s/base/kustomization.yaml": "resources:\n  - deployment.yaml\n  - es.yaml\n",
        "k8s/base/deployment.yaml": BASE_DEPLOYMENT,
        "k8s/base/es.yaml": _ES_NO_NAMESPACE.format(remote_key="prod/openai"),
    }
    files |= {f"k8s/overlays/{name}/kustomization.yaml": text for name, text in overlays.items()}
    if with_ci:
        files[".github/workflows/ci.yml"] = CI_BINDS
    write_tree(tmp_path, files)
    return scan(str(tmp_path))


def test_a_binding_a_patch_may_rewrite_is_still_a_place_the_name_is_bound(tmp_path: Path):
    document = _overlay_tree(
        tmp_path, {"prod": "resources:\n  - ../../base\npatches:\n  - path: p.yaml\n"}, with_ci=True
    )

    # The CI link is kept, and is one of several: the kustomization is the other place.
    (edge,) = _bound_edges(document)
    assert (edge["dst"], edge["attrs"]["binding"]) == (
        "gh-secret:.:OPENAI_API_KEY",
        "one-of-several",
    )
    (gap,) = [g for g in document["gaps"] if g["node"] == "env:.:OPENAI_API_KEY"]
    assert (gap["kind"], gap["targets"]) == (
        "multiple-bindings",
        [
            "gh-secret:.:OPENAI_API_KEY",
            "kustomization k8s/overlays/prod/kustomization.yaml (not applied)",
        ],
    )
    assert gap["detail"].startswith("bound in 2 places in this repository: ")
    assert "kustomization k8s/overlays/prod/kustomization.yaml (not applied)" in audit(document)


def test_a_name_only_a_patched_kustomization_binds_is_not_known_with_its_kustomization(
    tmp_path: Path,
):
    document = _overlay_tree(
        tmp_path, {"prod": "resources:\n  - ../../base\npatches:\n  - path: p.yaml\n"}
    )

    (gap,) = [g for g in document["gaps"] if g["node"] == "env:.:OPENAI_API_KEY"]
    assert (gap["kind"], gap["kustomization"]) == (
        "kustomization-not-applied",
        "k8s/overlays/prod/kustomization.yaml",
    )


def test_one_base_in_two_overlays_that_lead_to_one_entry_is_known_and_said_to_be(tmp_path: Path):
    document = _overlay_tree(
        tmp_path,
        {"staging": "resources:\n  - ../../base\n", "prod": "resources:\n  - ../../base\n"},
    )

    edges = _bound_edges(document)
    assert [(e["dst"], e["attrs"]["binding"], e["attrs"]["leads_to"]) for e in edges] == [
        (
            "k8s-secret:k8s/overlays/prod:_/api-secrets#openai",
            "one-of-several",
            "aws-sm:prod/openai",
        ),
        (
            "k8s-secret:k8s/overlays/staging:_/api-secrets#openai",
            "one-of-several",
            "aws-sm:prod/openai",
        ),
    ]
    assert [g for g in document["gaps"] if g["node"] == "env:.:OPENAI_API_KEY"] == []
    assert not [u for u in document["unresolved"] if u["reason"].startswith("the name is bound")]
    assert "[one of several, all of aws-sm:prod/openai: " in explain(
        document, "env:.:OPENAI_API_KEY"
    )
    assert "one of several bindings" in audit(document)


@pytest.mark.parametrize("staging_fills", [True, False])
def test_overlays_that_lead_to_different_entries_or_to_none_are_still_not_known(
    tmp_path: Path, staging_fills: bool
):
    # The base holds the workload alone; prod fills its Secret from prod/openai, staging from staging/openai or nothing.
    files = {
        "src/app.py": APP_CODE,
        "k8s/base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
        "k8s/base/deployment.yaml": BASE_DEPLOYMENT,
        "k8s/overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n  - es.yaml\n",
        "k8s/overlays/prod/es.yaml": _ES_NO_NAMESPACE.format(remote_key="prod/openai"),
        "k8s/overlays/staging/kustomization.yaml": "resources:\n  - ../../base\n"
        + ("  - es.yaml\n" if staging_fills else ""),
    }
    if staging_fills:
        files["k8s/overlays/staging/es.yaml"] = _ES_NO_NAMESPACE.format(remote_key="staging/openai")
    write_tree(tmp_path, files)
    document = scan(str(tmp_path))

    (gap,) = [g for g in document["gaps"] if g["node"] == "env:.:OPENAI_API_KEY"]
    assert gap["kind"] == "multiple-bindings"
    assert all("leads_to" not in e["attrs"] for e in _bound_edges(document))


def test_a_base_in_one_overlay_leads_to_one_entry_and_is_one_plain_link(tmp_path: Path):
    document = _overlay_tree(tmp_path, {"prod": "resources:\n  - ../../base\n"})

    (edge,) = _bound_edges(document)
    assert edge["attrs"] == {}


def test_the_schema_says_a_base_is_named_by_its_overlays_and_diff_says_why_ids_moved():
    assert tuple(int(p) for p in SCHEMA.split(".")) >= (
        1,
        5,
    )  # 1.5 named a base by its overlays; later schemas keep that
    old = {"schema": "1.4", "edges": [], "gaps": []}
    new = {"schema": SCHEMA, "edges": [], "gaps": []}
    assert f"the graphs are of schema 1.4 and {SCHEMA}" in diff(old, new)


def test_a_name_bound_to_the_entry_itself_and_to_a_secret_it_fills_leads_to_one_entry(
    tmp_path: Path,
):
    # A template elsewhere names the entry as the whole value of the name: that place is the entry itself.
    write_tree(
        tmp_path,
        {"cfn/template.yaml": "Env:\n  OPENAI_API_KEY: '{{resolve:secretsmanager:prod/openai}}'\n"},
    )
    document = _overlay_tree(tmp_path, {"prod": "resources:\n  - ../../base\n"})

    assert sorted(e["attrs"]["leads_to"] for e in _bound_edges(document)) == [
        "aws-sm:prod/openai",
        "aws-sm:prod/openai",
    ]
    assert [g for g in document["gaps"] if g["node"] == "env:.:OPENAI_API_KEY"] == []


def test_a_key_filled_through_its_whole_secret_leads_to_the_entry_that_fills_the_whole(
    tmp_path: Path,
):
    whole = (
        STORE_AND_ES.format(secret_key="openai", remote_key="prod/openai")
        .replace("  namespace: prod\n", "")
        .split("  data:\n")[0]
        + "  dataFrom:\n    - extract:\n        key: prod/openai\n"
    )
    write_tree(tmp_path, {"k8s/base/es.yaml": whole})
    files = {
        "src/app.py": APP_CODE,
        "k8s/base/kustomization.yaml": "resources:\n  - deployment.yaml\n  - es.yaml\n",
        "k8s/base/deployment.yaml": BASE_DEPLOYMENT,
        "k8s/overlays/staging/kustomization.yaml": "resources:\n  - ../../base\n",
        "k8s/overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n",
    }
    write_tree(tmp_path, files)
    document = scan(str(tmp_path))

    assert {e["attrs"]["leads_to"] for e in _bound_edges(document)} == {"aws-sm:prod/openai"}
    assert [g for g in document["gaps"] if g["node"] == "env:.:OPENAI_API_KEY"] == []


def test_places_that_each_lead_to_the_same_two_entries_are_still_not_known(tmp_path: Path):
    # Two ExternalSecrets fill one key: which of the two a pod gets is not known, however many places say so.
    second = (
        "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: api-secrets-2\n"
        "spec:\n  secretStoreRef:\n    name: aws-store\n    kind: SecretStore\n"
        "  target:\n    name: api-secrets\n  data:\n    - secretKey: openai\n"
        "      remoteRef:\n        key: prod/other\n"
    )
    _overlay_tree(
        tmp_path,
        {"staging": "resources:\n  - ../../base\n", "prod": "resources:\n  - ../../base\n"},
    )
    write_tree(
        tmp_path,
        {
            "k8s/base/es2.yaml": second,
            "k8s/base/kustomization.yaml": "resources:\n  - deployment.yaml\n  - es.yaml\n  - es2.yaml\n",
        },
    )
    document = scan(str(tmp_path))

    (gap,) = [g for g in document["gaps"] if g["node"] == "env:.:OPENAI_API_KEY"]
    assert gap["kind"] == "multiple-bindings"
    fills = {e["dst"] for e in document["edges"] if e["kind"] == "synced-from"}
    assert {"aws-sm:prod/openai", "aws-sm:prod/other"} <= fills


NS_ES = (
    "apiVersion: external-secrets.io/v1\nkind: ExternalSecret\nmetadata:\n  name: api\nNAMESPACE"
    "spec:\n  secretStoreRef: {name: vault}\n  target: {name: api-creds}\n  data:\n"
    "    - secretKey: k\n      remoteRef: {key: app/api, property: k}\n"
)
NS_DEPLOYMENT = (
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nNAMESPACE"
    "spec:\n  template:\n    spec:\n      containers:\n        - name: c\n"
    "          envFrom:\n            - secretRef: {name: api-creds}\n"
)


def _namespaced(tmp_path: Path, files: dict[str, str]) -> tuple[list[str], list[str]]:
    write_tree(tmp_path, files)
    document = scan(str(tmp_path))
    ids = sorted(
        n["id"] for n in document["nodes"] if n["id"].startswith(("workload:", "k8s-secret:"))
    )
    return ids, [u["reason"] for u in document["unresolved"] if u["reader"] == "kustomize"]


def test_an_object_of_a_kind_not_read_is_listed_in_the_namespace_a_kustomization_gives_it(
    tmp_path: Path,
):
    # A Knative Service reading a Secret is listed by that Secret: in prod's namespace, not its file's.
    service = NS_DEPLOYMENT.replace("apps/v1", "serving.knative.dev/v1").replace(
        "kind: Deployment", "kind: Service"
    )
    write_tree(
        tmp_path,
        {
            "base/kustomization.yaml": "resources:\n  - kn.yaml\n",
            "base/kn.yaml": service.replace("NAMESPACE", "  namespace: written\n"),
            "prod/kustomization.yaml": "namespace: ml-prod\nresources:\n  - ../base\n",
        },
    )
    unread = [u for u in scan(str(tmp_path))["unresolved"] if u["reader"] == "k8s.unread-kind"]
    assert [u["candidates"] for u in unread] == [["k8s-secret:prod:ml-prod/api-creds"]]


def test_a_kustomization_s_namespace_is_given_to_every_object_it_takes_in_the_outermost_first(
    tmp_path: Path,
):
    # As Kustomize does: the base's own `namespace:` is the overlay's when the overlay sets none, and
    # the overlay's replaces it, and the files', when it does. A plan of that namespace then finds them.
    ids, unread = _namespaced(
        tmp_path,
        {
            "base/kustomization.yaml": "namespace: base-ns\nresources:\n  - es.yaml\n  - web.yaml\n",
            "base/es.yaml": NS_ES.replace("NAMESPACE", "  namespace: written\n"),
            "base/web.yaml": NS_DEPLOYMENT.replace("NAMESPACE", ""),
            "prod/kustomization.yaml": "namespace: ml-prod\nresources:\n  - ../base\n",
            "dev/kustomization.yaml": "resources:\n  - ../base\n",
        },
    )
    assert ids == [
        "k8s-secret:dev:base-ns/api-creds",
        "k8s-secret:dev:base-ns/api-creds#k",
        "k8s-secret:prod:ml-prod/api-creds",
        "k8s-secret:prod:ml-prod/api-creds#k",
        "workload:dev:Deployment/base-ns/web",
        "workload:prod:Deployment/ml-prod/web",
    ]
    assert unread == []


def test_a_file_taken_in_under_two_namespaces_is_given_neither_and_said(tmp_path: Path):
    ids, unread = _namespaced(
        tmp_path,
        {
            "base/kustomization.yaml": "resources:\n  - web.yaml\n",
            "base/web.yaml": NS_DEPLOYMENT.replace("NAMESPACE", ""),
            "a/kustomization.yaml": "namespace: a\nresources:\n  - ../base\n",
            "b/kustomization.yaml": "namespace: b\nresources:\n  - ../base\n",
            "top/kustomization.yaml": "resources:\n  - ../a\n  - ../b\n",
        },
    )
    assert ids == ["k8s-secret:top:_/api-creds", "workload:top:Deployment/_/web"]
    assert unread == [
        "kustomize namespace is not applied: the file is taken in under two namespaces"
    ]
    # The unit is uncertain for it: what the scan cannot settle there says why.
    gaps = scan(str(tmp_path))["gaps"]
    assert [(g["kind"], g["reasons"]) for g in gaps] == [
        ("kustomization-not-applied", ["unapplied: namespace"])
    ]


@pytest.mark.parametrize("key", ["helmCharts", "helmChartInflationGenerator"])
def test_an_inflated_helm_chart_is_an_unapplied_source(tmp_path: Path, key: str):
    write_tree(
        tmp_path,
        {
            "kustomization.yaml": (
                "resources:\n  - secret.yaml\n"
                f"{key}:\n  - name: app\n    repo: https://charts.example.com\n"
            ),
            "secret.yaml": (
                "apiVersion: v1\nkind: Secret\nmetadata:\n  name: app-secrets\n"
                "stringData:\n  password: x\n"
            ),
        },
    )
    gaps = scan(str(tmp_path))["gaps"]
    assert [(g["kind"], g["reasons"]) for g in gaps] == [
        ("kustomization-not-applied", [f"unapplied: {key}"])
    ]


def test_a_namespace_that_is_not_plain_is_not_applied_but_listed(tmp_path: Path):
    ids, unread = _namespaced(
        tmp_path,
        {
            "prod/kustomization.yaml": "namespace: Prod_NS\nresources:\n  - web.yaml\n",
            "prod/web.yaml": NS_DEPLOYMENT.replace("NAMESPACE", ""),
        },
    )
    assert ids == ["k8s-secret:prod:_/api-creds", "workload:prod:Deployment/_/web"]
    assert unread == ["kustomize transform is not applied"]


def test_a_file_taken_in_twice_under_one_namespace_is_given_it(tmp_path: Path):
    # Two overlays take in one base, and the top-level one gives both one namespace: no doubt.
    ids, unread = _namespaced(
        tmp_path,
        {
            "base/kustomization.yaml": "resources:\n  - web.yaml\n",
            "base/web.yaml": NS_DEPLOYMENT.replace("NAMESPACE", ""),
            "a/kustomization.yaml": "resources:\n  - ../base\n",
            "b/kustomization.yaml": "resources:\n  - ../base\n",
            "top/kustomization.yaml": "namespace: one\nresources:\n  - ../a\n  - ../b\n",
        },
    )
    assert ids == ["k8s-secret:top:one/api-creds", "workload:top:Deployment/one/web"]
    assert unread == []


def _renamed(tmp_path: Path, files: dict[str, str]) -> list[tuple[str, str, list[str]]]:
    write_tree(tmp_path, files)
    document = scan(str(tmp_path))
    return [
        (u["file"], u["reason"], u["candidates"])
        for u in document["unresolved"]
        if u["reader"] == "kustomize.renamed"
    ]


def test_an_object_a_kustomization_renames_is_recorded_by_its_node_in_each_unit(tmp_path: Path):
    # A base's prefix, and an overlay's suffix on top of it: both rename what the overlay takes in.
    found = _renamed(
        tmp_path,
        {
            "base/kustomization.yaml": "namePrefix: b-\nresources:\n  - es.yaml\n  - web.yaml\n",
            "base/es.yaml": NS_ES.replace("NAMESPACE", ""),
            "base/web.yaml": NS_DEPLOYMENT.replace("NAMESPACE", ""),
            "prod/kustomization.yaml": "nameSuffix: -p\nresources:\n  - ../base\n",
            "plain/kustomization.yaml": "resources:\n  - web.yaml\n",
            "plain/web.yaml": NS_DEPLOYMENT.replace("NAMESPACE", ""),
        },
    )
    why = "read in prod, whose namePrefix and nameSuffix keylineage does not apply: its name in the cluster is not "  # fmt: skip
    assert found == [
        ("base/es.yaml", why + "api", ["k8s-secret:prod:_/api-creds"]),
        ("base/web.yaml", why + "web", ["workload:prod:Deployment/_/web"]),
    ]


def test_a_file_renamed_on_one_way_down_and_not_another_is_renamed(tmp_path: Path):
    found = _renamed(
        tmp_path,
        {
            "base/kustomization.yaml": "resources:\n  - web.yaml\n",
            "base/web.yaml": NS_DEPLOYMENT.replace("NAMESPACE", ""),
            "a/kustomization.yaml": "namePrefix: a-\nresources:\n  - ../base\n",
            "b/kustomization.yaml": "nameSuffix: -b\nresources:\n  - ../base\n",
            "top/kustomization.yaml": "resources:\n  - ../a\n  - ../b\n  - ../base\n",
        },
    )
    assert [reason for _, reason, _ in found] == [
        "read in top, whose namePrefix and nameSuffix keylineage does not apply: its name in the cluster is not web"
    ]
    # An ExternalSecret whose Secret is templated has no node to name: the reader says why already.
    templated = NS_ES.replace("NAMESPACE", "").replace("name: api-creds", 'name: "{{ x }}"')
    assert "name: api-creds" in NS_ES and _renamed(tmp_path / "t", {"o/kustomization.yaml": "namePrefix: o-\nresources:\n  - es.yaml\n", "o/es.yaml": templated}) == []  # fmt: skip
