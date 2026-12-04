"""Tests for Track 1 Item 28: preserving every link when a name is bound in several places."""

from __future__ import annotations

from collections import deque

import pytest
from conftest import write_tree

from keylineage.audit import audit, findings
from keylineage.clean import PlanError
from keylineage.clean import plan as clean_plan
from keylineage.diff import comment, diff
from keylineage.report import explain, summary
from keylineage.scan import scan
from keylineage.ui import page

APP_CODE = """\
import os
from openai import OpenAI

client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
"""

SECRET_STORE_YAML = """\
apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata:
  name: aws-store
  namespace: {namespace}
spec:
  provider:
    aws:
      service: SecretsManager
      region: us-east-1
"""

EXTERNAL_SECRET_YAML = """\
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: {secret_name}
  namespace: {namespace}
spec:
  secretStoreRef:
    name: aws-store
    kind: SecretStore
  target:
    name: {secret_name}
  data:
    - secretKey: openai
      remoteRef:
        key: {remote_key}
"""

EXTERNAL_SECRET_DATAFROM_YAML = """\
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: {secret_name}
  namespace: {namespace}
spec:
  secretStoreRef:
    name: aws-store
    kind: SecretStore
  target:
    name: {secret_name}
  dataFrom:
    - extract:
        key: {remote_key}
"""

DEPLOYMENT_YAML = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: {namespace}
spec:
  template:
    spec:
      containers:
        - name: app
          image: example.com/app:latest
          env:
            - name: OPENAI_API_KEY
              valueFrom:
                secretKeyRef:
                  name: {secret_name}
                  key: openai
"""

WORKFLOW_JOB_YAML = """\
name: ci
on: [push]
jobs:
  {job}:
    runs-on: ubuntu-latest
    steps:
      - name: run tests
        env:
          OPENAI_API_KEY: ${{{{ secrets.OPENAI_API_KEY }}}}
        run: pytest
"""

BUILDKITE_PIPELINE_YAML = """\
secrets:
  - OPENAI_API_KEY
steps:
  - command: pytest
"""


def _bound_edges(document: dict, env_id: str | None = None) -> list[dict]:
    return [
        edge
        for edge in document["edges"]
        if edge["kind"] == "bound-to" and (env_id is None or edge["src"] == env_id)
    ]


def _reaches_files(document: dict, store_id: str) -> set[str]:
    """Return every `file:` node reachable backwards from `store_id` through secret/binding edges."""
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


def test_staging_and_production_each_reach_code_and_mark_one_of_several(tmp_path):
    """Staging and production bindings both stay linked to code, unlike single-env control."""
    single = tmp_path / "single"
    write_tree(
        single,
        {
            "src/app.py": APP_CODE,
            "deploy/prod/store.yaml": SECRET_STORE_YAML.format(namespace="prod"),
            "deploy/prod/es.yaml": EXTERNAL_SECRET_YAML.format(
                secret_name="api-secret", namespace="prod", remote_key="prod/openai"
            ),
            "deploy/prod/deploy.yaml": DEPLOYMENT_YAML.format(
                name="api", namespace="prod", secret_name="api-secret"
            ),
        },
    )
    single_doc = scan(str(single))
    assert _reaches_files(single_doc, "aws-sm:prod/openai") == {"file:src/app.py"}
    assert [(e["src"], e["dst"], e["attrs"]) for e in _bound_edges(single_doc)] == [
        ("env:.:OPENAI_API_KEY", "k8s-secret:deploy/prod:prod/api-secret#openai", {})
    ]
    assert not any(g["kind"] == "multiple-bindings" for g in single_doc["gaps"])
    assert "one of several bindings" not in audit(single_doc)

    both = tmp_path / "both"
    write_tree(
        both,
        {
            "src/app.py": APP_CODE,
            "deploy/staging/store.yaml": SECRET_STORE_YAML.format(namespace="staging"),
            "deploy/staging/es.yaml": EXTERNAL_SECRET_YAML.format(
                secret_name="api-secret", namespace="staging", remote_key="staging/openai"
            ),
            "deploy/staging/deploy.yaml": DEPLOYMENT_YAML.format(
                name="api", namespace="staging", secret_name="api-secret"
            ),
            "deploy/prod/store.yaml": SECRET_STORE_YAML.format(namespace="prod"),
            "deploy/prod/es.yaml": EXTERNAL_SECRET_YAML.format(
                secret_name="api-secret", namespace="prod", remote_key="prod/openai"
            ),
            "deploy/prod/deploy.yaml": DEPLOYMENT_YAML.format(
                name="api", namespace="prod", secret_name="api-secret"
            ),
            "deploy/other.json": '{\n  "OTHER_KEY": "{{secrets/ml-scope/unrelated}}"\n}\n',
        },
    )
    both_doc = scan(str(both))

    assert _reaches_files(both_doc, "aws-sm:staging/openai") == {"file:src/app.py"}
    assert _reaches_files(both_doc, "aws-sm:prod/openai") == {"file:src/app.py"}
    assert _reaches_files(both_doc, "databricks:ml-scope/unrelated") == set()

    assert [(e["src"], e["dst"], e["attrs"]) for e in _bound_edges(both_doc)] == [
        (
            "env:.:OPENAI_API_KEY",
            "k8s-secret:deploy/prod:prod/api-secret#openai",
            {
                "binding": "one-of-several",
                "where": "workload:deploy/prod:Deployment/prod/api",
            },
        ),
        (
            "env:.:OPENAI_API_KEY",
            "k8s-secret:deploy/staging:staging/api-secret#openai",
            {
                "binding": "one-of-several",
                "where": "workload:deploy/staging:Deployment/staging/api",
            },
        ),
    ]
    assert [
        (g["node"], g["targets"]) for g in both_doc["gaps"] if g["kind"] == "multiple-bindings"
    ] == [
        (
            "env:.:OPENAI_API_KEY",
            [
                "k8s-secret:deploy/prod:prod/api-secret#openai",
                "k8s-secret:deploy/staging:staging/api-secret#openai",
            ],
        )
    ]

    report_text = audit(both_doc)
    assert "Read by code, and bound in more than one place (1)" in report_text
    assert "aws-sm:prod/openai   1 repository (.), 1 place   one of several bindings" in report_text
    assert (
        "aws-sm:staging/openai   1 repository (.), 1 place   one of several bindings" in report_text
    )

    audit_data = findings(both_doc)
    dead_nodes = {
        item["node"]
        for group in audit_data["groups"]
        if group["title"] == "Dead candidates"
        for section in group["sections"]
        for item in section["items"]
    }
    assert "aws-sm:prod/openai" not in dead_nodes
    assert "aws-sm:staging/openai" not in dead_nodes

    for entry in ("aws-sm:prod/openai", "aws-sm:staging/openai"):
        with pytest.raises(PlanError, match="not a dead candidate"):
            clean_plan(both_doc, [entry])


def test_ci_and_deployment_each_reach_code_across_four_repositories(tmp_path):
    """CI workflow env and deployment bindings both stay linked across four repositories."""

    def build_estate(root, include_ci: bool) -> dict:
        files = {
            "api/.git/HEAD": "ref: refs/heads/main\n",
            "api/src/app.py": APP_CODE,
            "api/deploy/prod/store.yaml": SECRET_STORE_YAML.format(namespace="prod"),
            "api/deploy/prod/es.yaml": EXTERNAL_SECRET_YAML.format(
                secret_name="api-secrets", namespace="prod", remote_key="prod/shared/openai"
            ),
            "api/deploy/prod/deploy.yaml": DEPLOYMENT_YAML.format(
                name="api", namespace="prod", secret_name="api-secrets"
            ),
            "worker/.git/HEAD": "ref: refs/heads/main\n",
            "worker/src/worker.py": APP_CODE,
            "worker-deploy/.git/HEAD": "ref: refs/heads/main\n",
            "worker-deploy/prod/store.yaml": SECRET_STORE_YAML.format(namespace="prod"),
            "worker-deploy/prod/es.yaml": EXTERNAL_SECRET_YAML.format(
                secret_name="worker-secrets", namespace="prod", remote_key="prod/shared/openai"
            ),
            "worker-deploy/prod/deploy.yaml": DEPLOYMENT_YAML.format(
                name="worker", namespace="prod", secret_name="worker-secrets"
            ),
            "shared-lib/.git/HEAD": "ref: refs/heads/main\n",
            "shared-lib/lib.py": "def helper():\n    return 1\n",
        }
        if include_ci:
            files["api/.github/workflows/ci.yml"] = WORKFLOW_JOB_YAML.format(job="test")
            files["worker/.github/workflows/ci.yml"] = WORKFLOW_JOB_YAML.format(job="verify")
        write_tree(root, files)
        return scan(str(root), deploys=[("worker-deploy/prod", "worker")])

    control = build_estate(tmp_path / "control", include_ci=False)
    assert _reaches_files(control, "aws-sm:prod/shared/openai") == {
        "file:api/src/app.py",
        "file:worker/src/worker.py",
    }
    assert [(e["src"], e["dst"], e["attrs"]) for e in _bound_edges(control)] == [
        ("env:api:OPENAI_API_KEY", "k8s-secret:api/deploy/prod:prod/api-secrets#openai", {}),
        (
            "env:worker:OPENAI_API_KEY",
            "k8s-secret:worker-deploy/prod:prod/worker-secrets#openai",
            {"stated": "deploys"},
        ),
    ]
    assert not any(g["kind"] == "multiple-bindings" for g in control["gaps"])
    assert "one of several bindings" not in audit(control)

    full = build_estate(tmp_path / "full", include_ci=True)
    assert _reaches_files(full, "aws-sm:prod/shared/openai") == {
        "file:api/src/app.py",
        "file:worker/src/worker.py",
    }
    assert "file:api/src/app.py" in _reaches_files(full, "gh-secret:api:OPENAI_API_KEY")
    assert "file:worker/src/worker.py" in _reaches_files(full, "gh-secret:worker:OPENAI_API_KEY")

    assert [(e["src"], e["dst"], e["attrs"]) for e in _bound_edges(full)] == [
        (
            "env:api:OPENAI_API_KEY",
            "gh-secret:api:OPENAI_API_KEY",
            {
                "binding": "one-of-several",
                "where": "api/.github/workflows/ci.yml (job test)",
            },
        ),
        (
            "env:api:OPENAI_API_KEY",
            "k8s-secret:api/deploy/prod:prod/api-secrets#openai",
            {
                "binding": "one-of-several",
                "where": "workload:api/deploy/prod:Deployment/prod/api",
            },
        ),
        (
            "env:worker:OPENAI_API_KEY",
            "gh-secret:worker:OPENAI_API_KEY",
            {
                "binding": "one-of-several",
                "where": "worker/.github/workflows/ci.yml (job verify)",
            },
        ),
        (
            "env:worker:OPENAI_API_KEY",
            "k8s-secret:worker-deploy/prod:prod/worker-secrets#openai",
            {
                "binding": "one-of-several",
                "stated": "deploys",
                "where": "workload:worker-deploy/prod:Deployment/prod/worker",
            },
        ),
    ]

    full_audit = audit(full)
    assert "Read by code, and bound in more than one place (2)" in full_audit
    assert "env:api:OPENAI_API_KEY" in full_audit
    assert "env:worker:OPENAI_API_KEY" in full_audit
    assert "aws-sm:prod/shared/openai" in full_audit
    for entry in (
        "aws-sm:prod/shared/openai",
        "gh-secret:api:OPENAI_API_KEY",
        "gh-secret:worker:OPENAI_API_KEY",
    ):
        line = next(item["line"] for item in findings(full)["in_use"] if item["node"] == entry)
        assert "one of several bindings" in line

    api_audit = audit(full, repository="api")
    assert "env:api:OPENAI_API_KEY" in api_audit
    assert "env:worker:OPENAI_API_KEY" not in api_audit
    assert "one of several bindings" in api_audit

    lib_audit = audit(full, repository="shared-lib")
    assert "multiple-bindings" not in lib_audit
    assert "one of several bindings" not in lib_audit


def test_buildkite_sets_without_job_uses_file_as_where(tmp_path):
    """A `sets` binding without a job attribute records its pipeline file as `where`."""
    write_tree(
        tmp_path,
        {
            "src/app.py": APP_CODE,
            ".buildkite/pipeline.yml": BUILDKITE_PIPELINE_YAML,
            "deploy/job.json": '{\n  "OPENAI_API_KEY": "{{secrets/ml-scope/openai}}"\n}\n',
        },
    )
    document = scan(str(tmp_path))

    assert [(e["dst"], e["attrs"]) for e in _bound_edges(document)] == [
        (
            "databricks:ml-scope/openai",
            {"binding": "one-of-several", "where": "deploy/job.json"},
        ),
        (
            "external:.:buildkite-secrets/buildkite:OPENAI_API_KEY",
            {"binding": "one-of-several", "where": ".buildkite/pipeline.yml"},
        ),
    ]


def test_same_target_bound_in_two_places_stays_single_bound(tmp_path):
    """Two files binding the same env name to the same store entry are not multi-bound."""
    write_tree(
        tmp_path,
        {
            "src/app.py": APP_CODE,
            "deploy/dev.json": '{\n  "OPENAI_API_KEY": "{{secrets/ml-scope/openai}}"\n}\n',
            "deploy/prod.json": '{\n  "OPENAI_API_KEY": "{{secrets/ml-scope/openai}}"\n}\n',
        },
    )
    document = scan(str(tmp_path))

    assert [(e["dst"], e["attrs"], len(e["evidence"])) for e in _bound_edges(document)] == [
        ("databricks:ml-scope/openai", {}, 2)
    ]
    assert not any(g["kind"] == "multiple-bindings" for g in document["gaps"])
    assert document["unresolved"] == []
    assert "one of several bindings" not in audit(document)


def test_report_ui_and_diff_surface_multi_binding(tmp_path):
    """Summary, explain, UI page, and diff each present multi-binding annotations cleanly."""
    one = tmp_path / "one"
    write_tree(
        one,
        {
            "src/app.py": APP_CODE,
            "deploy/a.json": '{\n  "OPENAI_API_KEY": "{{secrets/ml-scope/a}}"\n}\n',
        },
    )
    one_doc = scan(str(one))

    two = tmp_path / "two"
    write_tree(
        two,
        {
            "src/app.py": APP_CODE,
            "deploy/a.json": '{\n  "OPENAI_API_KEY": "{{secrets/ml-scope/a}}"\n}\n',
            "deploy/b.json": '{\n  "OPENAI_API_KEY": "{{secrets/ml-scope/b}}"\n}\n',
        },
    )
    two_doc = scan(str(two))

    summary_text = summary(two_doc)
    assert (
        "bound-to  <-  env:.:OPENAI_API_KEY [one of several: deploy/a.json]   deploy/a.json:2"
        in summary_text
    )
    assert (
        "bound to  databricks:ml-scope/b [one of several: deploy/b.json]   deploy/b.json:2"
        in summary_text
    )
    assert "multiple-bindings  env:.:OPENAI_API_KEY:" in summary_text

    explained_env = explain(two_doc, "OPENAI_API_KEY") or ""
    assert (
        "bound-to  ->  databricks:ml-scope/a [one of several: deploy/a.json]   deploy/a.json:2"
        in explained_env
    )
    assert (
        "bound-to  ->  databricks:ml-scope/b [one of several: deploy/b.json]   deploy/b.json:2"
        in explained_env
    )

    explained_store = explain(two_doc, "ml-scope/a") or ""
    assert (
        "bound-to  <-  env:.:OPENAI_API_KEY [one of several: deploy/a.json]   deploy/a.json:2"
        in explained_store
    )

    # A saved/hand-crafted edge with binding="one-of-several" and no `where` still renders cleanly.
    synthetic = {
        "nodes": [
            {"id": "env:.:K", "kind": "env", "attrs": {}},
            {"id": "databricks:s/k", "kind": "databricks", "attrs": {}},
        ],
        "edges": [
            {
                "src": "env:.:K",
                "dst": "databricks:s/k",
                "kind": "bound-to",
                "name": "",
                "attrs": {"binding": "one-of-several"},
                "evidence": [{"file": "a.json", "line": 1, "reader": "test", "text": "k"}],
            }
        ],
    }
    assert "bound-to  ->  databricks:s/k [one of several]   a.json:1" in (
        explain(synthetic, "env:.:K") or ""
    )

    html = page(two_doc, "Multi-binding test")
    assert "one-of-several" in html
    assert "[one of several: " in html
    assert "one of several bindings" in html

    diff_text = diff(one_doc, two_doc)
    assert "env:.:OPENAI_API_KEY  bound-to  databricks:ml-scope/b" in diff_text
    assert "not known multiple-bindings  env:.:OPENAI_API_KEY:" in diff_text

    pr_body, pr_count = comment(one_doc, two_doc)
    assert pr_count == 0
    assert "1 other new finding of other kinds" in pr_body


def test_audit_truncates_many_targets_and_scopes_multi_bound_by_repository(tmp_path):
    """Audit caps displayed targets at MAX_PLACES and scopes `one of several` per repository."""
    many = tmp_path / "many"
    files = {"src/app.py": APP_CODE}
    for index in range(7):
        files[f"deploy/env{index}.json"] = (
            f'{{\n  "OPENAI_API_KEY": "{{{{secrets/ml-scope/key{index}}}}}"\n}}\n'
        )
    write_tree(many, files)
    many_doc = scan(str(many))
    many_audit = audit(many_doc)
    assert "targets: databricks:ml-scope/key0" in many_audit
    assert "(+2 more)" in many_audit

    scoped = tmp_path / "scoped"
    write_tree(
        scoped,
        {
            "repo-a/.git/HEAD": "ref: refs/heads/main\n",
            "repo-a/src/app.py": APP_CODE,
            "repo-a/deploy/staging/store.yaml": SECRET_STORE_YAML.format(namespace="staging"),
            "repo-a/deploy/staging/es.yaml": EXTERNAL_SECRET_DATAFROM_YAML.format(
                secret_name="shared-secret", namespace="staging", remote_key="shared/openai"
            ),
            "repo-a/deploy/staging/deploy.yaml": DEPLOYMENT_YAML.format(
                name="a", namespace="staging", secret_name="shared-secret"
            ),
            "repo-a/deploy/alt.json": '{\n  "OPENAI_API_KEY": "{{secrets/ml-scope/alt}}"\n}\n',
            "repo-b/.git/HEAD": "ref: refs/heads/main\n",
            "repo-b/src/app.py": APP_CODE,
            "repo-b/deploy/prod/store.yaml": SECRET_STORE_YAML.format(namespace="prod"),
            "repo-b/deploy/prod/es.yaml": EXTERNAL_SECRET_YAML.format(
                secret_name="b-secret", namespace="prod", remote_key="shared/openai"
            ),
            "repo-b/deploy/prod/deploy.yaml": DEPLOYMENT_YAML.format(
                name="b", namespace="prod", secret_name="b-secret"
            ),
        },
    )
    scoped_doc = scan(str(scoped))
    repo_a_line = next(
        item["line"]
        for item in findings(scoped_doc, repository="repo-a")["in_use"]
        if item["node"] == "aws-sm:shared/openai"
    )
    repo_b_line = next(
        item["line"]
        for item in findings(scoped_doc, repository="repo-b")["in_use"]
        if item["node"] == "aws-sm:shared/openai"
    )
    assert "one of several bindings" in repo_a_line
    assert "one of several bindings" not in repo_b_line


def test_multi_bound_actions_secret_sent_to_provider_stays_secret(tmp_path):
    """Preserved multi-bound links keep an Actions secret sent to a provider out of config_in_secrets."""
    write_tree(
        tmp_path,
        {
            "src/app.py": (
                "import os\nfrom openai import OpenAI\n"
                'client = OpenAI(api_key=os.environ["OPENAI_HOST_CONFIG"])\n'
            ),
            ".github/workflows/ci.yml": (
                "name: ci\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - env:\n"
                "          OPENAI_HOST_CONFIG: ${{ secrets.OPENAI_HOST_CONFIG }}\n"
                "        run: pytest\n"
            ),
            "deploy/job.json": '{\n  "OPENAI_HOST_CONFIG": "{{secrets/ml-scope/openai}}"\n}\n',
        },
    )
    document = scan(str(tmp_path))
    assert findings(document)["config_in_secrets"] == []
