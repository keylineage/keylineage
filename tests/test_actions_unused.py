"""Unused GitHub Actions `env:` secret bindings (`workflow-env-unused`) and `clean bindings` YAML patching."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import write_tree

from keylineage.audit import audit
from keylineage.clean import PlanError, plan
from keylineage.scan import scan
from keylineage.unbind import bindings, patch


def _unused_envs(document: dict) -> list[dict]:
    return [g for g in document["gaps"] if g["kind"] == "workflow-env-unused"]


def test_workflow_job_and_step_unused_env_bindings_are_flagged_when_unreferenced(tmp_path: Path):
    workflow = """name: ci
on: push
env:
  UNUSED_WF_KEY: ${{ secrets.UNUSED_WF_KEY }}
  USED_WF_KEY: ${{ secrets.USED_WF_KEY }}
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      UNUSED_JOB_TOKEN: ${{ secrets.UNUSED_JOB_TOKEN }}
      USED_JOB_TOKEN: ${{ secrets.USED_JOB_TOKEN }}
    steps:
      - name: check
        if: env.USED_JOB_TOKEN != ''
        env:
          UNUSED_STEP_SECRET: ${{ secrets.UNUSED_STEP_SECRET }}
          USED_STEP_SECRET: ${{ secrets.USED_STEP_SECRET }}
        run: |
          X=1
          if true; then echo "${USED_WF_KEY}"; fi
          echo "$USED_STEP_SECRET"
"""
    document = scan(write_tree(tmp_path, {".github/workflows/ci.yml": workflow}))
    flagged = {(g["name"], g["node"]) for g in _unused_envs(document)}
    assert flagged == {
        ("UNUSED_WF_KEY", "gh-secret:.:UNUSED_WF_KEY"),
        ("UNUSED_JOB_TOKEN", "gh-secret:.:UNUSED_JOB_TOKEN"),
        ("UNUSED_STEP_SECRET", "gh-secret:.:UNUSED_STEP_SECRET"),
    }
    text = audit(document)
    assert "Set in a workflow's env, and referenced by no step or code read" in text
    assert "UNUSED_WF_KEY" in text


def test_workflow_env_fails_closed_on_uses_steps_third_party_actions_external_clis_dynamic_env_and_unknown_shell(
    tmp_path: Path,
):
    workflow = """name: release
on: push
env:
  THIRD_PARTY_SECRET: ${{ secrets.THIRD_PARTY_SECRET }}
jobs:
  uses_step:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        env:
          CHECKOUT_TOKEN: ${{ secrets.CHECKOUT_TOKEN }}
      - uses: some-org/custom-action@v1
  external_cli:
    runs-on: ubuntu-latest
    env:
      GH_TOKEN: ${{ secrets.RELEASE_TOKEN }}
    steps:
      - run: gh release create v1.0.0
  dynamic_env:
    runs-on: ubuntu-latest
    env:
      DYN_KEY: ${{ secrets.DYN_KEY }}
    steps:
      - run: echo "${!PREFIX}"
  printenv_job:
    runs-on: ubuntu-latest
    env:
      DUMP_KEY: ${{ secrets.DUMP_KEY }}
    steps:
      - run: printenv
  powershell_job:
    runs-on: ubuntu-latest
    env:
      PS_KEY: ${{ secrets.PS_KEY }}
    steps:
      - shell: pwsh
        run: echo "hi"
  code_reads_it:
    runs-on: ubuntu-latest
    env:
      APP_API_KEY: ${{ secrets.APP_API_KEY }}
    steps:
      - run: echo "ok"
"""
    files = {
        ".github/workflows/release.yml": workflow,
        "app.py": 'import os\ndef f():\n    return os.environ["APP_API_KEY"]\n',
    }
    document = scan(write_tree(tmp_path, files))
    assert _unused_envs(document) == []


def test_workflow_env_fails_closed_on_third_party_action_in_isolated_workflow(tmp_path: Path):
    workflow = """name: deploy
on: push
env:
  WF_DEPLOY_KEY: ${{ secrets.WF_DEPLOY_KEY }}
jobs:
  deploy:
    runs-on: ubuntu-latest
    env:
      JOB_DEPLOY_TOKEN: ${{ secrets.JOB_DEPLOY_TOKEN }}
    steps:
      - uses: some-org/custom-deploy-action@v2
"""
    document = scan(write_tree(tmp_path, {".github/workflows/deploy.yml": workflow}))
    assert _unused_envs(document) == []


def test_workflow_container_env_is_not_flagged_as_unused(tmp_path: Path):
    workflow = """name: build
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    container:
      image: ghcr.io/acme/runner:latest
      env:
        CONTAINER_API_KEY: ${{ secrets.CONTAINER_API_KEY }}
    steps:
      - run: echo "ok"
"""
    document = scan(write_tree(tmp_path, {".github/workflows/build.yml": workflow}))
    assert _unused_envs(document) == []


def test_workflow_env_unused_is_patched_by_unbind_and_drops_sole_env_key(tmp_path: Path):
    workflow = """name: ci
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    env:
      DEAD_TOKEN: ${{ secrets.DEAD_TOKEN }}
      LIVE_TOKEN: ${{ secrets.LIVE_TOKEN }}
    steps:
      - name: solo
        env:
          SOLO_DEAD_KEY: ${{ secrets.SOLO_DEAD_KEY }}
        run: echo "$LIVE_TOKEN"
"""
    root = write_tree(tmp_path, {".github/workflows/ci.yml": workflow})
    document = scan(root)
    found = bindings(document)
    assert [(f, n, k) for f, n, _, k, _ in found] == [
        (".github/workflows/ci.yml", "DEAD_TOKEN", "sets"),
        (".github/workflows/ci.yml", "SOLO_DEAD_KEY", "sets"),
    ]
    diff, skipped = patch(root, document)
    assert skipped == []
    assert "-      DEAD_TOKEN: ${{ secrets.DEAD_TOKEN }}" in diff
    assert "-        env:" in diff
    assert "-          SOLO_DEAD_KEY: ${{ secrets.SOLO_DEAD_KEY }}" in diff
    assert "LIVE_TOKEN" not in diff or "-      LIVE_TOKEN" not in diff


def test_clean_plan_refuses_store_delete_while_workflow_env_unused_exists(tmp_path: Path):
    workflow = """name: ci
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    env:
      DEAD_TOKEN: ${{ secrets.DEAD_TOKEN }}
    steps:
      - run: echo "hello"
"""
    document = scan(write_tree(tmp_path, {".github/workflows/ci.yml": workflow}))
    with pytest.raises(
        PlanError, match="still referenced by dead code or an unused workflow binding"
    ):
        plan(document, ["gh-secret:.:DEAD_TOKEN"])
