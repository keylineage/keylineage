"""Live Kubernetes (`kind`) integration test for `rotate plan/check/apply kubernetes-sync`."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from keylineage import schemas

KIND_CONTEXT = os.environ.get("KIND_CONTEXT", "")


def _require_kind() -> None:
    if not KIND_CONTEXT:
        pytest.skip("KIND_CONTEXT is required for live Kubernetes kind integration tests")
    if shutil.which("kubectl") is None:
        pytest.skip("kubectl binary is not installed on PATH")


def _kubectl(*args: str, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["kubectl", f"--context={KIND_CONTEXT}", *args],
        input=stdin_text,
        check=True,
        capture_output=True,
        text=True,
    )


@pytest.mark.integration
def test_kind_live_kubernetes_sync_plan_check_and_apply(tmp_path: Path) -> None:
    _require_kind()
    ns = f"kl-it-{uuid.uuid4().hex[:8]}"
    manifest = f"""apiVersion: v1
kind: Namespace
metadata:
  name: {ns}
---
apiVersion: v1
kind: Secret
metadata:
  name: demo-secret
  namespace: {ns}
type: Opaque
stringData:
  API_KEY: kind-integration-dummy
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: {ns}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: demo
  template:
    metadata:
      labels:
        app: demo
    spec:
      containers:
        - name: pause
          image: registry.k8s.io/pause:3.9
          envFrom:
            - secretRef:
                name: demo-secret
"""
    try:
        _kubectl("apply", "-f", "-", stdin_text=manifest)
        _kubectl("-n", ns, "rollout", "status", "deployment/demo", "--timeout=120s")

        # 1. Generate `kubernetes-sync` rotation plan and validate against bundled JSON Schema
        plan_out = tmp_path / "k8s-sync.plan.json"
        plan_run = subprocess.run(
            [
                sys.executable,
                "-m",
                "keylineage",
                "rotate",
                "plan",
                "kubernetes-sync",
                "--context",
                KIND_CONTEXT,
                "--namespace",
                ns,
                "--workload",
                "deployment/demo",
                "--rollout-timeout",
                "120",
                "--out",
                str(plan_out),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert plan_run.returncode == 0, plan_run.stdout + plan_run.stderr
        assert schemas.validate_file("rotation-plan", str(plan_out)) == []
        plan_doc = json.loads(plan_out.read_text(encoding="utf-8"))
        plan_hash = plan_doc["hash"]

        # 2. Execute read-only `rotate check` against live kind cluster
        check_run = subprocess.run(
            [sys.executable, "-m", "keylineage", "rotate", "check", str(plan_out)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert check_run.returncode == 0, check_run.stdout + check_run.stderr

        # 3. Execute approved `rotate apply` to perform a live rollout restart & wait
        apply_run = subprocess.run(
            [
                sys.executable,
                "-m",
                "keylineage",
                "rotate",
                "apply",
                str(plan_out),
                "--approve",
                plan_hash,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert apply_run.returncode == 0, apply_run.stdout + apply_run.stderr
    finally:
        subprocess.run(
            [
                "kubectl",
                f"--context={KIND_CONTEXT}",
                "delete",
                "namespace",
                ns,
                "--ignore-not-found",
                "--wait=false",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
