"""Live LocalStack integration test: AWS Secrets Manager/SSM API shapes & endpoint safety boundary."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

LOCALSTACK_ENDPOINT = os.environ.get("LOCALSTACK_ENDPOINT", "")


def _require_localstack() -> None:
    if not LOCALSTACK_ENDPOINT:
        pytest.skip("LOCALSTACK_ENDPOINT is required for live LocalStack integration tests")
    if shutil.which("aws") is None:
        pytest.skip("aws CLI binary is not installed on PATH")


def _aws_env() -> dict[str, str]:
    return {
        **os.environ,
        "AWS_ACCESS_KEY_ID": os.environ.get("AWS_ACCESS_KEY_ID", "test"),
        "AWS_SECRET_ACCESS_KEY": os.environ.get("AWS_SECRET_ACCESS_KEY", "test"),
        "AWS_DEFAULT_REGION": os.environ.get("AWS_DEFAULT_REGION", "us-east-1"),
        "AWS_PAGER": "",
    }


def _aws(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["aws", "--endpoint-url", LOCALSTACK_ENDPOINT, *args],
        env=_aws_env(),
        check=True,
        capture_output=True,
        text=True,
    )


@pytest.mark.integration
def test_localstack_live_aws_shapes_and_endpoint_override_refusal(tmp_path: Path) -> None:
    _require_localstack()
    suffix = uuid.uuid4().hex[:8]
    sm_name = f"keylineage/it/{suffix}"
    ssm_name = f"/keylineage/it/{suffix}"

    try:
        _aws(
            "secretsmanager",
            "create-secret",
            "--name",
            sm_name,
            "--secret-string",
            '{"api_key":"localstack-dummy-value"}',
        )
        _aws(
            "ssm",
            "put-parameter",
            "--name",
            ssm_name,
            "--type",
            "SecureString",
            "--value",
            "localstack-ssm-dummy",
        )

        # Verify live LocalStack list-secrets & describe-parameters response shapes
        sm_list = json.loads(_aws("secretsmanager", "list-secrets", "--output", "json").stdout)
        sm_names = {entry["Name"] for entry in sm_list.get("SecretList", [])}
        assert sm_name in sm_names

        ssm_list = json.loads(_aws("ssm", "describe-parameters", "--output", "json").stdout)
        ssm_entries = {entry["Name"]: entry for entry in ssm_list.get("Parameters", [])}
        assert ssm_name in ssm_entries
        assert ssm_entries[ssm_name]["Type"] == "SecureString"

        # Security boundary: `keylineage probe aws-secrets` MUST refuse AWS_ENDPOINT_URL overrides
        probe_out = tmp_path / "aws-probe.json"
        override_env = {**_aws_env(), "AWS_ENDPOINT_URL": LOCALSTACK_ENDPOINT}
        refused = subprocess.run(
            [
                sys.executable,
                "-m",
                "keylineage",
                "probe",
                "aws-secrets",
                "--region",
                "us-east-1",
                "--out",
                str(probe_out),
            ],
            env=override_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert refused.returncode != 0
        assert "AWS_ENDPOINT_URL" in (refused.stderr + refused.stdout)
        assert not probe_out.exists()
    finally:
        subprocess.run(
            [
                "aws",
                "--endpoint-url",
                LOCALSTACK_ENDPOINT,
                "secretsmanager",
                "delete-secret",
                "--secret-id",
                sm_name,
                "--force-delete-without-recovery",
            ],
            env=_aws_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        subprocess.run(
            [
                "aws",
                "--endpoint-url",
                LOCALSTACK_ENDPOINT,
                "ssm",
                "delete-parameter",
                "--name",
                ssm_name,
            ],
            env=_aws_env(),
            capture_output=True,
            text=True,
            check=False,
        )
