"""Live HashiCorp Vault KV v2 integration test (`probe vault-kv`, `audit`, `copies verify`)."""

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

VAULT_ADDR = os.environ.get("VAULT_ADDR", "")
VAULT_TOKEN = os.environ.get("VAULT_TOKEN", "")


def _require_vault() -> None:
    if not VAULT_ADDR or not VAULT_TOKEN:
        pytest.skip("VAULT_ADDR and VAULT_TOKEN are required for live Vault integration tests")
    if shutil.which("vault") is None:
        pytest.skip("vault CLI binary is not installed on PATH")


def _vault(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["vault", *args],
        check=True,
        capture_output=True,
        text=True,
    )


@pytest.mark.integration
def test_vault_live_probe_audit_and_copies_verify(tmp_path: Path) -> None:
    _require_vault()
    prefix = f"kl-it-{uuid.uuid4().hex[:8]}"
    live_path = f"{prefix}/db"
    copy_path = f"{prefix}/db-copy"
    stale_path = f"{prefix}/stale"
    secret_value = f"live-integration-secret-{uuid.uuid4().hex}"
    other_value = f"different-integration-secret-{uuid.uuid4().hex}"

    try:
        _vault("kv", "put", f"secret/{live_path}", f"password={secret_value}")
        _vault("kv", "put", f"secret/{copy_path}", f"password={secret_value}")
        _vault("kv", "put", f"secret/{stale_path}", f"password={other_value}")
        _vault(
            "kv",
            "metadata",
            "put",
            "-custom-metadata=keylineage-credential=it-db",
            f"secret/{live_path}",
        )

        # 1. Live `keylineage probe vault-kv` (metadata-only; zero secret values)
        probe_out = tmp_path / "vault-probe.json"
        probe_run = subprocess.run(
            [
                sys.executable,
                "-m",
                "keylineage",
                "probe",
                "vault-kv",
                "--server",
                "vault-it",
                "--mount",
                "secret",
                "--metadata",
                "--pause",
                "0",
                "--out",
                str(probe_out),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert probe_run.returncode == 0, probe_run.stderr
        raw_probe = probe_out.read_text(encoding="utf-8")
        # Security invariant: secret values must NEVER appear in probe output
        assert secret_value not in raw_probe
        assert other_value not in raw_probe
        probe_doc = json.loads(raw_probe)
        assert probe_doc["complete"] is True

        # 2. Scan + audit a repo referencing only `live_path`, confirming `stale_path` is dead
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "deploy.yaml").write_text(
            "apiVersion: apps/v1\n"
            "kind: Deployment\n"
            "metadata:\n"
            "  name: api\n"
            "spec:\n"
            "  template:\n"
            "    metadata:\n"
            "      annotations:\n"
            f'        vault.hashicorp.com/agent-inject-secret-db: "secret/data/{live_path}"\n'
            "    spec:\n"
            "      containers:\n"
            "        - name: api\n"
            "          image: example/api:1\n",
            encoding="utf-8",
        )
        audit_out = tmp_path / "audit.json"
        audit_run = subprocess.run(
            [
                sys.executable,
                "-m",
                "keylineage",
                "audit",
                str(repo),
                "--probe",
                str(probe_out),
                "--format",
                "json",
                "--out",
                str(audit_out),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert audit_run.returncode == 0, audit_run.stderr
        assert schemas.validate_file("audit", str(audit_out)) == []
        audit_doc = json.loads(audit_out.read_text(encoding="utf-8"))
        assert secret_value not in audit_out.read_text(encoding="utf-8")
        dead_nodes = {f["node"] for f in audit_doc["findings"] if f["group"] == "dead"}
        assert any(stale_path in node for node in dead_nodes)

        # 3. Live `copies verify --read-values`: matching copies agree, mismatched copy disagrees
        copies_ok = tmp_path / "copies-ok.toml"
        copies_ok.write_text(
            'keylineage = "copies"\n'
            "version = 1\n\n"
            "[[credentials]]\n"
            'label = "it-db"\n'
            f'entries = ["vault:secret/data/{live_path}#password", "vault:secret/data/{copy_path}#password"]\n',
            encoding="utf-8",
        )
        verify_ok = subprocess.run(
            [
                sys.executable,
                "-m",
                "keylineage",
                "copies",
                "verify",
                "--copies",
                str(copies_ok),
                "--read-values",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert verify_ok.returncode == 0, verify_ok.stdout + verify_ok.stderr
        assert secret_value not in verify_ok.stdout + verify_ok.stderr

        copies_diff = tmp_path / "copies-diff.toml"
        copies_diff.write_text(
            'keylineage = "copies"\n'
            "version = 1\n\n"
            "[[credentials]]\n"
            'label = "it-db-mismatch"\n'
            f'entries = ["vault:secret/data/{live_path}#password", "vault:secret/data/{stale_path}#password"]\n',
            encoding="utf-8",
        )
        verify_diff = subprocess.run(
            [
                sys.executable,
                "-m",
                "keylineage",
                "copies",
                "verify",
                "--copies",
                str(copies_diff),
                "--read-values",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert verify_diff.returncode != 0
        assert secret_value not in verify_diff.stdout + verify_diff.stderr
        assert other_value not in verify_diff.stdout + verify_diff.stderr
    finally:
        for path in (live_path, copy_path, stale_path):
            subprocess.run(
                ["vault", "kv", "metadata", "delete", f"secret/{path}"],
                capture_output=True,
                text=True,
                check=False,
            )
