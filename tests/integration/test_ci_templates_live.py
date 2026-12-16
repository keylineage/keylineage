"""Live end-to-end integration tests for `pr-check`, GitHub Action, and GitLab CI templates."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from keylineage import schemas

ROOT = Path(__file__).resolve().parent.parent.parent


def _git(cwd: Path, *args: str) -> str:
    run = subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return run.stdout.strip()


@pytest.mark.integration
def test_pr_check_end_to_end_markdown_json_sarif_and_ignore(tmp_path: Path) -> None:
    """Exercise `keylineage pr-check` end-to-end against a real git branch history."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "ci@keylineage.dev")
    _git(repo, "config", "user.name", "keylineage-ci")

    # Clean base commit
    (repo / "app.py").write_text("def health() -> str:\n    return 'ok'\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")

    # PR commit introducing an unbound secret read (`no-binding-read`)
    (repo / "app.py").write_text(
        "import os\n\ndef fetch() -> str:\n    return os.environ['STRIPE_API_KEY']\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "add unbound secret read")

    md_out = tmp_path / "comment.md"
    json_out = tmp_path / "pr-check.json"
    sarif_out = tmp_path / "pr-check.sarif"

    md_run = subprocess.run(
        [
            sys.executable,
            "-m",
            "keylineage",
            "pr-check",
            "--base",
            base_sha,
            "--kind",
            "no-binding-read",
            "--out",
            str(md_out),
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert md_run.returncode == 1
    md_text = md_out.read_text(encoding="utf-8")
    assert md_text.startswith("<!-- keylineage pr-check -->")
    assert "STRIPE_API_KEY" in md_text

    json_run = subprocess.run(
        [
            sys.executable,
            "-m",
            "keylineage",
            "pr-check",
            "--base",
            base_sha,
            "--kind",
            "no-binding-read",
            "--format",
            "json",
            "--out",
            str(json_out),
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert json_run.returncode == 1
    assert schemas.validate_file("pr-check", str(json_out)) == []
    parsed_pr = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed_pr["count"] >= 1

    sarif_run = subprocess.run(
        [
            sys.executable,
            "-m",
            "keylineage",
            "pr-check",
            "--base",
            base_sha,
            "--kind",
            "no-binding-read",
            "--format",
            "sarif",
            "--out",
            str(sarif_out),
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert sarif_run.returncode == 1
    sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_doc["version"] == "2.1.0"
    assert sarif_doc["runs"][0]["results"]

    # Add a valid `.keylineage-ignore.toml` suppressing the finding -> exit 0
    ignore_path = repo / ".keylineage-ignore.toml"
    ignore_path.write_text(
        'keylineage = "ignore"\n'
        "version = 1\n\n"
        "[[suppress]]\n"
        'kind = "no-binding-read"\n'
        'node = "env:.:STRIPE_API_KEY"\n'
        'reason = "Injected externally during integration test"\n',
        encoding="utf-8",
    )
    assert schemas.validate_file("ignore", str(ignore_path)) == []
    _git(repo, "add", ".keylineage-ignore.toml")
    _git(repo, "commit", "-q", "-m", "suppress expected test finding")

    suppressed_run = subprocess.run(
        [
            sys.executable,
            "-m",
            "keylineage",
            "pr-check",
            "--base",
            base_sha,
            "--kind",
            "no-binding-read",
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert suppressed_run.returncode == 0


@pytest.mark.integration
def test_ci_action_and_gitlab_templates_structure() -> None:
    """Validate GitHub Action and GitLab CI template definitions parse cleanly."""
    gh_action = yaml.safe_load((ROOT / "ci" / "github" / "action.yml").read_text(encoding="utf-8"))
    assert gh_action["runs"]["using"] == "composite"
    assert {"findings", "sarif-file"} <= set(gh_action["outputs"])

    gl_template = yaml.safe_load(
        (ROOT / "ci" / "gitlab" / "keylineage.gitlab-ci.yml").read_text(encoding="utf-8")
    )
    assert "keylineage-pr-check" in gl_template
    assert gl_template["keylineage-pr-check"]["artifacts"]["paths"] == ["keylineage-comment.md"]
