"""Packaging, PyPI metadata, docs, and CI/release workflow contract tests."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import yaml

from keylineage import __version__
from keylineage.cli import main
from keylineage.scan import scan

ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_has_complete_pypi_metadata_and_single_source_version():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]
    assert project["name"] == "keylineage"
    assert "version" in project.get("dynamic", [])
    assert "version" not in project
    assert data["tool"]["hatch"]["version"]["path"] == "src/keylineage/__init__.py"
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[a-zA-Z0-9._-]*)?", __version__)
    assert project["readme"] == "README.md"
    assert project["requires-python"] == ">=3.11"
    assert project["authors"] and project["keywords"]
    assert {"Homepage", "Repository", "Documentation", "Changelog", "Issues"} <= set(
        project["urls"]
    )
    assert not any(c.startswith("Private ::") for c in project["classifiers"])
    assert "Typing :: Typed" in project["classifiers"]
    assert project["scripts"]["keylineage"] == "keylineage.cli:main"

    sdist = data["tool"]["hatch"]["build"]["targets"]["sdist"]
    only = set(sdist["only-include"])
    assert {"src/keylineage", "README.md", "LICENSE", "CHANGELOG.md", "pyproject.toml"} <= only
    assert not any(bad in only for bad in (".worktrees", ".coverage", "keylineage-work"))
    # The tests in the sdist read these files, so the sdist must carry them.
    assert {
        ".github/workflows",
        ".pre-commit-config.yaml",
        "ci",
        "scripts/gen_cli_docs.py",
        "uv.lock",
    } <= only


def test_required_package_and_repository_files_exist_and_readme_is_pypi_friendly():
    for rel in (
        "src/keylineage/py.typed",
        "README.md",
        "CHANGELOG.md",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "LICENSE",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
    ):
        assert (ROOT / rel).is_file(), f"missing {rel}"

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    # PyPI landing README stays concise
    assert len(readme) < 20_000
    # No bare relative markdown links that break when rendered on PyPI
    assert re.findall(r"\]\((?!https?://|#)[^)]+\)", readme) == []


def test_cli_version_matches_package_version(capsys):
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert capsys.readouterr().out.strip() == f"keylineage {__version__}"


def test_ci_and_release_workflows_are_valid_yaml_use_oidc_and_scan_cleanly(tmp_path: Path):
    workflows_dir = ROOT / ".github" / "workflows"
    ci_data = yaml.safe_load((workflows_dir / "ci.yml").read_text(encoding="utf-8"))
    rel_data = yaml.safe_load((workflows_dir / "release.yml").read_text(encoding="utf-8"))

    assert ci_data["permissions"] == {"contents": "read"}
    assert rel_data["permissions"] == {"contents": "read"}
    assert rel_data["jobs"]["publish-pypi"]["permissions"] == {"id-token": "write"}
    assert rel_data["jobs"]["publish-testpypi"]["permissions"] == {"id-token": "write"}

    # Scanning our own workflows produces zero gaps and zero unresolved references (zero long-lived secrets!)
    mirror = tmp_path / ".github" / "workflows"
    mirror.mkdir(parents=True)
    for wf in ("ci.yml", "release.yml"):
        (mirror / wf).write_text((workflows_dir / wf).read_text(encoding="utf-8"), encoding="utf-8")
    doc = scan(str(tmp_path))
    assert doc["gaps"] == []
    assert doc["unresolved"] == []
