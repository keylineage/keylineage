"""Tests for `keylineage init` workspace/render auto-discovery and baseline onboarding."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from keylineage import ignore, init_workspace, rendered, workspace
from keylineage.cli import main
from keylineage.model import MARKER_KEY

SAMPLE = Path(__file__).parent.parent / "examples" / "sample"
SAMPLE_PROBE = Path(__file__).parent.parent / "examples" / "sample.vault-probe.json"


def _write(base: Path, rel: str, text: str) -> Path:
    path = base / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_parse_git_remote_and_origin_config(tmp_path: Path):
    assert init_workspace._parse_git_remote("git@github.com:acme/api.git") == "github.com/acme/api"
    assert (
        init_workspace._parse_git_remote("https://github.com/acme/api.git") == "github.com/acme/api"
    )
    assert (
        init_workspace._parse_git_remote("ssh://git@gitlab.example.com:22/team/svc")
        == "gitlab.example.com/team/svc"
    )
    assert init_workspace._parse_git_remote("not-a-url") == ""
    assert init_workspace._parse_git_remote("https://localhost/acme/api") == ""

    # Missing config -> ""
    assert init_workspace._origin_url_from_git_config(str(tmp_path)) == ""

    # Oversized config -> ""
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_bytes(b"a" * (init_workspace._GIT_CONFIG_MAX + 1))
    assert init_workspace._origin_url_from_git_config(str(tmp_path)) == ""

    # Config with comments, other sections, and origin without url
    (git_dir / "config").write_text(
        '# comment\n[core]\n  bare = false\n[remote "upstream"]\n  url = https://github.com/x/y.git\n'
        '[remote "origin"]\n  fetch = +refs/heads/*:refs/remotes/origin/*\n  url = git@github.com:acme/web.git\n',
        encoding="utf-8",
    )
    assert (
        init_workspace._origin_url_from_git_config(str(tmp_path)) == "git@github.com:acme/web.git"
    )

    # Config without url in origin section -> ""
    (git_dir / "config").write_text(
        '[remote "origin"]\n  fetch = +refs/heads/*:refs/remotes/origin/*\n',
        encoding="utf-8",
    )
    assert init_workspace._origin_url_from_git_config(str(tmp_path)) == ""

    # Symlinked .git/config is never followed
    target_cfg = tmp_path / "external_git_config"
    target_cfg.write_text(
        '[remote "origin"]\n  url = git@github.com:acme/evil.git\n', encoding="utf-8"
    )
    (git_dir / "config").unlink()
    (git_dir / "config").symlink_to(target_cfg)
    assert init_workspace._origin_url_from_git_config(str(tmp_path)) == ""


def test_discover_full_multi_repo_workspace_renders_tfvars_overlays_and_artifacts(tmp_path: Path):
    tree = tmp_path / "estate"
    # 1. Two nested git repos (one canonical path, one short dir with origin url)
    _write(
        tree,
        "api/.git/config",
        '[remote "origin"]\n  url = https://github.com/acme/api.git\n',
    )
    _write(
        tree,
        "api/.github/workflows/build.yml",
        "name: build\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: docker/build-push-action@v6\n        with:\n          tags: ghcr.io/acme/api:1.0\n",
    )
    _write(
        tree,
        "api/openapi.yaml",
        "openapi: 3.0.0\nservers:\n  - url: https://api.acme.com/v1\n",
    )
    _write(tree, "api/app.py", "import os\nos.environ['OPENAI_API_KEY']\n")

    # Canonical address repo should not duplicate into `address = [...]`; local repo without config has no address
    _write(tree, "local-no-remote/.git/HEAD", "ref: refs/heads/main\n")
    _write(tree, "github.com/acme/deploy/.git/HEAD", "ref: refs/heads/main\n")
    _write(
        tree,
        "github.com/acme/deploy/k8s/deploy.yaml",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n"
        "    spec:\n      containers:\n        - name: api\n          image: ghcr.io/acme/api:1.0\n",
    )

    # 2. Helm charts: one already rendered, one unrendered, one top-level ignored, one unreadable Chart.yaml
    _write(tree, "Chart.yaml", "apiVersion: v2\nname: root-ignored\n")
    _write(tree, "charts/api/Chart.yaml", "apiVersion: v2\nname: acme-api\n")
    _write(tree, "charts/api/templates/deploy.yaml", "kind: Deployment\n")
    _write(
        tree,
        "renders/api.yaml",
        "---\n# Source: acme-api/templates/deploy.yaml\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n",
    )
    _write(tree, "charts/worker/Chart.yaml", "apiVersion: v2\nname: acme-worker\n")
    _write(tree, "charts/worker/templates/job.yaml", "kind: Job\n")
    _write(tree, "charts/badname/Chart.yaml", "apiVersion: v2\nname: INVALID NAME!\n")
    _write(
        tree,
        "renders/other.yaml",
        "---\n# Source: unknown-chart/templates/cm.yaml\napiVersion: v1\nkind: ConfigMap\n",
    )
    # Unreadable / non-UTF-8 Chart.yaml and non-UTF-8 yaml skipped cleanly
    bad_chart = tree / "charts/bad/Chart.yaml"
    bad_chart.parent.mkdir(parents=True)
    bad_chart.write_bytes(b"\xff\xfe")
    bad_yaml = tree / "renders/bad.yaml"
    bad_yaml.write_bytes(b"\xff\xfe")

    # 3. Terraform root modules: one single tfvars, one with multiple tfvars, auto-tfvars skipped, orphan tfvars skipped
    _write(tree, "infra/single/main.tf", 'variable "a" {}\n')
    _write(tree, "infra/single/terraform.tfvars", 'a = "auto"\n')
    _write(tree, "infra/single/vars/prod.tfvars", 'a = "prod"\n')
    _write(tree, "infra/multi/main.tf", 'variable "b" {}\n')
    _write(tree, "infra/multi/dev.tfvars", 'b = "dev"\n')
    _write(tree, "infra/multi/prod.tfvars", 'b = "prod"\n')
    _write(tree, "orphan/only.tfvars", 'x = "1"\n')

    # 4. Kustomize overlays: unique prod + duplicate staging skipped + base ignored
    _write(tree, "k8s/base/kustomization.yaml", "resources: []\n")
    _write(tree, "k8s/overlays/prod/kustomization.yaml", "resources: []\n")
    _write(tree, "svc1/overlays/staging/kustomization.yaml", "resources: []\n")
    _write(tree, "svc2/overlays/staging/kustomization.yaml", "resources: []\n")

    # 5. Existing keylineage probe, copies, same_key, ignore + decoy broken/non-probe json/toml files
    _write(tree, "probes/vault.json", SAMPLE_PROBE.read_text(encoding="utf-8"))
    _write(tree, "probes/bad.json", f'{{"{MARKER_KEY}": ')
    _write(tree, "probes/graph.json", f'{{"{MARKER_KEY}": "graph"}}\n')
    _write(tree, "probes/other.json", '{"hello": "world"}\n')
    _write(
        tree,
        "statements/copies.toml",
        '[copies]\nnist = ["vault:[secret]ml/nist", "aws-ssm:/prod/nist/api-key"]\n',
    )
    _write(
        tree,
        "statements/same-key.toml",
        '[same]\n"vault:[secret]ml/nist" = ["env:api:OPENAI_API_KEY"]\n',
    )
    _write(tree, ignore.DEFAULT_NAME, 'keylineage = "ignore"\nversion = 1\n')
    _write(tree, "broken.toml", "not = [toml\n")
    bad_toml = tree / "bin.toml"
    bad_toml.write_bytes(b"\xff\xfe")

    found = init_workspace.discover(str(tree), exclude=["vendor/**"])
    assert found.root_rel == "."
    assert ("api", "github.com/acme/api") in found.addresses
    assert all(d != "github.com/acme/deploy" for d, _ in found.addresses)
    assert ("charts/api", "renders/api.yaml") in found.rendered
    assert ("charts/worker", "acme-worker") in found.unrendered_charts
    assert ("infra/single", "infra/single/vars/prod.tfvars") in found.var_files
    assert found.multi_var_files == (
        ("infra/multi", ("infra/multi/dev.tfvars", "infra/multi/prod.tfvars")),
    )
    assert found.kustomize_overlays == (("prod", "k8s/overlays/prod/**"),)
    assert found.probes == ("probes/vault.json",)
    assert found.copies == "statements/copies.toml"
    assert found.same_key == "statements/same-key.toml"
    assert found.ignore == ignore.DEFAULT_NAME
    assert any(stmt == "github.com/acme/deploy/k8s=api" for stmt, _ in found.deploys)
    assert any(stmt == "api.acme.com/v1=api" for stmt, _ in found.serves)

    # Render TOML and verify workspace.load accepts it!
    toml_text = init_workspace.render_toml(found)
    ws_file = tree / "keylineage.toml"
    ws_file.write_text(toml_text, encoding="utf-8")
    loaded = workspace.load(str(ws_file))
    assert loaded.ignore.endswith(ignore.DEFAULT_NAME)
    assert loaded.copies.endswith("statements/copies.toml")
    assert loaded.same_key.endswith("statements/same-key.toml")
    assert len(loaded.rendered) == 1
    assert len(loaded.var_file) == 1
    assert "# [environments.prod]" in toml_text
    assert "# Unrendered Helm charts" in toml_text
    assert "# Multiple Terraform .tfvars files found" in toml_text

    # Summary mentions every discovered category
    summary_text = init_workspace.render_summary(
        found,
        workspace_path=str(ws_file),
        baseline_path=str(tree / ignore.DEFAULT_NAME),
        baseline_count=2,
    )
    assert "Helm renders wired: 1" in summary_text
    assert "unrendered Helm charts: 1" in summary_text
    assert "Terraform var files wired: 1" in summary_text
    assert "Terraform modules with multiple .tfvars: 1" in summary_text
    assert "Kustomize overlays noted: 1" in summary_text
    assert "existing probes wired: 1" in summary_text
    assert "baseline: wrote" in summary_text

    # Non-directory root refused
    with pytest.raises(ValueError, match="is not a directory"):
        init_workspace.discover(str(tmp_path / "does-not-exist"))


def test_discover_duplicate_chart_names_and_render_helm_paths(tmp_path: Path):
    tree = tmp_path / "charts-repo"
    # Two charts sharing the same Chart.yaml name cannot be unambiguously matched to pre-existing renders
    _write(tree, "a/chart/Chart.yaml", "apiVersion: v2\nname: shared\n")
    _write(tree, "b/chart/Chart.yaml", "apiVersion: v2\nname: shared\n")
    _write(tree, "c/chart/Chart.yaml", "apiVersion: v2\nname: failing\n")
    _write(tree, "d/chart/Chart.yaml", "apiVersion: v2\nname: huge\n")
    _write(tree, "e/chart/Chart.yaml", "apiVersion: v2\nname: badutf8\n")
    _write(tree, "f/chart/Chart.yaml", "apiVersion: v2\nname: nosource\n")

    def fake_helm(argv):
        name = argv[2]
        if name == "shared":
            return (
                0,
                b"---\n# Source: shared/templates/cm.yaml\napiVersion: v1\nkind: ConfigMap\n",
                "",
            )
        if name == "failing":
            return (1, b"", "chart dependency missing")
        if name == "huge":
            return (0, b"x" * (rendered.MAX_BYTES + 1), "")
        if name == "badutf8":
            return (0, b"\xff\xfe", "")
        return (0, b"apiVersion: v1\nkind: ConfigMap\n", "")

    found = init_workspace.discover(
        str(tree),
        include_suggestions=False,
        render_helm=True,
        renders_dir=str(tmp_path / "abs-renders"),
        runner=fake_helm,
    )
    assert len(found.rendered) == 2
    assert len(found.unrendered_charts) == 4
    assert len(found.render_warnings) == 4
    assert any("helm template failed" in w for w in found.render_warnings)
    assert any("exceeds size limit" in w for w in found.render_warnings)
    assert any("not valid UTF-8" in w for w in found.render_warnings)
    assert any("no '# Source:'" in w for w in found.render_warnings)
    assert "warning: helm template failed" in init_workspace.render_summary(found)

    # Tree with ONLY duplicate chart names -> unique_names is empty
    only_dups = tmp_path / "only-dups"
    _write(only_dups, "x/Chart.yaml", "apiVersion: v2\nname: same\n")
    _write(only_dups, "y/Chart.yaml", "apiVersion: v2\nname: same\n")
    _write(only_dups, "r.yaml", "---\n# Source: same/templates/a.yaml\nkind: ConfigMap\n")
    dup_found = init_workspace.discover(str(only_dups), include_suggestions=False)
    assert dup_found.rendered == () and len(dup_found.unrendered_charts) == 2

    # Suggestions containing invisible control characters are filtered safely
    orig_suggest = init_workspace.suggest.suggest
    try:
        init_workspace.suggest.suggest = lambda *_a, **_k: {
            "deploys": [{"statement": "bad\u202e=api", "because": ["test"]}],
            "serves": [{"statement": "api.example.com\u202e=api", "because": ["test"]}],
        }
        filtered = init_workspace.discover(str(only_dups), include_suggestions=True)
        assert filtered.deploys == () and filtered.serves == ()
    finally:
        init_workspace.suggest.suggest = orig_suggest

    # Also test slug deduplication when two chart dirs collapse to the same slug
    dup_tree = tmp_path / "dup-slug"
    _write(dup_tree, "a b/Chart.yaml", "apiVersion: v2\nname: app1\n")
    _write(dup_tree, "a+b/Chart.yaml", "apiVersion: v2\nname: app2\n")
    written, warns = init_workspace._render_helm_charts(
        str(dup_tree),
        str(dup_tree),
        [("a b", "app1"), ("a+b", "app2")],
        ".keylineage/renders",
        lambda argv: (
            0,
            f"---\n# Source: {argv[2]}/templates/cm.yaml\nkind: ConfigMap\n".encode(),
            "",
        ),
    )
    assert not warns
    assert sorted(written.values()) == [
        ".keylineage/renders/a-b-2.yaml",
        ".keylineage/renders/a-b.yaml",
    ]
    assert init_workspace._render_slug("///") == "chart"


def test_recommend_probes_covers_all_store_kinds_and_skips_probed():
    all_nodes = [
        {"id": "1", "kind": "aws-secretsmanager"},
        {"id": "2", "kind": "aws-ssm"},
        {"id": "3", "kind": "azure-keyvault"},
        {"id": "4", "kind": "entra-app"},
        {"id": "5", "kind": "gcp-secretmanager"},
        {"id": "6", "kind": "vault"},
        {"id": "7", "kind": "databricks"},
        {"id": "8", "kind": "github-actions-secret"},
    ]
    unprobed_cmds = init_workspace.recommend_probes({"nodes": all_nodes, "probes": []})
    assert len(unprobed_cmds) == 7  # aws-sm + aws-ssm deduplicated to one aws-secrets command

    probed_all = [
        {"kind": k}
        for k in (
            "aws-secrets",
            "azure-keyvault",
            "azure-entra",
            "gcp-secrets",
            "vault-kv",
            "databricks-secret-scopes",
            "github-actions-secrets",
        )
    ]
    assert init_workspace.recommend_probes({"nodes": all_nodes, "probes": probed_all}) == ()


def test_init_cli_end_to_end_with_baseline_dry_run_and_guards(tmp_path: Path, capsys):
    repo = tmp_path / "app"
    _write(repo, "app.py", "import os\nos.environ['OPENAI_API_KEY']\n")
    _write(repo, "deploy.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n")
    _write(
        repo, "vault.tf", 'data "vault_kv_secret_v2" "db" {\n  mount = "secret"\n  name = "db"\n}\n'
    )

    # Invalid root
    assert main(["init", str(tmp_path / "missing")]) == 1
    assert "is not a directory" in capsys.readouterr().err

    # --out - prints TOML alone; cannot combine with --baseline
    assert main(["init", str(repo), "--out", "-"]) == 0
    raw_toml = capsys.readouterr().out
    assert 'keylineage = "workspace"' in raw_toml
    assert main(["init", str(repo), "--out", "-", "--baseline"]) == 1
    assert "cannot be combined" in capsys.readouterr().err

    # --dry-run writes nothing
    assert main(["init", str(repo), "--dry-run", "--baseline"]) == 0
    dry_out = capsys.readouterr().out
    assert "dry-run (nothing written)" in dry_out
    assert "recommended probes (not run):" in dry_out
    assert not (repo / "keylineage.toml").exists()
    assert not (repo / ignore.DEFAULT_NAME).exists()

    # Real run with --baseline + --baseline-expires + --min-risk
    assert (
        main(
            [
                "init",
                str(repo),
                "--baseline",
                "--baseline-expires",
                "2027-12-31",
                "--min-risk",
                "medium",
            ]
        )
        == 0
    )
    init_out = capsys.readouterr().out
    assert "wrote" in init_out
    assert "baseline: wrote" in init_out
    assert (repo / "keylineage.toml").is_file()
    assert (repo / ignore.DEFAULT_NAME).is_file()

    # Overwrite refused without --force (both workspace and baseline)
    assert main(["init", str(repo)]) == 1
    assert "already exists" in capsys.readouterr().err
    assert (
        main(
            [
                "init",
                str(repo),
                "--out",
                str(tmp_path / "alt.toml"),
                "--baseline",
                "--baseline-out",
                str(repo / ignore.DEFAULT_NAME),
            ]
        )
        == 1
    )
    assert "already exists" in capsys.readouterr().err

    # Overwrite succeeds with --force
    assert main(["init", str(repo), "--force"]) == 0
    capsys.readouterr()

    # Generated workspace runs cleanly through `keylineage audit --by-risk`!
    assert main(["audit", str(repo / "keylineage.toml"), "--by-risk", "--as-of", "2026-12-15"]) == 0
    audit_out = capsys.readouterr().out
    assert "suppressed:" in audit_out

    # Test init on a copy of examples/sample with copies/same_key/probes
    sample_copy = tmp_path / "sample-ws"
    sample_copy.mkdir()
    _write(sample_copy, "app.py", "import os\nos.environ['API_KEY']\n")
    _write(sample_copy, "probes/v.json", SAMPLE_PROBE.read_text(encoding="utf-8"))
    _write(
        sample_copy,
        "copies.toml",
        '[copies]\nk = ["vault:[secret]ml/nist", "aws-ssm:/prod/nist/api-key"]\n',
    )
    _write(sample_copy, "same.toml", '[same]\n"vault:[secret]ml/nist" = ["env:.:API_KEY"]\n')
    _write(sample_copy, "tf/main.tf", 'variable "env" {}\n')
    _write(sample_copy, "tf/prod.tfvars", 'env = "prod"\n')
    _write(sample_copy, "charts/a/Chart.yaml", "apiVersion: v2\nname: a\n")
    _write(sample_copy, "charts/a/templates/cm.yaml", "kind: ConfigMap\n")
    _write(
        sample_copy,
        "rendered-a.yaml",
        "---\n# Source: a/templates/cm.yaml\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n",
    )
    assert main(["init", str(sample_copy)]) == 0
    capsys.readouterr()
    assert main(["audit", str(sample_copy / "keylineage.toml"), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)[MARKER_KEY] == "audit"
