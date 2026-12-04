"""The second audit of 2026-11-29, batch 3: false dead candidates and clean's safety (L1, L2, L5, L6). Each test failed on main."""

from __future__ import annotations

import json

from conftest import write_tree
from test_gcp import NUMBER, PROJECT, gcloud, probed  # noqa: F401
from test_vault import probed as vault_probed
from test_vault import state  # noqa: F401

from keylineage import audit as audit_module
from keylineage.gcp_probe import load as load_gcp
from keylineage.scan import scan, to_json
from keylineage.vault_probe import load as load_vault

ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf"


def evidence(file: str = "a.yaml", line: int = 1, reader: str = "r") -> list[dict]:
    return [{"file": file, "line": line, "reader": reader, "text": "x"}]


def test_a_live_copy_written_as_an_alias_is_in_use_so_its_sibling_is_kept():
    graph = {
        "files": {"read": 1}, "repositories": ["."],
        "nodes": [
            {"id": "aws-sm:prod/db", "kind": "aws-secretsmanager", "attrs": {"secret_id": "prod/db"}},
            {"id": f"aws-sm:{ARN}", "kind": "aws-secretsmanager", "attrs": {"secret_id": ARN}},
            {"id": "azure-kv:kv-prod/db", "kind": "azure-keyvault", "attrs": {"vault": "kv-prod", "name": "db"}},
            {"id": "aws-store:1/us-east-1", "kind": "aws-store", "attrs": {}},
            {"id": "credential:db", "kind": "credential", "attrs": {"label": "db"}},
            {"id": "file:a.yaml", "kind": "file", "attrs": {"path": "a.yaml"}},
        ],
        "edges": [
            {"src": "file:a.yaml", "dst": f"aws-sm:{ARN}", "kind": "mentions", "name": "", "evidence": evidence()},
            {"src": f"aws-sm:{ARN}", "dst": "aws-sm:prod/db", "kind": "in-secret", "name": "", "evidence": []},
            {"src": "aws-sm:prod/db", "dst": "aws-store:1/us-east-1", "kind": "in-store", "name": "", "evidence": evidence("aws.json", 1, "probe.aws-secrets")},
            {"src": f"aws-sm:{ARN}", "dst": "credential:db", "kind": "copy-of", "name": "", "evidence": evidence("copies.toml", 2, "copies.statement")},
            {"src": "azure-kv:kv-prod/db", "dst": "credential:db", "kind": "copy-of", "name": "", "evidence": evidence("copies.toml", 3, "copies.statement")},
        ],
        "gaps": [{"kind": "no-reference-read", "node": "azure-kv:kv-prod/db", "detail": "stored; nothing read references it"}],
        "unresolved": [], "notes": [],
    }  # fmt: skip
    (credential,) = audit_module.findings(graph)["copies"]
    states = {item["node"]: item["state"] for item in credential["items"]}
    # The statement wrote the live copy by its ARN: it is in use, as the listed secret it names is.
    assert states == {f"aws-sm:{ARN}": "in use", "azure-kv:kv-prod/db": "dead candidate"}


def test_a_vault_path_written_with_a_leading_slash_meets_its_secret(state, tmp_path):  # noqa: F811
    record = tmp_path / "vault.json"
    record.write_text(to_json(vault_probed(metadata=True)))
    pod = "metadata:\n  annotations:\n    vault.hashicorp.com/agent-inject-secret-db: /secret/data/app/old-db/\n"
    document = scan(
        write_tree(tmp_path / "repo", {"pod.yaml": pod}), probes=[load_vault(str(record))]
    )
    gaps = {(g["kind"], g["node"]) for g in document["gaps"]}
    assert ("no-reference-read", "vault:[secret]app/old-db") not in gaps
    assert ("vault:/secret/data/app/old-db/", "vault:[secret]app/old-db") in {
        (e["src"], e["dst"]) for e in document["edges"] if e["kind"] == "in-secret"
    }


def test_a_google_reference_is_never_called_missing_for_want_of_the_project_s_number(
    gcloud,  # noqa: F811
    tmp_path,
):
    (gcloud / "describe.json").unlink()
    (gcloud / "secrets.json").write_text(
        json.dumps(
            [{"name": f"projects/{NUMBER}/secrets/db"}, {"name": "projects/999999999999/secrets/x"}]
        )
    )
    root = write_tree(tmp_path / "repo", {"c.yaml": f"x: projects/{PROJECT}/secrets/db\n"})
    found = {
        g["node"]: (g["kind"], g["detail"])
        for g in scan(root, probes=[load_gcp(probed(tmp_path, ()))])["gaps"]
    }
    assert found[f"gcp-sm:{PROJECT}/db"] == (
        "not-probed",
        "referenced; the project's number was not learned, and 2 listed names were set aside for it",
    )
    # The listing's names all give one number: it is the project's, and the reference meets its secret.
    (gcloud / "secrets.json").write_text(json.dumps([{"name": f"projects/{NUMBER}/secrets/db"}]))
    found = {
        g["node"]: g["kind"] for g in scan(root, probes=[load_gcp(probed(tmp_path, ()))])["gaps"]
    }
    assert f"gcp-sm:{PROJECT}/db" not in found


def test_a_github_secret_a_module_manages_is_the_scanned_repository_s_and_is_in_use(tmp_path):
    tree = {
        "github.com/org/app/.git/HEAD": "",
        "github.com/org/app/.github/workflows/ci.yml": "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n",
        "github.com/org/infra/.git/HEAD": "",
        "github.com/org/infra/main.tf": 'resource "github_actions_secret" "s" {\n  repository  = "app"\n  secret_name = "DEPLOY_KEY"\n}\n',
    }
    document = scan(write_tree(tmp_path / "t", tree))
    assert "gh-secret:github.com/org/app:DEPLOY_KEY" in {
        e["dst"] for e in document["edges"] if e["kind"] == "manages"
    }


def test_two_scanned_repositories_of_one_name_leave_terraform_s_name_as_written(tmp_path):
    tree = {
        "github.com/a/app/.git/HEAD": "", "github.com/b/app/.git/HEAD": "", "github.com/org/infra/.git/HEAD": "",
        "github.com/org/infra/main.tf": 'resource "github_actions_secret" "s" {\n  repository  = "app"\n  secret_name = "K"\n}\n',
    }  # fmt: skip
    assert {
        e["dst"] for e in scan(write_tree(tmp_path / "t", tree))["edges"] if e["kind"] == "manages"
    } == {"gh-secret:app:K"}


def test_a_github_secret_only_a_module_manages_is_no_dead_candidate(tmp_path):
    tree = {
        "github.com/org/app/.git/HEAD": "",
        "github.com/org/infra/.git/HEAD": "",
        "github.com/org/infra/main.tf": 'resource "github_actions_secret" "s" {\n  repository  = "app"\n  secret_name = "DEPLOY_KEY"\n}\n',
    }
    listed = {"name": "DEPLOY_KEY", "updated_at": "2026-01-01T00:00:00Z"}
    probe = {
        "kind": "github-actions-secrets", "host": "github.com", "file": "gh.json",
        "repositories": [{"repository": "org/app", "outcome": "listed", "secrets": [listed], "environments": {"outcome": "listed"}, "environment_secrets": []}],
        "organisations": [{"owner": "org", "outcome": "listed", "secrets": []}],
    }  # fmt: skip
    gaps = {
        (g["kind"], g["node"])
        for g in scan(write_tree(tmp_path / "t", tree), probes=[probe])["gaps"]
    }
    assert ("no-reference-read", "gh-secret:github.com/org/app:DEPLOY_KEY") not in gaps
