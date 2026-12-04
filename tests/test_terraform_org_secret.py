"""Terraform's `github_actions_organization_secret` (A5, decision ag): whose organisation's secret, pinned in layers.

Done when the owner is what the operator states (`--github-owner DIR=ORG`), else the provider's
written `organization`, else the `GITHUB_ORGANIZATION` or `GITHUB_OWNER` that every workflow step
running Terraform in the module's directory gives; and otherwise the secret is read with its owner
not written, said so with the hints there are (the provider's `owner`, a selected repository's
`full_name`), never pinned by them, and never from keylineage's own environment.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import write_tree

from keylineage.cli import main
from keylineage.scan import scan

SECRET = """
resource "github_actions_organization_secret" "token" {
  secret_name = "deploy_token"
  visibility  = "selected"
  value       = "x"
}
"""


def managed(document: dict) -> list[tuple[str, dict]]:
    return sorted(
        (edge["dst"], edge["attrs"])
        for edge in document["edges"]
        if edge["kind"] == "manages" and edge["dst"].startswith("gh-org-secret")
    )


def notes(document: dict) -> list[str]:
    return sorted(
        f"{item['reason']} | {item['text']}"
        for item in document["unresolved"]
        if item["reader"] == "terraform.resource"
    )


def test_an_owner_stated_for_the_root_module_pins_it(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("GITHUB_OWNER", "from-this-machine")  # never read
    tree = write_tree(tmp_path, {"infra/main.tf": SECRET})
    code = main(["scan", tree, "--github-owner", "infra=acme", "--json", "-"])
    document = json.loads(capsys.readouterr().out)
    assert code == 0
    assert managed(document) == [
        ("gh-org-secret:github.com/acme:DEPLOY_TOKEN", {"owner_from": "stated with --github-owner"})
    ]
    node = next(n for n in document["nodes"] if n["id"].startswith("gh-org-secret"))
    assert node["attrs"]["visibility"] == "selected"
    assert document["stated"]["github_owners"] == [{"directory": "infra", "owner": "acme"}]
    assert notes(document) == []


def test_the_providers_organization_pins_it_before_any_workflow(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "main.tf": SECRET
                + 'provider "github" {\n  organization = "acme"\n  owner = "other"\n}\n',
                ".github/workflows/apply.yml": """
on: push
jobs:
  apply:
    runs-on: ubuntu-latest
    env: {GITHUB_OWNER: elsewhere}
    steps:
      - run: terraform apply -auto-approve
""",
            },
        )
    )
    assert managed(document) == [
        (
            "gh-org-secret:github.com/acme:DEPLOY_TOKEN",
            {"owner_from": "the provider's organization"},
        )
    ]


def test_every_workflow_step_that_runs_terraform_here_giving_one_owner_pins_it(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "infra/main.tf": SECRET + 'provider "github" { owner = "hinted" }\n',
                ".github/workflows/apply.yml": """
on: push
env:
  GITHUB_OWNER: acme
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - run: terraform -chdir=infra plan
  apply:
    runs-on: ubuntu-latest
    defaults: {run: {working-directory: infra}}
    steps:
      - run: |
          terraform init
          terraform apply -auto-approve
      - run: terraform fmt -check
      - run: tofu -chdir=../elsewhere apply
      - working-directory: ${{ inputs.dir }}
        run: terraform apply
""",
            },
        )
    )
    ((dst, edge_attrs),) = managed(document)
    assert dst == "gh-org-secret:github.com/acme:DEPLOY_TOKEN"
    assert edge_attrs["owner_from"] == (
        "GITHUB_OWNER acme where .github/workflows/apply.yml:8 runs Terraform"
    )


def test_github_organization_wins_and_the_repository_owner_is_its_path(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "github.com/acme/infra/.git/HEAD": "",
                "github.com/acme/infra/tf/main.tf": SECRET,
                "github.com/acme/infra/.github/workflows/a.yml": """
on: push
jobs:
  apply:
    runs-on: ubuntu-latest
    env:
      GITHUB_ORGANIZATION: ${{ github.repository_owner }}
      GITHUB_OWNER: someone-else
    steps:
      - working-directory: tf
        run: terraform apply
""",
            },
        )
    )
    assert managed(document)[0][0] == "gh-org-secret:github.com/acme:DEPLOY_TOKEN"
    assert managed(document)[0][1]["owner_from"].startswith(
        "GITHUB_ORGANIZATION acme, the repository's owner where"
    )


@pytest.mark.parametrize(
    ("workflow", "said"),
    [
        (
            "env: {GITHUB_OWNER: acme}\n    steps:\n      - run: terraform apply\n      - run: terraform plan\n        env: {GITHUB_OWNER: other}",
            "workflows that run Terraform here give GITHUB_OWNER acme (.github/workflows/a.yml:7); "
            "GITHUB_OWNER other (.github/workflows/a.yml:8)",
        ),
        (
            "steps:\n      - run: terraform apply",
            "workflows that run Terraform here give no GITHUB_OWNER (.github/workflows/a.yml:6)",
        ),
        (
            "env: {GITHUB_OWNER: '${{ vars.ORG }}'}\n    steps:\n      - run: terraform apply",
            "workflows that run Terraform here give a GITHUB_OWNER that cannot be told (.github/workflows/a.yml:7)",
        ),
        (
            "env: {GITHUB_OWNER: '${{ github.repository_owner }}'}\n    steps:\n      - run: terraform apply",
            "workflows that run Terraform here give a GITHUB_OWNER that cannot be told (.github/workflows/a.yml:7)",
        ),
    ],
)
def test_runs_that_do_not_all_give_one_owner_pin_nothing(tmp_path, workflow, said):
    document = scan(
        write_tree(
            tmp_path,
            {
                "main.tf": SECRET,
                ".github/workflows/a.yml": f"on: push\njobs:\n  apply:\n    runs-on: x\n    {workflow}\n",
            },
        )
    )
    assert managed(document) == [("gh-org-secret:github.com:DEPLOY_TOKEN", {})]
    assert notes(document) == [
        f"the organisation is not written: {said} | resource github_actions_organization_secret.token (no hint of it)"
    ]


def test_an_owner_not_written_is_said_with_its_hints_and_never_pinned_by_them(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "main.tf": """
provider "github" { owner = "acme" }
data "github_repository" "app" { full_name = "acme/app" }
data "github_repository" "lib" { full_name = "other/lib" }
data "github_repository" "bare" { name = "bare" }
resource "github_actions_organization_secret" "token" {
  secret_name             = "TOKEN"
  visibility              = "secret-ish"
  selected_repository_ids = [data.github_repository.app.repo_id, data.github_repository.lib.repo_id, data.github_repository.bare.repo_id, github_repository.x.repo_id, 5]
  value                   = data.aws_secretsmanager_secret_version.v.secret_string
}
data "aws_secretsmanager_secret_version" "v" { secret_id = "prod/token" }
""",
            },
        )
    )
    hints = "the provider's owner acme, selected repository acme/app, selected repository other/lib"
    assert managed(document) == [("gh-org-secret:github.com:TOKEN", {"owner_hints": hints})]
    assert notes(document) == [
        "the organisation is not written: no workflow read runs Terraform here, and none was stated"
        f" | resource github_actions_organization_secret.token (hints, never used to pin it: {hints})"
    ]
    node = next(n for n in document["nodes"] if n["id"] == "gh-org-secret:github.com:TOKEN")
    assert "visibility" not in node["attrs"]
    copied = [e for e in document["edges"] if e["kind"] == "copied-from"]
    assert [(e["src"], e["dst"]) for e in copied] == [
        ("gh-org-secret:github.com:TOKEN", "aws-sm:prod/token")
    ]


def test_a_called_module_takes_its_roots_owner_and_host(tmp_path, capsys):
    tree = write_tree(
        tmp_path,
        {
            "m/main.tf": SECRET,
            "root/main.tf": 'provider "github" { base_url = "https://ghe.acme.internal/api/v3/" }\n'
            'module "s" { source = "../m" }\n',
        },
    )
    code = main(["scan", tree, "--github-owner", "root=acme", "--json", "-"])
    document = json.loads(capsys.readouterr().out)
    assert code == 0
    assert managed(document)[0][0] == "gh-org-secret:ghe.acme.internal/acme:DEPLOY_TOKEN"


def test_two_github_providers_pin_nothing_by_what_either_writes(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "main.tf": SECRET
                + 'provider "github" { organization = "a" }\n'
                + 'provider "github" {\n  alias = "b"\n  organization = "b"\n}\n'
            },
        )
    )
    assert managed(document)[0][0] == "gh-org-secret:github.com:DEPLOY_TOKEN"


def test_a_secret_name_that_is_not_plain_is_unresolved(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {"main.tf": SECRET.replace('"deploy_token"', "var.n")},
        )
    )
    assert managed(document) == []
    assert notes(document) == [
        "secret_name is computed | resource github_actions_organization_secret.token"
    ]


@pytest.mark.parametrize(
    ("stated", "said"),
    [
        ("infra", "--github-owner takes DIR=ORG"),
        ("infra=", "--github-owner takes DIR=ORG"),
        ("infra=-bad", "--github-owner takes DIR=ORG"),
        ("../x=acme", "--github-owner takes DIR=ORG"),
        ("nowhere=acme", "'nowhere' is not a root module of the tree"),
        ("m=acme", "'m' is not a root module of the tree"),
    ],
)
def test_what_cannot_be_an_owner_statement_is_refused(tmp_path, capsys, stated, said):
    tree = write_tree(
        tmp_path,
        {"infra/main.tf": 'module "m" { source = "../m" }\n', "m/main.tf": SECRET},
    )
    code = main(["scan", tree, "--github-owner", stated])
    assert code == 1 and said in capsys.readouterr().err


def test_the_top_of_the_tree_is_stated_as_dot_and_a_workspace_takes_it(tmp_path, capsys):
    tree = write_tree(tmp_path / "tree", {"main.tf": SECRET})
    (tmp_path / "keylineage.toml").write_text(
        f'keylineage = "workspace"\nversion = 1\nroot = "{tree}"\ngithub_owner = [".=acme"]\n'
    )
    code = main(["scan", str(tmp_path / "keylineage.toml"), "--json", "-"])
    document = json.loads(capsys.readouterr().out)
    assert code == 0
    assert managed(document)[0][0] == "gh-org-secret:github.com/acme:DEPLOY_TOKEN"


def test_a_saved_graph_takes_no_owner(tmp_path, capsys):
    graph = Path(__file__).parent.parent / "examples" / "sample.graph.json"
    assert main(["audit", str(graph), "--github-owner", ".=acme"]) == 1


def workflow_pins(tmp_path, files: dict[str, str]) -> list[str]:
    return [dst for dst, _ in managed(scan(write_tree(tmp_path, files)))]


def test_only_a_step_that_runs_terraform_here_and_says_an_owner_counts(tmp_path):
    flow = """
on: push
jobs:
  apply:
    runs-on: x
    defaults: {run: {working-directory: infra}}
    env: {GITHUB_OWNER: acme}
    steps:
      - run: terraform apply
      - run: terraform fmt -check
        env: {GITHUB_OWNER: other}
      - run: terraform apply
        working-directory: elsewhere
        env: {GITHUB_OWNER: other}
"""
    assert workflow_pins(
        tmp_path / "a",
        {"infra/main.tf": SECRET, "elsewhere/main.tf": "", ".github/workflows/a.yml": flow},
    ) == ["gh-org-secret:github.com/acme:DEPLOY_TOKEN"]
    # One step with an owner and one with none: which the second is given is not known.
    unsaid = flow.replace(
        "      - run: terraform fmt -check\n        env: {GITHUB_OWNER: other}\n", ""
    ) + ("  again:\n    runs-on: x\n    steps:\n      - run: terraform -chdir=infra plan\n")
    assert workflow_pins(
        tmp_path / "b", {"infra/main.tf": SECRET, ".github/workflows/a.yml": unsaid}
    ) == ["gh-org-secret:github.com:DEPLOY_TOKEN"]


def test_a_step_that_runs_terraform_above_its_repository_counts_for_no_module(tmp_path):
    flow = "on: push\njobs:\n  a:\n    runs-on: x\n    env: {GITHUB_OWNER: acme}\n    steps:\n      - run: terraform -chdir=../other apply\n"
    assert workflow_pins(
        tmp_path,
        {
            "github.com/acme/infra/.git/HEAD": "",
            "github.com/acme/infra/.github/workflows/a.yml": flow,
            "github.com/acme/other/.git/HEAD": "",
            "github.com/acme/other/main.tf": SECRET,
        },
    ) == ["gh-org-secret:github.com:DEPLOY_TOKEN"]


def test_the_api_address_of_github_com_is_github_com(tmp_path, capsys):
    tree = write_tree(
        tmp_path,
        {"main.tf": SECRET + 'provider "github" { base_url = "https://api.github.com/" }\n'},
    )
    assert main(["scan", tree, "--github-owner", ".=acme", "--json", "-"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert managed(document)[0][0] == "gh-org-secret:github.com/acme:DEPLOY_TOKEN"


@pytest.mark.parametrize("organization", ["-bad", "a b"])
def test_an_organization_the_provider_writes_that_is_no_login_pins_nothing(tmp_path, organization):
    provider = f'provider "github" {{ organization = "{organization}" }}\n'
    assert workflow_pins(tmp_path, {"main.tf": SECRET + provider}) == [
        "gh-org-secret:github.com:DEPLOY_TOKEN"
    ]


def test_an_owner_that_is_not_an_organisations_login_cannot_be_told(tmp_path):
    flow = "on: push\njobs:\n  a:\n    runs-on: x\n    env: {GITHUB_OWNER: acme org}\n    steps:\n      - run: terraform apply\n"
    assert workflow_pins(tmp_path, {"main.tf": SECRET, ".github/workflows/a.yml": flow}) == [
        "gh-org-secret:github.com:DEPLOY_TOKEN"
    ]


def test_a_hint_is_only_a_repository_written_whole(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "main.tf": """
data "github_repository" "app" { full_name = "acme/app" }
data "github_repository" "odd" { full_name = "noslash" }
resource "github_actions_organization_secret" "token" {
  secret_name             = "TOKEN"
  visibility              = "selected"
  selected_repository_ids = [data.github_team.app.id, data.github_repository.odd.repo_id]
  value                   = "x"
}
""",
            },
        )
    )
    assert managed(document) == [("gh-org-secret:github.com:TOKEN", {})]
