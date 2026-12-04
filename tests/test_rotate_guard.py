"""Two rules of item 12 (decision ai): an entry Terraform writes is rotated at its source, and one whose holder is not pinned is not rotated.

Done when `rotate plan --graph` refuses a store a Terraform resource writes the value of, naming
the resource and the entry it is copied from; refuses one held under its name by more than one
account or workspace, or whose holder a reference does not state; makes the plan otherwise; and
says over the hash, when given no graph, that neither was checked.
"""

from __future__ import annotations

from conftest import write_tree

from keylineage.cli import main
from keylineage.rotate import guard
from keylineage.scan import scan, to_json

ROTATE = ["rotate", "plan", "aws-iam-key", "--user", "deploy", "--old-key", "AKIAIOSFODNN7EXAMPLE"]


def graph(tmp_path, files: dict[str, str], **given) -> str:
    saved = tmp_path / "graph.json"
    saved.write_text(to_json(scan(write_tree(tmp_path / "tree", files), **given)))
    return str(saved)


def plan(capsys, saved: str, *stores: str) -> tuple[int, str, str]:
    code = main(
        [*ROTATE, *(arg for store in stores for arg in ("--store", store)), "--graph", saved]
    )
    out, err = capsys.readouterr()
    return code, out, err


def test_an_entry_terraform_writes_is_refused_and_its_source_named(tmp_path, capsys):
    saved = graph(
        tmp_path,
        {
            "infra/main.tf": """
data "aws_secretsmanager_secret_version" "upstream" { secret_id = "shared/aws" }
resource "aws_secretsmanager_secret" "made" { name = "prod/made-only" }
resource "aws_secretsmanager_secret_version" "copy" {
  secret_id     = "prod/rag/aws"
  secret_string = data.aws_secretsmanager_secret_version.upstream.secret_string
}
""",
        },
    )
    code, out, err = plan(capsys, saved, "prod/rag/aws")
    assert (code, out) == (1, "")
    assert (
        "aws-sm:prod/rag/aws is written by Terraform, resource aws_secretsmanager_secret_version.copy "
        "(infra/main.tf:3): the next `terraform apply` puts its value back. Rotate it at its source, "
        "aws-sm:shared/aws"
    ) in err
    # A resource that makes the entry and writes no value of it leaves it to be rotated.
    assert plan(capsys, saved, "prod/made-only")[0] == 0


def test_several_writers_are_counted_and_with_no_copy_the_module_is_the_source(tmp_path, capsys):
    saved = graph(
        tmp_path,
        {
            "a/main.tf": 'resource "aws_secretsmanager_secret_version" "v" {\n  secret_id = "prod/x"\n  secret_string = "x"\n}\n',
            "b/main.tf": 'resource "aws_secretsmanager_secret_version" "v" {\n  secret_id = "prod/x"\n  secret_string = "y"\n}\n',
            "c/main.tf": 'resource "aws_secretsmanager_secret_version" "v" {\n  secret_id = "prod/y"\n  secret_string = "y"\n}\n',
        },
    )
    code, _, err = plan(capsys, saved, "prod/x", "prod/y")
    assert code == 1
    assert (
        "aws-sm:prod/x is written by Terraform, resource aws_secretsmanager_secret_version.v (a/main.tf:1) and 1 more"
        in err
    )
    assert "Rotate it at its source, the module" in err
    assert "aws-sm:prod/y is written by Terraform" in err  # every store refused is said


def aws(account: str, *names: str) -> dict:
    return {
        "kind": "aws-secrets",
        "account": account,
        "file": f"{account}.json",
        "complete": True,
        "regions": [
            {
                "region": "us-east-1",
                "secrets": {
                    "outcome": "listed",
                    "entries": [
                        {
                            "name": name,
                            "arn": f"arn:aws:secretsmanager:us-east-1:{account}:secret:{name}-AbCdEf",
                            "changed": "",
                            "accessed": "",
                            "deleted": "",
                        }
                        for name in names
                    ],
                },
                "parameters": {"outcome": "listed", "entries": []},
            }
        ],
    }


READ = {
    "app.py": 'import boto3\nboto3.client("secretsmanager").get_secret_value(SecretId="prod/db")\n'
}


def test_an_entry_more_than_one_account_holds_under_its_name_is_refused(tmp_path, capsys):
    saved = graph(
        tmp_path, READ, probes=[aws("111111111111", "prod/db"), aws("222222222222", "prod/db")]
    )
    code, _, err = plan(capsys, saved, "prod/db")
    assert code == 1
    assert (
        "aws-sm:prod/db: which account or workspace holds it is not pinned (2 hold it under that name: "
        "aws-sm:[111111111111/us-east-1]prod/db, aws-sm:[222222222222/us-east-1]prod/db)"
    ) in err


def test_an_entry_one_account_holds_and_a_reference_does_not_place_is_refused(tmp_path, capsys):
    saved = graph(tmp_path, READ, probes=[aws("111111111111", "prod/db"), aws("222222222222")])
    code, _, err = plan(capsys, saved, "prod/db")
    assert code == 1
    assert (
        "aws-sm:prod/db: which account or workspace holds it is not pinned (account-not-stated)"
        in err
    )


def test_one_account_and_no_terraform_make_the_plan(tmp_path, capsys):
    saved = graph(tmp_path, READ, probes=[aws("111111111111", "prod/db")])
    code, out, _ = plan(capsys, saved, "prod/db")
    assert code == 0 and "plan hash: " in out and "Not checked" not in out


def test_only_terraforms_own_writing_is_counted():
    document = {
        "nodes": [{"id": "aws-sm:x"}],
        "edges": [
            {
                "kind": "manages",
                "src": "file:a",
                "dst": "aws-sm:x",
                "evidence": [
                    {
                        "reader": "other",
                        "text": "resource aws_ssm_parameter.p",
                        "file": "a",
                        "line": 1,
                    }
                ],
            },
            {
                "kind": "manages",
                "src": "file:a",
                "dst": "aws-sm:x",
                "evidence": [
                    {
                        "reader": "terraform.resource",
                        "text": "data aws_ssm_parameter.p",
                        "file": "a",
                        "line": 1,
                    }
                ],
            },
            {
                "kind": "manages",
                "src": "file:a",
                "dst": "aws-sm:x",
                "evidence": [
                    {
                        "reader": "terraform.resource",
                        "text": "resource aws_iam_user.u",
                        "file": "a",
                        "line": 1,
                    }
                ],
            },
            {
                "kind": "reads",
                "src": "file:a",
                "dst": "aws-sm:x",
                "evidence": [
                    {
                        "reader": "terraform.resource",
                        "text": "resource aws_ssm_parameter.p",
                        "file": "a",
                        "line": 1,
                    }
                ],
            },
            {"kind": "copied-from", "src": "aws-sm:other", "dst": "aws-sm:y"},
        ],
        "gaps": [
            {"kind": "not-probed", "node": "aws-sm:x"},
            {"kind": "account-not-stated", "node": "aws-sm:z"},
        ],
    }
    assert guard.refusals(document, ["aws-sm:x", "aws-sm:x"]) == []
    assert guard.refusals({}, ["aws-sm:x"]) == []


def test_an_id_with_no_scope_or_a_bracket_only_in_its_name_is_its_own():
    assert guard._bare("aws-sm:[a/b]x") == "aws-sm:x"
    assert guard._bare("aws-sm:x") == "aws-sm:x"
    assert guard._bare("aws-sm:[open") == "aws-sm:[open"
    assert guard._bare("databricks:[h]s/k") == "databricks:s/k"


def test_an_entry_a_statement_places_in_one_account_makes_the_plan(tmp_path, capsys):
    saved = graph(
        tmp_path,
        {"prod/app.py": READ["app.py"]},
        probes=[aws("111111111111", "prod/db"), aws("222222222222")],
        probe_for=[("prod", 0)],
    )
    assert plan(capsys, saved, "prod/db")[0] == 0


def test_a_refusal_is_said_once_and_names_only_its_own_source():
    document = {
        "nodes": [],
        "edges": [
            {
                "kind": "manages",
                "src": "file:a",
                "dst": "aws-sm:x",
                "evidence": [
                    {
                        "reader": "terraform.resource",
                        "text": "resource aws_ssm_parameter.p",
                        "file": "a",
                        "line": 1,
                    }
                ],
            },
            {"kind": "copied-from", "src": "aws-sm:other", "dst": "aws-sm:not-its-source"},
        ],
        "gaps": [],
    }
    (said,) = guard.refusals(document, ["aws-sm:x", "aws-sm:x"])
    assert said.endswith("Rotate it at its source, the module")


def test_a_plan_with_no_store_says_nothing_of_what_was_not_checked(capsys):
    # Retiring the old key writes to no store.
    assert main([*ROTATE, "--phase", "retire", "--new-key", "AKIAI44QH8DHBEXAMPLE"]) == 0
    assert "Not checked" not in capsys.readouterr().out
