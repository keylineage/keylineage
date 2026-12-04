"""An entry one of several probes listed, named by where (`aws-sm:[ACCOUNT/REGION]NAME`): rotated, cleaned and read in its own place.

Done when `rotate` writes a scoped AWS secret in its region, after checking the run reaches its
account, and refuses two accounts in one plan; the guard sees Terraform writing a scoped store by
its bare name; `clean` plans a scoped entry with the profile and region its own probe recorded;
a CloudTrail read with its account means that account's probe alone; and a Vault audit log, which
says no server, is joined by what every probe of Vault agrees on.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest
from conftest import write_tree
from test_several_probes import READ, aws

from keylineage import clean
from keylineage.cli import main
from keylineage.rotate import guard
from keylineage.rotate.plan import PlanError
from keylineage.rotate.recipes import build
from keylineage.rotate.stores import parse
from keylineage.scan import scan

PROD, DEV = "111111111111", "222222222222"
SCOPED = f"aws-sm:[{PROD}/eu-west-1]prod/db"


def test_a_scoped_secret_is_written_and_read_in_its_region():
    store = parse(SCOPED)
    assert store.scope == (PROD, "eu-west-1")
    assert store.put()[:7] == (
        "aws", "secretsmanager", "put-secret-value", "--region", "eu-west-1", "--secret-id", "prod/db",
    )  # fmt: skip
    assert store.get()[3:7] == ("--region", "eu-west-1", "--secret-id", "prod/db")
    assert parse("aws-sm:prod/db").scope == ("", "")
    assert parse("azure-kv:vault-one/name").scope == ("", "")
    for bad in (
        "aws-sm:[1/eu-west-1]x",
        "aws-sm:[111111111111/Moon]x",
        "aws-sm:[111111111111/eu-west-1]",
    ):
        with pytest.raises(PlanError, match="an AWS secret may name its account and region"):
            parse(bad)


OPTIONS = {"user": "deploy", "old_key": "AKIAIOSFODNN7EXAMPLE"}


def test_a_plan_first_checks_that_the_run_reaches_the_account_named():
    plan = build("aws-iam-key", "introduce", OPTIONS | {"store": [SCOPED]})
    first = plan.steps[0]
    assert (first.id, first.expect, first.pipeline) == (
        "account-is-the-one-named",
        PROD,
        (("aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"),),
    )
    unscoped = build("aws-iam-key", "introduce", OPTIONS | {"store": ["aws-sm:prod/db"]})
    assert unscoped.steps[0].id != "account-is-the-one-named"
    with pytest.raises(PlanError, match="a plan writes to one AWS account"):
        build(
            "aws-iam-key",
            "introduce",
            OPTIONS | {"store": [SCOPED, f"aws-sm:[{DEV}/eu-west-1]prod/db"]},
        )
    # One account, two regions: one check.
    both = build(
        "aws-iam-key", "introduce", OPTIONS | {"store": [SCOPED, f"aws-sm:[{PROD}/us-east-1]x"]}
    )
    assert [step.id for step in both.steps].count("account-is-the-one-named") == 1


def test_the_command_line_takes_a_scoped_store(capsys):
    code = main(
        [
            "rotate",
            "plan",
            "aws-iam-key",
            "--user",
            "deploy",
            "--old-key",
            "AKIAIOSFODNN7EXAMPLE",
            "--store",
            SCOPED,
        ]
    )
    out = capsys.readouterr().out
    assert code == 0 and f"Check that the run reaches AWS account {PROD}" in out


def test_terraform_writing_a_scoped_stores_bare_name_is_refused():
    document = {
        "nodes": [],
        "edges": [
            {
                "kind": "manages",
                "src": "file:a.tf",
                "dst": "aws-sm:prod/db",
                "evidence": [
                    {
                        "reader": "terraform.resource",
                        "text": "resource aws_secretsmanager_secret_version.v",
                        "file": "a.tf",
                        "line": 1,
                    }
                ],
            },
            {"kind": "copied-from", "src": "aws-sm:prod/db", "dst": "aws-sm:upstream"},
        ],
        "gaps": [],
    }
    (said,) = guard.refusals(document, [SCOPED])
    assert said.startswith(f"{SCOPED} is written by Terraform") and said.endswith("aws-sm:upstream")


def probed(account: str, *names: str) -> dict:
    record = aws(account, *names)
    record["profile"] = f"p{account[0]}"
    return record


def test_clean_plans_a_scoped_entry_with_its_own_probes_profile_and_region():
    document = scan_of(
        {"app.py": READ.format("prod/db")}, [probed(PROD, "prod/db", "old"), probed(DEV, "prod/db")]
    )
    made, _ = clean.plan(document, [f"aws-sm:[{PROD}/us-east-1]old"])
    commands = [command for step in made.steps for command in step.pipeline]
    assert all(command[1:5] == ("--profile", "p1", "--region", "us-east-1") for command in commands)
    assert made.steps[0].expect == PROD


def scan_of(files: dict[str, str], probes: list[dict]) -> dict:
    return scan(write_tree(Path(tempfile.mkdtemp()), files), probes=probes)


def reads(account: str = "", name: str = "prod/db") -> dict:
    record = {
        "kind": "aws-secret-reads",
        "file": "reads.json",
        "secrets": [
            {
                "region": "us-east-1",
                "secret_id": name,
                "reads": 2,
                "readers": [{"name": "ci", "address": "10.0.0.1", "reads": 2, "last": ""}],
            }
        ],
    }
    return record | ({"account": account} if account else {})


def kinds(document: dict, node: str) -> list[str]:
    return sorted(gap["kind"] for gap in document["gaps"] if gap["node"] == node)


def test_a_read_cloudtrail_saw_in_an_account_means_that_accounts_entry_alone():
    two = [probed(PROD, "prod/db"), probed(DEV, "prod/db")]
    placed = scan_of({"a.txt": "x\n"}, [*two, reads(PROD)])
    assert kinds(placed, f"aws-sm:[{DEV}/us-east-1]prod/db") == ["no-reference-read"]
    assert kinds(placed, f"aws-sm:[{PROD}/us-east-1]prod/db") == []
    # An older record says no account: the read means every account, as a file's reference does.
    unplaced = scan_of({"a.txt": "x\n"}, [*two, reads()])
    assert kinds(unplaced, f"aws-sm:[{DEV}/us-east-1]prod/db") == []
    # An account no probe is of places it nowhere; a malformed one is no account.
    elsewhere = scan_of({"a.txt": "x\n"}, [*two, reads("333333333333")])
    assert kinds(elsewhere, f"aws-sm:[{PROD}/us-east-1]prod/db") == ["no-reference-read"]
    malformed = scan_of({"a.txt": "x\n"}, [*two, reads("12")])
    assert kinds(malformed, f"aws-sm:[{DEV}/us-east-1]prod/db") == []


def vault(address: str, version: str, namespace: str = "") -> dict:
    return {
        "kind": "vault-kv",
        "file": f"{address}.json",
        "address": f"https://{address}",
        "namespace": namespace,
        "complete": True,
        "mounts": [
            {
                "mount": "secret",
                "version": version,
                "folders": [
                    {"path": "", "outcome": "listed"},
                    {"path": "app/", "outcome": "listed"},
                ],
                "secrets": [{"path": "app/db"}],
            }
        ],
    }


def audit_log(namespace: str = "") -> dict:
    return {
        "kind": "vault-audit",
        "file": "audit.json",
        "secrets": [
            {
                "mount": "secret",
                "path": "data/app/db",
                "namespace": namespace,
                "readers": [{"name": "app", "address": "10.0.0.2", "reads": 1, "last": ""}],
            }
        ],
    }


def runtime(document: dict) -> set[str]:
    return {edge["dst"] for edge in document["edges"] if edge["kind"] == "read-at-runtime"}


def test_a_vault_log_is_joined_by_what_every_probe_of_vault_agrees_on():
    agreed = scan_of({"a.txt": "x\n"}, [vault("a", "1"), vault("b", "1"), audit_log()])
    assert runtime(agreed) == {"vault:[secret]data/app/db"}  # version 1: the path is the secret
    # Two servers that disagree on the mount's version: not known, so a `data/` path is read as version 2's.
    split = scan_of({"a.txt": "x\n"}, [vault("a", "1"), vault("b", "2"), audit_log()])
    assert runtime(split) == {"vault:[secret]app/db"}
    # A read in a namespace either probe asked is joined; one in neither is not.
    spaced = scan_of(
        {"a.txt": "x\n"}, [vault("a", "2"), vault("b", "2", "team"), audit_log("team")]
    )
    assert runtime(spaced) == {"vault:[secret]app/db"}
    assert runtime(scan_of({"a.txt": "x\n"}, [vault("a", "2"), audit_log("other")])) == set()
    assert runtime(scan_of({"a.txt": "x\n"}, [audit_log()])) == {"vault:[secret]app/db"}
