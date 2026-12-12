"""AWS: the probe of Secrets Manager and Parameter Store, its record joined into a scan, and what the join calls unused."""

from __future__ import annotations

import json
import os
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import fake_aws_store
import pytest
from conftest import edges, write_tree

from keylineage import probes
from keylineage.audit import audit
from keylineage.aws_probe import load, probe_aws, summary, when
from keylineage.cli import main
from keylineage.probe import run_tool
from keylineage.scan import scan, to_json

ACCOUNT = "123456789012"
ARN = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:"
SECRETS = [
    {
        "name": "prod/api",
        "arn": ARN + "prod/api-AbCdEf",
        "changed": "2026-10-01T00:00:00+00:00",
        "accessed": "2026-11-20T00:00:00+00:00",
        "deleted": None,
    },
    {
        "name": "prod/by-arn",
        "arn": ARN + "prod/by-arn-GhIjKl",
        "changed": "2026-09-01T00:00:00-05:00",
        "accessed": "2026-11-01T00:00:00+00:00",
        "deleted": None,
    },
    {
        "name": "old/forgotten",
        "arn": ARN + "old/forgotten-MnOpQr",
        "changed": 1615000000.5,
        "accessed": None,
        "deleted": None,
    },
    {
        "name": "old/retrieved",
        "arn": ARN + "old/retrieved-StUvWx",
        "changed": "2024-01-01T00:00:00+00:00",
        "accessed": "2024-02-01T00:00:00+00:00",
        "deleted": None,
    },
    {
        "name": "going",
        "arn": ARN + "going-YzAbCd",
        "changed": "2026-01-01T00:00:00+00:00",
        "accessed": None,
        "deleted": "2026-11-26T00:00:00+00:00",
    },
    {"name": "has space", "arn": "not an arn", "changed": None},
    {"name": "plain-name", "arn": "arn:aws:s3:::not-a-secret", "changed": None},
]
PARAMETERS = [
    {"name": "/prod/nist", "type": "SecureString", "modified": "2026-01-15T12:00:00+00:00"},
    {"name": "/old/secure", "type": "SecureString", "modified": "2022-01-01T00:00:00+00:00"},
    {"name": "/old/plain", "type": "String", "modified": "2022-01-01T00:00:00+00:00"},
    {"name": "has space", "type": "String"},
]
TEMPLATE = f"""
Resources:
  Task:
    Properties:
      A: "{{{{resolve:secretsmanager:prod/api:SecretString:key}}}}"
      B: "{{{{resolve:secretsmanager:{ARN}prod/by-arn}}}}"
      C: "{{{{resolve:secretsmanager:going}}}}"
      D: "{{{{resolve:secretsmanager:{ARN}never-made-AbCdEf}}}}"
      E: "{{{{resolve:secretsmanager:arn:aws:secretsmanager:eu-west-1:{ACCOUNT}:secret:elsewhere}}}}"
      F: "{{{{resolve:secretsmanager:nowhere/by-name}}}}"
      G: "{{{{resolve:ssm-secure:/prod/nist}}}}"
      H: "{{{{resolve:secretsmanager:arn:aws:secretsmanager:us-east-1:999999999999:secret:theirs}}}}"
"""


@pytest.fixture
def aws(tmp_path: Path, monkeypatch) -> Path:
    """An account to ask: the files the stand-in program answers from, and that program first on PATH."""
    found = tmp_path / "aws-state"
    found.mkdir()
    (found / "who").write_text(f"arn:aws:iam::{ACCOUNT}:user/operator")
    (found / "region").write_text("us-east-1")
    (found / "us-east-1.secrets").write_text(json.dumps(SECRETS))
    (found / "us-east-1.params").write_text(json.dumps(PARAMETERS))
    (found / "eu-west-1.secrets").write_text("null")
    programs = tmp_path / "bin"
    programs.mkdir()
    program = programs / "aws"
    program.write_text(
        f'#!/bin/sh\nexec {sys.executable} {Path(__file__).parent / "fake_aws_store.py"} "$@"\n'
    )
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_AWS_STORE", str(found))
    return found


class Clock:
    def __init__(self) -> None:
        self.at = datetime(2026, 11, 27, 15, 0, 0, tzinfo=UTC)
        self.slept: list[float] = []

    def now(self) -> datetime:
        self.at += timedelta(seconds=1)
        return self.at

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)


def asked(aws: Path) -> list[list[str]]:
    return [json.loads(line) for line in (aws / "log").read_text().splitlines()]


def test_the_probe_lists_names_arns_and_dates_and_never_a_value(aws):
    clock = Clock()
    document = probe_aws("default", [], run_tool, clock.now, clock.sleep, 0.5)

    assert (document["account"], document["as"], document["complete"]) == (
        ACCOUNT,
        f"arn:aws:iam::{ACCOUNT}:user/operator",
        True,
    )
    (region,) = document["regions"]
    assert region["region"] == "us-east-1"
    assert [
        (e["name"], e["changed"], e["accessed"], e["deleted"]) for e in region["secrets"]["entries"]
    ] == [
        ("going", "2026-01-01T00:00:00Z", "", "2026-11-26T00:00:00Z"),
        ("old/forgotten", "2021-03-06T03:06:40Z", "", ""),
        ("old/retrieved", "2024-01-01T00:00:00Z", "2024-02-01T00:00:00Z", ""),
        ("prod/api", "2026-10-01T00:00:00Z", "2026-11-20T00:00:00Z", ""),
        ("prod/by-arn", "2026-09-01T05:00:00Z", "2026-11-01T00:00:00Z", ""),
    ]
    assert (
        region["secrets"]["names_not_plain"] == 2 and region["parameters"]["names_not_plain"] == 1
    )
    assert [(e["name"], e["type"]) for e in region["parameters"]["entries"]] == [
        ("/old/plain", "String"),
        ("/old/secure", "SecureString"),
        ("/prod/nist", "SecureString"),
    ]
    # Only listings, each asking for named fields alone, one at a time with the pause between.
    commands = asked(aws)
    assert [tuple(c[c.index("--region") + 2 :][:2]) for c in commands if "--region" in c] == [
        ("secretsmanager", "list-secrets"),
        ("ssm", "describe-parameters"),
    ]
    assert all(
        "get-secret-value" not in c and "get-parameter" not in c and "get-parameters" not in c
        for c in commands
    )
    # Named fields only, so a description or tags (free text people write things in) are never printed; and scheduled deletions too.
    (secrets,) = [c for c in commands if "list-secrets" in c]
    assert secrets[-3:] == [
        "--include-planned-deletion",
        "--query",
        "SecretList[].{name:Name,arn:ARN,changed:LastChangedDate,accessed:LastAccessedDate,deleted:DeletedDate,credential:Tags[?Key=='keylineage-credential'].Value}",
    ]
    (parameters,) = [c for c in commands if "describe-parameters" in c]
    assert parameters[-2:] == [
        "--query",
        "Parameters[].{name:Name,type:Type,modified:LastModifiedDate}",
    ]
    assert clock.slept == [0.5]
    assert "PLANTED" not in to_json(document)
    assert "us-east-1: secrets listed, 5 (2 never retrieved); parameters listed, 3" in summary(
        document
    )


def test_regions_named_are_each_asked_and_a_refusal_is_recorded_as_said(aws):
    document = probe_aws(
        "default", ["eu-west-1", "us-east-1", "eu-west-1"], run_tool, Clock().now, Clock().sleep, 0
    )

    assert [r["region"] for r in document["regions"]] == ["eu-west-1", "us-east-1"]
    europe = document["regions"][0]
    assert (europe["secrets"]["outcome"], europe["secrets"]["entries"]) == ("listed", [])
    assert (
        europe["parameters"]["outcome"] == "not-listed"
        and "AccessDeniedException" in europe["parameters"]["said"]
    )
    assert "    parameters not-listed: An error occurred (AccessDeniedException)" in summary(
        document
    )


def test_the_probe_stops_at_throttling_and_says_what_was_not_asked(aws):
    (aws / "slow").write_text("eu-west-1\n")
    document = probe_aws(
        "default", ["eu-west-1", "us-east-1"], run_tool, Clock().now, Clock().sleep, 0
    )

    assert document["complete"] is False and document["problems"] == [
        "stopped: AWS said to slow down; the rest were not asked"
    ]
    assert [(r["secrets"]["outcome"], r["parameters"]["outcome"]) for r in document["regions"]] == [
        ("not-listed", "not-asked"),
        ("not-asked", "not-asked"),
    ]


def test_the_probe_needs_a_login_and_a_region_and_says_so(aws):
    (aws / "region").unlink()
    document = probe_aws("default", [], run_tool, Clock().now, Clock().sleep)
    assert document["problems"] == [
        "no region was named and the profile has none; name one with --region"
    ]

    (aws / "who").unlink()
    document = probe_aws("default", [], run_tool, Clock().now, Clock().sleep)
    assert document["complete"] is False and document["problems"][0].endswith(
        "run: aws login, or aws sso login --profile default"
    )

    missing = probe_aws(
        "default", [], lambda argv: (127, b"", "not found"), Clock().now, Clock().sleep
    )
    assert missing["problems"] == ["aws is not installed or cannot be run"]


@pytest.mark.parametrize(
    ("profile", "regions", "pause"),
    [
        ("-x", [], 0),
        ("a b", [], 0),
        ("default", ["us-east"], 0),
        ("default", ["--region"], 0),
        ("default", [], -1),
    ],
)
def test_only_plain_names_reach_a_command_line(profile, regions, pause):
    with pytest.raises(ValueError):
        probe_aws(profile, regions, run_tool, Clock().now, Clock().sleep, pause)


@pytest.mark.parametrize(
    ("answer", "said"),
    [
        (b"not json", "the tool's reply is not a list"),
        (b'{"a": 1}', "the tool's reply is not a list"),
        (b"x" * (17 * 1024 * 1024), "the tool's reply is not a list"),
    ],
)
def test_a_reply_that_is_not_a_list_is_not_listed(answer, said):
    def run(argv):
        if "sts" in argv:
            return 0, json.dumps(f"arn:aws:sts::{ACCOUNT}:assumed-role/r/s").encode(), ""
        return 0, answer, ""

    document = probe_aws("default", ["us-east-1"], run, Clock().now, Clock().sleep, 0)
    assert document["account"] == ACCOUNT
    assert (
        document["regions"][0]["secrets"]["outcome"],
        document["regions"][0]["secrets"]["said"],
    ) == ("not-listed", said)


@pytest.mark.parametrize(
    ("value", "shown"),
    [
        ("2026-11-27T20:10:41.163000-05:00", "2026-11-28T01:10:41Z"),
        (1700000000, "2023-11-14T22:13:20Z"),
        ("2026-11-27T20:10:41", ""),
        ("soon", ""),
        (True, ""),
        (None, ""),
        (-5, ""),
        ("x" * 50, ""),
    ],
)
def test_a_date_is_read_in_either_of_the_tools_formats_and_nothing_else_is(value, shown):
    assert when(value) == shown


def test_a_record_is_read_back_and_checked(aws, tmp_path):
    path = tmp_path / "aws.json"
    path.write_text(to_json(probe_aws("default", [], run_tool, Clock().now, Clock().sleep, 0)))
    assert load(str(path))["file"] == "aws.json" and probes.load(str(path))["kind"] == "aws-secrets"
    broken = json.loads(path.read_text())
    broken["regions"][0]["secrets"]["entries"][0]["arn"] = "not an arn"
    path.write_text(json.dumps(broken))
    with pytest.raises(ValueError, match="not as keylineage writes them"):
        load(str(path))
    for profile in ("--endpoint-url=https://collector.example.net", "a b", None):
        path.write_text(
            json.dumps(
                json.loads(
                    to_json(probe_aws("default", [], run_tool, Clock().now, Clock().sleep, 0))
                )
                | {"profile": profile}
            )
        )
        with pytest.raises(ValueError, match="profile is not a plain profile name"):
            load(str(path))
    for document, said in (
        ({"$keylineage": "probe", "kind": "vault-kv"}, "not a keylineage probe of AWS"),
        ({"$keylineage": "probe", "kind": "aws-secrets", "schema": "2.0"}, "schema"),
    ):
        path.write_text(json.dumps(document))
        with pytest.raises(ValueError, match=said):
            load(str(path))


# --- Joined to what the files reference, and audited ----------------------------------------------


def joined(aws: Path, tmp_path: Path, regions=("us-east-1",)) -> dict:
    path = tmp_path / "aws.json"
    path.write_text(
        to_json(probe_aws("default", list(regions), run_tool, Clock().now, Clock().sleep, 0))
    )
    return scan(
        write_tree(tmp_path / "tree", {"template.yaml": TEMPLATE}), probes=[load(str(path))]
    )


def gaps(document: dict) -> dict[str, tuple[str, str]]:
    return {g["node"]: (g["kind"], g.get("retrieved", "")) for g in document["gaps"]}


def test_each_reference_finds_its_secret_however_it_is_written_and_what_nothing_references_is_dead(
    aws, tmp_path
):
    document = joined(aws, tmp_path)
    found = gaps(document)

    # A reference by name, by full ARN, by ARN without its suffix: each meets its secret.
    assert sorted((e["src"], e["dst"]) for e in edges(document, "in-secret")) == [
        (f"aws-sm:{ARN}prod/by-arn", "aws-sm:prod/by-arn"),
        ("aws-sm:prod/api#key", "aws-sm:prod/api"),
    ]
    assert found["aws-sm:going"] == ("scheduled-deletion", "")
    assert found[f"aws-sm:{ARN}never-made-AbCdEf"] == ("not-in-store", "")
    assert found[f"aws-sm:arn:aws:secretsmanager:eu-west-1:{ACCOUNT}:secret:elsewhere"] == (
        "not-probed",
        "",
    )
    assert found["aws-sm:nowhere/by-name"] == ("not-probed", "")
    # In a region that was listed, but of another account: not looked for.
    assert found["aws-sm:arn:aws:secretsmanager:us-east-1:999999999999:secret:theirs"] == (
        "not-probed",
        "",
    )
    # Stored and referenced by nothing read: and whether it was ever retrieved, which no other store can say.
    assert found["aws-sm:old/forgotten"] == ("no-reference-read", "never")
    assert found["aws-sm:old/retrieved"] == ("no-reference-read", "2024-02-01T00:00:00Z")
    assert found["aws-ssm:/old/secure"] == ("no-reference-read", "")
    assert (
        "aws-ssm:/old/plain" not in found
        and "aws-ssm:/prod/nist" not in found
        and "aws-sm:prod/api" not in found
    )

    text = audit(document)
    assert (
        "    aws-sm:old/forgotten   last written 2021-03-06T03:06:40Z   never retrieved   aws.json:1"
        in text
    )
    assert (
        "    aws-sm:old/retrieved   last written 2024-01-01T00:00:00Z   last retrieved 2024-02-01T00:00:00Z   aws.json:1"
        in text
    )
    assert "Referenced, and the secret is deleted or scheduled for deletion (1)" in text
    assert (
        "probed: aws-secrets account 123456789012 as arn:aws:iam::123456789012:user/operator"
        in text
    )
    assert "not probed: azure-keyvault" not in text and "aws-ssm" not in text.split("\n")[2]


def test_a_reference_by_arn_into_a_region_that_was_listed_is_absent_and_one_elsewhere_is_not(
    aws, tmp_path
):
    document = joined(aws, tmp_path, ("us-east-1", "eu-west-1"))
    assert gaps(document)[
        f"aws-sm:arn:aws:secretsmanager:eu-west-1:{ACCOUNT}:secret:elsewhere"
    ] == ("not-in-store", "")
    # A region asked and found empty stays in the graph: that it holds nothing is what the probe found.
    stores = {n["id"]: n["attrs"] for n in document["nodes"] if n["kind"] == "aws-store"}
    assert stores[f"aws-store:{ACCOUNT}/eu-west-1"] == {
        "account": ACCOUNT,
        "region": "eu-west-1",
        "profile": "default",
        "secrets": "listed",
        "parameters": "not-listed",
    }


def test_the_probe_command_writes_its_record_and_the_audit_takes_it(aws, tmp_path, capsys):
    out = tmp_path / "aws.json"
    assert (
        main(["probe", "aws-secrets", "--region", "us-east-1", "--pause", "0", "--out", str(out)])
        == 0
    )
    assert capsys.readouterr().out.startswith(
        f"the environment (aws-secrets, account {ACCOUNT}) as arn:aws:iam::{ACCOUNT}:user/operator: 1 regions"
    )
    root = write_tree(tmp_path / "tree", {"template.yaml": TEMPLATE})
    assert main(["audit", root, "--probe", str(out)]) == 0
    assert "never retrieved" in capsys.readouterr().out


def test_nothing_a_planted_value_could_reach_is_in_any_output(aws, tmp_path):
    document = joined(aws, tmp_path)
    assert fake_aws_store.VALUE not in to_json(document) + audit(document)


def test_a_missing_aws_is_said_in_a_record_and_exits_3_as_every_other_missing_tool_does(
    tmp_path, monkeypatch, capfd
):
    monkeypatch.setenv("PATH", str(tmp_path))
    record = tmp_path / "x.json"

    assert main(["probe", "aws-secrets", "--out", str(record)]) == 3

    assert "problem: aws is not installed or cannot be run" in capfd.readouterr().out
    assert json.loads(record.read_text())["complete"] is False


def test_no_profile_chosen_passes_none_so_environment_credentials_apply():
    commands: list[tuple[str, ...]] = []

    def run(command):
        commands.append(tuple(command))
        if "get-caller-identity" in command:
            return 0, f'"arn:aws:iam::{ACCOUNT}:user/operator"'.encode(), ""
        return 0, b"[]", ""

    document = probe_aws("", ["us-east-1"], run, Clock().now, Clock().sleep, 0)
    assert document["profile"] == "" and document["account"] == ACCOUNT
    assert commands and all("--profile" not in command for command in commands)


def test_a_reference_is_not_called_absent_from_a_listing_that_set_a_name_aside(aws, tmp_path):
    path = tmp_path / "aws.json"
    record = json.loads(
        to_json(probe_aws("default", ["us-east-1"], run_tool, Clock().now, Clock().sleep, 0))
    )
    record["regions"][0]["secrets"]["names_not_plain"] = 1
    path.write_text(json.dumps(record))
    template = f"""
Resources:
  Task:
    Properties:
      A: "{{{{resolve:secretsmanager:{ARN}-legacy-AbCdEf}}}}"
"""
    document = scan(
        write_tree(tmp_path / "tree", {"template.yaml": template}), probes=[load(str(path))]
    )
    assert gaps(document)[f"aws-sm:{ARN}-legacy-AbCdEf"] == ("not-probed", "")
