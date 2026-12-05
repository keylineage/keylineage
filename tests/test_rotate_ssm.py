"""Parameter Store as a store a rotation writes: `aws-ssm:NAME`, a SecureString, written with the KMS key and tier it has.

The stand-in for `aws` (`fake_pinecone.py`) is a real program on the path, so the pipes are real. It
loads a `file://` value as the aws tool does, and stores any other as written: a write that sent the
literal text `file:///dev/stdin` would be seen. The new key is a planted string, and no test may
find it in anything keylineage prints or writes, or on any command line.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest
from fake_pinecone import NEW_VALUE, OLD, ORGANIZATION, PROJECT

from keylineage.cli import main
from keylineage.model import SCHEMA
from keylineage.rotate import fanout, recipes, stores
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import PlanError, choose

PARAMETER = "aws-ssm:/ml/pinecone/api-key"
SCOPED = "aws-ssm:[123456789012/eu-west-1]/ml/pinecone/api-key"
VAULT = "vault:[secret]ml/pinecone#api_key"
NAME = "PINECONE__PROD__PROJECT_EDITOR__V1"
HERE = {"VAULT_ADDR": "https://vault.example.com:8200"}


def plan_for(*specs: str, phase: str = "introduce", **more):
    options = {
        "organization": ORGANIZATION,
        "project": PROJECT,
        "old_key": OLD,
        "store": list(specs),
        "name": NAME,
        **more,
    }
    return recipes.build("pinecone-api-key", phase, options, HERE)


# --- The store's name and its commands ------------------------------------------------------------


def test_a_parameter_is_written_from_standard_input_with_the_key_and_tier_read_before():
    store = stores.parse(PARAMETER)
    key, tier = store.held_as
    assert store.parameter == ("", "/ml/pinecone/api-key")
    assert store.put() == (
        "aws", "ssm", "put-parameter", "--name", "/ml/pinecone/api-key", "--type", "SecureString",
        "--key-id", f"<<{key}>>", "--tier", f"<<{tier}>>", "--overwrite", "--value", "file:///dev/stdin",
    )  # fmt: skip
    assert store.get() == (
        "aws", "ssm", "get-parameter", "--name", "/ml/pinecone/api-key", "--with-decryption",
        "--query", "Parameter.Value", "--output", "text",
    )  # fmt: skip
    assert store.described() == (
        "aws", "ssm", "describe-parameters",
        "--parameter-filters", "Key=Name,Option=Equals,Values=/ml/pinecone/api-key",
        "--query", "Parameters[?Type=='SecureString'].{KeyId: KeyId, Tier: Tier} | [0]", "--output", "json",
    )  # fmt: skip
    assert store.scope == ("", "")
    # Each parameter keeps its own: two parameters never share a placeholder.
    assert stores.parse("aws-ssm:/ml/other").held_as != store.held_as
    assert stores.parse("aws-sm:x").parameter == ("", "")


def test_a_parameter_one_of_several_probes_listed_is_written_in_its_region():
    store = stores.parse(SCOPED)
    assert store.scope == ("123456789012", "eu-west-1")
    assert store.parameter == ("eu-west-1", "/ml/pinecone/api-key")
    assert store.put()[3:7] == ("--region", "eu-west-1", "--name", "/ml/pinecone/api-key")
    assert store.get()[3:7] == ("--region", "eu-west-1", "--name", "/ml/pinecone/api-key")
    assert store.described()[3:5] == ("--region", "eu-west-1")


@pytest.mark.parametrize(
    "spec",
    [
        "aws-ssm:",
        "aws-ssm:-x",  # an option to the tool
        "aws-ssm:file:///etc/passwd",  # a file the tool would read and send
        "aws-ssm:https://example.com/x",
        "aws-ssm:arn:aws:ssm:eu-west-1:123456789012:parameter/x",  # put-parameter takes no ARN
        "aws-ssm:a b",
        "aws-ssm:a,Values=b",  # a second filter value
        "aws-ssm:[12345/eu-west-1]x",
        "aws-ssm:[123456789012/eu-west-1]-x",
        "aws-ssm:" + "a" * 1012,
    ],
)
def test_a_parameter_not_named_plainly_is_refused(spec):
    with pytest.raises(PlanError, match="a store is aws-sm:SECRET_ID, aws-ssm:NAME"):
        stores.parse(spec)


def test_the_longest_name_aws_allows_is_a_parameter():
    assert stores.parse("aws-ssm:" + "a" * 1011).parameter[1] == "a" * 1011


# --- The plan ---------------------------------------------------------------------------------------


def test_a_plan_reads_each_parameter_s_key_and_tier_before_anything_is_made():
    plan = plan_for(PARAMETER, "aws-ssm:/ml/other")
    first, second = stores.parse(PARAMETER), stores.parse("aws-ssm:/ml/other")
    assert [step.id for step in plan.steps[:4]] == [
        "aws-parameter-key-1",
        "aws-parameter-tier-1",
        "aws-parameter-key-2",
        "aws-parameter-tier-2",
    ]
    key, tier = plan.steps[0], plan.steps[1]
    assert key.pipeline == tier.pipeline == (first.described(),)
    assert (
        key.says
        == "Check that the parameter /ml/pinecone/api-key is a SecureString, and keep its KMS key"
    )
    assert (key.select, key.capture) == (("", "", "", "KeyId"), first.held_as[0])
    assert (tier.select, tier.capture) == (("", "", "", "Tier"), first.held_as[1])
    assert plan.steps[2].capture == second.held_as[0]
    # A check runs them unapproved: each is a read keylineage writes.
    rotate_run.checkable(plan, HERE)
    # Retire writes no store, so it reads no parameter.
    retire = plan_for(PARAMETER, phase="retire", new_key="aaaaaaaa-0000-0000-0000-000000000002")
    assert not any(step.id.startswith("aws-parameter-") for step in retire.steps)


def test_a_parameter_named_with_its_account_is_written_only_from_that_account():
    plan = plan_for(SCOPED)
    assert plan.steps[0].id == "account-is-the-one-named"
    assert plan.steps[0].expect == "123456789012"
    assert plan.steps[1].says.endswith("in eu-west-1 is a SecureString, and keep its KMS key")
    with pytest.raises(PlanError, match="a plan writes to one AWS account"):
        plan_for(SCOPED, "aws-sm:[210987654321/eu-west-1]x")


@pytest.mark.parametrize(
    ("output", "take", "kept"),
    [
        ('{"KeyId": "alias/ml-keys", "Tier": "Advanced"}', "KeyId", "alias/ml-keys"),
        ('{"KeyId": "alias/ml-keys", "Tier": "Advanced"}', "Tier", "Advanced"),
    ],
)
def test_the_key_and_tier_are_taken_from_the_one_parameter(output, take, kept):
    assert choose(output, ("", "", "", take)) == kept
    # A parameter that is not there, or is no SecureString, is `null`: nothing to take, and the step fails.
    with pytest.raises(PlanError, match=f"the output has no {take}"):
        choose("null", ("", "", "", take))


@pytest.mark.parametrize(
    ("change", "why"),
    [
        (
            lambda c: c[:3] + c[5:],
            "of one parameter, by its exact name",
        ),  # no filter: every parameter
        (lambda c: (*c[:4], "Key=Name,Option=BeginsWith,Values=/ml", *c[5:]), "of one parameter"),
        (
            lambda c: (*c[:4], "Key=Name,Option=Equals,Values=file:///etc/x", *c[5:]),
            "of one parameter",
        ),
        (lambda c: (*c[:4], "Key=Name,Option=Equals,Values=-x", *c[5:]), "of one parameter"),
        (lambda c: (*c[:6], "Parameters", *c[7:]), "of one parameter"),
        (lambda c: (*c[:8], "text"), "of one parameter"),
        (lambda c: c[:7], "of one parameter"),  # no output named: the shell's own default
        (
            lambda c: ("aws", "secretsmanager", "describe-secret", "--secret-id", "x", *c[3:5]),
            "of one parameter",
        ),
        (
            lambda c: ("aws", "ssm", "get-parameter", "--name", "x"),
            "is not a read keylineage writes",
        ),
    ],
)
def test_a_check_runs_only_the_one_read_of_a_parameter_a_plan_makes(change, why):
    command = stores.parse(PARAMETER).described()
    assert rotate_run._unwritten(command, ("", None)) == ""
    assert why in rotate_run._unwritten(change(command), ("", None))


def test_a_credential_s_parameter_is_a_store_a_plan_writes_and_reads_back():
    document = {
        "$keylineage": "graph",
        "schema": SCHEMA,
        "nodes": [{"id": PARAMETER, "kind": "aws-ssm", "attrs": {}}],
        "edges": [
            {"src": entry, "dst": "credential:pinecone-prod", "kind": "copy-of"}
            for entry in ("databricks:ml/pinecone", PARAMETER)
        ],
        "gaps": [],
    }
    assert fanout.stores_of(document, "pinecone-prod") == (
        [PARAMETER, "databricks:ml/pinecone"],
        [],
    )


# --- Through real pipes -----------------------------------------------------------------------------


@pytest.fixture
def tools(tmp_path: Path, monkeypatch) -> Path:
    state = tmp_path / "stores"
    state.mkdir()
    programs = tmp_path / "bin"
    programs.mkdir()
    for name in ("pc", "vault", "aws"):
        program = programs / name
        program.write_text(f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(Path(__file__).parent)!r})\nimport fake_pinecone\nsys.exit(fake_pinecone.main())\n")  # fmt: skip
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_STORES", str(state))
    monkeypatch.setenv("VAULT_ADDR", HERE["VAULT_ADDR"])
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    return state


def parameter(kind: str = "SecureString", tier: str = "Advanced") -> dict:
    return {"Type": kind, "KeyId": "alias/ml-keys", "Tier": tier, "Value": "old", "Version": 4, "History": []}  # fmt: skip


def start(state: Path, parameters: dict) -> None:
    (state / "state.json").write_text(json.dumps({
        "keys": [{"id": OLD, "name": "prod", "project_id": PROJECT, "roles": ["ProjectEditor"]}],
        "vault": {"secret/ml/pinecone": {"api_key": "old"}}, "kv1": [], "databricks": {},
        "ssm": parameters,
    }))  # fmt: skip


def held(state: Path) -> dict:
    return json.loads((state / "state.json").read_text())


def calls(state: Path) -> list[list[str]]:
    return [json.loads(line) for line in (state / "log").read_text().splitlines()]


def planned(tmp_path: Path, capfd, *specs: str) -> tuple[Path, str]:
    plan = tmp_path / "plan.json"
    stores_given = [word for spec in specs for word in ("--store", spec)]
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", NAME, *stores_given, "--out", str(plan)]) == 0  # fmt: skip
    return plan, capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")


def test_introduce_writes_the_new_key_to_a_parameter_keeping_its_key_and_tier_and_copies_it_on(
    tools, tmp_path, capfd
):
    start(tools, {"/ml/pinecone/api-key": parameter()})
    plan, approved = planned(tmp_path, capfd, PARAMETER, VAULT)
    assert main(["rotate", "check", str(plan)]) == 0
    checked = capfd.readouterr().out
    assert "ok       aws-parameter-key-1 [read]: alias/ml-keys\n" in checked
    assert "ok       aws-parameter-tier-1 [read]: Advanced\n" in checked
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    out, err = capfd.readouterr()
    assert "ok       copy-to-store-2 [write]\n" in out
    stored = held(tools)["ssm"]["/ml/pinecone/api-key"]
    # The value piped in, not the text that names the pipe; and the parameter as it was in every other way.
    assert stored["Value"] == NEW_VALUE
    assert (stored["Type"], stored["KeyId"], stored["Tier"]) == ("SecureString", "alias/ml-keys", "Advanced")  # fmt: skip
    assert (stored["Version"], stored["History"]) == (5, ["old"])
    # Copied out of the parameter into Vault, decrypted only into the pipe.
    assert held(tools)["vault"]["secret/ml/pinecone"]["api_key"] == NEW_VALUE
    written = [c for c in calls(tools) if c[:3] == ["aws", "ssm", "put-parameter"]]
    assert written == [["aws", "ssm", "put-parameter", "--name", "/ml/pinecone/api-key", "--type", "SecureString", "--key-id", "alias/ml-keys", "--tier", "Advanced", "--overwrite", "--value", "file:///dev/stdin"]]  # fmt: skip
    # Nowhere but the stores: not on a command line, not in the plan, its log, or anything printed.
    assert NEW_VALUE not in (tools / "log").read_text()
    for path in (plan, Path(f"{plan}.log")):
        assert NEW_VALUE not in path.read_text()
    assert NEW_VALUE not in checked + out + err


def test_a_parameter_in_its_region_is_written_there_from_its_account(tools, tmp_path, capfd):
    start(tools, {"/ml/pinecone/api-key": parameter(tier="Standard")})
    plan, approved = planned(tmp_path, capfd, SCOPED)
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    capfd.readouterr()
    assert held(tools)["ssm"]["/ml/pinecone/api-key"]["Value"] == NEW_VALUE
    asked = [c for c in calls(tools) if c[0] == "aws"]
    assert [c[1:3] for c in asked] == [["sts", "get-caller-identity"], ["ssm", "describe-parameters"], ["ssm", "describe-parameters"], ["ssm", "put-parameter"]]  # fmt: skip
    assert all(c[3:5] == ["--region", "eu-west-1"] for c in asked[1:])
    assert asked[-1][-7:-3] == ["--key-id", "alias/ml-keys", "--tier", "Standard"]


@pytest.mark.parametrize(
    "parameters",
    [
        {},  # not there: put-parameter would make it, with the type the plan gives
        {"/ml/pinecone/api-key": parameter(kind="String")},  # a plain string is no place for a key
        {"/ml/pinecone/api-key": parameter(tier="Intelligent-Tiering")},
        {"/ml/pinecone/api-key": {**parameter(), "KeyId": "file:///etc/passwd"}},
    ],
)
def test_a_parameter_that_is_not_a_securestring_as_expected_stops_the_plan_before_a_key_is_made(
    tools, tmp_path, capfd, parameters
):
    start(tools, parameters)
    plan, approved = planned(tmp_path, capfd, PARAMETER)
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    assert "failed   aws-parameter-" in capfd.readouterr().out
    assert not any(c[:3] == ["pc", "api-key", "create"] for c in calls(tools))
    assert held(tools)["ssm"] == parameters


def test_a_key_made_that_could_not_be_written_to_a_parameter_is_deleted_again(
    tools, tmp_path, capfd
):
    start(tools, {"/ml/pinecone/api-key": parameter()})
    (tools / "fail").write_text("aws ssm put-parameter")
    plan, approved = planned(tmp_path, capfd, PARAMETER)
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    assert "ok       create-and-store/undo/delete-the-new-key [delete]" in capfd.readouterr().out
    assert [key["id"] for key in held(tools)["keys"]] == [OLD]
    assert held(tools)["ssm"]["/ml/pinecone/api-key"]["Value"] == "old"
