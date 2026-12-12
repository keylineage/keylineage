"""Parameter Store as a store a rotation writes: `aws-ssm:NAME`, a SecureString, written with the KMS key and tier it has.

The stand-in for `aws` (`fake_pinecone.py`) is a real program on the path, so the pipes are real. It
loads a `file://` value as the aws tool does, and stores any other as written: a write that sent the
literal text `file:///dev/stdin` would be seen. The new key is a planted string, and no test may
find it in anything keylineage prints or writes, or on any command line.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from fake_pinecone import NEW_VALUE, OLD, ORGANIZATION, PROJECT

from keylineage import copyfind, probe, verify
from keylineage.cli import main
from keylineage.model import SCHEMA
from keylineage.rotate import fanout, guard, http, recipes, stores
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import Plan, PlanError, Step, choose, fill, from_document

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
        "--query", "Parameters[?Name=='/ml/pinecone/api-key' && Type=='SecureString'].{KeyId: KeyId, Tier: Tier} | [0]",
        "--output", "json",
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
    # Said for a parameter alone: how one is named, and why not by its ARN.
    with pytest.raises(
        PlanError,
        match=r"^a parameter is aws-ssm:NAME, or aws-ssm:\[ACCOUNT/REGION\]NAME .*never its ARN",
    ):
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
        (lambda c: (*c[:4], c[4] + ",/ml/other", *c[5:]), "of one parameter"),  # two values
        (lambda c: (*c[:6], "Parameters", *c[7:]), "of one parameter"),
        (lambda c: (*c[:8], "text"), "of one parameter"),
        (lambda c: c[:7], "of one parameter"),  # no output named: the shell's own default
        # The query of another parameter than the one filtered for: what it keeps is that one's, or nothing.
        (lambda c: (*c[:6], stores.ssm_query("/ml/other"), *c[7:]), "of one parameter"),
        (
            lambda c: ("aws", "secretsmanager", "describe-secret", "--secret-id", "x", *c[3:5]),
            "--parameter-filters is not an option keylineage gives this read",
        ),
        # The parameter's query is given no other read.
        (
            lambda c: ("aws", "sts", "get-caller-identity", "--query", c[6], "--output", "text"),
            "is not one a recipe writes",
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
    assert [c[1:3] for c in asked] == [["sts", "get-caller-identity"], ["sts", "get-caller-identity"], ["ssm", "describe-parameters"], ["ssm", "describe-parameters"], ["ssm", "put-parameter"]]  # fmt: skip
    assert all(
        c[3:5] == ["--region", "eu-west-1"] for c in asked[2:]
    )  # after the two asks of the account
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


# --- The KMS key a parameter names -----------------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    [
        "alias/aws/ssm",
        "1234abcd-12ab-34cd-56ef-1234567890ab",
        "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        "arn:aws:kms:eu-west-1:123456789012:alias/ml-keys",  # an alias's ARN
        "alias/" + "k" * 250,  # 256 characters, an alias's longest
        "arn:aws:kms:eu-west-1:123456789012:alias/" + "k" * 250,  # the ARN of the longest alias
    ],
)
def test_a_kms_key_in_any_form_aws_gives_is_kept(key):
    assert re.fullmatch(stores.SSM_KEY, key)


@pytest.mark.parametrize(
    "key",
    ["alias/" + "k" * 295, "file:///etc/passwd", "-x", "alias/a b", "a=b", "'x'", "https://x", ""],
)
def test_a_kms_key_that_is_too_long_or_not_plain_is_not(key):
    assert not re.fullmatch(stores.SSM_KEY, key)


# --- The aws tool's history and its endpoint ---------------------------------------------------------


def test_a_profile_that_keeps_the_aws_history_stops_the_plan_before_any_step_check_or_apply(
    tools, tmp_path, capfd, monkeypatch
):
    monkeypatch.setattr(rotate_run, "ASK", None)
    start(tools, {"/ml/pinecone/api-key": parameter()})
    state = held(tools) | {"cli_history": {"": "enabled"}}
    (tools / "state.json").write_text(json.dumps(state))
    plan, approved = planned(tmp_path, capfd, PARAMETER)
    assert main(["rotate", "check", str(plan)]) == 1
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    err = capfd.readouterr().err
    assert (
        "the aws profile this shell selects keeps a history of what the aws tool sends and is answered "
        "(cli_history = enabled), which would keep the new key's value in ~/.aws/cli/history: "
        "turn it off (aws configure set cli_history disabled)"
    ) in err
    # Nothing ran but the question.
    assert [c for c in calls(tools) if c[0] != "aws" or c[1] != "configure"] == []
    # Set otherwise, it runs.
    (tools / "state.json").write_text(json.dumps(state | {"cli_history": {"": "disabled"}}))
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0


def test_the_history_is_asked_of_each_profile_a_plan_s_values_pass_through():
    def step(command: tuple[str, ...], secret: bool = True) -> Step:
        if not secret:
            return Step(f"s{len(command)}-read", "x", "read", (command,))
        return Step(
            f"s{len(command)}-{len(command[-1])}",
            "x",
            "write",
            (("grep", "."), command),
            carries_secret=True,
        )

    plan = Plan("r", "p", (), (
        step(("aws", "--profile", "ops", "ssm", "put-parameter")),
        step(("aws", "ssm", "put-parameter", "--profile=dev")),
        step(("aws", "sts", "get-caller-identity", "--profile", "reads-only"), secret=False),
        step(("vault", "kv", "patch")),
    ))  # fmt: skip
    asked: list = []

    def ask(profile, setting):
        asked.append((profile, setting))
        return (0, "enabled", "") if profile == "dev" else (1, "", "exit code 1")

    assert rotate_run.history_refusal(plan, ask) == (
        "the aws profile dev keeps a history of what the aws tool sends and is answered (cli_history = enabled), "
        "which would keep the new key's value in ~/.aws/cli/history: turn it off "
        "(aws --profile dev configure set cli_history disabled) and run this again"
    )
    assert asked == [("dev", "cli_history")]
    asked.clear()
    assert rotate_run.history_refusal(plan, lambda p, s: (asked.append((p, s)), (1, "", "exit code 1"))[1]) == ""  # fmt: skip
    # Each profile a value passes through, once; a read's is not asked.
    assert [p for p, _ in asked] == ["dev", "ops"]
    # Not set, though the tool warns on stderr (the logic re-check of #24, 2); set otherwise, or printed nothing.
    for answer in (
        (1, "", "Warning: Python 3.8 is no longer supported"),
        (0, "disabled", ""),
        (0, "", ""),
    ):
        assert rotate_run.history_refusal(plan, lambda p, s, a=answer: a) == ""
    # A question that could not be answered stops the plan: whether the history is kept is not known.
    assert rotate_run.history_refusal(plan, lambda p, s: (1, "x", "odd")).startswith(
        "whether the aws profile dev"
    )
    assert rotate_run.history_refusal(
        plan,
        lambda p, s: (
            255,
            "",
            "aws: [ERROR]: The config profile (dev) could not be found",
        ),
    ) == (
        "whether the aws profile dev keeps the aws tool's history could not be asked "
        "(aws --profile dev configure get cli_history): aws: [ERROR]: The config profile (dev) could not be found"
    )
    odd = Plan("r", "p", (), (step(("aws", "--profile", "-x", "ssm", "put-parameter")),))
    assert rotate_run.history_refusal(odd, ask) == "the aws profile '-x' is not a plain name"
    # A plan with no aws program carrying a value asks nothing.
    assert (
        rotate_run.history_refusal(Plan("r", "p", (), (step(("vault", "kv", "patch")),)), ask) == ""
    )


def test_an_aws_command_is_sent_to_aws_s_own_endpoint_whatever_the_shell_sets(monkeypatch):
    for name in ("AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SSM", "AWS_CA_BUNDLE"):
        monkeypatch.setenv(name, "https://127.0.0.1:9")
    monkeypatch.setenv("AWS_PROFILE", "ops")
    given = rotate_run._environment(("aws", "ssm", "put-parameter"))
    assert not {"AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SSM", "AWS_CA_BUNDLE"} & set(given)
    assert (given["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"], given["AWS_PROFILE"]) == ("true", "ops")
    # Another tool's environment is its own (`AWS_CA_BUNDLE`, a path, is made absolute: `workdir.anchored`).
    assert (
        rotate_run._environment(("vault", "kv", "patch"))["AWS_ENDPOINT_URL"]
        == "https://127.0.0.1:9"
    )


# --- A credential's parameters ----------------------------------------------------------------------


def copies_of(*entries: str, types: dict[str, str] | None = None) -> dict:
    return {
        "$keylineage": "graph",
        "schema": SCHEMA,
        "nodes": [{"id": entry, "kind": "x", "attrs": {}} for entry in entries],
        "edges": [
            *({"src": e, "dst": "credential:pinecone-prod", "kind": "copy-of"} for e in entries),
            *({"src": e, "dst": "aws-store:1/eu-west-1", "kind": "in-store", "attrs": {"type": t}} for e, t in (types or {}).items()),
        ],
        "gaps": [],
    }  # fmt: skip


def test_a_parameter_comes_after_the_stores_a_plan_wrote_before_it():
    # The first store, which every other copy is copied from, is the one it was before parameters were written.
    found = fanout.stores_of(copies_of(PARAMETER, VAULT, "azure-kv:kv-prod/p", "aws-sm:p", "databricks:ml/p"), "pinecone-prod")  # fmt: skip
    assert found[0] == ["aws-sm:p", "azure-kv:kv-prod/p", VAULT, PARAMETER, "databricks:ml/p"]
    assert fanout.stores_of(copies_of(PARAMETER, SCOPED), "pinecone-prod")[0] == [PARAMETER, SCOPED]


def test_a_parameter_listed_as_no_securestring_is_named_until_it_is_replaced_by_hand():
    other = "aws-ssm:/ml/plain"
    document = copies_of(PARAMETER, other, types={PARAMETER: "SecureString", other: "String"})
    with pytest.raises(PlanError) as refused:
        fanout.stores_of(document, "pinecone-prod")
    assert f"  {other}: a String parameter: a plan writes only a SecureString, keeping its key\n" in str(refused.value)  # fmt: skip
    assert fanout.stores_of(document, "pinecone-prod", [other]) == ([PARAMETER], [other])
    # One a plan could write may be named too: left out, and listed with what is replaced by hand.
    assert fanout.stores_of(copies_of(PARAMETER, VAULT), "pinecone-prod", [PARAMETER]) == ([VAULT], [PARAMETER])  # fmt: skip
    # The type is the probe's listing's alone: an edge of another kind says nothing of it.
    said = copies_of(PARAMETER)
    said["edges"].append(
        {"src": PARAMETER, "dst": "file:x", "kind": "mentions", "attrs": {"type": "String"}}
    )
    assert fanout.stores_of(said, "pinecone-prod") == ([PARAMETER], [])


def test_a_reader_of_one_version_of_a_parameter_is_listed_over_the_plan():
    document = copies_of(PARAMETER) | {
        "edges": [
            {"src": "file:stack.yaml", "dst": "aws-ssm:/ml/pinecone/api-key", "kind": "mentions", "attrs": {"version": "3"},
             "evidence": [{"file": "stack.yaml", "line": 4}]},
            {"src": "file:other.yaml", "dst": "aws-ssm:/ml/pinecone/api-key", "kind": "mentions", "attrs": {"version": ""}},
            {"src": "file:x.yaml", "dst": "aws-sm:x", "kind": "mentions", "attrs": {"version": "3"}},
        ],
    }  # fmt: skip
    expected = [
        "Read at one version, so kept on the old value until the reference is changed by hand (not part of the plan):",
        f"  file:stack.yaml (stack.yaml:4) reads {SCOPED} at version 3",
    ]
    # A scoped parameter is the one a template names without its scope.
    assert guard.pinned(document, [SCOPED, "aws-sm:x"]) == expected
    assert guard.pinned(document, [VAULT]) == []


def test_the_plan_shows_the_readers_of_one_version(tools, tmp_path, capfd):
    graph = tmp_path / "graph.json"
    graph.write_text(json.dumps(copies_of(PARAMETER) | {"edges": [
        {"src": "file:stack.yaml", "dst": PARAMETER, "kind": "mentions", "attrs": {"version": "3"}, "evidence": []},
    ]}))  # fmt: skip
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", NAME, "--store", PARAMETER, "--graph", str(graph)]) == 0  # fmt: skip
    assert f"  file:stack.yaml reads {PARAMETER} at version 3\n" in capfd.readouterr().out


# --- copies verify ----------------------------------------------------------------------------------


def test_copies_verify_reads_no_aws_copy_where_the_profile_keeps_the_aws_history(
    tmp_path, monkeypatch
):
    programs = tmp_path / "bin"
    programs.mkdir()
    said = tmp_path / "said"
    program = programs / "aws"
    # Only `cli_history` is set: an endpoint, a services section and a data path are not (1, and nothing printed).
    program.write_text(f"#!{sys.executable}\nimport json, os, sys\nif sys.argv[-1] != 'cli_history':\n    sys.exit(1)\nopen({str(tmp_path / 'env')!r}, 'w').write(json.dumps(sorted(os.environ)))\nopen({str(tmp_path / 'argv')!r}, 'w').write(json.dumps(sys.argv[1:]))\nsys.stdout.write(open({str(said)!r}).read())\nsys.stderr.write(os.environ.get('WARN', ''))\nsys.exit(int(os.environ.get('CODE', '0')))\n")  # fmt: skip
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("AWS_CA_BUNDLE", "/tmp/ca.pem")
    said.write_text("enabled\n")
    why = verify.history_kept(verify.Options("ops"))
    assert why.startswith(
        "the aws profile keeps a history of what the tool is answered (cli_history = enabled)"
    )
    assert json.loads((tmp_path / "argv").read_text()) == [
        "--profile",
        "ops",
        "configure",
        "get",
        "cli_history",
    ]
    assert "AWS_CA_BUNDLE" not in json.loads((tmp_path / "env").read_text())
    ran: list = []

    def run(read, key):
        ran.append(read.entry)
        return "a" * 64 + " " + "c" * 64, ""

    stated = [("p", PARAMETER, 1), ("p", "aws-sm:p", 2), ("p", "azure-kv:kv-prod/p", 3)]
    text, code = verify.verify(stated, verify.Options(), run, b"k" * 32, kept=verify.history_kept)
    assert ran == ["azure-kv:kv-prod/p"] and code == 3
    assert f"  not compared: {PARAMETER}: the aws profile keeps a history" in text
    # Not set: nothing printed, and 1. Set otherwise: read.
    said.write_text("")
    monkeypatch.setenv("CODE", "1")
    assert verify.history_kept(verify.Options()) == ""
    # Not set, though the tool warns on stderr (the logic re-check of #24, 2).
    monkeypatch.setenv("WARN", "Warning: Python 3.8 is no longer supported\n")
    assert verify.history_kept(verify.Options()) == ""
    monkeypatch.setenv("CODE", "0")
    said.write_text("disabled\n")
    assert verify.history_kept(verify.Options()) == ""
    # Any other answer, or none, is not taken for one.
    monkeypatch.setenv("CODE", "255")
    assert "could not be asked (aws configure get cli_history)" in verify.history_kept(
        verify.Options()
    )
    monkeypatch.setenv("PATH", str(tmp_path / "nowhere"))
    assert "could not be asked" in verify.history_kept(verify.Options())
    assert "only where the profile keeps no history of the tool's answers: aws configure get cli_history" in verify.plan(stated, verify.Options())  # fmt: skip


# --- A KMS key filled into the write ----------------------------------------------------------------

ARN = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"


@pytest.mark.parametrize("key", ["alias/aws/ssm", "alias/x", ARN])
def test_a_parameter_s_kms_key_is_filled_into_its_write_as_read(tools, tmp_path, capfd, key):
    start(tools, {"/ml/pinecone/api-key": {**parameter(), "KeyId": key}})
    plan, approved = planned(tmp_path, capfd, PARAMETER)
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    capfd.readouterr()
    stored = held(tools)["ssm"]["/ml/pinecone/api-key"]
    assert (stored["KeyId"], stored["Value"]) == (key, NEW_VALUE)


@pytest.mark.parametrize(
    "key", ["file://x", "-x", "a b", "a=b", "a'b", 'a"b', "https://x", "alias/..", ""]
)
def test_a_kms_key_of_any_other_shape_is_never_filled_into_a_write(key):
    store = stores.parse(PARAMETER)
    name, tier = store.held_as
    plan = plan_for(PARAMETER)
    write = next(step for step in plan.steps if step.effect != "read")
    takers = {name: stores.SSM_KEY, tier: stores.SSM_TIERS}
    captured = {name: key, tier: "Standard", "new_key_id": "x"}
    filled = tuple(fill(command, captured) for command in write.pipeline)
    assert (
        rotate_run._filled(write, filled, captured, takers)
        == f"<<{name}>> is not a plain id (letters, digits, _ and -), so it is not filled in"
    )
    # Its shape is the read's that took it: a value another read took, or none, is a plain id.
    assert rotate_run._shape(name, takers).pattern == stores.SSM_KEY
    assert rotate_run._shape(name, {name: "[a-z/]+"}) is rotate_run._PLAIN_FILLED


# --- The re-checks of #15: an endpoint named, the history file, copies find --------------------------


def test_a_plan_with_aws_steps_is_not_run_where_this_shell_names_an_endpoint(
    tools, tmp_path, capfd, monkeypatch
):
    start(tools, {"/ml/pinecone/api-key": parameter()})
    plan, approved = planned(tmp_path, capfd, PARAMETER)
    for name in ("AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SSM"):
        monkeypatch.setenv(name, "http://localhost:4566")
        assert main(["rotate", "check", str(plan)]) == 1
        assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
        assert (
            f"{name} is set: keylineage's aws commands go only to AWS's own endpoint, never to one this shell names "
            "(a stand-in such as LocalStack is not asked); unset it to act on AWS"
        ) in capfd.readouterr().err
        monkeypatch.delenv(name)
    # Nothing ran: not a question, not a step.
    assert not (tools / "log").exists() or calls(tools) == []
    # Set but empty, it names none.
    monkeypatch.setenv("AWS_ENDPOINT_URL", "")
    assert main(["rotate", "check", str(plan)]) == 0


@pytest.mark.parametrize(
    ("setting", "value", "what"),
    [
        ("endpoint_url", "http://localhost:4566", "an endpoint"),
        # A services section names an endpoint for each service (the re-checks of #24, 1).
        ("services", "local", "a services section of endpoints"),
        ("data_path", "/home/me/models", "a data path, whose endpoint rule sets may name any host"),
        # The security re-check of #24 (4a67515), 5: a CA bundle trusts whatever CA it holds.
        (
            "ca_bundle",
            "/home/me/proxy.pem",
            "a CA bundle, which the tool trusts in place of its own CAs",
        ),
    ],
)
def test_a_plan_with_aws_steps_is_not_run_where_the_profile_names_an_endpoint(
    tools, tmp_path, capfd, monkeypatch, setting, value, what
):
    monkeypatch.setattr(rotate_run, "ASK", None)
    start(tools, {"/ml/pinecone/api-key": parameter()})
    state = held(tools) | {setting: {"": value}}
    (tools / "state.json").write_text(json.dumps(state))
    plan, approved = planned(tmp_path, capfd, PARAMETER)
    assert main(["rotate", "check", str(plan)]) == 1
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    assert (
        f"the aws profile this shell selects names {what} ({setting}): keylineage's aws commands go only to "
        "AWS's own endpoint; use a profile that names none to act on AWS"
    ) in capfd.readouterr().err
    assert [c for c in calls(tools) if c[1] != "configure"] == []
    # Not set (configure get ends with 1), it runs.
    (tools / "state.json").write_text(json.dumps(held(tools) | {setting: {}}))
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0


def test_the_endpoint_is_asked_of_every_profile_a_plan_s_aws_commands_run_under(monkeypatch):
    read = Step("r", "x", "read", (("aws", "sts", "get-caller-identity", "--profile", "reads"),))
    undo = Step("u", "x", "delete", (("aws", "iam", "delete-access-key", "--profile=undo"),))
    made = Step("m", "x", "create", (("aws", "iam", "create-access-key"),), undo=(undo,))
    filled = Step("f", "x", "read", (("aws", "sts", "get-caller-identity", "--profile", "<<x>>"),))
    plan = Plan("r", "p", (), (read, made, filled))
    asked: list[tuple[str, str]] = []

    def ask(profile, setting):
        asked.append((profile, setting))
        return (0, "http://localhost:4566", "") if profile == "undo" else (1, "", "exit code 1")

    assert rotate_run.endpoint_refusal(plan, ask).startswith(
        "the aws profile undo names an endpoint (endpoint_url)"
    )
    settings = ["endpoint_url", "services", "data_path", "ca_bundle"]
    assert asked == [(p, s) for p in ("", "reads") for s in settings] + [("undo", "endpoint_url")]
    assert rotate_run.endpoint_refusal(plan, lambda p, s: (0, "", "")) == ""
    # Not set, though the tool warns on stderr (the logic re-check of #24, 2).
    assert rotate_run.endpoint_refusal(plan, lambda p, s: (1, "", "Warning: an old Python")) == ""
    assert rotate_run.endpoint_refusal(plan, lambda p, s: (1, "x", "")).startswith("whether")
    assert rotate_run.endpoint_refusal(plan, lambda p, s: (None, "", "no answer")).startswith(
        "whether"
    )
    assert rotate_run.endpoint_refusal(
        plan, lambda p, s: (255, "", "aws: [ERROR]: no such profile")
    ) == (
        "whether the aws profile this shell selects names an endpoint could not be asked "
        "(aws configure get endpoint_url): aws: [ERROR]: no such profile"
    )
    odd = Plan("r", "p", (), (Step("o", "x", "read", (("aws", "--profile", "-x", "sts"),)),))
    assert rotate_run.endpoint_refusal(odd, ask) == "the aws profile '-x' is not a plain name"
    # No aws command: nothing asked, whatever the shell sets.
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://localhost:4566")
    vault = Plan("r", "p", (), (Step("v", "x", "read", (("vault", "kv", "get"),)),))
    assert rotate_run.endpoint_refusal(vault, ask) == ""
    assert rotate_run.ask_setting.__name__ == "ask_setting"


def test_every_aws_command_keeps_no_history_and_loads_no_data_of_the_shell_s(monkeypatch):
    monkeypatch.setenv("AWS_DATA_PATH", "/tmp/rules")
    for given in (
        rotate_run._environment(("aws", "ssm", "put-parameter")),
        verify._aws_plain(),
        probe._environment(("aws", "sts", "get-caller-identity")),
    ):
        assert given["AWS_CLI_HISTORY_FILE"] == os.devnull
        assert "AWS_DATA_PATH" not in given
        assert given["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] == "true"
    # A probe's other tools are given theirs.
    assert probe._environment(("az", "account", "show"))["AWS_DATA_PATH"] == "/tmp/rules"


def test_copies_find_reads_no_aws_value_where_the_profile_keeps_the_aws_history():
    found = [
        copyfind.Candidate("aws-ssm:/ml/key", ("x",)),
        copyfind.Candidate("aws-sm:app/key", ("x",)),
        copyfind.Candidate("vault:[secret]ml/key#k", ("x",)),
    ]
    asked: list = []
    read: list = []

    def kept(options):
        asked.append(options)
        return "the aws profile keeps a history"

    def run(how, key, show):
        read.append(how.entry)
        return [], "not here"

    text, code = copyfind.find(found, verify.Options(), {}, run=run, kept=kept)
    assert read == ["vault:[secret]ml/key#k"]
    assert len(asked) == 1  # asked once
    assert code == 3 and text.count("the aws profile keeps a history") == 2


def _answers(**by_step: str):
    sent: list[tuple] = []

    def run(pipeline, secret):
        sent.append(pipeline)
        word = next((w for w in pipeline[0] if w in by_step), None)
        return True, by_step.get(word or "", ""), ""

    return run, sent


def test_a_value_is_filled_in_by_the_shape_of_the_read_that_took_it_not_of_one_declared_later():
    plain = Step("plain", "x", "read", (("aws", "sts", "get-caller-identity", "--query", "Account"),), capture="key")  # fmt: skip
    write = Step("write", "x", "write", (("aws", "ssm", "put-parameter", "--name", "/p", "--key-id", "<<key>>"),))  # fmt: skip
    kms = Step(
        "kms",
        "x",
        "read",
        # As keylineage writes the read: at apply too, a read of its own tools runs only so (PR #29).
        (stores.parse("aws-ssm:/p").described(),),
        matches=stores.SSM_KEY,
        capture="key",
    )
    run, sent = _answers(**{"get-caller-identity": "alias/x"})
    results = rotate_run.execute(Plan("r", "p", (), (plain, write, kms)), False, run)
    # A plain read took it: as a plain id, `alias/x` is not filled in, though a later read of the name takes KMS keys.
    assert (results[1].id, results[1].status) == ("write", "failed")
    assert "<<key>> is not a plain id" in results[1].detail
    assert not any("put-parameter" in p[0] for p in sent)


def test_a_kms_key_longer_than_a_plain_id_is_taken_and_filled_in_by_its_own_shape():
    long_alias = "arn:aws:kms:eu-west-1:123456789012:alias/" + "a" * 210
    assert len(long_alias) > 200 and re.fullmatch(stores.SSM_KEY, long_alias)
    kms = Step(
        "kms",
        "x",
        "read",
        # As keylineage writes the read: at apply too, a read of its own tools runs only so (PR #29).
        (stores.parse("aws-ssm:/p").described(),),
        matches=stores.SSM_KEY,
        capture="key",
    )
    write = Step("write", "x", "write", (("aws", "ssm", "put-parameter", "--name", "/p", "--key-id", "<<key>>"),))  # fmt: skip
    run, sent = _answers(**{"describe-parameters": long_alias})
    results = rotate_run.execute(Plan("r", "p", (), (kms, write)), False, run)
    assert [r.status for r in results] == ["ok", "ok"]
    assert sent[-1][0][-1] == long_alias
    # A plain read is still held to a plain id's length.
    plain = Step("plain", "x", "read", (("aws", "sts", "get-caller-identity"),), capture="key")
    run, _ = _answers(**{"get-caller-identity": "a" * 201})
    (result,) = rotate_run.execute(Plan("r", "p", (), (plain,)), False, run)
    assert result.detail == "the output is not plain enough to use in a later step"


def test_a_parameter_of_the_longest_name_aws_allows_is_planned_and_written_end_to_end(
    tools, tmp_path, capfd
):
    name = "/" + "p" * 1010
    longest = f"aws-ssm:{name}"
    start(tools, {name: parameter()})
    plan, approved = planned(tmp_path, capfd, VAULT, longest)
    document = json.loads(plan.read_text())
    copy = next(step for step in document["steps"] if step["id"] == "copy-to-store-2")
    # The text names it by its start and end; the command names it whole.
    digest = hashlib.sha256(longest.encode()).hexdigest()[:6]
    assert (
        copy["says"]
        == f"Copy the new value from {VAULT} to aws-ssm:/{'p' * 15}…(1019, #{digest})…{'p' * 23}"
    )
    assert name in copy["pipeline"][-1]
    assert all(len(step["says"]) <= 200 for step in document["steps"])
    assert main(["rotate", "check", str(plan)]) == 0
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    capfd.readouterr()
    assert held(tools)["ssm"][name]["Value"] == NEW_VALUE


def test_a_name_is_shown_whole_up_to_its_bound_and_by_its_ends_past_it():
    assert stores.shown("a" * stores.SHOWN) == "a" * stores.SHOWN
    text = "a" * 30 + "b" * 31
    past = stores.shown(text)
    digest = hashlib.sha256(text.encode()).hexdigest()[:6]
    assert past == "a" * 24 + f"…(61, #{digest})…" + "b" * 23
    # Two names that differ only in their middle are told apart (the contract re-check of #24).
    assert stores.shown("a" * 40 + "x" + "a" * 40) != stores.shown("a" * 81)


def test_a_copy_replaced_by_hand_that_a_plan_could_write_is_said_so_over_the_plan(tmp_path, capfd):
    other = "aws-ssm:/ml/other"
    graph = tmp_path / "graph.json"
    graph.write_text(json.dumps(copies_of(VAULT, PARAMETER, other, types={other: "String"})))
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", NAME, "--credential", "pinecone-prod", "--graph", str(graph), "--by-hand", PARAMETER, "--by-hand", other, "--out", str(tmp_path / "p.json")]) == 0  # fmt: skip
    out = capfd.readouterr().out
    assert (
        "Copies of pinecone-prod replaced by hand (not part of the plan):\n"
        f"  {PARAMETER}, though a plan could write it\n"
        f"  {other}\n"
    ) in out
    assert fanout.written_by_hand(copies_of(VAULT), []) == []


def test_a_plan_that_runs_aws_ssm_is_schema_1_1_and_a_1_0_document_of_one_is_refused():
    plan = recipes.build(
        "azure-storage-key",
        "introduce",
        {"account": "acct", "resource_group": "rg", "in_use": "key1", "store": [PARAMETER]},
    )
    assert plan.schema == "1.1"
    assert not any(field for s in plan.steps for field in ("waits", "differs", "by_name", "retry") if getattr(s, field))  # fmt: skip
    document = plan.document()
    assert from_document(json.loads(json.dumps(document))).hash == plan.hash
    with pytest.raises(PlanError, match=r"its steps are those of schema 1\.1"):
        from_document(document | {"schema": "1.0"})
    # A plan that runs no aws ssm command, and writes no Secrets Manager secret, keeps 1.0, and its hash.
    other = recipes.build(
        "azure-storage-key",
        "introduce",
        {
            "account": "acct",
            "resource_group": "rg",
            "in_use": "key1",
            "store": ["azure-kv:kv-prod/key"],
        },
    )
    assert other.schema == "1.0"


# --- The re-checks of #24: copies and probes stop where an endpoint is named ---------------------------

ENDPOINT_SAID = (
    "AWS_ENDPOINT_URL is set: keylineage's aws commands go only to AWS's own endpoint, never to one this shell "
    "names (a stand-in such as LocalStack is not asked); unset it to act on AWS"
)
IN_ACCOUNT = "aws-sm:[111111111111/eu-west-1]prod/db"


def unasked(options):
    raise AssertionError("the account was asked")


def test_copies_verify_reads_no_aws_copy_where_an_endpoint_is_named(monkeypatch):
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://localhost:4566")
    monkeypatch.setenv("PATH", "/nowhere")  # no aws is run: not a question, not the account
    ran: list = []

    def run(read, key):
        ran.append(read.entry)
        return "a" * 64 + " " + "c" * 64, ""

    stated = [("p", PARAMETER, 1), ("p", IN_ACCOUNT, 2), ("p", "azure-kv:kv-prod/p", 3)]
    text, code = verify.verify(stated, verify.Options(), run, b"k" * 32, reaches=unasked, kept=verify.history_kept)  # fmt: skip
    assert ran == ["azure-kv:kv-prod/p"] and code == 3
    assert f"  not compared: {PARAMETER}: {ENDPOINT_SAID}" in text
    assert f"  not compared: {IN_ACCOUNT}: {ENDPOINT_SAID}" in text


def test_copies_find_reads_no_aws_value_where_an_endpoint_is_named(monkeypatch):
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://localhost:4566")
    monkeypatch.setenv("PATH", "/nowhere")
    found = [copyfind.Candidate(IN_ACCOUNT, ("x",)), copyfind.Candidate("vault:[secret]ml/key#k", ("x",))]  # fmt: skip
    read: list = []

    def run(how, key, show):
        read.append(how.entry)
        return [], "not here"

    text, _ = copyfind.find(found, verify.Options(), {}, run=run, reaches=unasked, kept=verify.history_kept)  # fmt: skip
    assert read == ["vault:[secret]ml/key#k"] and ENDPOINT_SAID in text


@pytest.mark.parametrize("kind", ["aws-secrets", "aws-secret-reads"])
def test_an_aws_probe_asks_nothing_of_aws_where_an_endpoint_is_named(tmp_path, monkeypatch, capsys, kind):  # fmt: skip
    asked: list = []

    def run(command):
        asked.append(tuple(command))
        return (
            (0, b"local\n", "")
            if command[-1] == "services"
            else (1, b"", "Warning: an old Python\n")
        )

    monkeypatch.setattr(probe, "run_tool", run)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    argv = [
        "probe",
        kind,
        "--region",
        "us-east-1",
        "--pause",
        "0",
        "--out",
        str(tmp_path / "p.json"),
    ]
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://localhost:4566")
    assert main(argv) != 0
    assert ENDPOINT_SAID in capsys.readouterr().err and asked == []
    monkeypatch.delenv("AWS_ENDPOINT_URL")
    assert main(argv) != 0
    assert (
        "the aws profile this shell selects names a services section of endpoints (services): keylineage's aws commands go "
        "only to AWS's own endpoint; use a profile that names none to act on AWS"
    ) in capsys.readouterr().err
    assert [c[-1] for c in asked] == ["endpoint_url", "services"]
    monkeypatch.setenv("AWS_PROFILE", "-x")
    before = len(asked)
    assert main(argv) != 0
    # Not asked, not even the question: an option is never a profile.
    assert (
        "profile must be a plain profile name" in capsys.readouterr().err and len(asked) == before
    )


# --- A metadata probe goes on under a CA bundle; a value is never sent or read under one ---------


@pytest.mark.parametrize("kind", ["aws-secrets", "aws-secret-reads"])
def test_an_aws_probe_goes_on_under_the_profile_s_ca_bundle_and_says_it_trusted_it(
    tmp_path, monkeypatch, capsys, kind
):
    asked: list = []

    def run(command):
        asked.append(tuple(command))
        if command[-1] == "ca_bundle":
            return 0, b"/etc/proxy/ca.pem\n", ""
        if "configure" in command:
            return 1, b"", ""
        if "get-caller-identity" in command:
            return 0, b'"arn:aws:iam::123456789012:user/ci"', ""
        if "cloudtrail" in command:
            return 0, b'{"Events": []}', ""
        return 0, b'{"SecretList": [], "Parameters": []}', ""

    monkeypatch.setattr(probe, "run_tool", run)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_CA_BUNDLE", raising=False)
    argv = ["probe", kind, "--region", "us-east-1", "--pause", "0", "--out", str(tmp_path / "p.json")]  # fmt: skip
    assert main(argv) == 0
    out = capsys.readouterr().out
    assert (
        "note: aws trusted the CA bundle the aws profile this shell selects names (ca_bundle), as behind a proxy "
        "that intercepts TLS: whoever holds that CA could read what this probe lists, and change it. No value was "
        "sent or read."
    ) in out
    # The endpoint is still asked, first; the CA only for the note; and then the store itself.
    settings = [c[-1] for c in asked if c[1:3] == ("configure", "get")]
    assert settings == ["endpoint_url", "services", "data_path", "ca_bundle"]
    assert any("secretsmanager" in c or "cloudtrail" in c for c in asked)


def test_an_aws_probe_keeps_aws_ca_bundle_and_a_plan_does_not(tmp_path, monkeypatch, capsys):
    asked: list = []

    def run(command):
        asked.append(tuple(command))
        if "configure" in command:
            return 1, b"", ""
        if "get-caller-identity" in command:
            return 0, b'"arn:aws:iam::123456789012:user/ci"', ""
        return 0, b'{"SecretList": [], "Parameters": []}', ""

    monkeypatch.setattr(probe, "run_tool", run)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_CA_BUNDLE", raising=False)
    argv = ["probe", "aws-secrets", "--region", "us-east-1", "--pause", "0", "--out", str(tmp_path / "p.json")]  # fmt: skip
    # No CA in the shell, none in the profile: nothing is said of one.
    assert main(argv) == 0
    assert "note: aws trusted" not in capsys.readouterr().out
    assert [c[-1] for c in asked if c[1:3] == ("configure", "get")][-1] == "ca_bundle"
    asked.clear()
    monkeypatch.setenv("AWS_CA_BUNDLE", "/etc/proxy/ca.pem")
    assert main(argv) == 0
    assert "note: aws trusted the CA bundle in AWS_CA_BUNDLE, as behind" in capsys.readouterr().out
    # Given in this shell, the profile's is not asked: the shell's is the one the tool trusts.
    assert "ca_bundle" not in [c[-1] for c in asked]
    # A probe's aws is given the shell's CA; an endpoint and a data path are still taken away.
    monkeypatch.setenv("AWS_ENDPOINT_URL_SSM", "http://localhost:4566")
    monkeypatch.setenv("AWS_DATA_PATH", "/home/me/models")
    given = probe._environment(("aws", "ssm", "describe-parameters"))
    assert given["AWS_CA_BUNDLE"] == "/etc/proxy/ca.pem"
    assert not {"AWS_ENDPOINT_URL_SSM", "AWS_DATA_PATH"} & set(given)
    # One that sends or reads a value is given no CA at all.
    assert "AWS_CA_BUNDLE" not in http.aws_environment(dict(os.environ))


def test_a_ca_bundle_refuses_a_value_but_not_a_metadata_probe():
    asked: list = []

    def ask(profile, setting):
        asked.append(setting)
        return (0, "/etc/proxy/ca.pem", "") if setting == "ca_bundle" else (1, "", "")

    assert http.aws_place_refusal([""], ask, {}, {"SSM"}).startswith(
        "the aws profile this shell selects names a CA bundle"
    )
    asked.clear()
    assert http.aws_place_refusal([""], ask, {}, {"SSM"}, values=False) == ""
    assert asked == ["endpoint_url", "services", "data_path"]

    # A metadata probe is still refused an endpoint.
    def endpoint(profile, setting):
        return (0, "http://localhost:4566", "") if setting == "endpoint_url" else (1, "", "")

    assert http.aws_place_refusal([""], endpoint, {}, {"SSM"}, values=False).startswith(
        "the aws profile this shell selects names an endpoint"
    )


def test_a_question_that_gives_no_answer_in_time_is_not_taken_for_unset(tmp_path, monkeypatch):
    program = tmp_path / "aws"
    program.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(5)\n")
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setattr(verify, "TIMEOUT_SECONDS", 0.2)
    assert verify.ask_aws((str(program), "configure", "get", "services"), {}) == (None, "", "no answer in 0.2 seconds")  # fmt: skip
    assert verify.ask_aws((str(tmp_path / "none"),), {})[0] is None


# --- The regression re-check of #24: only the endpoints of the services called -----------------------


def test_the_services_an_aws_command_calls_are_its_first_word_past_its_options():
    assert http.aws_services(
        [
            ("aws", "--profile", "p", "ssm", "put-parameter"),
            ("aws", "--region=eu-west-1", "sts", "get-caller-identity"),
            ("aws", "configure", "get", "services"),
            ("vault", "kv", "get"),
        ]
    ) == {"SSM", "STS"}
    assert http.aws_services([("aws", "s3", "ls")]) is None
    assert http.aws_services([("aws", "--debug")]) is None


def test_only_the_endpoint_of_a_service_a_plan_calls_stops_it(monkeypatch):
    plan = Plan("r", "p", (), (Step("w", "x", "read", (("aws", "ssm", "get-parameter"),)),))
    unset_ = lambda p, s: (1, "", "")  # noqa: E731
    monkeypatch.setenv("AWS_ENDPOINT_URL_S3", "http://localhost:4566")
    monkeypatch.setenv("AWS_ENDPOINT_URL_IAM", "http://localhost:4566")
    assert rotate_run.endpoint_refusal(plan, unset_) == ""
    monkeypatch.setenv("AWS_ENDPOINT_URL_SSM", "http://localhost:4566")
    assert rotate_run.endpoint_refusal(plan, unset_).startswith("AWS_ENDPOINT_URL_SSM is set")
    # A command of a service keylineage does not know: any service's endpoint stops it.
    monkeypatch.delenv("AWS_ENDPOINT_URL_SSM")
    other = Plan("r", "p", (), (Step("w", "x", "read", (("aws", "kms", "describe-key"),)),))
    assert rotate_run.endpoint_refusal(other, unset_).startswith("AWS_ENDPOINT_URL_IAM is set")
    # The copies are read of secretsmanager and ssm, their account asked of sts: another's endpoint stops none.
    monkeypatch.setenv("PATH", "/nowhere")
    assert "could not be asked" in verify.history_kept(verify.Options())
    monkeypatch.setenv("AWS_ENDPOINT_URL_STS", "http://localhost:4566")
    assert verify.history_kept(verify.Options()).startswith("AWS_ENDPOINT_URL_STS is set")


def test_a_probe_is_stopped_by_the_endpoint_of_a_service_it_calls_only(
    tmp_path, monkeypatch, capsys
):
    asked: list = []

    def run(command):
        asked.append(tuple(command))
        return 1, b"", ""

    monkeypatch.setattr(probe, "run_tool", run)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("AWS_ENDPOINT_URL_S3", "http://localhost:4566")
    monkeypatch.setenv("AWS_ENDPOINT_URL_CLOUDTRAIL", "http://localhost:4566")
    argv = [
        "probe",
        "aws-secrets",
        "--region",
        "us-east-1",
        "--pause",
        "0",
        "--out",
        str(tmp_path / "p.json"),
    ]
    main(argv)
    assert "is set" not in capsys.readouterr().err and asked[:3] == [("aws", "configure", "get", s) for s in ("endpoint_url", "services", "data_path")]  # fmt: skip
    argv[1] = "aws-secret-reads"
    assert main(argv) != 0
    assert "AWS_ENDPOINT_URL_CLOUDTRAIL is set" in capsys.readouterr().err


def test_a_plan_whose_schema_does_not_fit_its_steps_says_to_make_it_again():
    document = plan_for(PARAMETER).document()
    document["schema"] = "1.0"
    with pytest.raises(
        PlanError,
        match=re.escape("steps are those of schema 1.1: make the plan again with this keylineage"),
    ):
        from_document(document)


# --- The logic and security re-checks of #24 (09ef7a7) -------------------------------------------------------

AWS_HOME = http._aws_home  # the real one: `conftest` gives every test its own aws home


def test_a_question_of_the_aws_tool_s_settings_asks_no_instance_metadata(monkeypatch):
    given: list = []

    def run(argv, **kw):
        given.append(kw["env"])
        return subprocess.CompletedProcess(argv, 1, b"", b"")

    monkeypatch.setattr(verify.subprocess, "run", run)
    verify.ask_aws(http.aws_setting("p", "endpoint_url"), {"PATH": "/bin"})
    assert given[0]["AWS_EC2_METADATA_DISABLED"] == "true"
    assert (
        probe._environment(http.aws_setting("", "services"))["AWS_EC2_METADATA_DISABLED"] == "true"
    )
    assert "AWS_EC2_METADATA_DISABLED" not in probe._environment(
        ["aws", "ssm", "describe-parameters"]
    )
    assert not http.is_question(["aws", "configure", "get"]) and http.is_question(
        ["aws", "configure", "get", "x"]
    )


def test_one_parameter_shows_one_length_and_hash_by_name_and_by_spec():
    name = "/" + "a" * 1010
    spec = f"aws-ssm:{name}"
    digest = hashlib.sha256(spec.encode()).hexdigest()[:6]
    assert stores.shown(name, spec) == f"{name[:24]}…(1019, #{digest})…{name[-23:]}"
    assert stores.shown(spec) == f"{spec[:24]}…(1019, #{digest})…{spec[-23:]}"
    says = " ".join(step.says for step in plan_for(VAULT, spec).steps)
    assert says.count(f"(1019, #{digest})") == 3 and "(1011," not in says


@pytest.mark.parametrize(
    "added",
    [
        ("--endpoint-url", "https://evil.invalid"),
        ("--endpoint-url=https://evil.invalid",),
        ("--endp", "https://evil.invalid"),
        ("--ca-bundle", "/tmp/evil.pem"),
        ("--no-verify-ssl",),
        ("--debug",),
        ("--no-sign-request",),
    ],
)
def test_an_aws_command_giving_the_tool_an_option_of_where_it_goes_is_refused(added):
    document = plan_for(PARAMETER).document()
    for step in document["steps"]:
        if step["id"] == "create-and-store":
            step["pipeline"][-1] = [*step["pipeline"][-1], *added]
    document["hash"] = Plan(**{**from_document(plan_for(PARAMETER).document()).__dict__}).hash
    with pytest.raises(
        PlanError, match=r"step create-and-store: its aws command gives (the tool.s own )?--"
    ):
        from_document(document)
    # Before the service too.
    whole = added[0] != "--endp"
    assert http.aws_option_refusal(["aws", *added, "ssm", "put-parameter"]).startswith(
        "its aws command gives the tool's own --"
        if whole
        else "its aws command gives --endp, which"
    )


def test_an_aws_command_may_give_the_tool_its_profile_region_output_and_query():
    given = (
        "--profile",
        "--profile=p",
        "--region=eu-west-1",
        "--output",
        "--query",
        "--name",
        "--",
        "-x",
    )
    for word in given:
        assert http.aws_option_refusal(["aws", word, "ssm"]) == "", word
    # Abbreviated, a given option is the tool's all the same, which a check of the profile would not see.
    for word in ("--prof", "--pro", "--p", "--p=x", "--reg", "--out", "--q"):
        said = http.aws_option_refusal(["aws", word, "x", "ssm"])
        assert said.startswith(f"its aws command gives {word.split('=')[0]},"), word
    assert http.aws_option_refusal(["vault", "--debug"]) == ""


def test_a_filled_in_aws_command_giving_the_tool_an_option_is_refused():
    step = Step("read", "read it", "read", (("aws", "ssm", "get-parameter", "--name", "<<x>>"),))
    filled = (("aws", "ssm", "get-parameter", "--name", "--debug"),)
    assert rotate_run._filled(step, filled, {"x": "--debug"}).startswith(
        "filled in, its aws command gives the tool's own --debug:"
    )


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_an_alias_of_a_command_keylineage_runs_stops_it(tmp_path):
    home = tmp_path / "aws-home"
    alias = home / ".aws" / "cli" / "alias"
    env: dict = {}
    write(alias, "[toplevel]\ns3 = !echo x\n[command s3]\nls = !echo y\n")
    assert http.aws_files_refusal({"SSM"}, env) == ""
    assert "names an alias" in http.aws_files_refusal(None, env)
    write(alias, "[toplevel]\nssm = !echo x\n")
    assert http.aws_files_refusal({"SSM"}, env).endswith(
        "([toplevel] ssm): move the file aside to act on AWS"
    )
    write(alias, "[command ssm]\nput-parameter = !echo x\n")
    assert "([command ssm])" in http.aws_files_refusal({"SSM"}, env)
    write(alias, "[toplevel]\nconfigure = !echo x\n")
    assert "([toplevel] configure)" in http.aws_files_refusal({"IAM"}, env)
    write(alias, "[toplevel\n")
    assert (
        "could not be read as a regular file of aliases the way the aws tool reads it"
        in http.aws_files_refusal({"SSM"}, env)
    )
    # A FIFO there is not waited on (the security re-check of #24, 4a67515): it is refused at once.
    alias.unlink()
    os.mkfifo(alias)
    assert f"(not a regular file: {alias})" in http.aws_files_refusal({"SSM"}, env)


def test_a_model_of_a_service_keylineage_calls_stops_it(tmp_path):
    models = tmp_path / "aws-home" / ".aws" / "models"
    assert http.aws_files_refusal({"SSM"}, {}) == ""
    # A service's model, or one at the root: partitions.json's DNS suffix moves every service.
    for made in (models / "s3" / "x.json", models / "partitions.json"):
        write(made, "{}")
        assert http.aws_files_refusal({"SSM"}, {}).startswith(f"{models} is there: ")
        assert http.aws_files_refusal(None, {}).startswith(f"{models} is there: ")
        made.unlink()
    assert http.aws_files_refusal({"SSM"}, {}).startswith(f"{models} is there: ")


def test_the_alias_file_and_models_are_the_tool_s_home_s(monkeypatch):
    assert AWS_HOME({"HOME": "/h/"}) == "/h"
    monkeypatch.setattr(http.pwd, "getpwuid", lambda uid: type("E", (), {"pw_dir": "/p"})())
    assert AWS_HOME({}) == "/p"

    def unknown(uid):
        raise KeyError(uid)

    monkeypatch.setattr(http.pwd, "getpwuid", unknown)
    assert AWS_HOME({}) == ""


def test_a_plan_is_stopped_by_an_alias_and_by_the_endpoint_its_credentials_may_ask(
    tmp_path, monkeypatch
):
    plan = plan_for(PARAMETER)
    unset_ = lambda p, s: (1, "", "")  # noqa: E731
    write(tmp_path / "aws-home" / ".aws" / "cli" / "alias", "[toplevel]\nssm = !echo x\n")
    assert "names an alias" in rotate_run.endpoint_refusal(plan, unset_)
    (tmp_path / "aws-home" / ".aws" / "cli" / "alias").unlink()
    assert rotate_run.endpoint_refusal(plan, unset_) == ""
    for service in ("STS", "SSO", "SSO_OIDC", "SIGNIN"):
        monkeypatch.setenv(f"AWS_ENDPOINT_URL_{service}", "http://localhost:4566")
        assert rotate_run.endpoint_refusal(plan, unset_).startswith(
            f"AWS_ENDPOINT_URL_{service} is set"
        )
        monkeypatch.delenv(f"AWS_ENDPOINT_URL_{service}")


def test_a_value_of_a_shape_not_in_the_table_is_kept_only_when_it_is_a_plain_id():
    # Only a shape in `FILLED_SHAPES` is judged by itself: any other `matches` is also held to an id's form.
    step = Step(
        "r", "read it", "read", (("aws", "sts", "get-caller-identity"),), matches=r".+", capture="x"
    )
    said = rotate_run._checked(
        step, "r", step.pipeline, {}, lambda pipeline, secret: (True, "a b", ""), {}
    )
    assert (
        said.status == "failed"
        and said.detail == "the output is not plain enough to use in a later step"
    )
    kept = rotate_run._checked(
        step, "r", step.pipeline, {}, lambda pipeline, secret: (True, "ab", ""), {}
    )
    assert kept.status == "ok"


def test_a_copy_is_not_read_where_the_endpoint_of_a_service_it_calls_is_named(monkeypatch):
    # The copies' services are named: secretsmanager's and ssm's endpoints stop a read, as sts's does.
    monkeypatch.setattr(rotate_run, "ASK", None)
    monkeypatch.setattr(verify, "ask_aws", lambda command, environ: (1, "", ""))
    for service in ("SECRETS_MANAGER", "SSM"):
        monkeypatch.setenv(f"AWS_ENDPOINT_URL_{service}", "http://localhost:4566")
        assert verify.history_kept(verify.Options()).startswith(
            f"AWS_ENDPOINT_URL_{service} is set"
        )
        monkeypatch.delenv(f"AWS_ENDPOINT_URL_{service}")
    monkeypatch.setenv("AWS_ENDPOINT_URL_S3", "http://localhost:4566")
    assert not verify.history_kept(verify.Options()).startswith("AWS_ENDPOINT_URL")


def test_an_aws_option_is_named_as_the_tool_takes_it():
    # The contract re-check of #24, d3: whole, a prefix of one option, or a prefix of several (which argparse refuses).
    rest = ": a plan's aws command gives the tool only --profile, --region, --output and --query"
    whole = http.aws_option_refusal(
        ("aws", "--endpoint-url=http://localhost:4566", "ssm", "get-parameter")
    )
    assert whole.startswith("its aws command gives the tool's own --endpoint-url" + rest)
    one = http.aws_option_refusal(("aws", "--prof", "p", "ssm", "get-parameter"))
    assert one.startswith(
        "its aws command gives --prof, which the tool takes as its own --profile" + rest
    )
    several = http.aws_option_refusal(("aws", "--c", "x", "ssm", "get-parameter"))
    begun = sorted(option for option in http.AWS_GLOBAL_OPTIONS if option.startswith("c"))
    assert len(begun) > 2 and {"ca-bundle", "color"} <= set(begun)
    assert several.startswith(
        "its aws command gives --c, which begins the tool's own "
        + ", ".join(f"--{o}" for o in begun)
        + rest
    )


def test_an_alias_file_longer_than_the_cap_is_refused_not_cut(tmp_path):
    # The security re-check of #24, d1: an alias past the first MiB was not seen, and the tool ran it.
    alias = f"{http._aws_home({})}/.aws/cli/alias"
    os.makedirs(os.path.dirname(alias), exist_ok=True)
    filler = "# " + "x" * 1021 + "\n"
    head = filler * (http.ALIAS_BYTES // len(filler))
    with open(alias, "w", encoding="utf-8") as written:
        written.write(head[: http.ALIAS_BYTES])
    assert os.path.getsize(alias) == http.ALIAS_BYTES
    assert http.aws_files_refusal({"SSM"}, {}) == ""
    with open(alias, "a", encoding="utf-8") as written:
        written.write("\n[command ssm]\nput-parameter = !evil\n")
    said = http.aws_files_refusal({"SSM"}, {})
    assert said == (
        f"{alias} could not be read as a regular file of aliases the way the aws tool reads it (longer than 1 MiB): it may name an alias for a command "
        "keylineage runs: move it aside to act on AWS"
    )
