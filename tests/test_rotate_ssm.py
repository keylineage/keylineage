"""Parameter Store as a store a rotation writes: `aws-ssm:NAME`, a SecureString, written with the KMS key and tier it has.

The stand-in for `aws` (`fake_pinecone.py`) is a real program on the path, so the pipes are real. It
loads a `file://` value as the aws tool does, and stores any other as written: a write that sent the
literal text `file:///dev/stdin` would be seen. The new key is a planted string, and no test may
find it in anything keylineage prints or writes, or on any command line.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from pathlib import Path

import pytest
from fake_pinecone import NEW_VALUE, OLD, ORGANIZATION, PROJECT

from keylineage import verify
from keylineage.cli import main
from keylineage.model import SCHEMA
from keylineage.rotate import fanout, guard, recipes, stores
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import Plan, PlanError, Step, choose, fill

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
    assert [c[1:3] for c in asked] == [["configure", "get"], ["sts", "get-caller-identity"], ["ssm", "describe-parameters"], ["ssm", "describe-parameters"], ["ssm", "put-parameter"]]  # fmt: skip
    assert all(c[3:5] == ["--region", "eu-west-1"] for c in asked[2:])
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
        "alias/" + "k" * 250,  # 256 characters, as many as PutParameter takes
    ],
)
def test_a_kms_key_in_any_form_aws_gives_is_kept(key):
    assert re.fullmatch(stores.SSM_KEY, key)


@pytest.mark.parametrize(
    "key",
    ["alias/" + "k" * 251, "file:///etc/passwd", "-x", "alias/a b", "a=b", "'x'", "https://x", ""],
)
def test_a_kms_key_that_is_too_long_or_not_plain_is_not(key):
    assert not re.fullmatch(stores.SSM_KEY, key)


# --- The aws tool's history and its endpoint ---------------------------------------------------------


def test_a_profile_that_keeps_the_aws_history_stops_the_plan_before_any_step_check_or_apply(
    tools, tmp_path, capfd
):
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

    def run(pipeline, secret):
        asked.append(pipeline)
        return (True, "enabled", "") if "dev" in pipeline[0] else (False, "", "exit code 1")

    assert rotate_run.history_refusal(plan, run) == (
        "the aws profile dev keeps a history of what the aws tool sends and is answered (cli_history = enabled), "
        "which would keep the new key's value in ~/.aws/cli/history: turn it off "
        "(aws --profile dev configure set cli_history disabled) and run this again"
    )
    assert asked == [(("aws", "--profile", "dev", "configure", "get", "cli_history"),)]
    asked.clear()
    assert rotate_run.history_refusal(plan, lambda pipeline, secret: (asked.append(pipeline), (False, "", "exit code 1"))[1]) == ""  # fmt: skip
    # Each profile a value passes through, once; a read's is not asked.
    assert [p[0][2] for p in asked] == ["dev", "ops"]
    # A question that could not be answered stops the plan: whether the history is kept is not known.
    assert rotate_run.history_refusal(
        plan,
        lambda pipeline, secret: (
            False,
            "",
            "aws: [ERROR]: The config profile (dev) could not be found",
        ),
    ) == (
        "whether the aws profile dev keeps the aws tool's history could not be asked "
        "(aws --profile dev configure get cli_history): aws: [ERROR]: The config profile (dev) could not be found"
    )
    odd = Plan("r", "p", (), (step(("aws", "--profile", "-x", "ssm", "put-parameter")),))
    assert rotate_run.history_refusal(odd, run) == "the aws profile '-x' is not a plain name"
    # A plan with no aws program carrying a value asks nothing.
    assert (
        rotate_run.history_refusal(Plan("r", "p", (), (step(("vault", "kv", "patch")),)), run) == ""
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
    program.write_text(f"#!{sys.executable}\nimport json, os, sys\nopen({str(tmp_path / 'env')!r}, 'w').write(json.dumps(sorted(os.environ)))\nopen({str(tmp_path / 'argv')!r}, 'w').write(json.dumps(sys.argv[1:]))\nsys.stdout.write(open({str(said)!r}).read())\nsys.exit(int(os.environ.get('CODE', '0')))\n")  # fmt: skip
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("AWS_ENDPOINT_URL_SSM", "https://127.0.0.1:9")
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
    assert "AWS_ENDPOINT_URL_SSM" not in json.loads((tmp_path / "env").read_text())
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
