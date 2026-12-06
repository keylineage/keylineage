"""`rotate plan --link-names`: the new key under its standardized name beside every store, as each store spells it."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest
from fake_pinecone import NEW_VALUE, OLD, ORGANIZATION, PROJECT

from keylineage.cli import main
from keylineage.rotate import recipes, stores
from keylineage.rotate import run as rotate_run

HERE = {"VAULT_ADDR": "https://vault.example.com:8200"}
NAME = "PINECONE__PROD__PROJECT_EDITOR__V1"
TWIN = "PINECONE__PROD__PROJECT_EDITOR"
VAULT = "vault:[secret]ml/pinecone#api_key"
SECRET = "aws-sm:ml/pinecone"
PARAMETER = "aws-ssm:/ml/pinecone/api-key"
KEY_VAULT = "azure-kv:kv-prod/pinecone-api-key"
GITHUB = "gh-secret:github.com/acme/search-api:PINECONE_API_KEY"
SPELLED = "PINECONE--PROD--PROJECT-EDITOR"


def plan_for(*specs: str, **more):
    options = {
        "organization": ORGANIZATION,
        "project": PROJECT,
        "old_key": OLD,
        "store": list(specs),
        "name": NAME,
        "link_names": True,
        **more,
    }
    return recipes.build("pinecone-api-key", "introduce", options, HERE)


def twin(spec: str) -> stores.Store | None:
    return stores.standardized(stores.parse(spec), TWIN)


# --- Where each store's twin is -----------------------------------------------------------------------


def test_key_vault_spells_the_name_with_hyphens_and_only_that():
    assert stores.spelled("azure-kv", TWIN) == SPELLED
    # A policy's name holds no `-`, so the spelling is undone exactly.
    assert stores.spelled("azure-kv", TWIN).replace("-", "_") == TWIN
    for kind in ("vault", "databricks", "aws-sm", "aws-ssm", "gh-secret"):
        assert stores.spelled(kind, TWIN) == TWIN
    assert twin(KEY_VAULT) == stores.Store("azure-kv", f"kv-prod/{SPELLED}")
    # Key Vault holds 127 characters at most: a policy's name of 128 has no twin there.
    assert stores.standardized(stores.parse(KEY_VAULT), "A" * 127).address == f"kv-prod/{'A' * 127}"
    assert stores.standardized(stores.parse(KEY_VAULT), "A" * 128) is None


def test_an_aws_twin_is_on_the_same_path_in_the_same_account_and_region():
    assert twin(SECRET) == stores.Store("aws-sm", f"ml/{TWIN}", "ml/pinecone")
    assert twin("aws-sm:pinecone") == stores.Store("aws-sm", TWIN, "pinecone")
    scoped = "aws-sm:[123456789012/eu-west-1]prod/ml/pinecone"
    assert twin(scoped) == stores.Store("aws-sm", f"[123456789012/eu-west-1]prod/ml/{TWIN}", scoped[7:])  # fmt: skip
    # A secret named by its ARN has none; nor one whose path a list of secrets could not be filtered by.
    assert twin("aws-sm:arn:aws:secretsmanager:us-east-1:123456789012:secret:ml/pinecone-AbCdEf") is None  # fmt: skip
    assert twin("aws-sm:team=ml/pinecone") is None
    assert twin(PARAMETER) == stores.Store("aws-ssm", f"/ml/pinecone/{TWIN}", "/ml/pinecone/api-key")  # fmt: skip
    assert twin("aws-ssm:pinecone") == stores.Store("aws-ssm", TWIN, "pinecone")
    scoped = "aws-ssm:[123456789012/eu-west-1]/ml/pinecone"
    assert twin(scoped) == stores.Store("aws-ssm", f"[123456789012/eu-west-1]/ml/{TWIN}", scoped[8:])  # fmt: skip
    # A parameter's name, or its path's first level, is not led by `aws` or `ssm`, of any case.
    for name in ("AWS__PROD__DEPLOY", "SSM__PROD__X", "Aws_x"):
        assert stores.standardized(stores.parse("aws-ssm:key"), name) is None
        assert stores.standardized(stores.parse("aws-ssm:/key"), name) is None
    assert stores.standardized(stores.parse("aws-ssm:/app/key"), "AWS__PROD__DEPLOY").address == "/app/AWS__PROD__DEPLOY"  # fmt: skip
    # A twin is written with its entry's KMS key and tier, which the plan read: kept under the entry's names.
    assert twin(PARAMETER).held_as == stores.parse(PARAMETER).held_as
    assert twin(SECRET).kms_as == stores.parse(SECRET).kms_as != twin(PARAMETER).kms_as


def test_a_github_twin_is_the_same_repository_s_secret():
    assert twin(GITHUB) == stores.Store("gh-secret", f"github.com/acme/search-api:{TWIN}")
    # GitHub keeps names starting with GITHUB_ for itself.
    assert stores.standardized(stores.parse(GITHUB), "GITHUB__PROD__DEPLOY") is None


# --- What the plan does with them -------------------------------------------------------------------


def test_every_store_gets_its_twin_and_a_secrets_manager_twin_is_made_under_its_entry_s_key():
    plan = plan_for(VAULT, SECRET, PARAMETER, KEY_VAULT, GITHUB)
    inputs = dict(plan.inputs)
    assert inputs["not_linked"] == "none"
    assert inputs["links"] == ", ".join(
        [
            f"{VAULT} -> vault:[secret]ml/pinecone#{TWIN}",
            f"{SECRET} -> aws-sm:ml/{TWIN}",
            f"{PARAMETER} -> aws-ssm:/ml/pinecone/{TWIN}",
            f"{KEY_VAULT} -> azure-kv:kv-prod/{SPELLED}",
            f"{GITHUB} -> gh-secret:github.com/acme/search-api:{TWIN}",
        ]
    )
    ids = [step.id for step in plan.steps]
    # The Secrets Manager twin's reads come before anything is made: one there already would stop the write after.
    assert (
        ids.index("link-2-not-there") < ids.index("link-2-kms-key") < ids.index("create-and-store")
    )
    by_id = {step.id: step for step in plan.steps}
    absent = by_id["link-2-not-there"]
    assert absent.pipeline == (("aws", "secretsmanager", "list-secrets", "--filters", f"Key=name,Values=ml/{TWIN}", "--query", f"SecretList[?Name=='ml/{TWIN}'].Name | [0]", "--output", "json"),)  # fmt: skip
    assert (absent.effect, absent.expect) == ("read", "null")
    key = by_id["link-2-kms-key"]
    assert key.pipeline == (("aws", "secretsmanager", "describe-secret", "--secret-id", "ml/pinecone", "--query", "KmsKeyId || 'alias/aws/secretsmanager'", "--output", "text"),)  # fmt: skip
    assert key.capture == stores.parse(SECRET).kms_as and key.matches == stores.SSM_KEY
    # Each twin is copied from the first store, through the filters every copy takes, by the store's own writer.
    writers = {step.id: step.pipeline[-1] for step in plan.steps if step.id in {f"link-{n}" for n in range(1, 6)}}  # fmt: skip
    assert writers["link-2"] == ("aws", "secretsmanager", "create-secret", "--name", f"ml/{TWIN}", "--kms-key-id", f"<<{stores.parse(SECRET).kms_as}>>", "--secret-string", "file:///dev/stdin")  # fmt: skip
    ssm_key, ssm_tier = stores.parse(PARAMETER).held_as
    assert writers["link-3"] == ("aws", "ssm", "put-parameter", "--name", f"/ml/pinecone/{TWIN}", "--type", "SecureString", "--key-id", f"<<{ssm_key}>>", "--tier", f"<<{ssm_tier}>>", "--overwrite", "--value", "file:///dev/stdin")  # fmt: skip
    assert writers["link-4"][:8] == ("az", "keyvault", "secret", "set", "--vault-name", "kv-prod", "--name", SPELLED)  # fmt: skip
    assert writers["link-5"] == ("gh", "secret", "set", TWIN, "--repo", "github.com/acme/search-api", "--app", "actions")  # fmt: skip
    for number in range(1, 6):
        step = by_id[f"link-{number}"]
        assert step.carries_secret and step.effect == "write"
        assert step.pipeline[0][:3] == ("vault", "kv", "get")
        assert step.pipeline[1:3] == (stores.NOT_EMPTY, stores.STRIP_NEWLINES)
    # A GitHub twin is read back by its name once written; no other twin is read.
    assert ids[ids.index("link-5") + 1] == "link-5-there"
    there = by_id["link-5-there"]
    assert there.pipeline == (
        stores.parse(f"gh-secret:github.com/acme/search-api:{TWIN}").described(),
    )
    assert there.expect == TWIN
    assert not any(i.startswith(("link-1-", "link-3-", "link-4-")) for i in ids)
    # Every read of the plan is one a check runs.
    rotate_run.checkable(plan, HERE)


def test_a_store_already_under_its_name_is_its_own_twin_in_every_store():
    # Key Vault tells no names apart by case: its twin in small letters is the same secret.
    for spec in (f"aws-sm:ml/{TWIN}", f"aws-ssm:/ml/{TWIN}", f"azure-kv:kv-prod/{SPELLED}", f"azure-kv:KV-Prod/{SPELLED.lower()}", f"gh-secret:github.com/acme/search-api:{TWIN}"):  # fmt: skip
        plan = plan_for(VAULT, spec)
        assert dict(plan.inputs)["links"] == f"{VAULT} -> vault:[secret]ml/pinecone#{TWIN}", spec
        assert not any(step.id.startswith("link-2") for step in plan.steps)


@pytest.mark.parametrize(
    ("change", "why"),
    [
        (lambda c: (*c[:3], *c[5:]), "of one, by its exact name"),  # no filter: every secret
        (lambda c: (*c[:4], "Key=name,Values=ml/", *c[5:]), "of one, by its exact name"),
        (lambda c: (*c[:4], "Key=description,Values=ml", *c[5:]), "of one, by its exact name"),
        (lambda c: (*c[:4], "Key=name,Values=file:///x", *c[5:]), "of one, by its exact name"),
        (lambda c: (*c[:4], c[4] + ",other", *c[5:]), "of one, by its exact name"),
        (
            lambda c: (*c[:6], "SecretList", *c[7:]),
            "of one, by its exact name",
        ),  # every secret's tags
        (lambda c: (*c[:6], stores.sm_query("ml/other"), *c[7:]), "of one, by its exact name"),
        (lambda c: (*c[:8], "text"), "of one, by its exact name"),
        (lambda c: c[:7], "of one, by its exact name"),
        (
            lambda c: ("aws", "secretsmanager", "describe-secret", "--secret-id", "x", *c[3:5]),
            "--filters is not an option keylineage gives this read",
        ),
        # The list's query is given no other read.
        (
            lambda c: ("aws", "sts", "get-caller-identity", "--query", c[6], "--output", "text"),
            "is not one a recipe writes",
        ),
        (
            lambda c: ("aws", "secretsmanager", "get-secret-value", "--secret-id", "x"),
            "is not a read keylineage writes",
        ),
    ],
)
def test_a_check_runs_only_the_one_list_of_secrets_a_plan_makes(change, why):
    command = twin(SECRET).absent()
    assert rotate_run._unwritten(command, ("", None)) == ""
    assert why in rotate_run._unwritten(change(command), ("", None))


def test_a_check_runs_the_read_of_a_secret_s_kms_key_and_no_other_of_its_fields():
    command = stores.parse("aws-sm:[123456789012/eu-west-1]ml/pinecone").kms_read()
    assert command[3:5] == ("--region", "eu-west-1")
    assert rotate_run._unwritten(command, ("", None)) == ""
    for query in ("KmsKeyId", "Tags", "KmsKeyId || Description"):
        changed = (*command[:-3], query, *command[-2:])
        assert "is not one a recipe writes" in rotate_run._unwritten(changed, ("", None))


def test_the_store_methods_of_one_kind_say_nothing_of_another():
    assert stores.parse(PARAMETER).aws_name == ((), "")
    assert stores.parse(SECRET).aws_name == ((), "ml/pinecone")


# --- Run against stand-ins of the tools ---------------------------------------------------------------


@pytest.fixture
def tools(tmp_path: Path, monkeypatch) -> Path:
    state = tmp_path / "stores"
    state.mkdir()
    programs = tmp_path / "bin"
    programs.mkdir()
    for name in ("pc", "vault", "aws", "az", "gh"):
        program = programs / name
        program.write_text(f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(Path(__file__).parent)!r})\nimport fake_pinecone\nsys.exit(fake_pinecone.main())\n")  # fmt: skip
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_STORES", str(state))
    monkeypatch.setenv("VAULT_ADDR", HERE["VAULT_ADDR"])
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    (state / "state.json").write_text(json.dumps({
        "keys": [{"id": OLD, "name": "prod", "project_id": PROJECT, "roles": ["ProjectEditor"]}],
        "vault": {"secret/ml/pinecone": {"api_key": "old"}}, "kv1": [], "databricks": {},
        "sm": {"ml/pinecone": {"Value": "old", "KmsKeyId": "arn:aws:kms:us-east-1:123456789012:key/ml-keys"}},
        "ssm": {"/ml/pinecone/api-key": {"Type": "SecureString", "KeyId": "alias/ml-keys", "Tier": "Advanced", "Value": "old", "Version": 4, "History": []}},
        "keyvault": {"kv-prod/pinecone-api-key": "old"},
        "github": {"github.com/acme/search-api": {"PINECONE_API_KEY": "old"}},
    }))  # fmt: skip
    return state


def held(state: Path) -> dict:
    return json.loads((state / "state.json").read_text())


def planned(tmp_path: Path, capfd) -> tuple[Path, str]:
    plan = tmp_path / "plan.json"
    given = [word for spec in (VAULT, SECRET, PARAMETER, KEY_VAULT, GITHUB) for word in ("--store", spec)]  # fmt: skip
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", NAME, *given, "--link-names", "--out", str(plan)]) == 0  # fmt: skip
    return plan, capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")


def test_apply_writes_every_twin_and_nothing_keylineage_writes_holds_the_key(
    tools, tmp_path, capfd
):
    plan, approved = planned(tmp_path, capfd)
    assert main(["rotate", "check", str(plan)]) == 0
    checked = capfd.readouterr().out
    assert "ok       link-2-not-there [read]: null\n" in checked
    assert (
        "ok       link-2-kms-key [read]: arn:aws:kms:us-east-1:123456789012:key/ml-keys\n"
        in checked
    )
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    out, err = capfd.readouterr()
    for number in range(1, 6):
        assert f"ok       link-{number} [write]\n" in out
    assert "ok       link-5-there [read]" in out
    stored = held(tools)
    assert stored["vault"]["secret/ml/pinecone"] == {"api_key": NEW_VALUE, TWIN: NEW_VALUE}
    # Made under the entry's own KMS key, not Secrets Manager's.
    assert stored["sm"][f"ml/{TWIN}"] == {"Value": NEW_VALUE, "KmsKeyId": "arn:aws:kms:us-east-1:123456789012:key/ml-keys"}  # fmt: skip
    assert stored["sm"]["ml/pinecone"]["Value"] == NEW_VALUE
    parameter = stored["ssm"][f"/ml/pinecone/{TWIN}"]
    assert (parameter["Value"], parameter["Type"], parameter["KeyId"], parameter["Tier"]) == (NEW_VALUE, "SecureString", "alias/ml-keys", "Advanced")  # fmt: skip
    assert stored["keyvault"] == {"kv-prod/pinecone-api-key": NEW_VALUE, f"kv-prod/{SPELLED}".lower(): NEW_VALUE}  # fmt: skip
    assert stored["github"]["github.com/acme/search-api"] == {"PINECONE_API_KEY": NEW_VALUE, TWIN: NEW_VALUE}  # fmt: skip
    # Nowhere but the stores: not on a command line, not in the plan, its log, or anything printed.
    assert NEW_VALUE not in (tools / "log").read_text()
    for path in (plan, Path(f"{plan}.log")):
        assert NEW_VALUE not in path.read_text()
    assert NEW_VALUE not in checked + out + err


def test_a_secrets_manager_twin_already_there_stops_the_plan_before_a_key_is_made(
    tools, tmp_path, capfd
):
    state = held(tools)
    state["sm"][f"ml/{TWIN}"] = {"Value": "other"}
    (tools / "state.json").write_text(json.dumps(state))
    plan, approved = planned(tmp_path, capfd)
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    assert "failed   link-2-not-there [read]" in capfd.readouterr().out
    after = held(tools)
    assert len(after["keys"]) == 1 and after["sm"][f"ml/{TWIN}"] == {"Value": "other"}
