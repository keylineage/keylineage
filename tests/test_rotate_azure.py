"""The Azure recipes and the shared store writers, run through stand-ins for `az` and `aws`.

Both stand-ins are real programs on the path and the pipes between them are real. Each prints
its planted secret wherever the real tool would, so a step that forgot `--output none`, or kept
what a program printed, fails these tests.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from pathlib import Path

import pytest
from fake_az import NEW_KEY_ID, SECRET

from keylineage.cli import main
from keylineage.rotate import aws_iam, azure, recipes
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import Plan, PlanError, from_document
from keylineage.rotate.stores import STRIP_NEWLINES, Store, copy, parse, parse_all, write_from

GROUP, STORAGE_ACCOUNT, AI_ACCOUNT = "ml-rg", "mlprodstore", "ml-openai"
APP = "11111111-2222-3333-4444-555555555555"
OLD_SECRET = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
AWS_OLD = "AKIAOLDOLDOLDOLDOLD1"
OPERATOR = "ok       who [read]: operator@example.com in Test Subscription\n"


class Clouds:
    def __init__(self, root: Path) -> None:
        self.az, self.aws = root / "az-state", root / "aws-state"

    def pairs(self) -> dict:
        return json.loads((self.az / "pairs.json").read_text())

    def app(self) -> list[dict]:
        return json.loads((self.az / "app.json").read_text())

    def vault(self, vault: str, name: str) -> str | None:
        path = self.az / "vault" / f"{vault}__{name}"
        return path.read_text() if path.exists() else None

    def aws_store(self, name: str) -> str | None:
        path = self.aws / "stores" / name.replace("/", "__")
        return path.read_text() if path.exists() else None

    def calls(self, tool: str = "az") -> list[list[str]]:
        log = (self.az if tool == "az" else self.aws) / "log"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def fail(self, *words: str) -> None:
        (self.az / "fail").write_text(" ".join(words))


@pytest.fixture
def clouds(tmp_path: Path, monkeypatch) -> Clouds:
    found = Clouds(tmp_path)
    (found.az / "vault").mkdir(parents=True)
    (found.aws / "stores").mkdir(parents=True)
    (found.az / "pairs.json").write_text(
        json.dumps(
            {
                "storage": {"key1": "old-1", "key2": "old-2"},
                "ai": {"key1": "old-1", "key2": "old-2"},
            }
        )
    )
    (found.az / "app.json").write_text(
        json.dumps([{"keyId": OLD_SECRET, "displayName": "made by hand"}])
    )
    (found.aws / "keys.json").write_text(json.dumps({AWS_OLD: "Active"}))
    programs = tmp_path / "bin"
    programs.mkdir()
    for name in ("az", "aws"):
        program = programs / name
        program.write_text(
            f'#!/bin/sh\nexec {sys.executable} {Path(__file__).parent / f"fake_{name}.py"} "$@"\n'
        )
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_AZ", str(found.az))
    monkeypatch.setenv("FAKE_AWS", str(found.aws))
    return found


def planned(tmp_path: Path, capfd, *arguments: str) -> tuple[str, str]:
    path = tmp_path / "plan.json"
    assert main(["rotate", "plan", *arguments, "--out", str(path)]) == 0
    return str(path), capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")


def applied(tmp_path: Path, capfd, *arguments: str) -> tuple[int, str]:
    path, plan_hash = planned(tmp_path, capfd, *arguments)
    code = main(["rotate", "apply", path, "--approve", plan_hash])
    captured = capfd.readouterr()
    assert SECRET not in captured.out + captured.err + Path(path).read_text()
    return code, captured.out


STORAGE = ("azure-storage-key", "--resource-group", GROUP, "--account", STORAGE_ACCOUNT)
AI = ("azure-ai-key", "--resource-group", GROUP, "--account", AI_ACCOUNT)
APP_SECRET = ("azure-app-secret", "--app-id", APP, "--old-key", OLD_SECRET)


# --- A pair of keys ---------------------------------------------------------------------------------


def test_the_unused_storage_key_is_regenerated_and_stored_without_a_newline_or_a_trace(
    clouds, tmp_path, capfd
):
    code, out = applied(
        tmp_path,
        capfd,
        *STORAGE,
        "--in-use",
        "key1",
        "--store",
        "azure-kv:kv-prod/storage-key",
        "--store",
        "aws-sm:prod/storage",
    )

    assert code == 0
    assert out == OPERATOR.replace(
        "ok       who",
        "ok       aws-secret-version-before-1 [read]: " + "0" * 32 + "\nok       who",
        1,
    ) + (
        "ok       account-has-both-keys [read]: key1,key2\n"
        "ok       regenerate-and-store [create]\n"
        "ok       copy-to-store-2 [write]\n"
        "ok       aws-secret-version-after-1 [read]: " + "0" * 31 + "1\n"
    )
    # Exactly the key: the tools' trailing newline is gone, in both stores, across two clouds.
    assert clouds.vault("kv-prod", "storage-key") == f"{SECRET}-storage-key2"
    assert clouds.aws_store("prod/storage") == f"{SECRET}-storage-key2"
    # The key in use is untouched, so consumers keep working until they are moved.
    assert clouds.pairs()["storage"] == {"key1": "old-1", "key2": f"{SECRET}-storage-key2"}
    renew = next(call for call in clouds.calls() if "renew" in call)
    assert renew == ["storage", "account", "keys", "renew", "--resource-group", GROUP, "--account-name", STORAGE_ACCOUNT,
                     "--key", "key2", "--query", "[?keyName=='key2'].value | [0]", "--output", "tsv"]  # fmt: skip
    assert all(
        SECRET not in " ".join(call) for tool in ("az", "aws") for call in clouds.calls(tool)
    )


def test_retiring_a_storage_key_regenerates_the_old_one_and_shows_nothing(clouds, tmp_path, capfd):
    code, out = applied(tmp_path, capfd, *STORAGE, "--in-use", "key1", "--phase", "retire")

    assert code == 0
    assert (
        out
        == OPERATOR
        + "ok       account-has-both-keys [read]: key1,key2\nok       end-the-old-key [delete]\n"
    )
    assert clouds.pairs()["storage"] == {"key1": f"{SECRET}-storage-key1", "key2": "old-2"}
    # The stand-in prints every key it has unless told not to, as the real tool does.
    assert clouds.calls()[-1][-2:] == ["--output", "none"]


def test_whichever_key_is_in_use_the_other_one_is_the_one_made_new(clouds, tmp_path, capfd):
    code, _ = applied(
        tmp_path, capfd, *STORAGE, "--in-use", "key2", "--store", "azure-kv:kv-prod/storage-key"
    )

    assert code == 0 and clouds.vault("kv-prod", "storage-key") == f"{SECRET}-storage-key1"
    assert clouds.pairs()["storage"]["key2"] == "old-2"


def test_an_ai_account_key_is_rotated_the_same_way_with_its_own_commands(clouds, tmp_path, capfd):
    code, out = applied(
        tmp_path, capfd, *AI, "--in-use", "key1", "--store", "azure-kv:kv-prod/openai-key"
    )

    assert code == 0 and "ok       account-has-both-keys [read]: 2\n" in out
    assert clouds.vault("kv-prod", "openai-key") == f"{SECRET}-ai-key2"
    regenerate = next(call for call in clouds.calls() if "regenerate" in call)
    assert regenerate == ["cognitiveservices", "account", "keys", "regenerate", "--resource-group", GROUP, "--name", AI_ACCOUNT,
                          "--key-name", "Key2", "--query", "key2", "--output", "tsv"]  # fmt: skip

    code, _ = applied(tmp_path, capfd, *AI, "--in-use", "key1", "--phase", "retire")
    assert code == 0 and clouds.pairs()["ai"] == {
        "key1": f"{SECRET}-ai-key1",
        "key2": f"{SECRET}-ai-key2",
    }
    assert clouds.calls()[-1][-4:] == ["--key-name", "Key1", "--output", "none"]


def test_a_key_that_could_not_be_stored_leaves_the_key_in_use_alone(clouds, tmp_path, capfd):
    clouds.fail("set")
    code, out = applied(
        tmp_path, capfd, *STORAGE, "--in-use", "key1", "--store", "azure-kv:kv-prod/storage-key"
    )

    assert code == 1
    assert "failed   regenerate-and-store [create] (az keyvault failed (exit code 1))\n" in out
    assert (
        clouds.pairs()["storage"]["key1"] == "old-1"
        and clouds.vault("kv-prod", "storage-key") is None
    )


def test_a_key_that_could_not_be_regenerated_is_never_stored_as_nothing(clouds, tmp_path, capfd):
    clouds.fail("renew")
    code, out = applied(
        tmp_path, capfd, *STORAGE, "--in-use", "key1", "--store", "azure-kv:kv-prod/storage-key"
    )

    assert (
        code == 1
        and f"failed   regenerate-and-store [create] (az storage failed (exit code 1): {rotate_run.NOTHING_MADE})\n"
        in out
    )
    assert not any("keyvault" in call for call in clouds.calls())


# --- An application's secret ----------------------------------------------------------------------------


def test_a_new_application_secret_is_added_beside_the_old_one_and_stored(clouds, tmp_path, capfd):
    code, out = applied(
        tmp_path,
        capfd,
        *APP_SECRET,
        "--store",
        "azure-kv:kv-prod/rag-client-secret",
        "--years",
        "2",
    )
    name = dict(azure.app_secret(APP, OLD_SECRET, stores=["azure-kv:kv-prod/x"]).inputs)[
        "display_name"
    ]

    assert code == 0
    assert out == OPERATOR + (
        "ok       old-secret-is-there [read]: 1\n"
        "ok       not-already-added [read]: 0\n"
        "ok       add-and-store [create]\n"
        f"ok       new-key-id [read]: {NEW_KEY_ID}\n"
    )
    assert clouds.vault("kv-prod", "rag-client-secret") == SECRET
    assert clouds.app() == [
        {"keyId": OLD_SECRET, "displayName": "made by hand"},
        {"keyId": NEW_KEY_ID, "displayName": name, "years": "2"},
    ]
    assert name.startswith("keylineage-") and len(name) == len("keylineage-") + 12


def test_running_the_same_plan_again_adds_no_second_secret(clouds, tmp_path, capfd):
    arguments = (*APP_SECRET, "--store", "azure-kv:kv-prod/rag-client-secret")
    assert applied(tmp_path, capfd, *arguments)[0] == 0

    code, out = applied(tmp_path, capfd, *arguments)
    assert code == 1 and "failed   not-already-added [read]: 1 (expected 0)\n" in out
    assert len(clouds.app()) == 2


def test_a_secret_that_could_not_be_stored_is_deleted_again(clouds, tmp_path, capfd):
    clouds.fail("set")
    code, out = applied(
        tmp_path, capfd, *APP_SECRET, "--store", "azure-kv:kv-prod/rag-client-secret"
    )

    assert code == 1
    assert (
        "failed   add-and-store [create] (az keyvault failed (exit code 1))\n"
        f"ok       add-and-store/undo/find-the-new-secret [read]: {NEW_KEY_ID}\n"
        "ok       add-and-store/undo/delete-the-new-secret [delete]\n"
        "not-run  new-key-id [read] (an earlier step failed)\n"
    ) in out
    assert clouds.app() == [{"keyId": OLD_SECRET, "displayName": "made by hand"}]


def test_a_secret_that_was_never_added_leaves_nothing_to_delete(clouds, tmp_path, capfd):
    clouds.fail("reset")
    code, out = applied(
        tmp_path, capfd, *APP_SECRET, "--store", "azure-kv:kv-prod/rag-client-secret"
    )

    assert code == 1
    # The program that adds the secret failed. The undo's find, by the plan's display name, is asked and lists none.
    assert f"(az ad failed (exit code 1): {rotate_run.NOTHING_MADE})\n" in out
    assert (
        f"ok       add-and-store/undo/find-the-new-secret [read] ({rotate_run.NOTHING_TO_UNDO}; look again with az ad app credential list"
        in out
    )
    assert not any("delete" in call for call in clouds.calls())
    assert clouds.app() == [{"keyId": OLD_SECRET, "displayName": "made by hand"}]


def test_a_secret_the_application_does_not_have_stops_the_plan(clouds, tmp_path, capfd):
    other = "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"
    code, out = applied(
        tmp_path,
        capfd,
        "azure-app-secret",
        "--app-id",
        APP,
        "--old-key",
        other,
        "--store",
        "azure-kv:kv-prod/x",
    )

    assert code == 1 and "failed   old-secret-is-there [read]: 0 (expected 1)\n" in out
    assert not any("reset" in call for call in clouds.calls())


def test_retiring_deletes_the_old_secret_only_when_both_are_there(clouds, tmp_path, capfd):
    code, out = applied(tmp_path, capfd, *APP_SECRET, "--phase", "retire", "--new-key", NEW_KEY_ID)
    assert code == 1 and "failed   both-secrets [read]: 1 (expected 2)\n" in out
    assert len(clouds.app()) == 1

    assert (
        applied(tmp_path, capfd, *APP_SECRET, "--store", "azure-kv:kv-prod/rag-client-secret")[0]
        == 0
    )
    code, out = applied(tmp_path, capfd, *APP_SECRET, "--phase", "retire", "--new-key", NEW_KEY_ID)
    assert code == 0 and out.endswith(
        "ok       both-secrets [read]: 2\nok       delete-the-old-secret [delete]\n"
    )
    assert [secret["keyId"] for secret in clouds.app()] == [NEW_KEY_ID]


# --- Across clouds -----------------------------------------------------------------------------------


def test_an_aws_key_can_be_kept_in_a_key_vault(clouds, tmp_path, capfd):
    path = tmp_path / "plan.json"
    assert main(["rotate", "plan", "aws-iam-key", "--user", "svc-rag", "--old-key", AWS_OLD,
                 "--store", "azure-kv:kv-prod/aws-key", "--store", "prod/rag/aws", "--out", str(path)]) == 0  # fmt: skip
    plan_hash = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    (clouds.aws / "stores" / "prod__rag__aws").write_text("old")

    assert main(["rotate", "apply", str(path), "--approve", plan_hash]) == 0
    capfd.readouterr()
    stored = clouds.vault("kv-prod", "aws-key")

    assert "\n" not in stored and set(json.loads(stored)) == {"access_key_id", "secret_access_key"}
    assert json.loads(clouds.aws_store("prod/rag/aws")) == json.loads(stored)


# --- What every plan must be ----------------------------------------------------------------------------

EVERY_PLAN = [
    azure.storage_key(GROUP, STORAGE_ACCOUNT, "key1", stores=["azure-kv:kv-prod/a", "aws-sm:b"]),
    azure.storage_key(GROUP, STORAGE_ACCOUNT, "key2", "retire"),
    azure.ai_key(GROUP, AI_ACCOUNT, "key1", stores=["azure-kv:kv-prod/a"]),
    azure.ai_key(GROUP, AI_ACCOUNT, "key2", "retire"),
    azure.app_secret(APP, OLD_SECRET, stores=["azure-kv:kv-prod/a", "azure-kv:kv-prod/b"]),
    azure.app_secret(APP, OLD_SECRET, "retire", new_key=NEW_KEY_ID),
    aws_iam.plan("svc", AWS_OLD, stores=["a", "azure-kv:kv-prod/b"]),
    aws_iam.plan("svc", AWS_OLD, "retire", new_key="AKIANEWNEWNEWNEWNEW2"),
    aws_iam.plan("svc", AWS_OLD, "remove"),
]
PRINTS_A_SECRET = ("renew", "regenerate", "reset", "create-access-key", "get-secret-value", "show")


def every_step(plan):
    for step in plan.steps:
        yield step
        yield from step.undo


@pytest.mark.parametrize("plan", EVERY_PLAN, ids=lambda plan: f"{plan.recipe}-{plan.phase}")
def test_a_command_that_prints_a_secret_is_always_joined_to_a_store_or_told_to_print_nothing(plan):
    for step in every_step(plan):
        for position, command in enumerate(step.pipeline):
            if not any(word in command for word in PRINTS_A_SECRET) or command[:2] == (
                "az",
                "account",
            ):
                continue
            if step.carries_secret:
                # It is a producer: something must follow it, and the last program must be a store.
                assert position < len(step.pipeline) - 1
                assert step.pipeline[-1][:3] in (
                    ("aws", "secretsmanager", "put-secret-value"),
                    ("az", "keyvault", "secret"),
                )
            else:
                assert command[-2:] == ("--output", "none"), command
        if step.carries_secret:
            assert step.pipeline[-3:-1] == (("grep", "."), STRIP_NEWLINES)


@pytest.mark.parametrize("plan", EVERY_PLAN, ids=lambda plan: f"{plan.recipe}-{plan.phase}")
def test_every_plan_survives_being_written_and_read_and_has_its_own_hash(plan):
    assert from_document(json.loads(json.dumps(plan.document()))) == plan
    assert sum(other.hash == plan.hash for other in EVERY_PLAN) == 1
    assert plan.steps[0].id == "who" and plan.steps[0].effect == "read"


def test_the_name_given_to_a_new_application_secret_depends_on_what_it_replaces():
    def name(app: str, old: str) -> str:
        return dict(azure.app_secret(app, old, stores=["azure-kv:kv-prod/a"]).inputs)[
            "display_name"
        ]

    other_old, other_app = OLD_SECRET.replace("a", "b"), APP.replace("1", "2")
    assert name(APP, OLD_SECRET) == name(APP, OLD_SECRET)
    assert len({name(APP, OLD_SECRET), name(APP, other_old), name(other_app, OLD_SECRET)}) == 3


# --- Names are checked before they reach a command line ------------------------------------------------


@pytest.mark.parametrize(
    ("make", "message"),
    [
        (
            lambda: azure.storage_key(
                "bad group!", STORAGE_ACCOUNT, "key1", stores=["azure-kv:kv-prod/a"]
            ),
            "resource-group must be a resource group name",
        ),
        (
            lambda: azure.storage_key("", STORAGE_ACCOUNT, "key1", stores=["azure-kv:kv-prod/a"]),
            "resource-group must be",
        ),
        (
            lambda: azure.storage_key("-g", STORAGE_ACCOUNT, "key1", stores=["azure-kv:kv-prod/a"]),
            "resource-group must be",
        ),
        (
            lambda: azure.storage_key(GROUP, "Has-Dashes", "key1", stores=["azure-kv:kv-prod/a"]),
            "account must be the account's name",
        ),
        (
            lambda: azure.storage_key(GROUP, "ab", "key1", stores=["azure-kv:kv-prod/a"]),
            "account must be",
        ),
        (
            lambda: azure.ai_key(GROUP, "-x", "key1", stores=["azure-kv:kv-prod/a"]),
            "account must be",
        ),
        (
            lambda: azure.ai_key(GROUP, "a b", "key1", stores=["azure-kv:kv-prod/a"]),
            "account must be",
        ),
        (
            lambda: azure.storage_key(
                GROUP, STORAGE_ACCOUNT, "key3", stores=["azure-kv:kv-prod/a"]
            ),
            "in-use must be key1 or key2",
        ),
        (
            lambda: azure.storage_key(GROUP, STORAGE_ACCOUNT, "", stores=["azure-kv:kv-prod/a"]),
            "in-use must be key1 or key2",
        ),
        (
            lambda: azure.storage_key(
                GROUP, STORAGE_ACCOUNT, "Key1", stores=["azure-kv:kv-prod/a"]
            ),
            "in-use must be key1 or key2",
        ),
        (
            lambda: azure.storage_key(GROUP, STORAGE_ACCOUNT, "key1", "remove"),
            "phase must be one of introduce, retire",
        ),
        (
            lambda: azure.storage_key(GROUP, STORAGE_ACCOUNT, "key1"),
            "give one or more distinct stores",
        ),
        (
            lambda: azure.storage_key(GROUP, STORAGE_ACCOUNT, "key1", stores=["no-kind-given"]),
            "a store is aws-sm:SECRET_ID, aws-ssm:NAME, azure-kv:VAULT/NAME, databricks:SCOPE/KEY, gcp-sm:PROJECT/NAME, gh-secret:HOST/OWNER/REPO:NAME or vault:[MOUNT]KEY#FIELD",
        ),
        (
            lambda: azure.app_secret("not-a-guid", OLD_SECRET, stores=["azure-kv:kv-prod/a"]),
            "app-id must be the application's id",
        ),
        (
            lambda: azure.app_secret(APP + "'", OLD_SECRET, stores=["azure-kv:kv-prod/a"]),
            "app-id must be",
        ),
        (
            lambda: azure.app_secret(APP, "x'] | [0", stores=["azure-kv:kv-prod/a"]),
            "old-key must be the key id",
        ),
        (
            lambda: azure.app_secret(APP, OLD_SECRET, "remove"),
            "phase must be one of introduce, retire",
        ),
        (
            lambda: azure.app_secret(APP, OLD_SECRET, stores=["azure-kv:kv-prod/a"], years=0),
            "years must be 1 or 2",
        ),
        (
            lambda: azure.app_secret(APP, OLD_SECRET, stores=["azure-kv:kv-prod/a"], years=3),
            "years must be 1 or 2",
        ),
        (
            lambda: azure.app_secret(APP, OLD_SECRET, stores=["azure-kv:kv-prod/a"], years=True),
            "years must be 1 or 2",
        ),
        (lambda: azure.app_secret(APP, OLD_SECRET, stores=[]), "give one or more distinct stores"),
        (lambda: azure.app_secret(APP, OLD_SECRET, "retire"), "retire needs new-key"),
        (
            lambda: azure.app_secret(APP, OLD_SECRET, "retire", new_key=OLD_SECRET.upper()),
            "retire needs new-key",
        ),
        (
            lambda: azure.app_secret(APP, OLD_SECRET, "retire", new_key="nope"),
            "retire needs new-key",
        ),
    ],
)
def test_an_azure_name_that_is_not_plain_is_refused(make, message):
    with pytest.raises(PlanError) as caught:
        make()

    assert message in str(caught.value)


def test_options_a_recipe_needs_and_did_not_get_are_named(capfd):
    assert (
        main(
            [
                "rotate",
                "plan",
                "azure-storage-key",
                "--account",
                STORAGE_ACCOUNT,
                "--in-use",
                "key1",
                "--store",
                "azure-kv:kv-prod/a",
            ]
        )
        == 1
    )
    assert capfd.readouterr().err == "keylineage: resource-group must be a resource group name\n"
    assert (
        main(
            [
                "rotate",
                "plan",
                "azure-app-secret",
                "--old-key",
                OLD_SECRET,
                "--store",
                "azure-kv:kv-prod/a",
            ]
        )
        == 1
    )
    assert capfd.readouterr().err == "keylineage: app-id must be the application's id, a GUID\n"
    assert main(["rotate", "plan", "aws-iam-key", "--old-key", AWS_OLD, "--store", "s"]) == 1
    assert capfd.readouterr().err == "keylineage: user must be an IAM user name\n"


def test_every_recipe_is_offered_by_name_and_made_from_loose_options():
    assert sorted(recipes.RECIPES) == [
        "aws-iam-key",
        "azure-ai-key",
        "azure-app-secret",
        "azure-storage-key",
        "databricks-token",
        "datadog-api-key",
        "gcp-service-account-key",
        "kubernetes-sync",
        "langsmith-api-key",
        "openai-api-key",
        "pinecone-api-key",
    ]
    options = {
        "resource_group": GROUP,
        "account": AI_ACCOUNT,
        "in_use": "key2",
        "store": ["azure-kv:kv-prod/a", 7],
        "years": "2",
    }

    assert recipes.build("azure-ai-key", "introduce", options) == azure.ai_key(
        GROUP, AI_ACCOUNT, "key2", stores=["azure-kv:kv-prod/a"]
    )
    assert recipes.build(
        "azure-storage-key",
        "retire",
        {**options, "account": STORAGE_ACCOUNT, "store": "not a list"},
    ) == azure.storage_key(GROUP, STORAGE_ACCOUNT, "key2", "retire")
    # A value of the wrong type is as good as missing: the default applies, or the recipe says what it needs.
    app = recipes.build(
        "azure-app-secret",
        "introduce",
        {"app_id": APP, "old_key": OLD_SECRET, "store": ["azure-kv:kv-prod/a"], "years": "2"},
    )
    assert dict(app.inputs)["years"] == "1"
    assert (
        recipes.build(
            "aws-iam-key", "remove", {"user": "svc", "old_key": AWS_OLD, "id_field": None}
        ).recipe
        == "aws-iam-key"
    )
    with pytest.raises(PlanError, match="user must be an IAM user name"):
        recipes.build("aws-iam-key", "introduce", {"user": 7})


# --- Stores -------------------------------------------------------------------------------------------


def test_a_store_is_named_as_the_graph_names_it():
    assert parse("aws-sm:prod/rag") == Store("aws-sm", "prod/rag") == parse("prod/rag", "aws-sm")
    assert (
        parse("azure-kv:Kv-Prod/Rag-Key")
        == Store("azure-kv", "Kv-Prod/Rag-Key")
        == parse("Kv-Prod/Rag-Key", "azure-kv")
    )
    arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/rag-AbCdEf"
    assert (
        parse(arn, "aws-sm") == Store("aws-sm", arn)
        and parse(f"aws-sm:{arn}").spec == f"aws-sm:{arn}"
    )
    assert [store.spec for store in parse_all(["aws-sm:a", "azure-kv:kv-prod/a"])] == [
        "aws-sm:a",
        "azure-kv:kv-prod/a",
    ]


@pytest.mark.parametrize(
    "spec",
    ["", "prod/rag", "vault:secret/data/x", "aws-sm:", "aws-sm:-x", "aws-sm:a b", "azure-kv:kv", "azure-kv:kv/", "azure-kv:k/name",
     "azure-kv:kv-prod/na_me", "azure-kv:" + "v" * 25 + "/n", "azure-kv:kv-prod/" + "n" * 128, "AWS-SM:a", "databricks:scope", "databricks:scope/",
     "databricks:/key", "databricks:-scope/key", "databricks:scope/-key", "databricks:sc ope/key", "databricks:a/b/c",
     "databricks:" + "s" * 129 + "/k"],
)  # fmt: skip
def test_a_store_of_no_known_kind_or_not_plainly_written_is_refused(spec):
    with pytest.raises(
        PlanError,
        match=re.escape(
            "a store is aws-sm:SECRET_ID, aws-ssm:NAME, azure-kv:VAULT/NAME, databricks:SCOPE/KEY, gcp-sm:PROJECT/NAME, gh-secret:HOST/OWNER/REPO:NAME or vault:[MOUNT]KEY#FIELD, written plainly"
        ),
    ):
        parse(spec)


def test_each_store_reads_its_value_from_standard_input_and_prints_nothing_of_it():
    aws, kv = Store("aws-sm", "prod/rag"), Store("azure-kv", "kv-prod/rag-key")

    assert aws.put() == (
        "aws",
        "secretsmanager",
        "put-secret-value",
        "--secret-id",
        "prod/rag",
        "--secret-string",
        "file:///dev/stdin",
    )
    assert kv.put() == ("az", "keyvault", "secret", "set", "--vault-name", "kv-prod", "--name", "rag-key",
                        "--file", "/dev/stdin", "--encoding", "utf-8", "--output", "none")  # fmt: skip
    # `|| ''`: a binary secret's missing SecretString prints nothing, not `None`, so the copy's `grep .` stops it. Checked
    # with the AWS CLI 2.42.1's own JMESPath and text formatter (2026-11-29): `SecretString` alone prints "None\n" for a
    # binary secret and `SecretString || ''` prints "\n"; a value, even the text "None", prints as it is either way.
    assert aws.get() == (
        "aws",
        "secretsmanager",
        "get-secret-value",
        "--secret-id",
        "prod/rag",
        "--query",
        "SecretString || ''",
        "--output",
        "text",
    )
    assert kv.get() == (
        "az",
        "keyvault",
        "secret",
        "show",
        "--vault-name",
        "kv-prod",
        "--name",
        "rag-key",
        "--query",
        "value",
        "--output",
        "tsv",
    )
    # Nothing empty is ever stored, and the tools' trailing newline never is.
    assert write_from(("make",), kv) == (("make",), ("grep", "."), ("tr", "-d", "\\n"), kv.put())
    assert write_from(("make",), kv, ("pick",), ("trim",)) == (
        ("make",),
        ("pick",),
        ("trim",),
        ("grep", "."),
        ("tr", "-d", "\\n"),
        kv.put(),
    )
    assert copy(aws, kv) == (aws.get(), ("grep", "."), ("tr", "-d", "\\n"), kv.put())


def test_two_secrets_of_the_plan_s_name_are_never_taken_one_for_the_other():
    # The find prints every secret of that name, one id a line: two fail its pattern, and nothing is deleted.
    plan = recipes.build("azure-app-secret", "introduce", {"app_id": APP, "old_key": OLD_SECRET, "years": 1, "store": ["azure-kv:kv-prod/s"]}, {})  # fmt: skip
    create = next(step for step in plan.steps if step.undo)
    find = create.undo[0]
    assert find.by_name and find.pipeline[0][find.pipeline[0].index("--query") + 1].endswith(
        "].keyId"
    )
    two = f"{OLD_SECRET}\n{OLD_SECRET.replace('a', 'b')}"
    ran: list = []

    def answer(pipeline, secret):
        ran.append(pipeline[0])
        return (False, "", "az keyvault failed (exit code 1)") if secret else (True, two, "")

    results = {result.id: result for result in rotate_run.execute(Plan(plan.recipe, plan.phase, plan.inputs, (create,)), False, answer)}  # fmt: skip
    assert results["add-and-store/undo/find-the-new-secret"].status == "failed"
    assert not [command for command in ran if "delete" in command]


def test_entra_preflight_cloud_tenant_and_permissions_pass_and_fail(
    clouds, tmp_path, capfd, monkeypatch
):
    tenant = "22222222-2222-2222-2222-222222222222"
    path, _ = planned(
        tmp_path,
        capfd,
        *APP_SECRET,
        "--store",
        "azure-kv:kv-prod/rag-client-secret",
        "--azure-cloud",
        "AzureCloud",
        "--azure-tenant",
        tenant,
        "--check-permissions",
    )
    assert main(["rotate", "check", str(path)]) == 0
    out = capfd.readouterr().out
    assert "ok       cloud-matches [read]: AzureCloud" in out
    assert f"ok       tenant-matches [read]: {tenant}" in out
    assert f"ok       app-readable [read]: {APP}" in out
    assert f"ok       sp-readable [read]: {APP}" in out

    # Cloud mismatch fails with clear guidance.
    (clouds.az / "cloud").write_text("AzureUSGovernment")
    assert main(["rotate", "check", str(path)]) == 1
    out = capfd.readouterr().out
    assert "failed   cloud-matches [read]: AzureUSGovernment (expected AzureCloud" in out
    assert "az cloud set --name AzureCloud" in out
    (clouds.az / "cloud").write_text("AzureCloud")

    # Tenant mismatch fails with clear guidance.
    (clouds.az / "tenant").write_text("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    assert main(["rotate", "check", str(path)]) == 1
    out = capfd.readouterr().out
    assert "failed   tenant-matches [read]:" in out
    assert f"az login --tenant {tenant}" in out
    (clouds.az / "tenant").write_text(tenant)

    # Permission failure on `ad app show` surfaces Entra Graph role guidance.
    (clouds.az / "fail").write_text("show")
    assert main(["rotate", "check", str(path)]) == 1
    out = capfd.readouterr().out
    assert "Application.ReadWrite.All" in out
    (clouds.az / "fail").unlink()

    # Ambient AZURE_AUTHORITY_HOST pointing to a valid Entra authority host is allowed.
    monkeypatch.setenv("AZURE_AUTHORITY_HOST", "https://login.microsoftonline.com")
    assert main(["rotate", "check", str(path)]) == 0
    capfd.readouterr()

    # Ambient AZURE_AUTHORITY_HOST pointing outside Entra authority hosts is refused.
    monkeypatch.setenv("AZURE_AUTHORITY_HOST", "https://evil.example.com")
    assert main(["rotate", "check", str(path)]) == 1
    err = capfd.readouterr().err
    assert "Microsoft Entra authority endpoints" in err

    # Invalid cloud name or non-GUID tenant are refused at plan time.
    with pytest.raises(PlanError, match="azure-cloud must be one of"):
        azure.app_secret(APP, OLD_SECRET, stores=["azure-kv:kv-prod/s"], cloud="NotACloud")
    with pytest.raises(PlanError, match="azure-tenant must be the Entra tenant id"):
        azure.app_secret(APP, OLD_SECRET, stores=["azure-kv:kv-prod/s"], tenant="not-a-guid")


def test_entra_preflight_flags_are_refused_on_other_recipes(tmp_path, capsys):
    assert (
        main(
            [
                "rotate",
                "plan",
                "azure-storage-key",
                "--resource-group",
                GROUP,
                "--account",
                STORAGE_ACCOUNT,
                "--in-use",
                "key1",
                "--store",
                "azure-kv:kv-prod/k",
                "--azure-cloud",
                "AzureCloud",
                "--out",
                str(tmp_path / "bad.json"),
            ]
        )
        == 1
    )
    assert "--azure-cloud is azure-app-secret's" in capsys.readouterr().err
