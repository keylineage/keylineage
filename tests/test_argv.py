"""vault, databricks, az, gcloud and pc are given only the commands and options keylineage writes (the argv audit, Low 3)."""

from __future__ import annotations

import itertools
import json

import pytest

from keylineage.rotate import databricks, recipes
from keylineage.rotate import run as rotate_run
from keylineage.rotate.argv import RULES, refusal, tool_refusal
from keylineage.rotate.plan import Plan, PlanError, Step, fill, from_document

ADDRESS = "https://vault.example.com:8200"
PINNED = (f"-address={ADDRESS}", f"-agent-address={ADDRESS}", "-namespace=team")
SA = "deploy@ml-prod-1.iam.gserviceaccount.com"
KEYS = ("iam", "service-accounts", "keys")
# A store's writers: compared whole against `Store.put` (#29), and given by no list here.
PATCH = ("vault", "kv", "patch", *PINNED, "-mount=secret", "--", "app/key", "v=-")
PUT = ("databricks", "secrets", "put-secret", "ml", "key", "--profile", "work")
SET = (
    "az", "keyvault", "secret", "set", "--vault-name", "kv-prod", "--name", "key",
    "--file", "/dev/stdin", "--encoding", "utf-8", "--output", "none",
)  # fmt: skip
# The store reads that print a value, the first program of a step that copies it.
GET = ("vault", "kv", "get", *PINNED, "-mount=secret", "-field=v", "--", "app/key")
SHOW = (
    "az",
    "keyvault",
    "secret",
    "show",
    "--vault-name",
    "kv-prod",
    "--name",
    "key",
    "--query",
    "value",
    "--output",
    "tsv",
)
CREATE = (
    "gcloud",
    *KEYS,
    "create",
    "-",
    f"--iam-account={SA}",
    "--key-file-type=json",
    "--project=ml-prod-1",
)
PC = (
    "pc",
    "api-key",
    "create",
    "--id",
    "p-1",
    "--name",
    "PINECONE__PROD__X__V2",
    "--roles",
    "ProjectEditor",
    "--json",
)
TOKEN = (
    "databricks",
    "tokens",
    "create",
    "--comment",
    "keylineage-1",
    "--lifetime-seconds",
    "60",
    "--output",
    "json",
)

OPTIONS = {
    "user": "ci", "resource_group": "g", "account": "acct", "in_use": "key1",
    "app_id": "00000000-0000-0000-0000-000000000000", "years": 1, "lifetime_days": 90,
    "project": "pppppppp-0000-0000-0000-000000000000", "organization": "-Org_00000000000001",
}  # fmt: skip
OLD = {
    "aws-iam-key": "AKIAOLD1234567890123",
    "azure-app-secret": "11111111-1111-1111-1111-111111111111",
    "databricks-token": "1" * 32,
    "pinecone-api-key": "aaaaaaaa-0000-0000-0000-000000000001",
    "openai-api-key": "key_old0001",
    "gcp-service-account-key": "1" * 40,
    "langsmith-api-key": "0a0a0a0a-0000-4000-8000-000000000002",
}
PER = {
    "openai-api-key": {"name": "OPENAI__PROD__ADMIN__V2", "project": "proj_abcdefgh", "service_account": "svc_acct_0001"},
    "gcp-service-account-key": {"project": "ml-prod-1", "service_account": SA},
    "langsmith-api-key": {
        "organization": "0a0a0a0a-0000-4000-8000-000000000001", "name": "LANGSMITH__PROD__TRACING__V2",
        "langsmith_role_id": "0b0b0b0b-0000-4000-8000-000000000001",
        "langsmith_org_role_id": "0c0c0c0c-0000-4000-8000-000000000001",
    },
}  # fmt: skip
STORES = (
    ["vault:[secret]app/key#api_key"],
    ["azure-kv:kv-prod/key", "databricks:[dbc-1.cloud.databricks.com]ml/key"],
    ["databricks:ml/key", "aws-ssm:/prod/key"],
)


def _plans():
    for recipe, phase, stores in itertools.product(
        sorted(set(recipes.RECIPES) - {"kubernetes-sync"}),
        ("create", "introduce", "retire", "remove"),
        STORES,
    ):
        options = OPTIONS | {
            "old_key": "" if phase == "create" else OLD.get(recipe, ""),
            "store": stores,
        }
        options |= {
            "name": f"PINECONE__PROD__PROJECT_EDITOR__V{1 if phase == 'create' else 2}"
        } | PER.get(recipe, {})
        options |= {"databricks_profile": "work"} if "[" in stores[-1] else {}
        try:
            yield recipes.build(
                recipe, phase, options, {"VAULT_ADDR": ADDRESS, "VAULT_NAMESPACE": "team"}
            )
        except PlanError:
            continue


def test_every_command_a_recipe_writes_is_given_its_tool_and_every_plan_loads_with_its_hash():
    seen: set[tuple[str, ...]] = set()
    made = set()
    for plan in _plans():
        made.add(plan.recipe)
        document = json.loads(json.dumps(plan.document()))
        assert from_document(document).hash == document["hash"]
        for step in plan.steps:
            for inner in (step, *step.undo):
                assert refusal(inner.pipeline, inner.carries_secret) == ""
                for command in inner.pipeline[:-1] if inner.carries_secret else inner.pipeline:
                    assert tool_refusal(command) == ""
                    if command[0] in RULES:
                        seen.add(command[:3])
    assert made == set(recipes.RECIPES) - {"kubernetes-sync"}
    # Every tool ruled is in the plans checked.
    assert {command[0] for command in seen} == set(RULES)


@pytest.mark.parametrize(
    "command",
    [
        # What `clean` writes, and what no recipe does.
        ("vault", "kv", "delete", *PINNED, "-mount=secret", "--", "app/old"),
        ("vault", "read", *PINNED, "-field=current_version", "--", "secret/metadata/app/old"),
        ("az", "keyvault", "secret", "list", "--subscription", "s", "--vault-name", "kv", "--query", "[?name=='x'].name | [0]", "--output", "tsv"),
        ("az", "keyvault", "secret", "delete", "--subscription", "s", "--vault-name", "kv", "--name", "x", "--output", "none"),
        # The ones whose words keylineage takes from the plan's inputs.
        ("databricks", "tokens", "delete", "<<orphan_token>>", "--profile", "work"),
        ("gcloud", *KEYS, "delete", "<<orphan_key>>", f"--iam-account={SA}", "--project=ml-prod-1", "--quiet"),
        ("gcloud", "config", "get-value", "auth/impersonate_service_account"),
        ("databricks", "auth", "profiles", "--skip-validate", "--output", "json"),
        ("vault", "kv", "get", "-address=", "-agent-address=", "-namespace=", "-mount=secret", "-field=v", "--", "k"),
        GET, SHOW, CREATE, PC, TOKEN,
        # Tools ruled elsewhere.
        ("aws", "--debug", "sts", "get-caller-identity"),
        ("gh", "secret", "set", "X"),
    ],
)  # fmt: skip
def test_what_keylineage_writes_is_given(command):
    assert tool_refusal(command) == ""


@pytest.mark.parametrize(
    ("command", "said"),
    [
        # The leaks the audit ran: the value or the token sent elsewhere, or written to a file.
        ((*GET[:7], "-address=https://evil.invalid", "-agent-address=https://evil.invalid", *GET[7:]), "-address is given more than once"),
        ((*TOKEN, "--log-file", "/tmp/f", "--log-level", "debug"), "--log-file is not an option keylineage gives databricks tokens create"),
        ((*CREATE, "--log-http"), "--log-http is not an option"),
        ((*CREATE, "--flags-file=/tmp/f"), "--flags-file=/tmp/f is not an option"),
        ((*CREATE, "--verbosity=debug"), "--verbosity=debug is not an option"),
        ((*CREATE, "--impersonate-service-account=x@y"), "is not an option"),
        ((*SHOW[:6], "--vault-name", "other", *SHOW[6:]), "--vault-name is given more than once"),
        ((*SHOW, "--subscription", "a", "--subscription", "b"), "--subscription is given more than once"),
        ((*PC, "--store"), "--store is not an option keylineage gives pc api-key create"),
        ((*PC, "--timeout", "9"), "--timeout is not an option"),
        # Short forms, `=` where keylineage writes two words, and two words where it writes `=`.
        ((*TOKEN, "-p", "other"), "-p is not an option"),
        ((*TOKEN[:-2], "--output=json"), "--output=json is not an option"),
        ((*SHOW[:-2], "--output=tsv"), "--output=tsv is not an option"),
        ((*CREATE[:-1], "--project", "ml-prod-1"), "--project is not an option"),
        ((*CREATE, "--quiet=yes"), "--quiet=yes is not an option"),
        ((*CREATE, "--quiet", "--quiet"), "--quiet is given more than once"),
        ((*TOKEN, "--debug"), "--debug is not an option"),
        # A value that is an option; an option with no value.
        ((*TOKEN[:-1], "--debug"), "the value of --output starts with -"),
        ((*CREATE[:-1], "--project=-x"), "the value of --project starts with -"),
        ((*TOKEN, "--profile"), "--profile is not an option"),
        # The words a command names: none starts with -, and all are there.
        (("gcloud", "iam", "service-accounts", "describe", "--log-http"), "gcloud iam service-accounts describe is given 1 name, none starting with -"),
        (("databricks", "tokens", "delete"), "databricks tokens delete is given 1 name, none"),
        (("gcloud", *KEYS, "create", "/tmp/key.json", f"--iam-account={SA}"), "is not a command keylineage gives gcloud"),
        (("databricks", "fs", "cp", "x"), "databricks fs cp x is not a command keylineage gives databricks"),
        (("pc",), "pc is not a command"),
        # vault: its server named twice, the same, and its namespace; then `--`, its path, and for a patch FIELD=-.
        (GET[:3] + GET[4:], "names its server (-address and -agent-address) and its namespace"),
        ((*GET[:3], f"-address={ADDRESS}", "-agent-address=https://evil.invalid", *GET[5:]), "-address and -agent-address name other servers"),
        (GET[:-2], "vault's options are not ended with --"),
        ((*GET, "other/key"), "after --, vault kv get is given its path, and nothing else"),
        (("vault", "read", *PINNED, "-field=x", "--"), "after --, vault read is given its path, and nothing else"),
        ((*GET[:3], "-tls-skip-verify", *GET[3:]), "-tls-skip-verify is not an option"),
        ((*GET[:3], "-output-curl-string", *GET[3:]), "-output-curl-string is not an option"),
        # No read, nor a key's making, reads a file.
        ((*SHOW, "--file", "/home/u/.ssh/id_ed25519"), "--file is not an option"),
    ],
)  # fmt: skip
def test_what_keylineage_does_not_write_is_refused(command, said):
    assert said in tool_refusal(command)


def _plan(command, effect="create"):
    return Plan("r", "p", (), (Step("s", "say", effect, (command,)),))


def test_a_plan_read_back_with_a_command_keylineage_does_not_write_is_refused_in_a_step_and_in_an_undo():
    assert from_document(_plan(CREATE).document()).steps[0].pipeline == (CREATE,)
    with pytest.raises(PlanError, match="joins a command keylineage does not write"):
        from_document(_plan((*CREATE, "--log-http")).document())
    undone = Plan(
        "r", "p", (), (Step("s", "say", "create", (TOKEN,), undo=(Step("u", "say", "delete", (("databricks", "tokens", "delete", "t1", "--debug"),)),)),)
    )  # fmt: skip
    with pytest.raises(PlanError, match="joins a command keylineage does not write"):
        from_document(undone.document())


@pytest.mark.parametrize(
    ("command", "value"),
    [
        (("gcloud", *KEYS, "delete", "<<orphan_key>>", f"--iam-account={SA}", "--project=ml-prod-1", "--quiet"), "--log-http"),
        (("databricks", "tokens", "delete", "<<orphan_token>>", "--profile", "work"), "--debug"),
        (("pc", "api-key", "delete", "--id", "<<orphan_key>>", "--json"), "-store"),
        (("az", "ad", "app", "credential", "delete", "--id", "a", "--key-id", "<<orphan_key>>"), "--debug"),
    ],
)  # fmt: skip
def test_a_value_an_earlier_step_took_is_not_filled_in_as_an_option(command, value):
    # A plain id (letters, digits, _ and -) may start with -: filled in, the command is checked again.
    step = Step("s", "say", "delete", (command,))
    captured = {name: value for name in ("orphan_key", "orphan_token")}
    filled = tuple(fill(c, captured) for c in step.pipeline)
    assert rotate_run._filled(step, filled, captured).startswith(
        "filled in, it is not a command keylineage writes: "
    )
    assert (
        rotate_run._filled(
            step, tuple(fill(c, dict.fromkeys(captured, "k1")) for c in step.pipeline), captured
        )
        == ""
    )
    # So the step is refused, and its program never runs.
    ran: list = []
    result = rotate_run._one(
        step, captured, lambda pipeline, secret: ran.append(pipeline) or (True, "", "")
    )
    assert (
        result.status == "failed"
        and "not a command keylineage writes" in result.detail
        and ran == []
    )


def test_a_store_s_writer_is_left_to_its_own_check_and_is_given_nowhere_else():
    # The last program of a step that carries a value from another is compared whole against what `Store.put` writes
    # (`plan.writes_a_store`), from that one source: no list here holds a writer, so none needs keeping in step with it.
    for writer in (PATCH, PUT, SET):
        assert "is not a command keylineage gives" in tool_refusal(writer)
        assert refusal((TOKEN, databricks.TOKEN_VALUE, writer), True) == ""
        # Anywhere else it is a command keylineage does not give its tool: alone, first, or in a step that carries
        # nothing.
        assert (
            refusal((writer,), True)
            and refusal((writer, TOKEN), True)
            and refusal((TOKEN, writer), False)
        )
    # The programs before the writer are checked.
    assert "--debug is not an option" in refusal(
        ((*TOKEN, "--debug"), databricks.TOKEN_VALUE, PATCH), True
    )
    assert refusal((PC,), False) == refusal((PC,), True) == ""
