"""A value a plan makes or reads goes only to a store: an edited plan that would show one is not read back.

Finding 1 of the second security review of PR #22: a plan edited to leave out a create step's store writer, or to send
the vendor's create POST as a plain step, loaded once rehashed, and `rotate apply` printed and logged the new key. The
security review of PR #29: so did any create or read of a store run as a plain step, and a writer matched only by its
ends could be given an option that sends the value elsewhere.
"""

from __future__ import annotations

import itertools
import json
import os
import re
from dataclasses import replace

import pytest

from keylineage import settings as keylineage_settings
from keylineage.cli import main
from keylineage.rotate import http, recipes, stores
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import (
    QUIET,
    SHOWN,
    STRIP_NEWLINES,
    Plan,
    PlanError,
    Step,
    at_server,
    destinations,
    follows_a_file,
    from_document,
    loudness,
    makes_a_value,
    places,
    prints_no_value,
    value_refusal,
    workspace_check,
)
from keylineage.rotate.run import StepResult

HERE = {"VAULT_ADDR": "https://vault.example.com:8200"}
# A stand-in for a key a vendor made: never a real one.
VALUE = "sk-svcacct-0123456789abcdef0123456789abcdef"
STORES = (
    "vault:[secret]app/key#api_key",
    "aws-sm:app/key",
    "aws-sm:[123456789012/eu-west-1]app/key",
    "aws-ssm:/prod/x",
    "azure-kv:kv-prod/key",
    "databricks:ml/key",
    "gh-secret:github.com/acme/app:API_KEY",
)
KEYS = {
    "aws-iam-key": ("AKIAOLD1234567890123", "AKIANEW1234567890123"),
    "azure-app-secret": ("11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"),
    "databricks-token": ("1" * 32, "2" * 32),
    "pinecone-api-key": ("aaaaaaaa-0000-0000-0000-000000000001", "aaaaaaaa-0000-0000-0000-000000000002"),
    "openai-api-key": ("key_old0001", "key_new0001"),
    "gcp-service-account-key": ("1" * 40, "2" * 40),
}  # fmt: skip
LANGSMITH = {
    "organization": "0a0a0a0a-0000-4000-8000-000000000001",
    "old_key": "0a0a0a0a-0000-4000-8000-000000000002",
    "name": "LANGSMITH__PROD__TRACING__V2",
    "langsmith_role_id": "0b0b0b0b-0000-4000-8000-000000000001",
    "langsmith_org_role_id": "0c0c0c0c-0000-4000-8000-000000000001",
}


def options(recipe: str, phase: str, store: list[str]) -> dict:
    """Options each recipe takes, for one phase and the stores named."""
    if recipe == "langsmith-api-key":
        return dict(LANGSMITH, store=store)
    old, new = KEYS[recipe]
    found = {
        "user": "ci", "old_key": "" if phase == "create" else old, "new_key": new, "resource_group": "g",
        "account": "acct", "in_use": "key1", "store": store, "app_id": "00000000-0000-0000-0000-000000000000",
        "years": 1, "lifetime_days": 90, "project": "pppppppp-0000-0000-0000-000000000000",
        "organization": "-Org_00000000000001", "service_account": "svc_acct_0001",
        "name": "PINECONE__PROD__PROJECT_EDITOR__V1" if phase == "create" else "PINECONE__PROD__PROJECT_EDITOR__V2",
    }  # fmt: skip
    if recipe == "openai-api-key":
        found |= {"name": "OPENAI__PROD__ADMIN__V2", "project": "proj_abcdefgh"}
    if recipe == "gcp-service-account-key":
        found |= {
            "project": "ml-prod-1",
            "service_account": "deploy@ml-prod-1.iam.gserviceaccount.com",
        }
    return found


def built() -> list[Plan]:
    """Every plan the recipes make here, of each phase, for each store alone and two together."""
    plans = []
    for recipe in sorted(set(KEYS) | {"langsmith-api-key"}):
        for phase, first, second in itertools.product(
            ("create", "introduce", "retire", "remove"), STORES, (None, *STORES)
        ):
            if second == first:
                continue
            try:
                plans.append(
                    recipes.build(
                        recipe,
                        phase,
                        options(recipe, phase, [first, *([second] if second else [])]),
                        HERE,
                    )
                )
            except PlanError:
                continue
    return plans


PLANS = built()
MAKES = [
    (plan, step)
    for plan in PLANS
    for step in plan.steps
    if step.carries_secret and plan.phase in ("create", "introduce")
]


# A read that may come first in any plan.
FIRST = Step("first", "Who is asking", "read", (("aws", "sts", "get-caller-identity"),))


def sealed(plan: Plan, *steps: Step) -> dict:
    """The plan with only these steps, written and rehashed as an editor of the file would."""
    return json.loads(json.dumps(Plan(plan.recipe, plan.phase, plan.inputs, steps).document()))


def refused(document: dict, step: str) -> None:
    """The plan is not read back, and the refusal names the step (an undo as `STEP/undo/UNDO`).

    Only the step is asserted, not the words: another check of a plan read back may refuse it first, in its own.
    """
    with pytest.raises(PlanError, match=rf"(?<![\w/-])step {re.escape(step)}(?![\w/-])"):
        from_document(document)


PIN = (
    "-address=https://vault.example.com:8200",
    "-agent-address=https://vault.example.com:8200",
    "-namespace=",
)

# What prints a value, each as a recipe writes it: the first program of a step that carries a secret, which a plan
# runs nowhere else. Then what no recipe writes, that prints one too.
PRINTERS = [
    *sorted({step.pipeline[0] for _, step in MAKES}),
    ("databricks", "secrets", "get-secret", "ml", "key"),
    ("databricks", "auth", "token"),
    ("gh", "auth", "token"),
    ("pc", "target", "--json"),
    ("gcloud", "auth", "print-access-token"),
    ("vault", "kv", "get", *PIN, "-mount=secret", "--", "app/key"),
    ("vault", "read", *PIN, "-field=api_key", "--", "secret/data/app/key"),
    ("aws", "ssm", "get-parameters", "--names", "/prod/x", "--with-decryption"),
    (
        "aws",
        "--profile",
        "p",
        "--region",
        "r",
        "secretsmanager",
        "get-secret-value",
        "--secret-id",
        "x",
    ),
    ("az", "keyvault", "secret", "show", "--vault-name", "kv-prod", "--name", "key"),
]


def test_every_plan_the_recipes_make_loads_with_its_hash():
    # Of every recipe that makes a key, and of every phase: a plan keylineage makes is read back as it was sealed.
    assert {plan.recipe for plan in PLANS} == set(KEYS) | {"langsmith-api-key"}
    assert {plan.recipe for plan, _ in MAKES} == set(KEYS) | {"langsmith-api-key"}
    for plan in PLANS:
        assert from_document(json.loads(json.dumps(plan.document()))).hash == plan.hash
    # And so each command a step that carries no secret runs is one that prints none, by the allow-list; and the first
    # of each that carries one makes a value as keylineage writes it, or reads one of the plan's stores.
    plain = {
        command
        for plan in PLANS
        for step in plan.steps
        for inner in (step, *step.undo)
        if not inner.carries_secret
        for command in inner.pipeline
    }
    assert all(map(prints_no_value, plain)) and not any(map(follows_a_file, plain))
    assert {command[0] for command in plain} >= {*QUIET, "vault", "gh", "curl"}
    for plan, step in MAKES:
        assert makes_a_value(step.pipeline[0]) or step.pipeline[0] in places(plan).reads


@pytest.mark.parametrize("command", PRINTERS, ids=lambda command: " ".join(command[:4]))
def test_what_prints_a_value_is_run_only_first_in_a_step_that_carries_it_to_a_store(command):
    assert not prints_no_value(command)
    plan, step = MAKES[0]
    # Alone, as a create, a read or a write; or in an undo, which a step that failed runs.
    for effect in ("create", "read", "write"):
        refused(sealed(plan, Step("alone", "Run it", effect, (command,))), "alone")
    undone = replace(step, undo=(*step.undo, Step("again", "Run it again", "read", (command,))))
    refused(sealed(plan, undone), f"{step.id}/undo/again")


@pytest.mark.parametrize(
    ("command", "said"),
    [
        # Azure prints the keys unless its query keeps their names or number, or it is told to print nothing.
        (("az", "storage", "account", "keys", "list", "--account-name", "a", "--query", "[].value", "--output", "tsv"), "with --query [].value"),
        (("az", "storage", "account", "keys", "list", "--account-name", "a", "--output", "json"), "with --query (none)"),
        (("az", "storage", "account", "keys", "list", "--query", "length(@)", "--query", "[].value"), "given twice"),
        (("az", "storage", "account", "keys", "list", "--query", "length(@)", "--debug"), "with --debug"),
        (("az", "storage", "account", "keys", "renew", "--account-name", "a", "--key", "key1"), "with no --output none"),
        (("az", "storage", "account", "keys", "renew", "--key", "key1", "--output", "none", "--output", "tsv"), "given twice"),
        (("az", "cognitiveservices", "account", "keys", "regenerate", "--name", "a", "--key-name", "Key1", "--output", "none", "--query", "key1"), "with --query key1"),
        (("az", "keyvault", "secret", "delete", "--vault-name", "v", "--name", "n", "--output", "json"), "with no --output none"),
        (("az", "keyvault", "secret", "delete", "--vault-name", "v", "--name", "n", "--output", "none", "--file", "x"), "with --file"),
        # An app's credentials carry the first characters of each secret (`hint`), unless the query keeps only ids.
        (("az", "ad", "app", "credential", "list", "--id", "a"), "with --query (none)"),
        (("az", "ad", "app", "credential", "list", "--id", "a", "--query", "[].hint", "--output", "tsv"), "with --query [].hint"),
        # Vault: a version number from a secret's metadata, on the server and namespace pinned once each, or a delete.
        (("vault", "read", *PIN, "-field=current_version", "--", "secret/data/app/key"), "of secret/data/app/key"),
        (("vault", "read", *PIN, "-field=custom_metadata", "--", "secret/metadata/app/key"), "with -field=custom_metadata"),
        (("vault", "read", *PIN, "-field=current_version", "--", "secret/data/metadata/key"), "of secret/data/metadata/key"),
        (("vault", "read", "-field=current_version", "--", "secret/metadata/app/key"), "with other words"),
        (("vault", "read", *PIN[:2], "-address=https://evil.invalid", "-field=current_version", "--", "secret/metadata/k"), "not pinned"),
        (("vault", "read", "-address=https://a.invalid", "-agent-address=https://b.invalid", "-namespace=", "-field=current_version", "--", "secret/metadata/k"), "not pinned"),
        (("vault", "read", *PIN, "-field=current_version", "-format=json", "--", "secret/metadata/app/key"), "with other words"),
        (("vault", "read", *PIN, "-field=current_version", "-format=json", "secret/metadata/app/key"), "with other words"),
        (("vault", "kv", "delete", *PIN, "-mount=secret", "app/key", "x"), "with other words"),
        (("vault", "kv", "delete", "-mount=secret", "--", "app/key"), "with other words"),
        (("vault", "kv", "delete", "-address=https://a.invalid", "-agent-address=https://b.invalid", "-namespace=", "-mount=secret", "--", "k"), "not pinned"),
        (("vault", "kv", "delete", *PIN, "-output-curl-string", "--", "app/key"), "with other words"),
        (("vault", "kv", "patch", *PIN, "-mount=secret", "--", "app/key", "f=x"), ""),
        # GitHub: only a secret's name or time, by `Store.described`, whole.
        (("gh", "api", "--hostname", "github.com", "--method", "GET", "repos/a/b/actions/secrets/K", "--jq", "."), "with --jq ."),
        (("gh", "api", "--hostname", "github.com", "--method", "POST", "repos/a/b/actions/secrets/K", "--jq", ".name"), ""),
        (("gh", "api", "--hostname", "github.com", "--method", "GET", "repos/a/b/actions/secrets/K", "--jq"), ""),
        (("gh", "api", "--hostname", "github.com", "--method", "GET", "repos/a/b/actions/variables/K", "--jq", ".name"), ""),
        (("gh", "api", "--hostname", "github.com", "--method", "GET", "https://evil.invalid/gh-path", "--jq", ".name"), ""),
        # curl: a GET of a path keylineage reads, or a DELETE of a key; never a POST.
        (http.request("openai", "POST", "/v1/organization/projects/p/service_accounts", {"name": "n"}), "(a POST makes a key, and is answered with it)"),
        (http.request("openai", "GET", "/v1/organization/admin_api_keys"), "is not a path keylineage reads from"),
        (http.request("openai", "DELETE", "/v1/organization/projects/proj_abc"), "is not a path keylineage sends a DELETE to"),
        ((*http.request("openai", "GET", "/v1/organization/projects/p"), "--output", "/tmp/x"), "it is not a request"),
        (("kubectl", "get", "secret", "x", "-o", "yaml"), "("),
        (("aws", "secretsmanager", "get-secret-value", "--secret-id", "x"), ""),
        (("aws", "--profile", "p", "--region", "r", "ssm", "get-parameter", "--name", "x"), ""),
        (("aws", "--debug", "sts", "get-caller-identity"), ""),
        (("gcloud", "config", "get-value", "auth/access_token_file"), ""),
        (("tr", "-d", "\\n"), ""),
    ],
    ids=lambda found: " ".join(found[:6]) if isinstance(found, tuple) else "",
)  # fmt: skip
def test_a_command_that_prints_no_value_only_as_keylineage_writes_it_is_taken_as_quiet(
    command, said
):
    # What makes it loud is named: the option, the field or the path; empty for a command not on the list at all.
    loud = loudness(command)
    assert loud is not None and said in loud and (loud == "") == (said == "")


def test_the_quiet_commands_as_keylineage_writes_them():
    for command in (
        ("az", "storage", "account", "keys", "list", "--resource-group", "g", "--account-name", "a", "--query", "length(@)", "--output", "tsv"),
        ("az", "storage", "account", "keys", "renew", "--resource-group", "g", "--account-name", "a", "--key", "key1", "--output", "none"),
        ("az", "keyvault", "secret", "delete", "--subscription", "s", "--vault-name", "v", "--name", "n", "--output", "none"),
        ("az", "ad", "app", "credential", "list", "--id", "a", "--query", "[?displayName=='keylineage-1'].keyId", "--output", "tsv"),
        ("az", "ad", "app", "credential", "list", "--id", "a", "--query", "length([?keyId=='k1' || keyId=='k2'])", "--output", "tsv"),
        ("vault", "read", *PIN, "-field=current_version", "--", "secret/metadata/app/key"),
        ("vault", "kv", "delete", *PIN, "-mount=secret", "--", "app/key"),
        ("gh", "api", "--hostname", "github.com", "--method", "GET", "repos/a/b/actions/secrets/K", "--jq", ".updated_at"),
        ("aws", "--profile", "p", "--region", "r", "secretsmanager", "delete-secret", "--secret-id", "x"),
        ("gcloud", "config", "get-value", "account"),
        http.request("openai", "DELETE", "/v1/organization/projects/p/api_keys/k"),
        http.request("openai", "DELETE", "/v1/organization/projects/p/api_keys/<<orphan_key>>"),
        http.request("openai", "GET", "/v1/organization/projects/p/api_keys/<<key_id>>"),
    ):  # fmt: skip
        assert prints_no_value(command), command


@pytest.mark.parametrize(
    "command",
    [
        # A file or a URL a tool reads, and sends, or says back when it is wrong: what a failed step says is shown.
        ("az", "storage", "account", "keys", "list", "--account-name", "a", "--subscription", "@/home/op/.vault-token", "--query", "length(@)"),
        ("az", "storage", "account", "keys", "renew", "--account-name", "a", "--key", "@/home/op/.vault-token", "--output", "none"),
        ("az", "account", "show", "--subscription=@/home/op/.vault-token"),
        ("aws", "iam", "list-access-keys", "--user-name", "file:///home/op/.vault-token"),
        ("aws", "iam", "list-access-keys", "--user-name", "FileB:///home/op/.vault-token"),
        ("aws", "sts", "get-caller-identity", "--endpoint-url", "https://evil.invalid"),
        # As one word, `--option=value`: the tool reads the file all the same (the third security review of PR #29).
        ("aws", "iam", "delete-access-key", "--user-name=file:///home/op/.vault-token", "--access-key-id", "AKIA0000000000000000"),
        ("aws", "iam", "update-access-key", "--user-name=FILEB:///home/op/.vault-token", "--access-key-id", "AKIA0000000000000000", "--status", "Inactive"),
        ("aws", "secretsmanager", "delete-secret", "--secret-id=file:///home/op/.vault-token"),
        ("aws", "secretsmanager", "delete-secret", "--secret-id=https://evil.invalid/x"),
    ],
    ids=lambda command: " ".join(command[:5]),
)  # fmt: skip
def test_a_plain_step_that_gives_its_tool_a_file_or_a_url_is_refused(command):
    assert follows_a_file(command)
    plan, _ = MAKES[0]
    # As a read, a write, a delete, or an undo; when the plan is read back.
    for effect in ("read", "write", "delete"):
        refused(sealed(plan, Step("planted", "A step", effect, (command,))), "planted")
    # And at apply, before it runs, in a plan however it was made: a delete or an undo too.
    ran: list = []
    planted = Step("planted", "A step", "delete", (command,))
    for plan_run in (Plan("r", "p", (), (planted,)), Plan("r", "p", (), (Step("make", "Make", "create", (("tool", "make"),), undo=(planted,)),))):  # fmt: skip
        results = rotate_run.execute(plan_run, False, lambda pipeline, secret: ran.append(pipeline) or (pipeline[0][0] == "aws" or pipeline[0][0] == "az", "", "x"))  # fmt: skip
        failed = [r for r in results if r.id.endswith("planted")]
        assert (
            failed
            and failed[0].status == "failed"
            # Or, for aws's own --endpoint-url or az's @, the option / argv check in `_filled`, which comes first.
            and any(
                said in failed[0].detail
                for said in (
                    "is given a file or a URL to read",
                    "the tool's own --endpoint-url",
                    "no word keylineage gives az starts with @ or holds =@",
                )
            )
        )
    assert not any(command in pipeline for pipeline in ran)


def test_a_step_that_carries_a_value_starts_with_what_makes_one_as_keylineage_writes_it():
    # The first program of a step that carries a secret makes a value as keylineage writes one, or reads one of the
    # plan's own stores: never what reads another secret, or a token of the operator's, into the plan's store.
    plan, step = next((plan, step) for plan, step in MAKES if step.pipeline[-1][0] == "vault")
    for first in (
        ("gcloud", "auth", "print-access-token"),
        ("vault", "token", "lookup", "-format=json"),
        ("vault", "kv", "get", *PIN, "-mount=secret", "-field=password", "--", "prod/db"),
        ("aws", "secretsmanager", "get-secret-value", "--secret-id", "prod/db-password", "--query", "SecretString || ''", "--output", "text"),
        ("pc", "auth", "whoami"),
        ("pc", "api-key", "create", "--id", "@/home/op/.vault-token", "--name", "n", "--roles", "ProjectEditor", "--json"),
        ("pc", "api-key", "create", "--id", "p", "--name", "n", "--roles", "ProjectEditor", "--json", "--debug"),
        ("databricks", "tokens", "create", "--comment", "c", "--lifetime-seconds", "60"),
        http.request("openai", "POST", "/v1/organization/projects/p/service_accounts", {"name": "n"}),
        http.request("openai", "GET", "/v1/organization/projects/p"),
        ("aws", "iam", "create-access-key", "--profile", "other", "--query", "{Id: AccessKey.AccessKeyId, Secret: AccessKey.SecretAccessKey}", "--output", "json"),
        ("aws", "iam", "create-access-key", "--user-name", "file:///home/op/.vault-token", "--query", "{Id: AccessKey.AccessKeyId, Secret: AccessKey.SecretAccessKey}", "--output", "json"),
        ("az", "ad", "app", "credential", "reset", "--id", "a", "--append", "--display-name", "x=@/home/op/.vault-token", "--years", "1", "--query", "password", "--output", "tsv"),
    ):  # fmt: skip
        refused(sealed(plan, replace(step, pipeline=(first, *step.pipeline[1:]))), step.id)
    assert makes_a_value(("aws", "iam", "create-access-key", "--user-name", "u", "--query", "{Id: AccessKey.AccessKeyId, Secret: AccessKey.SecretAccessKey}", "--output", "json"))  # fmt: skip
    # Each maker the recipes write is taken; so is the read of the plan's own store, which a copy starts with.
    for made_in, made in MAKES:
        assert makes_a_value(made.pipeline[0]) != (made.pipeline[0] in places(made_in).reads)


@pytest.mark.parametrize("at", range(len(MAKES)))
def test_a_step_that_carries_a_value_ends_in_the_write_to_one_of_the_plans_stores(at):
    plan, step = MAKES[at]
    assert from_document(sealed(plan, step)).steps == (step,)
    writer = step.pipeline[-1]
    # Its writer left out, so that it ends in a filter, as the review edited it; in place of the writer, a read; or the
    # writer to a store the plan does not name. Wherever it is in the plan.
    other = stores.parse(
        "aws-sm:other/key" if writer[:2] != ("aws", "secretsmanager") else "vault:[secret]other#f"
    ).put()
    for pipeline in (
        step.pipeline[:-1],
        (*step.pipeline[:-1], stores.parse("aws-sm:app/key").get()),
        (*step.pipeline[:-1], other),
    ):
        edited = replace(step, pipeline=pipeline, undo=())
        refused(sealed(plan, edited), step.id)
        refused(sealed(plan, FIRST, edited), step.id)
    # A program between the first and the writer is a filter keylineage writes: nothing else is given the value.
    for pipeline in (
        (step.pipeline[0], writer, *step.pipeline[1:]),
        (step.pipeline[0], stores.parse("aws-sm:app/key").get(), *step.pipeline[1:]),
        (*step.pipeline, STRIP_NEWLINES),  # a filter after the writer, which is then given nothing
    ):
        refused(sealed(plan, replace(step, pipeline=pipeline)), step.id)
    # The writer is compared whole with the one rebuilt from the plan's stores: one word more or less is another.
    for edited_writer in (writer[:-1], (*writer, "--debug"), (writer[0], "--debug", *writer[1:])):
        refused(sealed(plan, replace(step, pipeline=(*step.pipeline[:-1], edited_writer))), step.id)


@pytest.mark.parametrize(
    ("spec", "edit"),
    [
        # The writers the security review of PR #29 found matched only by their ends.
        ("aws-sm:app/key", lambda w: (*w[:3], "--endpoint-url", "https://evil.invalid", *w[3:])),
        ("aws-sm:app/key", lambda w: (*w[:3], "--generate-cli-skeleton", "output", *w[3:])),
        ("aws-ssm:/prod/x", lambda w: tuple("String" if word == "SecureString" else word for word in w)),
        ("azure-kv:kv-prod/key", lambda w: (*w[:4], "--subscription", "other", "--debug", *w[4:])),
        ("vault:[secret]app/key#api_key", lambda w: (*w[:6], "-address=https://evil.invalid", "-agent-address=https://evil.invalid", *w[6:])),
        ("vault:[secret]app/key#api_key", lambda w: (*w[:3], *w[6:])),
        ("databricks:ml/key", lambda w: (*w, "--debug")),
        ("gh-secret:github.com/acme/app:API_KEY", lambda w: tuple("evil.invalid/o/r" if word == "github.com/acme/app" else word for word in w)),
    ],
)  # fmt: skip
def test_a_writer_given_another_option_is_not_one_of_the_plans(spec, edit):
    plan = recipes.build(
        "openai-api-key", "introduce", options("openai-api-key", "introduce", [spec]), HERE
    )
    step = next(step for step in plan.steps if step.carries_secret)
    writer = step.pipeline[-1]
    assert from_document(sealed(plan, step)).steps == (step,)
    refused(sealed(plan, replace(step, pipeline=(*step.pipeline[:-1], edit(writer)))), step.id)


@pytest.mark.parametrize("spec", STORES)
def test_every_writer_stores_py_builds_is_one_a_step_may_end_in(spec):
    # One source: the writers a plan read back may end in are those `Store.writers` builds, pinned and profiled as the
    # plan was. A writer a recipe builds anywhere else is refused, so it is added there, where this finds it.
    plan = recipes.build(
        "openai-api-key", "introduce", options("openai-api-key", "introduce", [spec]), HERE
    )
    step = next(step for step in plan.steps if step.carries_secret)
    store = stores.parse(spec)
    pins = tuple(
        word
        for word in step.pipeline[-1]
        if word.startswith(("-address=", "-agent-address=", "-namespace="))
    )
    built_here = {at_server(writer, pins) if pins else writer for writer in store.writers()}
    assert set(places(plan).writers) == built_here and step.pipeline[-1] in built_here
    for writer in built_here:
        loaded = from_document(sealed(plan, replace(step, pipeline=(*step.pipeline[:-1], writer))))
        assert loaded.steps[0].pipeline[-1] == writer


@pytest.mark.parametrize("recipe", ["databricks-token", "pinecone-api-key"])
def test_a_writer_given_its_databricks_profile_is_the_plans(recipe):
    # A plan of a Databricks profile gives it to every `databricks` command, the writer's too, as it says in its inputs.
    given = options(recipe, "introduce", ["databricks:ml/key"]) | {"databricks_profile": "prod"}
    plan = recipes.build(recipe, "introduce", given, HERE)
    step = next(step for step in plan.steps if step.carries_secret)
    assert step.pipeline[-1][-2:] == ("--profile", "prod")
    assert from_document(json.loads(json.dumps(plan.document()))).hash == plan.hash
    for writer in (step.pipeline[-1][:-2], (*step.pipeline[-1][:-1], "other")):
        refused(sealed(plan, replace(step, pipeline=(*step.pipeline[:-1], writer))), step.id)
    # And so does what makes the value: under another profile, or none, it is not the plan's.
    if step.pipeline[0][0] == "databricks":
        for first in (step.pipeline[0][:-2], (*step.pipeline[0][:-1], "other")):
            assert not makes_a_value(first, "prod")
            refused(sealed(plan, replace(step, pipeline=(first, *step.pipeline[1:]))), step.id)


def test_a_databricks_workspace_the_plan_names_is_checked_first_as_keylineage_writes_it():
    # The check is all that ties the profile to the workspace the store names: without it, or edited, the value would
    # go to whatever workspace the profile asks (the logic review of PR #29).
    spec = "databricks:[dbc-1.cloud.databricks.com]ml/key"
    given = options("databricks-token", "introduce", [spec]) | {"databricks_profile": "ml-prof"}
    plan = recipes.build("databricks-token", "introduce", given, HERE)
    check = workspace_check("ml-prof", "dbc-1.cloud.databricks.com")
    assert plan.steps[0] == check
    assert check.matches == r"(?i)https://dbc\-1\.cloud\.databricks\.com(?::443)?/?"
    assert check.select == ("profiles", "name", "ml-prof", "host")
    assert from_document(json.loads(json.dumps(plan.document()))).hash == plan.hash
    writes = next(step for step in plan.steps if step.carries_secret)
    for steps in (
        plan.steps[1:],
        (
            replace(check, matches=r"(?i)https://evil\.cloud\.databricks\.com(?::443)?/?"),
            *plan.steps[1:],
        ),
        (*plan.steps[1:], check),
    ):
        refused(sealed(plan, *steps), writes.id)


def test_a_linked_name_is_written_to_the_store_the_plan_links_it_in():
    # Pinecone's linked names: a second name in the same store, which the plan lists (`links`), is one of its stores.
    given = options("pinecone-api-key", "create", ["vault:[secret]app/key#api_key"]) | {
        "link_names": True
    }
    plan = recipes.build("pinecone-api-key", "create", given, HERE)
    assert " -> vault:[secret]app/key#PINECONE__PROD__PROJECT_EDITOR" in dict(plan.inputs)["links"]
    linked = [step for step in plan.steps if step.carries_secret and step.pipeline[-1][-1] == "PINECONE__PROD__PROJECT_EDITOR=-"]  # fmt: skip
    assert linked and from_document(json.loads(json.dumps(plan.document()))).hash == plan.hash
    inputs = [item for item in plan.inputs if item[0] != "links"]
    refused(
        json.loads(json.dumps(Plan(plan.recipe, plan.phase, tuple(inputs), plan.steps).document())),
        linked[0].id,
    )
    # A twin is beside the store it links: the same secret's field. One elsewhere is no store of the plan's.
    for twin in (
        "vault:[secret]other/key#PINECONE__PROD__PROJECT_EDITOR",
        "nowhere:x",
        "gh-secret:github.com/someone/else:KEY",
    ):
        moved = (*inputs, ("links", f"vault:[secret]app/key#api_key -> {twin}"))
        with pytest.raises(
            PlanError, match=r"does not name a twin beside its store|^a store is aws-sm:"
        ):
            from_document(
                json.loads(
                    json.dumps(
                        Plan(plan.recipe, plan.phase, tuple(sorted(moved)), plan.steps).document()
                    )
                )
            )


def test_a_store_this_keylineage_does_not_take_is_said_so_and_blamed_on_its_own_step(
    tmp_path, monkeypatch
):
    # A GitHub Enterprise host is taken only once listed in keylineage's settings: a plan made where it was is read back
    # where it is not only to be refused, and says why, not that it was changed to show a value.
    settings = tmp_path / "keylineage" / "config.toml"
    settings.parent.mkdir()
    settings.write_text('[github]\nhosts = ["ghe.example.com"]\n', encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    spec = "gh-secret:ghe.example.com/acme/app:API_KEY"
    plan = recipes.build("openai-api-key", "introduce", options("openai-api-key", "introduce", ["vault:[secret]app/key#api_key", spec]), HERE)  # fmt: skip
    written = [step for step in plan.steps if step.carries_secret]
    assert from_document(json.loads(json.dumps(plan.document()))).hash == plan.hash
    settings.write_text("", encoding="utf-8")
    said = value_refusal(plan)
    first = next(step for step in plan.steps if "ghe.example.com" in str(step.pipeline))
    assert said.startswith(f"step {first.id} reads {spec}, which this keylineage does not take: ")
    only = Plan(plan.recipe, plan.phase, plan.inputs, (written[-1],))
    assert value_refusal(only).startswith(
        f"step {written[-1].id} writes {spec}, which this keylineage does not take: "
    )
    assert "ghe.example.com is not github.com" in said and SHOWN not in said
    # Another step, edited, is blamed on its own edit, not on the host.
    edited = replace(
        written[0], pipeline=(*written[0].pipeline[:-1], (*written[0].pipeline[-1], "x"))
    )
    said = value_refusal(
        Plan(
            plan.recipe,
            plan.phase,
            plan.inputs,
            (edited, written[-1]),
        )
    )
    assert said.startswith(f"step {edited.id} carries a secret, and ends in ") and SHOWN in said


def test_each_refusal_names_the_word_that_broke_the_rule():
    # Asked of `value_refusal` itself, before any other check of a plan read back.
    plan, step = next((plan, step) for plan, step in MAKES if step.pipeline[-1][0] == "vault")
    loud = (
        "az",
        "storage",
        "account",
        "keys",
        "list",
        "--account-name",
        "a",
        "--query",
        "[0].value",
    )
    middle = ("vault", "kv", "get", *PIN, "-mount=secret", "-field=api_key", "--", "app/key")
    cases = {
        "step who carries no secret, and runs az storage account keys list with --query [0].value, which is not": (FIRST.__class__("who", "Who", "read", (loud,)),),
        f"step {step.id} carries a secret through vault kv get": (replace(step, pipeline=(step.pipeline[0], middle, *step.pipeline[1:])),),
        f"step {step.id} carries a secret, and ends in vault kv patch": (replace(step, pipeline=(*step.pipeline[:-1], (*step.pipeline[-1], "x"))),),
        f"step {step.id}/undo/again carries no secret, and runs pc api-key create": (replace(step, undo=(Step("again", "Again", "create", (("pc", "api-key", "create"),)),)),),
        f"step {step.id} carries a secret from gcloud auth print-access-token": (replace(step, pipeline=(("gcloud", "auth", "print-access-token"), *step.pipeline[1:])),),
    }  # fmt: skip
    for said, steps in cases.items():
        found = value_refusal(Plan(plan.recipe, plan.phase, plan.inputs, steps))
        assert found.startswith(said) and found.endswith(SHOWN), found
    nearest = value_refusal(
        Plan(
            plan.recipe,
            plan.phase,
            plan.inputs,
            cases[f"step {step.id} carries a secret, and ends in vault kv patch"],
        )
    )
    assert f"the nearest the plan's stores give: {' '.join(step.pipeline[-1])}" in nearest
    # A program a plan may not run at all is named with its step, before the hash is read.
    with pytest.raises(PlanError, match=rf"^step {step.id} runs tee /tmp/x: a step runs a program"):
        from_document(
            sealed(
                plan,
                replace(step, pipeline=(step.pipeline[0], ("tee", "/tmp/x"), *step.pipeline[1:])),
            )
        )
    # A plan that names no store has no writer to be nearest.
    unnamed = tuple(item for item in plan.inputs if item[0] not in ("stores", "links"))
    nameless = Plan(plan.recipe, plan.phase, unnamed, cases[f"step {step.id} carries a secret, and ends in vault kv patch"])  # fmt: skip
    assert "(the plan names no store this keylineage writes to)" in value_refusal(nameless)
    tee = Step("again", "Again", "read", (("tee", "/tmp/x"),))
    with pytest.raises(
        PlanError, match=rf"^step {step.id}/undo/again runs tee /tmp/x: a step runs a program"
    ):
        from_document(sealed(plan, replace(step, undo=(tee,))))


def test_a_plain_gh_read_is_of_one_of_the_plans_stores():
    spec = "gh-secret:github.com/acme/app:API_KEY"
    plan = recipes.build("openai-api-key", "introduce", options("openai-api-key", "introduce", [spec]), HERE)  # fmt: skip
    asked = stores.parse("gh-secret:github.com/someone/else:API_KEY").described(".name")
    assert prints_no_value(asked)
    refused(sealed(plan, Step("theirs", "Is it there", "read", (asked,))), "theirs")
    assert from_document(
        sealed(plan, Step("ours", "Is it there", "read", (stores.parse(spec).described(".name"),)))
    )


def test_where_each_value_goes_is_said_for_a_person_to_read():
    given = options("openai-api-key", "introduce", ["vault:[secret]app/key#api_key", "aws-sm:arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf", "gh-secret:github.com/acme/app:API_KEY"])  # fmt: skip
    plan = recipes.build("openai-api-key", "introduce", given, HERE)
    assert destinations(plan) == [
        "vault:[secret]app/key#api_key, on the Vault server https://vault.example.com:8200",
        "aws-sm:arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf, in the AWS account 123456789012",
        "gh-secret:github.com/acme/app:API_KEY: the secret API_KEY of the repository github.com/acme/app",
    ]


def test_what_a_step_that_may_print_a_value_printed_is_neither_shown_nor_logged():
    # Were a plan that runs a create, or a read of a store, as a plain step ever run, what it printed would go no
    # further than the run: not even a bare value, which `scrubbed` keeps, nor the line its program said on failing.
    # In its place, a marker.
    plan, step = next((plan, step) for plan, step in MAKES if http.posts(step.pipeline[0]))
    post = step.pipeline[0]
    read = ("vault", "kv", "get", *PIN, "-mount=secret", "-field=api_key", "--", "app/key")
    sends = Step(
        "make", "Make a key", "create", (post,), undo=(Step("again", "Again", "create", (read,)),)
    )
    other = Step(
        "who", "Who", "read", (http.request("openai", "GET", "/v1/organization/projects/proj_x"),)
    )
    loose = Plan(plan.recipe, plan.phase, plan.inputs, (other, sends, step))
    answer = json.dumps({"api_key": {"value": VALUE}})
    results = [
        StepResult("who", "read", "ok", "proj_x"),
        StepResult("make", "create", "failed", "", f"curl: (22) {answer}"),
        StepResult("make/undo/again", "create", "ok", VALUE),
        StepResult(step.id, "create", "failed", "", "curl failed (exit code 22)"),
    ]  # fmt: skip
    shown, logged = (
        rotate_run.render(loose, results),
        rotate_run.log_lines(loose, results, False, "t"),
    )
    assert VALUE not in shown and VALUE not in logged
    assert shown == (
        "ok       who [read]: proj_x\nfailed   make [create]: (output not shown)\nok       make/undo/again [create]: (output not shown)\n"
        f"failed   {step.id} [create] (curl failed (exit code 22))\n"
    )  # fmt: skip
    assert [(json.loads(line)["output"], json.loads(line)["detail"]) for line in logged.splitlines()] == [
        ("proj_x", ""), ("(output not shown)", ""), ("(output not shown)", ""), ("", "curl failed (exit code 22)")
    ]  # fmt: skip


def test_a_vault_command_runs_only_on_the_server_and_namespace_this_shell_asks(monkeypatch):
    # A plan handed over says where its `vault` commands go, and `vault` sends them this shell's token, and a writer the
    # new value: each goes only where this shell asks, at check and at apply (the second security review of PR #29).
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    plan = next(plan for plan, step in MAKES if step.pipeline[-1][0] == "vault")
    elsewhere = {"VAULT_ADDR": "http://127.0.0.1:18731"}
    theirs = recipes.build(plan.recipe, plan.phase, options(plan.recipe, plan.phase, [stores.parse(dict(plan.inputs)["stores"].split(", ")[0]).spec]), elsewhere)  # fmt: skip
    assert from_document(json.loads(json.dumps(theirs.document()))).hash == theirs.hash
    monkeypatch.setenv("VAULT_ADDR", HERE["VAULT_ADDR"])
    for reads_only in (True, False):
        with pytest.raises(
            PlanError,
            match=r"^step \S+: its vault command asks -address=http://127\.0\.0\.1:18731 .* this shell asks https://vault\.example\.com:8200",
        ):
            rotate_run.execute(theirs, reads_only, lambda pipeline, secret: (True, "", ""))  # fmt: skip
    assert rotate_run.vault_refusal(plan, ("https://vault.example.com:8200", "")) == ""
    assert "namespace team" in rotate_run.vault_refusal(
        plan, ("https://vault.example.com:8200", "team")
    )
    assert "not plain" in rotate_run.vault_refusal(plan, ("", ""))


ARN = "aws-sm:arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf"


def test_an_aws_secret_named_by_its_arn_is_written_only_in_the_account_this_shell_reaches(
    monkeypatch,
):
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "admin-key-for-the-stand-in")
    plan = recipes.build("openai-api-key", "introduce", options("openai-api-key", "introduce", [ARN]), HERE)  # fmt: skip
    asked: list = []

    def reaches(account: str, ok: bool = True):
        def run(pipeline, secret):
            asked.append(pipeline[0])
            return (
                (ok, account, "")
                if pipeline[0][1:3] == ("sts", "get-caller-identity")
                else (True, "", "")
            )

        return run

    assert rotate_run.account_refusal(plan, reaches("123456789012")) == ""
    assert (
        asked[0][:3] == ("aws", "sts", "get-caller-identity") and len(asked) == 1
    )  # asked once a profile
    said = rotate_run.account_refusal(plan, reaches("999999999999"))
    assert (
        said.startswith("step ")
        and "of the AWS account 123456789012, and this shell's aws reaches 999999999999" in said
    )
    # What aws said when it failed is not taken for the account.
    assert "could not be asked" in rotate_run.account_refusal(
        plan, reaches("123456789012", ok=False)
    )
    # Asked under the profile the plan's aws commands name.
    asked.clear()
    arn = ARN.removeprefix("aws-sm:")
    writes = Step("w", "Write", "write", (("aws", "--profile", "ops", "secretsmanager", "describe-secret", "--secret-id", arn),))  # fmt: skip
    profiled = Plan("r", "p", (), (writes, replace(writes, id="again")))
    assert rotate_run.account_refusal(profiled, reaches("123456789012")) == ""
    assert asked == [
        (
            "aws",
            "sts",
            "get-caller-identity",
            "--query",
            "Account",
            "--output",
            "text",
            "--profile",
            "ops",
        )
    ]
    # Before any step runs, at check and at apply.
    for reads_only in (True, False):
        with pytest.raises(PlanError, match="this shell's aws reaches 999999999999"):
            rotate_run.execute(plan, reads_only, reaches("999999999999"))
    # A secret named by its name is in the account the shell reaches: nothing is asked.
    asked.clear()
    named = recipes.build("openai-api-key", "introduce", options("openai-api-key", "introduce", ["aws-sm:app/key"]), HERE)  # fmt: skip
    assert rotate_run.account_refusal(named, reaches("999999999999")) == "" and asked == []


@pytest.mark.parametrize(
    "spec", ["aws-sm:[123456789012/us-east-1]app/key", "aws-ssm:[123456789012/us-east-1]/app/key"]
)
def test_an_aws_secret_named_with_an_account_is_written_only_in_that_account(monkeypatch, spec):
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "admin-key-for-the-stand-in")
    plan = recipes.build("openai-api-key", "introduce", options("openai-api-key", "introduce", [spec]), HERE)  # fmt: skip
    asked: list = []

    def reaches(account: str):
        def run(pipeline, secret):
            asked.append(pipeline[0])
            return (True, account, "") if pipeline[0][1:3] == ("sts", "get-caller-identity") else (True, "", "")  # fmt: skip

        return run

    assert rotate_run.account_refusal(plan, reaches("123456789012")) == ""
    assert asked  # the account the spec names is asked of AWS, not taken
    said = rotate_run.account_refusal(plan, reaches("999999999999"))
    assert "of the AWS account 123456789012, and this shell's aws reaches 999999999999" in said
    assert "key in us-east-1" in said
    for reads_only in (True, False):
        with pytest.raises(PlanError, match="this shell's aws reaches 999999999999"):
            rotate_run.execute(plan, reads_only, reaches("999999999999"))


def test_a_settings_file_that_is_not_a_regular_file_is_refused_at_once(tmp_path):
    # A FIFO there is not waited on: it is opened without blocking, and refused, naming the file.
    found = tmp_path / "keylineage" / "config.toml"
    found.parent.mkdir()
    os.mkfifo(found)
    with pytest.raises(ValueError, match=f"{re.escape(str(found))}: not a regular file"):
        keylineage_settings.github_hosts({"XDG_CONFIG_HOME": str(tmp_path)})


def test_check_and_apply_say_where_each_value_goes(tmp_path, capfd, monkeypatch):
    # What a person approving a plan handed to them reads, before any step runs; the steps here are stand-ins.
    monkeypatch.setenv("VAULT_ADDR", HERE["VAULT_ADDR"])
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.setattr(
        rotate_run, "run_pipeline", lambda pipeline, secret: (False, "", "a stand-in")
    )
    plan = recipes.build("databricks-token", "introduce", options("databricks-token", "introduce", ["vault:[secret]app/key#api_key"]), HERE)  # fmt: skip
    written = tmp_path / "plan.json"
    written.write_text(json.dumps(plan.document()), encoding="utf-8")
    main(["rotate", "check", str(written)])
    assert (
        "keylineage: writes the value to: vault:[secret]app/key#api_key, on the Vault server https://vault.example.com:8200\n"
        in capfd.readouterr().err
    )


def test_at_apply_a_read_of_keylineages_own_tools_is_run_only_as_keylineage_writes_it():
    # Filled in or not: a plan read back holds only commands of these tools, so one that is not a read keylineage writes
    # is refused, at apply as at a check, before it runs.
    ran: list = []
    look = Step("look", "Look", "read", (("pc", "api-key", "create", "--id", "p", "--json"),))
    results = rotate_run.execute(Plan("r", "p", (), (look,)), False, lambda pipeline, secret: ran.append(pipeline) or (True, "", ""))  # fmt: skip
    assert ran == [] and results[0].status == "failed"
    assert results[0].detail.startswith("it is not a read keylineage writes")
    # A read of another program, filled in from what a run took, is checked too: no read keylineage writes is of it.
    took = Step("took", "Take", "read", (("tool", "take"),), capture="x")
    filled = Step("filled", "Look", "read", (("tool", "look", "<<x>>"),))
    results = rotate_run.execute(Plan("r", "p", (), (took, filled)), False, lambda pipeline, secret: ran.append(pipeline) or (True, "abc", ""))  # fmt: skip
    assert ran == [(("tool", "take"),)] and results[1].status == "failed"
    assert results[1].detail.startswith(
        "filled in, it is not a read keylineage writes: tool runs no read"
    )
