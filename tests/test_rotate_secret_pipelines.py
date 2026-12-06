"""A value a plan makes or reads goes only to a store: an edited plan that would show one is not read back.

Finding 1 of the second security review of PR #22: a plan edited to leave out a create step's store writer, or to send
the vendor's create POST as a plain step, loaded once rehashed, and `rotate apply` printed and logged the new key. The
security review of PR #29: so did any create or read of a store run as a plain step, and a writer matched only by its
ends could be given an option that sends the value elsewhere.
"""

from __future__ import annotations

import itertools
import json
from dataclasses import replace

import pytest

from keylineage.rotate import http, recipes, stores
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import (
    QUIET,
    STRIP_NEWLINES,
    Plan,
    PlanError,
    Step,
    from_document,
    prints_no_value,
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


PIN = (
    "-address=https://vault.example.com:8200",
    "-agent-address=https://vault.example.com:8200",
    "-namespace=",
)
SHOWS = "keylineage never runs a step that could show a value"
NOT_A_STORE = "carries a secret, and does not end in the write to one of the plan's stores"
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
    # And so each command a step that carries no secret runs is one that prints none, by the allow-list.
    plain = {
        command
        for plan in PLANS
        for step in plan.steps
        for inner in (step, *step.undo)
        if not inner.carries_secret
        for command in inner.pipeline
    }
    assert all(map(prints_no_value, plain))
    assert {command[0] for command in plain} >= {*QUIET, "vault", "gh", "curl"}


@pytest.mark.parametrize("command", PRINTERS, ids=lambda command: " ".join(command[:4]))
def test_what_prints_a_value_is_run_only_first_in_a_step_that_carries_it_to_a_store(command):
    assert not prints_no_value(command)
    plan, step = MAKES[0]
    refused = f"carries no secret, and runs {command[0]}"
    # Alone, as a create, a read or a write; or in an undo, which a step that failed runs.
    for effect in ("create", "read", "write"):
        with pytest.raises(PlanError, match=f"step alone {refused}.*{SHOWS}"):
            from_document(sealed(plan, Step("alone", "Run it", effect, (command,))))
    undone = replace(step, undo=(*step.undo, Step("again", "Run it again", "read", (command,))))
    with pytest.raises(PlanError, match=f"step again {refused}"):
        from_document(sealed(plan, undone))


@pytest.mark.parametrize(
    "command",
    [
        # Azure prints the keys unless its query keeps their names or number, or it is told to print nothing.
        (
            "az",
            "storage",
            "account",
            "keys",
            "list",
            "--account-name",
            "a",
            "--query",
            "[].value",
            "--output",
            "tsv",
        ),
        ("az", "storage", "account", "keys", "list", "--account-name", "a", "--output", "json"),
        ("az", "storage", "account", "keys", "list", "--query", "length(@)", "--query", "[].value"),
        ("az", "storage", "account", "keys", "list", "--query", "length(@)", "--debug"),
        ("az", "storage", "account", "keys", "renew", "--account-name", "a", "--key", "key1"),
        (
            "az",
            "storage",
            "account",
            "keys",
            "renew",
            "--key",
            "key1",
            "--output",
            "none",
            "--output",
            "tsv",
        ),
        (
            "az",
            "cognitiveservices",
            "account",
            "keys",
            "regenerate",
            "--name",
            "a",
            "--key-name",
            "Key1",
            "--output",
            "none",
            "--query",
            "key1",
        ),
        (
            "az",
            "keyvault",
            "secret",
            "delete",
            "--vault-name",
            "v",
            "--name",
            "n",
            "--output",
            "json",
        ),
        (
            "az",
            "keyvault",
            "secret",
            "delete",
            "--vault-name",
            "v",
            "--name",
            "n",
            "--output",
            "none",
            "--file",
            "x",
        ),
        # Vault: a version number from a secret's metadata, on the server and namespace pinned once each, or a delete.
        ("vault", "read", *PIN, "-field=current_version", "--", "secret/data/app/key"),
        ("vault", "read", *PIN, "-field=custom_metadata", "--", "secret/metadata/app/key"),
        ("vault", "read", *PIN, "-field=current_version", "--", "secret/data/metadata/key"),
        ("vault", "read", "-field=current_version", "--", "secret/metadata/app/key"),
        (
            "vault",
            "read",
            *PIN[:2],
            "-address=https://evil.invalid",
            "-field=current_version",
            "--",
            "secret/metadata/k",
        ),
        (
            "vault",
            "read",
            "-address=https://a.invalid",
            "-agent-address=https://b.invalid",
            "-namespace=",
            "-field=current_version",
            "--",
            "secret/metadata/k",
        ),
        (
            "vault",
            "read",
            *PIN,
            "-field=current_version",
            "-format=json",
            "--",
            "secret/metadata/app/key",
        ),
        ("vault", "kv", "delete", *PIN, "-mount=secret", "app/key", "x"),
        ("vault", "kv", "delete", "-mount=secret", "--", "app/key"),
        (
            "vault",
            "kv",
            "delete",
            "-address=https://a.invalid",
            "-agent-address=https://b.invalid",
            "-namespace=",
            "-mount=secret",
            "--",
            "k",
        ),
        ("vault", "kv", "delete", *PIN, "-output-curl-string", "--", "app/key"),
        ("vault", "kv", "patch", *PIN, "-mount=secret", "--", "app/key", "f=x"),
        # GitHub: only a secret's name or time.
        (
            "gh",
            "api",
            "--hostname",
            "github.com",
            "--method",
            "GET",
            "repos/a/b/actions/secrets/K",
            "--jq",
            ".",
        ),
        (
            "gh",
            "api",
            "--hostname",
            "github.com",
            "--method",
            "POST",
            "repos/a/b/actions/secrets/K",
            "--jq",
            ".name",
        ),
        (
            "gh",
            "api",
            "--hostname",
            "github.com",
            "--method",
            "GET",
            "repos/a/b/actions/secrets/K",
            "--jq",
        ),
        # A POST makes a key, and a command keylineage does not write is not taken as quiet.
        http.request(
            "openai", "POST", "/v1/organization/projects/p/service_accounts", {"name": "n"}
        ),
        (*http.request("openai", "GET", "/v1/organization/projects/p"), "--output", "/tmp/x"),
        ("kubectl", "get", "secret", "x", "-o", "yaml"),
        ("aws", "secretsmanager", "get-secret-value", "--secret-id", "x"),
        ("aws", "--profile", "p", "--region", "r", "ssm", "get-parameter", "--name", "x"),
        ("aws", "--debug", "sts", "get-caller-identity"),
        ("gcloud", "config", "get-value", "auth/access_token_file"),
        ("tr", "-d", "\\n"),
    ],
    ids=lambda command: " ".join(command[:6]),
)
def test_a_command_that_prints_no_value_only_as_keylineage_writes_it_is_taken_as_quiet(command):
    assert not prints_no_value(command)


def test_the_quiet_commands_as_keylineage_writes_them():
    for command in (
        ("az", "storage", "account", "keys", "list", "--resource-group", "g", "--account-name", "a", "--query", "length(@)", "--output", "tsv"),
        ("az", "storage", "account", "keys", "renew", "--resource-group", "g", "--account-name", "a", "--key", "key1", "--output", "none"),
        ("az", "keyvault", "secret", "delete", "--subscription", "s", "--vault-name", "v", "--name", "n", "--output", "none"),
        ("vault", "read", *PIN, "-field=current_version", "--", "secret/metadata/app/key"),
        ("vault", "kv", "delete", *PIN, "-mount=secret", "--", "app/key"),
        ("gh", "api", "--hostname", "github.com", "--method", "GET", "repos/a/b/actions/secrets/K", "--jq", ".updated_at"),
        ("aws", "--profile", "p", "--region", "r", "secretsmanager", "delete-secret", "--secret-id", "x"),
        ("gcloud", "config", "get-value", "account"),
        http.request("openai", "DELETE", "/v1/organization/projects/p/api_keys/k"),
    ):  # fmt: skip
        assert prints_no_value(command), command


@pytest.mark.parametrize("at", range(len(MAKES)))
def test_a_step_that_carries_a_value_ends_in_the_write_to_one_of_the_plans_stores(at):
    plan, step = MAKES[at]
    assert from_document(sealed(plan, step)).steps == (step,)
    writer = step.pipeline[-1]
    # Its writer left out, so that it ends in a filter, as the review edited it; in place of the writer, a read; or the
    # writer to a store the plan does not name.
    other = stores.parse(
        "aws-sm:other/key" if writer[:2] != ("aws", "secretsmanager") else "vault:[secret]other#f"
    ).put()
    for pipeline in (
        step.pipeline[:-1],
        (*step.pipeline[:-1], stores.parse("aws-sm:app/key").get()),
        (*step.pipeline[:-1], other),
    ):
        edited = replace(step, pipeline=pipeline, undo=())
        with pytest.raises(
            PlanError, match=f"step {step.id} {NOT_A_STORE}, as keylineage writes it: {SHOWS}"
        ):
            from_document(sealed(plan, edited))
        # Wherever it is in the plan.
        with pytest.raises(PlanError, match=f"step {step.id} {NOT_A_STORE}"):
            from_document(sealed(plan, FIRST, edited))
    # A program between the first and the writer is a filter keylineage writes: nothing else is given the value.
    for pipeline in (
        (step.pipeline[0], writer, *step.pipeline[1:]),
        (step.pipeline[0], stores.parse("aws-sm:app/key").get(), *step.pipeline[1:]),
        (*step.pipeline, STRIP_NEWLINES),  # a filter after the writer, which is then given nothing
    ):
        edited = replace(step, pipeline=pipeline)
        with pytest.raises(
            PlanError,
            match=f"step {step.id} carries a secret through a program that is not a filter",
        ):
            from_document(sealed(plan, edited))
    # The writer is compared whole with the one rebuilt from the plan's stores: one word more or less is another.
    for edited_writer in (writer[:-1], (*writer, "--debug"), (writer[0], "--debug", *writer[1:])):
        with pytest.raises(PlanError, match=NOT_A_STORE):
            from_document(
                sealed(plan, replace(step, pipeline=(*step.pipeline[:-1], edited_writer)))
            )


def writer_of(spec: str, plan: Plan) -> tuple[str, ...]:
    """The writer a plan with this one store ends a step in."""
    return next(step.pipeline[-1] for step in plan.steps if step.carries_secret)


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
    with pytest.raises(PlanError, match=f"step {step.id} {NOT_A_STORE}, as keylineage writes it"):
        from_document(sealed(plan, replace(step, pipeline=(*step.pipeline[:-1], edit(writer)))))


@pytest.mark.parametrize("recipe", ["databricks-token", "pinecone-api-key"])
def test_a_writer_given_its_databricks_profile_is_the_plans(recipe):
    # A plan of a Databricks profile gives it to every `databricks` command, the writer's too, as it says in its inputs.
    given = options(recipe, "introduce", ["databricks:ml/key"]) | {"databricks_profile": "prod"}
    plan = recipes.build(recipe, "introduce", given, HERE)
    step = next(step for step in plan.steps if step.carries_secret)
    assert step.pipeline[-1][-2:] == ("--profile", "prod")
    assert from_document(json.loads(json.dumps(plan.document()))).hash == plan.hash
    for writer in (step.pipeline[-1][:-2], (*step.pipeline[-1][:-1], "other")):
        with pytest.raises(PlanError, match=NOT_A_STORE):
            from_document(sealed(plan, replace(step, pipeline=(*step.pipeline[:-1], writer))))


def test_a_linked_name_is_written_to_the_store_the_plan_links_it_in():
    # Pinecone's linked names: a second name in the same store, which the plan lists (`links`), is one of its stores.
    given = options("pinecone-api-key", "create", ["vault:[secret]app/key#api_key"]) | {
        "link_names": True
    }
    plan = recipes.build("pinecone-api-key", "create", given, HERE)
    assert " -> vault:[secret]app/key#PINECONE__PROD__PROJECT_EDITOR" in dict(plan.inputs)["links"]
    linked = [
        step
        for step in plan.steps
        if step.carries_secret and step.pipeline[-1][-1] == "PINECONE__PROD__PROJECT_EDITOR=-"
    ]
    assert linked and from_document(json.loads(json.dumps(plan.document()))).hash == plan.hash
    unlinked = Plan(
        plan.recipe,
        plan.phase,
        tuple(item for item in plan.inputs if item[0] != "links"),
        plan.steps,
    )
    with pytest.raises(PlanError, match=f"step {linked[0].id} {NOT_A_STORE}"):
        from_document(json.loads(json.dumps(unlinked.document())))


def test_a_store_this_build_does_not_take_is_written_by_no_step(tmp_path, monkeypatch):
    # A GitHub Enterprise host is taken only once listed in keylineage's settings: a plan made where it was is read back
    # where it is not only to be refused, and says why.
    settings = tmp_path / "keylineage" / "config.toml"
    settings.parent.mkdir()
    settings.write_text('[github]\nhosts = ["ghe.example.com"]\n', encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    spec = "gh-secret:ghe.example.com/acme/app:API_KEY"
    plan = recipes.build(
        "openai-api-key", "introduce", options("openai-api-key", "introduce", [spec]), HERE
    )
    step = next(step for step in plan.steps if step.carries_secret)
    assert from_document(sealed(plan, step)).steps == (step,)
    settings.write_text("", encoding="utf-8")
    with pytest.raises(
        PlanError,
        match=f"step {step.id} {NOT_A_STORE}, as this build takes them: .*ghe.example.com",
    ):
        from_document(sealed(plan, step))


def test_what_a_step_that_may_print_a_value_printed_is_neither_shown_nor_logged():
    # Were a plan that runs a create, or a read of a store, as a plain step ever run, what it printed would go no
    # further than the run: not even a bare value, which `scrubbed` keeps.
    plan, step = next((plan, step) for plan, step in MAKES if http.posts(step.pipeline[0]))
    post = step.pipeline[0]
    read = ("vault", "kv", "get", *PIN, "-mount=secret", "-field=api_key", "--", "app/key")
    sends = Step(
        "make", "Make a key", "create", (post,), undo=(Step("again", "Again", "create", (read,)),)
    )
    other = Step(
        "who", "Who", "read", (http.request("openai", "GET", "/v1/organization/projects/proj_x"),)
    )
    loose = Plan(plan.recipe, plan.phase, plan.inputs, (other, sends))
    answer = json.dumps({"api_key": {"value": VALUE}})
    results = [
        StepResult("who", "read", "ok", "proj_x"),
        StepResult("make", "create", "failed", answer, "expected one"),
        StepResult("make/undo/again", "create", "ok", VALUE),
    ]
    shown, logged = (
        rotate_run.render(loose, results),
        rotate_run.log_lines(loose, results, False, "t"),
    )
    assert VALUE not in shown and VALUE not in logged
    assert shown == (
        "ok       who [read]: proj_x\nfailed   make [create] (expected one)\nok       make/undo/again [create]\n"
    )
    assert [json.loads(line)["output"] for line in logged.splitlines()] == ["proj_x", "", ""]
