"""A step that makes a key hands it only to a store: an edited plan that would show it is not read back.

Finding 1 of the second security review of PR #22: a plan edited to leave out a create step's store writer, or to send
the vendor's create POST as a plain step, loaded once rehashed, and `rotate apply` printed and logged the new key.
"""

from __future__ import annotations

import itertools
import json
from dataclasses import replace

import pytest

from keylineage.rotate import http, recipes, stores
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import (
    FILTERS,
    STRIP_NEWLINES,
    Plan,
    PlanError,
    Step,
    from_document,
    writes_a_store,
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


def test_every_plan_the_recipes_make_loads_with_its_hash():
    # Of every recipe that makes a key, and of every phase: a plan keylineage makes is read back as it was sealed.
    assert {plan.recipe for plan in PLANS} == set(KEYS) | {"langsmith-api-key"}
    assert {plan.recipe for plan, _ in MAKES} == set(KEYS) | {"langsmith-api-key"}
    assert any(http.posts(step.pipeline[0]) for _, step in MAKES)
    for plan in PLANS:
        assert from_document(json.loads(json.dumps(plan.document()))).hash == plan.hash


def test_each_store_is_written_by_a_command_that_writes_a_store():
    for spec in (*STORES, "databricks:[dbc-1.cloud.databricks.com]ml/key"):
        assert writes_a_store(stores.parse(spec).put())
    # With what a recipe writes into it: the Vault server and namespace, a Databricks profile.
    for _, step in MAKES:
        assert writes_a_store(step.pipeline[-1])
    assert writes_a_store(("databricks", "secrets", "put-secret", "ml", "key", "--profile", "prod"))


@pytest.mark.parametrize(
    "command",
    [
        # What reads a value, or prints what it is given.
        stores.parse("aws-sm:app/key").get(),
        stores.parse("vault:[secret]app/key#api_key").get(),
        stores.parse("azure-kv:kv-prod/key").get(),
        ("aws", "secretsmanager", "put-secret-value"),
        ("aws", "secretsmanager", "put-secret-value", "--secret-string", "file:///dev/stdin"),
        ("aws", "secretsmanager", "put-secret-value", "--secret-id", "x", "--secret-string", "x"),
        ("aws", "ssm", "put-parameter", "--name", "x", "--value", "x"),
        # Standard input named, but not as the value: the writer's own last words are all written.
        (
            "aws",
            "secretsmanager",
            "put-secret-value",
            "--secret-id",
            "x",
            "--secret-binary",
            "file:///dev/stdin",
        ),
        ("aws", "ssm", "put-parameter", "--name", "x", "--cli-input-json", "file:///dev/stdin"),
        (
            "az",
            "keyvault",
            "secret",
            "set",
            "--name",
            "x",
            "--value",
            "x",
            "--encoding",
            "utf-8",
            "--output",
            "none",
        ),
        (
            "az",
            "keyvault",
            "secret",
            "set",
            "--name",
            "x",
            "--file",
            "/dev/stdin",
            "--output",
            "json",
        ),
        ("vault", "kv", "patch", "-mount=secret", "--", "app/key", "api_key=x"),
        ("vault", "kv", "patch", "-mount=secret", "app/key", "x", "api_key=-"),
        ("vault", "kv", "patch", "-mount=secret", "--", "app/key", "=-"),
        ("vault", "kv", "get", "-mount=secret", "--", "app/key", "api_key=-"),
        ("databricks", "secrets", "put-secret", "ml", "key", "--string-value", "x"),
        ("databricks", "secrets", "put-secret", "ml", "key", "--profile"),
        ("databricks", "secrets", "get-secret", "ml", "key"),
        ("gh", "secret", "set", "K", "--repo", "acme/app", "--body", "x"),
        ("gh", "secret", "set", "K", "--org", "acme", "--app", "actions"),
        ("gh", "secret", "list", "K", "--repo", "acme/app", "--app", "actions"),
        *sorted(FILTERS),
    ],
)
def test_no_other_command_writes_a_store(command):
    assert not writes_a_store(command)


@pytest.mark.parametrize("at", range(len(MAKES)))
def test_a_step_that_makes_a_key_and_does_not_write_it_to_a_store_is_not_read_back(at):
    plan, step = MAKES[at]
    assert from_document(sealed(plan, step)).steps == (step,)
    # Its writer left out, so that it ends in a filter, as the review edited it; in place of the writer, a read; or a
    # filter after the writer, which then is given nothing, and the filter the value.
    for pipeline in (
        step.pipeline[:-1],
        (*step.pipeline[:-1], stores.parse("aws-sm:app/key").get()),
        (*step.pipeline, STRIP_NEWLINES),
    ):
        edited = replace(step, pipeline=pipeline, undo=())
        with pytest.raises(
            PlanError,
            match=f"step {step.id} carries a secret, and does not end in the write to a store, as keylineage writes one: "
            "keylineage never runs a step that could show the key it makes",
        ):
            from_document(sealed(plan, edited))
        # Wherever it is in the plan.
        with pytest.raises(PlanError, match=f"step {step.id} carries a secret"):
            from_document(sealed(plan, FIRST, edited))


POSTS = [(plan, step) for plan, step in MAKES if http.posts(step.pipeline[0])]


@pytest.mark.parametrize("at", range(len(POSTS)))
def test_a_post_is_sent_only_first_in_a_step_that_carries_its_key_to_a_store(at):
    plan, step = POSTS[at]
    post = step.pipeline[0]
    refused = f"step {step.id} sends a POST, which makes a key, other than first in a step that carries it to a store"
    # The POST alone: as a create, as a read (a check would not send it, but apply would), or as a write.
    for effect in ("create", "read", "write"):
        with pytest.raises(PlanError, match=refused):
            from_document(sealed(plan, Step(step.id, step.says, effect, (post,))))
    # Later in the pipeline, after another program: what is carried is then that program's.
    later = replace(step, pipeline=(stores.parse("aws-sm:app/key").get(), *step.pipeline))
    with pytest.raises(PlanError, match=refused):
        from_document(sealed(plan, later))
    # In an undo, where a step that failed would send it alone.
    undone = Step("undo-post", "Send it again", "create", (post,))
    with pytest.raises(
        PlanError, match="step undo-post sends a POST, which makes a key, other than first"
    ):
        from_document(sealed(plan, replace(step, undo=(*step.undo, undone))))


def test_a_post_is_any_curl_that_sends_one():
    post = http.request(
        "openai", "POST", "/v1/organization/projects/proj_x/service_accounts", {"name": "n"}
    )
    assert http.posts(post)
    assert not http.posts(http.request("openai", "GET", "/v1/organization/projects/proj_x"))
    assert not http.posts(
        http.request("openai", "DELETE", "/v1/organization/projects/proj_x/api_keys/k")
    )
    # Only `curl`'s: another program's word is not a request.
    assert not http.posts(("aws", "POST"))
    assert not http.posts(("POST",))


def test_what_a_step_that_sends_a_post_printed_is_neither_shown_nor_logged():
    # Were a plan that sends a POST alone ever run, its answer, the key, would go no further than the run.
    plan, step = POSTS[0]
    post = step.pipeline[0]
    sends = Step(
        "make", "Make a key", "create", (post,), undo=(Step("again", "Again", "create", (post,)),)
    )
    other = Step(
        "who", "Who", "read", (http.request("openai", "GET", "/v1/organization/projects/proj_x"),)
    )
    loose = Plan(plan.recipe, plan.phase, plan.inputs, (other, sends))
    answer = json.dumps({"api_key": {"value": VALUE}})
    results = [
        StepResult("who", "read", "ok", "proj_x"),
        StepResult("make", "create", "failed", answer, "expected one"),
        StepResult("make/undo/again", "create", "ok", answer),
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
