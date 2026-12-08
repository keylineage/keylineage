"""Hypothesis properties for rotation plans: building, sealing, reading back, and the program allowlist.

A plan is a hash-sealed list of commands a person approves before anything runs, so the
properties are about what a plan can and cannot say. Building from odd input may refuse with
`PlanError`; any other exception is a bug. The `valid_*` strategies draw inputs keylineage accepts,
so the properties about built plans see real plans.

`KEYLINEAGE_ROTATE_EXAMPLES` sets how many examples each property runs (default 300).
"""

from __future__ import annotations

import copy
import os

import pytest
from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from keylineage.rotate import http, kubectl, recipes
from keylineage.rotate.plan import FILTERS, TOOLS, Plan, PlanError, Step, from_document

EXAMPLES = int(os.environ.get("KEYLINEAGE_ROTATE_EXAMPLES", "300"))
SETTINGS = settings(
    max_examples=EXAMPLES,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
PLAIN = st.text(alphabet="abcXYZ0123456789-_./:", min_size=1, max_size=12)
AWS_STORES = ["aws-sm:app/key", "aws-sm:app/other", "aws-ssm:/app/key"]
AZURE_STORES = ["azure-kv:kv-prod/key", "azure-kv:kv-prod/other"]
STORES_BY_RECIPE = {
    "aws-iam-key": AWS_STORES,
    "azure-storage-key": AZURE_STORES,
    "azure-ai-key": AZURE_STORES,
    "azure-app-secret": AZURE_STORES,
    "databricks-token": ["databricks:ml/key"],  # one scope: a second one cannot be copied from it
    "pinecone-api-key": ["vault:[secret]app/key#api_key", "azure-kv:kv-prod/key"],
    "openai-api-key": ["vault:[secret]app/key#api_key", "aws-sm:app/key"],
    "gcp-service-account-key": ["vault:[secret]app/key#key_file", "azure-kv:kv-prod/key"],
    "langsmith-api-key": ["vault:[secret]app/key#api_key", "gcp-sm:ml-prod-1/key"],
    "datadog-api-key": ["vault:[secret]app/key#api_key", "aws-ssm:/app/key"],
    "kubernetes-sync": [],  # it writes no store
}
ALL_STORES = [
    *AWS_STORES,
    *AZURE_STORES,
    "databricks:ml/key",
    "gcp-sm:ml-prod-1/key",
    "gcp-sm:ml-prod-1@us-east1/key",
    "vault:[secret]app/key#api_key",
    "gh-secret:github.com/acme/app:API_KEY",
]
PHASES_BY_RECIPE = {
    "aws-iam-key": ("introduce", "retire", "remove"),
    "azure-storage-key": ("introduce", "retire"),
    "azure-ai-key": ("introduce", "retire"),
    "azure-app-secret": ("introduce", "retire"),
    "databricks-token": ("introduce", "retire"),
    "pinecone-api-key": ("introduce", "retire"),
    "openai-api-key": ("introduce", "retire"),
    "gcp-service-account-key": ("introduce", "retire", "remove"),
    "langsmith-api-key": ("introduce", "retire"),
    "datadog-api-key": ("introduce", "retire"),
    "kubernetes-sync": ("sync",),
}


@st.composite
def valid_case(draw) -> tuple[str, str, dict]:
    """A recipe, a phase it has, and options keylineage accepts for it."""
    recipe = draw(st.sampled_from(sorted(recipes.RECIPES)))
    phase = draw(st.sampled_from(PHASES_BY_RECIPE[recipe]))
    stores = STORES_BY_RECIPE[recipe]
    if recipe == "kubernetes-sync":
        name = st.from_regex(r"[a-z0-9](?:[a-z0-9.-]{0,20}[a-z0-9])?", fullmatch=True)
        kind = st.sampled_from(["deployment", "StatefulSet", "DaemonSet"])
        return (
            recipe,
            phase,
            {
                "context": draw(st.from_regex(kubectl.CONTEXT, fullmatch=True)),
                "namespace": draw(st.from_regex(kubectl.NAMESPACE, fullmatch=True)),
                "external_secret": draw(st.lists(name, min_size=1, max_size=3)),
                "workload": [
                    f"{k}/{n}" for k, n in draw(st.lists(st.tuples(kind, name), max_size=4))
                ],
                "force_sync": draw(st.from_regex(kubectl.FORCE_SYNC, fullmatch=True)),
                "not_handled": draw(
                    st.lists(st.text(alphabet="abc XYZ:/()", min_size=1, max_size=40), max_size=2)
                ),
                "sync_timeout": draw(st.integers(1, 3600)),
                "rollout_timeout": draw(st.integers(1, 3600)),
            },
        )
    options: dict = {
        "store": draw(
            st.lists(
                st.sampled_from(stores),
                min_size=1,
                max_size=1 if recipe == "databricks-token" else 2,
                unique=True,
            )
        )
    }
    if recipe == "aws-iam-key":
        key = st.from_regex(r"AKIA[A-Z0-9]{16}", fullmatch=True)
        old = draw(key)
        options |= {
            "user": draw(st.from_regex(r"[a-z][a-z0-9-]{2,20}", fullmatch=True)),
            "old_key": old,
            "new_key": draw(key.filter(lambda k: k != old)),
        }
    elif recipe in ("azure-storage-key", "azure-ai-key"):
        storage = recipe == "azure-storage-key"
        account = (
            draw(st.from_regex(r"[a-z0-9]{3,24}", fullmatch=True))
            if storage
            else draw(st.from_regex(r"[A-Za-z][A-Za-z0-9-]{2,20}", fullmatch=True))
        )
        options |= {
            "resource_group": draw(st.from_regex(r"rg-[a-z0-9]{3,20}", fullmatch=True)),
            "account": account,
            "in_use": draw(st.sampled_from(["key1", "key2"])),
        }
    elif recipe == "azure-app-secret":
        guid = st.from_regex(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", fullmatch=True
        )
        old = draw(guid)
        options |= {
            "app_id": draw(guid),
            "old_key": old,
            "new_key": draw(guid.filter(lambda g: g != old)),
            "years": draw(st.integers(min_value=1, max_value=2)),
        }
    elif recipe == "pinecone-api-key":
        key = st.uuids().map(str)
        old = draw(key)
        options |= {
            "project": draw(key),
            # An organisation's id may start with `-`; it is never given to the tool.
            "organization": draw(st.from_regex(r"[A-Za-z0-9_-]{8,64}", fullmatch=True)),
            "old_key": old,
            "new_key": draw(key.filter(lambda k: k != old)),
            "name": f"PINECONE__{draw(st.sampled_from(['PROD', 'SEMANTIC_SEARCH']))}__{draw(st.sampled_from(['PROJECT_EDITOR', 'DATA_PLANE_VIEWER']))}__V{draw(st.integers(1, 9))}",
        }
    elif recipe == "openai-api-key":
        key = st.from_regex(r"key_[A-Za-z0-9]{8,24}", fullmatch=True)
        old = draw(key)
        options |= {
            "project": draw(st.from_regex(r"proj_[A-Za-z0-9]{8,24}", fullmatch=True)),
            "service_account": draw(st.from_regex(r"svc_acct_[A-Za-z0-9]{8,24}", fullmatch=True)),
            "old_key": old,
            "new_key": draw(key.filter(lambda k: k != old)),
            "name": f"OPENAI__{draw(st.sampled_from(['PROD', 'SEARCH']))}__{draw(st.sampled_from(['ADMIN', 'READER']))}__V{draw(st.integers(1, 9))}",
        }
    elif recipe == "gcp-service-account-key":
        key = st.from_regex(r"[0-9a-f]{40}", fullmatch=True)
        old = draw(key)
        project = draw(st.from_regex(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", fullmatch=True))
        options |= {
            "project": project,
            "service_account": draw(
                st.sampled_from(
                    [
                        f"deploy@{project}.iam.gserviceaccount.com",
                        "123456789012-compute@developer.gserviceaccount.com",
                        f"{project}@appspot.gserviceaccount.com",
                    ]
                )
            ),
            "old_key": old,
            "new_key": draw(key.filter(lambda k: k != old)),
        }
    elif recipe == "langsmith-api-key":
        key = st.uuids().map(str)
        old = draw(key)
        options |= {
            "organization": draw(key),
            "old_key": old,
            "new_key": draw(key.filter(lambda k: k != old)),
            "langsmith_role_id": draw(key),
            "langsmith_org_role_id": draw(key),
            "langsmith_region": draw(
                st.sampled_from(["", "us", "eu", "apac", "aws-us", "azure-us"])
            ),
            "name": f"LANGSMITH__{draw(st.sampled_from(['PROD', 'EVALS']))}__{draw(st.sampled_from(['TRACING', 'ADMIN']))}__V{draw(st.integers(1, 9))}",
        }
    elif recipe == "datadog-api-key":
        key = st.uuids().map(str)
        old = draw(key)
        options |= {
            "old_key": old,
            "new_key": draw(key.filter(lambda k: k != old)),
            "dd_remote_config": draw(st.sampled_from(["true", "false"])),
            "dd_site": draw(
                st.sampled_from(
                    ["", "datadoghq.com", "datadoghq.eu", "us5.datadoghq.com", "us2.ddog-gov.com"]
                )
            ),
            "name": f"DATADOG__{draw(st.sampled_from(['PROD', 'STAGE']))}__{draw(st.sampled_from(['AGENT', 'TERRAFORM']))}__V{draw(st.integers(1, 9))}",
        }
    else:  # databricks-token
        old = draw(st.from_regex(r"[0-9a-f]{32}", fullmatch=True))
        options |= {
            "old_key": old,
            "new_key": draw(
                st.from_regex(r"[0-9a-f]{32}", fullmatch=True).filter(lambda t: t != old)
            ),
            "lifetime_days": draw(st.integers(min_value=1, max_value=90)),
        }
    return recipe, phase, options


@st.composite
def any_options(draw) -> dict:
    """Arbitrary options: most are refused, and refusing must be a PlanError."""
    return {
        "user": draw(PLAIN),
        "old_key": draw(PLAIN),
        "new_key": draw(PLAIN),
        "resource_group": draw(PLAIN),
        "account": draw(PLAIN),
        "in_use": draw(st.sampled_from(["key1", "key2", "key3"])),
        "store": draw(st.lists(st.sampled_from(ALL_STORES), max_size=3)),
        "app_id": draw(PLAIN),
        "years": draw(st.integers(min_value=-1, max_value=5)),
        "lifetime_days": draw(st.integers(min_value=-1, max_value=400)),
        "databricks_profile": draw(st.sampled_from(["", "dev", "bad profile", "prod"])),
        "id_field": draw(st.sampled_from(["", "access_key_id", "1bad"])),
        "secret_field": draw(st.sampled_from(["", "secret_access_key"])),
        "project": draw(PLAIN),
        "organization": draw(PLAIN),
        "name": draw(st.sampled_from(["", "PINECONE__X__PROJECT_EDITOR__V1", "bad"])),
        "langsmith_region": draw(st.sampled_from(["", "us", "eu", "mars"])),
        "langsmith_role_id": draw(PLAIN),
        "langsmith_org_role_id": draw(PLAIN),
        "dd_site": draw(
            st.sampled_from(["", "datadoghq.com", "datadoghq.us", "app.datadoghq.com"])
        ),
        "dd_remote_config": draw(st.sampled_from(["", "true", "false", "True", "yes"])),
        "context": draw(PLAIN),
        "namespace": draw(PLAIN),
        "external_secret": draw(st.lists(PLAIN, max_size=2)),
        "workload": draw(
            st.lists(st.sampled_from(["deployment/a", "job/b", "x", "daemonset/-c"]), max_size=2)
        ),
        "force_sync": draw(st.sampled_from(["", "keylineage-20261204T120000Z", "now"])),
        "sync_timeout": draw(st.integers(min_value=-1, max_value=4000)),
    }


@SETTINGS
@given(
    recipe=st.sampled_from(sorted(recipes.RECIPES)),
    phase=st.sampled_from(["introduce", "retire", "remove", "sync", "bogus"]),
    options=any_options(),
)
def test_building_from_any_options_either_succeeds_or_refuses_with_a_plan_error(
    recipe, phase, options
):
    try:
        recipes.build(recipe, phase, options)
    except PlanError:
        return


@SETTINGS
@given(case=valid_case())
def test_valid_options_build_a_plan_that_reads_back_as_the_same_plan(case):
    recipe, phase, options = case
    plan = recipes.build(recipe, phase, options)
    assert from_document(plan.document()) == plan


@SETTINGS
@given(case=valid_case())
def test_every_command_in_a_built_plan_is_one_keylineage_runs(case):
    recipe, phase, options = case
    plan = recipes.build(recipe, phase, options)
    for step in plan.steps:
        for command in (*step.pipeline, *(c for inner in step.undo for c in inner.pipeline)):
            # `curl` only as `http.request` writes it, to a vendor's own host.
            allowed = (command[0] == "curl" and http.refusal(command) == "") or (
                command[0] == "kubectl" and kubectl.refusal(command) == ""
            )
            assert command[0] in TOOLS or command in FILTERS or allowed, command


@SETTINGS
@given(case=valid_case(), data=st.data())
def test_changing_any_text_in_a_plan_breaks_its_hash(case, data):
    recipe, phase, options = case
    document = copy.deepcopy(recipes.build(recipe, phase, options).document())
    # Each place a plan's text lives: a step's id or description, or an input's value.
    places = [("step", i, field) for i in range(len(document["steps"])) for field in ("id", "says")]
    places += [("input", key, None) for key in document["inputs"]]
    kind, where, field = data.draw(st.sampled_from(places))
    if kind == "step":
        document["steps"][where][field] += "x"
    else:
        document["inputs"][where] += "x"
    with pytest.raises(PlanError):
        from_document(document)


@SETTINGS
@given(
    program=st.text(alphabet="abcdefghijklmnopqrstuvwxyz-/", min_size=1, max_size=10),
    args=st.lists(PLAIN, max_size=3),
    effect=st.sampled_from(["read", "write", "delete"]),
)
@example(program="rm", args=["-rf", "/tmp/x"], effect="delete")
def test_a_sealed_plan_running_an_unlisted_program_is_refused(program, args, effect):
    command = (program, *args)
    if program in TOOLS or command in FILTERS:
        return
    step = Step(id="injected", says="one line", effect=effect, pipeline=(command,))
    plan = Plan(recipe="aws-iam-key", phase="introduce", inputs=(), steps=(step,))
    # The hash is correct: the plan was sealed over this command, so only the allowlist refuses it.
    with pytest.raises(PlanError):
        from_document(plan.document())
