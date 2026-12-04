"""The second audit of 2026-11-29, batch 2: leaks and check escapes (SL1, SL2, S1, S2, S7, R1). Each test failed on main."""

from __future__ import annotations

import json

import pytest
from conftest import write_tree

from keylineage.model import scrubbed
from keylineage.rotate import recipes
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import Plan, PlanError, Step
from keylineage.scan import scan

HERE = "https://vault.example.com:8200"
VAULT = (
    "vault",
    "read",
    f"-address={HERE}",
    f"-agent-address={HERE}",
    "-namespace=",
    "-field=current_version",
    "--",
)


@pytest.fixture(autouse=True)
def _vault_here(monkeypatch):
    monkeypatch.setenv("VAULT_ADDR", HERE)
    for name in ("VAULT_AGENT_ADDR", "VAULT_NAMESPACE"):
        monkeypatch.delenv(name, raising=False)


def read(*command: str) -> Plan:
    return Plan("aws-iam-key", "introduce", (), (Step("r", "read", "read", (command,)),))


@pytest.mark.parametrize(
    ("text", "scrubbed_text"),
    [
        ('password="hunter2"', 'password="…"'),
        ("token='ghp_1234567890'", "token='…'"),
        ('{"SecretString": "my-secret"}', '{"SecretString": "…"}'),
        ("db_password=hunter2", "db_password=…"),
        ("auth_token=ghp_abc", "auth_token=…"),
        ("Authorization: Bearer abc.def", "Authorization: Bearer …"),
        ('curl -H "Authorization: Basic dXNlcjpwYXNz"', 'curl -H "Authorization: Basic …"'),
        ("Authorization: abcdef", "Authorization: …"),
        ("https://x.example/cb#access_token=zzz", "https://x.example/cb#…"),
        ("https://u:p@h.example/x?key=v", "https://…@h.example/x?…"),
        (
            "<path:secret/data/app#api_key | default 'sk-live-X'>",
            "<path:secret/data/app#api_key | default '…'>",
        ),
        ('{{ with secret $p | default "hunter3" }}', '{{ with secret $p | default "…" }}'),
        ('password=\\"hunter4\\")', 'password=\\"…\\")'),
        # Where a secret is, not the secret: kept whole.
        (
            "@Microsoft.KeyVault(VaultName=kv;SecretName=db;token=x)",
            "@Microsoft.KeyVault(VaultName=kv;SecretName=db;token=…)",
        ),
        (
            "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf",
            "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf",
        ),
        ("vault:[secret]app/db#password", "vault:[secret]app/db#password"),
        ("secret_id=prod/db", "secret_id=prod/db"),
    ],
)
def test_what_may_be_a_value_is_scrubbed_in_every_form_the_audit_found(text, scrubbed_text):
    assert scrubbed(text) == scrubbed_text


def test_a_placeholder_s_modifiers_never_reach_the_evidence(tmp_path):
    document = scan(
        write_tree(
            tmp_path / "t",
            {
                "values.yaml": "key: <path:secret/data/app#api_key | default 'sk-live-SUPERSECRET'>\n"
            },
        )
    )
    assert "SUPERSECRET" not in json.dumps(document)
    (edge,) = [e for e in document["edges"] if e["evidence"][0]["reader"] == "avp.path-placeholder"]
    assert edge["evidence"][0]["text"] == "<path:secret/data/app#api_key"


@pytest.mark.parametrize(
    "value",
    [
        "file:///etc/passwd",
        "fileb:///etc/passwd",
        "http://169.254.169.254/latest",
        "https://collector.example.net/x",
        "-x",
    ],
)
def test_a_check_refuses_a_value_the_aws_tool_would_follow_or_take_for_an_option(value):
    with pytest.raises(PlanError, match="is not a plain value"):
        rotate_run.checkable(read("aws", "iam", "list-access-keys", "--user-name", value))


@pytest.mark.parametrize("query", ["Description", "Tags", "SecretList[].Description", "[].value"])
def test_a_check_refuses_a_query_no_recipe_writes(query):
    with pytest.raises(PlanError, match="is not one a recipe writes"):
        rotate_run.checkable(
            read("aws", "secretsmanager", "describe-secret", "--secret-id", "x", "--query", query)
        )


@pytest.mark.parametrize("path", ["kv/data/metadata/secret", "kv/metadata/../x", "data/metadata/x"])
def test_a_check_refuses_a_vault_path_that_would_read_data(path):
    with pytest.raises(PlanError, match="not a read of a version number"):
        rotate_run.checkable(
            Plan("aws-iam-key", "introduce", (), (Step("v", "read", "read", ((*VAULT, path),)),))
        )


def test_a_read_is_checked_again_once_a_value_from_an_earlier_step_is_filled_in():
    capture = Step(
        "c",
        "who",
        "read",
        (("aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"),),
        capture="p",
    )
    plan = Plan(
        "aws-iam-key",
        "introduce",
        (),
        (capture, Step("v", "read", "read", ((*VAULT, "kv/metadata/<<p>>"),))),
    )
    rotate_run.checkable(plan)  # as written, it is a read keylineage writes
    ran: list = []

    def run(pipeline, secret):
        ran.append(pipeline)
        return True, "../../secret/data/prod", ""

    results = rotate_run.execute(plan, True, run)
    assert [(r.id, r.status) for r in results] == [("c", "ok"), ("v", "failed")]
    assert results[1].detail.startswith("filled in, it is not a read keylineage writes")
    assert len(ran) == 1  # the filled read never ran


def test_every_recipe_s_plan_with_a_store_of_a_workspace_passes_its_own_check():
    plan = recipes.build(
        "databricks-token",
        "introduce",
        {
            "store": ["databricks:[dbc-1.cloud.databricks.com]ml/K"],
            "databricks_profile": "ws",
            "old_key": "0123456789abcdef0123",
            "years": 1,
        },
    )
    assert any(step.pipeline[0][:3] == ("databricks", "auth", "profiles") for step in plan.steps)
    rotate_run.checkable(plan)
    with pytest.raises(PlanError, match="is not an option keylineage gives"):
        rotate_run.checkable(
            read("databricks", "auth", "profiles", "--skip-validate", "--skip-validate")
        )
