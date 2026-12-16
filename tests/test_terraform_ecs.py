"""Terraform's `aws_ecs_task_definition` (A5): the name each container is given for a secret, and the entry it comes from.

Done when a container's `secrets` written in `jsonencode([...])` or a heredoc of JSON is bound as
the ECS reader binds one, `valueFrom` read by ECS's own rules or as the secret or parameter block
it names (with a JSON key after a secret's ARN); a computed field beside it hides nothing; and what
cannot be read (a file, a value worked out elsewhere) is unresolved with why, and never with the
text written beside the name.
"""

from __future__ import annotations

import json

import pytest
from conftest import write_tree

from keylineage.scan import scan

ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf"


def read(tmp_path, text: str) -> dict:
    return scan(write_tree(tmp_path, {"infra/ecs.tf": text}))


def bound(document: dict) -> list[tuple[str, str, str, int]]:
    return sorted(
        (edge["name"], edge["dst"], edge["attrs"].get("container", ""), edge["evidence"][0]["line"])
        for edge in document["edges"]
        if edge["kind"] == "mentions"
        and edge["evidence"][0]["reader"] == "terraform.ecs-task-definition"
    )


def unresolved(document: dict) -> list[str]:
    return sorted(
        f"{item['reason']} | {item['text']}"
        for item in document["unresolved"]
        if item["reader"] == "terraform.ecs-task-definition"
    )


def test_secrets_written_in_jsonencode_are_bound_by_every_form_of_valuefrom(tmp_path):
    document = read(
        tmp_path,
        f"""
resource "aws_secretsmanager_secret" "db" {{ name = "prod/db" }}
data "aws_ssm_parameter" "key" {{ name = "/prod/api-key" }}
locals {{
  containers = [
    {{
      name  = "api"
      image = "${{var.repo}}:${{var.tag}}"
      "x-${{local.k}}" = "y"
      secrets = [
        {{ name = "DB_URL", valueFrom = "{ARN}" }},
        {{ name = "DB_PASSWORD", valueFrom = "${{aws_secretsmanager_secret.db.arn}}:password::" }},
        {{ name = "DB_WHOLE", valueFrom = aws_secretsmanager_secret.db.arn }},
        {{ "name" = "API_KEY", "valueFrom" = data.aws_ssm_parameter.key.arn }},
        {{ name = "PLAIN", valueFrom = "/prod/plain" }},
      ]
    }},
    {{ name = "sidecar" }},
    "not a container",
  ]
}}
resource "aws_ecs_task_definition" "t" {{
  family                = "web"
  container_definitions = jsonencode(local.containers)
}}
""",
    )
    assert bound(document) == [
        ("API_KEY", "aws-ssm:/prod/api-key", "api", 13),
        ("DB_PASSWORD", "aws-sm:prod/db#password", "api", 11),
        ("DB_URL", f"aws-sm:{ARN}", "api", 10),
        ("DB_WHOLE", "aws-sm:prod/db", "api", 12),
        ("PLAIN", "aws-ssm:/prod/plain", "api", 14),
    ]
    edge = next(e for e in document["edges"] if e.get("name") == "DB_PASSWORD")
    assert edge["attrs"]["family"] == "web"
    assert "resource aws_ecs_task_definition.t" in edge["evidence"][0]["text"]
    assert unresolved(document) == []


def test_a_heredoc_of_json_is_read_with_each_values_line(tmp_path):
    document = read(
        tmp_path,
        f"""
resource "aws_ecs_task_definition" "t" {{
  family                = "web"
  container_definitions = <<EOT
[
  {{
    "name": "api",
    "secrets": [
      {{"name": "DB_URL", "valueFrom": "{ARN}"}},
      {{"name": "KEY", "valueFrom": "/prod/key"}},
      {{"name": "AGAIN", "valueFrom": "/prod/key"}},
      {{"name": "bad name", "valueFrom": "/prod/x"}},
      "not an object"
    ]
  }},
  "not a container",
  {{"name": "bare"}}
]
EOT
}}
""",
    )
    assert bound(document) == [
        ("AGAIN", "aws-ssm:/prod/key", "api", 10),
        ("DB_URL", f"aws-sm:{ARN}", "api", 8),
        ("KEY", "aws-ssm:/prod/key", "api", 9),
    ]
    assert unresolved(document) == [
        "the name or the value is computed, or not written | bad name: /prod/x"
    ]


@pytest.mark.parametrize(
    ("definitions", "said"),
    [
        ('file("task.json")', "container_definitions is computed, or a file it reads"),
        ("jsonencode(var.containers)", "container_definitions is computed, or a file it reads"),
        ("jsonencode(local.x, local.y)", "container_definitions is computed, or a file it reads"),
        ('upper("x")', "container_definitions is computed, or a file it reads"),
        ('jsonencode({ a = "b" })', "container_definitions is computed, or a file it reads"),
        ('<<EOT\n["${var.x}"]\nEOT', "container_definitions is computed, or a file it reads"),
        ("tolist([])", "container_definitions is computed, or a file it reads"),
        ("<<EOT\nnot json\nEOT", "container_definitions is computed, or a file it reads"),
        ('<<EOT\n{"a": 1}\nEOT', "container_definitions is computed, or a file it reads"),
        ("<<EOT\nEOT", "container_definitions is computed, or a file it reads"),
        ("local.deep", "container_definitions is computed, or a file it reads"),
    ],
)
def test_what_is_not_written_out_is_unresolved(tmp_path, definitions, said):
    chain = "\n".join(f"  l{n} = local.l{n + 1}" for n in range(40))
    document = read(
        tmp_path,
        f"""
locals {{
  deep = local.l0
{chain}
  l40 = jsonencode([])
}}
resource "aws_ecs_task_definition" "t" {{
  container_definitions = {definitions}
}}
""",
    )
    assert unresolved(document) == [f"{said} | resource aws_ecs_task_definition.t"]
    assert bound(document) == []


def test_an_empty_list_names_nothing_and_says_nothing(tmp_path):
    document = read(
        tmp_path,
        'resource "aws_ecs_task_definition" "t" { container_definitions = jsonencode([ ]) }\n',
    )
    assert bound(document) == [] and unresolved(document) == []


@pytest.mark.parametrize(
    ("value", "said"),
    [
        ('"${var.secret_arn}"', "computed"),
        (
            '"${aws_secretsmanager_secret.computed.arn}:k::"',
            "the secret or parameter it names is not named plainly",
        ),
        (
            '"${aws_secretsmanager_secret.db.arn}:a b::"',
            "a part after the secret's ARN is not plain",
        ),
        ('"${aws_ssm_parameter.p.arn}:k::"', "a part after the secret's ARN is not plain"),
        ('"${aws_secretsmanager_secret.db.arn}${var.x}"', "computed"),
        ("aws_secretsmanager_secret.db.tags", "computed"),
        ("aws_iam_role.r.arn", "computed"),
        ('"arn:aws:ssm:us-east-1:123456789012:parameter/x"', "a Parameter Store ARN"),
    ],
)
def test_a_valuefrom_that_names_no_entry_says_why(tmp_path, value, said):
    document = read(
        tmp_path,
        f"""
resource "aws_secretsmanager_secret" "db" {{ name = "prod/db" }}
resource "aws_secretsmanager_secret" "computed" {{ name = var.n }}
resource "aws_ssm_parameter" "p" {{
  name = "/p"
  type = "SecureString"
}}
resource "aws_ecs_task_definition" "t" {{
  container_definitions = jsonencode([{{
    name    = "api"
    secrets = [{{ name = "X", valueFrom = {value} }}]
  }}])
}}
""",
    )
    ((line,),) = [[u] for u in unresolved(document)]
    assert line.startswith(said)


@pytest.mark.parametrize(
    ("secret", "said"),
    [
        ('{ name = "DB_PASSWORD", value = "PLANTED" }', "DB_PASSWORD"),
        ('{ name = "DB.PASSWORD", value = "PLANTED" }', "DB.PASSWORD"),
        ('{ name = "API_KEY", valueFrom = "PLANTED VALUE" }', "API_KEY"),
        ('{ name = "API_KEY" }', "API_KEY"),
        ('{ value = "PLANTED" }', ""),
        ('{ valueFrom = "PLANTED VALUE" }', ""),
    ],
)
def test_a_secret_item_says_its_name_and_never_what_is_written_beside_it(tmp_path, secret, said):
    # A plaintext `value` where a `valueFrom` belongs is a mistake people make, and a `valueFrom`
    # that names no entry may be a plaintext too. The report says the name the item is written
    # under, and an item written under none says nothing; neither quotes the text back.
    document = read(
        tmp_path,
        f"""
resource "aws_ecs_task_definition" "t" {{
  container_definitions = jsonencode([{{ name = "api", secrets = [{secret}] }}])
}}
""",
    )
    assert unresolved(document) == [f"the name or the value is computed, or not written | {said}"]
    assert "PLANTED" not in json.dumps(document)


def test_a_valuefrom_that_is_not_a_reference_is_not_quoted_back(tmp_path):
    document = read(
        tmp_path,
        """
resource "aws_ecs_task_definition" "t" {
  container_definitions = <<EOT
[{"name": "api", "secrets": [
  {"name": "API_KEY", "valueFrom": {"Not": "PLANTED"}},
  {"valueFrom": {"Not": "PLANTED"}}
]}]
EOT
}
""",
    )
    assert unresolved(document) == [
        "the name or the value is computed, or not written | ",
        "the name or the value is computed, or not written | API_KEY",
    ]
    assert "PLANTED" not in json.dumps(document)


def test_a_secret_with_no_value_and_a_name_that_is_computed_are_unresolved(tmp_path):
    document = read(
        tmp_path,
        """
resource "aws_ecs_task_definition" "t" {
  container_definitions = jsonencode([{
    secrets = [{ name = "NO_VALUE" }, { name = var.n, valueFrom = "/p" }, { valueFrom = "/q" }]
  }])
}
""",
    )
    assert len(unresolved(document)) == 3 and bound(document) == []


def test_each_instance_and_each_call_of_a_task_definition_is_read(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "m/main.tf": """
variable "env" {}
resource "aws_ecs_task_definition" "t" {
  for_each = toset(["a"])
  container_definitions = jsonencode([{
    name    = each.key
    secrets = [{ name = "DB", valueFrom = "/${var.env}/db" }]
  }])
}
""",
                "root/main.tf": 'module "prod" {\n  source = "../m"\n  env = "prod"\n}\n',
            },
        )
    )
    (edge,) = [e for e in document["edges"] if e["kind"] == "mentions"]
    assert (edge["dst"], edge["attrs"]["container"]) == ("aws-ssm:/prod/db", "a")
    assert edge["evidence"][0]["text"].endswith(
        '(resource aws_ecs_task_definition.t["a"] in module.prod)'
    )


def test_a_task_definition_from_a_call_whose_list_was_given_is_not_read_by_its_structure(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "m/main.tf": """
variable "containers" { default = [] }
resource "aws_ecs_task_definition" "t" { container_definitions = jsonencode(var.containers) }
""",
                "root/main.tf": 'module "a" {\n  source = "../m"\n  containers = [{ name = "x" }]\n}\n',
            },
        )
    )
    assert [u["reason"] for u in document["unresolved"]] == [
        "container_definitions is computed, or a file it reads"
    ]


def test_a_container_its_secrets_and_each_secret_are_followed_through_locals(tmp_path):
    document = read(
        tmp_path,
        """
variable "sidecar" {}
locals {
  db      = { name = "DB", valueFrom = "/prod/db" }
  secrets = [local.db, { name = "KEY", valueFrom = "/prod/key" }]
  api     = { name = "api", secrets = local.secrets }
  worker  = { name = "worker", secrets = [for k, v in var.m : { name = k, valueFrom = v }] }
}
resource "aws_ecs_task_definition" "t" {
  container_definitions = jsonencode([local.api, local.worker, var.sidecar, { name = "none", secrets = [] }])
}
""",
    )
    assert bound(document) == [
        ("DB", "aws-ssm:/prod/db", "api", 3),
        ("KEY", "aws-ssm:/prod/key", "api", 4),
    ]
    assert unresolved(document) == [
        "a container is computed | : var.sidecar",
        "the container's secrets are computed | : [for k, v in var.m : { name = k, valueFrom = v }]",
    ]


DEFINITIONS = """[
  {
    "name": "api",
    "secrets": [
      {"name": "DB_URL", "valueFrom": "/prod/db"}
    ]
  }
]
"""


def test_a_file_the_definitions_are_read_from_is_read_at_its_own_lines(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "infra/task.json": DEFINITIONS,
                "infra/main.tf": 'resource "aws_ecs_task_definition" "t" {\n  family = "web"\n  container_definitions = file("task.json")\n}\n',
            },
        )
    )
    (edge,) = [e for e in document["edges"] if e["kind"] == "mentions"]
    assert (edge["src"], edge["name"], edge["dst"]) == (
        "file:infra/task.json",
        "DB_URL",
        "aws-ssm:/prod/db",
    )
    assert (edge["evidence"][0]["file"], edge["evidence"][0]["line"]) == ("infra/task.json", 5)


def test_path_module_in_a_called_module_and_path_root_are_terraforms(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "infra/modules/svc/defs/task.json": DEFINITIONS,
                "infra/modules/svc/main.tf": 'resource "aws_ecs_task_definition" "t" {\n  container_definitions = file("${path.module}/defs/task.json")\n}\n',
                "infra/root.json": DEFINITIONS.replace("/prod/db", "/root/db"),
                "infra/main.tf": 'module "svc" { source = "./modules/svc" }\n'
                'resource "aws_ecs_task_definition" "r" {\n  container_definitions = file("${path.root}/root.json")\n}\n',
            },
        )
    )
    assert sorted(
        (e["dst"], e["evidence"][0]["file"]) for e in document["edges"] if e["kind"] == "mentions"
    ) == [
        ("aws-ssm:/prod/db", "infra/modules/svc/defs/task.json"),
        ("aws-ssm:/root/db", "infra/root.json"),
    ]


@pytest.mark.parametrize(
    "path",
    [
        '"missing.json"',
        '"task.yaml"',
        '"/etc/task.json"',
        '"../../outside.json"',
        "var.path",
        '"${path.cwd}/task.json"',
        '"list.json"',
        '"broken.json"',
    ],
)
def test_a_file_that_cannot_be_read_as_definitions_is_unresolved(tmp_path, path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "infra/task.yaml": "x: 1\n",
                "infra/list.json": '{"not": "a list"}',
                "infra/broken.json": "[",
                "infra/main.tf": f'resource "aws_ecs_task_definition" "t" {{\n  container_definitions = file({path})\n}}\n',
            },
        )
    )
    assert unresolved(document) == [
        "container_definitions is computed, or a file it reads | resource aws_ecs_task_definition.t"
    ]


def test_a_json_list_kept_under_another_name_is_read_as_terraform_reads_any_file(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "infra/task.tpl": DEFINITIONS,
                "infra/main.tf": 'resource "aws_ecs_task_definition" "t" {\n  container_definitions = file("task.tpl")\n}\n',
            },
        )
    )
    assert [e["dst"] for e in document["edges"] if e["kind"] == "mentions"] == ["aws-ssm:/prod/db"]


def test_another_function_of_one_path_reads_no_file(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "infra/task.json": DEFINITIONS,
                "infra/main.tf": 'resource "aws_ecs_task_definition" "t" {\n  container_definitions = abspath("task.json")\n}\n',
            },
        )
    )
    assert [e for e in document["edges"] if e["kind"] == "mentions"] == []


def test_another_function_of_a_file_is_unresolved(tmp_path):
    document = read(
        tmp_path,
        'resource "aws_ecs_task_definition" "t" {\n  container_definitions = templatefile("t.json", {})\n}\n',
    )
    assert unresolved(document) == [
        "container_definitions is computed, or a file it reads | resource aws_ecs_task_definition.t"
    ]
