"""Terraform's `count` and `for_each` (A5): a block read once for each instance, with what `each` and `count` are in it.

Done when an entry named with `each.key`, `each.value` or `count.index` is read for each
instance, written out or followed from what is (`toset`, `tomap`, `length`, a local, a
variable's default); nothing a plan would learn is guessed; and what Terraform refuses, or
cannot be told, is unresolved with why.
"""

from __future__ import annotations

import pytest
from conftest import write_tree

from keylineage.readers import terraform
from keylineage.scan import scan


def read(tmp_path, text: str) -> dict:
    return scan(write_tree(tmp_path, {"infra/main.tf": text}))


def managed(document: dict) -> list[tuple[str, str]]:
    return sorted(
        (edge["dst"], edge["evidence"][0]["text"])
        for edge in document["edges"]
        if edge["kind"] in ("manages", "reads")
    )


def unresolved(document: dict) -> list[str]:
    return sorted(item["reason"] for item in document["unresolved"])


def test_for_each_over_a_set_reads_one_entry_for_each_key(tmp_path):
    document = read(
        tmp_path,
        """
resource "aws_secretsmanager_secret" "s" {
  for_each = toset(["api", "db", "api"])
  name     = "prod/${each.key}"
}
""",
    )
    assert managed(document) == [
        ("aws-sm:prod/api", 'resource aws_secretsmanager_secret.s["api"]'),
        ("aws-sm:prod/db", 'resource aws_secretsmanager_secret.s["db"]'),
    ]
    assert unresolved(document) == []


def test_for_each_over_a_map_of_objects_reads_each_values_field(tmp_path):
    document = read(
        tmp_path,
        """
locals {
  apps = {
    api      = { path = "app/api", on = true }
    "worker" = { path = "app/worker", on = false }
  }
}
data "vault_kv_secret_v2" "v" {
  for_each = local.apps
  mount    = "secret"
  name     = each.value.path
}
resource "aws_ssm_parameter" "p" {
  for_each = tomap({ a = 1, b = true })
  name     = "/${each.key}/${each.value}"
  type     = "SecureString"
}
""",
    )
    assert [dst for dst, _ in managed(document)] == [
        "aws-ssm:/a/1",
        "aws-ssm:/b/true",
        "vault:[secret]app/api",
        "vault:[secret]app/worker",
    ]


def test_a_variable_of_a_set_type_is_a_set_and_a_tfvars_value_wins(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "infra/main.tf": """
variable "names" {
  type    = set(string)
  default = ["one"]
}
variable "plain" { default = ["x"] }
resource "aws_secretsmanager_secret" "s" {
  for_each = var.names
  name     = each.value
}
resource "aws_secretsmanager_secret" "listed" {
  for_each = var.plain
  name     = each.value
}
""",
                "infra/terraform.tfvars": 'names = ["a", "b"]\n',
            },
        )
    )
    assert [dst for dst, _ in managed(document)] == ["aws-sm:a", "aws-sm:b"]
    assert unresolved(document) == [
        "for_each is a list, which Terraform refuses: it takes a map or a set (toset)"
    ]


def test_count_reads_one_entry_for_each_index(tmp_path):
    document = read(
        tmp_path,
        """
locals { names = ["api", "db"] }
resource "aws_secretsmanager_secret" "s" {
  count = length(local.names)
  name  = "prod/${local.names[count.index]}"
}
resource "aws_ssm_parameter" "n" {
  count = 2
  name  = "/slot/${count.index}"
  type  = "SecureString"
}
""",
    )
    assert managed(document) == [
        ("aws-sm:prod/api", "resource aws_secretsmanager_secret.s[0]"),
        ("aws-sm:prod/db", "resource aws_secretsmanager_secret.s[1]"),
        ("aws-ssm:/slot/0", "resource aws_ssm_parameter.n[0]"),
        ("aws-ssm:/slot/1", "resource aws_ssm_parameter.n[1]"),
    ]


def test_a_count_written_as_0_is_no_entry_and_one_that_comes_to_0_is_still_read(tmp_path):
    document = read(
        tmp_path,
        """
variable "enabled" { default = false }
resource "aws_secretsmanager_secret" "off" {
  count = 0
  name  = "never"
}
resource "aws_secretsmanager_secret" "maybe" {
  count = var.enabled ? 1 : 0
  name  = "maybe"
}
""",
    )
    # A variable may be set otherwise where it is applied: an entry it may manage is never called dead for it.
    assert [dst for dst, _ in managed(document)] == ["aws-sm:maybe"]
    assert unresolved(document) == []


@pytest.mark.parametrize(
    ("block", "said"),
    [
        (
            'count = 2\n  for_each = toset(["a"])\n  name = "x"',
            "count and for_each in one block, which Terraform refuses",
        ),
        ('for_each = ["a", "b"]\n  name = each.key', "for_each is a list, which Terraform refuses"),
        ("for_each = aws_iam_user.u\n  name = each.key", "for_each is computed"),
        ("count = var.n\n  name = count.index", "count is computed"),
        ("count = 257\n  name = count.index", "count is computed, or more than can be read"),
        ("count = 1.5\n  name = count.index", "count is computed"),
        ("count = -1\n  name = count.index", "count is computed"),
        ('count = "2"\n  name = count.index', "count is computed"),
        ("count = true\n  name = count.index", "count is computed"),
    ],
)
def test_what_terraform_refuses_or_cannot_be_told_is_unresolved(tmp_path, block, said):
    document = read(tmp_path, f'resource "aws_secretsmanager_secret" "s" {{\n  {block}\n}}\n')
    assert said in " ".join(unresolved(document))


def test_a_name_with_count_or_each_outside_any_is_not_read(tmp_path):
    document = read(
        tmp_path,
        """
resource "aws_secretsmanager_secret" "a" { name = each.key }
resource "aws_secretsmanager_secret" "b" { name = count.index }
resource "aws_secretsmanager_secret" "c" {
  for_each = toset(["k"])
  name     = each.other
}
resource "aws_secretsmanager_secret" "d" {
  for_each = toset(["k"])
  name     = each
}
resource "aws_secretsmanager_secret" "e" {
  for_each = toset(["k"])
  name     = each[0]
}
""",
    )
    assert managed(document) == []
    assert len(unresolved(document)) == 5


@pytest.mark.parametrize(
    ("expression", "value"),
    [
        ('"x"', "x"),
        ("3", 3),
        ("true", True),
        ("false", False),
        ('["a", 1]', ["a", 1]),
        ('{ a = "x", "b" = 2 }', {"a": "x", "b": 2}),
        ('toset(["b", "a", 1, true])', frozenset({"a", "b", "1", "true"})),
        ('toset(["a", ["b"]])', None),
        ('toset("a")', None),
        ('tolist(toset(["b", "a"]))', ["a", "b"]),
        ('tolist(["b", "a"])', ["b", "a"]),
        ('tolist("a")', None),
        ('tomap({ a = "x" })', {"a": "x"}),
        ('tomap(["a"])', None),
        ("length({ a = 1, b = 2 })", 2),
        ('length("abc")', 3),
        ("length(3)", None),
        ('length(["a"], ["b"])', None),
        ('upper("a")', None),
        ('true ? "y" : "n"', "y"),
        ('false ? "y" : "n"', "n"),
        ('"x" ? "y" : "n"', None),
        ('local.m["a"]', "x"),
        ("local.m.a", "x"),
        ('local.m["z"]', None),
        ("local.m[0]", None),
        ("local.l[1]", "b"),
        ("local.l[5]", None),
        ('local.l["a"]', None),
        ("local.l.a", None),
        ("local.l[true]", None),
        ("local.l[local.n]", None),
        ("local.nothing", None),
        ("local.l[*]", None),
        ('{ (local.k) = "v" }', {"kk": "v"}),
        ('{ (upper("a")) = "v" }', None),
        ('{ a = upper("a") }', None),
        ('[upper("a")]', None),
        ("1.5", None),
        ("1234567890", None),
        ("null", None),
        ('"${true}-${3}"', "true-3"),
        ('"${local.l}"', None),
        ("local.n.a", None),
        ('sort(["b", "a"])', None),
        (
            'concat(["a"], local.l, toset(["h", "g", "f", "e", "d", "c"]))',
            ["a", "a", "b", "c", "d", "e", "f", "g", "h"],
        ),
        ('concat(["a"], "b")', None),
        ("concat()", None),
        ("[for x in local.l : x]", None),
        ("{ for k, v in local.m : k => v }", None),
    ],
)
def test_what_a_value_comes_to(tmp_path, expression, value):
    text = f"""
locals {{
  m = {{ a = "x" }}
  l = ["a", "b"]
  k = "kk"
  n = null
  probe = {expression}
}}
"""
    module = terraform._Module()
    found = {}
    for block in terraform._blocks(
        "m.tf", text.encode(), terraform.Parser(terraform._HCL).parse(text.encode()).root_node
    ):
        module.values.update(
            {f"local.{name}": (block, expr) for name, expr in block.attributes.items()}
        )
        found = block.attributes
    values = terraform._Values(module)
    block = module.values["local.probe"][0]
    assert values.value(block, found["probe"]) == value


def test_a_value_is_followed_no_deeper_than_max_depth(tmp_path):
    chain = "\n".join(f"  l{n} = local.l{n + 1}" for n in range(terraform.MAX_DEPTH + 2))
    document = read(
        tmp_path,
        f"""
locals {{
{chain}
  l{terraform.MAX_DEPTH + 2} = ["a"]
}}
resource "aws_secretsmanager_secret" "s" {{
  count = length(local.l0)
  name  = "x"
}}
""",
    )
    assert "count is computed" in " ".join(unresolved(document))


def test_a_for_each_of_more_than_max_instances_is_not_read(tmp_path):
    many = ", ".join(f'"n{n}"' for n in range(terraform.MAX_INSTANCES + 1))
    document = read(
        tmp_path,
        f"""
resource "aws_secretsmanager_secret" "s" {{
  for_each = toset([{many}])
  name     = each.key
}}
""",
    )
    assert "for_each is computed, or more than can be read" in unresolved(document)
    assert managed(document) == []


def test_a_list_longer_than_max_items_is_not_read(tmp_path):
    many = ", ".join(f'"n{n}"' for n in range(terraform.MAX_ITEMS + 1))
    document = read(
        tmp_path,
        f"""
locals {{ big = [{many}] }}
resource "aws_secretsmanager_secret" "s" {{ name = local.big[0] }}
""",
    )
    assert managed(document) == [] and unresolved(document) == ["name is computed"]


def test_what_each_is_in_one_block_is_not_in_the_next(tmp_path):
    document = read(
        tmp_path,
        """
resource "aws_secretsmanager_secret" "a" {
  for_each = toset(["k"])
  name     = each.key
}
resource "aws_secretsmanager_secret" "b" { name = each.key }
data "aws_secretsmanager_secret" "c" { name = each.key }
""",
    )
    assert [dst for dst, _ in managed(document)] == ["aws-sm:k"]
    assert unresolved(document) == ["name is computed", "name is computed"]


def test_each_instance_of_a_resource_that_copies_a_value_holds_a_copy(tmp_path):
    document = read(
        tmp_path,
        """
data "aws_secretsmanager_secret_version" "db" { secret_id = "prod/db" }
resource "aws_ssm_parameter" "p" {
  for_each = toset(["a", "b"])
  name     = "/copy/${each.key}"
  type     = "SecureString"
  value    = data.aws_secretsmanager_secret_version.db.secret_string
}
""",
    )
    copies = sorted(
        (edge["src"], edge["evidence"][0]["text"])
        for edge in document["edges"]
        if edge["kind"] == "copied-from" and edge["dst"] == "aws-sm:prod/db"
    )
    assert copies == [
        ("aws-ssm:/copy/a", 'aws_ssm_parameter.p["a"].value'),
        ("aws-ssm:/copy/b", 'aws_ssm_parameter.p["b"].value'),
    ]


def test_concat_of_lists_longer_than_max_items_together_is_not_read(tmp_path):
    half = ", ".join(f'"n{n}"' for n in range(terraform.MAX_ITEMS // 2 + 1))
    document = read(
        tmp_path,
        f"""
locals {{
  half = [{half}]
  both = concat(local.half, local.half)
}}
resource "aws_secretsmanager_secret" "s" {{ name = local.both[0] }}
resource "aws_secretsmanager_secret" "t" {{ name = local.half[0] }}
""",
    )
    assert [dst for dst, _ in managed(document)] == ["aws-sm:n0"]
    assert unresolved(document) == ["name is computed"]
