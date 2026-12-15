"""Terraform modules called by a local path (A5): a child read once for each call, with what the call gives it.

Done when a module called by `source = "./x"` is read with the call's inputs, worked out where
the call is, else its variables' defaults, never its own `.tfvars`; once for each instance of a
call with `count` or `for_each`; `module.NAME.OUTPUT` follows the child's output; and a call that
cannot be followed (a loop, too deep, another source) is unresolved or not followed, never guessed.
"""

from __future__ import annotations

import pytest
from conftest import write_tree

from keylineage.readers import terraform
from keylineage.scan import scan

CHILD = """
variable "name" { default = "child-default" }
variable "prefix" { default = "app" }
resource "aws_secretsmanager_secret" "s" { name = "${var.prefix}/${var.name}" }
output "secret_name" { value = "${var.prefix}/${var.name}" }
"""


def read(tmp_path, files: dict[str, str]) -> dict:
    return scan(write_tree(tmp_path, files))


def managed(document: dict) -> list[tuple[str, str]]:
    return sorted(
        (edge["dst"], text["text"])
        for edge in document["edges"]
        if edge["kind"] in ("manages", "reads")
        for text in edge["evidence"]
    )


def unresolved(document: dict) -> list[str]:
    return sorted(f"{item['reason']} | {item['text']}" for item in document["unresolved"])


def test_a_module_called_by_a_local_path_is_read_once_for_each_call_with_its_inputs(tmp_path):
    document = read(
        tmp_path,
        {
            "infra/modules/secret/main.tf": CHILD,
            "infra/modules/secret/terraform.tfvars": 'prefix = "from-child-tfvars"\n',
            "infra/main.tf": """
locals { env = "prod" }
module "db" {
  source = "./modules/secret"
  name   = "${local.env}-db"
}
module "plain" { source = "./modules/secret/" }
""",
        },
    )
    # The child is not read on its own (no `child-default` alone), nor with its own `.tfvars`.
    assert managed(document) == [
        ("aws-sm:app/child-default", "resource aws_secretsmanager_secret.s in module.plain"),
        ("aws-sm:app/prod-db", "resource aws_secretsmanager_secret.s in module.db"),
    ]


def test_a_root_module_keeps_its_tfvars_and_hands_them_on(tmp_path):
    document = read(
        tmp_path,
        {
            "m/main.tf": CHILD,
            "root/main.tf": """
variable "env" { default = "dev" }
module "a" {
  source = "../m"
  name   = var.env
}
""",
            "root/terraform.tfvars": 'env = "prod"\n',
        },
    )
    assert [dst for dst, _ in managed(document)] == ["aws-sm:app/prod"]


def test_an_input_that_cannot_be_told_leaves_the_childs_name_computed(tmp_path):
    document = read(
        tmp_path,
        {
            "m/main.tf": CHILD,
            "root/main.tf": 'module "a" {\n  source = "../m"\n  name = aws_iam_user.u.name\n}\n',
        },
    )
    assert managed(document) == []
    assert unresolved(document) == [
        "name is computed | resource aws_secretsmanager_secret.s in module.a"
    ]


def test_a_call_with_for_each_reads_the_child_once_for_each_instance(tmp_path):
    document = read(
        tmp_path,
        {
            "m/main.tf": CHILD,
            "root/main.tf": """
module "s" {
  source   = "../m"
  for_each = toset(["api", "db"])
  name     = each.key
}
module "off" {
  source = "../m"
  count  = 0
}
""",
        },
    )
    assert managed(document) == [
        ("aws-sm:app/api", 'resource aws_secretsmanager_secret.s in module.s["api"]'),
        ("aws-sm:app/db", 'resource aws_secretsmanager_secret.s in module.s["db"]'),
    ]


def test_a_call_whose_count_cannot_be_told_is_read_once_and_says_why(tmp_path):
    document = read(
        tmp_path,
        {
            "m/main.tf": CHILD,
            "root/main.tf": 'module "s" {\n  source = "../m"\n  count = var.n\n  name = "x"\n}\n',
        },
    )
    assert [dst for dst, _ in managed(document)] == ["aws-sm:app/x"]
    assert unresolved(document) == ["count is computed, or more than can be read | module s"]


def test_a_childs_output_is_what_its_value_comes_to_in_the_call(tmp_path):
    document = read(
        tmp_path,
        {
            "m/main.tf": CHILD,
            "root/main.tf": """
module "naming" {
  source = "../m"
  prefix = "team"
  name   = "api"
}
module "many" {
  source   = "../m"
  for_each = toset(["x"])
}
module "remote" {
  source = "terraform-aws-modules/secrets-manager/aws"
}
data "aws_secretsmanager_secret_version" "read" { secret_id = module.naming.secret_name }
data "aws_secretsmanager_secret_version" "missing" { secret_id = module.naming.nothing }
data "aws_secretsmanager_secret_version" "looped" { secret_id = module.many.secret_name }
data "aws_secretsmanager_secret_version" "away" { secret_id = module.remote.secret_name }
data "aws_secretsmanager_secret_version" "unknown" { secret_id = module.none.secret_name }
data "aws_secretsmanager_secret_version" "bare" { secret_id = module.naming }
""",
        },
    )
    assert ("aws-sm:team/api", "data aws_secretsmanager_secret_version.read") in managed(document)
    assert [line for line in unresolved(document) if line.startswith("secret_id")] == [
        f"secret_id is computed | data aws_secretsmanager_secret_version.{name}"
        for name in ("away", "bare", "looped", "missing", "unknown")
    ]


def test_calls_nest_and_the_evidence_names_each(tmp_path):
    document = read(
        tmp_path,
        {
            "leaf/main.tf": CHILD,
            "mid/main.tf": """
variable "service" {}
module "leaf" {
  source = "../leaf"
  name   = var.service
}
output "made" { value = module.leaf.secret_name }
""",
            "root/main.tf": """
module "mid" {
  source  = "../mid"
  service = "billing"
}
data "aws_ssm_parameter" "p" { name = "/${module.mid.made}" }
""",
        },
    )
    assert managed(document) == [
        ("aws-sm:app/billing", "resource aws_secretsmanager_secret.s in module.mid.module.leaf"),
        ("aws-ssm:/app/billing", "data aws_ssm_parameter.p"),
    ]


def test_a_module_that_calls_one_it_is_inside_is_not_followed_round(tmp_path):
    document = read(
        tmp_path,
        {
            "root/main.tf": 'module "a" { source = "../a" }\n',
            "a/main.tf": 'module "b" { source = "../b" }\noutput "o" { value = module.b.o }\n',
            "b/main.tf": 'module "a" { source = "../a" }\noutput "o" { value = module.a.o }\n'
            'data "aws_ssm_parameter" "p" { name = module.a.o }\n',
        },
    )
    assert (
        "the module calls one it is inside, or is called deeper than can be read | module a in module.a.module.b"
        in unresolved(document)
    )
    assert managed(document) == []


def test_modules_that_only_call_each_other_are_read_and_the_cycle_is_noted(tmp_path):
    document = read(
        tmp_path,
        {
            "a/main.tf": 'module "b" { source = "../b" }\nmodule "c" { source = "../c" }\n',
            "b/main.tf": 'module "a" { source = "../a" }\n'
            'resource "aws_secretsmanager_secret" "s" { name = "app/cyc" }\n',
            "c/main.tf": 'module "b" { source = "../b" }\n',
        },
    )
    assert any("the module calls one it is inside" in entry for entry in unresolved(document))
    assert ("aws-sm:app/cyc", "resource aws_secretsmanager_secret.s in module.b") in managed(
        document
    )


def test_calls_deeper_than_max_module_depth_are_not_followed(tmp_path):
    depth = terraform.MAX_MODULE_DEPTH + 2
    files = {f"m{n}/main.tf": f'module "next" {{ source = "../m{n + 1}" }}\n' for n in range(depth)}
    files[f"m{depth}/main.tf"] = CHILD
    document = read(tmp_path, files)
    assert managed(document) == []
    assert any("deeper than can be read" in line for line in unresolved(document))


def test_nested_counts_are_read_within_a_total_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(terraform, "MAX_MODULE_READS", 50)
    files = {
        f"{name}/main.tf": f'module "x" {{\n  source = "../{after}"\n  count = 20\n}}\n'
        for name, after in (("a", "b"), ("b", "c"), ("c", "d"))
    }
    files["d/main.tf"] = (
        'resource "aws_ssm_parameter" "p" {\n  name = "/app/db"\n  type = "SecureString"\n}\n'
    )
    document = read(tmp_path, files)

    assert any("called more times than can be read" in line for line in unresolved(document))
    evidence = sum(len(e["evidence"]) for e in document["edges"])
    assert evidence <= 50


def test_each_root_module_has_its_own_read_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(terraform, "MAX_MODULE_READS", 50)
    call = 'module "x" {\n  source = "../shared"\n  count = 30\n}\n'
    files = {"prod/main.tf": call, "staging/main.tf": call}
    files["shared/main.tf"] = (
        'resource "aws_ssm_parameter" "p" {\n  name = "/app/db"\n  type = "SecureString"\n}\n'
    )
    document = read(tmp_path, files)

    # 31 reads each: 62 in all, over 50, but neither root module is past its own budget.
    assert not any("called more times than can be read" in line for line in unresolved(document))
    # Every instance is read; the two root modules' evidence for one instance is the same item.
    evidence = sum(len(e["evidence"]) for e in document["edges"])
    assert evidence == 30


@pytest.mark.parametrize(
    ("source", "found"),
    [
        ('"./x"', "root/x"),
        ('"../x"', "x"),
        ('"./"', "root"),
        ('"../../x"', None),
        ('"/abs/x"', None),
        ('"git::https://example.com/x.git"', None),
        ('"./${var.x}"', None),
        ("var.x", None),
        ('"x"', None),
    ],
)
def test_only_a_literal_local_path_is_followed(source, found):
    text = f'module "m" {{ source = {source} }}\n'.encode()
    (block,) = terraform._blocks(
        "root/main.tf", text, terraform.Parser(terraform._HCL).parse(text).root_node
    )
    assert terraform._local_source("root", block) == found


def test_a_call_with_no_source_is_not_followed():
    text = b'module "m" { name = "x" }\n'
    (block,) = terraform._blocks(
        "root/main.tf", text, terraform.Parser(terraform._HCL).parse(text).root_node
    )
    assert terraform._local_source("root", block) is None


def test_a_list_a_call_gives_a_set_typed_variable_is_a_set(tmp_path):
    document = read(
        tmp_path,
        {
            "m/main.tf": """
variable "names" { type = set(string) }
resource "aws_secretsmanager_secret" "s" {
  for_each = var.names
  name     = each.key
}
""",
            "root/main.tf": 'module "a" {\n  source = "../m"\n  names = ["x", "y"]\n}\n',
        },
    )
    assert [dst for dst, _ in managed(document)] == ["aws-sm:x", "aws-sm:y"]


def test_a_calls_meta_arguments_are_not_the_childs_variables(tmp_path):
    # Terraform reserves these names for variables; a child that declares one anyway is not given the call's.
    document = read(
        tmp_path,
        {
            "m/main.tf": 'variable "version" { default = "d" }\n'
            'resource "aws_secretsmanager_secret" "s" { name = var.version }\n',
            "root/main.tf": 'module "a" {\n  source = "../m"\n  version = "9.9"\n}\n',
        },
    )
    assert [dst for dst, _ in managed(document)] == ["aws-sm:d"]


def test_a_calls_count_is_said_only_where_the_module_names_an_entry_itself_or_below(tmp_path):
    document = read(
        tmp_path,
        {
            "leaf/main.tf": CHILD,
            "mid/main.tf": 'module "leaf" { source = "../leaf" }\n',
            "net/main.tf": 'resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }\n',
            "root/main.tf": """
module "mid" {
  source = "../mid"
  count  = var.n
}
module "net" {
  source = "../net"
  count  = var.n
}
""",
        },
    )
    assert [line for line in unresolved(document) if line.startswith("count")] == [
        "count is computed, or more than can be read | module mid"
    ]


def test_an_output_is_worked_out_once_however_often_it_is_referred_to(tmp_path, monkeypatch):
    # Each module's outputs refer to the next one's four times: worked out again at each, the work
    # would be 4 to the power of the depth. A public repository took more than ten minutes so.
    files = {
        f"m{n}/main.tf": f"""
module "next" {{ source = "../m{n + 1}" }}
output "o" {{ value = "${{module.next.o}}${{module.next.o}}${{module.next.o}}${{module.next.o}}" }}
"""
        for n in range(12)
    }
    files["m12/main.tf"] = 'output "o" { value = "x" }\n'
    files["root/main.tf"] = (
        'module "first" { source = "../m0" }\n'
        'data "aws_ssm_parameter" "p" { name = "/${module.first.o}" }\n'
    )
    calls = 0
    value = terraform._Values.value

    def counted(self, *args, **kwargs):
        nonlocal calls
        calls += 1
        return value(self, *args, **kwargs)

    monkeypatch.setattr(terraform._Values, "value", counted)
    read(tmp_path, files)
    assert calls < 5000


def test_a_call_whose_input_is_its_own_output_is_computed(tmp_path):
    # Terraform refuses the cycle; here it is computed, and not followed round.
    document = read(
        tmp_path,
        {
            "b/main.tf": 'variable "v" {}\noutput "o" { value = "x-${var.v}" }\n'
            'output "q" { value = "q" }\n',
            "root/main.tf": 'module "b" {\n  source = "../b"\n  v = module.b.q\n}\n'
            'data "aws_ssm_parameter" "p" { name = "/${module.b.o}" }\n'
            'data "aws_ssm_parameter" "q" { name = "/${module.b.q}" }\n',
        },
    )
    # While `b` is worked out, its input asks for `b` again: computed, here and after.
    assert [line for line in unresolved(document) if "aws_ssm_parameter" in line] == [
        "name is computed | data aws_ssm_parameter.p",
        "name is computed | data aws_ssm_parameter.q",
    ]
