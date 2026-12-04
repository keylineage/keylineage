"""A variables file the operator states for a root module (A5): `--var-file DIR=FILE`, as Terraform's `-var-file` reads one.

Done when a stated file's values win over the module's auto-loaded `.tfvars`, in the order the
files are given; the auto-loaded files are read in Terraform's own order (`terraform.tfvars`, then
each `*.auto.tfvars` in lexical order); the graph keeps the directory and the file's digest and
never its path; and a file for no root module, or one that cannot be read, is refused.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from conftest import write_tree

from keylineage.cli import main
from keylineage.readers import terraform
from keylineage.scan import scan

MAIN = """
variable "env" { default = "default" }
resource "aws_secretsmanager_secret" "s" { name = "${var.env}/db" }
"""


def run(capsys, *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def entries(document: dict) -> list[str]:
    return sorted(edge["dst"] for edge in document["edges"] if edge["kind"] == "manages")


def test_auto_loaded_files_are_read_in_terraforms_order(tmp_path):
    files = {"infra/main.tf": MAIN, "infra/terraform.tfvars": 'env = "tfvars"\n'}
    assert entries(scan(write_tree(tmp_path / "a", files))) == ["aws-sm:tfvars/db"]
    # An `*.auto.tfvars` wins over `terraform.tfvars`, whatever their names sort as; the last of them wins.
    files |= {"infra/a.auto.tfvars": 'env = "a-auto"\n'}
    assert entries(scan(write_tree(tmp_path / "b", files))) == ["aws-sm:a-auto/db"]
    files |= {"infra/b.auto.tfvars": 'env = "b-auto"\n'}
    assert entries(scan(write_tree(tmp_path / "c", files))) == ["aws-sm:b-auto/db"]


def test_stated_files_win_in_the_order_given_and_the_graph_keeps_their_digests(tmp_path, capsys):
    tree = write_tree(
        tmp_path / "tree", {"infra/main.tf": MAIN, "infra/x.auto.tfvars": 'env = "auto"\n'}
    )
    (tmp_path / "prod.tfvars").write_text('env = "prod"\n')
    (tmp_path / "late.tfvars").write_text('env = "late"\n')
    code, out, err = run(
        capsys, "scan", tree, "--var-file", f"infra={tmp_path / 'prod.tfvars'}", "--json", "-"
    )
    assert code == 0, err
    document = json.loads(out)
    assert entries(document) == ["aws-sm:prod/db"]
    digest = hashlib.sha256(b'env = "prod"\n').hexdigest()
    assert document["stated"]["var_files"] == [{"directory": "infra", "sha256": digest}]
    assert str(tmp_path) not in out

    code, out, _ = run(
        capsys,
        "scan", tree,
        "--var-file", f"infra/={tmp_path / 'prod.tfvars'}",
        "--var-file", f"./infra={tmp_path / 'late.tfvars'}",
        "--json", "-",
    )  # fmt: skip
    assert entries(json.loads(out)) == ["aws-sm:late/db"]
    assert [item["directory"] for item in json.loads(out)["stated"]["var_files"]] == ["infra"] * 2


def test_a_root_module_at_the_top_of_the_tree_is_stated_as_dot(tmp_path):
    tree = write_tree(tmp_path / "tree", {"main.tf": MAIN})
    (tmp_path / "v.tfvars").write_text('env = "top"\n')
    stated = terraform.load_var_file(f".={tmp_path / 'v.tfvars'}")
    assert entries(scan(tree, var_files=[stated])) == ["aws-sm:top/db"]
    assert terraform.load_var_file(f"={tmp_path / 'v.tfvars'}").directory == "."


def test_a_called_module_takes_what_its_root_was_given(tmp_path):
    tree = write_tree(
        tmp_path / "tree",
        {
            "m/main.tf": 'variable "env" {}\nresource "aws_secretsmanager_secret" "s" { name = var.env }\n',
            "root/main.tf": 'variable "env" {}\nmodule "m" {\n  source = "../m"\n  env = var.env\n}\n',
        },
    )
    (tmp_path / "v.tfvars").write_text('env = "stated"\n')
    document = scan(tree, var_files=[terraform.load_var_file(f"root={tmp_path / 'v.tfvars'}")])
    assert entries(document) == ["aws-sm:stated"]
    with pytest.raises(
        ValueError, match="'m' is not a root module of the tree \\(another module calls it\\)"
    ):
        scan(tree, var_files=[terraform.load_var_file(f"m={tmp_path / 'v.tfvars'}")])
    with pytest.raises(
        ValueError,
        match="'nowhere' is not a root module of the tree \\(no Terraform was read there\\)",
    ):
        scan(tree, var_files=[terraform.load_var_file(f"nowhere={tmp_path / 'v.tfvars'}")])


@pytest.mark.parametrize(
    ("stated", "content", "said"),
    [
        ("infra", None, "--var-file takes DIR=FILE"),
        ("infra=", None, "--var-file takes DIR=FILE"),
        ("../x={file}", 'env = "x"\n', "--var-file takes DIR=FILE"),
        ("x/../..={file}", 'env = "x"\n', "--var-file takes DIR=FILE"),
        ("infra={file}.json", "[]", "is not a variables file in JSON: one object"),
        ("infra={file}.json", '{"not a name": 1}', "is not a variables file in JSON: one object"),
        ("infra={file}.json", "{", "is not a variables file in JSON: one object"),
        ("infra={file}", b"\xff\xfe", "is not UTF-8 text"),
        ("infra={file}", "env = = \n", "is not a variables file Terraform could read"),
        ("infra={file}", "x" * (terraform.MAX_BYTES + 1), "is larger than a variables file can be"),
    ],
)
def test_what_cannot_be_a_variables_file_is_refused(tmp_path, stated, content, said):
    file = tmp_path / "v.tfvars"
    if content is not None:
        target = Path(f"{file}.json") if stated.endswith(".json") else file
        target.write_bytes(content if isinstance(content, bytes) else content.encode())
    with pytest.raises(ValueError, match=said):
        terraform.load_var_file(stated.format(file=file))


def test_a_workspace_states_a_variables_file_from_its_folder(tmp_path, capsys):
    tree = write_tree(tmp_path / "tree", {"infra/main.tf": MAIN})
    (tmp_path / "vars").mkdir()
    (tmp_path / "vars" / "prod.tfvars").write_text('env = "prod"\n')
    (tmp_path / "keylineage.toml").write_text(
        f'keylineage = "workspace"\nversion = 1\nroot = "{tree}"\nvar_file = ["infra=vars/prod.tfvars"]\n'
    )
    by_file = run(capsys, "scan", str(tmp_path / "keylineage.toml"), "--json", "-")[1]
    by_flag = run(
        capsys,
        "scan",
        tree,
        "--var-file",
        f"infra={tmp_path / 'vars' / 'prod.tfvars'}",
        "--json",
        "-",
    )[1]
    assert by_file == by_flag and "aws-sm:prod/db" in by_file


def test_a_saved_graph_takes_no_variables_file(tmp_path, capsys):
    graph = Path(__file__).parent.parent / "examples" / "sample.graph.json"
    code, _, err = run(capsys, "audit", str(graph), "--var-file", "infra=x.tfvars")
    assert code == 1 and err


def test_the_graph_keeps_the_files_in_the_order_given_which_is_terraforms(tmp_path):
    tree = write_tree(tmp_path / "tree", {"infra/main.tf": MAIN})
    stated = []
    for name in ("one", "two"):
        (tmp_path / f"{name}.tfvars").write_text(f'env = "{name}"\n')
        stated.append(terraform.load_var_file(f"infra={tmp_path / f'{name}.tfvars'}"))
    for order in (stated, stated[::-1]):
        document = scan(tree, var_files=order)
        assert [item["sha256"] for item in document["stated"]["var_files"]] == [
            item.sha256 for item in order
        ]
        env = order[-1].text.split('"')[1]
        assert entries(document) == [f"aws-sm:{env}/db"]


def test_json_variables_files_load_in_terraforms_order_with_the_others(tmp_path):
    files = {"infra/main.tf": MAIN, "infra/terraform.tfvars": 'env = "hcl"\n'}
    assert entries(scan(write_tree(tmp_path / "a", files))) == ["aws-sm:hcl/db"]
    # terraform.tfvars.json wins over terraform.tfvars ...
    files |= {"infra/terraform.tfvars.json": '{"env": "json"}'}
    assert entries(scan(write_tree(tmp_path / "b", files))) == ["aws-sm:json/db"]
    # ... and the auto-loaded ones, HCL and JSON together in lexical order, over both.
    files |= {"infra/a.auto.tfvars": 'env = "a"\n', "infra/b.auto.tfvars.json": '{"env": "b"}'}
    assert entries(scan(write_tree(tmp_path / "c", files))) == ["aws-sm:b/db"]
    files |= {"infra/c.auto.tfvars": 'env = "c"\n'}
    assert entries(scan(write_tree(tmp_path / "d", files))) == ["aws-sm:c/db"]


def test_a_json_variables_file_takes_any_value_terraform_does(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "infra/main.tf": """
variable "names" { type = set(string) }
variable "by" {}
resource "aws_secretsmanager_secret" "s" {
  for_each = var.names
  name     = "${var.by.prefix}/${each.key}"
}
""",
                "infra/terraform.tfvars.json": json.dumps(
                    {"names": ["a", "b"], "by": {"prefix": "p", "n": 1, "on": True}}
                ),
            },
        )
    )
    assert entries(document) == ["aws-sm:p/a", "aws-sm:p/b"]


@pytest.mark.parametrize(
    "text",
    [
        "[1]",
        "{",
        '{"not a name": 1}',
        "\xff",
        "x" * (terraform.MAX_BYTES + 1),
    ],  # the last: the walk's
)
def test_a_json_variables_file_that_is_not_one_is_noted_and_not_read(tmp_path, text):
    root = tmp_path / "tree"
    (root / "infra").mkdir(parents=True)
    (root / "infra" / "main.tf").write_text(MAIN)
    (root / "infra" / "terraform.tfvars.json").write_bytes(
        text.encode("latin-1") if text == "\xff" else text.encode()
    )
    document = scan(str(root))
    assert entries(document) == ["aws-sm:default/db"]
    notes = [n for n in document["notes"] if n["file"] == "infra/terraform.tfvars.json"]
    assert notes and all(
        n["kind"] in ("terraform-not-read", "not-utf8", "too-large") for n in notes
    )


def test_a_stated_json_variables_file_is_read(tmp_path):
    tree = write_tree(tmp_path / "tree", {"infra/main.tf": MAIN})
    (tmp_path / "prod.tfvars.json").write_text('{"env": "prod"}')
    stated = terraform.load_var_file(f"infra={tmp_path / 'prod.tfvars.json'}")
    assert entries(scan(tree, var_files=[stated])) == ["aws-sm:prod/db"]
    assert stated.sha256 == hashlib.sha256(b'{"env": "prod"}').hexdigest()
