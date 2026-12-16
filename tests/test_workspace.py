"""A workspace file: every input of a scan in one file, read by each command that reads a tree.

Done when (item 37, step 1) the same workspace gives the same graph as its inputs given as flags,
from anywhere; and nothing it cannot read is passed over in silence.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from keylineage import workspace
from keylineage.cli import main

SAMPLE = Path(__file__).parent.parent / "examples" / "sample"
PROBE = Path(__file__).parent.parent / "examples" / "sample.vault-probe.json"
COPIES = '[copies]\nnist = ["aws-ssm:/prod/nist/api-key", "vault:[secret]ml/nist"]\n'
FLAGS = [
    "--exclude", "argo/**",
    "--probe", str(PROBE),
    "--avp-backend", "vault",
    "--serves", "rag-api.internal.example=.",
    "--non-secret", "RELEASE",
]  # fmt: skip


def write(folder: Path, text: str, name: str = "keylineage.toml") -> str:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(text)
    return str(folder / name)


def whole(folder: Path) -> str:
    """A workspace naming everything FLAGS does and a statement of copies, by paths from its own folder."""
    write(folder / "statements", COPIES, "copies.toml")
    return write(
        folder,
        f"""
keylineage = "workspace"
version = 1
root = "{os.path.relpath(SAMPLE, folder)}"
exclude = ["argo/**"]
probe = ["{os.path.relpath(PROBE, folder)}"]
avp_backend = "vault"
serves = ["rag-api.internal.example=."]
non_secret = ["RELEASE"]
copies = "statements/copies.toml"
""",
    )


def run(capsys, *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def test_a_workspace_gives_the_graph_its_inputs_give_as_flags_from_anywhere(
    tmp_path, capsys, monkeypatch
):
    path = whole(tmp_path / "team")
    (tmp_path / "copies.toml").write_text(COPIES)
    _, by_flags, _ = run(
        capsys,
        "scan",
        str(SAMPLE),
        "--json",
        "-",
        *FLAGS,
        "--copies",
        str(tmp_path / "copies.toml"),
    )
    monkeypatch.chdir(tmp_path)  # paths are from the workspace's folder, not from here
    code, by_file, _ = run(capsys, "scan", path, "--json", "-")

    assert code == 0 and by_file == by_flags
    assert '"serves"' in by_file and "copies.toml" in by_file
    assert str(tmp_path) not in by_file  # the graph keeps no path of either


def test_which_repository_a_folder_is_and_what_it_deploys_are_taken_too(tmp_path, capsys):
    tree = tmp_path / "estate"
    for rel, text in {
        "api/.git/HEAD": "",
        "api/app.py": "import os\nos.environ['API_KEY']\n",
        "deploy/.git/HEAD": "",
        "deploy/k8s.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: api}\nspec:\n  containers:\n    - name: api\n      env:\n        - name: API_KEY\n          value: x\n",
    }.items():
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        (tree / rel).write_text(text)
    flags = ["--deploys", "deploy=api", "--address", "api=github.com/acme/api"]
    path = write(
        tmp_path,
        'keylineage = "workspace"\nversion = 1\nroot = "estate"\ndeploys = ["deploy=api"]\naddress = ["api=github.com/acme/api"]\n',
    )
    by_flags = run(capsys, "scan", str(tree), "--json", "-", *flags)[1]
    code, by_file, _ = run(capsys, "scan", path, "--json", "-")
    assert code == 0 and by_file == by_flags and '"deploys"' in by_file


@pytest.mark.parametrize("command", [["audit"], ["who-uses", "aws-ssm:/prod/nist/api-key"]])
def test_the_audit_and_who_uses_say_the_same_from_a_workspace(tmp_path, capsys, command):
    path = whole(tmp_path)
    copies = ["--copies", str(tmp_path / "statements" / "copies.toml")]
    name, *rest = command
    by_flags = run(capsys, name, str(SAMPLE), *rest, *FLAGS, *copies)
    by_file = run(capsys, name, path, *rest)
    assert by_file[0] == 0 and by_file == by_flags


@pytest.mark.parametrize("command", [["explain", "nist"], ["diagram"]])
def test_the_views_read_a_workspace_with_all_its_inputs(tmp_path, capsys, command):
    name, *rest = command
    code, out, _ = run(capsys, name, whole(tmp_path), *rest)
    assert (
        code == 0 and out != run(capsys, name, str(SAMPLE), *rest)[1]
    )  # the probe and statements were joined


def test_the_page_and_the_suggestions_take_a_workspace(tmp_path, capsys):
    path = whole(tmp_path)
    page = tmp_path / "page.html"
    assert run(capsys, "ui", path, "--out", str(page))[0] == 0 and page.stat().st_size > 0
    api = tmp_path / "estate" / "orders"
    (api / ".git").mkdir(parents=True)
    (api / ".git" / "HEAD").write_text("")
    (api / "openapi.yaml").write_text(
        "openapi: 3.0.0\nservers:\n  - url: https://api.acme.com/orders/\n"
    )
    (api / "old").mkdir()
    (api / "old" / "openapi.yaml").write_text(
        "openapi: 3.0.0\nservers:\n  - url: https://old.acme.com/\n"
    )
    narrowed = write(
        tmp_path,
        'keylineage = "workspace"\nversion = 1\nroot = "estate"\nexclude = ["orders/old/**"]\n',
        "s.toml",
    )
    code, out, _ = run(capsys, "suggest", narrowed)
    assert code == 0 and "api.acme.com/orders" in out and "old.acme.com" not in out
    assert out == run(capsys, "suggest", str(tmp_path / "estate"), "--exclude", "orders/old/**")[1]


def test_flags_beside_a_workspace_add_to_its_lists_and_a_single_value_is_said_once(
    tmp_path, capsys
):
    path = write(
        tmp_path,
        f'keylineage = "workspace"\nversion = 1\nroot = "{SAMPLE}"\nexclude = ["argo/**"]\n',
    )
    code, out, _ = run(capsys, "scan", path, "--exclude", "web/**")
    narrowed = run(capsys, "scan", str(SAMPLE), "--exclude", "argo/**", "--exclude", "web/**")[1]
    assert code == 0 and out == narrowed

    stated = write(
        tmp_path,
        f'keylineage = "workspace"\nversion = 1\nroot = "{SAMPLE}"\navp_backend = "vault"\n',
        "two.toml",
    )
    code, _, err = run(capsys, "scan", stated, "--avp-backend", "vault")
    assert code == 1 and "--avp-backend is given by the workspace and on the command line" in err
    # With a workspace, the flags a graph refuses are taken: it is a tree that is read.
    assert run(capsys, "audit", stated, "--probe", str(PROBE))[0] == 0


@pytest.mark.parametrize(
    ("text", "said"),
    [
        ("root = '.'\n", 'is not a keylineage workspace: it has no line keylineage = "workspace"'),
        (
            'keylineage = "workspace"\nroot = "."\n',
            "is a workspace of version None; this build reads 1",
        ),
        ('keylineage = "workspace"\nversion = 2\nroot = "."\n', "version 2"),
        (
            'keylineage = "workspace"\nversion = 1\nroot = "."\nexlcude = ["x"]\n',
            "exlcude is not a key of a workspace",
        ),
        (
            'keylineage = "workspace"\nversion = 1\nroot = "."\nsources = []\n',
            "sources is not read yet",
        ),
        (
            'keylineage = "workspace"\nversion = 1\n',
            "a workspace names the directory to read, as root, or several, as [[roots]]",
        ),
        ('keylineage = "workspace"\nversion = 1\nroot = "nowhere"\n', "is not a directory"),
        (
            'keylineage = "workspace"\nversion = 1\nroot = 1\n',
            "the workspace's root is text of 1 to 1024 characters",
        ),
        ('keylineage = "workspace"\nversion = 1\nroot = ""\n', "the workspace's root is text"),
        (
            'keylineage = "workspace"\nversion = 1\nroot = "a\\ufe0fb"\n',
            "the workspace's root holds a control, invisible or format character (U+FE0F): remove it",
        ),
        (
            'keylineage = "workspace"\nversion = 1\nroot = "."\nexclude = "x"\n',
            "the workspace's exclude is a list of at most 1000",
        ),
        (
            'keylineage = "workspace"\nversion = 1\nroot = "."\nexclude = [1]\n',
            "the workspace's exclude is text",
        ),
        (
            'keylineage = "workspace"\nversion = 1\nroot = "."\navp_backend = "consul"\n',
            "the workspace's avp_backend is one of vault",
        ),
        (
            'keylineage = "workspace"\nversion = 1\nroot = "."\ndeploys = ["chart"]\n',
            "--deploys takes DIR=REPOSITORY",
        ),
        ("keylineage = [\n", "is not TOML"),
    ],
)
def test_what_a_workspace_cannot_say_is_refused_with_why(tmp_path, capsys, text, said):
    code, out, err = run(capsys, "scan", write(tmp_path, text))
    assert (code, out) == (1, "") and said in err


def test_a_long_list_a_large_file_and_one_that_is_not_utf_8_are_refused(tmp_path, capsys):
    many = ", ".join(['"x"'] * (workspace.MAX_ITEMS + 1))
    head = 'keylineage = "workspace"\nversion = 1\nroot = "."\n'
    assert (
        "a list of at most 1000"
        in run(capsys, "scan", write(tmp_path, head + f"exclude = [{many}]\n"))[2]
    )
    big = write(tmp_path, head + "#" * workspace.MAX_BYTES, "big.toml")
    assert "is larger than a workspace file can be" in run(capsys, "scan", big)[2]
    (tmp_path / "latin.toml").write_bytes(head.encode() + b"# \xff\n")
    assert "is not TOML" in run(capsys, "scan", str(tmp_path / "latin.toml"))[2]


def test_a_folder_whose_name_ends_in_toml_is_a_tree_and_a_graph_is_still_a_graph(tmp_path, capsys):
    folder = tmp_path / "configs.toml"
    folder.mkdir()
    (folder / "app.py").write_text("import os\nos.environ['API_KEY']\n")
    assert not workspace.is_workspace(str(folder))
    code, out, _ = run(capsys, "scan", str(folder))
    assert code == 0 and "1 files read" in out
    graph = tmp_path / "graph.json"
    run(capsys, "scan", str(folder), "--json", str(graph))
    code, _, err = run(capsys, "audit", str(graph), "--probe", str(PROBE))
    assert code == 1 and "already made" in err


def test_a_workspace_that_is_not_there_is_said_so(tmp_path, capsys):
    code, _, err = run(capsys, "scan", str(tmp_path / "missing.toml"))
    assert code == 1 and "No such file" in err


def test_what_names_one_repository_s_files_refuses_a_workspace_file(tmp_path, capsys):
    """`naming plan`, `purgeable` and `apply` name one repository's files: a workspace's tree is not that."""
    path = write(tmp_path, 'keylineage = "workspace"\nversion = 1\nroot = "."\n')
    plan = tmp_path / "plan.json"
    plan.write_text("{}\n")

    for command in (
        ["naming", "plan", path],
        ["naming", "purgeable", path, "--copies", str(tmp_path / "copies.toml")],
        ["naming", "apply", str(plan), "--approve", "0", "--root", path],
    ):
        code, out, err = run(capsys, *command)
        assert (code, out) == (1, "")
        assert f"{path} is a workspace file, which is not taken here" in err


def test_the_sample_s_workspace_gives_its_recorded_audit(capsys):
    examples = Path(__file__).parent.parent / "examples"
    code, out, _ = run(capsys, "audit", str(examples / "sample.workspace.toml"))
    assert code == 0 and out == (examples / "sample.audit.txt").read_text(encoding="utf-8")


def test_the_module_s_example_is_a_workspace_this_build_reads(tmp_path):
    text = "\n".join(
        line.removeprefix("    ")
        for line in workspace.__doc__.split("\n\n", 2)[2].split("\n\n", 1)[0].splitlines()
    )
    found = workspace.load(write(tmp_path, text))
    assert found.root == str(tmp_path) and found.probe == (str(tmp_path / "probes" / "vault.json"),)
    assert found.serves == ("api.acme.com/v1=github.com/acme/api",)
    assert found.copies == str(tmp_path / "statements" / "copies.toml")
