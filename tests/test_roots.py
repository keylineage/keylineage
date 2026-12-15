"""Several roots read as one tree (item 37, step 2): a local checkout beside the work folder `repos fetch` wrote.

Done when a local checkout read under its `as` gives the graph its fetched copy gives in the
work folder; a repository two roots give is refused with the line that leaves one out (an); a
root without `as` is refused (am); and picking reads only the repositories picked.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from keylineage.cli import main
from keylineage.scan import scan
from keylineage.walk import Root, read_text, walk, walk_roots

API = {
    ".git/HEAD": "",
    "app.py": "import os\nos.environ['API_KEY']\n",
}
DEPLOY = {
    ".git/HEAD": "",
    "k8s/pod.yaml": (
        "apiVersion: v1\nkind: Pod\nmetadata: {name: api}\nspec:\n  containers:\n"
        "    - name: api\n      env:\n        - name: API_KEY\n"
        "          valueFrom: {secretKeyRef: {name: api, key: api-key}}\n"
    ),
}
WEB = {".git/HEAD": "", "web.py": "import os\nos.environ['WEB_TOKEN']\n"}
DEPLOYS = 'deploys = ["github.com/acme/deploy/k8s=github.com/acme/api"]\n'


def lay(folder: Path, files: dict[str, str], under: str = "") -> Path:
    for rel, text in files.items():
        path = folder / under / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return folder


def fetched(tmp_path: Path, *, api: bool = True) -> Path:
    """What `repos fetch` lays out: WORK/<host>/<path>, each a clone."""
    work = tmp_path / "work"
    lay(work, DEPLOY, "github.com/acme/deploy")
    lay(work, WEB, "github.com/acme/web")
    if api:
        lay(work, API, "github.com/acme/api")
    return work


def workspace(folder: Path, text: str) -> str:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "keylineage.toml"
    path.write_text(f'keylineage = "workspace"\nversion = 1\n{text}')
    return str(path)


def run(capsys, *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def graph(capsys, *argv: str) -> dict:
    code, out, err = run(capsys, "scan", *argv, "--json", "-")
    assert code == 0, err
    return json.loads(out)


def test_a_local_checkout_read_under_its_name_gives_the_graph_of_its_fetched_copy(tmp_path, capsys):
    all_fetched = graph(
        capsys,
        str(fetched(tmp_path / "a")),
        "--deploys",
        "github.com/acme/deploy/k8s=github.com/acme/api",
    )
    fetched(tmp_path / "b", api=False)
    lay(tmp_path / "b" / "api", API)
    path = workspace(
        tmp_path / "b" / "team",
        DEPLOYS + '[[roots]]\npath = "../work"\nas = ""\n\n'
        '[[roots]]\npath = "../api"\nas = "github.com/acme/api"\n',
    )
    with_local = graph(capsys, path)

    stated = with_local["stated"].pop("roots")
    assert with_local == all_fetched
    assert stated == [
        {"as": "", "repositories": []},
        {"as": "github.com/acme/api", "repositories": []},
    ]
    assert "github.com/acme/api" in with_local["repositories"]
    joined = [e for e in with_local["edges"] if e["kind"] == "bound-to"]
    assert [e["src"] for e in joined] == ["env:github.com/acme/api:API_KEY"]
    # the deployment joined the local checkout's code, by its name
    assert str(tmp_path) not in json.dumps(with_local)


def test_a_repository_two_roots_give_is_refused_with_the_line_that_leaves_one_out(tmp_path, capsys):
    work = fetched(tmp_path)
    lay(tmp_path / "api", API)
    roots = '[[roots]]\npath = "work"\nas = ""\n{}\n[[roots]]\npath = "api"\nas = "github.com/acme/api"\n'
    code, out, err = run(capsys, "scan", workspace(tmp_path, roots.format("")))
    assert (code, out) == (1, "")
    assert "'github.com/acme/api' is given by two roots" in err and "leave one out" in err
    assert f'add exclude = ["github.com/acme/api"] to the root at {work}' in err

    fixed = workspace(tmp_path, roots.format('exclude = ["github.com/acme/api"]\n'))
    assert run(capsys, "scan", fixed)[0] == 0


def test_a_named_root_over_files_another_root_holds_is_refused_even_without_a_clone_there(
    tmp_path,
):
    lay(tmp_path / "work", {"github.com/acme/api/app.py": "x = 1\n"})
    lay(tmp_path / "api", API)
    with pytest.raises(ValueError, match=r"'github\.com/acme/api' is given by two roots"):
        walk_roots(
            [Root(str(tmp_path / "api"), "github.com/acme/api"), Root(str(tmp_path / "work"))]
        )


def test_a_loose_file_two_unnamed_roots_both_give_is_refused(tmp_path):
    lay(tmp_path / "r1", {"deploy/app.py": "import os\nos.environ['FROM_ROOT_ONE']\n"})
    lay(tmp_path / "r2", {"deploy/app.py": "import os\nos.environ['FROM_ROOT_TWO']\n"})
    with pytest.raises(ValueError, match=r"'deploy/app\.py' is given by two roots"):
        walk_roots([Root(str(tmp_path / "r1")), Root(str(tmp_path / "r2"))])


def test_two_unnamed_roots_with_one_repository_are_refused(tmp_path):
    lay(tmp_path / "one", API)
    lay(tmp_path / "two", API)
    with pytest.raises(ValueError, match=r"'\.' is given by two roots") as raised:
        walk_roots([Root(str(tmp_path / "one")), Root(str(tmp_path / "two"))])
    assert f'add exclude = ["."] to the root at {tmp_path / "two"}' in str(raised.value)


@pytest.mark.parametrize(
    ("first", "second"),
    [("github.com/acme/api", "github.com/acme/api"), ("github.com/acme", "github.com/acme/api")],
)
def test_roots_read_one_inside_another_are_refused(tmp_path, first, second):
    lay(tmp_path / "a", API)
    lay(tmp_path / "b", API)
    for pair in ((first, second), (second, first)):
        with pytest.raises(ValueError, match="one would be inside the other"):
            walk_roots([Root(str(tmp_path / "a"), pair[0]), Root(str(tmp_path / "b"), pair[1])])


def test_picking_reads_only_the_repositories_picked_and_the_graph_keeps_them(tmp_path, capsys):
    fetched(tmp_path)
    picked = graph(
        capsys,
        workspace(
            tmp_path,
            '[[roots]]\npath = "work"\nas = ""\n'
            'repositories = ["github.com/acme/web", "github.com/acme/api"]\n',
        ),
    )
    assert picked["repositories"] == ["github.com/acme/api", "github.com/acme/web"]
    assert picked["files"]["read"] == 2  # the deployment's manifest was not read
    assert picked["stated"]["roots"] == [
        {"as": "", "repositories": ["github.com/acme/api", "github.com/acme/web"]}
    ]


def test_picking_keeps_a_repository_inside_one_picked_and_drops_what_is_beside_it(tmp_path):
    work = lay(tmp_path / "work", {"top.py": "x = 1\n", **{f"a/{k}": v for k, v in API.items()}})
    lay(work, WEB, "a/inner")
    lay(work, {"loose/link": ""})
    os.symlink(work / "top.py", work / "a" / "link.py")
    os.symlink(work / "top.py", work / "loose" / "other.py")
    files, notes, repositories, _ = walk_roots([Root(str(work), "", (), ("a",))])
    assert files == ["a/app.py", "a/inner/web.py"]
    assert repositories == frozenset({"a", "a/inner"})
    assert [note.file for note in notes] == ["a/link.py"]


def test_a_repository_a_root_does_not_hold_is_refused_so_a_typo_never_narrows_what_is_read(
    tmp_path, capsys
):
    fetched(tmp_path)
    path = workspace(
        tmp_path, '[[roots]]\npath = "work"\nas = ""\nrepositories = ["github.com/acme/wbe"]\n'
    )
    code, _, err = run(capsys, "scan", path)
    assert code == 1
    assert "holds no repository 'github.com/acme/wbe'; it holds: github.com/acme/api" in err


def test_a_named_root_is_a_repository_of_its_name_and_its_paths_and_notes_are_under_it(tmp_path):
    api = lay(tmp_path / "api", {"app.py": "x = 1\n", "lib/.git": "gitdir: x\n", "lib/l.py": ""})
    (api / "bad.py").write_bytes(b"\xff\xfe")
    os.symlink(api / "app.py", api / "link.py")
    files, notes, repositories, where = walk_roots([Root(str(api), "acme/api")])
    assert files == ["acme/api/app.py", "acme/api/bad.py", "acme/api/lib/l.py"]
    assert repositories == frozenset({"acme/api", "acme/api/lib"})  # named, with no .git at its top
    assert [(note.file, note.kind) for note in notes] == [
        ("acme/api/link.py", "symlink-not-followed")
    ]
    assert where["acme/api/lib/l.py"] == (str(api), "lib/l.py")
    unread = read_text(*where["acme/api/bad.py"][:1], "acme/api/bad.py", "bad.py")
    assert (unread.file, unread.kind) == ("acme/api/bad.py", "not-utf8")  # type: ignore[union-attr]


def test_exclude_is_of_the_tree_and_a_roots_own_exclude_of_its_top(tmp_path):
    api = lay(tmp_path / "api", {"app.py": "", "gen/a.py": "", "doc/b.py": ""})
    found = walk(str(api), ["acme/api/gen/**"], "acme/api", ["doc"])[0]
    assert found == ["acme/api/app.py"]
    # A pattern of the root's own top does not reach into the tree, and the other way.
    assert walk(str(api), ["doc"], "acme/api", ["acme/api/gen/**"])[0] == [
        "acme/api/app.py",
        "acme/api/doc/b.py",
        "acme/api/gen/a.py",
    ]


def test_the_graph_keeps_the_roots_by_name_whatever_order_they_are_given_in(tmp_path):
    work = fetched(tmp_path, api=False)
    lay(tmp_path / "api", API)
    roots = [Root(str(tmp_path / "api"), "github.com/acme/api"), Root(str(work))]
    assert scan(roots) == scan(roots[::-1])
    assert [item["as"] for item in scan(roots)["stated"]["roots"]] == ["", "github.com/acme/api"]


def test_scan_takes_roots_directly_and_a_single_root_keeps_its_graph(tmp_path):
    work = fetched(tmp_path)
    one = scan(str(work))
    assert "roots" not in one["stated"]
    several = scan([Root(str(work))])
    assert several["stated"].pop("roots") == [{"as": "", "repositories": []}]
    assert several == one


@pytest.mark.parametrize(
    ("root", "said"),
    [
        ('[[roots]]\npath = "work"\n', "each root names its directory, as path"),
        ('[[roots]]\nas = ""\n', "each root names its directory, as path"),
        ('[[roots]]\npath = "work"\nas = "../x"\n', "'../x' is not a name in the tree"),
        ('[[roots]]\npath = "work"\nas = "a//b"\n', "'a//b' is not a name in the tree"),
        ('[[roots]]\npath = "work"\nas = "a/"\n', "'a/' is not a name in the tree"),
        ('[[roots]]\npath = "work"\nas = "./a"\n', "'./a' is not a name in the tree"),
        ('[[roots]]\npath = "work"\nas = " a"\n', "' a' is not a name in the tree"),
        ('[[roots]]\npath = "work"\nas = "a\\\\b"\n', "is not a name in the tree"),
        ('[[roots]]\npath = "work"\nas = 3\n', "the workspace's root's as is text"),
        (
            '[[roots]]\npath = "work"\nas = ""\nrepositories = [".."]\n',
            "'..' is not a name in the tree",
        ),
        ('[[roots]]\npath = "work"\nas = ""\nname = "x"\n', "name is not a key of a root"),
        ('[[roots]]\npath = "nowhere"\nas = ""\n', "nowhere is not a directory"),
        ('[[roots]]\npath = ""\nas = ""\n', "the workspace's root's path is text"),
        ("roots = []\n", "the workspace's roots are 1 to 64 [[roots]] tables"),
        ('roots = "work"\n', "the workspace's roots are 1 to 64 [[roots]] tables"),
        ('roots = ["work"]\n', "each of the workspace's roots is a [[roots]] table"),
        (
            'root = "work"\n[[roots]]\npath = "work"\nas = ""\n',
            "as root, or several, as [[roots]]; one of the two",
        ),
    ],
)
def test_what_a_root_cannot_say_is_refused_with_why(tmp_path, capsys, root, said):
    fetched(tmp_path)
    code, out, err = run(capsys, "scan", workspace(tmp_path, root))
    assert (code, out) == (1, "") and said in err


def test_sixty_five_roots_are_refused(tmp_path, capsys):
    fetched(tmp_path)
    many = "".join(f'[[roots]]\npath = "work"\nas = "r{n}"\n' for n in range(65))
    code, _, err = run(capsys, "scan", workspace(tmp_path, many))
    assert code == 1 and "1 to 64" in err
    sixty_four = "".join(
        f'[[roots]]\npath = "work/github.com/acme/web"\nas = "r{n}"\n' for n in range(64)
    )
    assert run(capsys, "scan", workspace(tmp_path, sixty_four))[0] == 0


def test_suggest_reads_several_roots_and_names_repositories_as_the_graph_does(tmp_path, capsys):
    # An image the local checkout builds, run by a deployment in the fetched work folder.
    lay(
        tmp_path / "work",
        {
            ".git/HEAD": "",
            "k8s/pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: api}\nspec:\n  containers:\n    - {name: api, image: ghcr.io/acme/api:1}\n",
        },
        "github.com/acme/deploy",
    )
    lay(tmp_path / "api", {".git/HEAD": "", "build.sh": "docker build -t ghcr.io/acme/api:dev .\n"})
    path = workspace(
        tmp_path,
        '[[roots]]\npath = "work"\nas = ""\n\n[[roots]]\npath = "api"\nas = "github.com/acme/api"\n',
    )
    code, out, err = run(capsys, "suggest", path, "--json", "-")
    assert code == 0, err
    assert [item["statement"] for item in json.loads(out)["deploys"]] == [
        "github.com/acme/deploy/k8s=github.com/acme/api"
    ]
    missing = workspace(tmp_path / "other", '[[roots]]\npath = "nowhere"\nas = ""\n')
    code, _, err = run(capsys, "suggest", missing)
    assert code == 1 and "nowhere is not a directory" in err


def test_the_audit_reads_several_roots(tmp_path, capsys):
    fetched(tmp_path, api=False)
    lay(tmp_path / "api", API)
    path = workspace(
        tmp_path,
        DEPLOYS
        + '[[roots]]\npath = "work"\nas = ""\n\n[[roots]]\npath = "api"\nas = "github.com/acme/api"\n',
    )
    code, out, _ = run(capsys, "audit", path)
    assert code == 0 and "3 repositories" in out and "github.com/acme/deploy/k8s/pod.yaml" in out
