"""The walk and the whole pass: fixed output, bounded reading, nothing followed out of the tree."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

from conftest import node_ids, write_tree

import keylineage
from keylineage.scan import scan, to_json
from keylineage.walk import MAX_FILE_BYTES, compile_glob, unit_of, unit_roots, walk

FILES = {
    "chart/Chart.yaml": "name: api\n",
    "chart/values.yaml": "key: <path:secret/data/ml/pinecone#api_key>\n",
    "infra/app.bicep": "var a = '@Microsoft.KeyVault(VaultName=example-kv;SecretName=pinecone)'\n",
    "jobs/job.json": '{"env": "{{secrets/ml-scope/pinecone}}"}\n',
    "template.yaml": "A: '{{resolve:secretsmanager:prod/db:SecretString:password}}'\n",
}


def test_the_same_tree_gives_the_same_bytes_whatever_order_it_was_written_in(tmp_path: Path):
    first = write_tree(tmp_path / "one", FILES)
    second = write_tree(tmp_path / "two", dict(reversed(list(FILES.items()))))

    assert to_json(scan(first)) == to_json(scan(first))
    assert to_json(scan(first)) == to_json(scan(second))


def test_the_bytes_do_not_depend_on_the_hash_seed(tmp_path: Path):
    # String hashing differs per process, so anything that reached the output in set order
    # would differ between these runs. Many findings on one edge make that near certain.
    repeated = "".join(f"k{i}: '{{{{secrets/ml-scope/shared}}}}'\n" for i in range(40))
    computed = "".join(f"k{i}: '{{{{secrets/${{s{i}}}/x}}}}'\n" for i in range(40))
    root = write_tree(tmp_path, {**FILES, "repeated.yaml": repeated, "computed.yaml": computed})
    source = str(Path(keylineage.__file__).resolve().parent.parent)

    outputs = set()
    for seed in ("0", "1", "2", "3"):
        run = subprocess.run(
            [sys.executable, "-m", "keylineage", "scan", root, "--json", "-"],
            env={**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": source},
            capture_output=True,
            text=True,
            check=True,
        )
        outputs.add(run.stdout)

    assert outputs == {to_json(scan(root))}
    assert len(scan(root)["unresolved"]) == 40


def test_the_output_names_no_path_outside_the_tree(tmp_path: Path):
    root = write_tree(tmp_path / "repo", FILES)

    assert str(tmp_path) not in to_json(scan(root))


def test_a_symbolic_link_is_noted_and_never_followed(tmp_path: Path):
    outside = tmp_path / "outside"
    write_tree(outside, {"secret.yaml": "a: '{{secrets/outside/key}}'\n"})
    root = write_tree(tmp_path / "repo", {"ok.yaml": "a: '{{secrets/inside/key}}'\n"})
    os.symlink(outside / "secret.yaml", Path(root) / "link.yaml")
    os.symlink(outside, Path(root) / "linked-dir")

    document = scan(root)

    assert node_ids(document, "databricks") == ["databricks:inside/key"]
    assert [(n["file"], n["kind"]) for n in document["notes"]] == [
        ("link.yaml", "symlink-not-followed"),
        ("linked-dir", "symlink-not-followed"),
    ]


def test_an_oversized_or_undecodable_file_is_noted_and_not_read(tmp_path: Path):
    root = write_tree(tmp_path, {"ok.yaml": "a: '{{secrets/s/k}}'\n"})
    (tmp_path / "big.yaml").write_text(
        "a: '{{secrets/big/k}}'\n" + "#" * MAX_FILE_BYTES, encoding="utf-8"
    )
    (tmp_path / "latin.yaml").write_bytes(b"a: '{{secrets/latin/k}}' # caf\xe9\n")

    document = scan(root)

    assert node_ids(document, "databricks") == ["databricks:s/k"]
    assert document["files"] == {"read": 1}
    assert [(n["file"], n["kind"]) for n in document["notes"]] == [
        ("big.yaml", "too-large"),
        ("latin.yaml", "not-utf8"),
    ]


def test_a_byte_order_mark_does_not_hide_the_first_line(tmp_path: Path):
    (tmp_path / "bom.yaml").write_bytes(b"\xef\xbb\xbfa: '{{secrets/s/k}}'\n")

    document = scan(str(tmp_path))

    assert node_ids(document, "databricks") == ["databricks:s/k"]
    assert document["edges"][0]["evidence"][0]["line"] == 1


def test_only_routed_files_outside_tool_directories_are_read(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "README.md": "{{secrets/docs/k}}\n",
            ".git/config.yaml": "a: '{{secrets/git/k}}'\n",
            "node_modules/x/values.yaml": "a: '{{secrets/vendored/k}}'\n",
            "src/app.py": 'ENV = "{{secrets/code/k}}"\n',
        },
    )

    assert node_ids(scan(root), "databricks") == ["databricks:code/k"]


def test_worktrees_kept_inside_a_repository_are_not_read(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "app.py": "import os\nos.environ['HERE']\n",
            # A worktree has a `.git` file, which would make it a repository of its own.
            ".worktrees/feature/.git": "gitdir: ../../.git/worktrees/feature\n",
            ".worktrees/feature/app.py": "import os\nos.environ['THERE']\n",
            "services/.worktrees/other/app.py": "import os\nos.environ['DEEPER']\n",
        },
    )

    document = scan(root)

    assert node_ids(document, "env") == ["env:.:HERE"]
    assert document["repositories"] == [] and document["files"] == {"read": 1}
    # One of them named as the tree to scan is read as any other.
    assert node_ids(scan(f"{root}/.worktrees/feature"), "env") == ["env:.:THERE"]


def test_claude_code_s_worktrees_are_not_read_and_nothing_else_by_either_name_is_left_out(
    tmp_path: Path,
):
    read = "import os\nos.environ['{}']\n"
    root = write_tree(
        tmp_path,
        {
            ".claude/worktrees/feature/.git": "gitdir: ../../../.git/worktrees/feature\n",
            ".claude/worktrees/feature/app.py": read.format("COPY"),
            "services/.claude/worktrees/other/app.py": read.format("DEEPER_COPY"),
            ".claude/hooks/check.py": read.format("HOOK"),
            "worktrees/app.py": read.format("PLAIN"),
            "my.claude/worktrees/app.py": read.format("ALIKE"),
            "docs/.claude/worktrees-notes/app.py": read.format("NOTES"),
        },
    )

    document = scan(root)

    assert node_ids(document, "env") == [
        "env:.:ALIKE",
        "env:.:HOOK",
        "env:.:NOTES",
        "env:.:PLAIN",
    ]
    assert document["repositories"] == []
    # One of them named as the tree to scan is read as any other.
    assert node_ids(scan(f"{root}/.claude/worktrees/feature"), "env") == ["env:.:COPY"]


def test_an_excluded_path_is_never_read_and_defines_no_unit(tmp_path: Path):
    pod = """
    apiVersion: v1
    kind: Pod
    metadata:
      name: p
    spec:
      imagePullSecrets:
        - name: registry
    """
    root = write_tree(
        tmp_path,
        {
            "vendor/chart/values.yaml": "a: '{{secrets/vendored/k}}'\n",
            "app/Chart.yaml": "name: app\n",
            "app/templates/pod.yaml": pod,
        },
    )

    whole = scan(root)
    assert node_ids(whole, "databricks") == ["databricks:vendored/k"]
    assert node_ids(whole, "k8s-secret") == ["k8s-secret:app:_/registry"]

    pruned = scan(root, exclude=["vendor/**", "**/Chart.yaml"])
    assert node_ids(pruned, "databricks") == []
    # Without its excluded Chart.yaml the unit is the manifest's own directory.
    assert node_ids(pruned, "k8s-secret") == ["k8s-secret:app/templates:_/registry"]


def test_globs_match_whole_paths():
    assert compile_glob("vendor/**").fullmatch("vendor/a/b.yaml")
    assert compile_glob("**/Chart.yaml").fullmatch("Chart.yaml")
    assert compile_glob("**/Chart.yaml").fullmatch("a/b/Chart.yaml")
    assert compile_glob("*.yaml").fullmatch("a.yaml")
    assert not compile_glob("*.yaml").fullmatch("a/b.yaml")
    assert not compile_glob("a?.yaml").fullmatch("a/.yaml")
    assert compile_glob("a.b").fullmatch("a.b") and not compile_glob("a.b").fullmatch("axb")
    assert compile_glob("a?.yaml").fullmatch("ab.yaml")
    assert compile_glob("a/**/b").fullmatch("a/b") and compile_glob("a/**/b").fullmatch("a/x/y/b")
    assert not compile_glob("a/**/b").fullmatch("a//b") and not compile_glob("a/**/b").fullmatch(
        "a/x/c"
    )
    assert compile_glob("**.pyc").fullmatch("x/y.pyc") and compile_glob("**").fullmatch("")
    # The whole path, never a part of it: a glob that ends where the path goes on does not match it.
    assert not compile_glob("overlays/dev").fullmatch("overlays/dev2")
    assert not compile_glob("a/*.yaml").fullmatch("a/b.yaml/c")


def test_a_glob_of_many_stars_is_matched_at_once_not_by_backtracking():
    # As a regular expression, this glob took 49 seconds on one name of 60 characters.
    # The time spent, not the clock's: the clock's waiting under load does not count.
    started = time.process_time()
    assert not compile_glob("**a**a**a**a**a**a**a**ab").fullmatch("a" * 60)
    assert not compile_glob("*a*a*a*a*a*a*a*ab").fullmatch("a" * 500)
    assert compile_glob("*a*a*a*a*a*a*a*a").fullmatch("a" * 500)
    assert time.process_time() - started < 2


def test_a_unit_is_the_nearest_chart_or_kustomization_else_the_directory(tmp_path: Path):
    files, _, _ = walk(
        write_tree(
            tmp_path,
            {
                "a/Chart.yaml": "",
                "a/templates/sub/x.yaml": "",
                "b/overlays/prod/kustomization.yaml": "",
                "b/overlays/prod/x.yaml": "",
                "b/base/x.yaml": "",
                "top.yaml": "",
            },
        )
    )
    roots = unit_roots(files)

    assert unit_of("a/templates/sub/x.yaml", roots) == "a"
    assert unit_of("b/overlays/prod/x.yaml", roots) == "b/overlays/prod"
    assert unit_of("b/base/x.yaml", roots) == "b/base"
    assert unit_of("top.yaml", roots) == "."


def test_deeply_nested_yaml_is_a_note_not_a_crash(tmp_path: Path):
    depth = 20_000
    (tmp_path / "deep.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nx: " + "[" * depth + "]" * depth + "\n",
        encoding="utf-8",
    )
    (tmp_path / "ok.yaml").write_text("a: '{{secrets/s/k}}'\n", encoding="utf-8")

    document = scan(str(tmp_path))

    assert [(n["file"], n["kind"]) for n in document["notes"]] == [("deep.yaml", "yaml-too-deep")]
    assert node_ids(document, "databricks") == ["databricks:s/k"]


def test_an_alias_heavy_manifest_costs_no_more_than_its_size(tmp_path: Path):
    # One large mapping aliased thousands of times, as list items and as merge sources.
    big = "".join(f"      k{i}: v\n" for i in range(2_000))
    aliases = "".join("    - *big\n" for _ in range(5_000))
    merges = ", ".join("*big" for _ in range(5_000))
    (tmp_path / "bomb.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n"
        f"anchors:\n  - &big\n{big}"
        f"spec:\n  containers:\n{aliases}  imagePullSecrets:\n    - <<: [{merges}]\n      name: registry\n",
        encoding="utf-8",
    )

    # The time spent, not the clock's: the clock's waiting under load does not count.
    started = time.process_time()
    document = scan(str(tmp_path))
    elapsed = time.process_time() - started

    assert node_ids(document, "k8s-secret") == ["k8s-secret:.:_/registry"]
    assert elapsed < 20, f"took {elapsed:.1f}s"
