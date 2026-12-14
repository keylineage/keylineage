"""The pull request check: the base and the head of a change scanned and compared, and the comment for it; and the CI files that run it."""

from __future__ import annotations

import ast
import re
import subprocess
from pathlib import Path

import pytest
import yaml
from test_gcp import gcloud, probed  # noqa: F401  (the stand-in gcloud and a probe of it)

from keylineage import __version__, diff, prcheck
from keylineage.cli import main
from keylineage.gcp_probe import load
from keylineage.remote.fetch import run_git

REPO = Path(__file__).resolve().parent.parent
GIT = (
    "-c",
    "user.email=ci@example.com",
    "-c",
    "user.name=ci",
    "-c",
    "commit.gpgsign=false",
    "-c",
    "init.defaultBranch=main",
)
DEPLOY = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {{name: app}}\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          env:\n{env}"
BOUND = "            - name: {name}\n              valueFrom: {{secretKeyRef: {{name: app, key: {key}}}}}\n"


def git(root: Path, *argv: str) -> str:
    code, out, said = run_git([*GIT, "-C", str(root), *argv], {}, None)
    assert code == 0, said
    return out.strip()


def commit(root: Path, files: dict[str, str], message: str) -> str:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", message)
    return git(root, "rev-parse", "HEAD")


@pytest.fixture
def change(tmp_path: Path) -> tuple[Path, str]:
    """A repository with a base commit and a change on it: a new read, a new broken reference, a new unused binding."""
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    base = commit(
        root,
        {
            "app.py": "import os\nos.environ['A']\nos.environ['KEPT']\n",
            "deploy.yaml": DEPLOY.format(env=BOUND.format(name="KEPT", key="kept")),
        },
        "base",
    )
    commit(
        root,
        {
            "app.py": "import os\nos.environ['A']\nos.environ['KEPT']\nos.environ['B']\n",
            "deploy.yaml": DEPLOY.format(
                env=BOUND.format(name="KEPT", key="kept")
                + BOUND.format(name="UNUSED", key="unused")
            ),
            "cloudbuild.yaml": "x: projects/example-project/secrets/never-made/versions/latest\ny: projects/other-proj/secrets/theirs\n",
        },
        "change",
    )
    return root, base


def test_a_change_is_said_by_the_findings_it_makes_each_with_where_it_is_written(
    change,
    gcloud,  # noqa: F811
    tmp_path,
):
    root, base = change
    text, found = prcheck.check(str(root), base, probes=[load(probed(tmp_path))])
    assert found == 3
    assert text.startswith(
        diff.MARKER + "\n**keylineage**: this change adds 3 findings about secrets."
    )
    rows = [line for line in text.splitlines() if line.startswith("| `")]
    assert rows == [
        "| `bound-not-named` | `k8s-secret:.:_/app#unused` as `UNUSED` | `bound as UNUSED; no code read in this repository names it` | `deploy.yaml:13` |",
        "| `no-binding-read` | `env:.:B` | `code reads it; nothing read in this repository binds that name` | `app.py:4` |",
        "| `not-in-store` | `gcp-sm:example-project/never-made` | `referenced; the project was listed and has no such secret` | `cloudbuild.yaml:1` |",
    ]
    # What the change makes of other kinds is counted, not listed: the Secret's key nothing fills, and the other project's secret.
    assert "\n2 other new findings of other kinds: `keylineage diff` lists every one.\n" in text
    # The base's worktree is gone again.
    assert git(root, "worktree", "list").count("\n") == 0


def test_a_base_that_moved_on_since_the_branch_left_it_is_not_the_changes_to_answer_for(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    commit(
        root,
        {
            "app.py": "import os\nos.environ['GONE']\n",
            "docs.md": "one\n",
        },
        "base",
    )
    git(root, "branch", "-m", "main")
    git(root, "switch", "-q", "-c", "topic")
    commit(root, {"docs.md": "two\n"}, "docs only")
    git(root, "switch", "-q", "main")
    commit(root, {"app.py": "import os\n"}, "main drops the read")
    git(root, "switch", "-q", "topic")

    # The branch changed only a docs file: the read main later dropped is not a finding of the branch.
    text, found = prcheck.check(str(root), "main")
    assert found == 0
    assert "GONE" not in text
    assert prcheck.check(str(root), git(root, "merge-base", "main", "HEAD"))[1] == 0


def test_only_the_kinds_asked_are_reported_and_a_change_that_makes_none_says_so(change):
    root, base = change
    text, found = prcheck.check(str(root), base, kinds=("no-binding-read",))
    assert found == 1 and "`env:.:B`" in text and "UNUSED" not in text
    text, found = prcheck.check(str(root), "HEAD")
    assert found == 0
    assert (
        text
        == diff.MARKER
        + "\n**keylineage**: this change adds none of the findings this check reports (no-binding-read, not-in-store, bound-not-named).\n\n<sub>keylineage pr-check: the base and the head of this change, each scanned and compared. Nothing was run.</sub>\n"
    )


@pytest.mark.parametrize(
    ("base", "said"),
    [("--upload-pack=x", "is not a commit"), ("a..b", "is not a commit"), ("", "is not a commit")],
)
def test_a_base_that_is_not_a_plain_revision_is_refused_before_git_is_asked(change, base, said):
    root, _ = change

    def no_git(*_: object) -> tuple[int, str, str]:
        raise AssertionError("git was asked")

    with pytest.raises(prcheck.CheckError, match=said):
        prcheck.check(str(root), base, git=no_git)
    with pytest.raises(prcheck.CheckError, match="is not one of the kinds"):
        prcheck.check(str(root), "HEAD", kinds=("dead",), git=no_git)


def test_a_base_the_clone_does_not_hold_is_fetched_from_origin_and_one_nowhere_is_said(
    change, tmp_path
):
    root, base = change
    shallow = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "-q", "--depth=1", f"file://{root}", str(shallow)],
        check=True,
        capture_output=True,
    )
    code, _, _ = run_git(["-C", str(shallow), "cat-file", "-e", f"{base}^{{commit}}"], {}, None)
    assert code != 0  # the shallow clone does not hold the base
    _, found = prcheck.check(str(shallow), base)
    assert found == 2
    with pytest.raises(prcheck.CheckError, match="could not be checked out"):
        prcheck.check(str(shallow), "0" * 40)


def test_the_worktree_is_removed_even_when_the_scan_fails(change, monkeypatch):
    root, base = change

    def broken(*_: object, **__: object) -> dict:
        raise ValueError("planted")

    monkeypatch.setattr(prcheck, "scan", broken)
    with pytest.raises(ValueError, match="planted"):
        prcheck.check(str(root), base)
    assert git(root, "worktree", "list").count("\n") == 0


def test_the_command_writes_the_comment_and_its_exit_code_says_what_was_found(
    change, tmp_path, capsys
):
    root, base = change
    out = tmp_path / "comment.md"
    assert (
        main(
            [
                "pr-check",
                "--root",
                str(root),
                "--base",
                base,
                "--out",
                str(out),
                "--kind",
                "no-binding-read",
            ]
        )
        == 1
    )
    printed = capsys.readouterr().out
    assert printed == out.read_text() and "`env:.:B`" in printed and "UNUSED" not in printed
    assert main(["pr-check", "--root", str(root), "--base", "HEAD"]) == 0
    assert main(["pr-check", "--root", str(tmp_path / "nowhere"), "--base", "HEAD"]) == 2
    assert main(["pr-check", "--root", str(root), "--base=-x"]) == 2
    assert "is not a commit" in capsys.readouterr().err


# --- The comment --------------------------------------------------------------------------------


def graph(gaps: list[dict], edges: list[dict] = ()) -> dict:
    return {"files": {"read": 1}, "nodes": [], "edges": list(edges), "gaps": gaps, "unresolved": []}


def test_a_name_with_markdown_in_it_stays_in_its_code_span():
    gap = {
        "kind": "no-binding-read",
        "node": "env:.:A`|@team [x](http://e)",
        "detail": "two\nlines",
    }
    text, _found = diff.comment(graph([]), graph([gap]))
    (row,) = [line for line in text.splitlines() if line.startswith("| `no-binding-read`")]
    assert row == "| `no-binding-read` | `env:.:A'/@team [x](http://e)` | `two lines` |  |"


def test_a_long_list_is_cut_and_says_how_many_more():
    gaps = [
        {"kind": "no-binding-read", "node": f"env:.:N{number:03}", "detail": "d"}
        for number in range(diff.MAX_ROWS + 5)
    ]
    text, found = diff.comment(graph([]), graph(gaps))
    assert found == diff.MAX_ROWS + 5
    assert (
        sum(1 for line in text.splitlines() if line.startswith("| `no-binding-read`"))
        == diff.MAX_ROWS
    )
    assert "| | | and 5 more: run `keylineage diff` | |" in text
    gaps = [
        *gaps[:1],
        {"kind": "dead", "node": "x", "detail": "d"},
        {"kind": "dead", "node": "y", "detail": "d"},
    ]
    text, found = diff.comment(graph([]), graph(gaps))
    assert (
        found == 1
        and "this change adds 1 finding about secrets" in text
        and "\n2 other new findings of other kinds" in text
    )


def test_where_a_finding_is_written_puts_the_binding_of_its_name_first_and_says_three_places_at_most():
    def edge(src: str, dst: str, name: str, *places: tuple[str, int]) -> dict:
        return {
            "src": src,
            "dst": dst,
            "kind": "env",
            "name": name,
            "evidence": [{"file": f, "line": n, "reader": "r", "text": ""} for f, n in places],
        }

    document = graph(
        [],
        [
            edge("w", "k8s:s", "OTHER", ("a.yaml", 1)),
            edge("w", "k8s:s", "MINE", ("z.yaml", 9), ("z.yaml", 9)),
            edge("k8s:s", "x", "", ("b.yaml", 0), ("c.yaml", 2), ("d.yaml", 3)),
            {
                "src": "q",
                "dst": "elsewhere",
                "kind": "env",
                "evidence": [{"file": "e.yaml", "line": 1}],
            },
            {
                "src": "q",
                "dst": "k8s:s",
                "kind": "env",
                "evidence": ["not a place", {"file": None}],
            },
        ],
    )
    assert diff.places(document, ("bound-not-named", "k8s:s", "MINE", "")) == [
        "z.yaml:9",
        "a.yaml:1",
        "b.yaml",
    ]
    assert diff.places(document, ("no-consumer-read", "k8s:s", "", ""), limit=10) == [
        "a.yaml:1",
        "b.yaml",
        "c.yaml:2",
        "d.yaml:3",
        "z.yaml:9",
    ]


# --- The CI files -------------------------------------------------------------------------------


def test_the_github_action_is_a_composite_action_and_each_script_is_valid_shell():
    action = yaml.safe_load((REPO / "ci/github/action.yml").read_text())
    assert action["runs"]["using"] == "composite"
    assert set(action["inputs"]) == {
        "kinds",
        "comment",
        "fail",
        "github-token",
        "comment-author",
        "sarif",
    }
    assert set(action["outputs"]) == {"findings", "sarif-file"}
    assert action["inputs"]["kinds"]["default"].split() == list(diff.PR_KINDS)
    scripts = [step["run"] for step in action["runs"]["steps"] if "run" in step]
    assert len(scripts) == 5
    for script in scripts:
        # What the event says is handed in through the environment, never written into the script.
        assert "${{" not in script
        subprocess.run(["bash", "-n"], input=script, text=True, check=True)
    assert "uv sync --frozen --no-dev" in scripts[0]
    assert "--format sarif" in scripts[2]
    assert diff.MARKER in scripts[3]
    # Only the check's own comment is updated: by its author (passed via jq --arg) as well as its first line.
    assert 'jq -r --arg author "$AUTHOR"' in scripts[3]
    assert "select(.user.login == $author" in scripts[3]
    # Every action referenced by ci/github/action.yml and our own workflows is pinned to a 40-char commit SHA.
    sha_ref = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
    for rel in (
        "ci/github/action.yml",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
    ):
        doc = yaml.safe_load((REPO / rel).read_text())
        steps = (
            doc["runs"]["steps"]
            if "runs" in doc
            else [step for job in doc["jobs"].values() for step in job.get("steps", [])]
        )
        uses = [step["uses"] for step in steps if "uses" in step]
        assert uses, rel
        for ref in uses:
            assert sha_ref.fullmatch(ref), f"{rel}: {ref} is not pinned to a full commit SHA"


def test_the_gitlab_template_runs_on_merge_requests_and_each_script_is_valid():
    template = yaml.safe_load((REPO / "ci/gitlab/keylineage.gitlab-ci.yml").read_text())
    job = template["keylineage-pr-check"]
    assert job["rules"] == [{"if": '$CI_PIPELINE_SOURCE == "merge_request_event"'}]
    assert job["variables"]["KEYLINEAGE_KINDS"].split() == list(diff.PR_KINDS)
    script = "\n".join(job["script"])
    subprocess.run(["sh", "-n"], input=script, text=True, check=True)
    python = script.split("<<'PYTHON'\n", 1)[1].split("\nPYTHON", 1)[0]
    ast.parse(python)
    assert diff.MARKER in python
    # keylineage is installed and run without the token, and only the note of the token's own user is updated, over every page.
    assert (
        script.count("env -u KEYLINEAGE_GITLAB_TOKEN ") == 2
        and '["author"]' not in python
        and 'get("author", {}).get("id") == me' in python
        and "page={page}" in python
    )
    # The template installs a published release, pinned: the one this tree is.
    assert job["variables"]["KEYLINEAGE_SOURCE"] == "keylineage==${KEYLINEAGE_REF}"
    assert job["variables"]["KEYLINEAGE_REF"] == __version__


def test_git_is_hardened_and_a_fetched_base_lands_in_a_ref_of_its_own_then_goes(change, tmp_path):
    root, base = change
    asked: list[list[str]] = []

    def git(argv, env, cwd):
        asked.append(list(argv))
        assert (env["GIT_TERMINAL_PROMPT"], env["GIT_ASKPASS"], env["GIT_LFS_SKIP_SMUDGE"]) == (
            "0",
            "",
            "1",
        )
        return run_git(argv, env, cwd)

    shallow = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "-q", "--depth=1", f"file://{root}", str(shallow)],
        check=True,
        capture_output=True,
    )
    run_git(["-C", str(root), "branch", "base-branch", base], {}, None)
    _, found = prcheck.check(str(shallow), "base-branch", git=git)
    assert found == 2  # a branch name, fetched into the clone, is found
    for argv in asked:
        assert {
            "core.hooksPath=/dev/null",
            "core.symlinks=false",
            "core.fsmonitor=false",
            "submodule.recurse=false",
        } <= set(argv)
    assert ["fetch", "--no-tags", "--depth=1", "origin", f"+base-branch:{prcheck.BASE_REF}"] in [
        argv[len(prcheck.HARDENING) + 2 :] for argv in asked
    ]
    code, _, _ = run_git(
        ["-C", str(shallow), "rev-parse", "--verify", "--quiet", prcheck.BASE_REF], {}, None
    )
    assert code != 0  # and the ref is gone again


def test_a_root_below_the_top_is_compared_with_the_same_directory_of_the_base(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    # Elsewhere in the base, B is read already: compared with the whole base, svc's new read of B would hide.
    base = commit(
        root,
        {
            "svc/app.py": "import os\nos.environ['A']\n",
            "other/x.py": "import os\nos.environ['B']\n",
        },
        "base",
    )
    commit(root, {"svc/app.py": "import os\nos.environ['A']\nos.environ['B']\n"}, "change")
    text, found = prcheck.check(str(root / "svc"), base)
    assert found == 1 and "`env:.:B`" in text and "other/x.py" not in text


def test_the_comment_counts_other_broken_kinds_as_broken():
    old = {"gaps": [], "edges": []}
    new = {
        "gaps": [
            {"kind": "version-gone", "node": "vault:x", "detail": "d"},
            {"kind": "no-source-read", "node": "k", "detail": "d"},
        ],
        "edges": [],
    }
    text, found = diff.comment(old, new)
    assert found == 0 and "this change adds none of the findings this check reports" in text
    assert (
        "\nIt adds 1 other broken reference of other kinds: `keylineage diff` lists it.\n" in text
    )
    assert "\n1 other new finding of other kinds: `keylineage diff` lists every one.\n" in text
