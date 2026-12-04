"""`keylineage repos list` and `keylineage repos fetch`, with the vendor tools and git replaced."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from remote_fakes import (
    GITHUB,
    GITHUB_API,
    GITLAB,
    GITLAB_API,
    GITLAB_CONTRIBUTED,
    FakeCli,
    FakeHost,
    commits_url,
    github_host,
    github_repo,
    gitlab_project,
)

from keylineage.cli import INCOMPLETE, main
from keylineage.remote import api as remote_api
from keylineage.remote import fetch as remote_fetch
from keylineage.remote.discover import Discovery, Repository, Skipped
from keylineage.remote.fetch import Fetched
from keylineage.remote.inventory import INVENTORY_FILE, complete, summary, to_document

CONFIG = """
[[source]]
kind = "github"
host = "github.com"

[[source]]
kind = "gitlab"
host = "gitlab.com"
"""

STORE = """
apiVersion: external-secrets.io/v1beta1
kind: ClusterSecretStore
metadata:
  name: shared
spec:
  provider:
    vault:
      path: {mount}
"""

EXTERNAL_SECRET = """
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: app
spec:
  secretStoreRef:
    name: shared
    kind: ClusterSecretStore
  data:
    - secretKey: token
      remoteRef:
        key: ml/app
"""


class FakeGit:
    """Stands in for git: a clone makes the directory, a `.git` in it, and the files given for it."""

    def __init__(
        self, files: dict[str, dict[str, str]] | None = None, broken: tuple[str, ...] = ()
    ) -> None:
        self.files = files or {}
        self.broken = broken
        self.calls: list[tuple[list[str], dict[str, str]]] = []

    def __call__(self, argv, env, cwd):
        self.calls.append((list(argv), dict(env)))
        if "clone" in argv:
            url, target = argv[-2], argv[-1]
            if any(name in url for name in self.broken):
                return 128, "", "fatal: repository not found"
            os.makedirs(os.path.join(target, ".git"))
            for rel, content in self.files.get(url, {}).items():
                path = Path(target) / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
        if "rev-parse" in argv:
            return 0, "c" * 40 + "\n", ""
        return 0, "", ""


def both_hosts() -> FakeHost:
    host = github_host(
        [github_repo("acme/api"), github_repo("acme/web"), github_repo("acme/old", archived=True)],
        {"acme/api": True, "acme/web": False},
    )
    host.add(f"{GITLAB_API}/user", {"id": 7, "username": "j.doe"})
    host.add(GITLAB_CONTRIBUTED, [gitlab_project("acme/platform/deploy"), gitlab_project("solo")])
    return host


@pytest.fixture
def setup(tmp_path: Path, monkeypatch):
    config = tmp_path / "sources.toml"
    config.write_text(CONFIG, encoding="utf-8")
    host = both_hosts()
    tools, fake_git = FakeCli(host), FakeGit()
    monkeypatch.setattr(remote_api, "run_cli", tools)
    monkeypatch.setattr(remote_fetch, "run_git", fake_git)
    return str(config), host, tools, fake_git


def test_list_says_what_would_be_read_and_fetches_nothing(setup, capsys):
    config, _, _, fake_git = setup

    assert main(["repos", "list", config]) == 0
    captured = capsys.readouterr()

    assert captured.out == (
        "github.com (github) as octo: 1 repositories\n"
        "  chosen by: a commit on the default branch that the host attributes to octo\n"
        "  left out: archived 1, not-contributed 1\n"
        "gitlab.com (gitlab) as j.doe: 1 repositories\n"
        "  chosen by: a contribution in the past year, as GitLab counts one\n"
        "\n"
        "  github.com/acme/api  main\n"
        "  gitlab.com/acme/platform/deploy  main\n"
        "\n"
        "Skipped (1)\n"
        "  gitlab.com/solo: name-not-plain\n"
    )
    assert captured.err == "" and fake_git.calls == []


def test_each_host_is_asked_through_its_own_tool_with_get_only(setup):
    config, host, tools, _ = setup
    main(["repos", "list", config])

    assert {argv[0] for argv in tools.calls} == {"gh", "glab"}
    for argv in tools.calls:
        expected_host = "github.com" if argv[0] == "gh" else "gitlab.com"
        assert argv[1:4] == ["api", "--hostname", expected_host]
        assert argv[argv.index("--method") + 1] == "GET" and "--include" in argv
        # Nothing that would send a body or change the method.
        assert not {"-f", "-F", "--field", "--raw-field", "--input", "--form", "-X"} & set(argv)
    assert all(url.startswith((GITHUB_API + "/", GITLAB_API + "/")) for url in host.urls())


def test_list_json_to_stdout_is_the_inventory_and_nothing_else(setup, capsys, tmp_path):
    config, _, _, _ = setup

    assert main(["repos", "list", config, "--json", "-"]) == 0
    printed = capsys.readouterr().out
    document = json.loads(printed)

    assert document["schema"] == "1.0"
    assert [(r["host"], r["path"]) for r in document["repositories"]] == [
        ("github.com", "acme/api"),
        ("gitlab.com", "acme/platform/deploy"),
    ]
    assert "status" not in document["repositories"][0]

    saved = tmp_path / "inventory.json"
    assert main(["repos", "list", config, "--json", str(saved)]) == 0
    assert saved.read_text(encoding="utf-8") == printed
    assert capsys.readouterr().out.startswith("github.com (github) as octo")


def test_a_tool_that_is_not_logged_in_is_that_sources_problem_and_the_other_still_answers(
    setup, capsys, monkeypatch
):
    config, host, _, _ = setup
    logged_in = FakeCli(host)

    def tools(argv):
        if argv[0] == "gh":
            return 4, b"", "To get started with GitHub CLI, please run:  gh auth login\n"
        return logged_in(argv)

    monkeypatch.setattr(remote_api, "run_cli", tools)

    assert main(["repos", "list", config]) == INCOMPLETE
    out = capsys.readouterr().out

    assert (
        "github.com (github): 0 repositories\n"
        "  problem: gh got no reply from github.com (To get started with GitHub CLI, please run:  gh auth login); "
        "if it is not logged in, run: gh auth login --hostname github.com\n"
    ) in out
    assert "gitlab.com (gitlab) as j.doe: 1 repositories\n" in out


def test_a_tool_that_is_not_installed_is_said_plainly(setup, capsys, monkeypatch):
    config, _, _, _ = setup
    monkeypatch.setattr(remote_api, "run_cli", lambda argv: (127, b"", "No such file or directory"))

    assert main(["repos", "list", config]) == INCOMPLETE
    out = capsys.readouterr().out

    assert "  problem: gh is not installed or cannot be run\n" in out
    assert "  problem: glab is not installed or cannot be run\n" in out


def test_a_sources_file_that_cannot_be_used_is_an_error(tmp_path, capsys):
    bad = tmp_path / "sources.toml"
    bad.write_text('[[source]]\nkind = "svn"\n', encoding="utf-8")

    assert main(["repos", "list", str(bad)]) == 1
    assert "kind must be one of github, gitlab" in capsys.readouterr().err
    assert main(["repos", "list", str(tmp_path / "missing.toml")]) == 1
    assert "cannot read" in capsys.readouterr().err


def test_an_incomplete_answer_has_its_own_exit_code(setup, capsys):
    config, host, _, _ = setup
    host.add(commits_url("acme/api"), {}, status=429, headers={"Retry-After": "60"})

    assert main(["repos", "list", config]) == INCOMPLETE == 3
    out = capsys.readouterr().out

    assert (
        "problem: contribution checks stopped: rate limited; the host says to retry after 60 seconds"
        in out
    )
    assert "github.com/acme/api: not-checked: rate limited" in out


def test_fetch_clones_each_repository_and_git_asks_each_hosts_tool_for_credentials(
    setup, capsys, tmp_path
):
    config, _, _, fake_git = setup
    into = tmp_path / "work" / "nested"

    assert main(["repos", "fetch", config, "--into", str(into)]) == 0
    out = capsys.readouterr().out

    assert "  github.com/acme/api  main  cloned cccccccccccc\n" in out
    assert "  gitlab.com/acme/platform/deploy  main  cloned cccccccccccc\n" in out
    clones = {argv[-2]: env for argv, env in fake_git.calls if "clone" in argv}
    assert list(clones) == [
        "https://github.com/acme/api.git",
        "https://gitlab.com/acme/platform/deploy.git",
    ]
    github_env = clones["https://github.com/acme/api.git"]
    assert github_env["GIT_CONFIG_KEY_1"] == "credential.https://github.com.helper"
    assert github_env["GIT_CONFIG_VALUE_1"] == "!gh auth git-credential"
    # GitLab: nothing is added, so git uses what the operator set up for that host.
    assert not any(
        name.startswith("GIT_CONFIG_")
        for name in clones["https://gitlab.com/acme/platform/deploy.git"]
    )

    document = json.loads((into / INVENTORY_FILE).read_text(encoding="utf-8"))
    assert [(r["directory"], r["commit"], r["status"]) for r in document["repositories"]] == [
        ("github.com/acme/api", "c" * 40, "cloned"),
        ("gitlab.com/acme/platform/deploy", "c" * 40, "cloned"),
    ]


def test_a_repository_that_cannot_be_fetched_is_recorded_and_the_rest_still_arrive(
    setup, capsys, tmp_path, monkeypatch
):
    config, _, _, _ = setup
    monkeypatch.setattr(remote_fetch, "run_git", FakeGit(broken=("acme/api",)))
    into = tmp_path / "work"

    assert main(["repos", "fetch", config, "--into", str(into), "--json", "-"]) == INCOMPLETE
    document = json.loads(capsys.readouterr().out)

    assert [(r["path"], r["status"], r["detail"]) for r in document["repositories"]] == [
        ("acme/api", "failed", "fatal: repository not found"),
        ("acme/platform/deploy", "cloned", ""),
    ]
    assert json.loads((into / INVENTORY_FILE).read_text(encoding="utf-8")) == document


def test_what_was_fetched_scans_as_separate_repositories_whose_names_never_join(
    setup, capsys, tmp_path, monkeypatch
):
    config, _, _, _ = setup
    files = {
        "https://github.com/acme/api.git": {
            "deploy/store.yaml": STORE.format(mount="kv-api"),
            "deploy/es.yaml": EXTERNAL_SECRET,
        },
        "https://gitlab.com/acme/platform/deploy.git": {
            "deploy/store.yaml": STORE.format(mount="kv-platform"),
            "deploy/es.yaml": EXTERNAL_SECRET,
        },
    }
    monkeypatch.setattr(remote_fetch, "run_git", FakeGit(files))
    into = tmp_path / "work"
    assert main(["repos", "fetch", config, "--into", str(into)]) == 0
    capsys.readouterr()

    assert main(["scan", str(into), "--json", "-"]) == 0
    graph = json.loads(capsys.readouterr().out)

    assert graph["repositories"] == ["github.com/acme/api", "gitlab.com/acme/platform/deploy"]
    # Two cluster stores share the name `shared`; each ExternalSecret reads its own repository's.
    assert sorted((e["src"], e["dst"]) for e in graph["edges"] if e["kind"] == "synced-from") == [
        ("k8s-secret:github.com/acme/api/deploy:_/app#token", "vault:[kv-api]ml/app"),
        (
            "k8s-secret:gitlab.com/acme/platform/deploy/deploy:_/app#token",
            "vault:[kv-platform]ml/app",
        ),
    ]
    assert graph["unresolved"] == []


# --- The inventory document ------------------------------------------------------------------


def discovery(
    source, repositories=(), skipped=(), problems=(), counts=None, login="octo", basis="b"
) -> Discovery:
    found = Discovery(source, login=login, basis=basis)
    found.repositories, found.skipped, found.problems = (
        list(repositories),
        list(skipped),
        list(problems),
    )
    found.counts.update(counts or {})
    return found


def test_the_document_is_sorted_whatever_order_things_arrive_in():
    a = Repository("github.com", "acme/a", "main", "contributed")
    b = Repository("github.com", "acme/b", "main", "contributed", fork=True)
    g = Repository("gitlab.com", "acme/g", "trunk", "accessible")
    one = to_document(
        [
            discovery(GITLAB, [g], [Skipped("gitlab.com", "z", "empty")]),
            discovery(GITHUB, [b, a], counts={"x": 2, "a": 1}),
        ],
        [Fetched("github.com", "acme/b", "github.com/acme/b", "d" * 40, "updated")],
    )
    two = to_document(
        [
            discovery(GITHUB, [a, b], counts={"a": 1, "x": 2}),
            discovery(GITLAB, [g], [Skipped("gitlab.com", "z", "empty")]),
        ],
        [Fetched("github.com", "acme/b", "github.com/acme/b", "d" * 40, "updated")],
    )

    assert json.dumps(one) == json.dumps(two)
    assert [s["host"] for s in one["sources"]] == ["github.com", "gitlab.com"]
    assert list(one["sources"][0]["left_out"].items()) == [("a", 1), ("x", 2)]
    assert one["repositories"] == [
        {"host": "github.com", "path": "acme/a", "default_branch": "main", "selected_by": "contributed", "fork": False},
        {
            "host": "github.com", "path": "acme/b", "default_branch": "main", "selected_by": "contributed",
            "fork": True, "directory": "github.com/acme/b", "commit": "d" * 40, "status": "updated", "detail": "",
        },
        {"host": "gitlab.com", "path": "acme/g", "default_branch": "trunk", "selected_by": "accessible", "fork": False},
    ]  # fmt: skip
    assert one["skipped"] == [{"host": "gitlab.com", "path": "z", "reason": "empty"}]


@pytest.mark.parametrize(
    ("found", "fetched", "expected"),
    [
        (discovery(GITHUB), [], True),
        (discovery(GITHUB, skipped=[Skipped("github.com", "a/b", "empty")]), [], True),
        (discovery(GITHUB, skipped=[Skipped("github.com", "a/b", "name-not-plain")]), [], True),
        (
            discovery(GITHUB, skipped=[Skipped("github.com", "a/b", "not-checked: HTTP 500")]),
            [],
            False,
        ),
        (discovery(GITHUB, problems=["listing stopped: too many pages"]), [], False),
        (
            discovery(GITHUB, [Repository("github.com", "a/b", "main", "contributed")]),
            [Fetched("github.com", "a/b", "github.com/a/b", "", "failed", "x")],
            False,
        ),
        (
            discovery(GITHUB, [Repository("github.com", "a/b", "main", "contributed")]),
            [Fetched("github.com", "a/b", "github.com/a/b", "c" * 40, "cloned")],
            True,
        ),
    ],
)
def test_complete_means_every_source_answered_and_every_fetch_arrived(found, fetched, expected):
    assert complete(to_document([found], fetched)) is expected


def test_the_summary_shows_only_what_there_is():
    empty = to_document(
        [discovery(GITHUB, login="", basis="", problems=["the login was refused (HTTP 401)"])]
    )

    assert (
        summary(empty)
        == "github.com (github): 0 repositories\n  problem: the login was refused (HTTP 401)\n"
    )

    failed = to_document(
        [discovery(GITHUB, [Repository("github.com", "a/b", "main", "contributed")])],
        [Fetched("github.com", "a/b", "github.com/a/b", "", "failed", "fatal: nope")],
    )
    assert summary(failed).splitlines()[-1] == "  github.com/a/b  main  failed: fatal: nope"
