"""Fetching, against real git and repositories on this machine. Nothing here touches a network."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from remote_fakes import GHES, GITHUB, GITLAB

from keylineage.remote import fetch as fetch_module
from keylineage.remote.discover import Repository
from keylineage.remote.fetch import (
    Fetched,
    directory_of,
    fetch_all,
    fetch_one,
    helper_for,
    run_git,
    setup_hint,
)
from keylineage.scan import scan

HOST = "git.example.com"
REPO = Repository(HOST, "acme/api", "main", "contributed")
HELPER = "!gh auth git-credential"


@pytest.fixture(autouse=True)
def hermetic_git(monkeypatch, tmp_path):
    """The operator's own git configuration must not reach these tests, nor theirs the operator."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
    monkeypatch.setenv("HOME", str(tmp_path))


def git(cwd: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-c", "user.name=keylineage-test", "-c", "user.email=test@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        cwd=cwd, check=True, capture_output=True, text=True,
    )  # fmt: skip
    return done.stdout.strip()


def commit(origin: Path, files: dict[str, str], message: str = "change") -> str:
    for rel, content in files.items():
        path = origin / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    git(origin, "add", "-A")
    git(origin, "commit", "--quiet", "-m", message)
    return git(origin, "rev-parse", "HEAD")


@pytest.fixture
def origin(tmp_path: Path) -> Path:
    path = tmp_path / "origins" / "api"
    path.mkdir(parents=True)
    git(path, "init", "--quiet", "--initial-branch=main")
    commit(path, {"README.md": "first\n"}, "first")
    commit(path, {"job.yaml": "a: '{{secrets/ml-scope/pinecone}}'\n"}, "second")
    return path


class Recorder:
    """Runs real git and keeps what it was asked to run."""

    def __init__(self) -> None:
        self.calls: list[tuple[list[str], dict[str, str]]] = []

    def __call__(self, argv, env, cwd):
        self.calls.append((list(argv), dict(env)))
        return run_git(argv, env, cwd)


def never(argv, env, cwd):
    raise AssertionError(f"git was run: {argv}")


def clone(
    origin: Path, into: Path, run=run_git, repository: Repository = REPO, helper: str = HELPER
) -> Fetched:
    return fetch_one(repository, str(into), helper, run, url=f"file://{origin}", protocols="file")


def test_a_repository_is_cloned_shallow_under_host_and_path(origin, tmp_path):
    into = tmp_path / "work"
    result = clone(origin, into)
    target = into / HOST / "acme" / "api"

    assert result == Fetched(
        HOST, "acme/api", f"{HOST}/acme/api", git(origin, "rev-parse", "HEAD"), "cloned", ""
    )
    assert (target / "job.yaml").read_text() == "a: '{{secrets/ml-scope/pinecone}}'\n"
    # One commit of the two, and git knows it is shallow.
    assert git(target, "rev-list", "--count", "HEAD") == "1"
    assert (target / ".git" / "shallow").exists()


def test_git_is_told_to_ask_the_tool_for_credentials_for_this_host_and_this_run_only(
    origin, tmp_path
):
    recorder = Recorder()
    into = tmp_path / "work"
    clone(origin, into, recorder)

    for argv, env in recorder.calls:
        assert "credential" not in " ".join(argv)
        # The empty value clears any helper already set for the host; then the tool is the only one.
        assert env["GIT_CONFIG_COUNT"] == "2"
        assert (
            env["GIT_CONFIG_KEY_0"]
            == env["GIT_CONFIG_KEY_1"]
            == f"credential.https://{HOST}.helper"
        )
        assert (env["GIT_CONFIG_VALUE_0"], env["GIT_CONFIG_VALUE_1"]) == ("", HELPER)
        assert env["GIT_TERMINAL_PROMPT"] == "0" and env["GIT_LFS_SKIP_SMUDGE"] == "1"
        # Set and empty: git consults no askpass program, so it stops instead of sending a made-up login.
        assert env["GIT_ASKPASS"] == "" and env["GIT_ALLOW_PROTOCOL"] == "file"
    # Nothing about credentials was written into the clone.
    config = (into / HOST / "acme" / "api" / ".git" / "config").read_text()
    assert "credential" not in config and "helper" not in config and "extraheader" not in config


def test_without_a_helper_git_is_left_to_its_own_configuration(origin, tmp_path):
    recorder = Recorder()
    assert clone(origin, tmp_path / "work", recorder, helper="").status == "cloned"

    for _, env in recorder.calls:
        assert not any(name.startswith("GIT_CONFIG_") for name in env)


def test_the_clone_command_is_fixed_and_hardened(origin, tmp_path):
    recorder = Recorder()
    into = tmp_path / "work"
    clone(origin, into, recorder)
    argv = recorder.calls[0][0]

    assert argv == [
        "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false", "-c", "core.fsmonitor=false",
        "clone", "--quiet", "--depth", "1", "--single-branch", "--no-tags", "--no-recurse-submodules",
        "--branch=main", "--", f"file://{origin}", str(into / HOST / "acme" / "api"),
    ]  # fmt: skip
    assert recorder.calls[-1][0] == [
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.symlinks=false",
        "-c",
        "core.fsmonitor=false",
        "-C",
        str(into / HOST / "acme" / "api"),
        "rev-parse",
        "HEAD",
    ]


def test_only_https_is_allowed_unless_a_caller_says_otherwise(origin, tmp_path):
    into = tmp_path / "work"
    result = fetch_one(REPO, str(into), HELPER, run_git, url=f"file://{origin}")

    assert result.status == "failed" and result.commit == ""
    assert "not allowed" in result.detail
    assert not (into / HOST / "acme" / "api").exists()


def test_a_symbolic_link_in_a_repository_arrives_as_a_plain_file(origin, tmp_path):
    outside = tmp_path / "outside.yaml"
    outside.write_text("a: '{{secrets/outside/key}}'\n", encoding="utf-8")
    os.symlink(outside, origin / "link.yaml")
    commit(origin, {}, "link")
    into = tmp_path / "work"
    clone(origin, into)
    link = into / HOST / "acme" / "api" / "link.yaml"

    assert link.is_file() and not link.is_symlink()
    assert link.read_text() == str(outside)
    assert "databricks:outside/key" not in [n["id"] for n in scan(str(into))["nodes"]]


def test_a_second_fetch_updates_the_clone_to_the_newest_commit(origin, tmp_path):
    into = tmp_path / "work"
    first = clone(origin, into)
    newest = commit(origin, {"job.yaml": "a: '{{secrets/ml-scope/langsmith}}'\n"}, "third")
    recorder = Recorder()
    second = clone(origin, into, recorder)
    target = into / HOST / "acme" / "api"

    assert (second.status, second.commit) == ("updated", newest) and first.commit != newest
    assert (target / "job.yaml").read_text() == "a: '{{secrets/ml-scope/langsmith}}'\n"
    assert git(target, "rev-parse", "HEAD") == newest
    assert [argv[argv.index("-C") + 2] for argv, _ in recorder.calls] == [
        "config",
        "fetch",
        "checkout",
        "rev-parse",
    ]
    fetch_argv = recorder.calls[1][0]
    assert fetch_argv[-2:] == ["origin", "+refs/heads/main:refs/remotes/origin/main"]
    assert (
        "--no-recurse-submodules" in fetch_argv
        and fetch_argv[fetch_argv.index("--depth") + 1] == "1"
    )


def test_an_update_with_nothing_new_keeps_the_same_commit(origin, tmp_path):
    into = tmp_path / "work"
    first = clone(origin, into)
    second = clone(origin, into)

    assert (second.status, second.commit) == ("updated", first.commit)


def test_local_changes_in_the_work_folder_do_not_survive_an_update(origin, tmp_path):
    into = tmp_path / "work"
    clone(origin, into)
    target = into / HOST / "acme" / "api"
    (target / "job.yaml").write_text("edited locally\n", encoding="utf-8")
    clone(origin, into)

    assert (target / "job.yaml").read_text() == "a: '{{secrets/ml-scope/pinecone}}'\n"


def test_a_clone_of_something_else_in_the_way_is_left_alone(origin, tmp_path):
    into = tmp_path / "work"
    other = tmp_path / "origins" / "other"
    other.mkdir()
    git(other, "init", "--quiet", "--initial-branch=main")
    theirs = commit(other, {"theirs.txt": "x\n"})
    fetch_one(REPO, str(into), HELPER, run_git, url=f"file://{other}", protocols="file")
    result = clone(origin, into)
    target = into / HOST / "acme" / "api"

    assert result.status == "failed"
    assert result.detail == "the directory holds a clone of something else"
    assert git(target, "rev-parse", "HEAD") == theirs and (target / "theirs.txt").exists()


def test_a_directory_in_the_way_that_is_not_a_clone_is_left_alone(origin, tmp_path):
    into = tmp_path / "work"
    target = into / HOST / "acme" / "api"
    target.mkdir(parents=True)
    (target / "notes.txt").write_text("mine\n", encoding="utf-8")
    result = clone(origin, into)

    assert (result.status, result.detail) == ("failed", "the directory exists and is not a clone")
    assert (target / "notes.txt").read_text() == "mine\n" and not (target / ".git").exists()


@pytest.mark.parametrize(
    "repository",
    [
        Repository(HOST, "../../outside", "main", "contributed"),
        Repository(HOST, "acme/..", "main", "contributed"),
        Repository(HOST, "acme/.git", "main", "contributed"),
        Repository(HOST, "acme", "main", "contributed"),
        Repository(HOST, "/etc/passwd", "main", "contributed"),
        Repository(HOST, "-acme/api", "main", "contributed"),
        Repository(HOST, "acme/api", "--upload-pack=touch x", "contributed"),
        Repository(HOST, "acme/api", "-b", "contributed"),
        Repository(HOST, "acme/api", "a..b", "contributed"),
        Repository(HOST, "acme/api", "", "contributed"),
    ],
)
def test_a_path_or_branch_that_is_not_plain_never_reaches_git_or_the_disk(repository, tmp_path):
    into = tmp_path / "work"
    result = fetch_one(repository, str(into), HELPER, never)

    assert (result.status, result.detail) == (
        "failed",
        "the repository path or branch is not plain",
    )
    assert not into.exists()


def test_a_branch_the_origin_does_not_have_is_a_failure_with_gits_words(origin, tmp_path):
    into = tmp_path / "work"
    result = clone(origin, into, repository=Repository(HOST, "acme/api", "release", "contributed"))

    assert result.status == "failed" and "release" in result.detail
    assert not (into / HOST / "acme" / "api").exists()


def test_an_origin_that_went_away_fails_the_update(origin, tmp_path):
    into = tmp_path / "work"
    clone(origin, into)
    gone = origin.rename(origin.parent / "moved")
    result = clone(origin, into)

    assert result.status == "failed" and result.detail and gone.exists()


def test_a_work_folder_that_cannot_hold_the_clone_is_one_failure_not_an_exception(tmp_path):
    into = tmp_path / "work"
    into.mkdir()
    (into / HOST).write_text("a file where the host's directory would go\n", encoding="utf-8")
    result = fetch_one(REPO, str(into), HELPER, never)

    assert result.status == "failed" and result.detail.startswith("cannot make the directory: ")
    assert (into / HOST).is_file()


def test_gits_words_are_kept_short_and_free_of_control_characters(tmp_path):
    def noisy(argv, env, cwd):
        return 128, "", "  fatal: \x1b[31mcould not read\x07 Username\n" + "x" * 500

    result = fetch_one(
        REPO, str(tmp_path / "work"), HELPER, noisy, url="https://git.example.com/acme/api.git"
    )

    assert result.status == "failed"
    assert result.detail.startswith("fatal:  [31mcould not read  Username x")
    assert "\x1b" not in result.detail and "\n" not in result.detail and len(result.detail) == 200


@pytest.mark.parametrize(
    ("answers", "detail"),
    [
        ({"clone": (1, "", "")}, "git exited with 1"),
        ({"rev-parse": (0, "not-a-commit\n", "")}, "git did not name the commit it checked out"),
        ({"rev-parse": (0, "", "")}, "git did not name the commit it checked out"),
        ({"rev-parse": (0, "A" * 40, "")}, "git did not name the commit it checked out"),
        ({"rev-parse": (128, "", "fatal: not a git repository")}, "fatal: not a git repository"),
    ],
)
def test_a_git_that_misbehaves_is_a_failure_never_a_made_up_commit(answers, detail, tmp_path):
    def scripted(argv, env, cwd):
        for word, answer in answers.items():
            if word in argv:
                return answer
        return 0, "", ""

    result = fetch_one(REPO, str(tmp_path / "work"), HELPER, scripted)

    assert (result.status, result.commit, result.detail) == ("failed", "", detail)


def test_a_sha256_commit_is_accepted(tmp_path):
    result = fetch_one(
        REPO, str(tmp_path / "work"), HELPER, lambda argv, env, cwd: (0, "ab" * 32 + "\n", "")
    )

    assert (result.status, result.commit) == ("cloned", "ab" * 32)


def test_git_that_is_missing_or_hangs_is_reported_as_such(monkeypatch):
    monkeypatch.setenv("PATH", "/nonexistent-keylineage-test")
    code, out, error = run_git(["--version"], {})
    assert (code, out) == (127, "") and error.startswith("git could not be run")

    def hang(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="git", timeout=1)

    monkeypatch.setattr(fetch_module.subprocess, "run", hang)
    assert run_git(["--version"], {}) == (124, "", "git did not finish in 600 seconds")


def test_run_git_passes_the_extra_environment_and_the_directory(tmp_path):
    code, out, _ = run_git(
        ["rev-parse", "--show-toplevel"], {"GIT_DIR": "/nonexistent-keylineage-test"}, str(tmp_path)
    )
    assert code != 0

    git(tmp_path, "init", "--quiet")
    code, out, _ = run_git(["rev-parse", "--is-inside-work-tree"], {}, str(tmp_path))
    assert (code, out.strip()) == (0, "true")


def test_git_takes_no_setting_of_its_own_from_the_shell(tmp_path, monkeypatch):
    # GIT_DIR, GIT_WORK_TREE or GIT_CONFIG_PARAMETERS in the shell would point git elsewhere (the review of 2026-11-29).
    git(tmp_path, "init", "--quiet")
    monkeypatch.setenv("GIT_DIR", "/nonexistent-keylineage-test")
    monkeypatch.setenv("GIT_WORK_TREE", "/elsewhere")
    monkeypatch.setenv("GIT_CONFIG_PARAMETERS", "'core.hooksPath'='/tmp/planted'")
    code, out, _ = run_git(["rev-parse", "--is-inside-work-tree"], {}, str(tmp_path))
    assert (code, out.strip()) == (0, "true")
    code, out, _ = run_git(["config", "--get", "core.hooksPath"], {}, str(tmp_path))
    assert code != 0 and out == ""
    # What the fetch itself gives is still set.
    assert (
        run_git(
            ["rev-parse", "--show-toplevel"],
            {"GIT_DIR": "/nonexistent-keylineage-test"},
            str(tmp_path),
        )[0]
        != 0
    )


def test_all_are_fetched_in_order_each_with_its_own_hosts_helper_and_one_failure_stops_nothing(
    tmp_path,
):
    seen: list[tuple[str, str]] = []

    def scripted(argv, env, cwd):
        if "clone" in argv:
            seen.append((argv[-2], env.get("GIT_CONFIG_VALUE_1", "")))
            if "broken" in argv[-2]:
                return 128, "", "fatal: repository not found"
        return 0, "c" * 40, ""

    repositories = [
        Repository("b.example.com", "acme/two", "main", "contributed"),
        Repository("a.example.com", "acme/broken", "main", "contributed"),
        Repository("a.example.com", "acme/one", "main", "contributed"),
        Repository("c.example.com", "acme/three", "main", "contributed"),
    ]
    results = fetch_all(
        repositories,
        str(tmp_path),
        {"a.example.com": "!tool-a", "b.example.com": "!tool-b"},
        scripted,
    )

    assert [(r.host, r.path, r.status) for r in results] == [
        ("a.example.com", "acme/broken", "failed"),
        ("a.example.com", "acme/one", "cloned"),
        ("b.example.com", "acme/two", "cloned"),
        ("c.example.com", "acme/three", "cloned"),
    ]
    assert seen == [
        ("https://a.example.com/acme/broken.git", "!tool-a"),
        ("https://a.example.com/acme/one.git", "!tool-a"),
        ("https://b.example.com/acme/two.git", "!tool-b"),
        ("https://c.example.com/acme/three.git", ""),
    ]


def test_each_kind_of_host_has_its_helper_and_its_advice():
    assert helper_for(GITHUB) == helper_for(GHES) == "!gh auth git-credential"
    # GitLab's tool documents no helper command of its own to name here; git keeps the operator's setup.
    assert helper_for(GITLAB) == ""
    assert setup_hint(GHES) == "gh auth login --hostname git.corp.example.com"
    assert (
        setup_hint(GITLAB) == "glab auth login --hostname gitlab.com --setup-git-credential-helper"
    )


def test_a_port_in_the_host_becomes_part_of_a_plain_directory_name():
    assert (
        directory_of(Repository("git.example.com:8443", "g/sub/p", "main", "accessible"))
        == "git.example.com_8443/g/sub/p"
    )


def test_the_work_folder_scans_as_one_repository_per_clone(origin, tmp_path):
    into = tmp_path / "work"
    clone(origin, into)
    clone(origin, into, repository=Repository(HOST, "acme/web", "main", "contributed"))
    document = scan(str(into))

    assert document["repositories"] == [f"{HOST}/acme/api", f"{HOST}/acme/web"]
    assert [e["src"] for e in document["edges"]] == [
        f"file:{HOST}/acme/api/job.yaml",
        f"file:{HOST}/acme/web/job.yaml",
    ]


def test_a_clone_already_there_is_asked_what_it_is_with_the_same_hardening(origin, tmp_path):
    into = tmp_path / "work"
    clone(origin, into)
    recorder = Recorder()
    clone(origin, into, recorder)
    hardening = [
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.symlinks=false",
        "-c",
        "core.fsmonitor=false",
    ]
    assert recorder.calls[0][0] == [
        *hardening,
        "-C",
        str(into / HOST / "acme" / "api"),
        "config",
        "--local",
        "--get",
        "remote.origin.url",
    ]
