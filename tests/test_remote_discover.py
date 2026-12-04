"""Discovery: which repositories each host says to read, from replies that are never trusted."""

from __future__ import annotations

import dataclasses
import re

import pytest
from remote_fakes import (
    GHES,
    GITHUB,
    GITHUB_API,
    GITHUB_LIST,
    GITLAB,
    GITLAB_API,
    GITLAB_CONTRIBUTED,
    GITLAB_MEMBER,
    FakeHost,
    commits_url,
    github_host,
    github_repo,
    gitlab_project,
)

from keylineage.remote import discover as discover_module
from keylineage.remote.discover import Repository, Skipped, discover, plain_branch, plain_path
from keylineage.remote.inventory import to_document
from keylineage.scan import to_json


def paths(found) -> list[str]:
    return [r.path for r in found.repositories]


def skipped(found) -> list[tuple[str, str]]:
    return [(s.path, s.reason) for s in found.skipped]


# --- Names ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    ["acme/api", "acme/.github", "a_b/c.d-e", "0/1", "acme/" + "x" * 100, "Acme/API.js", "_a/_b"],
)
def test_plain_two_part_paths_are_accepted(path):
    assert plain_path(path, 2, 2)


@pytest.mark.parametrize(
    "path",
    [
        "acme", "acme/api/extra", "", "/", "acme/", "/api", "acme//api", "../api", "acme/..", "./api",
        "acme/.", "acme/.git", "acme/.GIT", ".git/api", "-acme/api", "acme/-rf", "acme/a b", "acme/a\nb",
        "acme/a\x00b", "acme/api?x=1", "acme/api#x", "acme/%2e%2e", "acme\\api", "acme/café",
        "acme/" + "x" * 101, "acme/a:b", "acme/a@b", "~acme/api", "acme/$(id)", "acme/`id`",
        None, 7, ["acme/api"], {"full_name": "acme/api"}, b"acme/api", True,
    ],
)  # fmt: skip
def test_anything_else_is_not_a_plain_path(path):
    assert not plain_path(path, 2, 2)


def test_a_gitlab_path_may_be_nested_up_to_the_bound():
    assert plain_path("group/sub/deeper/project", 2, 21)
    assert plain_path("/".join(["g"] * 21), 2, 21)
    assert not plain_path("/".join(["g"] * 22), 2, 21)
    assert not plain_path("group/../project", 2, 21)


@pytest.mark.parametrize(
    "branch",
    ["main", "master", "release/1.2", "feature/a_b-c", "v1.0+build", "user@topic", "_x", "0"],
)
def test_plain_branches_are_accepted(branch):
    assert plain_branch(branch)


@pytest.mark.parametrize(
    "branch",
    [
        "", "-main", "--upload-pack=x", "a..b", "a//b", "main/", "main.", "main.lock", "a b", "a\nb", "a~1",
        "a^", "a:b", "a?b", "a*b", "a[b", "a\\b", "@{-1}", "/main", ".hidden", "x" * 201, "café", None, 1, ["main"],
    ],
)  # fmt: skip
def test_a_branch_that_could_be_an_option_or_an_expression_is_refused(branch):
    assert not plain_branch(branch)


def test_the_clone_address_is_built_from_the_host_and_never_taken_from_a_reply():
    assert Repository("git.corp.example.com", "acme/api", "main", "contributed").clone_url == (
        "https://git.corp.example.com/acme/api.git"
    )


# --- GitHub -----------------------------------------------------------------------------------


def test_github_keeps_the_repositories_the_user_has_a_commit_in():
    host = github_host(
        [github_repo("acme/api"), github_repo("acme/web", fork=True), github_repo("acme/docs")],
        {"acme/api": True, "acme/web": True, "acme/docs": False},
    )
    found = discover(GITHUB, host)

    assert found.repositories == [
        Repository("github.com", "acme/api", "main", "contributed", False),
        Repository("github.com", "acme/web", "main", "contributed", True),
    ]
    assert found.login == "octo"
    assert found.basis == "a commit on the default branch that the host attributes to octo"
    assert dict(found.counts) == {"not-contributed": 1}
    assert found.skipped == [] and found.problems == [] and found.complete
    assert host.urls() == [
        f"{GITHUB_API}/user",
        GITHUB_LIST,
        commits_url("acme/api"),
        commits_url("acme/web"),
        commits_url("acme/docs"),
    ]


def test_every_request_stays_inside_the_api_and_none_goes_to_an_address_from_a_reply():
    host = github_host([github_repo("acme/api")], {"acme/api": True})
    discover(GITHUB, host)

    assert all(url.startswith(f"{GITHUB_API}/") for url in host.urls())
    assert not any("evil.example" in url for url in host.urls())


def test_accessible_lists_everything_and_asks_about_no_commits():
    source = dataclasses.replace(GITHUB, select="accessible")
    host = github_host([github_repo("acme/b"), github_repo("acme/a")])
    found = discover(source, host)

    assert paths(found) == ["acme/a", "acme/b"]
    assert all(r.selected_by == "accessible" for r in found.repositories)
    assert (
        found.basis
        == "every repository the login can see as owner, collaborator or organisation member"
    )
    assert host.urls() == [f"{GITHUB_API}/user", GITHUB_LIST]


def test_archived_disabled_and_out_of_scope_repositories_are_counted_and_left_out():
    source = dataclasses.replace(GITHUB, select="accessible", owners=("Acme", "tools"))
    host = github_host(
        [
            github_repo("acme/live"),
            github_repo("ACME/also-live"),
            github_repo("tools/x"),
            github_repo("acme/old", archived=True),
            github_repo("acme/older", archived=True),
            github_repo("acme/off", disabled=True),
            github_repo("octo/personal"),
            github_repo("acmecorp/lookalike"),
        ]
    )
    found = discover(source, host)

    assert paths(found) == ["ACME/also-live", "acme/live", "tools/x"]
    assert dict(found.counts) == {"archived": 2, "disabled": 1, "outside-owners": 2}
    assert found.complete


def test_a_repository_whose_state_the_host_did_not_state_is_skipped_by_name():
    no_flag = github_repo("acme/no-flag")
    del no_flag["archived"]
    host = github_host(
        [
            no_flag,
            github_repo("acme/null-flag", archived=None),
            github_repo("acme/text-flag", archived="false"),
            github_repo("acme/zero-flag", archived=0),
            github_repo("acme/ok"),
        ]
    )
    found = discover(dataclasses.replace(GITHUB, select="accessible"), host)

    assert paths(found) == ["acme/ok"]
    assert skipped(found) == [
        ("acme/no-flag", "archived-not-stated"),
        ("acme/null-flag", "archived-not-stated"),
        ("acme/text-flag", "archived-not-stated"),
        ("acme/zero-flag", "archived-not-stated"),
    ]


def test_names_and_branches_that_are_not_plain_are_skipped_and_never_asked_about():
    host = github_host(
        [
            github_repo("../../etc"),
            github_repo("acme/.git"),
            github_repo("-acme/x"),
            github_repo("acme/a b\x1b[31m"),
            github_repo(None),
            github_repo(42),
            github_repo("acme/opt", default_branch="--upload-pack=touch /tmp/x"),
            github_repo("acme/dots", default_branch="a..b"),
            github_repo("acme/none", default_branch=None),
            github_repo("acme/ok"),
        ],
        {"acme/ok": True},
    )
    found = discover(GITHUB, host)

    assert paths(found) == ["acme/ok"]
    assert skipped(found) == [
        ("-acme/x", "name-not-plain"),
        ("../../etc", "name-not-plain"),
        ("42", "name-not-plain"),
        ("None", "name-not-plain"),
        ("acme/.git", "name-not-plain"),
        ("acme/a b [31m", "name-not-plain"),
        ("acme/dots", "default-branch-not-plain"),
        ("acme/none", "default-branch-not-plain"),
        ("acme/opt", "default-branch-not-plain"),
    ]
    # Only the plain one was asked about.
    assert [u for u in host.urls() if "/commits" in u] == [commits_url("acme/ok")]


def test_a_repository_listed_twice_is_one_repository():
    host = github_host(
        [github_repo("acme/api"), github_repo("Acme/API"), github_repo("acme/api")],
        {"acme/api": True},
    )
    found = discover(GITHUB, host)

    assert paths(found) == ["acme/api"]
    assert len([u for u in host.urls() if "/commits" in u]) == 1


def test_the_listing_follows_next_links_page_by_page():
    host = FakeHost()
    host.add(f"{GITHUB_API}/user", {"login": "octo"})
    host.add(
        GITHUB_LIST,
        [github_repo("acme/one")],
        headers={"Link": f'<{GITHUB_API}/user/repos?page=2>; rel="next"'},
    )
    host.add(
        f"{GITHUB_API}/user/repos?page=2",
        [github_repo("acme/two")],
        headers={
            "Link": f'<{GITHUB_API}/user/repos?page=1>; rel="prev", <{GITHUB_API}/user/repos?page=3>; rel="next"'
        },
    )
    host.add(f"{GITHUB_API}/user/repos?page=3", [github_repo("acme/three")])
    found = discover(dataclasses.replace(GITHUB, select="accessible"), host)

    assert paths(found) == ["acme/one", "acme/three", "acme/two"]
    assert found.complete


def test_a_next_link_to_another_host_stops_the_listing_and_sends_nothing_there():
    host = FakeHost()
    host.add(f"{GITHUB_API}/user", {"login": "octo"})
    host.add(
        GITHUB_LIST,
        [github_repo("acme/one")],
        headers={"Link": '<https://evil.example/user/repos?page=2>; rel="next"'},
    )
    found = discover(dataclasses.replace(GITHUB, select="accessible"), host)

    assert paths(found) == ["acme/one"]
    assert found.problems == ["listing stopped: refusing a link outside https://api.github.com"]
    assert not found.complete
    assert not any("evil.example" in url for url in host.urls())


@pytest.mark.parametrize(
    ("second_page", "problem"),
    [
        (dict(body={"message": "boom"}, status=500), "listing stopped: HTTP 500 from /user/repos"),
        (dict(body={"message": "no"}, status=403), "listing stopped: HTTP 403 from /user/repos"),
        (
            dict(
                body={},
                status=403,
                headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1700000000"},
            ),
            "listing stopped: rate limited; the limit resets at epoch second 1700000000",
        ),
        (dict(body={"not": "a list"}), "listing stopped: the reply from /user/repos is not a list"),
        (dict(body=b"<html>"), "listing stopped: the reply is not JSON"),
    ],
)
def test_a_page_that_fails_ends_the_listing_and_keeps_what_came_before(second_page, problem):
    host = FakeHost()
    host.add(f"{GITHUB_API}/user", {"login": "octo"})
    host.add(
        GITHUB_LIST,
        [github_repo("acme/one")],
        headers={"Link": f'<{GITHUB_API}/user/repos?page=2>; rel="next"'},
    )
    host.add(f"{GITHUB_API}/user/repos?page=2", **second_page)
    found = discover(dataclasses.replace(GITHUB, select="accessible"), host)

    assert paths(found) == ["acme/one"]
    assert found.problems == [problem]
    assert not found.complete


def test_items_that_are_not_objects_are_counted_and_an_empty_page_ends_the_list():
    host = FakeHost()
    host.add(f"{GITHUB_API}/user", {"login": "octo"})
    host.add(
        GITHUB_LIST,
        [github_repo("acme/one"), "text", 3, None, ["x"]],
        headers={"Link": f'<{GITHUB_API}/user/repos?page=2>; rel="next"'},
    )
    host.add(
        f"{GITHUB_API}/user/repos?page=2",
        [],
        headers={"Link": f'<{GITHUB_API}/user/repos?page=3>; rel="next"'},
    )
    found = discover(dataclasses.replace(GITHUB, select="accessible"), host)

    assert paths(found) == ["acme/one"]
    assert dict(found.counts) == {"malformed": 4}
    assert found.complete
    assert f"{GITHUB_API}/user/repos?page=3" not in host.urls()


def test_the_listing_stops_at_the_configured_bound_and_says_so():
    repos = [github_repo(f"acme/r{i}") for i in range(5)]
    exact = discover(
        dataclasses.replace(GITHUB, select="accessible", max_repositories=5), github_host(repos)
    )
    assert len(exact.repositories) == 5 and exact.complete

    over = discover(
        dataclasses.replace(GITHUB, select="accessible", max_repositories=4), github_host(repos)
    )
    assert len(over.repositories) == 4
    assert over.problems == ["listing stopped at max_repositories (4)"]
    assert not over.complete


def test_a_listing_that_never_ends_is_stopped(monkeypatch):
    monkeypatch.setattr(discover_module, "MAX_PAGES", 3)
    host = FakeHost()
    host.add(f"{GITHUB_API}/user", {"login": "octo"})
    host.add(
        GITHUB_LIST,
        [github_repo("acme/one")],
        headers={"Link": f'<{GITHUB_LIST}&page=2>; rel="next"'},
    )
    host.add(
        f"{GITHUB_LIST}&page=2",
        [github_repo("acme/two")],
        headers={"Link": f'<{GITHUB_LIST}&page=3>; rel="next"'},
    )
    host.add(
        f"{GITHUB_LIST}&page=3",
        [github_repo("acme/three")],
        headers={"Link": f'<{GITHUB_LIST}&page=4>; rel="next"'},
    )
    found = discover(dataclasses.replace(GITHUB, select="accessible"), host)

    assert paths(found) == ["acme/one", "acme/three", "acme/two"]
    assert found.problems == ["listing stopped: too many pages"]
    assert len(host.urls()) == 4

    loop = FakeHost()
    loop.add(f"{GITHUB_API}/user", {"login": "octo"})
    loop.add(
        GITHUB_LIST, [github_repo("acme/one")], headers={"Link": f'<{GITHUB_LIST}>; rel="next"'}
    )
    repeated = discover(dataclasses.replace(GITHUB, select="accessible"), loop)
    assert repeated.problems == ["listing stopped: repeated page link"]
    assert len(loop.urls()) == 2


def test_each_answer_to_a_commit_check_has_its_own_outcome():
    host = github_host(
        [
            github_repo(f"acme/{name}")
            for name in ("yes", "no", "empty", "gone", "broken", "odd", "garbled")
        ],
        {
            "acme/yes": True,
            "acme/no": False,
            "acme/empty": 409,
            "acme/gone": 404,
            "acme/broken": 500,
        },
    )
    host.add(commits_url("acme/odd"), {"sha": "not a list"})
    host.add(commits_url("acme/garbled"), b"<html>")
    found = discover(GITHUB, host)

    assert paths(found) == ["acme/yes"]
    assert dict(found.counts) == {"not-contributed": 1}
    # Each one that could not be checked is named with why, and the run goes on to the next.
    assert skipped(found) == [
        ("acme/broken", "not-checked: HTTP 500"),
        ("acme/empty", "empty"),
        ("acme/garbled", "not-checked: the reply is not JSON"),
        ("acme/gone", "not-checked: HTTP 404"),
        ("acme/odd", "not-checked: the reply is not a list"),
    ]
    assert found.problems == [] and not found.complete


def test_a_check_that_cannot_be_made_is_that_repositorys_record_and_the_rest_are_still_checked():
    names = [f"acme/r{i}" for i in range(6)]
    host = github_host([github_repo(n) for n in names], {n: True for n in names})

    def flaky(url: str):
        if url in (commits_url("acme/r1"), commits_url("acme/r3")):
            raise discover_module.RemoteError("gh gave no answer from github.com in time")
        return host(url)

    found = discover(GITHUB, flaky)

    assert paths(found) == ["acme/r0", "acme/r2", "acme/r4", "acme/r5"]
    assert skipped(found) == [
        ("acme/r1", "not-checked: gh gave no answer from github.com in time"),
        ("acme/r3", "not-checked: gh gave no answer from github.com in time"),
    ]
    assert found.problems == [] and not found.complete


def test_a_run_of_failed_checks_stops_and_names_every_repository_left():
    names = [f"acme/r{i}" for i in range(9)]
    host = github_host([github_repo(n) for n in names], {"acme/r0": True})
    asked: list[str] = []

    def down(url: str):
        asked.append(url)
        if "/commits" in url and url != commits_url("acme/r0"):
            raise discover_module.RemoteError("gh is not installed or cannot be run")
        return host(url)

    found = discover(GITHUB, down)

    assert paths(found) == ["acme/r0"]
    assert skipped(found) == [
        (f"acme/r{i}", "not-checked: gh is not installed or cannot be run") for i in range(1, 6)
    ] + [(f"acme/r{i}", "not-checked: stopped") for i in range(6, 9)]
    assert found.problems == ["contribution checks stopped after 5 failures in a row"]
    # Five in a row, and then no more were tried.
    assert len([u for u in asked if "/commits" in u]) == 6


def test_a_success_between_failures_starts_the_count_again():
    names = [f"acme/r{i}" for i in range(12)]
    host = github_host([github_repo(n) for n in names], {n: True for n in names})

    def every_fifth_works(url: str):
        if "/commits" in url and int(re.search(r"acme/r(\d+)/", url).group(1)) % 5 != 0:
            raise discover_module.RemoteError("no answer")
        return host(url)

    found = discover(GITHUB, every_fifth_works)

    assert paths(found) == ["acme/r0", "acme/r10", "acme/r5"]
    assert found.problems == [] and len(found.skipped) == 9


def test_a_rate_limit_during_the_checks_names_every_repository_left_unchecked():
    host = github_host(
        [
            github_repo("acme/a"),
            github_repo("acme/b"),
            github_repo("acme/c"),
            github_repo("acme/d"),
        ],
        {"acme/a": True},
    )
    host.add(commits_url("acme/b"), {}, status=429, headers={"Retry-After": "120"})
    found = discover(GITHUB, host)

    assert paths(found) == ["acme/a"]
    assert skipped(found) == [
        ("acme/b", "not-checked: rate limited"),
        ("acme/c", "not-checked: rate limited"),
        ("acme/d", "not-checked: rate limited"),
    ]
    assert found.problems == [
        "contribution checks stopped: rate limited; the host says to retry after 120 seconds"
    ]
    assert not found.complete
    # Nothing was asked after the host said to stop.
    assert host.urls()[-1] == commits_url("acme/b")


@pytest.mark.parametrize(
    ("user", "problem"),
    [
        (
            dict(body={"message": "Bad credentials"}, status=401),
            "the login was refused (HTTP 401); run: gh auth login --hostname github.com",
        ),
        (dict(body={"message": "down"}, status=503), "HTTP 503 from /user"),
        (dict(body={}, status=403, headers={"x-ratelimit-remaining": "0"}), "rate limited"),
        (dict(body=["octo"]), "the reply from /user is not an object"),
        (dict(body={"name": "no login"}), "the host did not say who is logged in"),
        (dict(body={"login": 7}), "the host did not say who is logged in"),
        (dict(body={"login": "octo/../x"}), "the host did not say who is logged in"),
        (dict(body={"login": "-rf"}), "the host did not say who is logged in"),
        (dict(body=b"not json"), "the reply is not JSON"),
    ],
)
def test_without_knowing_who_is_logged_in_nothing_is_listed(user, problem):
    host = FakeHost()
    host.add(f"{GITHUB_API}/user", **user)
    host.add(GITHUB_LIST, [github_repo("acme/api")])
    found = discover(GITHUB, host)

    assert found.repositories == [] and found.problems == [problem]
    assert host.urls() == [f"{GITHUB_API}/user"]
    assert not found.complete


def test_a_commit_under_a_listed_email_counts_and_a_login_that_matches_costs_one_request():
    source = dataclasses.replace(GITHUB, author_emails=("jane+work@example.com", "old@example.org"))
    host = github_host(
        [
            github_repo("acme/by-login"),
            github_repo("acme/by-first"),
            github_repo("acme/by-second"),
            github_repo("acme/by-nobody"),
        ],
        {
            "acme/by-login": True,
            "acme/by-first": False,
            "acme/by-second": False,
            "acme/by-nobody": False,
        },
    )
    host.add(commits_url("acme/by-first", "jane%2Bwork%40example.com"), [{"sha": "a" * 40}])
    host.add(commits_url("acme/by-second", "jane%2Bwork%40example.com"), [])
    host.add(commits_url("acme/by-second", "old%40example.org"), [{"sha": "b" * 40}])
    host.add(commits_url("acme/by-nobody", "jane%2Bwork%40example.com"), [])
    host.add(commits_url("acme/by-nobody", "old%40example.org"), [])
    found = discover(source, host)

    assert paths(found) == ["acme/by-first", "acme/by-login", "acme/by-second"]
    assert dict(found.counts) == {"not-contributed": 1} and found.complete
    asked = [url.split("/repos/")[1] for url in host.urls() if "/commits" in url]
    assert asked == [
        "acme/by-login/commits?author=octo&per_page=1",
        "acme/by-first/commits?author=octo&per_page=1",
        "acme/by-first/commits?author=jane%2Bwork%40example.com&per_page=1",
        "acme/by-second/commits?author=octo&per_page=1",
        "acme/by-second/commits?author=jane%2Bwork%40example.com&per_page=1",
        "acme/by-second/commits?author=old%40example.org&per_page=1",
        "acme/by-nobody/commits?author=octo&per_page=1",
        "acme/by-nobody/commits?author=jane%2Bwork%40example.com&per_page=1",
        "acme/by-nobody/commits?author=old%40example.org&per_page=1",
    ]


def test_the_inventory_says_emails_were_used_and_never_which():
    source = dataclasses.replace(GITHUB, author_emails=("jane+work@example.com", "old@example.org"))
    host = github_host([github_repo("acme/api")], {"acme/api": True})
    found = discover(source, host)

    assert found.basis == (
        "a commit on the default branch that the host attributes to octo, or written under one of 2 listed author emails"
    )

    text = to_json(to_document([found]))
    assert "example.com" not in text and "example.org" not in text


def test_a_failure_while_asking_about_an_email_is_that_repositorys_record():
    source = dataclasses.replace(GITHUB, author_emails=("jane@example.com",))
    host = github_host(
        [github_repo("acme/a"), github_repo("acme/b"), github_repo("acme/c")],
        {"acme/a": False, "acme/b": False, "acme/c": False},
    )
    host.add(commits_url("acme/a", "jane%40example.com"), {}, status=500)
    host.add(
        commits_url("acme/b", "jane%40example.com"), {}, status=429, headers={"Retry-After": "9"}
    )
    found = discover(source, host)

    assert paths(found) == []
    assert skipped(found) == [
        ("acme/a", "not-checked: HTTP 500"),
        ("acme/b", "not-checked: rate limited"),
        ("acme/c", "not-checked: rate limited"),
    ]
    assert found.problems == [
        "contribution checks stopped: rate limited; the host says to retry after 9 seconds"
    ]


def test_an_enterprise_server_is_asked_at_its_own_api_path():
    api = "https://git.corp.example.com/api/v3"
    host = FakeHost()
    host.add(f"{api}/user", {"login": "jdoe_acme"})
    host.add(
        f"{api}/user/repos?per_page=100&sort=pushed&direction=desc",
        [github_repo("platform/deploy")],
    )
    host.add(commits_url("platform/deploy", "jdoe_acme", api), [{"sha": "b" * 40}])
    found = discover(GHES, host)

    assert found.repositories == [
        Repository("git.corp.example.com", "platform/deploy", "main", "contributed")
    ]
    assert found.repositories[0].clone_url == "https://git.corp.example.com/platform/deploy.git"
    assert all(url.startswith(f"{api}/") for url in host.urls())


# --- GitLab -----------------------------------------------------------------------------------


def gitlab_host(listing: str, projects: list, user: object = None) -> FakeHost:
    host = FakeHost()
    host.add(f"{GITLAB_API}/user", {"id": 7, "username": "j.doe"} if user is None else user)
    host.add(listing, projects)
    return host


def test_gitlab_contributed_is_the_hosts_own_list_for_the_user():
    host = gitlab_host(
        GITLAB_CONTRIBUTED,
        [
            gitlab_project("acme/platform/deploy"),
            gitlab_project("acme/api", default_branch="trunk"),
            gitlab_project("acme/old", archived=True),
            gitlab_project("acme/blank", empty_repo=True, default_branch=None),
            gitlab_project("acme/nobranch", default_branch=None),
            gitlab_project("solo"),
            gitlab_project("acme/../x"),
        ],
    )
    found = discover(GITLAB, host)

    assert found.repositories == [
        Repository("gitlab.com", "acme/api", "trunk", "contributed"),
        Repository("gitlab.com", "acme/platform/deploy", "main", "contributed"),
    ]
    assert found.login == "j.doe"
    assert found.basis == "a contribution in the past year, as GitLab counts one"
    assert dict(found.counts) == {"archived": 1}
    assert skipped(found) == [
        ("acme/../x", "name-not-plain"),
        ("acme/blank", "empty"),
        ("acme/nobranch", "default-branch-not-plain"),
        ("solo", "name-not-plain"),
    ]
    assert host.urls() == [f"{GITLAB_API}/user", GITLAB_CONTRIBUTED]


def test_gitlab_accessible_asks_for_member_projects_that_are_not_archived():
    source = dataclasses.replace(GITLAB, select="accessible", owners=("acme/platform",))
    host = gitlab_host(
        GITLAB_MEMBER,
        [
            gitlab_project("acme/platform/deploy"),
            gitlab_project("Acme/Platform/infra"),
            gitlab_project("acme/api"),
        ],
    )
    found = discover(source, host)

    assert paths(found) == ["Acme/Platform/infra", "acme/platform/deploy"]
    assert found.basis == "every project the logged-in user is a member of"
    assert dict(found.counts) == {"outside-owners": 1}
    assert host.urls() == [f"{GITLAB_API}/user", GITLAB_MEMBER]


def test_gitlab_pages_by_link_header_and_by_page_number():
    host = gitlab_host(GITLAB_CONTRIBUTED, [])
    host.add(GITLAB_CONTRIBUTED, [gitlab_project("acme/one")], headers={"X-Next-Page": "2"})
    host.add(
        GITLAB_CONTRIBUTED + "&page=2",
        [gitlab_project("acme/two")],
        headers={"Link": f'<{GITLAB_API}/users/7/contributed_projects?id_after=9>; rel="next"'},
    )
    host.add(
        f"{GITLAB_API}/users/7/contributed_projects?id_after=9",
        [gitlab_project("acme/three")],
        headers={"X-Next-Page": ""},
    )
    found = discover(GITLAB, host)

    assert paths(found) == ["acme/one", "acme/three", "acme/two"]
    assert found.complete


def test_gitlab_says_stop_with_a_429():
    host = gitlab_host(GITLAB_CONTRIBUTED, [])
    host.add(GITLAB_CONTRIBUTED, "Retry later", status=429, headers={"Retry-After": "30"})
    found = discover(GITLAB, host)

    assert found.repositories == []
    assert found.problems == [
        "listing stopped: rate limited; the host says to retry after 30 seconds"
    ]


@pytest.mark.parametrize(
    "user",
    [
        {"id": "7", "username": "j.doe"},
        {"id": True, "username": "j.doe"},
        {"id": 0, "username": "j.doe"},
        {"id": -3, "username": "j.doe"},
        {"id": 7.5, "username": "j.doe"},
        {"id": 7},
        {"id": 7, "username": None},
        {"id": 7, "username": "../x"},
        {"username": "j.doe"},
    ],
)
def test_gitlab_needs_a_numeric_user_id_and_a_plain_username(user):
    host = gitlab_host(GITLAB_CONTRIBUTED, [gitlab_project("acme/api")], user=user)
    found = discover(GITLAB, host)

    assert found.repositories == []
    assert found.problems == ["the host did not say who is logged in"]
    assert host.urls() == [f"{GITLAB_API}/user"]


def test_results_are_sorted_whatever_order_the_host_gave():
    names = ["acme/m", "acme/a", "zeta/b", "acme/z", "beta/c"]
    forward = discover(
        dataclasses.replace(GITLAB, select="accessible"),
        gitlab_host(GITLAB_MEMBER, [gitlab_project(n) for n in names] + [gitlab_project("x")]),
    )
    backward = discover(
        dataclasses.replace(GITLAB, select="accessible"),
        gitlab_host(
            GITLAB_MEMBER, [gitlab_project("x")] + [gitlab_project(n) for n in reversed(names)]
        ),
    )

    assert paths(forward) == sorted(names) == paths(backward)
    assert forward.skipped == backward.skipped == [Skipped("gitlab.com", "x", "name-not-plain")]
