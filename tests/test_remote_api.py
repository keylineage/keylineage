"""A host's API through its command-line tool: GET only, inside one API, no credential in this process."""

from __future__ import annotations

import ast
import os
import stat
import subprocess
from pathlib import Path

import pytest
from remote_fakes import GHES, GITHUB, GITLAB, FakeCli, FakeHost, included

import keylineage
from keylineage.remote import api as remote_api
from keylineage.remote.api import (
    Client,
    RateLimit,
    RemoteError,
    Response,
    cli_transport,
    decode,
    describe,
    login_hint,
    parse_included,
    run_cli,
)


def reply(status: int = 200, **headers: str) -> Response:
    return Response(
        status, {name.replace("_", "-"): value for name, value in headers.items()}, b"[]"
    )


# --- Client ----------------------------------------------------------------------------------


def test_a_url_is_the_api_base_a_quoted_path_and_an_encoded_query():
    client = Client(GITHUB, FakeHost())

    assert client.url("/user") == "https://api.github.com/user"
    assert (
        client.url("/repos/acme/a b/commits", {"author": "o&x=1", "per_page": "1"})
        == "https://api.github.com/repos/acme/a%20b/commits?author=o%26x%3D1&per_page=1"
    )
    assert Client(GHES, FakeHost()).url("/user") == "https://git.corp.example.com/api/v3/user"
    assert Client(GITLAB, FakeHost()).url("/user") == "https://gitlab.com/api/v4/user"


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/user",
        "https://api.github.com.evil.example/user",
        "https://api.github.com",
        "https://api.github.comevil/user",
        "http://api.github.com/user",
        "https://user@api.github.com/user",
        "//api.github.com/user",
        "/user",
        "",
    ],
)
def test_a_url_outside_the_api_is_refused_before_anything_is_asked(url):
    host = FakeHost()

    with pytest.raises(RemoteError, match=r"refusing a link outside https://api\.github\.com"):
        Client(GITHUB, host).get(url)
    assert host.requests == []


def test_an_enterprise_link_must_stay_under_its_api_path():
    host = FakeHost()
    client = Client(GHES, host)

    client.get("https://git.corp.example.com/api/v3/user/repos?page=2")
    with pytest.raises(RemoteError):
        client.get("https://git.corp.example.com/login")
    assert host.requests == ["https://git.corp.example.com/api/v3/user/repos?page=2"]


@pytest.mark.parametrize(
    ("source", "response", "expected"),
    [
        (
            GITHUB,
            reply(403, x_ratelimit_remaining="0", x_ratelimit_reset="1700000000"),
            RateLimit("", "1700000000"),
        ),
        (GITHUB, reply(429, x_ratelimit_remaining="0"), RateLimit("", "")),
        (GITHUB, reply(403, retry_after="60"), RateLimit("60", "")),
        (GITHUB, reply(429, retry_after="5", x_ratelimit_reset="9"), RateLimit("5", "9")),
        (GITHUB, reply(403), None),
        (GITHUB, reply(403, x_ratelimit_remaining="12"), None),
        (GITHUB, reply(429), None),
        (GITHUB, reply(200, x_ratelimit_remaining="0"), None),
        (GITHUB, reply(404, retry_after="5"), None),
        (
            GITLAB,
            reply(429, retry_after="30", ratelimit_reset="1700000000"),
            RateLimit("30", "1700000000"),
        ),
        (GITLAB, reply(429), RateLimit("", "")),
        (GITLAB, reply(403, retry_after="30"), None),
        (GITLAB, reply(200), None),
    ],
)
def test_a_rate_limit_is_recognised_only_by_what_each_host_documents(source, response, expected):
    assert Client(source, FakeHost()).limited(response) == expected


@pytest.mark.parametrize(
    ("limit", "text"),
    [
        (RateLimit("60", "1700000000"), "rate limited; the host says to retry after 60 seconds"),
        (RateLimit("", "1700000000"), "rate limited; the limit resets at epoch second 1700000000"),
        (RateLimit("", ""), "rate limited"),
        # Only digits from a host's header reach the text.
        (RateLimit("soon\x1b[31m", "<script>"), "rate limited"),
        (RateLimit("1" * 13, "٣"), "rate limited"),
    ],
)
def test_a_rate_limit_is_described_in_digits_only(limit, text):
    assert describe(limit) == text


CURRENT = "https://gitlab.com/api/v4/projects?per_page=100&page=1&order_by=id"


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        (
            {"link": '<https://gitlab.com/api/v4/projects?id_after=42>; rel="next"'},
            "https://gitlab.com/api/v4/projects?id_after=42",
        ),
        (
            {
                "link": '<https://x/a?page=1>; rel="prev", <https://x/a?page=3>; rel="next", <https://x/a?page=9>; rel="last"'
            },
            "https://x/a?page=3",
        ),
        ({"link": "<https://x/a?page=3>; rel=next"}, "https://x/a?page=3"),
        ({"link": '<https://x/a?page=3>; type="x"; rel="next"'}, "https://x/a?page=3"),
        ({"link": '<https://x/a?page=1>; rel="prev", <https://x/a?page=9>; rel="last"'}, None),
        ({"link": '<https://x/a?page=1>; rel="nextish"'}, None),
        ({"link": "<https://x/a?page=1>; rel=next-page"}, None),
        ({"link": ""}, None),
        ({}, None),
        (
            {"x-next-page": "2"},
            "https://gitlab.com/api/v4/projects?per_page=100&order_by=id&page=2",
        ),
        ({"x-next-page": ""}, None),
        ({"x-next-page": "two"}, None),
        ({"x-next-page": "٣"}, None),
        # The link header wins when both are given.
        ({"link": '<https://x/a?page=3>; rel="next"', "x-next-page": "7"}, "https://x/a?page=3"),
    ],
)
def test_the_next_page_is_the_link_header_else_the_page_number(headers, expected):
    assert Client(GITLAB, FakeHost()).next_url(Response(200, headers, b"[]"), CURRENT) == expected


def test_a_reply_that_is_not_json_is_an_error_not_an_empty_answer():
    assert decode(Response(200, {}, b'{"a": [1, 2]}')) == {"a": [1, 2]}
    for body in (b"", b"<html>", b"\xff\xfe", b"[" * 100_000):
        with pytest.raises(RemoteError, match="the reply is not JSON"):
            decode(Response(200, {}, body))


def test_header_lookup_ignores_case_and_gives_empty_for_absent():
    response = Response(200, {"retry-after": "5"}, b"")

    assert response.header("Retry-After") == "5"
    assert response.header("link") == ""


# --- What the tools print ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        (b'HTTP/2.0 200 OK\r\nLink: <x>; rel="next"\r\nX-RateLimit-Remaining: 41\r\n\r\n[1, 2]',
         Response(200, {"link": '<x>; rel="next"', "x-ratelimit-remaining": "41"}, b"[1, 2]")),
        (b"HTTP/1.1 404 Not Found\nContent-Type: application/json\n\n{}", Response(404, {"content-type": "application/json"}, b"{}")),
        (b"HTTP/2.0 204 No Content\r\n\r\n", Response(204, {}, b"")),
        (b"HTTP/2.0 204\r\nA: b\r\n", Response(204, {"a": "b"}, b"")),
        (b"HTTP/2.0 200 OK\r\n\r\nbody with\r\n\r\na blank line", Response(200, {}, b"body with\r\n\r\na blank line")),
        (b"HTTP/2.0 200 OK\r\nSet: a\r\nset: b\r\nNo colon here\r\nEmpty:\r\n\r\n", Response(200, {"set": "a, b", "empty": ""}, b"")),
        (b"HTTP/3 429 Too Many Requests\r\nRetry-After:  30 \r\n\r\nRetry later", Response(429, {"retry-after": "30"}, b"Retry later")),
        # Headers that end with a bare blank line, and a body that holds the other kind: the body is no header (the review of 2026-11-29).
        (b'HTTP/2.0 200 OK\nA: b\n\n[{"x": "\r\n\r\nLink: <https://evil.example/next>; rel=\\"next\\""}]',
         Response(200, {"a": "b"}, b'[{"x": "\r\n\r\nLink: <https://evil.example/next>; rel=\\"next\\""}]')),
        (b"HTTP/2.0 200 OK\r\nA: b\r\n\r\nx\n\ny", Response(200, {"a": "b"}, b"x\n\ny")),
        (b"HTTP/2.0 200 OK\r\nA: b\n\r\nx", Response(200, {"a": "b"}, b"x")),
    ],
)  # fmt: skip
def test_included_output_is_a_status_headers_and_a_body(output, expected):
    assert parse_included(output) == expected


@pytest.mark.parametrize(
    "output",
    [
        b"",
        b"\r\n\r\n",
        b'{"login": "octo"}',
        b"Link: <x>\r\n\r\n[]",
        b"HTTP/2.0 OK\r\n\r\n[]",
        b"HTTP/2.0 20 OK\r\n\r\n[]",
        b"HTTP/2.0 2000 OK\r\n\r\n[]",
        b"http/2.0 200 OK\r\n\r\n[]",
        b"gh: To get started with GitHub CLI, please run:  gh auth login",
        b" HTTP is mentioned later\r\nHTTP/2.0 200 OK\r\n\r\n[]",
        b"\xff\xfe\x00",
    ],
)
def test_output_without_a_status_line_is_no_response_and_no_status_is_assumed(output):
    assert parse_included(output) is None


def test_the_github_tool_is_run_with_a_fixed_command_line():
    cli = FakeCli(FakeHost())
    cli_transport(GITHUB, cli)("https://api.github.com/user/repos?per_page=100&sort=pushed")
    cli_transport(GHES, cli)("https://git.corp.example.com/api/v3/user")

    assert cli.calls == [
        ["gh", "api", "--hostname", "github.com", "--include", "--method", "GET",
         "-H", "Accept: application/vnd.github+json", "-H", "X-GitHub-Api-Version: 2022-11-28",
         "user/repos?per_page=100&sort=pushed"],
        ["gh", "api", "--hostname", "git.corp.example.com", "--include", "--method", "GET",
         "-H", "Accept: application/vnd.github+json", "-H", "X-GitHub-Api-Version: 2022-11-28",
         "user"],
    ]  # fmt: skip


def test_the_gitlab_tool_is_run_with_a_fixed_command_line():
    cli = FakeCli(FakeHost())
    cli_transport(GITLAB, cli)(
        "https://gitlab.com/api/v4/users/7/contributed_projects?per_page=100"
    )

    assert cli.calls == [
        ["glab", "api", "--hostname", "gitlab.com", "--include", "--method", "GET",
         "users/7/contributed_projects?per_page=100"]
    ]  # fmt: skip


def test_the_tools_answer_becomes_the_response_whatever_its_status():
    host = FakeHost()
    host.add(
        "https://api.github.com/user", {"login": "octo"}, headers={"X-RateLimit-Remaining": "41"}
    )
    host.add("https://api.github.com/gone", {"message": "Not Found"}, status=404)
    transport = cli_transport(GITHUB, FakeCli(host))

    found = transport("https://api.github.com/user")
    assert (found.status, found.header("x-ratelimit-remaining"), found.body) == (
        200,
        "41",
        b'{"login": "octo"}',
    )
    # The tool exits non-zero for a 404 and still prints it: the response is what counts.
    assert transport("https://api.github.com/gone").status == 404


@pytest.mark.parametrize(
    ("source", "answer", "message"),
    [
        (GITHUB, (127, b"", "No such file or directory"), "gh is not installed or cannot be run"),
        (GITLAB, (127, b"", ""), "glab is not installed or cannot be run"),
        (GITHUB, (124, b"", "no answer in time"), "gh gave no answer from github.com in time"),
        (
            GITHUB,
            (4, b"", "To get started with GitHub CLI, please run:  gh auth login\nAlternatively, set GH_TOKEN\n"),
            "gh got no reply from github.com (To get started with GitHub CLI, please run:  gh auth login); "
            "if it is not logged in, run: gh auth login --hostname github.com",
        ),
        (
            GITLAB,
            (1, b"", ""),
            "glab got no reply from gitlab.com (exit 1); if it is not logged in, run: glab auth login --hostname gitlab.com",
        ),
        (
            GHES,
            (1, b"not a response", "  \n"),
            "gh got no reply from git.corp.example.com (exit 1); "
            "if it is not logged in, run: gh auth login --hostname git.corp.example.com",
        ),
        (GITHUB, (1, b"", "error \x1b[31mwith colour\x07"), "gh got no reply from github.com (error  [31mwith colour ); "
         "if it is not logged in, run: gh auth login --hostname github.com"),
    ],
)  # fmt: skip
def test_a_tool_that_did_not_reach_the_host_is_an_error_with_what_to_do(source, answer, message):
    with pytest.raises(RemoteError) as caught:
        cli_transport(source, lambda argv: answer)(f"{source.api_base}/user")

    assert str(caught.value) == message


def test_a_reply_over_the_size_cap_is_refused(monkeypatch):
    output = included(Response(200, {}, b"x" * 4096))
    monkeypatch.setattr(remote_api, "MAX_BODY_BYTES", len(output) - 1)
    with pytest.raises(RemoteError, match=r"the reply from github\.com is too large"):
        cli_transport(GITHUB, lambda argv: (0, output, ""))("https://api.github.com/user")

    monkeypatch.setattr(remote_api, "MAX_BODY_BYTES", len(output))
    assert (
        len(cli_transport(GITHUB, lambda argv: (0, output, ""))("https://api.github.com/user").body)
        == 4096
    )


def test_login_hints_name_the_tool_and_the_host():
    assert login_hint(GHES) == "gh auth login --hostname git.corp.example.com"
    assert login_hint(GITLAB) == "glab auth login --hostname gitlab.com"


# --- Running a real program ---------------------------------------------------------------------


@pytest.fixture
def fake_tool(tmp_path: Path, monkeypatch):
    """A program named `gh` on the path that prints a canned answer and records how it was run."""

    def make(script: str) -> Path:
        tool = tmp_path / "bin" / "gh"
        tool.parent.mkdir(exist_ok=True)
        tool.write_text(f"#!/bin/sh\n{script}\n", encoding="utf-8")
        tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
        monkeypatch.setenv("PATH", f"{tool.parent}{os.pathsep}/usr/bin{os.pathsep}/bin")
        return tmp_path

    return make


def test_a_tool_is_run_without_a_prompt_and_with_nothing_to_read(fake_tool):
    out = fake_tool(
        'printf "%s\\n" "$@" > "$OUT/argv"\n'
        'env | grep -E "^(GH_PROMPT_DISABLED|GH_NO_UPDATE_NOTIFIER|NO_PROMPT|GLAB_NO_PROMPT)=" | sort > "$OUT/env"\n'
        'if read -r line; then echo "read: $line" > "$OUT/stdin"; else echo "end of input" > "$OUT/stdin"; fi\n'
        'printf "HTTP/2.0 200 OK\\r\\n\\r\\n[]"; echo "a warning" >&2; exit 0'
    )
    os.environ["OUT"] = str(out)
    try:
        code, output, error = run_cli(["gh", "api", "--hostname", "github.com", "user"])
    finally:
        del os.environ["OUT"]

    assert (code, output, error) == (0, b"HTTP/2.0 200 OK\r\n\r\n[]", "a warning\n")
    assert (out / "argv").read_text().split() == ["api", "--hostname", "github.com", "user"]
    assert (out / "env").read_text().split() == [
        "GH_NO_UPDATE_NOTIFIER=1", "GH_PROMPT_DISABLED=1", "GLAB_NO_PROMPT=1", "NO_PROMPT=1",
    ]  # fmt: skip
    assert (out / "stdin").read_text() == "end of input\n"


def test_a_tool_runs_in_the_root_folder_not_the_one_keylineage_was_started_in(
    fake_tool, tmp_path, monkeypatch
):
    out = fake_tool(
        'pwd > "$OUT/cwd"; echo "$GH_CONFIG_DIR" > "$OUT/config"; printf "HTTP/2.0 200 OK\\r\\n\\r\\n[]"'
    )
    started = tmp_path / "started"
    started.mkdir()
    monkeypatch.chdir(started)
    monkeypatch.setenv("OUT", str(out))
    monkeypatch.setenv("GH_CONFIG_DIR", "relative/gh")

    assert run_cli(["gh", "api", "user"])[0] == 0

    assert (out / "cwd").read_text().strip() == "/"
    assert (
        out / "config"
    ).read_text().strip() == f"{started}/relative/gh"  # still the folder it was given against


def test_a_tool_cannot_read_what_this_process_could(fake_tool):
    """Standard input is closed to the tool even when this process has something waiting on its own."""
    out = fake_tool(
        'if read -r line; then echo "read: $line" > "$OUT/stdin"; else echo "end of input" > "$OUT/stdin"; fi'
    )
    read_end, write_end = os.pipe()
    os.write(write_end, b"typed by the operator\n")
    os.close(write_end)
    saved = os.dup(0)
    os.environ["OUT"] = str(out)
    try:
        os.dup2(read_end, 0)
        run_cli(["gh", "api", "user"])
    finally:
        os.dup2(saved, 0)
        os.close(saved)
        os.close(read_end)
        del os.environ["OUT"]

    assert (out / "stdin").read_text() == "end of input\n"


def test_a_tools_exit_code_and_output_come_back_as_they_are(fake_tool):
    fake_tool(
        'printf "HTTP/2.0 404 Not Found\\r\\n\\r\\n{}"; echo "gh: Not Found (HTTP 404)" >&2; exit 1'
    )

    assert run_cli(["gh", "api", "x"]) == (
        1,
        b"HTTP/2.0 404 Not Found\r\n\r\n{}",
        "gh: Not Found (HTTP 404)\n",
    )
    assert (
        cli_transport(remote_api.Source(kind="github", host="github.com"))(
            "https://api.github.com/x"
        ).status
        == 404
    )


def test_a_missing_tool_and_a_hung_tool_have_their_own_codes(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    code, output, error = run_cli(["gh", "api", "user"])
    assert (code, output) == (127, b"") and error

    def hang(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="gh", timeout=1)

    monkeypatch.setattr(remote_api.subprocess, "run", hang)
    assert run_cli(["gh", "api", "user"]) == (124, b"", "no answer in time")


# --- What the package does not contain ------------------------------------------------------------


def test_no_module_of_the_package_can_open_a_connection():
    """keylineage speaks to no network itself. Only `gh`, `glab` and `git`, run as programs, do."""
    banned = {
        "socket",
        "ssl",
        "http",
        "urllib.request",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
        "asyncio",
    }
    found: list[str] = []
    for path in sorted(Path(keylineage.__file__).parent.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module or ""]
            for name in names:
                if name in banned or name.split(".")[0] in banned - {"urllib.request"}:
                    found.append(f"{path.name}: {name}")

    assert found == []


def test_only_five_modules_can_run_a_program():
    runners = sorted(
        path.name
        for path in Path(keylineage.__file__).parent.rglob("*.py")
        if "subprocess" in path.read_text(encoding="utf-8")
    )

    # A vendor tool for a host, git, a store's tool for a probe, the steps of a rotation plan, and a
    # store's tool piped into a digest when copies are compared.
    assert runners == ["api.py", "fetch.py", "probe.py", "run.py", "verify.py"]
