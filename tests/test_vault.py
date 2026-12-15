"""Vault: the slow probe of KV mounts by name, its record joined into a scan, and what the join calls unused."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import fake_vault
import pytest
from conftest import edges, node_ids, write_tree

from keylineage import probes
from keylineage import vault_probe as vault_module
from keylineage.audit import audit
from keylineage.cli import INCOMPLETE, main
from keylineage.diagram import markdown
from keylineage.probe import run_tool
from keylineage.report import summary as graph_summary
from keylineage.scan import scan, to_json
from keylineage.ui import page
from keylineage.vault_probe import MAX_DEPTH, load, probe_vault, summary

MOUNTS = {
    "data": {
        "auth": {"token/": {"type": "token"}, "kv/": {"type": "kv"}},
        "secret": {
            "secret/": {"type": "kv", "options": {"version": "2"}},
            "legacy/": {"type": "kv", "options": None},
            "cubbyhole/": {"type": "cubbyhole", "options": None},
            "sys/": {"type": "system"},
        },
    }
}
TREE = {
    "secret": {
        "": ["app/", "locked/", "top"],
        "app/": ["db", "old-db", "team/"],
        "app/team/": ["token"],
    },
    "legacy": {"": ["batch"]},
}
META = {
    "secret": {
        "app/db": {
            "created_time": "2024-01-02T03:04:05.123456Z", "updated_time": "2026-10-01T00:00:00Z", "current_version": 3,
            "custom_metadata": {"owner": "PLANTED-CUSTOM-METADATA"},
            "versions": {"1": {"destroyed": True}, "2": {"deletion_time": "2025-01-01T00:00:00Z"}, "3": {"deletion_time": "", "destroyed": False}},
        },
        "app/old-db": {"created_time": "2021-03-04T05:06:07Z", "updated_time": "2021-03-04T05:06:07Z", "current_version": 1, "versions": {"1": {"deletion_time": "", "destroyed": False}}},
    }
}  # fmt: skip
DENIED_LOCKED = (
    "Error listing secret/metadata/locked: Error making API request. URL: GET https://vault.example.com/v1/secret/metadata/locked?list=true "
    "Code: 403. Errors: * 1 error occurred: * permission denied"
)


@pytest.fixture
def state(tmp_path: Path, monkeypatch) -> Path:
    """A Vault to ask: the files the stand-in program answers from, and that program first on PATH."""
    found = tmp_path / "vault-state"
    found.mkdir()
    (found / "who").write_text("ldap-operator")
    (found / "mounts.json").write_text(json.dumps(MOUNTS))
    (found / "tree.json").write_text(json.dumps(TREE))
    (found / "meta.json").write_text(json.dumps(META))
    (found / "denied").write_text("secret locked/\n")
    programs = tmp_path / "bin"
    programs.mkdir()
    program = programs / "vault"
    program.write_text(
        f'#!/bin/sh\nexec {sys.executable} {Path(__file__).parent / "fake_vault.py"} "$@"\n'
    )
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_VAULT", str(found))
    return found


class Tool:
    """The stand-in program run inside this process, keeping every command line it was given."""

    def __init__(self, answers: dict | None = None) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.answers = answers or {}  # a command's words -> what to answer instead

    def __call__(self, argv):
        self.calls.append(tuple(argv))
        for words, answer in self.answers.items():
            if all(word in argv for word in words):
                return answer
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = fake_vault.main(list(argv[1:]))
        return code, out.getvalue().encode(), err.getvalue()


class Clock:
    def __init__(self) -> None:
        self.moment = datetime(2026, 11, 27, 12, 0, 0, tzinfo=UTC)
        self.slept: list[float] = []

    def now(self) -> datetime:
        self.moment += timedelta(seconds=1)
        return self.moment

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.moment += timedelta(seconds=seconds)


def probed(tool: Tool | None = None, clock: Clock | None = None, **options) -> dict:
    clock = clock or Clock()
    options.setdefault("pause_seconds", 0)
    return probe_vault("prod", tool or Tool(), clock.now, clock.sleep, **options)


NOT_INSTALLED = Tool({("auth/token/lookup-self",): (127, b"", "")})


def folders(document: dict, mount: str = "secret") -> list[tuple[str, str]]:
    return [
        (f["path"], f["outcome"])
        for m in document["mounts"]
        if m["mount"] == mount
        for f in m["folders"]
    ]


def secrets(document: dict, mount: str = "secret") -> list[str]:
    return [s["path"] for m in document["mounts"] if m["mount"] == mount for s in m["secrets"]]


# --- The probe ---------------------------------------------------------------------------------------


def test_every_folder_gets_a_record_listed_or_not_with_when_and_how_it_was_asked(state):
    tool, clock = Tool(), Clock()
    document = probed(tool, clock, pause_seconds=3)

    def folder(path: str, outcome: str, asked: str, said: str = "", mount: str = "secret") -> dict:
        command = ["vault", "kv", "list", "-format=json", f"-mount={mount}", path or "/"]
        return {
            "path": path,
            "outcome": outcome,
            "said": said,
            "asked_at": f"2026-11-27T12:00:{asked}Z",
            "command": command,
            "exit_code": 2 if said else 0,
        }

    def secret(path: str) -> dict:
        return {
            "path": path,
            "created_at": "",
            "updated_at": "",
            "current_version": None,
            "versions": None,
            "state": "",
            "said": "",
        }

    assert document == {
        "$keylineage": "probe",
        "schema": "1.0",
        "kind": "vault-kv",
        "server": "prod",
        # With no VAULT_ADDR, the server the tool asks by default.
        "address": "https://127.0.0.1:8200",
        "namespace": "",
        "as": "ldap-operator",
        "started_at": "2026-11-27T12:00:01Z",
        "finished_at": "2026-11-27T12:00:19Z",
        "pause_seconds": 3,
        "metadata": False,
        "requests": 5,
        "complete": True,
        "problems": [],
        "mounts": [
            # A KV mount made with no version stated is version 1. Mounts of other kinds are not asked.
            {"mount": "legacy", "version": "1", "names_not_plain": 0, "folders": [folder("", "listed", "02", mount="legacy")], "secrets": [secret("batch")]},
            {
                "mount": "secret", "version": "2", "names_not_plain": 0,
                "folders": [
                    folder("", "listed", "06"),
                    folder("app/", "listed", "10"),
                    folder("app/team/", "listed", "18"),
                    # What the tool said, as it said it, on one line: nothing is made of it.
                    folder("locked/", "not-listed", "14", DENIED_LOCKED),
                ],
                "secrets": [secret("app/db"), secret("app/old-db"), secret("app/team/token"), secret("top")],
            },
        ],
    }  # fmt: skip
    # One request at a time, with the pause between requests and none before the first.
    assert clock.slept == [3, 3, 3, 3]


def test_the_probe_only_ever_lists_names_and_never_asks_for_a_value_or_the_token(state):
    tool = Tool()
    document = probed(tool, metadata=True)

    assert tool.calls[:2] == [
        ("vault", "read", "-field=display_name", "auth/token/lookup-self"),
        ("vault", "read", "-format=json", "sys/internal/ui/mounts"),
    ]
    for call in tool.calls[2:]:
        assert call[:3] == ("vault", "kv", "list") or call[:4] == (
            "vault",
            "kv",
            "metadata",
            "get",
        ), call
    text = to_json(document)
    assert "PLANTED" not in text and fake_vault.TOKEN not in text
    # The stand-in prints the token to anyone who asks for the whole lookup: the probe asked for one field.
    assert (
        tool(("vault", "read", "-format=json", "auth/token/lookup-self"))[1].count(
            fake_vault.TOKEN.encode()
        )
        == 1
    )


def test_with_metadata_each_version_2_secret_is_asked_when_it_was_written_and_nothing_else(state):
    tool, clock = Tool(), Clock()
    document = probed(tool, clock, pause_seconds=1, metadata=True)

    by_path = {s["path"]: s for m in document["mounts"] for s in m["secrets"]}
    assert by_path["app/db"] == {
        "path": "app/db", "created_at": "2024-01-02T03:04:05.123456Z", "updated_at": "2026-10-01T00:00:00Z",
        "current_version": 3, "versions": 3, "state": "", "said": "", "credential": "",
    }  # fmt: skip
    assert (
        by_path["app/old-db"]["updated_at"] == "2021-03-04T05:06:07Z"
        and by_path["app/old-db"]["versions"] == 1
    )
    # A secret whose metadata this login may not read keeps its name, and what the tool said.
    assert by_path["top"]["updated_at"] == "" and by_path["top"]["said"].endswith(
        "permission denied"
    )
    # Version 1 has no metadata to ask for.
    assert by_path["batch"]["said"] == "" and not any(
        "-mount=legacy" in call and "metadata" in call for call in tool.calls
    )
    assert [call[-1] for call in tool.calls if "metadata" in call] == [
        "app/db",
        "app/old-db",
        "app/team/token",
        "top",
    ]
    assert document["requests"] == 9 and len(clock.slept) == 8
    assert "PLANTED" not in to_json(document)


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (
            {
                "current_version": 2,
                "versions": {"1": {}, "2": {"destroyed": True, "deletion_time": ""}},
            },
            {"current_version": 2, "versions": 2, "state": "destroyed"},
        ),
        (
            {
                "current_version": 1,
                "versions": {"1": {"deletion_time": "2026-01-01T00:00:00Z", "destroyed": False}},
            },
            {"current_version": 1, "versions": 1, "state": "deleted"},
        ),
        (
            {
                "current_version": 1,
                "versions": {"1": {"deletion_time": "not a time", "destroyed": "yes"}},
            },
            {"current_version": 1, "versions": 1, "state": ""},
        ),
        (
            {
                "current_version": True,
                "versions": "x",
                "created_time": 7,
                "updated_time": "2026-01-01 00:00:00",
            },
            {
                "current_version": None,
                "versions": 0,
                "state": "",
                "created_at": "",
                "updated_at": "",
            },
        ),
        (
            {
                "current_version": 4,
                "versions": {"4": "x"},
                "updated_time": "2026-01-01T00:00:00.5Z",
            },
            {
                "current_version": 4,
                "versions": 1,
                "state": "",
                "updated_at": "2026-01-01T00:00:00.5Z",
            },
        ),
    ],
)
def test_metadata_is_read_field_by_field_and_only_what_is_a_time_or_a_count_is_kept(
    state, data, expected
):
    (state / "meta.json").write_text(json.dumps({"secret": {"top": data}}))
    document = probed(metadata=True, mounts=["secret"])

    (top,) = [s for m in document["mounts"] for s in m["secrets"] if s["path"] == "top"]
    assert {key: top[key] for key in expected} == expected and top["said"] == ""


@pytest.mark.parametrize("reply", [b"[]", b"not json", b'{"data": "x"}', b"7", b"[" * 100_000])
def test_a_metadata_reply_that_is_not_as_documented_is_said_and_not_read(state, reply):
    document = probed(Tool({("metadata", "top"): (0, reply, "")}), metadata=True, mounts=["secret"])

    (top,) = [s for m in document["mounts"] for s in m["secrets"] if s["path"] == "top"]
    assert (
        top["said"] == "the tool's reply is not as documented"
        and top["updated_at"] == ""
        and document["complete"] is True
    )


def test_a_metadata_reply_without_the_api_wrapper_is_read_the_same(state):
    reply = json.dumps(
        {"updated_time": "2026-05-05T05:05:05Z", "current_version": 1, "versions": {"1": {}}}
    ).encode()
    document = probed(Tool({("metadata", "top"): (0, reply, "")}), metadata=True, mounts=["secret"])

    (top,) = [s for m in document["mounts"] for s in m["secrets"] if s["path"] == "top"]
    assert top["updated_at"] == "2026-05-05T05:05:05Z"


def test_a_folder_this_login_may_not_list_is_recorded_and_the_rest_is_still_asked(state):
    (state / "denied").write_text("secret \nlegacy \n")
    document = probed()

    assert folders(document) == [("", "not-listed")] and folders(document, "legacy") == [
        ("", "not-listed")
    ]
    assert secrets(document) == [] and document["complete"] is True and document["problems"] == []
    assert "permission denied" in document["mounts"][1]["folders"][0]["said"]


def test_a_folder_with_nothing_in_it_is_recorded_as_the_tool_said_it(state):
    (state / "tree.json").write_text(json.dumps({"secret": {"": ["gone/"]}}))
    document = probed(mounts=["secret"])

    assert folders(document) == [("", "listed"), ("gone/", "not-listed")]
    assert document["mounts"][0]["folders"][1]["said"] == "No value found at secret/metadata/gone"


def test_a_rate_limit_stops_the_probe_at_once_and_the_rest_is_not_asked(state):
    (state / "slow").write_text("secret app/\n")
    tool = Tool()
    document = probed(tool, metadata=True)

    assert folders(document) == [("", "listed"), ("app/", "not-asked"), ("locked/", "not-asked")]
    assert [f["said"] for f in document["mounts"][1]["folders"]] == [
        "",
        "Error listing: Error making API request. Code: 429. Errors: * request path rate limit exceeded",
        "not asked: the server said to slow down",
    ]
    assert (
        document["problems"] == ["stopped: the server said to slow down; the rest were not asked"]
        and document["complete"] is False
    )
    # Nothing was asked after the refusal: not the next folder, and no metadata.
    assert tool.calls[-1] == ("vault", "kv", "list", "-format=json", "-mount=secret", "app/")
    assert [s["said"] for s in document["mounts"][1]["secrets"]] == [
        "not asked: the server said to slow down"
    ]


@pytest.mark.parametrize("words", ["Code: 429", "Too Many Requests", "RATE LIMIT quota"])
def test_any_wording_of_slow_down_stops_it(state, words):
    document = probed(
        Tool({("list", "-mount=secret", "/"): (2, b"", f"Error: {words}\n")}), mounts=["secret"]
    )

    assert folders(document) == [("", "not-asked")] and document["complete"] is False


def test_the_probe_stops_at_its_bound_on_requests(state):
    tool = Tool()
    document = probed(tool, max_requests=3, metadata=True)

    assert document["requests"] == 3 and len([c for c in tool.calls if c[1] == "kv"]) == 3
    # Every folder the listings named has its record, asked or not.
    assert folders(document) == [
        ("", "listed"),
        ("app/", "listed"),
        ("app/team/", "not-asked"),
        ("locked/", "not-asked"),
    ]
    assert document["problems"] == ["stopped at max-requests (3); the rest were not asked"]
    assert [f["said"] for f in document["mounts"][1]["folders"][2:]] == [
        "over the bound of 3 requests"
    ] * 2
    assert {s["said"] for s in document["mounts"][1]["secrets"]} == {"over the bound of 3 requests"}


def test_named_mounts_are_the_only_ones_asked_and_one_the_listing_does_not_show_has_no_version(
    state,
):
    tool = Tool()
    document = probed(tool, mounts=["secret", "team-kv", "secret"])

    assert [(m["mount"], m["version"]) for m in document["mounts"]] == [
        ("secret", "2"),
        ("team-kv", ""),
    ]
    assert not any("-mount=legacy" in call for call in tool.calls)
    assert folders(document, "team-kv") == [("", "not-listed")]


def test_named_mounts_are_still_asked_when_the_mount_listing_is_refused(state):
    (state / "mounts.json").unlink()
    document = probed(mounts=["secret"])

    assert [(m["mount"], m["version"]) for m in document["mounts"]] == [("secret", "")]
    assert (
        secrets(document) == ["app/db", "app/old-db", "app/team/token", "top"]
        and document["complete"] is True
    )


@pytest.mark.parametrize(
    "reply",
    [
        None,
        b"not json",
        b"[]",
        b'{"data": []}',
        b'{"data": {"secret": []}}',
        b'{"data": {"auth": {}}}',
    ],
)
def test_without_a_mount_listing_and_without_named_mounts_there_is_nothing_to_ask(state, reply):
    if reply is None:
        (state / "mounts.json").unlink()
    else:
        (state / "mounts.json").write_bytes(reply)
    tool = Tool()
    document = probed(tool)

    assert document["mounts"] == [] and document["complete"] is False and len(tool.calls) == 2
    (problem,) = document["problems"]
    assert problem.startswith("the mounts could not be listed (") and problem.endswith(
        "); name them with --mount"
    )


def test_mounts_are_read_from_the_listing_one_by_one(state):
    listing = {"data": {"secret": {"a/": {"type": "kv", "options": {"version": "2"}}, "b/": {"type": "kv", "options": {"version": "3"}}, "c": {"type": "kv", "options": {}},
                                   "team/kv/": {"type": "kv", "options": {"version": 1}}, "d/": "x", "e/": {"type": "generic"}, "bad name/": {"type": "kv"}}}}  # fmt: skip
    (state / "mounts.json").write_text(json.dumps(listing))
    (state / "tree.json").write_text("{}")
    tool = Tool()
    document = probed(tool)

    assert [(m["mount"], m["version"]) for m in document["mounts"]] == [
        ("a", "2"),
        ("b", ""),
        ("bad name", "1"),
        ("c", "1"),
        ("team/kv", "1"),
    ]
    # A mount whose name is not plain is recorded and never put on a command line.
    (bad,) = [m for m in document["mounts"] if m["mount"] == "bad name"]
    assert bad["folders"] == [
        {
            "path": "",
            "outcome": "not-asked",
            "said": "the mount's name is not plain, so it was not put on a command line",
            "asked_at": "",
            "command": [],
            "exit_code": None,
        }
    ]
    assert not any("bad name" in " ".join(call) for call in tool.calls)


def test_names_that_are_not_plain_are_counted_and_never_put_on_a_command_line(state):
    (state / "tree.json").write_text(
        json.dumps(
            {
                "secret": {
                    "": [
                        "ok",
                        "has space",
                        "-flag",
                        "semi;colon/",
                        "",
                        "/",
                        7,
                        None,
                        "ok",
                        "dir/",
                        "dir/",
                    ],
                    "dir/": ["in"],
                }
            }
        )
    )
    tool = Tool()
    document = probed(tool, mounts=["secret"])

    assert secrets(document) == ["dir/in", "ok"] and folders(document) == [
        ("", "listed"),
        ("dir/", "listed"),
    ]
    assert document["mounts"][0]["names_not_plain"] == 7
    # A folder listed twice is asked once.
    assert [call[-1] for call in tool.calls if call[1] == "kv"] == ["/", "dir/"]


def test_a_name_that_is_a_dot_or_two_is_set_aside_and_never_asked(state):
    # A server that lists ".." or "." would have the probe step out of the folder it lists (the review of 2026-11-29).
    (state / "tree.json").write_text(
        json.dumps({"secret": {"": ["..", "../", ".", "./", "ok", ".hidden"], "../": ["data/"]}})
    )
    tool = Tool()
    document = probed(tool, mounts=["secret"], metadata=True)
    assert secrets(document) == [".hidden", "ok"] and folders(document) == [("", "listed")]
    assert document["mounts"][0]["names_not_plain"] == 4
    assert not any(".." in arg for call in tool.calls for arg in call)


def test_folders_are_followed_to_a_bound_and_no_deeper(state):
    tree = {"": ["d/"]}
    path = ""
    for _ in range(MAX_DEPTH + 3):
        path += "d/"
        tree[path] = ["d/", "leaf", "e/"]
    (state / "tree.json").write_text(json.dumps({"secret": tree}))
    document = probed(mounts=["secret"])

    deepest = max(len(f["path"].split("/")) - 1 for f in document["mounts"][0]["folders"])
    assert deepest == MAX_DEPTH
    assert (
        document["problems"]
        == [f"secret: folders nest deeper than {MAX_DEPTH}; the rest were not asked"]
        and document["complete"] is False
    )
    assert all(vault_module.SECRET_PATH.fullmatch(s) for s in secrets(document)) and all(
        vault_module.FOLDER_PATH.fullmatch(f) for f, _ in folders(document)
    )


@pytest.mark.parametrize(
    ("reply", "listed"),
    [
        (b'["a", "b/"]', ["a"]),
        (b'{"keys": ["a"]}', ["a"]),
        (b'{"data": {"keys": ["a"]}}', ["a"]),
        (b'{"data": {"keys": "a"}}', None),
        (b'{"data": ["a"]}', None),
        (b'"a"', None),
        (b"not json", None),
        (b"", None),
    ],
)
def test_a_listing_is_the_tools_list_or_the_apis_object_and_anything_else_is_not_a_list(
    state, reply, listed
):
    document = probed(
        Tool({("list", "/"): (0, reply, ""), ("list", "b/"): (2, b"", "No value found\n")}),
        mounts=["secret"],
    )

    if listed is None:
        assert (
            folders(document) == [("", "not-listed")]
            and document["mounts"][0]["folders"][0]["said"] == "the tool's reply is not a list"
        )
    else:
        assert secrets(document) == listed


def test_a_reply_too_large_to_be_a_listing_is_not_read(state, monkeypatch):
    monkeypatch.setattr(vault_module, "MAX_OUTPUT_BYTES", 8)
    document = probed(mounts=["secret"])

    assert folders(document) == [("", "not-listed")]


@pytest.mark.parametrize(
    ("who", "problem"),
    [
        ((127, b"", "No such file or directory"), "vault is not installed or cannot be run"),
        (
            (2, b"", "Error reading auth/token/lookup-self: permission denied\n"),
            "could not tell who is logged in (Error reading auth/token/lookup-self: permission denied); run: vault login",
        ),
        ((2, b"", ""), "could not tell who is logged in (exit code 2); run: vault login"),
        ((0, b"", ""), "could not tell who is logged in (exit code 0); run: vault login"),
        ((0, b"two\nlines", ""), "could not tell who is logged in (exit code 0); run: vault login"),
        ((0, b"x" * 513, ""), "could not tell who is logged in (exit code 0); run: vault login"),
    ],
)
def test_a_probe_that_cannot_tell_who_is_logged_in_asks_nothing_more(state, who, problem):
    tool = Tool({("auth/token/lookup-self",): who})
    document = probed(tool)

    assert (
        document["problems"] == [problem]
        and document["complete"] is False
        and document["mounts"] == []
        and len(tool.calls) == 1
    )
    assert document["as"] == "" and document["finished_at"]


def test_the_login_is_recorded_as_the_tool_printed_it_less_the_space_around_it(state):
    assert (
        probed(Tool({("auth/token/lookup-self",): (0, b"  token-ci \n", "")}), mounts=["secret"])[
            "as"
        ]
        == "token-ci"
    )


@pytest.mark.parametrize(
    "options",
    [
        {"pause_seconds": -1},
        {"pause_seconds": 3601},
        {"max_requests": 0},
        {"max_requests": 1_000_001},
        {"mounts": ["-flag"]},
        {"mounts": ["a b"]},
        {"mounts": [""]},
        {"mounts": ["a/"]},
        {"mounts": ["a//b"]},
    ],
)
def test_options_out_of_range_are_refused_before_anything_is_asked(state, options):
    tool = Tool()
    with pytest.raises(ValueError):
        probed(tool, **options)
    assert tool.calls == []


@pytest.mark.parametrize("server", ["", "has space", "-x", "a" * 65, "a/b"])
def test_the_server_label_is_short_and_plain(state, server):
    with pytest.raises(ValueError, match="server must be a short plain label"):
        probe_vault(server, Tool(), Clock().now, Clock().sleep)


def test_the_summary_says_what_was_listed_and_what_was_not(state):
    (state / "mounts.json").write_text(
        json.dumps({"data": {"secret": {"secret/": {"type": "kv", "options": {"version": "2"}}}}})
    )
    assert summary(probed(mounts=["secret", "other"])) == (
        "prod at https://127.0.0.1:8200 (vault-kv) as ldap-operator: 2 mounts, 4 secrets, 3 folders listed, 2 not listed, 0 not asked\n"
        "  other (KV version not known): 0 secrets\n"
        "    not-listed /: No value found at other/metadata\n"
        "  secret (KV v2): 4 secrets\n"
        f"    not-listed locked/: {DENIED_LOCKED}\n"
    )
    failed = probed(Tool({("auth/token/lookup-self",): (127, b"", "")}))
    assert (
        summary(failed)
        == "prod at https://127.0.0.1:8200 (vault-kv): 0 mounts, 0 secrets, 0 folders listed, 0 not listed, 0 not asked\n  problem: vault is not installed or cannot be run\n"
    )


# --- Reading a record back ---------------------------------------------------------------------------


def test_a_record_reads_back_as_it_was_written_with_its_file_name(state, tmp_path):
    document = probed(metadata=True)
    path = tmp_path / "vault.json"
    path.write_text(to_json(document))

    assert load(str(path)) == document | {"file": "vault.json"}
    assert probes.load(str(path)) == load(str(path))


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: ["x"], "this is not a keylineage probe"),
        (lambda d: d | {"$keylineage": "graph"}, "this is not a keylineage probe"),
        (lambda d: d | {"kind": "vault-paths"}, "this is not a keylineage probe"),
        (lambda d: d | {"kind": 7}, "this is not a keylineage probe"),
        (lambda d: d | {"schema": "2.0"}, "the probe has schema '2.0'"),
        (lambda d: d | {"mounts": "x"}, "the probe's mounts are not as keylineage writes them"),
        (lambda d: d | {"mounts": [1]}, "the probe's mounts are not"),
        (
            lambda d: d | {"mounts": [{"mount": 1, "version": "2", "folders": [], "secrets": []}]},
            "the probe's mounts are not",
        ),
        (
            lambda d: (
                d | {"mounts": [{"mount": "m", "version": "3", "folders": [], "secrets": []}]}
            ),
            "the probe's mounts are not",
        ),
        (
            lambda d: (
                d | {"mounts": [{"mount": "m", "version": "2", "folders": "x", "secrets": []}]}
            ),
            "the probe's mounts are not",
        ),
        (
            lambda d: (
                d | {"mounts": [{"mount": "m", "version": "2", "folders": [7], "secrets": []}]}
            ),
            "the probe's mounts are not",
        ),
        (
            lambda d: (
                d
                | {
                    "mounts": [
                        {
                            "mount": "m",
                            "version": "2",
                            "folders": [{"path": 1, "outcome": "listed"}],
                            "secrets": [],
                        }
                    ]
                }
            ),
            "the probe's mounts are not",
        ),
        (
            lambda d: (
                d
                | {
                    "mounts": [
                        {
                            "mount": "m",
                            "version": "2",
                            "folders": [{"path": "no-slash", "outcome": "listed"}],
                            "secrets": [],
                        }
                    ]
                }
            ),
            "the probe's mounts are not",
        ),
        (
            lambda d: (
                d
                | {
                    "mounts": [
                        {
                            "mount": "m",
                            "version": "2",
                            "folders": [{"path": "a/", "outcome": "fine"}],
                            "secrets": [],
                        }
                    ]
                }
            ),
            "the probe's mounts are not",
        ),
        (
            lambda d: (
                d | {"mounts": [{"mount": "m", "version": "2", "folders": [], "secrets": "x"}]}
            ),
            "the probe's mounts are not",
        ),
        (
            lambda d: (
                d | {"mounts": [{"mount": "m", "version": "2", "folders": [], "secrets": [7]}]}
            ),
            "the probe's mounts are not",
        ),
        (
            lambda d: (
                d
                | {
                    "mounts": [
                        {"mount": "m", "version": "2", "folders": [], "secrets": [{"path": 7}]}
                    ]
                }
            ),
            "the probe's mounts are not",
        ),
        (
            lambda d: (
                d
                | {
                    "mounts": [
                        {"mount": "m", "version": "2", "folders": [], "secrets": [{"path": "a b"}]}
                    ]
                }
            ),
            "the probe's mounts are not",
        ),
        (
            lambda d: (
                d
                | {
                    "mounts": [
                        {"mount": "m", "version": "2", "folders": [], "secrets": [{"path": "a/"}]}
                    ]
                }
            ),
            "the probe's mounts are not",
        ),
    ],
)
def test_a_record_that_is_not_what_keylineage_wrote_is_refused(
    state, change, message, tmp_path, capfd
):
    path = tmp_path / "probe.json"
    path.write_text(json.dumps(change(probed())))
    if "kind" not in message and "this is not" not in message:
        with pytest.raises(ValueError) as caught:
            load(str(path))
        assert message in str(caught.value)
    with pytest.raises(ValueError) as caught:
        probes.load(str(path))
    assert message in str(caught.value)

    assert main(["scan", str(tmp_path), "--probe", str(path)]) == 1
    assert message in capfd.readouterr().err


def test_the_readers_own_check_of_what_it_is_given(state, tmp_path):
    path = tmp_path / "probe.json"
    for document in (
        ["x"],
        {"$keylineage": "probe", "kind": "databricks-secret-scopes"},
        {"$keylineage": "graph", "kind": "vault-kv"},
    ):
        path.write_text(json.dumps(document))
        with pytest.raises(ValueError, match="this is not a keylineage probe of Vault KV mounts"):
            load(str(path))


def test_a_record_that_is_too_large_is_refused_by_either_reader(state, tmp_path, monkeypatch):
    path = tmp_path / "probe.json"
    path.write_text(to_json(probed()))
    monkeypatch.setattr(vault_module, "MAX_OUTPUT_BYTES", 10)
    with pytest.raises(ValueError, match="the probe file is too large"):
        load(str(path))
    monkeypatch.setattr("keylineage.probe.MAX_OUTPUT_BYTES", 10)
    with pytest.raises(ValueError, match="the probe file is too large"):
        probes.load(str(path))


# --- The record joined into a scan --------------------------------------------------------------------

STORE = """
apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata: {name: vault}
spec:
  provider:
    vault: {server: "https://vault.example.com", path: secret, version: v2}
"""
EXTERNAL_SECRET = """
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata: {name: app}
spec:
  secretStoreRef: {name: vault, kind: SecretStore}
  data:
    - secretKey: password
      remoteRef: {key: app/db, property: password}
    - secretKey: gone
      remoteRef: {key: app/missing}
    - secretKey: hidden
      remoteRef: {key: locked/thing}
"""
POD = """
apiVersion: v1
kind: Pod
metadata:
  name: api
  annotations:
    vault.hashicorp.com/agent-inject-secret-token: "secret/data/app/team/token"
    vault.hashicorp.com/agent-inject-secret-short: "secret/top"
    vault.hashicorp.com/agent-inject-secret-old: "legacy/batch"
    vault.hashicorp.com/agent-inject-secret-elsewhere: "other-mount/data/x"
spec:
  containers:
    - name: api
      env:
        - name: DB_PASSWORD
          valueFrom:
            secretKeyRef: {name: app, key: password}
"""


def joined(
    state: Path, tmp_path: Path, files: dict[str, str], avp_backend: str = "", **options
) -> dict:
    record = tmp_path / "vault.json"
    record.write_text(to_json(probed(**options)))
    return scan(
        write_tree(tmp_path / "repo", files), probes=[load(str(record))], avp_backend=avp_backend
    )


def gaps(document: dict) -> list[tuple[str, str]]:
    return [
        (g["kind"], g["node"])
        for g in document["gaps"]
        if g["kind"] not in ("no-source-read", "no-consumer-read")
    ]


def test_references_of_every_form_meet_the_secret_the_probe_listed(state, tmp_path):
    document = joined(
        state,
        tmp_path,
        {"store.yaml": STORE, "es.yaml": EXTERNAL_SECRET, "pod.yaml": POD},
        metadata=True,
    )

    assert sorted((e["src"], e["dst"]) for e in edges(document, "in-secret")) == [
        # A mount and a key, with a field: the field is of the secret the probe listed.
        ("vault:[secret]app/db#password", "vault:[secret]app/db"),
        # A version 1 path is the mount and then the secret.
        ("vault:legacy/batch", "vault:[legacy]batch"),
        # A version 2 path with `data/`, as the API has it.
        ("vault:secret/data/app/team/token", "vault:[secret]app/team/token"),
        # A version 2 path without it can only be the short form of the same secret.
        ("vault:secret/top", "vault:[secret]top"),
    ]
    assert gaps(document) == [
        ("not-in-store", "vault:[secret]app/missing"),
        ("not-visible", "vault:[secret]locked/thing"),
        ("no-reference-read", "vault:[secret]app/old-db"),
    ]
    (unused,) = [g for g in document["gaps"] if g["kind"] == "no-reference-read"]
    assert unused == {
        "kind": "no-reference-read",
        "node": "vault:[secret]app/old-db",
        "detail": "stored; nothing read references it",
        "written": "2021-03-04T05:06:07Z",
    }
    # A reference to a mount the probe did not ask says nothing either way.
    assert "vault:other-mount/data/x" in node_ids(document) and not any(
        "other-mount" in g["node"] for g in document["gaps"]
    )


def test_a_key_written_with_a_leading_slash_meets_the_secret_it_names_and_leaves_none_dead(
    state, tmp_path
):
    # `remoteRef.key: /app/old-db` names app/old-db: unjoined, that secret would be a dead candidate `clean` may delete.
    written = EXTERNAL_SECRET.replace(
        "remoteRef: {key: app/db, property: password}",
        "remoteRef: {key: /app/old-db, property: password}",
    )
    document = joined(state, tmp_path, {"store.yaml": STORE, "es.yaml": written}, metadata=True)
    assert ("vault:[secret]/app/old-db#password", "vault:[secret]app/old-db") in [
        (e["src"], e["dst"]) for e in edges(document, "in-secret")
    ]
    assert not any(
        node.endswith("app/old-db") or "/app/old-db" in node for _, node in gaps(document)
    )
    # With no mount written, the same: what it could mean is not called unreferenced.
    assert ("no-reference-read", "vault:[secret]app/old-db") in gaps(
        joined(state, tmp_path, {"es.yaml": EXTERNAL_SECRET}, metadata=True)
    )
    # A library's default mount: hvac reads under whichever mount it is given, here none.
    unmounted = 'import hvac\nclient = hvac.Client()\nclient.secrets.kv.v2.read_secret_version(path="/app/old-db")\n'
    document = joined(state, tmp_path, {"app.py": unmounted}, metadata=True)
    assert "vault:[]/app/old-db" in node_ids(document)
    assert ("no-reference-read", "vault:[secret]app/old-db") not in gaps(document)


def test_each_mount_and_each_listed_secret_is_in_the_graph_with_what_the_probe_learned(
    state, tmp_path
):
    document = joined(state, tmp_path, {"pod.yaml": POD}, metadata=True)

    mounts = {n["id"]: n["attrs"] for n in document["nodes"] if n["kind"] == "vault-mount"}
    assert mounts == {
        "vault-mount:legacy": {
            "mount": "legacy",
            "kv_version": "1",
            "outcome": "listed",
            "server": "prod",
            "address": "https://127.0.0.1:8200",
            "namespace": "/",
            "asked_at": "2026-11-27T12:00:02Z",
        },
        "vault-mount:secret": {
            "mount": "secret",
            "kv_version": "2",
            "outcome": "listed",
            "server": "prod",
            "address": "https://127.0.0.1:8200",
            "namespace": "/",
            "asked_at": "2026-11-27T12:00:03Z",
        },
    }
    in_mount = {e["src"]: e for e in edges(document, "in-mount")}
    assert sorted(in_mount) == [
        "vault:[legacy]batch",
        "vault:[secret]app/db",
        "vault:[secret]app/old-db",
        "vault:[secret]app/team/token",
        "vault:[secret]top",
    ]
    assert in_mount["vault:[secret]app/db"]["attrs"] == {
        "created_at": "2024-01-02T03:04:05.123456Z",
        "updated_at": "2026-10-01T00:00:00Z",
        "versions": "3",
    }
    assert in_mount["vault:[secret]app/db"]["evidence"] == [
        {
            "file": "vault.json",
            "line": 1,
            "reader": "probe.vault-kv",
            "text": "listed 2026-11-27T12:00:03Z",
        }
    ]
    assert (
        in_mount["vault:[secret]top"]["attrs"] == {}
        and in_mount["vault:[legacy]batch"]["dst"] == "vault-mount:legacy"
    )
    assert document["probes"] == [
        {
            "kind": "vault-kv",
            "file": "vault.json",
            "of": "prod",
            "as": "ldap-operator",
            "finished_at": "2026-11-27T12:00:11Z",
            "complete": True,
        }
    ]
    assert "PLANTED" not in to_json(document)


def test_a_mount_is_in_the_graph_even_when_nothing_in_it_could_be_listed(state, tmp_path):
    (state / "denied").write_text("secret \n")
    document = joined(
        state, tmp_path, {"store.yaml": STORE, "es.yaml": EXTERNAL_SECRET}, mounts=["secret"]
    )

    assert [
        (n["id"], n["attrs"]["outcome"]) for n in document["nodes"] if n["kind"] == "vault-mount"
    ] == [("vault-mount:secret", "not-listed")]
    assert gaps(document) == [
        ("not-visible", "vault:[secret]app/db#password"),
        ("not-visible", "vault:[secret]app/missing"),
        ("not-visible", "vault:[secret]locked/thing"),
    ]


def test_a_reference_under_a_folder_that_was_not_asked_is_not_probed(state, tmp_path):
    document = joined(
        state,
        tmp_path,
        {"store.yaml": STORE, "es.yaml": EXTERNAL_SECRET},
        mounts=["secret"],
        max_requests=1,
    )

    assert gaps(document) == [
        ("not-probed", "vault:[secret]app/db#password"),
        ("not-probed", "vault:[secret]app/missing"),
        ("not-probed", "vault:[secret]locked/thing"),
        ("no-reference-read", "vault:[secret]top"),
    ]


def test_a_mount_whose_version_is_not_known_joins_a_mount_and_key_and_no_path(state, tmp_path):
    (state / "mounts.json").unlink()
    document = joined(
        state,
        tmp_path,
        {"store.yaml": STORE, "es.yaml": EXTERNAL_SECRET, "pod.yaml": POD},
        mounts=["secret"],
    )

    assert sorted((e["src"], e["dst"]) for e in edges(document, "in-secret")) == [
        ("vault:[secret]app/db#password", "vault:[secret]app/db")
    ]
    # The paths are not called absent, and the secrets they may name are neither referenced nor dead (the review of 2026-11-29).
    assert ("version-not-known", "vault:[secret]app/team/token") in gaps(document) and not any(
        node.startswith("vault:secret/") for _, node in gaps(document)
    )
    (gap,) = [g for g in document["gaps"] if g["node"] == "vault:[secret]app/team/token"]
    assert (
        gap["detail"]
        == "stored; the probe did not learn its mount's KV version, so a path that may mean it was not joined: vault:secret/data/app/team/token"
    )
    # A secret no path may mean is still dead, and a placeholder whose backend was not stated means nothing here.
    assert ("no-reference-read", "vault:[secret]app/old-db") in gaps(document)
    avp = joined(
        state, tmp_path, {"a.yaml": "a: <path:secret/data/app/old-db#k>\n"}, mounts=["secret"]
    )
    assert ("no-reference-read", "vault:[secret]app/old-db") in gaps(avp)
    told = joined(
        state,
        tmp_path,
        {"a.yaml": "a: <path:secret/data/app/old-db#k>\n"},
        "vault",
        mounts=["secret"],
    )
    assert ("version-not-known", "vault:[secret]app/old-db") in gaps(told)


def test_the_longest_mount_that_starts_a_path_is_the_one_it_is_read_against(state, tmp_path):
    (state / "mounts.json").write_text(
        json.dumps(
            {
                "data": {
                    "secret": {
                        "team/": {"type": "kv"},
                        "team/kv/": {"type": "kv", "options": {"version": "2"}},
                    }
                }
            }
        )
    )
    (state / "tree.json").write_text(
        json.dumps({"team": {"": ["kv/"], "kv/": ["data"]}, "team/kv": {"": ["app"]}})
    )
    pod = POD.replace("secret/data/app/team/token", "team/kv/data/app").replace(
        "secret/top", "team/other"
    )
    document = joined(state, tmp_path, {"pod.yaml": pod})

    assert ("vault:team/kv/data/app", "vault:[team/kv]app") in [
        (e["src"], e["dst"]) for e in edges(document, "in-secret")
    ]
    assert gaps(document) == [
        ("not-in-store", "vault:team/other"),
        ("no-reference-read", "vault:[team]kv/data"),
    ]


def test_code_that_reads_a_mount_and_a_path_is_the_listed_secret_itself(state, tmp_path):
    code = 'import hvac\nclient = hvac.Client()\nclient.secrets.kv.v2.read_secret_version(path="app/db", mount_point="secret")\n'
    document = joined(state, tmp_path, {"app.py": code}, mounts=["secret"])

    # The same node: nothing to point at, and it is not called unreferenced.
    assert edges(document, "in-secret") == [] and (
        "no-reference-read",
        "vault:[secret]app/db",
    ) not in gaps(document)
    assert [e["src"] for e in edges(document, "reads", "vault:[secret]app/db")] == ["file:app.py"]


AVP = "apiVersion: v1\nkind: Secret\nmetadata: {name: providers}\nstringData:\n  db: <path:secret/data/app/db#password>\n  gone: <path:secret/data/app/nope#x>\n"


def test_a_placeholder_whose_backend_was_not_stated_is_neither_a_reference_nor_none(
    state, tmp_path
):
    document = joined(state, tmp_path, {"secret.yaml": AVP}, mounts=["secret"])

    assert edges(document, "in-secret") == []
    assert gaps(document) == [
        ("backend-not-stated", "vault:[secret]app/db"),
        ("no-reference-read", "vault:[secret]app/old-db"),
        ("no-reference-read", "vault:[secret]app/team/token"),
        ("no-reference-read", "vault:[secret]top"),
    ]


def test_a_placeholder_is_joined_once_the_scan_is_told_the_plugin_reads_from_vault(state, tmp_path):
    document = joined(state, tmp_path, {"secret.yaml": AVP}, avp_backend="vault", mounts=["secret"])

    assert [(e["src"], e["dst"]) for e in edges(document, "in-secret")] == [
        ("avp:secret/data/app/db#password", "vault:[secret]app/db")
    ]
    assert gaps(document)[:1] == [("not-in-store", "avp:secret/data/app/nope#x")] and (
        "backend-not-stated",
        "vault:[secret]app/db",
    ) not in gaps(document)
    with pytest.raises(ValueError, match="can be stated as vault, or not stated"):
        scan(str(tmp_path), avp_backend="aws")


def test_one_probe_of_each_kind_and_no_two_of_one(state, tmp_path):
    record = probed(mounts=["secret"]) | {"file": "vault.json"}
    scopes = {
        "$keylineage": "probe",
        "kind": "databricks-secret-scopes",
        "workspace": "ws",
        "scopes": [],
        "complete": True,
    }
    document = scan(write_tree(tmp_path / "repo", {"pod.yaml": POD}), probes=[record, scopes])

    # Listed by kind, whatever order they were given in (the second audit, contracts).
    assert [p["kind"] for p in document["probes"]] == [
        "databricks-secret-scopes",
        "vault-kv",
    ] and document["probes"][0]["of"] == "ws"
    with pytest.raises(ValueError, match="of Vault one for each server and namespace"):
        scan(str(tmp_path / "repo"), probes=[record, record])
    unaddressed = record | {"address": ""}
    with pytest.raises(ValueError, match="cannot be told apart from another probe of its kind"):
        scan(str(tmp_path / "repo"), probes=[unaddressed, record | {"address": "https://b"}])


def test_a_mount_with_no_record_of_its_top_folder_counts_as_not_asked(state, tmp_path):
    record = {
        "kind": "vault-kv",
        "server": "prod",
        "mounts": [
            {"mount": "secret", "version": "2", "folders": [], "secrets": []},
            {"mount": "not plain!", "version": "2", "folders": [], "secrets": []},
        ],
    }
    document = scan(
        write_tree(tmp_path / "repo", {"store.yaml": STORE, "es.yaml": EXTERNAL_SECRET}),
        probes=[record],
    )

    assert node_ids(document, "vault-mount") == ["vault-mount:secret"]
    assert [n["attrs"]["outcome"] for n in document["nodes"] if n["kind"] == "vault-mount"] == [
        "not-asked"
    ]
    assert {kind for kind, _ in gaps(document)} == {"not-probed"}


def test_the_join_shows_in_the_summary_the_diagram_and_the_page(state, tmp_path):
    (state / "denied").write_text("legacy \n")
    document = joined(
        state, tmp_path, {"store.yaml": STORE, "es.yaml": EXTERNAL_SECRET, "pod.yaml": POD}
    )

    text = graph_summary(document)
    assert "  vault-mount:secret\n      in-mount  <-  vault:[secret]app/db   vault.json:1\n" in text
    assert (
        "  not-in-store  vault:[secret]app/missing: referenced; its folder was listed and has no such secret\n"
        in text
    )
    chart = markdown(document, "t")
    assert (
        'subgraph vault_mounts["Vault KV mounts"]' in chart
        and '["secret"]' in chart
        and '["legacy (not-listed)"]' in chart
    )
    assert "-.->" in chart and "in-mount" not in chart.split("```")[1]
    assert '"vault-mount"' in page(document, "t")


# --- The commands ------------------------------------------------------------------------------------


def test_the_probe_command_writes_its_record_and_a_scan_joins_it(state, tmp_path, capfd):
    repo = write_tree(
        tmp_path / "repo", {"store.yaml": STORE, "es.yaml": EXTERNAL_SECRET, "pod.yaml": POD}
    )
    record = tmp_path / "repo" / "vault.json"

    assert (
        main(
            [
                "probe",
                "vault-kv",
                "--out",
                str(record),
                "--server",
                "prod",
                "--pause",
                "0",
                "--metadata",
            ]
        )
        == 0
    )
    printed = capfd.readouterr().out
    assert printed.startswith(
        "prod at https://127.0.0.1:8200 (vault-kv) as ldap-operator: 2 mounts, 5 secrets, 4 folders listed, 1 not listed, 0 not asked\n"
    )
    written = json.loads(record.read_text())
    assert (
        written["requests"] == 9
        and written["metadata"] is True
        and "PLANTED" not in record.read_text()
    )
    # The program was run as the documentation gives each command, and never for a value.
    log = [json.loads(line) for line in (state / "log").read_text().splitlines()]
    assert log[0] == ["read", "-field=display_name", "auth/token/lookup-self"] and all(
        words[0] in ("read", "kv") and "get" not in words[:2] for words in log
    )

    assert main(["scan", repo, "--probe", str(record), "--json", "-"]) == 0
    graph = json.loads(capfd.readouterr().out)
    assert ("no-reference-read", "vault:[secret]app/old-db") in gaps(graph)
    # The record lies inside the tree that was scanned, and is passed over as keylineage's own.
    assert {
        "file": "vault.json",
        "kind": "keylineage-output",
        "detail": "a document keylineage wrote; not read as input",
    } in graph["notes"]


def test_an_out_that_cannot_be_written_is_refused_before_the_first_request(state, tmp_path, capfd):
    assert (
        main(["probe", "vault-kv", "--pause", "0", "--out", str(tmp_path / "no" / "x.json")]) == 1
    )

    assert "No such file or directory" in capfd.readouterr().err
    assert not (state / "log").exists()  # not one vault command was run
    kept = tmp_path / "kept.json"
    kept.write_text("an earlier record")
    assert (
        main(["probe", "vault-kv", "--pause", "0", "--out", str(kept), "--mount", "bad mount"]) == 1
    )
    assert kept.read_text() == "an earlier record"  # the check does not empty it


def test_the_probe_command_takes_mounts_a_bound_and_says_when_it_is_not_complete(
    state, tmp_path, capfd
):
    record = tmp_path / "vault.json"
    assert (
        main(
            ["probe", "vault-kv", "--out", str(record), "--mount", "secret", "--max-requests", "2"]
        )
        == INCOMPLETE
    )
    assert (
        "  problem: stopped at max-requests (2); the rest were not asked\n"
        in capfd.readouterr().out
    )
    written = json.loads(record.read_text())
    assert (
        [m["mount"] for m in written["mounts"]] == ["secret"]
        and written["pause_seconds"] == 1.0
        and written["server"] == "default"
    )

    assert main(["probe", "vault-kv", "--out", str(record), "--mount", "bad mount"]) == 1
    assert "is not a plain mount name" in capfd.readouterr().err
    (state / "who").unlink()
    assert main(["probe", "vault-kv", "--out", str(record)]) == INCOMPLETE
    assert "run: vault login" in capfd.readouterr().out


def test_the_real_runner_reaches_the_program_and_reports_one_that_is_missing(state, monkeypatch):
    document = probe_vault(
        "prod", run_tool, Clock().now, Clock().sleep, pause_seconds=0, mounts=["legacy"]
    )
    assert secrets(document, "legacy") == ["batch"]

    monkeypatch.setenv("PATH", "/nonexistent")
    assert probe_vault("prod", run_tool, Clock().now, Clock().sleep)["problems"] == [
        "vault is not installed or cannot be run"
    ]


# --- What Vault 2.2.2 itself printed (a development server, 2026-11-27), kept as the probe must read it -------

REAL_MOUNTS = json.dumps(
    {
        "request_id": "r", "lease_id": "", "renewable": False, "lease_duration": 0, "warnings": None,
        "data": {
            "auth": {"token/": {"type": "token"}},
            "secret": {
                "agent-registry/": {"type": "agent_registry", "options": None}, "cubbyhole/": {"type": "cubbyhole", "options": None},
                "empty/": {"type": "kv", "options": {"version": "2"}}, "identity/": {"type": "identity", "options": None},
                "kv1/": {"type": "kv", "options": {"version": "1"}}, "secret/": {"type": "kv", "options": {"version": "2"}},
                "sys/": {"type": "system", "options": None}, "team/kv/": {"type": "kv", "options": {"version": "2"}}, "transit/": {"type": "transit", "options": None},
            },
        },
    }
).encode()  # fmt: skip
REAL_DENIED = (
    "Error listing secret/metadata/gone: Error making API request.\n\nURL: GET http://127.0.0.1:8200/v1/secret/metadata/gone?list=true\n"
    "Code: 403. Errors:\n\n* 1 error occurred:\n\t* permission denied\n\n"
)
REAL_THROTTLED = 'Error making API request.\n\nURL: GET http://127.0.0.1:8200/v1/sys/internal/ui/mounts/secret\nCode: 429. Errors:\n\n* request path "sys/internal/ui/mounts/secret": rate limit quota exceeded\n'
REAL_METADATA = json.dumps(
    {
        "request_id": "r", "lease_id": "", "lease_duration": 0, "renewable": False, "mount_type": "kv", "warnings": None,
        "data": {
            "cas_required": False, "created_time": "2026-11-27T22:21:04.741195Z", "current_version": 3, "custom_metadata": {"owner": "PLANTED-META"}, "delete_version_after": "0s",
            "last_updated_by": {"actor": "token", "client_id": "PLANTED-CLIENT-ID", "operation": "update"}, "max_versions": 0, "oldest_version": 0, "updated_time": "2026-11-27T22:21:05.319439Z",
            "versions": {
                "1": {"created_by": {"client_id": "PLANTED-CLIENT-ID"}, "created_time": "2026-11-27T22:21:04.741195Z", "deleted_by": None, "deletion_time": "", "destroyed": False},
                "2": {"created_time": "2026-11-27T22:21:05.1Z", "deletion_time": "", "destroyed": False},
                "3": {"created_time": "2026-11-27T22:21:05.319439Z", "deletion_time": "{state}", "destroyed": False},
            },
        },
    }
)  # fmt: skip


def real_tool(
    listings: dict[tuple[str, str], tuple[int, bytes, str]],
    who: bytes = b"token\n",
    metadata: str = "",
):
    """A runner that answers as the real tool did: by mount and folder for a listing, and one metadata answer for every secret."""

    def run(argv):
        argv = tuple(argv)
        if argv == vault_module.WHO:
            return 0, who, ""
        if argv == vault_module.MOUNTS:
            return 0, REAL_MOUNTS, ""
        mount = next(word.removeprefix("-mount=") for word in argv if word.startswith("-mount="))
        if "metadata" in argv:
            return 0, REAL_METADATA.replace("{state}", metadata).encode(), ""
        return listings.get((mount, argv[-1]), (2, b"{}\n", ""))

    return run


def test_the_real_tools_answers_are_read_as_they_were_given():
    listed = lambda *names: (0, json.dumps(list(names), indent=2).encode() + b"\n", "")  # noqa: E731
    run = real_tool(
        {
            ("secret", "/"): listed("app", "app/", "gone/", "legacy", "odd name", "svc:prod"),
            ("secret", "app/"): listed("orders/"),
            ("secret", "app/orders/"): listed("api", "db"),
            ("secret", "gone/"): (2, b"", REAL_DENIED),
            ("kv1", "/"): listed("old/", "top"),
            ("kv1", "old/"): listed("thing"),
            ("team/kv", "/"): listed("x/"),
            ("team/kv", "x/"): listed("y"),
        }
    )
    document = vault_module.probe_vault(
        "dev", run, Clock().now, Clock().sleep, pause_seconds=0, metadata=True
    )
    assert (document["as"], document["complete"], document["problems"]) == ("token", True, [])
    assert [
        (m["mount"], m["version"], m["names_not_plain"], [s["path"] for s in m["secrets"]])
        for m in document["mounts"]
    ] == [
        ("empty", "2", 0, []),
        ("kv1", "1", 0, ["old/thing", "top"]),
        ("secret", "2", 2, ["app", "app/orders/api", "app/orders/db", "legacy"]),
        ("team/kv", "2", 0, ["x/y"]),
    ]
    by_mount = {
        m["mount"]: {f["path"]: (f["outcome"], f["exit_code"], f["said"]) for f in m["folders"]}
        for m in document["mounts"]
    }
    # A mount with nothing in it answers `{}` with exit code 2 and no complaint: it was listed, and it is empty.
    assert by_mount["empty"] == {"": ("listed", 2, "")}
    assert by_mount["secret"]["gone/"] == (
        "not-listed",
        2,
        "Error listing secret/metadata/gone: Error making API request. URL: GET http://127.0.0.1:8200/v1/secret/metadata/gone?list=true Code: 403. Errors: * 1 error occurred: * permission denied",
    )
    api = next(s for m in document["mounts"] for s in m["secrets"] if s["path"] == "app/orders/api")
    assert api == {
        "path": "app/orders/api",
        "created_at": "2026-11-27T22:21:04.741195Z",
        "updated_at": "2026-11-27T22:21:05.319439Z",
        "current_version": 3,
        "versions": 3,
        "state": "",
        "said": "",
        "credential": "",
    }
    assert "PLANTED" not in to_json(document) and "client_id" not in to_json(document)


@pytest.mark.parametrize(
    ("answer", "outcome"),
    [
        ((2, b"{}\n", ""), "listed"),
        ((2, b" {} ", " \n"), "listed"),
        ((2, b"{}\n", "Error listing: permission denied"), "not-listed"),
        ((1, b"{}\n", ""), "not-listed"),
        ((2, b"", ""), "not-listed"),
        ((2, b"[]", ""), "not-listed"),
        ((2, b'{"errors": []}', ""), "not-listed"),
        ((0, b"{}\n", ""), "listed"),
        ((0, b"[]\n", ""), "listed"),
    ],
)
def test_only_the_tools_own_empty_answer_is_an_empty_listing(answer, outcome):
    document = vault_module.probe_vault(
        "dev",
        real_tool({("secret", "/"): answer}),
        Clock().now,
        Clock().sleep,
        pause_seconds=0,
        mounts=["secret"],
    )
    (folder,) = document["mounts"][0]["folders"]
    assert folder["outcome"] == outcome and document["mounts"][0]["secrets"] == []


def test_a_throttled_request_as_the_real_server_words_it_stops_the_probe():
    document = vault_module.probe_vault(
        "dev",
        real_tool({("empty", "/"): (2, b"", REAL_THROTTLED)}),
        Clock().now,
        Clock().sleep,
        pause_seconds=0,
    )
    assert document["complete"] is False and document["problems"] == [
        "stopped: the server said to slow down; the rest were not asked"
    ]
    assert [f["outcome"] for m in document["mounts"] for f in m["folders"]] == ["not-asked"] * 4


@pytest.mark.parametrize(
    ("deletion_time", "state"), [("", ""), ("2026-11-27T22:21:05.378988Z", "deleted")]
)
def test_a_reference_to_a_secret_whose_latest_version_is_gone_is_broken_and_an_unreferenced_one_says_its_state(
    tmp_path, deletion_time, state
):
    listed = (0, b'["kept", "other"]', "")
    record = vault_module.probe_vault(
        "dev",
        real_tool({("secret", "/"): listed}, metadata=deletion_time),
        Clock().now,
        Clock().sleep,
        pause_seconds=0,
        mounts=["secret"],
        metadata=True,
    )
    (tmp_path / "vault.json").write_text(to_json(record))
    root = write_tree(
        tmp_path / "tree", {"values.yaml": "KEPT: <path:secret/data/kept#password>\n"}
    )
    document = scan(
        root, probes=[vault_module.load(str(tmp_path / "vault.json"))], avp_backend="vault"
    )
    found = {(g["kind"], g["node"]): g for g in document["gaps"]}
    assert (("version-gone", "avp:secret/data/kept#password") in found) == bool(state)
    assert found[("no-reference-read", "vault:[secret]other")].get("state", "") == state
    text = audit(document)
    if state:
        assert (
            found[("version-gone", "avp:secret/data/kept#password")]["detail"]
            == "referenced; the secret is listed and its latest version is deleted, so there is nothing to read"
        )
        assert (
            "  Referenced, and the latest version of the secret is deleted or destroyed (1)\n    avp:secret/data/kept#password   values.yaml:1\n"
            in text
        )
        assert (
            "    vault:[secret]other   last written 2026-11-27T22:21:05.319439Z   latest version deleted   vault.json:1\n"
            in text
        )
    else:
        assert (
            "latest version" not in text
            and "1 store entry in use, 1 dead candidate, 0 broken references" in text
        )


@pytest.mark.parametrize(
    ("given", "recorded"),
    [
        ("https://vault.example.com:8200/", "https://vault.example.com:8200"),
        ("http://127.0.0.1:8200", "http://127.0.0.1:8200"),
        ("", "https://127.0.0.1:8200"),
        # Not a plain address (a login in it, or not an address at all): not recorded, so nothing can be removed by it.
        ("https://user:pass@vault.example.com", ""),
        ("vault.example.com", ""),
    ],
)
def test_the_server_the_tool_asks_is_recorded_when_it_is_a_plain_address(given, recorded):
    # The address is recorded before anything is asked: here the tool is not even there.
    document = probed(NOT_INSTALLED, environ={"VAULT_ADDR": given})
    assert document["address"] == recorded


def test_a_record_with_an_address_that_is_not_plain_is_refused_and_one_with_none_is_read(tmp_path):
    record = probed(NOT_INSTALLED)
    path = tmp_path / "vault.json"
    path.write_text(json.dumps(record | {"address": "https://user:pass@vault.example.com"}))
    with pytest.raises(ValueError, match="address is not a plain address"):
        load(str(path))
    path.write_text(json.dumps(record | {"address": 8200}))
    with pytest.raises(ValueError, match="address is not a plain address"):
        load(str(path))
    del record["address"]
    path.write_text(json.dumps(record))
    assert "address" not in load(str(path))
    assert summary(record).startswith("prod (vault-kv): 0 mounts")


@pytest.mark.parametrize(
    ("environ", "address", "namespace"),
    [
        # The tool puts VAULT_AGENT_ADDR before VAULT_ADDR (Vault 2.2.2): the agent is what was asked.
        (
            {
                "VAULT_AGENT_ADDR": "http://127.0.0.1:8100",
                "VAULT_ADDR": "https://vault.example.com",
            },
            "http://127.0.0.1:8100",
            "",
        ),
        (
            {"VAULT_AGENT_ADDR": "", "VAULT_ADDR": "https://vault.example.com"},
            "https://vault.example.com",
            "",
        ),
        # A namespace is read with its slashes trimmed, as Vault reads it; with none, the root one.
        ({"VAULT_NAMESPACE": "/team/ml/"}, "https://127.0.0.1:8200", "team/ml"),
        ({"VAULT_NAMESPACE": "/"}, "https://127.0.0.1:8200", ""),
        # Not a plain namespace: not recorded, so the namespace asked is not known.
        ({"VAULT_NAMESPACE": "team ml"}, "https://127.0.0.1:8200", None),
    ],
)
def test_the_agent_the_tool_asks_and_the_namespace_are_recorded(environ, address, namespace):
    document = probed(NOT_INSTALLED, environ=environ)
    assert document["address"] == address
    assert document.get("namespace") == namespace


def test_a_record_with_a_namespace_that_is_not_plain_is_refused_and_the_summary_names_one(tmp_path):
    record = probed(NOT_INSTALLED, environ={"VAULT_NAMESPACE": "team"})
    assert summary(record).startswith(
        "prod at https://127.0.0.1:8200 in namespace team (vault-kv): 0 mounts"
    )
    path = tmp_path / "vault.json"
    for written in ("team ml", ["team"]):
        path.write_text(json.dumps(record | {"namespace": written}))
        with pytest.raises(ValueError, match="namespace is not a plain namespace"):
            load(str(path))


def test_a_record_read_back_with_a_part_that_is_a_dot_or_two_is_refused_or_its_mount_left_out(
    state, tmp_path
):
    # A probe record is a file like any other (the review of 2026-11-29).
    record = probed(mounts=["secret"])
    path = tmp_path / "vault.json"
    for mount in record["mounts"]:
        mount["folders"].append(
            {
                "path": "../",
                "outcome": "listed",
                "said": "",
                "asked_at": "",
                "command": [],
                "exit_code": 0,
            }
        )
    path.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="mounts are not as keylineage writes them"):
        load(str(path))
    # A mount named with one is kept in the record, as one that is not plain is, and joins nothing.
    record = probed(mounts=["secret"])
    record["mounts"][0]["mount"] = "secret/.."
    path.write_text(json.dumps(record))
    document = scan(write_tree(tmp_path / "repo", {"a.yaml": "a: 1\n"}), probes=[load(str(path))])
    assert not any(
        node["id"].startswith("vault:[secret/..]") or node["id"] == "vault-mount:secret/.."
        for node in document["nodes"]
    )
