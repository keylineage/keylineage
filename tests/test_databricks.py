"""Databricks: the slow probe of secret scopes, its record joined into a scan, and the token recipe."""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from conftest import write_tree
from fake_databricks import NEW_TOKEN_ID, OTHER_RUN_TOKEN_ID, SECRET

from keylineage import copies
from keylineage import probe as probe_module
from keylineage.audit import audit
from keylineage.cli import INCOMPLETE, main
from keylineage.diagram import markdown
from keylineage.probe import load, probe_scopes, run_tool, summary
from keylineage.report import summary as graph_summary
from keylineage.rotate import databricks, recipes
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import Plan, PlanError, Step, choose, from_document, render
from keylineage.rotate.run import NOTHING_MADE, NOTHING_TO_UNDO, execute
from keylineage.rotate.stores import Store, parse
from keylineage.scan import scan, to_json
from keylineage.ui import rotations

OLD_TOKEN = "0123456789abcdef" * 4
ME = json.dumps({"userName": "operator@example.com", "id": "42"}).encode()
SCOPES = [
    {"name": "ml-scope", "backend_type": "DATABRICKS"},
    {"name": "locked-scope", "backend_type": "DATABRICKS"},
    {"name": "kv-scope", "backend_type": "AZURE_KEYVAULT",
     "keyvault_metadata": {"dns_name": "https://example-kv.vault.azure.net/", "resource_id": "/subscriptions/x/vaults/example-kv"}},
]  # fmt: skip
PROFILES = json.dumps({"profiles": [
    {"name": "other", "host": "https://other.cloud.databricks.com", "default": False},
    {"name": "ops@example.com", "host": "https://example-ws.cloud.databricks.com/", "workspace_id": "1234", "default": True},
]}).encode()  # fmt: skip
HOST = "example-ws.cloud.databricks.com"
ML_KEYS = [
    {"key": "pinecone-key", "last_updated_timestamp": 1764200000000},
    {"key": "unused-key", "last_updated_timestamp": 1700000000000},
]


class Tool:
    """Stands in for the databricks program inside this process, and keeps every command line."""

    def __init__(
        self,
        scopes: object = SCOPES,
        secrets: dict | None = None,
        denied: tuple = ("locked-scope",),
        slow: tuple = (),
    ) -> None:
        self.scopes, self.denied, self.slow = scopes, denied, slow
        self.secrets = {"ml-scope": ML_KEYS} if secrets is None else secrets
        self.calls: list[tuple[str, ...]] = []
        self.me: tuple[int, bytes, str] = (0, ME, "")
        self.profiles: tuple[int, bytes, str] = (0, PROFILES, "")

    def __call__(self, argv):
        self.calls.append(tuple(argv))
        if argv[1:3] == ("auth", "profiles"):
            return self.profiles
        if argv[1:3] == ("current-user", "me"):
            return self.me
        if argv[1:3] == ("secrets", "list-scopes"):
            if isinstance(self.scopes, tuple):
                return self.scopes
            return 0, json.dumps(self.scopes).encode(), ""
        scope = argv[3]
        if scope in self.slow:
            return 1, b"", "Error: RESOURCE_EXHAUSTED: Too many requests\n"
        if scope in self.denied:
            return (
                1,
                b"",
                f"Error: User operator@example.com does not have READ permission on scope {scope}\nmore\n",
            )
        found = self.secrets.get(scope, [])
        return (0, found, "") if isinstance(found, bytes) else (0, json.dumps(found).encode(), "")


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


def probed(tool: Tool, clock: Clock | None = None, **options) -> dict:
    clock = clock or Clock()
    return probe_scopes("example-ws", tool, clock.now, clock.sleep, **({"environ": {}} | options))


def outcomes(document: dict) -> list[tuple[str, str, str]]:
    return [(s["scope"], s["outcome"], s["said"]) for s in document["scopes"]]


# --- The probe ---------------------------------------------------------------------------------------


def test_every_scope_gets_a_record_readable_or_not_with_when_and_how_it_was_asked():
    tool, clock = Tool(), Clock()
    document = probed(tool, clock, pause_seconds=5)

    assert document == {
        "$keylineage": "probe",
        "schema": "1.1",
        "kind": "databricks-secret-scopes",
        "workspace": "example-ws",
        # The workspace is the one the default profile names, and every command is asked of it by that profile.
        "host": HOST, "workspace_id": "1234", "profile": "ops@example.com",
        "as": "operator@example.com",
        "started_at": "2026-11-27T12:00:01Z",
        "finished_at": "2026-11-27T12:00:15Z",
        "pause_seconds": 5,
        "complete": True,
        "problems": [],
        "scopes": [
            {
                "scope": "kv-scope", "backend_type": "AZURE_KEYVAULT",
                "keyvault_dns_name": "https://example-kv.vault.azure.net/", "keyvault_resource_id": "/subscriptions/x/vaults/example-kv",
                "outcome": "readable", "keys": [], "keys_not_plain": 0, "said": "",
                "asked_at": "2026-11-27T12:00:02Z", "exit_code": 0,
                "command": ["databricks", "secrets", "list-secrets", "kv-scope", "--output", "json", "--profile", "ops@example.com"],
            },
            {
                "scope": "locked-scope", "backend_type": "DATABRICKS", "keyvault_dns_name": "", "keyvault_resource_id": "",
                "outcome": "not-readable", "keys": [], "keys_not_plain": 0,
                # What the tool said, as it said it: its first line, and nothing made of it.
                "said": "Error: User operator@example.com does not have READ permission on scope locked-scope",
                "asked_at": "2026-11-27T12:00:08Z", "exit_code": 1,
                "command": ["databricks", "secrets", "list-secrets", "locked-scope", "--output", "json", "--profile", "ops@example.com"],
            },
            {
                "scope": "ml-scope", "backend_type": "DATABRICKS", "keyvault_dns_name": "", "keyvault_resource_id": "",
                "outcome": "readable",
                "keys": [{"key": "pinecone-key", "last_updated_ms": 1764200000000}, {"key": "unused-key", "last_updated_ms": 1700000000000}],
                "keys_not_plain": 0, "said": "", "asked_at": "2026-11-27T12:00:14Z", "exit_code": 0,
                "command": ["databricks", "secrets", "list-secrets", "ml-scope", "--output", "json", "--profile", "ops@example.com"],
            },
        ],
    }  # fmt: skip
    # One request at a time, with the pause between scopes and none before the first.
    assert clock.slept == [5, 5]


def test_the_probe_only_ever_lists_and_never_asks_for_a_value():
    tool = Tool()
    probed(tool, pause_seconds=0)

    assert [call[:3] for call in tool.calls] == [
        ("databricks", "auth", "profiles"),
        ("databricks", "current-user", "me"),
        ("databricks", "secrets", "list-scopes"),
        ("databricks", "secrets", "list-secrets"),
        ("databricks", "secrets", "list-secrets"),
        ("databricks", "secrets", "list-secrets"),
    ]
    assert tool.calls[0] == (
        "databricks",
        "auth",
        "profiles",
        "--skip-validate",
        "--output",
        "json",
    )
    assert all(
        call[-4:] == ("--output", "json", "--profile", "ops@example.com") for call in tool.calls[1:]
    )
    assert not any(
        word in call
        for call in tool.calls
        for word in ("get-secret", "put-secret", "delete-secret", "--string-value")
    )


def test_the_summary_counts_each_outcome_and_names_each_scope():
    assert summary(probed(Tool(), pause_seconds=0)) == (
        f"example-ws at {HOST} (databricks-secret-scopes) as operator@example.com: 3 scopes, 2 readable, 1 not readable, 0 not asked\n"
        "  readable     kv-scope: 0 keys\n"
        "  not-readable locked-scope: Error: User operator@example.com does not have READ permission on scope locked-scope\n"
        "  readable     ml-scope: 2 keys\n"
    )


def test_a_scope_whose_name_is_not_plain_is_recorded_and_never_put_on_a_command_line():
    tool = Tool(
        scopes=[{"name": "--profile evil"}, {"name": "ok"}, {"name": "a/b"}, {"name": "x\x1b[31m"}],
        denied=(),
    )
    document = probed(tool, pause_seconds=0)

    assert outcomes(document) == [
        (
            "--profile evil",
            "not-asked",
            "the scope's name is not plain, so it was not put on a command line",
        ),
        ("a/b", "not-asked", "the scope's name is not plain, so it was not put on a command line"),
        ("ok", "readable", ""),
        (
            "x [31m",
            "not-asked",
            "the scope's name is not plain, so it was not put on a command line",
        ),
    ]
    assert [call[3] for call in tool.calls if call[2] == "list-secrets"] == ["ok"]
    assert document["complete"]


def test_the_bound_on_scopes_stops_the_asking_and_names_what_was_left():
    tool, clock = Tool(scopes=[{"name": f"s{i}"} for i in range(5)], denied=()), Clock()
    document = probed(tool, clock, pause_seconds=1, max_scopes=2)

    assert [(s["scope"], s["outcome"]) for s in document["scopes"]] == [
        ("s0", "readable"), ("s1", "readable"), ("s2", "not-asked"), ("s3", "not-asked"), ("s4", "not-asked"),
    ]  # fmt: skip
    assert {s["said"] for s in document["scopes"][2:]} == {"over the bound of 2 scopes"}
    assert (
        document["problems"] == ["stopped at max-scopes (2); the rest were not asked"]
        and not document["complete"]
    )
    assert len([c for c in tool.calls if c[2] == "list-secrets"]) == 2 and clock.slept == [1]


def test_a_workspace_that_says_slow_down_is_obeyed_at_once():
    tool = Tool(scopes=[{"name": name} for name in ("a", "b", "c", "d")], denied=(), slow=("b",))
    document = probed(tool, pause_seconds=0)

    assert outcomes(document) == [
        ("a", "readable", ""),
        ("b", "not-asked", "Error: RESOURCE_EXHAUSTED: Too many requests"),
        ("c", "not-asked", "not asked: the workspace said to slow down"),
        ("d", "not-asked", "not asked: the workspace said to slow down"),
    ]
    assert document["problems"] == [
        "stopped: the workspace said to slow down; the rest were not asked"
    ]
    assert [call[3] for call in tool.calls if call[2] == "list-secrets"] == ["a", "b"]
    assert (
        summary(document)
        .splitlines()[0]
        .endswith("4 scopes, 1 readable, 0 not readable, 3 not asked")
    )


def test_replies_of_every_odd_shape_are_recorded_and_not_guessed_at():
    secrets = {
        "wrapped": {"secrets": [{"key": "k1", "last_updated_timestamp": 5}]},
        "odd-keys": [{"key": "ok"}, {"key": "has space"}, {"key": 7}, "text", {"key": "-dash"}, {"key": "late", "last_updated_timestamp": "soon"},
                     {"key": "flag", "last_updated_timestamp": True}, {"key": "ok", "last_updated_timestamp": 9}],
        "not-a-list": {"secrets": "nope"},
        "not-json": b"<html>",
        "empty-object": {},
    }  # fmt: skip
    scopes = {
        "scopes": [{"name": n} for n in secrets]
        + [
            {"name": "wrapped"},
            {"backend_type": "x"},
            "text",
            {"name": "kv", "keyvault_metadata": "odd"},
        ]
    }
    document = probed(Tool(scopes=scopes, secrets=secrets, denied=()), pause_seconds=0)
    found = {s["scope"]: s for s in document["scopes"]}

    assert found["wrapped"]["keys"] == [{"key": "k1", "last_updated_ms": 5}]
    # Sorted by name; a time that is not a whole number is no time; a name given twice keeps its last entry.
    assert found["odd-keys"]["keys"] == [
        {"key": "flag", "last_updated_ms": None},
        {"key": "late", "last_updated_ms": None},
        {"key": "ok", "last_updated_ms": 9},
    ]
    assert found["odd-keys"]["keys_not_plain"] == 4
    assert (found["not-a-list"]["outcome"], found["not-a-list"]["said"]) == (
        "not-readable",
        "the tool's reply is not a list",
    )
    assert (found["not-json"]["outcome"], found["not-json"]["said"]) == (
        "not-readable",
        "the tool's reply is not a list",
    )
    assert (found["empty-object"]["outcome"], found["empty-object"]["keys"]) == ("readable", [])
    assert found["kv"]["keyvault_dns_name"] == ""
    # A listed name appears once; entries with no name are a problem, by count.
    assert sorted(found) == ["empty-object", "kv", "not-a-list", "not-json", "odd-keys", "wrapped"]
    assert (
        document["problems"] == ["an entry in the scope list has no name"] * 2
        and not document["complete"]
    )


@pytest.mark.parametrize(
    ("me", "scopes", "problem"),
    [
        ((127, b"", "No such file or directory"), SCOPES, "databricks is not installed or cannot be run"),
        ((1, b"", "Error: default auth: cannot configure default credentials\n"), SCOPES,
         "could not tell who is logged in (Error: default auth: cannot configure default credentials); run: databricks auth login"),
        ((0, b"not json", ""), SCOPES, "could not tell who is logged in (exit code 0); run: databricks auth login"),
        ((0, b'["a list"]', ""), SCOPES, "could not tell who is logged in (exit code 0); run: databricks auth login"),
        ((0, b'{"userName": ""}', ""), SCOPES, "could not tell who is logged in (exit code 0); run: databricks auth login"),
        ((0, b'{"userName": 7}', ""), SCOPES, "could not tell who is logged in (exit code 0); run: databricks auth login"),
        ((0, b'{"userName": "a\\nb"}', ""), SCOPES, "could not tell who is logged in (exit code 0); run: databricks auth login"),
        # A name, and more than a who-am-I answer holds: not read at all.
        ((0, json.dumps({"userName": "operator@example.com", "padding": "x" * 70_000}).encode(), ""), SCOPES,
         "could not tell who is logged in (exit code 0); run: databricks auth login"),
        ((0, ME, ""), (1, b"", "Error: PERMISSION_DENIED\n"), "the scopes could not be listed (Error: PERMISSION_DENIED)"),
        ((0, ME, ""), (0, b"not json", ""), "the scopes could not be listed (exit code 0)"),
        ((0, ME, ""), (0, b'{"scopes": 3}', ""), "the scopes could not be listed (exit code 0)"),
        ((0, ME, ""), (124, b"", "no answer in time"), "the scopes could not be listed (no answer in time)"),
    ],
)  # fmt: skip
def test_a_probe_that_cannot_start_says_why_and_asks_nothing_more(me, scopes, problem):
    tool = Tool(scopes=scopes)
    tool.me = me
    document = probed(tool, pause_seconds=0)

    assert (
        document["problems"] == [problem] and document["scopes"] == [] and not document["complete"]
    )
    assert not any(call[2] == "list-secrets" for call in tool.calls)
    assert "finished_at" in document


def test_a_reply_too_large_to_be_a_list_of_names_is_refused(monkeypatch):
    monkeypatch.setattr(probe_module, "MAX_OUTPUT_BYTES", 400)
    tool = Tool(scopes=[{"name": f"scope-{n}"} for n in range(40)])
    document = probed(tool, pause_seconds=0)

    assert document["problems"] == ["the scopes could not be listed (exit code 0)"]


@pytest.mark.parametrize(
    "options",
    [
        dict(workspace="has space"),
        dict(workspace="-x"),
        dict(profile="-p"),
        dict(profile="a b"),
        dict(pause_seconds=-1),
        dict(pause_seconds=3601),
        dict(max_scopes=0),
        dict(max_scopes=100_001),
    ],
)
def test_options_out_of_range_are_refused(options):
    clock = Clock()
    arguments = dict(workspace="example-ws", pause_seconds=1.0, max_scopes=10) | options
    with pytest.raises(ValueError, match="must be"):
        probe_scopes(arguments.pop("workspace"), Tool(), clock.now, clock.sleep, **arguments)


# --- The probe as a program and as a file ------------------------------------------------------------------


@pytest.fixture
def dbx(tmp_path: Path, monkeypatch) -> Path:
    state = tmp_path / "dbx-state"
    for name in ("secrets", "store"):
        (state / name).mkdir(parents=True)
    (state / "me.json").write_bytes(ME)
    (state / "scopes.json").write_text(json.dumps({"scopes": SCOPES}))
    (state / "secrets" / "ml-scope.json").write_text(json.dumps(ML_KEYS))
    (state / "denied").write_text("locked-scope")
    (state / "tokens.json").write_text(
        json.dumps([{"token_id": OLD_TOKEN, "comment": "made by hand"}])
    )
    programs = tmp_path / "bin"
    programs.mkdir()
    for name in ("databricks", "aws"):
        program = programs / name
        program.write_text(
            f'#!/bin/sh\nexec {sys.executable} {Path(__file__).parent / f"fake_{name}.py"} "$@"\n'
        )
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
    aws = tmp_path / "aws-state"
    (aws / "stores").mkdir(parents=True)
    (aws / "keys.json").write_text("{}")
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_DBX", str(state))
    monkeypatch.setenv("FAKE_AWS", str(aws))
    return state


def test_the_probe_command_writes_its_record_and_a_scan_joins_it_to_the_references(
    dbx, tmp_path, capfd
):
    repo = tmp_path / "repo"
    write_tree(
        repo,
        {
            "jobs/job.json": """
            {"spark_env_vars": {
              "A": "{{secrets/ml-scope/pinecone-key}}",
              "B": "{{secrets/ml-scope/missing-key}}",
              "C": "{{secrets/locked-scope/db-password}}",
              "D": "{{secrets/ghost-scope/anything}}"
            }}
            """
        },
    )
    record = repo / "probe.json"

    assert (
        main(
            [
                "probe",
                "databricks-secret-scopes",
                "--out",
                str(record),
                "--workspace",
                "example-ws",
                "--pause",
                "0",
            ]
        )
        == 0
    )
    printed = capfd.readouterr().out
    assert printed.startswith(
        "example-ws at example-ws.cloud.databricks.com (databricks-secret-scopes) as operator@example.com: 3 scopes, 2 readable, 1 not readable, 0 not asked\n"
    )
    assert load(str(record))["file"] == "probe.json"

    assert main(["scan", str(repo), "--probe", str(record), "--json", "-"]) == 0
    graph = json.loads(capfd.readouterr().out)

    assert [(g["kind"], g["node"]) for g in graph["gaps"]] == [
        ("scope-not-listed", "databricks:ghost-scope/anything"),
        ("not-visible", "databricks:locked-scope/db-password"),
        ("not-in-store", "databricks:ml-scope/missing-key"),
        ("no-reference-read", f"databricks:[{HOST}]ml-scope/unused-key"),
    ]
    scopes = {n["id"]: n["attrs"] for n in graph["nodes"] if n["kind"] == "databricks-scope"}
    assert set(scopes) == {
        f"databricks-scope:[{HOST}]{name}" for name in ("kv-scope", "locked-scope", "ml-scope")
    }
    assert scopes[f"databricks-scope:[{HOST}]locked-scope"]["outcome"] == "not-readable"
    assert scopes[f"databricks-scope:[{HOST}]kv-scope"] == {
        "scope": "kv-scope", "host": HOST, "profile": "ops", "outcome": "readable", "workspace": "example-ws", "backend_type": "AZURE_KEYVAULT",
        "keyvault": "https://example-kv.vault.azure.net/", "asked_at": scopes[f"databricks-scope:[{HOST}]kv-scope"]["asked_at"],
    }  # fmt: skip
    # What the repository names is joined to the key the workspace holds; a key the scope lacks points at the scope.
    assert {(e["src"], e["dst"]) for e in graph["edges"] if e["kind"] == "in-secret"} == {
        ("databricks:ml-scope/pinecone-key", f"databricks:[{HOST}]ml-scope/pinecone-key")
    }
    in_scope = {(e["src"], e["dst"]): e for e in graph["edges"] if e["kind"] == "in-scope"}
    assert set(in_scope) == {
        ("databricks:locked-scope/db-password", f"databricks-scope:[{HOST}]locked-scope"),
        ("databricks:ml-scope/missing-key", f"databricks-scope:[{HOST}]ml-scope"),
        (f"databricks:[{HOST}]ml-scope/pinecone-key", f"databricks-scope:[{HOST}]ml-scope"),
        (f"databricks:[{HOST}]ml-scope/unused-key", f"databricks-scope:[{HOST}]ml-scope"),
    }
    # A key the probe listed carries the probe as its evidence, and when it was written; one it did not list has none.
    listed = in_scope[
        (f"databricks:[{HOST}]ml-scope/pinecone-key", f"databricks-scope:[{HOST}]ml-scope")
    ]
    assert [(e["file"], e["line"], e["reader"]) for e in listed["evidence"]] == [
        ("probe.json", 1, "probe.databricks-scopes")
    ]
    assert listed["evidence"][0]["text"].startswith("listed 20") and listed["attrs"] == {
        "updated_at": "2025-11-26T23:33:20Z"
    }
    assert (
        in_scope[("databricks:ml-scope/missing-key", f"databricks-scope:[{HOST}]ml-scope")][
            "evidence"
        ]
        == []
    )
    # The record lies in the tree it describes and is not read as a source of references.
    assert graph["files"] == {"read": 1} and [n["kind"] for n in graph["notes"]] == [
        "keylineage-output"
    ]


def joined(tmp_path: Path, references: list[str], document: dict) -> dict:
    lines = "".join(f"k{i}: '{{{{secrets/{ref}}}}}'\n" for i, ref in enumerate(references))
    (tmp_path / "job.yaml").write_text(lines, encoding="utf-8")
    return scan(str(tmp_path), probes=[document | {"file": "probe.json"}])


def test_what_a_probe_did_not_finish_is_not_taken_as_an_answer(tmp_path):
    tool = Tool(scopes=[{"name": name} for name in ("a", "b", "c")], denied=(), slow=("b",))
    graph = joined(tmp_path, ["a/k", "b/k", "c/k", "zzz/k"], probed(tool, pause_seconds=0))

    assert [(g["kind"], g["node"]) for g in graph["gaps"]] == [
        ("not-in-store", "databricks:a/k"),
        ("not-probed", "databricks:b/k"),
        ("not-probed", "databricks:c/k"),
        # The probe stopped early, so a scope missing from it is not said to be missing from the workspace.
    ]


def test_a_scan_with_a_probe_gives_the_same_bytes_each_time_and_draws_the_scopes(tmp_path):
    document = probed(Tool(), pause_seconds=0)
    first = joined(tmp_path, ["ml-scope/pinecone-key", "locked-scope/x"], document)

    assert to_json(first) == to_json(
        joined(tmp_path, ["ml-scope/pinecone-key", "locked-scope/x"], document)
    )
    page = markdown(first)
    assert '  subgraph databricks_scopes["Databricks secret scopes"]' in page
    assert '["locked-scope (not-readable)"]' in page and '["ml-scope"]' in page
    assert "A dotted line joins one key to its Secret or its scope." in page
    assert f"databricks-scope:[{HOST}]locked-scope" in graph_summary(first)
    assert (
        "  not-visible  databricks:locked-scope/x: referenced; the scope exists and this login could not read it"
        in graph_summary(first)
    )


def test_one_probe_at_most_since_a_reference_does_not_name_its_workspace(tmp_path, capfd):
    document = probed(Tool(), pause_seconds=0)
    with pytest.raises(ValueError, match="give one probe of each kind at most"):
        scan(str(tmp_path), probes=[document, document])

    record = tmp_path / "probe.json"
    record.write_text(to_json(document))
    assert main(["scan", str(tmp_path), "--probe", str(record), "--probe", str(record)]) == 1
    assert "give one probe" in capfd.readouterr().err


def test_an_incomplete_probe_has_its_own_exit_code(dbx, tmp_path, capfd):
    (dbx / "me.json").unlink()

    assert (
        main(["probe", "databricks-secret-scopes", "--out", str(tmp_path / "p.json")]) == INCOMPLETE
    )
    assert "  problem: could not tell who is logged in" in capfd.readouterr().out
    assert json.loads((tmp_path / "p.json").read_text())["complete"] is False
    assert (
        main(
            [
                "probe",
                "databricks-secret-scopes",
                "--out",
                str(tmp_path / "p.json"),
                "--workspace",
                "bad label",
            ]
        )
        == 1
    )


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: ["x"], "this is not a keylineage probe"),
        (lambda d: d | {"$keylineage": "graph"}, "this is not a keylineage probe"),
        (lambda d: d | {"kind": "vault-paths"}, "this is not a keylineage probe"),
        (lambda d: d | {"schema": "2.0"}, "the probe has schema '2.0'"),
        (lambda d: d | {"scopes": "x"}, "the probe's scopes are not as keylineage writes them"),
        (lambda d: d | {"scopes": [1]}, "the probe's scopes are not as keylineage writes them"),
        (
            lambda d: d | {"scopes": [{"scope": 1, "outcome": "readable", "keys": []}]},
            "the probe's scopes are not",
        ),
        (
            lambda d: d | {"scopes": [{"scope": "s", "outcome": "fine", "keys": []}]},
            "the probe's scopes are not",
        ),
        (
            lambda d: d | {"scopes": [{"scope": "s", "outcome": "readable", "keys": "x"}]},
            "the probe's scopes are not",
        ),
        (
            lambda d: (
                d | {"scopes": [{"scope": "s", "outcome": "readable", "keys": [{"key": "a b"}]}]}
            ),
            "the probe's scopes are not",
        ),
        (
            lambda d: d | {"scopes": [{"scope": "s", "outcome": "readable", "keys": [7]}]},
            "the probe's scopes are not",
        ),
    ],
)
def test_a_probe_file_that_is_not_what_keylineage_wrote_is_refused(
    change, message, tmp_path, capfd
):
    path = tmp_path / "probe.json"
    path.write_text(json.dumps(change(probed(Tool(), pause_seconds=0))))
    with pytest.raises(ValueError) as caught:
        load(str(path))
    assert message in str(caught.value)

    assert main(["scan", str(tmp_path), "--probe", str(path)]) == 1
    assert message in capfd.readouterr().err


def test_a_probe_file_that_is_too_large_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "probe.json"
    path.write_text(to_json(probed(Tool(), pause_seconds=0)))
    monkeypatch.setattr(probe_module, "MAX_OUTPUT_BYTES", 10)
    with pytest.raises(ValueError, match="the probe file is too large"):
        load(str(path))


def test_the_tool_is_run_without_a_prompt_and_its_failures_have_their_own_codes(
    dbx, monkeypatch, tmp_path
):
    code, output, error = run_tool(
        ["databricks", "secrets", "list-secrets", "locked-scope", "--output", "json"]
    )
    assert (code, output) == (1, b"") and error.startswith(
        "Error: User operator@example.com does not have READ permission"
    )
    assert run_tool(
        ["sh", "-c", 'if read x; then echo got; else echo empty; fi; echo "$NO_COLOR"']
    ) == (0, b"empty\n1\n", "")
    assert run_tool(["keylineage-no-such-program"])[0] == 127

    monkeypatch.setattr(probe_module, "TOOL_TIMEOUT_SECONDS", 0.3)
    assert run_tool(["sleep", "5"]) == (124, b"", "no answer in time")


# --- The token recipe -----------------------------------------------------------------------------------


def tokens(dbx: Path) -> list[dict]:
    return json.loads((dbx / "tokens.json").read_text())


def stored(dbx: Path, name: str) -> str | None:
    path = dbx / "store" / name
    return path.read_text() if path.exists() else None


def applied(tmp_path: Path, capfd, *arguments: str) -> tuple[int, str]:
    path = tmp_path / "plan.json"
    assert (
        main(
            [
                "rotate",
                "plan",
                "databricks-token",
                "--old-key",
                OLD_TOKEN,
                *arguments,
                "--out",
                str(path),
            ]
        )
        == 0
    )
    plan_hash = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    code = main(["rotate", "apply", str(path), "--approve", plan_hash])
    captured = capfd.readouterr()
    assert SECRET not in captured.out + captured.err + path.read_text()
    return code, captured.out


@pytest.mark.parametrize("shape", ["", "compact"])
def test_a_new_token_is_taken_out_of_the_tools_json_and_stored_exactly(dbx, tmp_path, capfd, shape):
    (dbx / "shape").write_text(shape)
    code, out = applied(
        tmp_path, capfd, "--store", "databricks:ml-scope/workspace-token", "--lifetime-days", "30"
    )
    name = dict(databricks.plan(OLD_TOKEN, stores=["databricks:a/b"]).inputs)["comment"]

    assert code == 0
    assert out == (
        "ok       who [read]: operator@example.com\n"
        f"ok       old-token-is-there [read]: {OLD_TOKEN}\n"
        "ok       not-already-made [read]\n"
        "ok       create-and-store [create]\n"
        f"ok       new-token-id [read]: {NEW_TOKEN_ID}\n"
    )
    # Only the token: no JSON around it and no newline after it.
    assert stored(dbx, "ml-scope__workspace-token") == SECRET
    assert tokens(dbx) == [
        {"token_id": OLD_TOKEN, "comment": "made by hand"},
        {"token_id": NEW_TOKEN_ID, "comment": name, "lifetime": str(30 * 86400)},
    ]
    log = [json.loads(line) for line in (dbx / "log").read_text().splitlines()]
    assert ["secrets", "put-secret", "ml-scope", "workspace-token"] in log
    assert all(SECRET not in " ".join(call) for call in log)


def test_a_token_can_go_to_another_cloud_first_and_be_copied_into_a_scope(dbx, tmp_path, capfd):
    (Path(os.environ["FAKE_AWS"]) / "stores" / "prod__dbx").write_text("old")
    code, out = applied(
        tmp_path,
        capfd,
        "--store",
        "aws-sm:prod/dbx",
        "--store",
        "databricks:ml-scope/workspace-token",
    )

    assert code == 0 and "ok       copy-to-store-2 [write]\n" in out
    assert (Path(os.environ["FAKE_AWS"]) / "stores" / "prod__dbx").read_text() == SECRET
    assert stored(dbx, "ml-scope__workspace-token") == SECRET


def test_a_scope_gives_nothing_back_so_it_cannot_be_the_store_others_are_copied_from(capfd):
    with pytest.raises(
        PlanError, match="a Databricks scope cannot be copied from: name another store first"
    ):
        databricks.plan(OLD_TOKEN, stores=["databricks:ml-scope/a", "aws-sm:b"])
    with pytest.raises(PlanError, match="cannot be copied from"):
        Store("databricks", "s/k").get()
    assert parse("databricks:ml.scope@x/key_1-a") == Store("databricks", "ml.scope@x/key_1-a")
    assert Store("databricks", "s/k").put() == ("databricks", "secrets", "put-secret", "s", "k")


def test_output_of_an_unexpected_shape_stores_nothing_and_the_token_is_deleted_again(
    dbx, tmp_path, capfd
):
    (dbx / "shape").write_text("other")
    code, out = applied(tmp_path, capfd, "--store", "databricks:ml-scope/workspace-token")

    assert code == 1
    # Nothing came through to store, so the storing program never started and nothing empty was written.
    assert "failed   create-and-store [create] (grep . failed (exit code 1))\n" in out
    assert stored(dbx, "ml-scope__workspace-token") is None
    assert f"ok       create-and-store/undo/find-the-new-token [read]: {NEW_TOKEN_ID}\n" in out
    assert tokens(dbx) == [{"token_id": OLD_TOKEN, "comment": "made by hand"}]


def test_a_token_whose_store_failed_is_named_and_not_deleted(dbx, tmp_path, capfd):
    # The logic re-check of #20, N1.3: put-secret may fail after the write landed, and nothing in the plan can tell.
    (dbx / "fail").write_text("put-secret")
    code, out = applied(tmp_path, capfd, "--store", "databricks:ml-scope/workspace-token")

    assert code == 1
    assert (
        f"failed   create-and-store [create] (databricks secrets failed (exit code 1): {rotate_run.MAYBE_STORED})\n"
    ) in out
    made = next(token for token in tokens(dbx) if token["token_id"] != OLD_TOKEN)
    # The logic re-check of #25, B: the run made the key, so it says to look first, and to delete only what the store
    # was not given; the time it began is in milliseconds, as list-secrets gives last_updated_timestamp.
    assert re.search(
        re.escape(
            f"(nothing is deleted: this run made the key {made['comment']} (id {made['token_id']}), and the store may "
            "hold it: look with databricks secrets list-secrets ml-scope -o json; if its last_updated_timestamp for "
            "workspace-token (milliseconds since the epoch) is earlier than "
        )
        + r"\d{13}"
        + re.escape(
            f", when this step began by this machine's clock, delete it with databricks tokens delete "
            f"{made['token_id']} and run this plan again; if not, keep it: introduce is then done (retire once what "
            "reads the store uses the new key))\n"
        ),
        out,
    )
    assert "delete-the-new-token" not in out and len(tokens(dbx)) == 2


@pytest.mark.parametrize("mode", ["lost", "other-run"])
def test_a_token_of_the_plan_s_comment_after_a_failed_create_is_reported_never_deleted(dbx, tmp_path, capfd, mode):  # fmt: skip
    # databricks failed. Either this run's token was made and its answer lost ("lost"), or another run of the same
    # plan made one just then ("other-run"): keylineage cannot tell them apart, so it finds the token by its comment,
    # names it and the command that deletes it, and deletes nothing.
    (dbx / mode).write_text("")
    code, out = applied(tmp_path, capfd, "--store", "databricks:ml-scope/workspace-token")

    made = NEW_TOKEN_ID if mode == "lost" else OTHER_RUN_TOKEN_ID
    comment = next(token["comment"] for token in tokens(dbx) if token["token_id"] == made)
    assert code == 1 and f"(databricks tokens failed (exit code 1): {NOTHING_MADE})\n" in out
    assert (
        f"failed   create-and-store/undo/find-the-new-token [read]: {made} (a key named {comment} exists (id {made}): "
        f"if this run made it, delete it with databricks tokens delete {made})\n"
    ) in out
    assert "delete-the-new-token" not in out
    assert [token["token_id"] for token in tokens(dbx)] == [OLD_TOKEN, made]
    assert stored(dbx, "ml-scope__workspace-token") is None


@pytest.mark.parametrize(
    ("fail", "said"),
    [
        # databricks refused the token: the undo's find lists the tokens, and none has the plan's comment.
        ("create", f"ok       create-and-store/undo/find-the-new-token [read] ({NOTHING_TO_UNDO}; look again with databricks tokens list --output json in a minute)\n"),
        # The list of tokens could not be had either: the find itself failed, and the token may be there.
        ("create break-list", "failed   create-and-store/undo/find-the-new-token [read] (Error: the service is unavailable; what was made may still be there: look with databricks tokens list"),
    ],
)  # fmt: skip
def test_a_refused_token_leaves_nothing_to_undo_unless_the_tokens_could_not_be_listed(dbx, tmp_path, capfd, fail, said):  # fmt: skip
    (dbx / "fail").write_text("create")
    if "break-list" in fail:
        (dbx / "break-list").write_text("")
    code, out = applied(tmp_path, capfd, "--store", "databricks:ml-scope/workspace-token")

    assert code == 1 and f"(databricks tokens failed (exit code 1): {NOTHING_MADE})\n" in out
    assert said in out and "delete-the-new-token" not in out
    assert tokens(dbx) == [{"token_id": OLD_TOKEN, "comment": "made by hand"}]


def test_the_same_plan_makes_no_second_token_and_an_unknown_old_token_stops_it(
    dbx, tmp_path, capfd
):
    assert applied(tmp_path, capfd, "--store", "databricks:ml-scope/t")[0] == 0
    code, out = applied(tmp_path, capfd, "--store", "databricks:ml-scope/t")
    assert (
        code == 1
        and f"failed   not-already-made [read]: {NEW_TOKEN_ID} (expected nothing)\n" in out
    )
    assert len(tokens(dbx)) == 2

    (dbx / "tokens.json").write_text("[]")
    code, out = applied(tmp_path, capfd, "--store", "databricks:ml-scope/t")
    assert code == 1 and f"failed   old-token-is-there [read] (expected {OLD_TOKEN})\n" in out


def test_retiring_deletes_the_old_token_only_when_both_are_there(dbx, tmp_path, capfd):
    code, out = applied(tmp_path, capfd, "--phase", "retire", "--new-key", NEW_TOKEN_ID)
    assert code == 1 and f"failed   new-token-is-there [read] (expected {NEW_TOKEN_ID})\n" in out
    assert len(tokens(dbx)) == 1

    assert applied(tmp_path, capfd, "--store", "databricks:ml-scope/t")[0] == 0
    code, out = applied(tmp_path, capfd, "--phase", "retire", "--new-key", NEW_TOKEN_ID)
    assert code == 0 and out.endswith("ok       delete-the-old-token [delete]\n")
    assert [token["token_id"] for token in tokens(dbx)] == [NEW_TOKEN_ID]


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (dict(old_token="dapi-not-an-id"), "old-key must be the id of the token being replaced"),
        (dict(old_token=""), "old-key must be the id"),
        (dict(old_token=OLD_TOKEN.upper()), "old-key must be the id"),
        (dict(phase="remove"), "phase must be one of introduce, retire"),
        (dict(stores=[]), "give one or more distinct stores"),
        (dict(lifetime_days=0), "lifetime-days must be between 1 and 730"),
        (dict(lifetime_days=731), "lifetime-days must be between 1 and 730"),
        (dict(lifetime_days=True), "lifetime-days must be between 1 and 730"),
        (dict(phase="retire"), "retire needs new-key"),
        (dict(phase="retire", new_token=OLD_TOKEN), "retire needs new-key"),
        (dict(phase="retire", new_token="nope"), "retire needs new-key"),
    ],
)
def test_a_token_plan_with_a_name_that_is_not_plain_is_refused(arguments, message):
    with pytest.raises(PlanError) as caught:
        databricks.plan(**dict(old_token=OLD_TOKEN, stores=["databricks:a/b"]) | arguments)

    assert message in str(caught.value)


def test_the_token_plans_read_back_and_say_how_a_value_is_chosen():
    introduce = databricks.plan(OLD_TOKEN, stores=["aws-sm:a", "databricks:s/k"], lifetime_days=7)
    retire = databricks.plan(OLD_TOKEN, "retire", new_token=NEW_TOKEN_ID)

    for plan in (introduce, retire):
        assert from_document(json.loads(json.dumps(plan.document()))) == plan
    text = render(introduce)
    assert "    from its JSON output, userName is taken\n" in text
    assert (
        f"    from its JSON output, token_id of the item whose token_id is {OLD_TOKEN} is taken\n"
        in text
    )
    assert "    must find nothing\n" in text
    assert (
        '      sed -n \'s/.*"token_value": *"\\([^"]*\\)".*/\\1/p\' |\n      grep . |\n      tr -d \'\\n\' |\n'
        in text
    )
    assert recipes.build(
        "databricks-token",
        "introduce",
        {"old_key": OLD_TOKEN, "store": ["databricks:s/k"], "lifetime_days": "7"},
    ) == databricks.plan(OLD_TOKEN, stores=["databricks:s/k"])
    assert recipes.build(
        "databricks-token",
        "introduce",
        {"old_key": OLD_TOKEN, "store": ["databricks:s/k"], "lifetime_days": 7},
    ) != databricks.plan(OLD_TOKEN, stores=["databricks:s/k"])


# --- Choosing one value from a tool's JSON ----------------------------------------------------------------

TOKENS = json.dumps(
    {
        "token_infos": [
            {"token_id": "a1", "comment": "one"},
            {"token_id": "b2", "comment": "two"},
            {"token_id": "c3", "comment": "two-again", "n": 5},
        ]
    }
)


@pytest.mark.parametrize(
    ("output", "select", "expected"),
    [
        (TOKENS, ("token_infos", "comment", "one", "token_id"), "a1"),
        (TOKENS, ("token_infos", "token_id", "b2", "comment"), "two"),
        (TOKENS, ("token_infos", "comment", "none", "token_id"), ""),
        (TOKENS, ("token_infos", "n", "5", "token_id"), "c3"),
        (TOKENS, ("token_infos", "token_id", "c3", "n"), "5"),
        (
            json.dumps([{"token_id": "a1", "comment": "one"}]),
            ("token_infos", "comment", "one", "token_id"),
            "a1",
        ),
        ("{}", ("token_infos", "comment", "one", "token_id"), ""),
        ("[]", ("token_infos", "comment", "one", "token_id"), ""),
        (
            json.dumps([1, "x", None, {"comment": "one", "token_id": "z"}]),
            ("", "comment", "one", "token_id"),
            "z",
        ),
        (
            json.dumps({"userName": "operator@example.com", "id": 42}),
            ("", "", "", "userName"),
            "operator@example.com",
        ),
        (json.dumps({"userName": "o", "id": 42}), ("", "", "", "id"), "42"),
    ],
)
def test_one_value_is_chosen_from_json_by_what_the_step_says(output, select, expected):
    assert choose(output, select) == expected


@pytest.mark.parametrize(
    ("output", "select", "message"),
    [
        ("not json", ("", "", "", "userName"), "the output is not JSON"),
        ("", ("", "", "", "userName"), "the output is not JSON"),
        (
            json.dumps({"token_infos": "x"}),
            ("token_infos", "comment", "one", "token_id"),
            "the output holds no list to choose from",
        ),
        (
            '"text"',
            ("token_infos", "comment", "one", "token_id"),
            "the output holds no list to choose from",
        ),
        (
            json.dumps([{"comment": "one", "token_id": "a"}, {"comment": "one", "token_id": "b"}]),
            ("", "comment", "one", "token_id"),
            "more than one item has that comment",
        ),
        (
            json.dumps([{"comment": "one"}]),
            ("", "comment", "one", "token_id"),
            "the output has no token_id",
        ),
        (
            json.dumps([{"comment": "one", "token_id": None}]),
            ("", "comment", "one", "token_id"),
            "the output has no token_id",
        ),
        (
            json.dumps([{"comment": "one", "token_id": True}]),
            ("", "comment", "one", "token_id"),
            "the output has no token_id",
        ),
        (
            json.dumps([{"comment": "one", "token_id": {"nested": 1}}]),
            ("", "comment", "one", "token_id"),
            "the output has no token_id",
        ),
        ("[1, 2]", ("", "", "", "userName"), "the output has no userName"),
        ("{}", ("", "", "", "userName"), "the output has no userName"),
        # An answer with other fields and not the list is no listing: an error, or another object, is not "none".
        (
            json.dumps({"object": "list"}),
            ("data", "name", "N", "id"),
            "the output holds no list to choose from",
        ),
        (
            json.dumps({"error": {"message": "x"}}),
            ("data", "name", "N", "id"),
            "the output holds no list to choose from",
        ),
        (
            json.dumps({"error": "x"}),
            ("", "name", "N", "id"),
            "the output holds no list to choose from",
        ),
    ],
)
def test_json_that_does_not_hold_what_the_step_needs_fails_the_step(output, select, message):
    with pytest.raises(PlanError) as caught:
        choose(output, select)
    assert message in str(caught.value)

    plan = Plan("r", "p", (), (Step("s", "say", "read", (("tool",),), select=select),))
    (result,) = execute(plan, False, lambda pipeline, secret: (True, output, ""))
    assert (result.status, result.detail, result.output) == ("failed", message, "")


@pytest.mark.parametrize(
    ("output", "flag", "expected"),
    [
        ('{"has_more": false}', True, "false"),
        ('{"has_more": true}', True, "true"),
        ('{"has_more": "false"}', True, None),  # a string is no flag
        ('{"has_more": 0}', True, None),
        ("{}", True, None),
        (
            '{"has_more": false}',
            False,
            None,
        ),  # a boolean is a value only to a step that expects a flag
    ],
)
def test_a_boolean_is_taken_only_by_a_step_that_expects_true_or_false(output, flag, expected):
    if expected is None:
        with pytest.raises(PlanError, match="the output has no has_more"):
            choose(output, ("", "", "", "has_more"), flag=flag)
    else:
        assert choose(output, ("", "", "", "has_more"), flag=flag) == expected
    # A step that expects true or false takes the flag; one that keeps or matches a value never does.
    for step, status in [
        (
            Step("s", "say", "read", (("tool",),), select=("", "", "", "has_more"), expect="false"),
            "ok",
        ),
        (
            Step("s", "say", "read", (("tool",),), select=("", "", "", "has_more"), capture="x"),
            "failed",
        ),
    ]:
        (result,) = execute(
            Plan("r", "p", (), (step,)),
            False,
            lambda pipeline, secret: (True, '{"has_more": false}', ""),
        )
        assert result.status == status


def test_what_is_shown_is_the_chosen_value_and_never_the_whole_reply():
    plan = Plan(
        "r",
        "p",
        (),
        (
            Step(
                "s",
                "say",
                "read",
                (("tool",),),
                select=("token_infos", "comment", "one", "token_id"),
                capture="found",
            ),
        ),
    )
    (result,) = execute(plan, False, lambda pipeline, secret: (True, TOKENS, ""))

    assert (result.status, result.output) == ("ok", "a1")


@pytest.mark.parametrize(
    "select",
    [("a", "b", "c"), ("a", "b", "c", "d", "e"), ("a", "b", "c", ""), ("a b", "b", "c", "d"), ("a", "b-c", "c", "d"),
     ("a", "b", "c", "d..e"), ("a", "b", "c", "d."), ("a", "b", "c", ".d"), ("a", "b.", "c", "d"),
     # A field inside objects is named by at most four fields; the list itself is the answer's own field.
     ("a", "b", "c", "a.b.c.d.e"), ("a.b", "b", "c", "d"),
     ("a", "b", "two\nlines", "d"), ("a", "b", 7, "d"), ("a", "b", "x" * 201, "d")],
)  # fmt: skip
def test_a_select_that_is_not_four_plain_parts_cannot_be_made(select):
    with pytest.raises(
        PlanError, match="select is a list key, a field, a value and the field to take"
    ):
        Step("s", "say", "read", (("tool",),), select=select)


def test_only_a_read_step_chooses_and_a_plan_file_with_an_odd_select_is_refused():
    with pytest.raises(PlanError, match="only a read step checks or keeps its output"):
        Step("s", "say", "delete", (("tool",),), select=("", "", "", "id"))
    document = databricks.plan(OLD_TOKEN, "retire", new_token=NEW_TOKEN_ID).document()
    document["steps"][0]["select"] = "userName"
    with pytest.raises(PlanError, match="a step's commands are not as keylineage writes them"):
        from_document(document)


# --- Several workspaces -------------------------------------------------------------------------------------


def workspace(host: str, scopes: list[dict], complete: bool = True) -> dict:
    return {
        "kind": "databricks-secret-scopes",
        "workspace": host.split(".")[0],
        "host": host,
        "file": f"{host}.json",
        "complete": complete,
        "scopes": scopes,
    }


def readable(scope: str, *keys: str) -> dict:
    return {"scope": scope, "outcome": "readable", "keys": [{"key": key} for key in keys]}


DEV, PROD = "dev.cloud.databricks.com", "example.cloud.databricks.com"


def test_each_workspace_is_its_own_store_and_a_reference_joins_each_that_holds_it(tmp_path):
    dev = workspace(
        DEV,
        [
            readable("ml", "both", "dev-only", "dev-spare"),
            {"scope": "locked", "outcome": "not-readable", "keys": []},
        ],
    )
    prod = workspace(
        PROD,
        [
            readable("ml", "both", "prod-spare"),
            {"scope": "later", "outcome": "not-asked", "keys": []},
        ],
    )
    references = ["ml/both", "ml/dev-only", "ml/nowhere", "locked/x", "ghost/x", "later/x"]
    lines = "".join(f"k{i}: '{{{{secrets/{ref}}}}}'\n" for i, ref in enumerate(references))
    graph = scan(write_tree(tmp_path, {"job.yaml": lines}), probes=[dev, prod])

    joins = sorted((e["src"], e["dst"]) for e in graph["edges"] if e["kind"] == "in-secret")
    assert joins == [
        ("databricks:ml/both", f"databricks:[{DEV}]ml/both"),
        ("databricks:ml/both", f"databricks:[{PROD}]ml/both"),
        ("databricks:ml/dev-only", f"databricks:[{DEV}]ml/dev-only"),
    ]
    gaps = {(g["kind"], g["node"]): g["detail"] for g in graph["gaps"]}
    assert gaps == {
        # Held in one and not the other: which runs the code is not stated, so it is not called broken.
        (
            "workspace-not-stated",
            "databricks:ml/dev-only",
        ): f"referenced; held in {DEV}, not in the others ({PROD}: the scope was read and has no such key); nothing says which workspace this runs in",
        (
            "not-in-store",
            "databricks:ml/nowhere",
        ): f"referenced; in none of the workspaces probed ({DEV}: the scope was read and has no such key; {PROD}: the scope was read and has no such key)",
        (
            "not-in-store",
            "databricks:ghost/x",
        ): f"referenced; in none of the workspaces probed ({DEV}: the workspace's scope list has no such scope; {PROD}: the workspace's scope list has no such scope)",
        # What one workspace could not see stands over what another lacks.
        (
            "not-visible",
            "databricks:locked/x",
        ): f"referenced; in none of the workspaces probed ({DEV}: the scope exists and this login could not read it; {PROD}: the workspace's scope list has no such scope)",
        (
            "not-probed",
            "databricks:later/x",
        ): f"referenced; in none of the workspaces probed ({DEV}: the workspace's scope list has no such scope; {PROD}: the scope was listed and not asked)",
        (
            "no-reference-read",
            f"databricks:[{DEV}]ml/dev-spare",
        ): f"stored in {DEV}; nothing read references it",
        (
            "no-reference-read",
            f"databricks:[{PROD}]ml/prod-spare",
        ): f"stored in {PROD}; nothing read references it",
    }
    text = audit(graph)
    assert (
        f"  databricks:[{DEV}]ml/both   1 repository (.), 1 place" in text
        and f"  databricks:[{PROD}]ml/both   1 repository (.), 1 place" in text
    )
    assert (
        f"  probed: databricks-secret-scopes {DEV.split('.')[0]}" in text
        and f"  probed: databricks-secret-scopes {PROD.split('.')[0]}" in text
    )


def test_a_scope_or_key_written_in_another_case_meets_the_entry_as_the_probe_listed_it(tmp_path):
    # Databricks does not tell scope names or key names apart by case, so a reference in other capitals is the same secret.
    document = workspace(
        DEV,
        [
            readable("ml-scope", "pinecone-key", "unused-key", "spare"),
            {"scope": "Locked", "outcome": "not-readable", "keys": []},
        ],
    )
    code = (
        'a = dbutils.secrets.get(scope="ML-Scope", key="Unused-Key")\n'
        'b = dbutils.secrets.get(scope="ml-scope", key="PINECONE-KEY")\n'
        'c = dbutils.secrets.get(scope="ML-SCOPE", key="nowhere")\n'
        'd = dbutils.secrets.get(scope="locked", key="x")\n'
        'e = dbutils.secrets.get(scope="ghost", key="x")\n'
    )
    graph = scan(write_tree(tmp_path, {"job.py": code}), probes=[document])

    links = sorted(
        (e["kind"], e["src"], e["dst"])
        for e in graph["edges"]
        if e["kind"] in ("in-secret", "in-scope") and not e["src"].startswith("databricks:[")
    )
    assert links == [
        ("in-scope", "databricks:ML-SCOPE/nowhere", f"databricks-scope:[{DEV}]ml-scope"),
        ("in-scope", "databricks:locked/x", f"databricks-scope:[{DEV}]Locked"),
        ("in-secret", "databricks:ML-Scope/Unused-Key", f"databricks:[{DEV}]ml-scope/unused-key"),
        ("in-secret", "databricks:ml-scope/PINECONE-KEY", f"databricks:[{DEV}]ml-scope/pinecone-key"),
    ]  # fmt: skip
    assert [(g["kind"], g["node"], g["detail"]) for g in graph["gaps"]] == [
        ("not-in-store", "databricks:ML-SCOPE/nowhere", "referenced; the scope was read and has no such key"),
        ("scope-not-listed", "databricks:ghost/x", "referenced; the workspace's scope list has no such scope"),
        ("not-visible", "databricks:locked/x", "referenced; the scope exists and this login could not read it"),
        # Only the key nothing references in any case is a dead candidate.
        ("no-reference-read", f"databricks:[{DEV}]ml-scope/spare", f"stored in {DEV}; nothing read references it"),
    ]  # fmt: skip
    # The entries and scopes keep the names the probe listed, whatever the references wrote.
    assert sorted(n["id"] for n in graph["nodes"] if n["id"].startswith("databricks")) == sorted(
        [
            f"databricks-scope:[{DEV}]Locked",
            f"databricks-scope:[{DEV}]ml-scope",
            f"databricks:[{DEV}]ml-scope/pinecone-key",
            f"databricks:[{DEV}]ml-scope/spare",
            f"databricks:[{DEV}]ml-scope/unused-key",
            "databricks:ML-SCOPE/nowhere",
            "databricks:ML-Scope/Unused-Key",
            "databricks:ghost/x",
            "databricks:locked/x",
            "databricks:ml-scope/PINECONE-KEY",
        ]
    )
    assert to_json(graph) == to_json(scan(str(tmp_path), probes=[document]))


def test_a_workspace_whose_probe_did_not_finish_says_nothing_of_what_it_did_not_list(tmp_path):
    graph = scan(
        write_tree(tmp_path, {"job.yaml": "a: '{{secrets/ml/k}}'\nb: '{{secrets/ghost/k}}'\n"}),
        probes=[workspace(DEV, [readable("ml", "k")]), workspace(PROD, [], complete=False)],
    )
    assert [(g["kind"], g["node"]) for g in graph["gaps"]] == [
        ("workspace-not-stated", "databricks:ml/k")
    ]
    one = scan(
        write_tree(tmp_path, {"job.yaml": "b: '{{secrets/ghost/k}}'\n"}),
        probes=[workspace(PROD, [], complete=False)],
    )
    assert one["gaps"] == []


def test_two_probes_of_one_workspace_are_refused_and_of_two_are_taken(tmp_path, capfd):
    with pytest.raises(ValueError, match="of Databricks one for each workspace"):
        scan(str(tmp_path), probes=[workspace(DEV, []), workspace(DEV, [])])
    for host in (DEV, PROD):
        (tmp_path / f"{host}.json").write_text(
            to_json(probed(Tool(), pause_seconds=0) | {"host": host})
        )
    assert (
        main(
            [
                "scan",
                str(tmp_path),
                "--probe",
                str(tmp_path / f"{DEV}.json"),
                "--probe",
                str(tmp_path / f"{PROD}.json"),
                "--json",
                "-",
            ]
        )
        == 0
    )
    graph = json.loads(capfd.readouterr().out)
    assert {n["attrs"]["host"] for n in graph["nodes"] if n["kind"] == "databricks-scope"} == {
        DEV,
        PROD,
    }


# --- Which workspace is asked ---------------------------------------------------------------------------------


def test_a_named_profile_is_asked_and_the_label_comes_from_its_host():
    tool = Tool()
    clock = Clock()
    document = probe_scopes("", tool, clock.now, clock.sleep, 0, 10, "other", {})
    assert (
        document["profile"],
        document["host"],
        document["workspace"],
        document["workspace_id"],
    ) == ("other", "other.cloud.databricks.com", "other", "")
    assert all(call[-2:] == ("--profile", "other") for call in tool.calls[1:])


def test_with_no_profile_given_the_one_databricks_config_profile_names_is_asked():
    # The tool takes it before the one marked default, so that is the workspace it answers for (the review of 2026-11-29).
    tool, clock = Tool(), Clock()
    document = probe_scopes(
        "", tool, clock.now, clock.sleep, 0, 10, "", {"DATABRICKS_CONFIG_PROFILE": "other"}
    )
    assert (document["profile"], document["host"]) == ("other", "other.cloud.databricks.com")
    assert all(call[-2:] == ("--profile", "other") for call in tool.calls[1:])
    # One given on the command line comes first.
    given = probe_scopes(
        "",
        Tool(),
        clock.now,
        clock.sleep,
        0,
        10,
        "ops@example.com",
        {"DATABRICKS_CONFIG_PROFILE": "other"},
    )
    assert given["profile"] == "ops@example.com"


def test_a_host_set_in_the_environment_is_the_workspace_and_no_profile_is_given():
    tool, clock = Tool(), Clock()
    document = probe_scopes(
        "",
        tool,
        clock.now,
        clock.sleep,
        0,
        10,
        "",
        {"DATABRICKS_HOST": "https://Adb-1.azuredatabricks.net/"},
    )
    assert (document["host"], document["profile"], document["workspace"]) == (
        "adb-1.azuredatabricks.net",
        "",
        "adb-1",
    )
    assert (
        not any(call[1:3] == ("auth", "profiles") or "--profile" in call for call in tool.calls)
        and document["complete"]
    )


@pytest.mark.parametrize(
    ("profiles", "profile", "environ", "problem"),
    [
        ((0, PROFILES, ""), "", {"DATABRICKS_HOST": "https://x.cloud.databricks.com"}, None),
        (
            (0, PROFILES, ""),
            "ops@example.com",
            {"DATABRICKS_HOST": "https://x.cloud.databricks.com"},
            "DATABRICKS_HOST is set, and the tool takes it over any profile: unset it to ask the profile's workspace",
        ),
        (
            (0, PROFILES, ""),
            "",
            {"DATABRICKS_HOST": "not a url"},
            "DATABRICKS_HOST is not the URL of a workspace",
        ),
        (
            (0, PROFILES, ""),
            "missing",
            {},
            "no profile named 'missing'; run: databricks auth login --profile NAME",
        ),
        (
            (
                0,
                json.dumps(
                    {"profiles": [{"name": "a", "host": "https://a.cloud.databricks.com"}]}
                ).encode(),
                "",
            ),
            "",
            {},
            "no default profile; give --profile, or run: databricks auth login",
        ),
        (
            (
                0,
                json.dumps(
                    [{"name": "-x", "host": "https://a.cloud.databricks.com", "default": True}]
                ).encode(),
                "",
            ),
            "",
            {},
            "the profile's name or host is not plain, so it was not put on a command line",
        ),
        (
            (0, json.dumps([{"name": "a", "host": "ftp://a", "default": True}]).encode(), ""),
            "",
            {},
            "the profile's name or host is not plain, so it was not put on a command line",
        ),
        (
            (
                0,
                json.dumps(
                    [{"name": "a", "default": True}, {"name": "b", "default": True}]
                ).encode(),
                "",
            ),
            "",
            {},
            "no default profile; give --profile, or run: databricks auth login",
        ),
        (
            (1, b"", "Error: cannot parse config\n"),
            "",
            {},
            "the tool's profiles could not be listed (Error: cannot parse config)",
        ),
        ((0, b"not json", ""), "", {}, "the tool's profiles could not be listed (exit code 0)"),
        ((127, b"", "no such file"), "", {}, "databricks is not installed or cannot be run"),
    ],
)
def test_a_workspace_that_cannot_be_told_is_not_asked(profiles, profile, environ, problem):
    tool, clock = Tool(), Clock()
    tool.profiles = profiles
    document = probe_scopes("w", tool, clock.now, clock.sleep, 0, 10, profile, environ)
    if problem is None:
        assert document["complete"] and document["host"] == "x.cloud.databricks.com"
        return
    assert document["problems"] == [problem] and not any(
        call[1:3] == ("current-user", "me") for call in tool.calls
    )


def test_a_workspace_id_that_is_not_a_number_is_left_out():
    tool, clock = Tool(), Clock()
    tool.profiles = (
        0,
        json.dumps(
            [
                {
                    "name": "a",
                    "host": "https://a.cloud.databricks.com",
                    "workspace_id": "12; rm",
                    "default": True,
                }
            ]
        ).encode(),
        "",
    )
    assert probe_scopes("w", tool, clock.now, clock.sleep, 0, 10, "", {})["workspace_id"] == ""
    tool.profiles = (
        0,
        json.dumps(
            [
                {
                    "name": "a",
                    "host": "https://a.cloud.databricks.com",
                    "workspace_id": "9" * 33,
                    "default": True,
                }
            ]
        ).encode(),
        "",
    )
    assert probe_scopes("w", tool, clock.now, clock.sleep, 0, 10, "", {})["workspace_id"] == ""


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("https://dbc-1.cloud.databricks.com", "dbc-1.cloud.databricks.com"),
        ("https://DBC-1.cloud.databricks.com:443/", "dbc-1.cloud.databricks.com"),
        ("adb-1.2.azuredatabricks.net", "adb-1.2.azuredatabricks.net"),
        ("https://host/path", ""), ("https://localhost", ""), ("https://-a.b.com", ""), ("https://a..b", ""), ("ftp://a.b", ""), (None, ""), ("", ""),
    ],
)  # fmt: skip
def test_a_workspace_url_gives_its_host_or_nothing(url, host):
    assert probe_module.host_of(url) == host


def test_a_probe_file_with_a_host_that_is_not_plain_is_refused(tmp_path):
    record = tmp_path / "p.json"
    record.write_text(to_json(probed(Tool(), pause_seconds=0) | {"host": "a b"}))
    with pytest.raises(ValueError, match="host is not the name of a workspace"):
        load(str(record))
    record.write_text(to_json(probed(Tool(), pause_seconds=0) | {"host": 5}))
    with pytest.raises(ValueError, match="host is not the name of a workspace"):
        load(str(record))
    record.write_text(to_json(probed(Tool(), pause_seconds=0) | {"host": ""}))
    assert load(str(record))["host"] == ""


# --- Rotating into the scope of a named workspace -------------------------------------------------------------


def test_a_store_in_a_named_workspace_is_written_through_the_profile_that_asks_it():
    made = recipes.build(
        "databricks-token",
        "introduce",
        {
            "old_key": OLD_TOKEN,
            "store": [f"databricks:[{HOST}]ml-scope/token"],
            "databricks_profile": "ops@example.com",
        },
    )
    first = made.steps[0]
    assert (first.id, first.pipeline, first.select) == (
        "workspace-is-the-one-named",
        (("databricks", "auth", "profiles", "--skip-validate", "--output", "json"),),
        ("profiles", "name", "ops@example.com", "host"),
    )
    assert (
        re.fullmatch(first.matches, f"https://{HOST}/")
        and re.fullmatch(first.matches, f"HTTPS://{HOST.upper()}:443")
        and not re.fullmatch(first.matches, "https://other.cloud.databricks.com")
    )
    commands = [
        command
        for step in made.steps[1:]
        for one in (step, *step.undo)
        for command in one.pipeline
        if command[0] == "databricks"
    ]
    assert commands and all(
        command[-2:] == ("--profile", "ops@example.com") for command in commands
    )
    assert (
        "databricks",
        "secrets",
        "put-secret",
        "ml-scope",
        "token",
        "--profile",
        "ops@example.com",
    ) in commands
    assert ("databricks_profile", "ops@example.com") in made.inputs and (
        "stores",
        f"databricks:[{HOST}]ml-scope/token",
    ) in made.inputs
    # What the check must find is in the plan a person reads before approving it.
    assert f"    must match the pattern: {first.matches}\n" in render(made)
    # Without a workspace named, the profile is still given to every command, and nothing is checked of a host.
    plain = recipes.build(
        "databricks-token",
        "retire",
        {"old_key": OLD_TOKEN, "new_key": NEW_TOKEN_ID, "databricks_profile": "ops"},
    )
    assert plain.steps[0].id == "who" and all(
        c[-2:] == ("--profile", "ops") for s in plain.steps for c in s.pipeline
    )
    assert (
        recipes.build("databricks-token", "retire", {"old_key": OLD_TOKEN, "new_key": NEW_TOKEN_ID})
        .steps[0]
        .pipeline[0][-1]
        == "json"
    )


@pytest.mark.parametrize(
    ("options", "message"),
    [
        (
            {"store": [f"databricks:[{HOST}]s/k"]},
            f"a store in the workspace {HOST} needs --databricks-profile",
        ),
        (
            {
                "store": [f"databricks:[{HOST}]s/k", "databricks:[other.cloud.databricks.com]s/k"],
                "databricks_profile": "p",
            },
            "one Databricks workspace",
        ),
        (
            {"store": ["databricks:s/k"], "databricks_profile": "-p"},
            "databricks-profile must be the plain name",
        ),
        ({"store": ["databricks:[A B]s/k"], "databricks_profile": "p"}, "written plainly"),
    ],
)
def test_a_workspace_store_without_its_profile_or_two_workspaces_in_one_plan_are_refused(
    options, message
):
    with pytest.raises(PlanError, match=re.escape(message)):
        recipes.build("databricks-token", "introduce", {"old_key": OLD_TOKEN} | options)


def test_the_page_composes_the_rotation_of_a_listed_key_with_its_workspace_and_profile(tmp_path):
    named = workspace(DEV, [readable("ml", "k")]) | {"profile": "dev-profile"}
    unnamed = workspace(PROD, [readable("ml", "k")])
    document = scan(write_tree(tmp_path, {"job.yaml": "a: 1\n"}), probes=[named, unnamed])
    document["edges"] += [
        {"src": f"databricks:[{DEV}]ml/k", "dst": "provider:databricks", "kind": "sent-to"},
        {"src": f"databricks:[{PROD}]ml/k", "dst": "provider:databricks", "kind": "sent-to"},
    ]
    found = rotations(document)
    assert found[f"databricks:[{DEV}]ml/k"]["commands"]["databricks-token"].startswith(
        f"keylineage rotate plan databricks-token --store 'databricks:[{DEV}]ml/k' --databricks-profile dev-profile "
    )
    # A probe that used no profile (DATABRICKS_HOST) still names its workspace: the plan is not made until a profile
    # that asks it is named, rather than written to whichever workspace the shell points at.
    command = found[f"databricks:[{PROD}]ml/k"]["commands"]["databricks-token"]
    assert (
        command.startswith(
            f"keylineage rotate plan databricks-token --store 'databricks:[{PROD}]ml/k' --old-key"
        )
        and "--databricks-profile" not in command
    )
    with pytest.raises(
        PlanError, match=f"a store in the workspace {re.escape(PROD)} needs --databricks-profile"
    ):
        recipes.build(
            "databricks-token",
            "introduce",
            {"old_key": OLD_TOKEN, "store": [f"databricks:[{PROD}]ml/k"]},
        )


def test_a_stated_copy_in_a_workspace_no_probe_listed_it_in_is_asked_by_that_workspace_s_profile(
    tmp_path,
):
    # The copy was stated, not listed (its scope is not readable to this login), but the workspace was probed with a profile.
    probe = workspace(DEV, [readable("ml", "k")]) | {"profile": "dev-profile"}
    statement = tmp_path / "copies.toml"
    statement.write_text(
        f'[copies]\nopenai = ["databricks:[{DEV}]ml/k", "databricks:[{DEV}]etl/k"]\n'
    )
    document = scan(
        write_tree(tmp_path / "tree", {"job.yaml": "a: 1\n"}),
        probes=[probe],
        copies=copies.load(str(statement)),
    )
    document["edges"].append(
        {"src": f"databricks:[{DEV}]ml/k", "dst": "provider:databricks", "kind": "sent-to"}
    )
    found = rotations(document)
    command = found[f"databricks:[{DEV}]etl/k"]["commands"]["databricks-token"]
    assert (
        f"--store 'databricks:[{DEV}]etl/k'" in command
        and "--databricks-profile dev-profile" in command
    )


def test_a_key_is_not_called_absent_from_a_scope_that_set_a_key_aside(tmp_path):
    tool = Tool(scopes=[{"name": "a"}], denied=(), slow=())
    record = probed(tool, pause_seconds=0)
    record["scopes"][0]["keys_not_plain"] = 1
    graph = joined(tmp_path, ["a/-legacy"], record)

    assert [(g["kind"], g["node"]) for g in graph["gaps"]] == [
        ("not-probed", "databricks:a/-legacy")
    ]
