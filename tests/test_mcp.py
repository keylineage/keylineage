"""MCP server configuration: the variables a repository's MCP servers are handed, where each goes, and a key written out."""

from __future__ import annotations

import json

import pytest
from conftest import write_tree

from keylineage import diagram, report
from keylineage.model import says_key
from keylineage.readers import mcp
from keylineage.scan import scan

CLAUDE = {
    "mcpServers": {
        "github": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-github"],
            "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}", "LOG_LEVEL": "debug"},
        },
        "linear": {
            "type": "http",
            "url": "https://mcp.linear.app/mcp",
            "headers": {
                "Authorization": "Bearer ${LINEAR_API_KEY:-}",
                "Accept": "text/event-stream",
            },
        },
        "leaky": {
            "command": "node",
            "args": ["server.js", "--root", "${CLAUDE_PROJECT_DIR:-.}"],
            "env": {
                "OPENAI_API_KEY": "sk-PLANTED",
                "apiKey": "PLANTED",
                "MODE": "x",
                "EMPTY_TOKEN": "",
            },
        },
        "written": {
            "type": "http",
            "url": "https://api.example.com/mcp",
            "headers": {"X-Api-Key": "PLANTED", "Authorization": "${input:token}"},
        },
    }
}


def sent(document: dict) -> dict[tuple[str, str], dict]:
    return {(e["src"], e["dst"]): e for e in document["edges"] if e["kind"] == "sent-to"}


def test_each_variable_a_server_is_handed_is_sent_to_it_or_to_its_host_and_no_finding_is_made(
    tmp_path,
):
    document = scan(write_tree(tmp_path / "t", {".mcp.json": json.dumps(CLAUDE, indent=2)}))
    found = sent(document)
    assert sorted(found) == [
        ("shell-env:.:GITHUB_TOKEN", "mcp-server:.:github"),
        ("shell-env:.:LINEAR_API_KEY", "host:mcp.linear.app"),
    ]
    github = found[("shell-env:.:GITHUB_TOKEN", "mcp-server:.:github")]
    assert github["attrs"] == {
        "through": "mcp env GITHUB_PERSONAL_ACCESS_TOKEN",
        "server": "github",
    }
    assert github["evidence"] == [
        {
            "file": ".mcp.json",
            "line": 10,
            "reader": "mcp.server",
            "text": "github: env GITHUB_PERSONAL_ACCESS_TOKEN <$GITHUB_TOKEN>",
        }
    ]
    assert found[("shell-env:.:LINEAR_API_KEY", "host:mcp.linear.app")]["attrs"] == {
        "through": "mcp headers Authorization",
        "server": "linear",
    }
    # A variable of the developer's shell is no name code reads: nothing is expected to bind it. The keys
    # written out in the file are a finding of their own.
    assert [g["kind"] for g in document["gaps"]] == ["key-in-file"] and not any(
        n["kind"] == "env" for n in document["nodes"]
    )


def test_a_key_written_out_is_recorded_where_it_is_and_never_what_it_is(tmp_path):
    document = scan(write_tree(tmp_path / "t", {".mcp.json": json.dumps(CLAUDE, indent=2)}))
    written = sorted(
        (e["dst"], x["text"])
        for e in document["edges"]
        if e["kind"] == "value-in-code"
        for x in e["evidence"]
    )
    assert written == [
        ("host:api.example.com", "written: headers X-Api-Key <a literal>"),
        ("mcp-server:.:leaky", "leaky: env OPENAI_API_KEY <a literal>"),
        ("mcp-server:.:leaky", "leaky: env apiKey <a literal>"),
    ]
    assert "PLANTED" not in json.dumps(document)


@pytest.mark.parametrize(
    ("rel", "text", "expected"),
    [
        (
            ".cursor/mcp.json",
            {
                "mcpServers": {
                    "p": {"command": "npx", "env": {"PINECONE_API_KEY": "${env:PINECONE_API_KEY}"}}
                }
            },
            ("shell-env:.:PINECONE_API_KEY", "mcp-server:.:p"),
        ),
        (
            "app/.vscode/mcp.json",
            {"servers": {"v": {"command": "x", "env": {"K": "${env:VS_TOKEN}"}}}},
            ("shell-env:.:VS_TOKEN", "mcp-server:.:v"),
        ),
        (
            ".gemini/settings.json",
            {"mcpServers": {"db": {"command": "db-mcp", "env": {"DB_PASSWORD": "$DB_PASSWORD"}}}},
            ("shell-env:.:DB_PASSWORD", "mcp-server:.:db"),
        ),
        (
            ".mcp.json",
            {"mcpServers": {"r": {"command": "x", "args": ["--token", "${ARG_TOKEN}"]}}},
            ("shell-env:.:ARG_TOKEN", "mcp-server:.:r"),
        ),
        (
            ".mcp.json",
            {"mcpServers": {"r": {"type": "http", "url": "https://x.example/mcp?key=${URL_KEY}"}}},
            ("shell-env:.:URL_KEY", "mcp-server:.:r"),
        ),
        (
            ".mcp.json",
            {"mcpServers": {"r": {"command": "${BIN_DIR}/server"}}},
            ("shell-env:.:BIN_DIR", "mcp-server:.:r"),
        ),
        (
            ".gemini/settings.json",
            {
                "mcpServers": {
                    "g": {
                        "httpUrl": "https://g.example/mcp",
                        "headers": {"Authorization": "Bearer ${G_KEY}"},
                    }
                }
            },
            ("shell-env:.:G_KEY", "host:g.example"),
        ),
    ],
)
def test_each_tool_s_file_and_each_field_a_variable_is_expanded_in(tmp_path, rel, text, expected):
    document = scan(write_tree(tmp_path / "t", {rel: json.dumps(text)}))
    assert list(sent(document)) == [expected]


def test_what_a_file_does_not_expand_is_not_read(tmp_path):
    files = {
        # A bare $NAME is literal text outside Gemini's `env`, and each tool's own variables are paths.
        ".mcp.json": json.dumps(
            {
                "mcpServers": {
                    "a": {
                        "command": "x",
                        "args": [
                            "$NOT_EXPANDED",
                            "${workspaceFolder}/a",
                            "${userHome}",
                            "${CLAUDE_PLUGIN_ROOT}",
                        ],
                        "env": {"B": "$ALSO_NOT"},
                    }
                }
            }
        ),
        ".gemini/settings.json": json.dumps(
            {"mcpServers": {"g": {"command": "x", "args": ["$ARGS_NOT"]}}}
        ),
        # A server named by no plain name, an entry that is no server, servers that are no mapping.
        ".cursor/mcp.json": json.dumps(
            {"mcpServers": {"bad name": {"env": {"K": "${K}"}}, "list": ["x"]}}
        ),
        "other/.vscode/mcp.json": json.dumps({"mcpServers": {"wrong-key": {"env": {"K": "${K}"}}}}),
        "x/.vscode/mcp.json": json.dumps({"servers": ["not", "a", "mapping"]}),
        "mcp.json": json.dumps({"mcpServers": {"not-a-config-file": {"env": {"K": "${K}"}}}}),
        "y/.mcp.json": json.dumps(["a", "list"]),
        "z/.mcp.json": json.dumps(
            {
                "mcpServers": {
                    "n": {"env": {"N": 3, "M": None}, "args": [1, {"x": "${Y}"}], "headers": "no"}
                }
            }
        ),
    }
    document = scan(write_tree(tmp_path / "t", files))
    assert sent(document) == {} and document["unresolved"] == []


def test_a_remote_server_whose_host_is_computed_is_sent_its_headers_as_a_server(tmp_path):
    text = {
        "servers": {
            "remote": {
                "type": "http",
                "url": "https://${env:HOST}/mcp",
                "headers": {"X-Api-Key": "${API}"},
            },
            "odd": {"url": "http://[bad/mcp", "headers": {"Authorization": "${ODD}"}},
            "ftp": {"url": "ftp://h.example/x", "headers": {"Authorization": "${FTP}"}},
        }
    }
    found = sent(scan(write_tree(tmp_path / "t", {".vscode/mcp.json": json.dumps(text)})))
    assert sorted(found) == [
        ("shell-env:.:API", "mcp-server:.:remote"),
        ("shell-env:.:FTP", "mcp-server:.:ftp"),
        ("shell-env:.:HOST", "mcp-server:.:remote"),
        ("shell-env:.:ODD", "mcp-server:.:odd"),
    ]


def test_an_env_file_is_unresolved_and_a_file_that_is_not_json_or_too_large_is_noted(
    tmp_path, monkeypatch
):
    text = {"mcpServers": {"p": {"command": "npx", "envFile": "${workspaceFolder}/.env"}}}
    document = scan(
        write_tree(
            tmp_path / "t",
            {
                ".cursor/mcp.json": json.dumps(text),
                ".vscode/mcp.json": '{"servers": {} // a comment\n}',
            },
        )
    )
    assert [(u["file"], u["reason"], u["text"]) for u in document["unresolved"]] == [
        (
            ".cursor/mcp.json",
            "an envFile sets more names for this server, in another file",
            "p: envFile ${workspaceFolder}/.env",
        )
    ]
    assert {
        "file": ".vscode/mcp.json",
        "kind": "mcp-config-not-read",
        "detail": "not JSON (a comment or a trailing comma, perhaps)",
    } in document["notes"]
    monkeypatch.setattr(mcp, "MAX_BYTES", 10)
    document = scan(write_tree(tmp_path / "u", {".mcp.json": json.dumps(CLAUDE)}))
    assert {
        "file": ".mcp.json",
        "kind": "mcp-config-not-read",
        "detail": "too large to read",
    } in document["notes"]


def test_servers_past_the_bound_are_not_read_and_the_file_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(mcp, "MAX_SERVERS", 1)
    document = scan(write_tree(tmp_path / "t", {".mcp.json": json.dumps(CLAUDE)}))
    assert list(sent(document)) == [("shell-env:.:GITHUB_TOKEN", "mcp-server:.:github")]
    assert {
        "file": ".mcp.json",
        "kind": "mcp-config-partly-read",
        "detail": "more than 1 servers; the rest were not read",
    } in document["notes"]


@pytest.mark.parametrize(
    ("name", "says"),
    [
        ("OPENAI_API_KEY", True),
        ("apiKey", True),
        ("GITHUBTOKEN", True),
        ("DB_PASSWORD", True),
        ("GH_PAT", True),
        ("AUTH", True),
        ("CLIENT_SECRET", True),
        ("LOG_LEVEL", False),
        ("KEYBOARD", False),
        ("MODE", False),
    ],
)
def test_an_env_name_says_it_holds_a_key_by_a_word_or_its_ending(name, says):

    assert says_key(name) is says


def test_only_the_files_each_tool_reads_are_mcp_configuration():
    assert mcp.kind_of(".mcp.json") == ("mcpServers", False) and mcp.kind_of("a/b/.mcp.json") == (
        "mcpServers",
        False,
    )
    assert mcp.kind_of(".gemini/settings.json") == ("mcpServers", True) and mcp.kind_of(
        ".vscode/mcp.json"
    ) == ("servers", False)
    assert (
        mcp.kind_of("mcp.json") is None
        and mcp.kind_of("x.mcp.json") is None
        and mcp.kind_of(".vscode/settings.json") is None
    )


def test_the_diagram_and_the_summary_show_servers_and_the_shell(tmp_path):
    document = json.loads(
        json.dumps(scan(write_tree(tmp_path / "t", {".mcp.json": json.dumps(CLAUDE, indent=2)})))
    )
    chart = diagram.mermaid(document)
    assert (
        'subgraph shell_env["The developer\'s shell"]' in chart
        and "mcp-server:.:github" in report.summary(document)
    )


def test_a_place_is_the_line_in_its_own_server_s_entry(tmp_path):
    text = {
        "mcpServers": {
            "a": {
                "type": "http",
                "url": "https://a.example/mcp",
                "headers": {"Authorization": "${A}"},
            },
            "b": {
                "type": "http",
                "url": "https://b.example/mcp",
                "headers": {"Authorization": "${B}"},
            },
        }
    }
    found = sent(scan(write_tree(tmp_path / "t", {".mcp.json": json.dumps(text, indent=2)})))
    assert found[("shell-env:.:A", "host:a.example")]["evidence"][0]["line"] == 7
    assert found[("shell-env:.:B", "host:b.example")]["evidence"][0]["line"] == 14


def test_a_value_written_otherwise_than_json_writes_it_is_placed_at_its_server(tmp_path):
    # Written raw, `✓` is not the `\\u2713` JSON would write: the place is the server's own line.
    text = json.dumps(
        {"mcpServers": {"r": {"command": "x", "args": ["${ARG_TOKEN}✓"]}}},
        indent=2,
        ensure_ascii=False,
    )
    (edge,) = sent(scan(write_tree(tmp_path / "t", {".mcp.json": text}))).values()
    assert edge["evidence"][0]["line"] == 3
