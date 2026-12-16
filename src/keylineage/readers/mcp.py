"""MCP server configuration: which keys a repository's MCP servers are handed, and where each goes.

An MCP client (Claude Code, Cursor, VS Code, Gemini CLI) starts each server it is configured with, or
connects to it, and hands it what its entry says. A project's configuration is checked in, and it
holds API keys as often as anything does: as a variable of the developer's shell, or written out.

The files (each tool's documentation, read 2026-11-29):
- `.mcp.json`: Claude Code, and Copilot's portable format; servers under `mcpServers`.
- `.cursor/mcp.json`: Cursor; servers under `mcpServers`.
- `.vscode/mcp.json`: VS Code's editor-managed format; servers under `servers`.
- `.gemini/settings.json`: Gemini CLI; servers under `mcpServers`.

A server is local (`command`, `args`, `env`, and `envFile` in Cursor and VS Code) or remote (`url`,
Gemini's `httpUrl`, `headers`). What the files expand:
- `${NAME}` and `${NAME:-default}` (Claude Code, Copilot);
- `${env:NAME}` (Cursor, VS Code);
- `$NAME` and `${NAME}` in `env` (Gemini).
`${input:ID}` is a value VS Code prompts for, and keeps itself, and is not the environment. Each
tool's own variables (`${workspaceFolder}`, `${userHome}`, `${CLAUDE_PROJECT_DIR}` and their kin) are
paths, and are not read.

What is taken:
- **A variable handed to a server.** A local server gets `env:NAME` in its process. A remote server
  is sent it in a header, to the URL's host. Either is `sent-to`, as a workflow's secret handed to
  an action is. The variable is one of the developer's shell (`shell-env`), not a name code reads:
  nothing in the repository is expected to bind it, and its absence is no finding.
- **A key written out.** A header that carries a key (`Authorization`, `X-Api-Key` and the other
  names the Python reader knows), or an `env` entry whose name says it holds one (`TOKEN`, `KEY`,
  `SECRET`, `PASSWORD`, `CREDENTIAL`, `AUTH`, as a word of the name), written as a literal, is
  recorded where it is (`value-in-code`), never what it is. Other literals are configuration, and
  are not judged.
- **An `envFile`**, which sets more names for the server from another file, is listed as unresolved:
  what it sets is in that file.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

from ..lines import LineIndex
from ..model import (
    MAX_TEXT,
    Edge,
    Evidence,
    Facts,
    Node,
    Note,
    Unresolved,
    attrs,
    bounded,
    file_node,
    is_sops_ciphertext,
    says_key,
)
from .python import _ENV_NAME, host, is_key_header

READER = "mcp.server"
MAX_BYTES = 1024 * 1024
MAX_SERVERS = 200

# A file, by where it sits: the key its servers are under, and whether a bare `$NAME` in `env` is expanded.
FILES = {
    ".mcp.json": ("mcpServers", False),
    ".cursor/mcp.json": ("mcpServers", False),
    ".vscode/mcp.json": ("servers", False),
    ".gemini/settings.json": ("mcpServers", True),
}
_BRACED = re.compile(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?::-[^}]*)?\}")
_BARE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")
# Each tool's own variables, which are paths and names of the workspace, not the environment.
OWN = frozenset(
    {
        "workspaceFolder",
        "workspaceFolderBasename",
        "userHome",
        "pathSeparator",
        "CLAUDE_PROJECT_DIR",
        "CLAUDE_PLUGIN_ROOT",
        "PWD",
        "HOME",
    }
)
_SERVER = re.compile(r"[A-Za-z0-9_.@-]{1,128}")


# A URL's host as a name: labels of letters, digits and `-`, joined by single dots. Anything else is no host (L8).
_HOSTNAME = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
)


def kind_of(rel: str) -> tuple[str, bool] | None:
    """The servers' key and the expansion rule of an MCP configuration file, or None for any other file.

    Args:
        rel: The file's repository-relative path.

    Returns:
        The key the file keeps its servers under, and whether its tool expands `${VAR}` references; None for any other file.
    """
    for name, found in FILES.items():
        if rel == name or rel.endswith("/" + name):
            return found
    return None


def shell_env(repository: str, name: str) -> Node:
    """A variable of the developer's own shell, which a file hands on: not one code reads, and none the repository binds.

    Args:
        repository: The repository the file belongs to.
        name: The variable's name.

    Returns:
        The node for the variable of the developer's shell.
    """
    return Node(
        f"shell-env:{repository}:{name}", "shell-env", attrs(repository=repository, name=name)
    )


def server(repository: str, name: str) -> Node:
    """One MCP server a repository configures, by its name there.

    Args:
        repository: The repository the file belongs to.
        name: The server's name in the file.

    Returns:
        The node for the MCP server.
    """
    return Node(
        f"mcp-server:{repository}:{name}", "mcp-server", attrs(repository=repository, name=name)
    )


def _names(value: str, bare: bool) -> list[str]:
    """The environment's names a value expands, in order. One named twice is one edge in the graph."""
    found = [match[1] for match in _BRACED.finditer(value)]
    if bare:
        found += [match[1] for match in _BARE.finditer(_BRACED.sub("", value))]
    return [name for name in found if name not in OWN and _ENV_NAME.fullmatch(name)]


def _line(text: str, index: LineIndex, start: int, key: str, *words: str) -> int:
    """Locate the 1-based line number of a JSON key or fallback token after `start`.

    Searches `key` as a JSON key (`"NAME":`) first so earlier matching values are not mistaken for it.
    """
    if key:
        found = re.compile(re.escape(json.dumps(key)) + r"\s*:").search(text, start)
        if found is not None:
            return index.line_of(found.start())
    for word in words:
        at = text.find(json.dumps(word), start)
        if at != -1:
            return index.line_of(at)
    return index.line_of(start)


def read(rel: str, text: str, repository: str, facts: Facts, index: LineIndex) -> None:
    """One MCP configuration file, which the scan routes here by its name (`kind_of`).

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        repository: The repository the file belongs to.
        facts: The facts to record what is read in.
        index: The line index of the text, to give each fact its line.
    """
    key, bare = kind_of(rel) or ("mcpServers", False)
    if len(text) > MAX_BYTES:
        facts.notes.add(Note(rel, "mcp-config-not-read", "too large to read"))
        return
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        # VS Code's file may hold comments, which JSON does not: it is said, and not guessed at.
        facts.notes.add(
            Note(rel, "mcp-config-not-read", "not JSON (a comment or a trailing comma, perhaps)")
        )
        return
    servers = document.get(key) if isinstance(document, dict) else None
    if not isinstance(servers, dict):
        return
    source = file_node(rel)
    for count, (name, entry) in enumerate(servers.items()):
        if count >= MAX_SERVERS:
            facts.notes.add(
                Note(
                    rel,
                    "mcp-config-partly-read",
                    f"more than {MAX_SERVERS} servers; the rest were not read",
                )
            )
            break
        if not isinstance(entry, dict) or not _SERVER.fullmatch(name):
            continue
        start = max(text.find(json.dumps(name)), 0)
        _server(rel, text, index, repository, facts, source, name, entry, start, bare)


def _server(
    rel: str,
    text: str,
    index: LineIndex,
    repository: str,
    facts: Facts,
    source: Node,
    name: str,
    entry: dict[str, Any],
    start: int,
    bare: bool,
) -> None:
    """One server's entry: what it is handed, and where. `start` is where its name is written, and its places are looked for from there."""
    line = index.line_of(start)
    url = (
        entry.get("url")
        if isinstance(entry.get("url"), str)
        else entry.get("httpUrl")
        if isinstance(entry.get("httpUrl"), str)
        else None
    )
    target = server(repository, name)
    if isinstance(entry.get("envFile"), str):
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                READER,
                "an envFile sets more names for this server, in another file",
                bounded(f"{name}: envFile {entry['envFile']}"),
            )
        )
    # A remote server is sent its headers at its URL's host; a host with a computed part is no host.
    where: Node | None = None
    if url is not None:
        try:
            parts = urlsplit(url)
        except ValueError:
            parts = None
        if (
            parts is not None
            and parts.scheme in ("http", "https")
            and parts.hostname
            and not any(c in parts.netloc for c in "${}")
            and _HOSTNAME.fullmatch(parts.hostname)
        ):
            where = host(parts.hostname)
    places: list[
        tuple[str, str, object, bool]
    ] = []  # (what, the entry's own name, its value, whether a written value is a key)
    for field_name in ("env", "headers"):
        values = entry.get(field_name)
        if isinstance(values, dict):
            for item, value in values.items():
                is_key = is_key_header(item) if field_name == "headers" else says_key(item)
                places.append((field_name, item, value, is_key))
    for field_name in ("command", "url", "httpUrl"):
        if isinstance(entry.get(field_name), str):
            places.append((field_name, "", entry[field_name], False))
    if isinstance(entry.get("args"), list):
        places += [("args", "", value, False) for value in entry["args"]]
    for field_name, item, value, is_key in places:
        if not isinstance(value, str):
            continue
        at = _line(text, index, start, item, *(word for word in (value,) if word))
        shown = f"{name}: {field_name} {item}".rstrip()
        names = _names(value, bare and field_name == "env")
        destination = where if field_name == "headers" and where is not None else target
        if not names and "${input:" not in value:
            # A value that expands a name, the shell's own (`${HOME}`) too, is not written out: it is no key in the file.
            if (
                is_key
                and value
                and not is_sops_ciphertext(value)
                and not _BRACED.search(value)
                and not (bare and _BARE.search(value))
            ):
                facts.node(source)
                facts.edge(
                    Edge(source.id, facts.node(destination), "value-in-code"),
                    Evidence(rel, at, READER, bounded(f"{shown} <a literal>")),
                )
            continue
        for found in names:
            read = facts.node(shell_env(repository, found))
            facts.edge(
                Edge(
                    read,
                    facts.node(destination),
                    "sent-to",
                    "",
                    attrs(
                        through=bounded(f"mcp {field_name} {item}".rstrip()), server=bounded(name)
                    ),
                ),
                Evidence(rel, at, READER, bounded(f"{shown} <${found}>")[:MAX_TEXT]),
            )
