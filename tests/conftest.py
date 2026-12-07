from __future__ import annotations

import os
import textwrap
from pathlib import Path

import pytest

from keylineage.rotate import http as rotate_http
from keylineage.rotate import run as rotate_run


@pytest.fixture(autouse=True)
def _no_vault_address(monkeypatch: pytest.MonkeyPatch) -> None:
    """A probe of Vault records where the shell points it, and a cleanup compares: the same in every test whatever the shell sets."""
    for name in ("VAULT_ADDR", "VAULT_AGENT_ADDR", "VAULT_NAMESPACE"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _no_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    """No profile names an aws endpoint: a test of that asks through `run.ask_endpoint`, or its own stand-in."""
    monkeypatch.setattr(rotate_run, "ASK", lambda profile, setting: (1, "", "exit code 1"))
    for name in [n for n in os.environ if n.startswith("AWS_ENDPOINT_URL")]:
        monkeypatch.delenv(name)


@pytest.fixture(autouse=True)
def _aws_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The aws tool's alias file and models are the user's (`~/.aws`): no test reads them; one that wants some makes its own."""
    monkeypatch.setattr(rotate_http, "_aws_home", lambda environ: str(tmp_path / "aws-home"))


@pytest.fixture(autouse=True)
def _no_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """keylineage's own settings are the user's: no test reads them. A test that wants some writes its own there."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "settings"))
    monkeypatch.setattr(rotate_run, "LISTED", set())


@pytest.fixture(autouse=True)
def _undo_asks_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """An undo's read that fails is asked again for 90 seconds in a real run; a test that wants that sets its own wait."""
    monkeypatch.setattr(rotate_run, "UNDO_WAIT_SECONDS", 0.0)
    monkeypatch.setattr(rotate_run, "SETTLE_SECONDS", 0.0)


def write_tree(root: Path, files: dict[str, str]) -> str:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")
    return str(root)


@pytest.fixture
def tree(tmp_path: Path):
    """Write a small tree of files and return its root."""

    def make(files: dict[str, str]) -> str:
        return write_tree(tmp_path, files)

    return make


def edges(document: dict, kind: str | None = None, dst: str | None = None) -> list[dict]:
    return [
        e
        for e in document["edges"]
        if (kind is None or e["kind"] == kind) and (dst is None or e["dst"] == dst)
    ]


def node_ids(document: dict, kind: str | None = None) -> list[str]:
    return [n["id"] for n in document["nodes"] if kind is None or n["kind"] == kind]


def places(edge: dict) -> list[tuple[str, int, str]]:
    return [(e["file"], e["line"], e["reader"]) for e in edge["evidence"]]


def unresolved(document: dict) -> list[tuple[str, int, str]]:
    return [(u["file"], u["line"], u["reader"]) for u in document["unresolved"]]
