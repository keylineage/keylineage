"""The command reference that the documentation build is made from, written from the parser.

`scripts/gen_cli_docs.py` writes one page per command and per command group into a directory, and a
sidebar (`SUMMARY.md`) for `mkdocs-literate-nav`. These tests check the pages it writes.
"""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

from keylineage.audit import BROKEN, DEAD, NOT_KNOWN
from keylineage.cli import build_parser

ROOT = Path(__file__).resolve().parent.parent


def _generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "gen_cli_docs", ROOT / "scripts" / "gen_cli_docs.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def out(tmp_path_factory) -> Path:
    """The directory the generator writes the reference into."""
    directory = tmp_path_factory.mktemp("cli")
    _generator().write_reference(directory)
    return directory


def _commands(parser: argparse.ArgumentParser, parts: tuple[str, ...] = ()):
    """Every (path, parser) in the tree, the root first."""
    yield parts, parser
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, sub in action.choices.items():
                yield from _commands(sub, (*parts, name))


def _slug(parts: tuple[str, ...]) -> str:
    return "-".join(parts) or "index"


def test_every_command_and_group_has_its_own_page(out):
    expected = {f"{_slug(parts)}.md" for parts, _ in _commands(build_parser())}
    written = {p.name for p in out.glob("*.md") if p.name != "SUMMARY.md"}
    assert written == expected


def test_the_sidebar_links_every_page_once(out):
    links = [
        line.split("](", 1)[1].rstrip(")")
        for line in (out / "SUMMARY.md").read_text().splitlines()
        if "](" in line
    ]
    pages = sorted(p.name for p in out.glob("*.md") if p.name != "SUMMARY.md")
    assert sorted(links) == pages


def test_every_flag_and_choice_of_each_command_is_on_its_page(out):
    for parts, parser in _commands(build_parser()):
        page = (out / f"{_slug(parts)}.md").read_text(encoding="utf-8")
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction | argparse._HelpAction):
                continue
            for flag in action.option_strings:
                assert f"`{flag}`" in page, (_slug(parts), flag)
            if not isinstance(action.choices, dict):
                for choice in action.choices or ():
                    assert str(choice) in page, (_slug(parts), choice)


def test_the_usage_on_a_page_is_the_usage_help_prints(out):
    for parts, parser in _commands(build_parser()):
        usage = parser.format_usage().strip().removeprefix("usage: ")
        assert usage in (out / f"{_slug(parts)}.md").read_text(encoding="utf-8"), _slug(parts)


def test_a_pipe_in_help_text_does_not_end_its_table_cell():
    parser = argparse.ArgumentParser(prog="x")
    parser.add_argument("--mode", help="one of a|b|c")
    rows = _generator().arguments_table(parser)
    assert any(r"a\|b\|c" in row for row in rows)


def test_a_command_with_no_arguments_has_no_table():
    assert _generator().arguments_table(argparse.ArgumentParser(prog="x")) == []


def test_the_generator_writes_nothing_outside_its_directory(tmp_path):
    target = tmp_path / "reference"
    _generator().write_reference(target)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["reference"]


# --- what a person wrote keeps up with the parser and the audit ------------------------------------


def _arguments(parser: argparse.ArgumentParser):
    """A parser's own options and positionals: not its subcommands, nor argparse's own `--help`."""
    return [
        action
        for action in parser._actions
        if not isinstance(action, argparse._SubParsersAction | argparse._HelpAction)
    ]


def test_every_option_and_argument_says_what_it_is():
    # One with no help is a row with an empty cell in the command reference, and a bare name in `--help`.
    silent = [
        (_slug(parts), action.option_strings[0] if action.option_strings else action.dest)
        for parts, parser in _commands(build_parser())
        for action in _arguments(parser)
        if not (action.help or "").strip()
    ]
    assert silent == []


def test_troubleshooting_names_every_kind_the_audit_reports():
    page = (ROOT / "docs" / "troubleshooting.md").read_text(encoding="utf-8")
    kinds = [entry[0] for table in (DEAD, BROKEN, NOT_KNOWN) for entry in table]
    assert len(kinds) > 30
    assert [kind for kind in kinds if f"| `{kind}` |" not in page] == []
