"""Write the command reference into `docs/cli/`, from the parser that runs the commands.

Run before every documentation build (`scripts/build_docs.sh`, CI, CONTRIBUTING). The output is
generated and gitignored, so it cannot drift from `keylineage --help`. Each command group and each
command gets a page with its usage, its help and its options. `SUMMARY.md` is the sidebar, read by
`mkdocs-literate-nav`.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from keylineage.cli import build_parser

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "docs" / "cli"


def subcommands(parser: argparse.ArgumentParser) -> list[tuple[str, str, argparse.ArgumentParser]]:
    """The subcommands of a parser as (name, help, parser), in the order they were added."""
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            helps = {choice.dest: choice.help or "" for choice in action._choices_actions}
            return [(name, helps.get(name, ""), sub) for name, sub in action.choices.items()]
    return []


def usage(parser: argparse.ArgumentParser) -> str:
    """The usage line, as `--help` prints it, without the leading `usage: `."""
    return parser.format_usage().strip().removeprefix("usage: ")


def cell(text: str) -> str:
    """Text for a table cell: one line, with the pipes that would end the cell escaped."""
    return " ".join(text.split()).replace("|", "\\|")


def help_of(action: argparse.Action) -> str:
    """An option's help, with the `%(default)s`-style placeholders argparse fills in."""
    text = action.help or ""
    if "%(" in text:
        text = text % {**vars(action), "prog": ""}
    return text


def arguments_table(parser: argparse.ArgumentParser) -> list[str]:
    """A table of a parser's own arguments, positionals first. Empty when it has none.

    Values are written as `--help` writes them (`{introduce,retire,remove}`, `HASH`), by argparse's own formatter.
    """
    formatter = parser._get_formatter()
    positionals, options = [], []
    for action in parser._actions:
        if isinstance(action, argparse._HelpAction | argparse._SubParsersAction):
            continue
        if action.option_strings:
            name = ", ".join(f"`{flag}`" for flag in action.option_strings)
            if action.nargs != 0:
                name += f" `{formatter._format_args(action, action.dest.upper())}`"
            options.append((name, action.required, help_of(action)))
        else:
            name = f"`{formatter._format_args(action, action.dest)}`"
            positionals.append((name, action.nargs not in ("?", "*"), help_of(action)))
    rows = [
        f"| {name} | {'yes' if required else 'no'} | {cell(text)} |"
        for name, required, text in positionals + options
    ]
    if not rows:
        return []
    return ["| Argument | Required | What it does |", "| --- | --- | --- |", *rows, ""]


def command_page(
    title: str,
    parser: argparse.ArgumentParser,
    summary: str,
    children: list[tuple[str, str, str]],
) -> str:
    """One page: the command, its usage, what it does, its own arguments and its subcommands.

    `children` holds (name, link, what it does) for each subcommand.
    """
    lines = [f"# `{title}`", "", summary, "", "## Usage", "", "```text", usage(parser), "```", ""]
    arguments = arguments_table(parser)
    if arguments:
        lines += ["## Arguments", "", *arguments]
    if children:
        lines += ["## Subcommands", "", "| Command | What it does |", "| --- | --- |"]
        lines += [f"| [`{name}`]({link}) | {cell(text)} |" for name, link, text in children]
        lines.append("")
    return "\n".join(lines) + "\n"


def write_reference(out: Path) -> None:
    """Write the overview, every command page, and the sidebar (`SUMMARY.md`) into `out`."""
    out.mkdir(parents=True, exist_ok=True)
    sidebar: list[str] = []

    def emit(parts: list[str], parser: argparse.ArgumentParser, text: str) -> None:
        slug = "-".join(parts) or "index"
        subs = subcommands(parser)
        children = [(name, f"{'-'.join([*parts, name])}.md", what) for name, what, _ in subs]
        title = " ".join(["keylineage", *parts])
        (out / f"{slug}.md").write_text(
            command_page(title, parser, text, children), encoding="utf-8"
        )
        label = parts[-1] if parts else "Overview"
        sidebar.append(f"{'    ' * len(parts)}* [{label}]({slug}.md)")
        for name, what, sub in subs:
            emit([*parts, name], sub, what or sub.description or "")

    top = build_parser()
    emit([], top, top.description or "")
    (out / "SUMMARY.md").write_text("\n".join(sidebar) + "\n", encoding="utf-8")


def main() -> None:
    """Write the reference into `docs/cli/` (or the directory given as the one argument)."""
    write_reference(Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_OUT)


if __name__ == "__main__":
    main()
