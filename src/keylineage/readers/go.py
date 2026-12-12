"""Go code: where it reads an environment variable, from a tree-sitter syntax tree, never by running anything.

- **Reads.** `os.Getenv("NAME")`, `os.LookupEnv("NAME")` and `syscall.Getenv("NAME")`, under
  whatever name the file imports the package as (`import myos "os"`). A package imported with
  `.` puts `Getenv` in the file's own names, and is read that way too.
- **A name kept in a constant.** A `const` at the top of the file given a string written out
  stands for that string. A name that is neither is listed as unresolved.

Not read yet: a key sent anywhere, a struct filled from the environment (`envconfig`, `env`
struct tags), and a function of the repository that reads for its caller.

The parser recurses on some inputs, so each file is parsed on a thread with a stack sized from
the file, as the JavaScript reader does.
"""

from __future__ import annotations

import tree_sitter_go
from tree_sitter import Language, Parser
from tree_sitter import Node as Syntax

from ..model import Edge, Evidence, Facts, Note, Unresolved, bounded, file_node
from .javascript import MIN_STACK_BYTES, STACK_BYTES_PER_INPUT_BYTE, _on_own_stack
from .python import _ENV_NAME, env

READER = "go.env-read"
_GO = Language(tree_sitter_go.language())
READS = frozenset({"os.Getenv", "os.LookupEnv", "syscall.Getenv"})
MAX_DEPTH = 256


def _text(node: Syntax | None) -> str:
    return (node.text or b"").decode("utf-8", "replace") if node is not None else ""


def _string(node: Syntax | None) -> str | None:
    """A string written out in full: `"NAME"` with no escape, or a raw `` `NAME` ``. None for anything else."""
    if node is not None and node.type == "raw_string_literal":
        return _text(node)[1:-1]
    if (
        node is None
        or node.type != "interpreted_string_literal"
        or any(child.type == "escape_sequence" for child in node.named_children)
    ):
        return None
    return _text(node)[1:-1]


def _imports(root: Syntax) -> tuple[dict[str, str], set[str]]:
    """Collect Go package import aliases and dot-imported packages from `root`.

    Returns `(alias_to_path, dot_imported_paths)` for resolving selector and bare calls.
    """
    found: dict[str, str] = {}
    dotted: set[str] = set()
    work = [child for child in root.named_children if child.type == "import_declaration"]
    while work:
        node = work.pop()
        if node.type in ("import_declaration", "import_spec_list"):
            work.extend(node.named_children)
        elif node.type == "import_spec":
            path = _string(node.child_by_field_name("path"))
            name = node.child_by_field_name("name")
            if path is not None and name is not None and _text(name) == ".":
                dotted.add(
                    path
                )  # each package imported with `.`: several may be, and none hides another (L8)
            elif path is not None:
                found[_text(name) if name is not None else path.rsplit("/", 1)[-1]] = path
    return found, dotted


def _constants(root: Syntax) -> dict[str, str]:
    """Each `const` at the top of the file given one string written out, by its name. One given twice is no one string."""
    found: dict[str, str | None] = {}
    for declaration in (
        child for child in root.named_children if child.type == "const_declaration"
    ):
        for spec in (child for child in declaration.named_children if child.type == "const_spec"):
            # The grammar gives the commas between names the field `name` too: only the identifiers are names.
            names = [
                child for child in spec.children_by_field_name("name") if child.type == "identifier"
            ]
            value = spec.child_by_field_name("value")
            values = (
                value.named_children
                if value is not None and value.type == "expression_list"
                else [value]
            )
            for index, name in enumerate(names):
                text = _string(values[index]) if index < len(values) else None
                found[_text(name)] = None if _text(name) in found else text
    return {name: text for name, text in found.items() if text is not None}


def _read_tree(rel: str, repository: str, facts: Facts, data: bytes) -> None:
    root = Parser(_GO).parse(data).root_node
    if root.has_error:
        facts.notes.add(
            Note(
                rel,
                "go-partly-parsed",
                "the parser did not accept all of it; read where it recovered",
            )
        )
    (imports, dotted), constants = _imports(root), _constants(root)
    source = file_node(rel)
    work: list[tuple[Syntax, int]] = [(root, 0)]
    while work:
        node, depth = work.pop()
        if depth > MAX_DEPTH:
            facts.notes.add(
                Note(
                    rel,
                    "go-partly-parsed",
                    f"nested deeper than {MAX_DEPTH} levels; what is below that was not read",
                )
            )
            continue
        work.extend((child, depth + 1) for child in node.named_children)
        if node.type != "call_expression" or node.has_error:
            continue
        called = node.child_by_field_name("function")
        if called is not None and called.type == "selector_expression":
            operand, field = (
                called.child_by_field_name("operand"),
                called.child_by_field_name("field"),
            )
            path = (
                f"{imports.get(_text(operand), '')}.{_text(field)}"
                if operand is not None and operand.type == "identifier"
                else ""
            )
        else:
            path = next(
                (
                    f"{package}.{_text(called)}"
                    for package in sorted(dotted)
                    if f"{package}.{_text(called)}" in READS
                ),
                "",
            )
        if path not in READS:
            continue
        arguments = node.child_by_field_name("arguments")
        first = (
            arguments.named_children[0]
            if arguments is not None and arguments.named_children
            else None
        )
        name = (
            constants.get(_text(first))
            if first is not None and first.type == "identifier"
            else _string(first)
        )
        line = node.start_point[0] + 1
        if name is None or not _ENV_NAME.fullmatch(name):
            facts.unresolved.add(
                Unresolved(rel, line, READER, "the name is computed", bounded(f"{path}(...)"))
            )
            continue
        facts.node(source)
        facts.edge(
            Edge(source.id, facts.node(env(repository, name)), "reads"),
            Evidence(rel, line, READER, bounded(f"{path}({name})")),
        )


def read(rel: str, text: str, repository: str, facts: Facts) -> None:
    """Parse a Go source file on a dedicated stack and record env reads into `facts`.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        repository: The repository the file belongs to.
        facts: The facts to record what is read in.
    """
    data = text.encode("utf-8")
    megabyte = 1024 * 1024
    stack = max(MIN_STACK_BYTES, -(-len(data) * STACK_BYTES_PER_INPUT_BYTE // megabyte) * megabyte)
    if not _on_own_stack(stack, lambda: _read_tree(rel, repository, facts, data)):
        facts.notes.add(
            Note(rel, "go-not-parsed", "no thread with a large enough stack could be started")
        )
