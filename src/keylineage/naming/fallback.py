"""Renaming a key's variable in code while what sets the old name keeps working.

`naming plan --mode introduce` makes each Python and JavaScript read of the old name read the new one
first and fall back to the old: `os.getenv("OLD")` becomes `(os.getenv("NEW") or os.getenv("OLD"))`, and
`process.env.OLD` becomes `(process.env.NEW || process.env.OLD)`. A developer's `.env`, a CI setting or a
cluster's environment that still sets only the old name goes on working through the overlap. `--mode
retire` takes each fallback this tool wrote out again (`os.getenv("NEW")`) once nothing sets the old name.

Two more changes finish the move, each asked for by its own flag:

- `--rewrite-default-reads`: a client that reads one name by its own default (`Pinecone()` reads
  `PINECONE_API_KEY`) is given the key instead (`Pinecone(api_key=...)`), so the name it reads can change.
- `--rename-globals`: a module-level name assigned straight from a read of the key takes the new name,
  with every use of it in the file and in the files of the same repository that import it.

Every edit is an exact byte span, like the others `spans` collects, and checks that the bytes it replaces
are the ones the parser names; what cannot be shown to be safe blocks the key with its `file:line`.
"""

from __future__ import annotations

import ast
import keyword
import symtable
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import NamedTuple

from tree_sitter import Node as Syntax

from ..readers.python import CLIENTS, DEFAULTS
from ..walk import is_python, read_text, repository_of

# What a JavaScript or TypeScript program reads its environment from.
JS_CONTAINERS = (b"process.env", b"import.meta.env", b"Bun.env")
_JS_OR = (b"||", b"??")
# A statement whose condition has brackets of its own: a fallback written there keeps them.
_JS_BRACKETED = frozenset(
    {"if_statement", "while_statement", "do_statement", "switch_statement", "with_statement"}
)
_JS_WRITES = frozenset({"assignment_expression", "augmented_assignment_expression"})
_TYPE_PARAMS = frozenset({"TypeVar", "ParamSpec", "TypeVarTuple"})


class Edit(NamedTuple):
    """One byte edit: where it is, the text it replaces and the text that replaces it, its line, and its kind."""

    start: int
    end: int
    old_text: str
    new_text: str
    line: int
    kind: str


@dataclass(frozen=True)
class _Module:
    """A parsed Python file: its path, bytes, tree, and where each line starts."""

    rel: str
    text: str
    raw: bytes
    tree: ast.Module
    starts: tuple[int, ...]


def _starts(raw: bytes) -> tuple[int, ...]:
    found = [0]
    at = raw.find(b"\n")
    while at != -1:
        found.append(at + 1)
        at = raw.find(b"\n", at + 1)
    return tuple(found)


def _module(rel: str, text: str) -> _Module | None:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    raw = text.encode("utf-8")
    return _Module(rel, text, raw, tree, _starts(raw))


def _span(starts: Sequence[int], node: ast.AST) -> tuple[int, int]:
    """A node's bytes: `ast` gives its columns in UTF-8 bytes."""
    return (
        starts[node.lineno - 1] + node.col_offset,  # type: ignore[attr-defined]
        starts[node.end_lineno - 1] + node.end_col_offset,  # type: ignore[attr-defined]
    )


def _same(chunk: bytes, node: ast.AST) -> bool:
    """Whether the bytes are the expression the parser says they are (Python 3.11 can misplace one in an f-string)."""
    try:
        parsed = ast.parse(chunk.decode("utf-8"), mode="eval")
    except (SyntaxError, ValueError, UnicodeDecodeError):
        return False
    return ast.dump(parsed.body) == ast.dump(node)


def _literal(raw: bytes, starts: Sequence[int], node: ast.Constant) -> tuple[int, int, str] | None:
    """The bytes inside a plain one-line string literal, and its quote; None for any other literal."""
    if node.end_lineno != node.lineno:
        return None
    start, end = _span(starts, node)
    chunk = raw[start:end]
    if (
        len(chunk) >= 2
        and chunk[:1] in (b'"', b"'")
        and chunk[-1:] == chunk[:1]
        and chunk[1:-1] == str(node.value).encode("utf-8")
    ):
        return start + 1, end - 1, chunk[:1].decode()
    return None


def is_env_object(expr: ast.AST) -> bool:
    """Whether an expression is the process environment: `os.environ`, or `environ`.

    Args:
        expr: The expression.

    Returns:
        True when it is `os.environ` or `environ`.
    """
    return (isinstance(expr, ast.Name) and expr.id == "environ") or (
        isinstance(expr, ast.Attribute)
        and expr.attr == "environ"
        and isinstance(expr.value, ast.Name)
        and expr.value.id == "os"
    )


def is_env_call(func: ast.AST) -> bool:
    """Whether a called expression reads the environment: `getenv`, `os.getenv`, or `get` or `pop` on it.

    Args:
        func: What a call calls.

    Returns:
        True when the call reads (or, for `pop`, removes) one variable.
    """
    return (
        (isinstance(func, ast.Name) and func.id == "getenv")
        or (
            isinstance(func, ast.Attribute)
            and func.attr == "getenv"
            and isinstance(func.value, ast.Name)
            and func.value.id == "os"
        )
        or (
            isinstance(func, ast.Attribute)
            and func.attr in ("get", "pop")
            and is_env_object(func.value)
        )
    )


def _read(node: ast.AST) -> tuple[str, ast.Constant] | None:
    """A Python read of one variable: its form (`subscript`, `call` or `pop`) and the literal naming it."""
    if (
        isinstance(node, ast.Subscript)
        and is_env_object(node.value)
        and isinstance(node.slice, ast.Constant)
        and isinstance(node.slice.value, str)
    ):
        return "subscript", node.slice
    if isinstance(node, ast.Call) and is_env_call(node.func):
        arg = (
            node.args[0]
            if node.args
            else next((kw.value for kw in node.keywords if kw.arg == "key"), None)
        )
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            pop = isinstance(node.func, ast.Attribute) and node.func.attr == "pop"
            return ("pop" if pop else "call"), arg
    return None


def _reads(node: ast.AST, name: str) -> bool:
    found = _read(node)
    return found is not None and found[0] != "pop" and found[1].value == name


def _first(node: ast.AST, new: str) -> bool:
    """The read this module writes first in a fallback, `X.get("NEW")` or `getenv("NEW")`, with nothing more.

    A read with a default of its own (`os.getenv("NEW", "x")`) is someone else's code: taking the fallback
    out would drop that default.
    """
    return (
        _reads(node, new)
        and isinstance(node, ast.Call)
        and len(node.args) == 1
        and not node.keywords
    )


def _fallback(node: ast.AST, old: str, new: str) -> bool:
    """Whether an expression is a fallback this module writes: a read of `new`, `or` a read of `old`."""
    return (
        isinstance(node, ast.BoolOp)
        and isinstance(node.op, ast.Or)
        and len(node.values) == 2
        and _first(node.values[0], new)
        and _reads(node.values[1], old)
    )


def _inside_fallbacks(tree: ast.AST, old: str, new: str) -> set[int]:
    return {
        id(inner)
        for node in ast.walk(tree)
        if _fallback(node, old, new)
        for inner in ast.walk(node)
        if inner is not node
    }


def python_fallbacks(
    rel: str, tree: ast.Module, raw: bytes, old: str, new: str
) -> tuple[list[Edit], list[str]]:
    """The edits that make each Python read of `old` read `new` first and fall back to `old`.

    A write (`os.environ["OLD"] = ...`) switches directly, so what the program reads next is the value
    it wrote. `os.environ.pop` blocks: a fallback would change what it removes. A read already inside
    such a fallback is left as it is.

    Args:
        rel: The file's repository-relative path.
        tree: The file's syntax tree.
        raw: The file's bytes.
        old: The name being renamed.
        new: The name it becomes.

    Returns:
        The edits, and the reasons any read cannot have its fallback.
    """
    starts = _starts(raw)
    skip = _inside_fallbacks(tree, old, new)
    edits: list[Edit] = []
    blockers: list[str] = []
    for node in ast.walk(tree):
        found = _read(node) if id(node) not in skip else None
        if found is None or found[1].value != old:
            continue
        form, literal = found
        inner = _literal(raw, starts, literal)
        if inner is None:
            continue
        assert isinstance(node, (ast.Subscript, ast.Call))
        if form == "pop":
            blockers.append(
                f"{rel}:{node.lineno}: os.environ.pop removes {old}: a fallback would change what it removes (rename it with --mode atomic)"
            )
            continue
        if isinstance(node, ast.Subscript) and not isinstance(node.ctx, ast.Load):
            edits.append(Edit(inner[0], inner[1], old, new, literal.lineno, "replace"))
            continue
        start, end = _span(starts, node)
        if not _same(raw[start:end], node):
            blockers.append(
                f"{rel}:{node.lineno}: the parser places this read of {old} elsewhere in the file: rename it by hand"
            )
            continue
        quote = inner[2]
        if isinstance(node, ast.Subscript):
            reader = raw[slice(*_span(starts, node.value))].decode("utf-8")
            first = f"{reader}.get({quote}{new}{quote})"
        else:
            reader = raw[slice(*_span(starts, node.func))].decode("utf-8")
            first = f"{reader}({quote}{new}{quote})"
        original = raw[start:end].decode("utf-8")
        edits.append(
            Edit(start, end, original, f"({first} or {original})", node.lineno, "fallback")
        )
    return edits, blockers


def _identifier_byte(byte: int) -> bool:
    return byte >= 0x80 or chr(byte).isalnum() or chr(byte) in "_$"


def _python_brackets(
    raw: bytes, starts: Sequence[int], node: ast.AST, parent: ast.AST | None
) -> tuple[int, int]:
    """A fallback's bytes, with the brackets around it when they are its own (they are not in the tree)."""
    start, end = _span(starts, node)
    if raw[start - 1 : start] != b"(" or raw[end : end + 1] != b")":
        return start, end
    if start >= 2 and _identifier_byte(raw[start - 2]):
        return start, end
    if isinstance(parent, ast.Call) and any(arg is node for arg in parent.args):
        func_end = _span(starts, parent.func)[1]
        if not raw[func_end : start - 1].strip():
            return start, end
    return start - 1, end + 1


def python_collapses(
    tree: ast.Module, raw: bytes, old: str, new: str
) -> tuple[list[Edit], set[int], set[int]]:
    """The edits that take out each Python fallback from `new` to `old`, leaving the read of `new`.

    `(os.environ.get("NEW") or os.environ["OLD"])` becomes `os.environ["NEW"]`: the form the code had,
    with the new name.

    Args:
        tree: The file's syntax tree.
        raw: The file's bytes.
        old: The name being retired.
        new: The name that replaced it.

    Returns:
        The edits; the lines of the reads of `old` they take out; and the lines of any other read of
        `old`, which still needs it.
    """
    starts = _starts(raw)
    parents = {
        id(child): parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)
    }
    edits: list[Edit] = []
    covered: set[int] = set()
    inside: set[int] = set()
    for node in ast.walk(tree):
        if not _fallback(node, old, new):
            continue
        assert isinstance(node, ast.BoolOp)
        second = node.values[1]
        literal = _read(second)[1]  # type: ignore[index]
        inner = _literal(raw, starts, literal)
        whole = _span(starts, node)
        if inner is None or not _same(raw[whole[0] : whole[1]], node):
            continue
        inside |= {id(n) for n in ast.walk(second)}
        covered.add(second.lineno)
        start, end = _python_brackets(raw, starts, node, parents.get(id(node)))
        s2, e2 = _span(starts, second)
        text = (raw[s2 : inner[0]] + new.encode("utf-8") + raw[inner[1] : e2]).decode("utf-8")
        edits.append(
            Edit(start, end, raw[start:end].decode("utf-8"), text, node.lineno, "collapse")
        )
    stray = {
        node.lineno  # type: ignore[attr-defined]
        for node in ast.walk(tree)
        if id(node) not in inside and (found := _read(node)) is not None and found[1].value == old
    }
    return edits, covered, stray


def _text(raw: bytes, node: Syntax) -> bytes:
    return raw[node.start_byte : node.end_byte]


def _line(node: Syntax) -> int:
    return node.start_point[0] + 1


def _js_string(raw: bytes, node: Syntax) -> tuple[str, int, int] | None:
    literal = _text(raw, node)
    inner = literal[1:-1]
    if (
        len(literal) >= 2
        and b"\n" not in literal
        and literal[:1] in (b'"', b"'", b"`")
        and literal[-1:] == literal[:1]
        and not any(mark in inner for mark in (b'"', b"'", b"`", b"\\", b"${"))
    ):
        return inner.decode("utf-8"), node.start_byte + 1, node.end_byte - 1
    return None


def _js_read(raw: bytes, node: Syntax) -> tuple[str, int, int] | None:
    """A JavaScript read of one variable: the name, and where it is written."""
    if node.type == "member_expression":
        obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
        if (
            obj is not None
            and prop is not None
            and _text(raw, obj) in JS_CONTAINERS
            and prop.type == "property_identifier"
        ):
            return _text(raw, prop).decode("utf-8"), prop.start_byte, prop.end_byte
    elif node.type == "subscript_expression":
        obj, index = node.child_by_field_name("object"), node.child_by_field_name("index")
        if obj is not None and index is not None and _text(raw, obj) in JS_CONTAINERS:
            return _js_string(raw, index)
    elif node.type == "call_expression":
        func, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if (
            func is not None
            and _text(raw, func) == b"Deno.env.get"
            and args is not None
            and args.named_children
        ):
            return _js_string(raw, args.named_children[0])
    return None


def _js_key(node: Syntax) -> tuple[int, int, str]:
    return node.start_byte, node.end_byte, node.type


def _js_fallback(raw: bytes, node: Syntax, old: str, new: str) -> Syntax | None:
    """The read of `old` in a fallback this module writes (`NEW || OLD`, or `??`); None for anything else."""
    if node.type != "binary_expression":
        return None
    op = node.child_by_field_name("operator")
    left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
    if op is None or left is None or right is None or _text(raw, op) not in _JS_OR:
        return None
    first, second = _js_read(raw, left), _js_read(raw, right)
    return right if first and second and first[0] == new and second[0] == old else None


def _js_default(raw: bytes, pair: Syntax, old: str, new: str) -> Syntax | None:
    """In `{ NEW: name = process.env.OLD }`, the default: the read of `old` a destructuring falls back to."""
    key, value = pair.child_by_field_name("key"), pair.child_by_field_name("value")
    if (
        pair.type != "pair_pattern"
        or key is None
        or value is None
        or _text(raw, key) != new.encode()
    ):
        return None
    right = value.child_by_field_name("right") if value.type == "assignment_pattern" else None
    found = _js_read(raw, right) if right is not None else None
    return right if found and found[0] == old else None


def _js_walk(node: Syntax) -> Iterator[Syntax]:
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _js_written(node: Syntax) -> bool:
    parent = node.parent
    assert parent is not None  # a read is never the whole program
    if parent.type in _JS_WRITES:
        left = parent.child_by_field_name("left")
        return left is not None and _js_key(left) == _js_key(node)
    return parent.type == "update_expression" or (
        parent.type == "unary_expression" and parent.children[0].type == "delete"
    )


def _opens_statement(raw: bytes, node: Syntax) -> bool:
    """Whether a bracket written at `node` would open a statement that runs on from the line before.

    JavaScript joins `foo()` and a next line that starts with `(` into one call when no semicolon ends
    the first. Any end but `;`, `{` or `}` (a comment included) counts as none.
    """
    at = node
    while at.parent is not None and at.parent.start_byte == node.start_byte:
        at = at.parent
        if at.type == "expression_statement":
            before = raw[: node.start_byte].rstrip()
            return bool(before) and before[-1:] not in (b";", b"{", b"}")
    return False


def js_fallbacks(
    rel: str, root: Syntax, raw: bytes, old: str, new: str
) -> tuple[list[Edit], list[str]]:
    """The edits that make each JavaScript or TypeScript read of `old` read `new` first and fall back to `old`.

    `||` falls back on an empty value, as Python's `or` does. A destructuring falls back with a default,
    `{ NEW: OLD = process.env.OLD }`. A write or `delete` switches directly.

    Args:
        rel: The file's repository-relative path.
        root: The file's syntax tree.
        raw: The file's bytes.
        old: The name being renamed.
        new: The name it becomes.

    Returns:
        The edits, and the reasons any read cannot have its fallback.
    """
    skip: set[tuple[int, int, str]] = set()
    for node in _js_walk(root):
        right = _js_fallback(raw, node, old, new) or _js_default(raw, node, old, new)
        if right is not None:
            skip |= {_js_key(n) for n in _js_walk(right)}
    edits: list[Edit] = []
    blockers: list[str] = []
    for node in _js_walk(root):
        if node.type == "variable_declarator":
            pattern, container = node.child_by_field_name("name"), node.child_by_field_name("value")
            if pattern is None or pattern.type != "object_pattern" or container is None:
                continue
            source = _text(raw, container)
            if source not in JS_CONTAINERS:
                continue
            reader = f"{source.decode()}.{old}"
            for child in pattern.named_children:
                key = child.child_by_field_name("key") if child.type == "pair_pattern" else None
                if (
                    child.type == "shorthand_property_identifier_pattern"
                    and _text(raw, child) == old.encode()
                ):
                    edits.append(
                        Edit(
                            child.start_byte,
                            child.end_byte,
                            old,
                            f"{new}: {old} = {reader}",
                            _line(child),
                            "fallback",
                        )
                    )
                elif key is not None and _text(raw, key) == old.encode():
                    value = child.child_by_field_name("value")
                    if value is None or value.type == "assignment_pattern":
                        blockers.append(
                            f"{rel}:{_line(child)}: a destructured read of {old} with a default of its own: rename it by hand"
                        )
                        continue
                    original = _text(raw, child).decode("utf-8")
                    edits.append(
                        Edit(
                            child.start_byte,
                            child.end_byte,
                            original,
                            f"{new}: {_text(raw, value).decode('utf-8')} = {reader}",
                            _line(child),
                            "fallback",
                        )
                    )
            continue
        found = _js_read(raw, node) if _js_key(node) not in skip else None
        if found is None or found[0] != old:
            continue
        if _js_written(node):
            edits.append(Edit(found[1], found[2], old, new, _line(node), "replace"))
            continue
        if _opens_statement(raw, node):
            blockers.append(
                f"{rel}:{_line(node)}: a fallback here would start the statement with a bracket, joining it to the line before: end that line with ; first"
            )
            continue
        chunk = _text(raw, node)
        first = (
            chunk[: found[1] - node.start_byte] + new.encode() + chunk[found[2] - node.start_byte :]
        )
        edits.append(
            Edit(
                node.start_byte,
                node.end_byte,
                chunk.decode("utf-8"),
                f"({first.decode('utf-8')} || {chunk.decode('utf-8')})",
                _line(node),
                "fallback",
            )
        )
    return edits, blockers


def js_collapses(
    root: Syntax, raw: bytes, old: str, new: str
) -> tuple[list[Edit], set[int], set[int]]:
    """The edits that take out each JavaScript or TypeScript fallback from `new` to `old`.

    Args:
        root: The file's syntax tree.
        raw: The file's bytes.
        old: The name being retired.
        new: The name that replaced it.

    Returns:
        The edits; the lines of the reads of `old` they take out; and the lines of any other read of
        `old`, which still needs it.
    """
    edits: list[Edit] = []
    covered: set[int] = set()
    inside: set[tuple[int, int, str]] = set()
    for node in _js_walk(root):
        right = _js_fallback(raw, node, old, new)
        if right is not None:
            _, at, until = _js_read(raw, right)  # type: ignore[misc]
            text = raw[right.start_byte : at] + new.encode() + raw[until : right.end_byte]
            target, parent = node, node.parent
            if (
                parent is not None
                and parent.type == "parenthesized_expression"
                and parent.named_child_count == 1
                and not (parent.parent is not None and parent.parent.type in _JS_BRACKETED)
                and not (parent.start_byte and _identifier_byte(raw[parent.start_byte - 1]))
            ):
                target = parent
            edits.append(
                Edit(
                    target.start_byte,
                    target.end_byte,
                    _text(raw, target).decode("utf-8"),
                    text.decode("utf-8"),
                    _line(node),
                    "collapse",
                )
            )
        elif (right := _js_default(raw, node, old, new)) is not None:
            value = node.child_by_field_name("value")
            left = value.child_by_field_name("left") if value is not None else None
            # `_js_default` found the pattern's default, so it has a left side.
            assert left is not None
            edits.append(
                Edit(
                    left.end_byte,
                    right.end_byte,
                    raw[left.end_byte : right.end_byte].decode("utf-8"),
                    "",
                    _line(node),
                    "collapse",
                )
            )
        else:
            continue
        covered.add(_line(right))
        inside |= {_js_key(n) for n in _js_walk(right)}
    stray: set[int] = set()
    for node in _js_walk(root):
        found = _js_read(raw, node)
        if found is not None and found[0] == old and _js_key(node) not in inside:
            stray.add(_line(node))
        elif node.type == "variable_declarator":
            pattern, container = node.child_by_field_name("name"), node.child_by_field_name("value")
            if (
                pattern is not None
                and container is not None
                and _text(raw, container) in JS_CONTAINERS
            ):
                for child in pattern.named_children:
                    key = (
                        child.child_by_field_name("key") if child.type == "pair_pattern" else child
                    )
                    if key is not None and _text(raw, key) == old.encode():
                        stray.add(_line(child))
    return edits, covered, stray


def _short(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    return func.attr if isinstance(func, ast.Attribute) else ""


def _bindings(tree: ast.AST, name: str) -> Iterator[ast.AST]:
    """Every node that binds `name` anywhere in a file, in any scope."""
    for node in ast.walk(tree):
        if (
            (isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load) and node.id == name)
            or (isinstance(node, ast.arg) and node.arg == name)
            or (
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                and node.name == name
            )
            or (isinstance(node, ast.alias) and (node.asname or node.name.split(".")[0]) == name)
            or (isinstance(node, ast.ExceptHandler) and node.name == name)
            or (isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names)
            or (isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name == name)
            or (isinstance(node, ast.MatchMapping) and node.rest == name)
            or (type(node).__name__ in _TYPE_PARAMS and getattr(node, "name", None) == name)
        ):
            yield node


def _tables(table: symtable.SymbolTable) -> Iterator[symtable.SymbolTable]:
    for child in table.get_children():
        yield child
        yield from _tables(child)


def _one_name(module: _Module, name: str, binding: ast.AST) -> list[str]:
    """Why `name` is not one module-level name throughout the file, bound only by `binding`; empty when it is."""
    problems = [
        f"{module.rel}:{getattr(node, 'lineno', 1)}: {name} is bound here as well: rename it by hand"
        for node in _bindings(module.tree, name)
        if node is not binding
    ]
    try:
        table = symtable.symtable(module.text, module.rel, "exec")
    except SyntaxError:
        return [*problems, f"{module.rel}: the file's scopes cannot be read"]
    problems += [
        f"{module.rel}:{inner.get_lineno()}: {name} is a local name in {inner.get_name()}: rename it by hand"
        for inner in _tables(table)
        if name in inner.get_identifiers() and not inner.lookup(name).is_global()
    ]
    return problems


def _used(tree: ast.AST, name: str) -> bool:
    return any(isinstance(node, ast.Name) and node.id == name for node in ast.walk(tree)) or any(
        True for _ in _bindings(tree, name)
    )


def _key_globals(tree: ast.Module, old: str, new: str) -> Iterator[tuple[ast.Name, ast.stmt]]:
    """Each module-level name assigned straight from a read of `old`, or from a fallback to it."""
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target, value = stmt.targets[0], stmt.value
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            target, value = stmt.target, stmt.value
        else:
            continue
        if isinstance(target, ast.Name) and (_reads(value, old) or _fallback(value, old, new)):
            yield target, stmt


def _nested(node: ast.AST, parents: dict[int, ast.AST]) -> bool:
    at = parents.get(id(node))
    while at is not None:
        if isinstance(at, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return True
        at = parents.get(id(at))
    return False


def _binds_os(tree: ast.Module) -> bool | None:
    """True when the module imports `os` at its top, False when nothing names `os`, None when `os` is something else."""
    imports = [
        alias
        for stmt in tree.body
        if isinstance(stmt, ast.Import)
        for alias in stmt.names
        if alias.asname is None and alias.name.split(".")[0] == "os"
    ]
    if any(not any(node is alias for alias in imports) for node in _bindings(tree, "os")):
        return None
    return bool(imports)


def _import_os(module: _Module) -> Edit | None:
    """`import os`, on a line of its own after the module's docstring and `__future__` imports; None when no such line is free."""
    body, at = module.tree.body, 0
    if isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        at = 1
    while getattr(body[at], "module", None) == "__future__":
        at += 1
    first = body[at]
    line = min([first.lineno] + [d.lineno for d in getattr(first, "decorator_list", [])])
    if at and line <= (body[at - 1].end_lineno or 0):
        return None
    return Edit(module.starts[line - 1], module.starts[line - 1], "", "import os\n", line, "import")


def _clients(short: str, old: str) -> list[str]:
    return [
        c
        for c in DEFAULTS
        if c.rsplit(".", 1)[-1] == short and any(v == old for v, _ in DEFAULTS[c])
    ]


def _parameter(short: str, old: str) -> str | None:
    """The parameter a client made as `short()` takes the key by, when `old` is the one name it reads by default."""
    clients = _clients(short, old)
    params = {CLIENTS[c][1][0] for c in clients}
    if any(len(DEFAULTS[c]) != 1 for c in clients) or len(params) != 1:
        return None
    return params.pop()


def passable(short: str, old: str) -> bool:
    """Whether `pass_key` can give a client the key it reads by default: it reads that one name and no other.

    Args:
        short: The client's name as called (`Pinecone`).
        old: The name it reads by default.

    Returns:
        True when the client reads `old`, and only `old`, by default.
    """
    return _parameter(short, old) is not None


def pass_key(
    rel: str, text: str, line: int, short: str, old: str, new: str, mode: str, renamed: bool
) -> tuple[list[Edit], list[str]]:
    """The edits that give a client the key it read by its own default, so the name it reads can change.

    `Pinecone()` becomes `Pinecone(api_key=NAME)` where the file has a module-level name that holds the
    key and is in reach of the call, and `Pinecone(api_key=(os.getenv("NEW") or os.getenv("OLD")))`
    otherwise (`os.getenv("NEW")` in an atomic rename). Only a client that reads this one name by default
    is changed: one that reads several, any of which may be the key, is left blocked.

    Args:
        rel: The file's repository-relative path.
        text: The file's text.
        line: The line the client is made on.
        short: The client's name as called (`Pinecone`).
        old: The name the client read by default.
        new: The name it is to read.
        mode: `introduce` or `atomic`.
        renamed: Whether module-level names that hold the key take the new name in the same plan.

    Returns:
        The edits, and the reasons the key cannot be passed.
    """
    module = _module(rel, text)
    if module is None:
        return [], [f"{rel}: the file could not be parsed"]
    param = _parameter(short, old)
    if param is None:
        names = sorted({v for c in _clients(short, old) for v, _ in DEFAULTS[c]}) or [old]
        return [], [
            f"{rel}:{line}: {short}() reads {', '.join(names)} by its own default: which one is the key is not known, so pass it by hand"
        ]
    calls = [
        node
        for node in ast.walk(module.tree)
        if isinstance(node, ast.Call) and node.lineno == line and _short(node.func) == short
    ]
    if len(calls) != 1:
        return [], [f"{rel}:{line}: not one call to {short}() on this line: pass the key by hand"]
    call = calls[0]
    end = _span(module.starts, call)[1]
    if any(kw.arg == param for kw in call.keywords):
        return [], [f"{rel}:{line}: the call to {short}() cannot be read: pass the key by hand"]
    parents = {id(c): p for p in ast.walk(module.tree) for c in ast.iter_child_nodes(p)}
    holder = next(
        (
            target
            for target, stmt in _key_globals(module.tree, old, new)
            if not _one_name(module, target.id, target)
            and (_nested(call, parents) or call.lineno > (stmt.end_lineno or stmt.lineno))
        ),
        None,
    )
    edits: list[Edit] = []
    if holder is not None:
        value, kind = (new if renamed else holder.id), "argument"
    else:
        binds = _binds_os(module.tree)
        added = None if binds else _import_os(module)
        if binds is None or (not binds and added is None):
            return [], [f"{rel}:{line}: os cannot be imported here: pass the key by hand"]
        if added is not None:
            edits.append(added)
        if mode == "introduce":
            value, kind = f'(os.getenv("{new}") or os.getenv("{old}"))', "fallback"
        else:
            value, kind = f'os.getenv("{new}")', "insert"
    given = [*call.args, *call.keywords]
    if given:
        at = max(_span(module.starts, node)[1] for node in given)
        edits.append(Edit(at, at, "", f", {param}={value}", line, kind))
    else:
        edits.append(Edit(end - 1, end - 1, "", f"{param}={value}", line, kind))
    return edits, []


def _module_names(rel: str, repository: str) -> set[str]:
    """Every dotted name a file can be imported by, from its whole path in its repository down to its own name."""
    inside = rel if repository in ("", ".") else rel[len(repository) + 1 :]
    parts = inside[: -len(".py")].split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return {
        ".".join(parts[at:])
        for at in range(len(parts))
        if all(p.isidentifier() for p in parts[at:])
    }


def _relative(rel: str, level: int, module: str | None) -> set[str]:
    """The files a relative import in `rel` names."""
    folders = rel.split("/")[:-1]
    if level - 1 > len(folders):
        return set()
    base = folders[: len(folders) - (level - 1)] + (module.split(".") if module else [])
    joined = "/".join(base)
    return {f"{joined}.py", f"{joined}/__init__.py"} if joined else {"__init__.py"}


class _Importers:
    """The Python files of a tree, parsed once, and which file each import names."""

    def __init__(self, root: str, files: Sequence[str], repositories: frozenset[str]):
        self.root = root
        self.repositories = repositories
        self.python = sorted(rel for rel in files if is_python(rel))
        self.by_name: dict[str, set[str]] = {}
        for rel in self.python:
            for name in _module_names(rel, repository_of(rel, repositories)):
                self.by_name.setdefault(name, set()).add(rel)
        self.parsed: dict[str, _Module | None] = {}

    def module(self, rel: str) -> _Module | None:
        if rel not in self.parsed:
            text = read_text(self.root, rel)
            self.parsed[rel] = _module(rel, text) if isinstance(text, str) else None
        return self.parsed[rel]

    def names(self, importer: str, dotted: str, defining: str) -> str:
        """Whether an absolute import in `importer` names `defining`: `yes`, `no`, `elsewhere` or `ambiguous`."""
        found = self.by_name.get(dotted, set())
        if defining not in found:
            return "no"
        repository = repository_of(importer, self.repositories)
        local = {rel for rel in found if repository_of(rel, self.repositories) == repository}
        if repository != repository_of(defining, self.repositories):
            return "no" if local else "elsewhere"
        return "yes" if local == {defining} else "ambiguous"


def _attribute_edits(
    module: _Module, qualifier: str, name: str, new: str
) -> tuple[list[Edit], list[str]]:
    edits: list[Edit] = []
    blockers: list[str] = []
    for node in ast.walk(module.tree):
        if not (isinstance(node, ast.Attribute) and node.attr == name):
            continue
        if ast.unparse(node.value) != qualifier:
            continue
        end = _span(module.starts, node)[1]
        start = end - len(name.encode("utf-8"))
        if module.raw[start:end] != name.encode("utf-8"):
            blockers.append(
                f"{module.rel}:{node.lineno}: the parser places {qualifier}.{name} elsewhere: rename it by hand"
            )
            continue
        edits.append(Edit(start, end, name, new, node.lineno, "global"))
    return edits, blockers


def _name_edits(module: _Module, name: str, new: str) -> tuple[list[Edit], list[str]]:
    edits: list[Edit] = []
    blockers: list[str] = []
    size = len(name.encode("utf-8"))
    for node in ast.walk(module.tree):
        if isinstance(node, ast.Name) and node.id == name:
            start = module.starts[node.lineno - 1] + node.col_offset
            if module.raw[start : start + size] != name.encode("utf-8"):
                blockers.append(
                    f"{module.rel}:{node.lineno}: the parser places {name} elsewhere: rename it by hand"
                )
                continue
            edits.append(Edit(start, start + size, name, new, node.lineno, "global"))
    return edits, blockers


def _alias_edit(module: _Module, alias: ast.alias, new: str) -> Edit | None:
    start = module.starts[alias.lineno - 1] + alias.col_offset
    size = len(alias.name.encode("utf-8"))
    if module.raw[start : start + size] != alias.name.encode("utf-8"):
        return None
    return Edit(start, start + size, alias.name, new, alias.lineno, "global")


def _exports(module: _Module, name: str, new: str) -> Iterable[Edit]:
    """`__all__`'s entry for `name`."""
    for stmt in module.tree.body:
        targets = stmt.targets if isinstance(stmt, ast.Assign) else [getattr(stmt, "target", None)]
        value = getattr(stmt, "value", None)
        if not any(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
            continue
        if isinstance(value, (ast.List, ast.Tuple)):
            for item in value.elts:
                if isinstance(item, ast.Constant) and item.value == name:
                    inner = _literal(module.raw, module.starts, item)
                    if inner is not None:
                        yield Edit(inner[0], inner[1], name, new, item.lineno, "global")


def _importer_edits(
    importers: _Importers, importer: _Module, defining: str, name: str, new: str
) -> tuple[list[Edit], list[str], bool, bool]:
    """The edits in one file for a name it imports from `defining`.

    Also the reasons any cannot be made; whether the file imports `defining` at all, for the review of
    strings (`getattr`); and whether it imports the name at its top, under the same name, so that it
    passes the name on to whatever imports it from there.
    """
    edits: list[Edit] = []
    blockers: list[str] = []
    imports = reexports = False
    where = f"{importer.rel}"
    top = {id(stmt) for stmt in importer.tree.body}

    def _names(stmt: ast.ImportFrom, dotted: str | None) -> str:
        if stmt.level:
            return "yes" if defining in _relative(importer.rel, stmt.level, dotted) else "no"
        return importers.names(importer.rel, dotted or "", defining) if dotted else "no"

    for stmt in ast.walk(importer.tree):
        if isinstance(stmt, ast.ImportFrom):
            whole = _names(stmt, stmt.module)
            imports = imports or whole != "no"
            for alias in stmt.names:
                sub = f"{stmt.module}.{alias.name}" if stmt.module else alias.name
                if whole != "no" and alias.name in ("*", name):
                    if whole != "yes":
                        why = (
                            "is in another repository"
                            if whole == "elsewhere"
                            else "names more than one file"
                        )
                        blockers.append(
                            f"{where}:{stmt.lineno}: imports {name} from a module that {why}: rename it by hand"
                        )
                    elif alias.name == "*":
                        blockers.append(
                            f"{where}:{stmt.lineno}: imports * from the module that defines {name}: rename it by hand"
                        )
                    elif (edit := _alias_edit(importer, alias, new)) is None:
                        blockers.append(
                            f"{where}:{stmt.lineno}: the parser places {name} elsewhere: rename it by hand"
                        )
                    else:
                        edits.append(edit)
                        if alias.asname is None:
                            # At the top of a module, it is that module's name now: others may import it from there.
                            reexports = reexports or id(stmt) in top
                            blockers += _one_name(importer, name, alias)
                            more, why_not = _name_edits(importer, name, new)
                            edits += more
                            blockers += why_not
                        if _used(importer.tree, new):
                            blockers.append(f"{where}: {new} is already a name in this file")
                elif alias.name != "*" and _names(stmt, sub) != "no":
                    found, why_not = _attribute_edits(
                        importer, alias.asname or alias.name, name, new
                    )
                    if found and _names(stmt, sub) != "yes":
                        blockers.append(
                            f"{where}:{stmt.lineno}: uses {name} from a module in another repository, or more than one: rename it by hand"
                        )
                    imports = True
                    edits += found
                    blockers += why_not
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                resolved = importers.names(importer.rel, alias.name, defining)
                if resolved == "no":
                    continue
                found, why_not = _attribute_edits(importer, alias.asname or alias.name, name, new)
                if found and resolved != "yes":
                    blockers.append(
                        f"{where}:{stmt.lineno}: uses {name} from a module in another repository, or more than one: rename it by hand"
                    )
                imports = True
                edits += found
                blockers += why_not
    return edits, blockers, imports, reexports


def rename_globals(
    root: str,
    files: Sequence[str],
    repositories: frozenset[str],
    defining: Sequence[str],
    old: str,
    new: str,
) -> tuple[list[tuple[str, Edit]], list[str], list[tuple[str, tuple[str, ...]]]]:
    """The edits that give each module-level name holding the key the key's new name, everywhere it is used.

    A name counts when a module assigns it once, at its top level, straight from a read of `old` (or from
    a fallback to it): `PINECONE_KEY = os.getenv("PINECONE_API_KEY")`. Not a client made with the key,
    and not a name copied from another. Its uses in the file, `__all__`, and the files of the same
    repository that import it (`from m import NAME`, `import m` ... `m.NAME`) change with it, and so do the
    files that import it from a module that imports it in turn (a package's `__init__.py`). It blocks when
    it is bound more than once or is a local name somewhere, when the new name is taken, on `from m import
    *`, on an importer in another repository, and on an import that could name more than one file.

    Args:
        root: The tree the plan is made from.
        files: Every file in the tree.
        repositories: The tree's repositories.
        defining: The Python files that read `old`.
        old: The variable being renamed.
        new: Its new name, which the module-level names take.

    Returns:
        Each edit with its file; the reasons any cannot be made; and each renamed name, with the files
        to search by hand for it in strings (`getattr(m, "NAME")`).
    """
    importers = _Importers(root, files, repositories)
    edits: list[tuple[str, Edit]] = []
    blockers: list[str] = []
    review: list[tuple[str, tuple[str, ...]]] = []
    for rel in sorted(set(defining)):
        module = importers.module(rel)
        if module is None:
            continue
        holders = [target for target, _ in _key_globals(module.tree, old, new) if target.id != new]
        if len(holders) > 1:
            blockers.append(
                f"{rel}: {', '.join(t.id for t in holders)} all hold the key and cannot all take its one new name: rename them by hand"
            )
            continue
        for target in holders:
            name = target.id
            if not new.isidentifier() or keyword.iskeyword(new):
                blockers.append(f"{rel}:{target.lineno}: {new} cannot be a Python name")
                continue
            blockers += _one_name(module, name, target)
            if _used(module.tree, new):
                blockers.append(f"{rel}: {new} is already a name in this file")
            found, why_not = _name_edits(module, name, new)
            edits += [(rel, edit) for edit in [*found, *_exports(module, name, new)]]
            blockers += why_not
            # Each module that has the name: this one, then each that imports it at its top and so passes it on.
            sources, passing, seen = [rel], {rel}, {rel}
            while sources:
                source = sources.pop(0)
                for other in importers.python:
                    text = read_text(root, other) if other not in importers.parsed else name
                    if (
                        other in passing
                        or not isinstance(text, str)
                        or (name not in text and "*" not in text)
                    ):
                        continue
                    parsed = importers.module(other)
                    if parsed is None:
                        continue
                    more, why, imports, reexports = _importer_edits(
                        importers, parsed, source, name, new
                    )
                    edits += [(other, edit) for edit in more]
                    blockers += why
                    if imports:
                        seen.add(other)
                    if reexports:
                        passing.add(other)
                        sources.append(other)
                        edits += [(other, edit) for edit in _exports(parsed, name, new)]
            review.append((name, tuple(sorted(seen))))
    return edits, sorted(set(blockers)), review
