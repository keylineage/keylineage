"""Exact AST and structured byte-span collection for `keylineage naming`.

Every rewrite targets exact UTF-8 byte spans proven by a parser (`ast`, `tree-sitter`, `yaml`,
`json`, or line grammar) to name the environment variable itself. Framework-coupled sites
(SDK implicit defaults, Pydantic `BaseSettings` fields without explicit alias, Spring relaxed
names, Kubernetes `envFrom`, computed `Unresolved` env reads, and unreadable/partly-parsed files)
fail closed and block the key with exact `file:line` reasons.
"""

from __future__ import annotations

import ast
import json
import os
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from typing import Any

import icontract
import tree_sitter_bash
import tree_sitter_go
import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_rust
import tree_sitter_typescript
import yaml
from tree_sitter import Language, Parser
from tree_sitter import Node as Syntax

from ..model import open_regular, scrubbed
from ..readers import actions, mcp
from ..readers.python import READER_DEFAULT
from ..unbind import _item as _yaml_item
from ..unbind import _parent as _yaml_parent
from ..walk import (
    MAX_FILE_BYTES,
    is_compose,
    is_dockerfile,
    is_dotenv,
    is_go,
    is_java,
    is_javascript,
    is_python,
    is_rust,
    is_shell,
    is_spring_config,
    is_yaml,
    read_text,
    repository_of,
    walk,
)
from . import fallback

_TS_LANGS: dict[str, Language] = {
    "js": Language(tree_sitter_javascript.language()),
    "ts": Language(tree_sitter_typescript.language_typescript()),
    "tsx": Language(tree_sitter_typescript.language_tsx()),
    "rust": Language(tree_sitter_rust.language()),
    "go": Language(tree_sitter_go.language()),
    "java": Language(tree_sitter_java.language()),
    "bash": Language(tree_sitter_bash.language()),
}

_ENV_UNRESOLVED_READERS = frozenset(
    {
        "python.env-read",
        "python.settings",
        "javascript.env-read",
        "rust.env-read",
        "go.env-read",
        "java.env-read",
        "shell.env-read",
        "k8s.env-secret-key-ref",
        "github.actions-workflow",
    }
)
_BLOCKING_NOTES = frozenset({"too-large"})
# A file noted as not read in full by these may still name the variable: it blocks the key when its
# bytes hold the name, or cannot be read to tell (a directory that could not be listed always does).
_UNREAD_NOTES = frozenset(
    {
        "not-utf8",
        "unreadable",
        "yaml-error",
        "yaml-too-deep",
        "dockerfile-not-read",
        "mcp-config-not-read",
        "terraform-not-read",
        "run-not-read",
    }
)
_DOC_EXTS = frozenset({".md", ".markdown", ".rst", ".txt"})
_DOTENV_TEMPLATE = re.compile(r"(?i)(?:^|/)\.env\.(?:example|sample|template|dist)$")
_SIMPLE_PLACEHOLDER = re.compile(r"^\s*(?:\$\{[^}]+\})?\s*$")
_SAFE_CONFIG_VALUE = re.compile(
    r"""^\s*(?:["']\s*["'])?\s*$"""
    r"""|^\s*["']?(?:\$\{|\$\{\{|\$\(|\$[A-Za-z_][A-Za-z0-9_]*|\{\{|<(?:path|avp):|ref\+|op://|arn:)"""
)


def _is_safe_config_value(val: str) -> bool:
    """Whether a config binding's value is empty or a secret/template reference (never a hardcoded literal secret)."""
    return bool(_SAFE_CONFIG_VALUE.match(val))


@dataclass(frozen=True, order=True)
class EditSpan:
    """One exact UTF-8 byte edit in a repository file."""

    rel: str
    start_byte: int
    end_byte: int
    old_text: str
    new_text: str
    line: int
    role: str  # "code" or "config"
    kind: str  # "replace", "insert", or "delete"

    def to_dict(self) -> dict[str, Any]:
        """Serialize this edit span to a JSON-compatible dictionary.

        Returns:
            The edit as a JSON-compatible dictionary.
        """
        return {
            "rel": self.rel,
            "start_byte": self.start_byte,
            "end_byte": self.end_byte,
            "old_text": self.old_text,
            "new_text": self.new_text,
            "line": self.line,
            "role": self.role,
            "kind": self.kind,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EditSpan:
        """Deserialize an `EditSpan` from a validated plan dictionary.

        Args:
            data: A plan entry that has already been validated.

        Returns:
            The edit.
        """
        return cls(
            rel=str(data["rel"]),
            start_byte=int(data["start_byte"]),
            end_byte=int(data["end_byte"]),
            old_text=str(data["old_text"]),
            new_text=str(data["new_text"]),
            line=int(data["line"]),
            role=str(data["role"]),
            kind=str(data["kind"]),
        )


@dataclass(frozen=True, order=True)
class ManualHit:
    """A non-AST occurrence of `old_name` reported for manual review, never edited."""

    file: str
    line: int
    excerpt: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this manual-review hit to a JSON-compatible dictionary.

        Returns:
            The hit as a JSON-compatible dictionary.
        """
        return {"file": self.file, "line": self.line, "excerpt": self.excerpt}


@icontract.ensure(
    lambda raw, result: (
        len(result) == raw.count(b"\n") + 1
        and result[0] == 0
        and (len(result) == 1 or result[-1] <= len(raw))
    )
)
def _line_starts(raw: bytes) -> list[int]:
    starts = [0]
    pos = 0
    while (idx := raw.find(b"\n", pos)) != -1:
        starts.append(idx + 1)
        pos = idx + 1
    return starts


@icontract.ensure(lambda text, result: "".join(result) == text)
def text_lines(text: str) -> list[str]:
    """`text`'s lines, each with its end, broken after a line feed alone, as `_line_starts` counts them.

    `str.splitlines` breaks on a form feed, U+2028, U+0085 and others too, so its line numbers are
    not the ones the byte offsets give.

    Args:
        text: The text.

    Returns:
        Its lines, each with its line feed but a last one that has none.
    """
    lines = [line + "\n" for line in text.split("\n")]
    lines[-1] = lines[-1][:-1]
    return lines if lines[-1] else lines[:-1]


def _char_to_byte_map(text: str) -> list[int]:
    offsets = [0]
    total = 0
    for ch in text:
        total += len(ch.encode("utf-8"))
        offsets.append(total)
    return offsets


@icontract.require(lambda starts, offset: len(starts) >= 1 and starts[0] == 0 and offset >= 0)
@icontract.ensure(
    lambda starts, offset, result: (
        1 <= result <= len(starts)
        and starts[result - 1] <= offset
        and (result == len(starts) or offset < starts[result])
    )
)
def _line_of_byte(starts: Sequence[int], offset: int) -> int:
    lo, hi = 0, len(starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if starts[mid] <= offset:
            lo = mid
        else:
            hi = mid - 1
    return lo + 1


def _duplicate_block(
    raw: bytes, s_byte: int, e_byte: int, inner_s: int, inner_e: int, new_name: str
) -> bytes:
    """Duplicate `raw[s_byte:e_byte]` replacing `[inner_s:inner_e]` with `new_name`, ensuring a leading newline if missing."""
    orig = raw[s_byte:e_byte]
    dup = orig[: inner_s - s_byte] + new_name.encode("utf-8") + orig[inner_e - s_byte :]
    return dup if orig.endswith(b"\n") else b"\n" + dup


def _may_name(root: str, rel: str, old_name: str) -> bool:
    """Whether a file the scan did not read in full may name `old_name`: its bytes hold it, in UTF-8 or UTF-16, or cannot be read."""
    try:
        with open_regular(os.path.join(root, *rel.split("/")), follow=False) as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except (OSError, ValueError):
        return True
    return any(old_name.encode(codec) in data for codec in ("utf-8", "utf-16-le", "utf-16-be"))


def _parse_ts(lang_key: str, raw: bytes) -> Syntax:
    return Parser(_TS_LANGS[lang_key]).parse(raw).root_node


def _ts_walk(node: Syntax) -> Iterable[Syntax]:
    stack = [node]
    while stack:
        curr = stack.pop()
        yield curr
        stack.extend(reversed(curr.children))


def _unquote_span(raw: bytes, node: Syntax, old_name: str) -> tuple[int, int] | None:
    """If `node` is a single-line plain quoted string literal equal to `old_name`, return its inner byte span."""
    literal = raw[node.start_byte : node.end_byte]
    if (
        len(literal) >= 2
        and b"\n" not in literal
        and b"\r" not in literal
        and literal[:1] in (b'"', b"'", b"`")
        and literal[-1:] == literal[:1]
        and literal[1:-1] == old_name.encode("utf-8")
    ):
        return node.start_byte + 1, node.end_byte - 1
    return None


def _first_arg_span(raw: bytes, args: Syntax | None, old_name: str) -> tuple[int, int] | None:
    if args is None or not args.named_children:
        return None
    return _unquote_span(raw, args.named_children[0], old_name)


def _python_spans(
    rel: str, text: str, raw: bytes, old_name: str, new_name: str, mode: str = "atomic"
) -> tuple[list[EditSpan], list[str]]:
    """Collect direct Python AST env-read and explicit Pydantic Field alias spans; in `introduce`, env reads fall back to the old name."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return [], []
    starts = _line_starts(raw)
    target = old_name.encode("utf-8")
    spans: list[EditSpan] = []

    def _const_span(node: ast.AST) -> tuple[int, int, int] | None:
        if (
            not isinstance(node, ast.Constant)
            or node.value != old_name
            or node.end_lineno != node.lineno
            or node.end_col_offset is None
        ):
            return None
        start = starts[node.lineno - 1] + node.col_offset
        end = starts[node.lineno - 1] + node.end_col_offset
        chunk = raw[start:end]
        if (
            len(chunk) >= 2
            and chunk[:1] in (b'"', b"'")
            and chunk[-1:] == chunk[:1]
            and chunk[1:-1] == target
        ):
            return start + 1, end - 1, node.lineno
        return None

    def _nonempty_kw(keywords: Sequence[ast.keyword], name: str) -> bool:
        return any(
            kw.arg == name and isinstance(kw.value, ast.Constant) and bool(kw.value.value)
            for kw in keywords
        )

    def _has_env_prefix(cls_node: ast.ClassDef) -> bool:
        if _nonempty_kw(cls_node.keywords, "env_prefix"):
            return True
        for stmt in cls_node.body:
            if (
                isinstance(stmt, ast.Assign)
                and isinstance(stmt.value, ast.Call)
                and any(isinstance(t, ast.Name) and t.id == "model_config" for t in stmt.targets)
                and _nonempty_kw(stmt.value.keywords, "env_prefix")
            ):
                return True
            if (
                isinstance(stmt, ast.ClassDef)
                and stmt.name == "Config"
                and any(
                    isinstance(inner, ast.Assign)
                    and isinstance(inner.value, ast.Constant)
                    and bool(inner.value.value)
                    and any(isinstance(t, ast.Name) and t.id == "env_prefix" for t in inner.targets)
                    for inner in stmt.body
                )
            ):
                return True
        return False

    prefixed_calls = {
        id(child)
        for node in ast.walk(tree)
        if isinstance(node, ast.ClassDef) and _has_env_prefix(node)
        for child in ast.walk(node)
        if isinstance(child, ast.Call)
    }

    blockers: list[str] = []
    if mode == "introduce":
        edits, blockers = fallback.python_fallbacks(rel, tree, raw, old_name, new_name)
        spans.extend(EditSpan(rel, *edit[:5], "code", edit.kind) for edit in edits)

    for node in ast.walk(tree):
        if mode == "introduce" and (
            isinstance(node, ast.Subscript)
            or (isinstance(node, ast.Call) and fallback.is_env_call(node.func))
        ):
            continue
        if isinstance(node, ast.Subscript) and fallback.is_env_object(node.value):
            if found := _const_span(node.slice):
                spans.append(
                    EditSpan(
                        rel, found[0], found[1], old_name, new_name, found[2], "code", "replace"
                    )
                )
        elif isinstance(node, ast.Call):
            if fallback.is_env_call(node.func):
                arg_node = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg == "key"), None)
                )
                if arg_node is not None and (found := _const_span(arg_node)):
                    spans.append(
                        EditSpan(
                            rel, found[0], found[1], old_name, new_name, found[2], "code", "replace"
                        )
                    )
            elif id(node) not in prefixed_calls and (
                (isinstance(node.func, ast.Name) and node.func.id == "Field")
                or (isinstance(node.func, ast.Attribute) and node.func.attr == "Field")
            ):
                for kw in node.keywords:
                    if kw.arg in ("alias", "validation_alias") and (found := _const_span(kw.value)):
                        spans.append(
                            EditSpan(
                                rel,
                                found[0],
                                found[1],
                                old_name,
                                new_name,
                                found[2],
                                "code",
                                "replace",
                            )
                        )
    return spans, blockers


def _js_lang_key(rel: str) -> str:
    lower = rel.lower()
    if lower.endswith(".tsx"):
        return "tsx"
    if lower.endswith((".ts", ".mts", ".cts")):
        return "ts"
    return "js"


def _js_spans(
    rel: str, raw: bytes, old_name: str, new_name: str, mode: str = "atomic"
) -> tuple[list[EditSpan], list[str]]:
    """Collect direct JS/TS AST env-read spans (`process.env`, `import.meta.env`, `Bun.env`, `Deno.env.get`); in `introduce`, reads fall back to the old name."""
    root = _parse_ts(_js_lang_key(rel), raw)
    if mode == "introduce":
        edits, blockers = fallback.js_fallbacks(rel, root, raw, old_name, new_name)
        return [EditSpan(rel, *edit[:5], "code", edit.kind) for edit in edits], blockers
    starts = _line_starts(raw)
    target = old_name.encode("utf-8")
    spans: list[EditSpan] = []

    def _txt(n: Syntax) -> bytes:
        return raw[n.start_byte : n.end_byte]

    def _is_env_container(n: Syntax | None) -> bool:
        return n is not None and _txt(n) in (b"process.env", b"import.meta.env", b"Bun.env")

    for node in _ts_walk(root):
        if node.type == "member_expression":
            obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
            if _is_env_container(obj) and prop is not None and _txt(prop) == target:
                spans.append(
                    EditSpan(
                        rel,
                        prop.start_byte,
                        prop.end_byte,
                        old_name,
                        new_name,
                        _line_of_byte(starts, prop.start_byte),
                        "code",
                        "replace",
                    )
                )
        elif node.type == "subscript_expression":
            obj, idx = node.child_by_field_name("object"), node.child_by_field_name("index")
            if (
                _is_env_container(obj)
                and idx is not None
                and (found := _unquote_span(raw, idx, old_name))
            ):
                spans.append(
                    EditSpan(
                        rel,
                        found[0],
                        found[1],
                        old_name,
                        new_name,
                        _line_of_byte(starts, found[0]),
                        "code",
                        "replace",
                    )
                )
        elif node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if (
                fn is not None
                and _txt(fn) == b"Deno.env.get"
                and (found := _first_arg_span(raw, node.child_by_field_name("arguments"), old_name))
            ):
                spans.append(
                    EditSpan(
                        rel,
                        found[0],
                        found[1],
                        old_name,
                        new_name,
                        _line_of_byte(starts, found[0]),
                        "code",
                        "replace",
                    )
                )
        elif node.type == "variable_declarator":
            lhs, rhs = node.child_by_field_name("name"), node.child_by_field_name("value")
            if lhs is not None and lhs.type == "object_pattern" and _is_env_container(rhs):
                for child in lhs.named_children:
                    if (
                        child.type == "shorthand_property_identifier_pattern"
                        and _txt(child) == target
                    ):
                        spans.append(
                            EditSpan(
                                rel,
                                child.start_byte,
                                child.end_byte,
                                old_name,
                                f"{new_name}: {old_name}",
                                _line_of_byte(starts, child.start_byte),
                                "code",
                                "replace",
                            )
                        )
                    elif child.type == "pair_pattern":
                        key = child.child_by_field_name("key")
                        if key is not None and _txt(key) == target:
                            spans.append(
                                EditSpan(
                                    rel,
                                    key.start_byte,
                                    key.end_byte,
                                    old_name,
                                    new_name,
                                    _line_of_byte(starts, key.start_byte),
                                    "code",
                                    "replace",
                                )
                            )
    return spans, []


def _rust_spans(rel: str, raw: bytes, old_name: str, new_name: str) -> list[EditSpan]:
    """Collect direct Rust AST env-read spans (`std::env::var`, `env::var_os`, `env!`, `option_env!`)."""
    root = _parse_ts("rust", raw)
    starts = _line_starts(raw)
    spans: list[EditSpan] = []

    def _txt(n: Syntax) -> bytes:
        return raw[n.start_byte : n.end_byte]

    for node in _ts_walk(root):
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if (
                fn is not None
                and _txt(fn) in (b"std::env::var", b"env::var", b"std::env::var_os", b"env::var_os")
                and (found := _first_arg_span(raw, node.child_by_field_name("arguments"), old_name))
            ):
                spans.append(
                    EditSpan(
                        rel,
                        found[0],
                        found[1],
                        old_name,
                        new_name,
                        _line_of_byte(starts, found[0]),
                        "code",
                        "replace",
                    )
                )
        elif node.type == "macro_invocation":
            macro = node.child_by_field_name("macro")
            if macro is not None and _txt(macro) in (b"env", b"option_env"):
                first_lit = next((c for c in _ts_walk(node) if c.type == "string_literal"), None)
                if first_lit is not None and (found := _unquote_span(raw, first_lit, old_name)):
                    spans.append(
                        EditSpan(
                            rel,
                            found[0],
                            found[1],
                            old_name,
                            new_name,
                            _line_of_byte(starts, found[0]),
                            "code",
                            "replace",
                        )
                    )
    return spans


def _go_spans(rel: str, raw: bytes, old_name: str, new_name: str) -> list[EditSpan]:
    """Collect direct Go AST env-read spans (`os.Getenv`, `os.LookupEnv`)."""
    root = _parse_ts("go", raw)
    starts = _line_starts(raw)
    spans: list[EditSpan] = []
    for node in _ts_walk(root):
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if (
                fn is not None
                and raw[fn.start_byte : fn.end_byte] in (b"os.Getenv", b"os.LookupEnv")
                and (found := _first_arg_span(raw, node.child_by_field_name("arguments"), old_name))
            ):
                spans.append(
                    EditSpan(
                        rel,
                        found[0],
                        found[1],
                        old_name,
                        new_name,
                        _line_of_byte(starts, found[0]),
                        "code",
                        "replace",
                    )
                )
    return spans


def _java_spans(rel: str, raw: bytes, old_name: str, new_name: str) -> list[EditSpan]:
    """Collect direct Java AST env-read spans (`System.getenv`, `getProperty`, `@Value("${OLD}")`)."""
    root = _parse_ts("java", raw)
    starts = _line_starts(raw)
    spans: list[EditSpan] = []
    placeholder_re = re.compile(rf"\$\{{({re.escape(old_name)})(?::[^}}]*)?\}}".encode())

    def _txt(n: Syntax) -> bytes:
        return raw[n.start_byte : n.end_byte]

    for node in _ts_walk(root):
        if node.type == "method_invocation":
            name_node, obj = node.child_by_field_name("name"), node.child_by_field_name("object")
            if (
                name_node is not None
                and (
                    (_txt(name_node) == b"getenv" and obj is not None and _txt(obj) == b"System")
                    or _txt(name_node) == b"getProperty"
                )
                and (found := _first_arg_span(raw, node.child_by_field_name("arguments"), old_name))
            ):
                spans.append(
                    EditSpan(
                        rel,
                        found[0],
                        found[1],
                        old_name,
                        new_name,
                        _line_of_byte(starts, found[0]),
                        "code",
                        "replace",
                    )
                )
        elif node.type == "annotation":
            name_node = node.child_by_field_name("name")
            if name_node is not None and _txt(name_node) == b"Value":
                for child in _ts_walk(node):
                    if child.type == "string_literal":
                        for match in placeholder_re.finditer(_txt(child)):
                            s = child.start_byte + match.start(1)
                            e = child.start_byte + match.end(1)
                            spans.append(
                                EditSpan(
                                    rel,
                                    s,
                                    e,
                                    old_name,
                                    new_name,
                                    _line_of_byte(starts, s),
                                    "code",
                                    "replace",
                                )
                            )
    return spans


def _shell_spans(
    rel: str,
    raw: bytes,
    old_name: str,
    new_name: str,
    base_offset: int = 0,
    full_starts: Sequence[int] | None = None,
    mode: str = "atomic",
) -> tuple[list[EditSpan], list[str]]:
    """Collect direct Bash AST `$OLD`, `${OLD...}`, and `export OLD=...` spans (refusing indirect `${!OLD}`).

    A `local`, `declare`, `typeset` or `readonly` of the name blocks it: a function's own variable of
    that name shadows the environment's, and its uses are not the variable's.
    """
    root = _parse_ts("bash", raw)
    starts = full_starts if full_starts is not None else _line_starts(raw)
    target = old_name.encode("utf-8")
    spans: list[EditSpan] = []
    blockers: list[str] = []

    def _txt(n: Syntax) -> bytes:
        return raw[n.start_byte : n.end_byte]

    for node in _ts_walk(root):
        if node.type == "simple_expansion" or (
            node.type == "expansion" and not _txt(node).startswith(b"${!")
        ):
            var = next((c for c in node.named_children if c.type == "variable_name"), None)
            if var is not None and _txt(var) == target:
                s, e = base_offset + var.start_byte, base_offset + var.end_byte
                spans.append(
                    EditSpan(
                        rel, s, e, old_name, new_name, _line_of_byte(starts, s), "code", "replace"
                    )
                )
        elif node.type == "declaration_command" and node.children[0].type != "export":
            for child in node.named_children:
                declared = (
                    child.child_by_field_name("name")
                    if child.type == "variable_assignment"
                    else child
                )
                if (
                    declared is not None
                    and declared.type == "variable_name"
                    and _txt(declared) == target
                ):
                    line = _line_of_byte(starts, base_offset + node.start_byte)
                    blockers.append(
                        f"{rel}:{line}: shell `{node.children[0].type}` declares its own {old_name}; update manually"
                    )
        elif node.type == "declaration_command":
            for child in node.named_children:
                if child.type == "variable_assignment":
                    lhs = child.child_by_field_name("name")
                    if lhs is not None and _txt(lhs) == target and mode == "introduce":
                        # Both names must be bound while code moves; a second export would copy the value's text.
                        blockers.append(
                            f"{rel}:{_line_of_byte(starts, base_offset + lhs.start_byte)}: shell export of {old_name} "
                            "cannot be given a second name by introduce; use --mode atomic or add the export by hand"
                        )
                    elif lhs is not None and _txt(lhs) == target:
                        s, e = base_offset + lhs.start_byte, base_offset + lhs.end_byte
                        spans.append(
                            EditSpan(
                                rel,
                                s,
                                e,
                                old_name,
                                new_name,
                                _line_of_byte(starts, s),
                                "config",
                                "replace",
                            )
                        )
    return spans, blockers


def _scalar_inner_bytes(
    text: str, char_map: Sequence[int], node: yaml.ScalarNode, old_name: str
) -> tuple[int, int] | None:
    """Exact UTF-8 byte span of `old_name` inside a YAML scalar node."""
    s_char, e_char = node.start_mark.index, node.end_mark.index
    raw_piece = text[s_char:e_char]
    if raw_piece == old_name:
        return char_map[s_char], char_map[e_char]
    if (
        len(raw_piece) >= 2
        and raw_piece[0] in ("'", '"')
        and raw_piece[-1] == raw_piece[0]
        and raw_piece[1:-1] == old_name
    ):
        return char_map[s_char + 1], char_map[e_char - 1]
    return None


def _yaml_parsed(text: str) -> list[Any] | None:
    try:
        return list(yaml.safe_load_all(text)) or [None]
    except yaml.YAMLError:
        return None


def _yaml_mapping_block(lines: list[str], at: int) -> tuple[int, int]:
    """0-based line range [start, end) of a YAML mapping entry starting at `at`."""
    col = len(lines[at]) - len(lines[at].lstrip(" "))
    end = at + 1
    while end < len(lines) and (
        not lines[end].strip()
        or lines[end].lstrip().startswith("#")
        or (len(lines[end]) - len(lines[end].lstrip(" "))) > col
    ):
        end += 1
    while end > at + 1 and (not lines[end - 1].strip() or lines[end - 1].lstrip().startswith("#")):
        end -= 1
    return at, end


def _yaml_drop_parent(lines: list[str], start: int, end: int) -> tuple[int, int]:
    """Grow [start, end) to include a preceding `env:` key only when this list item is its sole child."""
    item_col = len(lines[start]) - len(lines[start].lstrip(" "))
    after = end
    while after < len(lines) and (
        not lines[after].strip() or lines[after].lstrip().startswith("#")
    ):
        after += 1
    if after < len(lines):
        after_col = len(lines[after]) - len(lines[after].lstrip(" "))
        if after_col > item_col or (
            after_col == item_col and lines[after].lstrip().startswith("-")
        ):
            return start, end
    return _yaml_parent(lines, start, end)


def _yaml_spans(
    rel: str,
    text: str,
    raw: bytes,
    old_name: str,
    new_name: str,
    mode: str,
    is_workflow: bool,
    is_compose_file: bool,
) -> tuple[list[EditSpan], list[str], set[int]]:
    """Collect YAML structured spans for K8s, GitHub Actions, Compose, and generic binding maps, plus covered lines."""
    try:
        docs = [d for d in yaml.compose_all(text) if d is not None]
    except yaml.YAMLError:
        return [], [f"{rel}:1: YAML could not be composed"], set()
    char_map = _char_to_byte_map(text)
    starts = _line_starts(raw)
    lines = text_lines(text)
    spans: list[EditSpan] = []
    blockers: list[str] = []
    covered: set[int] = set()

    def _emit_config_entry(
        scalar_node: yaml.ScalarNode,
        is_list_item: bool,
        literal_value: str | None = None,
        in_flow: bool = False,
    ) -> None:
        inner = _scalar_inner_bytes(text, char_map, scalar_node, old_name)
        if inner is None:
            return
        line_no = _line_of_byte(starts, inner[0])
        if literal_value is not None and not _is_safe_config_value(literal_value):
            blockers.append(
                f"{rel}:{line_no}: YAML binding holds a literal value; move to a secret store or update manually"
            )
            return
        at = line_no - 1
        # A key of a flow mapping (`env: {A: x, B: y}`) shares its line: it is no block of its own.
        if in_flow:
            block = None
        else:
            block = _yaml_item(lines, at) if is_list_item else _yaml_mapping_block(lines, at)
        if block is not None:
            covered.update(range(block[0] + 1, block[1] + 1))
        if mode == "atomic":
            spans.append(
                EditSpan(rel, inner[0], inner[1], old_name, new_name, line_no, "config", "replace")
            )
            return
        if block is None:
            blockers.append(f"{rel}:{line_no}: YAML item is not a standalone block for {mode}")
            return
        b_start, b_end = block
        if mode == "retire":
            if is_list_item:
                b_start, b_end = _yaml_drop_parent(lines, b_start, b_end)
            s_byte = starts[b_start]
            e_byte = starts[b_end] if b_end < len(starts) else len(raw)
            patched = raw[:s_byte] + raw[e_byte:]
            if _yaml_parsed(patched.decode("utf-8")) is None:
                blockers.append(f"{rel}:{line_no}: removing binding broke YAML syntax")
                return
            spans.append(
                EditSpan(
                    rel,
                    s_byte,
                    e_byte,
                    raw[s_byte:e_byte].decode("utf-8"),
                    "",
                    line_no,
                    "config",
                    "delete",
                )
            )
            return
        s_byte = starts[b_start]
        e_byte = starts[b_end] if b_end < len(starts) else len(raw)
        dup_block = _duplicate_block(raw, s_byte, e_byte, inner[0], inner[1], new_name)
        patched = raw[:e_byte] + dup_block + raw[e_byte:]
        if _yaml_parsed(patched.decode("utf-8")) is None:
            blockers.append(f"{rel}:{line_no}: dual-binding broke YAML syntax")
            return
        spans.append(
            EditSpan(
                rel, e_byte, e_byte, "", dup_block.decode("utf-8"), line_no, "config", "insert"
            )
        )

    expr_re = re.compile(rf"\$\{{\{{\s*env\.({re.escape(old_name)})\b")
    expand_re = re.compile(rf"\$\(({re.escape(old_name)})\)")

    # Only a key of an `env:` map (or Compose's `environment:`) names a variable. A key of any other
    # map that happens to equal the name, a Secret's `stringData`, a step's `with:` or a called
    # workflow's `secrets:`, is read by what refers to it by that key, so it is left as it is.
    env_maps = ("env",) if is_workflow else ("env", "environment")

    def _visit(node: yaml.Node, parent_key: str = "") -> None:
        if isinstance(node, yaml.MappingNode):
            for k_node, v_node in node.value:
                k_val = k_node.value if isinstance(k_node, yaml.ScalarNode) else ""
                if (
                    isinstance(k_node, yaml.ScalarNode)
                    and k_val == old_name
                    and parent_key in env_maps
                ):
                    lit_val = v_node.value if isinstance(v_node, yaml.ScalarNode) else None
                    _emit_config_entry(
                        k_node,
                        is_list_item=False,
                        literal_value=lit_val,
                        in_flow=bool(node.flow_style),
                    )
                if k_val == "env" and isinstance(v_node, yaml.SequenceNode):
                    for item in v_node.value:
                        if isinstance(item, yaml.MappingNode):
                            item_name_node: yaml.ScalarNode | None = None
                            item_val: str | None = None
                            for ik, iv in item.value:
                                if (
                                    isinstance(ik, yaml.ScalarNode)
                                    and ik.value == "name"
                                    and isinstance(iv, yaml.ScalarNode)
                                    and iv.value == old_name
                                ):
                                    item_name_node = iv
                                elif (
                                    isinstance(ik, yaml.ScalarNode)
                                    and ik.value == "value"
                                    and isinstance(iv, yaml.ScalarNode)
                                ):
                                    item_val = iv.value
                            if item_name_node is not None:
                                _emit_config_entry(
                                    item_name_node, is_list_item=True, literal_value=item_val
                                )
                elif (
                    is_compose_file
                    and k_val == "environment"
                    and isinstance(v_node, yaml.SequenceNode)
                ):
                    for item in v_node.value:
                        if isinstance(item, yaml.ScalarNode) and (
                            item.value == old_name or item.value.startswith(f"{old_name}=")
                        ):
                            s_char = item.start_mark.index
                            raw_piece = text[s_char : item.end_mark.index]
                            offset = 1 if raw_piece[:1] in ("'", '"') else 0
                            if raw_piece[offset : offset + len(old_name)] == old_name:
                                s_b, e_b = (
                                    char_map[s_char + offset],
                                    char_map[s_char + offset + len(old_name)],
                                )
                                line_no = _line_of_byte(starts, s_b)
                                if "=" in item.value and not _is_safe_config_value(
                                    item.value.split("=", 1)[1]
                                ):
                                    blockers.append(
                                        f"{rel}:{line_no}: Compose environment entry holds a literal value; update manually"
                                    )
                                    continue
                                if mode == "atomic":
                                    spans.append(
                                        EditSpan(
                                            rel,
                                            s_b,
                                            e_b,
                                            old_name,
                                            new_name,
                                            line_no,
                                            "config",
                                            "replace",
                                        )
                                    )
                                else:
                                    at = line_no - 1
                                    s_line, e_line = (
                                        starts[at],
                                        (starts[at + 1] if at + 1 < len(starts) else len(raw)),
                                    )
                                    if mode == "retire":
                                        spans.append(
                                            EditSpan(
                                                rel,
                                                s_line,
                                                e_line,
                                                raw[s_line:e_line].decode("utf-8"),
                                                "",
                                                line_no,
                                                "config",
                                                "delete",
                                            )
                                        )
                                    else:
                                        dup = _duplicate_block(
                                            raw, s_line, e_line, s_b, e_b, new_name
                                        )
                                        spans.append(
                                            EditSpan(
                                                rel,
                                                e_line,
                                                e_line,
                                                "",
                                                dup.decode("utf-8"),
                                                line_no,
                                                "config",
                                                "insert",
                                            )
                                        )
                elif (
                    is_workflow
                    and k_val == "run"
                    and isinstance(v_node, yaml.ScalarNode)
                    and mode != "retire"
                ):
                    s_b, e_b = char_map[v_node.start_mark.index], char_map[v_node.end_mark.index]
                    run_spans, run_blockers = _shell_spans(
                        rel,
                        raw[s_b:e_b],
                        old_name,
                        new_name,
                        base_offset=s_b,
                        full_starts=starts,
                        mode=mode,
                    )
                    spans.extend(run_spans)
                    blockers.extend(run_blockers)
                _visit(v_node, parent_key=k_val)
        elif isinstance(node, yaml.SequenceNode):
            for item in node.value:
                _visit(item, parent_key=parent_key)
        elif isinstance(node, yaml.ScalarNode) and mode != "retire":
            s_char = node.start_mark.index
            raw_piece = text[s_char : node.end_mark.index]
            if is_workflow:
                for match in expr_re.finditer(raw_piece):
                    s_b, e_b = char_map[s_char + match.start(1)], char_map[s_char + match.end(1)]
                    spans.append(
                        EditSpan(
                            rel,
                            s_b,
                            e_b,
                            old_name,
                            new_name,
                            _line_of_byte(starts, s_b),
                            "code",
                            "replace",
                        )
                    )
            for match in expand_re.finditer(raw_piece):
                s_b, e_b = char_map[s_char + match.start(1)], char_map[s_char + match.end(1)]
                spans.append(
                    EditSpan(
                        rel,
                        s_b,
                        e_b,
                        old_name,
                        new_name,
                        _line_of_byte(starts, s_b),
                        "config",
                        "replace",
                    )
                )

    for doc in docs:
        _visit(doc)
    return spans, blockers, covered


def _dotenv_spans(
    rel: str, text: str, raw: bytes, old_name: str, new_name: str, mode: str
) -> tuple[list[EditSpan], list[str]]:
    """Collect `.env` spans, refusing to copy/diff files that hold literal secret values."""
    starts = _line_starts(raw)
    lines = text_lines(text)
    line_re = re.compile(rf"^(\s*(?:export\s+)?)({re.escape(old_name)})(\s*=)(.*)$")
    spans: list[EditSpan] = []
    blockers: list[str] = []
    is_template = bool(_DOTENV_TEMPLATE.search(rel))

    for idx, line in enumerate(lines):
        match = line_re.match(line.rstrip("\r\n"))
        if not match:
            continue
        val_part = match.group(4).split("#", 1)[0].strip()
        if not is_template and not _SIMPLE_PLACEHOLDER.fullmatch(val_part):
            blockers.append(
                f"{rel}:{idx + 1}: dotenv file holds a non-empty literal value; update local .env manually (keylineage never copies or diffs secret values)"
            )
            continue
        s_line, e_line = starts[idx], (starts[idx + 1] if idx + 1 < len(starts) else len(raw))
        name_s = s_line + len(match.group(1).encode("utf-8"))
        name_e = name_s + len(old_name.encode("utf-8"))
        if mode == "atomic":
            spans.append(
                EditSpan(rel, name_s, name_e, old_name, new_name, idx + 1, "config", "replace")
            )
        elif mode == "retire":
            spans.append(
                EditSpan(
                    rel,
                    s_line,
                    e_line,
                    raw[s_line:e_line].decode("utf-8"),
                    "",
                    idx + 1,
                    "config",
                    "delete",
                )
            )
        else:
            dup = _duplicate_block(raw, s_line, e_line, name_s, name_e, new_name)
            spans.append(
                EditSpan(rel, e_line, e_line, "", dup.decode("utf-8"), idx + 1, "config", "insert")
            )
    return spans, blockers


def _dockerfile_spans(
    rel: str, text: str, raw: bytes, old_name: str, new_name: str, mode: str
) -> tuple[list[EditSpan], list[str]]:
    """Collect Dockerfile `ENV`/`ARG`/`--mount=...,env=` spans."""
    starts = _line_starts(raw)
    lines = text_lines(text)
    env_arg_re = re.compile(
        rf"^(\s*(?:ENV|ARG)\s+)({re.escape(old_name)})(?=$|[\s=])(.*)$", re.IGNORECASE
    )
    mount_re = re.compile(rf"(--mount=[^\s]*\benv=)({re.escape(old_name)})(?=$|[,\s])")
    spans: list[EditSpan] = []
    blockers: list[str] = []

    for idx, line in enumerate(lines):
        s_line, e_line = starts[idx], (starts[idx + 1] if idx + 1 < len(starts) else len(raw))
        if m1 := env_arg_re.match(line.rstrip("\r\n")):
            rest = m1.group(3).lstrip(" \t=")
            if rest and not _is_safe_config_value(rest):
                blockers.append(
                    f"{rel}:{idx + 1}: Dockerfile ENV/ARG holds a literal value; update manually"
                )
                continue
            name_s = s_line + len(m1.group(1).encode("utf-8"))
            name_e = name_s + len(old_name.encode("utf-8"))
            if mode == "atomic":
                spans.append(
                    EditSpan(rel, name_s, name_e, old_name, new_name, idx + 1, "config", "replace")
                )
            elif mode == "retire":
                spans.append(
                    EditSpan(
                        rel,
                        s_line,
                        e_line,
                        raw[s_line:e_line].decode("utf-8"),
                        "",
                        idx + 1,
                        "config",
                        "delete",
                    )
                )
            else:
                dup = _duplicate_block(raw, s_line, e_line, name_s, name_e, new_name)
                spans.append(
                    EditSpan(
                        rel, e_line, e_line, "", dup.decode("utf-8"), idx + 1, "config", "insert"
                    )
                )
        for m2 in mount_re.finditer(line):
            name_s = s_line + len(line[: m2.start(2)].encode("utf-8"))
            name_e = name_s + len(old_name.encode("utf-8"))
            if mode == "atomic":
                spans.append(
                    EditSpan(rel, name_s, name_e, old_name, new_name, idx + 1, "config", "replace")
                )
            else:
                blockers.append(f"{rel}:{idx + 1}: Dockerfile --mount env= requires --mode atomic")
    return spans, blockers


def _json_mcp_spans(
    rel: str, text: str, raw: bytes, old_name: str, new_name: str, mode: str
) -> tuple[list[EditSpan], list[str]]:
    """Collect structured JSON/MCP `env` key and `${OLD}` / `${env:OLD}` placeholder spans."""
    try:
        json.loads(text)
    except ValueError:
        return [], [f"{rel}:1: JSON could not be parsed"]
    starts = _line_starts(raw)
    lines = text_lines(text)
    key_re = re.compile(rf'^(\s*")({re.escape(old_name)})("\s*:\s*)(.+?)(,?\s*)$')
    ref_re = re.compile(rf"\$\{{(?:env:)?({re.escape(old_name)})\}}")
    spans: list[EditSpan] = []
    blockers: list[str] = []

    for idx, line in enumerate(lines):
        stripped = line.rstrip("\r\n")
        s_line, e_line = starts[idx], (starts[idx + 1] if idx + 1 < len(starts) else len(raw))
        if km := key_re.match(stripped):
            val = km.group(4).strip()
            if val.startswith('"') and val.endswith('"') and "${" not in val and val != '""':
                blockers.append(
                    f"{rel}:{idx + 1}: JSON entry holds a literal value; update manually"
                )
                continue
            name_s = s_line + len(km.group(1).encode("utf-8"))
            name_e = name_s + len(old_name.encode("utf-8"))
            if mode == "atomic":
                spans.append(
                    EditSpan(rel, name_s, name_e, old_name, new_name, idx + 1, "config", "replace")
                )
            elif mode == "retire":
                if not km.group(5).startswith(","):
                    prev = next((p for p in range(idx - 1, -1, -1) if lines[p].strip()), -1)
                    if prev >= 0 and lines[prev].rstrip().endswith(","):
                        comma_char = lines[prev].rfind(",")
                        comma_pos = starts[prev] + len(lines[prev][:comma_char].encode("utf-8"))
                        spans.append(
                            EditSpan(
                                rel, comma_pos, comma_pos + 1, ",", "", prev + 1, "config", "delete"
                            )
                        )
                spans.append(
                    EditSpan(
                        rel,
                        s_line,
                        e_line,
                        raw[s_line:e_line].decode("utf-8"),
                        "",
                        idx + 1,
                        "config",
                        "delete",
                    )
                )
            else:
                eol = line[len(stripped) :]
                if not km.group(5).startswith(","):
                    comma_at = s_line + len(stripped.encode("utf-8"))
                    spans.append(
                        EditSpan(rel, comma_at, comma_at, "", ",", idx + 1, "config", "insert")
                    )
                dup_line = f"{km.group(1)}{new_name}{km.group(3)}{km.group(4)}{km.group(5)}{eol}"
                dup_line = ref_re.sub(lambda m: m.group(0).replace(old_name, new_name), dup_line)
                spans.append(
                    EditSpan(rel, e_line, e_line, "", dup_line, idx + 1, "config", "insert")
                )
                continue
        if mode != "retire":
            for rm in ref_re.finditer(stripped):
                rs = s_line + len(stripped[: rm.start(1)].encode("utf-8"))
                re_ = rs + len(old_name.encode("utf-8"))
                spans.append(
                    EditSpan(rel, rs, re_, old_name, new_name, idx + 1, "config", "replace")
                )
    return spans, blockers


def _spring_properties_spans(
    rel: str, text: str, raw: bytes, old_name: str, new_name: str, mode: str
) -> list[EditSpan]:
    """Collect exact `${OLD}` / `${OLD:default}` placeholder spans in `.properties` files."""
    if mode == "retire":
        return []
    starts = _line_starts(raw)
    pat = re.compile(rf"\$\{{({re.escape(old_name)})(?::[^}}]*)?\}}")
    spans: list[EditSpan] = []
    for idx, line in enumerate(text_lines(text)):
        s_line = starts[idx]
        for match in pat.finditer(line):
            s = s_line + len(line[: match.start(1)].encode("utf-8"))
            e = s + len(old_name.encode("utf-8"))
            spans.append(EditSpan(rel, s, e, old_name, new_name, idx + 1, "code", "replace"))
    return spans


def collect_file_spans(
    rel: str,
    text: str,
    repository: str,
    old_name: str,
    new_name: str,
    mode: str,
    covered_lines: set[int] | None = None,
) -> tuple[list[EditSpan], list[str]]:
    """Collect all direct AST/structured byte spans for `old_name` in `rel`.

    Args:
        rel: The file's repository-relative path.
        text: The file's text.
        repository: The repository the file belongs to.
        old_name: The name being renamed.
        new_name: The name it becomes.
        mode: `introduce`, `retire` or `atomic`.
        covered_lines: Line numbers already edited, which are skipped; None for none.

    Returns:
        The edits in the file, and the reasons any of them cannot be made.
    """
    raw = text.encode("utf-8")
    spans: list[EditSpan] = []
    blockers: list[str] = []

    if is_python(rel):
        s, b = _python_spans(rel, text, raw, old_name, new_name, mode)
        spans.extend(s)
        blockers.extend(b)
    elif is_javascript(rel):
        s, b = _js_spans(rel, raw, old_name, new_name, mode)
        spans.extend(s)
        blockers.extend(b)
    elif is_rust(rel):
        spans.extend(_rust_spans(rel, raw, old_name, new_name))
    elif is_go(rel):
        spans.extend(_go_spans(rel, raw, old_name, new_name))
    elif is_java(rel):
        spans.extend(_java_spans(rel, raw, old_name, new_name))
    elif is_shell(rel):
        s, b = _shell_spans(rel, raw, old_name, new_name, mode=mode)
        spans.extend(s)
        blockers.extend(b)
    elif (
        is_yaml(rel)
        or actions.is_workflow(rel, repository)
        or actions.is_action(rel)
        or is_compose(rel)
    ):
        s, b, cov = _yaml_spans(
            rel,
            text,
            raw,
            old_name,
            new_name,
            mode,
            actions.is_workflow(rel, repository) or actions.is_action(rel),
            is_compose(rel),
        )
        spans.extend(s)
        blockers.extend(b)
        if covered_lines is not None:
            covered_lines.update(cov)
    elif is_dotenv(rel):
        s, b = _dotenv_spans(rel, text, raw, old_name, new_name, mode)
        spans.extend(s)
        blockers.extend(b)
    elif is_dockerfile(rel):
        s, b = _dockerfile_spans(rel, text, raw, old_name, new_name, mode)
        spans.extend(s)
        blockers.extend(b)
    elif mcp.kind_of(rel) is not None or rel.lower().endswith(".json"):
        s, b = _json_mcp_spans(rel, text, raw, old_name, new_name, mode)
        spans.extend(s)
        blockers.extend(b)
    elif is_spring_config(rel):
        spans.extend(_spring_properties_spans(rel, text, raw, old_name, new_name, mode))

    return sorted(set(spans)), sorted(set(blockers))


def collect_key_plan_edits(
    root: str,
    document: dict[str, Any],
    env_node_id: str,
    repository: str,
    old_name: str,
    new_name: str,
    mode: str,
    scope: str,
    closure_repos: frozenset[str],
    exclude: Sequence[str] = (),
    rewrite_default_reads: bool = False,
    rename_globals: bool = False,
) -> tuple[list[EditSpan], list[str], list[ManualHit]]:
    """Collect all edits, blocking reasons, and non-AST manual-review hits for one key rename.

    In `introduce`, Python and JavaScript reads fall back to the old name; in `retire`, those fallbacks
    are taken out again (`fallback`).

    Args:
        root: The tree the plan is made from.
        document: A graph document.
        env_node_id: The graph node of the variable being renamed.
        repository: The repository the variable is read in.
        old_name: The name being renamed.
        new_name: The name it becomes.
        mode: `introduce`, `retire` or `atomic`.
        scope: Which files change: `all`, `config` or `code`.
        closure_repos: The repositories whose names must change together.
        exclude: Path globs to leave out.
        rewrite_default_reads: Whether a Python client that reads the key by its own default is given it instead.
        rename_globals: Whether a module-level name that holds the key takes the key's new name.

    Returns:
        The edits, the reasons any are blocked, and the occurrences a person must review by hand.
    """
    blockers: list[str] = []
    defaults: set[tuple[str, int, str]] = set()
    files_list, _, repositories = walk(root, exclude)

    def _in_closure(rel: str) -> bool:
        return repository_of(rel, repositories) in closure_repos

    for u in document.get("unresolved", []):
        u_file = str(u.get("file", ""))
        if u_file and _in_closure(u_file) and str(u.get("reader", "")) in _ENV_UNRESOLVED_READERS:
            blockers.append(
                f"{u_file}:{u.get('line', 1)}: unresolved computed env read ({u.get('reason', '')})"
            )
    for n in document.get("notes", []):
        n_file = str(n.get("file", ""))
        n_kind = str(n.get("kind", ""))
        if not n_file or not _in_closure(n_file):
            continue
        if n_kind.endswith(("-not-parsed", "-partly-parsed")) or n_kind in _BLOCKING_NOTES:
            blockers.append(f"{n_file}: incomplete parse ({n_kind})")
        elif n_kind in _UNREAD_NOTES and _may_name(root, n_file, old_name):
            blockers.append(f"{n_file}: not read in full ({n_kind}) and may name {old_name}")

    required_sites: set[tuple[str, int, str]] = set()
    live_code_reads: list[tuple[str, int]] = []
    for edge in document.get("edges", []):
        kind = str(edge.get("kind", ""))
        src, dst, ename = (
            str(edge.get("src", "")),
            str(edge.get("dst", "")),
            str(edge.get("name", "")),
        )
        attrs = edge.get("attrs") or {}
        if not (
            dst == env_node_id
            or src == env_node_id
            or (kind in ("env", "mentions", "sets") and ename == old_name)
        ):
            continue
        for ev in edge.get("evidence", []):
            ev_file = str(ev.get("file", ""))
            ev_line = int(ev.get("line", 1))
            ev_reader = str(ev.get("reader", ""))
            if (
                not ev_file
                or ev_reader.startswith(("probe.", "copies."))
                or not _in_closure(ev_file)
            ):
                continue
            if attrs.get("default") or ev_reader.endswith(".default-read"):
                # The call that reads by default is what blocks, or changes; the edges it leads to go with it.
                if not (kind == "reads" and src.startswith("file:")):
                    continue
                if rewrite_default_reads and ev_reader == READER_DEFAULT:
                    defaults.add((ev_file, ev_line, str(ev.get("text", ""))))
                    required_sites.add((ev_file, ev_line, "code"))
                    continue
                said = str(ev.get("text", ""))
                hint = (
                    "; an introduce with --rewrite-default-reads would pass the key explicitly"
                    if ev_reader == READER_DEFAULT
                    and fallback.passable(said.split("(", 1)[0], old_name)
                    else ""
                )
                blockers.append(
                    f"{ev_file}:{ev_line}: SDK implicit default read ({ev.get('text', '')}){hint}"
                )
                continue
            if ev_reader == "k8s.env-from-secret":
                blockers.append(
                    f"{ev_file}:{ev_line}: Kubernetes envFrom binding is coupled to Secret keys"
                )
                continue
            if attrs.get("spring") == "relaxed":
                blockers.append(f"{ev_file}:{ev_line}: Spring relaxed property binding")
                continue
            if kind == "reads" and dst == env_node_id and src.startswith("file:"):
                live_code_reads.append((ev_file, ev_line))
                if mode != "retire":
                    required_sites.add((ev_file, ev_line, "code"))
            elif kind in ("bound-to", "env", "mentions", "sets"):
                required_sites.add((ev_file, ev_line, "config"))

    collapses: list[EditSpan] = []
    if mode == "retire":
        collapses, live = _collapse_fallbacks(root, live_code_reads, old_name, new_name)
        if live:
            blockers.append(
                f"cannot retire {old_name}: still read by code at {', '.join(f'{f}:{n}' for f, n in sorted(set(live)))}"
            )
        elif collapses and scope == "config":
            blockers.append(
                f"cannot retire {old_name}: code still falls back to it at "
                f"{', '.join(sorted({f'{c.rel}:{c.line}' for c in collapses}))}; retire with --scope all"
            )
        has_new = any(
            n.get("kind") == "env"
            and (n.get("attrs") or {}).get("repository") in closure_repos
            and (n.get("attrs") or {}).get("name") == new_name
            for n in document.get("nodes", [])
        )
        if not has_new:
            blockers.append(
                f"cannot retire {old_name}: replacement {new_name} is not yet bound in the graph"
            )

    if blockers:
        return [], sorted(set(blockers)), []

    touched_files = sorted({site[0] for site in required_sites})
    all_spans: list[EditSpan] = []
    extra_covered: set[tuple[str, int]] = set()
    for rel in touched_files:
        text = read_text(root, rel)
        if not isinstance(text, str):
            blockers.append(f"{rel}: file could not be read")
            continue
        file_cov: set[int] = set()
        # A config-only introduce leaves code as it is: its reads are only shown to be editable.
        config_only = mode == "introduce" and scope == "config"
        f_spans, f_blockers = collect_file_spans(
            rel,
            text,
            repository_of(rel, repositories),
            old_name,
            new_name,
            "atomic" if config_only and (is_python(rel) or is_javascript(rel)) else mode,
            covered_lines=file_cov,
        )
        blockers.extend(f_blockers)
        all_spans.extend(f_spans)
        extra_covered.update((rel, ln) for ln in file_cov)

    all_spans.extend(collapses)
    for rel, line, text in sorted(defaults):
        source = read_text(root, rel)
        short = text.split("(", 1)[0]
        edits, why_not = fallback.pass_key(
            rel,
            source if isinstance(source, str) else "",
            line,
            short,
            old_name,
            new_name,
            mode,
            rename_globals,
        )
        blockers.extend(why_not)
        all_spans.extend(EditSpan(rel, *edit[:5], "code", edit.kind) for edit in edits)
    review: list[tuple[str, tuple[str, ...]]] = []
    if rename_globals:
        found, why_not, review = fallback.rename_globals(
            root,
            files_list,
            repositories,
            [rel for rel in touched_files if is_python(rel)],
            old_name,
            new_name,
        )
        blockers.extend(why_not)
        all_spans.extend(EditSpan(rel, *edit[:5], "code", edit.kind) for rel, edit in found)

    covered_lines = {(span.rel, span.line) for span in all_spans} | extra_covered
    # A site a collector already said it cannot change needs no second reason.
    explained = {blocker.split(": ", 1)[0] for blocker in blockers}
    for ev_file, ev_line, ev_role in sorted(required_sites):
        if (ev_file, ev_line) not in covered_lines and f"{ev_file}:{ev_line}" not in explained:
            blockers.append(
                f"{ev_file}:{ev_line}: no direct AST/structured span matched ({ev_role} site may be framework-coupled or dynamic)"
            )

    if blockers:
        return [], sorted(set(blockers)), []

    if scope == "config":
        selected_spans = [span for span in all_spans if span.role == "config"]
    elif scope == "code":
        selected_spans = [span for span in all_spans if span.role == "code"]
    else:
        selected_spans = list(all_spans)

    manual_hits = find_manual_review_hits(
        root, files_list, repositories, closure_repos, old_name, selected_spans
    )
    for name, files in review:
        manual_hits += find_manual_review_hits(
            root, files, repositories, frozenset(repositories), name, selected_spans
        )
    return sorted(set(_past_bom(root, selected_spans))), [], sorted(set(manual_hits))


def _past_bom(root: str, spans: Sequence[EditSpan]) -> list[EditSpan]:
    """Spans moved past a file's UTF-8 byte order mark: they were found in its text, which `read_text` gives without it."""
    bom = b"\xef\xbb\xbf"
    marked: set[str] = set()
    for rel in {span.rel for span in spans}:
        with open_regular(os.path.join(root, *rel.split("/")), follow=False) as handle:
            if handle.read(len(bom)) == bom:
                marked.add(rel)
    return [
        replace(span, start_byte=span.start_byte + len(bom), end_byte=span.end_byte + len(bom))
        if span.rel in marked
        else span
        for span in spans
    ]


def _collapse_fallbacks(
    root: str, reads: Sequence[tuple[str, int]], old_name: str, new_name: str
) -> tuple[list[EditSpan], list[tuple[str, int]]]:
    """The edits that take out the fallbacks `introduce` wrote, and the reads of the old name that are not in one."""
    spans: list[EditSpan] = []
    live: list[tuple[str, int]] = []
    for rel in sorted({rel for rel, _ in reads}):
        lines = sorted({line for at, line in reads if at == rel})
        text = read_text(root, rel)
        found: tuple[list[fallback.Edit], set[int], set[int]] | None = None
        if isinstance(text, str) and is_python(rel):
            try:
                tree = ast.parse(text)
            except SyntaxError:
                tree = None
            if tree is not None:
                found = fallback.python_collapses(tree, text.encode("utf-8"), old_name, new_name)
        elif isinstance(text, str) and is_javascript(rel):
            raw = text.encode("utf-8")
            found = fallback.js_collapses(
                _parse_ts(_js_lang_key(rel), raw), raw, old_name, new_name
            )
        if found is None:
            live += [(rel, line) for line in lines]
            continue
        edits, covered, stray = found
        live += [(rel, line) for line in lines if line in stray or line not in covered]
        spans += [EditSpan(rel, *edit[:5], "code", edit.kind) for edit in edits]
    return spans, live


def find_manual_review_hits(
    root: str,
    files_list: Sequence[str],
    repositories: frozenset[str],
    closure_repos: frozenset[str],
    old_name: str,
    planned_spans: Sequence[EditSpan],
) -> list[ManualHit]:
    """Find whole-word occurrences of `old_name` outside all planned AST/structured byte spans.

    Args:
        root: The tree the plan is made from.
        files_list: The files to search.
        repositories: The repositories the files belong to.
        closure_repos: The repositories whose names must change together.
        old_name: The name being renamed.
        planned_spans: The edits already planned; occurrences inside them are not reported.

    Returns:
        The whole-word occurrences outside the planned edits, for a person to review.
    """
    pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(old_name)}(?![A-Za-z0-9_])")
    by_file: dict[str, list[tuple[int, int]]] = {}
    for span in planned_spans:
        by_file.setdefault(span.rel, []).append((span.start_byte, span.end_byte))
    hits: list[ManualHit] = []
    for rel in sorted(files_list):
        if repository_of(rel, repositories) not in closure_repos:
            continue
        ext = os.path.splitext(rel)[1].lower()
        if not (
            ext in _DOC_EXTS
            or is_python(rel)
            or is_javascript(rel)
            or is_rust(rel)
            or is_go(rel)
            or is_java(rel)
            or is_shell(rel)
            or is_yaml(rel)
            or is_compose(rel)
            or is_dockerfile(rel)
            or is_dotenv(rel)
            or mcp.kind_of(rel) is not None
        ):
            continue
        text = read_text(root, rel)
        if not isinstance(text, str) or old_name not in text:
            continue
        raw = text.encode("utf-8")
        starts = _line_starts(raw)
        ranges = by_file.get(rel, [])
        for idx, line in enumerate(text_lines(text)):
            line_start = starts[idx]
            for match in pat.finditer(line):
                m_start = line_start + len(line[: match.start()].encode("utf-8"))
                m_end = m_start + len(old_name.encode("utf-8"))
                covered = any(
                    (s <= m_start and m_end <= e)
                    or (s == e and _line_of_byte(starts, s) == idx + 1)
                    for s, e in ranges
                )
                if not covered:
                    hits.append(ManualHit(rel, idx + 1, scrubbed(line.strip())))
                    break
    return sorted(set(hits))


@icontract.ensure(
    lambda raw, spans, result: (
        len(result)
        == len(raw)
        - sum(len(s.old_text.encode("utf-8")) for s in spans)
        + sum(len(s.new_text.encode("utf-8")) for s in spans)
    )
)
def apply_spans(raw: bytes, spans: Sequence[EditSpan]) -> bytes:
    """Apply non-overlapping byte spans to `raw` in reverse offset order, verifying exact `old_text`.

    Args:
        raw: The file's bytes.
        spans: The non-overlapping edits to apply.

    Returns:
        The file's bytes with the edits applied.

    raises: ValueError
    """
    ordered = sorted(spans, key=lambda s: (s.start_byte, s.end_byte), reverse=True)
    prev_start = len(raw) + 1
    out = bytearray(raw)
    for span in ordered:
        if span.start_byte < 0 or span.end_byte > len(raw) or span.start_byte > span.end_byte:
            raise ValueError(f"{span.rel}:{span.line}: byte span out of bounds")
        if span.end_byte > prev_start:
            raise ValueError(f"{span.rel}:{span.line}: overlapping byte spans")
        expected = span.old_text.encode("utf-8")
        if bytes(out[span.start_byte : span.end_byte]) != expected:
            raise ValueError(
                f"{span.rel}:{span.line}: file text changed before span could be applied"
            )
        out[span.start_byte : span.end_byte] = span.new_text.encode("utf-8")
        prev_start = span.start_byte
    return bytes(out)
