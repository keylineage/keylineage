"""Dead-code secret read detection (`read-not-used`) across Python, JS/TS, Rust, Go, Java, and Shell.

Detects three high-precision dead-code patterns without false-flagging entrypoints, routes, tests,
or public/exported symbols:
1. Local or non-exported module variable assigned from a secret read and never referenced again;
2. Pydantic `BaseSettings` field never accessed anywhere in the repository (failing closed on
   dynamic `model_dump()` / `.dict()` / `getattr()`);
3. Secret read inside a non-decorated, non-exported private/internal helper with zero callers in
   the repository.
"""

from __future__ import annotations

import ast
import re
import warnings
from bisect import bisect_left
from collections.abc import Callable, Iterable

import tree_sitter_bash
import tree_sitter_go
import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_rust
import tree_sitter_typescript
from tree_sitter import Language, Parser
from tree_sitter import Node as Syntax

from .model import CONFIG_SHAPES, DeadRead, Facts, bounded, says_key
from .readers.javascript import (
    DECLARATIONS,
    MAX_LINE,
    MIN_STACK_BYTES,
    MINIFIED,
    STACK_BYTES_PER_INPUT_BYTE,
    _on_own_stack,
)
from .readers.python import _ENV_NAME
from .readers.python import env as env_node
from .walk import is_go, is_java, is_javascript, is_python, is_rust, is_shell

MAX_DEPTH = 256

_TS_LANGS: dict[str, Language] = {
    "js": Language(tree_sitter_javascript.language()),
    "ts": Language(tree_sitter_typescript.language_typescript()),
    "tsx": Language(tree_sitter_typescript.language_tsx()),
    "rust": Language(tree_sitter_rust.language()),
    "go": Language(tree_sitter_go.language()),
    "java": Language(tree_sitter_java.language()),
    "bash": Language(tree_sitter_bash.language()),
}

_ENTRYPOINT_NAMES = frozenset(
    {"main", "init", "setup", "run", "handler", "lambda_handler", "app", "cli", "serve", "start"}
)
_TEST_DIRS = frozenset({"test", "tests", "__tests__"})
_STORE_READ_CALLS = frozenset(
    {"get_secret_value", "get_secret", "read_secret_version", "access_secret_version"}
)
_CONFIG_SHAPES = CONFIG_SHAPES
_STRING_LITERALS = frozenset(
    {
        "string",
        "string_literal",
        "interpreted_string_literal",
        "raw_string_literal",
    }
)
_SECRET_STORES = frozenset(
    {
        "vault",
        "aws-secretsmanager",
        "aws-ssm",
        "azure-keyvault",
        "databricks",
        "avp",
        "external",
        "github-actions-secret",
        "gcp-secretmanager",
        "k8s-secret",
    }
)
_LOMBOK_READERS = frozenset({"Data", "Getter", "Value"})
_VALUE_PLACEHOLDER = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::[^}]*)?\}")
_SHELL_VAR = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")


_LONE_CR = re.compile(r"\r(?!\n)")


def _is_test_file(rel: str) -> bool:
    parts = rel.lower().split("/")
    if any(part in _TEST_DIRS for part in parts[:-1]):
        return True
    base = parts[-1]
    return base.startswith("test_") or base.endswith(
        (
            "_test.py",
            "_test.go",
            ".test.js",
            ".test.ts",
            ".test.tsx",
            ".test.jsx",
            ".spec.js",
            ".spec.ts",
            ".spec.tsx",
            ".spec.jsx",
            "test.java",
        )
    )


def _ts_walk(node: Syntax) -> Iterable[Syntax]:
    stack: list[tuple[Syntax, int]] = [(node, 0)]
    while stack:
        curr, depth = stack.pop()
        if depth > MAX_DEPTH:
            continue
        yield curr
        stack.extend((child, depth + 1) for child in reversed(curr.children))


def _run_ts(raw: bytes, fn: Callable[[], None]) -> None:
    megabyte = 1024 * 1024
    stack = max(MIN_STACK_BYTES, -(-len(raw) * STACK_BYTES_PER_INPUT_BYTE // megabyte) * megabyte)
    _on_own_stack(stack, fn)


def _unquote(raw: bytes, node: Syntax) -> str | None:
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.named_children):
            return None
    elif node.type not in _STRING_LITERALS:
        return None
    lit = raw[node.start_byte : node.end_byte]
    if len(lit) >= 2 and b"\n" not in lit and lit[:1] in (b'"', b"'", b"`") and lit[-1:] == lit[:1]:
        val = lit[1:-1].decode("utf-8", "replace")
        return val if _ENV_NAME.fullmatch(val) else None
    return None


def _text(raw: bytes, node: Syntax | None) -> str:
    return (
        raw[node.start_byte : node.end_byte].decode("utf-8", "replace") if node is not None else ""
    )


class _IdentIndex:
    """Per-file index of identifier byte offsets for O(log n) scoped occurrence counts."""

    __slots__ = ("_offsets",)

    def __init__(
        self,
        raw: bytes,
        root: Syntax,
        types: tuple[str, ...] = ("identifier", "shorthand_property_identifier"),
    ) -> None:
        offsets: dict[bytes, list[int]] = {}
        for n in _ts_walk(root):
            if n.type in types:
                offsets.setdefault(raw[n.start_byte : n.end_byte], []).append(n.start_byte)
        self._offsets = offsets

    def count(self, scope: Syntax, name: str) -> int:
        """Return the number of identifier occurrences of `name` within `scope`."""
        positions = self._offsets.get(name.encode("utf-8"))
        if not positions:
            return 0
        return bisect_left(positions, scope.end_byte) - bisect_left(positions, scope.start_byte)


# --- Python ----------------------------------------------------------------------------------


def _py_is_env_obj(expr: ast.AST) -> bool:
    return (isinstance(expr, ast.Name) and expr.id == "environ") or (
        isinstance(expr, ast.Attribute)
        and expr.attr == "environ"
        and isinstance(expr.value, ast.Name)
        and expr.value.id == "os"
    )


def _py_secret_read(expr: ast.AST) -> tuple[str, bool] | None:
    """Return `(env_name, is_store_read)` if `expr` directly reads an env var or secret store."""
    if (
        isinstance(expr, ast.Subscript)
        and _py_is_env_obj(expr.value)
        and isinstance(expr.slice, ast.Constant)
        and isinstance(expr.slice.value, str)
    ):
        return expr.slice.value, False
    if isinstance(expr, ast.Call):
        func = expr.func
        is_env_call = (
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
                and _py_is_env_obj(func.value)
            )
        )
        if is_env_call:
            arg = (
                expr.args[0]
                if expr.args
                else next((kw.value for kw in expr.keywords if kw.arg == "key"), None)
            )
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                return arg.value, False
        if isinstance(func, ast.Attribute):
            if func.attr in _STORE_READ_CALLS:
                return "", True
            if (
                func.attr == "get"
                and isinstance(func.value, ast.Attribute)
                and func.value.attr == "secrets"
                and isinstance(func.value.value, ast.Name)
                and func.value.value.id == "dbutils"
            ):
                return "", True
    return None


def _py_settings_config(cls_node: ast.ClassDef) -> tuple[str, bool]:
    prefix = ""
    case_sensitive = False
    for kw in cls_node.keywords:
        if (
            kw.arg == "env_prefix"
            and isinstance(kw.value, ast.Constant)
            and isinstance(kw.value.value, str)
        ):
            prefix = kw.value.value
        elif (
            kw.arg == "case_sensitive"
            and isinstance(kw.value, ast.Constant)
            and isinstance(kw.value.value, bool)
        ):
            case_sensitive = kw.value.value
    for stmt in cls_node.body:
        if (
            isinstance(stmt, ast.Assign)
            and isinstance(stmt.value, ast.Call)
            and any(isinstance(t, ast.Name) and t.id == "model_config" for t in stmt.targets)
        ):
            for kw in stmt.value.keywords:
                if (
                    kw.arg == "env_prefix"
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str)
                ):
                    prefix = kw.value.value
                elif (
                    kw.arg == "case_sensitive"
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, bool)
                ):
                    case_sensitive = kw.value.value
    return prefix, case_sensitive


def _py_field_alias(value: ast.AST | None) -> str:
    if isinstance(value, ast.Call) and (
        (isinstance(value.func, ast.Name) and value.func.id == "Field")
        or (isinstance(value.func, ast.Attribute) and value.func.attr == "Field")
    ):
        for kw in value.keywords:
            if (
                kw.arg in ("alias", "validation_alias")
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, str)
            ):
                return kw.value.value
    return ""


def _analyze_python(rel: str, text: str, repository: str, facts: Facts) -> None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(_LONE_CR.sub(" ", text))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return

    # Fail closed on dynamic BaseSettings introspection (`model_dump()`, `.dict()`, `getattr(...)`)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and (
            (isinstance(node.func, ast.Name) and node.func.id == "getattr")
            or (isinstance(node.func, ast.Attribute) and node.func.attr in ("model_dump", "dict"))
        ):
            facts.dynamic_settings_repos.add(repository)

    mod_loads = {
        n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
    }
    mod_attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    exported: set[str] = set()
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Assign)
            and isinstance(stmt.value, (ast.List, ast.Tuple))
            and any(isinstance(t, ast.Name) and t.id == "__all__" for t in stmt.targets)
        ):
            exported.update(
                e.value
                for e in stmt.value.elts
                if isinstance(e, ast.Constant) and isinstance(e.value, str)
            )

    # Non-underscore module bindings are public exports in Python, so only `_`-prefixed ones are checked.
    for stmt in tree.body:
        target: ast.AST | None = None
        val: ast.AST | None = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target, val = stmt.targets[0], stmt.value
        elif isinstance(stmt, ast.AnnAssign):
            target, val = stmt.target, stmt.value
        if isinstance(target, ast.Name) and val is not None and target.id.startswith("_"):
            found = _py_secret_read(val)
            if (
                found is not None
                and target.id not in exported
                and (target.id == "_" or target.id not in mod_loads)
            ):
                kind = "local" if target.id == "_" else "module-const"
                facts.dead_reads.append(
                    DeadRead(
                        repository,
                        rel,
                        stmt.lineno,
                        found[0],
                        kind,
                        target.id,
                        f"assigned to unused private module variable {target.id}",
                    )
                )

    for stmt in tree.body:
        if isinstance(stmt, ast.ClassDef) and any(
            (isinstance(b, ast.Name) and b.id == "BaseSettings")
            or (isinstance(b, ast.Attribute) and b.attr == "BaseSettings")
            for b in stmt.bases
        ):
            prefix, case_sensitive = _py_settings_config(stmt)
            owner_used = stmt.name in mod_loads or stmt.name in mod_attrs
            for inner in stmt.body:
                if (
                    isinstance(inner, ast.AnnAssign)
                    and isinstance(inner.target, ast.Name)
                    and inner.target.id != "model_config"
                ):
                    fname = inner.target.id
                    alias = _py_field_alias(inner.value)
                    ename = alias or (
                        f"{prefix}{fname}" if case_sensitive else f"{prefix}{fname}".upper()
                    )
                    if fname not in mod_loads and fname not in mod_attrs:
                        facts.dead_reads.append(
                            DeadRead(
                                repository,
                                rel,
                                inner.lineno,
                                ename,
                                "settings-field",
                                fname,
                                f"BaseSettings field {stmt.name}.{fname} is never accessed",
                                owner=stmt.name,
                                owner_used=owner_used,
                            )
                        )

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        fn_loads = {
            n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
        }
        # `global` / `nonlocal` names are shared with other scopes, so this function cannot tell if they are read
        for n in ast.walk(node):
            if isinstance(n, (ast.Global, ast.Nonlocal)):
                fn_loads.update(n.names)
        for child in ast.walk(node):
            t_node: ast.AST | None = None
            v_node: ast.AST | None = None
            lineno = 0
            if isinstance(child, ast.Assign) and len(child.targets) == 1:
                t_node, v_node, lineno = child.targets[0], child.value, child.lineno
            elif isinstance(child, ast.AnnAssign):
                t_node, v_node, lineno = child.target, child.value, child.lineno
            if isinstance(t_node, ast.Name) and v_node is not None:
                found = _py_secret_read(v_node)
                if found is not None and (t_node.id == "_" or t_node.id not in fn_loads):
                    facts.dead_reads.append(
                        DeadRead(
                            repository,
                            rel,
                            lineno,
                            found[0],
                            "local",
                            t_node.id,
                            f"assigned to unused local variable {t_node.id}",
                        )
                    )

        is_private_helper = (
            not node.decorator_list
            and node.name.startswith("_")
            and not (node.name.startswith("__") and node.name.endswith("__"))
            and node.name not in exported
            and node.name not in mod_loads
            and node.name not in mod_attrs
        )
        if is_private_helper:
            for child in ast.walk(node):
                found = _py_secret_read(child)
                if found is not None:
                    facts.dead_reads.append(
                        DeadRead(
                            repository,
                            rel,
                            getattr(child, "lineno", node.lineno),
                            found[0],
                            "private-helper",
                            node.name,
                            f"read inside uncalled private helper {node.name}()",
                        )
                    )


# --- JS / TS / TSX ---------------------------------------------------------------------------


def _js_secret_read(raw: bytes, node: Syntax) -> str | None:
    if node.type == "member_expression":
        obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
        if (
            obj is not None
            and raw[obj.start_byte : obj.end_byte]
            in (b"process.env", b"import.meta.env", b"Bun.env")
            and prop is not None
        ):
            return raw[prop.start_byte : prop.end_byte].decode("utf-8", "replace")
    elif node.type == "subscript_expression":
        obj, idx = node.child_by_field_name("object"), node.child_by_field_name("index")
        if (
            obj is not None
            and raw[obj.start_byte : obj.end_byte]
            in (b"process.env", b"import.meta.env", b"Bun.env")
            and idx is not None
        ):
            return _unquote(raw, idx)
    elif node.type == "call_expression":
        fn, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if (
            fn is not None
            and raw[fn.start_byte : fn.end_byte] == b"Deno.env.get"
            and args is not None
            and args.named_children
        ):
            return _unquote(raw, args.named_children[0])
    return None


def _analyze_js(rel: str, raw: bytes, repository: str, facts: Facts) -> None:
    lower = rel.lower()
    lang_key = (
        "tsx"
        if lower.endswith(".tsx")
        else ("ts" if lower.endswith((".ts", ".mts", ".cts")) else "js")
    )
    root = Parser(_TS_LANGS[lang_key]).parse(raw).root_node
    idents = _IdentIndex(raw, root)
    fn_types = {
        "function_declaration",
        "arrow_function",
        "function_expression",
        "method_definition",
    }

    def _enclosing_fn(node: Syntax) -> Syntax | None:
        curr = node.parent
        while curr is not None:
            if curr.type in fn_types:
                return curr
            curr = curr.parent
        return None

    def _is_exported(node: Syntax) -> bool:
        curr = node.parent
        while curr is not None:
            if curr.type == "export_statement":
                return True
            curr = curr.parent
        return False

    for node in _ts_walk(root):
        if node.type == "variable_declarator":
            lhs, rhs = node.child_by_field_name("name"), node.child_by_field_name("value")
            if lhs is None or rhs is None:
                continue
            scope = _enclosing_fn(node) or root
            if scope is root and _is_exported(node):
                continue
            if lhs.type == "identifier" and (env_name := _js_secret_read(raw, rhs)):
                var = raw[lhs.start_byte : lhs.end_byte].decode("utf-8", "replace")
                if idents.count(scope, var) <= 1:
                    kind = "local" if scope is not root else "module-const"
                    facts.dead_reads.append(
                        DeadRead(
                            repository,
                            rel,
                            lhs.start_point[0] + 1,
                            env_name,
                            kind,
                            var,
                            f"assigned to unused variable {var}",
                        )
                    )
            elif lhs.type == "object_pattern" and raw[rhs.start_byte : rhs.end_byte] in (
                b"process.env",
                b"import.meta.env",
                b"Bun.env",
            ):
                for child in lhs.named_children:
                    if child.type == "shorthand_property_identifier_pattern":
                        var = raw[child.start_byte : child.end_byte].decode("utf-8", "replace")
                        if idents.count(scope, var) == 0:
                            kind = "local" if scope is not root else "module-const"
                            facts.dead_reads.append(
                                DeadRead(
                                    repository,
                                    rel,
                                    child.start_point[0] + 1,
                                    var,
                                    kind,
                                    var,
                                    f"destructured to unused variable {var}",
                                )
                            )
                    elif child.type == "pair_pattern":
                        k, v = child.child_by_field_name("key"), child.child_by_field_name("value")
                        if k is not None and v is not None and v.type == "identifier":
                            env_name = raw[k.start_byte : k.end_byte].decode("utf-8", "replace")
                            var = raw[v.start_byte : v.end_byte].decode("utf-8", "replace")
                            if idents.count(scope, var) <= 1:
                                kind = "local" if scope is not root else "module-const"
                                facts.dead_reads.append(
                                    DeadRead(
                                        repository,
                                        rel,
                                        v.start_point[0] + 1,
                                        env_name,
                                        kind,
                                        var,
                                        f"destructured to unused variable {var}",
                                    )
                                )
        elif node.type == "function_declaration" and not _is_exported(node):
            fname = _text(raw, node.child_by_field_name("name"))
            if fname and fname.lower() not in _ENTRYPOINT_NAMES and idents.count(root, fname) <= 1:
                for inner in _ts_walk(node):
                    if env_name := _js_secret_read(raw, inner):
                        facts.dead_reads.append(
                            DeadRead(
                                repository,
                                rel,
                                inner.start_point[0] + 1,
                                env_name,
                                "private-helper",
                                fname,
                                f"read inside uncalled helper {fname}()",
                            )
                        )


# --- Rust ------------------------------------------------------------------------------------


def _rust_inline_format_use(raw: bytes, root: Syntax, name: str) -> bool:
    """Whether a string literal under ``root`` names ``name`` as an inline format argument."""
    pattern = re.compile(rb"(?<!\{)\{" + re.escape(name.encode("utf-8")) + rb"(?::[^{}]*)?\}")
    return any(
        n.type == "string_literal" and pattern.search(raw[n.start_byte : n.end_byte])
        for n in _ts_walk(root)
    )


def _rust_secret_read(raw: bytes, node: Syntax) -> str | None:
    if node.type == "call_expression":
        fn, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if (
            fn is not None
            and raw[fn.start_byte : fn.end_byte]
            in (b"std::env::var", b"env::var", b"std::env::var_os", b"env::var_os")
            and args is not None
            and args.named_children
        ):
            return _unquote(raw, args.named_children[0])
    elif node.type == "macro_invocation":
        macro = node.child_by_field_name("macro")
        if macro is not None and raw[macro.start_byte : macro.end_byte] in (b"env", b"option_env"):
            lit = next((c for c in _ts_walk(node) if c.type == "string_literal"), None)
            if lit is not None:
                return _unquote(raw, lit)
    return None


def _analyze_rust(rel: str, raw: bytes, repository: str, facts: Facts) -> None:
    root = Parser(_TS_LANGS["rust"]).parse(raw).root_node
    idents = _IdentIndex(raw, root)

    def _has_pub(node: Syntax) -> bool:
        return any(c.type == "visibility_modifier" for c in node.children)

    def _has_attr(node: Syntax) -> bool:
        prev = node.prev_named_sibling
        return prev is not None and prev.type == "attribute_item"

    for node in _ts_walk(root):
        if node.type == "function_item":
            name_node = node.child_by_field_name("name")
            for inner in _ts_walk(node):
                if inner.type == "let_declaration":
                    pat, val = (
                        inner.child_by_field_name("pattern"),
                        inner.child_by_field_name("value"),
                    )
                    if pat is not None and val is not None and pat.type in ("identifier", "_"):
                        env_name = next(
                            (r for sub in _ts_walk(val) if (r := _rust_secret_read(raw, sub))), None
                        )
                        if env_name:
                            var = raw[pat.start_byte : pat.end_byte].decode("utf-8", "replace")
                            if var == "_" or (
                                idents.count(node, var) <= 1
                                and not _rust_inline_format_use(raw, node, var)
                            ):
                                facts.dead_reads.append(
                                    DeadRead(
                                        repository,
                                        rel,
                                        pat.start_point[0] + 1,
                                        env_name,
                                        "local",
                                        var,
                                        f"assigned to unused local variable {var}",
                                    )
                                )
            if name_node is not None and not _has_pub(node) and not _has_attr(node):
                fname = raw[name_node.start_byte : name_node.end_byte].decode("utf-8", "replace")
                if fname.lower() not in _ENTRYPOINT_NAMES and idents.count(root, fname) <= 1:
                    for inner in _ts_walk(node):
                        if env_name := _rust_secret_read(raw, inner):
                            facts.dead_reads.append(
                                DeadRead(
                                    repository,
                                    rel,
                                    inner.start_point[0] + 1,
                                    env_name,
                                    "private-helper",
                                    fname,
                                    f"read inside uncalled private helper {fname}()",
                                )
                            )
        elif node.type in ("const_item", "static_item") and not _has_pub(node):
            name_node, val = node.child_by_field_name("name"), node.child_by_field_name("value")
            var = _text(raw, name_node)
            env_name = (
                next((r for sub in _ts_walk(val) if (r := _rust_secret_read(raw, sub))), None)
                if val is not None
                else None
            )
            if env_name and var and idents.count(root, var) <= 1:
                facts.dead_reads.append(
                    DeadRead(
                        repository,
                        rel,
                        name_node.start_point[0] + 1,  # type: ignore[union-attr]
                        env_name,
                        "module-const",
                        var,
                        f"assigned to unused module constant {var}",
                    )
                )


# --- Go --------------------------------------------------------------------------------------


def _go_secret_read(raw: bytes, node: Syntax) -> str | None:
    if node.type == "call_expression":
        fn, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if (
            fn is not None
            and raw[fn.start_byte : fn.end_byte] in (b"os.Getenv", b"os.LookupEnv")
            and args is not None
            and args.named_children
        ):
            return _unquote(raw, args.named_children[0])
    return None


def _analyze_go(rel: str, raw: bytes, repository: str, facts: Facts) -> None:
    root = Parser(_TS_LANGS["go"]).parse(raw).root_node
    idents = _IdentIndex(raw, root)
    for node in _ts_walk(root):
        if node.type in ("function_declaration", "method_declaration"):
            for inner in _ts_walk(node):
                if inner.type in ("short_var_declaration", "assignment_statement"):
                    left, right = (
                        inner.child_by_field_name("left"),
                        inner.child_by_field_name("right"),
                    )
                    names = left.named_children if left is not None else []
                    env_name = (
                        next(
                            (r for sub in _ts_walk(right) if (r := _go_secret_read(raw, sub))), None
                        )
                        if right is not None
                        else None
                    )
                    # `_, ok := os.LookupEnv(NAME)` uses the read through `ok`: dead only when no name is used
                    if env_name and names and all(n.type == "identifier" for n in names):
                        texts = [_text(raw, n) for n in names]
                        if all(var == "_" or idents.count(node, var) <= 1 for var in texts):
                            var = ", ".join(texts)
                            facts.dead_reads.append(
                                DeadRead(
                                    repository,
                                    rel,
                                    names[0].start_point[0] + 1,
                                    env_name,
                                    "local",
                                    var,
                                    f"assigned to unused local variable {var}",
                                )
                            )
            if node.type == "function_declaration":
                fname = _text(raw, node.child_by_field_name("name"))
                if (
                    fname
                    and fname[0].islower()
                    and fname not in _ENTRYPOINT_NAMES
                    and idents.count(root, fname) <= 1
                ):
                    for inner in _ts_walk(node):
                        if env_name := _go_secret_read(raw, inner):
                            facts.dead_reads.append(
                                DeadRead(
                                    repository,
                                    rel,
                                    inner.start_point[0] + 1,
                                    env_name,
                                    "private-helper",
                                    fname,
                                    f"read inside uncalled unexported helper {fname}()",
                                )
                            )
        elif node.type == "var_spec" and node.parent is not None and node.parent.parent == root:
            name_node, val = node.child_by_field_name("name"), node.child_by_field_name("value")
            var = _text(raw, name_node)
            env_name = (
                next((r for sub in _ts_walk(val) if (r := _go_secret_read(raw, sub))), None)
                if val is not None
                else None
            )
            if env_name and var and var[0].islower() and idents.count(root, var) <= 1:
                facts.dead_reads.append(
                    DeadRead(
                        repository,
                        rel,
                        name_node.start_point[0] + 1,  # type: ignore[union-attr]
                        env_name,
                        "module-const",
                        var,
                        f"assigned to unused package variable {var}",
                    )
                )


# --- Java ------------------------------------------------------------------------------------


def _java_secret_read(raw: bytes, node: Syntax) -> str | None:
    if node.type == "method_invocation":
        mname, obj, args = (
            node.child_by_field_name("name"),
            node.child_by_field_name("object"),
            node.child_by_field_name("arguments"),
        )
        if (
            mname is not None
            and raw[mname.start_byte : mname.end_byte] == b"getenv"
            and obj is not None
            and raw[obj.start_byte : obj.end_byte] in (b"System", b"java.lang.System")
            and args is not None
            and args.named_children
        ):
            return _unquote(raw, args.named_children[0])
    return None


def _java_modifiers(raw: bytes, node: Syntax) -> tuple[bool, set[str]]:
    is_private = False
    annots: set[str] = set()
    for child in node.children:
        if child.type == "modifiers":
            if b"private" in raw[child.start_byte : child.end_byte]:
                is_private = True
            for sub in _ts_walk(child):
                if sub.type in ("marker_annotation", "annotation"):
                    annots.add(_text(raw, sub.child_by_field_name("name")))
    return is_private, annots


def _analyze_java(rel: str, raw: bytes, repository: str, facts: Facts) -> None:
    root = Parser(_TS_LANGS["java"]).parse(raw).root_node
    idents = _IdentIndex(raw, root)
    for cls in _ts_walk(root):
        if cls.type != "class_declaration":
            continue
        _, cls_annots = _java_modifiers(raw, cls)
        has_lombok = bool(cls_annots & _LOMBOK_READERS)
        for member in _ts_walk(cls):
            if member.type == "method_declaration":
                is_priv, m_annots = _java_modifiers(raw, member)
                for inner in _ts_walk(member):
                    if inner.type == "local_variable_declaration":
                        for decl in inner.named_children:
                            if decl.type == "variable_declarator":
                                name_node, val = (
                                    decl.child_by_field_name("name"),
                                    decl.child_by_field_name("value"),
                                )
                                if name_node is not None and val is not None:
                                    env_name = next(
                                        (
                                            r
                                            for sub in _ts_walk(val)
                                            if (r := _java_secret_read(raw, sub))
                                        ),
                                        None,
                                    )
                                    if env_name:
                                        var = raw[name_node.start_byte : name_node.end_byte].decode(
                                            "utf-8", "replace"
                                        )
                                        if idents.count(member, var) <= 1:
                                            facts.dead_reads.append(
                                                DeadRead(
                                                    repository,
                                                    rel,
                                                    name_node.start_point[0] + 1,
                                                    env_name,
                                                    "local",
                                                    var,
                                                    f"assigned to unused local variable {var}",
                                                )
                                            )
                name_node = member.child_by_field_name("name")
                if is_priv and not m_annots and name_node is not None:
                    mname = raw[name_node.start_byte : name_node.end_byte].decode(
                        "utf-8", "replace"
                    )
                    if mname.lower() not in _ENTRYPOINT_NAMES and idents.count(cls, mname) <= 1:
                        for inner in _ts_walk(member):
                            if env_name := _java_secret_read(raw, inner):
                                facts.dead_reads.append(
                                    DeadRead(
                                        repository,
                                        rel,
                                        inner.start_point[0] + 1,
                                        env_name,
                                        "private-helper",
                                        mname,
                                        f"read inside uncalled private method {mname}()",
                                    )
                                )
            elif member.type == "field_declaration" and not has_lombok:
                is_priv, f_annots = _java_modifiers(raw, member)
                if not is_priv:
                    continue
                val_env = ""
                if "Value" in f_annots:
                    m = _VALUE_PLACEHOLDER.search(
                        raw[member.start_byte : member.end_byte].decode("utf-8", "replace")
                    )
                    if m:
                        val_env = m.group(1)
                for decl in member.named_children:
                    if decl.type == "variable_declarator":
                        name_node, val = (
                            decl.child_by_field_name("name"),
                            decl.child_by_field_name("value"),
                        )
                        var = _text(raw, name_node)
                        env_name = val_env or (
                            next(
                                (r for sub in _ts_walk(val) if (r := _java_secret_read(raw, sub))),
                                "",
                            )
                            if val is not None
                            else ""
                        )
                        if env_name and var and idents.count(cls, var) <= 1:
                            facts.dead_reads.append(
                                DeadRead(
                                    repository,
                                    rel,
                                    name_node.start_point[0] + 1,  # type: ignore[union-attr]
                                    env_name,
                                    "local",
                                    var,
                                    f"private field {var} is never read",
                                )
                            )


# --- Shell -----------------------------------------------------------------------------------


def _analyze_shell(rel: str, raw: bytes, repository: str, facts: Facts) -> None:
    root = Parser(_TS_LANGS["bash"]).parse(raw).root_node
    text = raw.decode("utf-8", "replace")
    exported: set[str] = set()
    expanded: set[str] = set()
    # Names the script gives a value itself: expanding one is not a read from the environment
    assigned: set[str] = set()

    for node in _ts_walk(root):
        if node.type == "declaration_command" and raw[node.start_byte : node.end_byte].startswith(
            b"export"
        ):
            for child in node.named_children:
                if child.type == "variable_assignment":
                    exported.add(_text(raw, child.child_by_field_name("name")))
                elif child.type == "variable_name":
                    exported.add(_text(raw, child))
        elif node.type in ("simple_expansion", "expansion"):
            var_node = next((c for c in node.named_children if c.type == "variable_name"), None)
            if var_node is not None:
                expanded.add(_text(raw, var_node))
        if node.type == "variable_assignment":
            assigned.add(_text(raw, node.child_by_field_name("name")))
        elif node.type == "for_statement":
            assigned.add(_text(raw, node.child_by_field_name("variable")))
        elif node.type == "command" and _text(raw, node.child_by_field_name("name")) == "read":
            assigned.update(
                _text(raw, c)
                for c in node.named_children[1:]
                if c.type == "word" and not _text(raw, c).startswith("-")
            )

    def _named_elsewhere(fname: str) -> bool:
        # A function runs from far more than a command line (`trap f EXIT`, `retry 3 f`, `"$cmd"`):
        # any other mention of its name counts as a call
        return len(re.findall(rf"(?<![\w.:-]){re.escape(fname)}(?![\w.:-])", text)) > 1

    for node in _ts_walk(root):
        if node.type == "variable_assignment":
            # `declare`/`export` and `VAR=value cmd` (the value goes to the command's environment)
            if node.parent is not None and node.parent.type in ("declaration_command", "command"):
                continue
            lhs, rhs = node.child_by_field_name("name"), node.child_by_field_name("value")
            if lhs is not None and rhs is not None:
                var = _text(raw, lhs)
                if var not in exported and var not in expanded:
                    m = _SHELL_VAR.search(_text(raw, rhs))
                    if m and m.group(1) != var and m.group(1) not in assigned:
                        facts.dead_reads.append(
                            DeadRead(
                                repository,
                                rel,
                                lhs.start_point[0] + 1,
                                m.group(1),
                                "local",
                                var,
                                f"assigned to unused shell variable {var}",
                            )
                        )
        elif node.type == "function_definition":
            fname = _text(raw, node.child_by_field_name("name"))
            if fname and fname.lower() not in _ENTRYPOINT_NAMES and not _named_elsewhere(fname):
                for inner in _ts_walk(node):
                    if inner.type in ("simple_expansion", "expansion"):
                        var_node = next(
                            (c for c in inner.named_children if c.type == "variable_name"), None
                        )
                        if var_node is not None and _text(raw, var_node) not in assigned:
                            ename = _text(raw, var_node)
                            facts.dead_reads.append(
                                DeadRead(
                                    repository,
                                    rel,
                                    var_node.start_point[0] + 1,
                                    ename,
                                    "private-helper",
                                    fname,
                                    f"read inside uncalled shell function {fname}()",
                                )
                            )


# --- Entrypoints -----------------------------------------------------------------------------


def analyze_file(rel: str, text: str, repository: str, facts: Facts) -> None:
    """Collect intra-file dead secret read candidates from a single code file.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        repository: The repository the file belongs to.
        facts: The facts to record the candidates in.
    """
    if _is_test_file(rel):
        return
    if is_python(rel):
        _analyze_python(rel, text, repository, facts)
    elif is_javascript(rel):
        lower = rel.lower()
        if (
            lower.endswith(DECLARATIONS)
            or lower.endswith(MINIFIED)
            or any(len(line) > MAX_LINE for line in text.splitlines())
        ):
            return
        raw = text.encode("utf-8")
        _run_ts(raw, lambda: _analyze_js(rel, raw, repository, facts))
    elif is_rust(rel):
        raw = text.encode("utf-8")
        _run_ts(raw, lambda: _analyze_rust(rel, raw, repository, facts))
    elif is_go(rel):
        raw = text.encode("utf-8")
        _run_ts(raw, lambda: _analyze_go(rel, raw, repository, facts))
    elif is_java(rel):
        raw = text.encode("utf-8")
        _run_ts(raw, lambda: _analyze_java(rel, raw, repository, facts))
    elif is_shell(rel):
        raw = text.encode("utf-8")
        _run_ts(raw, lambda: _analyze_shell(rel, raw, repository, facts))


def resolve(facts: Facts) -> list[tuple[str, str, str, str, int, str]]:
    """Resolve `facts.dead_reads` against proven secrets and repository-wide references.

    Args:
        facts: The facts collected from the repositories, with their dead reads.

    Returns:
        The dead reads that are unused, each as (node id, env name, repository, file, line, evidence).
    """
    if not facts.dead_reads:
        return []
    bound_secret: set[str] = set()
    sent_secret: set[str] = set()
    literal_shapes: dict[str, set[str]] = {}
    for edge in facts.edges:
        if edge.kind == "bound-to":
            src_node = facts.nodes.get(edge.src)
            dst_node = facts.nodes.get(edge.dst)
            if (
                src_node is not None
                and dict(src_node.attrs).get("non_secret") != "yes"
                and dst_node is not None
                and dst_node.kind in _SECRET_STORES
                and dict(dst_node.attrs).get("non_secret") != "yes"
            ):
                bound_secret.add(edge.src)
        elif edge.kind == "sent-to":
            sent_secret.add(edge.src)
        elif edge.kind == "set-in" and dict(edge.attrs).get("how") == "literal":
            literal_shapes.setdefault(edge.src, set()).add(dict(edge.attrs).get("shape", ""))
    config_only = {nid for nid, shapes in literal_shapes.items() if shapes <= _CONFIG_SHAPES}

    def _referenced_elsewhere(repo: str, own_file: str, symbol: str, include_config: bool) -> bool:
        folded = symbol.casefold()
        if include_config and folded in facts.config_words.get(repo, ()):
            return True
        return any(
            folded in words
            for (r, rel), words in facts.file_words.items()
            if r == repo and rel != own_file
        )

    resolved: list[tuple[str, str, str, str, int, str]] = []
    seen: set[tuple[str, str, int]] = set()
    for dr in sorted(facts.dead_reads):
        if dr.env_name:
            nid = env_node(dr.repository, dr.env_name).id
            is_secret = (
                nid in bound_secret
                or nid in sent_secret
                or (says_key(dr.env_name) and nid not in config_only)
            )
            if not is_secret:
                continue
        else:
            nid = f"file:{dr.file}"
        if dr.kind == "settings-field":
            owner_referenced = dr.owner_used or (
                bool(dr.owner) and _referenced_elsewhere(dr.repository, dr.file, dr.owner, False)
            )
            if (
                not owner_referenced
                or dr.repository in facts.dynamic_settings_repos
                or _referenced_elsewhere(dr.repository, dr.file, dr.symbol, False)
            ):
                continue
        elif dr.kind in ("module-const", "private-helper") and _referenced_elsewhere(
            dr.repository, dr.file, dr.symbol, True
        ):
            continue
        key = (nid, dr.file, dr.line)
        if key in seen:
            continue
        seen.add(key)
        resolved.append(
            (
                nid,
                dr.env_name,
                dr.repository,
                dr.file,
                dr.line,
                bounded(f"{dr.file}:{dr.line}: {dr.detail}"),
            )
        )
    return resolved
