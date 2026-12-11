"""Rust code: where it reads an environment variable, from a tree-sitter syntax tree, never by running anything.

- **Reads.** `std::env::var("NAME")` and `std::env::var_os("NAME")`, however the path is brought in
  with `use` (`use std::env;` then `env::var`, `use std::env::var as get;` then `get`), and
  `dotenvy::var` and `dotenv::var`, which read the same environment after loading a file. A name
  that is not a string written out is listed as unresolved.
- **A name kept in a constant.** A `const` or `static` at the top of the file given a string
  written out stands for that string where a name is expected.
- **Inside a macro's arguments.** What `assert!`, `format!` or `proptest!` are given is tokens,
  not code, to the parser; a call of one of the readers above with a name written out is
  looked for in those tokens as a pattern.
- **At build time.** `env!("NAME")` and `option_env!("NAME")` read the environment of the build,
  not of the running program; such a read says so on its edge (`when: build`). The names Cargo
  sets itself (`CARGO_*`, `OUT_DIR`) are left out: nothing outside Cargo binds them.
- **A function of the repository that reads for its caller.** A public function of one parameter,
  at the top of a module, that hands that parameter to `std::env::var` or `var_os`, is a reader
  too: a call of it with a name written out reads that name. The function is found by its crate's
  name (from the crate's `Cargo.toml`) and its module's path (from where its file lies under
  `src/`), so `lineage_core::env::var("KEY")` reads `KEY` when the repository's `lineage-core`
  crate has that function in `src/env.rs`. Nothing else is followed across files.

- **A client's key.** `async_openai`'s `Client::new()` (and `default()`), and its `OpenAIConfig` and
  `AzureConfig` made with no key, read `OPENAI_API_KEY` by their own default (`config.rs` of
  async-openai 0.28.3, read 2026-11-27). A key given with `.with_api_key(x)` is followed back to
  its read: through `let` bindings of the same function, `.unwrap()`, `.expect(...)`, `?` and
  `&`; a literal is recorded by place only; anything else is unresolved.

Not read yet: other keys sent (`reqwest` headers and `bearer_auth`), and a settings struct filled
from the environment (`envy`, `config`, `clap`'s `env = "NAME"`).

The parser recurses on some inputs, so each file is parsed on a thread with a stack sized from
the file, as the JavaScript reader does.
"""

from __future__ import annotations

import posixpath
import re
import tomllib

import tree_sitter_rust
from tree_sitter import Language, Parser
from tree_sitter import Node as Syntax

from ..model import Edge, Evidence, Facts, Note, Unresolved, attrs, bounded, file_node
from .javascript import MIN_STACK_BYTES, STACK_BYTES_PER_INPUT_BYTE, _on_own_stack
from .python import _ENV_NAME, env, provider

READER = "rust.env-read"
READER_KEY = "rust.key-sent"
READER_DEFAULT = "rust.default-read"
# what makes a client with no key, and so reads its key by its own default -> (provider, the name it reads)
DEFAULTS = {
    f"async_openai::{path}::{made}": (name, "OPENAI_API_KEY")
    for path, name in (
        ("Client", "openai"),
        ("config::OpenAIConfig", "openai"),
        ("config::AzureConfig", "azure-openai"),
    )
    for made in ("new", "default")
}
# what leaves a value as it was, to follow a key through
_THROUGH = frozenset(
    {"unwrap", "expect", "unwrap_or_default", "into", "to_string", "clone", "trim"}
)
_RUST = Language(tree_sitter_rust.language())
READS = frozenset(
    {"std::env::var", "std::env::var_os", "core::env::var", "dotenvy::var", "dotenv::var"}
)
BUILD_MACROS = frozenset(
    {"env", "option_env", "std::env", "std::option_env", "core::env", "core::option_env"}
)
_CARGO_SETS = re.compile(
    r"CARGO(_.*)?|OUT_DIR|RUSTC.*|TARGET|HOST|PROFILE|OPT_LEVEL|DEBUG|NUM_JOBS"
)
_SEGMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,99}")
# in a macro's tokens: a path called with a string written out as its first argument
_TOKEN_CALL = re.compile(
    r'((?:::)?[A-Za-z_][A-Za-z0-9_]*(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*\(\s*"([^"\\\n]{0,256})"'
)
MAX_DEPTH = 256


def _text(node: Syntax | None) -> str:
    return (node.text or b"").decode("utf-8", "replace") if node is not None else ""


def _string(node: Syntax | None) -> str | None:
    """A string literal written out in full, with no escape in it. None for anything else."""
    if node is None or node.type not in ("string_literal", "raw_string_literal"):
        return None
    parts = [child for child in node.named_children if child.type != "string_content"]
    content = [child for child in node.named_children if child.type == "string_content"]
    if parts or len(content) > 1:
        return None
    return _text(content[0]) if content else ""


def _constants(root: Syntax) -> dict[str, str]:
    """Each `const` or `static` at the top of the file given a string written out, by its name. One given twice is no one string."""
    found: dict[str, str | None] = {}
    for child in root.named_children:
        if child.type in ("const_item", "static_item"):
            name = _text(child.child_by_field_name("name"))
            found[name] = None if name in found else _string(child.child_by_field_name("value"))
    return {name: text for name, text in found.items() if text is not None}


def _uses(root: Syntax) -> dict[str, str]:
    """What each name brought in by a `use` at the top of the file stands for: `env` -> `std::env`."""
    found: dict[str, str] = {}
    work: list[tuple[Syntax, str, int]] = [
        (argument, "", 0)
        for child in root.named_children
        if child.type == "use_declaration"
        for argument in child.children_by_field_name("argument")
    ]
    while work:
        node, prefix, depth = work.pop()
        if depth > MAX_DEPTH:
            continue
        if node.type in ("identifier", "scoped_identifier", "crate", "self", "super"):
            path = f"{prefix}::{_text(node)}" if prefix else _text(node)
            last = path.rsplit("::", 1)[-1]
            if last == "self":
                path = path.rsplit("::", 1)[0]
                last = path.rsplit("::", 1)[-1]
            found[last] = path
        elif node.type == "use_as_clause":
            path, alias = (
                _text(node.child_by_field_name("path")),
                _text(node.child_by_field_name("alias")),
            )
            # `{self as e}` names the path in front of the braces.
            found[alias] = prefix if path == "self" else f"{prefix}::{path}" if prefix else path
        elif node.type == "scoped_use_list":
            scoped_path, items = node.child_by_field_name("path"), node.child_by_field_name("list")
            inner = (
                (f"{prefix}::{_text(scoped_path)}" if prefix else _text(scoped_path))
                if scoped_path is not None
                else prefix
            )
            work.extend(
                (item, inner, depth + 1)
                for item in reversed(items.named_children if items is not None else ())
            )
        elif node.type == "use_list":
            work.extend((item, prefix, depth + 1) for item in reversed(node.named_children))
    return found


def _resolve(path: str, uses: dict[str, str]) -> str:
    """A path as written, with its first name replaced by what a `use` brought in under it."""
    path = path.removeprefix("::")
    head, _, rest = path.partition("::")
    full = uses.get(head, head)
    return f"{full}::{rest}" if rest else full


def crate_dir(rel: str) -> tuple[str, str | None]:
    """The directory of the crate a source file belongs to, and the file's module path in the crate's library.

    `a/src/x/y.rs` is (`a`, `x::y`). A file of `src/bin`, `tests`, `benches` or `examples` is a
    crate of its own beside the library: its directory is the package's, and it has no module path
    in the library. A file under none of these has no crate that can be told: (``, None).

    Args:
        rel: The source file's repository-relative path.

    Returns:
        The crate's directory, and the file's module path in the crate's library; the module path is None when no crate can be told.
    """
    parts = rel.split("/")
    for folder in ("tests", "benches", "examples"):
        if folder in parts[:-1] and "src" not in parts[parts.index(folder) :]:
            return "/".join(parts[: len(parts) - 1 - parts[::-1].index(folder)]) or ".", None
    if "src" not in parts[:-1]:
        return "", None
    at = len(parts) - 1 - parts[::-1].index("src")
    inside = parts[at + 1 :]
    inside[-1] = inside[-1].removesuffix(".rs")
    if inside[-1] in ("lib", "main", "mod"):
        inside = inside[:-1]
    if inside[:1] == ["bin"] or not all(_SEGMENT.fullmatch(part) for part in inside):
        return "/".join(parts[:at]) or ".", None
    return "/".join(parts[:at]) or ".", "::".join(inside)


def cargo(rel: str, text: str, facts: Facts) -> None:
    """A crate's name, from its `Cargo.toml`: the library's own name if it gives one, else the package's, as Rust spells it.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        facts: The facts to record what is read in.
    """
    try:
        found = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError):
        return
    package, library = found.get("package"), found.get("lib")
    name = library.get("name") if isinstance(library, dict) else None
    name = (
        name
        if isinstance(name, str)
        else package.get("name")
        if isinstance(package, dict)
        else None
    )
    if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name):
        facts.crates[posixpath.dirname(rel) or "."] = name.replace("-", "_")


def _wrapper(node: Syntax, uses: dict[str, str]) -> bool:
    """Whether a function is public, takes one parameter, and hands that parameter to `std::env::var` or `var_os`."""
    if not any(
        child.type == "visibility_modifier" and _text(child) == "pub" for child in node.children
    ):
        return False
    parameters = node.child_by_field_name("parameters")
    named = (
        [child for child in parameters.named_children if child.type == "parameter"]
        if parameters is not None
        else []
    )
    if len(named) != 1 or len(parameters.named_children) != 1:  # type: ignore[union-attr]
        return False
    pattern = named[0].child_by_field_name("pattern")
    name = _text(pattern) if pattern is not None and pattern.type == "identifier" else ""
    work, depth = node.children_by_field_name("body"), 0
    while work and name and depth < 100_000:
        current = work.pop()
        depth += 1
        if current.type == "call_expression":
            called = current.child_by_field_name("function")
            arguments = current.child_by_field_name("arguments")
            first = (
                arguments.named_children[0]
                if arguments is not None and arguments.named_children
                else None
            )
            if (
                called is not None
                and called.type in ("scoped_identifier", "identifier")
                and _resolve(_text(called), uses) in ("std::env::var", "std::env::var_os")
                and first is not None
                and first.type == "identifier"
                and _text(first) == name
            ):
                return True
        work.extend(current.named_children)
    return False


def _read_tree(rel: str, repository: str, facts: Facts, data: bytes) -> None:
    tree = Parser(_RUST).parse(data)
    root = tree.root_node
    if root.has_error:
        facts.notes.add(
            Note(
                rel,
                "rust-partly-parsed",
                "the parser did not accept all of it; read where it recovered",
            )
        )
    uses, constants = _uses(root), _constants(root)
    source = file_node(rel)
    placed = crate_dir(rel)

    def bound(name: str, at: Syntax) -> Syntax | None:
        """What a name was given by the one `let` of it in the function around `at`. None when there is none, or more than one."""
        function = at.parent
        while function is not None and function.type not in ("function_item", "closure_expression"):
            function = function.parent
        found: list[Syntax] = []
        work = [function] if function is not None else []
        while work:
            current = work.pop()
            if current.type == "let_declaration":
                pattern = current.child_by_field_name("pattern")
                if pattern is not None and pattern.type == "identifier" and _text(pattern) == name:
                    found.append(current)
            work.extend(current.named_children)
        value = found[0].child_by_field_name("value") if len(found) == 1 else None
        return value

    def traced(node: Syntax | None, hops: int = 6) -> tuple[str, str | None]:
        """A key as ("read", name), ("literal", None), or ("other", None)."""
        for _ in range(hops):
            if node is None:
                break
            if node.type in ("try_expression", "reference_expression", "parenthesized_expression"):
                node = (
                    (
                        node.named_children[-1]
                        if node.type == "reference_expression"
                        else node.named_children[0]
                    )
                    if node.named_children
                    else None
                )
                continue
            if node.type in ("string_literal", "raw_string_literal"):
                return "literal", None
            if node.type == "identifier":
                node = bound(_text(node), node)
                continue
            if node.type == "call_expression":
                called = node.child_by_field_name("function")
                arguments = node.child_by_field_name("arguments")
                first = (
                    arguments.named_children[0]
                    if arguments is not None and arguments.named_children
                    else None
                )
                if (
                    called is not None
                    and called.type == "field_expression"
                    and _text(called.child_by_field_name("field")) in _THROUGH
                ):
                    node = called.child_by_field_name("value")
                    continue
                if (
                    called is not None
                    and called.type in ("scoped_identifier", "identifier")
                    and _resolve(_text(called), uses) in READS
                ):
                    return "read", named(first)
            break
        return "other", None

    def client(node: Syntax, path: str) -> None:
        """A client or config made: with no key, its default read; with `.with_api_key(x)` after it, `x` sent to its provider."""
        name, variable = DEFAULTS[path]
        short = "::".join(path.split("::")[-2:])  # `OpenAIConfig::new`
        line = node.start_point[0] + 1
        given: Syntax | None = None
        cursor: Syntax | None = node
        for _ in range(8):
            outer = cursor.parent if cursor is not None else None
            if (
                outer is None
                or outer.type != "field_expression"
                or outer.parent is None
                or outer.parent.type != "call_expression"
            ):
                break
            if _text(outer.child_by_field_name("field")) == "with_api_key":
                given = outer.parent
                break
            cursor = outer.parent
        target = facts.node(provider(name))
        facts.node(source)
        if given is None:
            read_id = facts.node(env(repository, variable))
            how = f"{short}() by its own default"
            facts.edge(
                Edge(source.id, read_id, "reads", "", attrs(default="first")),
                Evidence(rel, line, READER_DEFAULT, bounded(f"{short}() reads {variable}")),
            )
            facts.edge(
                Edge(read_id, target, "sent-to", "", attrs(through=how)),
                Evidence(rel, line, READER_DEFAULT, bounded(how)),
            )
            return
        arguments = given.child_by_field_name("arguments")
        key = (
            arguments.named_children[0]
            if arguments is not None and arguments.named_children
            else None
        )
        kind, read_name = traced(key)
        how = f"{short}().with_api_key"
        if kind == "literal":
            facts.edge(
                Edge(source.id, target, "value-in-code"),
                Evidence(rel, line, READER_KEY, bounded(f"{how}(<a literal>)")),
            )
        elif kind == "read" and read_name is not None and _ENV_NAME.fullmatch(read_name):
            facts.edge(
                Edge(
                    facts.node(env(repository, read_name)),
                    target,
                    "sent-to",
                    "",
                    attrs(through=how),
                ),
                Evidence(rel, line, READER_KEY, bounded(f"{how}(<{read_name}>)")),
            )
        else:
            facts.unresolved.add(
                Unresolved(
                    rel,
                    line,
                    READER_KEY,
                    "the key passed here is computed or comes from further away",
                    bounded(f"{how}(...)"),
                )
            )

    def named(node: Syntax | None) -> str | None:
        """A name as a string written out, or as a constant of the file that holds one."""
        if node is not None and node.type == "identifier":
            return constants.get(_text(node))
        return _string(node)

    def read(at: Syntax, name: str | None, how: str, when: str = "") -> None:
        line = at.start_point[0] + 1
        if name is None or not _ENV_NAME.fullmatch(name):
            facts.unresolved.add(
                Unresolved(rel, line, READER, "the name is computed", bounded(f"{how}(...)"))
            )
            return
        facts.node(source)
        facts.edge(
            Edge(source.id, facts.node(env(repository, name)), "reads", "", attrs(when=when)),
            Evidence(rel, line, READER, bounded(f"{how}({name})")),
        )

    work: list[tuple[Syntax, int]] = [(root, 0)]
    while work:
        node, depth = work.pop()
        if depth > MAX_DEPTH:
            facts.notes.add(
                Note(
                    rel,
                    "rust-partly-parsed",
                    f"nested deeper than {MAX_DEPTH} levels; what is below that was not read",
                )
            )
            continue
        if (
            node.has_error
            and node.type != "source_file"
            and node.type in ("call_expression", "macro_invocation")
        ):
            continue
        if (
            node.type == "function_item"
            and node.parent is not None
            and node.parent.type in ("source_file", "declaration_list")
            and placed[1] is not None
        ):
            name = node.child_by_field_name("name")
            module = placed[1]
            if node.parent.type == "declaration_list":
                owner = node.parent.parent
                inner = (
                    owner.child_by_field_name("name")
                    if owner is not None and owner.type == "mod_item"
                    else None
                )
                module = (
                    "::".join(part for part in (module, _text(inner)) if part)  # type: ignore[assignment]
                    if inner is not None
                    else None
                )
            if name is not None and module is not None and _wrapper(node, uses):
                facts.rust_wrappers.add((repository, placed[0], module, _text(name)))
        elif node.type == "call_expression":
            called = node.child_by_field_name("function")
            arguments = node.child_by_field_name("arguments")
            first = (
                arguments.named_children[0]
                if arguments is not None and arguments.named_children
                else None
            )
            if called is not None and called.type in ("scoped_identifier", "identifier"):
                path = _resolve(_text(called), uses)
                if path in READS:
                    read(node, named(first), path)
                elif path in DEFAULTS:
                    client(node, path)
                elif "::" in path and first is not None:
                    # Perhaps a function of this repository that reads for its caller: settled once every file is read.
                    arg_name = named(first)
                    # A literal that is not a name may be a value: the call is shown without it.
                    shown = (
                        arg_name
                        if arg_name is not None and _ENV_NAME.fullmatch(arg_name)
                        else "..."
                    )
                    facts.rust_calls.append(
                        (
                            repository,
                            placed[0],
                            path,
                            arg_name,
                            Evidence(
                                rel, node.start_point[0] + 1, READER, bounded(f"{path}({shown})")
                            ),
                        )
                    )
        elif node.type == "macro_invocation":
            macro = _resolve(_text(node.child_by_field_name("macro")), uses)
            if macro in BUILD_MACROS:
                tokens = [child for child in node.named_children if child.type == "token_tree"]
                macro_args = tokens[0].named_children if tokens else []
                macro_name = _string(macro_args[0]) if macro_args else None
                if macro_name is None or not _CARGO_SETS.fullmatch(macro_name):
                    read(node, macro_name, f"{macro.rsplit('::', 1)[-1]}!", "build")
            else:
                # Any other macro: its tokens are not code to the parser, so a reader's call in them is found as a pattern.
                for token_tree in (
                    child for child in node.named_children if child.type == "token_tree"
                ):
                    written = _text(token_tree)
                    for found in _TOKEN_CALL.finditer(written):
                        path = _resolve(re.sub(r"\s+", "", found[1]), uses)
                        line = token_tree.start_point[0] + 1 + written[: found.start()].count("\n")
                        if path in READS:
                            read_at = Evidence(rel, line, READER, bounded(f"{path}({found[2]})"))
                            if _ENV_NAME.fullmatch(found[2]):
                                facts.node(source)
                                facts.edge(
                                    Edge(
                                        source.id,
                                        facts.node(env(repository, found[2])),
                                        "reads",
                                        "",
                                        attrs(inside="macro"),
                                    ),
                                    read_at,
                                )
                        elif "::" in path:
                            shown = found[2] if _ENV_NAME.fullmatch(found[2]) else "..."
                            facts.rust_calls.append(
                                (
                                    repository,
                                    placed[0],
                                    path,
                                    found[2],
                                    Evidence(rel, line, READER, bounded(f"{path}({shown})")),
                                )
                            )
                continue
        work.extend((child, depth + 1) for child in node.named_children)


def read(rel: str, text: str, repository: str, facts: Facts) -> None:
    """Parse a Rust source file on a dedicated stack and record env and wrapper facts.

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
            Note(rel, "rust-not-parsed", "no thread with a large enough stack could be started")
        )
