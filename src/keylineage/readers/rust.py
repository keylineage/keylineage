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

- **Keys sent over HTTP with reqwest.** A client is `reqwest::Client::new()` or `default()` (and
  `reqwest::blocking`'s), `Client::builder()...build()` or `ClientBuilder::new()...build()` (with
  `.unwrap()`, `.expect(...)` or `?`), a `let` of one, or a parameter declared as one. A request
  is `.get`, `.post`, `.put`, `.patch`, `.delete` or `.head(url)`, or `.request(Method::NAME,
  url)`, on a client; the calls chained after it up to `.send()` put keys on it:
  `.bearer_auth(t)`, `.basic_auth(user, password)`, `.header(name, value)` for a header named as
  a key's, `.headers(map)`, and `.query(&[("api_key", key)])` for a parameter named as one. The
  user of `basic_auth` is a key where it is read from the environment, or where there is no
  password (`None`, or `Some("")`): a user written out is then a key written out. A client built
  with `.default_headers(map)` sends the map's headers with each request that sets no header of
  the same name; `.header`, `bearer_auth` and `basic_auth` add a header (a second one of a name
  is sent as well), and `.headers(map)` replaces those of its names. A map read is a
  `HeaderMap::new()` or `HeaderMap::with_capacity(n)` given once in the same function and filled
  by `insert` and `append`; a map made anywhere else, given to a call as `&mut`, changed in any
  other way (`extend`, `remove`, `entry`), or given a header whose name cannot be read, is headers
  that cannot be read, listed as such where no other key goes in a header. `reqwest::get(url)`
  carries a key only in its URL's query. A header's name is a string, a constant of the file,
  `HeaderName::from_static(...)`, or a constant of `http`'s `header` module (`AUTHORIZATION`),
  and only a header token (`[A-Za-z0-9-]`) is ever recorded; a query
  parameter's name likewise. A key and a URL are followed through `let` bindings of the same
  function (a name bound once, and by nothing else: a `for` or `match` pattern, `if let`, `while
  let`, a destructuring `let`, a function's or closure's parameter, or an assignment makes it one
  that cannot be told), `.unwrap()`, `.expect(...)`, `?`, `&`, `.clone()`, `.trim()`,
  `.to_string()`, `.into()`, `.parse()`, `String::from`, `HeaderValue::from_str`, `+`, and
  `format!` with a template written out. Each of a format's arguments (positional, `name =
  value`, or a name captured in the template) is an expression followed as any value is: a name,
  a read of the environment, a wrapper or another `format!`
  (`format!("{}/v1", env::var("BASE_URL")?)`). A string a name holds whole (a `let`, a `const`
  or `static`) is `held` by that name, and a format's argument is `named`: `http_sent` keeps it in
  a URL only where the Python reader would (a base URL, a host after the scheme, a `/`-path), and
  never one held by a name that says it holds a key; text written in the expression itself is
  text. One value is followed through at most MAX_STEPS expressions and kept as at most
  MAX_PIECES pieces, and a name used again in it is followed once, so a name used many times in
  each of many `let`s costs no exponential time. Where each key goes is recorded as `http_sent`
  says. The calls are those of reqwest 0.12.28, read in its source (2026-12-12):
  `src/async_impl/client.rs` and `src/blocking/client.rs` (`Client`, `ClientBuilder`, and
  `Client::execute`, which adds a default header only where the request has none of its name),
  `src/async_impl/request.rs` and `src/blocking/request.rs` (`RequestBuilder`: `header` appends,
  `headers` replaces through `util::replace_headers`), `src/util.rs` (`basic_auth` writes
  `user:` and the password only when there is one), and `src/lib.rs` and `src/blocking/mod.rs` (`get`).

Not read yet: a client held in a struct's field (`self.client`), keys put on a request held in a
variable and changed later, a request's body (`.form(...)`, `.json(...)`, `.body(...)`), a
settings struct filled from the environment (`envy`, `config`, `clap`'s `env = "NAME"`), and
routes: a Rust handler's calls are not joined to a route.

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

from .. import sinks
from ..model import Edge, Evidence, Facts, Note, Unresolved, attrs, bounded, file_node
from .http_sent import OTHER, WRITTEN, Piece, held, send
from .javascript import MIN_STACK_BYTES, STACK_BYTES_PER_INPUT_BYTE, _on_own_stack
from .python import _ENV_NAME, env, is_key_header, is_key_param, provider

READER = "rust.env-read"
READER_KEY = "rust.key-sent"
READER_DEFAULT = "rust.default-read"
# what makes a client with no key, and so reads its key by its own default -> (provider, the name it reads)
DEFAULTS: dict[str, tuple[str, str]] = {
    symbol: (sink.provider, sink.defaults[0].env)
    for symbol, sink in sinks.for_language("rust").items()
    if sink.defaults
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
_TOKEN_BUILD_MACRO = re.compile(
    r'((?:::)?[A-Za-z_][A-Za-z0-9_]*(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*!\s*[\(\[\{]\s*"([^"\\\n]{0,256})"'
)
MAX_DEPTH = 256

# --- keys sent over HTTP (reqwest) -----------------------------------------------------------------

# what makes a reqwest client, and what makes a builder of one whose `.build()` is a client
CLIENT_MADE = frozenset(
    f"reqwest::{blocking}Client::{made}"
    for blocking in ("", "blocking::")
    for made in ("new", "default")
)
CLIENT_BUILDERS = frozenset(
    {
        "reqwest::Client::builder",
        "reqwest::blocking::Client::builder",
        "reqwest::ClientBuilder::new",
        "reqwest::blocking::ClientBuilder::new",
    }
)
CLIENT_TYPES = frozenset({"reqwest::Client", "reqwest::blocking::Client"})
# the functions of the crate that make one request with no client: a key goes only in the URL's query
FREE_GETS = frozenset({"reqwest::get", "reqwest::blocking::get"})
VERBS = frozenset({"get", "post", "put", "patch", "delete", "head"})
# what leaves a string as it was, as a method of it: `key.trim()`, `var("K").unwrap()`
KEEPS = frozenset(
    {
        "unwrap",
        "expect",
        "unwrap_or_default",
        "into",
        "to_string",
        "to_owned",
        "clone",
        "trim",
        "as_str",
        "as_ref",
        "as_bytes",
        "parse",
        "ok",
        "into_string",
    }
)
# what makes a value of the one string it is given, by the last two segments of its path
WRAPS = frozenset(
    {
        "String::from",
        "HeaderValue::from_str",
        "HeaderValue::from_static",
        "HeaderValue::try_from",
        "HeaderValue::from_bytes",
        "Url::parse",
    }
)
HEADER_NAMES = frozenset({"HeaderName::from_static", "HeaderName::from_str"})
# the header constants of the `http` crate (re-exported as `reqwest::header`) that may be written bare
BARE_HEADERS = frozenset({"AUTHORIZATION", "PROXY_AUTHORIZATION"})
FORMATS = frozenset({"format", "std::format", "alloc::format"})
MAX_HOPS = 6  # how many `let` bindings a value is followed through
MAX_PIECES_DEPTH = 64  # how deep an expression is followed into
MAX_CHAIN = 64  # how many calls of one chain are read
MAX_PIECES = 64  # how many pieces one string is kept as
MAX_STEPS = 2_000  # how many expressions are followed for one value: a name used many times in each of many lets is no exponential work
# a format argument's index: ASCII digits only (`"²".isdigit()` is True, and `int` refuses it)
_INDEX = re.compile(r"[0-9]{1,4}")
# a header's name, and a query parameter's, that may be recorded: a token, never other text a constant holds
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
_QUERY_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")
# what binds names in a pattern: each name it binds is one that cannot be told
_PATTERNS = frozenset({"for_expression", "match_arm", "let_condition", "parameter"})
# what a `HeaderMap` is asked without being changed
_MAP_READS = frozenset(
    {"get", "get_all", "contains_key", "len", "is_empty", "iter", "keys", "values", "clone"}
)
# what set a request's Authorization header
_AUTHORIZATION = frozenset({"bearer_auth", "basic_auth(password)", "basic_auth(user)"})
OPAQUE = "an HTTP call passes headers that cannot be read statically"
_UPPER = re.compile(r"[A-Z][A-Z0-9_]{0,63}")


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


def _arguments(call: Syntax | None) -> list[Syntax]:
    listed = call.child_by_field_name("arguments") if call is not None else None
    return listed.named_children if listed is not None else []


def _string_text(node: Syntax) -> str:
    """A string literal's text as written between its quotes, escapes left as they are."""
    return "".join(_text(child) for child in node.named_children)


class _Http:
    """The keys a file's reqwest calls carry, and where each goes."""

    def __init__(
        self,
        rel: str,
        repository: str,
        facts: Facts,
        uses: dict[str, str],
        constants: dict[str, str],
    ) -> None:
        self.rel, self.repository, self.facts = rel, repository, facts
        self.uses, self.constants = uses, constants
        self.bindings: dict[tuple[int, int], dict[str, list[Syntax | None]]] = {}
        self.budget = MAX_STEPS
        self.held: dict[tuple[int, int], list[Piece]] = {}
        self.scope: Syntax | None = None

    def path(self, node: Syntax | None) -> str:
        """What a path written as a name stands for, by the file's `use`s; "" for anything else."""
        if node is None or node.type not in (
            "scoped_identifier",
            "identifier",
            "scoped_type_identifier",
            "type_identifier",
        ):
            return ""
        return _resolve(re.sub(r"\s+", "", _text(node)), self.uses)

    def tail(self, node: Syntax | None) -> str:
        """The last two segments of the path a name stands for: `HeaderValue::from_str`."""
        return "::".join(self.path(node).split("::")[-2:])

    def bound(self, name: str, function: Syntax | None) -> Syntax | None:
        """What a name is given by the one `let` of it in `function`, and nothing else gives it."""
        if function is None:
            return None
        place = (function.start_byte, function.end_byte)
        if place not in self.bindings:
            # Each function's bindings are read once: a file may look up many names in one function.
            given: dict[str, list[Syntax | None]] = {}
            work = [function]
            while work:
                current = work.pop()
                pattern = current.child_by_field_name("pattern")
                if current.type == "let_declaration" and pattern is not None:
                    if pattern.type == "identifier":
                        given.setdefault(_text(pattern), []).append(
                            current.child_by_field_name("value")
                        )
                    else:  # `let (a, b) = ...`: what each name holds is not told
                        for each in _names(pattern):
                            given.setdefault(each, []).append(None)
                elif current.type in _PATTERNS and pattern is not None:
                    # `for x in`, a `match` arm, `if let`, a parameter: a name given by something else
                    for each in _names(pattern):
                        given.setdefault(each, []).append(None)
                elif current.type == "closure_parameters":  # `|token|`: a parameter with no type
                    for each in _names(current):
                        given.setdefault(each, []).append(None)
                elif current.type in ("assignment_expression", "compound_assignment_expr"):
                    given.setdefault(_text(current.child_by_field_name("left")), []).append(None)
                work.extend(current.named_children)
            self.bindings[place] = given
        found = self.bindings[place].get(name, [])
        return found[0] if len(found) == 1 else None

    def parameter_type(self, name: str, at: Syntax) -> str:
        """The type a parameter of the function around `at` is declared with, without `&` or `mut`."""
        function = at.parent
        while function is not None and function.type != "function_item":
            function = function.parent
        parameters = function.child_by_field_name("parameters") if function is not None else None
        for parameter in parameters.named_children if parameters is not None else ():
            pattern = parameter.child_by_field_name("pattern")
            if parameter.type == "parameter" and pattern is not None and _text(pattern) == name:
                declared = parameter.child_by_field_name("type")
                while declared is not None and declared.type == "reference_type":
                    declared = declared.child_by_field_name("type")
                return self.path(declared)
        return ""

    # --- what a string is made of --------------------------------------------------------------

    def pieces(self, node: Syntax | None) -> list[Piece]:
        """A string as the pieces the code puts it together from, with a budget of work of its own."""
        # The names of one value are looked up in the function it is in, found once: a node's parent is
        # found from the root, so looking for it from each name deep in a long expression is slow.
        self.budget, self.held = MAX_STEPS, {}
        self.scope = _function_of(node) if node is not None else None
        return self.followed(node, 0, 0, None)

    def name_pieces(self, name: str, hops: int, depth: int) -> list[Piece]:
        """What a name holds: a constant's text, or what its one `let` gives it. A string it holds whole is `held` by it."""
        if name in self.constants:
            return [held(name, self.constants[name])]
        value = self.bound(name, self.scope)
        if value is None:
            return [OTHER]
        # A name used again in the same value is followed once: what it holds does not change.
        place = (value.start_byte, hops)
        if place not in self.held:
            self.held[place] = self.followed(value, hops + 1, depth + 1, name)
        return self.held[place]

    def followed(
        self, node: Syntax | None, hops: int, depth: int, holder: str | None
    ) -> list[Piece]:
        """The pieces of one expression.

        `holder`: the name whose whole value the expression is, or "" for a format's argument. A
        string that is such a value is `named` (`held` by its name), not text written where it is
        used; None for an expression written in place, whose strings are its text.
        """
        self.budget -= 1
        if node is None or hops > MAX_HOPS or depth > MAX_PIECES_DEPTH or self.budget < 0:
            return [OTHER]
        kind = node.type
        if kind in ("string_literal", "raw_string_literal"):
            text = _string_text(node)
            if holder is None:
                return [("text", text)]
            return [held(holder, text) if holder else ("named", text)]
        if kind == "identifier":
            return self.name_pieces(_text(node), hops, depth)
        if kind in ("try_expression", "parenthesized_expression", "reference_expression"):
            inner = node.named_children[-1] if node.named_children else None
            return self.followed(inner, hops, depth + 1, holder)
        if _added(node):
            # `a + b + c` is one level: its operands are read in order, not each one deeper than the last.
            operands, left = [], node
            while _added(left):
                operands.append(left.child_by_field_name("right"))
                left = left.child_by_field_name("left")  # type: ignore[assignment]
            operands.append(left)
            found: list[Piece] = []
            for operand in reversed(operands):
                found.extend(self.followed(operand, hops, depth + 1, None))
            return _capped(found)
        if kind == "macro_invocation" and self.path(node.child_by_field_name("macro")) in FORMATS:
            return self.format(node, hops, depth + 1)
        if kind == "call_expression":
            return self.call_pieces(node, hops, depth, holder)
        return [OTHER]

    def call_pieces(self, node: Syntax, hops: int, depth: int, holder: str | None) -> list[Piece]:
        function = node.child_by_field_name("function")
        given = _arguments(node)
        if function is not None and function.type == "generic_function":
            function = function.child_by_field_name("function")  # `x.parse::<HeaderValue>()`
        if function is not None and function.type == "field_expression":
            if _text(function.child_by_field_name("field")) in KEEPS:
                return self.followed(function.child_by_field_name("value"), hops, depth + 1, holder)
            return [OTHER]
        if self.path(function) in READS:
            first = given[0] if given else None
            name = (
                self.constants.get(_text(first))
                if first is not None and first.type == "identifier"
                else _string(first)
            )
            return [("read", name)] if name is not None and _ENV_NAME.fullmatch(name) else [OTHER]
        if self.tail(function) in WRAPS and len(given) == 1:
            return self.followed(given[0], hops, depth + 1, holder)
        return [OTHER]

    def format(self, macro: Syntax, hops: int, depth: int) -> list[Piece]:
        """`format!("Bearer {}", key)`, `format!("Bearer {key}")`: its template's text, and each argument's pieces where it is put.

        Each argument is an expression of its own (the macro's tokens, parsed again), followed as
        any value is, and is never text of the template.
        """
        trees = [child for child in macro.named_children if child.type == "token_tree"]
        tokens = trees[0].children[1:-1] if trees else []
        if not tokens or tokens[0].type not in ("string_literal", "raw_string_literal"):
            return [OTHER]
        template = _string_text(tokens[0])
        groups: list[list[Syntax]] = [[]]
        for token in tokens[1:]:
            if token.type == ",":
                groups.append([])
            else:
                groups[-1].append(token)
        positional: list[Syntax | None] = []
        named: dict[str, Syntax | None] = {}
        for group in (group for group in groups[1:] if group):
            if len(group) >= 2 and group[0].type == "identifier" and group[1].type == "=":
                named[_text(group[0])] = self.expression(group[2:])
            else:
                positional.append(self.expression(group))
        found: list[Piece] = []
        at, text, index = 0, "", 0
        while at < len(template):
            if template.startswith(("{{", "}}"), at):
                text, at = text + template[at], at + 2
                continue
            if template[at] != "{":
                text, at = text + template[at], at + 1
                continue
            end = template.find("}", at)
            if end == -1:
                return [OTHER]
            spec = template[at + 1 : end].split(":", 1)[0].strip()
            found.append(("text", text))
            text, at = "", end + 1
            if not spec:
                value = positional[index] if index < len(positional) else None
                index += 1
            elif _INDEX.fullmatch(spec):
                value = positional[int(spec)] if int(spec) < len(positional) else None
            elif spec in named:
                value = named[spec]
            else:
                # a name captured where it is written: `format!("Bearer {key}")`
                found.extend(self.name_pieces(spec, hops, depth))
                continue
            found.extend(
                self.followed(value, hops, depth + 1, "") if value is not None else [OTHER]
            )
        found.append(("text", text))
        return _capped([piece for piece in found if piece != ("text", "")])

    def expression(self, tokens: list[Syntax]) -> Syntax | None:
        """A macro's argument, given as tokens, as the expression it is: its text parsed again. None when it is no one expression."""
        if not tokens:
            return None
        written = " ".join(_text(token) for token in tokens).encode("utf-8")
        root = Parser(_RUST).parse(b"fn _f() { (" + written + b"); }").root_node
        if root.has_error:
            return None  # no one expression, or a comment that hides the rest
        # `fn _f() { (x); }`: the function's body's statement's parenthesized expression's `x`
        body = root.named_children[0].child_by_field_name("body")
        return body.named_children[0].named_children[0].named_children[0]  # type: ignore[union-attr]

    # --- a header's name -----------------------------------------------------------------------

    def header_name(self, node: Syntax) -> str | None:
        """A header's name as written, a constant of the file, `HeaderName::from_static(...)`, or `header::AUTHORIZATION`.

        None when it cannot be read, or what is written is no header's name (only a token is ever recorded).
        """
        if node.type in ("string_literal", "raw_string_literal"):
            return _token(_string_text(node))
        if (
            node.type == "call_expression"
            and self.tail(node.child_by_field_name("function")) in HEADER_NAMES
        ):
            given = _arguments(node)
            return (
                _token(_string_text(given[0]))
                if len(given) == 1 and given[0].type == "string_literal"
                else None
            )
        if node.type == "identifier" and _text(node) in self.constants:
            return _token(self.constants[_text(node)])
        segments = self.path(node).split("::")
        last = segments[-1]
        if _UPPER.fullmatch(last) and (
            "header" in segments[:-1] or (len(segments) == 1 and last in BARE_HEADERS)
        ):
            return last.lower().replace("_", "-")
        return None

    # --- a client ------------------------------------------------------------------------------

    def client(
        self, node: Syntax, hops: int = 0
    ) -> tuple[list[tuple[str, list[Piece]]], bool] | None:
        """A reqwest client: the keys its default headers carry, and whether it is given headers that cannot be read. None for anything else."""
        if hops > MAX_HOPS:
            return None
        for _ in range(MAX_CHAIN):
            function = (
                node.child_by_field_name("function") if node.type == "call_expression" else None
            )
            if (
                node.type in ("try_expression", "parenthesized_expression", "reference_expression")
                and node.named_children
            ):
                node = node.named_children[-1]
            elif (
                function is not None
                and function.type == "field_expression"
                and _text(function.child_by_field_name("field")) in ("unwrap", "expect", "clone")
            ):
                node = function.child_by_field_name("value") or node
            else:
                break
        if node.type == "identifier":
            value = self.bound(_text(node), _function_of(node))
            if value is not None:
                return self.client(value, hops + 1)
            return ([], False) if self.parameter_type(_text(node), node) in CLIENT_TYPES else None
        if node.type != "call_expression":
            return None
        function = node.child_by_field_name("function")
        if self.path(function) in CLIENT_MADE:
            return [], False
        if (
            function is None
            or function.type != "field_expression"
            or _text(function.child_by_field_name("field")) != "build"
        ):
            return None
        keys: list[tuple[str, list[Piece]]] = []
        opaque = False
        builder = function.child_by_field_name("value")
        for _ in range(MAX_CHAIN):
            called = (
                builder.child_by_field_name("function")
                if builder is not None and builder.type == "call_expression"
                else None
            )
            if called is None or called.type != "field_expression":
                break
            if _text(called.child_by_field_name("field")) == "default_headers":
                given = _arguments(builder)
                found, unread = self.defaults(given[0] if given else None)
                keys.extend(found)
                opaque = opaque or unread
            builder = called.child_by_field_name("value")
        return (keys, opaque) if self.path(called) in CLIENT_BUILDERS else None

    def defaults(self, node: Syntax | None) -> tuple[list[tuple[str, list[Piece]]], bool]:
        """The keys a `HeaderMap` made in the same function carries, by what is inserted in it, and whether anything else may be in it."""
        while node is not None and node.type == "reference_expression":
            node = node.named_children[-1] if node.named_children else None
        if node is None or node.type != "identifier":
            return [], True
        name = _text(node)
        made = self.bound(name, _function_of(node))
        if (
            made is None
            or made.type != "call_expression"
            or self.tail(made.child_by_field_name("function"))
            not in ("HeaderMap::new", "HeaderMap::with_capacity")
        ):
            return [], True
        unread = False
        function = made.parent
        while function is not None and function.type not in ("function_item", "closure_expression"):
            function = function.parent
        found: list[tuple[str, list[Piece]]] = []
        work = [function] if function is not None else []
        while work:
            current = work.pop()
            work.extend(reversed(current.named_children))
            if (
                current.type == "reference_expression"
                and any(child.type == "mutable_specifier" for child in current.children)
                and _text(current.named_children[-1]) == name
            ):
                unread = True  # `&mut headers` handed to something that may change it
            called = (
                current.child_by_field_name("function")
                if current.type == "call_expression"
                else None
            )
            if (
                called is None
                or called.type != "field_expression"
                or _text(called.child_by_field_name("value")) != name
            ):
                continue
            method, given = _text(called.child_by_field_name("field")), _arguments(current)
            if method in ("insert", "append") and len(given) == 2:
                header = self.header_name(given[0])
                unread = unread or header is None
                if header is not None and is_key_header(header):
                    found.append((f"header {header}", self.pieces(given[1])))
            elif method not in _MAP_READS:
                unread = True  # `extend`, `remove`, `entry`: a change not read
        return found, unread

    # --- a request -----------------------------------------------------------------------------

    def call(self, node: Syntax) -> None:
        """One call: a request made on a client, or with `reqwest::get`. Anything else is left."""
        function = node.child_by_field_name("function")
        given = _arguments(node)
        if self.path(function) in FREE_GETS:
            self.send(node, self.path(function), "GET", given[0] if given else None, [])
            return
        if function is None or function.type != "field_expression":
            return
        verb = _text(function.child_by_field_name("field"))
        if verb not in VERBS and verb != "request":
            return
        made = self.client(function.child_by_field_name("value") or function)
        if made is None:
            return
        defaults, opaque = made
        if verb == "request":
            method = self.path(given[0]).rsplit("::", 1)[-1] if given else ""
            url = given[1] if len(given) > 1 else None
        else:
            method, url = verb, given[0] if given else None
        own, opaque_own = self.chain(node)
        given_by = "default_headers" if opaque else opaque_own
        # A client's default header goes only where the request sets no header of that name
        # (reqwest's `Client::execute`, an `Entry::Vacant`).
        stated = {_slot(label) for label, _ in own}
        keys = [key for key in defaults if _slot(key[0]) not in stated] + own
        at = function.child_by_field_name("field") or node
        # As the Python reader: headers that cannot be read are a gap only where no header key is seen.
        if given_by and not any(_slot(label).startswith("header ") for label, _ in keys):
            self.facts.unresolved.add(
                Unresolved(
                    self.rel,
                    at.start_point[0] + 1,
                    READER_KEY,
                    OPAQUE,
                    bounded(f"reqwest {given_by}(...)"),
                )
            )
        self.send(at, f"reqwest {verb}", method, url, keys)

    def chain(self, call: Syntax) -> tuple[list[tuple[str, list[Piece]]], str]:
        """The keys the calls chained after a request's put on it, up to `.send()`, and the call that gives it headers that cannot be read ("" for none).

        A header set again is sent as well (reqwest appends it), but `.headers(map)` replaces those of its names.
        """
        found: list[tuple[str, list[Piece]]] = []
        opaque = ""
        for _ in range(MAX_CHAIN):
            outer = call.parent
            if (
                outer is None
                or outer.type != "field_expression"
                or outer.parent is None
                or outer.parent.type != "call_expression"
            ):
                break
            name, call = _text(outer.child_by_field_name("field")), outer.parent
            given = _arguments(call)
            if name in ("send", "build"):
                break
            added: list[tuple[str, list[Piece]]] = []
            if name == "bearer_auth" and given:
                added = [("bearer_auth", self.pieces(given[0]))]
            elif name == "basic_auth" and given:
                added = self.basic(given)
            elif name == "header" and len(given) == 2:
                header = self.header_name(given[0])
                opaque = opaque or ("header" if header is None else "")
                if header is not None and is_key_header(header):
                    added = [(f"header {header}", self.pieces(given[1]))]
            elif name == "headers" and given:
                added, unread = self.defaults(given[0])
                opaque = opaque or ("headers" if unread else "")
            elif name == "query" and given:
                found.extend(self.query(given[0]))
            if name == "headers":
                # `.headers(map)` replaces each header of a name it has; the others append
                slots = {_slot(label) for label, _ in added}
                found = [key for key in found if _slot(key[0]) not in slots]
            found.extend(added)
        return found, opaque

    def basic(self, given: list[Syntax]) -> list[tuple[str, list[Piece]]]:
        """`.basic_auth(user, Some(password))`: the password; and the user where it is read from the environment, or where there is no password (then the user is the key)."""
        found: list[tuple[str, list[Piece]]] = []
        password = given[1] if len(given) > 1 else None
        secret: list[Piece] | None = None
        if (
            password is not None
            and password.type == "call_expression"
            and _text(password.child_by_field_name("function")) == "Some"
        ):
            inner = _arguments(password)
            secret = self.pieces(inner[0] if len(inner) == 1 else None)
        elif password is not None and not (
            _text(password) == "None"
            or (
                password.type == "generic_function"
                and _text(password.child_by_field_name("function")) == "None"
            )
        ):
            secret = self.pieces(password)
        if secret is not None:
            found.append(("basic_auth(password)", secret))
        user = self.pieces(given[0])
        empty = secret is None or (
            all(kind in WRITTEN for kind, _ in secret) and not "".join(t for _, t in secret)
        )
        if empty or any(kind == "read" for kind, _ in user):
            found.append(("basic_auth(user)", user))
        return found

    def query(self, node: Syntax) -> list[tuple[str, list[Piece]]]:
        """`.query(&[("api_key", key)])`: each pair whose name is a key's."""
        while node.type == "reference_expression" and node.named_children:
            node = node.named_children[-1]
        found: list[tuple[str, list[Piece]]] = []
        for pair in node.named_children if node.type == "array_expression" else ():
            parts = pair.named_children
            if (
                pair.type == "tuple_expression"
                and len(parts) == 2
                and parts[0].type == "string_literal"
            ):
                name = _string_text(parts[0])
                if _QUERY_NAME.fullmatch(name) and is_key_param(name):
                    found.append((f"query[{name}]", self.pieces(parts[1])))
        return found

    def send(
        self,
        at: Syntax,
        how: str,
        method: str,
        url: Syntax | None,
        keys: list[tuple[str, list[Piece]]],
    ) -> None:
        send(
            self.facts,
            (self.rel, self.repository, at.start_point[0] + 1, READER_KEY),
            how,
            method,
            (self.pieces(url) if url is not None else None, None),
            keys,
        )


def _function_of(at: Syntax) -> Syntax | None:
    """The function, or closure, that `at` is in."""
    function = at.parent
    while function is not None and function.type not in ("function_item", "closure_expression"):
        function = function.parent
    return function


def _added(node: Syntax | None) -> bool:
    """Whether an expression is `a + b`."""
    return (
        node is not None
        and node.type == "binary_expression"
        and _text(node.child_by_field_name("operator")) == "+"
    )


def _capped(pieces: list[Piece]) -> list[Piece]:
    """Pieces no longer than MAX_PIECES: a longer string keeps the variables read in it, and is computed."""
    if len(pieces) <= MAX_PIECES:
        return pieces
    reads = sorted({piece for piece in pieces if piece[0] == "read"})
    return [*reads[: MAX_PIECES - 1], OTHER]


def _names(pattern: Syntax) -> list[str]:
    """Each name a pattern binds (and the paths it matches, which no `let` gives)."""
    found, work = [], [pattern]
    while work:
        current = work.pop()
        if current.type in ("identifier", "shorthand_field_identifier"):
            found.append(_text(current))
        work.extend(current.named_children)
    return found


def _slot(label: str) -> str:
    """The header a key's label sets: `bearer_auth` and `basic_auth` set `Authorization`."""
    return "header authorization" if label in _AUTHORIZATION else label


def _token(name: str) -> str | None:
    """A header's name as recorded, lowercased: None for text that is no header token, which is never recorded."""
    return name.lower() if _HEADER_NAME.fullmatch(name) else None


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
    http = _Http(rel, repository, facts, uses, constants)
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

    work: list[tuple[Syntax, int, dict[str, str]]] = [(root, 0, uses)]
    while work:
        node, depth, scope_uses = work.pop()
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
            body = node.child_by_field_name("body")
            fn_uses = {**scope_uses, **_uses(body)} if body is not None else scope_uses
            if name is not None and module is not None and _wrapper(node, fn_uses):
                facts.rust_wrappers.add((repository, placed[0], module, _text(name)))
        elif node.type == "call_expression":
            http.call(node)
            called = node.child_by_field_name("function")
            arguments = node.child_by_field_name("arguments")
            first = (
                arguments.named_children[0]
                if arguments is not None and arguments.named_children
                else None
            )
            if called is not None and called.type in ("scoped_identifier", "identifier"):
                path = _resolve(_text(called), scope_uses)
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
            macro = _resolve(_text(node.child_by_field_name("macro")), scope_uses)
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
                        path = _resolve(re.sub(r"\s+", "", found[1]), scope_uses)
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
                    for found in _TOKEN_BUILD_MACRO.finditer(written):
                        path = _resolve(re.sub(r"\s+", "", found[1]), scope_uses)
                        if path in BUILD_MACROS and not _CARGO_SETS.fullmatch(found[2]):
                            line = (
                                token_tree.start_point[0] + 1 + written[: found.start()].count("\n")
                            )
                            how = f"{path.rsplit('::', 1)[-1]}!"
                            if _ENV_NAME.fullmatch(found[2]):
                                facts.node(source)
                                facts.edge(
                                    Edge(
                                        source.id,
                                        facts.node(env(repository, found[2])),
                                        "reads",
                                        "",
                                        attrs(when="build", inside="macro"),
                                    ),
                                    Evidence(rel, line, READER, bounded(f"{how}({found[2]})")),
                                )
                continue
        child_uses = (
            {**scope_uses, **_uses(node)}
            if node.type in ("block", "declaration_list")
            and any(c.type == "use_declaration" for c in node.named_children)
            else scope_uses
        )
        work.extend((child, depth + 1, child_uses) for child in node.named_children)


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
