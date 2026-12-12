"""Go code: where it reads an environment variable, from a tree-sitter syntax tree, never by running anything.

- **Reads.** `os.Getenv("NAME")`, `os.LookupEnv("NAME")` and `syscall.Getenv("NAME")`, under
  whatever name the file imports the package as (`import myos "os"`). A package imported with
  `.` puts `Getenv` in the file's own names, and is read that way too.
- **A name kept in a constant.** A `const` at the top of the file given a string written out
  stands for that string. A name that is neither is listed as unresolved.
- **Keys sent over HTTP.** `net/http`: a request made by `http.NewRequest(method, url, body)` or
  `http.NewRequestWithContext(ctx, method, url, body)` and bound to a variable carries what the
  code puts on that variable: `req.Header.Set(name, v)`, `req.Header.Add(name, v)`,
  `req.Header[name] = []string{v}` for a header named as a key's (`Authorization`, `X-API-Key`),
  and `req.SetBasicAuth(user, password)`, which sets `Authorization`. `http.Get`, `Head`, `Post`
  and `PostForm`, called on the package, on `http.DefaultClient`, or on an `http.Client` made in
  the code, carry a key only in their URL's query. go-resty (`github.com/go-resty/resty/v2`, and
  `resty.dev/v3`): a client made by `resty.New()`, given `SetAuthToken`, `SetBasicAuth`,
  `SetHeader`, `SetHeaders`, `SetQueryParam`, `SetQueryParams` and `SetBaseURL` (or
  `SetHostURL`), and a request made by its `R()` and given the same, sent by `Get`, `Post`, `Put`,
  `Patch`, `Delete`, `Head`, `Options` or `Execute(method, url)`. What a request sets replaces
  what its client sets in the same slot (a header's name, the token, the login, a parameter).
- **Which calls count, and in what order.** A client or request is followed through a variable
  given it once. A call on that variable counts where the name is that same variable: a closure
  that gives the name again (`:=`, `var`, a parameter) has a variable of its own. Calls count in
  the order they are written (the calls of one chain by where each name is written): `Set`,
  `Header[...] =`, `SetBasicAuth` and resty's setters replace what their slot held, `Add` adds to
  it, and `Header.Del` empties it, where the call is in the variable's own block. A call in
  another block (a branch, a loop, a closure, another function) may run or not: it adds to what
  the slot held and removes nothing, so no key that may be sent is lost. A resty setter in the
  client's own block written after the call that sends does not count for that call.
- **Values.** The key and the URL are followed through `os.Getenv`, `os.LookupEnv`,
  `syscall.Getenv`, constants and variables given once (in the function, a function around it,
  or the file), `+`, `fmt.Sprintf` with `%s` and `%v`, `strings.TrimSpace` and `string(...)`.
  Text written at the place stays the URL's; a string reached through a name, or as a format's
  argument, is a name's text: `http_sent` keeps it only where it starts a URL (a base kept in a
  constant), and makes it `{}` anywhere after, so what a constant holds is never part of an
  endpoint. In a key it is a key written out, recorded by its place. Each value is taken apart
  once for each way it is reached, and one of more than MAX_PIECES pieces is not followed, so a
  file cannot make the work grow beyond its size times a bound.
- **Where each key goes** is said by `http_sent`: an endpoint on its host when the URL's host is
  written out, else an unresolved entry and the `http` operation. A key header set on a request
  that is not one made here is listed as unresolved. The call forms of both libraries are written
  from memory of their API (2026-12-12), not read from their source: a form that is wrong is a
  miss, never a wrong target.

Not read yet: a struct filled from the environment (`envconfig`, `env` struct tags), a function of
the repository that reads for its caller, other HTTP clients, and routes (a Go handler is no route
of ours yet, so no call is joined to the route it is made from).

The parser recurses on some inputs, so each file is parsed on a thread with a stack sized from
the file, as the JavaScript reader does.
"""

from __future__ import annotations

import re

import tree_sitter_go
from tree_sitter import Language, Parser
from tree_sitter import Node as Syntax

from ..model import Edge, Evidence, Facts, Note, Unresolved, bounded, file_node
from .http_sent import OTHER, Piece, send
from .javascript import MIN_STACK_BYTES, STACK_BYTES_PER_INPUT_BYTE, _on_own_stack
from .python import _ENV_NAME, env, is_key_header, is_key_param

READER = "go.env-read"
_GO = Language(tree_sitter_go.language())
READS = frozenset({"os.Getenv", "os.LookupEnv", "syscall.Getenv"})
MAX_DEPTH = 256
READER_KEY = "go.key-sent"
NET_HTTP = "net/http"
RESTY = frozenset({"github.com/go-resty/resty", "github.com/go-resty/resty/v2", "resty.dev/v3"})
# what keeps a string as it is, or nearly: a key is followed through it
_SAME = frozenset({"strings.TrimSpace"})
# the method constants of net/http (method.go), which resty defines too
_METHODS = {
    f"Method{name.capitalize()}": name
    for name in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "CONNECT", "OPTIONS", "TRACE")
}
# net/http's functions that send a request of their own, on the package or on a client -> the method
_SENDS = {"Get": "GET", "Head": "HEAD", "Post": "POST", "PostForm": "POST"}
_MAKES = {"NewRequest": 0, "NewRequestWithContext": 1}  # -> where the method is among the arguments
_RESTY_VERBS = frozenset({"Get", "Post", "Put", "Patch", "Delete", "Head", "Options"})
_FUNCTIONS = frozenset({"function_declaration", "method_declaration", "func_literal"})
MAX_HOPS = 6  # how many variables a value is followed through
MAX_NESTING = 64  # how deeply one value's expression is taken apart
MAX_CHAIN = 64  # how many calls one chain of a client's calls is followed through
MAX_PIECES = 64  # a value put together from more pieces than this is not followed
# what a value is that is written out: in the code at the place, or through a name or a format's argument
_WRITTEN = frozenset({"text", "named"})
# a `fmt.Sprintf` verb: its flags, width and precision, then its letter (or `%`)
_VERB = re.compile(r"%[-+# 0]*(?:[0-9]+|\*)?(?:\.(?:[0-9]+|\*)?)?(.)", re.DOTALL)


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


def _package_name(path: str) -> str:
    """The name a package is imported under when none is given: its path's last part, without a major version (`resty/v2` and `resty.dev/v3` are `resty`)."""
    parts = path.split("/")
    last = parts[-1]
    if re.fullmatch(r"v[0-9]+", last) and len(parts) > 1:
        last = parts[-2]
    return last.split(".", 1)[0]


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
                found[_text(name) if name is not None else _package_name(path)] = path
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
    calls: list[Syntax] = []
    assignments: list[Syntax] = []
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
        if node.type == "assignment_statement" and not node.has_error:
            assignments.append(node)
        if node.type != "call_expression" or node.has_error:
            continue
        calls.append(node)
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
    calls.sort(key=lambda call: call.start_byte)
    assignments.sort(key=lambda statement: statement.start_byte)
    _Http(rel, repository, facts, root, (imports, dotted)).read(calls, assignments)


def _arguments(call: Syntax) -> list[Syntax]:
    listed = call.child_by_field_name("arguments")
    return list(listed.named_children) if listed is not None else []


def _selector(call: Syntax) -> tuple[Syntax | None, str]:
    """What a call is made on, and the name of what it calls: `c.R()` is (`c`, `R`). None and "" for a call that is not of a selector."""
    called = call.child_by_field_name("function")
    if called is None or called.type != "selector_expression":
        return None, ""
    return called.child_by_field_name("operand"), _text(called.child_by_field_name("field"))


def _written_at(call: Syntax) -> int:
    """Where a call's own name is written: `b` in `a.b(...)`. The calls of a chain all start where it starts."""
    called = call.child_by_field_name("function")
    field = called.child_by_field_name("field") if called is not None else None
    return field.start_byte if field is not None else call.start_byte


def _paired(left: list[Syntax], right: list[Syntax]) -> list[tuple[Syntax, Syntax | None]]:
    """Each name on the left with what it is given: in pairs, or the first given the one call on the right (`req, err := f()`)."""
    if len(left) == len(right):
        return list(zip(left, right, strict=True))
    if len(right) == 1:
        return [(left[0], right[0]), *((name, None) for name in left[1:])]
    return [(name, None) for name in left]


# what one setting puts on a request or a client: its slot (`header x-api-key`, `auth token`), and the keys in it
Setting = tuple[str, list[tuple[str, list[Piece]]]]


def _put(
    slots: dict[str, list[tuple[str, list[Piece]]]], settings: list[Setting], sure: bool
) -> None:
    """Put settings in their slots: one that surely runs replaces what the slot held; one that may not run adds to it."""
    for slot, keys in settings:
        if sure:
            slots[slot] = list(keys)
        else:
            slots.setdefault(slot, []).extend(keys)


class _Resty:
    """A resty client or request as the code makes it: its keys (the client's, then the request's), by slot, and the client's base URL."""

    def __init__(self) -> None:
        self.request = False
        self.client: dict[str, list[tuple[str, list[Piece]]]] = {}
        self.own: dict[str, list[tuple[str, list[Piece]]]] = {}
        self.base: list[Piece] | None = None

    def keys(self) -> list[tuple[str, list[Piece]]]:
        """What a request carries: the request's own keys, and the client's in a slot the request does not set itself."""
        return [
            *(key for slot, keys in self.client.items() if slot not in self.own for key in keys),
            *(key for keys in self.own.values() for key in keys),
        ]


class _Http:
    """The HTTP calls of one Go file, and the keys each one carries."""

    def __init__(
        self,
        rel: str,
        repository: str,
        facts: Facts,
        root: Syntax,
        imports: tuple[dict[str, str], set[str]],
    ) -> None:
        self.rel, self.repository, self.facts, self.root = rel, repository, facts, root
        self.imports, self.dotted = imports
        self.scopes: dict[int, dict[str, list[Syntax | None]]] = {}
        self.calls: list[Syntax] = []
        self.assignments: list[Syntax] = []
        self.attached: set[int] = set()  # each header call put on a request made here, by its start
        self.memo: dict[
            tuple[int, int, int], list[Piece]
        ] = {}  # (node, hops, nesting) -> its pieces

    # --- names ---------------------------------------------------------------------------------

    def path(self, called: Syntax | None) -> str:
        """What a call's function is, as `package-path.Name`: `os.Getenv`, `net/http.NewRequest`. "" when it is no package's."""
        if called is not None and called.type == "selector_expression":
            operand = called.child_by_field_name("operand")
            package = (
                self.imports.get(_text(operand))
                if operand is not None and operand.type == "identifier"
                else None
            )
            return f"{package}.{_text(called.child_by_field_name('field'))}" if package else ""
        if called is not None and called.type == "identifier":
            return next(
                (
                    f"{package}.{_text(called)}"
                    for package in sorted(self.dotted)
                    if f"{package}.{_text(called)}" in READS | _SAME | {"fmt.Sprintf"}
                ),
                "",
            )
        return ""

    def scope_of(self, node: Syntax) -> Syntax:
        """The function a node is in, or the file."""
        outer = node.parent
        while outer is not None and outer.type not in _FUNCTIONS:
            outer = outer.parent
        return outer if outer is not None else self.root

    def bindings(self, scope: Syntax) -> dict[str, list[Syntax | None]]:
        """What each name is given in one function (not in a function inside it), or at the top of the file: None where it is given something that cannot be told, a parameter."""
        if scope.start_byte in self.scopes and scope is not self.root:
            return self.scopes[scope.start_byte]
        if scope is self.root and -1 in self.scopes:
            return self.scopes[-1]
        found: dict[str, list[Syntax | None]] = {}

        def bind(pairs: list[tuple[Syntax, Syntax | None]]) -> None:
            for name, value in pairs:
                if name.type == "identifier" and _text(name) != "_":
                    found.setdefault(_text(name), []).append(value)

        work = [
            child
            for child in scope.named_children
            if scope is not self.root or child.type in ("var_declaration", "const_declaration")
        ]
        while work:
            node = work.pop()
            if node.type in _FUNCTIONS:
                continue
            work.extend(node.named_children)
            if node.type == "short_var_declaration" or (
                node.type == "assignment_statement"
                and _text(node.child_by_field_name("operator")) == "="
            ):
                left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                bind(
                    _paired(
                        left.named_children if left is not None else [],
                        right.named_children if right is not None else [],
                    )
                )
            elif node.type == "assignment_statement":
                left = node.child_by_field_name("left")
                bind([(name, None) for name in (left.named_children if left is not None else [])])
            elif node.type in ("var_spec", "const_spec") and (
                value := node.child_by_field_name("value")
            ):
                # The grammar gives the commas between names the field `name` too.
                bind(
                    _paired(
                        [
                            name
                            for name in node.children_by_field_name("name")
                            if name.type == "identifier"
                        ],
                        value.named_children if value.type == "expression_list" else [value],
                    )
                )
            elif node.type == "range_clause":
                left = node.child_by_field_name("left")
                bind([(name, None) for name in (left.named_children if left is not None else [])])
            elif node.type in ("parameter_declaration", "variadic_parameter_declaration"):
                bind([(name, None) for name in node.children_by_field_name("name")])
        self.scopes[scope.start_byte if scope is not self.root else -1] = found
        return found

    def bound(self, name: Syntax) -> tuple[Syntax, Syntax] | None:
        """The one value a name is given, with the scope it is given in. None when it is given none, more than one, or one that cannot be told."""
        scope = self.scope_of(name)
        while True:
            values = self.bindings(scope).get(_text(name))
            if values is not None:
                value = values[0] if len(values) == 1 else None
                return (value, scope) if value is not None else None
            if scope is self.root:
                return None
            scope = self.scope_of(scope)

    def bound_in(self, name: Syntax) -> Syntax | None:
        """The function (or the file) a name is given in, as seen where it is used: the nearest one that gives it."""
        scope = self.scope_of(name)
        while _text(name) not in self.bindings(scope):
            if scope is self.root:
                return None
            scope = self.scope_of(scope)
        return scope

    def block_of(self, node: Syntax) -> Syntax:
        """The block a statement is in, or the file: one in a block of its own (a branch, a loop, a closure) may not run."""
        outer = node.parent
        while outer is not None and outer.type != "block":
            outer = outer.parent
        return outer if outer is not None else self.root

    def written(self, node: Syntax | None) -> str | None:
        """A string written out, or a constant or variable of the code given one. None for anything else."""
        found = self.pieces(node)
        return (
            "".join(text for _, text in found)
            if all(kind in _WRITTEN for kind, _ in found)
            else None
        )

    # --- values --------------------------------------------------------------------------------

    def pieces(self, node: Syntax | None, hops: int = 0, nesting: int = 0) -> list[Piece]:
        """A string as the code puts it together, in pieces: each value is taken apart once for each way it is reached, and one of more than MAX_PIECES pieces is not followed."""
        if node is None or nesting > MAX_NESTING:
            return [OTHER]
        key = (node.id, hops, nesting)
        if key not in self.memo:
            found = self._pieces(node, hops, nesting)
            self.memo[key] = found if len(found) <= MAX_PIECES else [OTHER]
        return self.memo[key]

    def _pieces(self, node: Syntax, hops: int, nesting: int) -> list[Piece]:
        if node.type in ("interpreted_string_literal", "raw_string_literal"):
            text = _string(node)
            return [("text", text)] if text is not None else [OTHER]
        if node.type == "parenthesized_expression" and node.named_children:
            return self.pieces(node.named_children[0], hops, nesting + 1)
        if node.type == "binary_expression" and _text(node.child_by_field_name("operator")) == "+":
            return self.pieces(node.child_by_field_name("left"), hops, nesting + 1) + self.pieces(
                node.child_by_field_name("right"), hops, nesting + 1
            )
        if node.type == "identifier" and hops < MAX_HOPS:
            # A name is the nearest one given: in the function, a function around it, then the file (a `const` too).
            found = self.bound(node)
            given = self.pieces(found[0], hops + 1, nesting + 1) if found is not None else [OTHER]
            # What a name holds is never text of the place: a string written out in full is one named piece,
            # which a URL keeps only where it starts it (a base in a constant), and a key counts as written out.
            if all(kind == "text" for kind, _ in given):
                return [("named", "".join(text for _, text in given))]
            return given
        if node.type == "call_expression":
            return self._call(node, hops, nesting)
        return [OTHER]

    def _call(self, node: Syntax, hops: int, nesting: int) -> list[Piece]:
        called = node.child_by_field_name("function")
        path = self.path(called)
        given = _arguments(node)
        if path in READS:
            name = self.written(given[0]) if given else None
            return [("read", name)] if name is not None and _ENV_NAME.fullmatch(name) else [OTHER]
        if (path in _SAME or (called is not None and _text(called) == "string")) and len(
            given
        ) == 1:
            return self.pieces(given[0], hops, nesting + 1)
        if path == "fmt.Sprintf" and given:
            format_pieces = self.pieces(given[0], hops, nesting + 1)
            if not all(kind in _WRITTEN for kind, _ in format_pieces):
                return [OTHER]
            form = "".join(text for _, text in format_pieces)
            # The format is the place's own text when it is written there; an argument's string never is.
            kind = "text" if all(kind == "text" for kind, _ in format_pieces) else "named"
            found: list[Piece] = []
            rest, at = list(given[1:]), 0
            for verb in _VERB.finditer(form):
                found.append((kind, form[at : verb.start()]))
                at = verb.end()
                if verb[1] == "%":
                    found.append((kind, "%"))
                elif verb[1] in "sv" and "*" not in verb[0] and rest:
                    found.extend(
                        ("named" if part == "text" else part, text)
                        for part, text in self.pieces(rest.pop(0), hops, nesting + 1)
                    )
                else:
                    return [*found, OTHER]
            found.append((kind, form[at:]))
            return found
        return [OTHER]

    def basic(self, user: Syntax | None, password: Syntax | None) -> list[tuple[str, list[Piece]]]:
        """The keys a basic login carries: its password, and its user when that is read from somewhere, or the password is empty."""
        found: list[tuple[str, list[Piece]]] = []
        secret, name = self.pieces(password), self.pieces(user)
        has_secret = any(kind not in _WRITTEN or text for kind, text in secret)
        if has_secret:
            found.append(("basic auth(password)", secret))
        if any(kind not in _WRITTEN or text for kind, text in name) and (
            not has_secret or any(kind == "read" for kind, _ in name)
        ):
            found.append(("basic auth(user)", name))
        return found

    def entries(self, node: Syntax | None, hops: int = 0) -> list[tuple[str, Syntax | None]]:
        """The entries of a map written out (`map[string]string{"K": v}`), or of a variable given one, by their names written out."""
        if node is not None and node.type == "identifier" and hops < MAX_HOPS:
            found = self.bound(node)
            return self.entries(found[0], hops + 1) if found is not None else []
        body = (
            node.child_by_field_name("body")
            if node is not None and node.type == "composite_literal"
            else None
        )
        entries: list[tuple[str, Syntax | None]] = []
        for element in body.named_children if body is not None else []:
            key, value = element.child_by_field_name("key"), element.child_by_field_name("value")
            if element.type != "keyed_element" or key is None or value is None:
                continue
            name = self.written(key.named_children[0] if key.named_children else None)
            if name is not None:
                entries.append((name, value.named_children[0] if value.named_children else None))
        return entries

    def method(self, node: Syntax | None) -> str:
        """A method written out, or one of net/http's (or resty's) constants for one. `*` when it cannot be told."""
        if node is not None and node.type == "selector_expression":
            operand = node.child_by_field_name("operand")
            package = self.imports.get(_text(operand)) if operand is not None else None
            field = _text(node.child_by_field_name("field"))
            if (package == NET_HTTP or package in RESTY) and field in _METHODS:
                return _METHODS[field]
        written = self.written(node)
        return written.upper() if written is not None else "*"

    # --- resty ---------------------------------------------------------------------------------

    def configure(self, made: _Resty, field: str, given: list[Syntax], sure: bool = True) -> None:
        """What one `Set...` call puts on a resty client or request: what it sets replaces what was set in its slot before, where the call surely runs."""
        settings: list[Setting] = []
        first, second = [*given, None, None][:2]
        if field == "SetAuthToken" and first is not None:
            settings.append(("auth token", [("auth token", self.pieces(first))]))
        elif field == "SetBasicAuth":
            settings.append(("basic auth", self.basic(first, second)))
        elif field in ("SetHeader", "SetHeaderVerbatim"):
            name = self.written(first)
            if name is not None and is_key_header(name):
                settings.append(
                    (f"header {name.lower()}", [(f"header {name}", self.pieces(second))])
                )
        elif field == "SetQueryParam":
            name = self.written(first)
            if name is not None and is_key_param(name):
                settings.append((f"query[{name}]", [(f"query[{name}]", self.pieces(second))]))
        elif field in ("SetHeaders", "SetQueryParams"):
            header = field == "SetHeaders"
            for name, value in self.entries(first):
                if (is_key_header if header else is_key_param)(name):
                    label = f"header {name}" if header else f"query[{name}]"
                    slot = f"header {name.lower()}" if header else label
                    settings.append((slot, [(label, self.pieces(value))]))
        elif field in ("SetBaseURL", "SetHostURL") and not made.request and first is not None:
            made.base = self.pieces(first)
        _put(made.own if made.request else made.client, settings, sure)

    def resty(self, node: Syntax | None, before: int, hops: int = 0) -> _Resty | None:
        """The resty client or request an expression is, with what the code puts on it before `before`. None for anything else."""
        steps: list[tuple[str, list[Syntax]]] = []
        made: _Resty | None = None
        while node is not None and len(steps) < MAX_CHAIN:
            if node.type == "parenthesized_expression" and node.named_children:
                node = node.named_children[0]
                continue
            if node.type != "call_expression":
                break
            operand, field = _selector(node)
            if self.path(node.child_by_field_name("function")).rpartition(".")[0] in RESTY:
                made = _Resty() if field in ("New", "NewWithClient") else None
                break
            steps.append((field, _arguments(node)))
            node = operand
        else:
            return None
        if made is None:
            found = (
                self.bound(node)
                if node is not None and node.type == "identifier" and hops < MAX_HOPS
                else None
            )
            made = self.resty(found[0], before, hops + 1) if found is not None else None
            if made is None or found is None:
                return None
            # What the code sets on the same variable, in the order it is written: a call in the variable's own
            # block, after the call that sends, does not count; one in another block (a branch, a loop, another
            # function) may run or not, so it adds to what was set and replaces nothing.
            home = self.block_of(found[0])
            # Calls of one chain start where it starts: each is placed by where its own name is written.
            for call in sorted(
                (call for call in self.calls if self._same(self._on(call), node, found[1])),
                key=_written_at,
            ):
                sure = self.block_of(call) == home
                if not sure or call.start_byte < before:
                    self.configure(made, _selector(call)[1], _arguments(call), sure)
        for field, given in reversed(steps):
            if field == "R" and not made.request:
                made.request = True
            elif field.startswith("Set"):
                self.configure(made, field, given)
            else:
                return None
        return made

    def _on(self, call: Syntax) -> Syntax | None:
        """The variable a `Set...` call is made on, directly or through other `Set...` calls. None for anything else."""
        operand, field = _selector(call)
        for _ in range(MAX_CHAIN):
            if not field.startswith("Set") or operand is None:
                return None
            if operand.type == "identifier":
                return operand
            if operand.type != "call_expression":
                return None
            operand, field = _selector(operand)
        return None

    # --- the calls ------------------------------------------------------------------------------

    def read(self, calls: list[Syntax], assignments: list[Syntax]) -> None:
        """Record where each key each HTTP call of the file carries goes."""
        self.calls, self.assignments = calls, assignments
        for call in calls:
            operand, field = _selector(call)
            package = self.path(call.child_by_field_name("function")).rpartition(".")[0]
            given = _arguments(call)
            if package == NET_HTTP and field in _MAKES:
                self.request(call, field, given)
            elif package == NET_HTTP and field in _SENDS:
                self.send(call, f"http.{field}", _SENDS[field], given[:1], [])
            elif not package and field in _SENDS and operand is not None and self.client(operand):
                self.send(call, f"http.Client.{field}", _SENDS[field], given[:1], [])
            elif not package and field in _RESTY_VERBS | {"Execute"}:
                made = self.resty(operand, call.start_byte)
                if made is None or not made.request:
                    continue
                execute = field == "Execute"
                method = self.method(given[0]) if execute and given else field.upper()
                url = given[1:2] if execute else given[:1]
                self.send(call, f"resty {field}", method, url, made.keys(), made.base)
        for call in calls:
            operand, field = _selector(call)
            header = self._header(operand)
            name = self.written(_arguments(call)[0]) if _arguments(call) else None
            if (
                header is not None
                and field in ("Set", "Add")
                and call.start_byte not in self.attached
                and name is not None
                and is_key_header(name)
            ):
                self.unattached(call, f"Header.{field}({name})")
        for statement in assignments:
            target = self._indexed(statement)
            if target is not None and statement.start_byte not in self.attached:
                self.unattached(statement, f"Header[{target[1]}]")

    def unattached(self, at: Syntax, shown: str) -> None:
        self.facts.unresolved.add(
            Unresolved(
                self.rel,
                at.start_point[0] + 1,
                READER_KEY,
                "a key header is set on a request that is not made here",
                bounded(shown),
            )
        )

    def client(self, node: Syntax, hops: int = 0) -> bool:
        """Whether an expression is a net/http client: `http.DefaultClient`, `&http.Client{...}`, or a variable given one once."""
        while node.type in ("parenthesized_expression", "unary_expression") and node.named_children:
            node = node.named_children[0]
        if node.type == "identifier" and hops < MAX_HOPS:
            found = self.bound(node)
            return found is not None and self.client(found[0], hops + 1)
        if node.type == "selector_expression":
            operand = node.child_by_field_name("operand")
            return (
                self.imports.get(_text(operand)) == NET_HTTP
                and _text(node.child_by_field_name("field")) == "DefaultClient"
            )
        kind = node.child_by_field_name("type") if node.type == "composite_literal" else None
        return (
            kind is not None
            and kind.type == "qualified_type"
            and self.imports.get(_text(kind.child_by_field_name("package"))) == NET_HTTP
            and _text(kind.child_by_field_name("name")) == "Client"
        )

    def _same(self, node: Syntax | None, name: Syntax, scope: Syntax) -> bool:
        """Whether an expression is the variable `name` given in `scope`, not another of the same name a closure gives."""
        return (
            node is not None
            and node.type == "identifier"
            and _text(node) == _text(name)
            and self.bound_in(node) == scope
        )

    def _header(self, node: Syntax | None) -> Syntax | None:
        """What `X.Header` is the header of: `X`. None for anything else."""
        if node is None or node.type != "selector_expression":
            return None
        if _text(node.child_by_field_name("field")) != "Header":
            return None
        return node.child_by_field_name("operand")

    def _indexed(self, statement: Syntax) -> tuple[Syntax, str, Syntax | None] | None:
        """`X.Header["Name"] = []string{v}` with a key's header name: what X is, the name, and `v`."""
        left, right = statement.child_by_field_name("left"), statement.child_by_field_name("right")
        if (
            left is None
            or right is None
            or len(left.named_children) != 1
            or len(right.named_children) != 1
            or left.named_children[0].type != "index_expression"
        ):
            return None
        index = left.named_children[0]
        owner = self._header(index.child_by_field_name("operand"))
        name = self.written(index.child_by_field_name("index"))
        if owner is None or name is None or not is_key_header(name):
            return None
        value = right.named_children[0]
        body = value.child_by_field_name("body") if value.type == "composite_literal" else None
        elements = body.named_children if body is not None else []
        return (
            owner,
            name,
            (
                elements[0].named_children[0]
                if len(elements) == 1 and elements[0].named_children
                else None
            ),
        )

    def request(self, call: Syntax, made_by: str, given: list[Syntax]) -> None:
        """A request `http.NewRequest` makes, with what the code puts on the variable it is bound to."""
        holder = call.parent.parent if call.parent is not None else None
        names = (
            holder.child_by_field_name("left")
            if holder is not None
            and holder.type in ("short_var_declaration", "assignment_statement")
            else holder
            if holder is not None and holder.type == "var_spec"
            else None
        )
        first = (
            names.named_children[0]
            if names is not None and names.type == "expression_list" and names.named_children
            else names.child_by_field_name("name")
            if names is not None and names.type == "var_spec"
            else None
        )
        found = self.bound(first) if first is not None and first.type == "identifier" else None
        slots: dict[str, list[tuple[str, list[Piece]]]] = {}
        # The name the request is bound to, given it once: what the code puts on it is the request's, in the order
        # it is written. `Set` (and `Header[...] =`, and `SetBasicAuth`, which sets `Authorization`) replaces what the
        # header held, `Add` adds to it and `Del` empties it, where the call is in the request's own block; one in
        # another block (a branch, a loop, a closure) may not run, so it adds and removes nothing.
        if first is not None and found is not None:
            home = self.block_of(call)
            events: list[tuple[int, Syntax, str, list[Setting]]] = []
            for other in self.calls:
                operand, field = _selector(other)
                arguments = _arguments(other)
                owner = self._header(operand)
                if self._same(owner, first, found[1]) and field in ("Set", "Add", "Del"):
                    header = self.written(arguments[0]) if arguments else None
                    if header is not None and is_key_header(header):
                        value = self.pieces(arguments[1]) if len(arguments) == 2 else []
                        keys = [] if field == "Del" else [(f"header {header}", value)]
                        events.append((other.start_byte, other, field, [(header.lower(), keys)]))
                        self.attached.add(other.start_byte)
                elif (
                    self._same(operand, first, found[1])
                    and field == "SetBasicAuth"
                    and len(arguments) == 2
                ):
                    basic = self.basic(arguments[0], arguments[1])
                    events.append((other.start_byte, other, "Set", [("authorization", basic)]))
            for statement in self.assignments:
                indexed = self._indexed(statement)
                if indexed is not None and self._same(indexed[0], first, found[1]):
                    setting = (
                        indexed[1].lower(),
                        [(f"header {indexed[1]}", self.pieces(indexed[2]))],
                    )
                    events.append((statement.start_byte, statement, "Set", [setting]))
                    self.attached.add(statement.start_byte)
            for _, at_node, field, settings in sorted(events, key=lambda event: event[0]):
                sure = self.block_of(at_node) == home
                if field == "Del":
                    if sure:
                        _put(slots, settings, True)
                    continue
                _put(slots, settings, sure and field == "Set")
        keys = [key for held in slots.values() for key in held]
        at = _MAKES[made_by]
        method = self.method(given[at]) if len(given) > at else "*"
        self.send(call, f"http.{made_by}", method, given[at + 1 : at + 2], keys)

    def send(
        self,
        call: Syntax,
        how: str,
        method: str,
        url: list[Syntax],
        keys: list[tuple[str, list[Piece]]],
        base: list[Piece] | None = None,
    ) -> None:
        """Hand one call's URL and keys to `http_sent`, with a base URL put in front of a path. A call given no URL is not read."""
        if not url:
            return
        pieces = self.pieces(url[0])
        absolute = pieces[0][0] in _WRITTEN and pieces[0][1].startswith(("https://", "http://"))
        written_base = (
            "".join(text for _, text in base)
            if base is not None and all(kind in _WRITTEN for kind, _ in base)
            else None
        )
        if base is not None and not absolute and written_base is None:
            pieces, written_base = [*base, *pieces], None
        send(
            self.facts,
            (self.rel, self.repository, call.start_point[0] + 1, READER_KEY),
            how,
            method,
            (pieces, None if absolute else written_base),
            keys,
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
