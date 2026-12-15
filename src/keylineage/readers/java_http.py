"""Java code: where a key an HTTP call carries goes, from the syntax tree the Java reader parsed, never by running anything.

What each call takes was written from memory of each library's API (2026-12-12), not read from
its documentation: a wrong form is a miss. The calls are those of the JDK's
`java.net.http.HttpRequest.Builder` (Java 21), OkHttp 4's `Request.Builder` and `Credentials.basic`,
and Spring Framework 6's `WebClient`, `RestClient`, `RestTemplate`, `HttpHeaders` and `HttpEntity`.

- **A request made.** `HttpRequest.newBuilder(...)` with `.uri(...)`, `.header`, `.setHeader`,
  `.headers(name, value, ...)` and its method (`.GET()`, `.POST(...)`, `.method("PATCH", ...)`),
  sent where it is `.build()`; OkHttp's `new Request.Builder()` (in a file that imports `okhttp3`)
  with `.url(...)`, `.header`, `.addHeader` and its method, the same.
- **Statements on a variable or a field.** A builder, a request or an `HttpHeaders` kept in a
  variable given once is followed through the calls statements make on it before it is used. A
  statement right in the block that declares (or gives) the variable surely runs: it replaces a
  header of the same name. One in any other block (an `if`, a loop, a `try`, a lambda) may not run:
  it only adds, and a method it sets makes the method any (`*`). A field given once is followed
  through the statements on it anywhere in its class (a constructor, another method, an inner
  class), each of which may or may not run first: they only add.
- **Spring's clients.** `WebClient` and `RestClient`, from `.builder()` with `.baseUrl(...)`,
  `.defaultHeader(...)` and `.defaultHeaders(h -> ...)`, or from `.create(url)`, kept in a variable
  or a field given once (or declared as one, with nothing known of it); a request made on one
  (`client.get()`, `.method(HttpMethod.X)`) with `.uri(...)`, `.header(...)` and
  `.headers(h -> ...)` is sent where it is `.retrieve()`d or `.exchange...`d. A header the request
  sets replaces the client's default of the same name. In a `h -> ...` lambda, the calls on `h`
  are read by the same rule (right in its block, surely; in an `if` or a loop in it, may); any other
  use of `h` (handing it on) makes its headers unknown. `RestTemplate`'s `exchange`, `postFor...`,
  `put`, `patchForObject`, `getFor...` and `delete`, with the headers of the `HttpEntity` it is
  given: an `HttpHeaders` made in the code, with `setBearerAuth`, `setBasicAuth`, `set` and `add`.
- **Headers not known.** `addAll`, `putAll`, `setAll`, `remove`, `clear` (and a map's other ways
  to change) on an `HttpHeaders`, a header whose name is computed or is no header's name, and an
  `HttpHeaders` handed in: a call that carries no key known then lists "an HTTP call passes
  headers that cannot be read statically".
- **A URI template.** Its variables (`/items/{id}`) are computed parts of the path. A variable
  right after `?name=` or `&name=` where the name is a key parameter's (`api_key`) is that query
  key: the value handed for it (the `uriVariables`, in order, or by name from one `Map.of(...)`);
  when it cannot be told which (a map not written out, nothing handed), the key is computed.
- **A key.** Only a header named as a key's (`Authorization`, `X-Api-Key`; `HttpHeaders.AUTHORIZATION`),
  a bearer token, a URI template's query key, and a basic login's password are keys; a basic
  login's user is one when it is read from the environment, or when the password is empty.
  `Credentials.basic(user, password)` is a basic login. A key is followed back to a read:
  `System.getenv("NAME")`, a field or a constructor's parameter with Spring's `@Value("${name}")`,
  through a variable or a field given once, a string constant, `+`, `String.format` and
  `.formatted` (`%s`), `.concat`, `.trim()`, `.strip()` and `Objects.requireNonNull`.
  Where each goes, and what is not followed, is said by `http_sent`.
- **What a name holds.** A variable, a field or a constant whose value is a string written out is
  one piece of that name's (`http_sent.held`): a named piece, or one that is never written out when
  the name says it holds a key. A value put together from more is its pieces: text written in it
  stays text (`String w = "https://h/v2/" + id` is `h/v2/{}`). What a format's `%s` or a `concat` is
  given is a named piece too. `http_sent` says where a named piece is the URL's own text (a base
  URL, a host, a plain path) and where it is a computed part. A Spring base URL is put in front of
  a path only when it starts with its scheme, then text. A method is named only when it is one
  (`GET`, ... `OPTIONS`), and a header only when its name is a header's (letters, digits and
  hyphens); anything else a constant holds is not shown.
- **Bounds.** A key is followed through at most MAX_HOPS names; a value, or what it is made from,
  is taken apart at most MAX_NEST deep, and only once for each way it is reached; one of more than
  MAX_PIECES pieces is computed. A name given more than MAX_STATEMENTS statements holds what is not
  known (its headers are listed as unknown), and none of them is read.

Not read yet: an interceptor or filter that adds a header, `RequestEntity`, a key in a request's
body (`BodyPublishers`, OkHttp's `RequestBody`, an `HttpEntity`'s body), and other clients (Apache
HttpClient, Feign, Retrofit).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace

from tree_sitter import Node as Syntax

from ..model import Facts, Unresolved, bounded, says_key
from .http_sent import METHODS, OTHER, WRITTEN, Piece, send
from .http_sent import held as held_by
from .python import _ENV_NAME, _QUERY_KEY, is_key_header, is_key_param

READER_KEY = "java.key-sent"
MAX_HOPS = 6  # how many names a value is followed through
MAX_NEST = 64  # how deep one value is taken apart
MAX_LINKS = 256  # how many calls of one chain are read
MAX_SCAN = 100_000  # how many nodes of one method or class are read for its names
MAX_PIECES = 64  # how many pieces one value may have: one with more is computed
MAX_STATEMENTS = (
    64  # how many statements on one name are read: with more, what it holds is not known
)
# what holds the names a method's own code gives: its body, apart from a class declared in it
CALLABLES = frozenset(
    {
        "method_declaration",
        "constructor_declaration",
        "compact_constructor_declaration",
        "static_initializer",
    }
)
BODIES = frozenset({"class_body", "enum_body", "interface_body"})
# what holds a run of statements: a statement right in one is a variable's own when it holds the declaration
BLOCKS = frozenset({"block", "constructor_body", "switch_block_statement_group", "switch_rule"})
GETENV = frozenset({"System", "java.lang.System"})
HTTP_REQUEST = frozenset({"HttpRequest", "java.net.http.HttpRequest"})
SPRING_CLIENTS = {
    name: short
    for short, package in (
        ("WebClient", "org.springframework.web.reactive.function.client"),
        ("RestClient", "org.springframework.web.client"),
    )
    for name in (short, f"{package}.{short}")
}
# a type declared, as what is made of it when nothing in the file gives it: (kind, library)
TYPED = {
    "WebClient": ("client", "WebClient"),
    "RestClient": ("client", "RestClient"),
    "WebClient.Builder": ("builder", "WebClient"),
    "RestClient.Builder": ("builder", "RestClient"),
    "RestTemplate": ("rest", "RestTemplate"),
    "HttpHeaders": ("headers", ""),
}
# the constants of Spring's (and JAX-RS's) HttpHeaders that name a key's header
HEADER_CONSTANTS = {"AUTHORIZATION": "Authorization", "PROXY_AUTHORIZATION": "Proxy-Authorization"}
VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
JDK_VERBS = frozenset({"GET", "POST", "PUT", "DELETE", "HEAD"})
OKHTTP_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head"})
SENDS = frozenset({"retrieve", "exchange", "exchangeToMono", "exchangeToFlux"})
# RestTemplate's calls -> (the argument that is the request's entity, the method, None where an argument
# says it; and the first of the URI template's variables)
REST = {
    "exchange": (2, None, 4),
    "postForObject": (1, "POST", 3),
    "postForEntity": (1, "POST", 3),
    "postForLocation": (1, "POST", 2),
    "put": (1, "PUT", 2),
    "patchForObject": (1, "PATCH", 3),
    "getForObject": (None, "GET", 2),
    "getForEntity": (None, "GET", 2),
    "delete": (None, "DELETE", 1),
}
# what changes Spring's HttpHeaders in a way not read: its headers are then not known
UNREAD_HEADER_CALLS = frozenset(
    {
        "addAll",
        "putAll",
        "setAll",
        "put",
        "putIfAbsent",
        "remove",
        "clear",
        "compute",
        "computeIfAbsent",
        "computeIfPresent",
        "merge",
        "replace",
        "replaceAll",
    }
)
_SCHEMES = ("https://", "http://")
# what leaves a string as it was, to follow a key through
SAME = frozenset({"trim", "strip", "toString", "intern"})
_TEMPLATE = re.compile(r"\{[^{}]*\}")
# a header's name: a token of letters, digits and hyphens (a constant holding anything else names no header)
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
# a conversion of `String.format`: what is between `%` and its letter (a flag, a width, a position), and the letter
_CONVERSION = re.compile(r"%([^a-zA-Z%]{0,32})([a-zA-Z%])")

# One header a request carries: its name in lower case, its label in evidence, and the pieces of its value.
Header = tuple[str, str, tuple[Piece, ...]]


def _text(node: Syntax | None) -> str:
    return (node.text or b"").decode("utf-8", "replace") if node is not None else ""


def _string(node: Syntax | None) -> str | None:
    """A string written out in full, with no escape in it. None for anything else."""
    if (
        node is None
        or node.type != "string_literal"
        or any(child.type != "string_fragment" for child in node.named_children)
    ):
        return None
    return "".join(_text(child) for child in node.named_children)


def _arguments(call: Syntax) -> list[Syntax]:
    listed = call.child_by_field_name("arguments")
    return listed.named_children if listed is not None else []


def _name(call: Syntax) -> str:
    return _text(call.child_by_field_name("name"))


def _type(node: Syntax | None) -> str:
    """A type as written, without its type arguments or its package: `HttpEntity<String>` is `HttpEntity`."""
    if node is not None and node.type == "generic_type" and node.named_children:
        node = node.named_children[0]
    written = _text(node)
    for package in ("org.springframework.http.", "org.springframework.web.client.", "okhttp3."):
        written = written.removeprefix(package)
    return written.removeprefix("org.springframework.web.reactive.function.client.")


def _chain(node: Syntax) -> tuple[Syntax, list[Syntax]]:
    """`root.a(...).b(...)` as its root and its calls, the first first. The root is the call itself when the chain is too long."""
    links: list[Syntax] = []
    while (
        node.type == "method_invocation"
        and node.child_by_field_name("object") is not None
        and len(links) < MAX_LINKS
    ):
        links.append(node)
        node = node.child_by_field_name("object")  # type: ignore[assignment]
    return node, links[::-1]


def _named(pieces: list[Piece]) -> list[Piece]:
    """Pieces found through a name, or given to a format: their text is not written where they are used."""
    return [("named", written) if kind == "text" else (kind, written) for kind, written in pieces]


def _written(pieces: list[Piece] | tuple[Piece, ...]) -> str | None:
    """The text of pieces that are all text, written or found through a name; None when a piece is computed or read."""
    if any(kind not in WRITTEN for kind, _ in pieces):
        return None
    return "".join(written for _, written in pieces)


def _starts(piece: Piece) -> bool:
    """Whether a piece starts a URL written out, from its scheme: text, or a base URL a name holds."""
    kind, written = piece
    return kind in ("text", "named") and written.startswith(_SCHEMES)


def _home(node: Syntax) -> Syntax | None:
    """The run of statements (a block) the statement holding a node is right in."""
    current = node
    while current.parent is not None and current.parent.type not in BLOCKS:
        current = current.parent
    return current.parent


@dataclass(frozen=True)
class _Thing:
    """What a value of the code is, as far as an HTTP call is concerned, and what it has been given so far."""

    kind: str  # jdk, okhttp, builder, client, request, headers, entity, rest
    library: str = ""
    url: tuple[Piece, ...] | None = None
    base: tuple[Piece, ...] | None = None
    method: str = "GET"
    headers: tuple[Header, ...] = ()
    defaults: tuple[Header, ...] = ()
    opaque: bool = False  # it carries headers that cannot be read


def _set(headers: tuple[Header, ...], given: tuple[Header, ...]) -> tuple[Header, ...]:
    """The headers with those of each name given replaced by what is given."""
    names = {name for name, _, _ in given}
    return (*(header for header in headers if header[0] not in names), *given)


def _given(
    made: _Thing, found: tuple[Header, ...] | None, adds: bool, defaults: bool = False
) -> _Thing:
    """A thing given headers: added to its own (or its defaults), or replacing those of their name. None: not known."""
    if found is None:
        return replace(made, opaque=True)
    before = made.defaults if defaults else made.headers
    after = (*before, *found) if adds else _set(before, found)
    return replace(made, defaults=after) if defaults else replace(made, headers=after)


def _may(before: _Thing, after: _Thing) -> _Thing:
    """A thing a statement may or may not have changed: all it had, and what the statement adds; nothing it replaces."""
    return replace(
        before,
        url=before.url if before.url is not None else after.url,
        base=before.base if before.base is not None else after.base,
        method=before.method if before.method == after.method else "*",
        headers=(*before.headers, *(h for h in after.headers if h not in before.headers)),
        defaults=(*before.defaults, *(h for h in after.defaults if h not in before.defaults)),
        opaque=before.opaque or after.opaque,
    )


@dataclass
class _Names:
    """The names one method, or one class's fields, declares: how often, of which type, and what each is given."""

    declared: dict[str, int] = field(default_factory=dict)
    given: dict[str, list[Syntax]] = field(default_factory=dict)
    types: dict[str, str] = field(default_factory=dict)
    annotated: dict[str, list[str]] = field(default_factory=dict)  # name -> what its @Value reads
    # name -> the calls each statement on it makes, the first first; in a class's, those on its fields
    calls: dict[str, list[list[Syntax]]] = field(default_factory=dict)

    def declare(self, name: str, kind: Syntax | None, value: Syntax | None) -> None:
        self.declared[name] = self.declared.get(name, 0) + 1
        self.types[name] = _type(kind)
        if value is not None:
            self.given.setdefault(name, []).append(value)


@dataclass
class Source:
    """One Java file, as the Java reader hands it here.

    Attributes:
        rel: The file's repository-relative POSIX path.
        repository: The repository the file belongs to.
        facts: The facts to record what is sent in.
        getenv_imported: Whether `System.getenv` is imported statically, so a bare `getenv(...)` is it.
        okhttp: Whether the file imports `okhttp3`.
        value_reads: What an annotation reads when it is Spring's `@Value`: the environment
            variables, by name; None when it is any other annotation.
    """

    rel: str
    repository: str
    facts: Facts
    getenv_imported: bool
    okhttp: bool
    value_reads: Callable[[Syntax], list[str] | None]
    _names: dict[int, _Names] = field(default_factory=dict)
    _pieced: dict[tuple[int, int, int], tuple[Piece, ...]] = field(default_factory=dict)

    # --- names ----------------------------------------------------------------------------------

    def _annotated(self, declaration: Syntax) -> list[str] | None:
        for modifiers in (c for c in declaration.named_children if c.type == "modifiers"):
            for annotation in (c for c in modifiers.named_children if c.type == "annotation"):
                found = self.value_reads(annotation)
                if found is not None:
                    return found
        return None

    def _names_of(self, owner: Syntax) -> _Names:
        """What a method (or a class's fields) declares, read once and kept."""
        known = self._names.get(owner.id)
        if known is not None:
            return known
        names = _Names()
        self._names[owner.id] = names
        if owner.type in BODIES:
            for declaration in self._fields(owner):
                reads = self._annotated(declaration)
                for declarator in (
                    c for c in declaration.named_children if c.type == "variable_declarator"
                ):
                    name = _text(declarator.child_by_field_name("name"))
                    names.declare(
                        name,
                        declaration.child_by_field_name("type"),
                        declarator.child_by_field_name("value"),
                    )
                    if reads is not None:
                        names.annotated[name] = reads
        work = list(reversed(owner.named_children))
        seen = 0
        while work and seen < MAX_SCAN:
            node = work.pop()
            seen += 1
            if node.type in BODIES:
                continue  # a class of its own
            work.extend(reversed(node.named_children))
            self._note(owner, names, node)
        return names

    def _note(self, owner: Syntax, names: _Names, node: Syntax) -> None:
        """What one node of a method, or of a class, declares, gives or calls."""
        in_class = owner.type in BODIES
        if node.type in ("local_variable_declaration", "formal_parameter", "resource") and (
            not in_class
        ):
            declarators = (
                [c for c in node.named_children if c.type == "variable_declarator"]
                if node.type == "local_variable_declaration"
                else [node]
            )
            reads = self._annotated(node) if node.type == "formal_parameter" else None
            for declarator in declarators:
                name = _text(declarator.child_by_field_name("name"))
                names.declare(
                    name, node.child_by_field_name("type"), declarator.child_by_field_name("value")
                )
                if reads is not None:
                    names.annotated[name] = reads
        elif node.type in ("lambda_expression", "catch_formal_parameter", "enhanced_for_statement"):
            if not in_class:
                for name in self._bound_by(node):
                    names.declare(name, None, None)
            body = node.named_children[-1] if node.type == "lambda_expression" else None
            if body is not None and body.type == "method_invocation":
                self._called(owner, names, body)  # `x -> headers.add(...)`
        elif node.type == "assignment_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            given = right if _text(node.child_by_field_name("operator")) == "=" else node
            target = ""
            if left is not None and left.type == "identifier":
                target = _text(left)
                local = self._callable(node)
                if in_class and local is not None and target in self._names_of(local).declared:
                    target = ""
            elif (
                in_class
                and left is not None
                and left.type == "field_access"
                and _text(left.child_by_field_name("object")) == "this"
            ):
                target = _text(left.child_by_field_name("field"))
            if target:
                names.given.setdefault(target, []).append(given)  # type: ignore[arg-type]
        elif (
            node.type == "expression_statement"
            and node.named_children
            and node.named_children[0].type == "method_invocation"
        ):
            self._called(owner, names, node.named_children[0])

    def _called(self, owner: Syntax, names: _Names, call: Syntax) -> None:
        """A statement's calls on a name: on a method's own names, or, read for a class, on one of its fields."""
        root, links = _chain(call)
        target = ""
        if owner.type not in BODIES:
            target = _text(root) if root.type == "identifier" else ""
        elif root.type == "field_access" and _text(root.child_by_field_name("object")) == "this":
            target = _text(root.child_by_field_name("field"))
        elif root.type == "identifier":
            local = self._callable(call)
            if local is None or _text(root) not in self._names_of(local).declared:
                target = _text(root)
        found = names.calls.setdefault(target, []) if target else None
        # One past the bound is kept, to say there are more than are read.
        if found is not None and len(found) <= MAX_STATEMENTS:
            found.append(links)

    @staticmethod
    def _bound_by(node: Syntax) -> list[str]:
        """The names a lambda's parameters, a catch clause or an enhanced `for` binds."""
        if node.type == "enhanced_for_statement" or node.type == "catch_formal_parameter":
            return [_text(node.child_by_field_name("name"))]
        given = node.child_by_field_name("parameters")
        if given is not None and given.type == "identifier":
            return [_text(given)]
        found = []
        for child in given.named_children if given is not None else []:
            named = child.child_by_field_name("name") if child.type != "identifier" else child
            found.append(_text(named))
        return found

    @staticmethod
    def _fields(body: Syntax) -> list[Syntax]:
        found = []
        for child in body.named_children:
            if child.type == "field_declaration":
                found.append(child)
            elif child.type == "enum_body_declarations":
                found += [c for c in child.named_children if c.type == "field_declaration"]
        return found

    @staticmethod
    def _callable(node: Syntax) -> Syntax | None:
        """The method a node is in. None when it is in a class's body outside any method (a field's value)."""
        current = node.parent
        while current is not None and current.type not in BODIES:
            if current.type in CALLABLES:
                return current
            current = current.parent
        return None

    @staticmethod
    def _body(node: Syntax | None) -> Syntax | None:
        """The body of the class a node is in."""
        current = node.parent if node is not None else None
        while current is not None and current.type not in BODIES:
            current = current.parent
        return current

    def _resolve(self, ref: Syntax, name: str, fields_only: bool = False) -> tuple[str, object]:
        """What a name stands for where it is used: ("given", the one value), ("reads", names), ("typed", a type), or ("", None)."""
        local = None if fields_only else self._callable(ref)
        owners: list[Syntax] = [local] if local is not None else []
        body = self._body(ref)
        while body is not None:
            owners.append(body)
            body = self._body(body)
        for owner in owners:
            names = self._names_of(owner)
            if name not in names.declared:
                continue
            if name in names.annotated:
                return "reads", names.annotated[name]
            given = names.given.get(name, [])
            if names.declared[name] == 1 and len(given) == 1:
                return "given", given[0]
            return "typed", names.types.get(name, "")
        return "", None

    # --- values ---------------------------------------------------------------------------------

    def _pieces(self, node: Syntax | None, hops: int = 0, depth: int = 0) -> list[Piece]:
        """A string as the code puts it together, in pieces (`http_sent`).

        Each value is taken apart once for each way it is reached (kept by its node, its hops and
        its depth), so a value built from another many times over costs no more than the nodes it
        has; one of more than MAX_PIECES pieces is computed.
        """
        if node is None or depth > MAX_NEST:
            return [OTHER]
        key = (node.id, hops, depth)
        known = self._pieced.get(key)
        if known is None:
            # An empty piece says nothing, and would let a named piece after it start the URL.
            found = [
                piece
                for piece in self._pieces_of(node, hops, depth)
                if piece[1] or piece[0] in ("read", "other")
            ]
            known = tuple(found) if len(found) <= MAX_PIECES else (OTHER,)
            self._pieced[key] = known
        return list(known)

    def _pieces_of(self, node: Syntax, hops: int, depth: int) -> list[Piece]:
        written = _string(node)
        if written is not None:
            return [("text", written)]
        if node.type in ("parenthesized_expression", "cast_expression") and node.named_children:
            # what is in the parentheses, or what is cast (after the type)
            return self._pieces(node.named_children[-1], hops, depth + 1)
        if node.type == "binary_expression" and _text(node.child_by_field_name("operator")) == "+":
            return self._pieces(node.child_by_field_name("left"), hops, depth + 1) + self._pieces(
                node.child_by_field_name("right"), hops, depth + 1
            )
        if node.type in ("identifier", "field_access"):
            return self._named(node, hops, depth)
        if node.type == "method_invocation":
            return self._call(node, hops, depth)
        if (
            node.type == "object_creation_expression"
            and _type(node.child_by_field_name("type")) in ("URI", "java.net.URI")
            and len(_arguments(node)) == 1
        ):
            return self._pieces(_arguments(node)[0], hops, depth + 1)
        return [OTHER]

    def _named(self, node: Syntax, hops: int, depth: int) -> list[Piece]:
        """What a name holds: one piece of the name's (`http_sent.held`) when it is a string written out, else its value's pieces."""
        if node.type == "field_access":
            if _text(node.child_by_field_name("object")) != "this":
                return [OTHER]
            name = _text(node.child_by_field_name("field"))
            kind, found = self._resolve(node, name, True)
        else:
            name = _text(node)
            kind, found = self._resolve(node, name)
        if kind == "reads" and found:
            return [("read", read) for read in found]  # type: ignore[attr-defined]
        if kind != "given" or hops >= MAX_HOPS:
            return [OTHER]
        pieces = self._pieces(found, hops + 1, depth + 1)  # type: ignore[arg-type]
        written = _written(pieces)
        if all(kind == "text" for kind, _ in pieces) or (written is not None and says_key(name)):
            return [held_by(name, written)]  # type: ignore[arg-type]
        return pieces

    def _call(self, node: Syntax, hops: int, depth: int) -> list[Piece]:
        name, target, given = _name(node), node.child_by_field_name("object"), _arguments(node)
        held = _text(target)
        if (
            name == "getenv"
            and len(given) == 1
            and (held in GETENV or (target is None and self.getenv_imported))
        ):
            return self._env(given[0], hops, depth)
        if (
            name in ("get", "getOrDefault")
            and given
            and target is not None
            and target.type == "method_invocation"
            and _name(target) == "getenv"
            and _text(target.child_by_field_name("object")) in GETENV
            and not _arguments(target)
        ):
            return self._env(given[0], hops, depth)
        if name in SAME and not given and target is not None:
            return self._pieces(target, hops, depth + 1)
        if name == "concat" and len(given) == 1 and target is not None:
            return self._pieces(target, hops, depth + 1) + _named(
                self._pieces(given[0], hops, depth + 1)
            )
        if held in ("Objects", "java.util.Objects") and name == "requireNonNull" and given:
            return self._pieces(given[0], hops, depth + 1)
        if (held in ("URI", "java.net.URI") and name == "create") or (
            held in ("HttpUrl", "okhttp3.HttpUrl") and name in ("parse", "get")
        ):
            return self._pieces(given[0], hops, depth + 1) if len(given) == 1 else [OTHER]
        if held in ("String", "java.lang.String") and name == "format" and given:
            if _written(self._pieces(given[0], hops, depth + 1)) is None and len(given) > 1:
                return self._format(given[1], given[2:], hops, depth)
            return self._format(given[0], given[1:], hops, depth)
        if name == "formatted" and target is not None:
            return self._format(target, given, hops, depth)
        return [OTHER]

    def _env(self, named: Syntax, hops: int, depth: int) -> list[Piece]:
        text = _written(self._pieces(named, hops, depth + 1))
        if text is not None and _ENV_NAME.fullmatch(text):
            return [("read", text)]
        return [OTHER]

    def _format(self, form: Syntax, given: list[Syntax], hops: int, depth: int) -> list[Piece]:
        """`String.format(form, ...)`: each `%s` is the next argument, as text found through it; any other conversion is computed."""
        written = self._pieces(form, hops, depth + 1)
        text = _written(written)
        # A form that is computed, or that names its arguments by position (`%1$s`, `%<s`), is not followed.
        if text is None or any(
            "$" in found[1] or "<" in found[1] for found in _CONVERSION.finditer(text)
        ):
            return [OTHER]
        kinds = {kind for kind, _ in written}
        own = "named-key" if "named-key" in kinds else ("named" if "named" in kinds else "text")
        pieces: list[Piece] = []
        at, rest = 0, list(given)
        for found in _CONVERSION.finditer(text):
            pieces.append((own, text[at : found.start()]))
            at = found.end()
            if found[2] in ("%", "n"):
                pieces.append((own, "%" if found[2] == "%" else "\n"))
                continue
            value = rest.pop(0) if rest else None
            pieces.extend(
                _named(self._pieces(value, hops, depth + 1))
                if found[2] == "s" and not found[1]
                else [OTHER]
            )
        pieces.append((own, text[at:]))
        return pieces

    def _header_name(self, node: Syntax) -> str | None:
        """A header's name: a string written out, a constant holding one, or `HttpHeaders.AUTHORIZATION`.

        None when the name is computed, or is no header's (letters, digits and hyphens); "" for one of
        `HttpHeaders`' other constants, none of which names a key's header.
        """
        if node.type == "field_access" and _text(node.child_by_field_name("object")).endswith(
            "HttpHeaders"
        ):
            return HEADER_CONSTANTS.get(_text(node.child_by_field_name("field")), "")
        written = _written(self._pieces(node))
        return written if written is not None and _HEADER_NAME.fullmatch(written) else None

    def _basic(self, user: Syntax, password: Syntax) -> list[tuple[str, tuple[Piece, ...]]]:
        """A basic login's keys: its password, and its user when the user is read or the password is empty."""
        secret = tuple(self._pieces(password))
        found = [("basic auth(password)", secret)]
        name = tuple(self._pieces(user))
        if any(kind == "read" for kind, _ in name) or not secret:
            found.append(("basic auth(user)", name))
        return found

    def _keys_in(self, label: str, value: Syntax) -> list[tuple[str, tuple[Piece, ...]]]:
        """The keys one header's value holds: the value, or the user and password of `Credentials.basic`."""
        node: Syntax | None = value
        for _ in range(MAX_HOPS):
            if node is None or node.type != "identifier":
                break
            kind, found = self._resolve(node, _text(node))
            node = found if kind == "given" else None  # type: ignore[assignment]
        if (
            node is not None
            and node.type == "method_invocation"
            and _name(node) == "basic"
            and _text(node.child_by_field_name("object")) in ("Credentials", "okhttp3.Credentials")
            and len(_arguments(node)) >= 2
        ):
            return self._basic(_arguments(node)[0], _arguments(node)[1])
        return [(label, tuple(self._pieces(value)))]

    def _headers(self, name: Syntax, values: list[Syntax]) -> tuple[Header, ...] | None:
        """The headers one call sets: none when its name is not a key's; None when its name cannot be read."""
        written = self._header_name(name)
        if written is None:
            return None
        if not is_key_header(written):
            return ()
        return tuple(
            (written.lower(), label, pieces)
            for value in values
            for label, pieces in self._keys_in(f"header {written}", value)
        )

    # --- what a value is ------------------------------------------------------------------------

    def _thing(self, node: Syntax, hops: int = 0, depth: int = 0) -> _Thing | None:
        """What a value is, with everything the calls on it give it, in order. Nested too deep, nothing."""
        if depth > MAX_NEST:
            return None
        root, links = _chain(node)
        made = None
        if root.type == "method_invocation":
            return None
        if links:
            made = self._made(links[0], root)
        if made is not None:
            links = links[1:]
        else:
            made = self._start(root, hops, depth)
        for link in links:
            if made is None:
                return None
            made = self._apply(made, link)
        return made

    def _made(self, call: Syntax, held: Syntax) -> _Thing | None:
        """A request builder or a Spring client made by a static call: `HttpRequest.newBuilder(...)`, `WebClient.builder()`."""
        name, given, written = _name(call), _arguments(call), _text(held)
        if written in HTTP_REQUEST and name == "newBuilder":
            return _Thing(
                "jdk", "HttpRequest", url=tuple(self._pieces(given[0])) if given else None
            )
        if written in SPRING_CLIENTS and name == "builder":
            return _Thing("builder", SPRING_CLIENTS[written])
        if written in SPRING_CLIENTS and name == "create":
            return _Thing(
                "client",
                SPRING_CLIENTS[written],
                base=tuple(self._pieces(given[0])) if given else None,
            )
        return None

    def _start(self, root: Syntax, hops: int, depth: int) -> _Thing | None:
        if root.type == "parenthesized_expression" and root.named_children:
            return self._thing(root.named_children[0], hops, depth + 1)
        if root.type == "object_creation_expression":
            return self._new(root, hops, depth)
        if root.type == "identifier":
            kind, found = self._resolve(root, _text(root))
        elif root.type == "field_access" and _text(root.child_by_field_name("object")) == "this":
            kind, found = self._resolve(root, _text(root.child_by_field_name("field")), True)
        else:
            return None
        made: _Thing | None = None
        if kind == "typed" and found in TYPED:
            made_kind, library = TYPED[found]
            made = _Thing(made_kind, library, opaque=made_kind == "headers")
        elif kind == "given" and hops < MAX_HOPS:
            made = self._thing(found, hops + 1, depth + 1)  # type: ignore[arg-type]
        if made is None:
            return None
        statements = self._statements_on(root, found if kind == "given" else None)
        if len(statements) > MAX_STATEMENTS:
            # More statements than are read: what it holds is not known, and none is read.
            return replace(made, opaque=True)
        for links, sure in statements:
            after = made
            for link in links:
                step = self._apply(after, link)
                if step is None or step.kind != after.kind:
                    break
                after = step
            made = after if sure else _may(made, after)
        return made

    def _statements_on(self, root: Syntax, given: object) -> list[tuple[list[Syntax], bool]]:
        """The statements that call on a name before it is used, each with whether it surely runs.

        A statement on a method's own variable surely runs when it is right in the block that declares
        (or gives) the variable; one in any other block (an `if`, a loop, a lambda, a `try`) may not,
        so it only adds. A statement on a field, anywhere in the class, may not either.
        """
        local = self._callable(root)
        name = (
            _text(root) if root.type == "identifier" else _text(root.child_by_field_name("field"))
        )
        if root.type == "identifier" and local is not None:
            names = self._names_of(local)
            if name in names.declared:
                home = (
                    _home(given) if isinstance(given, Syntax) else local.child_by_field_name("body")
                )
                return [
                    (
                        links,
                        links[-1].parent is not None
                        and links[-1].parent.type == "expression_statement"
                        and home is not None
                        and links[-1].parent.parent == home,
                    )
                    for links in names.calls.get(name, [])
                    if links[-1].end_byte <= root.start_byte
                ]
        # A field's statements: in its class, and in each class within it down to the one it is used in.
        calls: list[list[Syntax]] = []
        body = self._body(root)
        while body is not None:
            names = self._names_of(body)
            calls += names.calls.get(name, [])
            body = None if name in names.declared else self._body(body)
        return [
            (links, False)
            for links in calls
            if links[-1].start_byte < root.start_byte or self._callable(links[-1]) != local
        ]

    def _new(self, node: Syntax, hops: int, depth: int) -> _Thing | None:
        kind, given = _type(node.child_by_field_name("type")), _arguments(node)
        if kind == "Request.Builder" and self.okhttp:
            return _Thing("okhttp", "OkHttp Request")
        if kind == "HttpHeaders":
            return _Thing("headers")
        if kind == "RestTemplate":
            return _Thing("rest", "RestTemplate")
        if kind != "HttpEntity" or not given:
            return None
        # `new HttpEntity<>(headers)`, or `(body)`; `new HttpEntity<>(body, headers)`
        held = given[1] if len(given) > 1 else given[0]
        if held.type == "null_literal":
            return _Thing("entity")
        made = self._thing(held, hops + 1, depth + 1) if hops < MAX_HOPS else None
        if made is not None and made.kind == "headers":
            return _Thing("entity", headers=made.headers, opaque=made.opaque)
        return _Thing("entity", opaque=len(given) > 1)

    def _consumer(self, made: _Thing, given: list[Syntax], defaults: bool) -> _Thing:
        """`.headers(h -> ...)`: each call the lambda makes on its parameter, in order.

        A statement right in the lambda's block surely runs; one in an `if`, a loop or another block
        may not, so it only adds. Anything else done with the parameter (handing it on) is not known.
        """
        if len(given) != 1 or given[0].type != "lambda_expression":
            return replace(made, opaque=True)
        bound, body = self._bound_by(given[0]), given[0].named_children[-1]
        if len(bound) != 1:
            return replace(made, opaque=True)
        held = _Thing("headers", headers=made.defaults if defaults else made.headers)
        calls: list[tuple[Syntax, bool]] = []
        roots: set[int] = set()
        unread = False
        work, seen = [body], 0
        while work and seen < MAX_SCAN:
            node = work.pop()
            seen += 1
            call = (
                node.named_children[0]
                if node.type == "expression_statement" and node.named_children
                else node
            )
            if node is body or node.type == "expression_statement":
                root, _ = _chain(call)
                if (
                    call.type == "method_invocation"
                    and root.type == "identifier"
                    and _text(root) == bound[0]
                ):
                    calls.append((call, node is body or node.parent == body))
                    roots.add(root.id)
            if node.type == "identifier" and _text(node) == bound[0] and node.id not in roots:
                unread = True
            work.extend(reversed(node.named_children))
        for call, sure in calls:
            after = held
            for link in _chain(call)[1]:
                after = self._header_call(after, _name(link), _arguments(link))
            held = after if sure else _may(held, after)
        found = replace(made, opaque=made.opaque or held.opaque or unread or bool(work))
        if defaults:
            return replace(found, defaults=held.headers)
        return replace(found, headers=held.headers)

    def _apply(self, made: _Thing, call: Syntax) -> _Thing | None:
        """What a call on a thing gives: the same thing with more given, another thing, or None."""
        name, given = _name(call), _arguments(call)
        if made.kind in ("jdk", "okhttp"):
            return self._builder(made, name, given)
        if made.kind == "builder":
            if name == "baseUrl" and given:
                return replace(made, base=tuple(self._pieces(given[0])))
            if name == "defaultHeader" and given:
                return _given(made, self._headers(given[0], given[1:]), False, defaults=True)
            if name == "defaultHeaders":
                return self._consumer(made, given, True)
            return replace(made, kind="client") if name == "build" else made
        if made.kind == "client":
            if name in VERBS and not given:
                return replace(made, kind="request", method=name.upper())
            if name == "method" and given:
                return replace(made, kind="request", method=self._method(given[0]))
            return replace(made, kind="builder") if name == "mutate" else None
        if made.kind == "request":
            if name in SENDS:
                return None
            if name == "uri" and given:
                handed = (
                    given[1:]
                    if not (len(given) == 2 and given[1].type == "lambda_expression")
                    else []
                )
                url, keys = self._template(given[0], handed)
                return replace(made, url=tuple(url), headers=(*made.headers, *keys))
            if name == "header" and given:
                return _given(made, self._headers(given[0], given[1:]), True)
            return self._consumer(made, given, False) if name == "headers" else made
        if made.kind == "headers":
            return self._header_call(made, name, given)
        return None

    def _builder(self, made: _Thing, name: str, given: list[Syntax]) -> _Thing | None:
        """A call on the JDK's or OkHttp's request builder."""
        if name == "build":
            return None
        if name in ("uri", "url") and given:
            return replace(made, url=tuple(self._pieces(given[0])))
        if name in ("header", "addHeader", "setHeader") and len(given) == 2:
            # The JDK's `header` adds one; OkHttp's `header` replaces any of the name, as `setHeader` does.
            adds = name == "addHeader" or (name == "header" and made.kind == "jdk")
            return _given(made, self._headers(given[0], given[1:]), adds)
        if name == "headers" and made.kind == "jdk":
            for at in range(0, len(given) - 1, 2):
                made = _given(made, self._headers(given[at], [given[at + 1]]), True)
            return made
        if name == "headers":
            return replace(made, headers=(), opaque=True)
        if name in (JDK_VERBS if made.kind == "jdk" else OKHTTP_VERBS):
            return replace(made, method=name.upper())
        if name == "method" and given:
            return replace(made, method=self._method(given[0]))
        return made

    def _header_call(self, made: _Thing, name: str, given: list[Syntax]) -> _Thing:
        """A call on Spring's `HttpHeaders`."""
        auth: tuple[Header, ...] = ()
        if name == "setBearerAuth" and len(given) == 1:
            auth = (("authorization", "bearer auth", tuple(self._pieces(given[0]))),)
        elif name == "setBasicAuth" and len(given) == 1:
            auth = (("authorization", "basic auth", tuple(self._pieces(given[0]))),)
        elif name == "setBasicAuth" and len(given) >= 2:
            auth = tuple(
                ("authorization", label, pieces)
                for label, pieces in self._basic(given[0], given[1])
            )
        elif name in ("set", "add") and len(given) == 2:
            return _given(made, self._headers(given[0], given[1:]), name == "add")
        elif name in UNREAD_HEADER_CALLS:
            return replace(made, opaque=True)
        else:
            return made
        return replace(made, headers=_set(made.headers, auth))

    def _method(self, node: Syntax) -> str:
        """A method as an argument gives it: `HttpMethod.POST`, or a string. `*` when it is computed, or no method."""
        written = (
            _text(node.child_by_field_name("field"))
            if node.type == "field_access"
            else _written(self._pieces(node))
        )
        return written.upper() if written is not None and written.upper() in METHODS else "*"

    def _template(self, node: Syntax, handed: list[Syntax]) -> tuple[list[Piece], list[Header]]:
        """A URI template's pieces, each of its variables (`{id}`) a computed part; and the keys of its query.

        A variable right after `?name=` or `&name=`, where the name is a key parameter's, is that
        query key: the value handed for it (`uriVariables`, in order, or by name from one `Map.of`),
        or a key computed when none can be told.
        """
        pieces: list[Piece] = []
        keys: list[Header] = []
        so_far, at = "", 0
        for index, (kind, written) in enumerate(self._pieces(node)):
            if kind not in WRITTEN:
                pieces.append((kind, written))
                so_far += "{}"
                continue
            # The query of text written here, or of a base URL a constant holds, is read.
            if not (
                kind == "text" or (index == 0 and kind == "named" and written.startswith(_SCHEMES))
            ):
                at += len(_TEMPLATE.findall(written))
                pieces.append((kind, _TEMPLATE.sub("{}", written)))
                so_far += "{}"
                continue
            last = 0
            for found in _TEMPLATE.finditer(written):
                so_far += written[last : found.start()]
                pieces.append(("text", written[last : found.start()]))
                last = found.end()
                param = _QUERY_KEY.search(so_far)
                key = (
                    param[1]
                    if param is not None and "?" in so_far and is_key_param(param[1])
                    else ""
                )
                value = self._variable(handed, at, found[0][1:-1]) if key else None
                if key and value is None:
                    # one that cannot be told is the URL's own query key, computed (`http_sent`)
                    pieces.append(OTHER)
                else:
                    if value is not None:
                        keys.append((f"?query[{key}]", f"query[{key}]", value))
                    pieces.append(("text", "{}"))
                so_far += "{}"
                at += 1
            so_far += written[last:]
            pieces.append(("text", written[last:]))
        return pieces, keys

    def _variable(self, handed: list[Syntax], at: int, name: str) -> tuple[Piece, ...] | None:
        """The value a URI template's variable is given: by name from the one `Map.of` handed, or the `at`th. None: not told."""
        table = self._map_of(handed[0], 0) if len(handed) == 1 else None
        if table is not None:
            pairs = _arguments(table)
            for key, value in zip(pairs[::2], pairs[1::2], strict=False):
                if _string(key) == name:
                    return tuple(_named(self._pieces(value)))
            return None
        # Any other map is no value of the key's: its pieces are computed.
        return tuple(_named(self._pieces(handed[at]))) if at < len(handed) else None

    def _map_of(self, node: Syntax, hops: int) -> Syntax | None:
        """The `Map.of(...)` a value handed for a URI template's variables is, or is given through names."""
        if node.type == "identifier" and hops < MAX_HOPS:
            kind, found = self._resolve(node, _text(node))
            return self._map_of(found, hops + 1) if kind == "given" else None  # type: ignore[arg-type]
        if (
            node.type == "method_invocation"
            and _text(node.child_by_field_name("object")) in ("Map", "java.util.Map")
            and _name(node) == "of"
        ):
            return node
        return None

    # --- what is sent ---------------------------------------------------------------------------

    def _send(
        self, at: Syntax, how: str, made: _Thing, url: tuple[Piece, ...] | None, base: str | None
    ) -> None:
        """Send what a request carries (`http_sent.send`); headers that cannot be read, with no key read, are a gap."""
        keys = [(label, list(pieces)) for _, label, pieces in made.headers]
        line = at.start_point[0] + 1
        send(
            self.facts,
            (self.rel, self.repository, line, READER_KEY),
            how,
            made.method,
            (url, base),
            keys,
        )
        if made.opaque and not keys:
            self.facts.unresolved.add(
                Unresolved(
                    self.rel,
                    line,
                    READER_KEY,
                    "an HTTP call passes headers that cannot be read statically",
                    bounded(f"{how}(headers)"),
                )
            )

    def _spring(self, at: Syntax, made: _Thing) -> None:
        """A request on a Spring client: its own headers, then the client's defaults it does not replace."""
        names = {name for name, _, _ in made.headers}
        sent = replace(
            made, headers=(*(h for h in made.defaults if h[0] not in names), *made.headers)
        )
        url, base = made.url, made.base
        how = f"{made.library} {made.method.lower() if made.method != '*' else 'method'}"
        # A base is put in front of a path as written only when it is all text, or a base URL a name
        # holds then text (as `http_sent.url_of` takes a URL; a name that says it holds a key is never
        # written out); anything else is joined to the path, piece by piece.
        own = bool(base) and _starts(base[0]) and all(kind == "text" for kind, _ in base[1:])  # type: ignore[index]
        if base is None or (url and _starts(url[0])):
            self._send(at, how, sent, url, None)
        elif url is None:
            self._send(at, how, sent, base, None)
        elif own:
            self._send(at, how, sent, url, "".join(written for _, written in base))
        else:
            self._send(at, how, sent, (*base, *url), None)

    def _rest(self, at: Syntax, name: str, given: list[Syntax]) -> None:
        """A call of RestTemplate's: the URL, the method, the headers of the entity given, and the query keys of its template."""
        entity_at, method, handed = REST[name]
        if not given or (name == "exchange" and len(given) < 4):
            return
        made = _Thing("rest", method=method or self._method(given[1]))
        entity = given[entity_at] if entity_at is not None and entity_at < len(given) else None
        if entity is not None and entity.type != "null_literal":
            found = self._thing(entity)
            if found is not None and found.kind == "entity":
                made = replace(made, headers=found.headers, opaque=found.opaque)
            elif name == "exchange":
                made = replace(made, opaque=True)
        url, keys = self._template(given[0], given[handed:])
        made = replace(made, headers=(*made.headers, *keys))
        self._send(at, f"RestTemplate {name}", made, tuple(url), None)


def keys_sent(source: Source, nodes: list[Syntax]) -> None:
    """Record where each key an HTTP call of one Java file carries goes.

    Args:
        source: The file.
        nodes: The file's syntax nodes, as the Java reader walked them.
    """
    calls = sorted(
        (n for n in nodes if n.type == "method_invocation" and not n.has_error),
        key=lambda n: (n.start_byte, n.end_byte),
    )
    for call in calls:
        name, held = _name(call), call.child_by_field_name("object")
        if held is None or (name != "build" and name not in SENDS and name not in REST):
            continue
        made = source._thing(held)
        if made is None:
            continue
        if name == "build" and made.kind in ("jdk", "okhttp"):
            source._send(call, made.library, made, made.url, None)
        elif name in SENDS and made.kind == "request":
            source._spring(call, made)
        elif name in REST and made.kind == "rest":
            source._rest(call, name, _arguments(call))
