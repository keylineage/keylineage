"""Java code: where a key an HTTP call carries goes, from the syntax tree the Java reader parsed, never by running anything.

What each call takes was read in each library's own documentation on 2026-12-12: the JDK's
`java.net.http.HttpRequest.Builder` (Java 21), OkHttp 4.12's `Request.Builder` and
`Credentials.basic`, and Spring Framework 6.2's `WebClient`, `RestClient`, `RestTemplate`,
`HttpHeaders` and `HttpEntity`.

- **A request made.** `HttpRequest.newBuilder(...)` with `.uri(...)`, `.header`, `.setHeader`,
  `.headers(name, value, ...)` and its method (`.GET()`, `.POST(...)`, `.method("PATCH", ...)`),
  sent where it is `.build()`; OkHttp's `new Request.Builder()` (in a file that imports `okhttp3`)
  with `.url(...)`, `.header`, `.addHeader` and its method, the same. A builder kept in a variable
  given once is followed through the calls later statements make on it.
- **Spring's clients.** `WebClient` and `RestClient`, from `.builder()` with `.baseUrl(...)`,
  `.defaultHeader(...)` and `.defaultHeaders(h -> ...)`, or from `.create(url)`, kept in a variable
  or a field given once (or declared as one, with nothing known of it); a request made on one
  (`client.get()`, `.method(HttpMethod.X)`) with `.uri(...)`, `.header(...)` and
  `.headers(h -> ...)` is sent where it is `.retrieve()`d or `.exchange...`d. A header the request
  sets replaces the client's default of the same name. `RestTemplate`'s `exchange`, `postFor...`,
  `put`, `patchForObject`, `getFor...` and `delete`, with the headers of the `HttpEntity` it is
  given: an `HttpHeaders` made in the code, with `setBearerAuth`, `setBasicAuth`, `set` and `add`.
  A URI template's variables (`/items/{id}`) are computed parts of the path.
- **A key.** Only a header named as a key's (`Authorization`, `X-Api-Key`; `HttpHeaders.AUTHORIZATION`),
  a bearer token, and a basic login's password (its user, when that is read from the environment)
  are keys. `Credentials.basic(user, password)` is a basic login. A key is followed back to a read:
  `System.getenv("NAME")`, a field or a constructor's parameter with Spring's `@Value("${name}")`,
  through a variable or a field given once, a string constant, `+`, `String.format` and
  `.formatted` (`%s`), `.concat`, `.trim()`, `.strip()` and `Objects.requireNonNull`.
  Where each goes, and what is not followed, is said by `http_sent`.
- **What a name holds is not shown.** Text found through a variable, a field or a constant, and
  what a format's `%s` or a `concat` is given, is a named piece (`http_sent`): it starts a URL only
  where it is the URL's first piece (a base URL kept in a constant), and anywhere else is a computed
  part of the path. A Spring base URL is put in front of a path only when it is such a start, then
  text. A method is named only when it is one (`GET`, ... `OPTIONS`), and a header only when its
  name is a header's (letters, digits and hyphens); anything else a constant holds is not shown.
- **Bounds.** A key is followed through at most MAX_HOPS names; a value, or what it is made from,
  is taken apart at most MAX_NEST deep, and only once for each way it is reached; one of more than
  MAX_PIECES pieces is computed.

Not read: an interceptor or filter that adds a header, an `HttpHeaders` given from elsewhere (its
headers are listed as unknown), and `RequestEntity`.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace

from tree_sitter import Node as Syntax

from ..model import Facts, Unresolved, bounded
from .http_sent import METHODS, OTHER, Piece, send
from .python import _ENV_NAME, is_key_header

READER_KEY = "java.key-sent"
MAX_HOPS = 6  # how many names a value is followed through
MAX_NEST = 64  # how deep one value is taken apart
MAX_LINKS = 256  # how many calls of one chain are read
MAX_SCAN = 100_000  # how many nodes of one method or class are read for its names
MAX_PIECES = 64  # how many pieces one value may have: one with more is computed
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
# RestTemplate's calls -> (the argument that is the request's entity, the method; None where an argument says it)
REST = {
    "exchange": (2, None),
    "postForObject": (1, "POST"),
    "postForEntity": (1, "POST"),
    "postForLocation": (1, "POST"),
    "put": (1, "PUT"),
    "patchForObject": (1, "PATCH"),
    "getForObject": (None, "GET"),
    "getForEntity": (None, "GET"),
    "delete": (None, "DELETE"),
}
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
    if any(kind not in ("text", "named") for kind, _ in pieces):
        return None
    return "".join(written for _, written in pieces)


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


@dataclass
class _Names:
    """The names one method, or one class's fields, declares: how often, of which type, and what each is given."""

    declared: dict[str, int] = field(default_factory=dict)
    given: dict[str, list[Syntax]] = field(default_factory=dict)
    types: dict[str, str] = field(default_factory=dict)
    annotated: dict[str, list[str]] = field(default_factory=dict)  # name -> what its @Value reads
    calls: dict[str, list[list[Syntax]]] = field(default_factory=dict)  # name -> statements on it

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
            and not in_class
            and node.named_children
            and node.named_children[0].type == "method_invocation"
        ):
            root, links = _chain(node.named_children[0])
            if root.type == "identifier":
                names.calls.setdefault(_text(root), []).append(links)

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
        if node.type == "field_access":
            if _text(node.child_by_field_name("object")) != "this":
                return [OTHER]
            kind, found = self._resolve(node, _text(node.child_by_field_name("field")), True)
        else:
            kind, found = self._resolve(node, _text(node))
        if kind == "reads" and found:
            return [("read", name) for name in found]  # type: ignore[attr-defined]
        if kind == "given" and hops < MAX_HOPS:
            return _named(self._pieces(found, hops + 1, depth + 1))  # type: ignore[arg-type]
        return [OTHER]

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
        own = "text" if all(kind == "text" for kind, _ in written) else "named"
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
        """A header's name: a string written out, a constant holding one, or `HttpHeaders.AUTHORIZATION`."""
        if node.type == "field_access" and _text(node.child_by_field_name("object")).endswith(
            "HttpHeaders"
        ):
            return HEADER_CONSTANTS.get(_text(node.child_by_field_name("field")))
        written = _written(self._pieces(node))
        return written if written is not None and _HEADER_NAME.fullmatch(written) else None

    def _basic(
        self, user: Syntax | None, password: Syntax | None
    ) -> list[tuple[str, tuple[Piece, ...]]]:
        """A basic login's keys: its password, and its user when the user is read from the environment."""
        found = [("basic auth(password)", tuple(self._pieces(password)))]
        name = tuple(self._pieces(user))
        if any(kind == "read" for kind, _ in name):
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

    def _headers(self, name: Syntax, values: list[Syntax]) -> tuple[Header, ...]:
        """The headers one call sets: none when its name is not a key's."""
        written = self._header_name(name)
        if written is None or not is_key_header(written):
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
        local = self._callable(root)
        if made is None or root.type != "identifier" or local is None:
            return made
        for links in self._names_of(local).calls.get(_text(root), []):
            if links[-1].end_byte > root.start_byte:
                continue
            for link in links:
                after = self._apply(made, link)
                if after is None or after.kind != made.kind:
                    break
                made = after
        return made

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
        """`.headers(h -> ...)`: each call the lambda makes on its parameter, in order. Anything else is not known."""
        if len(given) != 1 or given[0].type != "lambda_expression":
            return replace(made, opaque=True)
        bound, body = self._bound_by(given[0]), given[0].named_children[-1]
        held = _Thing("headers", headers=made.defaults if defaults else made.headers)
        statements = (
            [c.named_children[0] for c in body.named_children if c.type == "expression_statement"]
            if body.type == "block"
            else [body]
        )
        for statement in statements:
            root, links = _chain(statement)
            if bound == [_text(root)] and root.type == "identifier":
                for link in links:
                    held = self._header_call(held, _name(link), _arguments(link))
        if defaults:
            return replace(made, defaults=held.headers)
        return replace(made, headers=held.headers)

    def _apply(self, made: _Thing, call: Syntax) -> _Thing | None:
        """What a call on a thing gives: the same thing with more given, another thing, or None."""
        name, given = _name(call), _arguments(call)
        if made.kind in ("jdk", "okhttp"):
            return self._builder(made, name, given)
        if made.kind == "builder":
            if name == "baseUrl" and given:
                return replace(made, base=tuple(self._pieces(given[0])))
            if name == "defaultHeader" and given:
                return replace(
                    made, defaults=_set(made.defaults, self._headers(given[0], given[1:]))
                )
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
                return replace(made, url=tuple(self._template(given[0])))
            if name == "header" and given:
                return replace(made, headers=(*made.headers, *self._headers(given[0], given[1:])))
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
            found = self._headers(given[0], given[1:])
            # The JDK's `header` adds one; OkHttp's `header` replaces any of the name, as `setHeader` does.
            adds = name == "addHeader" or (name == "header" and made.kind == "jdk")
            return replace(
                made, headers=(*made.headers, *found) if adds else _set(made.headers, found)
            )
        if name == "headers" and made.kind == "jdk":
            pairs = [
                self._headers(given[at], [given[at + 1]]) for at in range(0, len(given) - 1, 2)
            ]
            return replace(made, headers=(*made.headers, *(h for pair in pairs for h in pair)))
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
            found = self._headers(given[0], given[1:])
            return replace(
                made,
                headers=(*made.headers, *found) if name == "add" else _set(made.headers, found),
            )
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

    def _template(self, node: Syntax) -> list[Piece]:
        """A URI template's pieces, each of its variables (`{id}`) a computed part."""
        return [
            (kind, _TEMPLATE.sub("{}", written)) if kind in ("text", "named") else (kind, written)
            for kind, written in self._pieces(node)
        ]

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
        # A base is put in front of a path as written only when it is all text, or a name's text then text
        # (as `http_sent.url_of` takes a URL); anything else is joined to the path, piece by piece.
        first = base[0][0] if base else ""
        own = first in ("text", "named") and all(kind == "text" for kind, _ in base[1:])  # type: ignore[index]
        if base is None or (
            url and url[0][0] in ("text", "named") and url[0][1].startswith(("http://", "https://"))
        ):
            self._send(at, how, sent, url, None)
        elif url is None:
            self._send(at, how, sent, base, None)
        elif own:
            self._send(at, how, sent, url, "".join(written for _, written in base))
        else:
            self._send(at, how, sent, (*base, *url), None)

    def _rest(self, at: Syntax, name: str, given: list[Syntax]) -> None:
        """A call of RestTemplate's: the URL, the method, and the headers of the entity given."""
        entity_at, method = REST[name]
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
        self._send(at, f"RestTemplate {name}", made, tuple(self._template(given[0])), None)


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
