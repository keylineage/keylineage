"""JavaScript and TypeScript code: where a secret is read, where the key then goes, and which route does it.

The same things the Python reader reads, from a syntax tree (tree-sitter) and never by running
anything:

- **Reads.** `process.env.NAME`, `process.env["NAME"]`, `const { NAME } = process.env`,
  `import.meta.env.NAME`, `Bun.env.NAME`, `Deno.env.get("NAME")`; the AWS SDK's
  `GetSecretValueCommand` / `getSecretValue` and `GetParameterCommand` / `getParameter` with
  `WithDecryption: true`; Azure's `new SecretClient(url, ...).getSecret(name)`; node-vault's
  `read(path)`. A name that is not written out is listed as unresolved.
- **Where a key goes.** A known client being made (`new OpenAI({ apiKey })`, `new Stripe(key)`,
  ...): the key goes to each call later made on that client. An HTTP call (`fetch`, axios, got,
  ky, and what `axios.create` and the like return; superagent; Node's own `http` and `https`)
  with a written URL and a key in its headers, its query or its login: the key goes to that one
  endpoint, on its host, and is called by the route the call is made in. A URL whose host is not
  written out sends the key to `operation:http:METHOD`, and is listed as unresolved. The key is
  followed back to a read through `||`, `??`, `.trim()`, `String()`, type assertions, names bound
  once, a property of an object literal bound once, and a field of `this` given once in its
  class. Anything further is unresolved, not guessed.
- **Headers, however they are put together.** An object literal, and the objects it spreads in
  (each literal looked through once for each number of hops left; one nested deeper than
  MAX_HOPS, or a property it holds written again after it, makes the headers ones that cannot be
  read); what a function of the same file returns when it takes nothing and returns once
  (`headers: authHeaders()`, `() => ({ ... })`), unless what it returned is written to through
  the name it is given; a `new Headers(...)` with each key header that `.set` or `.append` put
  on it anywhere in the file, before the call or after it (one given a header whose name is not
  written out, changed by any method other than those two and the ones that only ask it (such
  as `.delete`), or handed to anything as an argument, cannot be read: nothing it was given is
  taken to be on it, and it is listed as unresolved); and `fetch(new Request(url, init))`.
  superagent's `.set(...)`, `.auth(user, password)`, `.auth(token, { type: "bearer" })` and
  `.query({...})`, on the request or through a name it is given; Node's `request` and `get`, as
  `(url, options)` and `(options)`, whose `protocol`, `hostname` (or `host`) and `path` name the
  URL (a host written with a `/`, `?`, `#`, `@` or a space in it is no host, and the URL is not
  written out; so is `new URL(path, base)` whose path starts computed, as it may be a whole URL),
  and whose `auth: "user:password"` is a key as a whole. `URLSearchParams`, `URL` and `Headers`
  are known as the globals, as what Node's `url` exports, as what the fetch packages export, and
  otherwise by their name alone (as from a package not named here).
- **A literal passed as a key.** Recorded as a value in the code, by place only.
- **A schema over the environment.** `z.object({...}).parse(process.env)`, envalid's
  `cleanEnv(process.env, {...})` and t3-env's `createEnv({...})` read each name the schema writes
  out, and `env.NAME` on what they return is followed like any other read. NestJS's
  `ConfigService.get("NAME")` reads that name, where the name is in upper case and what it is
  called on is typed as, or taken from the application as, `ConfigService`.
- **A client's own default.** A known client made with no key reads one from the environment
  by a name its library fixes (`new OpenAI()` reads `OPENAI_API_KEY`).
- **Our own routes.** Express, Fastify, Hono and Koa routers made in the file
  (`app.get("/path", ...handlers)`, `router.route("/path").get(...)`, `app.use("/prefix", router)`
  for a router of the same file); NestJS controllers (`@Controller`, `@Get`, `@UseGuards`); and a
  Next.js `app/**/route.ts`, whose path is the directory it is in. A route reads what its handler
  reads, and what each function it is said to pass through reads.

No text of an argument is ever quoted: evidence names the call and the parameter.

The tables of clients, of their defaults and of the schema libraries are from each library's own
README or source as read on 2026-11-27 (the versions are in the README). The
HTTP libraries' call forms were read the same day; `node-fetch`, `cross-fetch` and `undici` are
taken to be called like `fetch`, and the route makers are from memory of each framework.
superagent's call forms and Node's `http.request` options are from memory of superagent's
README and Node's documentation (2026-12-12), not read from them; a wrong one is a miss. Not
read: a superagent `agent()`, a body superagent `.send`s, and a query given as a string. Every
entry names its import path, so a wrong one is a miss, never a wrong provider.

The parser is C code that recurses on some inputs, deep enough to overflow an ordinary stack
(a few hundred kilobytes of `{a:` repeated is enough). So each file is parsed, read and released
on a thread of its own whose stack is sized from the file: STACK_BYTES_PER_INPUT_BYTE for every
byte, against a measured worst of about 38 over 51 repeated shapes in the three grammars. That
bound is measured, not proven. A file the parser does not accept in full (a syntax
error, or syntax newer than its grammar) is read where the parser recovered, with a note, and a
construct with an error in it is skipped. A file that looks built or minified is
not parsed.
"""

from __future__ import annotations

import posixpath
import re
import threading
import traceback
import urllib.parse
from collections.abc import Callable

import tree_sitter_javascript
import tree_sitter_typescript
from tree_sitter import Language, Parser
from tree_sitter import Node as Syntax

from .. import entra, sinks
from ..model import (
    PINECONE_HOST,
    PINECONE_INDEX,
    ClientMade,
    ClientUse,
    Edge,
    Evidence,
    Facts,
    Node,
    Note,
    SessionCallForm,
    SessionKey,
    SessionMade,
    SessionUse,
    Unresolved,
    attrs,
    aws_parameter,
    aws_secret,
    azure_scope,
    azure_secret,
    bounded,
    entra_app,
    file_node,
    pinecone_index,
    vault_path,
)
from .python import (
    _AWS_ID,
    _ENV_NAME,
    _HOST,
    _METHOD,
    _PATH,
    _URL_PATH,
    MAX_DOTTED,
    MAX_HOPS,
    VERBS,
    _place,
    endpoint,
    env,
    host,
    is_key_header,
    is_key_param,
    operation,
    provider,
    route,
)
from .written import KV_NAME, KV_VAULT_URL

READER_ENV = "javascript.env-read"
READER_STORE = "javascript.store-read"
READER_KEY = "javascript.key-sent"
# The calls on a Pinecone client that open an index ("Target an index", docs.pinecone.io, 2026-12-01).
PINECONE_OPENS = frozenset({"index", "Index"})
READER_ROUTE = "javascript.route"
READER_DEFAULT = "javascript.default-read"

_JS = Language(tree_sitter_javascript.language())
_TS = Language(tree_sitter_typescript.language_typescript())
_TSX = Language(tree_sitter_typescript.language_tsx())
GRAMMARS = {
    ".js": _JS,
    ".mjs": _JS,
    ".cjs": _JS,
    ".jsx": _JS,
    ".ts": _TS,
    ".mts": _TS,
    ".cts": _TS,
    ".tsx": _TSX,
}
DECLARATIONS = (".d.ts", ".d.mts", ".d.cts")
MINIFIED = (".min.js", ".min.mjs", ".min.cjs")

PARTLY_PARSED = "the parser did not accept all of it (a syntax error, or syntax newer than its grammar); read where it recovered, and a construct with an error in it is skipped"
STACK_BYTES_PER_INPUT_BYTE = 256
MIN_STACK_BYTES = 16 * 1024 * 1024
MAX_LINE = 16_384  # a longer line is a bundle or a minified file, not something a person wrote
MAX_STRING = 4_096
MAX_WRAP = 8
MAX_SCOPES = 64
MAX_OPERANDS = 16
MAX_MOUNTS = 4

FUNCTIONS = frozenset(
    {
        "function_declaration",
        "function_expression",
        "arrow_function",
        "method_definition",
        "generator_function_declaration",
        "generator_function",
    }
)
CLASSES = frozenset({"class_declaration", "class", "abstract_class_declaration"})
WRAPPERS = frozenset(
    {
        "parenthesized_expression",
        "non_null_expression",
        "as_expression",
        "satisfies_expression",
        "type_assertion",
        "await_expression",
    }
)
NAMES = ("identifier", "shorthand_property_identifier")
FIELD_NAMES = ("property_identifier", "private_property_identifier")  # `this.name` and `this.#name`
MADE = ("call_expression", "new_expression")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_QUERY_KEY = re.compile(r"[?&]([A-Za-z0-9_.-]{1,64})=$")
_NEXT_FILE = re.compile(r"route\.(?:js|jsx|ts|tsx)")
_NEXT_DYNAMIC = re.compile(r"\[{1,2}(\.\.\.)?([A-Za-z0-9_]{1,64})\]{1,2}")
_NEXT_SEGMENT = re.compile(r"[A-Za-z0-9._~-]{1,128}")

# what holds the environment, by how it is reached -> how it is shown
ENV_OBJECTS = {
    "process.env": "process.env",
    "process:env": "process.env",
    "node:process:env": "process.env",
    "globalThis.process.env": "process.env",
    "import.meta.env": "import.meta.env",
    "Bun.env": "Bun.env",
    "globalThis.Bun.env": "Bun.env",
}

# what is made or called -> (provider, the options that carry a key, the position of a key passed by position)
CLIENTS: dict[str, tuple[str, tuple[str, ...], int | None]] = sinks.clients_for("javascript")
ALL_SINKS: dict[str, sinks.Sink] = sinks.for_language("javascript")

# What a client reads from the environment when it is made with no key: each name, with the options that keep it from
# being read. The first name is the one the library documents; the others are read as well, or instead.
ANY_OPTION = "*"  # a client that reads the environment only when it is given no options at all
DEFAULTS: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = sinks.defaults_for("javascript")
_ENTRA_TOKEN_CALLS = frozenset({"getToken", "acquireTokenByClientCredential", "acquireTokenSilent"})
_ENTRA_TOKEN_PROVIDERS = frozenset({"@azure/identity:getBearerTokenProvider"})
_AZURE_CREDENTIAL_ENDPOINTS: dict[str, tuple[str, int | None, int | None, str]] = {
    "@azure/keyvault-secrets:SecretClient": ("vaultUrl", 0, 1, "Azure Key Vault"),
    "@azure/keyvault-keys:KeyClient": ("vaultUrl", 0, 1, "Azure Key Vault"),
    "@azure/keyvault-certificates:CertificateClient": ("vaultUrl", 0, 1, "Azure Key Vault"),
    "@azure/storage-blob:BlobServiceClient": ("accountUrl", 0, 1, "Azure Storage"),
    "@azure/service-bus:ServiceBusClient": ("fullyQualifiedNamespace", 0, 1, "Azure Service Bus"),
    "openai:AzureOpenAI": ("endpoint", None, None, "Azure OpenAI"),
}
_ENTRA_GUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)

# A schema parsed over the environment reads each name it writes out.
ZOD = frozenset({"zod", "zod/v3", "zod/v4", "zod/mini", "zod/v4-mini", "zod/v4/mini"})
ZOD_OBJECT = (("z", "object"), ("object",))
# how a schema is run -> whether what comes back holds the parsed environment under `.data`
ZOD_PARSERS = {"parse": False, "parseAsync": False, "safeParse": True, "safeParseAsync": True}
# what may follow `z.object({...})` and leaves both the names read and what comes back as they were
ZOD_SAME = frozenset(
    {
        "strict",
        "strip",
        "passthrough",
        "loose",
        "readonly",
        "required",
        "partial",
        "refine",
        "superRefine",
        "describe",
        "meta",
    }
)
# what leaves the names read as they were and makes of them something else
ZOD_RESHAPED = frozenset({"transform", "pipe"})
# envalid: what is called -> whether what comes back holds each name as the schema names it
ENVALID = {"envalid:cleanEnv": True, "envalid:customCleanEnv": False}
# t3-env: what is called -> the options that hold what it reads from, the one that comes first first
# and the option whose names are put over those of `process.env` when none of the first is given
T3_ENV = {
    "@t3-oss/env-core:createEnv": (("runtimeEnvStrict", "runtimeEnv"), ""),
    "@t3-oss/env-nextjs:createEnv": (("runtimeEnv",), "experimental__runtimeEnv"),
}
T3_SHAPES = ("server", "shared", "client")
NOT_ALL = "a schema over the environment whose names are not all written out here"
NEST_CONFIG = "@nestjs/config:ConfigService"
NEST_GETTERS = ("get", "getOrThrow")
_UPPER_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,255}")

# what is called like `fetch(url, { method, headers })`
FETCH = frozenset(
    {"fetch", "node-fetch", "cross-fetch", "cross-fetch:fetch", "undici:fetch", "undici:request"}
)
# library -> (the verbs that take a body before their options, the options that name a base URL,
#             the option that holds the query, what makes an instance, whether one object can be the whole call,
#             the options that hold the body)
HTTP_LIBS: dict[
    str, tuple[tuple[str, ...], tuple[str, ...], str, tuple[str, ...], bool, tuple[str, ...]]
] = {
    "axios": (("post", "put", "patch"), ("baseURL",), "params", ("create",), True, ("data",)),
    "got": ((), ("prefixUrl",), "searchParams", ("extend",), False, ("form", "json", "body")),
    "ky": (
        (),
        ("prefix", "prefixUrl", "baseUrl"),
        "searchParams",
        ("create", "extend"),
        False,
        ("json", "body"),
    ),
}
FETCH_BODIES = ("body",)
# what makes a `Headers` object, by where it is from: a global, or the class a fetch library exports
HEADERS_MAKERS = frozenset(
    {"Headers", "node-fetch:Headers", "undici:Headers", "cross-fetch:Headers"}
)
# what makes a `Request` object that `fetch(request)` sends
REQUEST_MAKERS = frozenset(
    {"Request", "node-fetch:Request", "undici:Request", "cross-fetch:Request"}
)
# what makes a `URLSearchParams` and a `URL`: the globals, and what Node's `url` exports
SEARCH_PARAMS_MAKERS = frozenset(
    {"URLSearchParams", "url:URLSearchParams", "node:url:URLSearchParams"}
)
URL_MAKERS = frozenset({"URL", "url:URL", "node:url:URL"})
HEADERS_SETTERS = ("set", "append")
# what a `Headers` is asked that changes nothing on it; any other method (`delete`, ...) may
HEADERS_READERS = frozenset({"get", "has", "forEach", "entries", "keys", "values", "getSetCookie"})
# what a host written out never holds: a path, a query, a fragment, a login, or white space
_NOT_A_HOST = re.compile(r"[/?#@\s]")
SUPERAGENT = "superagent"
# superagent's verbs, as its README writes them: `del` is its DELETE
SUPERAGENT_VERBS = {**{verb: verb.upper() for verb in VERBS}, "del": "DELETE"}
# Node's own HTTP clients -> the scheme of a URL made from their options
NODE_HTTP = {"http": "http", "https": "https", "node:http": "http", "node:https": "https"}
NODE_HTTP_CALLS = (("request",), ("get",))
MAX_CHAIN = 256  # how many calls on one request a chain is followed through
MAX_BODY_NODES = 10_000  # how much of a helper's body is looked through for its one `return`
# where axios keeps the headers an instance sends with every call
DEFAULT_HEADERS = (["defaults", "headers", "common"], ["defaults", "headers"])

# what makes something routes are put on -> the option that puts a path in front of each
ROUTE_MAKERS: dict[str, str] = {
    "express": "",
    "express:Router": "",
    "express-promise-router": "",
    "fastify": "prefix",
    "fastify:fastify": "prefix",
    "hono:Hono": "",
    "@koa/router": "prefix",
    "koa-router": "prefix",
}
ROUTE_VERBS = (*VERBS, "all")
# what changes the object it is given first
REWRITERS = frozenset(
    {"Object.assign", "Object.defineProperty", "Object.defineProperties", "Object.setPrototypeOf"}
)
NEST = "@nestjs/common:"
NEST_VERBS = {
    "Get": "GET",
    "Post": "POST",
    "Put": "PUT",
    "Patch": "PATCH",
    "Delete": "DELETE",
    "Head": "HEAD",
    "Options": "OPTIONS",
    "All": "*",
}
NEXT_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
AWS_COMMANDS = {
    "@aws-sdk/client-secrets-manager:GetSecretValueCommand": "getSecretValue",
    "@aws-sdk/client-ssm:GetParameterCommand": "getParameter",
}

Binding = tuple[
    Syntax, tuple[str, ...]
]  # an expression, and the properties a destructuring took from it
Found = tuple[
    str, Node | None, str
]  # the reader, the node read (None when its name is computed), how it is written
Ref = tuple[str | None, tuple[str, ...]]  # a module (None for a global), and the names after it


# what holds no code that runs: types, and text
OPAQUE = frozenset(
    {
        "comment", "string", "regex", "number", "type_annotation", "type_arguments", "type_parameters", "interface_declaration",
        "type_alias_declaration", "import_statement", "ambient_declaration",
        # a type written where a value is cast to it: `x as typeof process.env.NAME` reads nothing
        "type_query", "lookup_type", "literal_type", "template_literal_type", "object_type", "union_type", "intersection_type", "generic_type",
        "array_type", "tuple_type", "function_type", "conditional_type", "index_type_query", "predefined_type", "type_predicate",
    }
)  # fmt: skip
PARAMETERS = ("required_parameter", "optional_parameter")


class _Scope:
    """A module, a class or a function. Blocks are not told apart: a name bound in two blocks is bound twice."""

    __slots__ = ("bound", "kind", "member_types", "members", "owner", "parent", "types")

    def __init__(self, parent: _Scope | None, kind: str, owner: int = 0) -> None:
        self.parent, self.kind, self.owner = parent, kind, owner
        # name -> the one thing it was given, or None when it is bound more than once or otherwise
        self.bound: dict[str, Binding | None] = {}
        # of a class: each field of `this`, with the scope its value was written in
        self.members: dict[str, tuple[_Scope, Binding] | None] = {}
        self.types: dict[
            str, str
        ] = {}  # a parameter bound nowhere else: the type it is declared as
        self.member_types: dict[
            str, str
        ] = {}  # of a class: the type each field of `this` is declared as

    def bind(self, name: str, value: Binding | None) -> None:
        if name in self.bound:
            self.types.pop(name, None)  # another thing of the same name: not the parameter any more
        self.bound[name] = None if name in self.bound else value

    def member(self, name: str, where: _Scope, value: Binding | None) -> None:
        self.members[name] = None if name in self.members or value is None else (where, value)

    def find(self, name: str) -> tuple[_Scope, Binding | None] | None:
        """The scope that binds `name`, looking outwards, and what it was given there. None when nothing binds it."""
        scope: _Scope | None = self
        for _ in range(MAX_SCOPES):
            if scope is None:
                return None
            if name in scope.bound:
                return scope, scope.bound[name]
            scope = scope.parent
        return self, None  # nested too deeply to say: bound, to something unknown


def _class_of(scope: _Scope | None) -> _Scope | None:
    """The class `this` belongs to here: through arrow functions, up to a method of a class; nowhere else.

    Not in a static method or a static block, where `this` is the class itself, which has none of
    the fields an instance is given. Not in a function, or in a method of an object written inside
    a class, where `this` is something else.
    """
    for _ in range(MAX_SCOPES):
        if scope is None or scope.kind == "class":
            return scope
        if scope.kind not in ("arrow", "method"):
            return None
        scope = scope.parent
    return None


class _Session:
    """What `axios.create(...)` and the like return: where it points, and the keys it sends with every call."""

    def __init__(self, library: str, maker: str, base: str | None) -> None:
        self.library, self.maker = library, maker
        self.base = base  # a written base URL, None when there is none, "" when it is computed
        self.keys: list[tuple[str, Syntax, _Scope]] = []
        self.opaque_headers = False
        self.opaque_auth = False


class _Schema:
    """The environment as a schema parsed it: each name it holds, as a read or as the expression that name was given."""

    def __init__(self, wrapped: bool, followed: bool) -> None:
        self.wrapped = wrapped  # whether the names are under `.data` of what came back
        self.followed = followed  # whether what came back holds each name as the schema names it
        self.names: dict[str, Found | tuple[Syntax, _Scope]] = {}


class _File:
    def __init__(self, rel: str, repository: str, facts: Facts) -> None:
        self.rel, self.repository, self.facts = rel, repository, facts
        self.source = file_node(rel)
        self.imports: dict[str, Ref] = {}
        self.calls: list[tuple[Syntax, _Scope]] = []
        self.members: list[tuple[Syntax, _Scope]] = []
        self.assigns: list[tuple[Syntax, _Scope]] = []
        self.rebound: list[tuple[str, _Scope]] = []
        self.destructured: list[tuple[Syntax, Syntax, _Scope]] = []
        self.param_defaults: list[tuple[Syntax, Syntax, _Scope, _Scope]] = []
        self.in_checks: list[tuple[Syntax, _Scope]] = []
        self.spreads: list[tuple[Syntax, _Scope]] = []
        self.names: list[tuple[Syntax, _Scope]] = []
        self.classes: list[tuple[Syntax, _Scope, _Scope]] = []
        self.exports: list[tuple[Syntax, _Scope]] = []
        self.decorated: dict[
            int, list[Syntax]
        ] = {}  # by declaration: the decorators its `export` carries
        self.targets: set[int] = set()  # what is assigned to, which is not a read
        self.pairs: dict[int, dict[str, Syntax]] = {}
        self.touched: list[tuple[Syntax, _Scope]] = []  # what is written through, other than by `=`
        self.class_methods: set[int] = set()  # the methods written in a class body
        # by object literal: the properties written again after it, or None when any of them may have been;
        # by call: that what it returns is written to through the name it is given
        self.rewritten: dict[int, set[str] | None] = {}
        # by (object literal, hops left): what it holds, whether it may hold what cannot be read, and
        # which names a spread written after them may replace
        self.held: dict[
            tuple[int, int], tuple[dict[str, tuple[Syntax, _Scope]], bool, set[str]]
        ] = {}
        # by function: what its one `return` gives, None when it is not one this reader follows
        self.returns: dict[int, Syntax | None] = {}
        self.sessions: dict[int, _Session] = {}  # by the call that made the session
        self.uses: dict[
            int, list[tuple[str, Syntax, _Scope]]
        ] = {}  # calls made on a known client, by the call that made it
        self.entra_scopes: dict[
            int, list[tuple[str, str, Syntax, _Scope]]
        ] = {}  # synthetic Entra scope targets `(scope, resource, call, scope)` for a credential call
        self.token_providers: dict[
            int, tuple[Syntax, str]
        ] = {}  # getBearerTokenProvider call id -> (underlying Entra credential Syntax node, dotted name)
        self.routes: dict[
            int, list[tuple[Node, str]]
        ] = {}  # by function: the routes it serves, and how
        self.schemas: dict[int, _Schema] = {}  # by the call that parsed the environment
        self.module = _Scope(None, "module")  # the scope of the top of the file
        self.namespaces: set[str] = set()  # the names that are a whole module: `import * as name`
        self.exporting: list[Syntax] = []  # each `export` at the top of the file
        # by the call or `new` a name at the top of the file is given: the names it is exported under
        self.made: dict[int, set[str]] = {}
        self.scopes: dict[int, _Scope] = {}  # by function: the scope of its body
        # by `new Headers(...)`: each key header a `.set` or `.append` puts on it, anywhere in the file
        self.header_sets: dict[int, list[tuple[str, Syntax, _Scope]]] = {}
        # by `new Headers(...)`: those given a header whose name is computed, or handed to something else
        self.opaque_header_objects: set[int] = set()
        # by call: the method calls made on what it returns, once something asks
        self.calls_on: dict[int, list[tuple[Syntax, _Scope]]] | None = None

    def evidence(self, at: Syntax, reader: str, text: str) -> Evidence:
        return Evidence(self.rel, at.start_point[0] + 1, reader, bounded(text))

    def unresolved(self, at: Syntax, reader: str, reason: str, text: str) -> None:
        self.facts.unresolved.add(
            Unresolved(self.rel, at.start_point[0] + 1, reader, reason, bounded(text))
        )


def _str(node: Syntax) -> str:
    return (node.text or b"").decode("utf-8", "replace")


def _named(node: Syntax) -> list[Syntax]:
    """The named children that are code: comments can stand anywhere, and are not."""
    return [child for child in node.named_children if not child.is_extra]


def _field(node: Syntax, name: str) -> Syntax | None:
    return node.child_by_field_name(name)


def _part(node: Syntax, name: str) -> Syntax:
    """A field that every node of its kind has: what a member is of, what a call calls, the sides of an assignment.

    The grammars give these even where the code is broken, as a node marked missing (4,000 mutated
    files in each of the three grammars showed none absent). Should one ever be absent, the node
    itself stands in, and it is never what its own part is expected to be, so nothing is read from it.
    """
    return node.child_by_field_name(name) or node


def _unwrap(node: Syntax) -> Syntax:
    """An expression without what changes nothing about its value: brackets, `await`, `!` and type assertions."""
    for _ in range(MAX_WRAP):
        inner = _named(node) if node.type in WRAPPERS else []
        if not inner:
            break
        node = inner[-1] if node.type == "type_assertion" else inner[0]
    return node


def _text(node: Syntax | None) -> str | None:
    """A string written out in full. None for anything else, for one with an escape in it, and for a very long one."""
    node = _unwrap(node) if node is not None else None
    if (
        node is None
        or node.type not in ("string", "template_string")
        or node.end_byte - node.start_byte > MAX_STRING
    ):
        return None
    parts = node.named_children
    if any(part.type != "string_fragment" for part in parts):
        return None
    return "".join(_str(part) for part in parts)


def _arguments(call: Syntax) -> list[Syntax]:
    arguments = _field(call, "arguments")
    return _named(arguments) if arguments is not None and arguments.type == "arguments" else []


def _at(arguments: list[Syntax], position: int) -> Syntax | None:
    """The argument at a position; none when a spread before it makes positions unknown."""
    if len(arguments) <= position or any(
        a.type == "spread_element" for a in arguments[: position + 1]
    ):
        return None
    return arguments[position]


def _pairs(f: _File, written: Syntax) -> dict[str, Syntax]:
    """The properties an object literal writes out by name, with what each is given. The last of a name wins, as it does when run."""
    found = f.pairs.get(written.id)
    if found is None:
        found = f.pairs[written.id] = {}
        for child in _named(written):
            name = _key_name(child)
            value = (
                child if child.type == "shorthand_property_identifier" else _field(child, "value")
            )
            if name is not None and value is not None:
                found[name] = value
        # A property given something else later is no longer what the literal wrote.
        gone = f.rewritten.get(written.id, set())
        for name in list(found) if gone is None else gone:
            found.pop(name, None)
    return found


def _key_name(child: Syntax) -> str | None:
    """The name a property of an object literal is written under: `name`, `"name"`, or `name: ...`. None for a spread, or a name computed."""
    if child.type == "shorthand_property_identifier":
        return _str(child)
    key = _field(child, "key") if child.type == "pair" else None
    if key is None:
        return None
    return _str(key) if key.type == "property_identifier" else _text(key)


def _entries(
    f: _File, written: tuple[Syntax, _Scope], hops: int = MAX_HOPS
) -> tuple[dict[str, tuple[Syntax, _Scope]], bool, set[str]]:
    """What an object literal holds by name, with the scope each value was written in, whether it may hold more than that, and which names a spread written after them may replace.

    It holds its own properties and those of each object it spreads in, the later winning as they
    do when run, less each property written again after it. It may hold what this reader cannot
    read when it spreads in something that is not an object literal, or one nested deeper than
    MAX_HOPS, or when a property it holds is written again (any of them, after
    `Object.assign(...)`). A name written before such a spread in is one that spread may replace,
    so the value read for it is not what the code certainly gives. Each literal is looked through
    once for each number of hops left, so spreads of spreads cost no more than the literals as
    written.
    """
    known = f.held.get((written[0].id, hops))
    if known is not None:
        return known
    pairs = _pairs(f, written[0])
    again = f.rewritten.get(written[0].id, set())
    found: dict[str, tuple[Syntax, _Scope]] = {}
    replaced: set[str] = set()
    hidden, names = again is None, set()
    for child in _named(written[0]):
        if child.type == "spread_element":
            spread = _named(child)
            inner = _object(f, spread[0], written[1]) if spread and hops > 0 else None
            held, unread, inner_replaced = (
                _entries(f, inner, hops - 1) if inner is not None else ({}, True, set())
            )
            if unread or inner_replaced:
                # This spread holds a name it may put over one already read from here.
                replaced |= set(found) | inner_replaced
            found.update(held)
            hidden = hidden or unread
            continue
        name = _key_name(child)
        names.add(name)
        if name is not None and name in pairs:
            found.pop(name, None)  # a name written again goes where it is written last
            found[name] = pairs[name], written[1]
            replaced.discard(name)  # written here, after anything spread in before it
    for name in again if again is not None else ():
        hidden = hidden or name in names or name in found
        found.pop(name, None)
        replaced.discard(name)
    result = ({} if again is None else found), hidden, replaced
    f.held[(written[0].id, hops)] = result
    return result


def _unreadable(f: _File, written: tuple[Syntax, _Scope]) -> bool:
    """Whether an object literal may hold, under some name, what this reader cannot read (`_entries`)."""
    return _entries(f, written)[1]


def _returned(f: _File, call: Syntax, scope: _Scope) -> tuple[Syntax, _Scope] | None:
    """What a call of a function of this file returns, with the scope of the function's body.

    Only a call that passes nothing, of a function, bound once, that takes nothing and has one
    `return` (or is an arrow function whose body is what it returns). A generator returns no
    value of its body.
    """
    given = _field(call, "arguments")
    called = _called(call)
    function = (
        _function(called, scope)
        if called.type == "identifier"
        and given is not None
        and given.type == "arguments"
        and not _named(given)
        else None
    )
    inner = f.scopes.get(function.id) if function is not None else None
    if function is None or inner is None:
        return None
    if function.id not in f.returns:
        f.returns[function.id] = _one_return(function)
    value = f.returns[function.id]
    return (value, inner) if value is not None else None


def _one_return(function: Syntax) -> Syntax | None:
    """What a function that takes nothing gives back by its one `return`, or as an arrow function's body. None for anything else."""
    parameters = _field(function, "parameters") or _field(function, "parameter")
    body = _field(function, "body")
    if (
        body is None
        or "generator" in function.type
        or (parameters is not None and (parameters.type in NAMES or _named(parameters)))
    ):
        return None
    if body.type != "statement_block":
        return body
    returns: list[Syntax] = []
    work, seen = list(_named(body)), 0
    while work and seen < MAX_BODY_NODES:
        node = work.pop()
        seen += 1
        if node.type == "return_statement":
            returns.append(node)
        elif node.type not in FUNCTIONS and node.type not in CLASSES:
            work.extend(_named(node))
    value = _named(returns[0]) if len(returns) == 1 and not work else []
    return value[0] if value else None


def _once(node: Syntax, scope: _Scope) -> tuple[Syntax, _Scope] | None:
    """What a name was given, when it was given one thing, whole, once."""
    found = scope.find(_str(node))
    if found is None or found[1] is None or found[1][1]:
        return None
    return _unwrap(found[1][0]), found[0]


def _object(
    f: _File, node: Syntax | None, scope: _Scope, hops: int = MAX_HOPS
) -> tuple[Syntax, _Scope] | None:
    """An object literal: written in place, what a name bound once was given, or what a helper of the file that takes nothing returns."""
    if node is None:
        return None
    node = _unwrap(node)
    field = _member_of_this(node, scope)
    if node.type in NAMES:
        given = _once(node, scope)
        if given is None:
            return None
        node, scope = given
    elif field is not None and not field[1][1]:
        node, scope = _unwrap(field[1][0]), field[0]
    if node.type == "call_expression":
        # What a helper returns, once it is written to through the name it is given, is not what the helper wrote.
        returned = _returned(f, node, scope) if hops > 0 and node.id not in f.rewritten else None
        return None if returned is None else _object(f, returned[0], returned[1], hops - 1)
    return (node, scope) if node.type == "object" and not node.has_error else None


def _literal(node: Syntax, scope: _Scope) -> Syntax | None:
    """The object literal, or the call, an expression stands for, through any number of names bound once and fields of `this`: what a write through it changes."""
    seen: set[int] = set()
    while True:
        node = _unwrap(node)
        if node.id in seen:
            return None  # names bound to each other, and to nothing else
        seen.add(node.id)
        field = _member_of_this(node, scope)
        if node.type in NAMES:
            given = _once(node, scope)
            if given is None:
                return None
            node, scope = given
        elif field is not None and not field[1][1]:
            node, scope = field[1][0], field[0]
        else:
            return node if node.type in ("object", "call_expression") else None


def _rewrite(f: _File, target: Syntax, scope: _Scope) -> None:
    """A write through `holder.name` or `holder[...]`: that property of the literal the holder stands for, or any of them; or to what a call returned."""
    literal = (
        _literal(_part(target, "object"), scope)
        if target.type in ("member_expression", "subscript_expression")
        else None
    )
    if literal is None:
        return
    name = _part(target, "property")
    text = (
        _str(name)
        if target.type == "member_expression" and name.type == "property_identifier"
        else _text(_field(target, "index"))
    )
    known = f.rewritten.setdefault(literal.id, set())
    if text is None or known is None:
        f.rewritten[literal.id] = None
    else:
        known.add(text)


def _member_of_this(node: Syntax, scope: _Scope) -> tuple[_Scope, Binding] | None:
    """`this.name`, as what that field was given once and the scope it was given it in."""
    if (
        node.type != "member_expression"
        or _part(node, "object").type != "this"
        or _part(node, "property").type != "property_identifier"
    ):
        return None
    owner = _class_of(scope)
    return owner.members.get(_str(_part(node, "property"))) if owner is not None else None


def _made(node: Syntax | None, scope: _Scope) -> tuple[Syntax, _Scope] | None:
    """The call or `new` that made the object an expression names: itself, what its name was given once, or a field of `this`."""
    if node is None:
        return None
    node = _unwrap(node)
    if node.type in NAMES:
        given = _once(node, scope)
        if given is None:
            return None
        node, scope = given
    elif node.type == "member_expression":
        field = _member_of_this(node, scope)
        if field is None or field[1][1]:
            return None
        node, scope = _unwrap(field[1][0]), field[0]
    return (node, scope) if node.type in MADE else None


def _made_as(f: _File, made: Syntax, scope: _Scope, makers: frozenset[str]) -> bool:
    """Whether a `new X(...)` makes one of `makers`: by where `X` is from, or by its name alone (as from a package not named here)."""
    called = _called(made)
    return made.type == "new_expression" and (
        _str(called) in makers or _dotted(_ref(f, called, scope)) in makers
    )


def _dict(f: _File, node: Syntax | None, scope: _Scope) -> tuple[Syntax, _Scope] | None:
    """An object literal, also when it is handed to `new Headers(...)` or `new URLSearchParams(...)`."""
    found = _object(f, node, scope)
    if found is not None:
        return found
    made = _headers_of(f, node, scope)
    if made is not None and made[0].id in f.opaque_header_objects:
        return None  # what it was given may have been taken off it again
    if made is None:
        made = _made(node, scope)
        if made is None or not _made_as(f, made[0], made[1], SEARCH_PARAMS_MAKERS):
            return None
    return _object(f, _at(_arguments(made[0]), 0), made[1])


def _headers_of(f: _File, node: Syntax | None, scope: _Scope) -> tuple[Syntax, _Scope] | None:
    """The `new Headers(...)` an expression stands for: itself, or through names bound once and fields of `this`."""
    for _ in range(MAX_HOPS):
        if node is None:
            return None
        node = _unwrap(node)
        field = _member_of_this(node, scope)
        if node.type in NAMES:
            given = _once(node, scope)
            node, scope = given if given is not None else (None, scope)
        elif field is not None and not field[1][1]:
            node, scope = field[1][0], field[0]
        else:
            made = _made_as(f, node, scope, HEADERS_MAKERS)
            return (node, scope) if made else None
    return None


def _ref(f: _File, node: Syntax, scope: _Scope, hops: int = MAX_HOPS) -> Ref | None:
    """What a dotted expression names: an import, a `require`, or a global, and the names after it."""
    found = _resolve(f, node, scope, hops)
    if found is not None and found[0] is not None and found[1][:1] == ("default",):
        return found[0], found[1][1:]  # `require("module").default` is the module's default export
    return found


def _resolve(f: _File, node: Syntax, scope: _Scope, hops: int) -> Ref | None:
    names: list[str] = []
    node = _unwrap(node)
    while node.type == "member_expression" and _member_of_this(node, scope) is None:
        name = _part(node, "property")
        if len(names) >= MAX_DOTTED or name.type != "property_identifier":
            return None
        names.append(_str(name))
        node = _unwrap(_part(node, "object"))
    names.reverse()
    given: tuple[_Scope, Binding] | None = None
    if node.type in NAMES:
        name_text = _str(node)
        found = scope.find(name_text)
        if found is None:
            module, path = f.imports.get(name_text, (None, (name_text,)))
            return module, (*path, *names)
        given = None if found[1] is None else (found[0], found[1])
    elif node.type == "member_expression":
        given = _member_of_this(node, scope)
    elif node.type == "call_expression":
        called, arguments = _part(node, "function"), _arguments(node)
        module_name = _text(arguments[0]) if len(arguments) == 1 else None
        loads = called.type == "import" or (
            called.type == "identifier"
            and _str(called) == "require"
            and scope.find("require") is None
        )
        return (module_name, tuple(names)) if loads and module_name else None
    elif node.type == "meta_property" and _str(node) == "import.meta":
        return None, ("import.meta", *names)
    if given is None or hops == 0:
        return None
    inner = _ref(f, given[1][0], given[0], hops - 1)
    return None if inner is None else (inner[0], (*inner[1], *given[1][1], *names))


def _dotted(ref: Ref | None) -> str:
    """A reference as the tables write it: `module`, `module:Name.name`, or `global.name`."""
    if ref is None:
        return ""
    module, path = ref
    if module is None:
        return ".".join(path)
    return f"{module}:{'.'.join(path)}" if path else module


def _called(node: Syntax) -> Syntax:
    return _part(node, "function" if node.type == "call_expression" else "constructor")


def _method(node: Syntax) -> tuple[Syntax | None, str]:
    """What a call is made on, and the name of the method called. No method when it is not `x.name(...)`."""
    called = _called(node)
    if (
        called.type != "member_expression"
        or _part(called, "property").type != "property_identifier"
    ):
        return None, ""
    return _part(called, "object"), _str(_part(called, "property"))


def _env_named(f: _File, where: str, name: str | None) -> Found:
    if name is None or not _ENV_NAME.fullmatch(name):
        return READER_ENV, None, f"{where}[...]"
    return READER_ENV, env(f.repository, name), f"{where}.{name}"


def _source(f: _File, node: Syntax, scope: _Scope) -> Found | None:
    """What a secret-carrying expression reads, when it is a read this reader knows."""
    kind = node.type
    if kind in ("member_expression", "subscript_expression"):
        where = ENV_OBJECTS.get(_dotted(_ref(f, _part(node, "object"), scope)))
        if not where:
            return None
        if kind == "subscript_expression":
            return _env_named(f, where, _text(_field(node, "index")))
        prop = _part(node, "property")
        return _env_named(f, where, _str(prop) if prop.type == "property_identifier" else None)
    if kind not in MADE:
        return None
    arguments = _arguments(node)
    first = _at(arguments, 0)
    if kind == "new_expression":
        form = AWS_COMMANDS.get(_dotted(_ref(f, _called(node), scope)))
        return _aws(f, form, f"{form[0].upper()}{form[1:]}Command", first, scope) if form else None
    target, method = _method(node)
    if method == "get" and _dotted(_ref(f, _called(node), scope)) == "Deno.env.get":
        name = _text(first)
        if name is None or not _ENV_NAME.fullmatch(name):
            return READER_ENV, None, "Deno.env.get(...)"
        return READER_ENV, env(f.repository, name), f"Deno.env.get({name})"
    if method in NEST_GETTERS and target is not None and _is_config(f, target, scope):
        name = _text(first)
        if name is None:
            return READER_ENV, None, f"ConfigService.{method}(...)"
        # The service looks in the application's own configuration first, and that is where a name in any other form is from.
        return (
            (READER_ENV, env(f.repository, name), f"ConfigService.{method}({name})")
            if _UPPER_NAME.fullmatch(name)
            else None
        )
    if method in ("getSecretValue", "getParameter"):
        return _aws(f, method, method, first, scope)
    made = _made(target, scope) if method in ("getSecret", "read") else None
    if made is None:
        return None
    maker = _dotted(_ref(f, _called(made[0]), made[1]))
    if method == "getSecret" and maker == "@azure/keyvault-secrets:SecretClient":
        url, name = _text(_at(_arguments(made[0]), 0)), _text(first)
        vault = KV_VAULT_URL.fullmatch(url) if url is not None else None
        if vault is None or name is None or not KV_NAME.fullmatch(name):
            return READER_STORE, None, "SecretClient(...).getSecret(...)"
        return (
            READER_STORE,
            azure_secret(vault["vault"], name),
            f"SecretClient({vault['vault']}).getSecret({name})",
        )
    if method == "read" and maker == "node-vault":
        path = _text(first)
        if path is None or not _PATH.fullmatch(path):
            return READER_STORE, None, "node-vault().read(...)"
        return READER_STORE, vault_path(path), f"node-vault().read({path})"
    return None


def _aws(f: _File, form: str, shown: str, first: Syntax | None, scope: _Scope) -> Found | None:
    """An AWS read by what it is given: a `SecretId`, or a `Name` with `WithDecryption: true`."""
    written = _object(f, first, scope)
    given = _pairs(f, written[0]) if written is not None else {}
    if form == "getSecretValue":
        if "SecretId" not in given:
            return None
        secret_id = _text(given["SecretId"])
        if secret_id is None or not _AWS_ID.fullmatch(secret_id):
            return READER_STORE, None, f"{shown}(SecretId=...)"
        return READER_STORE, aws_secret(secret_id), f"{shown}(SecretId={secret_id})"
    decrypted = given.get("WithDecryption")
    if decrypted is None or _unwrap(decrypted).type != "true":
        return None
    name = _text(given.get("Name"))
    if name is None or not _PATH.fullmatch(name):
        return READER_STORE, None, f"{shown}(Name=..., WithDecryption=true)"
    return READER_STORE, aws_parameter(name), f"{shown}(Name={name})"


def _follow(f: _File, node: Syntax, scope: _Scope) -> Found | None:
    """A key traced to its read, in at most MAX_HOPS steps. None when it leads to no read this reader knows."""
    for _ in range(MAX_HOPS):
        node = _unwrap(node)
        found = _source(f, node, scope)
        if found is not None:
            return found
        kind = node.type
        step: tuple[Syntax, _Scope] | None = None
        if kind == "binary_expression":
            if _part(node, "operator").type in ("||", "??"):
                step = _part(node, "left"), scope
        elif kind == "call_expression":
            target, method = _method(node)
            called, arguments = _called(node), _arguments(node)
            if target is not None and method in ("trim", "toString") and not arguments:
                step = target, scope
            elif called.type == "identifier" and _str(called) == "String" and len(arguments) == 1:
                step = arguments[0], scope
        elif kind in NAMES:
            bound = scope.find(_str(node))
            if bound is not None and bound[1] is not None:
                value, taken = bound[1]
                if taken:
                    # `const { NAME } = process.env`: the name is that one property of what was taken apart.
                    base = _ref(f, value, bound[0])
                    if base is not None and len(taken) > 1:
                        base = (base[0], (*base[1], *taken[:-1]))
                    where = ENV_OBJECTS.get(_dotted(base))
                    if where:
                        return _env_named(f, where, taken[-1])
                    held = _held(f, value, bound[0], taken[0]) if len(taken) == 1 else None
                else:
                    held = value, bound[0]
                if isinstance(held, tuple) and len(held) == 3:
                    return held
                step = held
        elif kind == "member_expression":
            field = _member_of_this(node, scope)
            written = _object(f, _part(node, "object"), scope) if field is None else None
            if field is not None and not field[1][1]:
                step = field[1][0], field[0]
            elif written is not None:
                prop_value = _pairs(f, written[0]).get(_str(_part(node, "property")))
                step = None if prop_value is None else (prop_value, written[1])
            elif _part(node, "property").type == "property_identifier":
                held = _held(f, _part(node, "object"), scope, _str(_part(node, "property")))
                if isinstance(held, tuple) and len(held) == 3:
                    return held
                step = held
        if step is None:
            return None
        node, scope = step
    return None


def _held(
    f: _File, holder: Syntax, scope: _Scope, name: str
) -> Found | tuple[Syntax, _Scope] | None:
    """Resolve one environment variable parsed through a schema holder.

    Returns the read or expression for `name`, or `None` if `holder` is not a tracked
    schema output or does not define `name`.
    """
    wrapped = False
    for _ in range(MAX_HOPS):
        holder = _unwrap(holder)
        if holder.type in NAMES:
            given = _once(holder, scope)
            if given is None:
                return None
            holder, scope = given
        elif (
            holder.type == "member_expression"
            and not wrapped
            and _str(_part(holder, "property")) == "data"
        ):
            holder, wrapped = (
                _part(holder, "object"),
                True,
            )  # of a safe parse: what was parsed is under `.data`
        else:
            break
    schema = f.schemas.get(holder.id)
    return (
        schema.names.get(name)
        if schema is not None and schema.followed and schema.wrapped == wrapped
        else None
    )


def _written_out(f: _File, written: tuple[Syntax, _Scope] | None) -> bool:
    """Whether an object literal says everything it holds: each property under a plain name, nothing spread in, nothing written to it again."""
    return (
        written is not None
        and written[0].id not in f.rewritten
        and len(_pairs(f, written[0])) == len(_named(written[0]))
    )


def _zod_object(
    f: _File, node: Syntax, scope: _Scope
) -> tuple[tuple[Syntax, _Scope] | None, bool] | None:
    """Unwrap a `z.object(...)` schema chain through single-assignment aliases and modifiers.

    Returns `(object_arg, names_preserved)` or `None` if `node` is not a Zod object schema.
    """
    followed = True
    for _ in range(MAX_OPERANDS):
        node = _unwrap(node)
        given = _once(node, scope) if node.type in NAMES else None
        if given is not None:
            node, scope = given
            continue
        if node.type != "call_expression":
            return None
        ref = _ref(f, _called(node), scope)
        if ref is not None and ref[0] in ZOD and ref[1] in ZOD_OBJECT:
            return _object(f, _at(_arguments(node), 0), scope), followed
        target, method = _method(node)
        if target is None or method not in ZOD_SAME | ZOD_RESHAPED:
            return None
        node, followed = target, followed and method in ZOD_SAME
    return None


def _schema_read(
    f: _File, schema: _Schema, at: Syntax, scope: _Scope, shown: str, name: str
) -> None:
    """One name a schema reads from the environment, said where the schema writes it."""
    plain = _ENV_NAME.fullmatch(name) is not None
    found: Found = (
        READER_ENV,
        env(f.repository, name) if plain else None,
        f"{shown}.{name}" if plain else f"{shown}[...]",
    )
    _read(f, at, scope, found)
    if plain:
        schema.names[name] = found


def _schema(f: _File, node: Syntax, scope: _Scope) -> None:
    """A schema run over the environment: each name it writes out is read, and what it gives back holds them.

    zod's `parse` and its kin on a `z.object({...})`; envalid's `cleanEnv(environment, {...})`; t3-env's
    `createEnv({ server, shared, client, runtimeEnv })`, which reads `process.env` unless it is given something else.
    """
    if node.type != "call_expression":
        return
    arguments = _arguments(node)
    target, method = _method(node)
    dotted = _dotted(_ref(f, _called(node), scope))
    where = ENV_OBJECTS.get(_dotted(_ref(f, arguments[0], scope))) if arguments else None
    if method in ZOD_PARSERS and target is not None and where:
        shown = f"{method}({where})"
        found = _zod_object(f, target, scope)
        if found is None or not _written_out(f, found[0]):
            f.unresolved(node, READER_ENV, NOT_ALL, shown)
        schema = f.schemas[node.id] = _Schema(ZOD_PARSERS[method], found is not None and found[1])
        for name, value in (
            _pairs(f, found[0][0]).items() if found is not None and found[0] is not None else ()
        ):
            _schema_read(f, schema, value, scope, shown, name)
    elif dotted in ENVALID and where:
        shown = f"{dotted.rsplit(':', 1)[-1]}({where})"
        written = _object(f, _at(arguments, 1), scope)
        if not _written_out(f, written):
            f.unresolved(node, READER_ENV, NOT_ALL, shown)
        schema = f.schemas[node.id] = _Schema(False, ENVALID[dotted])
        for name, value in _pairs(f, written[0]).items() if written is not None else ():
            _schema_read(f, schema, value, scope, shown, name)
    elif dotted in T3_ENV:
        sources, over = T3_ENV[dotted]
        options = _object(f, _at(arguments, 0), scope)
        given = _pairs(f, options[0]) if options is not None else {}
        inner = options[1] if options is not None else scope
        stated = next((given[name] for name in sources if name in given), None)
        # What the names are read from: the environment itself, or an object that gives each name an expression of its own.
        where = (
            "process.env" if stated is None else ENV_OBJECTS.get(_dotted(_ref(f, stated, inner)))
        )
        put_over = (
            stated
            if stated is not None and not where
            else given.get(over)
            if stated is None
            else None
        )
        if (
            put_over is not None
            and stated is None
            and ENV_OBJECTS.get(_dotted(_ref(f, put_over, inner)))
        ):
            put_over = None  # `experimental__runtimeEnv: process.env` puts the environment over itself: each name is read from it
        literal = _object(f, put_over, inner)
        shapes = [_object(f, given[shape], inner) for shape in T3_SHAPES if shape in given]
        if (
            not _written_out(f, options)
            or not all(_written_out(f, shape) for shape in shapes)
            or (put_over is not None and not _written_out(f, literal))
        ):
            f.unresolved(node, READER_ENV, NOT_ALL, "createEnv(...)")
        if put_over is not None and literal is None:
            return
        expressions = _pairs(f, literal[0]) if literal is not None else {}
        schema = f.schemas[node.id] = _Schema(False, True)
        for shape in shapes:
            for name, value in _pairs(f, shape[0]).items() if shape is not None else ():
                if name in expressions:
                    schema.names[name] = expressions[name], literal[1]  # type: ignore[index]
                elif where:
                    _schema_read(f, schema, value, scope, f"createEnv({where})", name)


def _type_name(node: Syntax) -> str:
    """The name of the type a parameter or a field is declared as: `T` or `T<...>`. Empty for any other type, and for none."""
    annotation = _field(node, "type")
    inner = _named(annotation) if annotation is not None else []
    declared = inner[0] if inner else None
    if declared is not None and declared.type == "generic_type":
        declared = _field(declared, "name")
    return _str(declared) if declared is not None and declared.type == "type_identifier" else ""


def _is_config(f: _File, node: Syntax, scope: _Scope) -> bool:
    """Return whether `node` refers to a NestJS `ConfigService` instance.

    Matches typed parameters, `this` fields, or single-assignment `*.get(ConfigService)` locals.
    """
    node = _unwrap(node)
    declared = ""
    if node.type in NAMES:
        found = scope.find(_str(node))
        if found is not None and found[1] is not None and not found[1][1]:
            taken = _unwrap(found[1][0])
            arguments = (
                _arguments(taken)
                if taken.type == "call_expression" and _method(taken)[1] == "get"
                else []
            )
            return len(arguments) == 1 and _dotted(_ref(f, arguments[0], found[0])) == NEST_CONFIG
        declared = found[0].types.get(_str(node), "") if found is not None else ""
    elif (
        node.type == "member_expression"
        and _part(node, "object").type == "this"
        and _part(node, "property").type in FIELD_NAMES
    ):
        owner = _class_of(scope)
        declared = (
            owner.member_types.get(_str(_part(node, "property")), "") if owner is not None else ""
        )
    return _dotted(f.imports.get(declared)) == NEST_CONFIG


def _parts(value: Syntax) -> list[Syntax]:
    """The computed parts of a header's value: of a template, of a chain of `+`, or the value itself."""
    node = _unwrap(value)
    if node.type == "template_string":
        return [
            inner[0]
            for part in node.named_children
            if part.type == "template_substitution"
            for inner in [_named(part)]
            if inner
        ]
    after: list[Syntax] = []
    for _ in range(MAX_OPERANDS):
        operator = _field(node, "operator") if node.type == "binary_expression" else None
        left, right = _field(node, "left"), _field(node, "right")
        if operator is None or operator.type != "+" or left is None or right is None:
            break
        after.append(right)
        node = _unwrap(left)
    return [node, *reversed(after)]


def _trace(
    f: _File, key: Syntax, scope: _Scope, in_header: bool = False
) -> tuple[Node, str] | str | None:
    """A key argument as "literal", "empty", the read it leads to with how that is written, or None."""
    key = _unwrap(key)
    whole = key.named_children if key.type == "template_string" else []
    held = [
        inner for part in whole if part.type == "template_substitution" for inner in _named(part)
    ]
    if len(whole) == 1 and len(held) == 1:
        # A template that is one expression and no text (`${process.env.KEY}`) is that expression, as `String(...)` is.
        key = _unwrap(held[0])
    if key.type == "string" or (
        key.type == "template_string"
        and not any(p.type == "template_substitution" for p in key.named_children)
    ):
        return "literal" if key.end_byte - key.start_byte > 2 else "empty"
    for part in _parts(key) if in_header else [key]:
        found = _follow(f, part, scope)
        if found is not None:
            return None if found[1] is None else (found[1], found[2])
    return None


def _header_reads(f: _File, key: Syntax, scope: _Scope) -> list[tuple[Node, str]]:
    """Every read a header value is built from, in order (`a + ":" + b`, a template with two substitutions)."""
    reads: list[tuple[Node, str]] = []
    for part in _parts(_unwrap(key)):
        found = _follow(f, part, scope)
        if (
            found is not None
            and found[1] is not None
            and found[1].id not in {r[0].id for r in reads}
        ):
            reads.append((found[1], found[2]))
    return reads


def _sent(
    f: _File,
    at: Syntax,
    target: Node,
    how: str,
    key: Syntax,
    scope: _Scope,
    in_header: bool = False,
) -> str | None:
    """Record where one key argument goes: from the read it traces to, or as a literal, or as unresolved.

    The id of the key that reaches the target, "" when what reaches it is a literal in the code,
    and None when nothing was recorded as reaching it.
    """
    traced = _trace(f, key, scope, in_header)
    if traced == "empty":
        return None
    if traced == "literal":
        # The value is in the code. Its place is recorded, and nothing of it.
        f.facts.node(f.source)
        f.facts.edge(
            Edge(f.source.id, f.facts.node(target), "value-in-code"),
            f.evidence(at, READER_KEY, f"{how}=<a literal>)"),
        )
        return ""
    if traced is None or isinstance(traced, str):
        f.unresolved(
            at,
            READER_KEY,
            "the key passed here is computed or comes from further away",
            f"{how}=...)",
        )
        return None
    for read, shown in (_header_reads(f, key, scope) if in_header else []) or [traced]:
        f.facts.edge(
            Edge(
                f.facts.node(read),
                f.facts.node(target),
                "sent-to",
                "",
                attrs(through=bounded(how)),
            ),
            f.evidence(at, READER_KEY, f"{how}=<{shown}>)"),
        )
    return traced[0].id


def _routes_at(f: _File, scope: _Scope | None) -> list[tuple[Node, str]]:
    """The routes whose handler, or a function a handler passes through, this scope lies inside."""
    found: list[tuple[Node, str]] = []
    for _ in range(MAX_SCOPES):
        if scope is None:
            break
        found += f.routes.get(scope.owner, [])
        scope = scope.parent
    return found


def _reaches(
    f: _File, at: Syntax, scope: _Scope, target: Node, part_of: Node | None, shown: str, key: str
) -> None:
    """Say what a target belongs to, and which of our own routes the call to it is made from, with the key it carries."""
    if part_of is not None:
        f.facts.edge(
            Edge(f.facts.node(target), f.facts.node(part_of), "on"),
            f.evidence(at, READER_KEY, shown),
        )
    for served, how in _routes_at(f, scope):
        f.facts.edge(
            Edge(f.facts.node(served), f.facts.node(target), "calls", "", attrs(how=how, key=key)),
            f.evidence(at, READER_ROUTE, shown),
        )


def _read(f: _File, at: Syntax, scope: _Scope, found: Found) -> None:
    reader, node, how = found
    if node is None:
        f.unresolved(at, reader, "the name is computed", how)
        return
    f.facts.node(f.source)
    f.facts.edge(Edge(f.source.id, f.facts.node(node), "reads"), f.evidence(at, reader, how))
    for served, via in _routes_at(f, scope):
        f.facts.edge(
            Edge(f.facts.node(served), f.facts.node(node), "reads", "", attrs(how=via)),
            f.evidence(at, READER_ROUTE, how),
        )


def _constant(node: Syntax, scope: _Scope) -> str | None:
    """The text of a string, or of a name bound once to a string."""
    node = _unwrap(node)
    if node.type in NAMES:
        given = _once(node, scope)
        return None if given is None else _text(given[0])
    return _text(node)


def _pieces(
    node: Syntax, scope: _Scope, depth: int = 0
) -> list[str | tuple[Syntax, _Scope]] | None:
    """A URL as its parts in order: text as written, and each computed part with its scope. None when no part is text."""
    node = _unwrap(node)
    if node.type in NAMES and depth == 0:
        given = _once(node, scope)
        return None if given is None else _pieces(given[0], given[1], 1)
    operands = [node]
    for _ in range(MAX_OPERANDS):
        head = _unwrap(operands[0])
        operator = _field(head, "operator") if head.type == "binary_expression" else None
        left, right = _field(head, "left"), _field(head, "right")
        if operator is None or operator.type != "+" or left is None or right is None:
            break
        operands[0:1] = [left, right]
    pieces: list[str | tuple[Syntax, _Scope]] = []

    def put(expression: Syntax) -> None:
        written = _text(expression)
        named = _constant(expression, scope) if written is None else None
        # A name bound to a string stands for that string where it starts the URL or is a path under
        # it. Anywhere else it may be a key the code keeps in a name, and that is never written out.
        if named is not None and (not pieces or named.startswith("/")):
            written = named
        pieces.append(written if written is not None else (_unwrap(expression), scope))

    for operand in operands:
        operand = _unwrap(operand)
        if (
            operand.type == "template_string"
            and operand.end_byte - operand.start_byte <= MAX_STRING
        ):
            for part in operand.named_children:
                inner = _named(part) if part.type == "template_substitution" else []
                if part.type == "string_fragment":
                    pieces.append(_str(part))
                elif inner:
                    put(inner[0])
                else:
                    return None  # an escape: the text is not what is written
        else:
            put(operand)
    return pieces if any(isinstance(piece, str) for piece in pieces) else None


def _url(node: Syntax | None, scope: _Scope) -> tuple[str | None, list[tuple[str, Syntax, _Scope]]]:
    """A URL as written, with `{}` for each computed part, and the keys its query string carries by name."""
    pieces = _pieces(node, scope) if node is not None else None
    if pieces is None:
        return None, []
    text = ""
    keys: list[tuple[str, Syntax, _Scope]] = []
    for piece in pieces:
        if isinstance(piece, str):
            text += piece
            continue
        named = _QUERY_KEY.search(text)
        if named is not None and "?" in text and is_key_param(named[1]):
            keys.append((f"query[{named[1]}]", piece[0], piece[1]))
        text += "{}"
    return text, keys


def _url_env_name(f: _File, node: Syntax | None, scope: _Scope) -> str:
    """Return the env-var name when a dynamic URL expression traces to an env read, else ''."""
    if node is None:
        return ""
    traced = _follow(f, node, scope)
    if traced is not None and traced[1] is not None and traced[1].kind == "env":
        return str(dict(traced[1].attrs).get("name", ""))
    pieces = _pieces(node, scope)
    if pieces:
        for piece in pieces:
            if not isinstance(piece, str):
                sub = _follow(f, piece[0], piece[1])
                if sub is not None and sub[1] is not None and sub[1].kind == "env":
                    return str(dict(sub[1].attrs).get("name", ""))
                break
    return ""


def _body(f: _File, node: Syntax | None, scope: _Scope) -> tuple[Syntax, _Scope] | None:
    """A body written as an object: itself, `new URLSearchParams({...})`, or `JSON.stringify({...})`."""
    if (
        node is not None
        and _unwrap(node).type == "call_expression"
        and _dotted(_ref(f, _called(_unwrap(node)), scope)) == "JSON.stringify"
    ):
        return _object(f, _at(_arguments(_unwrap(node)), 0), scope)
    return _dict(f, node, scope)


def _is_nullish(node: Syntax | None) -> bool:
    if node is None:
        return True
    node = _unwrap(node)
    return node.type in ("null", "undefined") or (
        node.type == "identifier" and _str(node) == "undefined"
    )


def _auth_in(
    f: _File, options: tuple[Syntax, _Scope] | None
) -> tuple[list[tuple[str, Syntax, _Scope]], bool]:
    """Extract `auth: { username, password }` keys or report whether `auth` is opaque."""
    if options is None:
        return [], False
    given = _pairs(f, options[0])
    auth_expr = given.get("auth")
    if _is_nullish(auth_expr):
        return [], False
    auth_obj = _object(f, auth_expr, options[1])
    if auth_obj is None:
        return [], True
    auth_pairs = _pairs(f, auth_obj[0])
    found: list[tuple[str, Syntax, _Scope]] = []
    user, password = auth_pairs.get("username"), auth_pairs.get("password")
    pw_empty = _is_nullish(password) or _text(password) == ""
    if not pw_empty and password is not None:
        found.append(("auth[password]", password, auth_obj[1]))
    if (
        user is not None
        and not _is_nullish(user)
        and _text(user) != ""
        and (_follow(f, user, auth_obj[1]) is not None or pw_empty)
    ):
        found.append(("auth[user]", user, auth_obj[1]))
    return found, False


def _opaque_headers(f: _File, options: tuple[Syntax, _Scope] | None) -> bool:
    """Return whether `options` passes a `headers` property that cannot be resolved statically."""
    if options is None:
        return False
    headers_expr = _pairs(f, options[0]).get("headers")
    if _is_nullish(headers_expr):
        return False
    made = _headers_of(f, headers_expr, options[1])
    if made is not None and made[0].id in f.opaque_header_objects:
        return True
    resolved = _dict(f, headers_expr, options[1])
    if resolved is not None:
        return _unreadable(f, resolved)
    # `new Headers()` given nothing holds only what `.set` and `.append` put on it, and those are read.
    return not (made is not None and not _arguments(made[0]))


def _keys_in(
    f: _File,
    options: tuple[Syntax, _Scope] | None,
    query: str,
    bodies: tuple[str, ...] = (),
    auth_whole: bool = False,
) -> list[tuple[str, Syntax, _Scope]]:
    """The keys an options object carries: in its headers, in its query where the library has one, and in its body, by their names.

    `auth` is `{ username, password }`, or, for Node's own clients (`auth_whole`), one string
    `"user:password"` that is a key as a whole.
    """
    found: list[tuple[str, Syntax, _Scope]] = []
    given = _pairs(f, options[0]) if options is not None else {}
    for argument, check in (
        ("headers", is_key_header),
        (query, is_key_param),
        *((body, is_key_param) for body in bodies),
    ):
        written = (
            (_body if argument in bodies else _dict)(f, given.get(argument), options[1])
            if options is not None and argument
            else None
        )
        if written is None:
            continue
        held, _unread, replaced = _entries(f, written)
        for name, (value, value_scope) in held.items():
            # A key header a spread in later may replace is not one the call certainly sends.
            if check(name) and not (argument == "headers" and name in replaced):
                found.append((f"{argument}[{name}]", value, value_scope))
    made = _headers_of(f, given.get("headers"), options[1]) if options is not None else None
    known = made is not None and made[0].id not in f.opaque_header_objects
    for name, value, value_scope in f.header_sets.get(made[0].id, []) if known else ():  # type: ignore[index]
        found.append((f"headers[{name}]", value, value_scope))
    if auth_whole:
        whole = given.get("auth")
        found.extend([] if _is_nullish(whole) else [("auth", whole, options[1])])  # type: ignore[list-item,index]
    else:
        found.extend(_auth_in(f, options)[0])
    return found


def _sent_body(f: _File, node: Syntax | None, scope: _Scope) -> list[tuple[str, Syntax, _Scope]]:
    """The keys a body given as an argument of its own carries (axios's `post(url, data)`), by their names."""
    written = _body(f, node, scope)
    return (
        [
            (f"data[{name}]", value, written[1])
            for name, value in _pairs(f, written[0]).items()
            if is_key_param(name)
        ]
        if written is not None
        else []
    )


def _method_in(f: _File, options: tuple[Syntax, _Scope] | None, written: Syntax | None) -> str:
    """The method a call's options state: GET when there are none or they state none, `*` when it cannot be read.

    Options that are passed in from elsewhere, or that spread another object in after what they
    state, may set a method that is not written here.
    """
    if options is None:
        return "GET" if written is None else "*"
    stated, spread_after = None, False
    for child in _named(options[0]):
        key = _field(child, "key")
        if child.type == "spread_element":
            spread_after = True
        elif (
            child.type == "pair"
            and key is not None
            and (_str(key) if key.type == "property_identifier" else _text(key)) == "method"
        ):
            stated, spread_after = _field(child, "value"), False
        elif child.type == "shorthand_property_identifier" and _str(child) == "method":
            stated, spread_after = child, False
    if spread_after:
        return "*"
    if stated is None:
        return "GET"
    text = (_text(stated) or "").upper()
    return text if _METHOD.fullmatch(text) else "*"


def _http(
    f: _File,
    node: Syntax,
    scope: _Scope,
    how: str,
    method: str,
    url: tuple[Syntax | None, _Scope],
    options: tuple[Syntax, _Scope] | None,
    library: tuple[str, tuple[str, ...]],
    session: _Session | None,
    bodies: tuple[str, ...] = (),
    sent_apart: list[tuple[str, Syntax, _Scope]] | None = None,
    *,
    opaque: tuple[bool, bool] = (False, False),
    written_url: tuple[str | None, list[tuple[str, Syntax, _Scope]]] | None = None,
    auth_whole: bool = False,
) -> None:
    """One HTTP call: every key it carries goes to the endpoint its method and URL name.

    What the call states itself comes before what its instance was given: a base URL in the
    call's own options is where it goes, and a header it sets replaces the instance's header of
    that name. `opaque` says the call's headers, and its auth, were given apart from its options
    in a form that cannot be read; `written_url` is the URL when it is not one expression (Node's
    options), and then `url` is only what a URL not written out is named by.
    """
    query, bases = library
    text, in_query = written_url if written_url is not None else _url(*url)
    own = [*_keys_in(f, options, query, bodies, auth_whole), *(sent_apart or [])]
    stated = {label.lower() for label, _, _ in own}
    carried = [
        *(key for key in (session.keys if session else []) if key[0].lower() not in stated),
        *own,
        *in_query,
    ]
    own_opaque_auth = opaque[1] or (not auth_whole and _auth_in(f, options)[1])
    opaque_auth = (session.opaque_auth if session else False) or own_opaque_auth
    opaque_headers = (
        (session.opaque_headers if session else False) or opaque[0] or _opaque_headers(f, options)
    )
    base = session.base if session else None
    given = _pairs(f, options[0]) if options is not None else {}
    for name in bases:
        if name in given and options is not None:
            base = _url(given[name], options[1])[0] or ""
    place = _place(text, base)
    if opaque_auth:
        f.unresolved(
            node,
            READER_KEY,
            "an HTTP call passes auth that cannot be read statically",
            f"{how}(auth)",
        )
    if (
        opaque_headers
        and place is not None
        and not any(label.startswith("headers[") for label, _, _ in carried)
    ):
        f.unresolved(
            node,
            READER_KEY,
            "an HTTP call passes headers that cannot be read statically",
            f"{how}(headers)",
        )
    if not carried:
        return
    dynamic_op = (
        f"{method}(${url_env})"
        if place is None and (url_env := _url_env_name(f, url[0], url[1]))
        else (method if place is None else "")
    )
    for label, value, value_scope in carried:
        if place is None:
            f.unresolved(
                node,
                READER_KEY,
                "a key is sent to a URL that is not written out",
                f"{how}({label})",
            )
            target = operation("http", dynamic_op)
            part_of: Node = provider("http")
            shown = f"http {dynamic_op}"
        else:
            target = endpoint(method, *place)
            part_of = host(place[0])
            shown = f"{method} {place[0]}{place[1]}"
        key = _sent(f, node, target, f"{how}({label}", value, value_scope, in_header=True)
        if key is not None:
            _reaches(f, node, scope, target, part_of, shown, key)


def _find_headers(f: _File) -> None:
    """What `.set` and `.append` put on each `new Headers(...)` of the file, wherever they stand, and which cannot be read.

    A header whose name is not written out, a method that may change it other than these two
    (`.delete`), or a `Headers` handed to anything as an argument (which may put headers on it,
    or take them off, where this reader does not see), makes that `Headers` one that cannot be
    read: nothing it was given is taken to be on it, as for an object written to under a name
    not written out.
    """
    for node, scope in f.calls:
        target, method = _method(node)
        arguments = _arguments(node)
        made = _headers_of(f, target, scope) if method not in ("", *HEADERS_READERS) else None
        setter = method in HEADERS_SETTERS
        name = _constant(arguments[0], scope) if made is not None and arguments else None
        value = _at(arguments, 1)
        if made is not None and (not setter or name is None or value is None):
            f.opaque_header_objects.add(made[0].id)
        elif made is not None and is_key_header(name):  # type: ignore[arg-type]
            f.header_sets.setdefault(made[0].id, []).append((name, value, scope))  # type: ignore[arg-type]
        for argument in arguments:
            handed = _headers_of(f, argument, scope)
            if handed is not None:
                f.opaque_header_objects.add(handed[0].id)


def _calls_on(f: _File, node: Syntax) -> list[tuple[Syntax, _Scope]]:
    """Every method call made on what a call returns, and on what each of those returns: a chain written after it, and calls through a name it is given once."""
    if f.calls_on is None:
        f.calls_on = {}
        for call, scope in f.calls:
            target, method = _method(call)
            made = _made(target, scope) if method else None
            if made is not None:
                f.calls_on.setdefault(made[0].id, []).append((call, scope))
    found: list[tuple[Syntax, _Scope]] = []
    # Each call is made on one thing, and the call a chain starts from is made on none of these: no call is met twice.
    work = [node.id]
    while work and len(found) < MAX_CHAIN:
        for call, scope in f.calls_on.get(work.pop(), []):
            found.append((call, scope))
            work.append(call.id)
    return sorted(found, key=lambda item: item[0].start_byte)


def _superagent(f: _File, node: Syntax, scope: _Scope, verb: str) -> None:
    """One superagent request: `superagent.get(url)` or `superagent(method, url)`, and what the calls made on it put on it.

    `.set(name, value)` and `.set({...})` put headers; `.auth(user, password)` a login, whose
    password is a key and whose user is one only when it is read from somewhere;
    `.auth(token, { type: "bearer" })` a token; `.query({...})` a query, whose parameters named as
    keys are keys (from memory of superagent's README, 2026-12-12).
    """
    arguments = _arguments(node)
    first, second = _at(arguments, 0), _at(arguments, 1)
    if verb:
        method, url = SUPERAGENT_VERBS[verb], first
    elif second is None or _unwrap(second).type in FUNCTIONS:
        method, url = "GET", first
    else:
        stated = (_constant(first, scope) or "").upper() if first is not None else ""
        method, url = (stated if _METHOD.fullmatch(stated) else "*"), second
    keys: list[tuple[str, Syntax, _Scope]] = []
    opaque_headers = False
    for call, call_scope in _calls_on(f, node):
        _, name = _method(call)
        given = _arguments(call)
        one, two = _at(given, 0), _at(given, 1)
        if name == "set" and two is not None:
            header = _constant(one, call_scope)  # type: ignore[arg-type]
            opaque_headers = opaque_headers or header is None
            keys += (
                [(f"headers[{header}]", two, call_scope)]
                if header and is_key_header(header)
                else []
            )
        elif name in ("set", "query") and one is not None:
            written = _object(f, one, call_scope)
            check, label = (is_key_header, "headers") if name == "set" else (is_key_param, "query")
            opaque_headers = opaque_headers or (
                name == "set" and (written is None or _unreadable(f, written))
            )
            held, _unread, replaced = _entries(f, written) if written else ({}, False, set())
            for key, (value, value_scope) in held.items():
                # A key header a spread in later may replace is not one the call certainly sends.
                if check(key) and not (name == "set" and key in replaced):
                    keys.append((f"{label}[{key}]", value, value_scope))
        elif name == "auth":
            keys += _superagent_auth(f, one, two, call_scope)
    how = f"superagent.{verb}" if verb else "superagent"
    _http(
        f,
        node,
        scope,
        how,
        method,
        (url, scope),
        None,
        ("", ()),
        None,
        (),
        keys,
        opaque=(opaque_headers, False),
    )


def _superagent_auth(
    f: _File, one: Syntax | None, two: Syntax | None, scope: _Scope
) -> list[tuple[str, Syntax, _Scope]]:
    """The keys one superagent `.auth(...)` gives: a bearer token, or a password and perhaps its user."""
    options = _object(f, two, scope)
    typed = _pairs(f, options[0]).get("type") if options is not None else None
    kind = _constant(typed, options[1]) if typed is not None and options is not None else None
    if kind == "bearer":
        return [] if one is None else [("auth[bearer]", one, scope)]
    password = None if options is not None else two
    empty = _is_nullish(password) or _text(password) == ""
    found = [] if empty else [("auth[password]", password, scope)]
    if (
        one is not None
        and not _is_nullish(one)
        and _text(one) != ""
        and (empty or _follow(f, one, scope) is not None)
    ):
        found.append(("auth[user]", one, scope))
    return found  # type: ignore[return-value]


def _node_http(f: _File, node: Syntax, scope: _Scope, module: str, verb: str) -> None:
    """One call of Node's own `http.request` / `https.request` / `.get`: given a URL (and options), or options alone.

    Options alone name the URL by `protocol`, `hostname` (or `host`) and `path`; `auth` is
    `"user:password"`, a key as a whole (from memory of Node's `http` documentation, 2026-12-12).
    """
    arguments = _arguments(node)
    first, second = _at(arguments, 0), _at(arguments, 1)
    alone = _object(f, first, scope)
    how = f"{module.removeprefix('node:')}.{verb}"
    if alone is not None:
        given = _pairs(f, alone[0])
        named = given.get("hostname") or given.get("host")
        scheme = _constant(given["protocol"], alone[1]) if "protocol" in given else None
        written_host = _constant(named, alone[1]) if named is not None else None
        if written_host is not None and _NOT_A_HOST.search(written_host):
            written_host = None  # not a host: what is written there is not put in an endpoint
        path, in_query = _url(given["path"], alone[1]) if "path" in given else ("/", [])
        text = (
            f"{(scheme or NODE_HTTP[module] + ':').rstrip(':')}://{written_host}{path or '/{}'}"
            if written_host is not None
            else None
        )
        method = "GET" if verb == "get" else _method_in(f, alone, first)
        _http(
            f,
            node,
            scope,
            how,
            method,
            (named, alone[1]),
            alone,
            ("", ()),
            None,
            written_url=(text, in_query),
            auth_whole=True,
        )
        return
    written = None if second is None or _unwrap(second).type in FUNCTIONS else second
    options = _object(f, written, scope)
    method = "GET" if verb == "get" else _method_in(f, options, written)
    made = _made(first, scope)
    parts = (
        _arguments(made[0])
        if made is not None and _made_as(f, made[0], made[1], URL_MAKERS)
        else None
    )
    if parts is not None and made is not None:
        # `new URL(path, base)`: the path is put under the base as a URL would put it. A path that
        # starts computed may be a whole URL of its own, which the base does not stand under.
        under = _url(_at(parts, 0), made[1])
        base = _url(_at(parts, 1), made[1])[0] if len(parts) > 1 else None
        joined = (
            urllib.parse.urljoin(base, under[0])
            if base is not None and under[0] is not None and not under[0].startswith("{}")
            else (under[0] if len(parts) == 1 else None)
        )
        url_named = _at(parts, 1) if len(parts) > 1 else _at(parts, 0)
        _http(
            f,
            node,
            scope,
            how,
            method,
            (url_named, made[1]),
            options,
            ("", ()),
            None,
            written_url=(joined, under[1]),
            auth_whole=True,
        )
        return
    _http(f, node, scope, how, method, (first, scope), options, ("", ()), None, auth_whole=True)


def _library_call(
    f: _File,
    node: Syntax,
    scope: _Scope,
    library: str,
    tail: str,
    how: str,
    session: _Session | None,
) -> None:
    """A call on an HTTP library or on an instance of one: `lib.verb(url, ...)`, `lib(url, options)`, or `lib(config)`."""
    body_first, bases, query, _, whole, bodies = HTTP_LIBS[library]
    arguments = _arguments(node)
    first = _at(arguments, 0)
    if tail in VERBS:
        options = _object(f, _at(arguments, 2 if tail in body_first else 1), scope)
        apart = _sent_body(f, _at(arguments, 1), scope) if tail in body_first else []
        _http(
            f,
            node,
            scope,
            how,
            tail.upper(),
            (first, scope),
            options,
            (query, bases),
            session,
            bodies,
            apart,
        )
        return
    config = _object(f, first, scope) if whole and tail in ("", "request") else None
    if config is not None:
        _http(
            f,
            node,
            scope,
            how,
            _method_in(f, config, first),
            (_pairs(f, config[0]).get("url"), config[1]),
            config,
            (query, bases),
            session,
            bodies,
        )
    elif tail == "":
        written = _at(arguments, 1)
        options = _object(f, written, scope)
        _http(
            f,
            node,
            scope,
            how,
            _method_in(f, options, written),
            (first, scope),
            options,
            (query, bases),
            session,
            bodies,
        )


def _js_scope_strings(f: _File, expr: Syntax | None, scope: _Scope) -> tuple[list[str], bool]:
    """Resolve literal Entra OAuth scope strings from a string, array, or single-bound identifier."""
    if expr is None:
        return [], False
    expr = _unwrap(expr)
    if expr.type in NAMES:
        given = _once(expr, scope)
        if given is None:
            return [], True
        expr, scope = given
    if expr.type == "array":
        items: list[str] = []
        opaque = False
        for elt in _named(expr):
            sub, sub_opaque = _js_scope_strings(f, elt, scope)
            items.extend(sub)
            opaque = opaque or sub_opaque
        return items, opaque
    text = _text(expr)
    if text is None:
        return [], True
    return [text], False


def _entra_call_scopes(
    f: _File, call: str, use: Syntax, use_scope: _Scope
) -> tuple[list[tuple[str, str, str]], bool]:
    """Extract parsed `(scope, resource, host)` tuples from a JS/TS Entra token call."""
    arguments = _arguments(use)
    raw_exprs: list[Syntax] = []
    first = _at(arguments, 0)
    if first is not None:
        obj = _object(f, first, use_scope)
        if obj is not None:
            pairs = _pairs(f, obj[0])
            if "scopes" in pairs:
                raw_exprs.append(pairs["scopes"])
        else:
            raw_exprs.append(first)
    parsed: list[tuple[str, str, str]] = []
    opaque = not raw_exprs
    for expr in raw_exprs:
        texts, had_opaque = _js_scope_strings(f, expr, use_scope)
        opaque = opaque or had_opaque
        for raw in texts:
            item = entra.parse_scope(raw)
            if item is not None:
                parsed.append(item)
            else:
                opaque = True
    return parsed, opaque


def _emit_entra_scope(
    f: _File,
    key_id: str,
    how: str,
    evidence_text: str,
    reader: str,
    scope_str: str,
    resource: str,
    scope_host: str,
    use: Syntax,
    use_scope: _Scope,
) -> None:
    """Emit an `azure-scope` target, its `on -> provider:azure-entra` link, and `allows -> host`."""
    target = azure_scope(scope_str, resource, scope_host)
    target_id = f.facts.node(target)
    f.facts.edge(
        Edge(key_id, target_id, "sent-to", "", attrs(through=how)),
        f.evidence(use, reader, evidence_text),
    )
    if scope_host:
        f.facts.edge(
            Edge(target_id, f.facts.node(host(scope_host)), "allows", "", attrs(scope=scope_str)),
            f.evidence(use, reader, scope_str),
        )
    _reaches(f, use, use_scope, target, provider("azure-entra"), f"azure-entra {scope_str}", key_id)


def _emit_entra_context(
    f: _File, node: Syntax, scope: _Scope, dotted: str, key_id: str, how: str, reader: str
) -> None:
    """Attach literal `authorityHost`/`authority` and `clientId` Entra app identity from JS ctor."""
    arguments = _arguments(node)
    auth_expr: Syntax | None = None
    client_expr: Syntax | None = None
    if "msal-node" in dotted:
        top = _object(f, _at(arguments, 0), scope)
        top_pairs = _pairs(f, top[0]) if top is not None else {}
        auth_obj = _object(f, top_pairs.get("auth"), top[1]) if top is not None else None
        auth_pairs = _pairs(f, auth_obj[0]) if auth_obj is not None else {}
        auth_expr = auth_pairs.get("authority")
        client_expr = auth_pairs.get("clientId")
    else:
        client_expr = _at(arguments, 1)
        opt_pos = 3 if "ClientSecretCredential" in dotted else 0
        opts = _object(f, _at(arguments, opt_pos), scope)
        if opts is not None:
            opt_pairs = _pairs(f, opts[0])
            auth_expr = opt_pairs.get("authorityHost") or opt_pairs.get("authority")
            if client_expr is None:
                client_expr = opt_pairs.get("clientId")
    if auth_expr is not None:
        texts, _ = _js_scope_strings(f, auth_expr, scope)
        for auth_text in texts[:1]:
            auth_host = (urllib.parse.urlparse(auth_text).hostname or "").lower()
            if auth_host and _HOST.fullmatch(auth_host):
                auth_node = host(auth_host)
                f.facts.edge(
                    Edge(
                        key_id,
                        f.facts.node(auth_node),
                        "sent-to",
                        "",
                        attrs(through=f"{how}(authority)"),
                    ),
                    f.evidence(node, reader, auth_host),
                )
                f.facts.edge(
                    Edge(f.facts.node(auth_node), f.facts.node(provider("azure-entra")), "on"),
                    f.evidence(node, reader, auth_host),
                )
    if client_expr is not None:
        c_texts, _ = _js_scope_strings(f, client_expr, scope)
        for client_id in c_texts[:1]:
            if _ENTRA_GUID.fullmatch(client_id):
                app_node = entra_app(client_id)
                f.facts.edge(
                    Edge(
                        key_id,
                        f.facts.node(app_node),
                        "sent-to",
                        "",
                        attrs(through=f"{how}(clientId)"),
                    ),
                    f.evidence(node, reader, client_id.lower()),
                )
                f.facts.edge(
                    Edge(f.facts.node(app_node), f.facts.node(provider("azure-entra")), "on"),
                    f.evidence(node, reader, client_id.lower()),
                )


def _emit_client_uses(
    f: _File,
    name: str,
    dotted: str,
    key_id: str,
    how: str,
    evidence_prefix: str,
    reader: str,
    node: Syntax,
    scope: _Scope,
    uses: list[tuple[str, Syntax, _Scope]],
) -> None:
    """Emit `sent-to`, Entra scope/endpoint links, and route reachability for JS client uses."""
    entra_scopes = f.entra_scopes.get(node.id, [])
    if name == "azure-entra":
        _emit_entra_context(f, node, scope, dotted, key_id, how, reader)
    if not uses and not entra_scopes:
        f.facts.edge(
            Edge(key_id, f.facts.node(provider(name)), "sent-to", "", attrs(through=how)),
            f.evidence(node, reader, evidence_prefix),
        )
        _reaches(f, node, scope, provider(name), None, name, key_id)
        return
    for call, use, use_scope in uses:
        if name == "azure-entra" and call in _ENTRA_TOKEN_CALLS:
            scopes, opaque = _entra_call_scopes(f, call, use, use_scope)
            if opaque:
                f.unresolved(
                    use,
                    READER_KEY,
                    "the Entra token scope requested is computed or dynamic",
                    f"{call}(...)",
                )
            if scopes:
                for scope_str, resource, scope_host in scopes:
                    _emit_entra_scope(
                        f,
                        key_id,
                        how,
                        f"{evidence_prefix}.{call}({scope_str})",
                        reader,
                        scope_str,
                        resource,
                        scope_host,
                        use,
                        use_scope,
                    )
                continue
        target = _opened(f, name, call, use, use_scope) or operation(name, call)
        f.facts.edge(
            Edge(key_id, f.facts.node(target), "sent-to", "", attrs(through=how)),
            f.evidence(use, reader, f"{evidence_prefix}.{call}"),
        )
        _reaches(f, use, use_scope, target, provider(name), f"{name} {call}", key_id)
    for scope_str, resource, use, use_scope in entra_scopes:
        parsed = entra.parse_scope(scope_str)
        assert parsed is not None
        norm, res_name, scope_host = parsed
        _emit_entra_scope(
            f,
            key_id,
            how,
            f"{evidence_prefix} -> {norm}",
            reader,
            norm,
            resource or res_name,
            scope_host,
            use,
            use_scope,
        )


def _tracked_client(dotted: str) -> tuple[str, tuple[str, ...], int | None] | None:
    """Return `(provider, options, position)` for direct `CLIENTS` or defaults-only `azure-entra` sinks."""
    if dotted in CLIENTS:
        return CLIENTS[dotted]
    sink = ALL_SINKS.get(dotted)
    if sink is not None and sink.provider == "azure-entra":
        return (
            sink.provider,
            sink.credential_params,
            sink.credential_positions[0] if sink.credential_positions else None,
        )
    return None


def _client(f: _File, node: Syntax, scope: _Scope, dotted: str) -> None:
    """A known client being made: its key goes to each call later made on it, or to the provider if none is seen."""
    client = _tracked_client(dotted)
    assert client is not None
    name, options, position = client
    short = dotted.rsplit(":", 1)[-1]
    uses = f.uses.get(node.id, [])
    arguments = _arguments(node)
    written = _object(f, _at(arguments, 0), scope) if options else None
    given = _pairs(f, written[0]) if written is not None else {}
    replaced = _entries(f, written)[2] if written is not None else set()
    keys = [(option, given[option], written[1]) for option in options if option in given]  # type: ignore[index]
    if not keys and "msal-node" in dotted and "auth" in given and written is not None:
        auth_obj = _object(f, given["auth"], written[1])
        if auth_obj is not None:
            auth_pairs = _pairs(f, auth_obj[0])
            keys = [
                (option, auth_pairs[option], auth_obj[1])
                for option in options
                if option in auth_pairs
            ]
    positional = _at(arguments, position) if position is not None else None
    if positional is not None:
        keys.append((f"argument {position + 1}", positional, scope))  # type: ignore[operator]
    # Each key a read was traced to: what a call made on the client from another file carries.
    carried: list[tuple[str, str, str, str]] = []
    if not keys:
        carried += _by_default(f, node, scope, dotted, uses, written)
    for parameter, key, key_scope in keys:
        how = f"{short}({parameter}"
        if parameter in replaced:
            # A spread in after the key may replace it, so the key this option gives is not certain.
            f.unresolved(
                node,
                READER_KEY,
                "the key passed here is computed or comes from further away",
                f"{how}=...)",
            )
            continue
        traced = _trace(f, key, key_scope)
        if isinstance(traced, tuple):
            key_id = f.facts.node(traced[0])
            carried.append((key_id, how, READER_KEY, traced[1]))
            _emit_client_uses(
                f,
                name,
                dotted,
                key_id,
                how,
                f"{how}=<{traced[1]}>)",
                READER_KEY,
                node,
                scope,
                uses,
            )
            continue
        sent = _sent(f, node, provider(name), how, key, key_scope)
        if sent is not None:
            _reaches(f, node, scope, provider(name), None, name, sent)
    for exported in sorted(f.made.get(node.id, ())):
        # Made at the top of the file and exported: a call another file makes on that name carries the same keys.
        f.facts.clients_made.append(ClientMade(f.repository, f.rel, exported, name, tuple(carried)))


def _by_default(
    f: _File,
    node: Syntax,
    scope: _Scope,
    dotted: str,
    uses: list[tuple[str, Syntax, _Scope]],
    written: tuple[Syntax, _Scope] | None,
) -> list[tuple[str, str, str, str]]:
    """A known client made with no key: each name its library then reads from the environment, and where that key goes.

    Nothing is said when an argument is spread in, or when the options are not written out in full
    or are written to again: one of them may be the key. What comes back is each such read, as a
    call made on the client from another file carries it.
    """
    client = _tracked_client(dotted)
    assert client is not None
    name, options, _ = client
    short = dotted.rsplit(":", 1)[-1]
    arguments = _arguments(node)
    if any(argument.type == "spread_element" for argument in arguments):
        return []
    stated: set[str] = set()
    if options and arguments:
        if (
            written is None
            or written[0].id in f.rewritten
            or len(_pairs(f, written[0])) != len(_named(written[0]))
        ):
            return []
        stated = {ANY_OPTION, *_pairs(f, written[0])}
    how = f"{short}() by its own default"
    found: list[tuple[str, str, str, str]] = []
    defaults = DEFAULTS.get(dotted) or (
        tuple((d.env, d.unless) for d in ALL_SINKS[dotted].defaults) if dotted in ALL_SINKS else ()
    )
    for index, (variable, unless) in enumerate(defaults):
        if stated & set(unless):
            f.facts.suppressed_defaults.add((f.repository, variable))
            continue
        read = f.facts.node(env(f.repository, variable))
        found.append((read, how, READER_DEFAULT, ""))
        f.facts.node(f.source)
        # The first name is the one the library documents; the linker keeps another only where something binds it.
        rank = attrs(default="also" if index else "first")
        f.facts.edge(
            Edge(f.source.id, read, "reads", "", rank),
            f.evidence(node, READER_DEFAULT, f"{short}() reads {variable}"),
        )
        for served, via in _routes_at(f, scope):
            f.facts.edge(
                Edge(f.facts.node(served), read, "reads", "", attrs(how=via, **dict(rank))),
                f.evidence(node, READER_ROUTE, f"{short}() reads {variable}"),
            )
        _emit_client_uses(f, name, dotted, read, how, how, READER_DEFAULT, node, scope, uses)
    return found


def _opened(f: _File, provider_name: str, call: str, use: Syntax, scope: _Scope) -> Node | None:
    """The Pinecone index a call on a client opens, where its host or name is written; None for any other call.

    `pc.index("NAME", "HOST")` and `pc.index("NAME")` ("Target an index", 2026-12-01), or the same
    as an object (`{ name, host }`); each a string, or a name bound once to one. A host is kept
    over a name. One in another shape than Pinecone's, or computed, is unresolved, and the call
    stays an operation on the client. The unresolved entry names the parts written as text
    (`index(host, name)`), never what is written: a host may carry a password.
    """
    if provider_name != "pinecone" or call not in PINECONE_OPENS:
        return None
    arguments = _arguments(use)
    first = _at(arguments, 0)
    written: dict[str, Syntax | None] = {"name": first, "host": _at(arguments, 1)}
    if first is not None and _unwrap(first).type == "object":
        pairs = _pairs(f, _unwrap(first))
        written = {"name": pairs.get("name"), "host": pairs.get("host")}
    found = {
        part: text
        for part, expression in written.items()
        if expression is not None and (text := _constant(expression, scope)) is not None
    }
    host = PINECONE_HOST.fullmatch(found.get("host", ""))
    if host is not None:
        return pinecone_index(host=host["host"])
    if written["host"] is None and PINECONE_INDEX.fullmatch(found.get("name", "")):
        return pinecone_index(name=found["name"])
    f.facts.unresolved.add(
        Unresolved(
            f.rel,
            use.start_point[0] + 1,
            READER_KEY,
            "the Pinecone index it opens is not written as Pinecone names one",
            bounded(f"{call}({', '.join(sorted(found)) or '...'})"),
        )
    )
    return None


def _call(f: _File, node: Syntax, scope: _Scope) -> None:
    found = _source(f, node, scope)
    if found is not None:
        _read(f, node, scope, found)
    called = _called(node)
    ref = _ref(f, called, scope)
    dotted = _dotted(ref)
    if dotted in ("dotenv:config", "dotenv/config:config"):
        f.facts.local_env_loaders.setdefault(f.repository, set()).add(
            f.evidence(node, READER_ENV, "dotenv.config()")
        )
    elif (
        node.type == "call_expression"
        and called.type == "identifier"
        and _str(called) == "require"
        and _text(_at(_arguments(node), 0)) == "dotenv/config"
    ):
        f.facts.local_env_loaders.setdefault(f.repository, set()).add(
            f.evidence(node, READER_ENV, "dotenv/config")
        )
    if _tracked_client(dotted) is not None:
        _client(f, node, scope, dotted)
    elif node.type != "call_expression":
        return
    elif dotted in FETCH:
        arguments = _arguments(node)
        written = _at(arguments, 1) if len(arguments) > 1 else None
        url = (_at(arguments, 0), scope)
        made = _made(url[0], scope) if len(arguments) == 1 else None
        if (
            made is not None
            and made[0].type == "new_expression"
            and _dotted(_ref(f, _called(made[0]), made[1])) in REQUEST_MAKERS
        ):
            # `fetch(new Request(url, init))`: the request's own URL and options.
            url, written = (_at(_arguments(made[0]), 0), made[1]), _at(_arguments(made[0]), 1)
            scope_of_options = made[1]
        else:
            scope_of_options = scope
        options = _object(f, written, scope_of_options) if written is not None else None
        shown = "request" if dotted.endswith(":request") else "fetch"
        # More arguments than can be told apart (a spread) is options that cannot be read.
        method = (
            _method_in(f, options, written) if written is not None or len(arguments) < 2 else "*"
        )
        _http(
            f,
            node,
            scope,
            shown,
            method,
            url,
            options,
            ("", ()),
            None,
            FETCH_BODIES,
        )
    elif (
        ref is not None
        and ref[0] == SUPERAGENT
        and (not ref[1] or (len(ref[1]) == 1 and ref[1][0] in SUPERAGENT_VERBS))
    ):
        _superagent(f, node, scope, ref[1][0] if ref[1] else "")
    elif ref is not None and ref[0] in NODE_HTTP and ref[1] in NODE_HTTP_CALLS:
        _node_http(f, node, scope, ref[0], ref[1][0])
    elif ref is not None and ref[0] in HTTP_LIBS and len(ref[1]) <= 1:
        tail = ref[1][0] if ref[1] else ""
        _library_call(f, node, scope, ref[0], tail, f"{ref[0]}.{tail}" if tail else ref[0], None)
    else:
        target, method = _method(node)
        made = _made(target if method else called, scope)
        session = f.sessions.get(made[0].id) if made is not None else None
        if session is not None:
            shown = f"{session.library}.{session.maker}()"
            _library_call(
                f,
                node,
                scope,
                session.library,
                method,
                f"{shown}.{method}" if method else shown,
                session,
            )


# --- Our own routes -----------------------------------------------------------------------------------------


def _function(node: Syntax | None, scope: _Scope) -> Syntax | None:
    """The function an argument is: written in place, or what its name was given once."""
    if node is None:
        return None
    node = _unwrap(node)
    if node.type in NAMES:
        given = _once(node, scope)
        if given is None:
            return None
        node = given[0]
    return node if node.type in FUNCTIONS else None


def _through(node: Syntax) -> str:
    """How a route is said to pass through a function, by its name when it has a plain one."""
    name = _str(node) if node.type in NAMES else ""
    return (
        f"depends on {name}"
        if _IDENTIFIER.fullmatch(name)
        else "depends on a function written in place"
    )


def _handlers(
    arguments: list[Syntax], scope: _Scope, ends: bool = True
) -> list[tuple[Syntax, str]]:
    """The functions of this file a route is given: the last is its handler, the ones before it are passed through.

    A call among them (`requireRole("admin")`, `asyncHandler(fn)`) is passed through when it calls a
    function of this file, and the functions handed to it count as if they stood in its place.
    """
    found: list[tuple[Syntax, str]] = []
    for position, argument in enumerate(arguments):
        last = ends and position == len(arguments) - 1
        argument = _unwrap(argument)
        inner = [argument]
        if argument.type == "call_expression":
            wrapper = _called(argument)
            wrapped = _function(wrapper, scope) if wrapper.type == "identifier" else None
            if wrapped is not None:
                found.append((wrapped, _through(wrapper)))
            inner = _arguments(argument)
        elif argument.type == "array":
            inner, last = _named(argument), False
        for candidate in inner:
            function = _function(candidate, scope)
            if function is not None:
                found.append((function, "handler" if last else _through(_unwrap(candidate))))
    return found


def _maker(f: _File, node: Syntax | None, scope: _Scope) -> tuple[Syntax, _Scope, str] | None:
    """The call that made what routes are put on, with the option that names its prefix, when `node` names such a thing."""
    made = _made(node, scope)
    dotted = _dotted(_ref(f, _called(made[0]), made[1])) if made is not None else ""
    return (
        (made[0], made[1], ROUTE_MAKERS[dotted])
        if made is not None and dotted in ROUTE_MAKERS
        else None
    )


def _methods(node: Syntax | None) -> list[str]:
    """The methods a route states: one string, or a list of them."""
    node = _unwrap(node) if node is not None else None
    written = _named(node) if node is not None and node.type == "array" else [node]
    found = [(_text(one) or "").upper() for one in written]
    return found if all(_METHOD.fullmatch(method) for method in found) else []


def _find_routes(f: _File) -> None:
    """Routes put on an Express, Fastify, Hono or Koa router that this file makes."""
    declared: list[tuple[int, Syntax, str, str, Syntax | None, list[tuple[Syntax, str]]]] = []
    own_prefix: dict[int, str | None] = {}
    mounts: dict[
        int, list[tuple[str | None, int]]
    ] = {}  # by router: the path it is put under (None: not written), and on what
    passed: dict[
        int, list[tuple[Syntax, str]]
    ] = {}  # by router: what every route of it passes through
    for node, scope in f.calls:
        target, method = _method(node)
        if (
            node.type != "call_expression"
            or target is None
            or method not in (*ROUTE_VERBS, "use", "route")
        ):
            continue
        arguments = _arguments(node)
        path, handlers = _at(arguments, 0), arguments[1:]
        chained = False
        if method in ROUTE_VERBS:
            # `router.route("/path").get(a).post(b)`: the path is where the chain starts. Only `route`
            # given the path alone starts one: Hono's `route(path, app)` puts an app under a path.
            for _ in range(len(ROUTE_VERBS) + 1):
                inner = _unwrap(target)
                below, name = _method(inner) if inner.type == "call_expression" else (None, "")
                if (
                    below is None
                    or name not in (*ROUTE_VERBS, "route")
                    or (name == "route" and len(_arguments(inner)) != 1)
                ):
                    break
                target = below
                if name == "route":
                    path, handlers, chained = _at(_arguments(inner), 0), arguments, True
                    break
        maker = _maker(f, target, scope)
        if maker is None:
            continue
        made, made_scope, prefix_option = maker
        if made.id not in own_prefix:
            options = _object(f, _at(_arguments(made), 0), made_scope) if prefix_option else None
            written = _pairs(f, options[0]).get(prefix_option) if options is not None else None
            own_prefix[made.id] = "" if written is None else _text(written)
        routers = [
            below
            for below in (_maker(f, argument, scope) for argument in arguments)
            if below is not None
        ]
        if method == "use" or (method == "route" and routers):
            # `use("/path", router)`, `use(router)`, `use(check)`, Hono's `route("/path", app)`.
            at = _constant(path, scope) if path is not None else None
            is_code = (
                path is not None
                and at is None
                and (
                    _function(path, scope) is not None
                    or _unwrap(path).type == "call_expression"
                    or _maker(f, path, scope) is not None
                )
            )
            for router in routers:
                # Under the path that is written; at the top when there is none; and nowhere known when the first argument is neither.
                mounts.setdefault(router[0].id, []).append(("" if is_code else at, made.id))
            if method == "use" and is_code:
                # With no path in front, what is used is passed through by every route. Under a path it is only by some.
                passed.setdefault(made.id, []).extend(_handlers(arguments, scope, False))
        elif method == "route":
            # Fastify: `app.route({ method, url, handler })`.
            options = _object(f, path, scope)
            given = _pairs(f, options[0]) if options is not None else {}
            if options is None or "url" not in given or "method" not in given:
                continue
            function = _function(given.get("handler"), options[1])
            methods = _methods(given["method"])
            if not methods:
                f.unresolved(
                    node,
                    READER_ROUTE,
                    "a route whose path or methods are not written out",
                    ".route(...)",
                )
            for stated in methods:
                declared.append(
                    (
                        made.id,
                        node,
                        stated,
                        ".route(...)",
                        given["url"],
                        [(function, "handler")] if function is not None else [],
                    )
                )
        else:
            first, second = _text(path), _text(_at(arguments, 1))
            if not chained and len(arguments) == 1 and first is not None:
                continue  # Express's `app.get("name")` reads a setting; a route has something to run
            if (
                not chained
                and first is not None
                and not first.startswith("/")
                and second is not None
                and second.startswith("/")
            ):
                path, handlers = (
                    arguments[1],
                    arguments[2:],
                )  # koa-router: a name for the route, then its path
            declared.append(
                (
                    made.id,
                    node,
                    "*" if method == "all" else method.upper(),
                    f".{method}(...)",
                    path,
                    _handlers(handlers, scope),
                )
            )

    def prefixes(maker_id: int, depth: int) -> list[str | None]:
        """Every path that stands in front of a router's routes: its own, after wherever this file mounts it. None for one that is not known."""
        own = own_prefix.get(maker_id, "")
        above = mounts.get(maker_id, [])
        if not above:
            return [own]
        if depth >= MAX_MOUNTS:
            return [None]  # mounted deeper than is followed: what stands in front is not known
        return [
            None
            if own is None or outer is None or at is None
            else outer.rstrip("/") + at.rstrip("/") + own
            for at, parent in above[:MAX_MOUNTS]
            for outer in prefixes(parent, depth + 1)
        ]

    for maker_id, node, method, shown, path, functions in declared:
        route_path = _text(path)
        served: list[Node] = []
        for prefix in prefixes(maker_id, 0):
            # A path starts with its slash: one that does not would run into whatever stands in front of it.
            full = (
                None
                if route_path is None or prefix is None or not route_path.startswith("/")
                else prefix.rstrip("/") + route_path
            )
            if full is None or not _URL_PATH.fullmatch(full):
                f.unresolved(
                    node, READER_ROUTE, "a route whose path or methods are not written out", shown
                )
            else:
                served.append(route(f.repository, method, full))
        for function, how in [*functions, *passed.get(maker_id, [])]:
            f.routes.setdefault(function.id, []).extend((one, how) for one in served)


def _decorators(node: Syntax) -> list[Syntax]:
    return [child for child in node.children if child.type == "decorator"]


def _decorator_calls(f: _File, decorators: list[Syntax], scope: _Scope) -> list[tuple[str, Syntax]]:
    """Each decorator that is a call, as what it names and the call."""
    found: list[tuple[str, Syntax]] = []
    for decorator in decorators:
        inner = _named(decorator)
        call = _unwrap(inner[0]) if inner else None
        if call is not None and call.type == "call_expression" and not call.has_error:
            found.append((_dotted(_ref(f, _called(call), scope)), call))
    return found


def _find_nest(f: _File) -> None:
    """NestJS: a class under `@Controller(prefix)` whose methods carry `@Get(path)` and the like."""
    methods: dict[
        int, list[tuple[Syntax, list[Syntax]]]
    ] = {}  # by class: each method with its decorators
    for node, _inner, _scope in f.classes:
        body = _field(node, "body")
        pending: list[Syntax] = []
        found = methods.setdefault(node.id, [])
        # TypeScript's grammar puts a method's decorators before it in the class body; JavaScript's puts them on it.
        for child in body.children if body is not None else []:
            if child.type == "decorator":
                pending.append(child)
            elif child.type == "method_definition":
                found.append((child, [*pending, *_decorators(child)]))
                pending = []
            elif child.is_error or not child.is_extra:
                # Anything else that is code, or that the parser gave up on, takes the decorators before it with it.
                pending = []

    def guards(calls: list[tuple[str, Syntax]], scope: _Scope) -> list[tuple[Syntax, str]]:
        """The methods of each class of this file named in `@UseGuards(...)`: a route passes through all of them."""
        found: list[tuple[Syntax, str]] = []
        for name, call in calls:
            for argument in _arguments(call) if name == NEST + "UseGuards" else []:
                given = _once(argument, scope) if argument.type == "identifier" else None
                if given is not None and given[0].type in CLASSES:
                    found += [
                        (method, _through(argument)) for method, _ in methods.get(given[0].id, [])
                    ]
        return found

    for node, _inner, scope in f.classes:
        calls = _decorator_calls(f, [*f.decorated.get(node.id, []), *_decorators(node)], scope)
        controller = next((call for name, call in calls if name == NEST + "Controller"), None)
        if controller is None:
            continue
        first = _at(_arguments(controller), 0)
        options = _object(f, first, scope)
        stated = _pairs(f, options[0]).get("path") if options is not None else first
        prefix = "" if stated is None else _text(stated)
        # A version, on the controller or on a method, may stand in front of the path: whether it does is set where the app is made.
        versioned = options is not None and "version" in _pairs(f, options[0])
        over_all = guards(calls, scope)
        for method, decorators in methods[node.id]:
            own = _decorator_calls(f, decorators, scope)
            for name, call in own:
                verb = NEST_VERBS.get(name[len(NEST) :]) if name.startswith(NEST) else None
                if verb is None:
                    continue
                written = _at(_arguments(call), 0)
                path = "" if written is None else _text(written)
                full = "/" + "/".join(
                    part.strip("/") for part in (prefix or "", path or "") if part.strip("/")
                )
                if (
                    prefix is None
                    or path is None
                    or versioned
                    or any(other == NEST + "Version" for other, _ in own)
                    or not _URL_PATH.fullmatch(full)
                ):
                    f.unresolved(
                        call,
                        READER_ROUTE,
                        "a route whose path or methods are not written out",
                        f"@{name[len(NEST) :]}(...)",
                    )
                    continue
                served = route(f.repository, verb, full)
                for function, how in [(method, "handler"), *over_all, *guards(own, scope)]:
                    f.routes.setdefault(function.id, []).append((served, how))


def next_path(rel: str, repository: str) -> str | None:
    """The path a Next.js route file serves: the directories between its one `app` directory and itself.

    Args:
        rel: The file's repository-relative POSIX path.
        repository: The repository the file belongs to.

    Returns:
        The path the route file serves, or None when the file is not under an `app` directory.
    """
    inside = rel[len(repository) + 1 :] if repository != "." else rel
    *folders, name = inside.split("/")
    if not _NEXT_FILE.fullmatch(name) or folders.count("app") != 1:
        return None
    segments: list[str] = []
    for folder in folders[folders.index("app") + 1 :]:
        dynamic = _NEXT_DYNAMIC.fullmatch(folder)
        if dynamic is not None:
            segments.append("{" + (dynamic[1] or "") + dynamic[2] + "}")
        elif folder.startswith("_"):
            return None  # a private folder: nothing under it is served
        elif folder.startswith("(") and folder.endswith(")"):
            continue  # a route group: it is not part of the path
        elif _NEXT_SEGMENT.fullmatch(folder):
            segments.append(folder)
        else:
            return None
    return "/" + "/".join(segments)


def _find_next(f: _File) -> None:
    """Next.js: `app/**/route.ts` serves its directory's path, once for each method it exports a function as."""
    path = next_path(f.rel, f.repository)
    for node, scope in f.exports if path is not None else ():
        declaration = _field(node, "declaration")
        candidates: list[tuple[str, Syntax | None]] = []
        if declaration is not None and declaration.type in FUNCTIONS:
            name = _field(declaration, "name")
            candidates.append((_str(name) if name is not None else "", declaration))
        for declarator in (
            _named(declaration)
            if declaration is not None
            and declaration.type in ("lexical_declaration", "variable_declaration")
            else []
        ):
            name = _field(declarator, "name")
            if name is not None and name.type == "identifier":
                candidates.append((_str(name), _function(_field(declarator, "value"), scope)))
        for method, function in candidates:
            if method in NEXT_METHODS and function is not None:
                f.routes.setdefault(function.id, []).append(
                    (route(f.repository, method, path), "handler")  # type: ignore[arg-type]
                )


# --- What carries a key from one call to the next -----------------------------------------------------------


def _chain(node: Syntax) -> tuple[Syntax | None, list[str]]:
    """`root.a.b` as its root and the plain names after it; `this.field` is a root. No root when the chain is too long."""
    names: list[str] = []
    node = _unwrap(node)
    while (
        node.type == "member_expression"
        and _part(node, "object").type != "this"
        and _IDENTIFIER.fullmatch(_str(_part(node, "property")))
    ):
        if len(names) >= MAX_DOTTED:
            return None, []
        names.append(_str(_part(node, "property")))
        node = _unwrap(_part(node, "object"))
    return node, names[::-1]


def _find_carriers(f: _File) -> None:
    """Instances of an HTTP library and the keys put on them, and every call made on a known client."""
    for node, scope in f.calls:
        ref = _ref(f, _called(node), scope) if node.type == "call_expression" else None
        if (
            ref is None
            or ref[0] not in HTTP_LIBS
            or len(ref[1]) != 1
            or ref[1][0] not in HTTP_LIBS[ref[0]][3]
        ):
            continue
        _, bases, query, _, _, _ = HTTP_LIBS[ref[0]]
        options = _object(f, _at(_arguments(node), 0), scope)
        given = _pairs(f, options[0]) if options is not None else {}
        written = next((given[name] for name in bases if name in given), None)
        session = _Session(
            ref[0],
            ref[1][0],
            None if written is None or options is None else (_url(written, options[1])[0] or ""),
        )
        session.keys = _keys_in(f, options, query)
        session.opaque_headers = _opaque_headers(f, options)
        _, session.opaque_auth = _auth_in(f, options)
        f.sessions[node.id] = session
    for node, scope in f.calls:
        dotted_call = _dotted(_ref(f, _called(node), scope))
        if dotted_call in _ENTRA_TOKEN_PROVIDERS:
            arguments = _arguments(node)
            cred_made = _made(_at(arguments, 0), scope)
            if (
                cred_made is not None
                and _tracked_client(cred_d := _dotted(_ref(f, _called(cred_made[0]), cred_made[1])))
                is not None
            ):
                f.token_providers[node.id] = (cred_made[0], cred_d)
                for arg in arguments[1:]:
                    texts, _ = _js_scope_strings(f, arg, scope)
                    for raw in texts:
                        if parsed := entra.parse_scope(raw):
                            f.entra_scopes.setdefault(cred_made[0].id, []).append(
                                (parsed[0], parsed[1], node, scope)
                            )
    for node, scope in f.calls:
        dotted_call = _dotted(_ref(f, _called(node), scope))
        if dotted_call in _AZURE_CREDENTIAL_ENDPOINTS:
            ep_prop, ep_pos, cred_pos, resource_label = _AZURE_CREDENTIAL_ENDPOINTS[dotted_call]
            arguments = _arguments(node)
            opts = _object(f, _at(arguments, 0), scope)
            opt_pairs = _pairs(f, opts[0]) if opts is not None else {}
            cred_expr = (
                opt_pairs.get("azureADTokenProvider")
                or opt_pairs.get("credential")
                or (_at(arguments, cred_pos) if cred_pos is not None else None)
            )
            cred_made = _made(cred_expr, scope)
            cred_node: Syntax | None = None
            if cred_made is not None and cred_made[0].id in f.token_providers:
                cred_node, cred_dotted = f.token_providers[cred_made[0].id]
            else:
                cred_node = cred_made[0] if cred_made is not None else None
                cred_dotted = (
                    _dotted(_ref(f, _called(cred_made[0]), cred_made[1]))
                    if cred_made is not None
                    else ""
                )
            if cred_node is not None and _tracked_client(cred_dotted) is not None:
                ep_expr = opt_pairs.get(ep_prop) or (
                    _at(arguments, ep_pos) if ep_pos is not None else None
                )
                ep_texts, _ = _js_scope_strings(
                    f, ep_expr, opts[1] if ep_prop in opt_pairs and opts is not None else scope
                )
                for ep_text in ep_texts[:1]:
                    ep_host = (
                        urllib.parse.urlparse(ep_text).hostname or ep_text
                        if "://" in ep_text
                        else ep_text.split("/", 1)[0]
                    ).lower()
                    if ep_host and _HOST.fullmatch(ep_host):
                        f.entra_scopes.setdefault(cred_node.id, []).append(
                            (f"https://{ep_host}/.default", resource_label, node, scope)
                        )
    for node, scope in f.calls:
        root, names = _chain(_called(node))
        made = _made(root, scope) if names else None
        here = (
            made is not None
            and made[0].id not in f.sessions
            and _tracked_client(_dotted(_ref(f, _called(made[0]), made[1]))) is not None
        )
        if here:
            f.uses.setdefault(made[0].id, []).append((".".join(names), node, scope))  # type: ignore[index]
        ref = _ref(f, root, scope) if names and root is not None else None
        if ref is not None and ref[0] is not None:
            # A call on a name that comes from another module: the linker knows whether that module is a file of
            # this repository, and whether it makes a client under the name (`crossfile.py`).
            use_scopes: tuple[str, ...] = ()
            if names and names[-1] in _ENTRA_TOKEN_CALLS:
                parsed_scopes, _ = _entra_call_scopes(f, names[-1], node, scope)
                use_scopes = tuple(s for s, _, _ in parsed_scopes)
            f.facts.client_uses.append(
                ClientUse(
                    f.repository,
                    f.rel,
                    node.start_point[0] + 1,
                    "javascript",
                    ref[0],
                    ref[1][0] if ref[1] else "",
                    (*ref[1][1:], *names),  # what stands between the imported name and the call
                    tuple(_routes_at(f, scope)),
                    use_scopes,
                )
            )
    for node, scope in f.assigns:
        # `instance.defaults.headers.common["Authorization"] = ...`, as a subscript or as a property.
        left, right = _part(node, "left"), _part(node, "right")
        if left.type not in ("subscript_expression", "member_expression"):
            continue
        written_name = (
            _field(left, "index")
            if left.type == "subscript_expression"
            else _part(left, "property")
        )
        header = (
            None
            if written_name is None
            else _str(written_name)
            if written_name.type == "property_identifier"
            else _text(written_name)
        )
        root, names = _chain(_part(left, "object"))
        made = (
            _made(root, scope)
            if header is not None and is_key_header(header) and names in DEFAULT_HEADERS
            else None
        )
        target_session = f.sessions.get(made[0].id) if made is not None else None
        if target_session is not None:
            target_session.keys.append((f"headers[{header}]", right, scope))


def _session_keys(f: _File, raw_keys: list[tuple[str, Syntax, _Scope]]) -> tuple[SessionKey, ...]:
    """Convert raw `(label, expr, scope)` pairs into AST-free `SessionKey` records without mutating `f.facts`."""
    out: list[SessionKey] = []
    for label, value, value_scope in raw_keys:
        traced = _trace(f, value, value_scope, in_header=True)
        if traced == "empty":
            continue
        if traced == "literal":
            out.append(SessionKey(label, "literal"))
        elif isinstance(traced, tuple):
            out.append(SessionKey(label, "read", traced[0], traced[1]))
        else:
            out.append(SessionKey(label, "unresolved"))
    return tuple(out)


def _build_session_form(
    f: _File,
    library: str,
    tail: str,
    method: str,
    url: tuple[Syntax | None, _Scope],
    options: tuple[Syntax, _Scope] | None,
    sent_apart: list[tuple[str, Syntax, _Scope]] | None = None,
) -> SessionCallForm:
    """Extract one `SessionCallForm` for a candidate cross-file HTTP session call."""
    _, bases, query, _, _, bodies = HTTP_LIBS[library]
    text, in_query = _url(*url)
    own = [*_keys_in(f, options, query, bodies), *(sent_apart or []), *in_query]
    _, opaque_auth = _auth_in(f, options)
    opaque_headers = _opaque_headers(f, options)
    base_override: str | None = None
    if options is not None:
        given = _pairs(f, options[0])
        for name in bases:
            if name in given:
                base_override = _url(given[name], options[1])[0] or ""
    return SessionCallForm(
        library,
        tail,
        method,
        text,
        base_override,
        _session_keys(f, own),
        opaque_headers,
        opaque_auth,
    )


def _session_call_forms(
    f: _File,
    node: Syntax,
    scope: _Scope,
    call: tuple[str, ...],
    has_member_tail: bool,
) -> tuple[SessionCallForm, ...]:
    """Extract library-specific `SessionCallForm` entries for a candidate imported HTTP session call."""
    forms: list[SessionCallForm] = []
    args = _arguments(node)
    first = _at(args, 0)
    if call and call[-1] in VERBS:
        tail = call[-1]
        for lib, (body_first, _, _, _, _, _) in HTTP_LIBS.items():
            options = _object(f, _at(args, 2 if tail in body_first else 1), scope)
            sent_apart = _sent_body(f, _at(args, 1), scope) if tail in body_first else []
            forms.append(
                _build_session_form(f, lib, tail, tail.upper(), (first, scope), options, sent_apart)
            )
    elif call and call[-1] == "request":
        for lib, (_, _, _, _, whole, _) in HTTP_LIBS.items():
            if whole:
                config = _object(f, first, scope)
                if config is not None:
                    forms.append(
                        _build_session_form(
                            f,
                            lib,
                            "request",
                            _method_in(f, config, first),
                            (_pairs(f, config[0]).get("url"), config[1]),
                            config,
                        )
                    )
    if not call or (not has_member_tail and len(call) == 1):
        for lib, (_, _, _, _, whole, _) in HTTP_LIBS.items():
            config = _object(f, first, scope) if whole else None
            if config is not None:
                forms.append(
                    _build_session_form(
                        f,
                        lib,
                        "",
                        _method_in(f, config, first),
                        (_pairs(f, config[0]).get("url"), config[1]),
                        config,
                    )
                )
            else:
                written = _at(args, 1)
                options = _object(f, written, scope)
                forms.append(
                    _build_session_form(
                        f,
                        lib,
                        "",
                        _method_in(f, options, written),
                        (first, scope),
                        options,
                    )
                )
    return tuple(forms)


def _export_sessions(f: _File) -> None:
    """Record exported HTTP sessions and candidate calls on imported sessions for `crossfile.py`."""
    for node_id, session in f.sessions.items():
        exported_names = sorted(f.made.get(node_id, ()))
        if not exported_names:
            continue
        keys = _session_keys(f, session.keys)
        for exported in exported_names:
            f.facts.sessions_made.append(
                SessionMade(
                    f.repository,
                    f.rel,
                    exported,
                    f"{session.library}.{session.maker}()",
                    session.library,
                    session.base,
                    keys,
                    session.opaque_headers,
                    session.opaque_auth,
                )
            )
    for node, scope in f.calls:
        if node.type != "call_expression":
            continue
        root, names = _chain(_called(node))
        ref = _ref(f, root, scope) if root is not None else None
        if ref is None or ref[0] is None:
            continue
        call = (*ref[1][1:], *names)
        forms = _session_call_forms(f, node, scope, call, has_member_tail=bool(ref[1]))
        if forms:
            f.facts.session_uses.append(
                SessionUse(
                    f.repository,
                    f.rel,
                    node.start_point[0] + 1,
                    "javascript",
                    ref[0],
                    ref[1][0] if ref[1] else "",
                    call,
                    tuple(_routes_at(f, scope)),
                    forms,
                )
            )


# --- The walk -----------------------------------------------------------------------------------------------


def _pattern_names(pattern: Syntax) -> list[Syntax]:
    """Every name a pattern binds."""
    found: list[Syntax] = []
    work = [pattern]
    while work:
        node = work.pop()
        kind = node.type
        if kind in ("identifier", "shorthand_property_identifier_pattern"):
            found.append(node)
        elif kind in ("object_pattern", "array_pattern", "rest_pattern", "formal_parameters"):
            work += _named(node)
        else:
            inner = _field(
                node,
                {
                    "pair_pattern": "value",
                    "assignment_pattern": "left",
                    "object_assignment_pattern": "left",
                }.get(kind, "pattern"),
            )
            if inner is not None:
                work.append(inner)
    return found


def _taken(pattern: Syntax) -> list[tuple[str | None, Syntax]]:
    """What an object pattern takes: each property's name (None when it is computed, or the rest) and what it is bound to."""
    found: list[tuple[str | None, Syntax]] = []
    for child in _named(pattern):
        target = (
            (_field(child, "left") or child) if child.type == "object_assignment_pattern" else child
        )
        if target.type == "shorthand_property_identifier_pattern":
            found.append((_str(target), target))
        elif child.type == "pair_pattern":
            key, value = _field(child, "key"), _field(child, "value")
            if value is not None and value.type == "assignment_pattern":
                value = _field(value, "left") or value
            name = (
                None
                if key is None
                else _str(key)
                if key.type == "property_identifier"
                else _text(key)
            )
            found.append((name, value if value is not None else child))
        else:
            found.append((None, child))
    return found


def _bind_pattern(
    f: _File, pattern: Syntax, value: Syntax, path: tuple[str, ...], scope: _Scope
) -> None:
    """Bind identifiers in `pattern` (including nested object patterns) to `(value, (*path, key))`."""
    for key, target in _taken(pattern):
        if key is not None and target.type in (
            "identifier",
            "shorthand_property_identifier_pattern",
        ):
            f.targets.add(target.id)
            scope.bind(_str(target), (value, (*path, key)))
        elif key is not None and target.type == "object_pattern":
            _bind_pattern(f, target, value, (*path, key), scope)
        else:
            for bound in _pattern_names(target):
                scope.bind(_str(bound), None)


def _bind(f: _File, node: Syntax, scope: _Scope) -> None:
    """One declarator: what each name it binds was given."""
    name, value = _part(node, "name"), _field(node, "value")
    if value is None or node.has_error or name.type not in ("identifier", "object_pattern"):
        for bound in _pattern_names(name):
            scope.bind(_str(bound), None)
    elif name.type == "identifier":
        f.targets.add(name.id)
        scope.bind(_str(name), (value, ()))
    else:
        f.destructured.append((name, value, scope))
        _bind_pattern(f, name, value, (), scope)


def _import(f: _File, node: Syntax) -> None:
    source = _text(_field(node, "source"))
    if not source or len(source) > 200:
        return
    if source == "dotenv/config":
        f.facts.local_env_loaders.setdefault(f.repository, set()).add(
            f.evidence(node, READER_ENV, "dotenv/config")
        )
    for clause in _named(node):
        for part in _named(clause) if clause.type == "import_clause" else []:
            if part.type == "identifier":
                f.imports[_str(part)] = (source, ())
            if part.type == "namespace_import":
                f.namespaces.update(_str(inner) for inner in _named(part))
            for inner in _named(part) if part.type in ("namespace_import", "named_imports") else []:
                name = _part(inner, "name")  # of `* as name`, the name itself
                f.imports[_str(_field(inner, "alias") or name)] = (
                    source,
                    () if inner.type == "identifier" else (_str(name),),
                )


def _give(scope: _Scope, name: str, given: Binding | None) -> None:
    """An assignment to a name: its one binding when nothing bound it before, and otherwise one binding too many."""
    found = scope.find(name)
    if found is None:
        scope.bind(name, given)
    else:
        found[0].bound[name] = None


def _gather(f: _File, root: Syntax) -> None:
    """Visit every node once with the scope it is in, and note what is bound, called, read and declared.

    Names are bound before anything is resolved, so a name may be used above the line that gives it.
    """
    module = f.module
    work: list[tuple[Syntax, _Scope]] = [(root, module)]
    while work:
        node, scope = work.pop()
        kind = node.type
        inner = scope
        if kind in OPAQUE:
            if kind == "import_statement":
                _import(f, node)
            continue
        if kind == "variable_declarator":
            _bind(f, node, scope)
        elif kind == "assignment_expression":
            f.assigns.append((node, scope))
            # What is assigned to is not read: the left side itself, and each place a pattern on the left writes to.
            writes = [_part(node, "left")]
            while writes:
                written_to = writes.pop()
                f.targets.add(written_to.id)
                if written_to.type in ("object_pattern", "array_pattern", "rest_pattern"):
                    writes += _named(written_to)
                elif written_to.type in (
                    "pair_pattern",
                    "assignment_pattern",
                    "object_assignment_pattern",
                ):
                    # What a pattern writes to; the value it falls back on is read like any other.
                    writes.append(
                        _part(written_to, "value" if written_to.type == "pair_pattern" else "left")
                    )
        elif kind in ("augmented_assignment_expression", "update_expression"):
            target = _field(node, "left") or _part(node, "argument")
            if target.type == "identifier":
                f.rebound.append((_str(target), scope))
            else:
                f.touched.append((target, scope))
        elif kind == "unary_expression" and _part(node, "operator").type == "delete":
            f.touched.append((_part(node, "argument"), scope))
            f.targets.add(_part(node, "argument").id)  # and what is deleted is not read
        elif kind == "class_body":
            f.class_methods.update(
                child.id for child in node.named_children if child.type == "method_definition"
            )
        elif kind == "class_static_block":
            inner = _Scope(scope, "static")
        elif kind in ("for_in_statement", "catch_clause"):
            # `catch {` binds nothing, and then the clause itself is looked at as a pattern and holds none.
            for bound in _pattern_names(_field(node, "left") or _field(node, "parameter") or node):
                scope.bind(_str(bound), None)
        elif kind in ("internal_module", "module"):
            inner = _Scope(scope, "function")  # a TypeScript namespace: its names are its own
        elif kind in FUNCTIONS:
            name = _field(node, "name")
            if (
                kind in ("function_declaration", "generator_function_declaration")
                and name is not None
            ):
                scope.bind(_str(name), (node, ()))
            static = any(child.type == "static" for child in node.children)
            # Only a method written in a class body has that class's `this`: an object written inside a class has its own.
            role = (
                "arrow"
                if kind == "arrow_function"
                else "function"
                if node.id not in f.class_methods
                else "static"
                if static
                else "method"
            )
            inner = _Scope(scope, role, node.id)
            f.scopes[node.id] = inner
            if kind in ("function_expression", "generator_function") and name is not None:
                inner.bind(
                    _str(name), None
                )  # inside itself, a function expression's own name is that function
            parameters = _field(node, "parameters") or _field(node, "parameter")
            for bound in _pattern_names(parameters) if parameters is not None else []:
                inner.bind(_str(bound), None)
            for parameter in _named(parameters) if parameters is not None else []:
                default_pat = (
                    _field(parameter, "left")
                    if parameter.type == "assignment_pattern"
                    else _field(parameter, "pattern")
                    if parameter.type in PARAMETERS
                    else None
                )
                default_val = (
                    _field(parameter, "right")
                    if parameter.type == "assignment_pattern"
                    else _field(parameter, "value")
                    if parameter.type in PARAMETERS
                    else None
                )
                if (
                    default_pat is not None
                    and default_val is not None
                    and default_pat.type in ("identifier", "object_pattern")
                ):
                    f.param_defaults.append((default_pat, default_val, inner, scope))
                declared = _type_name(parameter) if parameter.type in PARAMETERS else ""
                names = _pattern_names(parameter) if parameter.type in PARAMETERS else []
                if (
                    declared
                    and len(names) == 1
                    and _part(parameter, "pattern").type == "identifier"
                ):
                    inner.types[_str(names[0])] = declared
                # TypeScript: `constructor(private client: Client)` makes a field that something else fills.
                if (
                    kind == "method_definition"
                    and parameter.type in PARAMETERS
                    and any(
                        child.type in ("accessibility_modifier", "readonly", "override_modifier")
                        for child in parameter.children
                    )
                ):
                    for bound in names:
                        scope.member(_str(bound), scope, None)
                        scope.member_types[_str(bound)] = declared
        elif kind in CLASSES:
            if kind != "class":
                scope.bind(_str(_part(node, "name")), (node, ()))
            inner = _Scope(scope, "class")
            own_name = _field(node, "name")
            if kind == "class" and own_name is not None:
                inner.bind(_str(own_name), None)  # likewise a class expression's
            f.classes.append((node, inner, scope))
        elif kind in ("field_definition", "public_field_definition"):
            name, value = _field(node, "property") or _field(node, "name"), _field(node, "value")
            # A static field is the class's own, not one an instance has.
            if (
                name is not None
                and value is not None
                and name.type == "property_identifier"
                and not any(child.type == "static" for child in node.children)
            ):
                scope.member(_str(name), scope, (value, ()))
            if name is not None and name.type in FIELD_NAMES:
                scope.member_types[_str(name)] = _type_name(
                    node
                )  # a field something else fills is still what it is declared as
        elif kind in MADE:
            f.calls.append((node, scope))
            f.targets.add(
                _called(node).id
            )  # `process.env.hasOwnProperty(...)` calls a method, and reads no variable of that name
        elif kind in ("member_expression", "subscript_expression"):
            f.members.append((node, scope))
        elif kind == "binary_expression" and _part(node, "operator").type == "in":
            f.in_checks.append((node, scope))
        elif kind == "spread_element":
            f.spreads.append((node, scope))
        elif kind in NAMES:
            if scope.parent is not None:
                f.names.append((node, scope))
        elif kind == "export_statement":
            declaration = _field(node, "declaration")
            if scope is module:
                f.exporting.append(node)
            if declaration is not None:
                f.decorated[declaration.id] = _decorators(node)
                if scope is module:
                    f.exports.append((node, scope))
        work.extend((child, inner) for child in node.named_children)

    for default_pat, default_val, inner_scope, outer_scope in f.param_defaults:
        dotted = _dotted(_ref(f, default_val, outer_scope))
        if dotted in ENV_OBJECTS or dotted in ("process", "globalThis.process"):
            if default_pat.type == "identifier":
                inner_scope.bound[_str(default_pat)] = (default_val, ())
            else:
                _bind_pattern(f, default_pat, default_val, (), inner_scope)
                f.destructured.append((default_pat, default_val, inner_scope))

    for node, scope in f.assigns:
        left = _part(node, "left")
        given: Binding | None = None if node.has_error else (_part(node, "right"), ())
        if left.type == "identifier":
            _give(scope, _str(left), given)
        elif left.type in ("object_pattern", "array_pattern"):
            for bound in _pattern_names(left):
                _give(scope, _str(bound), None)
        else:
            owner = (
                _class_of(scope)
                if left.type == "member_expression" and _part(left, "object").type == "this"
                else None
            )
            if owner is not None and _part(left, "property").type == "property_identifier":
                owner.member(
                    _str(_part(left, "property")), scope, given
                )  # its value is written here, in this method
    for name_text, scope in f.rebound:
        _give(scope, name_text, None)
    # With every name bound: which object literals are written to again, and where.
    for target, scope in [*((_part(node, "left"), scope) for node, scope in f.assigns), *f.touched]:
        _rewrite(f, target, scope)
    for node, scope in f.calls:
        arguments = _arguments(node)
        if (
            arguments
            and node.type == "call_expression"
            and _dotted(_ref(f, _called(node), scope)) in REWRITERS
        ):
            literal = _literal(arguments[0], scope)
            if literal is not None:
                f.rewritten[literal.id] = None


def _exported(f: _File) -> None:
    """What the top of the file gives other files: each thing it makes under the names it exports, and what it hands on.

    `export const a = ...`, `export { a, a as b }`, `export default a` and `export default new X()`
    export what the file makes. `export { a } from "./x"`, `export * from "./x"`, and an import
    exported again hand on what another module makes: the linker follows those.
    """
    names: dict[
        str, set[str]
    ] = {}  # by the name a thing has in this file: the names it is exported under
    handed: dict[str, list[tuple[str, str]]] = {}
    for node in f.exporting:
        source = _text(_field(node, "source"))
        clause = next((part for part in _named(node) if part.type == "export_clause"), None)
        declaration, value = _field(node, "declaration"), _field(node, "value")
        for specifier in _named(clause) if clause is not None else ():
            name = _str(_part(specifier, "name"))
            alias = _str(_field(specifier, "alias") or _part(specifier, "name"))
            if source:
                handed.setdefault(alias, []).append((source, name))
            else:
                names.setdefault(name, set()).add(alias)
        if (
            source
            and clause is None
            and not any(p.type == "namespace_export" for p in _named(node))
        ):
            handed.setdefault("*", []).append((source, "*"))
        for declarator in (
            _named(declaration)
            if declaration is not None
            and declaration.type in ("lexical_declaration", "variable_declaration")
            else ()
        ):
            name_node = _field(declarator, "name")
            if name_node is not None and name_node.type == "identifier":
                names.setdefault(_str(name_node), set()).add(_str(name_node))
        if value is not None and _unwrap(value).type in NAMES:
            names.setdefault(_str(_unwrap(value)), set()).add("default")
        elif value is not None and _unwrap(value).type in MADE:
            f.made.setdefault(_unwrap(value).id, set()).add("default")
    for name, exported in names.items():
        bound = f.module.bound.get(name)
        # What the name was given: a call or `new` itself, or another name of the file that was given one.
        made = _made(bound[0], f.module) if bound is not None and not bound[1] else None
        if made is not None:
            f.made.setdefault(made[0].id, set()).update(exported)
        elif name in f.imports and name not in f.namespaces:
            # An import exported again: the name there, or the module's default export.
            module, path = f.imports[name]
            for alias in sorted(exported):
                handed.setdefault(alias, []).append((str(module), path[0] if path else "default"))
    if handed:
        f.facts.handed_on[(f.repository, f.rel)] = handed


def _sound(node: Syntax) -> bool:
    """Whether a call can be read: no syntax error in it, other than inside a function written among its arguments."""
    if not node.has_error:
        return True
    arguments = _field(node, "arguments")
    if _called(node).has_error or arguments is None:
        return False
    return all(
        child.type in FUNCTIONS or not (child.has_error or child.is_missing)
        for child in arguments.children
    )


def _read_tree(f: _File, grammar: Language, data: bytes) -> None:
    tree = Parser(grammar).parse(data)
    root = tree.root_node
    if root.has_error:
        f.facts.notes.add(Note(f.rel, "javascript-partly-parsed", PARTLY_PARSED))
    _gather(f, root)
    _exported(f)
    f.calls = [(node, scope) for node, scope in f.calls if _sound(node)]
    f.assigns = [(node, scope) for node, scope in f.assigns if not node.has_error]
    _find_routes(f)
    _find_nest(f)
    _find_next(f)
    _find_headers(f)
    _find_carriers(f)
    for node, scope in f.calls:
        _schema(f, node, scope)
    _export_sessions(f)
    for node, scope in f.calls:
        _call(f, node, scope)
    for node, scope in f.members:
        found = _source(f, node, scope) if node.id not in f.targets and not node.has_error else None
        if found is not None:
            _read(f, node, scope, found)

    def _read_destructured(pattern: Syntax, base_ref: Ref | None, scope: _Scope) -> None:
        where = ENV_OBJECTS.get(_dotted(base_ref))
        for key, target in _taken(pattern):
            if where:
                if target.type != "rest_pattern":
                    _read(f, target, scope, _env_named(f, where, key))
            elif key is not None and target.type == "object_pattern" and base_ref is not None:
                _read_destructured(target, (base_ref[0], (*base_ref[1], key)), scope)

    for pattern, value, scope in f.destructured:
        # `const { NAME, OTHER: other } = process.env` and `const { env: { NAME } } = process` read each name taken.
        _read_destructured(pattern, _ref(f, value, scope), scope)
    for node, scope in f.in_checks:
        where = ENV_OBJECTS.get(_dotted(_ref(f, _part(node, "right"), scope)))
        if where:
            _read(f, node, scope, _env_named(f, where, _text(_part(node, "left"))))
    for node, scope in f.spreads:
        arg = next(iter(_named(node)), None)
        where = ENV_OBJECTS.get(_dotted(_ref(f, arg, scope))) if arg is not None else None
        if where:
            _read(f, node, scope, (READER_ENV, None, f"{{ ...{where} }}"))
    for node, scope in f.names if f.routes else ():
        # A route that uses a name given a secret elsewhere (a module constant) reads that secret too.
        served = _routes_at(f, scope)
        traced = _follow(f, node, scope) if served and node.id not in f.targets else None
        if traced is not None and traced[1] is not None:
            for served_route, via in served:
                f.facts.edge(
                    Edge(
                        f.facts.node(served_route),
                        f.facts.node(traced[1]),
                        "reads",
                        "",
                        attrs(how=via),
                    ),
                    f.evidence(node, READER_ROUTE, f"{_str(node)} = <{traced[2]}>"),
                )


def _on_own_stack(size: int, work: Callable[[], None]) -> bool:
    """Run `work` on a thread with a stack of `size` bytes and wait for it. False when no such thread could be started."""
    failed: list[BaseException] = []

    def run() -> None:
        try:
            work()
        except BaseException as error:
            # Let go of the syntax tree here, on the large stack, and not wherever the error ends up.
            traceback.clear_frames(error.__traceback__)
            failed.append(error)

    previous = threading.stack_size(size)
    try:
        thread = threading.Thread(target=run, name="keylineage-javascript")
        thread.start()
    except RuntimeError:
        return False
    finally:
        threading.stack_size(previous)
    thread.join()
    if failed:
        raise failed[0]
    return True


def read(rel: str, text: str, repository: str, facts: Facts) -> None:
    """Parse a JS/TS file on a dedicated stack and record env, store, route, and sink facts.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        repository: The repository the file belongs to.
        facts: The facts to record what is read in.
    """
    name = posixpath.basename(rel).lower()
    if name.endswith(DECLARATIONS):
        return  # types only: nothing in it runs
    if name.endswith(MINIFIED) or any(len(line) > MAX_LINE for line in text.split("\n")):
        facts.notes.add(
            Note(
                rel,
                "javascript-minified",
                "looks built or minified, so it was not parsed; line patterns still apply",
            )
        )
        return
    grammar = GRAMMARS[posixpath.splitext(name)[1]]
    data = text.encode("utf-8")
    megabyte = 1024 * 1024
    stack = max(MIN_STACK_BYTES, -(-len(data) * STACK_BYTES_PER_INPUT_BYTE // megabyte) * megabyte)
    if not _on_own_stack(stack, lambda: _read_tree(_File(rel, repository, facts), grammar, data)):
        facts.notes.add(
            Note(
                rel,
                "javascript-not-parsed",
                "no thread with a large enough stack could be started; line patterns still apply",
            )
        )
