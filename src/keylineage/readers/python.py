"""Python code: where a secret is read, and which provider or host it is then sent to.

Three things are read, all from the syntax tree and never by running anything:

- **Reads.** `os.environ["NAME"]`, `os.environ.get`, `os.getenv`; `dbutils.secrets.get`; boto3's
  `get_secret_value` and `get_parameter(..., WithDecryption=True)`; hvac's KV reads; Azure's
  `SecretClient(...).get_secret`. A name that is not a literal is listed as unresolved.
- **Where a key goes.** A call that makes a known client (`Pinecone(api_key=...)`,
  `OpenAI(api_key=...)`, ...) or an HTTP call with a literal URL and a key in its headers. The
  key argument is followed back to a read: in the call itself, or through one variable assigned
  once in the same function or at module level. Anything further is unresolved, not guessed.
- **A literal passed as a key.** Recorded as a value in the code, by place only.
- **Settings classes.** A class of the file that inherits from pydantic's `BaseSettings` reads
  each of its fields from the environment, under the name the class's own rule gives: a prefix,
  an alias, any letter case unless it says otherwise, and the fields of a model of the file
  under a nested delimiter. `settings.field` is then followed like any other read.
- **A client's own default.** A known client made with no key reads one from the environment
  by a name its library fixes (`OpenAI()` reads `OPENAI_API_KEY`).

No text of an argument is ever quoted: evidence names the call and the parameter. The tables of
clients and of their defaults, and the settings rule, were read from each library's source on
2026-11-27 (the versions are in the README). Each entry names the import path, so a wrong one is
a miss, never a wrong provider.

A file the parser refuses, or nests too deeply to parse, is noted and skipped.
"""

from __future__ import annotations

import ast
import re
import sys
import urllib.parse
import warnings

from ..lines import LineIndex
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
    Unresolved,
    attrs,
    aws_parameter,
    aws_secret,
    azure_secret,
    bounded,
    databricks_secret,
    file_node,
    pinecone_index,
    vault_mount,
)
from .written import KV_NAME, KV_VAULT_URL

READER_ENV = "python.env-read"
READER_STORE = "python.store-read"
READER_KEY = "python.key-sent"
READER_ROUTE = "python.route"
READER_SETTINGS = "python.settings-read"
READER_DEFAULT = "python.default-read"

MAX_HOPS = 4
MAX_DOTTED = 12
MAX_NESTED = 3  # how many models deep the names under a nested delimiter are written out

_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}")
_PLAIN = re.compile(r"[A-Za-z0-9_.@-]{1,128}")
_AWS_ID = re.compile(r"[A-Za-z0-9/_+=.@:][A-Za-z0-9/_+=.@:-]{0,2047}")
_PATH = re.compile(r"[A-Za-z0-9_./-]{1,400}")
_LONE_CR = re.compile(r"\r(?!\n)")
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")

# import path of the callable -> (provider, the parameters that carry the key, its position if it may be positional)
CLIENTS: dict[str, tuple[str, tuple[str, ...], int | None]] = {
    "pinecone.Pinecone": ("pinecone", ("api_key",), 0),
    "pinecone.grpc.PineconeGRPC": ("pinecone", ("api_key",), 0),
    "openai.OpenAI": ("openai", ("api_key",), None),
    "openai.AsyncOpenAI": ("openai", ("api_key",), None),
    "openai.AzureOpenAI": ("azure-openai", ("api_key",), None),
    "openai.AsyncAzureOpenAI": ("azure-openai", ("api_key",), None),
    "anthropic.Anthropic": ("anthropic", ("api_key", "auth_token"), None),
    "anthropic.AsyncAnthropic": ("anthropic", ("api_key", "auth_token"), None),
    "langsmith.Client": ("langsmith", ("api_key",), None),
    "slack_sdk.WebClient": ("slack", ("token",), 0),
    "slack_sdk.web.async_client.AsyncWebClient": ("slack", ("token",), 0),
    "twilio.rest.Client": ("twilio", ("password",), 1),
    "sendgrid.SendGridAPIClient": ("sendgrid", ("api_key",), 0),
    "huggingface_hub.InferenceClient": ("huggingface", ("token", "api_key"), None),
    "huggingface_hub.AsyncInferenceClient": ("huggingface", ("token", "api_key"), None),
    "huggingface_hub.HfApi": ("huggingface", ("token",), None),
    "huggingface_hub.login": ("huggingface", ("token",), 0),
    "databricks.sdk.WorkspaceClient": ("databricks", ("token",), None),
    "snowflake.connector.connect": ("snowflake", ("password",), None),
    "stripe.StripeClient": ("stripe", ("api_key",), 0),
}
# a module attribute that a library reads its key from, when code assigns to it
KEY_ATTRIBUTES = {"stripe.api_key": "stripe", "openai.api_key": "openai"}
# The calls on a Pinecone client that open an index: `Index` and `IndexAsyncio`, and `index` in newer SDKs; the
# index's name is the first argument and its host the second, or either by keyword ("Target an index", 2026-12-01).
PINECONE_OPENS = frozenset({"Index", "index", "IndexAsyncio"})

# What a client reads from the environment when it is made with no key: each name, with the arguments that keep it
# from being read. The first name is the one the library documents; the others are read as well, or instead.
_OPENAI = (("OPENAI_API_KEY", ("workload_identity", "provider")),)
_AZURE_OPENAI = tuple(
    (name, ("azure_ad_token", "azure_ad_token_provider"))
    for name in ("AZURE_OPENAI_API_KEY", "AZURE_OPENAI_AD_TOKEN")
)
_ANTHROPIC = tuple(
    (name, ("credentials", "config", "profile"))
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
)
_HUGGING_FACE = (("HF_TOKEN", ()), ("HUGGING_FACE_HUB_TOKEN", ()))
DEFAULTS: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = {
    "openai.OpenAI": _OPENAI,
    "openai.AsyncOpenAI": _OPENAI,
    "openai.AzureOpenAI": _AZURE_OPENAI,
    "openai.AsyncAzureOpenAI": _AZURE_OPENAI,
    "anthropic.Anthropic": _ANTHROPIC,
    "anthropic.AsyncAnthropic": _ANTHROPIC,
    "pinecone.Pinecone": (("PINECONE_API_KEY", ()),),
    "pinecone.grpc.PineconeGRPC": (("PINECONE_API_KEY", ()),),
    "langsmith.Client": (("LANGSMITH_API_KEY", ()), ("LANGCHAIN_API_KEY", ())),
    "twilio.rest.Client": (("TWILIO_AUTH_TOKEN", ("credential_provider", "environment")),),
    "sendgrid.SendGridAPIClient": (("SENDGRID_API_KEY", ()),),
    "huggingface_hub.InferenceClient": _HUGGING_FACE,
    "huggingface_hub.AsyncInferenceClient": _HUGGING_FACE,
    "huggingface_hub.HfApi": _HUGGING_FACE,
    "databricks.sdk.WorkspaceClient": (
        ("DATABRICKS_TOKEN", ("config",)),
        ("DATABRICKS_CLIENT_SECRET", ("config", "client_secret")),
        ("DATABRICKS_PASSWORD", ("config", "password")),
        ("ARM_CLIENT_SECRET", ("config", "azure_client_secret")),
        ("GOOGLE_CREDENTIALS", ("config", "google_credentials")),
    ),
}

# What a class inherits from to read its fields from the environment -> the pydantic whose rule it reads them by.
# `pydantic.BaseSettings` exists in pydantic 1 only: in pydantic 2 the class is pydantic-settings' own.
SETTINGS_BASES = {
    "pydantic_settings.BaseSettings": 2,
    "pydantic_settings.main.BaseSettings": 2,
    "pydantic.BaseSettings": 1,
    "pydantic.env_settings.BaseSettings": 1,
    "pydantic.v1.BaseSettings": 1,
    "pydantic.v1.env_settings.BaseSettings": 1,
}
MODEL_BASES = frozenset(
    {
        "pydantic.BaseModel",
        "pydantic.main.BaseModel",
        "pydantic.v1.BaseModel",
        "pydantic.v1.main.BaseModel",
    }
)
FIELD_MAKERS = frozenset(
    {"pydantic.Field", "pydantic.fields.Field", "pydantic.v1.Field", "pydantic.v1.fields.Field"}
)
ALIAS_CHOICES = frozenset({"pydantic.AliasChoices", "pydantic.aliases.AliasChoices"})
ALIAS_PATH = frozenset({"pydantic.AliasPath", "pydantic.aliases.AliasPath"})
COMPUTED = object()  # in a class's configuration: a value that is not written out
# what a value is still itself after: text without its white space, and a pydantic secret taken out of its wrapper
UNWRAPPED = ("strip", "get_secret_value")

VERBS = ("get", "post", "put", "patch", "delete", "head", "options")
HTTP_CALLS = frozenset(
    f"{module}.{verb}" for module in ("requests", "httpx") for verb in (*VERBS, "request")
)
# what makes an object that carries headers from one call to the next
SESSIONS = frozenset({"requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient"})
KEY_HEADERS = frozenset({"authorization", "x-api-key", "api-key", "apikey", "x-auth-token"})
# by name, in a query or a body: a key, a token, and what an OAuth token request sends (Adobe IMS's `/ims/token/v3`, for one)
KEY_PARAMS = frozenset(
    {
        "api_key",
        "apikey",
        "api-key",
        "access_token",
        "token",
        "client_secret",
        "refresh_token",
        "client_assertion",
    }
)
# where a call's body is given, by keyword: a form, or JSON
BODIES = ("data", "json")
# what makes a group of routes, and the argument that puts a path in front of each
ROUTERS = {"APIRouter": "prefix", "Blueprint": "url_prefix"}
DEPENDS = ("Depends", "Security")
MAX_DEPENDS = 3

_URL_PATH = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/{}-]{0,400}")
_METHOD = re.compile(r"[A-Z]{1,12}")


def provider(name: str) -> Node:
    """Create a `provider` sink node for canonical service `name`.

    Args:
        name: The canonical name of the service, such as `openai`.

    Returns:
        The `provider` node.
    """
    return Node(f"provider:{name}", "provider", attrs(name=name))


def host(name: str) -> Node:
    """Create a `host` sink node for lowercase hostname `name`.

    Args:
        name: The host name, in lower case.

    Returns:
        The `host` node.
    """
    return Node(f"host:{name.lower()}", "host", attrs(name=name.lower()))


def endpoint(method: str, host_name: str, path: str) -> Node:
    """One endpoint of someone's API: a method, a host and a path, with `{}` where the code computes a part.

    Args:
        method: The HTTP method.
        host_name: The host the endpoint is on.
        path: The path, with `{}` where the code computes a part of it.

    Returns:
        The endpoint's node.
    """
    return Node(
        f"endpoint:{method}:{host_name}{path}",
        "endpoint",
        attrs(method=method, host=host_name, path=path),
    )


def operation(provider_name: str, call: str) -> Node:
    """One call on a provider's client, such as `chat.completions.create`.

    Args:
        provider_name: The provider whose client is called.
        call: The call, such as `chat.completions.create`.

    Returns:
        The operation's node.
    """
    return Node(
        f"operation:{provider_name}:{call}", "operation", attrs(provider=provider_name, call=call)
    )


def route(repository: str, method: str, path: str) -> Node:
    """One route of our own API, as its decorator declares it.

    Args:
        repository: The repository the route is in.
        method: The HTTP method the route declares.
        path: The path the route declares.

    Returns:
        The route's node.
    """
    return Node(
        f"route:{repository}:{method}:{path}",
        "route",
        attrs(repository=repository, method=method, path=path),
    )


def env(repository: str, name: str) -> Node:
    """An environment variable as code names it. It joins to what binds that name in the same repository.

    Args:
        repository: The repository the code is in.
        name: The environment variable's name.

    Returns:
        The environment variable's node.
    """
    return Node(f"env:{repository}:{name}", "env", attrs(repository=repository, name=name))


class _Scope:
    def __init__(self, parent: _Scope | None, owner: ast.AST | None = None) -> None:
        self.parent = parent
        self.owner = owner  # the function this scope is the body of, if it is one
        # name -> the one expression it was assigned, or None when it is bound more than once or otherwise
        self.bound: dict[str, ast.expr | None] = {}
        self.once: set[str] = set()  # the names bound exactly once here
        self.typed: dict[
            str, ast.expr
        ] = {}  # a parameter bound nowhere else: what it is annotated as

    def bind(self, name: str, value: ast.expr | None, annotation: ast.expr | None = None) -> None:
        if name in self.bound:
            self.spoil(name)
            return
        self.bound[name] = value
        self.once.add(name)
        if annotation is not None:
            self.typed[name] = annotation

    def spoil(self, name: str) -> None:
        """A name bound again, here or from a function that says it rebinds it: what it holds is no longer known."""
        self.bound[name] = None
        self.once.discard(name)
        self.typed.pop(name, None)

    def home(self, name: str) -> _Scope:
        """The nearest scope that binds a name, looking outwards; the module when none does."""
        scope = self
        while name not in scope.bound and scope.parent is not None:
            scope = scope.parent
        return scope

    def find(self, name: str) -> ast.expr | None:
        """The single expression `name` was given, in this function or at module level; else None."""
        scope: _Scope | None = self
        while scope is not None:
            if name in scope.bound:
                return scope.bound[name]
            # Skip class bodies and enclosing functions: only the module's own names are looked at next.
            while scope.parent is not None and scope.parent.parent is not None:
                scope = scope.parent
            scope = scope.parent
        return None


class _Session:
    """An object that sends the same headers with every call: where it points, and the keys it carries."""

    def __init__(self, base: str | None) -> None:
        self.base = base  # a written base URL, None when there is none, "" when it is computed
        self.keys: list[tuple[str, ast.expr, _Scope]] = []


class _File:
    def __init__(self, rel: str, repository: str, facts: Facts, index: LineIndex) -> None:
        self.rel, self.repository, self.facts, self.index = rel, repository, facts, index
        self.source = file_node(rel)
        self.imports: dict[str, str] = {}
        self.sessions: dict[int, _Session] = {}  # by the call that made the session
        self.uses: dict[
            int, list[tuple[str, ast.Call, _Scope]]
        ] = {}  # calls made on a known client, by the call that made it
        self.routes: dict[
            int, list[tuple[Node, str]]
        ] = {}  # by function: the routes it serves, and how
        self.models: dict[
            str, _Model
        ] = {}  # the pydantic models written at the top of the file, by name
        self.returns: dict[
            str, ast.expr
        ] = {}  # by function at the top of the file: what it says it returns
        self.module = _Scope(None)  # the scope of the top of the file
        # by the call a name at the top of the file is given, once: that name, which another file may import
        self.made: dict[int, str] = {}
        # each name the top of the file imports, once: the module as written (its dots kept), and the name there
        # (empty when the name is the module itself)
        self.imported: dict[str, tuple[str, str]] = {}

    def evidence(self, at: ast.AST, reader: str, text: str) -> Evidence:
        return Evidence(self.rel, getattr(at, "lineno", 1), reader, bounded(text))

    def unresolved(self, at: ast.AST, reader: str, reason: str, text: str) -> None:
        self.facts.unresolved.add(
            Unresolved(self.rel, getattr(at, "lineno", 1), reader, reason, bounded(text))
        )

    def dotted(self, node: ast.AST) -> str:
        """`a.b.c` as text, with its first name replaced by what that name was imported as. Empty if it is not a dotted name."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute) and len(parts) < MAX_DOTTED:
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return ""
        return ".".join([self.imports.get(node.id, node.id), *reversed(parts)])


def _names_in(target: ast.AST | None) -> list[str]:
    """Every name a target binds: itself, or the names inside a tuple, a list or a star. Not an attribute or an item."""
    found: list[str] = []
    work = [target]
    while work:
        node = work.pop()
        if isinstance(node, ast.Name):
            found.append(node.id)
        elif isinstance(node, ast.Tuple | ast.List):
            work += node.elts
        elif isinstance(node, ast.Starred):
            work.append(node.value)
    return found


def _text(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _argument(call: ast.Call, name: str, position: int | None = None) -> ast.expr | None:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    if (
        position is not None
        and len(call.args) > position
        and not any(isinstance(a, ast.Starred) for a in call.args)
    ):
        return call.args[position]
    return None


def _source(f: _File, node: ast.expr, scope: _Scope) -> tuple[str, Node | None, str] | None:
    """What a secret-carrying expression reads: ("read", node, how it is written) or ("computed", None, how).

    None when the expression is not a read this reader knows.
    """
    if isinstance(node, ast.Subscript) and f.dotted(node.value) == "os.environ":
        name = _text(node.slice)
        if name is None or not _ENV_NAME.fullmatch(name):
            return "computed", None, "os.environ[...]"
        return "read", env(f.repository, name), f"os.environ[{name}]"
    if not isinstance(node, ast.Call):
        return None
    called = f.dotted(node.func)
    method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
    if called in ("os.getenv", "os.environ.get"):
        name = _text(_argument(node, "key", 0))
        if name is None or not _ENV_NAME.fullmatch(name):
            return "computed", None, f"{called}(...)"
        return "read", env(f.repository, name), f"{called}({name})"
    if called == "dbutils.secrets.get":
        scope_name, key = _text(_argument(node, "scope", 0)), _text(_argument(node, "key", 1))
        if (
            scope_name is None
            or key is None
            or not _PLAIN.fullmatch(scope_name)
            or not _PLAIN.fullmatch(key)
        ):
            return "computed", None, "dbutils.secrets.get(...)"
        return (
            "read",
            databricks_secret(scope_name, key),
            f"dbutils.secrets.get({scope_name}, {key})",
        )
    if method == "get_secret_value" and any(k.arg == "SecretId" for k in node.keywords):
        secret_id = _text(_argument(node, "SecretId"))
        if secret_id is None or not _AWS_ID.fullmatch(secret_id):
            return "computed", None, "get_secret_value(SecretId=...)"
        return "read", aws_secret(secret_id), f"get_secret_value(SecretId={secret_id})"
    if (
        method == "get_parameter"
        and isinstance(_argument(node, "WithDecryption"), ast.Constant)
        and _argument(node, "WithDecryption").value is True  # type: ignore[union-attr]
    ):
        name = _text(_argument(node, "Name"))
        if name is None or not _PATH.fullmatch(name):
            return "computed", None, "get_parameter(Name=..., WithDecryption=True)"
        return "read", aws_parameter(name), f"get_parameter(Name={name})"
    if method in ("read_secret_version", "read_secret") and ".secrets.kv" in called:
        path, mount_node = _text(_argument(node, "path", 0)), _argument(node, "mount_point")
        mount = "" if mount_node is None else _text(mount_node)
        if (
            path is None
            or mount is None
            or not _PATH.fullmatch(path)
            or (mount and not _PATH.fullmatch(mount))
        ):
            return "computed", None, f"{method}(...)"
        return "read", vault_mount(mount, path), f"{method}(path={path})"
    if (
        method == "get_secret"
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, (ast.Name, ast.Call))
    ):
        # The client held in a name, or made right there: `SecretClient(...).get_secret(...)` (L8)
        made = (
            scope.find(node.func.value.id)
            if isinstance(node.func.value, ast.Name)
            else node.func.value
        )
        if (
            isinstance(made, ast.Call)
            and f.dotted(made.func) == "azure.keyvault.secrets.SecretClient"
        ):
            url, name = _text(_argument(made, "vault_url", 0)), _text(_argument(node, "name", 0))
            vault = KV_VAULT_URL.fullmatch(url) if url is not None else None
            if vault is None or name is None or not KV_NAME.fullmatch(name):
                return "computed", None, "SecretClient(...).get_secret(...)"
            return (
                "read",
                azure_secret(vault["vault"], name),
                f"SecretClient({vault['vault']}).get_secret({name})",
            )
    return None


def _follow(f: _File, node: ast.expr, scope: _Scope) -> tuple[str, Node | None, str] | None:
    """Trace a key expression to its env or store read within `MAX_HOPS` steps.

    Unwraps `or`, `.strip()`, `.get_secret_value()`, `str()`, single-assignment locals,
    and pydantic settings fields.
    """
    for _ in range(MAX_HOPS):
        found = _source(f, node, scope)
        if found is not None:
            return found
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            node = node.values[0]
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in UNWRAPPED
            and not node.args
        ):
            node = node.func.value
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "str"
            and len(node.args) == 1
        ):
            node = node.args[0]
        elif isinstance(node, ast.Name):
            assigned = scope.find(node.id)
            if assigned is None:
                return None
            node = assigned
        elif isinstance(node, ast.Attribute):
            # `settings.field`: the one name that field of a settings class of this file is read from.
            model = _instance(f, node.value, scope)
            reads = model.reads.get(node.attr, []) if model is not None else []
            return (
                ("read", reads[0], f"{model.name}.{node.attr}")
                if model is not None and len(reads) == 1
                else None
            )
        else:
            return None
    return None


def _in_header(f: _File, value: ast.expr, scope: _Scope) -> tuple[str, Node | None, str] | None:
    """The read inside a header's value: the value itself, or one of the parts of an f-string."""
    parts = (
        [v.value for v in value.values if isinstance(v, ast.FormattedValue)]
        if isinstance(value, ast.JoinedStr)
        else [value]
    )
    for part in parts:
        found = _follow(f, part, scope)
        if found is not None:
            return found
    return None


def _url_text(node: ast.expr | None) -> str | None:
    """A URL as written, with `{}` where an f-string computes a part. None when it is not written as a string."""
    text = _text(node)
    if text is None and isinstance(node, ast.JoinedStr):
        parts = [_text(value) for value in node.values]
        text = "".join("{}" if part is None else part for part in parts)
    return text


def _place(text: str | None, base: str | None) -> tuple[str, str] | None:
    """The host and path a written URL names, or a written path under a session's written base.

    The host must be written out in full: a host with a computed part is no host. The query
    string is left out, so nothing passed in it is ever recorded.
    """
    if text is None:
        return None
    if not text.startswith(("https://", "http://")):
        if not base or text.startswith("{}"):
            return None
        text = base.rstrip("/") + "/" + text.lstrip("/")
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return None
    name, path = parts.hostname or "", parts.path or "/"
    if (
        not _HOST.fullmatch(name)
        or "." not in name
        or "{" in parts.netloc
        or not _URL_PATH.fullmatch(path)
    ):
        return None
    return name, path


def _chain(node: ast.AST) -> tuple[ast.AST | None, list[str]]:
    """`root.a.b` as its root and the names after it. No root when the chain is too long."""
    names: list[str] = []
    while isinstance(node, ast.Attribute):
        if len(names) >= MAX_DOTTED:
            return None, []
        names.append(node.attr)
        node = node.value
    return node, names[::-1]


def _made(root: ast.AST | None, scope: _Scope) -> ast.Call | None:
    """The call that made the object a chain starts from: the call itself, or what its name was given once."""
    if isinstance(root, ast.Call):
        return root
    if isinstance(root, ast.Name):
        given = scope.find(root.id)
        return given if isinstance(given, ast.Call) else None
    return None


def _trace(
    f: _File, key: ast.expr, scope: _Scope, in_header: bool = False
) -> tuple[Node, str] | str | None:
    """A key argument as "literal", "empty", the read it leads to with how that is written, or None."""
    literal = _text(key)
    if literal is not None:
        return "literal" if literal else "empty"
    found = _in_header(f, key, scope) if in_header else _follow(f, key, scope)
    return None if found is None or found[1] is None else (found[1], found[2])


def _sent(
    f: _File,
    at: ast.AST,
    target: Node,
    how: str,
    key: ast.expr,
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
    f.facts.edge(
        Edge(f.facts.node(traced[0]), f.facts.node(target), "sent-to", "", attrs(through=how)),
        f.evidence(at, READER_KEY, f"{how}=<{traced[1]}>)"),
    )
    return traced[0].id


def _routes_at(f: _File, scope: _Scope | None) -> list[tuple[Node, str]]:
    """The routes whose handler, or a function a handler depends on, this scope lies inside."""
    found: list[tuple[Node, str]] = []
    while scope is not None:
        if scope.owner is not None:
            found += f.routes.get(id(scope.owner), [])
        scope = scope.parent
    return found


def _reaches(
    f: _File, at: ast.AST, scope: _Scope, target: Node, part_of: Node | None, shown: str, key: str
) -> None:
    """Say what a target belongs to, and which of our own routes the call to it is made from.

    A route's call names the key it carries. The target is one node for every repository that
    calls it, so without the key on the call, two callers with a key each could not be told apart.
    """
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


def _keys_in(call: ast.Call, scope: _Scope) -> list[tuple[str, ast.expr, _Scope]]:
    """The keys one call carries itself: in its `headers`, its `params` and its body (`data=`, `json=`), by their names."""
    found: list[tuple[str, ast.expr, _Scope]] = []
    for argument, names in (
        ("headers", KEY_HEADERS),
        ("params", KEY_PARAMS),
        *((body, KEY_PARAMS) for body in BODIES),
    ):
        written = _argument(call, argument)
        if isinstance(written, ast.Name):
            written = scope.find(
                written.id
            )  # `headers=h`, where `h` is given one dict written out (the second audit, L8)
        if isinstance(written, ast.Dict):
            for key_node, value in zip(written.keys, written.values, strict=True):
                name = _text(key_node)
                if name is not None and name.lower() in names:
                    found.append((f"{argument}[{name}]", value, scope))
    return found


def _http(
    f: _File, node: ast.Call, scope: _Scope, how: str, verb: str, session: _Session | None
) -> None:
    """One HTTP call: every key it carries goes to the endpoint its method and URL name."""
    carried = [*(session.keys if session else []), *_keys_in(node, scope)]
    if not carried:
        return
    by_argument = verb == "request"
    method = verb.upper()
    if by_argument:
        written = (_text(_argument(node, "method", 0)) or "").upper()
        method = written if _METHOD.fullmatch(written) else "*"
    place = _place(
        _url_text(_argument(node, "url", 1 if by_argument else 0)),
        session.base if session else None,
    )
    for label, value, value_scope in carried:
        if place is None:
            f.unresolved(
                node,
                READER_KEY,
                "a key is sent to a URL that is not written out",
                f"{how}({label})",
            )
            continue
        target = endpoint(method, *place)
        key = _sent(f, node, target, f"{how}({label}", value, value_scope, in_header=True)
        if key is not None:
            _reaches(f, node, scope, target, host(place[0]), f"{method} {place[0]}{place[1]}", key)


def _client(f: _File, node: ast.Call, scope: _Scope, called: str) -> None:
    """A known client being made: its key goes to each call later made on it, or to the provider if none is seen."""
    name, parameters, position = CLIENTS[called]
    short = called.rsplit(".", 1)[-1]
    uses = f.uses.get(id(node), [])
    keys = [
        (parameter, _argument(node, parameter, position if index == 0 else None))
        for index, parameter in enumerate(parameters)
    ]
    given: list[
        tuple[str, str, str, str]
    ] = []  # each key a read was traced to: what a call from another file carries
    if all(key is None for _, key in keys):
        given += _by_default(f, node, scope, called, uses)
    for parameter, key in keys:
        if key is None:
            continue
        how = f"{short}({parameter}"
        traced = _trace(f, key, scope)
        if isinstance(traced, tuple):
            given.append((f.facts.node(traced[0]), how, READER_KEY, traced[1]))
        if not uses or not isinstance(traced, tuple):
            sent = _sent(f, node, provider(name), how, key, scope)
            if sent is not None:
                _reaches(f, node, scope, provider(name), None, name, sent)
            continue
        for call, use, use_scope in uses:
            target = _opened(f, name, call, use, use_scope) or operation(name, call)
            f.facts.edge(
                Edge(
                    f.facts.node(traced[0]), f.facts.node(target), "sent-to", "", attrs(through=how)
                ),
                f.evidence(use, READER_KEY, f"{how}=<{traced[1]}>).{call}"),
            )
            _reaches(f, use, use_scope, target, provider(name), f"{name} {call}", traced[0].id)
    if id(node) in f.made:
        # Made at the top of the file under one name: a call another file makes on that name carries the same keys.
        f.facts.clients_made.append(
            ClientMade(f.repository, f.rel, f.made[id(node)], name, tuple(given))
        )


def _opened(f: _File, provider_name: str, call: str, use: ast.Call, scope: _Scope) -> Node | None:
    """The Pinecone index a call on a client opens, where its host or name is written; None for any other call.

    A host is kept over a name: Pinecone's own advice for production. Each is a literal written in
    the call, or a name bound once in scope to one. A host in another shape than Pinecone's, a name
    Pinecone would not take, or either one computed, opens no index that can be told, and is listed
    as unresolved; the call stays an operation on the client.
    """
    if provider_name != "pinecone" or call not in PINECONE_OPENS:
        return None
    found: dict[str, str] = {}
    given = (
        _argument(use, "host", 1) is not None
    )  # a host given and not told is no reason to go by the name
    for part, position in (("host", 1), ("name", 0)):
        expression = _argument(use, part, position)
        if isinstance(expression, ast.Name):
            home = scope.home(expression.id)
            expression = home.bound.get(expression.id)  # None where it is bound more than once
        text = _text(expression)
        if text is not None:
            found[part] = text
    host = PINECONE_HOST.fullmatch(found.get("host", ""))
    if host is not None:
        return pinecone_index(host=host["host"])
    if not given and PINECONE_INDEX.fullmatch(found.get("name", "")):
        return pinecone_index(name=found["name"])
    f.facts.unresolved.add(
        Unresolved(
            f.rel,
            use.lineno,
            READER_KEY,
            "the Pinecone index it opens is not written as Pinecone names one",
            bounded(f"{call}({', '.join(f'{k}={v}' for k, v in sorted(found.items())) or '...'})"),
        )
    )
    return None


def _by_default(
    f: _File, node: ast.Call, scope: _Scope, called: str, uses: list[tuple[str, ast.Call, _Scope]]
) -> list[tuple[str, str, str, str]]:
    """A known client made with no key: each name its library then reads from the environment, and where that key goes.

    Nothing is said when the call spreads arguments in from elsewhere: one of them may be the key.
    What comes back is each such read, as a call made on the client from another file carries it.
    """
    name, short = CLIENTS[called][0], called.rsplit(".", 1)[-1]
    stated = {keyword.arg for keyword in node.keywords}
    if None in stated or any(isinstance(argument, ast.Starred) for argument in node.args):
        return []
    how = f"{short}() by its own default"
    found: list[tuple[str, str, str, str]] = []
    for index, (variable, unless) in enumerate(DEFAULTS.get(called, ())):
        if stated & set(unless):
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
        if not uses:
            f.facts.edge(
                Edge(read, f.facts.node(provider(name)), "sent-to", "", attrs(through=how)),
                f.evidence(node, READER_DEFAULT, how),
            )
            _reaches(f, node, scope, provider(name), None, name, read)
        for call, use, use_scope in uses:
            target = _opened(f, name, call, use, use_scope) or operation(name, call)
            f.facts.edge(
                Edge(read, f.facts.node(target), "sent-to", "", attrs(through=how)),
                f.evidence(use, READER_DEFAULT, f"{how}.{call}"),
            )
            _reaches(f, use, use_scope, target, provider(name), f"{name} {call}", read)
    return found


def _call(f: _File, node: ast.Call, scope: _Scope) -> None:
    found = _source(f, node, scope)
    if found is not None:
        _read(f, node, scope, found)
    called = f.dotted(node.func)
    if called in CLIENTS:
        _client(f, node, scope, called)
    elif called in HTTP_CALLS:
        _http(f, node, scope, called, called.rsplit(".", 1)[-1], None)
    elif isinstance(node.func, ast.Attribute) and node.func.attr in (*VERBS, "request"):
        made = _made(node.func.value, scope)
        if made is not None and id(made) in f.sessions:
            _http(
                f,
                node,
                scope,
                f"{f.dotted(made.func)}().{node.func.attr}",
                node.func.attr,
                f.sessions[id(made)],
            )


def _read(f: _File, at: ast.AST, scope: _Scope, found: tuple[str, Node | None, str]) -> None:
    _kind, node, how = found
    reader = READER_ENV if how.startswith("os.") else READER_STORE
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


def _depends_in(f: _File, node: ast.AST | None) -> list[str]:
    """The functions named in `Depends(fn)` or `Security(fn)`: alone, in a list, or inside `Annotated[...]`."""
    if isinstance(node, ast.Call) and f.dotted(node.func).rsplit(".", 1)[-1] in DEPENDS:
        return [node.args[0].id] if node.args and isinstance(node.args[0], ast.Name) else []
    if isinstance(node, ast.List | ast.Tuple):
        return [name for element in node.elts for name in _depends_in(f, element)]
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Tuple):
        return [name for element in node.slice.elts for name in _depends_in(f, element)]
    return []


def _declared(
    f: _File,
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    scope: _Scope,
    by_name: dict[str, ast.AST | None],
) -> tuple[list[Node], list[str]]:
    """The routes a function's decorators declare, and the functions it is said to depend on."""
    routes: list[Node] = []
    depends: list[str] = []
    for decorator in function.decorator_list:
        call = decorator if isinstance(decorator, ast.Call) else None
        target = call.func if call else decorator
        # `@mock.patch(...)` replaces a name in a test: a PATCH route it is not (the review of 2026-11-29).
        mocked = f.dotted(target) in ("unittest.mock.patch", "mock.patch")
        if (
            call is None
            or not isinstance(target, ast.Attribute)
            or target.attr not in (*VERBS, "route", "api_route")
            or mocked
        ):
            # Any other decorator that is one of this file's own functions wraps the handler: `@require_key`.
            if isinstance(target, ast.Name) and by_name.get(target.id) is not None:
                depends.append(target.id)
            continue
        prefix: str | None = ""
        made = _made(target.value, scope)
        argument = ROUTERS.get(f.dotted(made.func).rsplit(".", 1)[-1]) if made is not None else None
        if made is not None and argument:
            written = _argument(made, argument)
            prefix = "" if written is None else _text(written)
            depends += _depends_in(f, _argument(made, "dependencies"))
        path = _text(_argument(call, "path", 0) or _argument(call, "rule"))
        if target.attr in VERBS:
            methods = [target.attr.upper()]
        else:
            listed = _argument(call, "methods")
            written_methods = (
                [(_text(e) or "").upper() for e in listed.elts]
                if isinstance(listed, ast.List | ast.Tuple | ast.Set)
                else ["GET"]
            )
            methods = [m for m in written_methods if _METHOD.fullmatch(m)]
        if (
            path is None
            or prefix is None
            or not methods
            or not _URL_PATH.fullmatch(prefix.rstrip("/") + path)
        ):
            f.unresolved(
                decorator,
                READER_ROUTE,
                "a route whose path or methods are not written out",
                f"@{target.attr}(...)",
            )
            continue
        routes += [route(f.repository, method, prefix.rstrip("/") + path) for method in methods]
        depends += _depends_in(f, _argument(call, "dependencies"))
    return routes, depends


def _own_depends(f: _File, function: ast.AST) -> list[str]:
    arguments = function.args  # type: ignore[attr-defined]
    found: list[str] = []
    for argument in [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]:
        found += _depends_in(f, argument.annotation)
    for default in [*arguments.defaults, *arguments.kw_defaults]:
        found += _depends_in(f, default)
    return found


def _find_routes(f: _File, visited: list[tuple[ast.AST, _Scope]], module: _Scope) -> None:
    functions = [
        (node, scope)
        for node, scope in visited
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    ]
    by_name: dict[str, ast.AST | None] = {}
    for node, scope in functions:
        if scope is module:
            by_name[node.name] = None if node.name in by_name else node
    for node, scope in functions:
        routes, depends = _declared(f, node, scope, by_name)
        if not routes:
            continue
        f.routes.setdefault(id(node), []).extend((served, "handler") for served in routes)
        # What the handler depends on, and what those depend on, a few levels down.
        queue = [(name, 1) for name in [*depends, *_own_depends(f, node)]]
        seen: set[str] = set()
        while queue:
            name, depth = queue.pop()
            target = by_name.get(name)
            if target is None or name in seen:
                continue
            seen.add(name)
            f.routes.setdefault(id(target), []).extend(
                (served, f"depends on {name}") for served in routes
            )
            if depth < MAX_DEPENDS:
                queue += [(inner, depth + 1) for inner in _own_depends(f, target)]


def _find_carriers(f: _File, visited: list[tuple[ast.AST, _Scope]]) -> None:
    """Sessions and the keys put on them, and every call made on a known client."""
    for node, scope in visited:
        if isinstance(node, ast.Call) and f.dotted(node.func) in SESSIONS:
            written = _argument(node, "base_url")
            session = _Session(None if written is None else (_url_text(written) or ""))
            session.keys = _keys_in(node, scope)
            f.sessions[id(node)] = session
    for node, scope in visited:
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            root, names = _chain(node.func)
            if (
                isinstance(root, ast.Name)
                and root.id in f.imported
                and scope.home(root.id) is f.module
                and f.imported[root.id][0].split(".", 1)[0] not in sys.stdlib_module_names
            ):
                # A call on a name the top of the file imports: the linker knows whether another file makes a
                # client under it (`crossfile.py`). The standard library makes none.
                module, name = f.imported[root.id]
                f.facts.client_uses.append(
                    ClientUse(
                        f.repository,
                        f.rel,
                        node.lineno,
                        "python",
                        module,
                        name,
                        tuple(names),
                        tuple(_routes_at(f, scope)),
                    )
                )
            made = _made(root, scope)
            if made is None:
                continue
            if id(made) in f.sessions:
                if (
                    names == ["headers", "update"]
                    and node.args
                    and isinstance(node.args[0], ast.Dict)
                ):
                    carrier = ast.Call(
                        func=node.func,
                        args=[],
                        keywords=[ast.keyword(arg="headers", value=node.args[0])],
                    )
                    f.sessions[id(made)].keys += _keys_in(carrier, scope)
            elif f.dotted(made.func) in CLIENTS and names:
                f.uses.setdefault(id(made), []).append((".".join(names), node, scope))
        elif (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Subscript)
        ):
            target = node.targets[0]
            root, names = _chain(target.value)
            made = _made(root, scope)
            header = _text(target.slice)
            if (
                made is not None
                and id(made) in f.sessions
                and names == ["headers"]
                and header is not None
                and header.lower() in KEY_HEADERS
            ):
                f.sessions[id(made)].keys.append((f"headers[{header}]", node.value, scope))


# --- Settings classes ----------------------------------------------------------------------------------------
#
# The rule is pydantic-settings' own (2.16.3, `sources/base.py`, `_extract_field_info`): a field with an alias is
# read under the alias, or under the first name of each of its choices, and the prefix goes in front of an alias only
# when `env_prefix_target` says so; a field without one, or any field when the class validates by name, is read under
# the prefix and its own name. Names are compared in lower case unless `case_sensitive` is set. With a nested
# delimiter, a field that is a model is also read one name for each field of that model (`sources/providers/env.py`,
# `explode_env_vars`). In pydantic 1 (`env_settings.py`, `Config.prepare_field`) a field is read under what `env`
# names, without the prefix, and otherwise under the prefix and its own name; an alias changes nothing.


class _Field:
    """One field of a model, as its class writes it."""

    __slots__ = ("annotation", "at", "maker", "name")

    def __init__(
        self, name: str, at: ast.AST, annotation: ast.expr | None, maker: ast.Call | None
    ) -> None:
        self.name, self.at, self.annotation, self.maker = name, at, annotation, maker


class _Model:
    """A pydantic model written at the top of a file, with what it takes over from another one of that file.

    `version` is the pydantic whose rule a settings class reads the environment by, and 0 for a model
    that is not a settings class: such a one is read only as what a field of a settings class holds.
    """

    def __init__(self, node: ast.ClassDef, version: int, parent: _Model | None) -> None:
        self.node, self.name, self.version, self.parent = node, node.name, version, parent
        self.config: dict[str, object] = dict(parent.config) if parent else {}
        self.opaque: bool = (
            parent.opaque if parent else False
        )  # its names cannot be known from what is written
        self.fields: dict[str, _Field] = dict(parent.fields) if parent else {}
        self.own: set[str] = set()  # the fields written in this class itself
        self.reads: dict[str, list[Node]] = {}  # by field: the environment names it is read from


def _is_none(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _stated(value: ast.expr | None) -> dict[str, object] | None:
    """What a `model_config` states, setting by setting: `SettingsConfigDict(...)`, `dict(...)` or `{...}`. None when it is not written out in full."""
    if isinstance(value, ast.Call) and not value.args:
        pairs = [(keyword.arg, keyword.value) for keyword in value.keywords]
    elif isinstance(value, ast.Dict):
        pairs = [(_text(key), given) for key, given in zip(value.keys, value.values, strict=True)]
    else:
        return None
    if any(name is None for name, _ in pairs):
        return None  # another mapping spread in, or a key that is not a string
    return {
        str(name): given.value if isinstance(given, ast.Constant) else COMPUTED
        for name, given in pairs
    }


def _maker(f: _File, value: ast.expr | None, annotation: ast.expr | None) -> ast.Call | None:
    """The `Field(...)` a field is declared with: as its value, or inside `Annotated[...]`."""
    candidates = [value]
    if (
        isinstance(annotation, ast.Subscript)
        and f.dotted(annotation.value).rsplit(".", 1)[-1] == "Annotated"
        and isinstance(annotation.slice, ast.Tuple)
    ):
        candidates += annotation.slice.elts[1:]
    return next(
        (
            one
            for one in candidates
            if isinstance(one, ast.Call) and f.dotted(one.func) in FIELD_MAKERS
        ),
        None,
    )


def _read_body(f: _File, model: _Model) -> _Model:
    """A model's own settings and fields, over what it took from its parent."""
    for item in model.node.body:
        targets = (
            item.targets
            if isinstance(item, ast.Assign)
            else [item.target]
            if isinstance(item, ast.AnnAssign)
            else []
        )
        name = targets[0].id if len(targets) == 1 and isinstance(targets[0], ast.Name) else ""
        annotation, value = getattr(item, "annotation", None), getattr(item, "value", None)
        if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
            model.opaque |= item.name == "settings_customise_sources"
        elif isinstance(item, ast.ClassDef) and item.name == "Config":
            # The older way to configure a model: each plain assignment in it is one setting.
            for inner in item.body:
                if (
                    isinstance(inner, ast.Assign)
                    and len(inner.targets) == 1
                    and isinstance(inner.targets[0], ast.Name)
                ):
                    model.config[inner.targets[0].id] = (
                        inner.value.value if isinstance(inner.value, ast.Constant) else COMPUTED
                    )
                model.opaque |= (
                    isinstance(inner, ast.FunctionDef) and inner.name == "customise_sources"
                )
        elif name == "model_config":
            stated = _stated(value)
            model.opaque |= stated is None
            model.config.update(stated or {})
        elif (
            name and not name.startswith("_") and not _class_level(f, annotation, value is not None)
        ):
            maker = _maker(f, value, annotation)
            # pydantic 1 also takes a plain value with no annotation as a field; pydantic 2 refuses one.
            if annotation is not None or (
                model.version == 1
                and (
                    maker is not None
                    or isinstance(value, ast.Constant | ast.List | ast.Tuple | ast.Dict | ast.Set)
                )
            ):
                model.fields[name] = _Field(name, item, annotation, maker)
                model.own.add(name)
    # `class Settings(BaseSettings, env_prefix="APP_")`: a setting given where the class is declared comes last.
    for keyword in model.node.keywords:
        model.opaque |= keyword.arg is None
        model.config[str(keyword.arg)] = (
            keyword.value.value if isinstance(keyword.value, ast.Constant) else COMPUTED
        )
    return model


def _class_level(f: _File, annotation: ast.expr | None, has_value: bool) -> bool:
    """Whether an annotation makes a name the class's own and not a field: `ClassVar`, or `Final` with a value."""
    head = annotation.value if isinstance(annotation, ast.Subscript) else annotation
    last = f.dotted(head).rsplit(".", 1)[-1] if head is not None else ""
    return last == "ClassVar" or (last == "Final" and has_value)


def _find_models(f: _File, visited: list[tuple[ast.AST, _Scope]], module: _Scope) -> None:
    """Collect top-level pydantic `BaseModel`/`BaseSettings` classes in source order.

    Propagates inherited settings and fields from earlier parent models in the same file.
    """
    f.returns = {
        node.name: node.returns
        for node, scope in visited
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and scope is module
        and node.name in module.once
        and node.returns is not None
    }
    classes = [
        node
        for node, scope in visited
        if isinstance(node, ast.ClassDef) and scope is module and node.name in module.once
    ]
    for node in sorted(classes, key=lambda found: found.lineno):
        version, parent = -1, None
        for base in node.bases:
            dotted = f.dotted(base)
            version = max(version, SETTINGS_BASES.get(dotted, 0 if dotted in MODEL_BASES else -1))
            parent = parent or f.models.get(dotted)
        if parent is not None:
            version = max(version, parent.version)
        if version >= 0:
            f.models[node.name] = _read_body(f, _Model(node, version, parent))


def _naming(model: _Model) -> tuple[str, str, bool, bool, bool, str, int] | None:
    """Extract env-naming configuration for a pydantic `BaseSettings` model.

    Returns `(prefix, target, case_sensitive, by_alias, by_name, delimiter, max_split)`
    or `None` when aliases or sources are computed dynamically.
    """
    config = model.config
    prefix, target, sensitive = (
        config.get("env_prefix", ""),
        config.get("env_prefix_target", "variable"),
        config.get("case_sensitive", False),
    )
    by_alias, by_name, populate = (
        config.get(name) for name in ("validate_by_alias", "validate_by_name", "populate_by_name")
    )
    delimiter, split = config.get("env_nested_delimiter"), config.get("env_nested_max_split")
    if (
        model.opaque
        or "fields" in config
        or config.get("alias_generator") is not None
        or not isinstance(prefix, str)
        or target not in ("variable", "alias", "all")
        or not isinstance(sensitive, bool)
        or any(
            switch is not None and not isinstance(switch, bool)
            for switch in (by_alias, by_name, populate)
        )
        or not isinstance(delimiter, str | None)
        or not isinstance(split, int | None)
    ):
        return None
    # As pydantic-settings resolves them: a field's name is read when the class says so, or when it turns aliases off.
    named = (
        by_name if by_name is not None else populate if populate is not None else by_alias is False
    )
    levels = MAX_NESTED if not split or split < 0 else min(split, MAX_NESTED)
    return (
        prefix,
        str(target),
        sensitive,
        by_alias is not False,
        bool(named),
        delimiter or "",
        levels,
    )


def _aliases(f: _File, maker: ast.Call | None, version: int) -> list[str] | None:
    """The names a field's own declaration says it is read under: none, some, or None when they are not written out."""
    if maker is None:
        return []
    given = {keyword.arg: keyword.value for keyword in maker.keywords}
    if None in given:
        return None
    if version == 1:
        said = given.get("env")
        parts = said.elts if isinstance(said, ast.List | ast.Tuple | ast.Set) else [said]
        found = [_text(part) for part in parts if said is not None]
    else:
        written = next(
            (
                given[name]
                for name in ("validation_alias", "alias")
                if name in given and not _is_none(given[name])
            ),
            None,
        )
        if written is None:
            return []
        choices = (
            written.args
            if isinstance(written, ast.Call) and f.dotted(written.func) in ALIAS_CHOICES
            else [written]
        )
        # Of a path into a value, only its head names a variable.
        found = [
            _text(
                one.args[0]
                if isinstance(one, ast.Call) and f.dotted(one.func) in ALIAS_PATH and one.args
                else one
            )
            for one in choices
        ]
        if not found:
            return None
    return None if any(text is None for text in found) else [str(text) for text in found]


def _field_names(
    f: _File, field: _Field, naming: tuple[str, str, bool, bool, bool, str, int], version: int
) -> list[str] | None:
    """The environment names one field is read from, in the order they are tried. None when one is not written out."""
    prefix, target, _, by_alias, by_name, _, _ = naming
    said = _aliases(f, field.maker, version)
    if said is None:
        return None
    if version == 1:
        return said or [prefix + field.name]
    used = said if by_alias else []
    names = [(prefix if target != "variable" else "") + alias for alias in used]
    return (
        names
        if used and not by_name
        else [*names, (prefix if target != "alias" else "") + field.name]
    )


def _settings_read(f: _File, at: ast.AST, shown: str, name: str, any_case: bool) -> list[Node]:
    """One name a settings class reads. Read in any letter case, it is shown in upper case, as such names are written."""
    if not _ENV_NAME.fullmatch(name):
        f.unresolved(
            at, READER_SETTINGS, "the name it is given is not a plain environment name", shown
        )
        return []
    read = env(f.repository, name.upper() if any_case else name)
    f.facts.node(f.source)
    f.facts.edge(
        Edge(f.source.id, f.facts.node(read), "reads", "", attrs(case="any" if any_case else "")),
        f.evidence(at, READER_SETTINGS, shown),
    )
    return [read]


def _model_in(f: _File, annotation: ast.expr | None) -> _Model | None:
    """The model of this file an annotation names: itself, or inside `Optional[...]`, `Annotated[...]` or `... | None`."""
    for _ in range(MAX_HOPS):
        if isinstance(annotation, ast.Subscript) and f.dotted(annotation.value).rsplit(".", 1)[
            -1
        ] in ("Optional", "Annotated"):
            annotation = (
                annotation.slice.elts[0]
                if isinstance(annotation.slice, ast.Tuple) and annotation.slice.elts
                else annotation.slice
            )
        elif (
            isinstance(annotation, ast.BinOp)
            and isinstance(annotation.op, ast.BitOr)
            and (_is_none(annotation.left) or _is_none(annotation.right))
        ):
            annotation = annotation.right if _is_none(annotation.left) else annotation.left
        else:
            break
    return f.models.get(annotation.id) if isinstance(annotation, ast.Name) else None


def _nested(
    f: _File,
    at: ast.AST,
    shown: str,
    above: list[str],
    annotation: ast.expr | None,
    delimiter: str,
    any_case: bool,
    levels: int,
) -> None:
    """A field that holds a model of this file: each field of that model is read under the name above it, the delimiter and its own."""
    inner = _model_in(f, annotation) if levels else None
    for field in inner.fields.values() if inner is not None else ():
        path = f"{shown}.{field.name}"
        if _aliases(f, field.maker, 2) != []:
            f.unresolved(at, READER_SETTINGS, "the name is computed", path)
            continue
        names = [f"{name}{delimiter}{field.name}" for name in above]
        for name in names:
            _settings_read(f, at, path, name, any_case)
        _nested(f, at, path, names, field.annotation, delimiter, any_case, levels - 1)


def _read_settings(f: _File) -> None:
    """Each settings class of the file reads every field it has. A class is taken to be used: whether anything makes one is not looked for."""
    for model in f.models.values():
        if not model.version:
            continue
        naming = _naming(model)
        if naming is None:
            f.unresolved(
                model.node,
                READER_SETTINGS,
                "the names this settings class reads are not written out",
                f"class {model.name}",
            )
            continue
        handed_down = (
            model.parent is not None
            and bool(model.parent.version)
            and _naming(model.parent) == naming
        )
        for field in model.fields.values():
            if field.name not in model.own and handed_down:
                # The class it comes from reads it under the same names, and is where that is said.
                model.reads[field.name] = model.parent.reads.get(field.name, [])  # type: ignore[union-attr]
                continue
            at = field.at if field.name in model.own else model.node
            shown = f"{model.name}.{field.name}"
            names = _field_names(f, field, naming, model.version)
            if names is None:
                f.unresolved(at, READER_SETTINGS, "the name is computed", shown)
                continue
            any_case = not naming[2]
            model.reads[field.name] = [
                read for name in names for read in _settings_read(f, at, shown, name, any_case)
            ]
            if naming[5] and model.version == 2:
                _nested(f, at, shown, names, field.annotation, naming[5], any_case, naming[6])


def _instance(f: _File, node: ast.expr, scope: _Scope) -> _Model | None:
    """Resolve the pydantic `_Model` that `node` instantiates or is typed as.

    Follows direct constructor calls, annotated helper functions, single-assignment locals,
    and annotated parameters within `MAX_HOPS`.
    """
    for _ in range(MAX_HOPS):
        if isinstance(node, ast.Call):
            name = (
                node.func.id
                if isinstance(node.func, ast.Name) and scope.home(node.func.id).parent is None
                else ""
            )
            return f.models.get(name) or _model_in(f, f.returns.get(name))
        if not isinstance(node, ast.Name):
            return None
        assigned = scope.find(node.id)
        if assigned is None:
            return _model_in(f, scope.typed.get(node.id))
        node = assigned
    return None


def read(rel: str, text: str, repository: str, facts: Facts, index: LineIndex) -> None:
    """Parse a Python source file via `ast` and record env, store, route, and sink facts.

    Args:
        rel: Repository-relative POSIX path to the Python file.
        text: Python source text.
        repository: Repository identifier owning `rel`.
        facts: Shared `Facts` accumulator mutated with discovered nodes, edges, and notes.
        index: Precomputed `LineIndex` for `text`.
    """
    try:
        # Python also ends a line at a lone carriage return; a space there keeps its line numbers
        # the same as every other reader's, which count by newline.
        with warnings.catch_warnings():
            # What the parser remarks on in a scanned file is not for whoever runs the scan.
            warnings.simplefilter("ignore")
            tree = ast.parse(_LONE_CR.sub(" ", text))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        facts.notes.add(Note(rel, "python-not-parsed", "line patterns still apply"))
        return
    f = _File(rel, repository, facts, index)
    module = f.module

    def give(scope: _Scope, name: str, value: ast.expr | None) -> None:
        scope.bind(name, value)

    # Every node is visited once, with the scope it is in. Imports and assignments are gathered
    # first, so that a name may be used above the line that assigns it.
    work: list[tuple[ast.AST, _Scope]] = [(tree, module)]
    visited: list[tuple[ast.AST, _Scope]] = []
    while work:
        node, scope = work.pop()
        visited.append((node, scope))
        if isinstance(node, ast.Import | ast.ImportFrom) and scope is module:
            # What the top of the file imports, as written: a relative import keeps its dots (`..clients`).
            spec = (
                "." * node.level + (node.module or "") if isinstance(node, ast.ImportFrom) else ""
            )
            for alias in node.names:
                if isinstance(node, ast.ImportFrom):
                    f.imported[alias.asname or alias.name] = (spec, alias.name)
                elif alias.asname:
                    f.imported[alias.asname] = (alias.name, "")
        if isinstance(node, ast.Import):
            for alias in node.names:
                f.imports[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for alias in node.names:
                f.imports[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        elif isinstance(node, ast.Assign | ast.AnnAssign):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    give(scope, target.id, node.value if len(targets) == 1 else None)
                else:
                    # `key, other = pair()`: each name is bound, to a part of something that is not followed.
                    for name in _names_in(target):
                        give(scope, name, None)
        elif isinstance(
            node, ast.For | ast.AsyncFor | ast.AugAssign | ast.NamedExpr | ast.comprehension
        ):
            for name in _names_in(node.target):
                give(scope, name, None)
        elif isinstance(node, ast.With | ast.AsyncWith):
            for item in node.items:
                if isinstance(item.optional_vars, ast.Name):
                    give(scope, item.optional_vars.id, item.context_expr)
                else:
                    for name in _names_in(item.optional_vars):
                        give(scope, name, None)
        elif isinstance(node, ast.Global | ast.Nonlocal):
            # What a function says it rebinds outside itself is, out there, no longer bound just once:
            # at module level for `global`, in every function around it for `nonlocal`.
            outside = [module] if isinstance(node, ast.Global) else []
            outer = scope.parent
            while isinstance(node, ast.Nonlocal) and outer is not None and outer is not module:
                outside.append(outer)
                outer = outer.parent
            for name in node.names:
                for where in outside:
                    where.spoil(name)
        elif isinstance(node, ast.ExceptHandler | ast.MatchAs | ast.MatchStar) and node.name:
            give(scope, node.name, None)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            give(scope, node.rest, None)
        if isinstance(
            node,
            ast.Import | ast.ImportFrom | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
        ):
            # An import, a function and a class each bind a name where they stand, like any assignment.
            names = (
                [alias.asname or alias.name.split(".")[0] for alias in node.names]
                if isinstance(node, ast.Import | ast.ImportFrom)
                else [node.name]
            )
            for name in names:
                give(scope, name, None)
        inner = scope
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda | ast.ClassDef):
            inner = _Scope(scope, None if isinstance(node, ast.ClassDef) else node)
            arguments = getattr(node, "args", None)
            if arguments is not None:
                for argument in [
                    *arguments.posonlyargs,
                    *arguments.args,
                    *arguments.kwonlyargs,
                    arguments.vararg,
                    arguments.kwarg,
                ]:
                    if argument is not None:
                        inner.bind(argument.arg, None, argument.annotation)
        work.extend((child, inner) for child in ast.iter_child_nodes(node))

    # A name the top of the file binds once is what another file gets when it imports that name.
    f.made = {
        id(value): name
        for name, value in module.bound.items()
        if isinstance(value, ast.Call)  # a name given twice holds nothing that is known
    }
    f.imported = {name: found for name, found in f.imported.items() if name in module.once}
    if f.imported:
        facts.handed_on[(repository, rel)] = {
            name: [found] for name, found in sorted(f.imported.items())
        }
    _find_models(f, visited, module)
    _read_settings(f)
    _find_routes(f, visited, module)
    _find_carriers(f, visited)
    for node, scope in visited:
        if isinstance(node, ast.Call):
            _call(f, node, scope)
        elif isinstance(node, ast.Subscript):
            found = _source(f, node, scope)
            if found is not None:
                _read(f, node, scope, found)
        elif (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and f.dotted(node.targets[0]) in KEY_ATTRIBUTES
        ):
            name = KEY_ATTRIBUTES[f.dotted(node.targets[0])]
            sent = _sent(f, node, provider(name), f.dotted(node.targets[0]), node.value, scope)
            if sent is not None:
                _reaches(f, node, scope, provider(name), None, name, sent)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            # A route that uses a name given a secret elsewhere (a module constant) reads that secret too.
            served = _routes_at(f, scope)
            traced = _follow(f, node, scope) if served else None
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
                        f.evidence(node, READER_ROUTE, f"{node.id} = <{traced[2]}>"),
                    )
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            # And so does a route that uses a field of a settings class.
            served = _routes_at(f, scope)
            traced = _follow(f, node, scope) if served else None
            for served_route, via in served if traced is not None else ():
                f.facts.edge(
                    Edge(
                        f.facts.node(served_route),
                        f.facts.node(traced[1]),  # type: ignore[index, arg-type]
                        "reads",
                        "",
                        attrs(how=via),
                    ),
                    f.evidence(node, READER_ROUTE, f"<{traced[2]}>"),  # type: ignore[index]
                )
