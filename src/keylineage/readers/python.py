"""Python code: where a secret is read, and which provider or host it is then sent to.

Three things are read, all from the syntax tree and never by running anything:

- **Reads.** `os.environ["NAME"]`, `os.environ.get`, `os.getenv`; `dbutils.secrets.get`; boto3's
  `get_secret_value` and `get_parameter(..., WithDecryption=True)`; hvac's KV reads; Azure's
  `SecretClient(...).get_secret`. A name that is not a literal is listed as unresolved.
- **Where a key goes.** A call that makes a known client (`Pinecone(api_key=...)`,
  `OpenAI(api_key=...)`, ...) or an HTTP call with a literal URL and a key in its headers. The
  key argument is followed back to a read: in the call itself, or through one variable assigned
  once in the same function or at module level. Anything further is unresolved, not guessed.
  A key written `os.getenv("A") or os.getenv("B")` is followed down every branch: the
  environment picks which one is sent, so each read is recorded as sent. A literal after a
  read is a fallback, like the default of `os.getenv`, and not a value in the code. Each server
  of a list given as one (`nats.connect(servers=[...])`) is looked at for a key.
- **A literal passed as a key.** Recorded as a value in the code, by place only.
- **Settings classes.** A class of the file that inherits from pydantic's `BaseSettings` reads
  each of its fields from the environment, under the name the class's own rule gives: a prefix,
  an alias, any letter case unless it says otherwise, and the fields of a model of the file
  under a nested delimiter, however its type is written (`"Db"`, `Optional[Db]`, `Db | None`).
  A field that may hold a model the file does not write out, such as one imported from another
  file, is unresolved: the names below its delimiter are not known here. `settings.field` is
  then followed like any other read.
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
import builtins
import ipaddress
import re
import string
import sys
import urllib.parse
import warnings

from .. import entra, sinks
from ..lines import LineIndex
from ..model import (
    _CREDENTIAL_SHAPES,
    PINECONE_HOST,
    PINECONE_INDEX,
    ClientMade,
    ClientUse,
    Edge,
    Evidence,
    Facts,
    GenericSdkCall,
    HeaderHelperMade,
    HeaderHelperUse,
    HttpKeyRef,
    IrBinding,
    IrSource,
    MethodCall,
    Node,
    Note,
    SessionCallForm,
    SessionKey,
    SessionMade,
    SessionUse,
    SinkArg,
    SinkCall,
    Unresolved,
    attrs,
    aws_parameter,
    aws_secret,
    azure_scope,
    azure_secret,
    bounded,
    databricks_secret,
    ends_as_key,
    entra_app,
    file_node,
    is_non_secret_name,
    may_embed_key,
    pinecone_index,
    says_key,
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
# What a `model_config` may be called as, to be read from its keywords: any other call is not written out.
CONFIG_MAKERS = frozenset({"SettingsConfigDict", "ConfigDict", "dict"})
# What a field's type is written inside of, and is still that type: the first argument of `Annotated`, each of
# `Union`, and the one of `Optional` and `Final`.
TYPE_WRAPPERS = frozenset({"Optional", "Annotated", "Union", "Final"})
# The packages, besides the standard library, whose types a field may hold that are never a model with fields of
# its own: pydantic's own types (`SecretStr`, `HttpUrl`, ...) and what typing is extended by.
NO_MODELS = frozenset(
    {"pydantic", "pydantic_settings", "pydantic_core", "typing_extensions", "annotated_types"}
)
_MAX_HOPS = 50  # how far a name or an expression is followed through other expressions before it is called unresolved
# What a `model_config` may be called as, to be read from its keywords: any other call is not written out.
CONFIG_MAKERS = frozenset({"SettingsConfigDict", "ConfigDict", "dict"})

_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}")
_PLAIN = re.compile(r"[A-Za-z0-9_.@-]{1,128}")
_AWS_ID = re.compile(r"[A-Za-z0-9/_+=.@:][A-Za-z0-9/_+=.@:-]{0,2047}")
_PATH = re.compile(r"[A-Za-z0-9_./-]{1,400}")
_LONE_CR = re.compile(r"\r(?!\n)")
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
_DOMAIN_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_DOMAIN_TLD = re.compile(r"[A-Za-z]{2,24}")

# import path of the callable -> (provider, the parameters that carry the key, its position if it may be positional)
CLIENTS: dict[str, tuple[str, tuple[str, ...], int | None]] = sinks.clients_for("python")
ALL_SINKS: dict[str, sinks.Sink] = sinks.for_language("python")
HTTP_STDLIB_SINKS = frozenset(
    {
        "urllib.request.urlopen",
        "http.client.HTTPSConnection",
        "http.client.HTTPConnection",
    }
)
CONN_STRING_PARAMS = frozenset(
    {"host", "url", "dsn", "conninfo", "broker", "backend", "servers", "address"}
)
# The connection parameters a list may be given to, each element a server: all but `address`,
# whose tuple is one `(host, port)` pair.
_SERVER_LIST_PARAMS = CONN_STRING_PARAMS - {"address"}
_URI_CRED_LITERAL = re.compile(
    r"(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,31}://[^/\s:@]{0,128}:[^/\s@]+@"
)
# a module attribute that a library reads its key from, when code assigns to it
KEY_ATTRIBUTES = {"stripe.api_key": "stripe", "openai.api_key": "openai"}
# PyGithub auth wrappers: symbol -> (credential param name, positional index).
_PYGITHUB_AUTH_WRAPPERS: dict[str, tuple[str, int]] = {
    "github.Auth.Token": ("token", 0),
    "github.Auth.Login": ("password", 1),
    "github.Auth.AppAuth": ("private_key", 1),
    "github.Auth.AppInstallationAuth": ("app_auth", 0),
    "github.Auth.AppUserAuth": ("token", 2),
}
# Clients whose explicit `base_url` selects a distinct `host:<hostname>` sink node: symbol -> positional index.
_HOST_BASE_URL_CLIENTS: dict[str, int] = {
    "github.Github": 4,
    "github.MainClass.Github": 4,
    "github.GithubIntegration": 2,
}
# Non-SDK libraries (frameworks, HTTP clients, crypto, testing, validation) skipped by the generic 3rd-party SDK fallback.
_NON_SDK_PACKAGES = frozenset(
    {
        "aiohttp",
        "attr",
        "attrs",
        "backoff",
        "bcrypt",
        "cachetools",
        "click",
        "cryptography",
        "django",
        "dotenv",
        "factory",
        "faker",
        "fastapi",
        "flask",
        "httpx",
        "hypothesis",
        "itsdangerous",
        "jinja2",
        "jwt",
        "logging",
        "loguru",
        "marshmallow",
        "mock",
        "numpy",
        "pandas",
        "passlib",
        "pydantic",
        "pydantic_settings",
        "pytest",
        "requests",
        "scipy",
        "starlette",
        "structlog",
        "tenacity",
        "toml",
        "tomli",
        "torch",
        "typer",
        "typing_extensions",
        "unittest",
        "urllib3",
        "werkzeug",
        "yaml",
    }
)
_GENERIC_KEY_PARAMS = frozenset(
    {
        "auth",
        "token_auth",
        "private_token",
        "bearer_token",
        "oauth_token",
        "app_token",
        "bot_token",
        "webhook_secret",
        "signing_secret",
    }
)
_GENERIC_HOST_PARAMS = ("base_url", "url", "server", "endpoint", "host")
# The calls on a Pinecone client that open an index: `Index` and `IndexAsyncio`, and `index` in newer SDKs; the
# index's name is the first argument and its host the second, or either by keyword ("Target an index", 2026-12-01).
PINECONE_OPENS = frozenset({"Index", "index", "IndexAsyncio"})
_ENTRA_TOKEN_CALLS = frozenset(
    {"get_token", "get_token_info", "acquire_token_for_client", "acquire_token_silent"}
)
_ENTRA_TOKEN_PROVIDERS = frozenset(
    {"azure.identity.get_bearer_token_provider", "azure.identity.aio.get_bearer_token_provider"}
)
_AZURE_CREDENTIAL_ENDPOINTS: dict[str, tuple[str, int | None, str, str]] = {
    "azure.keyvault.secrets.SecretClient": ("vault_url", 0, "credential", "Azure Key Vault"),
    "azure.keyvault.keys.KeyClient": ("vault_url", 0, "credential", "Azure Key Vault"),
    "azure.keyvault.certificates.CertificateClient": (
        "vault_url",
        0,
        "credential",
        "Azure Key Vault",
    ),
    "azure.storage.blob.BlobServiceClient": ("account_url", 0, "credential", "Azure Storage"),
    "azure.servicebus.ServiceBusClient": (
        "fully_qualified_namespace",
        0,
        "credential",
        "Azure Service Bus",
    ),
    "openai.AzureOpenAI": ("azure_endpoint", None, "azure_ad_token_provider", "Azure OpenAI"),
    "openai.AsyncAzureOpenAI": ("azure_endpoint", None, "azure_ad_token_provider", "Azure OpenAI"),
}
_ENTRA_GUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)

# What a client reads from the environment when it is made with no key: each name, with the arguments that keep it
# from being read. The first name is the one the library documents; the others are read as well, or instead.
DEFAULTS: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = sinks.defaults_for("python")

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
) | {"urllib3.request"}
# what makes an object that carries headers from one call to the next
SESSIONS = frozenset(
    {
        "requests.Session",
        "requests.session",
        "httpx.Client",
        "httpx.AsyncClient",
        "aiohttp.ClientSession",
        "urllib3.PoolManager",
        "urllib3.HTTPConnectionPool",
        "urllib3.HTTPSConnectionPool",
        "http.client.HTTPSConnection",
        "http.client.HTTPConnection",
    }
)
HOST_SESSIONS = {
    "urllib3.HTTPSConnectionPool": "https",
    "urllib3.HTTPConnectionPool": "http",
    "http.client.HTTPSConnection": "https",
    "http.client.HTTPConnection": "http",
}
AUTH_WRAPPERS = frozenset(
    {
        "requests.auth.HTTPBasicAuth",
        "requests.auth.HTTPDigestAuth",
        "httpx.BasicAuth",
        "httpx.DigestAuth",
        "aiohttp.BasicAuth",
    }
)
BASE64_CALLS = frozenset({"base64.b64encode", "base64.urlsafe_b64encode"})
KEY_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "apikey",
        "x-auth-token",
        "x-access-token",
        "x-token",
        "x-vault-token",
        "dd-api-key",
        "dd-application-key",
        "private-token",
        "ocp-apim-subscription-key",
        "x-goog-api-key",
        "x-functions-key",
        "xi-api-key",
    }
)
_NON_KEY_HEADERS = frozenset(
    {
        "idempotency-key",
        "x-idempotency-key",
        "sec-websocket-key",
        "cache-key",
        "x-cache-key",
        "content-key",
    }
)

# by name, in a query or a body: a key, a token, and what an OAuth token request sends (Adobe IMS's `/ims/token/v3`, for one)
KEY_PARAMS = frozenset(
    {
        "api_key",
        "apikey",
        "api-key",
        "api_token",
        "auth_token",
        "access_token",
        "token",
        "client_secret",
        "refresh_token",
        "client_assertion",
        "password",
        "passwd",
        "secret",
        "private_key",
    }
)
_NON_KEY_PARAMS = frozenset(
    {
        "idempotency_key",
        "cache_key",
        "sort_key",
        "partition_key",
        "primary_key",
        "foreign_key",
        "public_key",
        "page_token",
        "next_page_token",
        "continuation_token",
    }
)
_BODY_WRAPPERS = frozenset({"json.dumps", "urllib.parse.urlencode"})
_MAX_BODY_DEPTH = 3
_OAUTH_BODY_MARKERS = frozenset({"grant_type", "client_secret", "client_id"})
_TOKEN_RESPONSE_KEYS = frozenset(
    {
        "access_token",
        "token",
        "id_token",
        "jwt",
        "bearer_token",
        "auth_token",
        "api_token",
        "session_token",
        "refresh_token",
    }
)
# where a call's body is given, by keyword: a form, or JSON
BODIES = ("data", "json")
# where `requests` takes these arguments when they are written without their names, by the call's name
_POSITIONS: dict[str, dict[str, int]] = {
    "get": {"params": 1},
    "post": {"data": 1, "json": 2},
    "put": {"data": 1},
    "patch": {"data": 1},
    "request": {"params": 2, "data": 3, "headers": 4},
    "Request": {"headers": 2, "data": 4, "params": 5},
}
# what makes a group of routes, and the argument that puts a path in front of each
ROUTERS = {"APIRouter": "prefix", "Blueprint": "url_prefix"}
DEPENDS = ("Depends", "Security")
MAX_DEPENDS = 3

_URL_PATH = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/{}-]{0,400}")
# What in a written path is a credential rather than the name of a resource (`_masked`): a Telegram
# bot token (`bot<digits>:<secret>`, with or without its `bot`), the secret that ends a Slack incoming
# webhook (`/services/T…/B…/<secret>`), and a long random-looking run of letters and digits: 20 or more
# holding a digit and both cases, or 32 or more hex digits holding a letter and a digit. A word, a
# version, a date or a UUID written with its hyphens is none of these.
_BOT_TOKEN = re.compile(r"[0-9]{5,16}:[A-Za-z0-9_-]{30,}")
_SLACK_HOOK = re.compile(r"(/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/)[^/]+")
_RANDOM_RUN = re.compile(r"[A-Za-z0-9]{20,}")
_HEX_RUN = re.compile(r"[0-9A-Fa-f]{32,}")
_METHOD = re.compile(r"[A-Z]{1,12}")
_QUERY_KEY = re.compile(r"[?&]([A-Za-z0-9_.-]{1,64})=$")
_PERCENT_SPEC = re.compile(r"%(?:\((?P<name>[^)]+)\))?(?P<kind>[sdifrx%])")


def is_key_header(name: str) -> bool:
    """Return whether an HTTP header name is a known credential header or names a key, token, or secret.

    Args:
        name: The HTTP header name.

    Returns:
        True when the header carries a credential by convention or name.
    """
    lower = name.lower()
    return lower in KEY_HEADERS or (lower not in _NON_KEY_HEADERS and says_key(name))


def is_key_param(name: str) -> bool:
    """Return whether a query or body parameter name carries a credential.

    Args:
        name: The query or request-body field name.

    Returns:
        True when the field carries a credential by convention or suffix.
    """
    lower = name.lower()
    normalized = lower.replace("-", "_")
    return lower in KEY_PARAMS or (normalized not in _NON_KEY_PARAMS and ends_as_key(name))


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
    def __init__(
        self, parent: _Scope | None, owner: ast.AST | None = None, cls: ast.ClassDef | None = None
    ) -> None:
        self.parent = parent
        self.owner = owner  # the function this scope is the body of, if it is one
        self.cls: ast.ClassDef | None = (
            cls if cls is not None else (parent.cls if parent is not None else None)
        )
        # name -> the one expression it was assigned, or None when it is bound more than once or otherwise
        self.bound: dict[str, ast.expr | None] = {}
        self.all_bindings: dict[str, list[ast.expr | None]] = {}
        self.globals: set[str] = set()
        self.once: set[str] = set()  # the names bound exactly once here
        self.typed: dict[
            str, ast.expr
        ] = {}  # a parameter bound nowhere else: what it is annotated as
        self.imports: dict[str, str] = {}  # local or module imports bound in this scope
        self.non_import_bound: set[str] = (
            set()
        )  # names bound by non-import statements in this scope
        self.depends: dict[
            str, ast.expr
        ] = {}  # parameter name -> Depends(fn) / Security(fn) target

    def bind(
        self,
        name: str,
        value: ast.expr | None,
        annotation: ast.expr | None = None,
        *,
        is_import: bool = False,
    ) -> None:
        if not is_import:
            self.non_import_bound.add(name)
        self.all_bindings.setdefault(name, []).append(value)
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
        found = self.find_with_scope(name)
        return found[0] if found is not None else None

    def find_with_scope(self, name: str) -> tuple[ast.expr, _Scope] | None:
        """Return `(expr, owning_scope)` for a single-assigned `name` in this function or at module level."""
        scope: _Scope | None = self
        while scope is not None:
            if name in scope.bound:
                val = scope.bound[name]
                return (val, scope) if val is not None else None
            # Skip class bodies and enclosing functions: only the module's own names are looked at next,
            # unless an enclosing function binds the name, which hides the module's.
            if scope.shadowed_by_enclosing_function(name):
                return None
            while scope.parent is not None and scope.parent.parent is not None:
                scope = scope.parent
            scope = scope.parent
        return None

    def shadowed_by_enclosing_function(self, name: str) -> bool:
        """Whether a function between here and the module binds `name`, hiding the module's own."""
        scope = self.parent
        while scope is not None and scope.parent is not None:
            if scope.owner is not None and name in scope.bound:
                return True
            scope = scope.parent
        return False

    def import_of(self, name: str) -> str | None:
        """Resolve `name` as an import in lexical scope, returning None if shadowed by a non-import binding."""
        scope: _Scope | None = self
        while scope is not None:
            if name in scope.non_import_bound:
                return None
            if name in scope.imports:
                return scope.imports[name]
            scope = scope.parent
        return None


class _Session:
    """An object that sends the same headers with every call: where it points, and the keys it carries."""

    def __init__(self, base: str | None, maker: str = "") -> None:
        self.base = base  # a written base URL, None when there is none, "" when it is computed
        self.maker = maker
        self.keys: list[tuple[str, ast.expr, _Scope]] = []
        self.opaque_headers = False
        self.opaque_auth = False
        self.mutations: list[
            tuple[int, _Scope, list[tuple[str, ast.expr, _Scope]], bool, bool]
        ] = []

    def keys_at(
        self, call_line: int, call_scope: _Scope
    ) -> tuple[list[tuple[str, ast.expr, _Scope]], bool, bool]:
        """Return `(keys, opaque_headers, opaque_auth)` active at `(call_line, call_scope)`."""
        keys = list(self.keys)
        op_h = self.opaque_headers
        op_a = self.opaque_auth
        for mut_line, mut_scope, mut_keys, mut_op_h, mut_op_a in self.mutations:
            if mut_scope is call_scope and mut_line > call_line:
                continue
            keys.extend(mut_keys)
            op_h = op_h or mut_op_h
            op_a = op_a or mut_op_a
        return keys, op_h, op_a


class _Request:
    """A prepared HTTP request object (`urllib.request.Request` or `requests.Request`)."""

    def __init__(
        self,
        method: str,
        url: ast.expr | None,
        scope: _Scope,
        keys: list[tuple[str, ast.expr, _Scope]],
        opaque_headers: bool = False,
        opaque_auth: bool = False,
    ) -> None:
        self.method = method
        self.url = url
        self.scope = scope
        self.keys = keys
        self.opaque_headers = opaque_headers
        self.opaque_auth = opaque_auth


class _File:
    def __init__(self, rel: str, repository: str, facts: Facts, index: LineIndex) -> None:
        self.rel, self.repository, self.facts, self.index = rel, repository, facts, index
        self.source = file_node(rel)
        self.imports: dict[str, str] = {}
        self.sessions: dict[int, _Session] = {}  # by the call that made the session
        self.requests: dict[int, _Request] = {}  # by the call that made a Request object
        self.members: dict[
            int, dict[str, tuple[ast.expr, _Scope] | None]
        ] = {}  # by ClassDef id: single-assigned `self.<attr>`
        self.helpers: dict[
            tuple[int | None, str], tuple[ast.expr, _Scope] | None
        ] = {}  # single-return zero-arg helper functions/methods
        self.fn_returns: dict[
            tuple[int | None, str], list[tuple[ast.expr, _Scope]] | None
        ] = {}  # all return expressions of top-level functions/methods (None when defined twice)
        self.global_writes: dict[
            str, list[tuple[ast.expr | None, _Scope]]
        ] = {}  # module-level + `global X` assignments for global cache tracking
        self.dict_updates: dict[
            tuple[int, str], list[tuple[int, _Scope, str, ast.expr, _Scope]]
        ] = {}  # same-scope `d["k"] = v` / `d.update(...)` with line ordering
        self.opaque_dict_updates: dict[
            tuple[int, str], list[tuple[int, _Scope]]
        ] = {}  # same-scope `d.update(<opaque>)` with line ordering
        self.uses: dict[
            int, list[tuple[str, ast.Call, _Scope]]
        ] = {}  # calls made on a known client, by the call that made it
        self.entra_scopes: dict[
            int, list[tuple[str, str, ast.Call, _Scope]]
        ] = {}  # synthetic Entra scope targets `(scope, resource, call, scope)` for a credential call
        self.token_providers: dict[
            int, ast.Call
        ] = {}  # get_bearer_token_provider call id -> underlying Entra credential ast.Call
        self.routes: dict[
            int, list[tuple[Node, str]]
        ] = {}  # by function: the routes it serves, and how
        self.models: dict[
            str, _Model
        ] = {}  # the pydantic models written at the top of the file, by name
        self.classes: dict[
            str, ast.ClassDef
        ] = {}  # every class written once at the top of the file, a model or not, by name
        self.returns: dict[
            str, ast.expr
        ] = {}  # by function at the top of the file: what it says it returns
        self.module = _Scope(None)  # the scope of the top of the file
        # traced candidate sets already agreed on, by candidates, depth and path: names bound many times
        self.agreed: dict[
            tuple[tuple[tuple[int, int], ...], int, frozenset[tuple[int, str]]],
            list[tuple[str, Node | None, str]],
        ] = {}
        # by the call a name at the top of the file is given, once: that name, which another file may import
        self.made: dict[int, str] = {}
        # each name the top of the file imports, once: the module as written (its dots kept), and the name there
        # (empty when the name is the module itself)
        self.imported: dict[str, tuple[str, str]] = {}
        self.ir_sinks: dict[int, str] = {}  # by ast.Call id: emitted SinkCall.sink_id
        self.fn_scopes: dict[int, _Scope] = {}  # by FunctionDef/AsyncFunctionDef id: body scope

    def member(self, scope: _Scope, name: str) -> tuple[ast.expr, _Scope] | None:
        """The single expression `self.<name>` was assigned in `scope`'s enclosing class, else None."""
        return self.members.get(id(scope.cls), {}).get(name) if scope.cls is not None else None

    def helper(self, scope: _Scope, call: ast.Call) -> tuple[ast.expr, _Scope] | None:
        """The single returned expression of a zero-arg same-file helper `fn()` or `self.fn()`."""
        if call.args or call.keywords:
            return None
        if isinstance(call.func, ast.Name) and scope.home(call.func.id) is self.module:
            return self.helpers.get((None, call.func.id))
        if (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "self"
            and scope.cls is not None
        ):
            return self.helpers.get((id(scope.cls), call.func.attr))
        return None

    def evidence(self, at: ast.AST, reader: str, text: str) -> Evidence:
        return Evidence(self.rel, getattr(at, "lineno", 1), reader, bounded(text))

    def unresolved(self, at: ast.AST, reader: str, reason: str, text: str) -> None:
        self.facts.unresolved.add(
            Unresolved(self.rel, getattr(at, "lineno", 1), reader, reason, bounded(text))
        )

    def dotted(self, node: ast.AST, scope: _Scope | None = None) -> str:
        """`a.b.c` as text, with its first name replaced by what that name was imported as. Empty if it is not a dotted name."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute) and len(parts) < MAX_DOTTED:
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return ""
        if scope is not None:
            resolved = scope.import_of(node.id)
            if resolved is not None:
                return ".".join([resolved, *reversed(parts)])
            if (
                node.id in scope.bound
                or scope.shadowed_by_enclosing_function(node.id)
                or node.id in self.module.non_import_bound
            ):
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
    if isinstance(node, ast.Subscript) and f.dotted(node.value, scope) == "os.environ":
        name = _text(node.slice)
        if name is None or not _ENV_NAME.fullmatch(name):
            return "computed", None, "os.environ[...]"
        return "read", env(f.repository, name), f"os.environ[{name}]"
    if not isinstance(node, ast.Call):
        return None
    # Resolved by its imports alone: a client held in a name (`client.secrets.kv...`) is still the client's call.
    called = f.dotted(node.func)
    method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
    # Only the environment must not be taken from a name that shadows `os` (a parameter named `os`).
    if called in ("os.getenv", "os.environ.get") and f.dotted(node.func, scope) == called:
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


def _is_class_instance(scope: _Scope, name: str) -> bool:
    """Return whether `name` is `self` or a local bound to `cls(...)` / `ClassName(...)` inside `scope.cls`."""
    if name == "self":
        return True
    if scope.cls is None:
        return False
    val = scope.find(name)
    return (
        isinstance(val, ast.Call)
        and isinstance(val.func, ast.Name)
        and val.func.id in ("cls", scope.cls.name)
    )


def _http_call_keys(
    f: _File, call: ast.Call, scope: _Scope
) -> list[tuple[ast.expr, _Scope]] | None:
    """If `call` is an HTTP request call, return the `(expr, scope)` pairs of credentials it carries."""
    called = f.dotted(call.func, scope)
    if called in HTTP_CALLS:
        url_pos = 1 if called.endswith(".request") else 0
        _, in_query = _url(f, _argument(call, "url", url_pos), scope)
        return [(val, val_scope) for _, val, val_scope in (*_keys_in(f, call, scope), *in_query)]
    if called == "urllib.request.urlopen":
        req = _prepared_request(f, _argument(call, "url", 0), scope)
        if req is None:
            return None
        _, in_query = _url(f, req.url, req.scope)
        return [(val, val_scope) for _, val, val_scope in (*req.keys, *in_query)]
    if isinstance(call.func, ast.Attribute) and call.func.attr in (*VERBS, "request", "send"):
        made = _made(f, call.func.value, scope)
        if made is not None and id(made) in f.sessions:
            session = f.sessions[id(made)]
            sess_keys, _, _ = session.keys_at(getattr(call, "lineno", 1), scope)
            if call.func.attr == "send":
                req = _prepared_request(f, _argument(call, "request", 0), scope)
                req_keys = req.keys if req is not None else []
                return [(val, val_scope) for _, val, val_scope in (*sess_keys, *req_keys)]
            url_pos = 1 if call.func.attr == "request" else 0
            _, in_query = _url(f, _argument(call, "url", url_pos), scope)
            return [
                (val, val_scope)
                for _, val, val_scope in (*sess_keys, *_keys_in(f, call, scope), *in_query)
            ]
    return None


def _unwrap_token_exchange(
    f: _File, node: ast.expr, scope: _Scope
) -> list[tuple[ast.expr, _Scope]] | None:
    """If `node` extracts a token field (e.g. `response["access_token"]`) from an HTTP call, return its carried keys."""
    cur: ast.expr
    cur_scope = scope
    if isinstance(node, ast.Subscript):
        key_name = _text(node.slice)
        if key_name is None or key_name.lower() not in _TOKEN_RESPONSE_KEYS:
            return None
        cur = node.value
    elif (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and node.args
    ):
        key_name = _text(node.args[0])
        if key_name is None or key_name.lower() not in _TOKEN_RESPONSE_KEYS:
            return None
        cur = node.func.value
    else:
        return None
    for _ in range(MAX_HOPS * 2):
        if isinstance(cur, ast.Await):
            cur = cur.value
            continue
        if isinstance(cur, ast.Name):
            found = cur_scope.find_with_scope(cur.id)
            if found is None:
                return None
            cur, cur_scope = found
            continue
        if isinstance(cur, ast.Attribute) and cur.attr in ("text", "content"):
            cur = cur.value
            continue
        if isinstance(cur, ast.Subscript) and _text(cur.slice) is not None:
            cur = cur.value
            continue
        if isinstance(cur, ast.Call):
            http_keys = _http_call_keys(f, cur, cur_scope)
            if http_keys is not None:
                return http_keys
            if (
                isinstance(cur.func, ast.Attribute)
                and cur.func.attr in ("json", "read")
                and not cur.args
            ):
                cur = cur.func.value
                continue
            if (
                isinstance(cur.func, ast.Attribute)
                and cur.func.attr == "get"
                and cur.args
                and _text(cur.args[0]) is not None
            ):
                cur = cur.func.value
                continue
            if (
                f.dotted(cur.func, cur_scope) in ("json.loads", "orjson.loads", "ujson.loads")
                and cur.args
            ):
                cur = cur.args[0]
                continue
        return None
    return None


def _dedupe_reads(
    reads: list[tuple[str, Node | None, str]],
) -> list[tuple[str, Node | None, str]]:
    """Preserve order while deduplicating traced read tuples by `(kind, node_id, how)`."""
    seen: set[tuple[str, str, str]] = set()
    out: list[tuple[str, Node | None, str]] = []
    for item in reads:
        key = (item[0], item[1].id if item[1] is not None else "", item[2])
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _reached_branches(node: ast.BoolOp) -> list[ast.expr]:
    """The branches of an `or` that may give its value: up to and with the first written non-empty constant."""
    reached: list[ast.expr] = []
    for branch in node.values:
        reached.append(branch)
        if isinstance(branch, ast.Constant) and branch.value:
            break
    return reached


def _agree_all(
    f: _File,
    candidates: list[tuple[ast.expr, _Scope]],
    depth: int,
    seen: frozenset[tuple[int, str]],
) -> list[tuple[str, Node | None, str]]:
    """Return traced reads only when every candidate resolves to the exact same non-empty set of reads."""
    if not candidates:
        return []
    key = (tuple((id(expr), id(expr_scope)) for expr, expr_scope in candidates), depth, seen)
    if key in f.agreed:
        return list(f.agreed[key])
    first_results: list[tuple[str, Node | None, str]] | None = None
    first_ids: frozenset[str] | None = None
    for expr, expr_scope in candidates:
        res = _follow_all(f, expr, expr_scope, depth, seen)
        ids = frozenset(r[1].id for r in res if r[1] is not None)
        if not ids:
            f.agreed[key] = []
            return []
        if first_ids is None:
            first_ids = ids
            first_results = res
        elif ids != first_ids:
            f.agreed[key] = []
            return []
    f.agreed[key] = first_results or []
    return list(f.agreed[key])


def _follow_all(
    f: _File,
    node: ast.expr,
    scope: _Scope,
    depth: int = 0,
    seen: frozenset[tuple[int, str]] = frozenset(),
    var_hops: int = 0,
) -> list[tuple[str, Node | None, str]]:
    """Trace a key expression to all underlying env/store reads, including minted tokens, caches, and helpers."""
    if depth >= MAX_HOPS * 2 or var_hops >= MAX_HOPS:
        return []
    found = _source(f, node, scope)
    if found is not None:
        return [found]
    exchanged = _unwrap_token_exchange(f, node, scope)
    if exchanged is not None:
        minted: list[tuple[str, Node | None, str]] = []
        for val_expr, val_scope in exchanged:
            minted.extend(_in_header_all(f, val_expr, val_scope, depth + 1, seen))
        return _dedupe_reads(minted)
    if isinstance(node, ast.Await):
        return _follow_all(f, node.value, scope, depth + 1, seen, var_hops)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        # `os.getenv("A") or os.getenv("B")`: which name is sent depends on the environment, so
        # every branch is followed and each read found is kept. A literal branch finds no read.
        # A branch after a written non-empty constant is never reached and is not followed.
        either: list[tuple[str, Node | None, str]] = []
        for branch in _reached_branches(node):
            either.extend(_follow_all(f, branch, scope, depth + 1, seen, var_hops + 1))
        return _dedupe_reads(either)
    if isinstance(node, ast.IfExp):
        branches = [b for b in (node.body, node.orelse) if not _is_none(b)]
        return _agree_all(f, [(b, scope) for b in branches], depth + 1, seen)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in UNWRAPPED
        and not node.args
    ):
        return _follow_all(f, node.func.value, scope, depth + 1, seen, var_hops + 1)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "str"
        and len(node.args) == 1
    ):
        return _follow_all(f, node.args[0], scope, depth + 1, seen, var_hops + 1)
    if isinstance(node, ast.Call):
        fn_key: tuple[int | None, str] | None = None
        if isinstance(node.func, ast.Name) and scope.home(node.func.id) is f.module:
            fn_key = (None, node.func.id)
        elif (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "self"
            and scope.cls is not None
        ):
            fn_key = (id(scope.cls), node.func.attr)
        if fn_key is not None:
            marker = (0 if fn_key[0] is None else fn_key[0], f"fn:{fn_key[1]}")
            if marker not in seen:
                returns = f.fn_returns.get(fn_key)
                if returns:
                    non_none = [(ret, ret_scope) for ret, ret_scope in returns if not _is_none(ret)]
                    return _agree_all(f, non_none, depth + 1, seen | {marker})
        return []
    if isinstance(node, ast.Name):
        marker = (id(scope), f"var:{node.id}")
        if marker in seen:
            return []
        found_var = scope.find_with_scope(node.id)
        if found_var is not None:
            return _follow_all(
                f, found_var[0], found_var[1], depth + 1, seen | {marker}, var_hops + 1
            )
        if node.id not in scope.bound and scope.shadowed_by_enclosing_function(node.id):
            return []
        owner = scope if node.id in scope.bound else f.module
        owner_marker = (id(owner), f"multi:{node.id}")
        if owner_marker in seen:
            return []
        if owner is f.module and node.id in f.global_writes:
            writes = f.global_writes[node.id]
            if writes and all(expr is not None for expr, _ in writes):
                non_none = [
                    (expr, s) for expr, s in writes if expr is not None and not _is_none(expr)
                ]
                return _agree_all(f, non_none, depth + 1, seen | {marker, owner_marker})
        else:
            bindings = owner.all_bindings.get(node.id, [])
            if bindings and all(b is not None for b in bindings):
                non_none = [(b, owner) for b in bindings if b is not None and not _is_none(b)]
                return _agree_all(f, non_none, depth + 1, seen | {marker, owner_marker})
        return []
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name) and _is_class_instance(scope, node.value.id):
            member = f.member(scope, node.attr)
            if member is not None:
                return _follow_all(f, member[0], member[1], depth + 1, seen, var_hops + 1)
        # `settings.field`: the one name that field of a settings class of this file is read from.
        model = _instance(f, node.value, scope, node.attr)
        reads = model.reads.get(node.attr, []) if model is not None else []
        return (
            [("read", reads[0], f"{model.name}.{node.attr}")]
            if model is not None and len(reads) == 1
            else []
        )
    return []


def _follow(f: _File, node: ast.expr, scope: _Scope) -> tuple[str, Node | None, str] | None:
    """Trace a key expression to its first env or store read."""
    results = _follow_all(f, node, scope)
    return results[0] if results else None


def _in_header_all(
    f: _File,
    value: ast.expr,
    scope: _Scope,
    depth: int = 0,
    seen: frozenset[tuple[int, str]] = frozenset(),
) -> list[tuple[str, Node | None, str]]:
    """All reads inside a header's value: itself, an f-string, `+`, `.format()`, `%`, base64, or a bound variable."""
    found = _follow_all(f, value, scope, depth, seen)
    if found or depth >= MAX_HOPS * 2:
        return found
    if isinstance(value, ast.Name):
        marker = (id(scope), f"hdr:{value.id}")
        if marker in seen:
            return []
        found_var = scope.find_with_scope(value.id)
        return (
            _in_header_all(f, found_var[0], found_var[1], depth + 1, seen | {marker})
            if found_var is not None
            else []
        )
    if (
        isinstance(value, ast.Attribute)
        and isinstance(value.value, ast.Name)
        and _is_class_instance(scope, value.value.id)
    ):
        member = f.member(scope, value.attr)
        return (
            _in_header_all(f, member[0], member[1], depth + 1, seen) if member is not None else []
        )
    candidates: list[ast.expr] = []
    if isinstance(value, ast.JoinedStr):
        candidates = [v.value for v in value.values if isinstance(v, ast.FormattedValue)]
    elif isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add):
        candidates = [value.left, value.right]
    elif isinstance(value, ast.BinOp) and isinstance(value.op, ast.Mod):
        if isinstance(value.right, ast.Tuple):
            candidates = list(value.right.elts)
        elif isinstance(value.right, ast.Dict):
            candidates = list(value.right.values)
        else:
            candidates = [value.right]
    elif isinstance(value, ast.Call):
        if isinstance(value.func, ast.Attribute) and value.func.attr == "format":
            candidates = [*value.args, *(kw.value for kw in value.keywords)]
        elif isinstance(value.func, ast.Attribute) and value.func.attr in ("encode", "decode"):
            candidates = [value.func.value]
        elif f.dotted(value.func) in BASE64_CALLS and value.args:
            candidates = [value.args[0]]
    collected: list[tuple[str, Node | None, str]] = []
    for part in candidates:
        inner = _in_header_all(f, part, scope, depth + 1, seen)
        collected.extend(inner)
    return _dedupe_reads(collected)


def _const_str(f: _File, node: ast.expr | None, scope: _Scope, depth: int = 0) -> str | None:
    """A string literal, or a single-assigned variable / `self.<attr>` holding one."""
    if node is None or depth >= MAX_HOPS:
        return None
    text = _text(node)
    if text is not None:
        return text
    if isinstance(node, ast.Name):
        found_var = scope.find_with_scope(node.id)
        return (
            _const_str(f, found_var[0], found_var[1], depth + 1) if found_var is not None else None
        )
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
    ):
        member = f.member(scope, node.attr)
        return _const_str(f, member[0], member[1], depth + 1) if member is not None else None
    return None


def _is_safe_host(text: str) -> bool:
    """Return whether `text` is a plain domain name or IPv4 address (with optional `:port`) and no credentials."""
    if not text or any(ch in text for ch in "@?#/{} \t\r\n_="):
        return False
    host_part, sep, port_part = text.partition(":")
    if sep and (not port_part.isdigit() or not (1 <= int(port_part) <= 65535)):
        return False
    if not host_part or len(host_part) > 253 or "." not in host_part:
        return False
    if any(pattern.fullmatch(host_part) for _, pattern in _CREDENTIAL_SHAPES):
        return False
    try:
        ipaddress.IPv4Address(host_part)
        return True
    except ValueError:
        pass
    labels = host_part.split(".")
    return all(_DOMAIN_LABEL.fullmatch(label) for label in labels) and bool(
        _DOMAIN_TLD.fullmatch(labels[-1])
    )


def _is_safe_host_or_url(text: str) -> bool:
    """Return whether `text` is a safe `http(s)://host[/path]` URL or bare `host[:port][/path]` with no credentials."""
    if not text or any(ch in text for ch in "@?# \t\r\n"):
        return False
    rest = text.split("://", 1)[1] if text.startswith(("https://", "http://")) else text
    host_part, sep, path_part = rest.partition("/")
    if not _is_safe_host(host_part):
        return False
    if sep:
        if ":" in path_part or "=" in path_part or not _URL_PATH.fullmatch("/" + path_part):
            return False
        if any(
            pattern.fullmatch(segment)
            for segment in path_part.split("/")
            if segment
            for _, pattern in _CREDENTIAL_SHAPES
        ):
            return False
    return True


def _safe_url_fallback(
    f: _File, node: ast.expr | None, scope: _Scope, depth: int = 0
) -> str | None:
    """Extract a safe domain/IP/URL fallback from `os.getenv(k, default)`, `os.environ.get(k, default)`, or `x or default`."""
    if node is None or depth >= MAX_HOPS:
        return None
    if isinstance(node, ast.Name):
        found_var = scope.find_with_scope(node.id)
        return (
            _safe_url_fallback(f, found_var[0], found_var[1], depth + 1)
            if found_var is not None
            else None
        )
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
    ):
        member = f.member(scope, node.attr)
        return (
            _safe_url_fallback(f, member[0], member[1], depth + 1) if member is not None else None
        )
    default_expr: ast.expr | None = None
    if isinstance(node, ast.Call) and f.dotted(node.func) in ("os.getenv", "os.environ.get"):
        env_key = _text(_argument(node, "key", 0))
        if env_key is not None and says_key(env_key):
            return None
        default_expr = _argument(node, "default", 1)
    elif isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or) and len(node.values) >= 2:
        first_src = _source(f, node.values[0], scope)
        if first_src is not None and first_src[1] is not None:
            env_name = str(dict(first_src[1].attrs).get("name", ""))
            if env_name and says_key(env_name):
                return None
        default_expr = node.values[-1]
    if default_expr is None:
        return None
    default_str = _const_str(f, default_expr, scope)
    return default_str if default_str is not None and _is_safe_host_or_url(default_str) else None


def _url_pieces(
    f: _File, node: ast.expr | None, scope: _Scope, depth: int = 0
) -> list[str | tuple[ast.expr, _Scope]] | None:
    """Break a URL expression into literal strings and dynamic `(expr, scope)` pieces, or None."""
    if node is None or depth >= MAX_HOPS:
        return None
    text = _text(node)
    if text is not None:
        return [text]
    if isinstance(node, ast.Name):
        found_var = scope.find_with_scope(node.id)
        return (
            _url_pieces(f, found_var[0], found_var[1], depth + 1) if found_var is not None else None
        )
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
    ):
        member = f.member(scope, node.attr)
        return _url_pieces(f, member[0], member[1], depth + 1) if member is not None else None
    fallback = _safe_url_fallback(f, node, scope, depth)
    if fallback is not None:
        return [fallback]
    pieces: list[str | tuple[ast.expr, _Scope]] = []

    def put_dynamic(expr: ast.expr) -> None:
        named = _const_str(f, expr, scope) or _safe_url_fallback(f, expr, scope)
        in_query = any("?" in p for p in pieces if isinstance(p, str))
        expr_name = (
            expr.id
            if isinstance(expr, ast.Name)
            else (expr.attr if isinstance(expr, ast.Attribute) else "")
        )
        prefix = (
            "".join(p for p in pieces if isinstance(p, str))
            if all(isinstance(p, str) for p in pieces)
            else ""
        )
        # Only inline a constant where it starts the URL, is a safe host/IP after http(s)://,
        # or is a plain path segment: never inside a query string, never a secret-named variable,
        # and never a path carrying `:`.
        if (
            named is not None
            and not in_query
            and not says_key(expr_name)
            and (
                (not pieces and named.startswith(("https://", "http://")))
                or (
                    prefix in ("https://", "http://")
                    and _is_safe_host_or_url(named)
                    and not named.startswith(("https://", "http://"))
                )
                or (named.startswith("/") and ":" not in named and "?" not in named)
            )
        ):
            pieces.append(named)
        else:
            pieces.append((expr, scope))

    if isinstance(node, ast.JoinedStr):
        for part in node.values:
            if isinstance(part, ast.FormattedValue):
                put_dynamic(part.value)
            elif (part_text := _text(part)) is not None:  # pragma: no branch
                pieces.append(part_text)
        return pieces
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        if isinstance(node.left, ast.Name | ast.Attribute):
            put_dynamic(node.left)
        else:
            left = _url_pieces(f, node.left, scope, depth + 1)
            if left is not None:
                pieces.extend(left)
            else:
                put_dynamic(node.left)
        if isinstance(node.right, ast.Name | ast.Attribute):
            put_dynamic(node.right)
        else:
            right = _url_pieces(f, node.right, scope, depth + 1)
            if right is not None:
                pieces.extend(right)
            else:
                put_dynamic(node.right)
        return pieces if any(isinstance(p, str) for p in pieces) else None
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and (template := _text(node.func.value)) is not None
    ):
        kw = {k.arg: k.value for k in node.keywords if k.arg is not None}
        auto = 0
        try:
            parsed = list(string.Formatter().parse(template))
        except ValueError:
            return None
        for literal, field_name, _, _ in parsed:
            if literal:
                pieces.append(literal)
            if field_name is None:
                continue
            head = field_name.split(".", 1)[0].split("[", 1)[0]
            arg: ast.expr | None = None
            if head == "":
                arg = node.args[auto] if auto < len(node.args) else None
                auto += 1
            elif head.isdigit():
                idx = int(head)
                arg = node.args[idx] if idx < len(node.args) else None
            else:
                arg = kw.get(head)
            if arg is not None:
                put_dynamic(arg)
            else:
                pieces.append((node, scope))
        return pieces if any(isinstance(p, str) for p in pieces) else None
    if (
        isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.Mod)
        and (template := _text(node.left)) is not None
    ):
        pos_args = list(node.right.elts) if isinstance(node.right, ast.Tuple) else [node.right]
        dict_args = (
            {
                k_str: v
                for k, v in zip(node.right.keys, node.right.values, strict=True)
                if (k_str := _text(k)) is not None
            }
            if isinstance(node.right, ast.Dict)
            else {}
        )
        at = 0
        idx = 0
        for match in _PERCENT_SPEC.finditer(template):
            if match.start() > at:
                pieces.append(template[at : match.start()])
            at = match.end()
            if match["kind"] == "%":
                pieces.append("%")
                continue
            if match["name"] is not None:
                val = dict_args.get(match["name"])
            else:
                val = pos_args[idx] if idx < len(pos_args) else None
                idx += 1
            if val is not None:
                put_dynamic(val)
            else:
                pieces.append((node, scope))
        if at < len(template):
            pieces.append(template[at:])
        return pieces if any(isinstance(p, str) for p in pieces) else None
    if isinstance(node, ast.Call) and f.dotted(node.func) == "urllib.parse.urljoin":
        base_str = _const_str(f, _argument(node, "base", 0), scope)
        rel_pieces = _url_pieces(f, _argument(node, "url", 1), scope, depth + 1)
        if base_str is not None and rel_pieces is not None:
            head_str = rel_pieces[0] if isinstance(rel_pieces[0], str) else ""
            try:
                joined = urllib.parse.urljoin(base_str, head_str)
            except ValueError:
                return None
            rest = rel_pieces[1:] if isinstance(rel_pieces[0], str) else rel_pieces
            return [joined, *rest]
    return None


def _hostname(text: str) -> str:
    """The host of a URL literal, or "" when the literal is not a parseable URL."""
    try:
        return urllib.parse.urlparse(text).hostname or ""
    except ValueError:
        return ""


def _url(
    f: _File, node: ast.expr | None, scope: _Scope
) -> tuple[str | None, list[tuple[str, ast.expr, _Scope]]]:
    """A URL as written (with `{}` for computed parts), and any key parameters found in its query string."""
    pieces = _url_pieces(f, node, scope)
    if pieces is None:
        return None, []
    text = ""
    keys: list[tuple[str, ast.expr, _Scope]] = []
    for piece in pieces:
        if isinstance(piece, str):
            text += piece
            continue
        named = _QUERY_KEY.search(text)
        if named is not None and "?" in text and is_key_param(named[1]):
            keys.append((f"query[{named[1]}]", piece[0], piece[1]))
        text += "{}"
    return text, keys


def _url_env_name(f: _File, node: ast.expr | None, scope: _Scope) -> str:
    """Return the env-var name when a dynamic URL expression traces to an env read, else ''."""
    if node is None:
        return ""
    traced = _follow(f, node, scope)
    if traced is not None and traced[1] is not None and traced[1].kind == "env":
        return str(dict(traced[1].attrs).get("name", ""))
    pieces = _url_pieces(f, node, scope)
    if pieces:
        for piece in pieces:
            if not isinstance(piece, str):
                sub = _follow(f, piece[0], piece[1])
                if sub is not None and sub[1] is not None and sub[1].kind == "env":
                    return str(dict(sub[1].attrs).get("name", ""))
                break
    return ""


def _credential_segment(segment: str) -> bool:
    """Return whether one segment of a written path holds a credential, by its shape alone.

    The segment is read percent-decoded, and each piece of it between computed parts (`{}`) on its
    own. A piece holds a credential where a known vendor shape (`model._CREDENTIAL_SHAPES`) or a
    Telegram bot token is found anywhere in it, or where it has a long random-looking run (`_RANDOM_RUN`,
    `_HEX_RUN`).
    """
    for piece in urllib.parse.unquote(segment).split("{}"):
        if any(pattern.search(piece) for _, pattern in _CREDENTIAL_SHAPES) or _BOT_TOKEN.search(
            piece
        ):
            return True
        if any(
            any(ch.isdigit() for ch in run) and run != run.lower() and run != run.upper()
            for run in _RANDOM_RUN.findall(piece)
        ) or any(
            any(ch.isdigit() for ch in run) and any(ch.isalpha() for ch in run)
            for run in _HEX_RUN.findall(piece)
        ):
            return True
    return False


def _masked(path: str) -> str:
    """A written path with each segment that holds a credential put as `{}`, as a computed part is.

    A URL in code may carry its key in the path itself: a Telegram bot token, a Slack webhook's
    secret, a token as a resource name. The endpoint is still the same endpoint; only what would
    give the key away is left out, the same way on every run.
    """
    path = _SLACK_HOOK.sub(r"\1{}", path)
    return "/".join(
        "{}" if _credential_segment(segment) else segment for segment in path.split("/")
    )


def _place(text: str | None, base: str | None) -> tuple[str, str] | None:
    """The host and path a written URL names, or a written path under a session's written base.

    The host must be written out in full: a host with a computed part is no host. The query
    string is left out, so nothing passed in it is ever recorded, and so is any `user:password@`.
    A path segment that holds a credential is put as `{}` (`_masked`), so no key written into a
    URL reaches an endpoint's id or its evidence. Every reader that names an endpoint (Python,
    JavaScript, Go, Rust, Java, the shell, C and C++, and the files they share) places it here.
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
    return name, _masked(path)


def _chain(node: ast.AST) -> tuple[ast.AST | None, list[str]]:
    """`root.a.b` as its root and the names after it. No root when the chain is too long."""
    names: list[str] = []
    while isinstance(node, ast.Attribute):
        if len(names) >= MAX_DOTTED:
            return None, []
        names.append(node.attr)
        node = node.value
    return node, names[::-1]


def _made(f: _File, root: ast.AST | None, scope: _Scope) -> ast.Call | None:
    """The call that made the object a chain starts from: itself, a single-bound name, or `self.<attr>`."""
    if isinstance(root, ast.Call):
        return root
    if isinstance(root, ast.Name):
        given = scope.find(root.id)
        return given if isinstance(given, ast.Call) else None
    if (
        isinstance(root, ast.Attribute)
        and isinstance(root.value, ast.Name)
        and _is_class_instance(scope, root.value.id)
    ):
        member = f.member(scope, root.attr)
        return member[0] if member is not None and isinstance(member[0], ast.Call) else None
    return None


def _const_key(f: _File, node: ast.expr, scope: _Scope) -> bool:
    """Return whether `node` evaluates purely to a non-empty hardcoded string literal."""
    val = _const_str(f, node, scope)
    if val is not None:
        return bool(val)
    if isinstance(node, ast.JoinedStr):
        parts = [
            _const_str(f, p.value, scope, 1) if isinstance(p, ast.FormattedValue) else _text(p)
            for p in node.values
        ]
        return all(p is not None for p in parts) and any(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _const_str(f, node.left, scope, 1)
        right = _const_str(f, node.right, scope, 1)
        return left is not None and right is not None and bool(left + right)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        # `"..." or os.getenv("B")`: a written non-empty first branch is always the value.
        return _const_key(f, node.values[0], scope)
    return False


def _unwrap_auth(f: _File, node: ast.expr, scope: _Scope) -> tuple[ast.expr, _Scope] | None:
    """Unwrap a PyGithub `github.Auth.*` wrapper (or `.get_installation_auth(...)`) to its credential expr."""
    cur: ast.expr = node
    cur_scope = scope
    for _ in range(MAX_HOPS * 2):
        if isinstance(cur, ast.Name):
            found = cur_scope.find_with_scope(cur.id)
            if found is None:
                return None
            cur, cur_scope = found
            continue
        if (
            isinstance(cur, ast.Attribute)
            and isinstance(cur.value, ast.Name)
            and cur.value.id == "self"
        ):
            member = f.member(cur_scope, cur.attr)
            if member is None:
                return None
            cur, cur_scope = member
            continue
        if isinstance(cur, ast.Call):
            called = f.dotted(cur.func, cur_scope)
            if called in _PYGITHUB_AUTH_WRAPPERS:
                param, pos = _PYGITHUB_AUTH_WRAPPERS[called]
                inner = _argument(cur, param, pos)
                if inner is None:
                    return None
                if called == "github.Auth.AppInstallationAuth":
                    cur = inner
                    continue
                return inner, cur_scope
            if isinstance(cur.func, ast.Attribute) and cur.func.attr == "get_installation_auth":
                cur = cur.func.value
                continue
        return None
    return None


def _client_host(f: _File, node: ast.Call, scope: _Scope, called: str) -> str:
    """Return the static `base_url` hostname for a host-scoped client (e.g. PyGithub), else ''."""
    pos = _HOST_BASE_URL_CLIENTS.get(called)
    if pos is None:
        return ""
    base_url_expr = _argument(node, "base_url", pos)
    if base_url_expr is None:
        return ""
    url_text, _ = _url(f, base_url_expr, scope)
    place = _place(url_text, None)
    return place[0] if place is not None else ""


def _trace_all(
    f: _File, key: ast.expr, scope: _Scope, in_header: bool = False
) -> list[tuple[Node, str]] | str | None:
    """A key argument as "literal", "empty", all reads it leads to with how each is written, or None."""
    unwrapped = _unwrap_auth(f, key, scope)
    if unwrapped is not None:
        key, scope = unwrapped
    literal = _text(key)
    if literal is not None:
        return "literal" if literal else "empty"
    found = _in_header_all(f, key, scope) if in_header else _follow_all(f, key, scope)
    if found:
        resolved = [(item[1], item[2]) for item in found if item[1] is not None]
        return resolved if resolved else None
    if _const_key(f, key, scope):
        return "literal"
    return None


def _sent_all(
    f: _File,
    at: ast.AST,
    target: Node,
    how: str,
    key: ast.expr,
    scope: _Scope,
    in_header: bool = False,
) -> list[str]:
    """Record where one key argument goes for every read it traces to, or as a literal, or as unresolved.

    Returns the list of key ids that reach the target (`[""]` for a literal in code, `[]` when nothing recorded).
    """
    traced = _trace_all(f, key, scope, in_header)
    if traced == "empty":
        return []
    if traced == "literal":
        # The value is in the code. Its place is recorded, and nothing of it.
        f.facts.node(f.source)
        f.facts.edge(
            Edge(f.source.id, f.facts.node(target), "value-in-code"),
            f.evidence(at, READER_KEY, f"{how}=<a literal>)"),
        )
        return [""]
    if traced is None or isinstance(traced, str):
        f.unresolved(
            at,
            READER_KEY,
            "the key passed here is computed or comes from further away",
            f"{how}=...)",
        )
        return []
    sent_ids: list[str] = []
    for node_read, written in traced:
        f.facts.edge(
            Edge(
                f.facts.node(node_read),
                f.facts.node(target),
                "sent-to",
                "",
                attrs(through=bounded(how)),
            ),
            f.evidence(at, READER_KEY, f"{how}=<{written}>)"),
        )
        sent_ids.append(node_read.id)
    return sent_ids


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


def _dict_items(
    f: _File, node: ast.expr | None, scope: _Scope, depth: int = 0, at_line: int | None = None
) -> list[tuple[str, ast.expr, _Scope]]:
    """Key-value entries of a dict literal, `dict(...)`, `{**spread}`, `self.<attr>`, mutated dict var, or helper."""
    if node is None or depth >= MAX_HOPS:
        return []
    if isinstance(node, ast.Name):
        # `headers=h`, where `h` is given one dict written out or mutated in the same scope (the second audit, L8)
        found_var = scope.find_with_scope(node.id)
        items = (
            _dict_items(f, found_var[0], found_var[1], depth + 1, at_line)
            if found_var is not None
            else []
        )
        home = scope.home(node.id)
        if found_var is not None or home is not scope or node.id not in scope.bound:
            for mut_line, mut_scope, k, v, v_scope in f.dict_updates.get((id(home), node.id), []):
                if at_line is not None and mut_scope is scope and mut_line > at_line:
                    continue
                items.append((k, v, v_scope))
        return items
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
    ):
        member = f.member(scope, node.attr)
        return (
            _dict_items(f, member[0], member[1], depth + 1, at_line) if member is not None else []
        )
    if isinstance(node, ast.Dict):
        items = []
        for key_node, value in zip(node.keys, node.values, strict=True):
            if key_node is None:
                items.extend(_dict_items(f, value, scope, depth + 1, at_line))
            elif (name := _text(key_node)) is not None:
                items.append((name, value, scope))
        return items
    if isinstance(node, ast.Call):
        if f.dotted(node.func, scope) == "dict":
            items = []
            if node.args and isinstance(node.args[0], ast.List | ast.Tuple):
                for elt in node.args[0].elts:
                    if (
                        isinstance(elt, ast.Tuple | ast.List)
                        and len(elt.elts) == 2
                        and (name := _text(elt.elts[0])) is not None
                    ):
                        items.append((name, elt.elts[1], scope))
            for kw in node.keywords:
                if kw.arg is not None:
                    items.append((kw.arg, kw.value, scope))
            return items
        helped = f.helper(scope, node)
        if helped is not None:
            return _dict_items(f, helped[0], helped[1], depth + 1, None)
    return []


def _auth_pair(
    f: _File, user: ast.expr | None, password: ast.expr | None, scope: _Scope
) -> list[tuple[str, ast.expr, _Scope]]:
    """Extract credential expressions from a `(user, password)` auth pair."""
    found: list[tuple[str, ast.expr, _Scope]] = []
    pw_empty = password is None or _text(password) == "" or _is_none(password)
    if not pw_empty and password is not None:
        found.append(("auth[password]", password, scope))
    if (
        user is not None
        and not _is_none(user)
        and _text(user) != ""
        and (_follow(f, user, scope) is not None or pw_empty)
    ):
        found.append(("auth[user]", user, scope))
    return found


def _auth_keys(
    f: _File, expr: ast.expr | None, scope: _Scope, depth: int = 0
) -> list[tuple[str, ast.expr, _Scope]]:
    """Keys carried by `auth=(user, password)` or `HTTPBasicAuth`/`httpx.BasicAuth`/`aiohttp.BasicAuth`."""
    if expr is None or depth >= MAX_HOPS:
        return []
    if isinstance(expr, ast.Name):
        found_var = scope.find_with_scope(expr.id)
        return _auth_keys(f, found_var[0], found_var[1], depth + 1) if found_var is not None else []
    if (
        isinstance(expr, ast.Attribute)
        and isinstance(expr.value, ast.Name)
        and expr.value.id == "self"
    ):
        member = f.member(scope, expr.attr)
        return _auth_keys(f, member[0], member[1], depth + 1) if member is not None else []
    if isinstance(expr, ast.Tuple | ast.List) and len(expr.elts) == 2:
        return _auth_pair(f, expr.elts[0], expr.elts[1], scope)
    if isinstance(expr, ast.Call) and f.dotted(expr.func) in AUTH_WRAPPERS:
        user = _argument(expr, "username", 0) or _argument(expr, "login", 0)
        password = _argument(expr, "password", 1)
        return _auth_pair(f, user, password, scope)
    return []


def _dict_resolved(
    f: _File, node: ast.expr | None, scope: _Scope, depth: int = 0, at_line: int | None = None
) -> bool:
    """Return whether `node` (e.g. `headers=`) can be statically resolved to a dict structure."""
    if node is None or _is_none(node):
        return True
    if depth >= MAX_HOPS:
        return False
    if isinstance(node, ast.Name):
        found_var = scope.find_with_scope(node.id)
        if found_var is None:
            return False
        if any(
            at_line is None or mut_scope is not scope or mut_line <= at_line
            for mut_line, mut_scope in f.opaque_dict_updates.get((id(found_var[1]), node.id), [])
        ):
            return False
        return _dict_resolved(f, found_var[0], found_var[1], depth + 1, at_line)
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
    ):
        member = f.member(scope, node.attr)
        return (
            _dict_resolved(f, member[0], member[1], depth + 1, at_line)
            if member is not None
            else False
        )
    if isinstance(node, ast.Dict):
        return all(
            _dict_resolved(f, value, scope, depth + 1, at_line)
            for key_node, value in zip(node.keys, node.values, strict=True)
            if key_node is None
        )
    if isinstance(node, ast.Call):
        if f.dotted(node.func, scope) == "dict":
            return not any(kw.arg is None for kw in node.keywords)
        helped = f.helper(scope, node)
        return (
            _dict_resolved(f, helped[0], helped[1], depth + 1, None)
            if helped is not None
            else False
        )
    return False


def _opaque_auth(f: _File, call: ast.Call, scope: _Scope) -> bool:
    """Return whether `call` passes an `auth=` argument that cannot be resolved statically."""
    auth_expr = _argument(call, "auth")
    return auth_expr is not None and not _is_none(auth_expr) and not _auth_keys(f, auth_expr, scope)


def _body_keys(
    f: _File,
    argument: str,
    node: ast.expr | None,
    scope: _Scope,
    at_line: int | None,
    prefix: str = "",
    depth: int = 0,
) -> list[tuple[str, ast.expr, _Scope]]:
    """Extract credential fields from a `params`/`data`/`json` dict, nested dicts, or `json.dumps`/`urlencode`."""
    if node is None or depth >= _MAX_BODY_DEPTH:
        return []
    if isinstance(node, ast.Call) and f.dotted(node.func, scope) in _BODY_WRAPPERS and node.args:
        node = node.args[0]
    found: list[tuple[str, ast.expr, _Scope]] = []
    items = _dict_items(f, node, scope, at_line=at_line)
    is_oauth_body = any(name.lower() in _OAUTH_BODY_MARKERS for name, _, _ in items)
    for name, value, value_scope in items:
        key_path = f"{prefix}.{name}" if prefix else name
        if isinstance(value, ast.Dict):
            found.extend(_body_keys(f, argument, value, value_scope, at_line, key_path, depth + 1))
        elif is_key_param(name) or (is_oauth_body and name.lower() == "code"):
            found.append((f"{argument}[{key_path}]", value, value_scope))
    return found


def _positions(call: ast.Call) -> dict[str, int]:
    func = call.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
    return _POSITIONS.get(name, {})


def _header_argument(call: ast.Call) -> ast.expr | None:
    return _argument(call, "headers", _positions(call).get("headers"))


def _keys_in(f: _File, call: ast.Call, scope: _Scope) -> list[tuple[str, ast.expr, _Scope]]:
    """The keys one call carries itself: in `headers`, `params`, body (`data=`, `json=`), and `auth=`."""
    at_line = getattr(call, "lineno", None)
    found: list[tuple[str, ast.expr, _Scope]] = []
    positions = _positions(call)
    for name, value, value_scope in _dict_items(f, _header_argument(call), scope, at_line=at_line):
        if is_key_header(name):
            found.append((f"headers[{name}]", value, value_scope))
    for argument in ("params", *BODIES):
        written = _argument(call, argument, positions.get(argument))
        found.extend(_body_keys(f, argument, written, scope, at_line))
    found.extend(_auth_keys(f, _argument(call, "auth"), scope))
    return found


def _http_emit(
    f: _File,
    node: ast.Call,
    scope: _Scope,
    how: str,
    method: str,
    url_expr: ast.expr | None,
    url_scope: _Scope,
    base: str | None,
    carried: list[tuple[str, ast.expr, _Scope]],
    opaque_headers: bool = False,
    opaque_auth: bool = False,
    headers_expr: ast.expr | None = None,
) -> None:
    """Emit endpoint/sent-to/unresolved facts for one HTTP call with resolved `url_expr` and `carried` keys."""
    url_text, in_query = _url(f, url_expr, url_scope)
    all_keys = [*carried, *in_query]
    place = _place(url_text, base)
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
        and not any(label.startswith("headers[") for label, _, _ in all_keys)
    ):
        f.unresolved(
            node,
            READER_KEY,
            "an HTTP call passes headers that cannot be read statically",
            f"{how}(headers)",
        )
        _record_imported_header_use(f, node, scope, headers_expr, how, method, place)
    if not all_keys:
        return
    dynamic_op = (
        f"{method}(${url_env})"
        if place is None and (url_env := _url_env_name(f, url_expr, url_scope))
        else (method if place is None else "")
    )
    for label, value, value_scope in all_keys:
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
        keys_sent = _sent_all(f, node, target, f"{how}({label}", value, value_scope, in_header=True)
        if keys_sent:
            for key_id in keys_sent:
                _reaches(f, node, scope, target, part_of, shown, key_id)
        else:
            _, refs, _ = _ir_extract_expr(f, value, value_scope, in_header=True)
            if refs:
                f.facts.ir_http_refs.append(
                    HttpKeyRef(
                        f.repository,
                        f.rel,
                        node.lineno,
                        "python",
                        f"{how}({label}",
                        method,
                        place[0] if place is not None else "",
                        place[1] if place is not None else "",
                        refs,
                        tuple(_routes_at(f, scope)),
                        op_name=dynamic_op,
                    )
                )


def _imported_header_ref(
    f: _File, scope: _Scope, headers_expr: ast.expr | None
) -> tuple[str, str, str] | None:
    """If `headers_expr` calls/names an imported non-stdlib symbol, return `(module, name, attr)`."""
    target = headers_expr
    if isinstance(target, ast.Call):
        if target.args or target.keywords:
            return None
        target = target.func
    if (
        isinstance(target, ast.Name)
        and target.id in f.imported
        and scope.home(target.id) is f.module
    ):
        module, name = f.imported[target.id]
        if module.split(".", 1)[0] not in sys.stdlib_module_names:
            return module, name, ""
    elif (
        isinstance(target, ast.Attribute)
        and isinstance(target.value, ast.Name)
        and target.value.id in f.imported
        and scope.home(target.value.id) is f.module
    ):
        module, name = f.imported[target.value.id]
        if not name and module.split(".", 1)[0] not in sys.stdlib_module_names:
            return module, "", target.attr
    return None


def _record_imported_header_use(
    f: _File,
    node: ast.Call,
    scope: _Scope,
    headers_expr: ast.expr | None,
    how: str,
    method: str,
    place: tuple[str, str],
) -> None:
    """If `headers_expr` calls/names an imported symbol, record a `HeaderHelperUse` for cross-file resolution."""
    ref = _imported_header_ref(f, scope, headers_expr)
    if ref is None:
        return
    module, name, attr = ref
    f.facts.header_helper_uses.append(
        HeaderHelperUse(
            f.repository,
            f.rel,
            node.lineno,
            "python",
            module,
            name,
            attr,
            how,
            method,
            place[0],
            place[1],
            tuple(_routes_at(f, scope)),
        )
    )


def _session_keys(f: _File, raw_keys: list[tuple[str, ast.expr, _Scope]]) -> tuple[SessionKey, ...]:
    """Convert raw `(label, expr, scope)` pairs into AST-free `SessionKey` records without mutating `f.facts`."""
    out: list[SessionKey] = []
    for label, value, value_scope in raw_keys:
        traced = _trace_all(f, value, value_scope, in_header=True)
        if traced == "empty":
            continue
        if traced == "literal":
            out.append(SessionKey(label, "literal"))
        elif isinstance(traced, list):
            # One key per read: `os.getenv("A") or os.getenv("B")` may send either.
            out.extend(
                SessionKey(label, "read", node_read, written) for node_read, written in traced
            )
        else:
            out.append(SessionKey(label, "unresolved"))
    return tuple(out)


def _record_session_use(
    f: _File,
    node: ast.Call,
    scope: _Scope,
    module: str,
    name: str,
    call: tuple[str, ...],
    routes: tuple[tuple[Node, str], ...],
) -> None:
    """Record a candidate cross-file HTTP session call (`SessionUse`) for `crossfile.py`."""
    verb = call[-1]
    if verb == "send":
        req = _prepared_request(f, _argument(node, "request", 0), scope)
        if req is None:
            return
        url_text, in_query = _url(f, req.url, req.scope)
        form = SessionCallForm(
            "",
            "send",
            req.method,
            url_text,
            None,
            _session_keys(f, [*req.keys, *in_query]),
            req.opaque_headers,
            req.opaque_auth,
        )
        header_helper: tuple[str, str, str] | None = None
    else:
        by_argument = verb == "request"
        method = verb.upper()
        if by_argument:
            method_text = (_text(_argument(node, "method", 0)) or "").upper()
            method = method_text if _METHOD.fullmatch(method_text) else "*"
        at_line = getattr(node, "lineno", 1)
        url_text, in_query = _url(f, _argument(node, "url", 1 if by_argument else 0), scope)
        headers_expr = _header_argument(node)
        opaque_headers = not _dict_resolved(f, headers_expr, scope, at_line=at_line)
        opaque_auth = _opaque_auth(f, node, scope)
        form = SessionCallForm(
            "",
            verb,
            method,
            url_text,
            None,
            _session_keys(f, [*_keys_in(f, node, scope), *in_query]),
            opaque_headers,
            opaque_auth,
        )
        header_helper = _imported_header_ref(f, scope, headers_expr) if opaque_headers else None
    f.facts.session_uses.append(
        SessionUse(
            f.repository,
            f.rel,
            node.lineno,
            "python",
            module,
            name,
            call,
            routes,
            (form,),
            header_helper,
        )
    )


def _http(
    f: _File, node: ast.Call, scope: _Scope, how: str, verb: str, session: _Session | None
) -> None:
    """One HTTP call: every key it carries goes to the endpoint its method and URL name."""
    by_argument = verb == "request"
    method = verb.upper()
    if by_argument:
        written = (_text(_argument(node, "method", 0)) or "").upper()
        method = written if _METHOD.fullmatch(written) else "*"
    at_line = getattr(node, "lineno", 1)
    sess_keys, sess_op_h, sess_op_a = (
        session.keys_at(at_line, scope) if session else ([], False, False)
    )
    carried = [*sess_keys, *_keys_in(f, node, scope)]
    headers_expr = _header_argument(node)
    opaque_headers = sess_op_h or not _dict_resolved(f, headers_expr, scope, at_line=at_line)
    opaque_auth = sess_op_a or _opaque_auth(f, node, scope)
    _http_emit(
        f,
        node,
        scope,
        how,
        method,
        _argument(node, "url", 1 if by_argument else 0),
        scope,
        session.base if session else None,
        carried,
        opaque_headers=opaque_headers,
        opaque_auth=opaque_auth,
        headers_expr=headers_expr,
    )


def _scope_strings(
    f: _File, expr: ast.expr, scope: _Scope, hops: int = 0
) -> tuple[list[str], bool]:
    """Resolve literal Entra OAuth scope strings from a string, sequence, or single-bound variable.

    A chain of bindings or nested sequences longer than `_MAX_HOPS` (`x = [x]`, `x = [y]; y = [x]`)
    is left unresolved instead of followed without end.
    """
    if hops > _MAX_HOPS:
        return [], True
    if isinstance(expr, ast.Name):
        found = scope.find_with_scope(expr.id)
        if found is None:
            return [], True
        expr, scope = found
    if isinstance(expr, ast.List | ast.Tuple | ast.Set):
        items: list[str] = []
        opaque = False
        for elt in expr.elts:
            sub, sub_opaque = _scope_strings(f, elt, scope, hops + 1)
            items.extend(sub)
            opaque = opaque or sub_opaque
        return items, opaque
    text = _text(expr)
    if text is None:
        return [], True
    return [text], False


def _entra_call_scopes(
    f: _File, call: str, use: ast.Call, use_scope: _Scope
) -> tuple[list[tuple[str, str, str]], bool]:
    """Extract parsed `(scope, resource, host)` tuples from an Entra token acquisition call."""
    raw_exprs: list[ast.expr] = []
    if (kw_scopes := _argument(use, "scopes")) is not None:
        raw_exprs.append(kw_scopes)
    elif use.args:
        raw_exprs.extend(use.args if call in ("get_token", "get_token_info") else use.args[:1])
    parsed: list[tuple[str, str, str]] = []
    opaque = not raw_exprs
    for expr in raw_exprs:
        texts, had_opaque = _scope_strings(f, expr, use_scope)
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
    use: ast.Call,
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
    f: _File, node: ast.Call, scope: _Scope, called: str, key_id: str, how: str, reader: str
) -> None:
    """Attach literal `authority` host and `client_id` Entra app identity from a credential ctor."""
    auth_expr = _argument(node, "authority") or _argument(node, "authority_host")
    if isinstance(auth_expr, ast.Name):
        auth_expr = scope.find(auth_expr.id)
    if auth_text := _text(auth_expr):
        auth_host = _hostname(auth_text).lower()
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
    client_expr = _argument(node, "client_id", 0 if "msal" in called else 1)
    if isinstance(client_expr, ast.Name):
        client_expr = scope.find(client_expr.id)
    if (client_id := _text(client_expr)) and _ENTRA_GUID.fullmatch(client_id):
        app_node = entra_app(client_id)
        f.facts.edge(
            Edge(key_id, f.facts.node(app_node), "sent-to", "", attrs(through=f"{how}(client_id)")),
            f.evidence(node, reader, client_id.lower()),
        )
        f.facts.edge(
            Edge(f.facts.node(app_node), f.facts.node(provider("azure-entra")), "on"),
            f.evidence(node, reader, client_id.lower()),
        )


def _emit_client_uses(
    f: _File,
    name: str,
    called: str,
    key_id: str,
    how: str,
    evidence_prefix: str,
    reader: str,
    node: ast.Call,
    scope: _Scope,
    uses: list[tuple[str, ast.Call, _Scope]],
    host_name: str = "",
) -> None:
    """Emit `sent-to`, Entra scope/endpoint links, and route reachability for all uses of one key."""
    entra_scopes = f.entra_scopes.get(id(node), [])
    sink_node = host(host_name) if host_name else provider(name)
    sink_label = host_name or name
    if name == "azure-entra":
        _emit_entra_context(f, node, scope, called, key_id, how, reader)
    if not uses and not entra_scopes:
        f.facts.edge(
            Edge(key_id, f.facts.node(sink_node), "sent-to", "", attrs(through=how)),
            f.evidence(node, reader, evidence_prefix),
        )
        _reaches(f, node, scope, sink_node, None, sink_label, key_id)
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
        target = _opened(f, name, call, use, use_scope) or operation(sink_label, call)
        f.facts.edge(
            Edge(key_id, f.facts.node(target), "sent-to", "", attrs(through=how)),
            f.evidence(use, reader, f"{evidence_prefix}.{call}"),
        )
        _reaches(f, use, use_scope, target, sink_node, f"{sink_label} {call}", key_id)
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


def _tracked_client(called: str) -> tuple[str, tuple[str, ...], int | None] | None:
    """Return `(provider, params, position)` for direct `CLIENTS` or defaults-only `azure-entra` sinks."""
    if called in CLIENTS:
        return CLIENTS[called]
    sink = ALL_SINKS.get(called)
    if sink is not None and sink.provider == "azure-entra":
        return (
            sink.provider,
            sink.credential_params,
            sink.credential_positions[0] if sink.credential_positions else None,
        )
    return None


def _client(f: _File, node: ast.Call, scope: _Scope, called: str) -> None:
    """A known client being made: its key goes to each call later made on it, or to the provider if none is seen."""
    client = _tracked_client(called)
    assert client is not None
    name, parameters, position = client
    short = called.rsplit(".", 1)[-1]
    host_name = _client_host(f, node, scope, called)
    sink_node = host(host_name) if host_name else provider(name)
    sink_label = host_name or name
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
    has_password = called in ("github.Github", "github.MainClass.Github") and any(
        p == "password" and k is not None and not _is_none(k) for p, k in keys
    )
    for parameter, key in keys:
        if key is None:
            continue
        how = f"{short}({parameter}"
        traced = _trace_all(f, key, scope)
        if parameter == "login_or_token" and has_password and traced == "literal":
            continue
        if isinstance(traced, list):
            for node_read, written in traced:
                key_id = f.facts.node(node_read)
                given.append((key_id, how, READER_KEY, written))
                _emit_client_uses(
                    f,
                    name,
                    called,
                    key_id,
                    how,
                    f"{how}=<{written}>)",
                    READER_KEY,
                    node,
                    scope,
                    uses,
                    host_name=host_name,
                )
            continue
        for sent_id in _sent_all(f, node, sink_node, how, key, scope):
            _reaches(f, node, scope, sink_node, None, sink_label, sent_id)
    if id(node) in f.made:
        # Made at the top of the file under one name: a call another file makes on that name carries the same keys.
        f.facts.clients_made.append(
            ClientMade(
                f.repository, f.rel, f.made[id(node)], name, tuple(given), host_name=host_name
            )
        )


def _opened(f: _File, provider_name: str, call: str, use: ast.Call, scope: _Scope) -> Node | None:
    """The Pinecone index a call on a client opens, where its host or name is written; None for any other call.

    A host is kept over a name: Pinecone's own advice for production. Each is a literal written in
    the call, or a name bound once in scope to one. A host in another shape than Pinecone's, a name
    Pinecone would not take, or either one computed, opens no index that can be told, and is listed
    as unresolved; the call stays an operation on the client. The unresolved entry names the
    parameters written as text (`Index(host)`), never what is written: a host may carry a password.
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
            bounded(f"{call}({', '.join(sorted(found)) or '...'})"),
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
    client = _tracked_client(called)
    assert client is not None
    name, short = client[0], called.rsplit(".", 1)[-1]
    stated = {keyword.arg for keyword in node.keywords}
    if None in stated or any(isinstance(argument, ast.Starred) for argument in node.args):
        return []
    how = f"{short}() by its own default"
    found: list[tuple[str, str, str, str]] = []
    defaults = DEFAULTS.get(called) or (
        tuple((d.env, d.unless) for d in ALL_SINKS[called].defaults) if called in ALL_SINKS else ()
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
        _emit_client_uses(f, name, called, read, how, how, READER_DEFAULT, node, scope, uses)
    return found


def _prepared_request(f: _File, arg: ast.expr | None, scope: _Scope) -> _Request | None:
    """Resolve `req` or `req.prepare()` (directly or via a single-bound variable) to a tracked `_Request`."""
    if isinstance(arg, ast.Name):
        arg = scope.find(arg.id)
    if (
        isinstance(arg, ast.Call)
        and isinstance(arg.func, ast.Attribute)
        and arg.func.attr == "prepare"
    ):
        arg = arg.func.value
    made = _made(f, arg, scope)
    return f.requests.get(id(made)) if made is not None else None


def _generic_sdk(f: _File, node: ast.Call, scope: _Scope, called: str) -> None:
    """Record a candidate third-party SDK call passing a traced credential read to a credential keyword arg."""
    if (
        not called
        or not node.keywords
        or called in ALL_SINKS
        or called in SESSIONS
        or called in AUTH_WRAPPERS
        or called in _PYGITHUB_AUTH_WRAPPERS
        or called in ("urllib.request.Request", "requests.Request")
    ):
        return
    root: ast.AST = node.func
    while isinstance(root, ast.Attribute):
        root = root.value
    assert isinstance(root, ast.Name)
    if scope.import_of(root.id) is None:
        return
    imported_mod = f.imported.get(root.id, ("", ""))[0] if scope.home(root.id) is f.module else ""
    top_pkg = called.split(".", 1)[0]
    if (
        not top_pkg
        or top_pkg.startswith("_")
        or top_pkg in sys.stdlib_module_names
        or top_pkg in _NON_SDK_PACKAGES
    ):
        return
    module_name = imported_mod or top_pkg
    short = called.rsplit(".", 1)[-1]
    host_name = ""
    for host_param in _GENERIC_HOST_PARAMS:
        host_expr = _argument(node, host_param)
        if host_expr is None:
            continue
        url_text, _ = _url(f, host_expr, scope)
        place = _place(url_text, None)
        if place is not None:
            host_name = place[0]
            break
        bare = _const_str(f, host_expr, scope) or _safe_url_fallback(f, host_expr, scope)
        if bare is not None and _is_safe_host(bare):
            host_name = bare.split(":", 1)[0].lower()
            break
    if not host_name and node.args and not any(isinstance(arg, ast.Starred) for arg in node.args):
        url_text, _ = _url(f, node.args[0], scope)
        place = _place(url_text, None)
        if place is not None:
            host_name = place[0]
    routes = tuple(_routes_at(f, scope))
    for kw in node.keywords:
        if kw.arg is None:
            continue
        if not (is_key_param(kw.arg) or kw.arg.lower() in _GENERIC_KEY_PARAMS):
            continue
        for traced in _follow_all(f, kw.value, scope):
            if traced[1] is None:
                continue
            f.facts.generic_sdk_calls.append(
                GenericSdkCall(
                    f.repository,
                    f.rel,
                    node.lineno,
                    "python",
                    module_name,
                    top_pkg,
                    f"{short}({kw.arg}",
                    f.facts.node(traced[1]),
                    traced[2],
                    host_name=host_name,
                    routes=routes,
                )
            )


def _call(f: _File, node: ast.Call, scope: _Scope) -> None:
    found = _source(f, node, scope)
    if found is not None:
        _read(f, node, scope, found)
    called = f.dotted(node.func, scope)
    if called in ("dotenv.load_dotenv", "dotenv.dotenv_values"):
        f.facts.local_env_loaders.setdefault(f.repository, set()).add(
            f.evidence(node, READER_ENV, f"{called.rsplit('.', 1)[-1]}()")
        )
    if _tracked_client(called) is not None:
        _client(f, node, scope, called)
    elif called in HTTP_CALLS:
        _http(f, node, scope, called, called.rsplit(".", 1)[-1], None)
    elif called == "urllib.request.urlopen":
        arg = _argument(node, "url", 0)
        req = _prepared_request(f, arg, scope)
        if req is not None:
            _http_emit(
                f,
                node,
                scope,
                called,
                req.method,
                req.url,
                req.scope,
                None,
                req.keys,
                opaque_headers=req.opaque_headers,
                opaque_auth=req.opaque_auth,
            )
        else:
            _http_emit(f, node, scope, called, "GET", arg, scope, None, [])
    elif isinstance(node.func, ast.Attribute) and node.func.attr in (*VERBS, "request", "send"):
        made = _made(f, node.func.value, scope)
        if made is not None and id(made) in f.sessions:
            session = f.sessions[id(made)]
            if node.func.attr == "send":
                req = _prepared_request(f, _argument(node, "request", 0), scope)
                if req is not None:
                    at_line = getattr(node, "lineno", 1)
                    sess_keys, sess_op_h, sess_op_a = session.keys_at(at_line, scope)
                    _http_emit(
                        f,
                        node,
                        scope,
                        f"{f.dotted(made.func)}().send",
                        req.method,
                        req.url,
                        req.scope,
                        session.base,
                        [*sess_keys, *req.keys],
                        opaque_headers=sess_op_h or req.opaque_headers,
                        opaque_auth=sess_op_a or req.opaque_auth,
                    )
            else:
                _http(
                    f,
                    node,
                    scope,
                    f"{f.dotted(made.func)}().{node.func.attr}",
                    node.func.attr,
                    session,
                )
        elif found is None:
            _generic_sdk(f, node, scope, called)
    elif found is None:
        _generic_sdk(f, node, scope, called)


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
        made = _made(f, target.value, scope)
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
                else ([] if listed is not None else ["GET"])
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


def _root_made(
    f: _File, root: ast.AST | None, names: list[str], scope: _Scope
) -> tuple[ast.Call | None, list[str]]:
    """Resolve `root` (or `self.<names[0]>`) to the call that made it, returning remaining attributes."""
    if isinstance(root, ast.Name) and root.id == "self" and names:
        member = f.member(scope, names[0])
        if member is not None and isinstance(member[0], ast.Call):
            return member[0], names[1:]
    return _made(f, root, scope), names


def _single_return(node: ast.FunctionDef | ast.AsyncFunctionDef) -> ast.expr | None:
    """If `node` returns one expression with no other `return` statements, return that expression."""
    returns = [sub.value for sub in ast.walk(node) if isinstance(sub, ast.Return)]
    return returns[0] if len(returns) == 1 and returns[0] is not None else None


def _returns_of(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.expr]:
    """All non-None `return` expressions directly belonging to `node` (skipping nested defs)."""
    found: list[ast.expr] = []
    stack: list[ast.AST] = list(node.body)
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda):
            continue
        if isinstance(cur, ast.Return) and cur.value is not None:
            found.append(cur.value)
        else:
            stack.extend(ast.iter_child_nodes(cur))
    return found


def _returns_or_yields(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.expr]:
    """All non-None `return`/`yield` expressions directly belonging to `node` (skipping nested defs)."""
    found: list[ast.expr] = []
    stack: list[ast.AST] = list(node.body)
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda):
            continue
        if (isinstance(cur, ast.Return) and cur.value is not None) or (
            isinstance(cur, ast.Yield) and cur.value is not None
        ):
            found.append(cur.value)
        else:
            stack.extend(ast.iter_child_nodes(cur))
    return found


def _find_carriers(f: _File, visited: list[tuple[ast.AST, _Scope]]) -> None:
    """Class members, zero-arg helpers, dict mutations, HTTP sessions/requests, and client calls."""
    # Pass 1: single-assigned `self.<attr>` fields, zero-arg single-return helpers, and local dict mutations.
    fn_scopes: dict[int, _Scope] = {}
    for node, scope in visited:
        if scope.owner is not None and id(scope.owner) not in fn_scopes:
            fn_scopes[id(scope.owner)] = scope
        if (
            isinstance(node, ast.Assign | ast.AnnAssign)
            and scope.cls is not None
            and node.value is not None
            and not _is_none(node.value)
        ):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if (
                len(targets) == 1
                and isinstance(targets[0], ast.Attribute)
                and isinstance(targets[0].value, ast.Name)
                and _is_class_instance(scope, targets[0].value.id)
            ):
                table = f.members.setdefault(id(scope.cls), {})
                attr = targets[0].attr
                table[attr] = None if attr in table else (node.value, scope)
    for fn_scope in fn_scopes.values():
        for gname in fn_scope.globals:
            writes = f.global_writes.setdefault(gname, [])
            if not writes and gname in f.module.all_bindings:
                writes.extend((val, f.module) for val in f.module.all_bindings[gname])
            writes.extend((val, fn_scope) for val in fn_scope.all_bindings.get(gname, []))
    for node, scope in visited:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            body_scope = fn_scopes[id(node)]
            is_fn_top = scope is f.module
            is_fn_method = scope.cls is not None and scope.owner is None
            if is_fn_top or is_fn_method:
                returns = _returns_of(node)
                if returns:
                    fn_key = (None if is_fn_top else id(scope.cls), node.name)
                    f.fn_returns[fn_key] = (
                        None if fn_key in f.fn_returns else [(ret, body_scope) for ret in returns]
                    )
            args = node.args
            if args.posonlyargs or args.kwonlyargs or args.vararg or args.kwarg:
                continue
            is_top = scope is f.module and not args.args
            is_method = (
                scope.cls is not None
                and scope.owner is None
                and len(args.args) == 1
                and args.args[0].arg == "self"
            )
            if not (is_top or is_method):
                continue
            returned = _single_return(node)
            if returned is not None:
                key = (None if is_top else id(scope.cls), node.name)
                f.helpers[key] = None if key in f.helpers else (returned, body_scope)
    # Local dict mutations (`d["Authorization"] = ...`, `d.update(...)`) for plain non-session dicts.
    for node, scope in visited:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Subscript)
            and isinstance(node.targets[0].value, ast.Name)
            and (header := _text(node.targets[0].slice)) is not None
        ):
            name = node.targets[0].value.id
            f.dict_updates.setdefault((id(scope.home(name)), name), []).append(
                (node.lineno, scope, header, node.value, scope)
            )
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "update"
            and isinstance(node.func.value, ast.Name)
        ):
            name = node.func.value.id
            key_ref = (id(scope.home(name)), name)
            updates = f.dict_updates.setdefault(key_ref, [])
            if node.args:
                for k, v, v_scope in _dict_items(f, node.args[0], scope, at_line=node.lineno):
                    updates.append((node.lineno, scope, k, v, v_scope))
                if not _dict_resolved(f, node.args[0], scope, at_line=node.lineno):
                    f.opaque_dict_updates.setdefault(key_ref, []).append((node.lineno, scope))
            for kw in node.keywords:
                if kw.arg is not None:
                    updates.append((node.lineno, scope, kw.arg, kw.value, scope))
                else:
                    f.opaque_dict_updates.setdefault(key_ref, []).append((node.lineno, scope))
    # Pass 2: sessions and prepared request objects.
    for node, scope in visited:
        if not isinstance(node, ast.Call):
            continue
        called = f.dotted(node.func, scope)
        if called in SESSIONS:
            if called in HOST_SESSIONS:
                host_arg = _argument(node, "host", 0)
                host_str = _const_str(f, host_arg, scope) or _safe_url_fallback(f, host_arg, scope)
                if host_str is None:
                    base: str | None = ""
                elif host_str.startswith(("https://", "http://")):
                    base = host_str
                else:
                    base = f"{HOST_SESSIONS[called]}://{host_str}"
            else:
                written = _argument(node, "base_url")
                base = None if written is None else (_url(f, written, scope)[0] or "")
            session = _Session(base, f"{called}()")
            session.keys = _keys_in(f, node, scope)
            session.opaque_headers = not _dict_resolved(f, _argument(node, "headers"), scope)
            session.opaque_auth = _opaque_auth(f, node, scope)
            f.sessions[id(node)] = session
        elif called == "urllib.request.Request":
            method_str = (_text(_argument(node, "method", 4)) or "").upper()
            if not _METHOD.fullmatch(method_str):
                method_str = "POST" if _argument(node, "data", 1) is not None else "GET"
            headers_expr = _argument(node, "headers", 2)
            keys = [
                (f"headers[{k}]", v, v_scope)
                for k, v, v_scope in _dict_items(f, headers_expr, scope)
                if is_key_header(k)
            ]
            f.requests[id(node)] = _Request(
                method_str,
                _argument(node, "url", 0),
                scope,
                keys,
                opaque_headers=not _dict_resolved(f, headers_expr, scope),
            )
        elif called == "requests.Request":
            method_str = (_text(_argument(node, "method", 0)) or "").upper()
            method_str = method_str if _METHOD.fullmatch(method_str) else "*"
            f.requests[id(node)] = _Request(
                method_str,
                _argument(node, "url", 1),
                scope,
                _keys_in(f, node, scope),
                opaque_headers=not _dict_resolved(f, _header_argument(node), scope),
                opaque_auth=_opaque_auth(f, node, scope),
            )
        elif called in _ENTRA_TOKEN_PROVIDERS:
            cred_expr = _argument(node, "credential", 0)
            cred_call = _made(f, cred_expr, scope)
            if (
                cred_call is not None
                and _tracked_client(f.dotted(cred_call.func, scope)) is not None
            ):
                f.token_providers[id(node)] = cred_call
                scope_exprs: list[ast.expr] = (
                    [kw_sc]
                    if (kw_sc := _argument(node, "scopes")) is not None
                    else list(node.args[1:])
                )
                for sexpr in scope_exprs:
                    texts, _ = _scope_strings(f, sexpr, scope)
                    for raw in texts:
                        if parsed := entra.parse_scope(raw):
                            f.entra_scopes.setdefault(id(cred_call), []).append(
                                (parsed[0], parsed[1], node, scope)
                            )
    # Export top-level header helpers and header dicts for cross-file resolution (`crossfile.py`).
    for (cls_id, helper_name), helper_val in f.helpers.items():
        if cls_id is not None or helper_val is None:
            continue
        items = _dict_items(f, helper_val[0], helper_val[1])
        resolved_keys: list[tuple[str, str, str]] = []
        for hdr_name, hdr_val, hdr_scope in items:
            if not is_key_header(hdr_name):
                continue
            traced = _trace_all(f, hdr_val, hdr_scope, in_header=True)
            if isinstance(traced, list):
                for node_read, hdr_written in traced:
                    resolved_keys.append((f.facts.node(node_read), hdr_name, hdr_written))
        if resolved_keys:
            f.facts.header_helpers_made.append(
                HeaderHelperMade(f.repository, f.rel, helper_name, tuple(resolved_keys))
            )
    for var_name, var_expr in f.module.bound.items():
        if var_expr is None or not _dict_resolved(f, var_expr, f.module):
            continue
        items = _dict_items(f, var_expr, f.module)
        resolved_keys = []
        for hdr_name, hdr_val, hdr_scope in items:
            if not is_key_header(hdr_name):
                continue
            traced = _trace_all(f, hdr_val, hdr_scope, in_header=True)
            if isinstance(traced, list):
                for node_read, hdr_written in traced:
                    resolved_keys.append((f.facts.node(node_read), hdr_name, hdr_written))
        if resolved_keys:
            f.facts.header_helpers_made.append(
                HeaderHelperMade(f.repository, f.rel, var_name, tuple(resolved_keys))
            )
    # Pass 3: mutations on sessions/requests, and calls on known clients.
    for node, scope in visited:
        if isinstance(node, ast.Call):
            called = f.dotted(node.func, scope)
            if called in _AZURE_CREDENTIAL_ENDPOINTS:
                ep_param, ep_pos, cred_param, resource_label = _AZURE_CREDENTIAL_ENDPOINTS[called]
                cred_made = _made(f, _argument(node, cred_param), scope)
                if cred_made is not None and id(cred_made) in f.token_providers:
                    cred_made = f.token_providers[id(cred_made)]
                if (
                    cred_made is not None
                    and _tracked_client(f.dotted(cred_made.func, scope)) is not None
                ):
                    ep_expr = _argument(node, ep_param, ep_pos)
                    if isinstance(ep_expr, ast.Name):
                        ep_expr = scope.find(ep_expr.id)
                    if ep_text := _text(ep_expr):
                        ep_host = (
                            _hostname(ep_text) or ep_text
                            if "://" in ep_text
                            else ep_text.split("/", 1)[0]
                        ).lower()
                        if ep_host and _HOST.fullmatch(ep_host):
                            f.entra_scopes.setdefault(id(cred_made), []).append(
                                (f"https://{ep_host}/.default", resource_label, node, scope)
                            )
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
                routes = tuple(_routes_at(f, scope))
                use_scopes: tuple[str, ...] = ()
                if names and names[-1] in _ENTRA_TOKEN_CALLS:
                    parsed_scopes, _ = _entra_call_scopes(f, names[-1], node, scope)
                    use_scopes = tuple(s for s, _, _ in parsed_scopes)
                f.facts.client_uses.append(
                    ClientUse(
                        f.repository,
                        f.rel,
                        node.lineno,
                        "python",
                        module,
                        name,
                        tuple(names),
                        routes,
                        use_scopes,
                    )
                )
                if names[-1] in (*VERBS, "request", "send"):
                    _record_session_use(f, node, scope, module, name, tuple(names), routes)
            made, rest = _root_made(f, root, names, scope)
            if made is None:
                continue
            if id(made) in f.sessions:
                if rest == ["headers", "update"]:
                    items = (
                        _dict_items(f, node.args[0], scope, at_line=node.lineno)
                        if node.args
                        else []
                    )
                    items += [
                        (kw.arg, kw.value, scope) for kw in node.keywords if kw.arg is not None
                    ]
                    mut_keys = [
                        (f"headers[{k}]", v, v_scope) for k, v, v_scope in items if is_key_header(k)
                    ]
                    mut_op_h = bool(
                        node.args
                        and not _dict_resolved(f, node.args[0], scope, at_line=node.lineno)
                    ) or any(kw.arg is None for kw in node.keywords)
                    f.sessions[id(made)].mutations.append(
                        (node.lineno, scope, mut_keys, mut_op_h, False)
                    )
            elif id(made) in f.requests:
                if rest in (["add_header"], ["add_unredirected_header"]):
                    header = _text(_argument(node, "key", 0))
                    val = _argument(node, "val", 1)
                    if header is not None and val is not None and is_key_header(header):
                        f.requests[id(made)].keys.append((f"headers[{header}]", val, scope))
            elif _tracked_client(f.dotted(made.func, scope)) is not None and rest:
                f.uses.setdefault(id(made), []).append((".".join(rest), node, scope))
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Subscript):
                root, names = _chain(target.value)
                made, rest = _root_made(f, root, names, scope)
                header = _text(target.slice)
                if (
                    made is not None
                    and id(made) in f.sessions
                    and rest == ["headers"]
                    and header is not None
                    and is_key_header(header)
                ):
                    f.sessions[id(made)].mutations.append(
                        (
                            node.lineno,
                            scope,
                            [(f"headers[{header}]", node.value, scope)],
                            False,
                            False,
                        )
                    )
            elif isinstance(target, ast.Attribute):
                root, names = _chain(target)
                made, rest = _root_made(f, root, names, scope)
                if made is not None and id(made) in f.sessions:
                    if rest == ["headers"]:
                        mut_keys = [
                            (f"headers[{k}]", v, v_scope)
                            for k, v, v_scope in _dict_items(
                                f, node.value, scope, at_line=node.lineno
                            )
                            if is_key_header(k)
                        ]
                        mut_op_h = not _dict_resolved(f, node.value, scope, at_line=node.lineno)
                        f.sessions[id(made)].mutations.append(
                            (node.lineno, scope, mut_keys, mut_op_h, False)
                        )
                    elif rest == ["auth"]:
                        auth_keys = _auth_keys(f, node.value, scope)
                        mut_op_a = not _is_none(node.value) and not auth_keys
                        f.sessions[id(made)].mutations.append(
                            (node.lineno, scope, auth_keys, False, mut_op_a)
                        )
    # Export top-level HTTP sessions (including module-level mutations) for cross-file resolution.
    for node_id, session in f.sessions.items():
        if node_id not in f.made:
            continue
        all_keys = list(session.keys)
        op_h = session.opaque_headers
        op_a = session.opaque_auth
        for _, _, mut_keys, mut_op_h, mut_op_a in session.mutations:
            all_keys.extend(mut_keys)
            op_h = op_h or mut_op_h
            op_a = op_a or mut_op_a
        f.facts.sessions_made.append(
            SessionMade(
                f.repository,
                f.rel,
                f.made[node_id],
                session.maker,
                "",
                session.base,
                _session_keys(f, all_keys),
                op_h,
                op_a,
            )
        )


# --- Settings classes ----------------------------------------------------------------------------------------
#
# The rule is pydantic-settings' own (2.16.3, `sources/base.py`, `_extract_field_info`): a field with an alias is
# read under the alias, or under the first name of each of its choices, and the prefix goes in front of an alias only
# when `env_prefix_target` says so; a field without one, or any field when the class validates by name, is read under
# the prefix and its own name. Names are compared in lower case unless `case_sensitive` is set. With a nested
# delimiter, a field that is a model is also read one name for each field of that model (`sources/providers/env.py`,
# `explode_env_vars`), and one that may be one of several, for each field of each (`next_field`). In pydantic 1
# (`env_settings.py`, `Config.prepare_field`) a field is read under what `env` names, without the prefix, and
# otherwise under the prefix and its own name; an alias changes nothing.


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
    if (
        isinstance(value, ast.Call)
        and not value.args
        and (value.func.id if isinstance(value.func, ast.Name) else getattr(value.func, "attr", ""))
        in CONFIG_MAKERS
    ):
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
                    if (
                        model.version > 0
                        and inner.targets[0].id == "env_file"
                        and not _is_none(inner.value)
                        and not (
                            isinstance(inner.value, ast.Constant)
                            and inner.value.value in (False, "")
                        )
                    ):
                        f.facts.local_env_loaders.setdefault(f.repository, set()).add(
                            f.evidence(inner, READER_SETTINGS, "pydantic env_file")
                        )
                model.opaque |= (
                    isinstance(inner, ast.FunctionDef) and inner.name == "customise_sources"
                )
        elif name == "model_config":
            stated = _stated(value)
            model.opaque |= stated is None
            model.config.update(stated or {})
            if (
                model.version > 0
                and stated is not None
                and "env_file" in stated
                and stated["env_file"] not in (None, False, "")
            ):
                f.facts.local_env_loaders.setdefault(f.repository, set()).add(
                    f.evidence(item, READER_SETTINGS, "pydantic env_file")
                )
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
        kw_val = keyword.value.value if isinstance(keyword.value, ast.Constant) else COMPUTED
        model.config[str(keyword.arg)] = kw_val
        if model.version > 0 and keyword.arg == "env_file" and kw_val not in (None, False, ""):
            f.facts.local_env_loaders.setdefault(f.repository, set()).add(
                f.evidence(model.node, READER_SETTINGS, "pydantic env_file")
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
    f.classes = {node.name: node for node in classes}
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


def _imported_may_be_model(f: _File, name: str) -> bool | None:
    """Whether a name the top of the file imports may be a model. None when the top of the file does not import it.

    It may not when it comes from the standard library or a package of `NO_MODELS`, and otherwise it may: from
    another file of the repository, most likely.
    """
    origin = f.imported[name][0] if name in f.imported else f.imports.get(name)
    if origin is None:
        return None
    return origin.split(".", 1)[0] not in sys.stdlib_module_names | NO_MODELS


def _models_in(f: _File, annotation: ast.expr | None, hops: int = 0) -> tuple[list[_Model], bool]:
    """The models of this file a field's type names, and whether it may also hold a model that is not one of them.

    The type is looked into through each of `TYPE_WRAPPERS`, through `... | ...`, through a type written as text
    (`"Db"`, as a forward reference is) and through a name the top of the file gives a type once (`Db2 = Db`).
    `Page[Db]` is `Page`: a generic model is the model it is written with. What else it may hold that is a model is
    a type imported from anywhere but the standard library and `NO_MODELS`; a class of the file that is not a model
    but has a base that may be one, or that a decorator of pydantic's makes a dataclass; any other name the file
    does not say is a builtin; and a type written more deeply than `MAX_HOPS` is followed.
    """
    models: list[_Model] = []
    maybe = False
    work: list[tuple[ast.expr | None, int]] = [(annotation, hops)]
    while work:
        node, depth = work.pop()
        if node is None or (isinstance(node, ast.Constant) and not isinstance(node.value, str)):
            continue  # `None`, or `...` in `Annotated`'s place: no type at all
        if depth > MAX_HOPS:
            maybe = True
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                work.append((ast.parse(node.value.strip(), mode="eval").body, depth + 1))
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                maybe = True
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            work += [(node.left, depth + 1), (node.right, depth + 1)]
        elif isinstance(node, ast.Subscript):
            head = f.dotted(node.value).rsplit(".", 1)[-1]
            inner = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
            work += (
                [(one, depth + 1) for one in inner[: 1 if head == "Annotated" else None]]
                if head in TYPE_WRAPPERS
                else [(node.value, depth + 1)]
            )
        elif isinstance(node, ast.Name) and node.id in f.models:
            models += [f.models[node.id]] if f.models[node.id] not in models else []
        elif isinstance(node, ast.Name) and node.id in f.classes:
            made = f.classes[node.id]
            maybe |= any(
                f.dotted(one.func if isinstance(one, ast.Call) else one).startswith("pydantic.")
                for one in made.decorator_list
            )
            for base in made.bases:
                above, may = _models_in(f, base, depth + 1)
                maybe |= bool(above) or may
        elif isinstance(node, ast.Name | ast.Attribute):
            root: ast.expr = node
            while isinstance(root, ast.Attribute):
                root = root.value
            name = root.id if isinstance(root, ast.Name) else ""
            imported = _imported_may_be_model(f, name) if name else True
            given = f.module.bound.get(name) if node is root else None
            if imported is not None:
                maybe |= imported
            elif given is not None:
                work.append((given, depth + 1))  # a name the top of the file gives a type once
            else:
                # Bound at the top of the file in a way that is not followed, or not bound there and not a builtin
                # (a `from ... import *`, or a class written inside the settings class): it may be a model.
                maybe |= name in f.module.bound or not hasattr(builtins, name)
        else:
            maybe = True  # a call, or anything else a type is not written as
    return models, maybe


def _model_in(f: _File, annotation: ast.expr | None) -> _Model | None:
    """The one model of this file an annotation names, as `_models_in` finds it, when it may hold no other model."""
    models, maybe = _models_in(f, annotation)
    return models[0] if len(models) == 1 and not maybe else None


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
    """A field that holds a model of this file: each field of that model is read under the name above it, the delimiter and its own.

    A field that may hold a model this file does not write out (one imported from another file, say) is unresolved:
    the names it is read under below the delimiter are not known here, and a binding of one is not passed over in silence.
    """
    if not levels:
        return
    models, maybe = _models_in(f, annotation)
    if maybe:
        f.unresolved(
            at,
            READER_SETTINGS,
            "the names it is read under below the nested delimiter are not written out",
            shown,
        )
    for inner in models:
        for field in inner.fields.values():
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


def _overrides(call: ast.Call, field: str) -> bool:
    """Whether constructor arguments may replace the default of `field` (keyword, positional, or `**`)."""
    return bool(call.args) or any(kw.arg in (None, field) for kw in call.keywords)


def _instance(f: _File, node: ast.expr, scope: _Scope, field: str | None = None) -> _Model | None:
    """Resolve the pydantic `_Model` that `node` instantiates or is typed as.

    Follows direct constructor calls, annotated helper functions, single-assignment locals,
    and annotated parameters within `MAX_HOPS`. With `field`, a constructor call that may
    override that field resolves to nothing.
    """
    for _ in range(MAX_HOPS):
        if isinstance(node, ast.Call):
            if field is not None and _overrides(node, field):
                return None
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

    def give(scope: _Scope, name: str, value: ast.expr | None, *, is_import: bool = False) -> None:
        scope.bind(name, value, is_import=is_import)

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
                elif "." not in alias.name:
                    f.imported[alias.name] = (alias.name, "")
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound_as = alias.asname or alias.name.split(".")[0]
                target_mod = alias.name if alias.asname else alias.name.split(".")[0]
                scope.imports[bound_as] = target_mod
                if scope is module:
                    f.imports[bound_as] = target_mod
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for alias in node.names:
                bound_as = alias.asname or alias.name
                target_sym = f"{node.module}.{alias.name}"
                scope.imports[bound_as] = target_sym
                if scope is module:
                    f.imports[bound_as] = target_sym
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
                if isinstance(node, ast.Global):
                    scope.globals.add(name)
                for where in outside:
                    where.spoil(name)
                    if isinstance(node, ast.Nonlocal):
                        where.all_bindings.setdefault(name, []).append(None)
        elif isinstance(node, ast.ExceptHandler | ast.MatchAs | ast.MatchStar) and node.name:
            give(scope, node.name, None)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            give(scope, node.rest, None)
        if isinstance(
            node,
            ast.Import | ast.ImportFrom | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
        ):
            # An import, a function and a class each bind a name where they stand, like any assignment.
            if isinstance(node, ast.Import | ast.ImportFrom):
                for alias in node.names:
                    give(scope, alias.asname or alias.name.split(".")[0], None, is_import=True)
            else:
                give(scope, node.name, None)
        inner = scope
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda | ast.ClassDef):
            inner = _Scope(
                scope,
                None if isinstance(node, ast.ClassDef) else node,
                node if isinstance(node, ast.ClassDef) else None,
            )
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                f.fn_scopes[id(node)] = inner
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
                pos_args = [*arguments.posonlyargs, *arguments.args]
                defaults = arguments.defaults
                offset = len(pos_args) - len(defaults)
                for idx, argument in enumerate(pos_args):
                    dep = _depends_expr(f, argument.annotation)
                    if dep is None and idx >= offset:
                        dep = _depends_expr(f, defaults[idx - offset])
                    if dep is not None:
                        inner.depends[argument.arg] = dep
                for argument, kw_default in zip(
                    arguments.kwonlyargs, arguments.kw_defaults, strict=True
                ):
                    dep = _depends_expr(f, argument.annotation) or _depends_expr(f, kw_default)
                    if dep is not None:
                        inner.depends[argument.arg] = dep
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
    _emit_ir(f, visited, module)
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
            for sent_id in _sent_all(
                f, node, provider(name), f.dotted(node.targets[0]), node.value, scope
            ):
                _reaches(f, node, scope, provider(name), None, name, sent_id)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            # A route that uses a name given a secret elsewhere (a module constant) reads that secret too.
            # A name given `os.getenv("A") or os.getenv("B")` reads both.
            served = _routes_at(f, scope)
            for _, read, written in _follow_all(f, node, scope) if served else ():
                for served_route, via in served if read is not None else ():
                    f.facts.edge(
                        Edge(
                            f.facts.node(served_route),
                            f.facts.node(read),  # type: ignore[arg-type]
                            "reads",
                            "",
                            attrs(how=via),
                        ),
                        f.evidence(node, READER_ROUTE, f"{node.id} = <{written}>"),
                    )
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            # And so does a route that uses a field of a settings class.
            served = _routes_at(f, scope)
            for _, read, written in _follow_all(f, node, scope) if served else ():
                for served_route, via in served if read is not None else ():
                    f.facts.edge(
                        Edge(
                            f.facts.node(served_route),
                            f.facts.node(read),  # type: ignore[arg-type]
                            "reads",
                            "",
                            attrs(how=via),
                        ),
                        f.evidence(node, READER_ROUTE, f"<{written}>"),
                    )


# --- Uniform per-file IR emission (consumed by `crossfile.py`) ------------------------------------------------


def _depends_expr(f: _File, node: ast.AST | None) -> ast.expr | None:
    """Return the callable expression inside `Depends(fn)` or `Security(fn)` (direct or in `Annotated[...]`)."""
    if (
        isinstance(node, ast.Call)
        and f.dotted(node.func).rsplit(".", 1)[-1] in DEPENDS
        and node.args
    ):
        return node.args[0]
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Tuple):
        for elt in node.slice.elts:
            found = _depends_expr(f, elt)
            if found is not None:
                return found
    return None


def _expr_name(expr: ast.expr) -> str:
    """Best-effort identifier name of `expr` for secret/non-secret classification in composite strings."""
    while isinstance(expr, ast.Call):
        expr = expr.func
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        return expr.attr
    if isinstance(expr, ast.Subscript):
        return _text(expr.slice) or ""
    return ""


def _flatten_string_expr(expr: ast.expr, depth: int = 0) -> list[str | ast.expr] | None:
    """Flatten an f-string, `+` concat, `.format()`, or `%` expression into literal and dynamic pieces.

    A `+` chain nested deeper than `_MAX_HOPS` is not flattened.
    """
    if isinstance(expr, ast.JoinedStr):
        pieces: list[str | ast.expr] = []
        for part in expr.values:
            if isinstance(part, ast.FormattedValue):
                pieces.append(part.value)
            elif (txt := _text(part)) is not None:  # pragma: no branch
                pieces.append(txt)
        return pieces
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        if depth > _MAX_HOPS:
            return None
        left_lit = _text(expr.left)
        right_lit = _text(expr.right)
        left_flat = (
            [left_lit]
            if left_lit is not None
            else (_flatten_string_expr(expr.left, depth + 1) or [expr.left])
        )
        right_flat = (
            [right_lit]
            if right_lit is not None
            else (_flatten_string_expr(expr.right, depth + 1) or [expr.right])
        )
        combined = [*left_flat, *right_flat]
        return combined if any(isinstance(p, str) for p in combined) else None
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "format"
        and (template := _text(expr.func.value)) is not None
    ):
        kw = {k.arg: k.value for k in expr.keywords if k.arg is not None}
        auto = 0
        try:
            parsed = list(string.Formatter().parse(template))
        except ValueError:
            return None
        pieces = []
        for literal, field_name, _, _ in parsed:
            if literal:
                pieces.append(literal)
            if field_name is None:
                continue
            head = field_name.split(".", 1)[0].split("[", 1)[0]
            if head == "":
                arg = expr.args[auto] if auto < len(expr.args) else None
                auto += 1
            elif head.isdigit():
                idx = int(head)
                arg = expr.args[idx] if idx < len(expr.args) else None
            else:
                arg = kw.get(head)
            if arg is not None:
                pieces.append(arg)
        return pieces
    if (
        isinstance(expr, ast.BinOp)
        and isinstance(expr.op, ast.Mod)
        and (template := _text(expr.left)) is not None
    ):
        pos_args = list(expr.right.elts) if isinstance(expr.right, ast.Tuple) else [expr.right]
        dict_args = (
            {
                k_str: v
                for k, v in zip(expr.right.keys, expr.right.values, strict=True)
                if (k_str := _text(k)) is not None
            }
            if isinstance(expr.right, ast.Dict)
            else {}
        )
        pieces = []
        at = 0
        idx = 0
        for match in _PERCENT_SPEC.finditer(template):
            if match.start() > at:
                pieces.append(template[at : match.start()])
            at = match.end()
            if match["kind"] == "%":
                pieces.append("%")
                continue
            val = (
                dict_args.get(match["name"])
                if match["name"] is not None
                else (pos_args[idx] if idx < len(pos_args) else None)
            )
            if match["name"] is None:
                idx += 1
            if val is not None:
                pieces.append(val)
        if at < len(template):
            pieces.append(template[at:])
        return pieces
    return None


def _composite_secret_exprs(pieces: list[str | ast.expr]) -> tuple[list[ast.expr], bool]:
    """Select credential-bearing expressions from flattened string pieces; also detect literal URI passwords."""
    all_lit = "".join(p for p in pieces if isinstance(p, str))
    is_uri = "://" in all_lit and "@" in all_lit
    seen_scheme = False
    seen_colon = False
    seen_at = False
    has_literal_pw = False
    selected: list[ast.expr] = []
    for piece in pieces:
        if isinstance(piece, str):
            if "://" in piece:
                seen_scheme = True
                after = piece.split("://", 1)[1]
                if "@" in after:
                    userinfo = after.split("@", 1)[0]
                    if ":" in userinfo and userinfo.split(":", 1)[1]:
                        has_literal_pw = True
                    seen_at = True
                elif ":" in after:
                    seen_colon = True
            elif seen_scheme and not seen_at:
                if "@" in piece:
                    if ":" in piece.split("@", 1)[0]:
                        seen_colon = True
                    seen_at = True
                elif ":" in piece:
                    seen_colon = True
        else:
            name = _expr_name(piece)
            if is_uri:
                if (
                    (seen_scheme and seen_colon and not seen_at)
                    or says_key(name)
                    or may_embed_key(name)
                ):
                    selected.append(piece)
            elif not name or not is_non_secret_name(name):
                selected.append(piece)
    return selected, has_literal_pw


def _unwind_access(expr: ast.expr) -> tuple[ast.expr, list[str]]:
    """Unwind trailing `.attr` and literal `["key"]` subscripts from `expr` into `(root, parts)`."""
    parts: list[str] = []
    cur: ast.expr = expr
    while len(parts) < MAX_DOTTED:
        if isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        elif isinstance(cur, ast.Subscript) and (key := _text(cur.slice)) is not None:
            parts.append(key)
            cur = cur.value
        else:
            break
    parts.reverse()
    return cur, parts


def _ir_ref_of(
    f: _File, expr: ast.expr, scope: _Scope, depth: int = 0
) -> tuple[str, str, str] | None:
    """Resolve `expr` to a symbolic `(module, symbol, attr)` IR reference, or None."""
    if depth >= MAX_HOPS:
        return None
    root, parts = _unwind_access(expr)
    if isinstance(root, ast.Call) and not root.args and not root.keywords:
        if isinstance(root.func, ast.Name):
            if root.func.id in f.imported and scope.home(root.func.id) is f.module:
                mod, sym = f.imported[root.func.id]
                if mod.split(".", 1)[0] not in sys.stdlib_module_names:
                    return mod, sym, ".".join(parts)
            elif scope.home(root.func.id) is f.module:
                return "", root.func.id, ".".join(parts)
        elif (
            isinstance(root.func, ast.Attribute)
            and isinstance(root.func.value, ast.Name)
            and root.func.value.id in f.imported
            and scope.home(root.func.value.id) is f.module
        ):
            mod, sym = f.imported[root.func.value.id]
            if mod.split(".", 1)[0] not in sys.stdlib_module_names:
                return mod, sym, ".".join([root.func.attr, *parts])
        return None
    if isinstance(root, ast.Name):
        if root.id in f.imported and scope.home(root.id) is f.module:
            mod, sym = f.imported[root.id]
            if mod.split(".", 1)[0] not in sys.stdlib_module_names:
                return mod, sym, ".".join(parts)
        if root.id in scope.depends:
            dep_ref = _ir_ref_of(f, scope.depends[root.id], scope, depth + 1)
            if dep_ref is not None:
                joined = ".".join(p for p in (dep_ref[2], *parts) if p)
                return dep_ref[0], dep_ref[1], joined
        found = scope.find_with_scope(root.id)
        if found is not None:
            if found[1] is f.module:
                return "", root.id, ".".join(parts)
            inner = _ir_ref_of(f, found[0], found[1], depth + 1)
            if inner is not None:
                joined = ".".join(p for p in (inner[2], *parts) if p)
                return inner[0], inner[1], joined
        if root.id in f.module.bound and scope.home(root.id) is f.module:
            return "", root.id, ".".join(parts)
    return None


def _ir_extract_expr(
    f: _File,
    expr: ast.expr,
    scope: _Scope,
    in_header: bool = False,
    conn_string: bool = False,
    depth: int = 0,
) -> tuple[tuple[IrSource, ...], tuple[tuple[str, str, str], ...], bool]:
    """Extract `(sources, symbolic_refs, dynamic)` from an expression without quoting secret values."""
    if depth >= MAX_HOPS * 2 or _is_none(expr):
        return (), (), False
    unwrapped_auth = _unwrap_auth(f, expr, scope)
    if unwrapped_auth is not None:
        return _ir_extract_expr(
            f, unwrapped_auth[0], unwrapped_auth[1], in_header, conn_string, depth + 1
        )
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
        # Every branch may be the one sent: the sources and references of all of them are kept.
        # A literal branch counts only where no other branch finds anything, so that the fallback
        # of `os.getenv("A") or "..."` is no more a value in the code than `os.getenv("A", "...")`.
        either_src: set[IrSource] = set()
        literal_src: set[IrSource] = set()
        either_ref: set[tuple[str, str, str]] = set()
        for branch in _reached_branches(expr):
            b_src, b_ref, _ = _ir_extract_expr(f, branch, scope, in_header, conn_string, depth + 1)
            for item in b_src:
                (literal_src if item.kind == "literal" else either_src).add(item)
            either_ref.update(b_ref)
        if not either_src and not either_ref:
            either_src = literal_src
        if not either_src and not either_ref:
            return (), (), True
        return tuple(sorted(either_src)), tuple(sorted(either_ref)), False
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr in UNWRAPPED
        and not expr.args
    ):
        return _ir_extract_expr(f, expr.func.value, scope, in_header, conn_string, depth + 1)
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "str"
        and len(expr.args) == 1
    ):
        return _ir_extract_expr(f, expr.args[0], scope, in_header, conn_string, depth + 1)
    direct = _source(f, expr, scope)
    if direct is not None:
        if direct[1] is None:
            return (IrSource("computed", "", "", "", f.rel),), (), True
        reader = READER_ENV if direct[2].startswith("os.") else READER_STORE
        return (IrSource("read", f.facts.node(direct[1]), direct[2], reader, f.rel),), (), False
    literal = _text(expr)
    if literal is not None:
        if not literal:
            return (), (), False
        if conn_string and not _URI_CRED_LITERAL.search(literal):
            return (), (), False
        return (IrSource("literal", "", "", READER_KEY, f.rel),), (), False
    flat = _flatten_string_expr(expr)
    if flat is not None:
        selected, has_lit_pw = _composite_secret_exprs(flat)
        sources: set[IrSource] = set()
        refs: set[tuple[str, str, str]] = set()
        any_dyn = False
        if has_lit_pw:
            sources.add(IrSource("literal", "", "", READER_KEY, f.rel))
        for part in selected:
            p_src, p_ref, p_dyn = _ir_extract_expr(
                f, part, scope, in_header=in_header, conn_string=False, depth=depth + 1
            )
            sources.update(p_src)
            refs.update(p_ref)
            any_dyn = any_dyn or p_dyn
        return tuple(sorted(sources)), tuple(sorted(refs)), any_dyn and not sources and not refs
    followed_all = [(n, how) for _, n, how in _follow_all(f, expr, scope) if n is not None]
    if followed_all:
        ir_sources: list[IrSource] = []
        for read_node, how in followed_all:
            reader = (
                READER_SETTINGS
                if "." in how and not how.startswith("os.") and not how.startswith("dbutils.")
                else (READER_ENV if how.startswith("os.") else READER_STORE)
            )
            ir_sources.append(IrSource("read", f.facts.node(read_node), how, reader, f.rel))
        return tuple(sorted(set(ir_sources))), (), False
    if isinstance(expr, ast.Name):
        found_var = scope.find_with_scope(expr.id)
        if found_var is not None and found_var[1] is not f.module:
            return _ir_extract_expr(
                f, found_var[0], found_var[1], in_header, conn_string, depth + 1
            )
    if (
        isinstance(expr, ast.Attribute)
        and isinstance(expr.value, ast.Name)
        and expr.value.id == "self"
    ):
        member = f.member(scope, expr.attr)
        if member is not None:
            return _ir_extract_expr(f, member[0], member[1], in_header, conn_string, depth + 1)
    ref = _ir_ref_of(f, expr, scope)
    if ref is not None:
        return (), (ref,), False
    return (), (), True


def _single_return_or_yield(node: ast.FunctionDef | ast.AsyncFunctionDef) -> ast.expr | None:
    """Return the single `return` or `yield` expression of `node`, or None."""
    values: list[ast.expr] = []
    for sub in ast.walk(node):
        if (isinstance(sub, ast.Return) and sub.value is not None) or (
            isinstance(sub, ast.Yield) and sub.value is not None
        ):
            values.append(sub.value)
    return values[0] if len(values) == 1 else None


def _sink_arg_exprs(
    f: _File, node: ast.Call, scope: _Scope, sink: sinks.Sink
) -> list[tuple[str, ast.expr]]:
    """Extract `(param, expr)` pairs for a `SinkCall` from keyword, positional, dict, and tuple args."""
    extracted: list[tuple[str, ast.expr]] = []
    for index, param in enumerate(sink.credential_params):
        pos = sink.credential_positions[index] if index < len(sink.credential_positions) else None
        arg_expr = _argument(node, param, pos)
        if arg_expr is None:
            continue
        if pos is not None and param not in {kw.arg for kw in node.keywords}:
            # Handle dict-config positional arg like `confluent_kafka.Producer({"sasl.password": ...})`.
            dict_entries = _dict_items(f, arg_expr, scope, at_line=node.lineno)
            matched = [v for k, v, _ in dict_entries if k == param]
            if matched:
                extracted.append((param, matched[0]))
                continue
            if dict_entries:
                # A written config with no such entry passes no key: nothing is guessed or listed.
                continue
        if (
            isinstance(arg_expr, ast.Tuple | ast.List)
            and len(arg_expr.elts) == 2
            and isinstance(arg_expr.elts[1], ast.Constant)
            and not isinstance(arg_expr.elts[1].value, str)
        ):
            # `("host", 5432)`: a port or a None is not a key.
            continue
        if param in _SERVER_LIST_PARAMS and isinstance(arg_expr, ast.Tuple | ast.List | ast.Set):
            # `nats.connect(servers=[url_with_creds, other])`, `MongoClient([uri, uri])`: a list
            # of servers, and any one of them may carry a key, so each is looked at.
            extracted.extend((param, elt) for elt in arg_expr.elts)
            continue
        if isinstance(arg_expr, ast.Tuple | ast.List) and len(arg_expr.elts) == 2:
            # Handle `(user, password)` auth tuples (e.g. Neo4j `auth=(u, p)`, Elasticsearch `basic_auth=(u, p)`).
            extracted.append((param, arg_expr.elts[1]))
            continue
        if (
            isinstance(arg_expr, ast.Call)
            and f.dotted(arg_expr.func, scope) == "pika.URLParameters"
            and (inner := _argument(arg_expr, "url", 0)) is not None
        ):
            extracted.append((param, inner))
            continue
        extracted.append((param, arg_expr))
    return extracted


def _factory_returned_sinks(
    f: _File, visited: list[tuple[ast.AST, _Scope]], module: _Scope
) -> dict[int, str]:
    """Map `ast.Call` id -> top-level factory function name for functions returning/yielding a cataloged sink."""
    result: dict[int, str] = {}
    for node, scope in visited:
        if not (isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and scope is module):
            continue
        ret = _single_return_or_yield(node)
        fn_scope = f.fn_scopes.get(id(node))
        if ret is None or fn_scope is None:
            continue
        if isinstance(ret, ast.Name):
            local_val = fn_scope.bound.get(ret.id)
            ret = local_val if local_val is not None else None
        if isinstance(ret, ast.Call):
            called = f.dotted(ret.func, fn_scope)
            if called in ALL_SINKS and called not in HTTP_STDLIB_SINKS:
                result[id(ret)] = node.name
    return result


def _emit_ir_sinks(
    f: _File, visited: list[tuple[ast.AST, _Scope]], module: _Scope
) -> dict[int, str]:
    """Emit `SinkCall` IR records for all cataloged Python sinks; return `factory_sinks` map."""
    factory_sinks = _factory_returned_sinks(f, visited, module)
    seq = 0
    for node, scope in visited:
        if not isinstance(node, ast.Call):
            continue
        called = f.dotted(node.func, scope)
        if called not in ALL_SINKS or called in HTTP_STDLIB_SINKS:
            continue
        sink = ALL_SINKS[called]
        raw_args = _sink_arg_exprs(f, node, scope, sink)
        sink_args: list[SinkArg] = []
        has_symbolic_ref = False
        for param, arg_expr in raw_args:
            sources, refs, dyn = _ir_extract_expr(
                f, arg_expr, scope, conn_string=param in CONN_STRING_PARAMS
            )
            if refs:
                has_symbolic_ref = True
            if sources or refs or dyn:
                sink_args.append(SinkArg(param, sources, refs, dyn))
        # For `direct_client` sinks already handled by `_client()`, only emit IR when cross-file
        # refs or a factory function need the fixpoint solver.
        if sink.direct_client and not has_symbolic_ref and id(node) not in factory_sinks:
            continue
        sink_id = f"{f.rel}:{node.lineno}:{seq}"
        seq += 1
        f.ir_sinks[id(node)] = sink_id
        exported_as = f.made.get(id(node), "")
        has_star = any(kw.arg is None for kw in node.keywords) or any(
            isinstance(a, ast.Starred) for a in node.args
        )
        stated = tuple(sorted(kw.arg for kw in node.keywords if kw.arg is not None))
        host_name = _client_host(f, node, scope, called)
        f.facts.ir_sink_calls.append(
            SinkCall(
                f.repository,
                f.rel,
                node.lineno,
                "python",
                called,
                sink_id,
                tuple(sink_args),
                tuple(_routes_at(f, scope)),
                exported_as,
                has_star,
                stated,
                host_name=host_name,
            )
        )
    return factory_sinks


def _emit_dict_bindings(
    f: _File, prefix: str, node: ast.Dict, scope: _Scope, depth: int = 0
) -> None:
    """Recursively emit `IrBinding` entries for string-keyed nested dict literals (e.g. Django `DATABASES`)."""
    if depth >= 3:
        return
    for key_node, value in zip(node.keys, node.values, strict=True):
        key_str = _text(key_node)
        if key_str is None:
            continue
        sym = f"{prefix}.{key_str}"
        if isinstance(value, ast.Dict):
            _emit_dict_bindings(f, sym, value, scope, depth + 1)
            continue
        sources, refs, _ = _ir_extract_expr(f, value, scope)
        _append_binding(
            f,
            sym,
            getattr(value, "lineno", 1),
            sources,
            refs,
            is_composite=_flatten_string_expr(value) is not None,
        )


def _append_binding(
    f: _File,
    symbol: str,
    line: int,
    sources: tuple[IrSource, ...],
    refs: tuple[tuple[str, str, str], ...],
    is_composite: bool = False,
) -> None:
    """Append an `IrBinding` for `symbol` from extracted `(sources, refs)`."""
    if is_composite and (sources or refs):
        f.facts.ir_bindings.append(
            IrBinding(
                f.repository,
                f.rel,
                "python",
                symbol,
                "composite",
                line,
                sources=sources,
                parts=refs,
            )
        )
    elif sources:
        f.facts.ir_bindings.append(
            IrBinding(f.repository, f.rel, "python", symbol, "source", line, sources=sources)
        )
    elif len(refs) == 1:
        mod, target_sym, target_attr = refs[0]
        f.facts.ir_bindings.append(
            IrBinding(
                f.repository,
                f.rel,
                "python",
                symbol,
                "alias",
                line,
                target_module=mod,
                target_symbol=target_sym,
                target_attr=target_attr,
            )
        )


def _dataclass_field_value(f: _File, value: ast.expr | None) -> ast.expr | None:
    """Unwrap a `@dataclass` field default or `field(default=...)` / `field(default_factory=lambda: ...)`."""
    if value is None:
        return None
    if isinstance(value, ast.Call) and f.dotted(value.func) == "dataclasses.field":
        default_val = _argument(value, "default")
        if default_val is not None:
            return default_val
        factory = _argument(value, "default_factory")
        if isinstance(factory, ast.Lambda):
            return factory.body
        return None
    return value


def _emit_ir_bindings(
    f: _File,
    visited: list[tuple[ast.AST, _Scope]],
    module: _Scope,
    factory_sinks: dict[int, str],
) -> None:
    """Emit `IrBinding` records for constants, settings, dataclasses, dicts, Flask config, and factories."""
    # 1. Top-level constants, aliases, composite strings, nested dicts, and exported sinks.
    for name, value in sorted(module.bound.items()):
        if value is None:
            continue
        if isinstance(value, ast.Call) and id(value) in f.ir_sinks:
            f.facts.ir_bindings.append(
                IrBinding(
                    f.repository,
                    f.rel,
                    "python",
                    name,
                    "sink",
                    value.lineno,
                    sink_id=f.ir_sinks[id(value)],
                )
            )
            continue
        if isinstance(value, ast.Dict):
            _emit_dict_bindings(f, name, value, module)
            continue
        sources, refs, _ = _ir_extract_expr(f, value, module)
        _append_binding(
            f,
            name,
            getattr(value, "lineno", 1),
            sources,
            refs,
            is_composite=_flatten_string_expr(value) is not None,
        )
    # 2. Pydantic BaseSettings classes, module instances, and factory functions returning a model.
    for model in f.models.values():
        if not model.version:
            continue
        fn_owners = [fn for fn, ann in sorted(f.returns.items()) if _model_in(f, ann) is model]
        for field_name, reads in sorted(model.reads.items()):
            if len(reads) != 1:
                continue
            owners = [
                model.name,
                *(
                    var_name
                    for var_name, var_expr in sorted(module.bound.items())
                    if var_expr is not None and _instance(f, var_expr, module, field_name) is model
                ),
                *fn_owners,
            ]
            ir_sources = (
                IrSource(
                    "read",
                    f.facts.node(reads[0]),
                    f"{model.name}.{field_name}",
                    READER_SETTINGS,
                    f.rel,
                ),
            )
            for owner in owners:
                f.facts.ir_bindings.append(
                    IrBinding(
                        f.repository,
                        f.rel,
                        "python",
                        f"{owner}.{field_name}",
                        "source",
                        model.node.lineno,
                        sources=ir_sources,
                    )
                )
    # 3. @dataclass config classes and their module-level instances.
    dataclasses_found: dict[
        str, list[tuple[str, int, tuple[IrSource, ...], tuple[tuple[str, str, str], ...], bool]]
    ] = {}
    for node, scope in visited:
        if not (isinstance(node, ast.ClassDef) and scope is module):
            continue
        is_dc = any(
            f.dotted(dec.func if isinstance(dec, ast.Call) else dec) == "dataclasses.dataclass"
            for dec in node.decorator_list
        )
        if not is_dc:
            continue
        fields_out: list[
            tuple[str, int, tuple[IrSource, ...], tuple[tuple[str, str, str], ...], bool]
        ] = []
        for item in node.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                val = _dataclass_field_value(f, item.value)
                if val is not None:
                    srcs, refs, _ = _ir_extract_expr(f, val, module)
                    if srcs or refs:
                        fields_out.append(
                            (
                                item.target.id,
                                item.lineno,
                                srcs,
                                refs,
                                _flatten_string_expr(val) is not None,
                            )
                        )
        if fields_out:
            dataclasses_found[node.name] = fields_out
            for fname, fline, srcs, refs, is_comp in fields_out:
                _append_binding(f, f"{node.name}.{fname}", fline, srcs, refs, is_comp)
    for var_name, var_expr in sorted(module.bound.items()):
        if (
            isinstance(var_expr, ast.Call)
            and isinstance(var_expr.func, ast.Name)
            and var_expr.func.id in dataclasses_found
        ):
            for fname, fline, srcs, refs, is_comp in dataclasses_found[var_expr.func.id]:
                if _overrides(var_expr, fname):
                    continue
                _append_binding(f, f"{var_name}.{fname}", fline, srcs, refs, is_comp)
    # 4. Subscript assignments: `app.config["REDIS_URL"] = ...`, `cfg["mongo"] = uri`.
    for node, scope in visited:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Subscript)
            and scope is module
        ):
            root, parts = _unwind_access(node.targets[0])
            if isinstance(root, ast.Name) and parts:
                sym = ".".join([root.id, *parts])
                sources, refs, _ = _ir_extract_expr(f, node.value, scope)
                _append_binding(
                    f, sym, node.lineno, sources, refs, _flatten_string_expr(node.value) is not None
                )
    # 5. Top-level factory & helper functions (supporting `return` and `yield`).
    for call_id, fn_name in factory_sinks.items():
        f.facts.ir_bindings.append(
            IrBinding(
                f.repository,
                f.rel,
                "python",
                fn_name,
                "sink",
                1,
                sink_id=f.ir_sinks[call_id],
            )
        )
    for gname in sorted(f.global_writes):
        sources, _, _ = _ir_extract_expr(f, ast.Name(id=gname, ctx=ast.Load()), module)
        if sources:
            _append_binding(f, gname, 1, sources, ())
    for node, scope in visited:
        if not (isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and scope is module):
            continue
        if node.name in factory_sinks.values():
            continue
        rets = [r for r in _returns_or_yields(node) if not _is_none(r)]
        fn_scope = f.fn_scopes.get(id(node))
        if not rets or fn_scope is None:
            continue
        if len(rets) == 1:
            sources, refs, _ = _ir_extract_expr(f, rets[0], fn_scope)
            if sources or refs:
                _append_binding(
                    f,
                    node.name,
                    node.lineno,
                    sources,
                    refs,
                    is_composite=_flatten_string_expr(rets[0]) is not None,
                )
        else:
            agreed = [
                (n, how)
                for _, n, how in _agree_all(f, [(r, fn_scope) for r in rets], 0, frozenset())
                if n is not None
            ]
            ir_srcs: list[IrSource] = []
            for read_node, how in agreed:
                reader = (
                    READER_SETTINGS
                    if "." in how and not how.startswith("os.") and not how.startswith("dbutils.")
                    else (READER_ENV if how.startswith("os.") else READER_STORE)
                )
                ir_srcs.append(IrSource("read", f.facts.node(read_node), how, reader, f.rel))
            if ir_srcs:
                _append_binding(f, node.name, node.lineno, tuple(sorted(set(ir_srcs))), ())


def _unwind_receiver_chain(
    f: _File, expr: ast.expr, scope: _Scope, depth: int = 0
) -> tuple[ast.expr, tuple[str, ...], tuple[str, ...]]:
    """Unwind method chain and literal subscripts across intermediate local variables."""
    chain: list[str] = []
    subscripts: list[str] = []
    cur: ast.expr = expr
    steps = 0
    while steps < MAX_DOTTED:
        steps += 1
        if isinstance(cur, ast.Attribute):
            if isinstance(cur.value, ast.Name) and cur.value.id == "self":
                break
            chain.append(cur.attr)
            cur = cur.value
        elif (
            isinstance(cur, ast.Subscript)
            and (key := _text(cur.slice)) is not None
            and _PLAIN.fullmatch(key)
        ):
            subscripts.append(key)
            cur = cur.value
        elif isinstance(cur, ast.Name) and depth < MAX_HOPS:
            found = scope.find_with_scope(cur.id)
            if found is not None and isinstance(found[0], ast.Subscript | ast.Attribute):
                cur = found[0]
                scope = found[1]
                depth += 1
                continue
            break
        else:
            break
    chain.reverse()
    subscripts.reverse()
    return cur, tuple(subscripts), tuple(chain)


def _resolve_receiver(
    f: _File, root: ast.expr, scope: _Scope, depth: int = 0
) -> tuple[str, str, bool] | None:
    """Resolve receiver `root` to `(receiver_module, receiver_symbol, receiver_is_call)` or None."""
    if depth >= MAX_HOPS:
        return None
    if isinstance(root, ast.Call):
        if id(root) in f.ir_sinks:
            return "", f.ir_sinks[id(root)], False
        if isinstance(root.func, ast.Name):
            if root.func.id in f.imported and scope.home(root.func.id) is f.module:
                mod, sym = f.imported[root.func.id]
                if mod.split(".", 1)[0] not in sys.stdlib_module_names:
                    return mod, sym, True
            elif scope.home(root.func.id) is f.module:
                return "", root.func.id, True
        return None
    if (
        isinstance(root, ast.Attribute)
        and isinstance(root.value, ast.Name)
        and root.value.id == "self"
    ):
        member = f.member(scope, root.attr)
        if member is not None:
            return _resolve_receiver(f, member[0], member[1], depth + 1)
        return None
    if isinstance(root, ast.Name):
        if root.id in scope.depends:
            dep_target = scope.depends[root.id]
            if isinstance(dep_target, ast.Name):
                if dep_target.id in f.imported and scope.home(dep_target.id) is f.module:
                    mod, sym = f.imported[dep_target.id]
                    if mod.split(".", 1)[0] not in sys.stdlib_module_names:
                        return mod, sym, True
                elif scope.home(dep_target.id) is f.module:
                    return "", dep_target.id, True
            elif (
                isinstance(dep_target, ast.Attribute)
                and isinstance(dep_target.value, ast.Name)
                and dep_target.value.id in f.imported
                and scope.home(dep_target.value.id) is f.module
            ):
                mod, sym = f.imported[dep_target.value.id]
                if mod.split(".", 1)[0] not in sys.stdlib_module_names:
                    target_mod = (
                        (f"{mod}{sym}" if mod.endswith(".") else f"{mod}.{sym}") if sym else mod
                    )
                    return target_mod, dep_target.attr, True
            return None
        if root.id in f.imported and scope.home(root.id) is f.module:
            mod, sym = f.imported[root.id]
            if mod.split(".", 1)[0] not in sys.stdlib_module_names:
                return mod, sym, False
        found = scope.find_with_scope(root.id)
        if found is not None:
            return _resolve_receiver(f, found[0], found[1], depth + 1)
    return None


def _emit_ir_methods(f: _File, visited: list[tuple[ast.AST, _Scope]]) -> None:
    """Emit `MethodCall` IR records for sink calls, subscript chains, DI receivers, and dynamic `getattr`."""
    for node, scope in visited:
        if not isinstance(node, ast.Call):
            continue
        # Dynamic dispatch: `getattr(client, name)` where `name` is not a literal string.
        if (
            f.dotted(node.func, scope) == "getattr"
            and len(node.args) >= 2
            and _text(node.args[1]) is None
        ):
            rec = _resolve_receiver(f, node.args[0], scope)
            if rec is not None:
                f.facts.ir_method_calls.append(
                    MethodCall(
                        f.repository,
                        f.rel,
                        node.lineno,
                        "python",
                        rec[0],
                        rec[1],
                        enclosing_routes=tuple(_routes_at(f, scope)),
                        is_dynamic=True,
                        dynamic_text=f"getattr({rec[1]}, ...)",
                        receiver_is_call=rec[2],
                    )
                )
            continue
        if not isinstance(node.func, ast.Attribute):
            continue
        root, subscripts, chain = _unwind_receiver_chain(f, node.func, scope)
        if not chain:
            continue
        rec = _resolve_receiver(f, root, scope)
        if rec is None:
            continue
        f.facts.ir_method_calls.append(
            MethodCall(
                f.repository,
                f.rel,
                node.lineno,
                "python",
                rec[0],
                rec[1],
                chain,
                subscripts,
                tuple(_routes_at(f, scope)),
                receiver_is_call=rec[2],
            )
        )


def _emit_ir(f: _File, visited: list[tuple[ast.AST, _Scope]], module: _Scope) -> None:
    """Emit language-agnostic per-file taint & call-graph IR facts for `crossfile.py`."""
    factory_sinks = _emit_ir_sinks(f, visited, module)
    _emit_ir_bindings(f, visited, module, factory_sinks)
    _emit_ir_methods(f, visited)
