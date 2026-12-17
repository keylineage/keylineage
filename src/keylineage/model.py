"""Nodes, edges and the evidence each one carries.

A node is a place a secret lives (a store entry) or something that consumes one (a workload, a
file). An edge is one written binding between two of them. Nothing here holds a secret value:
evidence text is the reference as written, never the rest of its line.
"""

from __future__ import annotations

import errno
import json
import os
import re
import secrets
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import IO, Any

import icontract

SCHEMA = "1.10"  # 1.10: Entra ID permissions, token scopes, and allowed Azure endpoints (entra-app, azure-scope, azure-permission) (1.9: the folders that hold a kustomization file are listed (`kustomizations`) (1.8: a Kustomize object a `namePrefix` or `nameSuffix` renames is listed (`kustomize.renamed`), and a plain `namespace:` is applied to what a kustomization takes in (1.7: a Pinecone index a client opens is a node of its own, `pinecone-index:HOST` (1.6: `--serves` joins an endpoint to the route that serves it (`served-by`), and the keys on the two sides are compared (1.5: a Kustomize base's files are read in the unit of each overlay that takes them in, so their nodes are named by that unit (1.4: an organisation's GitHub Actions secret is one entry, `gh-org-secret:HOST/OWNER:NAME`, not one for each repository (1.3: shell scripts, a workflow's env, Compose files, Dockerfiles and .env files are read; 1.2: a Databricks key a probe listed is named by its workspace)))))))
# A Pinecone index's host, as Pinecone gives one: `NAME-SUFFIX.svc[.private].REGION.pinecone.io`
# ("Target an index", docs.pinecone.io, read 2026-12-01). What the suffix encodes is not said, so a
# host is matched whole and never taken apart.
PINECONE_HOST = re.compile(
    r"(?:https://)?(?P<host>[a-z0-9](?:[a-z0-9-]{0,62})-[a-z0-9]{1,16}\.svc\.(?:private\.)?[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,3}\.pinecone\.io)/?"
)
# An index's name, as Pinecone takes one: lower-case letters, digits and hyphens, at most 45.
PINECONE_INDEX = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,43}[a-z0-9])?")

# Every document keylineage writes starts with this key (it sorts first), so a scan can pass over
# its own output instead of finding each reference again inside the evidence of an earlier run.
MARKER_KEY = "$keylineage"
MARKER_PREFIX = '{\n  "$keylineage": '
MAX_TEXT = 200
VAULT_MAX_DEPTH = (
    32  # folders deeper than this are not asked by the Vault probe, so nothing is known under them
)
# One part of a path that is not "." or "..": a part of a Vault path goes on a command line, where either would step out of it.
NOT_DOTS = r"(?!\.\.?(?:/|\Z))"
# A name a probe records as it is listed: a secret's key, a scope, one part of a Vault path. Anything else is set aside.
PROBE_NAME = re.compile(NOT_DOTS + r"[A-Za-z0-9_.@][A-Za-z0-9_.@-]{0,127}")
# The same, for a secret of AWS Secrets Manager and one of Azure Key Vault.
AWS_SECRET_NAME = re.compile(r"[A-Za-z0-9/_+=.@][A-Za-z0-9/_+=.@-]{0,511}")
AZURE_SECRET_NAME = re.compile(r"[0-9A-Za-z][0-9A-Za-z-]{0,126}")

Attrs = tuple[tuple[str, str], ...]


# What text quoted from a file never carries, as each may reorder, hide or act on what a terminal shows: every
# code point of the Unicode categories Cc (C0 and C1 controls, DEL), Cf (the marks that reorder text, as bidi
# embeddings, overrides and isolates, which can make a line read as another (the second audit, S7); zero-width
# characters; the tag characters, which can carry ASCII no terminal shows), Zl and Zp (the line and paragraph
# separators). Written out, not worked out at each start, which takes a fifth of a second: a test holds it to
# `unicodedata`'s categories. Beside them, what is of no such category and shows as nothing: the variation
# selectors, the combining grapheme joiner, the Hangul fillers, the Khmer inherent vowels and the braille blank.
_NOT_SHOWN = re.compile(
    "["
    "\x00-\x1f\x7f-\x9f"
    "\xad\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f"
    "\u034f\u115f-\u1160\u17b4-\u17b5\u180b-\u180d\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef"
    "]"
)

# A lone UTF-16 surrogate, which a `\ud83d` escape in a JSON or YAML string yields and which cannot be written as UTF-8.
_SURROGATE = re.compile("[\ud800-\udfff]")


# What text quoted from a file never carries: a URL's user and password, a URL's query (a SAS
# token's `sig=`), and what follows a word that names a secret (`token=...`, `password: ...`; not
# `secret:name`, which is how an ARN names one).
_USERINFO = re.compile(r"(?<=://)[^/?#@\s\"'<>]*@")
# A URL's query and its fragment (`#access_token=...`), and what follows them up to white space or a quote.
_QUERY = re.compile(r"(?<=[A-Za-z0-9/_.~-])\?[^\s\"'<>)#]+")
_FRAGMENT = re.compile(r"(?<=://)([^\s\"'<>#]*)#[^\s\"'<>)]+")
# A name that says it holds a key, however it is prefixed or joined (`db_password`, `auth-token`, `"SecretString"`,
# `GH_PAT`, `githubPat`), or `value`, as an environment entry writes a literal; then `=`, `: ` or, after a quote, `:`,
# then its value: quoted, or words up to punctuation that ends it.
_SAYS_KEY = (
    r"token|sig|signature|password|passwd|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth"
    r"|(?<![A-Za-z])pat(?![A-Za-z])|(?-i:(?<=[a-z0-9])(?:Pat|PAT)(?![a-z]))|(?:github|gitlab|gh|git|ado|azure|devops)pat(?![a-z])"
)
_KEYISH = rf"[A-Za-z0-9_.-]*(?:{_SAYS_KEY}|(?<![A-Za-z0-9_])value(?![A-Za-z0-9_]))[A-Za-z0-9_.-]*"
_NAMES_A_KEY = re.compile(rf"(?i){_SAYS_KEY}")
# A quoted value, read with its backslash escapes; where no quote closes it that way (it ends in a backslash), without.
_QUOTED = r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\"[^\"]*\"|'[^']*'"
# An unquoted value may be several words. They stop at the next `name=` or `name:` (a word that only ends in `=`, as
# base64 does, is no name) and at an operator on its own, where code goes on. Standalone `|` only stops a type union
# before `=`, so passphrases with standalone `+`, `|` or `?` stay hidden. After a reference (`$(`, `${`, `{{`) or a
# comparison, the first word alone is taken.
_WORD = r"[^\s;,&\"')}\]\\]+"
_OPENS_CODE = r"\$[({]|\{\{|[=>]"
_ENV_DOT = (
    r"(?:String\()?(?:process|import\.meta|Bun)\.env\.[A-Za-z_][A-Za-z0-9_]*"
    r"(?:!|\.[A-Za-z_][A-Za-z0-9_]*\()?"
)
_ENV_CALL = (
    r"(?:(?:process|import\.meta|Bun)\.env\[|Deno\.env\.get\("
    r"|(?:os\.)?environ(?:\[|\.(?:get|pop)\()"
    r"|(?:os\.|std::|System\.)?(?:getenv|Getenv|LookupEnv|secure_getenv)\("
    r"|(?:std::)?env::var(?:_os)?\(|(?:option_)?env!\(|env\.get(?:Required)?Property\()"
)
_ENV_READ = re.compile(rf"\(?(?:{_ENV_DOT}|{_ENV_CALL})")
_TYPE_PART = r"[A-Za-z_][A-Za-z0-9_.\[\]]*"
_PIPE_TYPE = rf"\|(?=[ \t]+{_TYPE_PART}(?:[ \t]+\|[ \t]+{_TYPE_PART}){{0,4}}[ \t]+=(?!=))"
_OPERATOR = rf"(?:[=!]=?=?|=>|\|\||\?\?|->|{_PIPE_TYPE})(?=\s|$)"
_NEXT_NAME = r"[\"']?[A-Za-z0-9_.-]+[\"']?(?:\s+=|=(?!=*(?:\s|$|[;,&)}\]]|[\"'](?=\s|$|[;,&)}\]])))|(?<=[\"'])\s*:|:\s+)"
_BARE = rf"(?={_OPENS_CODE}){_WORD}|{_WORD}(?:[ \t]+(?!{_OPERATOR})(?!{_NEXT_NAME}){_WORD})*"
_SECRET_PAIR = re.compile(
    rf"(?i)(?<![A-Za-z0-9])(?P<name>[\"']?{_KEYISH}[\"']?)(?P<sep>\s*=\s*|(?<=[\"'])\s*:\s*|:\s+)"
    rf"(?!(?:bearer|basic|digest)\s)(?P<value>\\\"(?:(?!\\\").)*\\\"|{_QUOTED}|{_BARE})"
)
# A reference that is the whole of a `value`: it names where the value is, and holds none.
_REFERENCE = re.compile(
    r"([\"']?)(?:\$\([A-Za-z_][\w.-]*\)|\$\{[A-Za-z_]\w*\}|\$\{\{\s*[A-Za-z_][\w.-]*\s*\}\})\1(?=\s*(?:$|[,;#}\]]))"
)
# A JSON field named only `key`, as an API answers with a key's value (Datadog's `"key": "..."`): too plain a word to
# take anywhere else, where `key` is as often a name (`key: path`). Lower-case only: AWS's tags (`"Key": "team"`) are names.
_JSON_KEY = re.compile(r'(?P<name>\\?"key\\?"\s*:\s*)(?P<value>\\"(?:(?!\\").)*\\"|"[^"]*")')
# A name that holds where a secret is, not the secret: `SecretName`, `secret_id`, `SecretUri`, `secret_arn`.
_NAMES_A_PLACE = re.compile(
    r"(?i)(?:name|uri|url|id|arn|path|ref|version|scope|mount|kind|type|file)$"
)
# A credential after its scheme (an `Authorization` header's own, with no scheme, is a key's name's value), and a default a template or a placeholder gives.
_SCHEME = re.compile(r"(?i)\b(bearer|basic|digest)\s+[A-Za-z0-9._~+/=-]+")
# What is joined to a default's closing quote is part of it (`default=""rest`).
_DEFAULT = re.compile(
    rf"(?i)\b(default\s*[:(=]?\s*)(?P<value>(?:{_QUOTED})[^\s|>}}),;\]]*|[^\s|>}}]+)"
)
_KEY_WORDS = frozenset(
    {
        "TOKEN",
        "KEY",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "CREDENTIALS",
        "AUTH",
        "APIKEY",
        "PAT",
    }
)
_DOMAIN_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_TLD = (
    r"com|org|net|io|dev|app|ai|co|gov|edu|mil|int|cloud|tech|info|biz|me"
    r"|us|uk|de|fr|ca|au|jp|nl|eu|ch|se|in|sg|br|kr|nz"
    r"|internal|local|corp|lan|home|arpa|localhost"
)
_DOMAIN = rf"{_DOMAIN_LABEL}(?:\.{_DOMAIN_LABEL}){{0,10}}\.(?:{_TLD})"
_SHAPES = (
    ("number", re.compile(r"[-+]?[0-9]+(?:\.[0-9]+)?")),
    ("boolean", re.compile(r"(?i)true|false|yes|no|on|off")),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")),
    ("duration", re.compile(r"[0-9]+(?:ms|s|m|h|d)")),
    ("log-level", re.compile(r"(?i)trace|debug|info|warn|warning|error|fatal|critical")),
    (
        "region",
        re.compile(
            r"(?:us|eu|ap|sa|ca|me|af|il|cn|us-gov)-(?:north|south|east|west|central|northeast|northwest|southeast|southwest)-[0-9]"
            r"|(?:us|europe|asia|australia|southamerica|northamerica|me|africa)-(?:north|south|east|west|central|northeast|northwest|southeast|southwest)[0-9]"
        ),
    ),
    ("domain", re.compile(_DOMAIN)),
    ("origin", re.compile(rf"https?://(?:localhost|{_DOMAIN})(?::[0-9]{{1,5}})?/?")),
)
CONFIG_SHAPES = frozenset(word for word, _ in _SHAPES)
# Known vendor credential formats checked inside the isolated classifier (`verify.HASHER`) before plain config shapes.
# Ordered so more specific prefixes (such as Anthropic `sk-ant-`) are checked before broader ones (OpenAI `sk-`).
_CREDENTIAL_SHAPES = (
    ("pinecone", re.compile(r"(?:pcsk|pckey)_[A-Za-z0-9]{1,24}_[A-Za-z0-9]{8,}")),
    ("anthropic", re.compile(r"sk-ant-[a-z0-9]{2,12}-[A-Za-z0-9_-]{20,}")),
    ("openai", re.compile(r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}")),
    (
        "github",
        re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
    ),
    ("gitlab", re.compile(r"glpat-[A-Za-z0-9_-]{20,}")),
    ("aws-access-key", re.compile(r"(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16}")),
    ("stripe", re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}")),
    ("slack", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[0-9]-[A-Za-z0-9-]{10,}")),
    ("databricks", re.compile(r"dapi[a-f0-9]{32}(?:-[0-9])?")),
    ("vault-token", re.compile(r"(?:hvs|hvb|hvr)\.[A-Za-z0-9_-]{20,}")),
    ("google-api-key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("huggingface", re.compile(r"hf_[A-Za-z0-9]{20,}")),
    ("npm", re.compile(r"npm_[A-Za-z0-9]{20,}")),
    ("pypi", re.compile(r"pypi-[A-Za-z0-9_-]{20,}")),
    ("sendgrid", re.compile(r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}")),
    ("twilio", re.compile(r"SK[a-f0-9]{32}")),
    ("langsmith", re.compile(r"lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("connection-uri", re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]*:[^/\s@]+@[^\s]+")),
)
CREDENTIAL_SHAPES = frozenset({word for word, _ in _CREDENTIAL_SHAPES} | {"private-key"})
VALUE_SHAPE_LABELS = frozenset(
    {f"config:{word}" for word in CONFIG_SHAPES | {"mixed"}}
    | {f"credential:{word}" for word in CREDENTIAL_SHAPES | {"mixed"}}
    | {"unknown", "mixed"}
)
# Pure non-secret identity/location/configuration suffixes commonly read in code or stored alongside secrets
# (e.g., `DOCKER_USERNAME`, `AWS_REGION`, `OKTA_DOMAIN`, `DB_NAME`, `ENTERPRISE_URL`, `DATABRICKS_HOST`).
# Credential-bearing URLs/DSNs/webhooks/connection strings (`DATABASE_URL`, `SENTRY_DSN`, `SLACK_WEBHOOK_URL`,
# `DB_CONNECTION_STRING`) are excluded via `may_embed_key`, and a bare `ENV` is never included because
# `PROD_ENV` is as often a whole dotenv file of credentials as the name of an environment.
_NON_SECRET_SUFFIXES = frozenset(
    {
        "USERNAME",
        "USER",
        "EMAIL",
        "REGION",
        "ZONE",
        "PORT",
        "BUCKET",
        "REGISTRY",
        "PROJECT_ID",
        "ACCOUNT_ID",
        "ORG",
        "ORGANIZATION",
        "REPO",
        "REPOSITORY",
        "NAMESPACE",
        "CLUSTER",
        "DOMAIN",
        "URL",
        "URI",
        "HOST",
        "HOSTNAME",
        "ENDPOINT",
        "TIMEZONE",
        "TZ",
        "LOCALE",
        "LANGUAGE",
        "LANG",
        "CURRENCY",
        "ENVIRONMENT",
        "STAGE",
        "NODE_ENV",
        "APP_ENV",
        "RAILS_ENV",
        "RACK_ENV",
        "FLASK_ENV",
        "DJANGO_ENV",
        "DEPLOY_ENV",
        "TABLE",
        "SCHEMA",
        "QUEUE",
        "TOPIC",
        "WAREHOUSE",
        "COLLECTION",
        "TIMEOUT",
        "TTL",
        "RETRIES",
        "WORKERS",
        "THREADS",
        "CONCURRENCY",
        "PGDATABASE",
        "PGUSER",
        "PGPORT",
        "DB_NAME",
        "DATABASE_NAME",
        "POSTGRES_DB",
        "MYSQL_DB",
        "MONGO_DB",
        "REDIS_DB",
        "APP_NAME",
        "SERVICE_NAME",
        "PROJECT_NAME",
        "BUCKET_NAME",
        "CLUSTER_NAME",
        "TABLE_NAME",
        "QUEUE_NAME",
        "TOPIC_NAME",
        "INDEX_NAME",
        "ROLE_NAME",
        "USER_NAME",
        "CONTAINER_NAME",
        "STACK_NAME",
        "STAGE_NAME",
        "ENV_NAME",
        "WORKSPACE_NAME",
        "ORG_NAME",
        "ORGANIZATION_NAME",
        "TENANT_NAME",
        "ACCOUNT_NAME",
        "SCHEMA_NAME",
        "WAREHOUSE_NAME",
        "COLLECTION_NAME",
        "DEPLOYMENT_NAME",
        "FUNCTION_NAME",
        "MODEL_NAME",
        "REGION_NAME",
        "DOMAIN_NAME",
        "IMAGE_NAME",
        "RELEASE_NAME",
        "BRANCH_NAME",
        "REPO_NAME",
        "REPOSITORY_NAME",
        "NAMESPACE_NAME",
        "TENANT_ID",
        "ORG_ID",
        "ORGANIZATION_ID",
        "WORKSPACE_ID",
        "SUBSCRIPTION_ID",
        "USER_ID",
        "TEAM_ID",
        "ZONE_ID",
        "CLUSTER_ID",
        "VPC_ID",
        "SUBNET_ID",
        "BUILD_ID",
        "RUN_ID",
        "ENVIRONMENT_ID",
        "LOG_LEVEL",
        "LOG_FORMAT",
        "PAGE_SIZE",
        "BATCH_SIZE",
        "POOL_SIZE",
        "MAX_CONNECTIONS",
        "POOL_MIN",
        "POOL_MAX",
    }
)
# How a name ends when what it holds often carries a key inside it: `SENTRY_DSN`, `SLACK_WEBHOOK`, `DB_CONNECTION_STRING`.
_EMBEDS_KEY = (
    "DSN",
    "WEBHOOK",
    "WEBHOOK_URL",
    "WEBHOOK_URI",
    "CONNECTION_STRING",
    "CONNECTIONSTRING",
)
# Words before `_URL` / `_URI` whose value commonly embeds credentials (`DATABASE_URL`, `REDIS_URI`, `MONGO_URI`, `SLACK_WEBHOOK_URL`).
_CREDENTIAL_URL_WORDS = frozenset(
    {
        "DATABASE",
        "DB",
        "POSTGRES",
        "POSTGRESQL",
        "PG",
        "MYSQL",
        "MARIADB",
        "MONGO",
        "MONGODB",
        "REDIS",
        "AMQP",
        "RABBITMQ",
        "BROKER",
        "WEBHOOK",
    }
)
NOT_WRITTEN = "_"  # a namespace the manifest does not state; never a valid namespace name
_SOPS_CIPHERTEXT = re.compile(r"ENC\[[A-Za-z0-9_]+,.+\]", re.DOTALL)


@icontract.ensure(lambda text, result: (result == "") == (_NOT_SHOWN.search(text) is None))
def unshown(text: str) -> str:
    """Why a value written in a file keylineage reads is refused, if it holds a character `_NOT_SHOWN` names.

    Args:
        text: The value.

    Returns:
        "holds a control, invisible or format character (U+FE0F): remove it", naming the first; or "".
    """
    found = _NOT_SHOWN.search(text)
    return (
        f"holds a control, invisible or format character (U+{ord(found.group()):04X}): remove it"
        if found
        else ""
    )


@icontract.ensure(lambda result: len(result) <= MAX_TEXT)
@icontract.ensure(lambda result: "\n" not in result and "\r" not in result and "\t" not in result)
@icontract.ensure(
    lambda result: _NOT_SHOWN.search(result) is None and _SURROGATE.search(result) is None
)
def bounded(text: str) -> str:
    """Text from a scanned file, on one line, without control characters, at most MAX_TEXT long.

    Args:
        text: Text from a scanned file.

    Returns:
        The text on one line, without control characters, at most `MAX_TEXT` long.
    """
    text = _SURROGATE.sub("\ufffd", _NOT_SHOWN.sub(" ", text))
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 1] + "…"


def open_regular(path: str, follow: bool = True) -> IO[bytes]:
    """A file opened to read, refused unless it is a regular file: a FIFO or a device would block or never end.

    Args:
        path: The file to open.
        follow: Whether a link is followed; when not, a link is refused (`OSError`).

    Returns:
        The file, opened for reading in binary mode.
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | (0 if follow else os.O_NOFOLLOW)
    descriptor = os.open(path, flags)
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise ValueError(f"{bounded(os.path.basename(path))} is not a regular file")
    return os.fdopen(descriptor, "rb")


@contextmanager
def open_to_write(path: str) -> Iterator[IO[str]]:
    """A file keylineage writes, staged beside the target and moved into place on a clean close.

    A link planted where an output goes is refused, not written through. A device (`/dev/null`) or
    named pipe is written directly rather than replaced.

    Args:
        path: The file to write.

    Yields:
        The file, opened for writing as UTF-8 text.
    """
    if not path:
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        info = None
    if info is not None:
        if stat.S_ISLNK(info.st_mode):
            raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path)
        if not stat.S_ISREG(info.st_mode):
            # Not blocking: a FIFO with no reader is refused at once (ENXIO), not waited on.
            # A device (`/dev/null`) is written directly, not cut or replaced.
            descriptor = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                yield handle
            return
    directory = os.path.dirname(path) or "."
    staged = os.path.join(directory, f".keylineage.{os.getpid()}.{secrets.token_hex(8)}.tmp")
    descriptor = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            if info is not None:
                os.fchmod(handle.fileno(), stat.S_IMODE(info.st_mode) & 0o777)
            yield handle
        os.replace(staged, path)
    except BaseException:
        os.unlink(staged)
        raise


def open_to_append(path: str) -> IO[str]:
    """A file keylineage adds lines to, opened without following a link, and refused unless it is a regular file.

    Args:
        path: The file to add to; made when it is not there.

    Returns:
        The file, opened to append UTF-8 text.
    """
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
        0o644,
    )
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise ValueError(f"{bounded(os.path.basename(path))} is not a regular file")
    return os.fdopen(descriptor, "a", encoding="utf-8")


@icontract.ensure(lambda result: result == "" or result in CONFIG_SHAPES)
def literal_shape(value: str) -> str:
    """Classify a plain configuration literal without storing its value.

    Args:
        value: Raw literal text read from a configuration file.

    Returns:
        A shape name in `CONFIG_SHAPES` (`'number'`, `'boolean'`, `'email'`, `'duration'`,
        `'log-level'`, `'region'`, `'domain'`, `'origin'`), or `''` otherwise.
    """
    text = value.strip().strip("'\"")
    return next((word for word, pattern in _SHAPES if pattern.fullmatch(text)), "")


def is_sops_ciphertext(value: str) -> bool:
    """Return whether `value` is a SOPS ciphertext envelope (`ENC[...]`).

    Args:
        value: Raw scalar text read from a configuration file.

    Returns:
        True when `value` matches SOPS's `ENC[cipher,...]` envelope format.
    """
    return _SOPS_CIPHERTEXT.fullmatch(value.strip()) is not None


def says_key(name: str) -> bool:
    """Whether a name says it holds a key: a word of it, or how it ends (`apiKey`, `GITHUBTOKEN`).

    Args:
        name: A variable, field or header name.

    Returns:
        True when the name says it holds a key, token, secret or password.
    """
    upper = name.upper()
    return any(word in _KEY_WORDS for word in re.split(r"[^A-Z0-9]+", upper)) or upper.endswith(
        ("TOKEN", "KEY", "SECRET", "PASSWORD")
    )


@icontract.ensure(lambda name, result: (not result) or says_key(name))
def ends_as_key(name: str) -> bool:
    """Whether a name ends by saying it holds a key (`DB_PASSWORD`, `apiKey`), not only says so on the way (`AUTH_DOMAIN`, `TOKEN_TTL`).

    Args:
        name: A variable, field or header name.

    Returns:
        True when the last word of the name is a key word, or the name ends in one.
    """
    upper = name.upper()
    words = [word for word in re.split(r"[^A-Z0-9]+", upper) if word]
    return bool(words) and (
        words[-1] in _KEY_WORDS or upper.endswith(("TOKEN", "KEY", "SECRET", "PASSWORD"))
    )


def may_embed_key(name: str) -> bool:
    """Whether a name ends as one whose value often carries a key inside it: a DSN, a webhook, a connection string, or a database/broker URL/URI.

    Args:
        name: A variable or field name.

    Returns:
        True when the name ends in `DSN`, `WEBHOOK`, `WEBHOOK_URL`, `WEBHOOK_URI`, `CONNECTION_STRING`,
        or a database/broker `URL`/`URI` (e.g. `DATABASE_URL`, `REDIS_URI`, `MONGO_URI`), however it is cased.
    """
    split = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    normalized = re.sub(r"[^A-Z0-9]+", "_", split.upper()).strip("_")
    if not normalized:
        return False
    if normalized.endswith(_EMBEDS_KEY):
        return True
    parts = normalized.split("_")
    return (
        len(parts) >= 2
        and parts[-1] in ("URL", "URI")
        and any(part in _CREDENTIAL_URL_WORDS for part in parts[:-1])
    )


@icontract.ensure(
    lambda name, result: (
        (not result) or (bool(name) and not says_key(name) and not may_embed_key(name))
    )
)
def is_non_secret_name(name: str) -> bool:
    """Whether a name is plainly non-secret identity/location metadata (never says_key, never may_embed_key).

    Args:
        name: A name, such as a GitHub Actions secret's.

    Returns:
        True when the name plainly holds identity or location metadata, not a credential.
    """
    if not name or says_key(name) or may_embed_key(name):
        return False
    parts = [part for part in re.split(r"[^A-Z0-9]+", name.upper()) if part]
    if not parts:
        return False
    return parts[-1] in _NON_SECRET_SUFFIXES or (
        len(parts) >= 2 and f"{parts[-2]}_{parts[-1]}" in _NON_SECRET_SUFFIXES
    )


def _covered(value: str) -> str:
    r"""Replace a value with `…`, keeping surrounding quotes (including `\"`)."""
    if value.startswith('\\"'):
        return '\\"…\\"'
    return f"{value[0]}…{value[0]}" if value[:1] in ("'", '"') else "…"


def _hidden(text: str, pattern: re.Pattern[str], hides: Callable[[re.Match[str]], bool]) -> str:
    """`text` with the `value` of every match of `pattern` that `hides` accepts covered."""
    spans: list[list[int]] = []
    at = 0
    while found := pattern.search(text, at):
        start, end = found.span("value")
        if hides(found):
            if spans and start < spans[-1][1]:
                spans[-1][1] = max(spans[-1][1], end)
            else:
                spans.append([start, end])
        # A quoted value read with its escapes can run into the next pair (`'C:\' token='x'`): look inside it too.
        at = start + 1 if text[start] in "\"'\\" else found.end()
    pieces: list[str] = []
    done = 0
    for start, end in spans:
        pieces += [text[done:start], _covered(text[start:end])]
        done = end
    return "".join([*pieces, text[done:]])


def _is_value(found: re.Match[str]) -> bool:
    """Whether what a pair's name is given may be a value: not a place, an environment read, or a `value` reference."""
    name = found["name"].strip("\"'")
    if _NAMES_A_PLACE.search(name):
        return False
    if _ENV_READ.fullmatch(found["value"]):
        return False
    return bool(_NAMES_A_KEY.search(name)) or not _REFERENCE.match(
        found.string, found.start("value")
    )


@icontract.ensure(
    lambda result: (
        len(result) <= MAX_TEXT
        and _NOT_SHOWN.search(result) is None
        and _SURROGATE.search(result) is None
    )
)
def scrubbed(text: str) -> str:
    """Text quoted from a file, as `bounded`, with what may be a value in it replaced by `…`.

    A URL's login, query and fragment; the value of a name that says it holds a key (`password="..."`,
    `db_password=...`, `"SecretString": "..."`); a credential after `Bearer`, `Basic` or `Digest`, or
    after `Authorization:`; a JSON field named `key` (`"key": "..."`); and a `default` given in a template or a
    placeholder. The audit of 2026-11-29, SL2.

    Args:
        text: A line or other text quoted from a file.

    Returns:
        The text, bounded, with anything that may be a value replaced by `…`.
    """
    text = _USERINFO.sub("…@", text)
    text = _FRAGMENT.sub(lambda m: f"{m[1]}#…", text)
    text = _QUERY.sub("?…", text)
    text = _hidden(text, _SECRET_PAIR, _is_value)
    text = _hidden(text, _JSON_KEY, lambda _: True)
    text = _SCHEME.sub(lambda m: f"{m[1]} …", text)
    return bounded(_hidden(text, _DEFAULT, lambda _: True))


def read_json(path: str, limit: int, what: str) -> object:
    """A JSON file read back from disk: bounded in size, and refused in one line when it nests too deeply to be parsed.

    Args:
        path: The file to read.
        limit: The most bytes to read.
        what: What the file is, for the error message, such as `probe`.

    Returns:
        The parsed JSON value.
    """
    with open_regular(path) as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"the {what} file is too large")
    try:
        return json.loads(data)
    except json.JSONDecodeError as err:
        raise ValueError(
            f"{bounded(os.path.basename(path))} is not JSON: {bounded(str(err))}"
        ) from None
    except RecursionError:
        raise ValueError(f"the {what} file nests too deeply to be one keylineage wrote") from None


def texts(item: dict[str, Any], *keys: str) -> bool:
    """Whether each key is in a record's item as text: what a join reads with `item[key]` (the second audit, contracts).

    Args:
        item: A record read from a file.
        *keys: The keys that must hold text.

    Returns:
        True when every key is present in the record and holds a string.
    """
    return all(isinstance(item.get(key), str) for key in keys)


@icontract.ensure(lambda result: all(bool(v) for _, v in result) and list(result) == sorted(result))
def attrs(**pairs: str) -> Attrs:
    """Sorted attribute pairs; empty values are left out.

    Args:
        **pairs: The attribute values; empty ones are left out.

    Returns:
        The attributes as sorted (name, value) pairs.
    """
    return tuple(sorted((k, v) for k, v in pairs.items() if v))


@dataclass(frozen=True, order=True)
class Evidence:
    """Source location and scrubbed excerpt supporting a graph edge.

    Attributes:
        file: Repository-relative POSIX path where the reference was found.
        line: 1-based line number within `file`.
        reader: Identifier of the reader that extracted this evidence.
        text: Bounded, secret-scrubbed excerpt from the source line.
    """

    file: str
    line: int
    reader: str
    text: str


@dataclass(frozen=True, order=True)
class Node:
    """Graph vertex representing a file, env variable, store entry, or sink.

    Attributes:
        id: Canonical, validated node identifier.
        kind: Node category (e.g. `env`, `vault`, `aws-secretsmanager`, `file`).
        attrs: Sorted key-value metadata pairs describing the node.
    """

    id: str
    kind: str
    attrs: Attrs = ()


@dataclass(frozen=True, order=True)
class Edge:
    """Directed relationship between two nodes in the secrets graph.

    Attributes:
        src: Source node identifier.
        dst: Destination node identifier.
        kind: Relationship type (e.g. `reads`, `bound-to`, `sent-to`, `env`).
        name: Optional binding name carried by the edge.
        attrs: Sorted key-value metadata pairs describing the edge.
    """

    src: str
    dst: str
    kind: str
    name: str = ""
    attrs: Attrs = ()


@dataclass(frozen=True, order=True)
class Unresolved:
    """Something that looks like a reference and could not be read as one written address."""

    file: str
    line: int
    reader: str
    reason: str
    text: str
    candidates: tuple[str, ...] = ()


@dataclass(frozen=True, order=True)
class Note:
    """A file that was not read, or not read fully, and why."""

    file: str
    kind: str
    detail: str = ""


@dataclass(frozen=True, order=True)
class Place:
    """Non-store location that sets an environment variable without storing its value.

    Records how the variable is set (`literal`, `empty`, `handed-in`, `build-arg`, or
    `computed`); only added to the graph where code actually reads the variable.
    """

    repository: str
    name: str
    how: str
    evidence: Evidence
    shape: str = ""  # of a literal: `literal_shape`'s word for what it is, when it is plainly configuration; never the value
    gitignored: bool = (
        False  # True when the setting file is matched by an enclosing in-repository `.gitignore`
    )


@dataclass(frozen=True, order=True)
class StoreDef:
    """An External Secrets store: the provider a remote key is looked up in."""

    repository: str
    unit: str
    namespace: str
    kind: str
    name: str
    provider: str
    params: Attrs
    evidence: Evidence


@dataclass(frozen=True, order=True)
class RemoteRef:
    """One remote key an ExternalSecret copies into a Kubernetes Secret."""

    repository: str
    unit: str
    namespace: str
    store_kind: str
    store_name: str
    target: str
    key: str
    property: str
    version: str
    evidence: Evidence
    # The ExternalSecret's own name: what `rotate plan kubernetes-sync` asks the cluster to refresh.
    external_secret: str = ""


@dataclass(frozen=True, order=True)
class WorkflowEnv:
    """One GitHub Actions `env:` entry binding `var_name` to a stored Actions secret in a workflow, job, or step."""

    repository: str
    file: str
    line: int
    var_name: str
    secret_id: str
    scope: str  # "workflow", "job:<job>", or "step:<job>:<index>"


@dataclass
class WorkflowUsage:
    """What a workflow file's expressions, scripts, and `uses:` actions read per scope."""

    env_refs: set[tuple[str, str]] = field(default_factory=set)  # (scope, var_name)
    run_words: dict[str, set[str]] = field(
        default_factory=dict
    )  # scope -> lower-cased identifier words
    unsafe_scopes: set[str] = field(
        default_factory=set
    )  # scopes with unknown/unparsed shell or dynamic env dump
    uses_steps: set[str] = field(
        default_factory=set
    )  # step scopes with `uses:` (step-level env is handed to action)
    opaque_action_scopes: set[str] = field(
        default_factory=set
    )  # job/workflow scopes containing non-trivial third-party `uses:`


@dataclass(frozen=True, order=True)
class DeadRead:
    """A secret read in code whose value is proven unused within its file or repository."""

    repository: str
    file: str
    line: int
    env_name: str  # env var name, or "" for a direct store read
    kind: str  # "local", "module-const", "settings-field", or "private-helper"
    symbol: str  # local/const/field/helper identifier
    detail: str
    owner: str = ""  # enclosing BaseSettings class name, for settings-field
    owner_used: bool = False  # True when owner is referenced in the same file


@dataclass(frozen=True, order=True)
class ClientMade:
    """A known client a file makes at its top level, under a name another file may import.

    Attributes:
        repository: The repository the file is in.
        file: The file that makes the client.
        name: The name it is exported under (`default` for a default export).
        provider: The provider the client calls.
        keys: Each key the client was given that a read was traced to: the read's node id, how the
            key is written (`through`), the reader that found it, and the read as it is written.
    """

    repository: str
    file: str
    name: str
    provider: str
    keys: tuple[tuple[str, str, str, str], ...] = ()
    host_name: str = ""


@dataclass(frozen=True, order=True)
class ClientUse:
    """A call a file makes on a name it imports: joined, once every file is read, to the client another file makes.

    Attributes:
        repository: The repository the file is in.
        file: The file that makes the call.
        line: The line of the call.
        language: `python` or `javascript`: whose rules the module is resolved by.
        module: The module as written (`..clients`, `app.clients`, `./lib/clients`, `@/lib/clients`).
        name: The name imported from it; empty when the name is the module itself (`import x as y`,
            `import * as y`, a default import), and the first name of `call` may then be the export.
        call: The names after it, up to the call (`chat`, `completions`, `create`).
        routes: Each route of ours the call is made from, and how.
        scopes: Literal Entra ID OAuth scopes extracted from token acquisition calls, when any.
    """

    repository: str
    file: str
    line: int
    language: str
    module: str
    name: str
    call: tuple[str, ...]
    routes: tuple[tuple[Node, str], ...] = ()
    scopes: tuple[str, ...] = ()


@dataclass(frozen=True, order=True)
class HeaderHelperMade:
    """A top-level header dict or zero-arg header helper a file exports, with the keys it carries."""

    repository: str
    file: str
    name: str
    keys: tuple[tuple[str, str, str], ...] = ()


@dataclass(frozen=True, order=True)
class HeaderHelperUse:
    """An HTTP call passing an imported header helper or dict: resolved across files in `crossfile.py`."""

    repository: str
    file: str
    line: int
    language: str
    module: str
    name: str
    attr: str
    how: str
    method: str
    host_name: str
    path: str
    routes: tuple[tuple[Node, str], ...] = ()


@dataclass(frozen=True)
class SessionKey:
    """One key carried by an HTTP session or call, traced to a read, literal, or unresolved."""

    label: str
    kind: str  # "read", "literal", or "unresolved"
    node: Node | None = None
    written: str = ""


@dataclass(frozen=True)
class SessionMade:
    """An HTTP session a file makes at its top level under a name another file may import."""

    repository: str
    file: str
    name: str
    maker: str
    library: str
    base: str | None = None
    keys: tuple[SessionKey, ...] = ()
    opaque_headers: bool = False
    opaque_auth: bool = False


@dataclass(frozen=True)
class SessionCallForm:
    """One library-specific interpretation of a call site on a potentially imported HTTP session."""

    library: str
    tail: str
    method: str
    url: str | None
    base_override: str | None = None
    keys: tuple[SessionKey, ...] = ()
    opaque_headers: bool = False
    opaque_auth: bool = False


@dataclass(frozen=True)
class SessionUse:
    """A candidate call on an imported HTTP session: joined across files in `crossfile.py`."""

    repository: str
    file: str
    line: int
    language: str
    module: str
    name: str
    call: tuple[str, ...]
    routes: tuple[tuple[Node, str], ...] = ()
    forms: tuple[SessionCallForm, ...] = ()
    header_helper: tuple[str, str, str] | None = None


@dataclass(frozen=True, order=True)
class IrSource:
    """One AST-free credential source (env read, store read, settings field, or literal) in the per-file IR.

    Zero-custody: `written` records only the reference form (e.g. `os.environ[MONGO_URI]`), never a
    secret value. A literal credential sets `kind="literal"` with `node_id=""` and `written=""`.
    """

    kind: str  # "read" | "literal" | "computed"
    node_id: str = ""
    written: str = ""
    reader: str = ""
    file: str = ""


@dataclass(frozen=True, order=True)
class IrBinding:
    """One language-agnostic value binding: constant, config field, dict entry, or factory return.

    `kind` is one of:
    - `"source"`: direct credential source(s) (`sources`)
    - `"alias"`: references another symbol `(target_module, target_symbol, target_attr)` (`target_module == ""` for same file)
    - `"call"`: return value of calling `(target_module, target_symbol, target_attr)`
    - `"sink"`: constructs or returns the cataloged sink identified by `sink_id`
    - `"composite"`: combines multiple symbolic `parts` and/or `sources` (e.g. connection string interpolation)
    """

    repository: str
    file: str
    language: str
    symbol: str
    kind: str
    line: int = 1
    sources: tuple[IrSource, ...] = ()
    target_module: str = ""
    target_symbol: str = ""
    target_attr: str = ""
    parts: tuple[tuple[str, str, str], ...] = ()
    sink_id: str = ""


@dataclass(frozen=True, order=True)
class SinkArg:
    """One credential-bearing argument passed to a cataloged `SinkCall`."""

    param: str
    sources: tuple[IrSource, ...] = ()
    refs: tuple[tuple[str, str, str], ...] = ()
    dynamic: bool = False


@dataclass(frozen=True, order=True)
class SinkCall:
    """One invocation of a cataloged credential sink (`sinks.toml`) in a source file."""

    repository: str
    file: str
    line: int
    language: str
    symbol: str
    sink_id: str
    args: tuple[SinkArg, ...] = ()
    enclosing_routes: tuple[tuple[Node, str], ...] = ()
    exported_as: str = ""
    has_star_args: bool = False
    stated_params: tuple[str, ...] = ()
    host_name: str = ""


@dataclass(frozen=True, order=True)
class MethodCall:
    """One method or subscript-chain call on a receiver (client, factory result, DI param, or local)."""

    repository: str
    file: str
    line: int
    language: str
    receiver_module: str
    receiver_symbol: str
    chain: tuple[str, ...] = ()
    subscripts: tuple[str, ...] = ()
    enclosing_routes: tuple[tuple[Node, str], ...] = ()
    is_dynamic: bool = False
    dynamic_text: str = ""
    receiver_is_call: bool = False


@dataclass(frozen=True, order=True)
class HttpKeyRef:
    """One HTTP call whose credential argument references a symbolic/cross-file binding."""

    repository: str
    file: str
    line: int
    language: str
    how: str
    method: str
    host_name: str
    path: str
    refs: tuple[tuple[str, str, str], ...] = ()
    routes: tuple[tuple[Node, str], ...] = ()
    op_name: str = ""


@dataclass(frozen=True, order=True)
class GenericSdkCall:
    """A call to an uncataloged imported third-party SDK passing a traced credential read."""

    repository: str
    file: str
    line: int
    language: str
    module: str
    package: str
    how: str
    key_id: str
    written: str
    host_name: str = ""
    routes: tuple[tuple[Node, str], ...] = ()


@dataclass(frozen=True)
class TerraformRun:
    """A workflow step that runs Terraform: where, and the organisation `GITHUB_OWNER` names there.

    `owner` is the organisation as written, or "" when the step is given none or one that cannot be
    told; `said` is which of those, for a person to read.
    """

    directory: str
    owner: str
    said: str
    file: str
    line: int


@dataclass(frozen=True, order=True)
class TemplateLink:
    """Cross-file `template { source = ... }` reference from Vault Agent HCL or Nomad jobspecs."""

    kind: str
    file: str
    line: int
    repository: str
    source: str
    destination: str
    server: str
    namespace: str
    policies: str
    role: str
    env_mode: str
    delimiters: tuple[str, str] = ("{{", "}}")
    nomad_node: Node | None = None


@dataclass(frozen=True, order=True)
class SummonVar:
    """Deferred Summon `!var` / `!var:file` mapping resolved once repository provider hints are merged."""

    repository: str
    file: str
    line: int
    env_name: str
    path: str
    delivery: str
    environment: str


@dataclass
class Facts:
    """What the readers found, before linking."""

    nodes: dict[str, Node] = field(default_factory=dict)
    edges: dict[Edge, set[Evidence]] = field(default_factory=dict)
    unresolved: set[Unresolved] = field(default_factory=set)
    notes: set[Note] = field(default_factory=set)
    stores: list[StoreDef] = field(default_factory=list)
    remote_refs: list[RemoteRef] = field(default_factory=list)
    # repository -> every word its Python, JavaScript, TypeScript, Rust, Go, Java, C, C++ and shell scripts hold, lower-cased: enough to say that a name
    # bound for code appears nowhere in that code. A repository with none of those read has no entry.
    words: dict[str, set[str]] = field(default_factory=dict)
    # (repository, rel) -> lower-cased words in that single code file (for cross-file dead module constant / helper checks)
    file_words: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    # repository -> all lower-cased words in config/workflow/Docker files (guards against config-referenced entrypoints)
    config_words: dict[str, set[str]] = field(default_factory=dict)
    # file -> the names it uses as `$(NAME)`: a manifest handing one variable on inside another.
    expansions: dict[str, set[str]] = field(default_factory=dict)
    # (repository, workflow file) for each reusable workflow a workflow of the same repository calls with `secrets: inherit`.
    inherits: set[tuple[str, str]] = field(default_factory=set)
    # (repository, environment, workflow file, line, received) for each workflow read that may be of any secret of its
    # repository: `toJSON(secrets)`, `secrets[...]` with a computed name, or `secrets: inherit` to a workflow of another
    # repository. The environment is the one its job names, empty where the job names none, and `*` where it may be any.
    unnamed_secret_reads: set[tuple[str, str, str, int, bool]] = field(default_factory=set)
    # Where a file sets a name and names no store: a workflow's env, a Compose file, a Dockerfile, a .env file.
    places: set[Place] = field(default_factory=set)
    # GitHub Actions workflow env: secret bindings and scope usage (for workflow-env-unused detection).
    workflow_envs: list[WorkflowEnv] = field(default_factory=list)
    workflow_usage: dict[str, WorkflowUsage] = field(default_factory=dict)
    # Candidate dead secret reads collected per file (resolved repo-wide at link time).
    dead_reads: list[DeadRead] = field(default_factory=list)
    # Python repositories where a BaseSettings class has dynamic model_dump/dict/getattr usage (fail closed on settings-field).
    dynamic_settings_repos: set[str] = field(default_factory=set)
    # Rust: each crate's name by its directory; each function of a repository that reads the environment for its
    # caller (repository, crate directory, module path, name); and each call that may be one of them.
    crates: dict[str, str] = field(default_factory=dict)
    rust_wrappers: set[tuple[str, str, str, str]] = field(default_factory=set)
    rust_calls: list[tuple[str, str, str, str | None, Evidence]] = field(default_factory=list)
    # C and C++: every value each string constant (a `#define`, a `const` string) is given in a repository's files, by
    # repository and name (None for one that is not one string); and each read whose name is a constant of no file of
    # its own: (repository, the constant, the file, the line, what was called), settled once every file is read.
    cpp_constants: dict[str, dict[str, set[str | None]]] = field(default_factory=dict)
    cpp_reads: list[tuple[str, str, str, int, str]] = field(default_factory=list)
    # Kustomize: uncertain units mapped to (kustomization relpath, sorted reasons, whether remote/patches may add store refs).
    kustomize_uncertain: dict[str, tuple[str, tuple[str, ...], bool]] = field(default_factory=dict)
    # Kustomize: the namespace a kustomization's `namespace:` gives each file's objects, by (unit, file).
    kustomize_namespaces: dict[tuple[str, str], str] = field(default_factory=dict)
    # The renames (namePrefix, nameSuffix) a top-level kustomization sets on a file's objects, unapplied.
    kustomize_renamed: dict[tuple[str, str], str] = field(default_factory=dict)
    # Kustomize: the folders of the kustomizations each one takes in by `resources` or `bases`, by its folder.
    kustomize_takes: dict[str, set[str]] = field(default_factory=dict)
    # Python, JavaScript and TypeScript: the clients each file makes for others to import, the calls each makes on a
    # name it imports, and (by file, then name) what each file hands on from another module: the module as written,
    # and the name there (`*` for all of them). Joined in `crossfile.py` once every file is read.
    clients_made: list[ClientMade] = field(default_factory=list)
    client_uses: list[ClientUse] = field(default_factory=list)
    sessions_made: list[SessionMade] = field(default_factory=list)
    session_uses: list[SessionUse] = field(default_factory=list)
    header_helpers_made: list[HeaderHelperMade] = field(default_factory=list)
    header_helper_uses: list[HeaderHelperUse] = field(default_factory=list)
    handed_on: dict[tuple[str, str], dict[str, list[tuple[str, str]]]] = field(default_factory=dict)
    # Language-agnostic per-file taint & call-graph IR, resolved to a fixpoint in `crossfile.py`.
    ir_bindings: list[IrBinding] = field(default_factory=list)
    ir_sink_calls: list[SinkCall] = field(default_factory=list)
    ir_method_calls: list[MethodCall] = field(default_factory=list)
    ir_http_refs: list[HttpKeyRef] = field(default_factory=list)
    generic_sdk_calls: list[GenericSdkCall] = field(default_factory=list)
    # TypeScript: by the directory of each tsconfig.json or jsconfig.json, the directory bare module names are
    # resolved from (`baseUrl`, None when it states none) and its `paths`, each pattern with its targets as paths
    # from the tree's top.
    module_paths: dict[str, tuple[str | None, tuple[tuple[str, tuple[str, ...]], ...]]] = field(
        default_factory=dict
    )
    # GitHub Actions steps that run Terraform: the directory each runs it in, in the tree's paths, and the
    # `GITHUB_OWNER` it is given (`readers/actions.py`), for the owner of an organisation's secret it manages.
    terraform_runs: list[TerraformRun] = field(default_factory=list)
    # Kubernetes ConfigMaps: transient (repository, how, shape, evidence) metadata by (unit, namespace, name)
    # and key (never raw values); joined with workload ConfigMap references once every manifest is read.
    k8s_configmaps: dict[tuple[str, str, str], dict[str, set[tuple[str, str, str, Evidence]]]] = (
        field(default_factory=dict)
    )
    # Kubernetes workload ConfigMap references: (repository, unit, namespace, cm_name, kind, cm_key,
    # env_or_prefix, evidence), where kind is "key" (configMapKeyRef) or "from" (envFrom.configMapRef).
    k8s_configmap_refs: list[tuple[str, str, str, str, str, str, str, Evidence]] = field(
        default_factory=list
    )
    # Workload Secret references whose name or key is templated or missing: (unit, namespace, name,
    # file), where name is "" when the Secret itself is not known (any Secret of the namespace).
    k8s_secret_uncertain: list[tuple[str, str, str, str]] = field(default_factory=list)
    # Vault Agent and Nomad cross-file `template { source = "..." }` references.
    template_links: list[TemplateLink] = field(default_factory=list)
    # Summon provider hints (`summon -p <provider>`, `SUMMON_PROVIDER=...`) per repository, and deferred `!var` items.
    summon_providers: dict[str, set[str]] = field(default_factory=dict)
    summon_vars: list[SummonVar] = field(default_factory=list)
    # Positive signals that a repository loads env vars from local `.env` files (e.g. `load_dotenv()`, `dotenv.config()`, Compose `env_file`, `source .env`).
    local_env_loaders: dict[str, set[Evidence]] = field(default_factory=dict)
    # `(repository, env_name)` pairs where a known SDK constructor explicitly suppressed a default env read via an `unless` argument.
    suppressed_defaults: set[tuple[str, str]] = field(default_factory=set)

    def node(self, node: Node) -> str:
        """Register `node` if absent and return its canonical identifier.

        Args:
            node: The node to register.

        Returns:
            The node's canonical identifier.
        """
        self.nodes.setdefault(node.id, node)
        return node.id

    def edge(self, edge: Edge, evidence: Evidence | None = None) -> None:
        """Record `edge` and optionally attach a supporting `Evidence` entry.

        Args:
            edge: The edge to record.
            evidence: Where the edge is written in the source, or None.
        """
        found = self.edges.setdefault(edge, set())
        if evidence is not None:
            found.add(evidence)


# Node constructors. An id is built only from text that a reader has checked is plain.


def file_node(rel: str) -> Node:
    """Create a `file` node for repository-relative POSIX path `rel`.

    Args:
        rel: The file's repository-relative POSIX path.

    Returns:
        The `file` node for it.
    """
    return Node(f"file:{rel}", "file", attrs(path=rel))


def vault_path(path: str, field_name: str = "") -> Node:
    """A Vault path exactly as written (an API path such as secret/data/app).

    Args:
        path: The path as written, such as `secret/data/app`.
        field_name: The field of the secret, when the text names one.

    Returns:
        The `vault` node for the path.
    """
    suffix = f"#{field_name}" if field_name else ""
    return Node(f"vault:{path}{suffix}", "vault", attrs(form="path", path=path, field=field_name))


def vault_mount(mount: str, key: str, field_name: str = "") -> Node:
    """A Vault secret written as a mount and a key under it. Not joined to the path form.

    Args:
        mount: The KV mount, such as `secret`.
        key: The secret's key under the mount.
        field_name: The field of the secret, when the text names one.

    Returns:
        The `vault` node for the secret under the mount.
    """
    suffix = f"#{field_name}" if field_name else ""
    return Node(
        f"vault:[{mount}]{key}{suffix}",
        "vault",
        attrs(form="mount-key", mount=mount, key=key, field=field_name),
    )


def aws_secret(secret_id: str, json_key: str = "") -> Node:
    """Create an AWS Secrets Manager node for `secret_id` and optional `json_key`.

    Args:
        secret_id: The secret's name or ARN.
        json_key: The key in the secret's JSON value, when the text names one.

    Returns:
        The Secrets Manager node.
    """
    suffix = f"#{json_key}" if json_key else ""
    return Node(
        f"aws-sm:{secret_id}{suffix}",
        "aws-secretsmanager",
        attrs(secret_id=secret_id, json_key=json_key),
    )


def in_scope(node: Node, scope: str) -> Node:
    """A store entry one of several probes of its kind listed, named by where: `aws-sm:[ACCOUNT/REGION]NAME`.

    With two probes of a kind, the same name in each is two entries, as with Databricks; the
    scope is the store's own identifier (an account and region, a Vault server's address and
    namespace), never a file's name. With one probe of a kind, ids are left as they are.

    Args:
        node: The store node to name by its scope.
        scope: The store's own identifier: an account and region, or a Vault server's address and namespace.

    Returns:
        The node, named with its scope.
    """
    head, _, rest = node.id.partition(":")
    return Node(
        f"{head}:[{scope}]{rest}", node.kind, tuple(sorted((*node.attrs, ("scope", scope))))
    )


def aws_parameter(name: str) -> Node:
    """Create an AWS SSM Parameter Store node for parameter `name`.

    Args:
        name: The parameter's name or path.

    Returns:
        The Parameter Store node.
    """
    return Node(f"aws-ssm:{name}", "aws-ssm", attrs(name=name))


def azure_secret(vault: str, name: str, object_type: str = "secret") -> Node:
    """An Azure Key Vault object `name` in `vault` (lowercase); its vault is empty where the text computes it.

    Args:
        vault: The Key Vault's name, in lowercase; empty where the text computes it.
        name: The object's name.
        object_type: What the object is: `secret`, `key` or `certificate`.

    Returns:
        The Key Vault node.
    """
    vault = vault.lower()  # a vault name is a DNS label
    shown = name if object_type == "secret" else f"{object_type}:{name}"
    return Node(
        f"azure-kv:{vault}/{shown}" if vault else f"azure-kv:{shown}",
        "azure-keyvault",
        attrs(vault=vault, name=name, object_type=object_type),
    )


def gcp_secret(project: str, name: str, location: str = "") -> Node:
    """A Google Secret Manager secret. Its project is an id or a number, or empty where the text does not say it.

    A regional secret (`projects/P/locations/L/secrets/S`) is another secret than a global one of its name.

    Args:
        project: The project's id or number; empty where the text does not say it.
        name: The secret's name.
        location: The region of a regional secret; empty for a global one.

    Returns:
        The Google Secret Manager node.
    """
    where = f"{project}@{location}" if location else project
    return Node(
        f"gcp-sm:{where}/{name}" if where else f"gcp-sm:{name}",
        "gcp-secretmanager",
        attrs(project=project, location=location, name=name),
    )


def databricks_secret(scope: str, key: str) -> Node:
    """Create a Databricks secret node for `(scope, key)`.

    Args:
        scope: The secret scope's name.
        key: The key within the scope.

    Returns:
        The Databricks secret node.
    """
    return Node(f"databricks:{scope}/{key}", "databricks", attrs(scope=scope, key=key))


def vault_kv_mount(mount: str, **found: str) -> Node:
    """A Vault KV mount as a probe found it: its version, and whether its top folder could be listed.

    Args:
        mount: The mount's path.
        **found: What the probe found about the mount, such as its KV version and whether it could be listed.

    Returns:
        The mount's node.
    """
    return Node(f"vault-mount:{mount}", "vault-mount", attrs(mount=mount, **found))


def pinecone_index(host: str = "", name: str = "") -> Node:
    """A Pinecone index a client opens: by its host, or by its name where only a name is written.

    Args:
        host: The index's host, in Pinecone's shape, without a scheme.
        name: The index's name, when no host is written.

    Returns:
        The index's node: `pinecone-index:HOST`, or `pinecone-index:name:NAME`.
    """
    return Node(
        f"pinecone-index:{host}" if host else f"pinecone-index:name:{name}",
        "pinecone-index",
        attrs(host=host, name=name),
    )


def entra_app(app_id: str, display_name: str = "", object_id: str = "") -> Node:
    """An Entra ID application (client) identity that credentials and permissions belong to.

    Args:
        app_id: Application (client) GUID or Terraform identifier.
        display_name: Human-readable application display name, when known.
        object_id: Directory object GUID of the application or service principal, when known.

    Returns:
        The Entra application node (`entra-app:APP_ID`).
    """
    clean = app_id.strip().lower()
    return Node(
        f"entra-app:{clean}",
        "entra-app",
        attrs(app_id=clean, display_name=display_name.strip(), object_id=object_id.strip().lower()),
    )


def azure_scope(scope: str, resource: str = "", host: str = "") -> Node:
    """An Entra ID OAuth scope or target resource URI requested or permitted for a token.

    Args:
        scope: The requested or permitted OAuth scope string (for example `https://graph.microsoft.com/.default`).
        resource: Human-readable resource or API name.
        host: Target endpoint hostname, when URL- or resource-backed.

    Returns:
        The Azure scope node (`azure-scope:SCOPE`).
    """
    clean = scope.strip()
    return Node(
        f"azure-scope:{clean}",
        "azure-scope",
        attrs(scope=clean, resource=resource.strip(), host=host.strip().lower()),
    )


def azure_permission(
    auth_kind: str, resource: str, permission: str, scope: str = "", host: str = ""
) -> Node:
    """An Entra ID API permission, app role, RBAC role assignment, or Key Vault access policy.

    Args:
        auth_kind: Permission category (`rbac`, `app-role`, `api-access`, or `keyvault-policy`).
        resource: Target resource name, app name, or ARM resource scope.
        permission: Granted role name, Graph permission value, or Key Vault permission list.
        scope: Canonical ARM scope or OAuth scope URI, when known.
        host: Target Azure endpoint hostname, when known.

    Returns:
        The Azure permission node (`azure-permission:KIND:RESOURCE:PERMISSION`).
    """
    clean_kind = auth_kind.strip().lower()
    clean_res = resource.strip()
    clean_perm = permission.strip()
    return Node(
        f"azure-permission:{clean_kind}:{clean_res}:{clean_perm}",
        "azure-permission",
        attrs(
            auth_kind=clean_kind,
            resource=clean_res,
            permission=clean_perm,
            scope=scope.strip(),
            host=host.strip().lower(),
        ),
    )


def credential(label: str) -> Node:
    """One credential, of which store entries hold copies under names of their own (`copies.py`).

    Args:
        label: The credential's label, from a statement of copies.

    Returns:
        The credential's node.
    """
    return Node(f"credential:{label}", "credential", attrs(label=label))


def databricks_stored(workspace: str, scope: str, key: str) -> Node:
    """A key a probe listed in a scope of one workspace, named by the workspace's host: the same name in two workspaces is two secrets.

    Args:
        workspace: The workspace's host.
        scope: The secret scope's name.
        key: The key within the scope.

    Returns:
        The node for the key in that workspace.
    """
    return Node(
        f"databricks:[{workspace}]{scope}/{key}",
        "databricks",
        attrs(scope=scope, key=key, workspace=workspace),
    )


def databricks_scope(host: str, scope: str, **found: str) -> Node:
    """A Databricks secret scope of one workspace as a probe found it: readable or not, and when it was asked.

    Args:
        host: The workspace's host.
        scope: The secret scope's name.
        **found: What the probe found about the scope: whether it could be read, and when it was asked.

    Returns:
        The scope's node.
    """
    return Node(
        f"databricks-scope:[{host}]{scope}",
        "databricks-scope",
        attrs(scope=scope, host=host, **found),
    )


def avp(path: str, key: str) -> Node:
    """An argocd-vault-plugin placeholder. The backend is configured elsewhere, so it is not named.

    Args:
        path: The path in the placeholder.
        key: The field of the secret that the placeholder names.

    Returns:
        The placeholder's node.
    """
    return Node(f"avp:{path}#{key}", "avp", attrs(path=path, key=key))


def k8s_secret(unit: str, namespace: str, name: str, key: str = "") -> Node:
    """Create a Kubernetes `Secret` node scoped by deployment `unit`, `namespace`, and `name`.

    Args:
        unit: The deployment unit the Secret belongs to.
        namespace: The Secret's namespace.
        name: The Secret's name.
        key: The key within the Secret, when the text names one.

    Returns:
        The Kubernetes Secret node.
    """
    suffix = f"#{key}" if key else ""
    return Node(
        f"k8s-secret:{unit}:{namespace}/{name}{suffix}",
        "k8s-secret",
        attrs(unit=unit, namespace=namespace, name=name, key=key),
    )


def external(unit: str, store_kind: str, store_name: str, key: str, prop: str = "") -> Node:
    """A remote key whose store was not read, so its provider is not known.

    Args:
        unit: The deployment unit the reference belongs to.
        store_kind: The kind of store resource: `SecretStore` or `ClusterSecretStore`.
        store_name: The store resource's name.
        key: The remote key.
        prop: The property of the remote secret, when named.

    Returns:
        The node for the remote key.
    """
    suffix = f"#{prop}" if prop else ""
    return Node(
        f"external:{unit}:{store_kind}/{store_name}:{key}{suffix}",
        "external",
        attrs(unit=unit, store_kind=store_kind, store_name=store_name, key=key, property=prop),
    )


def workload(unit: str, kind: str, namespace: str, name: str) -> Node:
    """Create a Kubernetes workload node for `(unit, kind, namespace, name)`.

    Args:
        unit: The deployment unit the workload belongs to.
        kind: The workload's kind, such as `Deployment`.
        namespace: The workload's namespace.
        name: The workload's name.

    Returns:
        The Kubernetes workload node.
    """
    return Node(
        f"workload:{unit}:{kind}/{namespace}/{name}",
        "workload",
        attrs(unit=unit, workload_kind=kind, namespace=namespace, name=name),
    )


def nomad_task(
    repository: str, job: str, group: str, task: str, namespace: str = "", **extra: str
) -> Node:
    """Create a HashiCorp Nomad task workload node scoped by `repository`, optional `namespace`, `job`, `group`, and `task`.

    Args:
        repository: The repository the jobspec belongs to.
        job: The Nomad job name.
        group: The Nomad task group name (`_` when a task sits directly under `job`).
        task: The Nomad task name.
        namespace: The Nomad job namespace when written; empty otherwise.
        **extra: Optional Vault policy/namespace/role metadata attributes.

    Returns:
        The Nomad task workload node.
    """
    prefix = f"[{namespace}]" if namespace else ""
    return Node(
        f"nomad-task:{repository}:{prefix}{job}/{group}/{task}",
        "nomad-task",
        attrs(repository=repository, namespace=namespace, job=job, group=group, task=task, **extra),
    )


def sops_entry(repository: str, file: str, key: str) -> Node:
    """Create a SOPS-encrypted config key entry node scoped by `repository`, `file`, and `key`.

    Args:
        repository: The repository the SOPS file belongs to.
        file: Repository-relative POSIX path of the SOPS-encrypted file.
        key: Plaintext key name or dotted key path holding an `ENC[...]` value.

    Returns:
        The SOPS secret entry node.
    """
    return Node(
        f"sops:{repository}:{file}#{key}",
        "sops",
        attrs(repository=repository, file=file, key=key),
    )


def kms_key(provider: str, key_id: str, **extra: str) -> Node:
    """Create an encryption master-key node (`aws`, `gcp`, `age`, or `pgp`) referenced by SOPS.

    Args:
        provider: Key provider identifier (`aws`, `gcp`, `age`, or `pgp`).
        key_id: Canonical ARN, Cloud KMS resource path, age public recipient, or PGP fingerprint.
        **extra: Optional metadata attributes (such as `role` or `profile`).

    Returns:
        The `kms-key` node.
    """
    return Node(
        f"kms:{provider}:{key_id}",
        "kms-key",
        attrs(provider=provider, key_id=key_id, **extra),
    )
