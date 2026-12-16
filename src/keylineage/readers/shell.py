"""Shell script reader powered by tree-sitter without executing anything.

A script is a file named `.sh` or `.bash`, or the text of a workflow step's `run:` that Bash or `sh` runs
(`readers/actions.py` hands it here, with each `${{ ... }}` blanked).

- **Reads.** `$NAME` and `${NAME...}` in any of their forms (`${NAME:-default}`, `${NAME:?message}`,
  `${#NAME}`), in a word, a double-quoted string, a here-document with an unquoted delimiter, and a
  command substitution. Nothing in single quotes, nor in a here-document whose delimiter is quoted: the
  shell expands neither. A name every read of which in the script has a fallback (`${NAME:-x}`, `${NAME-x}`, `${NAME:=x}`) says so.
- **Not a read: a name the script makes.** An assignment (`NAME=...`, `export NAME=...`, `local NAME`,
  `declare NAME`, a prefix to a command), `read`, `mapfile`, `readarray`, `getopts`, `printf -v`, and the
  variable of `for` and `select` each make a name, anywhere in the script, and none of its reads is then
  one of the environment. `NAME=${NAME:-default}` makes nothing new: it reads NAME with a default. An
  array, a positional parameter, and a special parameter (`$1`, `$@`, `$?`) are never the environment's.
- **Not a read: the shell's own variables.** Those the Bash manual lists under "Shell Variables" (Bash
  5.3, `bash(1)`, read 2026-11-28) and those POSIX names in "Environment Variables", sections 8.2 and
  8.3 (POSIX.1-2024). Nor the variables GitHub sets on every runner ("Default environment variables",
  read 2026-11-28), which GitHub says cannot be overwritten, so nothing in a file can bind them; `GITHUB_TOKEN`
  is not one of them.
- **Keys sent.** `curl`, `wget`, and `http`/`https` (HTTPie) given a key header (`Authorization`,
  `X-Api-Key` and the other names the Python reader knows) or login credentials (`-u`/`--user`,
  `--http-password`, `-a`/`--auth`): each environment variable or store read sent in it is linked to
  the URL (`https://HOST/PATH`, the query left out). Container/artifact registry logins (`docker`,
  `podman`, `helm registry`, `skopeo`, `oras`, `nerdctl`, `buildah`, `crane auth`) and CLI auth
  commands (`gh auth login`, `glab auth login`, `vault login`, `cargo login`, `twine upload`,
  `npm config set`, `az login`, `az acr login`, `kubectl --token`, `redis-cli -a`, `mysql -p`) link
  credentials passed via flags or piped/redirected to stdin (`echo "$TOKEN" | docker login ... --password-stdin`,
  `<<< "$TOKEN"`, `<<EOF`) to the target host or provider. Credentials embedded in URL userinfo
  (`https://user:$TOKEN@host/...`, `postgres://user:$PASS@host/...`) link to the target host.
  Simple local variable aliases (`TOKEN="$SECRET"`, `TOKEN=$(aws secretsmanager ...)`) and constant
  host/URL variables (`REGISTRY="ghcr.io"`) are traced within the script. A header or password
  written out as a literal with no variable in it is recorded as `value-in-code`, never its value.

A step's script that writes `NAME=...` (or `NAME<<DELIMITER`) to `$GITHUB_ENV` with `echo` or
`printf` sets NAME for the job's later steps, as GitHub documents ("Workflow commands", "Setting an
environment variable"): that is a place (`for-later-steps`), as a Compose file's is. So is
`export NAME=value` (or `declare -x NAME=value`), which sets NAME for the programs the script runs,
and `NAME=value command`, which sets it for that one command: `literal`, `empty`, `handed-in` when
the value expands a variable, `computed` when it runs a command. Any other assignment reaches no
other program, and is no place.

**A store's own tool**, reading an entry, references it (`reads`), as a file's written reference does:
`aws secretsmanager get-secret-value` and `describe-secret` (`--secret-id`), `aws ssm get-parameter`
and `get-parameters` (`--name`, `--names`), `vault kv get` (`-mount`, or the mount at the path's
start, which the server says: a mount not written), `vault read` (an API path), `gcloud secrets
versions access` (`--secret` and `--project`, or a whole resource name) and `gcloud secrets
describe`, `az keyvault secret show` and `download` (`--vault-name` and `--name`, or `--id`), and
`databricks secrets get-secret SCOPE KEY`. Options are read as `--opt value` and `--opt=value`. An
entry the script computes (`--secret-id "$ID"`) is listed as unresolved, with why. A command of
these tools that reads no value (`list-secrets`, `kv put`) is no reference. A Cloud Run deploy's
`--set-secrets` and `--update-secrets` bind each `NAME=SECRET:VERSION` to the service's code
(`mentions`, with the name), and a mounted `/PATH=SECRET:VERSION` is a reference.

Not read: a file a script `source`s, a function that reads for its caller, a name only used in
arithmetic (`$((N + 1))`), and `${!NAME}` (the name is computed, and listed so).

The parser recurses on some inputs, so each script is parsed on a thread with a stack sized from the
text, as the JavaScript reader does.
"""

from __future__ import annotations

import re

import tree_sitter_bash
from tree_sitter import Language, Parser
from tree_sitter import Node as Syntax

from ..model import (
    Edge,
    Evidence,
    Facts,
    Node,
    Note,
    Place,
    Unresolved,
    attrs,
    aws_parameter,
    aws_secret,
    azure_secret,
    bounded,
    databricks_secret,
    file_node,
    gcp_secret,
    scrubbed,
    vault_mount,
    vault_path,
)
from ..walk import is_dotenv
from .javascript import MIN_STACK_BYTES, STACK_BYTES_PER_INPUT_BYTE, _on_own_stack
from .python import _ENV_NAME, _is_safe_host, _place, endpoint, env, host, is_key_header, provider
from .written import (
    _AWS_ID,
    _SM_ARN_WHOLE,
    _SSM_NAME,
    GCP_NAME,
    GCP_PROJECT,
    GCP_SECRET,
    KV_NAME,
    KV_URI,
)

READER = "shell.env-read"
READER_KEY = "shell.key-sent"
READER_PLACE = "shell.github-env"
READER_EXPORT = "shell.export"
READER_STORE = "shell.store-read"
_GITHUB_ENV = re.compile(r"[\"']?\$\{?GITHUB_ENV\}?[\"']?")
_SETS_FOR_LATER = re.compile(r"[\"']?([A-Za-z_][A-Za-z0-9_]*)(?:=|<<)")
_BASH = Language(tree_sitter_bash.language())
MAX_DEPTH = 256

# bash(1), Bash 5.3, "Shell Variables": every variable it lists, set or used by the shell.
BASH_VARIABLES = frozenset(
    [
        "BASH",
        "BASHOPTS",
        "BASHPID",
        "BASH_ALIASES",
        "BASH_ARGC",
        "BASH_ARGV",
        "BASH_ARGV0",
        "BASH_CMDS",
        "BASH_COMMAND",
        "BASH_COMPAT",
        "BASH_ENV",
        "BASH_EXECUTION_STRING",
        "BASH_LINENO",
        "BASH_LOADABLES_PATH",
        "BASH_MONOSECONDS",
        "BASH_REMATCH",
        "BASH_SOURCE",
        "BASH_SUBSHELL",
        "BASH_TRAPSIG",
        "BASH_VERSINFO",
        "BASH_VERSION",
        "BASH_XTRACEFD",
        "CDPATH",
        "CHILD_MAX",
        "COLUMNS",
        "COMPREPLY",
        "COMP_CWORD",
        "COMP_KEY",
        "COMP_LINE",
        "COMP_POINT",
        "COMP_TYPE",
        "COMP_WORDBREAKS",
        "COMP_WORDS",
        "COPROC",
        "DIRSTACK",
        "EMACS",
        "ENV",
        "EPOCHREALTIME",
        "EPOCHSECONDS",
        "EUID",
        "EXECIGNORE",
        "FCEDIT",
        "FIGNORE",
        "FUNCNAME",
        "FUNCNEST",
        "GLOBIGNORE",
        "GLOBSORT",
        "GROUPS",
        "HISTCMD",
        "HISTCONTROL",
        "HISTFILE",
        "HISTFILESIZE",
        "HISTIGNORE",
        "HISTSIZE",
        "HISTTIMEFORMAT",
        "HOME",
        "HOSTFILE",
        "HOSTNAME",
        "HOSTTYPE",
        "IFS",
        "IGNOREEOF",
        "INPUTRC",
        "INSIDE_EMACS",
        "LANG",
        "LC_ALL",
        "LC_COLLATE",
        "LC_CTYPE",
        "LC_MESSAGES",
        "LC_NUMERIC",
        "LC_TIME",
        "LINENO",
        "LINES",
        "MACHTYPE",
        "MAIL",
        "MAILCHECK",
        "MAILPATH",
        "MAPFILE",
        "OLDPWD",
        "OPTARG",
        "OPTERR",
        "OPTIND",
        "OSTYPE",
        "PATH",
        "PIPESTATUS",
        "POSIXLY_CORRECT",
        "PPID",
        "PROMPT_COMMAND",
        "PROMPT_DIRTRIM",
        "PS0",
        "PS1",
        "PS2",
        "PS3",
        "PS4",
        "PWD",
        "RANDOM",
        "READLINE_ARGUMENT",
        "READLINE_LINE",
        "READLINE_MARK",
        "READLINE_POINT",
        "REPLY",
        "SECONDS",
        "SHELL",
        "SHELLOPTS",
        "SHLVL",
        "SRANDOM",
        "TIMEFORMAT",
        "TMOUT",
        "TMPDIR",
        "UID",
        "_",
        "auto_resume",
        "histchars",
    ]
)
# POSIX.1-2024, Base Definitions, chapter 8: 8.2 "Internationalization Variables" and 8.3 "Other Environment Variables".
POSIX_VARIABLES = frozenset(
    [
        "LANG",
        "LANGUAGE",
        "LC_ALL",
        "LC_COLLATE",
        "LC_CTYPE",
        "LC_MESSAGES",
        "LC_MONETARY",
        "LC_NUMERIC",
        "LC_TIME",
        "NLSPATH",
        "TEXTDOMAIN",
        "TEXTDOMAINDIR",
        "COLUMNS",
        "DATEMSK",
        "HOME",
        "LINES",
        "LOGNAME",
        "MSGVERB",
        "PATH",
        "PWD",
        "SHELL",
        "TMPDIR",
        "TERM",
        "TZ",
    ]
)
# docs.github.com, "Variables" reference, "Default environment variables": what GitHub sets on every runner.
RUNNER_VARIABLES = frozenset(
    [
        "CI",
        "GITHUB_ACTION",
        "GITHUB_ACTION_PATH",
        "GITHUB_ACTION_REPOSITORY",
        "GITHUB_ACTIONS",
        "GITHUB_ACTOR",
        "GITHUB_ACTOR_ID",
        "GITHUB_API_URL",
        "GITHUB_ARTIFACTS",
        "GITHUB_ARTIFACTS_LIST",
        "GITHUB_BASE_REF",
        "GITHUB_ENV",
        "GITHUB_EVENT_NAME",
        "GITHUB_EVENT_PATH",
        "GITHUB_GRAPHQL_URL",
        "GITHUB_HEAD_REF",
        "GITHUB_JOB",
        "GITHUB_OUTPUT",
        "GITHUB_PATH",
        "GITHUB_REF",
        "GITHUB_REF_NAME",
        "GITHUB_REF_PROTECTED",
        "GITHUB_REF_TYPE",
        "GITHUB_REPOSITORY",
        "GITHUB_REPOSITORY_ID",
        "GITHUB_REPOSITORY_OWNER",
        "GITHUB_REPOSITORY_OWNER_ID",
        "GITHUB_RETENTION_DAYS",
        "GITHUB_RUN_ATTEMPT",
        "GITHUB_RUN_ID",
        "GITHUB_RUN_NUMBER",
        "GITHUB_SERVER_URL",
        "GITHUB_SHA",
        "GITHUB_STEP_SUMMARY",
        "GITHUB_TRIGGERING_ACTOR",
        "GITHUB_WORKFLOW",
        "GITHUB_WORKFLOW_REF",
        "GITHUB_WORKFLOW_SHA",
        "GITHUB_WORKSPACE",
        "RUNNER_ARCH",
        "RUNNER_DEBUG",
        "RUNNER_ENVIRONMENT",
        "RUNNER_NAME",
        "RUNNER_OS",
        "RUNNER_TEMP",
        "RUNNER_TOOL_CACHE",
    ]
)
SHELL_OWN = BASH_VARIABLES | POSIX_VARIABLES | RUNNER_VARIABLES

# Commands whose plain words name variables they set: after which option, if any, and which options take a value of their own.
_MAKERS = {
    "read": (
        "",
        frozenset("dinNptu"),
        True,
    ),  # `-a NAME` is a plain word after an option of no value: made
    "mapfile": ("", frozenset("dnOsuCc"), True),
    "readarray": ("", frozenset("dnOsuCc"), True),
    "printf": ("v", frozenset(), False),
}
_FALLBACKS = (":-", "-", ":=", "=")
_HEADER_FLAGS = ("-H", "--header")
_USER_FLAGS = ("-u", "--user", "--oauth2-bearer")  # a bearer token, sent as one
_METHOD_FLAGS = ("-X", "--request")
_DATA_FLAGS = frozenset(
    {
        "-d",
        "--data",
        "--data-raw",
        "--data-binary",
        "--data-urlencode",
        "--data-ascii",
        "-F",
        "--form",
        "--form-string",
        "--json",
        "-T",
        "--upload-file",
    }
)
# Every option of curl's that takes a value (curl(1)): its value is never the URL, even one that is written as a URL.
_VALUE_FLAGS = frozenset(_HEADER_FLAGS + _USER_FLAGS + _METHOD_FLAGS + ("--url",)) | _DATA_FLAGS | frozenset({
    "-o", "--output", "-A", "--user-agent", "-e", "--referer", "-x", "--proxy", "-U", "--proxy-user", "--proxy-header",
    "--cacert", "--capath", "-E", "--cert", "--key", "-b", "--cookie", "-c", "--cookie-jar", "-w", "--write-out",
    "-m", "--max-time", "--connect-timeout", "--retry", "--resolve", "--connect-to", "-K", "--config", "-r", "--range",
    "--limit-rate", "--interface", "--dns-servers", "-Y", "--speed-limit", "-y", "--speed-time", "-C", "--continue-at",
})  # fmt: skip
_SHORT_VALUE_FLAGS = frozenset(flag for flag in _VALUE_FLAGS if len(flag) == 2)


# A store's own tool, reading an entry: the subcommand's words, and the options that take a value.
STORE_TOOLS = frozenset({"aws", "vault", "gcloud", "az", "databricks"})
_TOOL_OPTIONS = {
    "aws": frozenset(
        {
            "--secret-id",
            "--version-id",
            "--version-stage",
            "--name",
            "--names",
            "--region",
            "--profile",
            "--query",
            "--output",
            "--endpoint-url",
        }
    ),
    "vault": frozenset(
        {
            "-mount",
            "-field",
            "-format",
            "-version",
            "-address",
            "-namespace",
            "--mount",
            "--field",
            "--format",
            "--version",
        }
    ),
    "gcloud": frozenset(
        {
            "--secret",
            "--project",
            "--location",
            "--format",
            "--out-file",
            "--set-secrets",
            "--update-secrets",
            "--region",
            "--image",
            "--source",
        }
    ),
    "az": frozenset(
        {
            "--vault-name",
            "--name",
            "--id",
            "--query",
            "--output",
            "-o",
            "--version",
            "--subscription",
            "--file",
            "--encoding",
            "-f",
            "-n",
        }
    ),
    "databricks": frozenset({"--profile", "-p", "--output", "-o"}),
}
_READS = {
    ("aws", "secretsmanager", "get-secret-value"), ("aws", "secretsmanager", "describe-secret"), ("aws", "ssm", "get-parameter"), ("aws", "ssm", "get-parameters"),
    ("vault", "kv", "get"), ("vault", "read"), ("gcloud", "secrets", "versions", "access"), ("gcloud", "secrets", "describe"),
    ("az", "keyvault", "secret", "show"), ("az", "keyvault", "secret", "download"), ("databricks", "secrets", "get-secret"),
}  # fmt: skip
# The words of a store command after its operation that name the entry it reads (`vault kv get PATH`): a word
# past them is another argument the reader never read, and is not quoted into an evidence or an unresolved entry.
_ENTRY_WORDS = {"aws": 0, "vault": 1, "gcloud": 1, "az": 0, "databricks": 2}
# The options of each store tool whose value names the entry a command reads (`--secret-id`): a value the command
# reads, where the options of its own (`--endpoint-url`, `--profile`, `-version`) may hold a literal of the file's.
_NAMING_OPTIONS = {
    "aws": frozenset({"--secret-id", "--name", "--names"}),
    "vault": frozenset({"-mount", "--mount", "-field", "--field"}),
    "gcloud": frozenset({"--secret", "--project"}),
    "az": frozenset({"--id", "--vault-name", "--name", "-n"}),
    "databricks": frozenset(),
}
_COMPUTED = object()  # an argument with a part the script computes
_VAULT_WORDS = re.compile(r"(?!.*(?:^|/)\.\.?(?:/|$))/?[A-Za-z0-9_.@-]+(?:/[A-Za-z0-9_.@-]+)*/?")
_DATABRICKS_WORD = re.compile(r"[A-Za-z0-9_.@][A-Za-z0-9_.@-]{0,127}")
# Cloud Run's deploys, which bind a secret to a variable or a mounted file (`gcloud run deploy --help`, the
# documentation's "Configure secrets", read 2026-11-29): `--set-secrets` and `--update-secrets` take
# `NAME=SECRET:VERSION` or `/PATH=SECRET:VERSION`, comma-separated, SECRET a name or a whole resource name.
_CLOUD_RUN = {
    ("run", "deploy"),
    ("run", "services", "update"),
    ("run", "jobs", "deploy"),
    ("run", "jobs", "update"),
    ("run", "jobs", "create"),
}
_SECRET_PAIR = re.compile(
    r"(?P<target>[A-Za-z_][A-Za-z0-9_]*|/[A-Za-z0-9_./@-]+)=(?P<secret>[^:,]+|projects/[^,]+?)(?::(?P<version>[A-Za-z0-9_-]+))?"
)
_SCHEMES = frozenset({"bearer", "basic", "token", "bot", "digest", "apikey"})
_PIPE_FILTERS = frozenset(
    {"tr", "sed", "awk", "cut", "head", "tail", "base64", "jq", "xargs", "rev", "fold", "tee"}
)
_REGISTRY_LOGINS: dict[str, tuple[tuple[str, ...], str]] = {
    "docker": (("login",), "docker"),
    "podman": (("login",), "podman"),
    "nerdctl": (("login",), "nerdctl"),
    "buildah": (("login",), "buildah"),
    "skopeo": (("login",), "skopeo"),
    "oras": (("login",), "oras"),
    "helm": (("registry", "login"), "helm"),
    "crane": (("auth", "login"), "crane"),
}
_REGISTRY_VALUE_FLAGS = frozenset(
    {
        "-u",
        "--username",
        "-p",
        "--password",
        "--config",
        "-H",
        "--host",
        "--context",
        "--authfile",
        "--cert-dir",
        "--registry-config",
        "--ca-file",
        "--cert-file",
        "--key-file",
        "--platform",
    }
)
_CLI_SINKS = frozenset(_REGISTRY_LOGINS) | frozenset(
    {"gh", "glab", "vault", "cargo", "twine", "npm", "az", "kubectl", "redis-cli", "mysql"}
)
_WGET_VALUE_FLAGS = frozenset(
    {
        "--header",
        "--http-user",
        "--http-password",
        "--user",
        "--password",
        "--method",
        "--post-data",
        "--post-file",
        "--body-data",
        "--body-file",
        "-O",
        "--output-document",
        "-P",
        "--directory-prefix",
        "-U",
        "--user-agent",
        "-T",
        "--timeout",
        "-t",
        "--tries",
        "-o",
        "--output-file",
        "-a",
        "--append-output",
        "-i",
        "--input-file",
        "--ca-certificate",
        "--certificate",
        "--private-key",
        "--load-cookies",
        "--save-cookies",
    }
)
_WGET_DATA_FLAGS = frozenset({"--post-data", "--post-file", "--body-data", "--body-file"})
_HTTPIE_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_HTTPIE_VALUE_FLAGS = frozenset(
    {
        "-a",
        "--auth",
        "-A",
        "--auth-type",
        "-o",
        "--output",
        "-p",
        "--print",
        "--proxy",
        "--verify",
        "--cert",
        "--cert-key",
        "--timeout",
        "--session",
        "--session-read-only",
        "--style",
        "--format-options",
    }
)
_URL_CREDS_SCHEMES = frozenset(
    {
        "http",
        "https",
        "git",
        "ssh",
        "ftp",
        "ftps",
        "sftp",
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "redis",
        "rediss",
        "mongodb",
        "mongodb+srv",
        "amqp",
        "amqps",
        "nats",
        "clickhouse",
        "neo4j",
        "bolt",
    }
)
_NPM_AUTH_KEY = re.compile(r"^(?://(?P<host>[^/:]+(?::\d+)?)(?:/[^:]*)?:)?_authToken$")
_ACR_NAME = re.compile(r"[A-Za-z0-9]{5,50}")
_CMD_CRED_ENVS: dict[str, tuple[frozenset[str], str, frozenset[str]]] = {
    "psql": (frozenset({"PGPASSWORD"}), "postgres", frozenset({"-h", "--host"})),
    "pg_dump": (frozenset({"PGPASSWORD"}), "postgres", frozenset({"-h", "--host"})),
    "pg_restore": (frozenset({"PGPASSWORD"}), "postgres", frozenset({"-h", "--host"})),
    "mysql": (frozenset({"MYSQL_PWD"}), "mysql", frozenset({"-h", "--host"})),
    "mysqldump": (frozenset({"MYSQL_PWD"}), "mysql", frozenset({"-h", "--host"})),
    "redis-cli": (frozenset({"REDISCLI_AUTH"}), "redis", frozenset({"-h"})),
    "gh": (frozenset({"GH_TOKEN", "GITHUB_TOKEN"}), "github", frozenset({"-h", "--hostname"})),
    "glab": (frozenset({"GITLAB_TOKEN", "GLAB_TOKEN"}), "gitlab", frozenset({"-h", "--hostname"})),
    "vault": (frozenset({"VAULT_TOKEN"}), "hashicorp-vault", frozenset({"-address", "--address"})),
    "twine": (frozenset({"TWINE_PASSWORD"}), "pypi", frozenset({"--repository-url"})),
    "cargo": (frozenset({"CARGO_REGISTRY_TOKEN"}), "crates-io", frozenset()),
    "npm": (frozenset({"NPM_TOKEN", "NODE_AUTH_TOKEN"}), "npm", frozenset()),
    "databricks": (frozenset({"DATABRICKS_TOKEN"}), "databricks", frozenset({"--host"})),
}


def _bundle(word: str) -> tuple[str, str] | None:
    """Extract the first value-taking short `curl` option and inline suffix from `word`.

    Handles combined short flags (e.g. `-sH`, `-uuser:x`, `-X`) per `curl(1)`.
    """
    if len(word) < 2 or not word.startswith("-"):
        return (
            None  # a long option (`--header`) is none: its second `-` is no option's letter, below
        )
    for at, letter in enumerate(word[1:], start=1):
        if f"-{letter}" in _SHORT_VALUE_FLAGS:
            return f"-{letter}", word[at + 1 :]
        if not (letter.isalnum() or letter == "#"):
            return None
    return None


def _text(node: Syntax | None) -> str:
    return (node.text or b"").decode("utf-8", "replace") if node is not None else ""


class _Script:
    """One script's tree, and where its lines are in the file it is written in."""

    def __init__(
        self, rel: str, repository: str, facts: Facts, first_line: int, one_line: bool
    ) -> None:
        self.rel, self.repository, self.facts = rel, repository, facts
        self.first_line, self.one_line = first_line, one_line

    def line(self, node: Syntax) -> int:
        return self.first_line if self.one_line else self.first_line + node.start_point[0]


def _literal(node: Syntax) -> str | None:
    """A word or a quoted string with nothing computed in it, as the shell would see it; None for anything else."""
    if node.type in ("word", "number"):
        return _text(node).replace("\\\n", "")
    if node.type == "raw_string":
        return _text(node)[1:-1]
    if node.type == "string" and all(
        child.type == "string_content" for child in node.named_children
    ):
        return "".join(_text(child) for child in node.named_children)
    return None


def _expansions(node: Syntax) -> list[Syntax]:
    """The `$NAME` and `${NAME...}` under a node, outermost first, not looking inside a quoted here-document."""
    found: list[Syntax] = []
    work: list[tuple[Syntax, int]] = [(node, 0)]
    while work:
        current, depth = work.pop()
        if depth > MAX_DEPTH:
            continue
        if current.type in ("simple_expansion", "expansion"):
            found.append(current)
        work.extend((child, depth + 1) for child in reversed(current.named_children))
    return found


def _name_of(expansion: Syntax) -> tuple[str | None, str]:
    """Return `(variable_name, kind)` for a shell parameter expansion, or `(None, "")`.

    `kind` is `""` for plain reads, `"fallback"` for default operators, or `"computed"`
    for indirect `${!NAME}` references.
    """
    named = expansion.named_children
    if not named or named[0].type != "variable_name":
        return None, ""
    tokens = [_text(child) for child in expansion.children if not child.is_named]
    if "!" in tokens:
        return _text(named[0]), "computed"
    name = _text(named[0])
    if not _ENV_NAME.fullmatch(name):
        return None, ""
    return name, "fallback" if any(token in _FALLBACKS for token in tokens) else ""


def _made(root: Syntax) -> set[str]:
    """Every name the script sets itself, anywhere in it."""
    made: set[str] = set()
    work: list[tuple[Syntax, int]] = [(root, 0)]
    while work:
        node, depth = work.pop()
        if depth > MAX_DEPTH:
            continue
        work.extend((child, depth + 1) for child in node.named_children)
        if node.type == "variable_assignment":
            target, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            name = _text(target) if target is not None and target.type == "variable_name" else ""
            # NAME=${NAME:-default} reads NAME with a default; it does not make a name of its own.
            if name and not (
                value is not None
                and any(_name_of(found)[0] == name for found in _expansions(value))
            ):
                made.add(name)
        elif node.type == "declaration_command" and _text(node.children[0]) in (
            "local",
            "declare",
            "typeset",
        ):
            made.update(
                _text(child) for child in node.named_children if child.type == "variable_name"
            )
        elif node.type in ("for_statement", "select_statement"):
            made.add(_text(node.child_by_field_name("variable")))
        elif node.type == "command":
            made.update(_command_makes(node))
    return made


def _arguments(command: Syntax) -> list[Syntax]:
    return [child for child in command.children_by_field_name("argument")]


def _command_makes(command: Syntax) -> set[str]:
    """The names `read`, `mapfile`, `readarray`, `getopts` and `printf -v` set."""
    name = _text(command.child_by_field_name("name"))
    words = [_literal(argument) for argument in _arguments(command)]
    if name == "getopts":
        return (
            {words[1]} if len(words) > 1 and words[1] and _ENV_NAME.fullmatch(words[1]) else set()
        )
    if name not in _MAKERS:
        return set()
    # The option whose value is a name made (`read -a NAME`, `printf -v NAME`), the options whose value is anything else,
    # and whether the plain words are names made (they are for all but printf, whose words are its format and arguments).
    makes, valued, plain = _MAKERS[name]
    made: set[str] = set()
    taking = ""
    for word in words:
        if taking:
            if taking == "make" and word and _ENV_NAME.fullmatch(word):
                made.add(word)
            taking = ""
        elif word is not None and word.startswith("-") and len(word) > 1:
            last = word[-1]
            taking = "make" if last == makes else ("skip" if last in valued else "")
        elif plain and word and _ENV_NAME.fullmatch(word):
            made.add(word)
    return made


def _reads(script: _Script, root: Syntax, made: set[str]) -> None:
    """One edge for each name the script reads, marked `fallback` only when every read of it in the script has a default."""
    source = file_node(script.rel)
    found: dict[str, list[tuple[Evidence, str]]] = {}
    for expansion in _expansions(root):
        name, how = _name_of(expansion)
        if name is None:
            continue
        line = script.line(expansion)
        if how == "computed":
            # Only the name: what follows it in the expansion may be a value written in the script.
            script.facts.unresolved.add(
                Unresolved(
                    script.rel, line, READER, "the name is computed", bounded(f"${{!{name}}}")
                )
            )
            continue
        if name in made or name in SHELL_OWN:
            continue
        found.setdefault(name, []).append(
            (Evidence(script.rel, line, READER, bounded(f"${name}")), how)
        )
    for name, reads in found.items():
        script.facts.node(source)
        edge = Edge(
            source.id,
            script.facts.node(env(script.repository, name)),
            "reads",
            "",
            attrs(fallback="yes" if all(how for _, how in reads) else ""),
        )
        for evidence, _ in reads:
            script.facts.edge(edge, evidence)


def _direct_expansions(node: Syntax) -> list[Syntax]:
    """The `$NAME` and `${NAME...}` directly under `node`, not descending into command substitutions."""
    found: list[Syntax] = []
    work: list[tuple[Syntax, int]] = [(node, 0)]
    while work:
        current, depth = work.pop()
        if depth > MAX_DEPTH or current.type == "command_substitution":
            continue
        if current.type in ("simple_expansion", "expansion"):
            found.append(current)
        work.extend((child, depth + 1) for child in reversed(current.named_children))
    return found


def _note_unnamed(script: _Script, value: Syntax, line: int, through: str) -> bool:
    """Say unresolved for each `$1`, `$*` or `${ARR[0]}` in a credential position; whether there was one.

    These are parameters the script is given or makes, with no name to bind, so the credential is not a literal.
    """
    found = False
    for expansion in _direct_expansions(value):
        if _name_of(expansion)[0] is None:
            found = True
            script.facts.unresolved.add(
                Unresolved(
                    script.rel,
                    line,
                    READER_KEY,
                    "the key is held in a variable the script makes",
                    bounded(f"{through} {_text(expansion)}"),
                )
            )
    return found


def _has_command_substitution(node: Syntax) -> bool:
    work: list[tuple[Syntax, int]] = [(node, 0)]
    while work:
        current, depth = work.pop()
        if depth > MAX_DEPTH:
            continue
        if current.type == "command_substitution":
            return True
        work.extend((child, depth + 1) for child in current.named_children)
    return False


def _embedded_store_entries(node: Syntax) -> list[Node]:
    """Any single store-tool command substitutions inside `node`."""
    found: list[Node] = []
    work: list[tuple[Syntax, int]] = [(node, 0)]
    while work:
        current, depth = work.pop()
        if depth > MAX_DEPTH:
            continue
        if current.type == "command_substitution":
            entry = _bound_store_entry(current)
            if entry is not None and entry not in found:
                found.append(entry)
            continue
        work.extend((child, depth + 1) for child in reversed(current.named_children))
    return found


def _echo_printf_args(cmd: Syntax, cmd_name: str) -> list[Syntax]:
    """Non-flag value arguments of `echo` or `printf` (skipping a plain `printf` format string)."""
    non_flag: list[Syntax] = []
    parsing_flags = True
    for arg in _arguments(cmd):
        lit = _literal(arg)
        if parsing_flags and lit is not None and lit.startswith("-") and len(lit) > 1:
            if lit == "--":
                parsing_flags = False
            elif cmd_name == "echo" and all(c in "neE" for c in lit[1:]):
                continue
            else:
                parsing_flags = False
                non_flag.append(arg)
        else:
            parsing_flags = False
            non_flag.append(arg)
    if cmd_name == "printf" and len(non_flag) >= 2 and not _expansions(non_flag[0]):
        non_flag = non_flag[1:]
    return non_flag


def _cmd_sub_sources(cmd_sub: Syntax) -> tuple[list[str], list[Node]]:
    """Extract `(var_deps, store_nodes)` from a command substitution that ingests or transforms a secret."""
    if cmd_sub.type != "command_substitution" or len(cmd_sub.named_children) != 1:
        return [], []
    inner = cmd_sub.named_children[0]
    first = inner.named_children[0] if inner.type == "pipeline" and inner.named_children else inner
    redirects = _redirect_nodes(first)
    if first.type == "redirected_statement":
        body = first.child_by_field_name("body")
        if body is None:
            return [], []
        first = body
        redirects = redirects or _redirect_nodes(first)
    if first.type != "command":
        return [], []
    cmd_name = _text(first.child_by_field_name("name"))
    if cmd_name in STORE_TOOLS:
        positional, options = _words(cmd_name, _arguments(first))
        found = _store_entries(cmd_name, positional, options)
        if isinstance(found, list) and len(found) == 1:
            return [], [found[0]]
        return [], []
    if cmd_name in ("echo", "printf"):
        vdeps: list[str] = []
        for arg in _echo_printf_args(first, cmd_name):
            for exp in _direct_expansions(arg):
                dep, kind = _name_of(exp)
                if dep and kind != "computed" and dep not in SHELL_OWN and dep not in vdeps:
                    vdeps.append(dep)
        return vdeps, []
    if cmd_name == "printenv":
        p_args = [_literal(a) for a in _arguments(first)]
        if (
            len(p_args) == 1
            and p_args[0]
            and _ENV_NAME.fullmatch(p_args[0])
            and p_args[0] not in SHELL_OWN
        ):
            return [p_args[0]], []
        return [], []
    if cmd_name in (_PIPE_FILTERS | {"cat"}) and redirects:
        vdeps = []
        for rnode in redirects:
            for exp in _direct_expansions(rnode):
                dep, kind = _name_of(exp)
                if dep and kind != "computed" and dep not in SHELL_OWN and dep not in vdeps:
                    vdeps.append(dep)
        return vdeps, []
    return [], []


def _single_var_expansion(node: Syntax) -> str | None:
    """If `node` is `$VAR` or `"$VAR"` (plain expansion), return `VAR`, else `None`."""
    inner = node
    if inner.type == "string" and len(inner.named_children) == 1:
        inner = inner.named_children[0]
    if inner.type in ("simple_expansion", "expansion"):
        var_name, kind = _name_of(inner)
        if var_name and kind == "":
            return var_name
    return None


class _Bindings:
    """Single-script variable bindings for tracing literal hosts/URLs and credential aliases."""

    def __init__(
        self,
        made: set[str],
        literals: dict[str, str],
        var_deps: dict[str, set[str]],
        store_deps: dict[str, set[Node]],
        header_vars: dict[str, str],
        url_cred_vars: dict[str, Syntax],
    ) -> None:
        self.made = made
        self.literals = literals
        self.var_deps = var_deps
        self.store_deps = store_deps
        self.header_vars = header_vars
        self.url_cred_vars = url_cred_vars

    def resolve_key(self, repository: str, name: str) -> list[Node]:
        """Resolve `name` to env or store nodes, following script-made variable copies."""
        if name in SHELL_OWN:
            return []
        if name not in self.made:
            return [env(repository, name)]
        found: list[Node] = []
        seen: set[str] = {name}
        work: list[tuple[str, int]] = [(name, 0)]
        while work:
            current, depth = work.pop()
            if depth > 6:
                continue
            for node in sorted(self.store_deps.get(current, ()), key=lambda n: n.id):
                if node not in found:
                    found.append(node)
            for dep in sorted(self.var_deps.get(current, ())):
                if dep in SHELL_OWN or dep in seen:
                    continue
                seen.add(dep)
                if dep not in self.made:
                    found.append(env(repository, dep))
                else:
                    work.append((dep, depth + 1))
        return found

    def resolve_store_nodes_by_name(self, name: str) -> list[Node]:
        """Resolve `name` to any store `Node`s that flow into it through script variables."""
        if name not in self.made:
            return []
        found: list[Node] = []
        seen: set[str] = {name}
        work: list[tuple[str, int]] = [(name, 0)]
        while work:
            current, depth = work.pop()
            if depth > 6:
                continue
            for node in sorted(self.store_deps.get(current, ()), key=lambda n: n.id):
                if node not in found:
                    found.append(node)
            for dep in sorted(self.var_deps.get(current, ())):
                if dep in self.made and dep not in seen:
                    seen.add(dep)
                    work.append((dep, depth + 1))
        return found

    def resolve_store_nodes(self, value: Syntax) -> list[Node]:
        """Resolve any store `Node`s flowing into `value` (directly or via script variables)."""
        found = _embedded_store_entries(value)
        for exp in _direct_expansions(value):
            var_name, kind = _name_of(exp)
            if var_name and kind != "computed":
                for node in self.resolve_store_nodes_by_name(var_name):
                    if node not in found:
                        found.append(node)
        return found

    def resolve_literal(self, node: Syntax) -> str | None:
        """Return `node`'s literal string, or the unambiguous literal of a single `$VAR` expansion."""
        direct = _word(node)
        if direct is not None:
            return direct
        var_name = _single_var_expansion(node)
        if var_name is not None and var_name in self.literals:
            return self.literals[var_name]
        return None

    def header_var_name(self, node: Syntax) -> str | None:
        """If `node` is `$VAR` where `VAR` was assigned a key header string, return the header name."""
        var_name = _single_var_expansion(node)
        return self.header_vars.get(var_name) if var_name is not None else None

    def url_cred_var(self, node: Syntax) -> Syntax | None:
        """If `node` is `$VAR` where `VAR` was assigned a URL with userinfo, return that value node."""
        var_name = _single_var_expansion(node)
        return self.url_cred_vars.get(var_name) if var_name is not None else None


def _collect_bindings(root: Syntax, made: set[str]) -> _Bindings:
    """Collect constant literals, credential variable aliases, header vars, and URL vars."""
    lit_candidates: dict[str, set[str | None]] = {}
    var_deps: dict[str, set[str]] = {}
    store_deps: dict[str, set[Node]] = {}
    header_vars: dict[str, str] = {}
    url_cred_vars: dict[str, Syntax] = {}
    work: list[tuple[Syntax, int]] = [(root, 0)]
    while work:
        node, depth = work.pop()
        if depth > MAX_DEPTH:
            continue
        work.extend((child, depth + 1) for child in node.named_children)
        if node.type == "variable_assignment":
            target = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            name = _text(target) if target is not None and target.type == "variable_name" else ""
            if not name or name not in made:
                continue
            lit = _word(value) if value is not None else ""
            lit_candidates.setdefault(name, set()).add(lit)
            if value is None:
                continue
            raw_val = _text(value).strip("\"'")
            if ":" in raw_val and "://" not in raw_val.split(":", 1)[0]:
                hdr = raw_val.split(":", 1)[0].strip().lower()
                if is_key_header(hdr):
                    header_vars[name] = hdr
            if "://" in raw_val and "@" in raw_val:
                scheme = raw_val.partition("://")[0].lower()
                if scheme in _URL_CREDS_SCHEMES:
                    url_cred_vars[name] = value
            for exp in _direct_expansions(value):
                dep, kind = _name_of(exp)
                if dep and kind != "computed" and dep != name and dep not in SHELL_OWN:
                    var_deps.setdefault(name, set()).add(dep)
            sub_work: list[tuple[Syntax, int]] = [(value, 0)]
            while sub_work:
                cur, sdepth = sub_work.pop()
                if sdepth > MAX_DEPTH:
                    continue
                if cur.type == "command_substitution":
                    vdeps, snodes = _cmd_sub_sources(cur)
                    for dep in vdeps:
                        if dep != name:
                            var_deps.setdefault(name, set()).add(dep)
                    for snode in snodes:
                        store_deps.setdefault(name, set()).add(snode)
                    continue
                sub_work.extend((c, sdepth + 1) for c in cur.named_children)
        elif node.type == "command":
            cmd_name = _text(node.child_by_field_name("name"))
            if cmd_name == "printf":
                pargs = _arguments(node)
                vtarget = ""
                rest_args: list[Syntax] = []
                i = 0
                while i < len(pargs):
                    w = _literal(pargs[i])
                    if w == "-v" and i + 1 < len(pargs):
                        cand = _literal(pargs[i + 1])
                        if cand and _ENV_NAME.fullmatch(cand):
                            vtarget = cand
                        i += 2
                        continue
                    rest_args.append(pargs[i])
                    i += 1
                if vtarget and vtarget in made and rest_args:
                    val_args = (
                        rest_args[1:]
                        if len(rest_args) >= 2 and not _expansions(rest_args[0])
                        else rest_args
                    )
                    for arg in val_args:
                        for exp in _direct_expansions(arg):
                            dep, kind = _name_of(exp)
                            if (
                                dep
                                and kind != "computed"
                                and dep != vtarget
                                and dep not in SHELL_OWN
                            ):
                                var_deps.setdefault(vtarget, set()).add(dep)
                        for entry in _embedded_store_entries(arg):
                            store_deps.setdefault(vtarget, set()).add(entry)
            elif cmd_name == "read":
                targets = _command_makes(node)
                if targets:
                    vnodes, stdin_store, penv = _stdin_sources(node)
                    for tgt in targets:
                        if stdin_store is not None:
                            store_deps.setdefault(tgt, set()).add(stdin_store)
                        if penv is not None and penv != tgt and penv not in SHELL_OWN:
                            var_deps.setdefault(tgt, set()).add(penv)
                        for vnode in vnodes:
                            for exp in _direct_expansions(vnode):
                                dep, kind = _name_of(exp)
                                if (
                                    dep
                                    and kind != "computed"
                                    and dep != tgt
                                    and dep not in SHELL_OWN
                                ):
                                    var_deps.setdefault(tgt, set()).add(dep)
    literals: dict[str, str] = {}
    for name, vals in lit_candidates.items():
        if len(vals) == 1:
            only = next(iter(vals))
            if only is not None:
                literals[name] = only
    return _Bindings(made, literals, var_deps, store_deps, header_vars, url_cred_vars)


def _registry_host(text: str) -> str:
    """Normalize a registry/server argument to a safe lowercase host[:port], or `""`."""
    cleaned = text.strip()
    if cleaned.startswith(("https://", "http://")):
        cleaned = cleaned.split("://", 1)[1]
    host_part = cleaned.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].lower()
    return host_part if _is_safe_host(host_part) else ""


def _redirect_nodes(node: Syntax) -> list[Syntax]:
    """Here-string value nodes and here-document body nodes attached directly to `node`."""
    found: list[Syntax] = []
    for child in node.named_children:
        if child.type == "herestring_redirect":
            found.extend(child.named_children)
        elif child.type == "heredoc_redirect":
            for part in child.named_children:
                if part.type == "heredoc_body":
                    found.append(part)
    return found


def _stdin_sources(command: Syntax) -> tuple[list[Syntax], Node | None, str | None]:
    """Return `(value_nodes, store_node, printenv_var)` feeding `command`'s stdin via pipe or redirect."""
    direct = _redirect_nodes(command)
    if direct:
        return direct, None, None
    parent = command.parent
    if (
        parent is not None
        and parent.type == "redirected_statement"
        and parent.child_by_field_name("body") == command
    ):
        redir = _redirect_nodes(parent)
        if redir:
            return redir, None, None
    if parent is None or parent.type != "pipeline":
        return [], None, None
    stages = parent.named_children
    try:
        idx = stages.index(command)
    except ValueError:  # pragma: no cover - a pipeline's stage is always one of its children
        return [], None, None
    j = idx - 1
    while j >= 0:
        prev = stages[j]
        if prev.type == "redirected_statement" and prev.child_by_field_name("body") is not None:
            prev_cmd = prev.child_by_field_name("body")
            prev_redir = _redirect_nodes(prev)
        else:
            prev_cmd = prev
            prev_redir = _redirect_nodes(prev)
        if prev_cmd is None or prev_cmd.type != "command":
            return [], None, None
        prev_name = _text(prev_cmd.child_by_field_name("name"))
        if prev_name in ("echo", "printf"):
            args = _arguments(prev_cmd)
            non_flag: list[Syntax] = []
            parsing_flags = True
            for arg in args:
                lit = _literal(arg)
                if parsing_flags and lit is not None and lit.startswith("-") and len(lit) > 1:
                    if lit == "--":
                        parsing_flags = False
                    elif prev_name == "echo" and all(c in "neE" for c in lit[1:]):
                        continue
                    else:
                        parsing_flags = False
                        non_flag.append(arg)
                else:
                    parsing_flags = False
                    non_flag.append(arg)
            if prev_name == "printf" and len(non_flag) >= 2 and not _expansions(non_flag[0]):
                non_flag = non_flag[1:]
            return non_flag, None, None
        if prev_name == "cat":
            if prev_redir:
                return prev_redir, None, None
            if not _arguments(prev_cmd) and j > 0:
                j -= 1
                continue
            return [], None, None
        if prev_name == "printenv":
            p_args = [_literal(a) for a in _arguments(prev_cmd)]
            if len(p_args) == 1 and p_args[0] and _ENV_NAME.fullmatch(p_args[0]):
                return [], None, p_args[0]
            return [], None, None
        if prev_name in STORE_TOOLS:
            positional, options = _words(prev_name, _arguments(prev_cmd))
            found = _store_entries(prev_name, positional, options)
            if isinstance(found, list) and len(found) == 1:
                return [], found[0], None
            return [], None, None
        if prev_name in _PIPE_FILTERS and j > 0:
            j -= 1
            continue
        return [], None, None
    return [], None, None  # pragma: no cover - `j` never goes below 0 inside the loop


def _emit_key_send(
    script: _Script,
    bindings: _Bindings,
    value_nodes: list[Syntax],
    target: Node,
    through: str,
    target_label: str,
    *,
    store_node: Node | None = None,
    printenv_var: str | None = None,
    line_node: Syntax,
    allow_literal: bool = True,
    literal_text: str | None = None,
) -> None:
    """Emit `sent-to`, `value-in-code`, or `Unresolved` for credentials sent to `target`."""
    at = script.line(line_node)
    if store_node is not None:
        src_id = script.facts.node(store_node)
        script.facts.edge(
            Edge(src_id, script.facts.node(target), "sent-to", "", attrs(through=through)),
            Evidence(
                script.rel,
                at,
                READER_KEY,
                bounded(f"{through} <{store_node.id}> -> {target_label}"),
            ),
        )
        return
    if printenv_var is not None:
        if printenv_var in SHELL_OWN:
            script.facts.unresolved.add(
                Unresolved(
                    script.rel,
                    at,
                    READER_KEY,
                    "the key is held in a variable the script makes",
                    bounded(f"{through} ${printenv_var}"),
                )
            )
            return
        src_id = script.facts.node(env(script.repository, printenv_var))
        script.facts.edge(
            Edge(src_id, script.facts.node(target), "sent-to", "", attrs(through=through)),
            Evidence(
                script.rel,
                at,
                READER_KEY,
                bounded(f"{through} <${printenv_var}> -> {target_label}"),
            ),
        )
        return
    if not value_nodes:
        return
    emitted = False
    has_cmd_sub = False
    for val in value_nodes:
        val_line = script.line(val)
        embedded_stores = _embedded_store_entries(val)
        for entry in embedded_stores:
            src_id = script.facts.node(entry)
            script.facts.edge(
                Edge(src_id, script.facts.node(target), "sent-to", "", attrs(through=through)),
                Evidence(
                    script.rel,
                    val_line,
                    READER_KEY,
                    bounded(f"{through} <{entry.id}> -> {target_label}"),
                ),
            )
            emitted = True
        if _has_command_substitution(val):
            has_cmd_sub = True
        if _note_unnamed(script, val, val_line, through):
            emitted = True
        names = [
            (var_name, kind)
            for var_name, kind in (_name_of(exp) for exp in _direct_expansions(val))
            if var_name is not None
        ]
        for name, kind in names:
            emitted = True
            if kind == "computed":
                script.facts.unresolved.add(
                    Unresolved(
                        script.rel,
                        val_line,
                        READER_KEY,
                        "the key is held in a variable the script makes",
                        bounded(f"{through} ${name}"),
                    )
                )
                continue
            resolved = bindings.resolve_key(script.repository, name)
            if not resolved:
                script.facts.unresolved.add(
                    Unresolved(
                        script.rel,
                        val_line,
                        READER_KEY,
                        "the key is held in a variable the script makes",
                        bounded(f"{through} ${name}"),
                    )
                )
                continue
            for src_node in resolved:
                src_id = script.facts.node(src_node)
                script.facts.edge(
                    Edge(src_id, script.facts.node(target), "sent-to", "", attrs(through=through)),
                    Evidence(
                        script.rel,
                        val_line,
                        READER_KEY,
                        bounded(f"{through} <${name}> -> {target_label}"),
                    ),
                )
    if emitted or has_cmd_sub or not allow_literal:
        return
    if literal_text is not None:
        raw_lit = literal_text
    else:
        parts = [(_word(v) or _text(v).strip("\"'")) for v in value_nodes]
        raw_lit = " ".join(p for p in parts if p)
    if not raw_lit.strip():
        return
    source = file_node(script.rel)
    script.facts.node(source)
    script.facts.edge(
        Edge(source.id, script.facts.node(target), "value-in-code"),
        Evidence(
            script.rel,
            script.line(value_nodes[0]),
            READER_KEY,
            bounded(f"{through} <a literal> -> {target_label}"),
        ),
    )


def _split_flag_arg(
    arguments: list[Syntax],
    index: int,
    value_flags: frozenset[str],
    short_inline_flags: frozenset[str] = frozenset(),
) -> tuple[str | None, Syntax | None, str, int]:
    """Parse one option at `arguments[index]`, returning `(flag, value_node, inline_text, next_index)`."""
    arg = arguments[index]
    written = _literal(arg)
    first = (
        _literal(arg.named_children[0])
        if arg.type == "concatenation" and arg.named_children
        else None
    )
    rest = "".join(_text(part) for part in arg.named_children[1:]) if first is not None else ""
    if (
        first is not None
        and first.startswith("-")
        and "=" in first
        and first.split("=", 1)[0] in value_flags
    ):
        flag, rhs = first.split("=", 1)
        return flag, arg, (rhs + rest).strip("\"'"), index + 1
    if (
        written is not None
        and written.startswith("-")
        and "=" in written
        and written.split("=", 1)[0] in value_flags
    ):
        flag, rhs = written.split("=", 1)
        return flag, arg, rhs.strip("\"'"), index + 1
    if first is not None and len(first) >= 2 and first[:2] in short_inline_flags:
        return first[:2], arg, (first[2:] + rest).strip("\"'"), index + 1
    if written is not None and len(written) > 2 and written[:2] in short_inline_flags:
        return written[:2], arg, written[2:].strip("\"'"), index + 1
    if written in value_flags and index + 1 < len(arguments):
        val = arguments[index + 1]
        return written, val, _text(val).strip("\"'"), index + 2
    return written, None, "", index + 1


def _flag_literal(arg: Syntax, val: Syntax, said: str, bindings: _Bindings) -> str:
    """Resolve the literal value of a flag, handling both `--flag=val` (inline) and `--flag val`."""
    if val is arg:
        if said.startswith("$"):
            return bindings.literals.get(said.lstrip("$").strip("{}"), "")
        return "" if _expansions(val) else said
    return bindings.resolve_literal(val) or ""


def _cli_sink(script: _Script, command: Syntax, bindings: _Bindings) -> None:
    """Outbound credentials sent through container registry logins and common CLI auth commands."""
    tool = _text(command.child_by_field_name("name"))
    arguments = _arguments(command)
    if tool in _REGISTRY_LOGINS:
        subcmd, default_provider = _REGISTRY_LOGINS[tool]
        positional: list[Syntax] = []
        password_nodes: list[tuple[str, Syntax, str]] = []
        password_stdin = False
        idx = 0
        while idx < len(arguments):
            flag, val, said, idx = _split_flag_arg(
                arguments, idx, _REGISTRY_VALUE_FLAGS, frozenset({"-p", "-u"})
            )
            if flag == "--password-stdin":
                password_stdin = True
            elif flag in ("-p", "--password") and val is not None:
                password_nodes.append((flag, val, said))
            elif val is None and (flag is None or not flag.startswith("-")):
                positional.append(arguments[idx - 1])
        pos_words = [bindings.resolve_literal(p) for p in positional]
        if tuple(pos_words[: len(subcmd)]) != subcmd:
            return
        rest_pos = positional[len(subcmd) :]
        reg_host = ""
        if rest_pos:
            resolved = bindings.resolve_literal(rest_pos[0])
            if resolved:
                reg_host = _registry_host(resolved)
        target = host(reg_host) if reg_host else provider(default_provider)
        target_label = reg_host or default_provider
        prefix = " ".join((tool, *subcmd))
        if password_stdin:
            val_nodes, store_node, penv = _stdin_sources(command)
            _emit_key_send(
                script,
                bindings,
                val_nodes,
                target,
                f"{prefix} (--password-stdin)",
                target_label,
                store_node=store_node,
                printenv_var=penv,
                line_node=command,
            )
        for flag, val, said in password_nodes:
            _emit_key_send(
                script,
                bindings,
                [val],
                target,
                f"{prefix} ({flag})",
                target_label,
                line_node=val,
                literal_text=said,
            )
        return

    if tool == "gh":
        positional = []
        with_token = False
        hostname = ""
        idx = 0
        gh_flags = frozenset({"-h", "--hostname", "-p", "--git-protocol", "-s", "--scopes"})
        while idx < len(arguments):
            arg = arguments[idx]
            flag, val, said, idx = _split_flag_arg(arguments, idx, gh_flags)
            if flag == "--with-token":
                with_token = True
            elif flag in ("-h", "--hostname") and val is not None:
                hostname = _registry_host(_flag_literal(arg, val, said, bindings))
            elif val is None and (flag is None or not flag.startswith("-")):
                positional.append(arg)
        pos_words = [bindings.resolve_literal(p) for p in positional]
        if tuple(pos_words[:2]) == ("auth", "login") and with_token:
            target = host(hostname) if hostname else provider("github")
            val_nodes, store_node, penv = _stdin_sources(command)
            _emit_key_send(
                script,
                bindings,
                val_nodes,
                target,
                "gh auth login (--with-token)",
                hostname or "github",
                store_node=store_node,
                printenv_var=penv,
                line_node=command,
            )
        return

    if tool == "glab":
        positional = []
        use_stdin = False
        token_args: list[tuple[str, Syntax, str]] = []
        hostname = ""
        idx = 0
        glab_flags = frozenset(
            {"-h", "--hostname", "-t", "--token", "--api-host", "--api-protocol"}
        )
        while idx < len(arguments):
            arg = arguments[idx]
            flag, val, said, idx = _split_flag_arg(arguments, idx, glab_flags, frozenset({"-t"}))
            if flag == "--stdin":
                use_stdin = True
            elif flag in ("-t", "--token") and val is not None:
                token_args.append((flag, val, said))
            elif flag in ("-h", "--hostname") and val is not None:
                hostname = _registry_host(_flag_literal(arg, val, said, bindings))
            elif val is None and (flag is None or not flag.startswith("-")):
                positional.append(arg)
        pos_words = [bindings.resolve_literal(p) for p in positional]
        if tuple(pos_words[:2]) == ("auth", "login"):
            target = host(hostname) if hostname else provider("gitlab")
            label = hostname or "gitlab"
            if use_stdin:
                val_nodes, store_node, penv = _stdin_sources(command)
                _emit_key_send(
                    script,
                    bindings,
                    val_nodes,
                    target,
                    "glab auth login (--stdin)",
                    label,
                    store_node=store_node,
                    printenv_var=penv,
                    line_node=command,
                )
            for flag, val, said in token_args:
                _emit_key_send(
                    script,
                    bindings,
                    [val],
                    target,
                    f"glab auth login ({flag})",
                    label,
                    line_node=val,
                    literal_text=said,
                )
        return

    if tool == "vault":
        positional = []
        addr_host = ""
        has_method = False
        idx = 0
        vault_flags = frozenset(
            {"-address", "--address", "-method", "--method", "-path", "-namespace", "-format"}
        )
        while idx < len(arguments):
            arg = arguments[idx]
            flag, val, said, idx = _split_flag_arg(arguments, idx, vault_flags)
            if flag in ("-address", "--address") and val is not None:
                addr_host = _registry_host(_flag_literal(arg, val, said, bindings))
            elif flag in ("-method", "--method"):
                has_method = True
            elif val is None and (flag is None or not flag.startswith("-") or flag == "-"):
                positional.append(arg)
        if not positional or bindings.resolve_literal(positional[0]) != "login":
            return
        target = host(addr_host) if addr_host else provider("hashicorp-vault")
        label = addr_host or "hashicorp-vault"
        rest = positional[1:]
        if not has_method:
            if rest and _literal(rest[0]) == "-":
                val_nodes, store_node, penv = _stdin_sources(command)
                _emit_key_send(
                    script,
                    bindings,
                    val_nodes,
                    target,
                    "vault login (stdin)",
                    label,
                    store_node=store_node,
                    printenv_var=penv,
                    line_node=command,
                )
            elif rest and "=" not in _text(rest[0]):
                _emit_key_send(
                    script,
                    bindings,
                    [rest[0]],
                    target,
                    "vault login (token)",
                    label,
                    line_node=rest[0],
                )
            else:
                val_nodes, store_node, penv = _stdin_sources(command)
                if val_nodes or store_node is not None or penv is not None:
                    _emit_key_send(
                        script,
                        bindings,
                        val_nodes,
                        target,
                        "vault login (stdin)",
                        label,
                        store_node=store_node,
                        printenv_var=penv,
                        line_node=command,
                    )
        return

    if tool == "cargo":
        positional = []
        idx = 0
        cargo_flags = frozenset({"--registry"})
        while idx < len(arguments):
            flag, val, _said, idx = _split_flag_arg(arguments, idx, cargo_flags)
            if val is None and (flag is None or not flag.startswith("-")):
                positional.append(arguments[idx - 1])
        if not positional or bindings.resolve_literal(positional[0]) != "login":
            return
        target = provider("crates-io")
        rest = positional[1:]
        if rest:
            _emit_key_send(
                script,
                bindings,
                [rest[0]],
                target,
                "cargo login (token)",
                "crates-io",
                line_node=rest[0],
            )
        else:
            val_nodes, store_node, penv = _stdin_sources(command)
            if val_nodes or store_node is not None or penv is not None:
                _emit_key_send(
                    script,
                    bindings,
                    val_nodes,
                    target,
                    "cargo login (stdin)",
                    "crates-io",
                    store_node=store_node,
                    printenv_var=penv,
                    line_node=command,
                )
        return

    if tool == "twine":
        positional = []
        pass_args: list[tuple[str, Syntax, str]] = []
        repo_host = ""
        idx = 0
        twine_flags = frozenset(
            {
                "-u",
                "--username",
                "-p",
                "--password",
                "--repository-url",
                "-r",
                "--repository",
                "--config-file",
            }
        )
        while idx < len(arguments):
            arg = arguments[idx]
            flag, val, said, idx = _split_flag_arg(
                arguments, idx, twine_flags, frozenset({"-p", "-u"})
            )
            if flag in ("-p", "--password") and val is not None:
                pass_args.append((flag, val, said))
            elif flag == "--repository-url" and val is not None:
                repo_host = _registry_host(_flag_literal(arg, val, said, bindings))
            elif val is None and (flag is None or not flag.startswith("-")):
                positional.append(arg)
        if positional and bindings.resolve_literal(positional[0]) == "upload":
            target = host(repo_host) if repo_host else provider("pypi")
            for flag, val, said in pass_args:
                _emit_key_send(
                    script,
                    bindings,
                    [val],
                    target,
                    f"twine upload ({flag})",
                    repo_host or "pypi",
                    line_node=val,
                    literal_text=said,
                )
        return

    if tool == "npm":
        positional = [a for a in arguments if not (_literal(a) or "").startswith("-")]
        pos_words = [bindings.resolve_literal(p) for p in positional]
        if tuple(pos_words[:2]) == ("config", "set") and len(positional) >= 3:
            key_node = positional[2]
            raw_key = _text(key_node).strip("\"'")
            if "=" in raw_key:
                key_part, rhs = raw_key.split("=", 1)
                match = _NPM_AUTH_KEY.fullmatch(key_part)
                if match is not None:
                    reg = _registry_host(match.group("host") or "")
                    target = host(reg) if reg else provider("npm")
                    _emit_key_send(
                        script,
                        bindings,
                        [key_node],
                        target,
                        "npm config set (_authToken)",
                        reg or "npm",
                        line_node=key_node,
                        literal_text=rhs,
                    )
            elif len(positional) >= 4:
                key_lit = bindings.resolve_literal(key_node) or raw_key
                match = _NPM_AUTH_KEY.fullmatch(key_lit)
                if match is not None:
                    reg = _registry_host(match.group("host") or "")
                    target = host(reg) if reg else provider("npm")
                    _emit_key_send(
                        script,
                        bindings,
                        [positional[3]],
                        target,
                        "npm config set (_authToken)",
                        reg or "npm",
                        line_node=positional[3],
                    )
        return

    if tool == "az":
        positional = []
        pass_args = []
        acr_name = ""
        idx = 0
        az_flags = frozenset(
            {
                "-u",
                "--username",
                "-p",
                "--password",
                "-t",
                "--tenant",
                "-n",
                "--name",
                "--subscription",
            }
        )
        while idx < len(arguments):
            arg = arguments[idx]
            flag, val, said, idx = _split_flag_arg(
                arguments, idx, az_flags, frozenset({"-p", "-u", "-n"})
            )
            if flag in ("-p", "--password") and val is not None:
                pass_args.append((flag, val, said))
            elif flag in ("-n", "--name") and val is not None:
                acr_name = _flag_literal(arg, val, said, bindings)
            elif val is None and (flag is None or not flag.startswith("-")):
                positional.append(arg)
        pos_words = [bindings.resolve_literal(p) for p in positional]
        if pos_words[:1] == ["login"] and pass_args:
            for flag, val, said in pass_args:
                _emit_key_send(
                    script,
                    bindings,
                    [val],
                    provider("azure-entra"),
                    f"az login ({flag})",
                    "azure-entra",
                    line_node=val,
                    literal_text=said,
                )
        elif tuple(pos_words[:2]) == ("acr", "login") and pass_args:
            acr_host = f"{acr_name.lower()}.azurecr.io" if _ACR_NAME.fullmatch(acr_name) else ""
            target = host(acr_host) if acr_host else provider("azure")
            for flag, val, said in pass_args:
                _emit_key_send(
                    script,
                    bindings,
                    [val],
                    target,
                    f"az acr login ({flag})",
                    acr_host or "azure",
                    line_node=val,
                    literal_text=said,
                )
        return

    if tool == "kubectl":
        token_args = []
        server_host = ""
        idx = 0
        kube_flags = frozenset(
            {
                "--token",
                "-s",
                "--server",
                "-n",
                "--namespace",
                "--context",
                "--kubeconfig",
                "-f",
                "--filename",
            }
        )
        while idx < len(arguments):
            arg = arguments[idx]
            flag, val, said, idx = _split_flag_arg(arguments, idx, kube_flags)
            if flag == "--token" and val is not None:
                token_args.append((flag, val, said))
            elif flag in ("-s", "--server") and val is not None:
                server_host = _registry_host(_flag_literal(arg, val, said, bindings))
        if token_args:
            target = host(server_host) if server_host else provider("kubernetes")
            for flag, val, said in token_args:
                _emit_key_send(
                    script,
                    bindings,
                    [val],
                    target,
                    f"kubectl ({flag})",
                    server_host or "kubernetes",
                    line_node=val,
                    literal_text=said,
                )
        return

    if tool == "redis-cli":
        pass_args = []
        redis_host = ""
        idx = 0
        redis_flags = frozenset({"-a", "--pass", "-h", "-p", "-n", "-u", "--user"})
        while idx < len(arguments):
            arg = arguments[idx]
            flag, val, said, idx = _split_flag_arg(
                arguments, idx, redis_flags, frozenset({"-a", "-h"})
            )
            if flag in ("-a", "--pass") and val is not None:
                pass_args.append((flag, val, said))
            elif flag == "-h" and val is not None:
                redis_host = _registry_host(_flag_literal(arg, val, said, bindings))
        if pass_args:
            target = host(redis_host) if redis_host else provider("redis")
            for flag, val, said in pass_args:
                _emit_key_send(
                    script,
                    bindings,
                    [val],
                    target,
                    f"redis-cli ({flag})",
                    redis_host or "redis",
                    line_node=val,
                    literal_text=said,
                )
        return

    if tool == "mysql":  # pragma: no branch - the last of the tools `_CLI_SINKS` names
        pass_args = []
        db_host = ""
        idx = 0
        mysql_flags = frozenset(
            {
                "--password",
                "-h",
                "--host",
                "-u",
                "--user",
                "-P",
                "--port",
                "-D",
                "--database",
                "-e",
                "--execute",
            }
        )
        while idx < len(arguments):
            arg = arguments[idx]
            written = _literal(arg)
            first = (
                _literal(arg.named_children[0])
                if arg.type == "concatenation" and arg.named_children
                else None
            )
            if first is not None and first.startswith("-p") and len(first) >= 2:
                suffix = "".join(_text(part) for part in arg.named_children[1:])
                pass_args.append(("-p", arg, (first[2:] + suffix).strip("\"'")))
                idx += 1
                continue
            if written is not None and written.startswith("-p") and len(written) > 2:
                pass_args.append(("-p", arg, written[2:].strip("\"'")))
                idx += 1
                continue
            flag, val, said, idx = _split_flag_arg(arguments, idx, mysql_flags, frozenset({"-h"}))
            if flag == "--password" and val is not None:
                pass_args.append((flag, val, said))
            elif flag in ("-h", "--host") and val is not None:
                db_host = _registry_host(_flag_literal(arg, val, said, bindings))
        if pass_args:
            target = host(db_host) if db_host else provider("mysql")
            for flag, val, said in pass_args:
                _emit_key_send(
                    script,
                    bindings,
                    [val],
                    target,
                    f"mysql ({flag})",
                    db_host or "mysql",
                    line_node=val,
                    literal_text=said,
                )


def _on_host(script: _Script, target: Node, line: int, shown: str) -> None:
    """An endpoint a key reached is on its host (`on`), as the Python and JavaScript readers say it."""
    if target.id in script.facts.nodes:
        script.facts.edge(
            Edge(target.id, script.facts.node(host(dict(target.attrs)["host"])), "on"),
            Evidence(script.rel, line, READER_KEY, bounded(shown)),
        )


def _wget(script: _Script, command: Syntax, bindings: _Bindings) -> None:
    """Where one `wget` sends a key in a header or HTTP login."""
    given: list[tuple[str, Syntax, str]] = []
    method, data, computed = "", False, False
    urls: list[str] = []
    arguments = _arguments(command)
    idx = 0
    while idx < len(arguments):
        arg = arguments[idx]
        flag, val, said, idx = _split_flag_arg(arguments, idx, _WGET_VALUE_FLAGS)
        if flag == "--header" and val is not None:
            hdr_var = (
                bindings.header_var_name(val)
                or (
                    bindings.header_vars.get(said.lstrip("$").strip("{}"))
                    if said.startswith("$")
                    else None
                )
                if ":" not in said
                else None
            )
            header = hdr_var or said.split(":", 1)[0].strip().lower()
            if hdr_var is not None or is_key_header(header):
                given.append(
                    (f"wget --header {header}", val, said.split(":", 1)[1] if ":" in said else "")
                )
        elif flag in ("--http-password", "--password") and val is not None:
            given.append((f"wget {flag}", val, said))
        elif flag == "--method" and val is not None:
            method = said.upper() if said.isalpha() else ""
        elif flag in _WGET_DATA_FLAGS:
            data = True
        elif val is None and (flag is None or not flag.startswith("-")):
            url = bindings.resolve_literal(arg)
            if url is not None and url.startswith(("https://", "http://")):
                urls.append(url)
            elif (
                url is None
                and _expansions(arg)
                and _text(arg).lstrip('"').startswith(("$", "http"))
            ):
                computed = True
    if not given:
        return
    method = method or ("POST" if data else "GET")
    place = _place(urls[0], None) if len(urls) == 1 else None
    line = script.line(command)
    if place is None:
        reason = (
            "the URL is computed"
            if computed or len(urls) == 1
            else ("more than one URL is written" if urls else "no URL is written")
        )
        script.facts.unresolved.add(
            Unresolved(script.rel, line, READER_KEY, reason, bounded(f"{given[0][0]} ..."))
        )
        return
    target = endpoint(method, place[0], place[1])
    for how, val, said in given:
        if not _expansions(val) and not _writes_key(said):
            continue
        _emit_key_send(
            script,
            bindings,
            [val],
            target,
            how,
            f"{method} {place[0]}{place[1]}",
            line_node=val,
            literal_text=said,
        )
    _on_host(script, target, line, f"{method} {place[0]}{place[1]}")


def _httpie(script: _Script, command: Syntax, bindings: _Bindings) -> None:
    """Where one HTTPie (`http` / `https`) command sends a key in a header or `-a`/`--auth`."""
    tool = _text(command.child_by_field_name("name"))
    given: list[tuple[str, Syntax, str]] = []
    method, data, computed = "", False, False
    urls: list[str] = []
    arguments = _arguments(command)
    idx = 0
    while idx < len(arguments):
        arg = arguments[idx]
        flag, val, said, idx = _split_flag_arg(
            arguments, idx, _HTTPIE_VALUE_FLAGS, frozenset({"-a"})
        )
        if flag in ("-a", "--auth") and val is not None:
            given.append((f"{tool} {flag}", val, said))
            continue
        if val is not None or (flag is not None and flag.startswith("-")):
            continue
        resolved = bindings.resolve_literal(arg)
        if not urls and not method and resolved is not None and resolved.upper() in _HTTPIE_METHODS:
            method = resolved.upper()
            continue
        if not urls:
            if resolved is not None and resolved.startswith(("https://", "http://")):
                urls.append(resolved)
                continue
            if (
                resolved is None
                and _expansions(arg)
                and _text(arg).lstrip('"').startswith(("$", "http"))
            ):
                computed = True
                continue
        raw = _text(arg).strip("\"'")
        hdr_var = bindings.header_var_name(arg)
        if hdr_var is not None:
            given.append((f"{tool} header {hdr_var}", arg, raw))
            continue
        if (
            ":" in raw
            and not raw.startswith(("http://", "https://"))
            and ":=" not in raw.split(":", 1)[0]
        ):
            # Header item `Header:value` (not `key:=json` or `key==query` or `key=form`).
            left, right = raw.split(":", 1)
            if not right.startswith("=") and "=" not in left:
                header = left.strip().lower()
                if is_key_header(header):
                    given.append((f"{tool} header {header}", arg, right))
                continue
        if "=" in raw and "==" not in raw:
            data = True
    if not given:
        return
    method = method or ("POST" if data else "GET")
    place = _place(urls[0], None) if len(urls) == 1 else None
    line = script.line(command)
    if place is None:
        reason = (
            "the URL is computed"
            if computed or len(urls) == 1
            else ("more than one URL is written" if urls else "no URL is written")
        )
        script.facts.unresolved.add(
            Unresolved(script.rel, line, READER_KEY, reason, bounded(f"{given[0][0]} ..."))
        )
        return
    target = endpoint(method, place[0], place[1])
    for how, val, said in given:
        if not _expansions(val) and not _writes_key(said):
            continue
        _emit_key_send(
            script,
            bindings,
            [val],
            target,
            how,
            f"{method} {place[0]}{place[1]}",
            line_node=val,
            literal_text=said,
        )
    _on_host(script, target, script.line(command), f"{method} {place[0]}{place[1]}")


def _url_creds(script: _Script, command: Syntax, bindings: _Bindings) -> None:
    """Credentials embedded in URL userinfo (`scheme://user:$TOKEN@host/...`) passed to a command."""
    cmd_name = _text(command.child_by_field_name("name"))
    arguments = _arguments(command)
    subcmd = ""
    if cmd_name == "git" and arguments:
        first_lit = _literal(arguments[0])
        if first_lit and not first_lit.startswith("-"):
            subcmd = f" {first_lit}"
    through = f"{cmd_name}{subcmd} (url)"
    for arg in arguments:
        url_node = bindings.url_cred_var(arg) or arg
        raw_full = _text(url_node)
        if "://" not in raw_full or "@" not in raw_full:
            continue
        raw = raw_full.strip("\"'")
        scheme, _, rest = raw.partition("://")
        if scheme.lower() not in _URL_CREDS_SCHEMES:
            continue
        authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
        if "@" not in authority:
            continue
        userinfo, host_raw = authority.rsplit("@", 1)
        if not userinfo:
            continue
        resolved_host = host_raw
        if host_raw.startswith("$"):
            hname = host_raw.lstrip("$").strip("{}")
            resolved_host = bindings.literals.get(hname, "")
        url_host = _registry_host(resolved_host)
        if not url_host:
            continue
        # Byte range of the credential portion of userinfo within `url_node`.
        scheme_offset = raw_full.find("://") + 3
        auth_end = scheme_offset + len(authority)
        at_pos = raw_full.rfind("@", scheme_offset, auth_end)
        if at_pos == -1:  # pragma: no cover - the authority held an `@`, so it is in range
            continue
        colon_pos = raw_full.find(":", scheme_offset, at_pos)
        cred_start = (colon_pos + 1) if colon_pos != -1 else scheme_offset
        cred_end = at_pos
        arg_start = url_node.start_byte
        cred_expansions = [
            exp
            for exp in _direct_expansions(url_node)
            if (exp.start_byte - arg_start) >= cred_start and (exp.end_byte - arg_start) <= cred_end
        ]
        target = host(url_host)
        at_arg = script.line(arg)
        if cred_expansions:
            for exp in cred_expansions:
                var_name, kind = _name_of(exp)
                if var_name is None:
                    continue
                at = at_arg if url_node is not arg else script.line(exp)
                if kind == "computed":
                    script.facts.unresolved.add(
                        Unresolved(
                            script.rel,
                            at,
                            READER_KEY,
                            "the key is held in a variable the script makes",
                            bounded(f"{through} ${var_name}"),
                        )
                    )
                    continue
                resolved = bindings.resolve_key(script.repository, var_name)
                if not resolved:
                    script.facts.unresolved.add(
                        Unresolved(
                            script.rel,
                            at,
                            READER_KEY,
                            "the key is held in a variable the script makes",
                            bounded(f"{through} ${var_name}"),
                        )
                    )
                    continue
                for src_node in resolved:
                    src_id = script.facts.node(src_node)
                    script.facts.edge(
                        Edge(
                            src_id, script.facts.node(target), "sent-to", "", attrs(through=through)
                        ),
                        Evidence(
                            script.rel,
                            at,
                            READER_KEY,
                            bounded(f"{through} <${var_name}> -> {url_host}"),
                        ),
                    )
        elif colon_pos != -1 and not _has_command_substitution(url_node):
            literal_pw = raw_full[cred_start:cred_end].strip()
            if literal_pw:
                source = file_node(script.rel)
                script.facts.node(source)
                script.facts.edge(
                    Edge(source.id, script.facts.node(target), "value-in-code"),
                    Evidence(
                        script.rel,
                        at_arg,
                        READER_KEY,
                        bounded(f"{through} <a literal> -> {url_host}"),
                    ),
                )


def _cmd_env_sinks(script: _Script, command: Syntax, bindings: _Bindings) -> None:
    """Credential env vars prefixed onto a known CLI command (e.g. `PGPASSWORD="$P" psql -h db.acme.com`)."""
    cmd_name = _text(command.child_by_field_name("name"))
    spec = _CMD_CRED_ENVS.get(cmd_name)
    if spec is None:
        return
    cred_envs, default_provider, host_flags = spec
    prefix_assigns = [
        child for child in command.named_children if child.type == "variable_assignment"
    ]
    if not prefix_assigns:
        return
    target_host = ""
    if host_flags:
        arguments = _arguments(command)
        idx = 0
        while idx < len(arguments):
            arg = arguments[idx]
            flag, val, said, idx = _split_flag_arg(arguments, idx, host_flags, frozenset({"-h"}))
            if flag in host_flags and val is not None:
                target_host = _registry_host(_flag_literal(arg, val, said, bindings))
    target = host(target_host) if target_host else provider(default_provider)
    label = target_host or default_provider
    for assign in prefix_assigns:
        t_node = assign.child_by_field_name("name")
        v_node = assign.child_by_field_name("value")
        env_name = _text(t_node) if t_node is not None and t_node.type == "variable_name" else ""
        if env_name not in cred_envs or v_node is None:
            continue
        _emit_key_send(
            script,
            bindings,
            [v_node],
            target,
            f"{cmd_name} ({env_name})",
            label,
            line_node=assign,
        )


def _curl(script: _Script, command: Syntax, made: set[str], bindings: _Bindings) -> None:
    """Where one `curl` sends a key it is given in a header or as a login."""
    given: list[tuple[str, Syntax, str]] = []  # (how, the argument holding it, its text)
    method, data, urls, computed = "", False, [], False
    arguments = _arguments(command)
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        written = _literal(argument)
        flag, value, said = (
            written,
            None,
            "",
        )  # the option, the argument holding its value, and that value's text
        first = (
            _literal(argument.named_children[0])
            if argument.type == "concatenation" and argument.named_children
            else None
        )
        rest = (
            "".join(_text(part) for part in argument.named_children[1:])
            if first is not None
            else ""
        )
        bundled = _bundle(first if first is not None else written or "")
        if (
            first is not None
            and first.startswith("--")
            and "=" in first
            and first.split("=", 1)[0] in _VALUE_FLAGS
        ):
            # --header="Authorization: ..." or --header=Authorization:$KEY in one word: what follows the `=` is its value
            flag, value, said = first.split("=", 1)[0], argument, first.split("=", 1)[1] + rest
        elif first is not None and bundled is not None:
            # -H"Authorization: ...", -uuser:$PASS, -sH"...": what follows the option that takes a value is its value
            flag, value, said = bundled[0], argument, bundled[1] + rest
        elif (
            written is not None
            and written.startswith("--")
            and "=" in written
            and written.split("=", 1)[0] in _VALUE_FLAGS
        ):
            flag, value, said = written.split("=", 1)[0], argument, written.split("=", 1)[1]
        elif bundled is not None and bundled[1]:
            flag, value, said = bundled[0], argument, bundled[1]
        elif bundled is not None and index + 1 < len(arguments):
            # -sH "Authorization: ...": the option that takes a value is the bundle's last, and its value is the next word
            flag = bundled[0]
            index += 1
            value = arguments[index]
            said = _text(value)
        elif written in _VALUE_FLAGS and index + 1 < len(arguments):
            index += 1
            value = arguments[index]
            said = _text(value)
        said = said.strip("\"'")
        if flag in _HEADER_FLAGS and value is not None:
            hdr_var = (
                bindings.header_var_name(value)
                or (
                    bindings.header_vars.get(said.lstrip("$").strip("{}"))
                    if said.startswith("$")
                    else None
                )
                if ":" not in said
                else None
            )
            header = hdr_var or said.split(":", 1)[0].strip().lower()
            if hdr_var is not None or is_key_header(header):
                given.append(
                    (f"curl {flag} {header}", value, said.split(":", 1)[1] if ":" in said else "")
                )
        elif flag in _USER_FLAGS and value is not None:
            given.append((f"curl {flag}", value, said))
        elif flag in _METHOD_FLAGS and value is not None:
            method = (
                said.upper() if said.isalpha() else ""
            )  # a method that is computed is not known
        elif flag in _DATA_FLAGS:
            data = True
        elif written == "-G" or written == "--get":
            method = method or "GET"
        elif written in ("-I", "--head"):
            method = method or "HEAD"
        candidate = value if flag == "--url" else (argument if value is None else None)
        if candidate is not None:
            joined = (
                flag == "--url" and value is argument
            )  # --url=...: its text is what follows the `=`
            url = (
                (None if _expansions(candidate) else said)
                if joined
                else bindings.resolve_literal(candidate)
            )
            if url is not None and url.startswith(("https://", "http://")):
                urls.append(url)
            elif (
                url is None
                and _expansions(candidate)
                and (said if joined else _text(candidate)).lstrip('"').startswith(("$", "http"))
            ):
                computed = True
        index += 1
    if not given:
        return
    method = method or ("POST" if data else "GET")
    place = _place(urls[0], None) if len(urls) == 1 else None
    line = script.line(command)
    if place is None:
        reason = (
            "the URL is computed"
            if computed or len(urls) == 1
            else ("more than one URL is written" if urls else "no URL is written")
        )
        script.facts.unresolved.add(
            Unresolved(script.rel, line, READER_KEY, reason, bounded(f"{given[0][0]} ..."))
        )
        return
    target = endpoint(method, place[0], place[1])
    source = file_node(script.rel)
    for how, value, said in given:
        at = script.line(value)
        embedded_stores = _embedded_store_entries(value)
        for entry in embedded_stores:
            src_id = script.facts.node(entry)
            script.facts.edge(
                Edge(src_id, script.facts.node(target), "sent-to", "", attrs(through=how)),
                Evidence(
                    script.rel,
                    at,
                    READER_KEY,
                    bounded(f"{how} <{entry.id}> {method} {place[0]}{place[1]}"),
                ),
            )
        names = [
            (var_name, kind)
            for var_name, kind in (_name_of(expansion) for expansion in _direct_expansions(value))
            if var_name is not None
        ]
        if _note_unnamed(script, value, at, how) and not names:
            continue
        if not names and embedded_stores:
            continue
        if not names and _has_command_substitution(value):
            continue
        if not names and not _writes_key(said):
            continue  # nothing is written there: a workflow's `${{ secrets.X }}`, blanked before the shell reads it
        if not names:
            script.facts.node(source)
            script.facts.edge(
                Edge(source.id, script.facts.node(target), "value-in-code"),
                Evidence(
                    script.rel,
                    at,
                    READER_KEY,
                    bounded(f"{how} <a literal> {method} {place[0]}{place[1]}"),
                ),
            )
            continue
        for name, kind in names:
            if kind == "computed":
                script.facts.unresolved.add(
                    Unresolved(
                        script.rel,
                        at,
                        READER_KEY,
                        "the key is held in a variable the script makes",
                        bounded(f"{how} ${name}"),
                    )
                )
                continue
            resolved = bindings.resolve_key(script.repository, name)
            if not resolved:
                script.facts.unresolved.add(
                    Unresolved(
                        script.rel,
                        at,
                        READER_KEY,
                        "the key is held in a variable the script makes",
                        bounded(f"{how} ${name}"),
                    )
                )
                continue
            for src_node in resolved:
                read = script.facts.node(src_node)
                script.facts.edge(
                    Edge(read, script.facts.node(target), "sent-to", "", attrs(through=how)),
                    Evidence(
                        script.rel,
                        at,
                        READER_KEY,
                        bounded(f"{how} <${name}> {method} {place[0]}{place[1]}"),
                    ),
                )
    _on_host(script, target, line, f"{method} {place[0]}{place[1]}")


def _word(node: Syntax) -> str | None:
    """A word as the shell sees it when nothing in it is computed: `--secret-id="a b"` is one word of two parts."""
    if node.type == "concatenation":
        parts = [_literal(part) for part in node.named_children]
        return None if any(part is None for part in parts) else "".join(parts)  # type: ignore[arg-type]
    return _literal(node)


def _words(tool: str, arguments: list[Syntax]) -> tuple[list[object], dict[str, list[object]]]:
    """The positional words and each option's values, an argument the script computes as `_COMPUTED`; None for a word that ends the parse."""
    takes = _TOOL_OPTIONS[tool]
    positional: list[object] = []
    options: dict[str, list[object]] = {}
    index = 0
    while index < len(arguments):
        word = _word(arguments[index])
        first = (
            _literal(arguments[index].named_children[0])
            if word is None and arguments[index].type == "concatenation"
            else None
        )
        if first is not None and first.startswith("-") and "=" in first:
            # `--secret="$NAME"`: the option is written, and its value computed.
            options.setdefault(first.partition("=")[0], []).append(_COMPUTED)
            index += 1
            continue
        if isinstance(word, str) and word.startswith("-") and word != "-":
            name, equals, value = word.partition("=")
            if equals:
                options.setdefault(name, []).append(value)
            elif name in takes:
                values = options.setdefault(name, [])
                index += 1
                # `--names a b c` takes every word up to the next option.
                while index < len(arguments):
                    taken = _word(arguments[index])
                    if isinstance(taken, str) and taken.startswith("-"):
                        index -= 1
                        break
                    values.append(_COMPUTED if taken is None else taken)
                    index += 1
                    if name != "--names":
                        index -= 1
                        break
                index += 1
                continue
            index += 1
            continue
        positional.append(_COMPUTED if word is None else word)
        index += 1
    return positional, options


def _store_verb(tool: str, positional: list[object]) -> tuple[str, ...] | None:
    """The words of the operation a store's own tool reads by (`secretsmanager get-secret-value`), or None when it reads by none."""
    said = tuple(
        word for word in positional[: 4 if tool in ("gcloud", "az") else 3] if isinstance(word, str)
    )
    return next(
        (found[1:] for found in _READS if found[0] == tool and said[: len(found) - 1] == found[1:]),
        None,
    )


def _store_shown(
    tool: str,
    operation: tuple[str, ...],
    positional: list[object],
    options: dict[str, list[object]],
) -> str:
    """A store command as the reader understood it: the tool, its operation, and the entry it reads.

    Nothing else the command was written with is quoted. An argument the reader did not read — an endpoint
    URL, a profile, a header, an environment assignment — may hold a literal of the file's own, and no
    literal may reach the graph, an evidence line or an unresolved entry.

    Args:
        tool: The store's own tool, such as `aws`.
        operation: The words the reader read by, such as `secretsmanager get-secret-value`.
        positional: The words of the command that are not an option's value.
        options: Each option's values, a computed one as `_COMPUTED`.

    Returns:
        The tool, its operation, the words naming its entry, and the options that name it, bounded.
    """
    words = [
        scrubbed(word)
        for word in positional[len(operation) : len(operation) + _ENTRY_WORDS[tool]]
        if isinstance(word, str)
    ]
    for name, values in options.items():
        if name in _NAMING_OPTIONS[tool]:
            words += [f"{name}={scrubbed(value)}" for value in values if isinstance(value, str)]
    return bounded(" ".join([tool, *operation, *words]))


def _store_entries(
    tool: str, positional: list[object], options: dict[str, list[object]]
) -> list[Node] | str | None:
    """The entries one store tool's command reads, or why they cannot be told; None when it reads none."""
    verb = _store_verb(tool, positional)
    if verb is None:
        return None
    rest = positional[len(verb) :]

    def one(name: str) -> object:
        values = options.get(name, [])
        return values[-1] if values else None

    if tool == "aws" and verb[0] == "secretsmanager":
        secret_id = one("--secret-id")
        if secret_id is _COMPUTED:
            return "the secret id is computed"
        if not isinstance(secret_id, str) or not (
            _AWS_ID.fullmatch(secret_id) or _SM_ARN_WHOLE.fullmatch(secret_id)
        ):
            return "no secret id is written plainly"
        return [aws_secret(secret_id)]
    if tool == "aws":
        names = (
            options.get("--names", [])
            if verb[1] == "get-parameters"
            else options.get("--name", [])[-1:]
        )
        if any(name is _COMPUTED for name in names):
            return "a parameter's name is computed"
        found = [
            name.rsplit(":", 1)[0] if name.rsplit(":", 1)[-1].isdigit() else name
            for name in names
            if isinstance(name, str)
        ]
        if not found or not all(
            _SSM_NAME.fullmatch(name) and not name.startswith("-") for name in found
        ):
            return "no parameter is named plainly"
        return [aws_parameter(name) for name in found]
    if tool == "vault":
        path, mount = (rest[0] if rest else None), one("-mount") or one("--mount")
        field = one("-field") or one("--field")
        if path is _COMPUTED or mount is _COMPUTED or field is _COMPUTED:
            return "the path is computed"
        if (
            not isinstance(path, str)
            or not _VAULT_WORDS.fullmatch(path)
            or (mount and not _VAULT_WORDS.fullmatch(str(mount)))
            or (field and not _VAULT_WORDS.fullmatch(str(field)))
        ):
            return "no path is written plainly"
        key_field = str(field) if isinstance(field, str) else ""
        if verb[0] == "read":
            return [vault_path(path.strip("/"), key_field)]
        # `vault kv get PATH` takes the mount from the path's start, which the server says: a mount not written.
        return [vault_mount(str(mount).strip("/") if mount else "", path.strip("/"), key_field)]
    if tool == "gcloud":
        name, project = one("--secret"), one("--project")
        whole = rest[0] if verb[1] == "versions" and rest else rest[0] if rest else None
        if (
            verb[1] == "versions"
            and isinstance(whole, str)
            and (matched := GCP_NAME.fullmatch(whole)) is not None
            and name is None
        ):
            return [
                gcp_secret(
                    "" if matched["project"].startswith("$") else matched["project"],
                    matched["name"],
                    matched["location"] or "",
                )
            ]
        if verb[1] == "describe" or (whole is _COMPUTED and name is None):
            name = whole
        if name is _COMPUTED or project is _COMPUTED:
            return "the secret is computed"
        if (
            not isinstance(name, str)
            or not GCP_SECRET.fullmatch(name)
            or (project and not GCP_PROJECT.fullmatch(str(project)))
        ):
            return "no secret is named plainly"
        return [gcp_secret(str(project or ""), name)]
    if tool == "az":
        identifier, vault, name = one("--id"), one("--vault-name"), one("--name") or one("-n")
        if _COMPUTED in (identifier, vault, name):
            return "the secret is computed"
        if isinstance(identifier, str):
            uri = KV_URI.fullmatch(identifier.removesuffix("/"))
            return (
                [azure_secret(uri["vault"], uri["name"])]
                if uri
                else "the secret's id is not a Key Vault URI"
            )
        if (
            not isinstance(vault, str)
            or not isinstance(name, str)
            or not KV_NAME.fullmatch(name)
            or not re.fullmatch(r"[A-Za-z0-9-]{3,24}", vault)
        ):
            return "no vault and secret are named plainly"
        return [azure_secret(vault, name)]
    scope, key = [*rest, None, None][:2]
    if scope is _COMPUTED or key is _COMPUTED:
        return "the scope or the key is computed"
    if (
        not isinstance(scope, str)
        or not isinstance(key, str)
        or not _DATABRICKS_WORD.fullmatch(scope)
        or not _DATABRICKS_WORD.fullmatch(key)
    ):
        return "no scope and key are named plainly"
    return [databricks_secret(scope, key)]


def cloud_run_secrets(value: str, project: str) -> list[tuple[str, Node | None, str, str]]:
    """Each `NAME=SECRET:VERSION` of a Cloud Run deploy's secrets: (the pair, its secret or None, the name it binds, its version).

    Args:
        value: The `--set-secrets` value of a Cloud Run deploy.
        project: The project the deploy runs in.

    Returns:
        Each secret the deploy sets, as (the pair as written, its node or None, the variable it binds, its version).
    """
    found_all: list[tuple[str, Node | None, str, str]] = []
    # The action's own example puts `#` comments between the lines, and `{}` removes every secret: neither is a pair.
    for pair in (
        part.strip()
        for part in re.split(r"[,\n]", value)
        if part.strip() and not part.strip().startswith("#") and part.strip() != "{}"
    ):
        found = _SECRET_PAIR.fullmatch(pair)
        whole = GCP_NAME.fullmatch(found["secret"]) if found else None
        name = whole["name"] if whole else found["secret"] if found else ""
        where = (
            (whole["project"] if not whole["project"].startswith("$") else "") if whole else project
        )
        if (
            found is None
            or not GCP_SECRET.fullmatch(name)
            or (where and not GCP_PROJECT.fullmatch(where))
        ):
            found_all.append((pair, None, "", ""))
            continue
        bound = "" if found["target"].startswith("/") else found["target"]
        found_all.append(
            (
                pair,
                gcp_secret(where, name, whole["location"] or "" if whole else ""),
                bound,
                found["version"] or "",
            )
        )
    return found_all


def _cloud_run(
    script: _Script, command: Syntax, positional: list[object], options: dict[str, list[object]]
) -> bool:
    """A Cloud Run deploy's secrets: each variable it binds (`mentions`, with the name), and each file it mounts. False when it is no deploy."""
    said = tuple(word for word in positional[:3] if isinstance(word, str))
    verb = next((found for found in _CLOUD_RUN if said[: len(found)] == found), None)
    if verb is None:
        return False
    project = options.get("--project", [None])[-1]
    shown = _store_shown("gcloud", verb, positional, options)
    line = script.line(command)
    for value in options.get("--set-secrets", []) + options.get("--update-secrets", []):
        if value is _COMPUTED or project is _COMPUTED:
            script.facts.unresolved.add(
                Unresolved(script.rel, line, READER_STORE, "the secrets are computed", shown)
            )
            continue
        for pair, node, bound, version in cloud_run_secrets(str(value), str(project or "")):
            if node is None:
                script.facts.unresolved.add(
                    Unresolved(
                        script.rel,
                        line,
                        READER_STORE,
                        "a secret is not written NAME=SECRET:VERSION",
                        bounded(pair),
                    )
                )
                continue
            source = file_node(script.rel)
            script.facts.node(source)
            script.facts.edge(
                Edge(source.id, script.facts.node(node), "mentions", bound, attrs(version=version)),
                Evidence(script.rel, line, READER_STORE, bounded(f"{said[0]} {said[1]}: {pair}")),
            )
    return True


def _store_read(script: _Script, command: Syntax) -> None:
    """The entries a store's own tool reads: `aws secretsmanager get-secret-value`, `vault kv get`, and their kin."""
    tool = _text(command.child_by_field_name("name"))
    positional, options = _words(tool, _arguments(command))
    if tool == "gcloud" and _cloud_run(script, command, positional, options):
        return
    found = _store_entries(tool, positional, options)
    if found is None:
        return
    shown = _store_shown(tool, _store_verb(tool, positional) or (), positional, options)
    line = script.line(command)
    if isinstance(found, str):
        script.facts.unresolved.add(Unresolved(script.rel, line, READER_STORE, found, shown))
        return
    source = file_node(script.rel)
    script.facts.node(source)
    for node in found:
        script.facts.edge(
            Edge(source.id, script.facts.node(node), "reads"),
            Evidence(script.rel, line, READER_STORE, shown),
        )


def _writes_key(said: str) -> bool:
    """Whether a header's value, or a login, holds a key written out: more than a scheme's word (`Bearer`) and white space."""
    words = said.replace(":", " ").split()
    return bool(words[1:] if words and words[0].lower() in _SCHEMES else words)


def _exported(script: _Script, declaration: Syntax, bindings: _Bindings) -> None:
    """Each `export NAME=value` (or `declare -x NAME=value`) of a declaration: a place that sets NAME for what the script runs."""
    keyword = _text(declaration.children[0])
    flags = [_text(child) for child in declaration.named_children if child.type == "word"]
    if keyword != "export" and not (
        keyword in ("declare", "typeset")
        and any(flag.startswith("-") and "x" in flag for flag in flags)
    ):
        return
    _assigned(script, declaration, "export", bindings)
    # Bare `export NAME` of a variable previously assigned from a store read.
    for child in declaration.named_children:
        if child.type != "variable_name":
            continue
        name = _text(child)
        if not _ENV_NAME.fullmatch(name):
            continue
        for store_node in bindings.resolve_store_nodes_by_name(name):
            source = file_node(script.rel)
            script.facts.node(source)
            script.facts.edge(
                Edge(source.id, script.facts.node(store_node), "mentions", name),
                Evidence(
                    script.rel,
                    script.line(child),
                    READER_STORE,
                    bounded(f"export {name}=<store read>"),
                ),
            )


def _bound_store_entry(value: Syntax) -> Node | None:
    """If the command substitution `value` is `$(store-tool ...)` (optionally redirected or piped), return its single store entry."""
    if len(value.named_children) != 1:
        return None
    inner = value.named_children[0]
    if inner.type == "pipeline" and inner.named_children:
        inner = inner.named_children[0]
    if inner.type == "redirected_statement":
        body = inner.child_by_field_name("body")
        if body is None:
            return None
        inner = body
    if inner.type != "command":
        return None
    tool = _text(inner.child_by_field_name("name"))
    if tool not in STORE_TOOLS:
        return None
    positional, options = _words(tool, _arguments(inner))
    found = _store_entries(tool, positional, options)
    return found[0] if isinstance(found, list) and len(found) == 1 else None


def _assigned(script: _Script, node: Syntax, shown: str, bindings: _Bindings) -> None:
    """Each assignment directly under an export, or before a command: a place, with how its value is given."""
    for assignment in (
        child for child in node.named_children if child.type == "variable_assignment"
    ):
        target, value = (
            assignment.child_by_field_name("name"),
            assignment.child_by_field_name("value"),
        )
        name = _text(target) if target is not None and target.type == "variable_name" else ""
        if not _ENV_NAME.fullmatch(name):
            continue
        bound_nodes = bindings.resolve_store_nodes(value) if value is not None else []
        if bound_nodes:
            source = file_node(script.rel)
            script.facts.node(source)
            for bound in bound_nodes:
                script.facts.edge(
                    Edge(source.id, script.facts.node(bound), "mentions", name),
                    Evidence(
                        script.rel,
                        script.line(assignment),
                        READER_STORE,
                        bounded(f"{shown} {name}=<store read>"),
                    ),
                )
            continue
        if value is None or _literal(value) == "":
            how = "empty"
        elif _expansions(value):
            how = "handed-in"
        elif _literal(value) is None:
            how = "computed"
        else:
            how = "literal"
        evidence = Evidence(
            script.rel, script.line(assignment), READER_EXPORT, bounded(f"{shown} {name}=<{how}>")
        )
        script.facts.places.add(Place(script.repository, name, how, evidence))


def _for_later_steps(script: _Script, statement: Syntax, bindings: _Bindings) -> None:
    """The names a statement writes to `$GITHUB_ENV` with `echo` or `printf`, each a place that sets it for later steps."""
    body = statement.child_by_field_name("body")
    commands = (
        [body]
        if body is not None and body.type == "command"
        else [
            child
            for child in (body.named_children if body is not None else [])
            if child.type == "command"
        ]
    )
    for command in commands:
        arguments = [
            argument for argument in _arguments(command) if not _text(argument).startswith("-")
        ]
        if _text(command.child_by_field_name("name")) not in ("echo", "printf") or not arguments:
            continue
        found = _SETS_FOR_LATER.match(_text(arguments[0]))
        if found is not None:
            var_name = found[1]
            evidence = Evidence(
                script.rel,
                script.line(command),
                READER_PLACE,
                bounded(f"{var_name}=<for later steps>"),
            )
            script.facts.places.add(Place(script.repository, var_name, "for-later-steps", evidence))
            for arg in arguments:
                for store_node in bindings.resolve_store_nodes(arg):
                    source = file_node(script.rel)
                    script.facts.node(source)
                    script.facts.edge(
                        Edge(source.id, script.facts.node(store_node), "mentions", var_name),
                        Evidence(
                            script.rel,
                            script.line(command),
                            READER_STORE,
                            bounded(f"{var_name}=<store read>"),
                        ),
                    )


def _read_tree(script: _Script, data: bytes) -> None:
    root = Parser(_BASH).parse(data).root_node
    if root.has_error:
        script.facts.notes.add(
            Note(
                script.rel,
                "shell-partly-parsed",
                "the parser did not accept all of it; read where it recovered",
            )
        )
    made = _made(root)
    bindings = _collect_bindings(root, made)
    _reads(script, root, made)
    work: list[tuple[Syntax, int]] = [(root, 0)]
    while work:
        node, depth = work.pop()
        if depth > MAX_DEPTH:
            continue
        work.extend((child, depth + 1) for child in node.named_children)
        if node.type == "command":
            cmd_name = _text(node.child_by_field_name("name"))
            if cmd_name in ("source", "."):
                args = _arguments(node)
                first_arg = _literal(args[0]) if args else None
                if first_arg and is_dotenv(first_arg):
                    script.facts.local_env_loaders.setdefault(script.repository, set()).add(
                        Evidence(script.rel, script.line(node), READER, "source .env")
                    )
            elif cmd_name == "curl":
                _curl(script, node, made, bindings)
            elif cmd_name == "wget":
                _wget(script, node, bindings)
            elif cmd_name in ("http", "https"):
                _httpie(script, node, bindings)
            elif cmd_name in _CLI_SINKS:
                _cli_sink(script, node, bindings)
            if cmd_name in STORE_TOOLS:
                _store_read(script, node)
            if cmd_name not in ("echo", "printf"):
                _url_creds(script, node, bindings)
            if (
                node.child_by_field_name("name") is not None
            ):  # pragma: no branch - a command is named
                _cmd_env_sinks(script, node, bindings)
                _assigned(script, node, "for one command:", bindings)
        if node.type == "declaration_command":
            _exported(script, node, bindings)
        if node.type == "redirected_statement" and any(
            redirect.type == "file_redirect"
            and _GITHUB_ENV.fullmatch(_text(redirect.child_by_field_name("destination")))
            for redirect in node.children_by_field_name("redirect")
        ):
            _for_later_steps(script, node, bindings)


def read(
    rel: str, text: str, repository: str, facts: Facts, first_line: int = 1, one_line: bool = False
) -> None:
    """Parse a shell script or workflow `run:` block on a dedicated stack.

    Args:
        rel: Repository-relative POSIX path to the script or workflow file.
        text: Shell script source text.
        repository: Repository identifier owning `rel`.
        facts: Shared `Facts` accumulator mutated with reads, sends, and notes.
        first_line: 1-based starting line in `rel` (greater than 1 for workflow `run:` blocks).
        one_line: When `True`, attributes all findings to `first_line` (for folded YAML scalars).
    """
    data = text.encode("utf-8")
    megabyte = 1024 * 1024
    stack = max(MIN_STACK_BYTES, -(-len(data) * STACK_BYTES_PER_INPUT_BYTE // megabyte) * megabyte)
    script = _Script(rel, repository, facts, first_line, one_line)
    if not _on_own_stack(stack, lambda: _read_tree(script, data)):
        facts.notes.add(
            Note(rel, "shell-not-parsed", "no thread with a large enough stack could be started")
        )
