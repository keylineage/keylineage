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
- **Keys sent.** `curl` given `-H` or `--header` with a header that carries a key (`Authorization`,
  `X-Api-Key` and the other names the Python reader knows), or `-u`/`--user`: each environment
  variable read in it is sent to the URL the command writes out in full (`https://HOST/PATH`, the query
  left out). The method is `-X`/`--request`, else POST when data is sent, else GET. A URL with a
  computed part is listed as unresolved, as is a key held in a variable the script makes. A header
  written out with no variable in it is a key in the script: its place is recorded, and nothing of it.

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
arithmetic (`$((N + 1))`), `${!NAME}` (the name is computed, and listed so), and `docker login`.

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
    vault_mount,
    vault_path,
)
from ..walk import is_dotenv
from .javascript import MIN_STACK_BYTES, STACK_BYTES_PER_INPUT_BYTE, _on_own_stack
from .python import _ENV_NAME, _place, endpoint, env, is_key_header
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


def _curl(script: _Script, command: Syntax, made: set[str]) -> None:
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
            header = said.split(":", 1)[0].strip().lower()
            if is_key_header(header):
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
            url = (None if _expansions(candidate) else said) if joined else _literal(candidate)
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
        names = [
            (var_name, kind)
            for var_name, kind in (_name_of(expansion) for expansion in _expansions(value))
            if var_name is not None
        ]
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
            if kind == "computed" or name in made or name in SHELL_OWN:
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
            read = script.facts.node(env(script.repository, name))
            script.facts.edge(
                Edge(read, script.facts.node(target), "sent-to", "", attrs(through=how)),
                Evidence(
                    script.rel,
                    at,
                    READER_KEY,
                    bounded(f"{how} <${name}> {method} {place[0]}{place[1]}"),
                ),
            )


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


def _store_entries(
    tool: str, positional: list[object], options: dict[str, list[object]]
) -> list[Node] | str | None:
    """The entries one store tool's command reads, or why they cannot be told; None when it reads none."""
    said = tuple(
        word for word in positional[: 4 if tool in ("gcloud", "az") else 3] if isinstance(word, str)
    )
    verb = next(
        (found for found in _READS if found[0] == tool and said[: len(found) - 1] == found[1:]),
        None,
    )
    if verb is None:
        return None
    rest = positional[len(verb) - 1 :]

    def one(name: str) -> object:
        values = options.get(name, [])
        return values[-1] if values else None

    if tool == "aws" and verb[1] == "secretsmanager":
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
            if verb[2] == "get-parameters"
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
        if verb[1] == "read":
            return [vault_path(path.strip("/"), key_field)]
        # `vault kv get PATH` takes the mount from the path's start, which the server says: a mount not written.
        return [vault_mount(str(mount).strip("/") if mount else "", path.strip("/"), key_field)]
    if tool == "gcloud":
        name, project = one("--secret"), one("--project")
        whole = rest[0] if verb[2] == "versions" and rest else rest[0] if rest else None
        if (
            verb[2] == "versions"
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
        if verb[2] == "describe" or (whole is _COMPUTED and name is None):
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
    if not any(said[: len(verb)] == verb for verb in _CLOUD_RUN):
        return False
    project = options.get("--project", [None])[-1]
    shown = bounded(
        " ".join(
            _text(part) for part in [command.child_by_field_name("name"), *_arguments(command)]
        )
    )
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
    shown = bounded(
        " ".join(
            _text(part) for part in [command.child_by_field_name("name"), *_arguments(command)]
        )
    )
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


def _exported(script: _Script, declaration: Syntax) -> None:
    """Each `export NAME=value` (or `declare -x NAME=value`) of a declaration: a place that sets NAME for what the script runs."""
    keyword = _text(declaration.children[0])
    flags = [_text(child) for child in declaration.named_children if child.type == "word"]
    if keyword != "export" and not (
        keyword in ("declare", "typeset")
        and any(flag.startswith("-") and "x" in flag for flag in flags)
    ):
        return
    _assigned(script, declaration, "export")


def _bound_store_entry(value: Syntax | None) -> Node | None:
    """If `value` is `$(store-tool ...)` (optionally quoted or piped), return its single store entry."""
    if value is None:
        return None
    if (
        value.type == "string"
        and len(value.named_children) == 1
        and value.named_children[0].type == "command_substitution"
    ):
        value = value.named_children[0]
    if value.type != "command_substitution" or len(value.named_children) != 1:
        return None
    inner = value.named_children[0]
    if inner.type == "pipeline" and inner.named_children:
        inner = inner.named_children[0]
    if inner.type != "command":
        return None
    tool = _text(inner.child_by_field_name("name"))
    if tool not in STORE_TOOLS:
        return None
    positional, options = _words(tool, _arguments(inner))
    found = _store_entries(tool, positional, options)
    return found[0] if isinstance(found, list) and len(found) == 1 else None


def _assigned(script: _Script, node: Syntax, shown: str) -> None:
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
        bound = _bound_store_entry(value)
        if bound is not None:
            source = file_node(script.rel)
            script.facts.node(source)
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


def _for_later_steps(script: _Script, statement: Syntax) -> None:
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
            evidence = Evidence(
                script.rel,
                script.line(command),
                READER_PLACE,
                bounded(f"{found[1]}=<for later steps>"),
            )
            script.facts.places.add(Place(script.repository, found[1], "for-later-steps", evidence))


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
    _reads(script, root, made)
    work: list[tuple[Syntax, int]] = [(root, 0)]
    while work:
        node, depth = work.pop()
        if depth > MAX_DEPTH:
            continue
        work.extend((child, depth + 1) for child in node.named_children)
        if node.type == "command" and _text(node.child_by_field_name("name")) in ("source", "."):
            args = _arguments(node)
            first_arg = _literal(args[0]) if args else None
            if first_arg and is_dotenv(first_arg):
                script.facts.local_env_loaders.setdefault(script.repository, set()).add(
                    Evidence(script.rel, script.line(node), READER, "source .env")
                )
        if node.type == "command" and _text(node.child_by_field_name("name")) == "curl":
            _curl(script, node, made)
        if node.type == "command" and _text(node.child_by_field_name("name")) in STORE_TOOLS:
            _store_read(script, node)
        if node.type == "declaration_command":
            _exported(script, node)
        if node.type == "command" and node.child_by_field_name("name") is not None:
            _assigned(script, node, "for one command:")
        if node.type == "redirected_statement" and any(
            redirect.type == "file_redirect"
            and _GITHUB_ENV.fullmatch(_text(redirect.child_by_field_name("destination")))
            for redirect in node.children_by_field_name("redirect")
        ):
            _for_later_steps(script, node)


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
