"""The command lines a plan may give `vault`, `databricks`, `az`, `gcloud` and `pc`: each tool's commands and options.

A plan read back is a file like any other, and an option added to one of its commands can send what the step carries
elsewhere, or write it to a file, while the approver reads past one word among many (the argv audit of 2026-12-05,
Low 3):

- vault, given a second `-address` and `-agent-address`, sends its token and the value to that server: Go's flag
  package takes the last of a repeated flag.
- databricks `--log-file F --log-level debug` writes the request, the value in it, to F.
- gcloud `--log-http` writes every answer, a new key's private key too, to its log files: the flag comes before
  `CLOUDSDK_CORE_LOG_HTTP`, which keylineage sets to `false`. `--flags-file` could add it from a file.
- az, given a second `--vault-name` or `--subscription`, writes the value to the last one named.
- pc `api-key create --store` keeps the new key in pc's own state.

So each tool is given only the commands keylineage writes, each followed by the words it names and then only options
keylineage gives that tool, each at most once, each value not starting with `-`; no other word starts with `-`. Short
forms (`-p`, `-o`), abbreviations and `--option=value` where keylineage writes `--option value` are not on any list.
Applied to every step and undo when a plan is read back (`plan._allowed_programs`), and again to each command once an
earlier step's values are filled in (`run._filled`).

The lists hold what makes a key (`pc api-key create`, `databricks tokens create`, `gcloud ... keys create -`, az's
`credential reset`, `keys renew` and `keys regenerate`), what reads, and what deletes. A store's writer, the last
program of a step that carries a value from another (`vault kv patch`, `databricks secrets put-secret`, `az keyvault
secret set`), is on none: it is compared whole against what `stores.Store.put` writes, from that one source, so no
second list of writers is kept here. `aws` and `gh` are checked by rules of their own; `curl` and `kubectl` are matched
whole (`http.refusal`, `kubectl.refusal`).
"""

from __future__ import annotations

from dataclasses import dataclass

from ..model import bounded

# Each vault command names these, once each: its server, as the plan was made (both the same), and its namespace.
_VAULT_PINNED = ("-address", "-agent-address", "-namespace")


@dataclass(frozen=True)
class Rules:
    """What one tool may be given.

    Attributes:
        paths: Each command, as its words, with how many words follow it before any option (an id, a scope and key).
        valued: The options that take a value.
        flags: The options that take none.
        joined: Whether a value is joined to its option (`-mount=secret`, gcloud's `--project=P`) rather than the next
            word (`--name key`).
        ends: Whether the options end with `--`, after which only the command's own words follow (vault): how many,
            by the command, in `after`.
        after: For a tool whose options end with `--`, how many words follow it, by command.
    """

    paths: dict[tuple[str, ...], int]
    valued: frozenset[str]
    flags: frozenset[str] = frozenset()
    joined: bool = False
    ends: bool = False
    after: dict[tuple[str, ...], int] | None = None


RULES: dict[str, Rules] = {
    # Every vault command names its server twice and its namespace: the three, each once, are required, so none can be
    # given again. `--` ends the options; what follows is the secret's path.
    "vault": Rules(
        paths={("read",): 0, ("kv", "get"): 0, ("kv", "delete"): 0},
        valued=frozenset({"-address", "-agent-address", "-namespace", "-mount", "-field"}),
        joined=True,
        ends=True,
        after={("read",): 1, ("kv", "get"): 1, ("kv", "delete"): 1},
    ),
    # Cobra reads an option anywhere on the line, so no word that names a scope, a key or a token starts with `-`.
    "databricks": Rules(
        paths={
            ("auth", "profiles"): 0,
            ("current-user", "me"): 0,
            ("tokens", "list"): 0,
            ("tokens", "create"): 0,
            ("tokens", "delete"): 1,
        },
        valued=frozenset({"--output", "--profile", "--comment", "--lifetime-seconds"}),
        flags=frozenset({"--skip-validate"}),
    ),
    "az": Rules(
        paths={
            ("account", "show"): 0,
            ("ad", "app", "credential", "list"): 0,
            ("ad", "app", "credential", "reset"): 0,
            ("ad", "app", "credential", "delete"): 0,
            ("keyvault", "secret", "show"): 0,
            ("keyvault", "secret", "list"): 0,
            ("keyvault", "secret", "delete"): 0,
            ("storage", "account", "keys", "list"): 0,
            ("storage", "account", "keys", "renew"): 0,
            ("cognitiveservices", "account", "keys", "list"): 0,
            ("cognitiveservices", "account", "keys", "regenerate"): 0,
        },
        valued=frozenset(
            {
                "--account-name",
                "--display-name",
                "--id",
                "--key",
                "--key-id",
                "--key-name",
                "--name",
                "--output",
                "--query",
                "--resource-group",
                "--subscription",
                "--vault-name",
                "--years",
            }
        ),
        flags=frozenset({"--append"}),
    ),
    # `keys create -` writes the key to standard output: `-` is a word of the command, not an option.
    "gcloud": Rules(
        paths={
            ("config", "get-value", "account"): 0,
            ("config", "get-value", "auth/impersonate_service_account"): 0,
            ("iam", "service-accounts", "describe"): 1,
            ("iam", "service-accounts", "keys", "list"): 0,
            ("iam", "service-accounts", "keys", "create", "-"): 0,
            ("iam", "service-accounts", "keys", "delete"): 1,
            ("iam", "service-accounts", "keys", "disable"): 1,
        },
        valued=frozenset(
            {
                "--filter",
                "--format",
                "--iam-account",
                "--key-file-type",
                "--managed-by",
                "--project",
            }
        ),
        flags=frozenset({"--quiet"}),
        joined=True,
    ),
    "pc": Rules(
        paths={
            ("auth", "whoami"): 0,
            ("project", "describe"): 0,
            ("api-key", "create"): 0,
            ("api-key", "describe"): 0,
            ("api-key", "list"): 0,
            ("api-key", "delete"): 0,
        },
        valued=frozenset({"--id", "--name", "--roles"}),
        flags=frozenset({"--json"}),
    ),
}


def tool_refusal(command: tuple[str, ...]) -> str:
    """Why a command is not one keylineage gives its tool; empty when it is, or when its tool is not one ruled here.

    Args:
        command: A command, with its program first.

    Returns:
        Why it is refused, or an empty string.
    """
    rules = RULES.get(command[0])
    if rules is None:
        return ""
    tool, words = command[0], command[1:]
    path = max((p for p in rules.paths if words[: len(p)] == p), key=len, default=None)
    if path is None:
        return f"{bounded(' '.join(command[:4]))} is not a command keylineage gives {tool}"
    named = rules.paths[path]
    rest = list(words[len(path) :])
    if len(rest) < named or any(word.startswith("-") for word in rest[:named]):
        return f"{tool} {' '.join(path)} is given {named} name{'s' if named != 1 else ''}, none starting with -"
    rest = rest[named:]
    given: dict[str, str] = {}
    while rest:
        word = rest.pop(0)
        if rules.ends and word == "--":
            break
        name, joined, value = word.partition("=") if rules.joined else (word, "", "")
        if name in rules.flags and not joined:
            value = ""
        elif name in rules.valued and (joined if rules.joined else rest):
            value = value if rules.joined else rest.pop(0)
            if value.startswith("-"):
                return f"the value of {name} starts with -"
        else:
            return f"{bounded(word)} is not an option keylineage gives {tool} {' '.join(path)}"
        if name in given:
            return f"{name} is given more than once"
        given[name] = value
    else:
        if rules.ends:
            return f"{tool}'s options are not ended with --"
    if rules.ends:
        wanted = (rules.after or {})[path]
        if len(rest) != wanted:
            return f"after --, {tool} {' '.join(path)} is given its path, and nothing else"
    if tool == "vault":
        if any(pinned not in given for pinned in _VAULT_PINNED):
            return (
                "a vault command names its server (-address and -agent-address) and its namespace"
            )
        if given["-address"] != given["-agent-address"]:
            return "-address and -agent-address name other servers"
    return ""


def refusal(pipeline: tuple[tuple[str, ...], ...], carries_secret: bool) -> str:
    """Why a step's commands are not ones keylineage gives their tools; empty when they are.

    The store's writer, the last program of a step that carries a value from another, is not looked at here: it is
    compared whole against what `stores.Store.put` writes.

    Args:
        pipeline: The step's commands.
        carries_secret: Whether the step carries a value from its first program to its last.

    Returns:
        Why the first command refused is, or an empty string.
    """
    checked = pipeline[:-1] if carries_secret and len(pipeline) > 1 else pipeline
    return next((why for command in checked if (why := tool_refusal(command))), "")
