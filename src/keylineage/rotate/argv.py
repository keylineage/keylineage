"""The command lines a plan may give `vault`, `databricks`, `az`, `gcloud` and `pc`: each command and its options.

A plan read back is a file like any other, and an option added to one of its commands can send what the step carries
elsewhere, or write it to a file, while the approver reads past one word among many (the argv audit of 2026-12-05,
Low 3):

- databricks `--log-file F --log-level debug` writes the request, and its answer, to F.
- gcloud `--log-http` writes every answer, a new key's private key too, to its log files: the flag comes before
  `CLOUDSDK_CORE_LOG_HTTP`, which keylineage sets to `false`. `--flags-file` could add it from a file.
- pc `api-key create --store` keeps the new key in pc's own state.
- vault, given a second `-address` and `-agent-address`, sends its token to that server: Go's flag package takes the
  last of a repeated flag.
- az takes the unique start of any option of the command (`--key` for `--key-id`, `--key-name` or `--keyvault`), and
  reads a word that starts with `@` (or a value after `NAME=@`) from that file, or from its input for `@-` (the review
  of #31).

So each command is given only the words keylineage writes for it: its path, the names it takes, and then only the
options keylineage gives that command, each at most once, each spaced value not starting with `-`; no other word at
all. Short forms (`-p`), the start of an option, `--option=value` where keylineage writes `--option value` and the
reverse are on no list. Every vault command names its server, twice and the same, and its namespace; every databricks
command but `auth profiles` names the profile the plan was made with (`databricks_profile`), or none does. Checked for
every step and undo when a plan is read back (`plan.from_document`), and again once an earlier step's values are filled
in (`run._filled`).

The lists hold what makes a key (`pc api-key create`, `databricks tokens create`, `gcloud ... keys create -`, az's
`credential reset`, `keys renew` and `keys regenerate`), what reads, and what deletes. A store's writer, the last
program of a step that carries a value from another (`vault kv patch`, `databricks secrets put-secret`, `az keyvault
secret set`), is on none: it is compared whole against what `stores.Store.put` writes, from that one source, so no
second list of writers is kept here. `aws` and `gh` are checked by rules of their own; `curl` and `kubectl` are matched
whole (`http.refusal`, `kubectl.refusal`).
"""

from __future__ import annotations

from dataclasses import dataclass, field

import icontract

from ..model import bounded

# Each vault command names these, once each: its server, as the plan was made (both the same), and its namespace.
_VAULT_PINNED = ("-address", "-agent-address", "-namespace")
# The one databricks command that names no profile: it lists them.
_UNPROFILED = ("auth", "profiles")
# The options every vault command names, and those every az command that lists or prints may be given.
_VAULT = "-address -agent-address -namespace"
_AZ_LIST = "--query --output"
# The paths of the commands that write a store (`stores.Store.put`), each first in its command: only such a command,
# ending a step that carries a value, is left to the writer's own check (#29 compares it whole). aws and gh are ruled
# elsewhere, and pass here as their own.
WRITERS = (
    ("vault", "kv", "patch"),
    ("databricks", "secrets", "put-secret"),
    ("az", "keyvault", "secret", "set"),
    ("aws", "secretsmanager", "put-secret-value"),
    ("aws", "secretsmanager", "create-secret"),
    ("aws", "ssm", "put-parameter"),
    ("gcloud", "secrets", "versions", "add"),
    ("gh", "secret", "set"),
)


@dataclass(frozen=True)
class Command:
    """What one command of a tool may be given after its path.

    Attributes:
        names: How many words follow the path before any option (an id, a service account), none starting with `-`.
        valued: The options that take a value.
        flags: The options that take none.
        after: For a tool whose options end with `--`, how many words follow it (the path).
    """

    names: int = 0
    valued: frozenset[str] = field(default_factory=frozenset)
    flags: frozenset[str] = field(default_factory=frozenset)
    after: int = 0


def _command(valued: str = "", flags: str = "", names: int = 0, after: int = 0) -> Command:
    return Command(names, frozenset(valued.split()), frozenset(flags.split()), after)


@dataclass(frozen=True)
class Rules:
    """What one tool may be given.

    Attributes:
        commands: Each command, as its words, and what may follow them.
        joined: Whether a value is joined to its option (`-mount=secret`, gcloud's `--project=P`) rather than the next
            word (`--name key`).
        ends: Whether the options end with `--` (vault).
    """

    commands: dict[tuple[str, ...], Command]
    joined: bool = False
    ends: bool = False


RULES: dict[str, Rules] = {
    # `--` ends the options; what follows is the secret's path.
    "vault": Rules(
        commands={
            ("read",): _command(f"{_VAULT} -field", after=1),
            ("kv", "get"): _command(f"{_VAULT} -mount -field", after=1),
            ("kv", "delete"): _command(f"{_VAULT} -mount", after=1),
        },
        joined=True,
        ends=True,
    ),
    # Cobra reads an option anywhere on the line, so no word that names a token starts with `-`.
    "databricks": Rules(
        commands={
            ("auth", "profiles"): _command("--output", "--skip-validate"),
            ("current-user", "me"): _command("--output --profile"),
            ("tokens", "list"): _command("--output --profile"),
            ("tokens", "create"): _command("--comment --lifetime-seconds --output --profile"),
            ("tokens", "delete"): _command("--profile", names=1),
        }
    ),
    # Each command's own options, named whole: az takes the start of any option the command has.
    "az": Rules(
        commands={
            ("account", "show"): _command(_AZ_LIST),
            ("cloud", "show"): _command(_AZ_LIST),
            ("ad", "app", "show"): _command(f"--id {_AZ_LIST}"),
            ("ad", "sp", "show"): _command(f"--id {_AZ_LIST}"),
            ("ad", "app", "credential", "list"): _command(f"--id {_AZ_LIST}"),
            ("ad", "app", "credential", "reset"): _command(
                f"--id --display-name --years {_AZ_LIST}", "--append"
            ),
            ("ad", "app", "credential", "delete"): _command("--id --key-id"),
            ("keyvault", "secret", "show"): _command(f"--vault-name --name {_AZ_LIST}"),
            ("keyvault", "secret", "list"): _command(f"--subscription --vault-name {_AZ_LIST}"),
            ("keyvault", "secret", "delete"): _command(
                "--subscription --vault-name --name --output"
            ),
            ("storage", "account", "keys", "list"): _command(
                f"--resource-group --account-name {_AZ_LIST}"
            ),
            ("storage", "account", "keys", "renew"): _command(
                f"--resource-group --account-name --key {_AZ_LIST}"
            ),
            ("cognitiveservices", "account", "keys", "list"): _command(
                f"--resource-group --name {_AZ_LIST}"
            ),
            ("cognitiveservices", "account", "keys", "regenerate"): _command(
                f"--resource-group --name --key-name {_AZ_LIST}"
            ),
        }
    ),
    # `keys create -` writes the key to standard output: `-` is a word of the command, not an option.
    "gcloud": Rules(
        commands={
            ("config", "get-value", "account"): _command(),
            ("config", "get-value", "auth/impersonate_service_account"): _command(),
            ("iam", "service-accounts", "describe"): _command("--project --format", names=1),
            ("iam", "service-accounts", "keys", "list"): _command(
                "--iam-account --managed-by --project --filter --format"
            ),
            ("iam", "service-accounts", "keys", "create", "-"): _command(
                "--iam-account --key-file-type --project"
            ),
            ("iam", "service-accounts", "keys", "delete"): _command(
                "--iam-account --project", "--quiet", names=1
            ),
            ("iam", "service-accounts", "keys", "disable"): _command(
                "--iam-account --project", names=1
            ),
            ("secrets", "versions", "access", "latest"): _command("--secret --project --location"),
        },
        joined=True,
    ),
    "pc": Rules(
        commands={
            ("auth", "whoami"): _command("", "--json"),
            ("project", "describe"): _command("--id", "--json"),
            ("api-key", "create"): _command("--id --name --roles", "--json"),
            ("api-key", "describe"): _command("--id", "--json"),
            ("api-key", "list"): _command("--id", "--json"),
            ("api-key", "delete"): _command("--id", "--json"),
        }
    ),
}


def _unknown(tool: str, rules: Rules, words: tuple[str, ...]) -> str:
    """Why a command's words are none of its tool's commands: the words up to the first that leaves them all."""
    known = 0
    while known < len(words) and any(
        path[: known + 1] == words[: known + 1] for path in rules.commands
    ):
        known += 1
    return (
        f"{bounded(' '.join((tool, *words[: known + 1])))} is not a command keylineage gives {tool}"
    )


def tool_refusal(command: tuple[str, ...], profile: str | None = None) -> str:
    """Why a command is not one keylineage gives its tool; empty when it is, or when its tool is not one ruled here.

    Args:
        command: A command, with its program first.
        profile: The Databricks profile the plan was made with (`""` for none), which every databricks command but
            `auth profiles` names; not looked at when None.

    Returns:
        Why it is refused, or an empty string.
    """
    rules = RULES.get(command[0])
    if rules is None:
        return ""
    tool, words = command[0], command[1:]
    if tool == "az":
        # az reads such a word from a file, or from its input (`@-`), before it parses the line.
        found = next((word for word in words if word.startswith("@") or "=@" in word), None)
        if found is not None:
            return f"az reads {bounded(found)} from a file or its input: no word keylineage gives az starts with @ or holds =@"
    path = max((p for p in rules.commands if words[: len(p)] == p), key=len, default=None)
    if path is None:
        return _unknown(tool, rules, words)
    said = f"{tool} {' '.join(path)}"
    rule = rules.commands[path]
    rest = list(words[len(path) :])
    if len(rest) < rule.names or any(word.startswith("-") for word in rest[: rule.names]):
        return f"{said} is given {rule.names} name{'s' if rule.names != 1 else ''}, none starting with -"
    rest = rest[rule.names :]
    given: dict[str, str] = {}
    ended = False
    while rest:
        word = rest.pop(0)
        if rules.ends and word == "--":
            ended = True
            break
        name, joined, value = word.partition("=") if rules.joined else (word, "", "")
        if name in rule.flags and not joined:
            value = ""
        elif name in rule.valued and rules.joined:
            if not joined:
                return f"{name} takes its value after = ({name}=VALUE)"
        elif name in rule.valued:
            if not rest:
                return f"{name} is given no value"
            value = rest.pop(0)
            if value.startswith("-"):
                return f"the value of {name} starts with -"
        elif rules.ends and not word.startswith("-"):
            return f"-- is missing before {bounded(word)}: {tool}'s options end with --"
        else:
            return f"{bounded(word)} is not an option keylineage gives {said}"
        if name in given:
            return f"{name} is given more than once"
        given[name] = value
    if rules.ends:
        if not ended:
            return f"{tool}'s options are not ended with --"
        if len(rest) != rule.after:
            return f"after --, {said} is given its path, and nothing else"
    if tool == "vault":
        missing = [pinned for pinned in _VAULT_PINNED if pinned not in given]
        if missing:
            return f"a vault command names its server and its namespace: {' and '.join(missing)} not given"
        if not given["-address"] or given["-address"] != given["-agent-address"]:
            return "-address and -agent-address name no server, or different servers"
    if (
        tool == "databricks"
        and profile is not None
        and path != _UNPROFILED
        and given.get("--profile", "") != profile
    ):
        made = f"the profile {profile}" if profile else "no profile"
        return f"{said} names the profile its plan was made with, {made}"
    return ""


def writes_a_store(command: tuple[str, ...]) -> bool:
    """Whether a command starts with a store writer's path, nothing before it (`WRITERS`).

    Args:
        command: A command, with its program first.

    Returns:
        True when its first words are a writer's.
    """
    return any(command[: len(path)] == path for path in WRITERS)


@icontract.ensure(
    lambda pipeline, result: (
        (result[0] == -1 and result[1] == "")
        or (0 <= result[0] < len(pipeline) and bool(result[1]))
    )
)
def refused_at(
    pipeline: tuple[tuple[str, ...], ...], carries_secret: bool, profile: str | None = None
) -> tuple[int, str]:
    """The first of a step's commands that is not one keylineage gives its tool, and why.

    The last program of a step that carries a value from another is left out only when its first words are a store
    writer's path (`WRITERS`), compared whole against what `stores.Store.put` writes: anything else there is checked
    as written first, a create moved there or one with an option before its path too.

    Args:
        pipeline: The step's commands.
        carries_secret: Whether the step carries a value from its first program to its last.
        profile: The Databricks profile the plan was made with (`""` for none); not looked at when None.

    Returns:
        Its place in the pipeline and why, or (-1, "") when every command is one keylineage gives.
    """
    last = len(pipeline) - 1
    for at, command in enumerate(pipeline):
        if carries_secret and at == last and at > 0 and writes_a_store(command):
            continue
        why = tool_refusal(command, profile)
        if why and writes_a_store(command):
            why += ": a store's writer may only end a step that carries a value"
        if why:
            return at, why
    return -1, ""


@icontract.ensure(
    lambda pipeline, carries_secret, profile, result: (
        bool(result) == (refused_at(pipeline, carries_secret, profile)[0] >= 0)
    )
)
def refusal(
    pipeline: tuple[tuple[str, ...], ...], carries_secret: bool, profile: str | None = None
) -> str:
    """Why a step's commands are not ones keylineage gives their tools; empty when they are (`refused_at`).

    Args:
        pipeline: The step's commands.
        carries_secret: Whether the step carries a value from its first program to its last.
        profile: The Databricks profile the plan was made with (`""` for none); not looked at when None.

    Returns:
        Why the first command refused is, or an empty string.
    """
    return refused_at(pipeline, carries_secret, profile)[1]
