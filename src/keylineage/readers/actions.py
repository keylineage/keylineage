"""GitHub Actions workflows: which secret each workflow names, where it hands it, and which action receives it.

A workflow is a file directly under the `.github/workflows/` folder at the top of its
repository, with a `.yml` or `.yaml` name: GitHub runs no other. One deeper in the tree (a
project vendored with its own workflows) never runs, and is not read. Every
`${{ ... }}` expression in a value of it is looked through for `secrets.NAME` and
`secrets['NAME']`. The value it stands in says how the secret is handed on:

- `env NAME`: under an `env:` of the workflow, a job or a step;
- `with INPUT`: an input of a step that `uses:` an action, and that action then receives it;
- `run`: written into a step's script;
- `passed as NAME`: under a job's `secrets:`, handed to a reusable workflow.

A value under the `env:` of the workflow, a job, a step or a job's container that is one whole
`${{ secrets.NAME }}` also sets that variable for the code the steps run: it is a binding of the
variable (`sets`), as a workload's `env` entry is. A service container's `env:` is the service's,
and binds nothing for the repository's code. Any other value under those `env:` is a place the
variable is set (`literal`, `empty`, or `computed` for any other expression), joined to the name
only where code reads it. GitHub uses the most specific of the workflow's, the job's and the
step's (read 2026-11-28, "Workflow syntax"); keylineage does not tell the levels apart, so two that
set one name differently are two places it is bound to.

A step's `run:` is a script, and is read as one (`readers/shell.py`) when Bash or `sh` runs it:
when the step, the job's `defaults` or the workflow's `defaults` state `bash`, `sh`, or a command
of either, or state nothing and the job's runner is not Windows (whose default shell is
PowerShell). A runner that is computed (`${{ matrix.os }}`) leaves the shell unknown, and the
script is not read. Each `${{ ... }}` in it is blanked first, keeping its lines, since GitHub
puts its value there before the shell runs.

What GitHub's documentation says (read 2026-11-27, docs.github.com: "Secrets" reference, "Using
secrets in GitHub Actions", "Reusable workflows", "Automatic token authentication"):

- A secret's name holds letters, digits and underscores, does not start with a digit or with
  `GITHUB_`, and is case insensitive: GitHub stores it in upper case. So a name is upper-cased here.
- `secrets.GITHUB_TOKEN` is the token GitHub makes for each run, not a stored secret. It is
  recorded, marked `automatic`, and never called missing or unused.
- Secrets cannot be referenced in `if:`, so no `if:` value is looked through.
- A reusable workflow gets only what its caller passes, by name or with `secrets: inherit`. In a
  workflow whose only trigger is `workflow_call`, what `secrets.NAME` means is its caller's: such
  a reference is marked `received`, and the linker keeps it as a reference to this repository's
  secret only where a workflow of the same repository calls this one with `secrets: inherit`.
  `secrets: inherit` to a workflow of another repository hands that workflow every secret of
  this one; it is not read, so this is unresolved.

A read that names no one secret (`toJSON(secrets)`, `secrets[matrix.key]`, or `secrets: inherit`
to another repository) is unresolved, and is recorded as one that may be of any secret of the
repository (`Facts.unnamed_secret_reads`), with the environment its job names: the linker then
calls none of the repository's stored secrets it may be dead (`link._apply_github`).

The workflow is composed to YAML nodes, never constructed, so each finding has its line, and a
comment is never read: an expression is looked for only inside the text of a value.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any

import yaml

from ..lines import LineIndex
from ..model import (
    Edge,
    Evidence,
    Facts,
    Node,
    Note,
    Place,
    TerraformRun,
    Unresolved,
    WorkflowEnv,
    WorkflowUsage,
    attrs,
    bounded,
    file_node,
    literal_shape,
)
from . import shell
from .k8s import child, compose, items, scalar
from .python import _ENV_NAME

READER = "github.actions-workflow"
# A command that runs Terraform or OpenTofu against a configuration, with what is written before its subcommand.
_TERRAFORM = re.compile(
    r"(?:^|[;&|(]\s*|\bthen\s+|\bdo\s+)(?:terraform|tofu)\b(?P<options>(?:\s+-[^\s;&|]+)*)\s+"
    r"(?:apply|plan|import|destroy|refresh)\b",
    re.MULTILINE,
)
_CHDIR = re.compile(r"-chdir=(?P<quote>[\"']?)(?P<path>[^\s\"';&|]+)(?P=quote)")
_ORGANISATION = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
_REPOSITORY_OWNER = re.compile(r"\$\{\{\s*github\.repository_owner\s*\}\}")

_EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_REFERENCE = re.compile(
    r"(?<![.\w'\"])secrets\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]*)|\[\s*'([^']*)'\s*\]|\[|\b)",
    re.IGNORECASE,
)
_ENV_REF = re.compile(
    r"(?<![.\w'\"])env\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]*)|\[\s*'([^']*)'\s*\])", re.IGNORECASE
)
_DYNAMIC_ENV = re.compile(r"\$\{!|\bprintenv\b")
_TRIVIAL_ACTIONS = (
    "actions/checkout",
    "actions/setup-",
    "actions/cache",
    "actions/upload-artifact",
    "actions/download-artifact",
)
_SAFE_SHELL_CMDS = frozenset(
    {
        ":",
        "true",
        "false",
        "echo",
        "printf",
        "test",
        "[",
        "[[",
        "cat",
        "ls",
        "mkdir",
        "cp",
        "mv",
        "rm",
        "touch",
        "cd",
        "pwd",
        "sleep",
        "date",
        "head",
        "tail",
        "wc",
        "sort",
        "uniq",
        "tr",
        "cut",
        "grep",
        "sed",
        "awk",
        "export",
        "set",
        "unset",
        "local",
        "return",
        "exit",
        "chmod",
        "ln",
        "basename",
        "dirname",
    }
)
_CMD_HEAD = re.compile(
    r"(?:^|[;&|\n])\s*(?:if|then|elif|else|do|while|until|!)?\s*([A-Za-z0-9_./:\[=-]+)"
)
SECRET_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}")
_STRING = re.compile(r"'(?:[^']|'')*'")
_INDEXED = re.compile(r"secrets\s*\[\s*$", re.IGNORECASE)


AUTOMATIC = "GITHUB_TOKEN"
_ACTION = re.compile(
    r"(?P<action>[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9_.-]{1,100}(?:/[A-Za-z0-9_./-]{1,200})?)@[A-Za-z0-9_.+/-]{1,200}"
)
_LOCAL_WORKFLOW = re.compile(r"\./\.github/workflows/[A-Za-z0-9_.-]{1,200}\.ya?ml")
_PLAIN = re.compile(r"[A-Za-z0-9_.-]{1,200}")
# A value that is one secret and nothing else: what a variable set to it holds is that secret.
_WHOLE = re.compile(
    r"\s*\$\{\{\s*secrets\s*(?:\.\s*[A-Za-z_][A-Za-z0-9_]*|\[\s*'[^']*'\s*\])\s*\}\}\s*",
    re.IGNORECASE,
)
READER_PLACE = "github.actions-env"
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
SHELLS = ("bash", "sh")
MAX_DEPTH = (
    64  # values nested deeper than this are not looked at; a workflow GitHub runs is far shallower
)
# A workflow may name one anchor in many places, each a place of its own, so an alias is followed each time;
# aliases of aliases repeat exponentially, so the walk stops after this many nodes (the review of 2026-11-29).
MAX_VISITS = 20_000
# google-github-actions/deploy-cloudrun's `secrets` input: "comma-separated or newline-separated KEY=VALUE";
# "keys starting with a forward slash '/' are mount paths. All other keys correspond to environment variables"
# (its action.yml, read 2026-11-29). The project is its `project_id` input.
_DEPLOY_CLOUDRUN = re.compile(r"google-github-actions/deploy-cloudrun@[A-Za-z0-9_.-]+")


def _code_of(expression: str) -> str:
    """An expression with each string written in it blanked, but the name in `secrets['NAME']`: what a string says is no reference."""
    return _STRING.sub(
        lambda m: m[0] if _INDEXED.search(expression[: m.start()]) else " " * len(m[0]), expression
    )


def is_action(rel: str) -> bool:
    """An action's metadata file, wherever it is in the repository: "the metadata filename must be either `action.yml` or `action.yaml`".

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is an action's metadata file, `action.yml` or `action.yaml`.
    """
    return posixpath.basename(rel) in ("action.yml", "action.yaml")


def is_workflow(rel: str, repository: str) -> bool:
    """Return whether `rel` is a GitHub Actions workflow under `<repository>/.github/workflows/`.

    Args:
        rel: The file's repository-relative path.
        repository: The repository the file belongs to.

    Returns:
        True when the file is a workflow under the repository's `.github/workflows/`.
    """
    folder, name = posixpath.split(rel)
    top = ".github/workflows" if repository == "." else f"{repository}/.github/workflows"
    return folder == top and name.lower().endswith((".yml", ".yaml"))


def secret(repository: str, name: str) -> Node:
    """A secret of a repository as its workflows name it: at repository, environment or organisation level, which the name does not say.

    The linker points the reference at the organisation's own entry (`organisation_secret`) where a
    probe's listings say that is the one a job is given.

    Args:
        repository: The repository whose workflow names the secret.
        name: The secret's name.

    Returns:
        The node for the secret of that repository.
    """
    upper = name.upper()
    return Node(
        f"gh-secret:{repository}:{upper}",
        "github-actions-secret",
        attrs(repository=repository, name=upper, automatic="yes" if upper == AUTOMATIC else ""),
    )


def organisation_secret(host: str, owner: str, name: str, visibility: str = "") -> Node:
    """A secret an organisation stores: one entry, whichever of its repositories' workflows name it.

    `visibility` is which of the organisation's repositories are given it, as GitHub's listing says
    (`all`, `private`, `selected`), and empty when the listing did not say.

    Args:
        host: The host, such as `github.com`.
        owner: The organisation's login.
        name: The secret's name.
        visibility: Which of the organisation's repositories are given it: `all`, `private`, `selected`; empty when the listing did not say.

    Returns:
        The node for the organisation's secret.
    """
    upper = name.upper()
    return Node(
        f"gh-org-secret:{host}/{owner}:{upper}",
        "github-actions-secret",
        attrs(
            host=host, organisation=owner, name=upper, level="organisation", visibility=visibility
        ),
    )


def action(name: str) -> Node:
    """Create a GitHub Actions `action` node for `name`.

    Args:
        name: The action's name, as its `uses:` line writes it.

    Returns:
        The `action` node.
    """
    return Node(f"action:{name}", "action", attrs(name=name))


def _triggers(root: yaml.Node | None) -> set[str]:
    """The events a workflow runs on, as written: one, a list of them, or the keys of a mapping."""
    on = child(root, "on")
    if isinstance(on, yaml.ScalarNode):
        return {on.value}
    if isinstance(on, yaml.SequenceNode):
        return {item.value for item in on.value if isinstance(item, yaml.ScalarNode)}
    if isinstance(on, yaml.MappingNode):
        return {key.value for key, _ in on.value if isinstance(key, yaml.ScalarNode)}
    return set()


def _values(
    node: yaml.Node,
    path: tuple[object, ...],
    found: list[tuple[yaml.ScalarNode, tuple[object, ...], dict[str, Any]]],
    context: dict[str, Any],
    depth: int = 0,
    budget: list[int] | None = None,
) -> None:
    """Every scalar value with the keys above it, and what the step or job around it states. `budget` counts down the nodes left to visit."""
    budget = [MAX_VISITS] if budget is None else budget
    budget[0] -= 1
    if depth > MAX_DEPTH or budget[0] < 0:
        return
    if isinstance(node, yaml.ScalarNode):
        found.append((node, path, context))
    elif isinstance(node, yaml.SequenceNode):
        for index, item in enumerate(node.value):
            inner = context
            if path[-1:] == ("steps",):
                # A step: the action it uses, if any, is what its `with:` inputs go to, and its shell what runs its `run:`.
                inner = context | {
                    "uses": scalar(child(item, "uses")),
                    "shell": scalar(child(item, "shell")),
                }
            _values(item, (*path, index), found, inner, depth + 1, budget)
    else:  # a mapping: composed YAML holds nothing else
        inner = context
        if len(path) == 2 and path[0] == "jobs":
            environment = child(node, "environment")
            name = (
                scalar(child(environment, "name"))
                if isinstance(environment, yaml.MappingNode)
                else scalar(environment)
            )
            inner = context | {
                "job": str(path[1]),
                "environment": name
                if _PLAIN.fullmatch(name or "")
                else ("" if not name else "computed"),
            }
        for key, value in node.value:
            if isinstance(key, yaml.ScalarNode):
                _values(value, (*path, key.value), found, inner, depth + 1, budget)


def _environment_of(context: dict[str, Any]) -> str:
    """Whose environment secrets a value may be given: the environment its job names, none (empty), or any (`*`).

    A value outside any job (the workflow's `env:`) is evaluated for each job, and a job whose
    environment is computed may run in any; either may be given any environment's secrets.
    """
    if "job" not in context or context["environment"] == "computed":
        return "*"
    return str(context["environment"])


def _sets_for_code(path: tuple[object, ...]) -> bool:
    """Whether a value is under the `env:` of the workflow, a job, a step, or a job's container: what the steps' code runs with."""
    shape = tuple(
        "*" if not isinstance(part, str) or index == 1 else part
        for index, part in enumerate(path[:-1])
    )
    return shape in (
        ("env",),
        ("jobs", "*", "env"),
        ("jobs", "*", "steps", "*", "env"),
        ("jobs", "*", "container", "env"),
    )


def _env_scope(path: tuple[object, ...]) -> str:
    """The scope key for a workflow `env:` definition."""
    if len(path) >= 5 and path[0] == "jobs" and path[2] == "steps":
        return f"step:{path[1]}:{path[3]}"
    if len(path) >= 3 and path[0] == "jobs":
        return f"job:{path[1]}"
    return "workflow"


def _active_scopes(path: tuple[object, ...]) -> tuple[str, ...]:
    """Every `env:` scope visible at `path`."""
    if len(path) >= 4 and path[0] == "jobs" and path[2] == "steps":
        return ("workflow", f"job:{path[1]}", f"step:{path[1]}:{path[3]}")
    if len(path) >= 2 and path[0] == "jobs":
        return ("workflow", f"job:{path[1]}")
    return ("workflow",)


def _labels(runs_on: yaml.Node | None) -> list[str]:
    """The runner labels a job asks for: one, a list, or a group's `labels`."""
    if isinstance(runs_on, yaml.MappingNode):
        runs_on = child(runs_on, "labels")
    if isinstance(runs_on, yaml.SequenceNode):
        return [
            item.value if isinstance(item, yaml.ScalarNode) else "${{" for item in runs_on.value
        ]
    return [runs_on.value] if isinstance(runs_on, yaml.ScalarNode) else []


def _shell(root: yaml.Node, job: str, step: str) -> str:
    """The shell a step's `run:` is given to, as far as the workflow says: `bash`, `sh`, what else it states, or `unknown`."""
    node = child(child(root, "jobs"), job)
    stated = (
        step
        or scalar(child(child(child(node, "defaults"), "run"), "shell"))
        or scalar(child(child(child(root, "defaults"), "run"), "shell"))
    )
    if stated:
        first = stated.split(None, 1)[0] if stated.strip() else ""
        return first if first in SHELLS else stated
    labels = _labels(child(node, "runs-on"))
    if any("${{" in label for label in labels):
        return "unknown"
    return "pwsh" if any("windows" in label.lower() for label in labels) else "bash"


def _script(rel: str, node: yaml.ScalarNode, text: str, index: LineIndex) -> tuple[str, int, bool]:
    """Prepare a `run:` block for shell parsing with expressions blanked out.

    Returns `(blanked_script, start_line, folded)` where `folded` indicates that
    YAML collapsed multiple source lines so all findings attach to `start_line`.
    """
    script = _EXPRESSION.sub(lambda found: re.sub(r"[^\n]", " ", found[0]), node.value)
    if node.style == "|":
        return (
            script,
            node.start_mark.line + 2,
            False,
        )  # the indicator's line, then the value line by line
    return (
        script,
        index.line_of(node.start_mark.index),
        "\n" in text[node.start_mark.index : node.end_mark.index].strip(),
    )


def _how(path: tuple[object, ...]) -> str:
    if len(path) >= 2 and path[-2] == "env":
        return f"env {path[-1]}"
    if len(path) >= 2 and path[-2] == "with":
        return f"with {path[-1]}"
    if path[-1:] == ("run",):
        return "run"
    if len(path) == 4 and path[0] == "jobs" and path[2] == "secrets":
        return f"passed as {path[3]}"
    return f"in {path[-1]}" if path else "in the workflow"


def read(rel: str, text: str, repository: str, facts: Facts, index: LineIndex) -> None:
    """Parse a GitHub Actions workflow file and record secret references and `run:` reads.

    Args:
        rel: Repository-relative POSIX path to the workflow YAML file.
        text: Raw workflow file contents.
        repository: Repository identifier owning `rel`.
        facts: Shared `Facts` accumulator mutated with nodes, edges, notes, and usage.
        index: Precomputed `LineIndex` for `text`.
    """
    documents, problem = compose(text)
    if problem:
        facts.notes.add(Note(rel, problem, "workflow not read past the error"))
    if not documents:
        return
    root = documents[0]
    received = _triggers(root) == {"workflow_call"}
    terraform_runs(rel, root, repository, facts, index)
    source = file_node(rel)
    values: list[tuple[yaml.ScalarNode, tuple[object, ...], dict[str, Any]]] = []
    budget = [MAX_VISITS]
    _values(root, (), values, {}, 0, budget)
    if budget[0] < 0:
        facts.notes.add(
            Note(
                rel,
                "workflow-partly-read",
                f"its aliases repeat it past {MAX_VISITS} values; the rest was not read",
            )
        )
    usage = facts.workflow_usage.setdefault(rel, WorkflowUsage())
    for node, path, context in values:
        scopes = _active_scopes(path)
        for expression in _EXPRESSION.finditer(node.value):
            for env_match in _ENV_REF.finditer(_code_of(expression[1])):
                ref_name = env_match[1] if env_match[1] is not None else env_match[2]
                for sc in scopes:
                    usage.env_refs.add((sc, ref_name.casefold()))
        if path[-1:] == ("if",) or (len(path) >= 2 and path[-2] == "if"):
            for env_match in _ENV_REF.finditer(_code_of(node.value)):
                ref_name = env_match[1] if env_match[1] is not None else env_match[2]
                for sc in scopes:
                    usage.env_refs.add((sc, ref_name.casefold()))
            continue
        if len(path) == 5 and path[0] == "jobs" and path[2] == "steps" and path[4] == "uses":
            step_scope = f"step:{path[1]}:{path[3]}"
            usage.uses_steps.add(step_scope)
            action_name = node.value.split("@", 1)[0].strip().lower()
            if not action_name.startswith(_TRIVIAL_ACTIONS):
                usage.opaque_action_scopes.update(("workflow", f"job:{path[1]}"))
        if len(path) == 5 and path[0] == "jobs" and path[2] == "steps" and path[4] == "run":
            _run(rel, text, root, node, path, context, repository, facts, index, usage)
        if (
            path[-2:] == ("with", "secrets")
            and len(path) == 6
            and _DEPLOY_CLOUDRUN.fullmatch(context.get("uses", ""))
        ):
            _deploy_cloudrun(rel, root, node, path, repository, facts, index)
        whole = (
            _sets_for_code(path)
            and _ENV_NAME.fullmatch(str(path[-1])) is not None
            and _WHOLE.fullmatch(node.value) is not None
        )
        if _sets_for_code(path) and _ENV_NAME.fullmatch(str(path[-1])) and not whole:
            how = (
                "computed"
                if _EXPRESSION.search(node.value)
                else ("literal" if node.value else "empty")
            )
            shown = f"{path[-1]}: <{'an expression' if how == 'computed' else how}>"
            facts.places.add(
                Place(
                    repository,
                    str(path[-1]),
                    how,
                    Evidence(
                        rel, index.line_of(node.start_mark.index), READER_PLACE, bounded(shown)
                    ),
                    literal_shape(node.value) if how == "literal" else "",
                )
            )
        if (
            len(path) == 3
            and path[0] == "jobs"
            and path[2] == "secrets"
            and node.value == "inherit"
        ):
            called = scalar(child(child(child(root, "jobs"), str(path[1])), "uses"))
            if _LOCAL_WORKFLOW.fullmatch(called):
                # The called file is in this repository: what it receives is this repository's secrets.
                facts.inherits.add(
                    (repository, called[2:] if repository == "." else f"{repository}/{called[2:]}")
                )
            elif called:
                # A workflow of another repository, which is not read, is given every secret of this one; a job it
                # runs may name any environment of this repository, and is given that environment's secrets too.
                line = index.line_of(node.start_mark.index)
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        line,
                        READER,
                        "every secret is handed to a workflow of another repository",
                        bounded(f"secrets: inherit to {called}"),
                    )
                )
                facts.unnamed_secret_reads.add((repository, "*", rel, line, received))
            continue
        written = text[node.start_mark.index : node.end_mark.index]
        cursor = 0
        for expression in _EXPRESSION.finditer(node.value):
            # Where the expression stands in the file: found in the value's own text, or the value's first line
            # where quoting or folding wrote it otherwise.
            at = written.find(expression[0], cursor)
            cursor = at + 1 if at >= 0 else cursor
            line = index.line_of(node.start_mark.index + max(at, 0))
            for found in _REFERENCE.finditer(_code_of(expression[1])):
                name = found[1] if found[1] is not None else found[2]
                how = _how(path)
                if name is None:
                    reason = (
                        "a secret whose name is computed"
                        if found[0].rstrip().endswith("[")
                        else "every secret is handed on at once"
                    )
                    facts.unresolved.add(
                        Unresolved(rel, line, READER, reason, bounded(f"{how}: secrets..."))
                    )
                    facts.unnamed_secret_reads.add(
                        (repository, _environment_of(context), rel, line, received)
                    )
                    continue
                if not SECRET_NAME.fullmatch(name) or (
                    name.upper().startswith("GITHUB_") and name.upper() != AUTOMATIC
                ):
                    facts.unresolved.add(
                        Unresolved(
                            rel,
                            line,
                            READER,
                            "not a name a stored secret can have",
                            bounded(f"{how}: secrets.{name}"),
                        )
                    )
                    continue
                target = secret(repository, name)
                told = attrs(
                    how=how,
                    environment=context.get("environment", ""),
                    job=context.get("job", ""),
                    received="yes" if received else "",
                )
                facts.node(source)
                facts.edge(
                    Edge(source.id, facts.node(target), "reads", "", told),
                    Evidence(rel, line, READER, bounded(f"secrets.{name.upper()} ({how})")),
                )
                if whole:
                    sets = attrs(job=context.get("job", ""), received="yes" if received else "")
                    facts.edge(
                        Edge(source.id, target.id, "sets", str(path[-1]), sets),
                        Evidence(rel, line, READER, bounded(f"{path[-1]}: secrets.{name.upper()}")),
                    )
                    if (
                        not received
                        and name.upper() != AUTOMATIC
                        and not (len(path) >= 4 and path[2] == "container")
                    ):
                        facts.workflow_envs.append(
                            WorkflowEnv(
                                repository, rel, line, str(path[-1]), target.id, _env_scope(path)
                            )
                        )
                uses = _ACTION.fullmatch(context.get("uses", ""))
                if how.startswith("with ") and uses is not None:
                    sent = attrs(through=how, received="yes" if received else "")
                    facts.edge(
                        Edge(target.id, facts.node(action(uses["action"])), "sent-to", "", sent),
                        Evidence(rel, line, READER, bounded(f"{uses['action']} {how}")),
                    )


def _deploy_cloudrun(
    rel: str,
    root: yaml.Node,
    node: yaml.ScalarNode,
    path: tuple[object, ...],
    repository: str,
    facts: Facts,
    index: LineIndex,
) -> None:
    """Each secret the action binds for the service: a variable bound to it (`mentions`, with the name), or a file it mounts."""
    step = child(child(child(root, "jobs"), str(path[1])), "steps")
    inputs = (
        child(step.value[int(str(path[3]))], "with")
        if isinstance(step, yaml.SequenceNode)
        else None
    )
    project = scalar(child(inputs, "project_id")) if inputs is not None else ""
    line = index.line_of(node.start_mark.index)
    if _EXPRESSION.search(node.value) or _EXPRESSION.search(project):
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                READER,
                "the secrets are computed",
                bounded("deploy-cloudrun with secrets: ..."),
            )
        )
        return
    source = file_node(rel)
    for pair, found, bound, version in shell.cloud_run_secrets(node.value, project):
        if found is None:
            facts.unresolved.add(
                Unresolved(
                    rel, line, READER, "a secret is not written NAME=SECRET:VERSION", bounded(pair)
                )
            )
            continue
        facts.node(source)
        facts.edge(
            Edge(source.id, facts.node(found), "mentions", bound, attrs(version=version)),
            Evidence(rel, line, READER, bounded(f"deploy-cloudrun secrets: {pair}")),
        )


def terraform_runs(
    rel: str, root: yaml.Node, repository: str, facts: Facts, index: LineIndex
) -> None:
    """Each step of a workflow that runs Terraform: the directory, and the `GITHUB_OWNER` it is given.

    The directory is the step's `working-directory`, else its job's `defaults.run.working-directory`,
    else the workflow's, from the repository's top, and then `-chdir=DIR` from there (Workflow syntax
    for GitHub Actions, and Terraform's `-chdir`, read 2026-12-01). `GITHUB_OWNER` is the step's
    `env`, else its job's, else the workflow's: an organisation written out, or
    `${{ github.repository_owner }}` where the repository's path says its owner; and
    `GITHUB_ORGANIZATION` before it, which the provider takes first
    (`github.com/OWNER/NAME`). Anything else it is set to cannot be told, and a step with none is
    given the provider's `owner` or the token's own. A directory above the repository is not
    recorded, and a computed one is recorded as written, which is no module's.

    Args:
        rel: The file's repository-relative POSIX path.
        root: The parsed YAML of the workflow.
        repository: The repository the file belongs to.
        facts: The facts to record what is read in.
        index: The line index of the text, to give each fact its line.
    """
    jobs = child(root, "jobs")
    if not isinstance(jobs, yaml.MappingNode):
        return
    parts = repository.split("/")
    own = parts[-2] if repository != "." and len(parts) >= 3 else ""
    for _, job in jobs.value:
        for step in items(child(job, "steps")):
            run = child(step, "run")
            commands = (
                list(_TERRAFORM.finditer(scalar(run))) if isinstance(run, yaml.ScalarNode) else []
            )
            for command in commands:
                where = (
                    scalar(child(step, "working-directory"))
                    or scalar(child(child(child(job, "defaults"), "run"), "working-directory"))
                    or scalar(child(child(child(root, "defaults"), "run"), "working-directory"))
                    or "."
                )
                chdir = _CHDIR.search(command["options"])
                path = posixpath.normpath(posixpath.join(where, chdir["path"] if chdir else "."))
                # One above the repository is not recorded; a computed one matches no module.
                if path == ".." or path.startswith(("../", "/")):
                    continue
                directory = posixpath.normpath(
                    path if repository == "." else f"{repository}/{path}"
                )
                # Each variable from the nearest scope that sets it; GITHUB_ORGANIZATION before GITHUB_OWNER,
                # as the GitHub provider takes them (terraform-provider-github v6.13.0, "Owner").
                found = {
                    variable: next(
                        (
                            node
                            for scope in (step, job, root)
                            if (node := child(child(scope, "env"), variable)) is not None
                        ),
                        None,
                    )
                    for variable in ("GITHUB_ORGANIZATION", "GITHUB_OWNER")
                }
                variable = "GITHUB_ORGANIZATION" if found["GITHUB_ORGANIZATION"] else "GITHUB_OWNER"
                given = found[variable]
                value = scalar(given)
                if given is None:
                    owner, said = "", "no GITHUB_OWNER"
                elif _ORGANISATION.fullmatch(value):
                    owner, said = value, f"{variable} {value}"
                elif _REPOSITORY_OWNER.fullmatch(value.strip()) and own:
                    owner, said = own, f"{variable} {own}, the repository's owner"
                else:
                    owner, said = "", f"a {variable} that cannot be told"
                facts.terraform_runs.append(
                    TerraformRun(
                        "" if directory == "." else directory,
                        owner,
                        said,
                        rel,
                        index.line_of(run.start_mark.index),  # type: ignore[union-attr]
                    )
                )


def _run(
    rel: str,
    text: str,
    root: yaml.Node,
    node: yaml.ScalarNode,
    path: tuple[object, ...],
    context: dict[str, Any],
    repository: str,
    facts: Facts,
    index: LineIndex,
    usage: WorkflowUsage,
) -> None:
    """Read a step's `run:` as the script it is, when Bash or `sh` runs it."""
    scopes = _active_scopes(path)
    found = _shell(root, str(path[1]), context.get("shell", ""))
    if found not in SHELLS:
        usage.unsafe_scopes.update(scopes)
        facts.notes.add(
            Note(
                rel,
                "run-not-read",
                "a step's shell is not known"
                if found == "unknown"
                else f"a step runs in {bounded(found)}, which is not read",
            )
        )
        return
    script, first_line, one_line = _script(rel, node, text, index)
    shell.read(rel, script, repository, facts, first_line, one_line)
    if _DYNAMIC_ENV.search(script):
        usage.unsafe_scopes.update(scopes)
    # Any external CLI invocation (e.g. `gh release create`, `aws ...`, `pytest`) may read env vars implicitly without `$VAR`.
    for raw_line in script.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for match in _CMD_HEAD.finditer(stripped):
            cmd = match.group(1)
            if "=" in cmd or cmd in ("fi", "done", "esac", "else", "then", "do"):
                continue
            if cmd not in _SAFE_SHELL_CMDS:
                usage.unsafe_scopes.update(scopes)
                break
    words = {word.casefold() for word in _WORD.findall(script)}
    for sc in scopes:
        usage.run_words.setdefault(sc, set()).update(words)
    facts.words.setdefault(repository, set()).update(words)


def read_action(rel: str, text: str, repository: str, facts: Facts, index: LineIndex) -> None:
    """A composite action's steps: what each `env:` sets, and each `run:` that Bash or `sh` runs.

    A composite step must state its `shell` with `run`, and an action has no `secrets` context
    (docs.github.com, "Metadata syntax" and "Contexts", read 2026-11-28): a secret reaches it only as
    an input, so a value under its `env:` is a place, never a binding to a secret.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        repository: The repository the file belongs to.
        facts: The facts to record what is read in.
        index: The line index of the text, to give each fact its line.
    """
    documents, problem = compose(text)
    if problem:
        facts.notes.add(Note(rel, problem, "action not read past the error"))
    runs = child(documents[0], "runs") if documents else None
    steps = child(runs, "steps")
    if scalar(child(runs, "using")) != "composite" or not isinstance(steps, yaml.SequenceNode):
        return
    for step in steps.value:
        environment = child(step, "env")
        for key, value in environment.value if isinstance(environment, yaml.MappingNode) else ():
            if (
                isinstance(key, yaml.ScalarNode)
                and isinstance(value, yaml.ScalarNode)
                and _ENV_NAME.fullmatch(key.value)
            ):
                how = (
                    "computed"
                    if _EXPRESSION.search(value.value)
                    else ("literal" if value.value else "empty")
                )
                shown = f"{key.value}: <{'an expression' if how == 'computed' else how}>"
                facts.places.add(
                    Place(
                        repository,
                        key.value,
                        how,
                        Evidence(
                            rel, index.line_of(value.start_mark.index), READER_PLACE, bounded(shown)
                        ),
                        literal_shape(value.value) if how == "literal" else "",
                    )
                )
        run, shell_name = child(step, "run"), scalar(child(step, "shell"))
        if not isinstance(run, yaml.ScalarNode):
            continue
        first = shell_name.split(None, 1)[0] if shell_name.strip() else ""
        if first not in SHELLS:
            facts.notes.add(
                Note(
                    rel,
                    "run-not-read",
                    f"a step runs in {bounded(shell_name)}, which is not read"
                    if shell_name
                    else "a step's shell is not known",
                )
            )
            continue
        script, first_line, one_line = _script(rel, run, text, index)
        shell.read(rel, script, repository, facts, first_line, one_line)
        facts.words.setdefault(repository, set()).update(
            word.casefold() for word in _WORD.findall(script)
        )
