r"""Buildkite: a repository's pipeline files and its repository hooks (decision n, 2026-11-29).

What Buildkite's documentation says (read 2026-11-29):

- **Repository hooks** "live alongside your repository's source code under the `.buildkite/hooks`
  directory" ("Hooks", agent v3). A job's lifecycle hooks a repository may hold are `post-checkout`,
  `pre-command`, `command`, `post-command`, `pre-artifact`, `post-artifact` and `pre-exit`, and
  "Hooks must not have a file extension". They are shell scripts the agent sources, so each is read
  as one (`readers/shell.py`): the names it reads, and the keys `curl` sends.
- **Buildkite Secrets** "can be specified for all steps in a build and per command step"
  ("Buildkite secrets"): `secrets:` at a pipeline's top, or on a step, is a list of a secret's keys,
  each "injected into the job's environment variables" under its own name; on a step it may be a
  mapping instead, "with an environment variable name as the key and the secret's key as the value".
  Each is a binding of the variable (`sets`) to the secret, a store keylineage does not probe
  (`external`, its store `buildkite-secrets`).
- **The `seek-oss/aws-sm` plugin** (its README): under its `env:`, a variable is given a Secrets
  Manager secret's id, or a mapping of `secret-id` and a `json-key` (`.Password`). Each is a binding of
  the variable to that secret (`aws-sm:ID`, its field where the key is one plain name), so a probe of
  Secrets Manager meets it.
- **`env:`**, at a pipeline's top or on a step, sets a variable. "The `pipeline upload` command
  supports environment variable substitution using the syntax `$VAR` and `${VAR}`" ("pipeline
  upload"): a value with one takes the name from where the upload runs (`handed-in`), and `$$VAR` or
  `\$VAR` is left to the step. Any other value is a place the variable is set (`literal`, `empty`),
  joined to the name only where code reads it. Nothing of a value is kept.

A pipeline file is any `.yml` or `.yaml` under a repository's own `.buildkite/` folder: Buildkite's
default (`pipeline.yml`) and those a step uploads. A pipeline a script writes out
(`pipeline.sh | buildkite-agent pipeline upload`) is that script's text, and is read as a script.
"""

from __future__ import annotations

import posixpath
import re

import yaml

from ..lines import LineIndex
from ..model import (
    Edge,
    Evidence,
    Facts,
    Node,
    Note,
    Place,
    Unresolved,
    attrs,
    aws_secret,
    bounded,
    external,
    file_node,
    literal_shape,
)
from ..walk import BUILDKITE_HOOKS as HOOKS
from .k8s import compose
from .python import _ENV_NAME
from .written import _AWS_ID, _SM_ARN_WHOLE

READER = "buildkite.pipeline"
READER_PLACE = "buildkite.env"
MAX_DEPTH = 16  # how deep groups of steps are followed
# A Buildkite secret's key: "letters, numbers, underscores only; max 255 characters; cannot begin with buildkite or bk".
_SECRET_KEY = re.compile(r"(?i)(?!buildkite|bk)[A-Za-z0-9_]{1,255}")
_PLUGIN = re.compile(r"(?:seek-oss/)?aws-sm(?:-buildkite-plugin)?(?:#[A-Za-z0-9_.-]{1,64})?")
_UPLOAD_TIME = re.compile(r"(?<![$\\])\$(?:\{|[A-Za-z_])")
_JSON_FIELD = re.compile(r"\.([A-Za-z0-9_-]{1,128})")


def _folder(rel: str, repository: str) -> str:
    return ".buildkite" if repository == "." else f"{repository}/.buildkite"


def is_hook(rel: str, repository: str) -> bool:
    """A repository hook: `.buildkite/hooks/NAME` at the repository's top, named for a job's lifecycle hook.

    Args:
        rel: The file's repository-relative POSIX path.
        repository: The repository the file belongs to.

    Returns:
        True when the file is a hook at the repository's top, named for a job's lifecycle hook.
    """
    folder, name = posixpath.split(rel)
    return folder == f"{_folder(rel, repository)}/hooks" and name in HOOKS


def is_pipeline(rel: str, repository: str) -> bool:
    """Return whether `rel` is a Buildkite pipeline YAML under `<repository>/.buildkite/`.

    Args:
        rel: The file's repository-relative POSIX path.
        repository: The repository the file belongs to.

    Returns:
        True when the file is a Buildkite pipeline YAML under the repository's `.buildkite/`.
    """
    folder, name = posixpath.split(rel)
    return folder == _folder(rel, repository) and name.lower().endswith((".yml", ".yaml"))


def _scalar(node: yaml.Node | None) -> str | None:
    return node.value if isinstance(node, yaml.ScalarNode) else None


def _mapping(node: yaml.Node | None) -> list[tuple[str, yaml.Node, yaml.Node]]:
    if not isinstance(node, yaml.MappingNode):
        return []
    return [
        (key.value, key, value) for key, value in node.value if isinstance(key, yaml.ScalarNode)
    ]


def _child(node: yaml.Node | None, key: str) -> yaml.Node | None:
    return next((value for name, _, value in _mapping(node) if name == key), None)


class _Pipeline:
    def __init__(self, rel: str, repository: str, facts: Facts, index: LineIndex) -> None:
        self.rel, self.repository, self.facts, self.index = rel, repository, facts, index
        self.source = file_node(rel)

    def line(self, node: yaml.Node) -> int:
        return self.index.line_of(node.start_mark.index)

    def bind(self, at: yaml.Node, variable: str, target: Node, how: str) -> None:
        """A variable the job runs with, set from a store entry: the file reads the entry, and binds the variable to it."""
        self.facts.node(self.source)
        target_id = self.facts.node(target)
        self.facts.edge(
            Edge(self.source.id, target_id, "reads", "", attrs(how=how)),
            Evidence(self.rel, self.line(at), READER, bounded(f"{variable}: {how}")),
        )
        self.facts.edge(
            Edge(self.source.id, target_id, "sets", variable),
            Evidence(self.rel, self.line(at), READER, bounded(f"{variable}: {how}")),
        )

    def unresolved(self, at: yaml.Node, reason: str, shown: str) -> None:
        self.facts.unresolved.add(
            Unresolved(self.rel, self.line(at), READER, reason, bounded(shown))
        )

    def secrets(self, node: yaml.Node | None, step: bool) -> None:
        """`secrets:` as a list of keys, or (on a step) a mapping of a variable to a key."""
        pairs: list[tuple[yaml.Node, str | None, str | None]] = []
        if isinstance(node, yaml.SequenceNode):
            pairs = [(item, _scalar(item), _scalar(item)) for item in node.value]
        elif isinstance(node, yaml.MappingNode) and step:
            pairs = [(key, name, _scalar(value)) for name, key, value in _mapping(node)]
        elif node is not None:
            self.unresolved(
                node,
                "secrets is neither a list of keys nor, on a step, a mapping of a variable to a key",
                "secrets: ...",
            )
            return
        for at, variable, key in pairs:
            if (
                variable is None
                or key is None
                or not _ENV_NAME.fullmatch(variable)
                or not _SECRET_KEY.fullmatch(key)
            ):
                self.unresolved(
                    at,
                    "not a variable and a secret's key as Buildkite takes them",
                    f"secrets: {variable or '...'}",
                )
                continue
            self.bind(
                at,
                variable,
                external(self.repository, "buildkite-secrets", "buildkite", key),
                f"Buildkite secret {key}",
            )

    def plugins(self, node: yaml.Node | None) -> None:
        """The seek-oss/aws-sm plugin's `env:`: each variable given a Secrets Manager secret.

        `plugins:` is a list of one-key mappings, or one mapping of plugin to settings.
        """
        items = (
            node.value
            if isinstance(node, yaml.SequenceNode)
            else [node]
            if isinstance(node, yaml.MappingNode)
            else []
        )
        for item in items:
            for name, _, settings in _mapping(item):
                if not _PLUGIN.fullmatch(name):
                    continue
                for variable, key_node, given in _mapping(_child(settings, "env")):
                    secret_id, field = _scalar(given), ""
                    if isinstance(given, yaml.MappingNode):
                        secret_id = _scalar(_child(given, "secret-id"))
                        json_key = _scalar(_child(given, "json-key")) or ""
                        found = _JSON_FIELD.fullmatch(json_key)
                        if json_key and found is None:
                            self.unresolved(
                                key_node,
                                "the json-key is a jq path, not one field",
                                f"{variable}: json-key",
                            )
                            continue
                        field = found[1] if found is not None else ""
                    if (
                        not _ENV_NAME.fullmatch(variable)
                        or secret_id is None
                        or not (_AWS_ID.fullmatch(secret_id) or _SM_ARN_WHOLE.fullmatch(secret_id))
                    ):
                        self.unresolved(
                            key_node,
                            "not a variable and a secret id the plugin takes",
                            f"{variable}: aws-sm",
                        )
                        continue
                    self.bind(
                        key_node, variable, aws_secret(secret_id, field), f"aws-sm {secret_id}"
                    )

    def env(self, node: yaml.Node | None) -> None:
        for variable, key_node, value in _mapping(node):
            written = _scalar(value)
            if not _ENV_NAME.fullmatch(variable) or written is None:
                continue
            how = (
                "handed-in" if _UPLOAD_TIME.search(written) else ("literal" if written else "empty")
            )
            self.facts.places.add(
                Place(
                    self.repository,
                    variable,
                    how,
                    Evidence(
                        self.rel, self.line(key_node), READER_PLACE, bounded(f"{variable}=<{how}>")
                    ),
                    literal_shape(written) if how == "literal" else "",
                )
            )

    def steps(self, node: yaml.Node | None, depth: int) -> None:
        if depth > MAX_DEPTH or not isinstance(node, yaml.SequenceNode):
            return
        for step in node.value:
            self.secrets(_child(step, "secrets"), step=True)
            self.plugins(_child(step, "plugins"))
            self.env(_child(step, "env"))
            self.steps(_child(step, "steps"), depth + 1)  # a group's steps


def read(rel: str, text: str, repository: str, facts: Facts, index: LineIndex) -> None:
    """One pipeline file: its `secrets:`, the aws-sm plugin's `env:`, and the `env:` of the pipeline and its steps.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        repository: The repository the file belongs to.
        facts: The facts to record what is read in.
        index: The line index of the text, to give each fact its line.
    """
    documents, problem = compose(text)
    if problem:
        facts.notes.add(Note(rel, problem, "pipeline not read past the error"))
    pipeline = _Pipeline(rel, repository, facts, index)
    for root in documents:
        pipeline.secrets(_child(root, "secrets"), step=False)
        pipeline.env(_child(root, "env"))
        pipeline.steps(_child(root, "steps") if isinstance(root, yaml.MappingNode) else root, 0)
