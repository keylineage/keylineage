"""Amazon ECS task definitions: the name each container is given for a secret, and where it comes from.

A container definition's `secrets` (CloudFormation's `Secrets`) is a list of `name` and
`valueFrom`: the environment variable the container sees, and the secret or parameter it is
filled from. Read 2026-11-30 in AWS's own pages, "Pass Secrets Manager secrets through Amazon
ECS environment variables", "Pass Systems Manager parameters through Amazon ECS environment
variables", the API Reference's `Secret`, and CloudFormation's `AWS::ECS::TaskDefinition Secret`:

- A Secrets Manager secret is given by its full ARN, and only so: "The supported values are
  either the full ARN of the AWS Secrets Manager secret or the full ARN of the parameter". The
  ARN may go on with `:json-key:version-stage:version-id`, each part optional, "but if you do not
  use them, you must include the colons". An empty key is the whole secret.
- A Parameter Store parameter is given by its name in the task's own region, or by its full ARN.
  How a hierarchical parameter's ARN writes the leading slash of its name is not said there, so
  a parameter's ARN is listed as unresolved rather than guessed.

Two forms of a task definition are read: one written as JSON or YAML, whole or under
`taskDefinition` (as `describe-task-definition` gives it), and CloudFormation's
`AWS::ECS::TaskDefinition`. Terraform's `aws_ecs_task_definition` is the Terraform reader's, which
reads each `valueFrom` by `entry` here.
Each name is bound to its entry where `valueFrom` is written, as a written reference with a
name is; a value CloudFormation computes (`!Sub`, `Fn::Join`) is unresolved, and so is a scalar
that carries an intrinsic's tag (`!Ref`, `!GetAtt`, `!ImportValue`): its text is the intrinsic's
argument — a logical id, an attribute, or an export name — and not the entry's written value.
"""

from __future__ import annotations

import re

import yaml

from ..lines import LineIndex
from ..model import (
    Edge,
    Evidence,
    Facts,
    Node,
    Place,
    Unresolved,
    attrs,
    aws_parameter,
    aws_secret,
    bounded,
    file_node,
    is_sops_ciphertext,
    literal_shape,
)
from .k8s import child, compose, items, scalar
from .written import AWS_ID, SSM_NAME

READER = "ecs.task-definition"
READER_ENV = "ecs.environment"
TRIGGER = re.compile(r"[\"']?[Cc]ontainerDefinitions[\"']?[ \t]*:")
_ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}")
_YAML_SCALAR_TAGS = frozenset(
    {
        "tag:yaml.org,2002:str",
        "tag:yaml.org,2002:int",
        "tag:yaml.org,2002:float",
        "tag:yaml.org,2002:bool",
    }
)
_SM = re.compile(
    r"arn:(?:aws|aws-cn|aws-us-gov):secretsmanager:(?P<region>[a-z]{2}(?:-[a-z]{1,12}){1,3}-\d):"
    r"\d{12}:secret:(?P<name>[A-Za-z0-9/_+=.@-]{1,512})"
    r"(?::(?P<key>[^:]{0,256}):(?P<stage>[^:]{0,256}):(?P<id>[^:]{0,256}))?"
)
_STRUCTURE = re.compile(r"[A-Za-z0-9/_+=.@-]*")


def is_candidate(rel: str, text: str) -> bool:
    """Whether a file may hold a task definition: JSON or YAML that names container definitions.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.

    Returns:
        True when the file may hold a task definition: JSON or YAML that names container definitions.
    """
    return (
        rel.endswith((".json", ".yaml", ".yml", ".template")) and TRIGGER.search(text) is not None
    )


def read(rel: str, text: str, facts: Facts, index: LineIndex, repository: str = ".") -> None:
    """Bind each container's secret names and record plain environment shapes in every task definition.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        facts: The facts to record what is read in.
        index: The line index of the text, to give each fact its line.
        repository: The repository the file belongs to.
    """
    documents, _ = compose(text)
    for document in documents:
        _document(rel, document, facts, index, repository)


def _document(
    rel: str, document: yaml.Node, facts: Facts, index: LineIndex, repository: str
) -> None:
    definitions = child(document, "containerDefinitions")
    whole = child(document, "taskDefinition")
    if definitions is None and whole is not None:
        definitions, document = child(whole, "containerDefinitions"), whole
    if definitions is not None:
        family = scalar(child(document, "family"))
        _containers(
            rel,
            family,
            definitions,
            ("name", "secrets", "environment", "name", "valueFrom", "value"),
            facts,
            index,
            repository,
        )
    resources = child(document, "Resources")
    if isinstance(resources, yaml.MappingNode):
        for key, value in resources.value:
            if scalar(child(value, "Type")) == "AWS::ECS::TaskDefinition":
                properties = child(value, "Properties")
                family = scalar(child(properties, "Family")) or scalar(key)
                _containers(
                    rel,
                    family,
                    child(properties, "ContainerDefinitions"),
                    ("Name", "Secrets", "Environment", "Name", "ValueFrom", "Value"),
                    facts,
                    index,
                    repository,
                )


def _containers(
    rel: str,
    family: str,
    definitions: yaml.Node | None,
    keys: tuple[str, str, str, str, str, str],
    facts: Facts,
    index: LineIndex,
    repository: str,
) -> None:
    container_key, secrets_key, env_key, name_key, value_from_key, value_key = keys
    for container in items(definitions):
        container_name = scalar(child(container, container_key))
        for secret in items(child(container, secrets_key)):
            name_node, value_node = child(secret, name_key), child(secret, value_from_key)
            name, value = scalar(name_node), scalar(value_node)
            at = value_node or secret
            line = index.line_of(at.start_mark.index)
            found = (
                entry(value)
                if isinstance(value_node, yaml.ScalarNode) and value_node.tag in _YAML_SCALAR_TAGS
                else None
            )
            if not _ENV.fullmatch(name) or isinstance(found, str) or found is None:
                reason = (
                    found
                    if isinstance(found, str)
                    else "the name or the value is computed, or not written"
                )
                facts.unresolved.add(
                    Unresolved(rel, line, READER, reason, bounded(f"{name}: {value}"))
                )
                continue
            node, edge_attrs = found
            facts.edge(
                Edge(
                    facts.node(file_node(rel)),
                    facts.node(node),
                    "mentions",
                    name,
                    tuple(sorted((*edge_attrs, ("container", container_name), ("family", family)))),
                ),
                Evidence(rel, line, READER, bounded(f"{name} <- {value}")),
            )
        for env_item in items(child(container, env_key)):
            name_node, value_node = child(env_item, name_key), child(env_item, value_key)
            if not (
                isinstance(name_node, yaml.ScalarNode)
                and name_node.tag in _YAML_SCALAR_TAGS
                and _ENV.fullmatch(name_node.value)
                and isinstance(value_node, yaml.ScalarNode)
                and value_node.tag in _YAML_SCALAR_TAGS
            ):
                continue
            raw = value_node.value
            if "{{" in raw or "}}" in raw or is_sops_ciphertext(raw):
                continue
            how = "handed-in" if "${" in raw or "$(" in raw else ("literal" if raw else "empty")
            facts.places.add(
                Place(
                    repository,
                    name_node.value,
                    how,
                    Evidence(
                        rel,
                        index.line_of(value_node.start_mark.index),
                        READER_ENV,
                        bounded(f"{name_node.value}=<{how}>"),
                    ),
                    literal_shape(raw) if how == "literal" else "",
                )
            )


def entry(value: str) -> tuple[Node, tuple[tuple[str, str], ...]] | str | None:
    """The entry a `valueFrom` names, with the edge's attributes; or why it names none.

    Args:
        value: A `valueFrom` value, as written.

    Returns:
        The node the value names with the edge's attributes, or the reason it names none.
    """
    if "$" in value or "{{" in value:
        return "computed: a variable or a template in it"
    found = _SM.fullmatch(value)
    if found is not None:
        secret_id = value[: found.end("name")]
        key = found["key"] or ""
        if not all(_STRUCTURE.fullmatch(part or "") for part in (key, found["stage"], found["id"])):
            return "a part after the secret's ARN is not plain"
        return aws_secret(secret_id, key), attrs(
            region=found["region"], version_stage=found["stage"] or "", version_id=found["id"] or ""
        )
    if value.startswith("arn:"):
        if ":secretsmanager:" in value:
            return "a Secrets Manager ARN that is not one secret"
        return "a Parameter Store ARN: how it writes a name's leading slash is not documented"
    if value and SSM_NAME.fullmatch(value) and AWS_ID.fullmatch(value):
        return aws_parameter(value), ()
    return None
