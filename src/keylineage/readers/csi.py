"""The Secrets Store CSI Driver: what a `SecretProviderClass` mounts, and the Secret it may sync.

A class names one provider and gives it `parameters`, a map of strings; the provider reads its
objects from YAML written inside one of those strings. Each provider's rule is its own, read
2026-11-30 in its repository at its latest release:

- **aws** (secrets-store-csi-driver-provider-aws 3.2.0, `README.md`): `objects`, a list of
  `objectName` (a secret's name or full ARN, or a parameter's name), `objectType`
  (`secretsmanager` or `ssmparameter`, which a Secrets Manager ARN may leave out), `objectAlias`
  (the file name, `objectName` by default) and `jmesPath`, whose entries each mount one key of a
  JSON secret under their own `objectAlias`. `region` is the class's.
- **azure** (secrets-store-csi-driver-provider-azure v1.8.2, `website/.../usage/_index.md`):
  `keyvaultName`, and `objects`, whose `array` is a list of strings, each YAML of `objectName`,
  `objectType` (`secret`, `key` or `cert`) and `objectAlias`.
- **gcp** (secrets-store-csi-driver-provider-gcp v1.21.0, `config/config.go`): `secrets`, a list
  of `resourceName` (`projects/P/[locations/L/]secrets/S/versions/V`) and `fileName` or `path`.
  A Parameter Manager resource is not a secret, and is not read.
- **vault** (vault-csi-provider v1.8.0, `internal/config/config.go`): `vaultNamespace`, and
  `objects`, a list of `objectName` (the file name), `secretPath` (the API path) and `secretKey`.

The driver's own `secretObjects` (secrets-store-csi-driver v1.6.2, `apis/v1`) sync mounted files
into a Secret: each `data` entry takes the file `objectName` into the key `key`.

Nothing here reads a value. A name that is templated, a provider or object type not read here,
and a parameter whose YAML does not parse are each unresolved, with the reason.
"""

from __future__ import annotations

from dataclasses import dataclass

import yaml

from ..model import (
    Attrs,
    Node,
    attrs,
    aws_parameter,
    aws_secret,
    azure_secret,
    gcp_secret,
    vault_path,
)
from .written import AWS_ID, GCP_NAME, GCP_UNWRITTEN, KV_NAME, KV_VAULT, SM_ARN, SSM_NAME

PROVIDERS = ("aws", "azure", "gcp", "vault")
_AZURE_TYPES = {"secret": "secret", "key": "key", "cert": "certificate"}
_AWS_TYPES = ("secretsmanager", "ssmparameter")


@dataclass(frozen=True)
class Mounted:
    """One file a class mounts: its name, the store entry it holds, and where it is written."""

    file: str
    node: Node
    edge_attrs: Attrs
    line: int  # within the parameter's text, counted from 0


@dataclass(frozen=True)
class Problem:
    """What could not be read as one object, and why."""

    reason: str
    text: str
    line: int


def _compose(text: str) -> tuple[yaml.Node | None, str]:
    try:
        return yaml.compose(text, Loader=yaml.SafeLoader), ""
    except RecursionError:
        return None, "the YAML is nested too deeply"
    except (yaml.YAMLError, ValueError):
        return None, "the YAML does not parse"


def _map(node: yaml.Node | None) -> dict[str, yaml.Node]:
    if not isinstance(node, yaml.MappingNode):
        return {}
    return {k.value: v for k, v in node.value if isinstance(k, yaml.ScalarNode)}


def _text(node: yaml.Node | None) -> str:
    return node.value if isinstance(node, yaml.ScalarNode) else ""


def _items(node: yaml.Node | None) -> list[yaml.Node]:
    return list(node.value) if isinstance(node, yaml.SequenceNode) else []


def _line(node: yaml.Node) -> int:
    return node.start_mark.line


def read(provider: str, parameters: dict[str, str]) -> tuple[str, list[Mounted], list[Problem]]:
    """The objects a class mounts: (the parameter they are written in, each object, each problem).

    Args:
        provider: The provider the class names, such as `aws` or `vault`.
        parameters: The class's parameters, as text.

    Returns:
        The parameter the objects are written in, each object the class mounts, and each problem found.
    """
    key = "secrets" if provider == "gcp" else "objects"
    text = parameters.get(key, "")
    if not text.strip():
        return key, [], []
    root, problem = _compose(text)
    if problem:
        return key, [], [Problem(problem, key, 0)]
    mounted: list[Mounted] = []
    problems: list[Problem] = []
    if provider == "aws":
        _aws(root, parameters.get("region", ""), mounted, problems)
    elif provider == "azure":
        _azure(root, parameters.get("keyvaultName", ""), mounted, problems)
    elif provider == "gcp":
        _gcp(root, mounted, problems)
    else:
        _vault(root, parameters.get("vaultNamespace", "").strip("/"), mounted, problems)
    return key, mounted, problems


def _aws(
    root: yaml.Node | None, region: str, mounted: list[Mounted], problems: list[Problem]
) -> None:
    edge_attrs = attrs(region=region if AWS_ID.fullmatch(region) and "/" not in region else "")
    for item in _items(root):
        fields = _map(item)
        name, kind = _text(fields.get("objectName")), _text(fields.get("objectType"))
        alias = _text(fields.get("objectAlias")) or name
        arn = SM_ARN.fullmatch(name)
        if arn is not None and kind in ("", "secretsmanager"):
            secret_id = name[: arn.end("name")]
            node = aws_secret(secret_id)
        elif kind == "secretsmanager" and AWS_ID.fullmatch(name) and not name.startswith("arn:"):
            node, secret_id = aws_secret(name), name
        elif kind == "ssmparameter" and SSM_NAME.fullmatch(name):
            node, secret_id = aws_parameter(name), ""
        else:
            problems.append(
                Problem(
                    "objectName is templated, an ARN of another kind, or objectType is not "
                    + " or ".join(_AWS_TYPES),
                    f"{kind}: {name}",
                    _line(item),
                )
            )
            continue
        mounted.append(Mounted(alias, node, edge_attrs, _line(item)))
        for path in _items(fields.get("jmesPath")):
            parts = _map(path)
            key, file = _text(parts.get("path")), _text(parts.get("objectAlias"))
            if secret_id and key and file and AWS_ID.fullmatch(key):
                mounted.append(Mounted(file, aws_secret(secret_id, key), edge_attrs, _line(path)))
            else:
                problems.append(
                    Problem("a jmesPath entry is not one key of a secret", key, _line(path))
                )


def _azure(
    root: yaml.Node | None, vault: str, mounted: list[Mounted], problems: list[Problem]
) -> None:
    if not KV_VAULT.fullmatch(vault):
        problems.append(Problem("keyvaultName is templated or missing", vault, 0))
        return
    for entry in _items(_map(root).get("array")):
        inner, problem = _compose(_text(entry))
        fields = _map(inner)
        name, kind = _text(fields.get("objectName")), _text(fields.get("objectType"))
        if problem or not KV_NAME.fullmatch(name) or kind not in _AZURE_TYPES:
            problems.append(
                Problem(
                    problem or "objectName is templated or objectType is not secret, key or cert",
                    name,
                    _line(entry),
                )
            )
            continue
        alias = _text(fields.get("objectAlias")) or name
        mounted.append(
            Mounted(alias, azure_secret(vault, name, _AZURE_TYPES[kind]), (), _line(entry))
        )


def _gcp(root: yaml.Node | None, mounted: list[Mounted], problems: list[Problem]) -> None:
    for item in _items(root):
        fields = _map(item)
        name = _text(fields.get("resourceName"))
        found = GCP_NAME.fullmatch(name)
        if found is None:
            problems.append(
                Problem(
                    "resourceName is templated, or not a Secret Manager secret", name, _line(item)
                )
            )
            continue
        project = "" if found["project"] in GCP_UNWRITTEN else found["project"]
        file = _text(fields.get("path")) or _text(fields.get("fileName"))
        mounted.append(
            Mounted(
                file,
                gcp_secret(project, found["name"], found["location"] or ""),
                attrs(version=found["version"] or ""),
                _line(item),
            )
        )


def _vault(
    root: yaml.Node | None, space: str, mounted: list[Mounted], problems: list[Problem]
) -> None:
    for item in _items(root):
        fields = _map(item)
        path = _text(fields.get("secretPath")).strip("/")
        field = _text(fields.get("secretKey"))
        if not path or not AWS_ID.fullmatch(path) or (field and not AWS_ID.fullmatch(field)):
            problems.append(
                Problem("secretPath or secretKey is templated or missing", path, _line(item))
            )
            continue
        mounted.append(
            Mounted(
                _text(fields.get("objectName")),
                vault_path(path, field),
                attrs(namespace=space if AWS_ID.fullmatch(space) else ""),
                _line(item),
            )
        )
