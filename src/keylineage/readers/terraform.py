"""Terraform and OpenTofu: the store entries a module reads, the ones it manages, and the values it copies, from a tree-sitter syntax tree.

A module is a directory: its `.tf` and `.tofu` files are read together, so a `locals` block or a
variable in one file is followed from another. Nothing is planned, applied or initialised; no
provider is asked.

- **Reads.** A data source that reads a store entry is a reference to it (`reads`):
  `aws_secretsmanager_secret_version` and `aws_secretsmanager_secret` (`secret_id`, `name` or `arn`),
  `aws_ssm_parameter` (`name`, with `:VERSION` or not), `google_secret_manager_secret_version`,
  `google_secret_manager_secret_version_access` and `google_secret_manager_secret` (`secret` or
  `secret_id`, and `project`), `azurerm_key_vault_secret` (`name`, and the vault its `key_vault_id`
  names), `vault_kv_secret_v2` (`mount` and `name`), and `vault_kv_secret` and `vault_generic_secret`
  (`path`).
- **Manages.** A resource that makes an entry or writes its value (`manages`): the same stores'
  secrets, parameters and versions, `databricks_secret`, and `github_actions_secret`,
  `github_actions_environment_secret` and `github_actions_organization_secret`, whose
  organisation is pinned in layers (`_github_owners`). An entry a module manages is in use: removing it from the
  store is undone by the next `terraform apply`, so it is removed from the module instead.
- **Copies.** A resource whose value is a data source's (`plaintext_value =
  data.aws_secretsmanager_secret_version.db.secret_string`) holds a copy of that entry: the entry it
  writes is `copied-from` the entry read.

A value is followed when it is a string written out, a `locals` value, or a variable's value: from
a variables file the operator states for the root module (`--var-file`, `VarFile`), else a
`*.auto.tfvars` file of the module, else its `terraform.tfvars`, which Terraform loads itself, else
the variable's default. A value set with `-var`, or in a file not stated, cannot be seen, and a
variable given a value so is still read as above: that is said in the README. A reference to another
block (`data.azurerm_key_vault.kv.id`, `google_secret_manager_secret.s.id`) is followed to the
attribute that names it. A block with `count` or `for_each` is read once for each instance, where
what it is written with is written out (`_instances`). A module another calls by a local path is
read once for each call, with what the call gives it (`read_modules`), and `module.NAME.OUTPUT` is
followed to the output. Anything else (another function, a `for` expression, a module from
elsewhere) is computed: listed as unresolved, with the attribute it was in.

Read from each provider's own documentation (2026-11-29, the Markdown in its repository: hashicorp's
terraform-provider-aws, -google, -azurerm and -vault, databricks/terraform-provider-databricks and
integrations/terraform-provider-github): the arguments of each data source and resource above.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field

import tree_sitter_hcl
from tree_sitter import Language, Parser
from tree_sitter import Node as Syntax

from .. import entra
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
    azure_permission,
    azure_secret,
    bounded,
    databricks_secret,
    entra_app,
    file_node,
    gcp_secret,
    literal_shape,
    open_regular,
    vault_mount,
    vault_path,
)
from ..progress import QUIET, Progress
from .actions import organisation_secret
from .actions import secret as github_secret
from .ecs import _ENV as _ENV_NAME
from .ecs import entry as ecs_entry
from .python import host, provider
from .written import _AWS_ID, _SM_ARN_WHOLE, _SSM_NAME, GCP_NAME, GCP_PROJECT, GCP_SECRET, KV_NAME

READER_DATA = "terraform.data"
READER_RESOURCE = "terraform.resource"
READER_COPY = "terraform.copy"
READER_ECS = "terraform.ecs-task-definition"
READER_ECS_ENV = "terraform.ecs-environment"
READER_ENV = "terraform.env"
_KV_PREFIX = re.compile(r"@Microsoft\.KeyVault\(", re.IGNORECASE)
_APP_CONFIG_PREFIX = re.compile(r"@Microsoft\.AppConfiguration\(", re.IGNORECASE)
_FLOAT_LIT = re.compile(r"[0-9]+(?:\.[0-9]+)?")
_TF_ENV_MAP_ATTRS = frozenset({"app_settings", "environment_variables", "env_vars", "environment"})
_TF_CONFIGMAP_RESOURCES = frozenset({"kubernetes_config_map", "kubernetes_config_map_v1"})
_TF_NESTED_ENV_BLOCKS: dict[str, frozenset[str]] = {
    "environment": frozenset({"variables"}),
    "service_config": frozenset({"environment_variables"}),
    "build_config": frozenset({"environment_variables"}),
    "image_configuration": frozenset({"runtime_environment_variables"}),
    "template": frozenset({"environment_variables"}),
    "container": frozenset({"environment_variables"}),
    "containers": frozenset({"environment_variables"}),
    "runtime_environment": frozenset({"variables"}),
}
_TF_SECRET_ENV_SUBKEYS = frozenset({"value_from", "value_source", "secret_name", "valueFrom"})
_TF_SKIP_SUBBLOCKS = frozenset(
    {"dynamic", "secret", "secrets", "value_from", "value_source", "valueFrom"}
)
MAX_NESTED_BLOCK_DEPTH = 16
_ORGANISATION = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
)  # an organisation's login, as GitHub takes one
_SECRET_SUFFIX = re.compile(
    r":(?P<key>[A-Za-z0-9/_+=.@-]{0,256}):(?P<stage>[A-Za-z0-9/_+=.@-]{0,256}):(?P<id>[A-Za-z0-9/_+=.@-]{0,256})"
)
TERRAFORM_EXTS = (".tf", ".tofu")
MAX_DEPTH = 32  # how far one value is followed through locals, variables and other blocks
# A key vault's name as Azure takes one: 3 to 24 letters, digits and `-` (the probe's own pattern).
AZURE_VAULT = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{2,23}")
MAX_RESOLVED = 1024  # the longest text a value comes to: past the longest name a store takes (SSM's, 1011); a longer one is no name
MAX_BYTES = 2 * 1024 * 1024
_VARIABLE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_-]{0,254}"
)  # a variable's name, as Terraform takes one
MAX_INSTANCES = (
    256  # the most instances one `count` or `for_each` is read as; past it, the block is unresolved
)
MAX_ITEMS = 1024  # the most items a list or map written out is read with
MAX_MODULE_DEPTH = 8  # how many calls deep a module is read
MAX_MODULE_READS = 4096  # how many times modules are read from one root module, calls and instances of them together
# A `module` block's arguments that are not the called module's variables (Terraform's module block reference, v1.17).
MODULE_META = frozenset({"source", "version", "count", "for_each", "providers", "depends_on"})

_HCL = Language(tree_sitter_hcl.language())
_AZ_GUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_ENTRA_APP_KINDS = frozenset(
    {"azuread_application", "azuread_application_registration", "azuread_service_principal"}
)
_ENTRA_SECRET_KINDS = frozenset(
    {"azuread_application_password", "azuread_service_principal_password"}
)


# For a block another refers to: which of its arguments an attribute asked of it comes to.
NAMING: dict[str, dict[str, str]] = {
    "azurerm_key_vault": {"id": "name", "name": "name"},
    "azurerm_storage_account": {"id": "name", "name": "name"},
    "azurerm_cognitive_account": {"id": "name", "name": "name", "endpoint": "endpoint"},
    "azurerm_servicebus_namespace": {"id": "name", "name": "name"},
    "azuread_application": {
        "client_id": "client_id",
        "application_id": "application_id",
        "display_name": "display_name",
    },
    "azuread_application_registration": {
        "client_id": "client_id",
        "display_name": "display_name",
    },
    "azuread_service_principal": {
        "client_id": "client_id",
        "application_id": "application_id",
        "display_name": "display_name",
    },
    "aws_secretsmanager_secret": {"id": "name", "arn": "name", "name": "name"},
    "google_secret_manager_secret": {
        "secret_id": "secret_id",
        "name": "secret_id",
        "id": "secret_id",
    },
    "vault_mount": {"path": "path", "id": "path"},
    "databricks_secret_scope": {"name": "name", "id": "name"},
}
# The attributes of a data source that hand out the entry's value.
VALUE_OF = {
    "aws_secretsmanager_secret_version": ("secret_string", "secret_binary"),
    "aws_ssm_parameter": ("value", "insecure_value"),
    "google_secret_manager_secret_version": ("secret_data",),
    "google_secret_manager_secret_version_access": ("secret_data",),
    "azurerm_key_vault_secret": ("value",),
    "vault_kv_secret_v2": ("data", "data_json"),
    "vault_kv_secret": ("data", "data_json"),
    "vault_generic_secret": ("data", "data_json"),
}
# The arguments of a resource that write the value, each write-only one (`_wo`, kept out of the state) included.
WRITES = {
    "aws_secretsmanager_secret_version": ("secret_string", "secret_binary", "secret_string_wo"),
    "aws_ssm_parameter": ("value", "insecure_value", "value_wo"),
    "google_secret_manager_secret_version": ("secret_data", "secret_data_wo"),
    "azurerm_key_vault_secret": ("value", "value_wo"),
    "vault_kv_secret_v2": ("data_json", "data_json_wo"),
    "vault_kv_secret": ("data_json",),
    "vault_generic_secret": ("data_json",),
    "databricks_secret": ("string_value", "string_value_wo"),
    # `plaintext_value` is deprecated for `value`; both are still read.
    "github_actions_secret": ("value", "plaintext_value"),
    "github_actions_environment_secret": ("value", "plaintext_value"),
    "github_actions_organization_secret": ("value", "plaintext_value"),
}
READS = frozenset({*VALUE_OF, "aws_secretsmanager_secret", "google_secret_manager_secret"})
MANAGES = frozenset({*WRITES, "aws_secretsmanager_secret", "google_secret_manager_secret"})


def is_terraform(rel: str) -> bool:
    """Return whether `rel` is a Terraform or OpenTofu file (`.tf`, `.tofu`, or `.tfvars`).

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a Terraform or OpenTofu file: `.tf`, `.tofu` or `.tfvars`.
    """
    return rel.endswith(TERRAFORM_EXTS)


def is_tfvars(rel: str) -> bool:
    """A variables file Terraform loads by itself, with no `-var-file`.

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a variables file Terraform loads by itself, with no `-var-file`.
    """
    name = posixpath.basename(rel)
    return name in ("terraform.tfvars", "terraform.tfvars.json") or name.endswith(
        (".auto.tfvars", ".auto.tfvars.json")
    )


def _loaded(rel: str) -> tuple[int, str]:
    """Where a file falls in the order Terraform loads variables files, each over the ones before.

    `terraform.tfvars`, then `terraform.tfvars.json`, then each `*.auto.tfvars` and
    `*.auto.tfvars.json` in lexical order (Terraform's variable definition precedence, v1.17).
    A module's own `.tf` files come with the first: they set no variable's value.
    """
    name = posixpath.basename(rel)
    rank = (
        1
        if name == "terraform.tfvars.json"
        else 2
        if name.endswith((".auto.tfvars", ".auto.tfvars.json"))
        else 0
    )
    return rank, rel


def _json_variables(data: bytes) -> bytes | None:
    """A variables file in JSON as the same assignments in HCL, or None if it is not one.

    Terraform reads such a file as one JSON object whose keys are the variables' names (its
    variable definition files, v1.17). Each value is written back as it was: HCL takes JSON's
    strings, numbers, true, false, null, lists and objects (`{"a": 1}`) as they are, so they go
    through the same reading of values as any other. A key that is no variable's name, or a
    file that is not one object, is not read.
    """
    try:
        found = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(found, dict) or not all(_VARIABLE.fullmatch(str(key)) for key in found):
        return None
    return "".join(f"{key} = {json.dumps(value)}\n" for key, value in found.items()).encode()


@dataclass
class _Block:
    rel: str
    data: bytes
    node: Syntax
    kind: str  # data, resource, locals, variable, ...
    labels: tuple[str, ...]
    attributes: dict[str, Syntax] = field(default_factory=dict)  # name -> its expression

    def line(self, at: Syntax | None = None) -> int:
        return (at or self.node).start_point[0] + 1


@dataclass
class _Module:
    blocks: list[_Block] = field(default_factory=list)
    values: dict[str, tuple[_Block, Syntax]] = field(
        default_factory=dict
    )  # local.NAME and var.NAME -> where its value is written
    named: dict[tuple[str, str, str], _Block] = field(
        default_factory=dict
    )  # (data or resource, type, name) -> its block
    sets: set[str] = field(default_factory=set)  # var.NAME of each variable whose type is a set
    sensitive: set[str] = field(
        default_factory=set
    )  # var.NAME of each variable marked sensitive = true
    tfvars: dict[str, tuple[_Block, Syntax]] = field(
        default_factory=dict
    )  # var.NAME -> its value in an auto-loaded `.tfvars`: the root module's alone
    outputs: dict[str, tuple[_Block, Syntax]] = field(default_factory=dict)  # NAME -> its value
    calls: dict[str, _Block] = field(default_factory=dict)  # a `module` block, by its name
    providers: dict[str, list[_Block]] = field(default_factory=dict)  # `provider` blocks, by name


def _text(block: _Block, node: Syntax) -> str:
    return block.data[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _plain_label(block_data: bytes, node: Syntax) -> str | None:
    """A label as written. The grammar reads a label's text as one literal: one that interpolates is no label."""
    text = "".join(
        block_data[c.start_byte : c.end_byte].decode("utf-8", "replace")
        for c in node.named_children
        if c.type == "template_literal"
    )
    return None if "${" in text else text


def _blocks(rel: str, data: bytes, root: Syntax) -> Iterable[_Block]:
    """The top-level blocks of one file, each with its attributes."""
    body = next((child for child in root.named_children if child.type == "body"), None)
    for node in body.named_children if body is not None else ():
        if node.type != "block":
            continue
        children = (
            node.named_children
        )  # the first is the block's type: `data`, `resource`, `locals`
        # A label is a string written out, or a bare word.
        labels = tuple(
            data[c.start_byte : c.end_byte].decode()
            if c.type == "identifier"
            else _plain_label(data, c)
            for c in children[1:]
            if c.type in ("string_lit", "identifier")
        )
        if any(label is None for label in labels):
            continue
        block = _Block(
            rel,
            data,
            node,
            data[children[0].start_byte : children[0].end_byte].decode(),
            labels,  # type: ignore[arg-type]
        )
        inner = next((child for child in children if child.type == "body"), None)
        for attribute in inner.named_children if inner is not None else ():
            if attribute.type == "attribute":  # not a block inside it (`lifecycle`, `dynamic`)
                name, *_, expression = attribute.named_children
                block.attributes[_text(block, name)] = expression
        yield block


@dataclass(frozen=True)
class Owner:
    """Whose organisation a root module's GitHub provider manages: the owner, how that is known, the host; and hints where it is not."""

    owner: str = ""
    how: str = ""
    host: str = "github.com"
    hints: tuple[str, ...] = ()


class _Values:
    """What a module's expressions come to, followed through its locals, variables and blocks.

    `instance` is what `each` and `count` are in the block being read (`each.key`, `each.value`,
    `count.index`), one instance of a `count` or `for_each` at a time; empty in a block with
    neither. A value is text, a whole number, true or false, a list, a set (`frozenset`), or a
    map: only what is written out, or follows from what is, and nothing a plan would learn.
    """

    def __init__(
        self,
        module: _Module,
        given: dict[str, object] | None = None,
        tfvars: dict[str, tuple[_Block, Syntax]] | None = None,
    ) -> None:
        self.module = module
        self.instance: dict[str, object] = {}
        # What a call gives the module's variables (None for a root module), and the root's `.tfvars`.
        self.given = given
        # Strict literal-only module inputs for environment shape extraction (no NAMING or sensitive leakage).
        self.env_given: dict[str, object] | None = None
        self.tfvars = tfvars or {}
        # The organisation the root module's GitHub provider manages, how that is known, its host, and
        # hints of whose it may be where it is not known (`_github_owner`).
        self.github: Owner = Owner()
        # `module.NAME.OUTPUT`, as the reading of the tree works it out (`read_modules`).
        self.output: Callable[[str, str, int], object | None] = lambda name, wanted, depth: None
        # `path.module` and `path.root` as Terraform gives them, from the directory it is run in
        # (the root module's); that directory, in the tree; and a file of the tree's text, for `file()`.
        self.paths: dict[str, str] = {}
        self.root_dir = ""
        self.read: Callable[[str], str | None] = lambda rel: None

    def value(self, block: _Block, expression: Syntax, depth: int = 0) -> object | None:
        """What an expression comes to, or None when it is computed."""
        if depth > MAX_DEPTH:
            return None
        node = expression
        while node.type in ("expression", "literal_value") and len(node.named_children) == 1:
            node = node.named_children[0]
        if node.type in ("string_lit", "quoted_template", "template_expr"):
            return self.string(block, node, depth)
        if node.type == "numeric_lit":
            text = _text(block, node)
            return int(text) if text.isdigit() and len(text) <= 9 else None
        if node.type == "bool_lit":
            return _text(block, node) == "true"
        if node.type == "collection_value" and node.named_children:
            return self._collection(block, node.named_children[0], depth)
        if node.type == "function_call":
            return self._call(block, node, depth)
        if node.type == "conditional" and len(node.named_children) == 3:
            condition = self.value(block, node.named_children[0], depth + 1)
            if not isinstance(condition, bool):
                return None
            return self.value(block, node.named_children[1 if condition else 2], depth + 1)
        if node.type == "expression" and node.named_children[0].type == "variable_expr":
            return self._reference(block, node, depth)
        return None

    def _collection(self, block: _Block, node: Syntax, depth: int) -> object | None:
        """A list or a map written out (the grammar's `tuple` or `object`; a `for` is not one)."""
        items = [
            child for child in node.named_children if child.type in ("expression", "object_elem")
        ]
        if len(items) > MAX_ITEMS:
            return None
        if node.type == "tuple":
            found = [self.value(block, item, depth + 1) for item in items]
            return None if any(item is None for item in found) else found
        mapped: dict[str, object] = {}
        for item in items:
            key_node, value_node = item.named_children[0], item.named_children[-1]
            bare = key_node.named_children
            # `{ name = ... }`: a bare word is the key itself, not a variable.
            key = (
                _text(block, bare[0])
                if len(bare) == 1 and bare[0].type == "variable_expr"
                else self.string(block, key_node, depth + 1)
            )
            element = self.value(block, value_node, depth + 1)
            if key is None or element is None:
                return None
            mapped[key] = element
        return mapped

    def _call(self, block: _Block, node: Syntax, depth: int) -> object | None:
        """The pure functions a `count` or `for_each` is usually written with; any other is computed.

        `toset`, `tomap`, `tolist`, `length` and `concat`, as Terraform's function references
        (v1.17) give them; a `for` expression, `distinct`, `keys` and the rest are computed.
        """
        name = _text(block, node.named_children[0])
        arguments = next(
            (child for child in node.named_children if child.type == "function_arguments"), None
        )
        given = [
            child
            for child in (arguments.named_children if arguments else [])
            if child.type == "expression"
        ]
        if name == "concat" and given:
            # Lists joined end to end; a set given to it is taken in its order of text.
            joined: list[object] = []
            for argument in given:
                part = self.value(block, argument, depth + 1)
                if not isinstance(part, (list, frozenset)):
                    return None
                joined += sorted(part) if isinstance(part, frozenset) else part
            return joined if len(joined) <= MAX_ITEMS else None
        if len(given) != 1 or name not in ("toset", "tomap", "tolist", "length"):
            return None
        found = self.value(block, given[0], depth + 1)
        if name == "length":
            return len(found) if isinstance(found, (list, frozenset, dict, str)) else None
        if name == "tomap":
            return found if isinstance(found, dict) else None
        if not isinstance(found, (list, frozenset)):
            return None
        if name == "tolist":
            return sorted(found) if isinstance(found, frozenset) else found
        # A set of strings (Terraform makes text of a number or a bool in one); anything else is not followed.
        texts = [_as_text(item) for item in found]
        return None if any(item is None for item in texts) else frozenset(texts)

    def _reference(self, block: _Block, node: Syntax, depth: int) -> object | None:
        """`local.x`, `var.x`, `each.key`, `each.value`, `count.index`, then any field or index of what it is."""
        children = node.named_children
        root = _text(block, children[0])
        rest = list(children[1:])
        found: object | None
        if root in ("each", "count"):
            if not rest or rest[0].type != "get_attr":
                return None
            key = f"{root}.{_text(block, rest[0]).lstrip('.').strip()}"
            if key not in self.instance:
                return None
            found, rest = self.instance[key], rest[1:]
        elif root == "path" and rest and rest[0].type == "get_attr":
            # `path.module`, `path.root`: a path from the root module; `path.cwd` is the machine's, and computed.
            found = self.paths.get(f"path.{_text(block, rest[0]).lstrip('.').strip()}")
            rest = rest[1:]
        elif root in ("local", "var") and rest and rest[0].type == "get_attr":
            name = f"{root}.{_text(block, rest[0]).lstrip('.').strip()}"
            if self.given is not None and name in self.given:
                found = self.given[name]  # what the call gives it, worked out already
            else:
                written = self.tfvars.get(name) or self.module.values.get(name)
                if written is None:
                    return None
                found = self.value(written[0], written[1], depth + 1)
            rest = rest[1:]
            if name in self.module.sets and isinstance(found, list):
                # A variable of type set(...) is made a set of what it is given (`type = set(string)`).
                texts = [_as_text(item) for item in found]
                found = None if any(item is None for item in texts) else frozenset(texts)
        elif (
            root == "module"
            and len(rest) >= 2
            and rest[0].type == "get_attr"
            and rest[1].type == "get_attr"
        ):
            name, wanted = (_text(block, step).lstrip(".").strip() for step in rest[:2])
            found, rest = self.output(name, wanted, depth + 1), rest[2:]
        else:
            path = self.path(block, node)
            return self.attribute(path, depth + 1) if path is not None else None
        for step in rest:
            if found is None:
                return None
            if step.type == "get_attr":
                field_name = _text(block, step).lstrip(".").strip()
                found = found.get(field_name) if isinstance(found, dict) else None
            elif step.type == "index" and step.named_children:
                inner = step.named_children[0].named_children
                at = self.value(block, inner[0], depth + 1) if inner else None
                if isinstance(found, list) and isinstance(at, int) and not isinstance(at, bool):
                    found = found[at] if 0 <= at < len(found) else None
                elif isinstance(found, dict) and isinstance(at, str):
                    found = found.get(at)
                else:
                    return None
            else:
                return None
        return found

    def string(self, block: _Block, expression: Syntax, depth: int = 0) -> str | None:
        """The text an expression comes to, or None when it is computed. Its depth is `value`'s, which bounds it."""
        node = expression
        while (
            node.type in ("expression", "literal_value", "template_expr")
            and len(node.named_children) == 1
        ):
            node = node.named_children[0]
        if node.type in ("string_lit", "quoted_template"):
            out = []
            for part in node.named_children:
                if part.type in ("quoted_template_start", "quoted_template_end"):
                    continue
                if part.type == "template_literal":
                    text = _text(block, part)
                    # An escape (`\\n`, `$${`, `%%{`) is not followed: a name rarely has one, and a wrong one is worse than none.
                    if "\\" in text or "$${" in text or "%%{" in text:
                        return None
                    out.append(text)
                elif (
                    part.type == "template_interpolation"
                    and len(part.named_children) == 3
                    and part.named_children[1].type == "expression"
                ):
                    inner = _as_text(self.value(block, part.named_children[1], depth + 1))
                    if inner is None:
                        return None
                    out.append(inner)
                else:
                    return None
                if sum(map(len, out)) > MAX_RESOLVED:
                    return None  # locals that double at each step stop here, not at 64 KB (the second audit, S5)
            return "".join(out)
        if node.type in ("expression", "function_call", "conditional"):
            return _as_text(self.value(block, node, depth + 1))
        return None

    def path(self, block: _Block, expression: Syntax) -> list[str] | None:
        """`local.x`, `var.x`, `data.TYPE.NAME.ATTR` or `TYPE.NAME.ATTR` as its parts; None for anything else.

        An index (`[0]`, `["k"]`) is a part like any other, and so a reference with one names no block.
        """
        children = (
            expression.named_children
        )  # the first is a `variable_expr`: each caller has seen it
        return [
            _text(block, children[0]),
            *(_text(block, child).lstrip(".").strip() for child in children[1:]),
        ]

    def target(self, path: list[str]) -> tuple[_Block, str] | None:
        """The block a reference names, and the attribute of it asked for."""
        if len(path) == 4 and path[0] == "data":
            block = self.module.named.get(("data", path[1], path[2]))
        elif (
            len(path) == 3
        ):  # `module.m.x`, `each.value.x` and their kin name no resource, and find none
            block = self.module.named.get(("resource", path[0], path[1]))
        else:
            return None
        return (block, path[-1]) if block is not None else None

    def attribute(self, path: list[str], depth: int) -> str | None:
        """What `TYPE.NAME.ATTR` comes to, where the attribute is one the block's own arguments name."""
        found = self.target(path)
        if found is None:
            return None
        block, wanted = found
        argument = NAMING.get(block.labels[0], {}).get(wanted)
        expression = block.attributes.get(argument) if argument else None
        return self.string(block, expression, depth + 1) if expression is not None else None


def _as_text(found: object | None) -> str | None:
    """A value as text, as Terraform makes one in a string: a number's digits, true or false."""
    if isinstance(found, bool):
        return "true" if found else "false"
    if isinstance(found, (str, int)):
        return str(found)
    return None


class _Entry:
    """The store entry one data source or resource names, or why it cannot be told."""

    def __init__(
        self, values: _Values, block: _Block, repository: str, repositories: tuple[str, ...] = ()
    ) -> None:
        self.values, self.block, self.repository, self.repositories = (
            values,
            block,
            repository,
            repositories,
        )
        self.why = ""
        self.attrs: tuple[tuple[str, str], ...] = ()  # on the edge to the entry
        self.note = ""  # said of an entry that is read, and not wholly told
        self.hints = ""  # beside the note: what may tell it, and does not

    def get(self, name: str) -> str | None:
        expression = self.block.attributes.get(name)
        if expression is None:
            return ""
        found = self.values.string(self.block, expression)
        if found is None and not self.why:
            self.why = f"{name} is computed"
        return found

    def gcp(self, name_attribute: str) -> Node | None:
        expression = self.block.attributes.get(name_attribute)
        path = (
            self.values.path(self.block, expression)
            if expression is not None
            and expression.named_children
            and expression.named_children[0].type == "variable_expr"
            else None
        )
        target = self.values.target(path) if path is not None else None
        if target is not None and target[0].labels[0] == "google_secret_manager_secret":
            # `google_secret_manager_secret.s.id`: that resource's secret, in its project.
            made = _Entry(self.values, target[0], self.repository)
            name, project = made.get("secret_id"), made.get("project")
            self.why = made.why and f"{name_attribute}: {made.why}"
        else:
            name, project = self.get(name_attribute), self.get("project")
        if name is None or project is None:
            return None
        whole = GCP_NAME.fullmatch(name)
        if whole is not None and not whole["version"]:
            return gcp_secret(
                "" if whole["project"].startswith("$") else whole["project"],
                whole["name"],
                whole["location"] or "",
            )
        if not GCP_SECRET.fullmatch(name) or (project and not GCP_PROJECT.fullmatch(project)):
            self.why = self.why or f"{name_attribute} is not a secret id"
            return None
        return gcp_secret(project, name)

    def node(self) -> Node | None:
        kind = self.block.labels[0]
        if kind in ("aws_secretsmanager_secret_version", "aws_secretsmanager_secret"):
            secret_id = (
                self.get("secret_id")
                if "secret_id" in self.block.attributes
                else self.get("name")
                if "name" in self.block.attributes
                else self.get("arn")
            )
            if not secret_id or not (
                _AWS_ID.fullmatch(secret_id) or _SM_ARN_WHOLE.fullmatch(secret_id)
            ):
                return None
            return aws_secret(secret_id)
        if kind == "aws_ssm_parameter":
            name = self.get("name")
            name = name.rsplit(":", 1)[0] if name and name.rsplit(":", 1)[-1].isdigit() else name
            return aws_parameter(name) if name and _SSM_NAME.fullmatch(name) else None
        if kind in (
            "google_secret_manager_secret_version",
            "google_secret_manager_secret_version_access",
        ):
            return self.gcp("secret")
        if kind == "google_secret_manager_secret":
            return self.gcp("secret_id")
        if kind == "azurerm_key_vault_secret":
            name, vault = self.get("name"), self._vault()
            return azure_secret(vault, name) if name and vault and KV_NAME.fullmatch(name) else None
        if kind == "vault_kv_secret_v2":
            mount, name = self.get("mount"), self.get("name")
            return (
                vault_mount(mount.strip("/"), name.strip("/"))
                if mount and name and _plain_path(mount) and _plain_path(name)
                else None
            )
        if kind in ("vault_kv_secret", "vault_generic_secret"):
            path = self.get("path")
            return vault_path(path.strip("/")) if path and _plain_path(path) else None
        if kind == "databricks_secret":
            scope, key = self.get("scope"), self.get("key")
            return (
                databricks_secret(scope, key)
                if scope and key and _plain_word(scope) and _plain_word(key)
                else None
            )
        if kind == "github_actions_organization_secret":
            return self._organisation()
        # github_actions_secret, github_actions_environment_secret: the level is not in the node.
        repository, name = self.get("repository"), self.get("secret_name")
        if not (repository and name and _plain_word(repository) and _plain_word(name)):
            return None
        # Terraform names a repository by its name alone; the graph, by where it was scanned (`github.com/org/app`).
        # One scanned repository of that name is the one it means (the second audit of 2026-11-29, L6).
        scanned = [
            found
            for found in self.repositories
            if found.rsplit("/", 1)[-1].lower() == repository.lower()
        ]
        return github_secret(scanned[0] if len(scanned) == 1 else repository, name)

    def _organisation(self) -> Node | None:
        """An organisation's secret, in the organisation its root module's provider manages; or with the owner not written."""
        name = self.get("secret_name")
        if not (name and _plain_word(name)):
            return None
        visibility = self.get("visibility") or ""
        visibility = visibility if visibility in ("all", "private", "selected") else ""
        github = self.values.github
        if github.owner:
            self.attrs = attrs(owner_from=bounded(github.how))
            return organisation_secret(github.host, github.owner, name, visibility)
        hints = [*github.hints, *self._selected_owners()]
        self.attrs = attrs(owner_hints=bounded(", ".join(hints)))
        self.note = bounded(f"the organisation is not written: {github.how}")
        self.hints = (
            f" (hints, never used to pin it: {', '.join(hints)})" if hints else " (no hint of it)"
        )
        upper = name.upper()
        return Node(
            f"gh-org-secret:{github.host}:{upper}",
            "github-actions-secret",
            attrs(host=github.host, name=upper, level="organisation", visibility=visibility),
        )

    def _selected_owners(self) -> list[str]:
        """The owners in a written `full_name = "OWNER/REPO"` of each repository `selected_repository_ids` names.

        GitHub's REST reference (2026-03-10, "Create or update an organization secret") does not say
        such a repository must be the organisation's own, so this is a hint and never pins it.
        """
        expression = self.block.attributes.get("selected_repository_ids")
        node = _unwrapped(expression) if expression is not None else None
        found: list[str] = []
        for item in _list(node) if node is not None else []:
            inner = _unwrapped(item)
            children = inner.named_children if inner.type == "expression" else []
            path = (
                self.values.path(self.block, inner)
                if children and children[0].type == "variable_expr"
                else None
            )
            if not path or len(path) != 4 or path[:2] != ["data", "github_repository"]:
                continue
            block = self.values.module.named.get(("data", "github_repository", path[2]))
            full = (
                self.values.string(block, block.attributes["full_name"])
                if block is not None and "full_name" in block.attributes
                else None
            )
            if full and full.count("/") == 1:
                found.append(f"selected repository {full}")
        return sorted(set(found))

    def _vault(self) -> str | None:
        expression = self.block.attributes.get("key_vault_id")
        if expression is None:
            self.why = self.why or "key_vault_id is not written"
            return None
        path = (
            self.values.path(self.block, expression)
            if expression.named_children and expression.named_children[0].type == "variable_expr"
            else None
        )
        # Through locals, as a name is: `key_vault_id = local.kv_id`, where `kv_id = data.azurerm_key_vault.kv.id` (L8).
        for _ in range(MAX_DEPTH):
            if path is None or len(path) != 2 or path[0] != "local":
                break
            found = self.values.module.values.get(f"local.{path[1]}")
            path = (
                self.values.path(found[0], found[1])
                if found is not None
                and found[1].named_children
                and found[1].named_children[0].type == "variable_expr"
                else None
            )
        target = self.values.target(path) if path is not None else None
        if target is None or target[0].labels[0] != "azurerm_key_vault" or target[1] != "id":
            self.why = self.why or "key_vault_id is not a key vault's id written in this module"
            return None
        vault = self.values.attribute(path, 0)  # type: ignore[arg-type]
        if vault is None:
            self.why = self.why or "the key vault's name is computed"
        elif not AZURE_VAULT.fullmatch(vault):
            self.why = (
                self.why or "the key vault's name is not one Azure takes"
            )  # it would be a node's id (L8)
            return None
        return vault


def _plain_path(text: str) -> bool:
    parts = text.strip("/").split("/")
    return (
        all(
            part and part not in (".", "..") and all(c.isalnum() or c in "_.-@" for c in part)
            for part in parts
        )
        and len(text) <= 400
    )


def _plain_word(text: str) -> bool:
    return 0 < len(text) <= 128 and all(c.isalnum() or c in "_.@-" for c in text)


@dataclass(frozen=True)
class VarFile:
    """A variables file the operator states for a root module (`--var-file DIR=FILE`): the module's directory, the file, its text and digest."""

    directory: str
    path: str
    text: str
    sha256: str


def load_var_file(stated: str) -> VarFile:
    """The variables file a `--var-file DIR=FILE` names, read: as Terraform's own `-var-file` takes one for DIR.

    Args:
        stated: The `FILE` of a `--var-file DIR=FILE`.

    Returns:
        The variables file, read and checked the way `terraform -var-file` reads it.
    """
    directory, equals, path = stated.partition("=")
    directory = posixpath.normpath(directory.strip() or ".").strip("/") or "."
    name = bounded(os.path.basename(path))
    if not equals or not path or directory == ".." or directory.startswith("../"):
        raise ValueError(
            f"--var-file takes DIR=FILE, a root module's directory in the tree and a variables file, not {bounded(stated)!r}"
        )
    with open_regular(path) as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"{name} is larger than a variables file can be")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{name} is not UTF-8 text") from None
    if path.endswith(".json"):
        converted = _json_variables(data)
        if converted is None:
            raise ValueError(
                f"{name} is not a variables file in JSON: one object, its keys variables' names"
            )
        return VarFile(directory, path, converted.decode(), hashlib.sha256(data).hexdigest())
    if Parser(_HCL).parse(data).root_node.has_error:
        raise ValueError(f"{name} is not a variables file Terraform could read")
    return VarFile(directory, path, text, hashlib.sha256(data).hexdigest())


def _assignments(rel: str, data: bytes, root: Syntax) -> dict[str, tuple[_Block, Syntax]]:
    """What a variables file sets: each attribute of its body is a variable's value."""
    whole = _Block(rel, data, root, "tfvars", ())
    body = next((child for child in root.named_children if child.type == "body"), None)
    return {
        f"var.{_text(whole, attribute.named_children[0])}": (whole, attribute.named_children[-1])
        for attribute in (body.named_children if body is not None else ())
        if attribute.type == "attribute"
    }


def parse(files: Iterable[tuple[str, str]], facts: Facts) -> _Module:
    """One module's blocks: the `.tf` and `.tofu` files of one directory, and its auto-loaded `.tfvars` apart.

    Args:
        files: Each file of the directory, as (path, text).
        facts: The facts to record in.

    Returns:
        The module's blocks, with its auto-loaded variables files kept apart.
    """
    module = _Module()
    # In the order Terraform loads variables files: a later value wins (`_loaded`).
    for rel, text in sorted(files, key=lambda item: _loaded(item[0])):
        data = text.encode("utf-8")
        if rel.endswith(".json"):
            converted = _json_variables(data)  # a file the walk took is not past MAX_BYTES
            if converted is None:
                facts.notes.add(
                    Note(
                        rel,
                        "terraform-not-read",
                        "not a variables file in JSON: one object of variables",
                    )
                )
                continue
            data = converted
        if len(data) > MAX_BYTES:
            facts.notes.add(Note(rel, "terraform-not-read", "too large to read as Terraform"))
            facts.unresolved.add(
                Unresolved(rel, 1, READER_DATA, "too large to read as Terraform", "")
            )
            continue
        root = Parser(_HCL).parse(data).root_node
        if root.has_error:
            facts.notes.add(
                Note(
                    rel,
                    "terraform-partly-parsed",
                    "the parser did not accept all of it; read where it recovered",
                )
            )
        if is_tfvars(rel):
            module.tfvars.update(_assignments(rel, data, root))
            continue
        for block in _blocks(rel, data, root):
            module.blocks.append(block)
            one = block.labels[0] if len(block.labels) == 1 else None
            if block.kind == "locals":
                module.values.update(
                    {
                        f"local.{name}": (block, expression)
                        for name, expression in block.attributes.items()
                    }
                )
            elif block.kind == "variable" and one is not None:
                if "default" in block.attributes:
                    module.values.setdefault(f"var.{one}", (block, block.attributes["default"]))
                if _text(block, block.attributes.get("type", block.node)).startswith("set("):
                    module.sets.add(f"var.{one}")
                sens = block.attributes.get("sensitive")
                if sens is not None and _text(block, _unwrapped(sens)).strip() == "true":
                    module.sensitive.add(f"var.{one}")
            elif block.kind == "output" and one is not None and "value" in block.attributes:
                module.outputs[one] = (block, block.attributes["value"])
            elif block.kind == "module" and one is not None:
                module.calls[one] = block
            elif block.kind == "provider" and one is not None:
                module.providers.setdefault(one, []).append(block)
            elif block.kind in ("data", "resource") and len(block.labels) == 2:
                module.named[(block.kind, *block.labels)] = block
    return module


def read_modules(
    by_directory: dict[str, list[tuple[str, str]]],
    repository_of: Callable[[str], str],
    facts: Facts,
    repositories: Iterable[str] = (),
    progress: Progress = QUIET,
    var_files: Sequence[VarFile] = (),
    github_owners: Sequence[tuple[str, str]] = (),
    read: Callable[[str], str | None] = lambda rel: None,
) -> None:
    """Read every module of a tree: each root module on its own, and each module it calls once for each call.

    A module that a `module` block in the tree calls by a local path (`source = "./x"` or
    `"../x"`, a literal that starts so, as Terraform's module sources reference v1.17 has it) is
    read once for each call, and for each instance of a call with `count` or `for_each`: its
    variables are what the call gives them, worked out where the call is, else their defaults.
    A child's own `.tfvars` is not loaded, as Terraform loads variable files for the root module
    alone. A module no local call in the tree reaches is a root module, read on its own with its
    `.tfvars`, as before. `module.NAME.OUTPUT` is what that output's `value` comes to in the call
    (one without `count` or `for_each`). A call of a module it is already inside, or deeper than
    MAX_MODULE_DEPTH, is unresolved, as is each call past MAX_MODULE_READS reads from one root module
    (nested `count` multiplies; each root module has its own budget, so one never cuts
    another's calls short). The evidence names the call: `resource TYPE.NAME in
    module.db`.

    `var_files` are variables files the operator states for a root module, as Terraform's
    `-var-file` gives them: in the order given, each over the module's auto-loaded `.tfvars` and
    the file before. A file for a directory that is not a root module of the tree is refused.

    Args:
        by_directory: The files of each directory, as (path, text).
        repository_of: Returns the repository a path belongs to.
        facts: The facts to record in.
        repositories: The repositories read, by name.
        progress: Reports progress as the work runs.
        var_files: The variables files the operator stated for root modules, in the order given.
        github_owners: The (directory, organisation) pairs the operator stated for the GitHub provider.
        read: A JSON file of the tree's text by its path, for `file()`; None if it is not one read.
    """
    names = tuple(repositories)
    parsed = {
        directory: parse(files, facts)
        for directory, files in progress.track(
            "reading Terraform modules", sorted(by_directory.items())
        )
    }
    called = {
        child
        for directory, module in parsed.items()
        for call in module.calls.values()
        if (child := _local_source(directory, call)) in parsed
    }
    for stated in var_files:
        directory = (
            "" if stated.directory == "." else stated.directory
        )  # the tree's top, as `modules` keys it
        if directory not in parsed or directory in called:
            raise ValueError(
                f"--var-file: {bounded(stated.directory)!r} is not a root module of the tree "
                f"({'another module calls it' if directory in parsed else 'no Terraform was read there'}): "
                "a variables file is for the module Terraform is run in"
            )
        data = stated.text.encode("utf-8")
        parsed[directory].tfvars.update(
            _assignments(f"{stated.directory}/--var-file", data, Parser(_HCL).parse(data).root_node)
        )
    # The modules that name a store entry, themselves or through one they call: a call of any other is not spoken of.
    relevant = {
        directory
        for directory, module in parsed.items()
        if any(
            (block.kind == "data" and block.labels[:1] and block.labels[0] in READS)
            or (block.kind == "resource" and block.labels[:1] and block.labels[0] in MANAGES)
            for block in module.blocks
        )
    }
    for _ in parsed:  # at most one more for each module: what a relevant module's caller is
        more = {
            directory
            for directory, module in parsed.items()
            if any(_local_source(directory, call) in relevant for call in module.calls.values())
        }
        if more <= relevant:
            break
        relevant |= more

    def values_of(
        directory: str,
        given: dict[str, object] | None,
        env_given: dict[str, object] | None = None,
    ) -> _Values:
        module = parsed[directory]
        values = _Values(module, given, module.tfvars if given is None else {})
        values.env_given = env_given
        # Each call this module makes, worked out once, and each of its outputs once: an output an input
        # refers to is not worked out again for each place that refers to it. A loop finds its own entry
        # still being worked out, and is computed.
        children: dict[str, _Values | None] = {}
        known: dict[tuple[str, str], object | None] = {}

        def output(name: str, wanted: str, depth: int) -> object | None:
            if (name, wanted) in known:
                return known[(name, wanted)]
            known[(name, wanted)] = None
            call = module.calls.get(name)
            child = _local_source(directory, call) if call is not None else None
            if (
                call is None
                or child not in parsed
                or "count" in call.attributes
                or "for_each" in call.attributes
            ):
                return None
            written = parsed[child].outputs.get(wanted)
            if written is None:
                return None
            if name not in children:
                children[name] = None
                children[name] = values_of(
                    child, _inputs(values, call, depth), _env_inputs(values, call, depth)
                )
            inner = children[name]
            if inner is None:
                return None
            known[(name, wanted)] = inner.value(written[0], written[1], depth + 1)
            return known[(name, wanted)]

        values.output = output
        return values

    owners = _github_owners(parsed, called, github_owners, facts)
    reads = [0]  # how many times a module has been read from the root module being read
    visited: set[str] = set()

    def visit(
        directory: str,
        given: dict[str, object] | None,
        where: str,
        stack: tuple[str, ...],
        env_given: dict[str, object] | None = None,
    ) -> None:
        visited.add(directory)
        values = values_of(directory, given, env_given)
        values.github = owners.get(stack[0], Owner())  # a provider is the root module's
        values.root_dir, values.read = stack[0], read
        values.paths = {
            "path.module": posixpath.relpath(directory or ".", stack[0] or "."),
            "path.root": ".",
        }
        reads[0] += 1
        _read(parsed[directory], values, repository_of(directory), facts, names, where)
        for name, call in sorted(parsed[directory].calls.items()):
            child = _local_source(directory, call)
            if child not in parsed:
                continue
            shown = f"module {name}" + (f" in {where}" if where else "")
            if child in stack or len(stack) > MAX_MODULE_DEPTH:
                facts.unresolved.add(
                    Unresolved(
                        call.rel,
                        call.line(),
                        READER_DATA,
                        "the module calls one it is inside, or is called deeper than can be read",
                        bounded(shown),
                    )
                )
                continue
            instances, why = _instances(values, call)
            if why and child in relevant:
                facts.unresolved.add(
                    Unresolved(call.rel, call.line(), READER_DATA, why, bounded(shown))
                )
            for key, instance in instances:
                if reads[0] >= MAX_MODULE_READS:
                    facts.unresolved.add(
                        Unresolved(
                            call.rel,
                            call.line(),
                            READER_DATA,
                            "the modules are called more times than can be read",
                            bounded(shown),
                        )
                    )
                    break
                values.instance = instance
                inputs = _inputs(values, call, 0)
                env_in = _env_inputs(values, call, 0)
                visit(
                    child,
                    inputs,
                    f"{where}.module.{name}{key}".lstrip("."),
                    (*stack, child),
                    env_in,
                )

    for directory in sorted(parsed):
        if directory not in called:
            reads[0] = (
                0  # its own budget: a root module read earlier never cuts this one's calls short
            )
            visit(directory, None, "", (directory,))
    calls_of = {
        directory: {
            child
            for call in module.calls.values()
            if (child := _local_source(directory, call)) in parsed
        }
        for directory, module in parsed.items()
    }

    def in_cycle(directory: str) -> bool:
        pending, seen = list(calls_of[directory]), set[str]()
        while pending:
            current = pending.pop()
            if current == directory:
                return True
            pending.extend(calls_of[current] - seen)
            seen.add(current)
        return False

    for directory in sorted(parsed):
        # Modules that only call each other have no root: read each as one, and the cycle is noted.
        if directory not in visited and in_cycle(directory):
            visit(directory, None, "", (directory,))


def _github_owners(
    parsed: dict[str, _Module],
    called: set[str],
    stated: Sequence[tuple[str, str]],
    facts: Facts,
) -> dict[str, Owner]:
    """For each root module, the organisation its GitHub provider manages, as far as the files and the operator say.

    In this order (decision ag, and the provider's own order, terraform-provider-github v6.13.0,
    "Owner"): `--github-owner DIR=ORG`, stated; else the provider's `organization`, written out,
    which the provider takes before any environment variable; else the `GITHUB_ORGANIZATION` or
    `GITHUB_OWNER` that every workflow step running Terraform in the module's directory gives,
    where they all give one and the same. Never keylineage's own environment, nor a state file. Where
    none says, the provider's written `owner` is a hint only: an environment variable the runner
    sets wins over it, and with neither the token's own owner is taken.
    """
    found: dict[str, Owner] = {}
    told = dict(stated)
    for directory in told:
        key = "" if directory == "." else directory
        if key not in parsed or key in called:
            raise ValueError(
                f"--github-owner: {bounded(directory)!r} is not a root module of the tree: "
                "an organisation is stated for the module Terraform is run in"
            )
    for directory, module in parsed.items():
        if directory in called:
            continue
        values = _Values(module, None, module.tfvars)
        providers = module.providers.get("github", [])
        provider = providers[0] if len(providers) == 1 else None

        def written(name: str, provider: _Block | None = provider, values: _Values = values) -> str:
            text = (
                values.string(provider, provider.attributes[name])
                if provider is not None and name in provider.attributes
                else None
            )
            return text if text and _ORGANISATION.fullmatch(text) else ""

        base = (
            values.string(provider, provider.attributes["base_url"])
            if provider is not None and "base_url" in provider.attributes
            else None
        )
        host = (base or "").split("://", 1)[-1].split("/", 1)[0].lower()
        host = "github.com" if host in ("", "api.github.com") else host
        stated_here = told.get(directory or ".")
        runs = [run for run in facts.terraform_runs if run.directory == directory]
        said = {run.owner for run in runs}
        if stated_here:
            found[directory] = Owner(stated_here, "stated with --github-owner", host)
        elif written("organization"):
            found[directory] = Owner(written("organization"), "the provider's organization", host)
        elif runs and len(said) == 1 and "" not in said:
            first = min(runs, key=lambda run: (run.file, run.line))
            found[directory] = Owner(
                first.owner, f"{first.said} where {first.file}:{first.line} runs Terraform", host
            )
        else:
            how = (
                "workflows that run Terraform here give "
                + "; ".join(sorted({f"{run.said} ({run.file}:{run.line})" for run in runs}))
                if runs
                else "no workflow read runs Terraform here, and none was stated"
            )
            hints = (f"the provider's owner {written('owner')}",) if written("owner") else ()
            found[directory] = Owner("", how, host, hints)
    return found


def _local_source(directory: str, call: _Block) -> str | None:
    """The directory a `module` block calls by a local path, in the tree's paths; None for any other source."""
    expression = call.attributes.get("source")
    node = expression
    while (
        node is not None
        and node.type in ("expression", "literal_value", "template_expr")
        and len(node.named_children) == 1
    ):
        node = node.named_children[0]
    if node is None or node.type not in ("string_lit", "quoted_template"):
        return None
    parts = [child for child in node.named_children if child.type == "template_literal"]
    text = _text(call, parts[0]) if len(parts) == 1 else ""
    if len(node.named_children) != len(parts) + 2 or not text.startswith(("./", "../")):
        return None
    found = posixpath.normpath(posixpath.join(directory, text))
    return None if found == ".." or found.startswith("../") else found


def _inputs(values: _Values, call: _Block, depth: int) -> dict[str, object]:
    """What a call gives each of the called module's variables, worked out where the call is; None where computed."""
    return {
        f"var.{name}": values.value(call, expression, depth + 1)
        for name, expression in call.attributes.items()
        if name not in MODULE_META
    }


def _env_inputs(values: _Values, call: _Block, depth: int) -> dict[str, object]:
    """Strict literal-only module call inputs for environment literal shape extraction."""
    return {
        f"var.{name}": _env_value(values, call, expression, depth + 1)
        for name, expression in call.attributes.items()
        if name not in MODULE_META
    }


def _read(
    module: _Module,
    values: _Values,
    repository: str,
    facts: Facts,
    repositories: tuple[str, ...],
    where: str,
) -> None:
    """What one module names, read once: as a root module, or in one call of it (`where`)."""
    found: dict[tuple[str, str], Node] = {}  # (type, name) of a data source -> the entry it reads
    for block in module.blocks:
        if block.kind not in ("data", "resource") or len(block.labels) != 2:
            continue
        kind = block.labels[0]
        if (block.kind == "data" and kind not in READS) or (
            block.kind == "resource" and kind not in MANAGES
        ):
            continue
        reader = READER_DATA if block.kind == "data" else READER_RESOURCE
        named = f"{block.kind} {kind}.{block.labels[1]}"
        instances, why = _instances(values, block)
        if why:
            facts.unresolved.add(Unresolved(block.rel, block.line(), reader, why, bounded(named)))
        for key, instance in instances:
            values.instance = instance
            entry = _Entry(values, block, repository, repositories)
            node = entry.node()
            shown = f"{named}{key}" + (f" in {where}" if where else "")
            if node is None:
                facts.unresolved.add(
                    Unresolved(
                        block.rel,
                        block.line(),
                        reader,
                        bounded(entry.why or "the entry is not named plainly"),
                        bounded(shown),
                    )
                )
                continue
            source = file_node(block.rel)
            facts.node(source)
            facts.edge(
                Edge(
                    source.id,
                    facts.node(node),
                    "reads" if block.kind == "data" else "manages",
                    "",
                    entry.attrs,
                ),
                Evidence(block.rel, block.line(), reader, bounded(shown)),
            )
            if entry.note:
                facts.unresolved.add(
                    Unresolved(
                        block.rel, block.line(), reader, entry.note, bounded(shown + entry.hints)
                    )
                )
            if block.kind == "data" and not key:
                found[(kind, block.labels[1])] = node
    # An ECS task definition: the names its containers are given for secrets and plain environment shapes.
    for block in module.blocks:
        if (
            block.kind == "resource"
            and block.labels[:1] == ("aws_ecs_task_definition",)
            and len(block.labels) == 2
            and "container_definitions" in block.attributes
        ):
            for key, instance in _instances(values, block)[0]:
                values.instance = instance
                _containers(values, block, repository, facts, where, key)
    # Non-secret resources: plain environment variable maps and blocks (never secret stores or K8s Secrets).
    for block in module.blocks:
        if block.kind != "resource" or len(block.labels) != 2:
            continue
        kind = block.labels[0]
        if kind in MANAGES or kind.startswith("kubernetes_secret"):
            continue
        for _, instance in _instances(values, block)[0]:
            values.instance = instance
            _env_places(values, block, repository, facts)
    # A value written from a data source's value is a copy of that entry.
    for block in module.blocks:
        if block.kind != "resource" or len(block.labels) != 2 or block.labels[0] not in WRITES:
            continue
        for key, instance in _instances(values, block)[0]:  # each instance writes its own entry
            values.instance = instance
            written = _Entry(values, block, repository, repositories).node()
            for argument in WRITES[block.labels[0]]:
                expression = block.attributes.get(argument)
                for source in (
                    _data_values(values, block, expression, found)
                    if expression is not None and written is not None
                    else ()
                ):
                    facts.edge(
                        Edge(written.id, source.id, "copied-from"),  # type: ignore[union-attr]
                        Evidence(
                            block.rel,
                            block.line(expression),
                            READER_COPY,
                            bounded(f"{block.labels[0]}.{block.labels[1]}{key}.{argument}"),
                        ),
                    )
    _azure_entra(values, module, repository, facts, repositories)


def _tf_ref(values: _Values, block: _Block, expression: Syntax) -> tuple[_Block, str] | None:
    """Resolve a Terraform expression (through `local.*` aliases) to `(target_block, attribute)`."""
    node = _unwrapped(expression)
    children = node.named_children if node.type == "expression" else []
    path = values.path(block, node) if children and children[0].type == "variable_expr" else None
    for _ in range(MAX_DEPTH):
        if path is None or len(path) != 2 or path[0] != "local":
            break
        found = values.module.values.get(f"local.{path[1]}")
        if (
            found is None
            or not found[1].named_children
            or found[1].named_children[0].type != "variable_expr"
        ):
            path = None
            break
        path = values.path(found[0], found[1])
    return values.target(path) if path is not None else None


def _entra_app_node(values: _Values, block: _Block, depth: int = 0) -> Node:
    """Resolve an `azuread_application*` or `azuread_service_principal` block to an `entra-app` node."""
    if block.labels[0] == "azuread_service_principal" and depth < MAX_DEPTH:
        for attr_name in ("client_id", "application_id"):
            if (
                (expr := block.attributes.get(attr_name)) is not None
                and (target := _tf_ref(values, block, expr)) is not None
                and target[0].labels[0] in _ENTRA_APP_KINDS
            ):
                return _entra_app_node(values, target[0], depth + 1)
    display_name = ""
    if "display_name" in block.attributes:
        display_name = values.string(block, block.attributes["display_name"]) or ""
    for attr_name in ("client_id", "application_id"):
        if attr_name in block.attributes:
            raw_id = values.string(block, block.attributes[attr_name])
            if raw_id and _AZ_GUID.fullmatch(raw_id):
                return entra_app(raw_id, display_name)
    # By the module's directory too: `this` is the usual label, and two modules each have one.
    directory = posixpath.dirname(block.rel)
    label = f"{directory}/{block.labels[1]}" if directory else block.labels[1]
    return entra_app(f"tf.{label}", display_name or block.labels[1])


def _entra_app_for_expr(values: _Values, block: _Block, expr: Syntax | None) -> Node | None:
    """Resolve an `application_id`, `principal_id`, or `object_id` expression to an `entra-app` node."""
    if expr is None:
        return None
    target = _tf_ref(values, block, expr)
    if target is not None and target[0].labels[0] in _ENTRA_APP_KINDS:
        return _entra_app_node(values, target[0])
    if (text := values.string(block, expr)) and _AZ_GUID.fullmatch(text):
        return entra_app(text)
    return None


def _emit_tf_permission(
    facts: Facts,
    block: _Block,
    expr: Syntax | None,
    app_node: Node,
    auth_kind: str,
    resource: str,
    perm: str,
    scope_str: str = "",
    ep_host: str = "",
) -> None:
    """Emit `entra-app -> allows -> azure-permission`, `on -> provider:azure-entra`, and `allows -> host`."""
    perm_node = azure_permission(auth_kind, resource, perm, scope=scope_str, host=ep_host)
    app_id = facts.node(app_node)
    perm_id = facts.node(perm_node)
    line = block.line(expr)
    shown = bounded(f"{block.labels[0]}.{block.labels[1]}: {perm}")
    facts.edge(
        Edge(app_id, perm_id, "allows"),
        Evidence(block.rel, line, READER_RESOURCE, shown),
    )
    facts.edge(
        Edge(perm_id, facts.node(provider("azure-entra")), "on"),
        Evidence(block.rel, line, READER_RESOURCE, shown),
    )
    facts.edge(
        Edge(app_id, facts.node(provider("azure-entra")), "on"),
        Evidence(block.rel, line, READER_RESOURCE, bounded(f"{block.labels[0]}.{block.labels[1]}")),
    )
    if ep_host:
        facts.edge(
            Edge(perm_id, facts.node(host(ep_host)), "allows", "", attrs(permission=perm)),
            Evidence(block.rel, line, READER_RESOURCE, bounded(ep_host)),
        )


def _azure_entra(
    values: _Values,
    module: _Module,
    repository: str,
    facts: Facts,
    repositories: tuple[str, ...],
) -> None:
    """Extract Entra app secrets stored in TF, Entra Graph/API permissions, and Azure RBAC roles."""
    for block in module.blocks:
        if block.kind != "resource" or len(block.labels) != 2:
            continue
        kind = block.labels[0]
        if kind in WRITES:
            for _, instance in _instances(values, block)[0]:
                values.instance = instance
                written = _Entry(values, block, repository, repositories).node()
                if written is None:
                    continue
                for argument in WRITES[kind]:
                    expr = block.attributes.get(argument)
                    if expr is None:
                        continue
                    target = _tf_ref(values, block, expr)
                    if (
                        target is None
                        or target[0].labels[0] not in _ENTRA_SECRET_KINDS
                        or target[1] != "value"
                    ):
                        continue
                    pw_block = target[0]
                    app_node = _entra_app_for_expr(
                        values,
                        pw_block,
                        pw_block.attributes.get("application_id")
                        or pw_block.attributes.get("application_object_id")
                        or pw_block.attributes.get("service_principal_id"),
                    )
                    if app_node is None:
                        continue
                    app_id = facts.node(app_node)
                    facts.edge(
                        Edge(
                            facts.node(written),
                            app_id,
                            "sent-to",
                            "",
                            attrs(through=f"terraform.{pw_block.labels[0]}"),
                        ),
                        Evidence(
                            block.rel,
                            block.line(expr),
                            READER_RESOURCE,
                            bounded(f"{kind}.{block.labels[1]}.{argument}"),
                        ),
                    )
                    facts.edge(
                        Edge(app_id, facts.node(provider("azure-entra")), "on"),
                        Evidence(
                            pw_block.rel,
                            pw_block.line(),
                            READER_RESOURCE,
                            bounded(f"{pw_block.labels[0]}.{pw_block.labels[1]}"),
                        ),
                    )
        elif kind == "azuread_application":
            app_node = _entra_app_node(values, block)
            body = next((c for c in block.node.named_children if c.type == "body"), None)
            if body is None:
                continue
            for sub in body.named_children:
                if sub.type != "block" or not sub.named_children:
                    continue
                if _text(block, sub.named_children[0]) != "required_resource_access":
                    continue
                sub_body = next((c for c in sub.named_children if c.type == "body"), None)
                if sub_body is None:
                    continue
                res_app_expr = next(
                    (
                        item.named_children[-1]
                        for item in sub_body.named_children
                        if item.type == "attribute"
                        and _text(block, item.named_children[0]) == "resource_app_id"
                    ),
                    None,
                )
                res_app_id = values.string(block, res_app_expr) if res_app_expr is not None else ""
                res_name, res_host = entra.resolve_resource_app(res_app_id or "")
                for access in sub_body.named_children:
                    if access.type != "block" or not access.named_children:
                        continue
                    if _text(block, access.named_children[0]) != "resource_access":
                        continue
                    acc_body = next((c for c in access.named_children if c.type == "body"), None)
                    if acc_body is None:
                        continue
                    id_expr = next(
                        (
                            item.named_children[-1]
                            for item in acc_body.named_children
                            if item.type == "attribute"
                            and _text(block, item.named_children[0]) == "id"
                        ),
                        None,
                    )
                    role_id = values.string(block, id_expr) if id_expr is not None else ""
                    if not role_id:
                        continue
                    perm_name, _ = entra.resolve_graph_role(role_id)
                    _emit_tf_permission(
                        facts,
                        block,
                        id_expr,
                        app_node,
                        "api-access",
                        res_host or res_name or "entra-resource",
                        perm_name,
                        ep_host=res_host,
                    )
        elif kind == "azuread_application_api_access":
            app_node = _entra_app_for_expr(values, block, block.attributes.get("application_id"))
            if app_node is None:
                continue
            api_id = (
                values.string(block, block.attributes["api_client_id"])
                if "api_client_id" in block.attributes
                else ""
            )
            res_name, res_host = entra.resolve_resource_app(api_id or "")
            for attr_name in ("role_ids", "scope_ids"):
                expr = block.attributes.get(attr_name)
                if expr is None:
                    continue
                for item in _list(_unwrapped(expr)):
                    if role_id := values.string(block, item):
                        perm_name, _ = entra.resolve_graph_role(role_id)
                        _emit_tf_permission(
                            facts,
                            block,
                            item,
                            app_node,
                            "api-access",
                            res_host or res_name or "entra-resource",
                            perm_name,
                            ep_host=res_host,
                        )
        elif kind == "azuread_app_role_assignment":
            app_node = _entra_app_for_expr(
                values, block, block.attributes.get("principal_object_id")
            )
            if app_node is None:
                continue
            role_expr = block.attributes.get("app_role_id")
            role_id = values.string(block, role_expr) if role_expr is not None else ""
            if not role_id:
                continue
            perm_name, _ = entra.resolve_graph_role(role_id)
            res_expr = block.attributes.get("resource_object_id")
            res_target = _tf_ref(values, block, res_expr) if res_expr is not None else None
            res_label = (
                f"{res_target[0].labels[0]}.{res_target[0].labels[1]}"
                if res_target is not None
                else (values.string(block, res_expr) if res_expr is not None else "entra-resource")
            ) or "entra-resource"
            res_host = "graph.microsoft.com" if perm_name != role_id else ""
            _emit_tf_permission(
                facts,
                block,
                role_expr,
                app_node,
                "app-role",
                res_label,
                perm_name,
                ep_host=res_host,
            )
        elif kind == "azurerm_role_assignment":
            app_node = _entra_app_for_expr(values, block, block.attributes.get("principal_id"))
            if app_node is None:
                continue
            role_expr = block.attributes.get("role_definition_name") or block.attributes.get(
                "role_definition_id"
            )
            raw_role = values.string(block, role_expr) if role_expr is not None else ""
            if not raw_role:
                continue
            role_name = entra.resolve_rbac_role(raw_role)
            scope_expr = block.attributes.get("scope")
            scope_target = _tf_ref(values, block, scope_expr) if scope_expr is not None else None
            scope_str = ""
            ep_host = ""
            res_label = ""
            if scope_target is not None:
                tb, _ = scope_target
                tkind = tb.labels[0]
                tname = (
                    values.string(tb, tb.attributes["name"]) if "name" in tb.attributes else None
                ) or tb.labels[1]
                res_label = f"{tkind}:{tname}"
                if tkind == "azurerm_key_vault" and AZURE_VAULT.fullmatch(tname):
                    ep_host = f"{tname.lower()}.vault.azure.net"
                elif tkind == "azurerm_storage_account":
                    ep_host = f"{tname.lower()}.blob.core.windows.net"
                elif tkind == "azurerm_cognitive_account":
                    ep_host = "cognitiveservices.azure.com"
                elif tkind == "azurerm_servicebus_namespace":
                    ep_host = f"{tname.lower()}.servicebus.windows.net"
            else:
                scope_str = (
                    values.string(block, scope_expr) if scope_expr is not None else ""
                ) or ""
                ep_host = entra.host_for_arm_scope(scope_str) if scope_str else ""
                res_label = scope_str
            _emit_tf_permission(
                facts,
                block,
                role_expr,
                app_node,
                "rbac",
                res_label or "azure-scope",
                role_name,
                scope_str=scope_str,
                ep_host=ep_host,
            )
        elif kind == "azurerm_key_vault_access_policy":
            app_node = _entra_app_for_expr(values, block, block.attributes.get("object_id"))
            if app_node is None:
                continue
            kv_expr = block.attributes.get("key_vault_id")
            kv_target = _tf_ref(values, block, kv_expr) if kv_expr is not None else None
            vault_name = ""
            if kv_target is not None and kv_target[0].labels[0] == "azurerm_key_vault":
                vault_name = (
                    values.string(kv_target[0], kv_target[0].attributes["name"])
                    if "name" in kv_target[0].attributes
                    else None
                ) or kv_target[0].labels[1]
            if not vault_name:
                continue
            ep_host = (
                f"{vault_name.lower()}.vault.azure.net" if AZURE_VAULT.fullmatch(vault_name) else ""
            )
            perm_parts: list[str] = []
            for p_kind, attr_name in (
                ("secrets", "secret_permissions"),
                ("keys", "key_permissions"),
                ("certs", "certificate_permissions"),
            ):
                p_expr = block.attributes.get(attr_name)
                if p_expr is None:
                    continue
                perms = sorted(
                    {
                        p.lower()
                        for item in _list(_unwrapped(p_expr))
                        if (p := values.string(block, item))
                    }
                )
                if perms:
                    perm_parts.append(f"{p_kind}={','.join(perms)}")
            if perm_parts:
                _emit_tf_permission(
                    facts,
                    block,
                    kv_expr,
                    app_node,
                    "keyvault-policy",
                    vault_name.lower(),
                    ";".join(perm_parts),
                    ep_host=ep_host,
                )


def _unwrapped(node: Syntax) -> Syntax:
    while (
        node.type in ("expression", "literal_value", "template_expr")
        and len(node.named_children) == 1
    ):
        node = node.named_children[0]
    return node


def _written(
    values: _Values,
    block: _Block,
    expression: Syntax,
    depth: int = 0,
    allow_sensitive: bool = True,
) -> tuple[_Block, Syntax] | None:
    """Where a value is written, followed through `local.x` and `var.x` as they are written; None past that.

    A container definition is read by its structure, not as a whole value, so that one computed
    field (an image's tag) does not hide the names beside it.
    """
    node = _unwrapped(expression)
    children = node.named_children if node.type == "expression" else []
    if (
        len(children) == 2
        and children[0].type == "variable_expr"
        and children[1].type == "get_attr"
        and _text(block, children[0]) in ("local", "var")
    ):
        if depth >= MAX_DEPTH:
            return None
        name = f"{_text(block, children[0])}.{_text(block, children[1]).lstrip('.').strip()}"
        if not allow_sensitive and name in values.module.sensitive:
            return None
        if values.given is not None and name in values.given:
            return None  # a call's value, worked out already: its structure is not at hand
        written = values.tfvars.get(name) or values.module.values.get(name)
        return (
            _written(values, written[0], written[1], depth + 1, allow_sensitive=allow_sensitive)
            if written
            else None
        )
    return block, node


def _fields(block: _Block, node: Syntax) -> dict[str, Syntax]:
    """An object written out, by its keys written plainly; empty for anything else."""
    if node.type != "collection_value" or node.named_children[0].type != "object":
        return {}
    found: dict[str, Syntax] = {}
    for item in node.named_children[0].named_children:
        if item.type != "object_elem":
            continue
        key = _unwrapped(item.named_children[0])
        literal = [part for part in key.named_children if part.type == "template_literal"]
        if key.type == "variable_expr":
            found[_text(block, key)] = item.named_children[-1]
        elif (
            key.type in ("string_lit", "quoted_template")
            and len(key.named_children) == len(literal) + 2 == 3
        ):
            found[_text(block, literal[0])] = item.named_children[-1]
    return found


def _list(node: Syntax) -> list[Syntax]:
    """A list written out, its items; empty for anything else."""
    if node.type != "collection_value" or node.named_children[0].type != "tuple":
        return []
    return [item for item in node.named_children[0].named_children if item.type == "expression"]


def _value_from(
    values: _Values, block: _Block, expression: Syntax
) -> tuple[Node, tuple[tuple[str, str], ...]] | str | None:
    """The entry a container's `valueFrom` names: written out, a secret's or parameter's block, or one with a JSON key after it."""
    node = _unwrapped(expression)
    suffix = ""
    if node.type == "quoted_template":
        parts = [
            part
            for part in node.named_children
            if part.type not in ("quoted_template_start", "quoted_template_end")
        ]
        if (
            len(parts) == 2
            and parts[0].type == "template_interpolation"
            and parts[1].type == "template_literal"
        ):
            node, suffix = _unwrapped(parts[0].named_children[1]), _text(block, parts[1])
    children = node.named_children if node.type == "expression" else []
    path = values.path(block, node) if children and children[0].type == "variable_expr" else None
    target = values.target(path) if path is not None else None
    if (
        target is not None
        and target[0].labels[0]
        in (
            "aws_secretsmanager_secret",
            "aws_ssm_parameter",
        )
        and target[1] in ("arn", "id", "name")
    ):
        named = _Entry(values, target[0], "").node()
        if named is None:
            return "the secret or parameter it names is not named plainly"
        if not suffix:
            return named, ()
        found = _SECRET_SUFFIX.fullmatch(suffix)
        if named.kind != "aws-secretsmanager" or found is None:
            return "a part after the secret's ARN is not plain"
        return aws_secret(dict(named.attrs)["secret_id"], found["key"]), attrs(
            version_stage=found["stage"], version_id=found["id"]
        )
    text = values.string(block, expression)
    return ecs_entry(text) if text is not None else "computed"


def _containers(
    values: _Values,
    block: _Block,
    repository: str,
    facts: Facts,
    where: str,
    key: str,
) -> None:
    """The secrets and plain environment shapes of an `aws_ecs_task_definition`'s containers.

    `container_definitions` is read as the provider takes it (`aws_ecs_task_definition`,
    terraform-provider-aws v6.74.0, read 2026-12-01): `jsonencode` of a list written out, or a
    heredoc of JSON with nothing interpolated, followed through locals and variables; or a JSON
    file of the tree it reads (`file(...)`). Anything else is unresolved.
    """
    family = (
        values.string(block, block.attributes["family"]) if "family" in block.attributes else ""
    )
    shown = f"resource aws_ecs_task_definition.{block.labels[1]}{key}" + (
        f" in {where}" if where else ""
    )

    def bind(
        name: str,
        found: tuple[Node, tuple[tuple[str, str], ...]] | str | None,
        line: int,
        text: str,
        container: str,
        rel: str = "",
    ) -> None:
        # Where the binding is written: the module's file, or the JSON file it reads.
        rel = rel or block.rel
        if not _ENV_NAME.fullmatch(name) or not isinstance(found, tuple):
            # What the entry says: the name it was written under, and where it was read from. The
            # text of a binding this did not read is empty, so a plaintext `value` where a
            # `valueFrom` belongs, and a `valueFrom` that named no entry, are never quoted back.
            said = f"{name}: {text}" if text else name
            facts.unresolved.add(
                Unresolved(
                    rel,
                    line,
                    READER_ECS,
                    bounded(
                        found
                        if isinstance(found, str)
                        else "the name or the value is computed, or not written"
                    ),
                    bounded(said),
                )
            )
            return
        node, edge_attrs = found
        source = facts.node(file_node(rel))
        facts.edge(
            Edge(
                source,
                facts.node(node),
                "mentions",
                name,
                tuple(sorted((*edge_attrs, ("container", container), ("family", family or "")))),
            ),
            Evidence(rel, line, READER_ECS, bounded(f"{name} <- {text} ({shown})")),
        )

    def place(name: str, raw: str | None, line: int, rel: str = "") -> None:
        _record_env_place(rel or block.rel, repository, name, raw, line, READER_ECS_ENV, facts)

    if (
        _jsonencoded(values, block, bind, place)
        or _heredoc(values, block, bind, place)
        or _from_file(values, block, bind, place)
    ):
        return
    facts.unresolved.add(
        Unresolved(
            block.rel,
            block.line(),
            READER_ECS,
            "container_definitions is computed, or a file it reads",
            bounded(shown),
        )
    )


def _jsonencoded(
    values: _Values,
    block: _Block,
    bind: Callable[..., None],
    place: Callable[..., None],
) -> bool:
    """`container_definitions = jsonencode([...])`, the list written out: each secret bound and environment shape recorded. False if it is not that."""
    written = _written(values, block, block.attributes["container_definitions"])
    if written is None or written[1].type != "function_call":
        return False
    at, call = written
    arguments = next(
        (child for child in call.named_children if child.type == "function_arguments"), None
    )
    given = [
        child
        for child in (arguments.named_children if arguments else [])
        if child.type == "expression"
    ]
    if _text(at, call.named_children[0]) != "jsonencode" or len(given) != 1:
        return False
    inner = _written(values, at, given[0])
    if inner is None:
        return False
    at, listed = inner
    containers = _list(listed)
    if not containers and _text(at, listed).replace(" ", "") != "[]":
        return False
    for container in containers:
        # A container, its secrets and each secret may each be a local or a variable: followed to where it is written.
        written_container = _written(values, at, container)
        if written_container is None:
            bind("", "a container is computed", at.line(container), _text(at, container), "")
            continue
        here, node = written_container
        fields = _fields(here, node)
        container_name = values.string(here, fields["name"]) if "name" in fields else None
        if "secrets" in fields:
            written_secrets = _written(values, here, fields["secrets"])
            secrets = _list(written_secrets[1]) if written_secrets else []
            if written_secrets is None or (
                not secrets and _text(*written_secrets).replace(" ", "") != "[]"
            ):
                bind(
                    "",
                    "the container's secrets are computed",
                    here.line(fields["secrets"]),
                    _text(here, fields["secrets"]),
                    container_name or "",
                )
            else:
                listed_at = written_secrets[0]
                for secret in secrets:
                    written_secret = _written(values, listed_at, secret)
                    pair_at, pair = written_secret if written_secret else (listed_at, secret)
                    fields_of = _fields(pair_at, pair)
                    name = (
                        values.string(pair_at, fields_of["name"]) if "name" in fields_of else None
                    )
                    value = fields_of.get("valueFrom")
                    found = _value_from(values, pair_at, value) if value is not None else None
                    bind(
                        name or "",
                        found,
                        pair_at.line(value if value is not None else pair),
                        # The `valueFrom` as written is the evidence of a binding that was
                        # read; one that was not read is not quoted back.
                        _text(pair_at, value)
                        if value is not None and isinstance(found, tuple)
                        else "",
                        container_name or "",
                    )
        if "environment" in fields:
            written_env = _written(values, here, fields["environment"], allow_sensitive=False)
            if written_env is not None:
                env_at, env_node = written_env
                for env_item in _list(env_node):
                    written_item = _written(values, env_at, env_item, allow_sensitive=False)
                    if written_item is None:
                        continue
                    item_at, item_node = written_item
                    item_fields = _fields(item_at, item_node)
                    if "name" not in item_fields or "value" not in item_fields:
                        continue
                    env_name = _env_string(values, item_at, item_fields["name"])
                    if not env_name:
                        continue
                    val_node = item_fields["value"]
                    place(
                        env_name,
                        _env_string(values, item_at, val_node),
                        item_at.line(val_node),
                        item_at.rel,
                    )
            else:
                resolved_env = _env_value(values, here, fields["environment"])
                if isinstance(resolved_env, list):
                    for item in resolved_env:
                        if isinstance(item, dict) and isinstance(item.get("name"), str):
                            place(
                                item["name"],
                                _as_text(item.get("value")),
                                here.line(fields["environment"]),
                                here.rel,
                            )
    return True


def _heredoc(
    values: _Values,
    block: _Block,
    bind: Callable[..., None],
    place: Callable[..., None],
) -> bool:
    """`container_definitions = <<EOT ... EOT`, JSON with nothing interpolated: each secret bound and environment shape recorded. False if it is not that."""
    written = _written(values, block, block.attributes["container_definitions"])
    if written is None or written[1].type != "heredoc_template":
        return False
    at, heredoc = written
    parts = [
        part
        for part in heredoc.named_children
        if part.type not in ("heredoc_start", "heredoc_identifier")
    ]
    if not parts or not all(part.type == "template_literal" for part in parts):
        return False
    text = "".join(_text(at, part) for part in parts)
    return _json_containers(
        text, parts[0].start_point[0] + 1, at.line(heredoc), bind, at.rel, place
    )


def _from_file(
    values: _Values,
    block: _Block,
    bind: Callable[..., None],
    place: Callable[..., None],
) -> bool:
    """`container_definitions = file("task.json")`, a JSON file of the tree: each secret bound and environment shape recorded. False if it is not that.

    The path is from the directory Terraform is run in, the root module's, as `file()` takes it;
    `path.module` and `path.root` are what Terraform makes them. A path that is computed, or names
    no file the walk took (above the tree, absolute, or excluded), is not followed; a file that is
    not a JSON list of definitions is not read as one.
    """
    written = _written(values, block, block.attributes["container_definitions"])
    if written is None or written[1].type != "function_call":
        return False
    at, call = written
    arguments = next(
        (child for child in call.named_children if child.type == "function_arguments"), None
    )
    given = [
        child
        for child in (arguments.named_children if arguments else [])
        if child.type == "expression"
    ]
    if _text(at, call.named_children[0]) != "file" or len(given) != 1:
        return False
    path = values.string(at, given[0])
    if not path:
        return False
    # Only a file the walk took is read: a path above the tree, or absolute, names none.
    rel = posixpath.normpath(posixpath.join(values.root_dir or ".", path))
    text = values.read(rel)
    return text is not None and _json_containers(text, 1, 1, bind, rel, place)


def _json_containers(
    text: str,
    first: int,
    fallback: int,
    bind: Callable[..., None],
    rel: str,
    place: Callable[..., None],
) -> bool:
    """A list of container definitions in JSON: each secret bound and plain environment shape recorded. False if it is not one."""
    try:
        loaded = json.loads(text)
    except ValueError:
        return False
    if not isinstance(loaded, list):
        return False
    seen = 0
    env_seen = 0
    for container in loaded:
        if not isinstance(container, dict):
            continue
        secrets = container.get("secrets")
        for secret in secrets if isinstance(secrets, list) else []:
            if not isinstance(secret, dict):
                continue
            name, value = secret.get("name"), secret.get("valueFrom")
            resolved = ecs_entry(value) if isinstance(value, str) else None
            # The line of the value, the next place its JSON is written after the one before.
            found = text.find(json.dumps(value), seen) if isinstance(value, str) else -1
            seen = found + 1 if found >= 0 else seen
            bind(
                name if isinstance(name, str) else "",
                resolved,
                first + text.count("\n", 0, found) if found >= 0 else fallback,
                # The `valueFrom` as written is the evidence of a binding that was read; one
                # that was not read is not quoted back.
                str(value) if isinstance(resolved, tuple) else "",
                str(container.get("name") or ""),
                rel,
            )
        env_list = container.get("environment")
        for item in env_list if isinstance(env_list, list) else []:
            if not isinstance(item, dict):
                continue
            name, value = item.get("name"), item.get("value")
            if not isinstance(name, str) or not _ENV_NAME.fullmatch(name):
                continue
            if value is None or isinstance(value, (dict, list)):
                continue
            raw = "true" if value is True else "false" if value is False else str(value)
            found = text.find(json.dumps(name), env_seen)
            env_seen = found + 1 if found >= 0 else env_seen
            place(name, raw, first + text.count("\n", 0, found) if found >= 0 else fallback, rel)
    return True


def _record_env_place(
    rel: str,
    repository: str,
    name: str,
    raw: str | None,
    line: int,
    reader: str,
    facts: Facts,
) -> None:
    if not _ENV_NAME.fullmatch(name):
        return
    if raw is None:
        how = "handed-in"
        shape = ""
    else:
        stripped = raw.strip()
        if _KV_PREFIX.match(stripped):
            return
        if "{{" in raw or "}}" in raw:
            return
        if _APP_CONFIG_PREFIX.match(stripped) or "${" in raw or "$(" in raw:
            how = "handed-in"
            shape = ""
        elif raw:
            how = "literal"
            shape = literal_shape(raw)
        else:
            how = "empty"
            shape = ""
    facts.places.add(
        Place(
            repository,
            name,
            how,
            Evidence(rel, line, reader, bounded(f"{name}=<{how}>")),
            shape,
        )
    )


def _env_value(values: _Values, block: _Block, expression: Syntax, depth: int = 0) -> object | None:
    """Strict literal-only evaluator for environment values: never follows `data.*`, `resource.*`, or sensitive variables."""
    if depth > MAX_DEPTH:
        return None
    node = _unwrapped(expression)
    if node.type in ("string_lit", "quoted_template", "template_expr"):
        return _env_string(values, block, node, depth)
    if node.type == "numeric_lit":
        text = _text(block, node)
        if text.isdigit() and len(text) <= 9:
            return int(text)
        return text if _FLOAT_LIT.fullmatch(text) and len(text) <= 32 else None
    if node.type == "bool_lit":
        return _text(block, node) == "true"
    if node.type == "conditional" and len(node.named_children) == 3:
        condition = _env_value(values, block, node.named_children[0], depth + 1)
        if not isinstance(condition, bool):
            return None
        return _env_value(values, block, node.named_children[1 if condition else 2], depth + 1)
    if node.type == "collection_value" and node.named_children:
        inner = node.named_children[0]
        elems = [
            child for child in inner.named_children if child.type in ("expression", "object_elem")
        ]
        if len(elems) > MAX_ITEMS:
            return None
        if inner.type == "tuple":
            resolved = [_env_value(values, block, elem, depth + 1) for elem in elems]
            return None if any(item is None for item in resolved) else resolved
        if inner.type == "object":
            mapped: dict[str, object] = {}
            for elem in elems:
                key_node, val_node = elem.named_children[0], elem.named_children[-1]
                bare = key_node.named_children
                key = (
                    _text(block, bare[0])
                    if len(bare) == 1 and bare[0].type == "variable_expr"
                    else _env_string(values, block, key_node, depth + 1)
                )
                element = _env_value(values, block, val_node, depth + 1)
                if key is None or element is None:
                    return None
                mapped[key] = element
            return mapped
        return None
    if (
        node.type == "expression"
        and node.named_children
        and node.named_children[0].type == "variable_expr"
    ):
        children = node.named_children
        root = _text(block, children[0])
        rest = list(children[1:])
        found: object | None
        if root in ("each", "count"):
            if not rest or rest[0].type != "get_attr":
                return None
            key = f"{root}.{_text(block, rest[0]).lstrip('.').strip()}"
            if key not in values.instance:
                return None
            found, rest = values.instance[key], rest[1:]
        elif root in ("local", "var") and rest and rest[0].type == "get_attr":
            name = f"{root}.{_text(block, rest[0]).lstrip('.').strip()}"
            if name in values.module.sensitive:
                return None
            env_given = values.env_given if values.env_given is not None else values.given
            if env_given is not None and name in env_given:
                found = env_given[name]
            else:
                written = values.tfvars.get(name) or values.module.values.get(name)
                if written is None:
                    return None
                found = _env_value(values, written[0], written[1], depth + 1)
            rest = rest[1:]
        else:
            return None
        for step in rest:
            if found is None:
                return None
            if step.type == "get_attr":
                field_name = _text(block, step).lstrip(".").strip()
                found = found.get(field_name) if isinstance(found, dict) else None
            elif step.type == "index" and step.named_children:
                inner_idx = step.named_children[0].named_children
                at = _env_value(values, block, inner_idx[0], depth + 1) if inner_idx else None
                if isinstance(found, list) and isinstance(at, int) and not isinstance(at, bool):
                    found = found[at] if 0 <= at < len(found) else None
                elif isinstance(found, dict) and isinstance(at, str):
                    found = found.get(at)
                else:
                    return None
            else:
                return None
        return found
    return None


def _env_string(values: _Values, block: _Block, expression: Syntax, depth: int = 0) -> str | None:
    """Resolve an environment variable expression to a plain string, or None when computed or sensitive."""
    if depth > MAX_DEPTH:
        return None
    node = _unwrapped(expression)
    if node.type in ("string_lit", "quoted_template"):
        out: list[str] = []
        for part in node.named_children:
            if part.type in ("quoted_template_start", "quoted_template_end"):
                continue
            if part.type == "template_literal":
                text = _text(block, part)
                if "\\" in text or "$${" in text or "%%{" in text:
                    return None
                out.append(text)
            elif (
                part.type == "template_interpolation"
                and len(part.named_children) == 3
                and part.named_children[1].type == "expression"
            ):
                inner = _as_text(_env_value(values, block, part.named_children[1], depth + 1))
                if inner is None:
                    return None
                out.append(inner)
            else:
                return None
            if sum(map(len, out)) > MAX_RESOLVED:
                return None
        return "".join(out)
    return _as_text(_env_value(values, block, node, depth + 1))


def _collect_env_map(
    values: _Values,
    block: _Block,
    expression: Syntax,
    out: dict[str, tuple[str, int, str | None]],
    depth: int = 0,
) -> None:
    """Collect plain/handed-in environment map entries structurally without failing on computed siblings."""
    if depth > MAX_DEPTH:
        return
    node = _unwrapped(expression)
    if (
        node.type == "collection_value"
        and node.named_children
        and node.named_children[0].type == "object"
    ):
        elems = [
            child for child in node.named_children[0].named_children if child.type == "object_elem"
        ]
        if len(elems) > MAX_ITEMS:
            return
        for elem in elems:
            key_node, val_node = elem.named_children[0], elem.named_children[-1]
            unwrapped_key = _unwrapped(key_node)
            key = (
                _text(block, unwrapped_key)
                if unwrapped_key.type == "variable_expr"
                else _env_string(values, block, key_node, depth + 1)
            )
            if not key or not _ENV_NAME.fullmatch(key):
                continue
            out[key] = (
                block.rel,
                block.line(val_node),
                _env_string(values, block, val_node, depth + 1),
            )
        return
    if node.type == "function_call":
        fn = _text(block, node.named_children[0])
        arguments = next(
            (child for child in node.named_children if child.type == "function_arguments"), None
        )
        given = [
            child
            for child in (arguments.named_children if arguments else [])
            if child.type == "expression"
        ]
        if fn == "tomap" and len(given) == 1:
            _collect_env_map(values, block, given[0], out, depth + 1)
        elif fn == "merge" and given:
            for arg in given:
                _collect_env_map(values, block, arg, out, depth + 1)
        return
    if node.type == "conditional" and len(node.named_children) == 3:
        condition = _env_value(values, block, node.named_children[0], depth + 1)
        if isinstance(condition, bool):
            _collect_env_map(
                values, block, node.named_children[1 if condition else 2], out, depth + 1
            )
        return
    children = node.named_children if node.type == "expression" else []
    if (
        len(children) == 2
        and children[0].type == "variable_expr"
        and children[1].type == "get_attr"
        and _text(block, children[0]) in ("local", "var")
    ):
        name = f"{_text(block, children[0])}.{_text(block, children[1]).lstrip('.').strip()}"
        if name in values.module.sensitive:
            return
        env_given = values.env_given if values.env_given is not None else values.given
        if env_given is not None and name in env_given:
            val = env_given[name]
            if isinstance(val, dict):
                for k, v in val.items():
                    if isinstance(k, str) and _ENV_NAME.fullmatch(k):
                        out[k] = (block.rel, block.line(expression), _as_text(v))
            return
        written = values.tfvars.get(name) or values.module.values.get(name)
        if written is not None:
            _collect_env_map(values, written[0], written[1], out, depth + 1)


def _emit_env_map(
    values: _Values, block: _Block, expression: Syntax, repository: str, facts: Facts
) -> None:
    collected: dict[str, tuple[str, int, str | None]] = {}
    _collect_env_map(values, block, expression, collected)
    for name, (rel, line, raw) in collected.items():
        _record_env_place(rel, repository, name, raw, line, READER_ENV, facts)


def _env_places(values: _Values, block: _Block, repository: str, facts: Facts) -> None:
    """Record plain environment variable shapes on a non-secret Terraform resource block."""
    kind = block.labels[0]
    allowed_attrs = (
        _TF_ENV_MAP_ATTRS | {"data"} if kind in _TF_CONFIGMAP_RESOURCES else _TF_ENV_MAP_ATTRS
    )
    for attr_name in allowed_attrs:
        expression = block.attributes.get(attr_name)
        if expression is not None:
            _emit_env_map(values, block, expression, repository, facts)
    inner = next((child for child in block.node.named_children if child.type == "body"), None)
    if inner is not None:
        _walk_nested_env_blocks(values, block, inner, repository, facts, 0)


def _walk_nested_env_blocks(
    values: _Values,
    block: _Block,
    body: Syntax,
    repository: str,
    facts: Facts,
    depth: int,
) -> None:
    if depth > MAX_NESTED_BLOCK_DEPTH:
        return
    for child in body.named_children:
        if child.type != "block" or not child.named_children:
            continue
        sub_kind = _text(block, child.named_children[0])
        if sub_kind in _TF_SKIP_SUBBLOCKS:
            continue
        sub_body = next((c for c in child.named_children if c.type == "body"), None)
        if sub_body is None:
            continue
        sub_attrs: dict[str, Syntax] = {}
        sub_block_kinds: set[str] = set()
        for item in sub_body.named_children:
            if item.type == "attribute":
                sub_attrs[_text(block, item.named_children[0])] = item.named_children[-1]
            elif item.type == "block" and item.named_children:
                sub_block_kinds.add(_text(block, item.named_children[0]))
        if sub_kind in _TF_NESTED_ENV_BLOCKS:
            for attr_name in _TF_NESTED_ENV_BLOCKS[sub_kind]:
                expression = sub_attrs.get(attr_name)
                if expression is not None:
                    _emit_env_map(values, block, expression, repository, facts)
        if sub_kind == "env":
            if (
                not (_TF_SECRET_ENV_SUBKEYS & set(sub_attrs))
                and not (_TF_SECRET_ENV_SUBKEYS & sub_block_kinds)
                and "name" in sub_attrs
                and "value" in sub_attrs
            ):
                env_name = _env_string(values, block, sub_attrs["name"])
                if env_name:
                    val_node = sub_attrs["value"]
                    _record_env_place(
                        block.rel,
                        repository,
                        env_name,
                        _env_string(values, block, val_node),
                        block.line(val_node),
                        READER_ENV,
                        facts,
                    )
            continue
        if sub_kind == "environment_variable":
            if "type" in sub_attrs:
                ev_type = _env_string(values, block, sub_attrs["type"])
                if ev_type != "PLAINTEXT":
                    continue
            if "name" in sub_attrs and "value" in sub_attrs:
                env_name = _env_string(values, block, sub_attrs["name"])
                if env_name:
                    val_node = sub_attrs["value"]
                    _record_env_place(
                        block.rel,
                        repository,
                        env_name,
                        _env_string(values, block, val_node),
                        block.line(val_node),
                        READER_ENV,
                        facts,
                    )
            continue
        _walk_nested_env_blocks(values, block, sub_body, repository, facts, depth + 1)


def _instances(values: _Values, block: _Block) -> tuple[list[tuple[str, dict[str, object]]], str]:
    """The instances a block is read as, each with its address's key and what `each` or `count` is in it; and why not, if not.

    A block with neither is one instance. `count` is a whole number, and `for_each` a map or a set
    of strings (`toset`, `tomap`, or a local or variable that comes to one): each instance is read
    with `count.index`, or `each.key` and `each.value`, as Terraform gives them (the `count` and
    `for_each` references, Terraform v1.17). Terraform refuses a list for `for_each`, and both in
    one block, and so is this read refused. A `count` that comes to 0 is no instance when it is
    written so; through a variable or a condition it is read as one with no `count.index`, since
    a variable may be set otherwise where the module is applied. One that cannot be told, or of
    more than MAX_INSTANCES, is read as one with neither, as before: what names its entry with
    them is unresolved.
    """
    count, each = block.attributes.get("count"), block.attributes.get("for_each")
    if count is not None and each is not None:
        return [], "count and for_each in one block, which Terraform refuses"
    if count is not None:
        found = values.value(block, count)
        if isinstance(found, int) and not isinstance(found, bool) and 0 < found <= MAX_INSTANCES:
            return [(f"[{at}]", {"count.index": at}) for at in range(found)], ""
        if found == 0 and _text(block, count).strip() == "0":
            return [], ""
        return [("", {})], "" if found == 0 else "count is computed, or more than can be read"
    if each is not None:
        found = values.value(block, each)
        if isinstance(found, list):
            return (
                [],
                "for_each is a list, which Terraform refuses: it takes a map or a set (toset)",
            )
        if isinstance(found, frozenset):
            found = {key: key for key in found}
        if isinstance(found, dict) and len(found) <= MAX_INSTANCES:
            return [
                (f'["{key}"]', {"each.key": key, "each.value": found[key]}) for key in sorted(found)
            ], ""
        return [("", {})], "for_each is computed, or more than can be read"
    return [("", {})], ""


def _data_values(
    values: _Values, block: _Block, expression: Syntax, found: dict[tuple[str, str], Node]
) -> list[Node]:
    """The entry an argument's value is written from: a data source's value, whole or one field of it, and no more."""
    node = expression
    while True:
        parts = [
            child
            for child in node.named_children
            if child.type
            not in (
                "quoted_template_start",
                "quoted_template_end",
                "template_interpolation_start",
                "template_interpolation_end",
            )
        ]
        if (
            node.type
            in ("expression", "template_expr", "quoted_template", "template_interpolation")
            and len(parts) == 1
            and parts[0].type != "variable_expr"
        ):
            node = parts[0]
        else:
            break
    children = node.named_children if node.type == "expression" else []
    # `data.TYPE.NAME.VALUE`, then any index or field of it: `data.vault_kv_secret_v2.v.data["token"]`.
    if (
        len(children) < 4
        or children[0].type != "variable_expr"
        or not all(child.type == "get_attr" for child in children[1:4])
    ):
        return []
    path = [
        _text(block, children[0]),
        *(_text(block, child).lstrip(".").strip() for child in children[1:4]),
    ]
    if (
        path[0] != "data"
        or path[3] not in VALUE_OF.get(path[1], ())
        or not all(child.type in ("get_attr", "index") for child in children[4:])
    ):
        return []
    read = found.get((path[1], path[2]))
    return [read] if read is not None else []


def modules(files: Iterable[tuple[str, str]]) -> dict[str, list[tuple[str, str]]]:
    """The files of each module, by directory.

    Args:
        files: Each file of the tree, as (path, text).

    Returns:
        The files of each module, by directory.
    """
    by_directory: dict[str, list[tuple[str, str]]] = {}
    for rel, text in files:
        by_directory.setdefault(posixpath.dirname(rel), []).append((rel, text))
    return by_directory
