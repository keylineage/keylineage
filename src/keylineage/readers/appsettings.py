"""Azure App Service and Functions app settings: a name set from a Key Vault reference on another line.

An app setting is a name and a value, and "app settings are variables passed as environment
variables to the application code" ("Configure an App Service App", read 2026-11-30). A value
may be a Key Vault reference, `@Microsoft.KeyVault(SecretUri=...)` or
`@Microsoft.KeyVault(VaultName=...;SecretName=...[;SecretVersion=...])`, set "as the value of the
setting" ("Use Key Vault References as App Settings", read the same day). The line reader binds a
reference to the name written before it on its own line (`NAME: '@Microsoft.KeyVault(...)'`, as in
a `config/appsettings` resource). A `siteConfig.appSettings` entry is an object of `name` and
`value` ("NameValuePair", the `Microsoft.Web/sites` template reference), whose name is on another
line; it is read here, in Bicep and in an ARM template's JSON.

Only an object of exactly those two properties, each a string written out, is read, and only where
the value is one whole Key Vault reference. A name with `.` or `:` is unresolved: on Linux the app
sees it with `_` and `__` in their place, and the files do not say which system the app runs on.
"""

from __future__ import annotations

import re

import yaml

from ..lines import LineIndex
from ..model import Edge, Evidence, Facts, Unresolved, bounded, file_node
from .k8s import compose
from .written import key_vault_reference

READER = "azure.app-setting"
TRIGGER = re.compile(r"@Microsoft\.KeyVault\(", re.IGNORECASE)
_ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}")
_SETTING = re.compile(r"[A-Za-z0-9_.:]{1,256}")
# A Bicep object holding no other object: `{ name: '...' value: '...' }`, on one line or several. A
# brace inside a string is text (`'...VaultName=${keyVaultName}...'`), not an object's.
_OBJECT = re.compile(r"\{(?P<body>(?:[^{}']|'(?:[^'\\\n]|\\.)*'){0,2000})\}")
_PROPERTY = re.compile(r"(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*:\s*'(?P<value>(?:[^'\\\n]|\\.)*)'")
_BETWEEN = re.compile(r"[\s,]*")
MAX_NODES = 200_000


def is_candidate(rel: str, text: str) -> bool:
    """Whether a file may set an app setting from a Key Vault reference on another line.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.

    Returns:
        True when the file may set an app setting from a Key Vault reference.
    """
    return rel.endswith((".bicep", ".json")) and TRIGGER.search(text) is not None


def read(rel: str, text: str, facts: Facts, index: LineIndex) -> None:
    """Bind each app setting's name to the Key Vault secret its value references.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        facts: The facts to record what is read in.
        index: The line index of the text, to give each fact its line.
    """
    if rel.endswith(".bicep"):
        for found in _OBJECT.finditer(text):
            pairs = _bicep_pairs(found["body"])
            if pairs is not None and set(pairs) == {"name", "value"}:
                (name, _), (value, at) = pairs["name"], pairs["value"]
                _bind(rel, name, value, index.line_of(found.start("body") + at), facts)
        return
    documents, _ = compose(text)
    pending = list(documents)
    seen = 0
    while pending and seen < MAX_NODES:
        node = pending.pop()
        seen += 1
        if isinstance(node, yaml.SequenceNode):
            pending.extend(node.value)
        elif isinstance(node, yaml.MappingNode):
            fields = {k.value: v for k, v in node.value if isinstance(k, yaml.ScalarNode)}
            name_node, value_node = fields.get("name"), fields.get("value")
            if (
                len(node.value) == 2
                and isinstance(name_node, yaml.ScalarNode)
                and isinstance(value_node, yaml.ScalarNode)
            ):
                line = index.line_of(value_node.start_mark.index)
                _bind(rel, name_node.value, value_node.value, line, facts)
            else:
                pending.extend(v for _, v in node.value)


def _bicep_pairs(body: str) -> dict[str, tuple[str, int]] | None:
    """An object's properties, each a string written out, by name with its offset; None for any other object."""
    pairs: dict[str, tuple[str, int]] = {}
    position = 0
    for found in _PROPERTY.finditer(body):
        if not _BETWEEN.fullmatch(body, position, found.start()) or found["key"] in pairs:
            return None
        pairs[found["key"]] = (found["value"], found.start("value"))
        position = found.end()
    return pairs if _BETWEEN.fullmatch(body, position) else None


def _bind(rel: str, name: str, value: str, line: int, facts: Facts) -> None:
    found = key_vault_reference(value.strip())
    if found is None:
        return  # another setting, or a reference computed or not to one secret: the line reader's
    if not _ENV.fullmatch(name):
        reason = (
            "the name the app sees depends on its system: on Linux `.` is `_` and `:` is `__`"
            if _SETTING.fullmatch(name)
            else "the name is computed, or not one an app setting may have"
        )
        facts.unresolved.add(Unresolved(rel, line, READER, reason, bounded(name)))
        return
    node, _, edge_attrs = found
    facts.edge(
        Edge(facts.node(file_node(rel)), facts.node(node), "mentions", name, edge_attrs),
        Evidence(rel, line, READER, bounded(f"{name} <- {value.strip()}")),
    )
