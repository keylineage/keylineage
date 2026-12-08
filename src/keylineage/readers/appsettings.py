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
from ..model import (
    Edge,
    Evidence,
    Facts,
    Place,
    Unresolved,
    bounded,
    file_node,
    is_sops_ciphertext,
    literal_shape,
)
from .k8s import compose
from .written import key_vault_reference

READER = "azure.app-setting"
READER_PLACE = "azure.app-setting-value"
TRIGGER = re.compile(
    r"@Microsoft\.KeyVault\(|[\"']?appSettings[\"']?\s*[:=]|Microsoft\.Web/sites(?:/slots)?(?:/config)?",
    re.IGNORECASE,
)
_KV_PREFIX = re.compile(r"@Microsoft\.KeyVault\(", re.IGNORECASE)
_APP_CONFIG_PREFIX = re.compile(r"@Microsoft\.AppConfiguration\(", re.IGNORECASE)
_BICEP_APP_SETTINGS = re.compile(r"\bappSettings\s*:\s*\[", re.IGNORECASE)
_BICEP_CONFIG_RESOURCE = re.compile(
    r"\bresource\s+[A-Za-z_][A-Za-z0-9_]*\s+'Microsoft\.Web/sites(?:/slots)?/config@[^'\n]*'\s*=\s*\{",
    re.IGNORECASE,
)
_BICEP_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_BICEP_PRIMITIVE = re.compile(r"(?:true|false|null|[-+]?[0-9]+(?:\.[0-9]+)?)\b", re.IGNORECASE)
_ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}")
_SETTING = re.compile(r"[A-Za-z0-9_.:]{1,256}")
# A Bicep object holding no other object: `{ name: '...' value: '...' }`, on one line or several. A
# brace inside a string is text (`'...VaultName=${keyVaultName}...'`), not an object's.
_OBJECT = re.compile(r"\{(?P<body>(?:[^{}']|'(?:[^'\\\n]|\\.)*'){0,2000})\}")
_PROPERTY = re.compile(r"(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*:\s*'(?P<value>(?:[^'\\\n]|\\.)*)'")
_BETWEEN = re.compile(r"[\s,]*")
_YAML_SCALAR_TAGS = frozenset(
    {
        "tag:yaml.org,2002:str",
        "tag:yaml.org,2002:int",
        "tag:yaml.org,2002:float",
        "tag:yaml.org,2002:bool",
    }
)
_WEB_SITE_TYPES = frozenset({"microsoft.web/sites", "microsoft.web/sites/slots"})
_PAIR_KEYS = frozenset({"name", "value", "slotSetting"})
MAX_NODES = 200_000


def is_candidate(rel: str, text: str) -> bool:
    """Whether a file may set an Azure App Service setting or Key Vault reference.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.

    Returns:
        True when the file may set an Azure App Service setting or Key Vault reference.
    """
    return rel.endswith((".bicep", ".json")) and TRIGGER.search(text) is not None


def read(rel: str, text: str, facts: Facts, index: LineIndex, repository: str = ".") -> None:
    """Bind each Key Vault app setting reference and record plain setting literal shapes.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        facts: The facts to record what is read in.
        index: The line index of the text, to give each fact its line.
        repository: The repository the file belongs to.
    """
    if rel.endswith(".bicep"):
        for found in _OBJECT.finditer(text):
            pairs = _bicep_pairs(found["body"])
            if pairs is not None and set(pairs) == {"name", "value"}:
                (name, _), (value, at) = pairs["name"], pairs["value"]
                _bind(rel, name, value, index.line_of(found.start("body") + at), facts)
        _read_bicep_places(rel, text, facts, index, repository)
        return
    documents, _ = compose(text)
    pending: list[tuple[yaml.Node, bool]] = [(doc, False) for doc in documents]
    seen = 0
    while pending and seen < MAX_NODES:
        node, under_web_site = pending.pop()
        seen += 1
        if isinstance(node, yaml.SequenceNode):
            pending.extend((item, under_web_site) for item in node.value)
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
                _read_arm_node_places(rel, node, fields, under_web_site, facts, index, repository)
                type_node = fields.get("type")
                is_web_site = (
                    isinstance(type_node, yaml.ScalarNode)
                    and type_node.value.lower() in _WEB_SITE_TYPES
                )
                for k, v in node.value:
                    child_under = (
                        is_web_site
                        and isinstance(k, yaml.ScalarNode)
                        and k.value.lower() == "resources"
                    )
                    pending.append((v, child_under))


def _is_appsettings_config_name(name: str) -> bool:
    lowered = name.strip().lower()
    return lowered == "appsettings" or lowered.endswith("/appsettings")


def _read_arm_node_places(
    rel: str,
    node: yaml.MappingNode,
    fields: dict[str, yaml.Node],
    under_web_site: bool,
    facts: Facts,
    index: LineIndex,
    repository: str,
) -> None:
    for k, v in node.value:
        if (
            isinstance(k, yaml.ScalarNode)
            and k.value.lower() == "appsettings"
            and isinstance(v, yaml.SequenceNode)
        ):
            for item in v.value:
                if not isinstance(item, yaml.MappingNode):
                    continue
                item_fields = {
                    ik.value: iv for ik, iv in item.value if isinstance(ik, yaml.ScalarNode)
                }
                if (
                    "name" in item_fields
                    and "value" in item_fields
                    and set(item_fields) <= _PAIR_KEYS
                ):
                    n_node, v_node = item_fields["name"], item_fields["value"]
                    if (
                        isinstance(n_node, yaml.ScalarNode)
                        and n_node.tag in _YAML_SCALAR_TAGS
                        and isinstance(v_node, yaml.ScalarNode)
                        and v_node.tag in _YAML_SCALAR_TAGS
                    ):
                        _record_place(
                            rel,
                            n_node.value,
                            v_node.value,
                            index.line_of(v_node.start_mark.index),
                            repository,
                            facts,
                        )
    type_node = fields.get("type")
    name_node = fields.get("name")
    props_node = fields.get("properties")
    if (
        isinstance(type_node, yaml.ScalarNode)
        and isinstance(name_node, yaml.ScalarNode)
        and isinstance(props_node, yaml.MappingNode)
        and (
            type_node.value.lower()
            in ("microsoft.web/sites/config", "microsoft.web/sites/slots/config")
            or (under_web_site and type_node.value.lower() == "config")
        )
        and _is_appsettings_config_name(name_node.value)
    ):
        for pk, pv in props_node.value:
            if (
                isinstance(pk, yaml.ScalarNode)
                and pk.tag in _YAML_SCALAR_TAGS
                and isinstance(pv, yaml.ScalarNode)
                and pv.tag in _YAML_SCALAR_TAGS
            ):
                _record_place(
                    rel,
                    pk.value,
                    pv.value,
                    index.line_of(pv.start_mark.index),
                    repository,
                    facts,
                )


def _skip_bicep_ws_comments(text: str, pos: int, end: int) -> int:
    while pos < end:
        ch = text[pos]
        if ch in " \t\r\n,":
            pos += 1
        elif text.startswith("//", pos):
            nl = text.find("\n", pos + 2, end)
            pos = end if nl == -1 else nl + 1
        elif text.startswith("/*", pos):
            close = text.find("*/", pos + 2, end)
            pos = end if close == -1 else close + 2
        else:
            break
    return pos


def _scan_bicep_string(text: str, pos: int, end: int, depth: int = 0) -> tuple[str | None, int]:
    """Scan a Bicep single-quoted (or triple-quoted) string starting at `pos`."""
    if text.startswith("'''", pos):
        close = text.find("'''", pos + 3, end)
        return (None, end) if close == -1 else (None, close + 3)
    cur = pos + 1
    while cur < end:
        ch = text[cur]
        if ch == "\\":
            cur += 2
            continue
        if text.startswith("${", cur) and depth < 32:
            close = _scan_bicep_balanced(text, cur + 1, end, "{", "}", depth + 1)
            if close == -1:
                return None, end
            cur = close
            continue
        if ch == "'":
            return text[pos + 1 : cur], cur + 1
        if ch == "\n":
            return None, cur
        cur += 1
    return None, end


def _scan_bicep_balanced(
    text: str, pos: int, end: int, open_ch: str, close_ch: str, depth: int = 0
) -> int:
    """Return index immediately after matching `close_ch` for `text[pos] == open_ch`, or -1."""
    if pos >= end or text[pos] != open_ch or depth > 32:
        return -1
    nesting = 0
    cur = pos
    while cur < end:
        ch = text[cur]
        if ch == "'":
            _, cur = _scan_bicep_string(text, cur, end, depth + 1)
            continue
        if text.startswith("//", cur):
            nl = text.find("\n", cur + 2, end)
            cur = end if nl == -1 else nl + 1
            continue
        if text.startswith("/*", cur):
            close = text.find("*/", cur + 2, end)
            cur = end if close == -1 else close + 2
            continue
        if ch == open_ch:
            nesting += 1
        elif ch == close_ch:
            nesting -= 1
            if nesting == 0:
                return cur + 1
        cur += 1
    return -1


def _scan_bicep_expr_end(text: str, pos: int, end: int) -> int:
    """Advance past a single Bicep property value expression to the next delimiter or newline."""
    depth_paren = 0
    depth_brack = 0
    depth_brace = 0
    cur = pos
    while cur < end:
        ch = text[cur]
        if ch == "'":
            _, cur = _scan_bicep_string(text, cur, end)
            continue
        if text.startswith("//", cur):
            if depth_paren == depth_brack == depth_brace == 0:
                return cur
            nl = text.find("\n", cur + 2, end)
            cur = end if nl == -1 else nl + 1
            continue
        if text.startswith("/*", cur):
            close = text.find("*/", cur + 2, end)
            cur = end if close == -1 else close + 2
            continue
        if ch == "(":
            depth_paren += 1
        elif ch == ")" and depth_paren > 0:
            depth_paren -= 1
        elif ch == "[":
            depth_brack += 1
        elif ch == "]" and depth_brack > 0:
            depth_brack -= 1
        elif ch == "{":
            depth_brace += 1
        elif ch == "}" and depth_brace > 0:
            depth_brace -= 1
        elif depth_paren == depth_brack == depth_brace == 0 and ch in ",\r\n}":
            return cur
        cur += 1
    return cur


def _parse_bicep_object(
    text: str, start: int, end: int
) -> dict[str, tuple[str | None, int, tuple[int, int] | None]] | None:
    """Parse top-level `key: value` pairs inside a Bicep `{ ... }` body.

    Returns a dict mapping key -> (scalar_text_or_None, value_start_offset, nested_brace_span_or_None).
    """
    props: dict[str, tuple[str | None, int, tuple[int, int] | None]] = {}
    pos = start
    while pos < end:
        pos = _skip_bicep_ws_comments(text, pos, end)
        if pos >= end:
            break
        if text[pos] == "'":
            key, pos = _scan_bicep_string(text, pos, end)
            if key is None:
                return None
        else:
            m = _BICEP_IDENT.match(text, pos, end)
            if m is None:
                return None
            key, pos = m.group(), m.end()
        pos = _skip_bicep_ws_comments(text, pos, end)
        if pos >= end or text[pos] != ":":
            return None
        pos = _skip_bicep_ws_comments(text, pos + 1, end)
        if pos >= end:
            return None
        val_start = pos
        ch = text[pos]
        if ch == "'":
            val, pos = _scan_bicep_string(text, pos, end)
            props[key] = (val, val_start, None)
        elif ch == "{":
            close = _scan_bicep_balanced(text, pos, end, "{", "}")
            if close == -1:
                return None
            props[key] = (None, val_start, (pos + 1, close - 1))
            pos = close
        elif ch == "[":
            close = _scan_bicep_balanced(text, pos, end, "[", "]")
            if close == -1:
                return None
            props[key] = (None, val_start, None)
            pos = close
        else:
            expr_end = _scan_bicep_expr_end(text, pos, end)
            if expr_end <= pos:
                return None
            raw_expr = text[pos:expr_end].strip()
            prim = _BICEP_PRIMITIVE.fullmatch(raw_expr)
            val = raw_expr if (prim and raw_expr.lower() != "null") else None
            props[key] = (val, val_start, None)
            pos = expr_end
    return props


def _read_bicep_places(
    rel: str, text: str, facts: Facts, index: LineIndex, repository: str
) -> None:
    length = len(text)
    for match in _BICEP_APP_SETTINGS.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        if "//" in text[line_start : match.start()]:
            continue
        arr_start = match.end() - 1
        arr_end = _scan_bicep_balanced(text, arr_start, length, "[", "]")
        if arr_end == -1:
            continue
        pos = arr_start + 1
        body_end = arr_end - 1
        while pos < body_end:
            pos = _skip_bicep_ws_comments(text, pos, body_end)
            if pos >= body_end:
                break
            if text[pos] != "{":
                next_pos = _scan_bicep_expr_end(text, pos, body_end)
                pos = next_pos if next_pos > pos else pos + 1
                continue
            obj_end = _scan_bicep_balanced(text, pos, body_end, "{", "}")
            if obj_end == -1:
                break
            props = _parse_bicep_object(text, pos + 1, obj_end - 1)
            pos = obj_end
            if props is None or "name" not in props or "value" not in props:
                continue
            if not set(props) <= _PAIR_KEYS:
                continue
            name, _, _ = props["name"]
            val, val_offset, val_brace = props["value"]
            if name is None or val_brace is not None:
                continue
            if val is None:
                _record_handed_in(rel, name, index.line_of(val_offset), repository, facts)
            else:
                _record_place(rel, name, val, index.line_of(val_offset), repository, facts)

    for match in _BICEP_CONFIG_RESOURCE.finditer(text):
        obj_start = match.end() - 1
        obj_end = _scan_bicep_balanced(text, obj_start, length, "{", "}")
        if obj_end == -1:
            continue
        top = _parse_bicep_object(text, obj_start + 1, obj_end - 1)
        if top is None or "name" not in top or "properties" not in top:
            continue
        res_name, _, _ = top["name"]
        _, _, prop_span = top["properties"]
        if res_name is None or prop_span is None or not _is_appsettings_config_name(res_name):
            continue
        props = _parse_bicep_object(text, prop_span[0], prop_span[1])
        if props is None:
            continue
        for key, (val, val_offset, val_brace) in props.items():
            if val_brace is not None:
                continue
            if val is None:
                _record_handed_in(rel, key, index.line_of(val_offset), repository, facts)
            else:
                _record_place(rel, key, val, index.line_of(val_offset), repository, facts)


def _record_handed_in(rel: str, name: str, line: int, repository: str, facts: Facts) -> None:
    if not _ENV.fullmatch(name):
        return
    facts.places.add(
        Place(
            repository,
            name,
            "handed-in",
            Evidence(rel, line, READER_PLACE, bounded(f"{name}=<handed-in>")),
            "",
        )
    )


def _record_place(
    rel: str, name: str, value: str, line: int, repository: str, facts: Facts
) -> None:
    if not _ENV.fullmatch(name):
        return
    stripped = value.strip()
    if _KV_PREFIX.match(stripped):
        return  # Key Vault reference: handled as a secret binding, never a plain config place
    if "{{" in value or "}}" in value or is_sops_ciphertext(value):
        return
    if (
        _APP_CONFIG_PREFIX.match(stripped)
        or "${" in value
        or "$(" in value
        or (stripped.startswith("[") and stripped.endswith("]") and not stripped.startswith("[["))
    ):
        how = "handed-in"
    else:
        how = "literal" if value else "empty"
    shape = literal_shape(value) if how == "literal" else ""
    facts.places.add(
        Place(
            repository,
            name,
            how,
            Evidence(rel, line, READER_PLACE, bounded(f"{name}=<{how}>")),
            shape,
        )
    )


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
