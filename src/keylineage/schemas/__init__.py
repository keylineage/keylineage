"""Versioned Draft 2020-12 JSON Schemas and zero-dependency validator for keylineage documents.

Bundles formal schemas for every versioned JSON/TOML artifact produced or consumed by
`keylineage` (`graph`, `audit`, `pr-check`, `rotation-plan`, `workspace`, and `ignore`)
and exposes deterministic validation without third-party runtime dependencies.
"""

from __future__ import annotations

import importlib.resources
import json
import re
import tomllib
from dataclasses import dataclass
from typing import Any

from ..model import open_regular

MAX_VALIDATE_BYTES = 16 * 1024 * 1024
SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"
_TOML_SCHEMAS = frozenset({"workspace", "ignore"})


class SchemaError(ValueError):
    """Raised when a schema name is unknown or an input file cannot be read or parsed."""


@dataclass(frozen=True)
class SchemaInfo:
    """Metadata describing one bundled versioned JSON Schema."""

    name: str
    version: str
    filename: str
    schema_id: str
    description: str


SCHEMAS: dict[str, SchemaInfo] = {
    "graph": SchemaInfo(
        name="graph",
        version="1.10",
        filename="graph.v1.schema.json",
        schema_id="https://keylineage.dev/schemas/graph.v1.schema.json",
        description="Versioned lineage graph emitted by `keylineage scan`.",
    ),
    "audit": SchemaInfo(
        name="audit",
        version="1.0",
        filename="audit.v1.schema.json",
        schema_id="https://keylineage.dev/schemas/audit.v1.schema.json",
        description="Structured JSON report emitted by `keylineage audit --format json`.",
    ),
    "pr-check": SchemaInfo(
        name="pr-check",
        version="1.0",
        filename="pr-check.v1.schema.json",
        schema_id="https://keylineage.dev/schemas/pr-check.v1.schema.json",
        description="Structured JSON report emitted by `keylineage pr-check --format json`.",
    ),
    "rotation-plan": SchemaInfo(
        name="rotation-plan",
        version="1.1",
        filename="rotation-plan.v1.schema.json",
        schema_id="https://keylineage.dev/schemas/rotation-plan.v1.schema.json",
        description="Content-hashed plan JSON emitted by `keylineage rotate plan` and `clean plan`.",
    ),
    "workspace": SchemaInfo(
        name="workspace",
        version="1",
        filename="workspace.v1.schema.json",
        schema_id="https://keylineage.dev/schemas/workspace.v1.schema.json",
        description="TOML workspace file (`keylineage.toml`) declaring scan inputs and environments.",
    ),
    "ignore": SchemaInfo(
        name="ignore",
        version="1",
        filename="ignore.v1.schema.json",
        schema_id="https://keylineage.dev/schemas/ignore.v1.schema.json",
        description="TOML suppression file (`.keylineage-ignore.toml`) for `audit` and `pr-check`.",
    ),
}


def list_schemas() -> tuple[SchemaInfo, ...]:
    """Return all bundled schemas in stable registry order.

    Returns:
        Tuple of `SchemaInfo` descriptors.
    """
    return tuple(SCHEMAS.values())


def _info(name: str) -> SchemaInfo:
    info = SCHEMAS.get(name)
    if info is None:
        known = ", ".join(SCHEMAS)
        raise SchemaError(f"unknown schema {name!r}; expected one of: {known}")
    return info


def load_schema(name: str) -> dict[str, Any]:
    """Load and parse one bundled Draft 2020-12 JSON Schema by name.

    Args:
        name: Registered schema identifier (e.g. `"graph"`, `"audit"`, `"workspace"`).

    Returns:
        Parsed JSON Schema dictionary.

    Raises:
        SchemaError: If `name` is not a registered schema.
    """
    info = _info(name)
    raw = importlib.resources.files(__name__).joinpath(info.filename).read_text(encoding="utf-8")
    loaded: dict[str, Any] = json.loads(raw)
    return loaded


def schema_json(name: str) -> str:
    """Return a bundled JSON Schema formatted as deterministic indented JSON.

    Args:
        name: Registered schema identifier.

    Returns:
        Pretty-printed JSON string ending with a newline.
    """
    return json.dumps(load_schema(name), indent=2, ensure_ascii=False) + "\n"


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    return value is None


def _resolve_ref(ref: str, root: dict[str, Any]) -> dict[str, Any]:
    key = ref.removeprefix("#/$defs/")
    defs: dict[str, Any] = root["$defs"]
    target: dict[str, Any] = defs[key]
    return target


def _validate_node(
    value: Any,
    subschema: dict[str, Any],
    root: dict[str, Any],
    path: str,
    errors: list[str],
) -> None:
    if "$ref" in subschema:
        _validate_node(value, _resolve_ref(subschema["$ref"], root), root, path, errors)
        return

    if "anyOf" in subschema:
        for branch in subschema["anyOf"]:
            trial: list[str] = []
            _validate_node(value, branch, root, path, trial)
            if not trial:
                return
        errors.append(f"{path}: value does not match any allowed schema variant")
        return

    if "const" in subschema:
        expected_const = subschema["const"]
        if type(value) is not type(expected_const) or value != expected_const:
            errors.append(f"{path}: expected {expected_const!r}, got {value!r}")
        return

    raw_type = subschema["type"]
    allowed = (raw_type,) if isinstance(raw_type, str) else tuple(raw_type)
    if not any(_matches_type(value, kind) for kind in allowed):
        errors.append(f"{path}: expected type {' | '.join(allowed)}, got {type(value).__name__}")
        return

    if "enum" in subschema and value not in subschema["enum"]:
        errors.append(f"{path}: value {value!r} not in {subschema['enum']!r}")

    if isinstance(value, str):
        min_len = subschema.get("minLength")
        if min_len is not None and len(value) < min_len:
            errors.append(f"{path}: string length {len(value)} is shorter than {min_len}")
        pattern = subschema.get("pattern")
        if pattern is not None and re.search(pattern, value) is None:
            errors.append(f"{path}: string {value!r} does not match pattern {pattern!r}")

    if isinstance(value, int) and not isinstance(value, bool):
        minimum = subschema.get("minimum")
        if minimum is not None and value < minimum:
            errors.append(f"{path}: integer {value} is less than minimum {minimum}")
        maximum = subschema.get("maximum")
        if maximum is not None and value > maximum:
            errors.append(f"{path}: integer {value} exceeds maximum {maximum}")

    if isinstance(value, dict):
        for req in subschema.get("required", ()):
            if req not in value:
                errors.append(f"{path}: missing required key {req!r}")
        props: dict[str, Any] = subschema.get("properties", {})
        additional = subschema.get("additionalProperties", True)
        for key, item in value.items():
            child_path = f"{path}.{key}"
            if key in props:
                _validate_node(item, props[key], root, child_path, errors)
            elif additional is False:
                errors.append(f"{path}: unexpected key {key!r}")
            elif isinstance(additional, dict):
                _validate_node(item, additional, root, child_path, errors)

    if isinstance(value, list):
        item_schema = subschema["items"]
        for idx, item in enumerate(value):
            _validate_node(item, item_schema, root, f"{path}[{idx}]", errors)


def validate(instance: Any, name: str) -> list[str]:
    """Validate an in-memory JSON/TOML object against a named bundled schema.

    Args:
        instance: Parsed JSON or TOML object.
        name: Registered schema identifier.

    Returns:
        List of validation error messages (empty when valid).
    """
    schema = load_schema(name)
    errors: list[str] = []
    _validate_node(instance, schema, schema, "$", errors)
    return errors


def validate_file(name: str, path: str) -> list[str]:
    """Read a JSON or TOML file safely and validate it against a named bundled schema.

    Args:
        name: Registered schema identifier.
        path: Path to the JSON or TOML file to validate.

    Returns:
        List of validation error messages (empty when valid).

    Raises:
        SchemaError: If the schema is unknown, or the file cannot be opened, exceeds size limits,
            or fails JSON/TOML parsing.
    """
    _info(name)
    try:
        with open_regular(path, follow=True) as handle:
            raw = handle.read(MAX_VALIDATE_BYTES + 1)
    except OSError as exc:
        raise SchemaError(f"cannot read {path}: {exc}") from exc
    if len(raw) > MAX_VALIDATE_BYTES:
        raise SchemaError(f"{path}: exceeds {MAX_VALIDATE_BYTES} bytes")

    is_toml = name in _TOML_SCHEMAS or path.lower().endswith(".toml")
    try:
        text = raw.decode("utf-8")
        document: Any = tomllib.loads(text) if is_toml else json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        kind = "TOML" if is_toml else "JSON"
        raise SchemaError(f"{path}: invalid {kind}: {exc}") from exc
    return validate(document, name)
