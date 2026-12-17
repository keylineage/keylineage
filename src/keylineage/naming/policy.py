"""Naming policy: loading and validating `naming.toml`, normalizing segments, and assembling canonical names.

Every canonical name is POSIX-safe (`UPPER_SNAKE_CASE` segments joined by `separator`, defaulting
to `__`) and round-trip parseable. Nothing is guessed: schemas, provider overrides, instance/workspace
aliases, repo-level project defaults, and explicit per-key metadata all come from `naming.toml`.
The one provider known without being declared is one a keylineage recipe names its keys after
(`RECIPE_PROVIDERS`), under a policy whose separator is `__`, the only one the recipes take: a name
`rotate plan` gives a key is then a compliant name to every command.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from dataclasses import dataclass

import icontract

from ..model import bounded, open_regular

MAX_POLICY_BYTES = 1 * 1024 * 1024
# The providers a rotation recipe names its new keys after (`rotate plan --name`, `--link-names`):
# a name it gives is the policy's, so its leading segment is a provider even where none is declared. Only
# under the separator `__`: a recipe refuses any other (`rotate/names.py`), so under `_` it gives no name,
# and `OPENAI_API_KEY` there is a name like any other, not one a recipe gave.
RECIPE_PROVIDERS = ("datadog", "langsmith", "openai", "pinecone")
RECIPE_SEPARATOR = "__"
MAX_NAME_LENGTH = 128
VALID_SEPARATORS = ("__", "_")
VALID_CASES = ("upper",)
DEFAULT_POLICY_TOML = "[naming]\n"

_FIELD_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_SEGMENT = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}")
# A lowercase letter before a capital starts a word. A digit does not: splitting "0A" would
# make normalization change its own output ("A0A" -> "A0_A"), so it is not idempotent.
_CAMEL_A = re.compile(r"([a-z])([A-Z])")
_CAMEL_B = re.compile(r"([A-Z]+)([A-Z][a-z])")
_NON_ALNUM = re.compile(r"[^A-Za-z0-9]+")


class PolicyError(ValueError):
    """A `naming.toml` policy file that cannot be read or validated."""


@dataclass(frozen=True)
class Schema:
    """Ordered required and optional segment names for a provider (or the default)."""

    segments: tuple[str, ...]
    optional: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if len(self.segments) < 2 or self.segments[0] != "provider":
            raise PolicyError(
                "a naming schema must start with 'provider' and have at least two required segments"
            )
        all_fields = (*self.segments, *self.optional)
        if any(not _FIELD_NAME.fullmatch(field) for field in all_fields):
            raise PolicyError("schema segment names must be lower_snake_case identifiers")
        if len(set(all_fields)) != len(all_fields):
            raise PolicyError("schema segment names must not repeat across segments and optional")


@dataclass(frozen=True)
class KeyRule:
    """Explicit metadata for one env-var key from `[naming.keys.<NAME>]`."""

    provider: str = ""
    values: tuple[tuple[str, str], ...] = ()

    def as_dict(self) -> dict[str, str]:
        """Return explicit segment overrides as a dictionary.

        Returns:
            The explicit segment overrides, by segment name.
        """
        return dict(self.values)


@dataclass(frozen=True)
class Policy:
    """A validated naming policy loaded from `naming.toml`."""

    separator: str
    case: str
    default_schema: Schema
    schemas: tuple[tuple[str, Schema], ...]
    providers: tuple[tuple[str, str], ...]
    instances: tuple[tuple[str, tuple[tuple[str, str], ...]], ...]
    projects: tuple[tuple[str, str], ...]
    keys: tuple[tuple[str, KeyRule], ...]
    policy_sha256: str
    raw_toml: str = ""
    non_secrets: tuple[str, ...] = ()

    def provider_map(self) -> dict[str, str]:
        """Return mapping from canonical provider IDs to configured segment tokens.

        Returns:
            The configured segment token for each provider id.
        """
        return dict(self.providers)

    def schema_map(self) -> dict[str, Schema]:
        """Return mapping from provider IDs to provider-specific schemas.

        Returns:
            The schema for each provider id.
        """
        return dict(self.schemas)

    def instance_map(self, provider: str) -> dict[str, str]:
        """Return host/workspace-to-instance overrides for `provider`.

        Args:
            provider: The provider id.

        Returns:
            The instance name for each host or workspace of the provider.
        """
        lookup = dict(self.instances)
        key = provider.casefold()
        return dict(lookup.get(key, ()))

    def project_map(self) -> dict[str, str]:
        """Return mapping from repository names to project segment tokens.

        Returns:
            The project segment for each repository name.
        """
        return dict(self.projects)

    def key_rule(self, repository: str, name: str) -> KeyRule | None:
        """Look up an explicit `KeyRule` by `repository:name` or bare `name`.

        Args:
            repository: The repository the variable is read in.
            name: The variable's name.

        Returns:
            The explicit rule for the name, or None when the policy gives none.
        """
        lookup = dict(self.keys)
        if repository and f"{repository}:{name}" in lookup:
            return lookup[f"{repository}:{name}"]
        return lookup.get(name)


@icontract.ensure(
    lambda result: (
        bool(_SEGMENT.fullmatch(result)) and "__" not in result and result == result.upper()
    )
)
def normalize_segment(value: str) -> str:
    """Normalize a raw segment value to POSIX-safe UPPER_SNAKE_CASE.

    Args:
        value: A raw segment value.

    Returns:
        The value in UPPER_SNAKE_CASE, safe in a POSIX variable name.

    raises: PolicyError
    """
    if not isinstance(value, str) or not value.strip():
        raise PolicyError("a naming segment must be a non-empty string")
    text = _CAMEL_B.sub(r"\1_\2", _CAMEL_A.sub(r"\1_\2", value.strip()))
    # Collapse any run of underscores to a single underscore so `__` never appears inside one segment.
    text = re.sub(r"_+", "_", _NON_ALNUM.sub("_", text).strip("_").upper())
    if not _SEGMENT.fullmatch(text):
        raise PolicyError(
            f"segment {bounded(value)!r} normalizes to {bounded(text)!r}, which is not a valid UPPER_SNAKE segment"
        )
    return text


@icontract.ensure(lambda result: bool(result))
def provider_segment(policy: Policy, raw_provider: str) -> str:
    """Canonical provider segment for a raw graph provider id.

    Args:
        policy: The naming policy.
        raw_provider: The provider id as the graph names it.

    Returns:
        The canonical segment for the provider.

    raises: PolicyError
    """
    mapping = policy.provider_map()
    key = raw_provider.casefold()
    if key in mapping:
        return mapping[key]
    return normalize_segment(raw_provider)


def provider_id_for_segment(policy: Policy, segment: str) -> str | None:
    """Reverse-lookup a known provider id from its leading canonical segment: declared in policy, or a recipe's.

    Args:
        policy: The naming policy.
        segment: The leading segment of a name.

    Returns:
        The provider id the segment declares, or None.
    """
    for raw_id, canonical in policy.providers:
        if canonical == segment:
            return raw_id
    for raw_id, _ in policy.schemas:
        if provider_segment(policy, raw_id) == segment:
            return raw_id
    for raw_id in RECIPE_PROVIDERS if policy.separator == RECIPE_SEPARATOR else ():
        if provider_segment(policy, raw_id) == segment:
            return raw_id
    return None


def schema_for(policy: Policy, raw_provider: str) -> Schema:
    """Active schema for a provider (per-provider override if present, else default).

    Args:
        policy: The naming policy.
        raw_provider: The provider id as the graph names it.

    Returns:
        The schema that applies to the provider: its own if the policy gives one, else the default.
    """
    schemas = policy.schema_map()
    key = raw_provider.casefold()
    if key in schemas:
        return schemas[key]
    canonical = provider_segment(policy, raw_provider).casefold()
    return schemas.get(canonical, policy.default_schema)


@icontract.ensure(
    lambda result: len(result) <= MAX_NAME_LENGTH and bool(_ENV_NAME.fullmatch(result))
)
def assemble(policy: Policy, schema: Schema, values: dict[str, str]) -> str:
    """Assemble and validate a canonical env-var name from schema + segment values.

    Args:
        policy: The naming policy.
        schema: The schema the name is built by.
        values: The segment values, by segment name.

    Returns:
        The assembled name, validated.

    raises: PolicyError
    """
    parts: list[str] = []
    for field in schema.segments:
        raw = values.get(field, "")
        parts.append(
            provider_segment(policy, raw) if field == "provider" else normalize_segment(raw)
        )
    for field in schema.optional:
        raw = values.get(field, "")
        if raw:
            parts.append(normalize_segment(raw))
    name = policy.separator.join(parts)
    if len(name) > MAX_NAME_LENGTH or not _ENV_NAME.fullmatch(name):
        raise PolicyError(
            f"assembled name {bounded(name)!r} exceeds {MAX_NAME_LENGTH} characters or is not a valid env name"
        )
    return name


def _string_list(raw: object, label: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise PolicyError(f"{label} must be a list of strings")
    return tuple(raw)


def _parse_schema(table: object, label: str, default_optional: tuple[str, ...] = ()) -> Schema:
    if not isinstance(table, dict):
        raise PolicyError(f"{label} must be a table")
    unknown = set(table) - {"segments", "optional"}
    if unknown:
        raise PolicyError(f"{label} has unknown key {sorted(unknown)[0]!r}")
    if "segments" not in table:
        raise PolicyError(f"{label} must define 'segments'")
    segments = _string_list(table["segments"], f"{label}.segments")
    optional = (
        _string_list(table["optional"], f"{label}.optional")
        if "optional" in table
        else default_optional
    )
    return Schema(segments, optional)


def load_policy_bytes(raw: bytes) -> Policy:
    """Parse and validate `naming.toml` bytes into a `Policy`.

    Args:
        raw: The policy file's bytes.

    Returns:
        The parsed, validated policy.
    """
    if len(raw) > MAX_POLICY_BYTES:
        raise PolicyError("the naming policy file is too large")
    digest = hashlib.sha256(raw).hexdigest()
    try:
        decoded = raw.decode("utf-8")
        doc = tomllib.loads(decoded)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as err:
        raise PolicyError(f"cannot parse naming policy TOML: {bounded(str(err))}") from None
    top_unknown = set(doc) - {"naming"}
    if top_unknown or not isinstance(doc.get("naming"), dict):
        raise PolicyError("naming policy must contain only a [naming] table")
    naming = doc["naming"]
    allowed_keys = {
        "separator",
        "case",
        "segments",
        "optional",
        "providers",
        "schemas",
        "instances",
        "projects",
        "keys",
        "non_secrets",
    }
    unknown = set(naming) - allowed_keys
    if unknown:
        raise PolicyError(f"[naming] has unknown key {sorted(unknown)[0]!r}")
    non_secrets = (
        tuple(
            sorted(
                {
                    s.strip().upper()
                    for s in _string_list(naming["non_secrets"], "[naming].non_secrets")
                    if s.strip()
                }
            )
        )
        if "non_secrets" in naming
        else ()
    )
    separator = naming.get("separator", "__")
    if not isinstance(separator, str) or separator not in VALID_SEPARATORS:
        raise PolicyError(f"[naming].separator must be one of {', '.join(VALID_SEPARATORS)}")
    case = naming.get("case", "upper")
    if not isinstance(case, str) or case not in VALID_CASES:
        raise PolicyError(f"[naming].case must be one of {', '.join(VALID_CASES)}")
    default_segments = (
        _string_list(naming["segments"], "[naming].segments")
        if "segments" in naming
        else ("provider", "instance", "role")
    )
    default_optional = (
        _string_list(naming["optional"], "[naming].optional")
        if "optional" in naming
        else ("sub_category",)
    )
    default_schema = Schema(default_segments, default_optional)

    providers_raw = naming.get("providers", {})
    if not isinstance(providers_raw, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in providers_raw.items()
    ):
        raise PolicyError("[naming.providers] must map provider ids to strings")
    providers = tuple(
        sorted((k.casefold(), normalize_segment(v)) for k, v in providers_raw.items())
    )

    schemas_raw = naming.get("schemas", {})
    if not isinstance(schemas_raw, dict):
        raise PolicyError("[naming.schemas] must be a table of provider schemas")
    schemas = tuple(
        sorted(
            (k.casefold(), _parse_schema(v, f"[naming.schemas.{k}]"))
            for k, v in schemas_raw.items()
        )
    )

    instances_raw = naming.get("instances", {})
    if not isinstance(instances_raw, dict):
        raise PolicyError("[naming.instances] must be a table of provider instance maps")
    parsed_instances: list[tuple[str, tuple[tuple[str, str], ...]]] = []
    for prov, table in sorted(instances_raw.items()):
        if not isinstance(table, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in table.items()
        ):
            raise PolicyError(f"[naming.instances.{prov}] must map hosts/ids to strings")
        parsed_instances.append(
            (
                prov.casefold(),
                tuple(sorted((k.casefold(), normalize_segment(v)) for k, v in table.items())),
            )
        )

    projects_raw = naming.get("projects", {})
    if not isinstance(projects_raw, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in projects_raw.items()
    ):
        raise PolicyError("[naming.projects] must map repository paths to strings")
    projects = tuple(sorted((k, normalize_segment(v)) for k, v in projects_raw.items()))

    keys_raw = naming.get("keys", {})
    if not isinstance(keys_raw, dict):
        raise PolicyError("[naming.keys] must be a table of per-key metadata tables")
    parsed_keys: list[tuple[str, KeyRule]] = []
    for key_name, table in sorted(keys_raw.items()):
        if not isinstance(table, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in table.items()
        ):
            raise PolicyError(f"[naming.keys.{key_name!r}] must map segment names to strings")
        if any(not _FIELD_NAME.fullmatch(field) for field in table):
            raise PolicyError(
                f"[naming.keys.{key_name!r}] segment names must be lower_snake_case identifiers"
            )
        for field, value in sorted(table.items()):
            if field != "provider":
                try:
                    normalize_segment(value)
                except PolicyError as err:
                    raise PolicyError(f"[naming.keys.{key_name!r}] {field}: {err}") from None
        prov_override = table.get("provider", "").strip()
        vals = tuple(sorted((k, v) for k, v in table.items() if k != "provider"))
        parsed_keys.append((key_name, KeyRule(provider=prov_override, values=vals)))

    return Policy(
        separator=separator,
        case=case,
        default_schema=default_schema,
        schemas=schemas,
        providers=providers,
        instances=tuple(parsed_instances),
        projects=projects,
        keys=tuple(parsed_keys),
        policy_sha256=digest,
        raw_toml=decoded,
        non_secrets=non_secrets,
    )


def default_policy() -> Policy:
    """Return the built-in default naming policy (equivalent to an empty `[naming]` table).

    Returns:
        The default policy: `__` separator, `upper` case, and `[provider, instance, role]` with optional `sub_category`.
    """
    return load_policy_bytes(DEFAULT_POLICY_TOML.encode("utf-8"))


def load_policy(path: str) -> Policy:
    """Load and validate a `naming.toml` policy file from disk (regular files only).

    Args:
        path: The policy file to read; a regular file only.

    Returns:
        The parsed, validated policy.
    """
    try:
        with open_regular(path) as handle:
            raw = handle.read(MAX_POLICY_BYTES + 1)
    except (OSError, ValueError) as err:
        raise PolicyError(f"cannot read naming policy {bounded(path)!r}: {err}") from None
    return load_policy_bytes(raw)
