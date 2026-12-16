"""The language-agnostic sink catalog (`sinks.toml`): credential sinks across all supported languages.

Each entry describes a library constructor, connection call, HTTP client, or stdlib network sink
with its canonical provider, credential parameters/positions, optional env-var defaults, and how
downstream calls map to operation nodes.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any

LANGUAGES = frozenset({"python", "javascript", "go", "java", "rust", "cpp"})
KINDS = frozenset({"client-ctor", "connect-call", "http-client", "stdlib-net"})
LAYERS = frozenset({"database-cache", "broker-rpc", "cloud-saas", "stdlib-net"})
OPERATION_STYLES = frozenset({"dotted", "subscript-chain", "direct-verb", "none"})
_PROVIDER_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}")
_ALLOWED_KEYS = frozenset(
    {
        "language",
        "symbol",
        "provider",
        "kind",
        "layer",
        "credential_params",
        "credential_positions",
        "defaults",
        "operation_style",
        "direct_client",
    }
)


@dataclass(frozen=True, order=True)
class DefaultEnv:
    """One environment variable a sink reads by default unless suppressed by an argument."""

    env: str
    unless: tuple[str, ...] = ()


@dataclass(frozen=True, order=True)
class Sink:
    """One cataloged credential sink in `sinks.toml`."""

    language: str
    symbol: str
    provider: str
    kind: str
    layer: str
    credential_params: tuple[str, ...] = ()
    credential_positions: tuple[int, ...] = ()
    defaults: tuple[DefaultEnv, ...] = ()
    operation_style: str = "dotted"
    direct_client: bool = False


def _non_empty_str(entry: dict[str, Any], field: str) -> str:
    value = entry.get(field)
    if not isinstance(value, str) or not value:
        raise ValueError(f"sink entry missing non-empty string field {field!r}")
    return value


def _str_tuple(entry: dict[str, Any], field: str) -> tuple[str, ...]:
    value = entry.get(field, [])
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError(f"sink field {field!r} must be a list of non-empty strings")
    if len(set(value)) != len(value):
        raise ValueError(f"sink field {field!r} must not contain duplicates")
    return tuple(value)


def _pos_tuple(entry: dict[str, Any]) -> tuple[int, ...]:
    value = entry.get("credential_positions", [])
    if not isinstance(value, list) or not all(
        isinstance(item, int) and not isinstance(item, bool) and item >= 0 for item in value
    ):
        raise ValueError("sink field 'credential_positions' must be a list of non-negative ints")
    if len(set(value)) != len(value):
        raise ValueError("sink field 'credential_positions' must not contain duplicates")
    return tuple(value)


def _defaults_tuple(entry: dict[str, Any]) -> tuple[DefaultEnv, ...]:
    value = entry.get("defaults", [])
    if not isinstance(value, list):
        raise ValueError("sink field 'defaults' must be a list of tables")
    parsed: list[DefaultEnv] = []
    seen_env: set[str] = set()
    for item in value:
        if not isinstance(item, dict) or set(item) - {"env", "unless"}:
            raise ValueError("sink default entry must be a table with 'env' and optional 'unless'")
        env_name = _non_empty_str(item, "env")
        if not _ENV_NAME.fullmatch(env_name):
            raise ValueError(f"invalid sink default env name {env_name!r}")
        if env_name in seen_env:
            raise ValueError(f"duplicate sink default env {env_name!r}")
        seen_env.add(env_name)
        parsed.append(DefaultEnv(env_name, _str_tuple(item, "unless")))
    return tuple(parsed)


def _check_language(language: str) -> None:
    if language not in LANGUAGES:
        raise ValueError(f"unknown sink language {language!r}")


def load(text: str) -> tuple[Sink, ...]:
    """Parse and strictly validate a `sinks.toml` document.

    Args:
        text: Raw TOML text.

    Returns:
        Sorted tuple of validated `Sink` entries (ordered by `(language, symbol)`).

    Raises:
        ValueError: When any entry violates schema, enum, type, or uniqueness constraints.
    """
    raw = tomllib.loads(text).get("sink")
    if not isinstance(raw, list) or not raw:
        raise ValueError("sinks.toml must contain a non-empty [[sink]] array")
    seen: set[tuple[str, str]] = set()
    sinks: list[Sink] = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise ValueError("each [[sink]] entry must be a table")
        extra = set(entry) - _ALLOWED_KEYS
        if extra:
            raise ValueError(f"unknown sink fields: {', '.join(sorted(extra))}")
        language = _non_empty_str(entry, "language")
        _check_language(language)
        symbol = _non_empty_str(entry, "symbol")
        provider = _non_empty_str(entry, "provider")
        if not _PROVIDER_NAME.fullmatch(provider):
            raise ValueError(f"invalid sink provider slug {provider!r}")
        kind = _non_empty_str(entry, "kind")
        if kind not in KINDS:
            raise ValueError(f"unknown sink kind {kind!r}")
        layer = _non_empty_str(entry, "layer")
        if layer not in LAYERS:
            raise ValueError(f"unknown sink layer {layer!r}")
        operation_style = entry.get("operation_style", "dotted")
        if not isinstance(operation_style, str) or operation_style not in OPERATION_STYLES:
            raise ValueError(f"unknown sink operation_style {operation_style!r}")
        direct_client = entry.get("direct_client", False)
        if not isinstance(direct_client, bool):
            raise ValueError("sink field 'direct_client' must be a bool")
        positions = _pos_tuple(entry)
        if direct_client and len(positions) > 1:
            raise ValueError(
                f"direct_client sink {language}:{symbol} supports at most one positional index"
            )
        key = (language, symbol)
        if key in seen:
            raise ValueError(f"duplicate sink entry for {language}:{symbol}")
        seen.add(key)
        sinks.append(
            Sink(
                language=language,
                symbol=symbol,
                provider=provider,
                kind=kind,
                layer=layer,
                credential_params=_str_tuple(entry, "credential_params"),
                credential_positions=positions,
                defaults=_defaults_tuple(entry),
                operation_style=operation_style,
                direct_client=direct_client,
            )
        )
    return tuple(sorted(sinks, key=lambda s: (s.language, s.symbol)))


@lru_cache(maxsize=1)
def catalog() -> tuple[Sink, ...]:
    """Every sink entry in `sinks.toml`, validated and deterministically sorted.

    Returns:
        Tuple of all validated `Sink` records.
    """
    text = resources.files("keylineage").joinpath("sinks.toml").read_text(encoding="utf-8")
    return load(text)


def for_language(language: str) -> dict[str, Sink]:
    """All cataloged sinks for `language`, keyed by canonical `symbol`.

    Returns a fresh dictionary so callers cannot mutate shared catalog state.

    Args:
        language: Language identifier (`python`, `javascript`, `go`, `java`, `rust`, `cpp`).

    Returns:
        Mapping from `symbol` to `Sink`.

    Raises:
        ValueError: When `language` is not in `LANGUAGES`.
    """
    _check_language(language)
    return {sink.symbol: sink for sink in catalog() if sink.language == language}


def clients_for(language: str) -> dict[str, tuple[str, tuple[str, ...], int | None]]:
    """Direct client-reader table for `language`: `symbol -> (provider, params, positional_index)`.

    Returns a fresh dictionary so callers cannot mutate shared catalog state.

    Args:
        language: Language identifier (`python`, `javascript`, `go`, `java`, `rust`, `cpp`).

    Returns:
        Mapping matching the `CLIENTS` table contract used by readers and `naming/fallback.py`.

    Raises:
        ValueError: When `language` is not in `LANGUAGES`.
    """
    _check_language(language)
    return {
        sink.symbol: (
            sink.provider,
            sink.credential_params,
            sink.credential_positions[0] if sink.credential_positions else None,
        )
        for sink in catalog()
        if sink.language == language and sink.direct_client
    }


def defaults_for(language: str) -> dict[str, tuple[tuple[str, tuple[str, ...]], ...]]:
    """Default environment-variable table for `language`: `symbol -> ((env, unless), ...)`.

    Returns a fresh dictionary so callers cannot mutate shared catalog state.

    Args:
        language: Language identifier (`python`, `javascript`, `go`, `java`, `rust`, `cpp`).

    Returns:
        Mapping matching the `DEFAULTS` table contract used by readers and `naming/fallback.py`.

    Raises:
        ValueError: When `language` is not in `LANGUAGES`.
    """
    _check_language(language)
    return {
        sink.symbol: tuple((item.env, item.unless) for item in sink.defaults)
        for sink in catalog()
        if sink.language == language and sink.direct_client and sink.defaults
    }
