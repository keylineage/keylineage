"""The provider catalog (`providers.toml`): the names a vendor's own SDK reads, and what each one holds.

Only a name the review settled counts (`status = "reviewed"`). A name whose role comes from its shape alone
(`status = "rule"`) is never taken as a key or as not one, so the catalog can only clear a name the review
looked at, and can only name a key the review judged one.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

# Roles that a reviewed name holds a credential under; a vendor's own package reads it as its key.
KEY_ROLES = frozenset({"secret"})
# Roles that identify a product's default credential or credential-carrying env var.
PRODUCT_ROLES = frozenset({"secret", "address-with-key", "secret-file"})
# Roles that a reviewed name does not hold a credential under: shared on purpose, a setting, or made per process.
# A name ending in KEY is a key unless the review settled it is public or an identifier; a test fixture is a key too.
NOT_KEY_ROLES = frozenset({"public", "not-secret", "identifier", "address", "path", "internal"})
# Catalog provider slugs that denote generic or cross-product names rather than one specific product.
GENERIC_PROVIDERS = frozenset({"generic", "generic-oauth", "git", "python-tls"})
_GENERIC_PROVIDERS = frozenset({"generic", "generic-oauth", "python-tls"})
# Bare or ambiguous env var names that must not be attributed to a single product as its default key name.
AMBIGUOUS_PRODUCT_NAMES = frozenset(
    {
        "ACCESS_KEY_SECRET",
        "REGISTRY_PASSWORD",
        "SPACE_SIGNING_SECRET",
        "SUPABASE_TEST_KEY",
    }
)
# Canonical provider slug grammar (matches `sinks.py` and `copyfind.py`).
PROVIDER_SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")
# Known multi-provider SDK aggregators that commonly read vendor default env vars implicitly.
AGGREGATOR_TOKENS = frozenset(
    {
        "agno",
        "crewai",
        "instructor",
        "langchain",
        "litellm",
        "llamaindex",
        "llama_index",
        "mem0",
        "mem0ai",
    }
)
_PKG_SPLIT = re.compile(r"[^a-z0-9]+")
_STOP_TOKENS = frozenset(
    {
        "access",
        "account",
        "admin",
        "api",
        "app",
        "async",
        "auth",
        "backend",
        "base",
        "cli",
        "client",
        "cloud",
        "code",
        "com",
        "common",
        "config",
        "connect",
        "core",
        "database",
        "default",
        "dev",
        "env",
        "external",
        "generic",
        "golang",
        "grpc",
        "http",
        "https",
        "hub",
        "identity",
        "internal",
        "json",
        "key",
        "kit",
        "lib",
        "management",
        "net",
        "node",
        "oauth",
        "official",
        "open",
        "ops",
        "org",
        "pkg",
        "platform",
        "private",
        "pro",
        "project",
        "public",
        "python",
        "rest",
        "rust",
        "sandbox",
        "sdk",
        "secret",
        "server",
        "service",
        "services",
        "session",
        "src",
        "storage",
        "sync",
        "test",
        "tests",
        "token",
        "toml",
        "util",
        "utils",
        "webhook",
        "workspace",
        "www",
        "yaml",
    }
)


@dataclass(frozen=True)
class Entry:
    """One name in the catalog: the vendor it is for, its role, review status, and reading packages."""

    provider: str
    role: str
    status: str
    read_by: tuple[str, ...] = ()


@lru_cache(maxsize=1)
def catalog() -> dict[str, Entry]:
    """Every name in `providers.toml`, by name.

    Returns:
        Every name in `providers.toml`, mapped to its entry.
    """
    text = resources.files("keylineage").joinpath("providers.toml").read_text(encoding="utf-8")
    entries = tomllib.loads(text)["env"]
    return {
        e["name"]: Entry(
            e["provider"],
            e["role"],
            e["status"],
            tuple(str(e.get("read_by", "")).split()),
        )
        for e in entries
    }


def _reviewed(name: str) -> Entry | None:
    entry = catalog().get(name)
    return entry if entry is not None and entry.status == "reviewed" else None


def vendor_key(name: str) -> Entry | None:
    """The catalog entry, when a vendor's own package reads `name` as a key the review settled.

    Args:
        name: An environment variable name.

    Returns:
        The catalog entry, when a vendor's own package reads the name as a key the review settled; else None.
    """
    entry = _reviewed(name)
    return entry if entry is not None and entry.role in KEY_ROLES else None


def vendor_product_key(name: str) -> Entry | None:
    """The catalog entry when `name` unambiguously identifies a specific product's default credential env var.

    Excludes unreviewed (`status = "rule"`) entries, generic providers (`generic`, `generic-oauth`,
    `git`), and bare/ambiguous names that cannot be safely attributed to a single product.

    Args:
        name: An environment variable name.

    Returns:
        The reviewed catalog entry for a specific product's default credential variable; else None.
    """
    entry = _reviewed(name)
    if (
        entry is None
        or entry.role not in PRODUCT_ROLES
        or entry.provider in GENERIC_PROVIDERS
        or name in AMBIGUOUS_PRODUCT_NAMES
        or not PROVIDER_SLUG.fullmatch(entry.provider)
    ):
        return None
    return entry


def package_tokens(entry: Entry) -> frozenset[str]:
    """Return normalized lowercase identifier tokens for the packages/product that read `entry`.

    Used to check whether repository code or dependency manifests reference the SDK for a
    cataloged vendor default environment variable.

    Args:
        entry: A catalog `Entry`.

    Returns:
        Frozenset of lowercase identifier tokens (length >= 3, excluding generic stop words).
    """
    tokens: set[str] = set()
    sources = [entry.provider, *entry.read_by]
    for raw in sources:
        cleaned = raw.lower()
        for prefix in ("go:", "rust:"):
            if cleaned.startswith(prefix):
                cleaned = cleaned[len(prefix) :]
        cleaned = cleaned.lstrip("-")
        underscored = cleaned.replace("-", "_")
        if len(underscored) >= 3 and underscored.isidentifier() and underscored not in _STOP_TOKENS:
            tokens.add(underscored)
        for part in _PKG_SPLIT.split(cleaned):
            if len(part) >= 3 and part not in _STOP_TOKENS and not part.isdigit():
                tokens.add(part)
    return frozenset(tokens)


def vendor_not_key(name: str) -> bool:
    """Whether the review settled that `name` holds no credential, whatever its spelling says.

    Args:
        name: An environment variable name.

    Returns:
        True when the review settled that the name holds no credential, whatever its spelling says.
    """
    entry = _reviewed(name)
    return entry is not None and entry.role in NOT_KEY_ROLES


@lru_cache(maxsize=1)
def _package_providers() -> dict[str, str]:
    """Map normalized Python package names in `providers.toml` to unambiguous reviewed provider slugs."""
    text = resources.files("keylineage").joinpath("providers.toml").read_text(encoding="utf-8")
    entries = tomllib.loads(text)["env"]
    by_pkg: dict[str, set[str]] = {}
    for entry in entries:
        if entry.get("status") != "reviewed":
            continue
        provider_slug = str(entry.get("provider", ""))
        if not provider_slug or provider_slug in _GENERIC_PROVIDERS:
            continue
        for token in str(entry.get("read_by", "")).split():
            if token.startswith(("go:", "rust:", "-")):
                continue
            normalized = token.lower().replace("-", "_")
            by_pkg.setdefault(normalized, set()).add(provider_slug)
            if normalized.startswith("python_"):
                by_pkg.setdefault(normalized.removeprefix("python_"), set()).add(provider_slug)
    return {pkg: next(iter(provs)) for pkg, provs in by_pkg.items() if len(provs) == 1}


def package_provider(package: str) -> str | None:
    """Return the canonical provider slug for an imported Python package name when `providers.toml` settles it.

    Args:
        package: Top-level Python import package name (e.g. `mistralai`, `datadog_api_client`).

    Returns:
        The reviewed provider slug when unambiguous in `providers.toml`, else None.
    """
    return _package_providers().get(package.lower().replace("-", "_"))
