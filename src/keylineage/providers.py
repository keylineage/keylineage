"""The provider catalog (`providers.toml`): the names a vendor's own SDK reads, and what each one holds.

Only a name the review settled counts (`status = "reviewed"`). A name whose role comes from its shape alone
(`status = "rule"`) is never taken as a key or as not one, so the catalog can only clear a name the review
looked at, and can only name a key the review judged one.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

# Roles that a reviewed name holds a credential under; a vendor's own package reads it as its key.
KEY_ROLES = frozenset({"secret"})
# Roles that a reviewed name does not hold a credential under: shared on purpose, a setting, or made per process.
# A name ending in KEY is a key unless the review settled it is public or an identifier; a test fixture is a key too.
NOT_KEY_ROLES = frozenset({"public", "not-secret", "identifier", "address", "path", "internal"})


@dataclass(frozen=True)
class Entry:
    """One name in the catalog: the vendor it is for, its role, and whether the review settled it."""

    provider: str
    role: str
    status: str


@lru_cache(maxsize=1)
def catalog() -> dict[str, Entry]:
    """Every name in `providers.toml`, by name.

    Returns:
        Every name in `providers.toml`, mapped to its entry.
    """
    text = resources.files("keylineage").joinpath("providers.toml").read_text(encoding="utf-8")
    entries = tomllib.loads(text)["env"]
    return {e["name"]: Entry(e["provider"], e["role"], e["status"]) for e in entries}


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


def vendor_not_key(name: str) -> bool:
    """Whether the review settled that `name` holds no credential, whatever its spelling says.

    Args:
        name: An environment variable name.

    Returns:
        True when the review settled that the name holds no credential, whatever its spelling says.
    """
    entry = _reviewed(name)
    return entry is not None and entry.role in NOT_KEY_ROLES
