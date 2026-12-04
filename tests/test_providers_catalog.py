"""The provider catalog (`src/keylineage/providers.toml`): its shape, and the names the review settled."""

from __future__ import annotations

import tomllib
from pathlib import Path

CATALOG = Path(__file__).resolve().parents[1] / "src" / "keylineage" / "providers.toml"
ROLES = {
    "secret",
    "public",
    "internal",
    "not-secret",
    "identifier",
    "address",
    "address-with-key",
    "path",
    "secret-file",
    "test-fixture",
    "unchecked",
    "setting",
    "secret-like",
}
STATUSES = {"reviewed", "rule"}


def _entries() -> list[dict]:
    return tomllib.loads(CATALOG.read_text(encoding="utf-8"))["env"]


def test_every_entry_has_its_fields_and_known_values() -> None:
    entries = _entries()
    assert entries
    for entry in entries:
        assert set(entry) == {
            "name",
            "provider",
            "role",
            "status",
            "vendor_packages",
            "aggregators",
            "read_by",
            "example",
        }
        assert entry["role"] in ROLES, entry["name"]
        assert entry["status"] in STATUSES, entry["name"]
        assert entry["vendor_packages"] >= 1, entry["name"]


def test_each_name_is_listed_once() -> None:
    names = [entry["name"] for entry in _entries()]
    assert len(names) == len(set(names))


def test_a_reviewed_name_says_its_provider() -> None:
    for entry in _entries():
        if entry["status"] == "reviewed":
            assert entry["provider"], entry["name"]


def test_key_names_the_review_settled() -> None:
    by_name = {entry["name"]: entry for entry in _entries()}
    # `API_KEY` is a key by decision: a bare name for a key is still a key.
    assert by_name["API_KEY"]["role"] == "secret"
    assert by_name["OPENAI_API_KEY"]["role"] == "secret"
    assert by_name["OPENAI_API_KEY"]["provider"] == "openai"
    # Not keys, though spelled like one: a count, and a shared public key.
    assert by_name["CLAUDE_CODE_MAX_OUTPUT_TOKENS"]["role"] == "not-secret"
    assert by_name["CLERK_PUBLISHABLE_KEY"]["role"] == "public"
