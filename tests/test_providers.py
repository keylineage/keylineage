"""The provider catalog in the audit: a name a vendor's own package reads as its key is a key; one the review
cleared is not spelled like one; and nothing the catalog does not settle changes."""

from __future__ import annotations

from keylineage.audit import _rank
from keylineage.providers import NOT_KEY_ROLES, catalog, vendor_key, vendor_not_key
from keylineage.report import _Index


def _one_name(name: str) -> tuple[_Index, dict]:
    node = f"env:app:{name}"
    document = {"nodes": [{"id": node, "kind": "env", "attrs": {"name": name}}], "edges": []}
    return _Index(document), {"node": node}


def test_a_reviewed_vendor_key_is_a_key() -> None:
    assert vendor_key("ANTHROPIC_API_KEY") is not None
    assert vendor_key("ANTHROPIC_API_KEY").provider == "anthropic"  # type: ignore[union-attr]
    index, gap = _one_name("ANTHROPIC_API_KEY")
    assert _rank(index, gap, {}, set()) == "key"


def test_a_name_the_review_cleared_is_not_spelled_like_a_key() -> None:
    # Its spelling says key (it ends in KEY); the review says it is shared on purpose.
    assert vendor_not_key("CLERK_PUBLISHABLE_KEY")
    index, gap = _one_name("CLERK_PUBLISHABLE_KEY")
    assert _rank(index, gap, {}, set()) == "rest"


def test_a_test_fixture_that_ends_in_key_is_still_spelled_like_one() -> None:
    # The review called it a test's own key; a name ending in KEY is a key unless it is public or an identifier.
    assert not vendor_not_key("BOLLARD_TEST_SSH_KEY")
    index, gap = _one_name("BOLLARD_TEST_SSH_KEY")
    assert _rank(index, gap, {}, set()) == "spelled"


def test_a_name_not_in_the_catalog_keeps_its_spelling_rule() -> None:
    assert vendor_key("DOCKER_TOKEN_USERNAME") is None
    assert not vendor_not_key("DOCKER_TOKEN_USERNAME")
    index, gap = _one_name("DOCKER_TOKEN_USERNAME")
    assert _rank(index, gap, {}, set()) == "spelled"
    index, gap = _one_name("PATH")
    assert _rank(index, gap, {}, set()) == "rest"


def test_a_rule_role_is_never_trusted() -> None:
    # A `rule` entry whose shape-given role would clear it: it is in the file, but not cleared.
    unchecked = next(
        name
        for name, entry in catalog().items()
        if entry.status == "rule" and entry.role in NOT_KEY_ROLES
    )
    assert vendor_key(unchecked) is None
    assert not vendor_not_key(unchecked)


def test_a_settled_key_is_still_a_key_when_read_as_a_configuration_value() -> None:
    index, gap = _one_name("OPENAI_API_KEY")
    assert _rank(index, gap, {}, {gap["node"]}) == "key"


def test_a_proven_key_is_a_key_whatever_the_catalog_says() -> None:
    index, gap = _one_name("PATH")
    assert _rank(index, gap, {gap["node"]: "sent"}, set()) == "key"
