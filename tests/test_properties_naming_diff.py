"""Hypothesis properties for naming (segment normalization, env-name assembly) and for `diff`.

`KEYLINEAGE_MODULE_EXAMPLES` sets how many examples each property runs (default 300).
"""

from __future__ import annotations

import os
import re

from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st
from test_naming_policy import SAMPLE_TOML

from keylineage.diff import FACTS, diff
from keylineage.naming.policy import (
    _ENV_NAME,
    _SEGMENT,
    MAX_NAME_LENGTH,
    PolicyError,
    assemble,
    load_policy_bytes,
    normalize_segment,
    schema_for,
)

EXAMPLES = int(os.environ.get("KEYLINEAGE_MODULE_EXAMPLES", "300"))
SETTINGS = settings(
    max_examples=EXAMPLES,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
POLICY = load_policy_bytes(SAMPLE_TOML.encode("utf-8"))
HEADER = re.compile(
    r"keylineage diff: (\d+) facts added, (\d+) removed; (\d+) findings new, (\d+) gone"
)


# --- naming -----------------------------------------------------------------------------------


@SETTINGS
@given(value=st.text(max_size=80))
def test_a_normalized_segment_is_upper_snake_with_no_double_underscore(value):
    try:
        out = normalize_segment(value)
    except PolicyError:
        return
    assert _SEGMENT.fullmatch(out), out
    assert "__" not in out


@SETTINGS
@example(value="A0a")  # the case that was not idempotent before the digit rule changed
@example(value="v2Api")
@given(value=st.text(max_size=80))
def test_normalizing_a_normalized_segment_changes_nothing(value):
    try:
        once = normalize_segment(value)
    except PolicyError:
        return
    assert normalize_segment(once) == once


@SETTINGS
@given(
    provider=st.sampled_from(["databricks", "pinecone", "azure-openai", "aws", "Some Vendor"]),
    values=st.dictionaries(
        st.sampled_from(["workspace", "project", "role", "sub_category", "instance"]),
        st.text(max_size=40),
        max_size=5,
    ),
)
def test_an_assembled_name_is_a_valid_env_name_split_into_its_segments(provider, values):
    schema = schema_for(POLICY, provider)
    values = {"provider": provider, **values}
    try:
        name = assemble(POLICY, schema, values)
    except PolicyError:
        return
    assert _ENV_NAME.fullmatch(name) and len(name) <= MAX_NAME_LENGTH, name
    expected = len(schema.segments) + sum(1 for field in schema.optional if values.get(field))
    assert len(name.split(POLICY.separator)) == expected, name


# --- diff -------------------------------------------------------------------------------------

NAMES = st.text(alphabet="abcXYZ0123 -_./:", max_size=8)


@st.composite
def graphs(draw):
    edges = draw(
        st.lists(
            st.fixed_dictionaries({"kind": st.sampled_from(FACTS), "src": NAMES, "dst": NAMES}),
            max_size=6,
        )
    )
    gaps = draw(
        st.lists(
            st.fixed_dictionaries(
                {
                    "kind": st.sampled_from(
                        ["no-binding-read", "dead-secret", "not-in-store", "x"]
                    ),
                    "node": NAMES,
                    "name": NAMES,
                    "repository": st.sampled_from(["", ".", "acme/app"]),
                    "detail": NAMES,
                }
            ),
            max_size=6,
        )
    )
    return {
        "schema": draw(st.sampled_from(["1", "2"])),
        "files": {"read": draw(st.integers(min_value=0, max_value=50))},
        "edges": edges,
        "gaps": gaps,
    }


def counts(text: str) -> tuple[int, int, int, int]:
    match = HEADER.search(text)
    assert match, text
    return tuple(int(group) for group in match.groups())  # type: ignore[return-value]


@SETTINGS
@given(document=graphs())
def test_a_graph_compared_with_itself_has_no_changes(document):
    text = diff(document, document)
    assert counts(text) == (0, 0, 0, 0)
    assert text.endswith("nothing changed\n")


@SETTINGS
@given(old=graphs(), new=graphs())
def test_what_is_added_one_way_is_removed_the_other_way(old, new):
    forward = counts(diff(old, new))
    backward = counts(diff(new, old))
    # Facts added from old to new are the facts removed from new to old, and likewise findings.
    assert forward[0] == backward[1]
    assert forward[1] == backward[0]
    assert forward[2] == backward[3]
    assert forward[3] == backward[2]
