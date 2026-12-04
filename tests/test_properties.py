"""Property-based tests with Hypothesis: the guarantees hold for any generated input.

`KEYLINEAGE_FUZZ_CASES` sets how many examples each property runs (default 150, the same as the
seeded checks in `test_invariants.py`). Hypothesis saves a failing input in `.hypothesis/` and
replays it on the next run; `@seed` or `--hypothesis-seed` reproduces a run exactly.
"""

from __future__ import annotations

import os

from hypothesis import given, settings
from hypothesis import strategies as st

from keylineage.lines import LineIndex
from keylineage.model import _NOT_SHOWN, MAX_TEXT, bounded

EXAMPLES = int(os.environ.get("KEYLINEAGE_FUZZ_CASES", "150"))
ANY_TEXT = st.text(max_size=2000)


@settings(max_examples=EXAMPLES, deadline=None)
@given(text=ANY_TEXT, data=st.data())
def test_a_line_index_agrees_with_counting_newlines_before_each_offset(text, data):
    index = LineIndex(text)
    offset = data.draw(st.integers(min_value=0, max_value=len(text)))
    line = index.line_of(offset)
    assert line == text.count("\n", 0, offset) + 1
    assert index.start_of(line) <= offset


@settings(max_examples=EXAMPLES, deadline=None)
@given(text=ANY_TEXT)
def test_a_line_index_starts_each_line_just_after_its_newline(text):
    index = LineIndex(text)
    lines = text.count("\n") + 1
    for line in range(2, lines + 1):
        start = index.start_of(line)
        assert text[start - 1] == "\n"
        assert index.line_of(start) == line


@settings(max_examples=EXAMPLES, deadline=None)
@given(text=ANY_TEXT)
def test_bounded_text_is_short_single_line_and_shows_no_control_characters(text):
    shown = bounded(text)
    assert len(shown) <= MAX_TEXT
    assert "\n" not in shown and "\r" not in shown and "\t" not in shown
    assert _NOT_SHOWN.search(shown) is None


@settings(max_examples=EXAMPLES, deadline=None)
@given(text=ANY_TEXT)
def test_bounding_twice_is_the_same_as_bounding_once(text):
    once = bounded(text)
    assert bounded(once) == once
