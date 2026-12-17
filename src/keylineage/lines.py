"""Byte offset to line number, built once per file."""

from __future__ import annotations

from bisect import bisect_right

import icontract


@icontract.invariant(lambda self: len(self._starts) >= 1 and self._starts[0] == 0)
class LineIndex:
    """Map character offsets to 1-based line numbers for a single text buffer.

    Args:
        text: Source text whose newline offsets are indexed once on construction.
    """

    @icontract.ensure(lambda self, text: len(self._starts) == text.count("\n") + 1)
    def __init__(self, text: str) -> None:
        starts = [0]
        position = text.find("\n")
        while position != -1:
            starts.append(position + 1)
            position = text.find("\n", position + 1)
        self._starts = starts

    @icontract.require(lambda offset: offset >= 0)
    @icontract.ensure(
        lambda self, offset, result: (
            1 <= result <= len(self._starts)
            and self._starts[result - 1] <= offset
            and (result == len(self._starts) or offset < self._starts[result])
        )
    )
    def line_of(self, offset: int) -> int:
        """The 1-based line that holds `offset`.

        Args:
            offset: A character offset into the text.

        Returns:
            The 1-based number of the line that holds the offset.
        """
        return bisect_right(self._starts, offset)

    @icontract.require(lambda self, line: 1 <= line <= len(self._starts))
    @icontract.ensure(
        lambda self, line, result: (
            result == self._starts[line - 1]
            and result >= 0
            and (line == 1 or result > self._starts[line - 2])
        )
    )
    def start_of(self, line: int) -> int:
        """The offset at which the 1-based `line` begins.

        Args:
            line: A 1-based line number.

        Returns:
            The offset at which the line begins.
        """
        return self._starts[line - 1]
