"""Byte offset to line number, built once per file."""

from __future__ import annotations

from bisect import bisect_right


class LineIndex:
    """Map character offsets to 1-based line numbers for a single text buffer.

    Args:
        text: Source text whose newline offsets are indexed once on construction.
    """

    def __init__(self, text: str) -> None:
        starts = [0]
        position = text.find("\n")
        while position != -1:
            starts.append(position + 1)
            position = text.find("\n", position + 1)
        self._starts = starts

    def line_of(self, offset: int) -> int:
        """The 1-based line that holds `offset`.

        Args:
            offset: A character offset into the text.

        Returns:
            The 1-based number of the line that holds the offset.
        """
        return bisect_right(self._starts, offset)

    def start_of(self, line: int) -> int:
        """The offset at which the 1-based `line` begins.

        Args:
            line: A 1-based line number.

        Returns:
            The offset at which the line begins.
        """
        return self._starts[line - 1]
