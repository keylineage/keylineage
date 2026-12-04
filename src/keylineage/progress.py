"""One line on a terminal that says a command is still working, and how far it is.

It is drawn on standard error, and only when that is a terminal: what a command prints, what it
writes to a file and what a CI logs are the same with it and without it. A timer redraws the line,
so its clock moves while one file, one tool or one pause takes long. Where the number of things to
do is known, the line has a bar; where it is not (a probe finds what to ask as it asks), it has a
count. The line is erased when the work ends, however it ends.

It names stages, steps, the repository being fetched and counts: never a file of the scanned tree,
and never what a tool said.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from typing import ParamSpec, Self, TextIO, TypeVar

# Type variables, not `def f[T]`, so that the module runs on Python 3.11.
T = TypeVar("T")
R = TypeVar("R")
P = ParamSpec("P")

REDRAW_SECONDS = 0.1
BAR_CELLS = 24
DEFAULT_COLUMNS = 80
SPINNER = "|/-\\"
ERASE = "\r\x1b[2K"


def _on_a_terminal(stream: TextIO) -> bool:
    try:
        return stream.isatty() and os.environ.get("TERM") != "dumb"
    except (OSError, ValueError):  # a stream already closed
        return False


class Progress:
    """The progress line of one command. With no stream, or one that is no terminal, it does nothing.

    Args:
        stream: Where to draw, normally `sys.stderr`; None draws nowhere.
        clock: Seconds that only go forward, for the elapsed time.
    """

    def __init__(
        self, stream: TextIO | None = None, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._stream = stream if stream is not None and _on_a_terminal(stream) else None
        self._clock = clock
        self._started = clock()
        self._lock = threading.Lock()
        self._stopped = threading.Event()
        self._ticker: threading.Thread | None = None
        self._within: list[str] = []
        self._label = ""
        self._detail = ""
        self._unit = ""
        self._total: int | None = None
        self._done = 0
        self._turn = 0

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def stage(self, label: str, total: int | None = None, unit: str = "") -> None:
        """Start the next part of the work: `total` things when that is known, else a count of `unit`.

        Args:
            label: What the stage is, shown to the reader.
            total: How many things the stage has, when that is known.
            unit: What is counted when `total` is not known.
        """
        if self._stream is None:
            return
        with self._lock:
            self._label = ": ".join([*self._within, label])
            self._total, self._unit, self._done, self._detail = total, unit, 0, ""
        self._draw()
        if self._ticker is None:
            self._ticker = threading.Thread(
                target=self._tick, name="keylineage-progress", daemon=True
            )
            self._ticker.start()

    def advance(self, detail: str = "") -> None:
        """One more thing done. The timer draws it: thousands of quick files cost no thousands of writes.

        Args:
            detail: A short note on the item just done; empty for none.
        """
        with self._lock:
            self._done += 1
            self._detail = detail

    def track(
        self, label: str, items: Sequence[T], name: Callable[[T], str] | None = None
    ) -> Iterator[T]:
        """Each item in turn, as one stage of their number. `name` says which one is being worked on.

        Args:
            label: What the stage is, shown to the reader.
            items: The items to work through, one after another.
            name: Names the item being worked on; None to show the count only.
        """
        self.stage(label, len(items))
        for item in items:
            if name is not None:
                with self._lock:
                    self._detail = name(item)
                self._draw()
            yield item
            self.advance()

    def counted(self, run: Callable[P, R]) -> Callable[P, R]:
        """`run`, with each call that returns counted: for work done through a runner handed in.

        Args:
            run: The callable whose calls are counted.

        Returns:
            The same callable, wrapped so that each call that returns is counted.
        """

        def counting(*args: P.args, **kwargs: P.kwargs) -> R:
            result = run(*args, **kwargs)
            self.advance()
            return result

        return counting

    @contextmanager
    def within(self, label: str) -> Iterator[None]:
        """Say which of several passes the stages inside belong to, such as a base and a change.

        Args:
            label: The pass the stages inside belong to, such as `base` or `change`.
        """
        self._within.append(label)
        try:
            yield
        finally:
            self._within.pop()

    def line(self) -> str:
        """What the line says now.

        Returns:
            The progress line as it reads now.
        """
        seconds = int(self._clock() - self._started)
        elapsed = f"{seconds // 60}:{seconds % 60:02d}"
        said = f"keylineage: {self._label}"
        if self._total:
            filled = BAR_CELLS * min(self._done, self._total) // self._total
            said += f" [{'#' * filled}{'-' * (BAR_CELLS - filled)}] {self._done}/{self._total}"
        else:
            said += f" {SPINNER[self._turn % len(SPINNER)]}"
            if self._unit:
                said += f" {self._done} {self._unit}"
        said += f"  {elapsed}"
        if self._detail:
            said += f"  {self._detail}"
        # A step's id comes from a plan file: nothing in it may move the cursor or colour the terminal.
        return "".join(c if c.isprintable() else "?" for c in said)

    def close(self) -> None:
        """Stop the timer and erase the line, so what is printed next starts on a clean one."""
        self._stopped.set()
        if self._ticker is not None:
            self._ticker.join()
            self._ticker = None
            self._write(ERASE)
        self._stream = None

    def _tick(self) -> None:
        while not self._stopped.wait(REDRAW_SECONDS):
            self._turn += 1
            self._draw()

    def _draw(self) -> None:
        with self._lock:
            # A line as wide as the terminal wraps, and a wrapped line cannot be drawn over.
            self._write(ERASE + self.line()[: self._columns() - 1])

    def _columns(self) -> int:
        try:
            return os.get_terminal_size(self._stream.fileno()).columns or DEFAULT_COLUMNS  # type: ignore[union-attr]
        except (AttributeError, OSError, ValueError):
            return DEFAULT_COLUMNS

    def _write(self, text: str) -> None:
        if self._stream is None:
            return
        try:
            self._stream.write(text)
            self._stream.flush()
        except (OSError, ValueError):  # the terminal went away: the work goes on without the line
            self._stream = None


QUIET = Progress()
"""For a caller that shows nothing, which is every caller but the command line."""
