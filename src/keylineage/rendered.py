r"""A Helm chart's rendered copy, given by the operator: its templates read as the manifests they make.

A chart's templates are mostly not YAML until Helm renders them, so what they name is "not known"
(`template-not-parsed`). `--rendered CHART=FILE` gives what `helm template` wrote for the chart
in the tree at CHART, with the values the operator chose. Helm writes each manifest as
`---\n# Source: %s\n%s\n`: the path of the template it came from, under the chart's name
(`rag-api/templates/worker.yaml`), then the manifest (Helm 4, `pkg/action/action.go`,
`renderResources`, read 2026-12-01). Files whose name begins with `_` are "not rendered to
Kubernetes object definitions", and `NOTES.txt` is not a manifest ("Named Templates", Helm
4.3.1). With `--hide-secret`, a Secret's manifest is replaced by `# HIDDEN: The Secret output has
been suppressed`.

Each document is read as the manifest of the template it names, in that template's unit, as if
it were the chart's own file. Its evidence is the render: the template's path, then
`#rendered:` and the first 12 hex digits of the render's SHA-256, at the line within FILE, with
the rendered text. The template is where a change is made; the render is what shows the value.
The graph keeps CHART and the render's SHA-256 under `stated`, never FILE's path, so it is the
same bytes on any machine.

A template that a render has a document from is read, and its `template-not-parsed` note is
cleared. A template the render has none from (one that made nothing with these values), or
whose document was hidden, keeps its note. A document whose source is not a template of CHART
read in this tree is unresolved. What a render cannot say: that it is the chart as deployed. The
values are the operator's, and each render is one environment.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
import re
from dataclasses import dataclass

from .model import bounded, open_regular

READER = "helm.rendered"
MARK = "#rendered:"
SHOWN = 12  # hex digits of the render's SHA-256 in an evidence place
MAX_BYTES = 16 * 1024 * 1024
_SOURCE = re.compile(r"# Source: (?P<path>[^\n]{1,1024})")
HIDDEN = "# HIDDEN: The Secret output has been suppressed"
_PLACE = re.compile(
    rf"(?P<template>[^\s,()]{{1,1024}}){re.escape(MARK)}(?P<digest>[0-9a-f]{{{SHOWN}}}):(?P<line>[0-9]{{1,9}})"
)


@dataclass(frozen=True)
class Render:
    """A rendered copy as the command line gave it: the chart's directory in the tree, the file, its text and digest."""

    chart: str
    path: str
    text: str
    sha256: str

    @property
    def tag(self) -> str:
        """What follows a template's path in an evidence place from this render.

        Returns:
            The text that follows a template's path in an evidence place from this render.
        """
        return f"{MARK}{self.sha256[:SHOWN]}"


@dataclass(frozen=True)
class Document:
    """One manifest of a render: the template it came from (in the tree), and FILE's text with only its lines."""

    template: str
    line: int
    text: str
    hidden: bool


def parse(stated: str) -> tuple[str, str]:
    """`CHART=FILE` as (the chart's directory, the file); ValueError if it is not that.

    Args:
        stated: `CHART=FILE`, as given on the command line.

    Returns:
        The chart's directory and the render file.
    """
    chart, equals, path = stated.partition("=")
    chart = posixpath.normpath(chart.strip()).strip("/")
    if not equals or not path or chart in ("", ".", "..") or chart.startswith("../"):
        raise ValueError(
            f"--rendered takes CHART=FILE, a chart's directory in the tree and what `helm template` wrote for it, not {bounded(stated)!r}"
        )
    return chart, path


def load(stated: str) -> Render:
    """The render a `--rendered CHART=FILE` names, read.

    Args:
        stated: `CHART=FILE`, as given on the command line.

    Returns:
        The render, read and checked.
    """
    chart, path = parse(stated)
    with open_regular(path) as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"{bounded(os.path.basename(path))} is larger than a render can be")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{bounded(os.path.basename(path))} is not UTF-8 text") from None
    if _SOURCE.search(text) is None:
        raise ValueError(
            f"{bounded(os.path.basename(path))} has no `# Source:` line: it is not what `helm template` writes"
        )
    return Render(chart, path, text, hashlib.sha256(data).hexdigest())


def documents(render: Render, name: str) -> tuple[list[Document], list[tuple[int, str, str]]]:
    """A render's documents, each with the template it came from; and (line, why, text) for each it cannot place.

    `name` is the chart's name, from its `Chart.yaml`: Helm writes it before each template's path.

    Args:
        render: The render to read.
        name: The chart's name, from its `Chart.yaml`.

    Returns:
        Each document with the template it came from, and each one that cannot be placed as (line, reason, text).
    """
    lines = render.text.split("\n")
    starts = [i for i, line in enumerate(lines) if _SOURCE.fullmatch(line)]
    found: list[Document] = []
    problems: list[tuple[int, str, str]] = []
    for at, start in enumerate(starts):
        end = starts[at + 1] if at + 1 < len(starts) else len(lines)
        source = _SOURCE.fullmatch(lines[start])["path"]  # type: ignore[index]
        head, _, rest = source.partition("/")
        template = posixpath.normpath(f"{render.chart}/{rest}")
        if head != name or not template.startswith(f"{render.chart}/"):
            problems.append(
                (start + 1, f"not a template of the chart {name} at {render.chart}", source)
            )
            continue
        hidden = start + 1 < end and lines[start + 1] == HIDDEN
        text = "\n" * start + "\n".join(lines[start:end]) + "\n"
        found.append(Document(template, start + 1, text, hidden))
    return found, problems


def shown(text: str, renders: list[Render]) -> str:
    """Text for a person: each evidence place in a render named by the file given on this run, with its template.

    Args:
        text: The text to show.
        renders: The renders given on this run.

    Returns:
        The text, with each evidence place in a render named by its file and its template.
    """
    if not renders or MARK not in text:
        return text
    files = {render.sha256[:SHOWN]: render.path for render in renders}

    def name(match: re.Match[str]) -> str:
        path = files.get(match["digest"])
        if path is None:
            return match[0]
        return f"{path}:{match['line']} (rendered from {match['template']})"

    return _PLACE.sub(name, text)
