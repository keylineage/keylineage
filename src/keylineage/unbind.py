"""A patch that removes the bindings nothing names: each `bound-not-named` finding, as lines to delete.

A binding is dead when the code it is bound for never names it (`bound-not-named`). Removing it is
an edit to a file, so keylineage writes the edit as a unified diff, and changes nothing. The operator
reads the patch, applies it (`git apply`, or `patch -p1` from the directory scanned) and opens the
pull request.

Two kinds of binding are patched, both in YAML files:
- **A Kubernetes `env` item** (`- name: NAME` and what it holds, block or flow), with its `env:`
  key when the item is the only one under it;
- **A configuration file's line** that binds NAME to a reference as its whole value
  (`NAME: {{resolve:...}}`).

**A removal is made only when it is exactly that.** The file as patched is parsed, and must equal
the file as it was with that one item or key gone. Anything else (an anchor, a comment holding
YAML, a line the item shares) is listed as not patched, with why, and the file is left to a
person. Each removal is said in the patch's header with the finding's own caution: code in a
language keylineage does not read, or a name put together in a way it did not see, may still read it.
"""

from __future__ import annotations

import difflib
import os
import re
from collections.abc import Sequence
from typing import Any

import yaml

from .model import bounded
from .rendered import MARK
from .walk import YAML_EXTS

MAX_FILE_BYTES = 2 * 1024 * 1024


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _blank(line: str) -> bool:
    return not line.strip() or line.lstrip().startswith("#")


def _item(lines: list[str], at: int) -> tuple[int, int] | None:
    """The list item holding line `at` (0-based), as [start, end): from its `- ` to the last line inside it."""
    for start in range(at, -1, -1):
        line = lines[start]
        if _blank(line):
            continue
        if line.lstrip().startswith("- ") or line.strip() == "-":
            column = _indent(line)
            if all(
                _blank(lines[n]) or _indent(lines[n]) > column for n in range(start + 1, at + 1)
            ):
                end = start + 1
                while end < len(lines) and (_blank(lines[end]) or _indent(lines[end]) > column):
                    end += 1
                while end > start + 1 and _blank(lines[end - 1]):
                    end -= 1
                return start, end
            return None
    # The nearest item above may be the wrong one (a container, not its env item): the parse below refuses it.
    return None


def _parent(lines: list[str], start: int, end: int) -> tuple[int, int]:
    """[start, end) grown to take in the key above when the item is its only child (`env:` alone)."""
    above = start - 1
    while above >= 0 and _blank(lines[above]):
        above -= 1
    if above < 0 or not re.fullmatch(r"\s*[A-Za-z_][A-Za-z0-9_-]*:\s*", lines[above]):
        return start, end
    column = _indent(lines[above])
    after = end
    while after < len(lines) and _blank(lines[after]):
        after += 1
    if after < len(lines) and (
        _indent(lines[after]) > column
        # An indentless list (`- name:` at the key's own column): a next item at that column is another child.
        or (_indent(lines[after]) == column and lines[after].lstrip().startswith("-"))
    ):
        return start, end  # another child follows
    return above, end


def _without(before: object, after: object, name: str) -> bool:
    """Whether `after` is `before` with one list item named `name`, or one key `name`, taken away."""
    if after is None and isinstance(before, dict):
        return list(before) == [name]  # the file held that key alone
    if isinstance(before, dict) and isinstance(after, dict):
        gone = set(before) - set(after)
        if gone:
            key = min(gone)
            single = (
                isinstance(before[key], list)
                and len(before[key]) == 1
                and isinstance(before[key][0], dict)
                and before[key][0].get("name") == name
            ) or (isinstance(before[key], dict) and list(before[key]) == [name])
            # One key went, and nothing came: the binding's own key, or a key that held it alone.
            return (
                len(gone) == 1
                and not set(after) - set(before)
                and (key == name or single)
                and all(before[k] == after[k] for k in after)
            )
        changed = [k for k in before if before[k] != after[k]]
        return len(changed) == 1 and _without(before[changed[0]], after[changed[0]], name)
    if isinstance(before, list) and isinstance(after, list):
        if len(before) == len(after) + 1:
            return any(
                isinstance(item, dict)
                and item.get("name") == name
                and before[:i] + before[i + 1 :] == after
                for i, item in enumerate(before)
            )
        changed = [i for i in range(min(len(before), len(after))) if before[i] != after[i]]
        return (
            len(before) == len(after)
            and len(changed) == 1
            and _without(before[changed[0]], after[changed[0]], name)
        )
    return False


def _parsed(text: str) -> list[Any] | None:
    """The documents of a YAML file; a file left empty is one empty document, as it was one before."""
    try:
        return list(yaml.safe_load_all(text)) or [None]
    except yaml.YAMLError:
        return None


def _nulls(node: object) -> int:
    """How many keys of a parsed document hold nothing (`key:` alone), at any depth."""
    if isinstance(node, dict):
        return sum(value is None or _nulls(value) for value in node.values())
    if isinstance(node, list):
        return sum(_nulls(item) for item in node)
    return 0


def _removal(text: str, line: int, name: str, kind: str) -> tuple[int, int] | str:
    """The 0-based lines [start, end) that remove one binding of `name` written at `line`, or why none can."""
    lines = text.splitlines(keepends=True)
    at = line - 1
    if not 0 <= at < len(lines):
        return "the place is not in the file"
    if kind == "env":
        found = _item(lines, at)
        if found is None:
            return "not a list item of its own"
        start, end = _parent(lines, *found)
    else:
        if not re.match(rf"\s*[\"']?{re.escape(name)}[\"']?\s*:", lines[at]):
            return "the name is not the line's own key"
        start, end = at, at + 1
        if end < len(lines) and not _blank(lines[end]) and _indent(lines[end]) > _indent(lines[at]):
            return "the value goes on past its line"
        if kind == "sets":
            start, end = _parent(lines, start, end)
    before, after = _parsed(text), _parsed("".join(lines[:start] + lines[end:]))
    if before is None or after is None or len(before) != len(after):
        return "the file does not parse the same way without it"
    changed = [i for i in range(len(before)) if before[i] != after[i]]
    if len(changed) != 1 or not _without(before[changed[0]], after[changed[0]], name):
        return "removing its lines would change more than the binding"
    return start, end


def bindings(document: dict[str, Any]) -> list[tuple[str, str, int, str, str]]:
    """Each place a `bound-not-named` or `workflow-env-unused` binding is written: (file, name, line, edge kind, node).

    Args:
        document: A graph document.

    Returns:
        Each binding as (file, name, line, edge kind, node id).
    """
    dead = {
        (str(g.get("node", "")), str(g.get("name", "")))
        for g in document.get("gaps", [])
        if g.get("kind") == "bound-not-named"
    }
    found = set()
    for edge in document.get("edges", []):
        key = (str(edge.get("dst", "")), str(edge.get("name", "")))
        if edge.get("kind") in ("env", "mentions") and key in dead:
            for place in edge.get("evidence", []):
                if (
                    isinstance(place, dict)
                    and isinstance(place.get("file"), str)
                    and isinstance(place.get("line"), int)
                ):
                    found.add((place["file"], key[1], place["line"], str(edge["kind"]), key[0]))
    for gap in document.get("gaps", []):
        if (
            gap.get("kind") == "workflow-env-unused"
            and isinstance(gap.get("file"), str)
            and isinstance(gap.get("line"), int)
        ):
            found.add(
                (
                    gap["file"],
                    str(gap.get("name", "")),
                    gap["line"],
                    "sets",
                    str(gap.get("node", "")),
                )
            )
    return sorted(found)


def patch(root: str, document: dict[str, Any], names: Sequence[str] = ()) -> tuple[str, list[str]]:
    """The unified diff removing each dead binding (of `names`, if given), and a line for each binding not patched.

    Args:
        root: The tree the bindings are in.
        document: A graph document.
        names: Only these names, when given; empty for all.

    Returns:
        The unified diff removing each dead binding, and a line for each binding not patched.
    """
    by_file: dict[str, list[tuple[int, int, str, str]]] = {}
    refused: list[str] = []
    texts: dict[str, str] = {}
    for rel, name, line, kind, node in bindings(document):
        if names and name not in names:
            continue
        place = f"{rel}:{line} {name} ({node})"
        if MARK in rel:
            refused.append(
                f"{place}: not patched: it is in a chart's render; change {rel.split(MARK, 1)[0]} by hand"
            )
            continue
        if os.path.splitext(rel)[1].lower() not in YAML_EXTS:
            refused.append(f"{place}: not patched: only YAML files are patched")
            continue
        if rel not in texts:
            path = os.path.join(root, *rel.split("/"))
            with open(path, "rb") as handle:
                data = handle.read(MAX_FILE_BYTES + 1)
            texts[rel] = data.decode("utf-8", "replace") if len(data) <= MAX_FILE_BYTES else ""
        found = _removal(texts[rel], line, name, kind) if texts[rel] else "the file is too large"
        if isinstance(found, str):
            refused.append(f"{place}: not patched: {found}")
            continue
        by_file.setdefault(rel, []).append((*found, name, node))
    header = ["keylineage clean bindings: each binding below is bound to a name the code it is bound for never names.",
              "Code in a language keylineage does not read, a name put together in a way it did not see, or an image",
              "built elsewhere, may still read one: read each removal before applying it.", ""]  # fmt: skip
    diffs: list[str] = []
    for rel, removals in sorted(by_file.items()):
        lines = texts[rel].splitlines(keepends=True)
        gone: set[int] = set()
        taken: list[tuple[int, str, str]] = []
        for start, end, name, node in sorted(removals):
            if gone & set(range(start, end)):
                refused.append(
                    f"{rel}:{start + 1} {name} ({node}): not patched: it overlaps another removal in the file"
                )
                continue
            gone |= set(range(start, end))
            taken.append((start, name, node))
        # Each removal was checked alone, and none overlaps another: but together they may empty a list's key.
        kept = [line for number, line in enumerate(lines) if number not in gone]
        before, after = _parsed(texts[rel]), _parsed("".join(kept))
        if after is None or _nulls(after) > _nulls(before):
            refused.extend(
                f"{rel}:{start + 1} {name} ({node}): not patched: together the removals in the file leave a key empty"
                for start, name, node in taken
            )
            continue
        header.extend(f"  {rel}:{start + 1}  {name}  ({node})" for start, name, node in taken)
        # A last line with no newline gets the marker `git apply` needs, or the next header is glued onto it.
        diffs.append(
            "".join(
                line if line.endswith("\n") else f"{line}\n\\ No newline at end of file\n"
                for line in difflib.unified_diff(lines, kept, f"a/{rel}", f"b/{rel}")
            )
        )
    text = "\n".join(header) + "\n\n" + "".join(diffs) if diffs else ""
    return text, [bounded(line) for line in refused]
