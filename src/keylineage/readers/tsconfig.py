"""A TypeScript or JavaScript project's own module names: `baseUrl` and `paths` of `tsconfig.json` and `jsconfig.json`.

An import such as `@/lib/clients` names no file by itself: the project's configuration says where
it is. What TypeScript's documentation says (typescriptlang.org, "Modules: Reference", read
2026-11-30):

- "TypeScript offers a way to override the compiler's module resolution for bare specifiers with
  the `paths` compiler option." A pattern holds at most one `*`, which stands for any text, and
  each pattern has a list of places to look, tried in order.
- The places are written relative to `baseUrl` when it is set, and to the configuration file
  otherwise. `baseUrl` alone is where a bare name is looked for (`lib/clients` under it).
  Neither changes what a relative import (`./x`, `../x`) means.

Only what is written in the file itself is read. `extends` is not followed: a project whose
`paths` are in a file it extends has none here, and an import by such a name joins nothing.
The file may hold comments and trailing commas (from memory: TypeScript reads its configuration
as JSON with both), so both are left out before it is parsed. A file that still does not parse
states nothing, and is no finding: it is not a place a secret is referenced.
"""

from __future__ import annotations

import json
import posixpath

from ..model import Facts

NAMES = ("tsconfig.json", "jsconfig.json")
MAX_PATTERNS = 256  # more than a project writes; the rest are not kept


def is_config(rel: str) -> bool:
    """Whether a file is a TypeScript or JavaScript project's configuration, by its name.

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a TypeScript or JavaScript project's configuration, by its name.
    """
    return posixpath.basename(rel) in NAMES


def _plain(text: str) -> str:
    """The text as JSON: without `//` and `/* */` comments, and without a comma before a closing bracket. A string is left as it is."""
    kept: list[str] = []
    position, length = 0, len(text)
    while position < length:
        char = text[position]
        if char == '"':
            end = position + 1
            while end < length and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            kept.append(text[position : end + 1])
            position = end + 1
        elif text.startswith("//", position):
            end = text.find("\n", position)
            position = length if end < 0 else end
        elif text.startswith("/*", position):
            end = text.find("*/", position + 2)
            position = length if end < 0 else end + 2
        else:
            kept.append(char)
            position += 1
    plain: list[str] = []
    for piece in kept:
        if piece in ("}", "]"):
            # What stands before it, past any space: a comma there ends nothing.
            while plain and plain[-1].isspace():
                plain.pop()
            if plain and plain[-1] == ",":
                plain.pop()
        plain.append(piece)
    return "".join(plain)


def _under(directory: str, written: str) -> str | None:
    """A path written in a configuration file, from the tree's top; None when it leaves the tree or is not relative."""
    if written.startswith("/") or "\\" in written:
        return None
    found = posixpath.normpath(posixpath.join(directory, written))
    if found == ".." or found.startswith("../"):
        return None
    return "" if found == "." else found


def read(rel: str, text: str, facts: Facts) -> None:
    """Keep what a configuration file says of module names: where bare names are looked for, and each pattern's places.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        facts: The facts to record what is read in.
    """
    try:
        found = json.loads(_plain(text))
    except (ValueError, RecursionError):
        return
    options = found.get("compilerOptions") if isinstance(found, dict) else None
    if not isinstance(options, dict):
        return
    directory = posixpath.dirname(rel)
    base = options.get("baseUrl")
    base_dir = _under(directory, base) if isinstance(base, str) else None
    written = options.get("paths")
    patterns: list[tuple[str, tuple[str, ...]]] = []
    for pattern, targets in written.items() if isinstance(written, dict) else ():
        places = tuple(
            place
            for target in (targets if isinstance(targets, list) else ())
            if isinstance(target, str) and target.count("*") <= 1
            for place in [_under(directory if base_dir is None else base_dir, target)]
            if place is not None
        )
        if pattern.count("*") <= 1 and places:
            patterns.append((pattern, places))
    if base_dir is not None or patterns:
        facts.module_paths[directory] = (base_dir, tuple(patterns[:MAX_PATTERNS]))
