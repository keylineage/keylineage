"""Where a key an HTTP call carries goes, the same for each reader whose syntax tree is not Python's or JavaScript's.

A reader (Go, Rust, Java) puts a string together as pieces, in the order the code joins them:
text as written (`("text", "Bearer ")`), text it found through a name or a format's argument
(`("named", "https://api.example.com")`, a constant's value), the value of an environment
variable it read (`("read", "API_KEY")`), and anything it cannot follow (`("other", "")`).
A named piece is the URL's own text only where it starts the URL (a base URL kept in a constant),
as the Python and JavaScript readers take it; anywhere else in a URL it is a computed part, `{}`, so
what a constant holds never becomes part of an endpoint. In a key it is a key written out. It hands this module the
call's method, its URL's pieces, and the pieces of each key the call carries, under a label that
says where the key is put (`header Authorization`, `bearer_auth`, `query[api_key]`). From these:

- **The target.** A URL whose host is written out is one endpoint (`endpoint:METHOD:HOST/PATH`,
  with `{}` where the code computes a part of the path), on its host (`on`). A URL whose host is
  computed is no endpoint: the key is listed as unresolved, and goes to `operation:http:METHOD`,
  or `operation:http:METHOD($NAME)` when the URL starts with the variable `NAME`, on
  `provider:http`, as the Python and JavaScript readers do.
- **The key.** Each variable read in it is `sent-to` the target. A key written out in the code
  (more than a scheme's word, `Bearer`) is a `value-in-code` of the file, by its place only. A key
  with nothing the reader can follow is listed as unresolved. A key that is only a scheme's word,
  or empty, is no key.

No text of a key, nor of a query string, is ever recorded: evidence names the call, the label and
the variable.
"""

from __future__ import annotations

from collections.abc import Sequence

from ..model import Edge, Evidence, Facts, Unresolved, attrs, bounded, file_node
from .python import _ENV_NAME, _QUERY_KEY, _place, endpoint, env, host, is_key_param, operation
from .python import provider as provider_node
from .shell import _writes_key

# A piece of a string as the code puts it together: ("text", what is written), ("named", the text a name or a
# format's argument holds), ("read", a variable's name), or ("other", "") for anything else.
Piece = tuple[str, str]
OTHER: Piece = ("other", "")
METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


def url_of(pieces: Sequence[Piece] | None) -> tuple[str | None, list[tuple[str, list[Piece]]], str]:
    """A URL as written, with `{}` for each computed part; the keys in its query; and the variable it starts with.

    Args:
        pieces: The URL's pieces, or None when the URL is not given.

    Returns:
        The URL's text (None when no piece of it is text), each key its query carries as
        (`query[NAME]`, its pieces), and the name of the variable the URL starts with, if it
        starts with one ("" otherwise).
    """
    if not pieces:
        return None, [], ""
    text, keys = "", []
    for kind, written in pieces:
        if kind == "text" or (kind == "named" and not text):
            text += written
            continue
        named = _QUERY_KEY.search(text)
        if named is not None and "?" in text and is_key_param(named[1]):
            keys.append((f"query[{named[1]}]", [(kind, written)]))
        text += "{}"
    kind, written = pieces[0]
    starts = written if kind == "read" else ""
    written_out = any(kind == "text" for kind, _ in pieces) or pieces[0][0] == "named"
    return (text if written_out else None), keys, starts


def send(
    facts: Facts,
    where: tuple[str, str, int, str],
    how: str,
    method: str,
    url: tuple[Sequence[Piece] | None, str | None],
    keys: Sequence[tuple[str, Sequence[Piece]]],
) -> None:
    """Record where each key one HTTP call carries goes.

    Args:
        facts: The facts to record in.
        where: The file's repository-relative path, its repository, the call's line, and the reader.
        how: The call, as evidence names it (`http.NewRequest`, `reqwest get`).
        method: The HTTP method in upper case; `*` when it cannot be told.
        url: The URL's pieces (None when no URL is given), and a base URL written out that a path
            is put under (None when there is none).
        keys: Each key the call carries, as (its label, its pieces). The URL's own query keys are
            added to these.
    """
    rel, repository, line, reader = where
    text, in_query, starts = url_of(url[0])
    method = method.upper() if method.upper() in METHODS else "*"
    place = _place(text, url[1])
    if place is None:
        call = f"{method}(${starts})" if _ENV_NAME.fullmatch(starts) else method
        target, part_of, shown = operation("http", call), provider_node("http"), f"http {call}"
    else:
        target = endpoint(method, place[0], place[1])
        part_of, shown = host(place[0]), f"{method} {place[0]}{place[1]}"
    for label, pieces in [*keys, *in_query]:
        reads = sorted(
            {name for kind, name in pieces if kind == "read" and _ENV_NAME.fullmatch(name)}
        )
        literal = all(kind in ("text", "named") for kind, _ in pieces)
        sent = f"{how}({label})"
        if literal and not _writes_key("".join(written for _, written in pieces)):
            continue
        if not reads and not literal:
            facts.unresolved.add(
                Unresolved(
                    rel,
                    line,
                    reader,
                    "the key passed here is computed or comes from further away",
                    bounded(sent),
                )
            )
            continue
        if place is None:
            facts.unresolved.add(
                Unresolved(
                    rel,
                    line,
                    reader,
                    "a key is sent to a URL that is not written out",
                    bounded(sent),
                )
            )
        target_id = facts.node(target)
        facts.edge(
            Edge(target_id, facts.node(part_of), "on"),
            Evidence(rel, line, reader, bounded(shown)),
        )
        if literal:
            facts.edge(
                Edge(facts.node(file_node(rel)), target_id, "value-in-code"),
                Evidence(rel, line, reader, bounded(f"{sent} <a literal> {shown}")),
            )
        for name in reads:
            facts.edge(
                Edge(
                    facts.node(env(repository, name)), target_id, "sent-to", "", attrs(through=sent)
                ),
                Evidence(rel, line, reader, bounded(f"{sent} <{name}> {shown}")),
            )
