"""Where a key an HTTP call carries goes, for the Go, Rust and Java readers.

A reader puts a string together as pieces, in the order the code joins them:

- `("text", "Bearer ")`: text written at the place, or in the expression a name is given;
- `("named", "/v1/items")`: the whole value of a name (a constant, a variable given once) or of a
  format's argument, when that value is a string written out;
- `("named-key", ...)`: the same, held by a name that says it holds a key (`API_TOKEN`);
- `("read", "API_KEY")`: the value of an environment variable the code reads;
- `("other", "")`: anything the reader cannot follow.

Where a named piece stands in a URL, it is the URL's own text by the rule the Python reader keeps
(`_url_pieces`): where it starts the URL with `https://` or `http://` (a base URL), where it is a
host written right after a scheme, or where it is a path that starts with `/` and holds no `:` and
no `?`; never in the query, and never when its name says it holds a key. Anywhere else it is a
computed part, `{}`. In a key, a named piece is a key written out.

The reader hands this module the call's method, its URL's pieces, and the pieces of each key the
call carries, under a label that says where the key is put (`header Authorization`,
`bearer_auth`, `query[api_key]`). From these:

- **The target.** A URL whose host is written out is one endpoint (`endpoint:METHOD:HOST/PATH`,
  with `{}` where the code computes a part of the path), on its host (`on`). A URL whose host is
  computed is no endpoint: the key is listed as unresolved, and goes to `operation:http:METHOD`,
  or to `operation:http:METHOD($NAME)` when the URL starts with the environment variable `NAME`,
  on `provider:http`, as the Python and JavaScript readers do.
- **The key.** Each variable read in it is `sent-to` the target. A key written out in the code
  (more than a scheme's word, `Bearer`) is a `value-in-code` of the file, by its place only. A key
  with nothing the reader can follow is listed as unresolved. A key that is only a scheme's word,
  or empty, is no key. A key written straight into a URL's query text is not read: only a value
  the code puts after `?name=` (a key parameter's name) is a query key.

No text of a key, nor of a query string, is ever recorded: evidence names the call, the label and
the variable.
"""

from __future__ import annotations

from collections.abc import Sequence

from ..model import Edge, Evidence, Facts, Unresolved, attrs, bounded, file_node, says_key
from .python import (
    _ENV_NAME,
    _QUERY_KEY,
    _is_safe_host_or_url,
    _place,
    endpoint,
    env,
    host,
    is_key_param,
    operation,
)
from .python import provider as provider_node
from .shell import _writes_key

# A piece of a string as the code puts it together (see above): ("text" | "named" | "named-key" | "read" | "other", text).
Piece = tuple[str, str]
OTHER: Piece = ("other", "")
NAMED = frozenset({"named", "named-key"})
WRITTEN = frozenset({"text", "named", "named-key"})
_SCHEMES = ("https://", "http://")
METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


def held(name: str, text: str) -> Piece:
    """The piece for a string a name holds: `named`, or `named-key` when the name says it holds a key.

    Args:
        name: The name (a constant's, a variable's), as written.
        text: The string it holds.

    Returns:
        The piece.
    """
    return ("named-key" if says_key(name) else "named", text)


def _inline(text: str, named: str) -> bool:
    """Whether a named piece is the URL's own text where it stands, after `text`: the Python reader's rule."""
    return "?" not in text and (
        (not text and named.startswith(_SCHEMES))
        or (text in _SCHEMES and _is_safe_host_or_url(named) and not named.startswith(_SCHEMES))
        or (named.startswith("/") and ":" not in named and "?" not in named)
    )


def url_of(pieces: Sequence[Piece] | None) -> tuple[str | None, list[tuple[str, list[Piece]]], str]:
    """A URL as written, with `{}` for each computed part; the keys in its query; and the variable it starts with.

    Args:
        pieces: The URL's pieces, or None when the URL is not given. Empty text is left out.

    Returns:
        The URL's text (None when no piece of it is written), each key its query carries as
        (`query[NAME]`, its pieces), and the name of the environment variable the URL starts
        with, if it starts with one ("" otherwise).
    """
    given = [(kind, written) for kind, written in pieces or () if written or kind not in WRITTEN]
    if not given:
        return None, [], ""
    text, keys, written_out = "", [], False
    for kind, written in given:
        if kind == "text" or (kind == "named" and _inline(text, written)):
            text += written
            written_out = True
            continue
        named = _QUERY_KEY.search(text)
        if named is not None and "?" in text and is_key_param(named[1]):
            keys.append((f"query[{named[1]}]", [(kind, written)]))
        text += "{}"
    kind, written = given[0]
    return (text if written_out else None), keys, (written if kind == "read" else "")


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
        literal = all(kind in WRITTEN for kind, _ in pieces)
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
