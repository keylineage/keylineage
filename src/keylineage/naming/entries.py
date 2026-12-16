"""Moving the references to a credential's old store entries to their standardized twins (`naming plan --entries`).

A rotation with `--link-names` writes the new key under a standardized name beside the old one: a
field of the same Vault secret, a key of the same Databricks scope. Both then hold the same value.
Once the twins are stated as copies of the credential (`--copies`), this plan changes every
reference the files make to an old entry so it names the twin instead. No fallback is needed,
since both hold the same value, and the old entry is left in place: what may be purged is for
`naming purgeable` to say.

**Twins.** Among the entries the statement gives the credential, an old entry is one whose name
does not follow the naming policy. Its twin is the one entry in the same Vault secret, or the same
Databricks scope (and workspace, where one is named), whose name does. None, or more than one, and
the entry is listed with why and not planned. A Databricks twin must also have been listed by a
probe: code switched to a key that is not there would fail. A Vault probe cannot list a secret's
fields without reading their values, so a Vault twin is taken as stated.

**References.** What the scan records as a read or mention of an old entry, with its file and line:

- Databricks: `dbutils.secrets.get(SCOPE, KEY)` in Python, `databricks secrets get-secret SCOPE
  KEY` in a shell script, and `{{secrets/SCOPE/KEY}}`.
- Vault: an ESO `remoteRef.property`, a CSI `secretKey`, and argocd-vault-plugin's
  `<path:PATH#FIELD>`.
- Vault reads the scan records by the secret alone, the field being chosen where it is used: hvac's
  `read_secret_version(...)["data"]["data"]["FIELD"]` (or `read_secret`'s `["data"]["FIELD"]`),
  directly or through one local name; and a Vault Agent template's `.Data.data.FIELD` (`.Data.FIELD`
  for KV version 1) inside `{{ with secret "PATH" }}`.

Each edit is the name's own text and nothing else: a literal string's contents, a word on a line,
the part of a placeholder that is the field. A reference written any other way (a name computed,
a field read through `index` or kept in a variable, a reader this module does not know) is listed
for review, and the entry it reads is not planned until it is handled. A read of the secret that
names none of its fields at all, such as an ESO `dataFrom`, is listed too.
"""

from __future__ import annotations

import ast
import os
import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from ..model import bounded
from .check import _parse_compliant
from .policy import Policy
from .spans import EditSpan, ManualHit, text_lines

KIND = "entry"  # the kind of an edit this plan makes
_DATABRICKS = re.compile(r"databricks:(?:\[(?P<host>[^\]]+)\])?(?P<scope>[^/\[\]]+)/(?P<key>[^/]+)")
_VAULT = re.compile(
    r"vault:(?:\[(?P<server>[^\]]+)\])?\[(?P<mount>[^\]]+)\](?P<key>[^#\[\]]+)#(?P<field>[^#]+)"
)
# The readers whose references name an entry, and the readers that name a Vault secret whose field is read where it is used.
_FIELD_READERS = (
    "python.store-read",
    "shell.store-read",
    "databricks.secret-reference",
    "avp.path-placeholder",
    "avp.secret-placeholder",
    "eso.external-secret",
    "csi.secret-provider-class",
    "vault.template-binding",
    "vault.agent-template",
    "nomad.template",
)
_SECRET_READERS = ("python.store-read", "vault.template-secret")
# A word on a shell line: what stands before and after it.
_BEFORE_WORD = " \t'\"="
_AFTER_WORD = " \t'\";|&)"
_TEMPLATE_ACTION = re.compile(r"\{\{-?(?P<body>.*?)-?\}\}", re.DOTALL)
_OPENS = re.compile(r"\s*(?:with|range|if|define|block)\b")
_SECRET_BLOCK = re.compile(r"\s*(?:with|range)\s+secret\s")
_ENDS = re.compile(r"\s*end\s*$")
_HVAC = {"read_secret_version": ("data", "data"), "read_secret": ("data",)}


class EntryPlanError(ValueError):
    """An entries plan that cannot be made: the credential has no copies, or a statement is missing."""


@dataclass(frozen=True)
class Entry:
    """One store entry the statement gives a credential: where it is and what it is named.

    Attributes:
        spec: The entry as the statement names it.
        kind: `vault` or `databricks`.
        place: The secret or scope that holds it: `(server, mount, key)` or `(host, scope)`.
        name: The field's or the key's name.
    """

    spec: str
    kind: str
    place: tuple[str, ...]
    name: str


@dataclass(frozen=True)
class PlannedEntry:
    """One old entry whose references move to its twin.

    Attributes:
        credential: The credential's label.
        old: The old entry, as the statement names it.
        new: Its standardized twin, as the statement names it.
        references: The references edited.
    """

    credential: str
    old: str
    new: str
    references: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize this entry's move into a JSON-compatible dictionary.

        Returns:
            The move as a JSON-compatible dictionary.
        """
        return {
            "credential": self.credential,
            "old": self.old,
            "new": self.new,
            "references": self.references,
        }


def parse_entry(spec: str) -> Entry | None:
    """A statement's entry, when it is a Vault field or a Databricks key: the only entries with a name of their own to standardize.

    Args:
        spec: The entry as the statement names it.

    Returns:
        The entry, or None for any other kind (a whole Vault secret, another store).
    """
    if found := _DATABRICKS.fullmatch(spec):
        return Entry(spec, "databricks", (found["host"] or "", found["scope"]), found["key"])
    if found := _VAULT.fullmatch(spec):
        return Entry(
            spec, "vault", (found["server"] or "", found["mount"], found["key"]), found["field"]
        )
    return None


def _standardized(policy: Policy, name: str) -> bool:
    return _parse_compliant(policy, name, "") is not None


def copies_of(document: dict[str, Any], label: str) -> list[str]:
    """The entries the graph shows are copies of a credential, as the statement or a tag names them.

    Args:
        document: A graph document made with the statement of copies.
        label: The credential's label.

    Returns:
        Each entry, in the order of the graph's edges, once.
    """
    target = f"credential:{label}"
    return list(
        dict.fromkeys(
            str(edge["src"])
            for edge in document.get("edges", [])
            if edge.get("kind") == "copy-of" and edge.get("dst") == target
        )
    )


def twins(
    document: dict[str, Any], label: str, policy: Policy
) -> tuple[list[tuple[Entry, Entry]], list[dict[str, Any]]]:
    """Each old entry of a credential and its standardized twin; and the entries that have none, with why.

    Args:
        document: A graph document made with the statement of copies, and the probes that listed the stores.
        label: The credential's label.
        policy: The naming policy a standardized name follows.

    Returns:
        The (old, twin) pairs; and the old entries not planned, each as a skipped item.
    """
    stated = copies_of(document, label)
    if not stated:
        raise EntryPlanError(
            f"no entry is a copy of {bounded(label)}: give the statement of copies that lists it (--copies FILE)"
        )
    by_place: dict[tuple[str, ...], list[Entry]] = defaultdict(list)
    for spec in stated:
        if (entry := parse_entry(spec)) is not None:
            by_place[(entry.kind, *entry.place)].append(entry)
    listed = {
        (str(attrs.get("workspace")), str(attrs.get("scope")), str(attrs.get("key")))
        for node in document.get("nodes", [])
        if node.get("kind") == "databricks" and (attrs := node.get("attrs") or {}).get("workspace")
    }
    pairs: list[tuple[Entry, Entry]] = []
    skipped: list[dict[str, Any]] = []
    for (kind, *_), entries in sorted(by_place.items()):
        standard = [entry for entry in entries if _standardized(policy, entry.name)]
        holder = "secret" if kind == "vault" else "scope"
        for old in entries:
            if old in standard:
                continue
            if len(standard) != 1:
                skipped.append(
                    _skip(
                        old,
                        "skipped" if not standard else "blocked",
                        f"no entry of the same {holder} with a standardized name is stated as a copy of {label}"
                        if not standard
                        else f"several entries of the same {holder} have standardized names: {', '.join(e.spec for e in standard)}",
                    )
                )
                continue
            twin = standard[0]
            host, scope = twin.place if kind == "databricks" else ("", "")
            if kind == "databricks" and not any(
                (not host or workspace == host) and (scope, twin.name) == (s, k)
                for workspace, s, k in listed
            ):
                skipped.append(
                    _skip(
                        old,
                        "blocked",
                        f"no probe listed its twin {twin.spec}: probe the workspace that holds it (keylineage probe databricks) and give --probe, so no code is switched to a key that is not there",
                    )
                )
                continue
            pairs.append((old, twin))
    return pairs, skipped


def _skip(entry: Entry, status: str, detail: str) -> dict[str, Any]:
    return {"repository": "", "name": entry.spec, "status": status, "detail": bounded(detail)}


@dataclass(frozen=True)
class _Reference:
    """A node of the graph that refers to an old entry: by its name (`field`), or by its secret alone."""

    node: str
    renamed: str  # the node's id once it names the twin; empty for a read of the secret alone
    kv2: bool  # for a read of a Vault secret alone: whether its fields are under `data`


def _vault_path_of(path: str, mount: str, key: str) -> bool | None:
    """Whether an API path is the secret's, and if so whether as KV version 2 (`MOUNT/data/KEY`)."""
    path = path.strip("/")
    if path == f"{mount}/data/{key}":
        return True
    if path == f"{mount}/{key}":
        return False
    return None


def references(document: dict[str, Any], old: Entry) -> list[_Reference]:
    """The graph's nodes that name an old entry, or, for a Vault field, its secret.

    Args:
        document: A graph document.
        old: The old entry.

    Returns:
        Each such node, with the id it has once it names the twin.
    """
    found: list[_Reference] = []
    for node in document.get("nodes", []):
        node_id, attrs = str(node.get("id", "")), node.get("attrs") or {}
        kind = node.get("kind")
        if old.kind == "databricks":
            if (
                kind == "databricks"
                and not attrs.get("workspace")
                and (attrs.get("scope"), attrs.get("key")) == (old.place[1], old.name)
            ):
                found.append(_Reference(node_id, node_id[: -len(old.name)], False))
            continue
        _, mount, key = old.place
        field = str(
            attrs.get("field", attrs.get("key", "")) if kind == "avp" else attrs.get("field", "")
        )
        if kind == "vault" and attrs.get("form") == "mount-key":
            if (attrs.get("mount"), attrs.get("key")) != (mount, key):
                continue
            kv2: bool | None = True
        elif kind in ("vault", "avp") and attrs.get("path"):
            kv2 = _vault_path_of(str(attrs["path"]), mount, key)
            if kv2 is None:
                continue
        else:
            continue
        if not field:
            found.append(_Reference(node_id, "", bool(kv2)))
        elif field == old.name:
            found.append(_Reference(node_id, node_id[: -len(field)], bool(kv2)))
    return found


def stored(document: dict[str, Any], entry: Entry) -> set[str]:
    """The graph's nodes that are an entry itself, as the statement or a probe names it, in any workspace.

    Args:
        document: A graph document.
        entry: The entry.

    Returns:
        Their ids.
    """
    found: set[str] = set()
    for node in document.get("nodes", []):
        attrs = node.get("attrs") or {}
        if entry.kind == "databricks":
            same = node.get("kind") == "databricks" and (attrs.get("scope"), attrs.get("key")) == (
                entry.place[1],
                entry.name,
            )
        else:
            same = node.get("kind") == "vault" and (
                attrs.get("mount"),
                attrs.get("key"),
                attrs.get("field"),
            ) == (*entry.place[1:], entry.name)
        if same:
            found.add(str(node.get("id")))
    return found


@dataclass(frozen=True)
class Site:
    """One place the files refer to an old entry: its file, line, the reader that saw it, and the node."""

    rel: str
    line: int
    reader: str
    reference: _Reference


def sites(document: dict[str, Any], found: Sequence[_Reference]) -> list[Site]:
    """Each file and line that refers to one of the nodes found, once.

    Args:
        document: A graph document.
        found: The nodes that refer to an old entry.

    Returns:
        Each site, in file and line order.
    """
    by_node = {reference.node: reference for reference in found}
    seen: dict[tuple[str, int, str], Site] = {}
    for edge in document.get("edges", []):
        reference = by_node.get(str(edge.get("dst", "")))
        # A read an audit log shows is a program at runtime, not a reference a file makes.
        if reference is None or edge.get("kind") == "read-at-runtime":
            continue
        for evidence in edge.get("evidence", []):
            rel, line = evidence.get("file"), evidence.get("line")
            if isinstance(rel, str) and rel and isinstance(line, int) and line > 0:
                key = (rel, line, reference.node)
                seen.setdefault(key, Site(rel, line, str(evidence.get("reader", "")), reference))
    return sorted(seen.values(), key=lambda s: (s.rel, s.line, s.reference.node))


class _Text:
    """A file's text, by line, with each line's byte offset."""

    def __init__(self, raw: bytes) -> None:
        self.text = raw.decode("utf-8")
        self.lines = text_lines(self.text)
        self.starts: list[int] = []
        offset = 0
        for line in self.lines:
            self.starts.append(offset)
            offset += len(line.encode("utf-8"))

    def line(self, number: int) -> str:
        return self.lines[number - 1] if 0 < number <= len(self.lines) else ""

    def offset(self, number: int, column: int) -> int:
        """The byte offset of a character column of a line."""
        return self.starts[number - 1] + len(self.line(number)[:column].encode("utf-8"))

    def line_of(self, position: int) -> int:
        """The line (1-based) a character position of the text is on."""
        return self.text.count("\n", 0, position) + 1


def _span(rel: str, text: _Text, line: int, column: int, old: str, new: str, role: str) -> EditSpan:
    start = text.offset(line, column)
    return EditSpan(rel, start, start + len(old.encode("utf-8")), old, new, line, role, KIND)


def _words(line: str, word: str) -> list[int]:
    """Where a word stands alone on a line: between spaces, quotes or `=`, and the line's ends."""
    found: list[int] = []
    at = line.find(word)
    while at != -1:
        end = at + len(word)
        before = line[at - 1] if at else " "
        after = line[end] if end < len(line.rstrip("\r\n")) else " "
        if before in _BEFORE_WORD and after in _AFTER_WORD:
            found.append(at)
        at = line.find(word, at + 1)
    return found


def _sibling(text: _Text, line: int, keyword: str, value: str) -> list[tuple[int, int]]:
    """A YAML key of the mapping a line is in, `keyword: value`: each line and the value's column."""
    head = text.line(line)
    stripped = head.lstrip(" ")
    starts_item = stripped.startswith("- ")
    indent = len(head) - len(stripped) + (2 if starts_item else 0)
    pattern = re.compile(
        rf"[ \t]*(?:-[ \t]+)?{re.escape(keyword)}:[ \t]*(['\"]?)(?P<v>[^'\"#\s]+)\1[ \t]*(?:#.*)?\r?\n?"
    )
    found: list[tuple[int, int]] = []
    # Forward from the line, and back too unless the line starts the item.
    directions = [range(line, len(text.lines) + 1)] + (
        [] if starts_item else [range(line - 1, 0, -1)]
    )
    for direction in directions:
        for number in direction:
            current = text.line(number)
            body = current.lstrip(" ")
            if not body.strip():
                break
            depth = len(current) - len(body) + (2 if body.startswith("- ") else 0)
            # Forward, an item at the same depth is the next one; back, it is where this one starts.
            if depth < indent or (
                direction.step > 0 and number != line and body.startswith("- ") and depth == indent
            ):
                break
            if depth == indent and (match := pattern.fullmatch(current)) and match["v"] == value:
                found.append((number, match.start("v")))
            if direction.step < 0 and body.startswith("- ") and depth == indent:
                break
    return sorted(set(found))


def _python(rel: str, raw: bytes, site: Site, old: Entry, new: Entry) -> list[EditSpan] | str:
    """The edits a Python read needs: a `dbutils.secrets.get` key, or hvac's field subscripts."""
    try:
        tree = ast.parse(raw)
    except (SyntaxError, ValueError):
        return "the file does not parse"
    text = _Text(raw)
    if old.kind == "databricks":
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and node.lineno == site.line
                and ast.unparse(node.func) == "dbutils.secrets.get"
            ):
                key = next((k.value for k in node.keywords if k.arg == "key"), None)
                if key is None and len(node.args) > 1:
                    key = node.args[1]
                if key is None:
                    continue
                span = _literal(rel, text, key, old.name, new.name, "code")
                return [span] if span else "the key is not written as a plain string at the call"
        return "no dbutils.secrets.get call names it on that line"
    return _hvac(rel, text, tree, site, old, new)


def _literal(
    rel: str, text: _Text, node: ast.expr, old: str, new: str, role: str
) -> EditSpan | None:
    """The edit of a plain one-line string literal whose value is `old`; None for any other expression."""
    if not (
        isinstance(node, ast.Constant)
        and node.value == old
        and node.end_lineno == node.lineno
        and node.end_col_offset is not None
    ):
        return None
    line = text.line(node.lineno)
    raw_line = line.encode("utf-8")
    source = raw_line[node.col_offset : node.end_col_offset].decode("utf-8")
    if source[0] not in "'\"" or source[-1] != source[0] or source[1:-1] != old:
        return None
    column = len(raw_line[: node.col_offset + 1].decode("utf-8"))
    return _span(rel, text, node.lineno, column, old, new, role)


def _hvac(
    rel: str, text: _Text, tree: ast.Module, site: Site, old: Entry, new: Entry
) -> list[EditSpan] | str:
    """The field subscripts, in hvac's form, on a secret read at the site's line, directly or through one local name."""
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and node.lineno == site.line
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in _HVAC
    ]
    if len(calls) != 1:
        return "no one hvac read of the secret on that line"
    call = calls[0]
    method = call.func.attr if isinstance(call.func, ast.Attribute) else ""
    path = _HVAC[method]
    if (method == "read_secret_version") != site.reference.kv2:
        return "the read's KV version is not the secret's"
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    reads: list[ast.expr] = []
    holder = parents.get(call)
    if isinstance(holder, ast.Subscript) and holder.value is call:
        reads.append(call)
    elif (
        isinstance(holder, ast.Assign)
        and len(holder.targets) == 1
        and isinstance(holder.targets[0], ast.Name)
    ):
        name = holder.targets[0].id
        # The function the name is assigned in, or the module: a Module is every node's last parent.
        scope: ast.AST = holder
        while not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
            scope = parents[scope]
        for node in ast.walk(scope):
            if isinstance(node, ast.Name) and node.id == name:
                if isinstance(node.ctx, ast.Load):
                    reads.append(node)
                elif node is not holder.targets[0]:
                    return f"{name} is assigned again"
    else:
        return "the read's result is neither subscripted nor kept in one name"
    spans: list[EditSpan] = []
    for read in reads:
        steps: list[ast.Subscript] = []
        current: ast.AST = read
        while isinstance(parent := parents.get(current), ast.Subscript) and parent.value is current:
            steps.append(parent)
            current = parent
        keys = [step.slice for step in steps]
        if len(keys) < len(path) + 1 or not all(
            isinstance(k, ast.Constant) and k.value == want
            for k, want in zip(keys, path, strict=False)
        ):
            return f"a field of it is read in another way, at line {read.lineno}"
        field = keys[len(path)]
        if not isinstance(field, ast.Constant) or not isinstance(field.value, str):
            return f"a field of it is chosen by an expression, at line {read.lineno}"
        if field.value != old.name:
            continue
        span = _literal(rel, text, field, old.name, new.name, "code")
        if span is None:
            return f"the field is not written as a plain string, at line {read.lineno}"
        spans.append(span)
    return spans


def _template(rel: str, raw: bytes, site: Site, old: Entry, new: Entry) -> list[EditSpan] | str:
    """A Vault Agent template's `.Data.data.FIELD` (or `.Data.FIELD`) inside the `with secret` block at the site's line."""
    text = _Text(raw)
    actions = list(_TEMPLATE_ACTION.finditer(text.text))
    opening = [
        index
        for index, action in enumerate(actions)
        if text.line_of(action.start()) == site.line
        and (
            opens := re.match(
                r'\s*with\s+\(?\s*secret\s+(?:"(?P<path>[^"]+)"|`(?P<raw_path>[^`]+)`)',
                action["body"],
            )
        )
        and _vault_path_of(opens["path"] or opens["raw_path"], *old.place[1:]) is not None
    ]
    if len(opening) != 1:
        return "no one `with secret` block opens on that line"
    prefix = ".Data.data." if site.reference.kv2 else ".Data."
    spans: list[EditSpan] = []
    depth = 0
    for index, action in enumerate(actions[opening[0] :]):
        body = action["body"]
        if index and _SECRET_BLOCK.match(body):
            return "another secret is read inside the block: its .Data is not this one's"
        if _OPENS.match(body):
            depth += 1
        elif _ENDS.match(body):
            depth -= 1
            if depth == 0:
                return spans
            continue
        for mention in re.finditer(r"\.Data\b[.\w-]*", body):
            field = mention.group()[len(prefix) :]
            if not mention.group().startswith(prefix) or not re.fullmatch(r"[\w-]+", field):
                return f"a field of it is read in another way: {bounded(mention.group())}"
            if field == old.name:
                position = action.start("body") + mention.start() + len(prefix)
                line = text.line_of(position)
                column = position - text.text.rfind("\n", 0, position) - 1
                spans.append(_span(rel, text, line, column, old.name, new.name, "config"))
    return "the `with secret` block is not closed"


def _line_edit(rel: str, raw: bytes, site: Site, old: Entry, new: Entry) -> list[EditSpan] | str:
    """The edits of the forms written on one line, or in the mapping that line is in."""
    text = _Text(raw)
    line = text.line(site.line)
    reader = site.reader
    if reader == "shell.store-read":
        found = _words(line, old.name)
        if len(found) != 1 or not _words(line, old.place[1]):
            return "the key is not one plain word of the line"
        return [_span(rel, text, site.line, found[0], old.name, new.name, "code")]
    if reader == "databricks.secret-reference":
        whole = f"{{{{secrets/{old.place[1]}/{old.name}}}}}"
        columns = [m.start() for m in re.finditer(re.escape(whole), line)]
        lead = len(f"{{{{secrets/{old.place[1]}/")
        return [
            _span(rel, text, site.line, c + lead, old.name, new.name, "config") for c in columns
        ] or "no {{secrets/...}} reference names it on that line"
    if reader.startswith("avp."):
        columns = [
            m.start("field")
            for m in re.finditer(r"<path:(?P<path>[^#<>\s]+)#(?P<field>[^#|>\s]+)", line)
            if m["field"] == old.name and _vault_path_of(m["path"], *old.place[1:]) is not None
        ]
        return [
            _span(rel, text, site.line, c, old.name, new.name, "config") for c in columns
        ] or "no <path:...#field> placeholder names it on that line"
    if reader in ("vault.template-binding", "vault.agent-template", "nomad.template"):
        prefix = ".Data.data." if site.reference.kv2 else ".Data."
        pattern = re.compile(rf"{re.escape(prefix)}(?P<field>{re.escape(old.name)})(?![.\w-])")
        columns = [m.start("field") for m in pattern.finditer(line)]
        return [
            _span(rel, text, site.line, c, old.name, new.name, "config") for c in columns
        ] or f"no `{prefix}{old.name}` field reference on that line"
    keyword = "property" if reader == "eso.external-secret" else "secretKey"
    found_yaml = _sibling(text, site.line, keyword, old.name)
    if len(found_yaml) != 1:
        return f"no one `{keyword}: {old.name}` beside the reference"
    number, column = found_yaml[0]
    return [_span(rel, text, number, column, old.name, new.name, "config")]


def edits(
    root: str, document: dict[str, Any], old: Entry, new: Entry
) -> tuple[list[EditSpan], list[ManualHit]]:
    """The edits that move every reference to an old entry to its twin; and the references that cannot be moved, for review.

    Args:
        root: The tree the graph was made from.
        document: The graph document.
        old: The old entry.
        new: Its twin.

    Returns:
        The edits, and the references left for review (any of which keeps the entry from being planned).
    """
    spans: list[EditSpan] = []
    manual: list[ManualHit] = []
    cache: dict[str, bytes] = {}
    for site in sites(document, references(document, old)):
        field_read = bool(site.reference.renamed)
        known = _FIELD_READERS if field_read else _SECRET_READERS
        if site.reader not in known:
            why = (
                "it reads the whole secret"
                if not field_read
                else f"{site.reader or 'this reader'}'s references are not edited"
            )
            manual.append(ManualHit(site.rel, site.line, bounded(why)))
            continue
        if site.rel not in cache:
            try:
                with open(os.path.join(root, *site.rel.split("/")), "rb") as handle:
                    cache[site.rel] = handle.read()
            except OSError:
                manual.append(ManualHit(site.rel, site.line, "the file cannot be read"))
                continue
        raw = cache[site.rel]
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            manual.append(ManualHit(site.rel, site.line, "the file is not UTF-8"))
            continue
        if site.reader == "python.store-read":
            made = _python(site.rel, raw, site, old, new)
        elif site.reader == "vault.template-secret":
            made = _template(site.rel, raw, site, old, new)
        else:
            made = _line_edit(site.rel, raw, site, old, new)
        if isinstance(made, str):
            manual.append(ManualHit(site.rel, site.line, bounded(made)))
        else:
            spans.extend(made)
    return sorted(set(spans), key=lambda s: (s.rel, s.start_byte)), manual
