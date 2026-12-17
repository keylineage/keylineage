"""Copies of one credential: store entries that hold the same secret under different names.

keylineage reads no value, so it cannot see that two entries hold the same secret. Something has to
say so, and two things can:

- **A statement**, a TOML file the operator keeps (`--copies FILE`): for each credential, a label
  and the entries that hold it, named as the audit names them.

      [copies]
      openai-prod = [
        "aws-sm:app/openai-api-key",
        "azure-kv:kv-prod/openai-api-key",
        "databricks:[dbc-1.cloud.databricks.com]ml/OPENAI_API_KEY",
        "vault:[secret]app/openai",
      ]

- **A tag in the store**, `keylineage-credential=LABEL`, on an Azure Key Vault secret, a Secrets
  Manager secret, or (as custom metadata) a Vault KV version 2 secret. A probe asks for that one
  tag and no other: tags are free text, and people write things in them. Databricks scopes have
  no tags, so a copy kept there is only ever stated.

Each copy is an edge from the entry to `credential:LABEL`, with the statement, the tag, or both
as its evidence. An entry the statement calls a copy of one credential and its tag a copy of
another is a broken reference (`copies-disagree`): a rotation of either would miss it or replace
the wrong one. A label is plain (lower case, digits, `.`, `_`, `-`); a tag that is not is not read.
"""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Iterable
from typing import Any

import icontract

from .entra import ENTRA_HOST_PROVIDERS
from .model import bounded, open_regular, unshown

TAG = "keylineage-credential"
READER = "copies.statement"
LABEL = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
# the kind of store entry each prefix of a graph id names
KINDS = {
    "aws-sm": "aws-secretsmanager",
    "aws-ssm": "aws-ssm",
    "azure-kv": "azure-keyvault",
    "databricks": "databricks",
    "vault": "vault",
    "gh-secret": "github-actions-secret",
    "gh-org-secret": "github-actions-secret",
    "gcp-sm": "gcp-secretmanager",
}
MAX_BYTES = 1024 * 1024
MAX_ENTRY = 512
# API host suffix -> provider name, for HTTP endpoints whose `on` edge targets a `host:` node.
_HOST_PROVIDERS = (
    ("api.openai.com", "openai"),
    ("smith.langchain.com", "langsmith"),
    ("datadoghq.com", "datadog"),
    ("datadoghq.eu", "datadog"),
    ("ddog-gov.com", "datadog"),
    ("pinecone.io", "pinecone"),
    ("openai.azure.com", "azure-openai"),
    ("cloud.databricks.com", "databricks"),
    ("azuredatabricks.net", "databricks"),
    ("gcp.databricks.com", "databricks"),
)


_EXACT_HOST_PROVIDERS = dict(ENTRA_HOST_PROVIDERS)


@icontract.ensure(lambda result: result == "" or result == result.lower())
def _provider_of_host(host: str) -> str:
    lower = host.lower().rstrip(".")
    if lower in _EXACT_HOST_PROVIDERS:
        return _EXACT_HOST_PROVIDERS[lower]
    for suffix, provider in _HOST_PROVIDERS:
        if lower == suffix or lower.endswith(f".{suffix}"):
            return provider
    return ""


class Sent:
    """What a store entry is sent to: each provider that it, a field of it, or a name bound to it reaches in the code.

    The provider says which kind of credential an entry holds: what a rotation of it is made with, and which
    entries are worth comparing when the copies of one are looked for.
    """

    def __init__(self, document: dict[str, Any]) -> None:
        """Read the edges of a graph once.

        Args:
            document: A graph document.
        """
        edges = document.get("edges", [])
        on_provider: dict[str, str] = {}
        for edge in edges:
            if edge.get("kind") != "on":
                continue
            dst = str(edge.get("dst", ""))
            if dst.startswith("provider:"):
                on_provider[str(edge.get("src", ""))] = dst.removeprefix("provider:")
            elif dst.startswith("host:") and (
                provider := _provider_of_host(dst.removeprefix("host:"))
            ):
                on_provider[str(edge.get("src", ""))] = provider
        self._sent: dict[str, set[str]] = {}
        self._fields: dict[str, set[str]] = {}  # by entry, what is `in-secret` of it
        self._synced: dict[str, set[str]] = {}  # by entry, what is `synced-from` it
        self._parts: dict[str, set[str]] = {}  # by k8s-secret, what is `part-of` it
        self._bound: dict[str, set[str]] = {}  # by entry without its field, the names bound to it
        self._bound_exact: dict[str, set[str]] = {}  # by exact target id, the names bound to it
        for edge in edges:
            kind, src, dst = edge.get("kind"), str(edge.get("src", "")), str(edge.get("dst", ""))
            if kind == "sent-to":
                if dst.startswith("provider:"):
                    provider = dst.removeprefix("provider:")
                elif dst.startswith("host:"):
                    provider = _provider_of_host(dst.removeprefix("host:"))
                else:
                    provider = on_provider.get(dst, "")
                if provider:
                    self._sent.setdefault(src, set()).add(provider)
            elif kind == "in-secret":
                self._fields.setdefault(dst, set()).add(src)
            elif kind == "synced-from":
                self._synced.setdefault(dst, set()).add(src)
            elif kind == "part-of":
                self._parts.setdefault(dst, set()).add(src)
            elif kind == "bound-to":
                self._bound_exact.setdefault(dst, set()).add(src)
                if not dst.startswith("k8s-secret:"):
                    self._bound.setdefault(dst.split("#", 1)[0], set()).add(src)

    def _expand(self, entries: Iterable[str]) -> set[str]:
        related = set(entries)
        queue = list(related)
        while queue:
            cur = queue.pop()
            for nxt in (
                *self._fields.get(cur, ()),
                *self._synced.get(cur, ()),
                *(
                    self._parts.get(cur, ())
                    if cur.startswith("k8s-secret:") and "#" not in cur
                    else ()
                ),
            ):
                if nxt not in related:
                    related.add(nxt)
                    queue.append(nxt)
        return related

    def names(self, entries: Iterable[str]) -> set[str]:
        """The names bound to any of these entries, a field of one, or a Kubernetes Secret synced from one.

        Args:
            entries: Store entries' ids.

        Returns:
            The ids of the names bound to them.
        """
        related = self._expand(entries)
        found: set[str] = set()
        for item in related:
            if item.startswith("k8s-secret:"):
                found |= self._bound_exact.get(item, set())
            else:
                found |= self._bound.get(item.split("#", 1)[0], set())
        return found

    def providers(self, entries: Iterable[str]) -> list[str]:
        """The providers these entries are sent to: themselves, a field of one, or through a name bound to one.

        Args:
            entries: Store entries' ids.

        Returns:
            The providers' names, sorted.
        """
        readers = self._expand(entries) | self.names(entries)
        return sorted({provider for reader in readers for provider in self._sent.get(reader, ())})


@icontract.ensure(lambda result: result == "" or bool(LABEL.fullmatch(result)))
def label(value: object) -> str:
    """A tag's value when it is a plain label, else nothing.

    Args:
        value: A tag's value, as the store gave it.

    Returns:
        The value when it is a plain label, else an empty string.
    """
    return value if isinstance(value, str) and LABEL.fullmatch(value) else ""


@icontract.ensure(lambda result: result == "" or result in KINDS.values())
def kind_of(entry: str) -> str:
    """The kind of store entry a graph id names, or nothing when its prefix is not one of a store.

    Args:
        entry: A graph id of a store entry, such as `aws-sm:prod/app`.

    Returns:
        The kind of store the entry is in, or an empty string when its prefix names no store.
    """
    return KINDS.get(entry.split(":", 1)[0], "") if ":" in entry else ""


def load(path: str) -> dict[str, Any]:
    """A statement of copies read and checked: its file name, and each (label, entry, line) it states.

    Args:
        path: The statement file to read.

    Returns:
        The statement, checked, with its file name kept and each (label, entry, line) it states.
    """
    with open_regular(path) as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(
            f"{bounded(os.path.basename(path))} is larger than a statement of copies can be"
        )
    try:
        text = data.decode("utf-8")
        found = tomllib.loads(text)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as err:
        raise ValueError(
            f"{bounded(os.path.basename(path))} is not TOML: {bounded(str(err))}"
        ) from None
    table = found.get("copies")
    if not isinstance(table, dict) or not table:
        raise ValueError(
            "a statement of copies has a [copies] table: each credential's label, and the entries that hold it"
        )
    stated: list[tuple[str, str, int]] = []
    seen: dict[str, str] = {}
    lines = text.split("\n")
    for name, entries in table.items():
        if not LABEL.fullmatch(name):
            raise ValueError(
                f"{bounded(name)!r} is not a plain label: lower case, digits, '.', '_' and '-'"
            )
        if not isinstance(entries, list) or len(entries) < 2:
            raise ValueError(f"{name}: a credential has two or more copies, written as a list")
        for entry in entries:
            # The length first, then no control or reordering mark: `bounded` would cut a long entry at MAX_TEXT before
            # MAX_ENTRY could be reached. And an entry names an address after its kind (the second audit, contracts).
            if isinstance(entry, str) and len(entry) <= MAX_ENTRY and unshown(entry):
                raise ValueError(f"{name}: an entry {unshown(entry)}")
            if (
                not isinstance(entry, str)
                or len(entry) > MAX_ENTRY
                or not kind_of(entry)
                or not entry.split(":", 1)[1].strip()
            ):
                raise ValueError(
                    f"{name}: {bounded(str(entry))!r} is not a store entry as the audit names one (aws-sm:, aws-ssm:, azure-kv:, databricks:, vault:, gh-secret:, gh-org-secret:)"
                )
            if entry in seen:
                raise ValueError(
                    f"{bounded(entry)} is stated as a copy of {seen[entry]} and of {name}: an entry holds one credential"
                )
            seen[entry] = name
            # The line the entry is written on, as its evidence: the first that holds it in quotes.
            line = next(
                (
                    number
                    for number, written in enumerate(lines, 1)
                    if f'"{entry}"' in written or f"'{entry}'" in written
                ),
                1,
            )
            stated.append((name, entry, line))
    return {"file": bounded(os.path.basename(path)), "copies": stated}
