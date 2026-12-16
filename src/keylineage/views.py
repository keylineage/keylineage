"""Views: whose access a graph was built with, and the seams for the one not built yet.

keylineage today builds the operator view: what one person can read, bottom-up. The enterprise view
is the same graph built top-down by an owner who can list everything. It is not built. This
module names the sources it would read and where each joins, so that building it is filling these
in, not reshaping the graph. Each source would be asked through its vendor tool, as the rest is,
and none would ever return a secret value.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .model import Facts

OPERATOR = "operator"
ENTERPRISE = "enterprise"
VIEWS = (OPERATOR, ENTERPRISE)


class NotBuilt(NotImplementedError):
    """A seam that exists so the enterprise view has a place to go. Nothing behind it yet."""


@dataclass(frozen=True)
class EnterpriseSource:
    """Descriptor for a planned enterprise-view data source.

    Attributes:
        name: Source identifier (e.g. `stores.entries`).
        reads: Description of the inventory data the source reads.
        closes: Operator-view blind spot eliminated by this source.
    """

    name: str
    reads: str
    closes: str  # the gap in an operator's graph that this source would close


ENTERPRISE_SOURCES: tuple[EnterpriseSource, ...] = (
    EnterpriseSource(
        "repositories.organisation",
        "every repository of an organisation, archived state included, not only those one person works in",
        "repositories nobody on the team has touched",
    ),
    EnterpriseSource(
        "stores.entries",
        "every entry of each secret store with its metadata: created, last changed, last read, rotation set or not",
        "stored but nothing references it; referenced but not visible to the operator",
    ),
    EnterpriseSource(
        "stores.access",
        "which identities may read or write each entry",
        "visible but not writable by the operator; who else a rotation would reach",
    ),
    EnterpriseSource(
        "stores.audit",
        "which identity read which entry, and when, from the store's audit log",
        "consumers that no repository names",
    ),
    EnterpriseSource(
        "identities.owners",
        "the owner on record for each service identity, application registration and access key",
        "a credential with no person to ask",
    ),
)


def collect(source: str, view: str = ENTERPRISE) -> Facts:
    """The facts one enterprise source gives. Not built: the operator view reads repositories only.

    Args:
        source: The source to collect the facts from.
        view: The view the facts are collected in.
    """
    if view not in VIEWS:
        raise ValueError(f"view must be one of {', '.join(VIEWS)}")
    if source not in {known.name for known in ENTERPRISE_SOURCES}:
        raise ValueError(f"no enterprise source is named {source}")
    raise NotBuilt(f"the {view} view of {source} is not built")


def merge(operator_graph: dict[str, Any], enterprise_graph: dict[str, Any]) -> dict[str, Any]:
    """One graph from an operator's and an owner's, each edge keeping the view that saw it. Not built.

    Args:
        operator_graph: The operator's graph document.
        enterprise_graph: The owner's graph document.
    """
    raise NotBuilt("merging an operator graph with an enterprise graph is not built")
