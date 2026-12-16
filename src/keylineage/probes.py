"""Reading a probe record back, whichever store it is of."""

from __future__ import annotations

from typing import Any

from . import (
    aws_probe,
    aws_reads,
    azure_entra_probe,
    azure_probe,
    gcp_probe,
    github_probe,
    vault_audit,
    vault_probe,
)
from . import probe as databricks_probe
from .model import MARKER_KEY, read_json

LOADERS = {
    databricks_probe.KIND: databricks_probe.load,
    vault_probe.KIND: vault_probe.load,
    github_probe.KIND: github_probe.load,
    aws_probe.KIND: aws_probe.load,
    azure_probe.KIND: azure_probe.load,
    azure_entra_probe.KIND: azure_entra_probe.load,
    gcp_probe.KIND: gcp_probe.load,
    vault_audit.KIND: vault_audit.load,
    aws_reads.KIND: aws_reads.load,
}


def load(path: str) -> dict[str, Any]:
    """The probe document in `path`, checked by the reader for its kind.

    Args:
        path: The probe file to read.

    Returns:
        The probe document, checked by the reader for its kind.
    """
    document = read_json(path, databricks_probe.MAX_OUTPUT_BYTES, "probe")
    kind = (
        document.get("kind")
        if isinstance(document, dict) and document.get(MARKER_KEY) == "probe"
        else None
    )
    if not isinstance(kind, str) or kind not in LOADERS:
        raise ValueError(
            "this is not a keylineage probe of a kind this build reads: "
            + ", ".join(sorted(LOADERS))
        )
    return LOADERS[kind](path)
