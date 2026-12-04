"""The sample tree against its recorded graph.

Regenerate with `KEYLINEAGE_UPDATE_GOLDEN=1` and review the diff before keeping it.
"""

from __future__ import annotations

import os
from pathlib import Path

from keylineage.scan import scan, to_json

EXAMPLES = Path(__file__).parent.parent / "examples"


def test_the_sample_tree_gives_the_recorded_graph():
    actual = to_json(scan(str(EXAMPLES / "sample")))
    golden = EXAMPLES / "sample.graph.json"
    if os.environ.get("KEYLINEAGE_UPDATE_GOLDEN"):
        golden.write_text(actual, encoding="utf-8")

    assert actual == golden.read_text(encoding="utf-8")
