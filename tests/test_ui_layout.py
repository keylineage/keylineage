"""Where the page puts each box: linked boxes stand level, a link passing a column runs through a free row, what stands
alone waits behind a toggle, a pick is laid out alone, and a label too long keeps the end that tells it apart."""

from __future__ import annotations

import json
import re
import shutil
import subprocess

import pytest
from test_ui_investigation import _DOM_HARNESS, _GRAPH_JSON_RE, _MAIN_SCRIPT_RE

from keylineage.model import MARKER_KEY, SCHEMA
from keylineage.ui import _TEMPLATE, page

# The page's controls the shared stand-in document does not hold.
_CONTROLS = """
reg("label", "unlinked-wrap", true);
reg("input", "show-unlinked");
reg("span", "unlinked-label");
reg("input", "focus-pick");
"""

_STATE = r"""
function boxes() {
  const at = {};
  for (const [id, shape] of nodeShapes.entries()) {
    const [, x, y] = shape.attributes.transform.match(/translate\(([-\d.]+),([-\d.]+)\)/);
    at[id] = [Number(x), Number(y)];
  }
  return at;
}
function lines() { return edgeShapes.map(([e, shape]) => ({ src: e.src, dst: e.dst, d: shape.attributes.d })); }
"""


def run(graph: dict, scenario: str) -> dict:
    """The page's own script, given `graph`, in the stand-in document with every control the page has; then `scenario`."""
    node_bin = shutil.which("node")
    if node_bin is None:
        pytest.skip("node is not installed")
    html = page(graph)
    (graph_json,) = _GRAPH_JSON_RE.findall(html)
    (main_script,) = _MAIN_SCRIPT_RE.findall(html)
    harness = _DOM_HARNESS.replace("__GRAPH_JSON__", json.dumps(graph_json))
    program = f"{harness}\n{_CONTROLS}\n{main_script}\n{_STATE}\n{scenario}\n"
    done = subprocess.run([node_bin, "-"], input=program, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def node(id: str, kind: str, **attrs) -> dict:
    return {"id": id, "kind": kind, "attrs": attrs}


def edge(src: str, dst: str, kind: str) -> dict:
    return {"src": src, "dst": dst, "kind": kind, "name": "", "attrs": {}, "evidence": []}


def graph_of(nodes: list[dict], edges: list[dict]) -> dict:
    return {
        MARKER_KEY: "graph",
        "schema": SCHEMA,
        "files": {"read": 1},
        "repositories": ["."],
        "nodes": nodes,
        "edges": edges,
    }


SCOPE = "databricks-scope:ws/team"
A_ENTRY, Z_ENTRY, UNUSED = (
    "databricks:team/a-entry",
    "databricks:team/z-entry",
    "databricks:team/unused",
)
A_KEY, Z_KEY = "env:.:A_KEY", "env:.:Z_KEY"
APP, CALL, PROVIDER = "file:app.py", "operation:langsmith:create_run", "provider:langsmith"


def crossed() -> dict:
    """In name order every link would cross: a-entry is bound to Z_KEY, z-entry to A_KEY."""
    return graph_of(
        [
            node(SCOPE, "databricks-scope", workspace="ws", scope="team", outcome="readable"),
            node(A_ENTRY, "databricks", scope="team", key="a-entry"),
            node(Z_ENTRY, "databricks", scope="team", key="z-entry"),
            node(UNUSED, "databricks", scope="team", key="unused"),
            node(A_KEY, "env", name="A_KEY", repository="."),
            node(Z_KEY, "env", name="Z_KEY", repository="."),
            node(APP, "file", path="app.py"),
            node(CALL, "operation", provider="langsmith", call="create_run"),
            node(PROVIDER, "provider", name="langsmith"),
        ],
        [
            edge(A_ENTRY, SCOPE, "in-scope"),
            edge(Z_ENTRY, SCOPE, "in-scope"),
            edge(UNUSED, SCOPE, "in-scope"),
            edge(Z_KEY, A_ENTRY, "bound-to"),
            edge(A_KEY, Z_ENTRY, "bound-to"),
            edge(APP, A_KEY, "reads"),
            edge(A_KEY, CALL, "sent-to"),
            edge(CALL, PROVIDER, "on"),
        ],
    )


def test_links_do_not_cross_where_names_would_cross_them():
    at = run(crossed(), "console.log(JSON.stringify(boxes()));")
    assert (at[A_ENTRY][1] < at[Z_ENTRY][1]) == (at[Z_KEY][1] < at[A_KEY][1])
    # A name bound to one entry, and linked nowhere else in their columns' reach, stands level with it.
    assert at[Z_KEY][1] == at[A_ENTRY][1]
    assert at[A_KEY][1] == at[Z_ENTRY][1]


def test_a_link_that_passes_a_column_runs_through_a_row_no_box_stands_in():
    found = run(crossed(), "console.log(JSON.stringify({ at: boxes(), lines: lines() }));")
    (sent,) = [line for line in found["lines"] if line["src"] == A_KEY and line["dst"] == CALL]
    # Curve across a gap, straight through the files' column, curve, straight through "Sent to", curve to the call.
    passes = re.findall(r",([-\d.]+) ([-\d.]+) L[-\d.]+ ([-\d.]+)", sent["d"])
    assert len(passes) == 2
    for x, y, level in passes:
        assert y == level
        standing = [top + 11 for left, top in found["at"].values() if left == float(x)]
        assert standing and all(abs(float(y) - middle) >= 15 for middle in standing)


def test_a_store_entry_nothing_uses_waits_behind_a_toggle_and_its_scope_stays():
    found = run(
        crossed(),
        """
        const before = [...nodeShapes.keys()], told = ELEMENTS["unlinked-label"].textContent, hidden = ELEMENTS["unlinked-wrap"].hidden;
        ELEMENTS["show-unlinked"].checked = true;
        ELEMENTS["show-unlinked"].dispatch("change");
        console.log(JSON.stringify({ before, told, hidden, after: [...nodeShapes.keys()] }));
        """,
    )
    assert UNUSED not in found["before"] and SCOPE in found["before"] and A_ENTRY in found["before"]
    assert found["told"] == "Show unlinked (1)" and found["hidden"] is False
    assert UNUSED in found["after"]


def test_a_store_entry_picked_from_the_audit_is_shown_though_it_stands_alone():
    found = run(
        crossed(),
        f"pick({json.dumps(UNUSED)}); console.log(JSON.stringify([...nodeShapes.keys()]));",
    )
    assert UNUSED in found


def test_a_pick_is_laid_out_alone_and_the_whole_graph_comes_back():
    found = run(
        crossed(),
        f"""
        pick({json.dumps(Z_KEY)});
        const picked = [...nodeShapes.keys()];
        ELEMENTS["focus-pick"].checked = false;
        ELEMENTS["focus-pick"].dispatch("change");
        const unfocused = [...nodeShapes.keys()], lit = [...nodeShapes.entries()].filter(([, s]) => s.classList.contains("on")).map(([id]) => id);
        ELEMENTS["focus-pick"].checked = true;
        ELEMENTS["focus-pick"].dispatch("change");
        clear();
        console.log(JSON.stringify({{ picked, unfocused, lit, cleared: [...nodeShapes.keys()] }}));
        """,
    )
    assert set(found["picked"]) == {Z_KEY, A_ENTRY}
    assert set(found["lit"]) == {Z_KEY, A_ENTRY}
    assert {A_KEY, APP, CALL} <= set(found["unfocused"])
    assert set(found["cleared"]) == set(found["unfocused"])


@pytest.mark.parametrize(
    ("text", "limit", "shown"),
    [
        ("app/search_service/nodes/module_2.py", 25, "app/se…/nodes/module_2.py"),
        ("analytics_platform_scope/OPENAI_API_KEY", 30, "analytics_plat…/OPENAI_API_KEY"),
        ("payments-api · database-url (deploy)", 22, "paymen… · database-url"),
        ("payments-api (deploy)", 14, "payments-api"),
        ("langsmith: update_example", 18, "langsmi…te_example"),
        ("short", 10, "short"),
    ],
)
def test_a_label_too_long_keeps_the_end_that_tells_it_apart(text, limit, shown):
    node_bin = shutil.which("node")
    if node_bin is None:
        pytest.skip("node is not installed")
    fit = _TEMPLATE[_TEMPLATE.index("function fit(") : _TEMPLATE.index("// What links to anything")]
    program = f"{fit}\nconsole.log(JSON.stringify(fit({json.dumps(text)}, {limit})));"
    done = subprocess.run([node_bin, "-e", program], capture_output=True, text=True, check=True)
    assert json.loads(done.stdout) == shown
    assert len(shown) <= limit
