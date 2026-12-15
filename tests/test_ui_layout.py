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


def _ev_edge(src: str, dst: str, kind: str, files: list[str], **attrs) -> dict:
    return {
        "src": src,
        "dst": dst,
        "kind": kind,
        "name": "",
        "attrs": attrs,
        "evidence": [
            {"file": f, "line": 10, "reader": "python.key-sent", "text": ""} for f in files
        ],
    }


def test_sent_to_routes_through_code_files_instead_of_jumping_from_keys_to_endpoints():
    """Keys flow to code files, and each code file flows to only the endpoints/operations it calls."""
    store = "databricks:team/langsmith"
    ls_key, lc_key = "env:.:LANGSMITH_API_KEY", "env:.:LANGCHAIN_API_KEY"
    eval_file, fix_file, init_file = (
        "file:app/evals/run_exp.py",
        "file:app/code_fix_agent/agent.py",
        "file:app/evals/init.py",
    )
    op_read = "operation:langsmith:read_dataset"
    op_list = "operation:langsmith:list_examples"
    op_create = "operation:langsmith:create_run"
    op_update = "operation:langsmith:update_run"
    doc = graph_of(
        [
            node(store, "databricks", scope="team", key="langsmith"),
            node(ls_key, "env", name="LANGSMITH_API_KEY", repository="."),
            node(lc_key, "env", name="LANGCHAIN_API_KEY", repository="."),
            node(eval_file, "file", path="app/evals/run_exp.py"),
            node(fix_file, "file", path="app/code_fix_agent/agent.py"),
            node(init_file, "file", path="app/evals/init.py"),
            node(op_read, "operation", provider="langsmith", call="read_dataset"),
            node(op_list, "operation", provider="langsmith", call="list_examples"),
            node(op_create, "operation", provider="langsmith", call="create_run"),
            node(op_update, "operation", provider="langsmith", call="update_run"),
            node(PROVIDER, "provider", name="langsmith"),
        ],
        [
            edge(ls_key, store, "bound-to"),
            edge(lc_key, store, "bound-to"),
            _ev_edge(eval_file, ls_key, "reads", ["app/evals/run_exp.py"]),
            _ev_edge(eval_file, lc_key, "reads", ["app/evals/run_exp.py"]),
            _ev_edge(fix_file, ls_key, "reads", ["app/code_fix_agent/agent.py"]),
            _ev_edge(fix_file, lc_key, "reads", ["app/code_fix_agent/agent.py"]),
            _ev_edge(init_file, ls_key, "reads", ["app/evals/init.py"]),
            # Both LANGSMITH_API_KEY and LANGCHAIN_API_KEY have sent-to edges with file provenance.
            _ev_edge(ls_key, op_read, "sent-to", ["app/evals/run_exp.py"]),
            _ev_edge(lc_key, op_read, "sent-to", ["app/evals/run_exp.py"]),
            _ev_edge(ls_key, op_list, "sent-to", ["app/evals/run_exp.py"]),
            _ev_edge(lc_key, op_list, "sent-to", ["app/evals/run_exp.py"]),
            _ev_edge(ls_key, op_create, "sent-to", ["app/code_fix_agent/agent.py"]),
            _ev_edge(lc_key, op_create, "sent-to", ["app/code_fix_agent/agent.py"]),
            _ev_edge(ls_key, op_update, "sent-to", ["app/code_fix_agent/agent.py"]),
            _ev_edge(lc_key, op_update, "sent-to", ["app/code_fix_agent/agent.py"]),
            _ev_edge(ls_key, PROVIDER, "sent-to", ["app/evals/init.py"]),
            edge(op_read, PROVIDER, "on"),
            edge(op_list, PROVIDER, "on"),
            edge(op_create, PROVIDER, "on"),
            edge(op_update, PROVIDER, "on"),
        ],
    )
    found = run(
        doc,
        f"""
        const initialLines = lines().map((l) => [l.src, l.dst]);
        pick({json.dumps(eval_file)});
        const evalNodes = [...nodeShapes.keys()];
        const evalLines = lines().map((l) => [l.src, l.dst]);
        pick({json.dumps(op_create)});
        const createNodes = [...nodeShapes.keys()];
        const createLines = lines().map((l) => [l.src, l.dst]);
        pick({json.dumps(PROVIDER)});
        const provLines = lines().map((l) => [l.src, l.dst]);
        console.log(JSON.stringify({{ initialLines, evalNodes, evalLines, createNodes, createLines, provLines }}));
        """,
    )
    # No direct jump edge from either env key to provider or any operation!
    for label_name in ("initialLines", "evalLines", "createLines", "provLines"):
        pairs = [tuple(p) for p in found[label_name]]
        assert not any(
            src in (ls_key, lc_key) and (dst == PROVIDER or dst.startswith("operation:"))
            for src, dst in pairs
        ), (label_name, pairs)

    # Full graph routes each file to only its own operations (deduplicated across both env keys).
    initial_pairs = [tuple(p) for p in found["initialLines"]]
    assert initial_pairs.count((eval_file, op_read)) == 1
    assert initial_pairs.count((eval_file, op_list)) == 1
    assert (eval_file, op_create) not in initial_pairs
    assert initial_pairs.count((fix_file, op_create)) == 1
    assert initial_pairs.count((fix_file, op_update)) == 1
    assert (fix_file, op_read) not in initial_pairs
    assert initial_pairs.count((init_file, PROVIDER)) == 1

    # Picking app/evals/run_exp.py lights only its own operations, not code_fix_agent's.
    assert {eval_file, ls_key, lc_key, store, op_read, op_list, PROVIDER} <= set(found["evalNodes"])
    assert op_create not in found["evalNodes"]
    assert op_update not in found["evalNodes"]

    # Picking operation:langsmith:create_run lights only code_fix_agent/agent.py, not evals files.
    assert fix_file in found["createNodes"]
    assert eval_file not in found["createNodes"]
    assert init_file not in found["createNodes"]
    assert (fix_file, op_create) in [tuple(p) for p in found["createLines"]]


def test_crossfile_made_in_routes_through_client_factory_file():
    """When a cross-file caller is not a node in the graph, sent-to routes through attrs.made_in."""
    ls_key = "env:.:LANGSMITH_API_KEY"
    factory = "file:app/client.py"
    op_create = "operation:langsmith:create_run"
    doc = graph_of(
        [
            node(ls_key, "env", name="LANGSMITH_API_KEY", repository="."),
            node(factory, "file", path="app/client.py"),
            node(op_create, "operation", provider="langsmith", call="create_run"),
            node(PROVIDER, "provider", name="langsmith"),
        ],
        [
            _ev_edge(factory, ls_key, "reads", ["app/client.py"]),
            _ev_edge(
                ls_key, op_create, "sent-to", ["app/evals/caller.py"], made_in="app/client.py"
            ),
            edge(op_create, PROVIDER, "on"),
        ],
    )
    found = run(doc, "console.log(JSON.stringify(lines().map((l) => [l.src, l.dst])));")
    pairs = [tuple(p) for p in found]
    assert (factory, op_create) in pairs
    assert (ls_key, op_create) not in pairs


def test_route_call_does_not_swallow_non_route_call_on_another_line_in_same_file():
    """A route calling an endpoint on line 10 must not suppress a non-route call on line 50 in the same file."""
    key = "env:.:LANGSMITH_API_KEY"
    api_file = "file:app/api.py"
    route = "route:.:POST:/run"
    op = "operation:langsmith:create_run"
    doc = graph_of(
        [
            node(key, "env", name="LANGSMITH_API_KEY", repository="."),
            node(api_file, "file", path="app/api.py"),
            node(route, "route", method="POST", path="/run", repository="."),
            node(op, "operation", provider="langsmith", call="create_run"),
            node(PROVIDER, "provider", name="langsmith"),
        ],
        [
            _ev_edge(api_file, key, "reads", ["app/api.py"]),
            _ev_edge(route, key, "reads", ["app/api.py"]),
            {
                "src": route,
                "dst": op,
                "kind": "calls",
                "name": "",
                "attrs": {"key": key},
                "evidence": [
                    {"file": "app/api.py", "line": 10, "reader": "python.route", "text": ""}
                ],
            },
            {
                "src": key,
                "dst": op,
                "kind": "sent-to",
                "name": "",
                "attrs": {},
                "evidence": [
                    {"file": "app/api.py", "line": 10, "reader": "python.key-sent", "text": ""},
                    {"file": "app/api.py", "line": 50, "reader": "python.key-sent", "text": ""},
                ],
            },
            edge(op, PROVIDER, "on"),
        ],
    )
    found = run(doc, "console.log(JSON.stringify(lines().map((l) => [l.src, l.dst])));")
    pairs = [tuple(p) for p in found]
    assert (route, op) in pairs
    assert (api_file, op) in pairs
    assert (key, op) not in pairs
