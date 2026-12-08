"""What a click on the page lights, and where its columns stand: the page's own script, run by Node."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from conftest import write_tree

from keylineage.scan import scan
from keylineage.ui import _TEMPLATE
from keylineage.ui import data as ui_data

SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "sample"

ROUTE = "route:.:POST:/v2/summaries"
CALL = "operation:openai:chat.completions.create"
OPENAI, GUARD = "env:.:OPENAI_API_KEY", "env:.:SERVICE_API_KEY"


def piece(start: str, end: str) -> str:
    """The script's own text from `start` up to `end`."""
    return _TEMPLATE[_TEMPLATE.index(start) : _TEMPLATE.index(end)]


@pytest.fixture(scope="module")
def graph() -> dict:
    return scan(str(SAMPLE))


def lit(graph: dict, picked: str) -> tuple[set[str], set[tuple[str, str, str]]]:
    """The nodes and links a click on `picked` lights."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    walk = piece("// Everything a node leads to", "function heading(")
    indexing = piece(
        "  outOf = new Map(); into = new Map();", '  document.getElementById("counts")'
    )
    script = (
        f"const graph = {json.dumps(graph)};\n"
        "const edges = graph.edges, keep = new Set(graph.nodes.map((n) => n.id));\n"
        "const byId = new Map(graph.nodes.map((n) => [n.id, n]));\n"
        "let outOf, into, carrying;\n"
        f"{indexing}\n{walk}\n"
        f"const id = {json.dumps(picked)};\n"
        'const [after, afterEdges] = reach(id, outOf, "dst"), [before, beforeEdges] = reach(id, into, "src");\n'
        "console.log(JSON.stringify([[...after, ...before], [...afterEdges, ...beforeEdges].map((e) => [e.src, e.kind, e.dst])]));\n"
    )
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, check=True)
    nodes, links = json.loads(done.stdout)
    return set(nodes), {tuple(link) for link in links}


def test_a_route_lights_the_key_each_of_its_calls_carries(graph):
    nodes, links = lit(graph, ROUTE)
    assert {ROUTE, CALL, OPENAI, GUARD, "provider:openai"} <= nodes
    assert (OPENAI, "sent-to", CALL) in links
    # Where the guard's value comes from is lit; where others send a key is not.
    assert (GUARD, "set-in", "file:web/compose.yaml") in links
    assert not any(src == GUARD and kind == "sent-to" for src, kind, _ in links)


def test_a_key_lights_the_routes_that_call_with_it_and_no_other_call(graph):
    nodes, links = lit(graph, OPENAI)
    assert (ROUTE, "calls", CALL) in links and ROUTE in nodes
    # The route's guard is another key.
    assert GUARD not in nodes

    # A key sent to several places: each route that calls with it, and that route's own call.
    nist = "env:.:NIST_API_KEY"
    nodes, links = lit(graph, nist)
    called = {
        (e["src"], e["dst"])
        for e in graph["edges"]
        if e["kind"] == "calls" and e["attrs"].get("key") == nist
    }
    assert len(called) > 1
    assert {(src, dst) for src, kind, dst in links if kind == "calls"} == called


def test_a_place_a_key_is_sent_lights_no_call_to_anywhere_else(graph):
    calls = [e for e in graph["edges"] if e["kind"] == "calls"]
    nist = [e for e in calls if e["attrs"].get("key") == "env:.:NIST_API_KEY"]
    picked = nist[0]["dst"]
    _, links = lit(graph, picked)
    assert {dst for _, kind, dst in links if kind == "calls"} == {picked}


def test_stores_stand_first_and_sent_to_precedes_endpoints():
    titles = re.findall(r'^  \["([^"]+)", \[', piece("const COLUMNS = [", "const DERIVED"), re.M)
    assert titles[:5] == [
        "Templated config",
        "Stores",
        "Kubernetes Secrets",
        "Environment names",
        "Reads or sets a name",
    ]
    assert titles.index("Sent to") < titles.index("Endpoints")
    assert '(setters.has(node.id) ? "set in " : "")' in _TEMPLATE


def test_templated_config_files_precede_stores_and_leave_reads_or_sets():
    node_bin = shutil.which("node")
    if node_bin is None:
        pytest.skip("node is not installed")
    cols_def = piece("const TEMPLATE_EXT =", "// Files a name is set in")
    in_col = piece("  const inColumn =", "  const known =")
    nodes = [
        {"id": "file:.env.template", "kind": "file", "attrs": {"path": ".env.template"}},
        {
            "id": "file:templates/.env.tmpl",
            "kind": "file",
            "attrs": {"path": "templates/.env.tmpl"},
        },
        {"id": "file:app/.env.example", "kind": "file", "attrs": {"path": "app/.env.example"}},
        {"id": "file:app.py", "kind": "file", "attrs": {"path": "app.py"}},
        {"id": "vault:secret/db#pw", "kind": "vault", "attrs": {}},
        {"id": "env:.:DB_PW", "kind": "env", "attrs": {"name": "DB_PW"}},
    ]
    script = (
        f"{cols_def}\n"
        "const order = (a, b) => a.id.localeCompare(b.id);\n"
        f"const nodes = {json.dumps(nodes)};\n"
        f"{in_col}\n"
        "console.log(JSON.stringify(used.map(([t, m]) => [t, m.map((n) => n.id)])));\n"
    )
    out = subprocess.check_output([node_bin, "-e", script], text=True)
    used = json.loads(out)
    assert [title for title, _ in used] == [
        "Templated config",
        "Stores",
        "Environment names",
        "Reads or sets a name",
    ]
    by_title = dict(used)
    assert by_title["Templated config"] == ["file:.env.template", "file:templates/.env.tmpl"]
    assert by_title["Reads or sets a name"] == ["file:app.py", "file:app/.env.example"]


def test_clicking_a_secret_does_not_fan_out_through_shared_files(graph):
    # `file:.github/workflows/deploy.yml` both sets `env:.:RELEASE` and reads/sets `gh-secret:.:RESEND_API_KEY`.
    # Clicking either secret must stop at the file and never bleed into the other secret.
    resend_nodes, _ = lit(graph, "gh-secret:.:RESEND_API_KEY")
    assert "file:.github/workflows/deploy.yml" in resend_nodes
    assert "env:.:RELEASE" not in resend_nodes

    release_nodes, _ = lit(graph, "env:.:RELEASE")
    assert "file:.github/workflows/deploy.yml" in release_nodes
    assert "gh-secret:.:RESEND_API_KEY" not in release_nodes


def test_clicking_a_secret_skips_dead_end_containers_and_reaches_sent_to(graph):
    # `k8s-secret:chart:_/rag-api-providers` has no outgoing `synced-from`, so clicking its `#pinecone` key
    # or `env:.:PINECONE_API_KEY` must not light that dead-end parent box.
    pinecone_env_nodes, _ = lit(graph, "env:.:PINECONE_API_KEY")
    assert "k8s-secret:chart:_/rag-api-providers#pinecone" in pinecone_env_nodes
    assert "k8s-secret:chart:_/rag-api-providers" not in pinecone_env_nodes

    # Conversely, `k8s-secret:chart:_/rag-api-nist` carries `synced-from -> vault:[secret]ml/nist`, so it stays lit.
    nist_nodes, _ = lit(graph, "env:.:NIST_API_KEY")
    assert {"k8s-secret:chart:_/rag-api-nist", "vault:[secret]ml/nist"} <= nist_nodes

    # Clicking a store entry or K8s secret key lights the full path to `Sent to` (`provider`/`host`)
    # without fanning out to sibling stores bound to the same env name.
    azure_nodes, azure_links = lit(graph, "azure-kv:example-kv/azure-openai-key")
    assert "provider:azure-openai" in azure_nodes
    assert (
        "operation:azure-openai:chat.completions.create",
        "on",
        "provider:azure-openai",
    ) in azure_links

    ssm_nodes, _ = lit(graph, "aws-ssm:/prod/nist/api-key")
    assert "host:services.nvd.nist.gov" in ssm_nodes
    assert "vault:[secret]ml/nist" not in ssm_nodes

    k8s_nodes, _ = lit(graph, "k8s-secret:chart:_/rag-api-providers#pinecone")
    assert "provider:pinecone" in k8s_nodes
    assert "k8s-secret:chart:_/rag-api-providers" not in k8s_nodes
    assert "databricks:ml-scope/pinecone-api-key" not in k8s_nodes


def test_clicking_a_store_entry_does_not_fan_out_to_container_scope_or_mount():
    doc = {
        "nodes": [
            {"id": "databricks:ml/a", "kind": "databricks"},
            {"id": "databricks:ml/b", "kind": "databricks"},
            {"id": "databricks-scope:ml", "kind": "databricks-scope"},
            {"id": "env:.:A_KEY", "kind": "env"},
        ],
        "edges": [
            {
                "src": "databricks:ml/a",
                "kind": "in-scope",
                "dst": "databricks-scope:ml",
                "attrs": {},
            },
            {
                "src": "databricks:ml/b",
                "kind": "in-scope",
                "dst": "databricks-scope:ml",
                "attrs": {},
            },
            {"src": "env:.:A_KEY", "kind": "bound-to", "dst": "databricks:ml/a", "attrs": {}},
        ],
    }
    nodes, _ = lit(doc, "env:.:A_KEY")
    assert nodes == {"env:.:A_KEY", "databricks:ml/a"}
    store_nodes, _ = lit(doc, "databricks:ml/a")
    assert store_nodes == {"env:.:A_KEY", "databricks:ml/a"}


def hand_built() -> dict:
    """A route whose guard another sends on, and whose call carries a key that a store holds."""
    nodes = [
        "route:r",
        "file:other",
        "env:guard",
        "env:key",
        "endpoint:ours",
        "endpoint:theirs",
        "vault:v",
    ]
    links = [
        ("route:r", "reads", "env:guard", {}),
        ("file:other", "reads", "env:guard", {}),
        ("env:guard", "sent-to", "endpoint:theirs", {}),
        ("route:r", "calls", "endpoint:ours", {"key": "env:key"}),
        ("env:key", "sent-to", "endpoint:ours", {}),
        ("env:key", "bound-to", "vault:v", {}),
    ]
    return {
        "nodes": [{"id": i, "kind": i.split(":")[0]} for i in nodes],
        "edges": [{"src": s, "kind": k, "dst": d, "attrs": a} for s, k, d, a in links],
    }


def test_a_route_does_not_light_where_others_send_the_key_that_guards_it():
    nodes, _ = lit(hand_built(), "route:r")
    assert nodes == {"route:r", "env:guard", "env:key", "endpoint:ours", "vault:v"}
    # Picked itself, the guard lights where it is sent.
    assert "endpoint:theirs" in lit(hand_built(), "env:guard")[0]


def test_a_store_lights_the_route_that_calls_with_the_key_it_holds():
    nodes, links = lit(hand_built(), "vault:v")
    assert {"vault:v", "env:key", "route:r", "endpoint:ours"} <= nodes
    assert ("route:r", "calls", "endpoint:ours") in links and "env:guard" not in nodes


def canvas(document: dict) -> tuple[int, set[str], set[str]]:
    """How many non-secrets the page counts, and the nodes its canvas keeps with them hidden and with them shown."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    payload = ui_data(document)
    setters_code = piece("// Files a name is set in", "const DERIVED")
    filter_code = piece(
        "  if (!showNonSecrets && nonSecretIds.size) {", "  const keep = filteredByNaming"
    )
    script = (
        f"const DATA = {json.dumps(payload)};\n"
        "const allNodes = DATA.graph.nodes || [], allEdges = DATA.graph.edges || [];\n"
        f"{setters_code}\n"
        'const nonSecretIds = new Set([...allNodes.filter((n) => (n.attrs || {}).non_secret === "yes").map((n) => n.id), ...(DATA.non_secrets || [])]);\n'
        "let goneWithNonSecrets = new Set();\n"
        "function visible(showNonSecrets) {\n"
        "  let baseKeep = new Set(allNodes.map((n) => n.id));\n"
        f"{filter_code}\n"
        "  return [...baseKeep];\n"
        "}\n"
        "console.log(JSON.stringify({count: nonSecretIds.size, off: visible(false), on: visible(true)}));\n"
    )
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, check=True)
    result = json.loads(done.stdout)
    return result["count"], set(result["off"]), set(result["on"])


def test_non_secret_env_and_orphaned_setters_are_hidden_by_default_and_revealed_by_toggle(graph):
    count, off, on = canvas(graph)

    assert count == 5
    for noise in (
        "env:.:RAG_PAGE_SIZE",
        "env:.:RAG_TWILIO_SID",
        "env:.:RELEASE",
        "env:.:RESEND_FROM",
        "env:.:SMOKE_TIMEOUT",
        "file:app/Dockerfile",
        "file:app/.env.example",
    ):
        assert noise not in off
        assert noise in on
    # Real secrets and setter files still serving a real secret stay visible by default
    for real in (
        "env:.:OPENAI_API_KEY",
        "env:.:SERVICE_API_KEY",
        "env:.:PINECONE_API_KEY",
        "file:web/compose.yaml",
    ):
        assert real in off


def test_hiding_non_secrets_keeps_what_a_shown_node_links_to_and_drops_what_only_read_them(
    tmp_path,
):
    document = scan(
        str(
            write_tree(
                tmp_path,
                {
                    "app.py": (
                        "import os\n"
                        "from openai import OpenAI\n"
                        "def run():\n"
                        '    OpenAI(api_key=os.environ["OPENAI_API_KEY"])\n'
                        '    return os.environ["LOG_LEVEL"]\n'
                    ),
                    "config.py": (
                        "import os\n"
                        'LEVEL = os.environ["LOG_LEVEL"]\n'
                        'FLAG = os.environ["FEATURE_FLAG"]\n'
                    ),
                    ".env.example": "LOG_LEVEL=info\n",
                    "deploy.yaml": (
                        "apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nmetadata:\n  name: db\nspec:\n"
                        "  encryptedData:\n    password: AgBy3i4OJSWK+PLANTED-CIPHERTEXT\n---\n"
                        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n"
                        "  template:\n    spec:\n      containers:\n        - name: api\n          env:\n"
                        "            - name: LOG_LEVEL\n              value: info\n"
                    ),
                },
            )
        )
    )
    edges = {(e["src"], e["kind"], e["dst"]) for e in document["edges"]}
    assert ("env:.:LOG_LEVEL", "set-in", "file:deploy.yaml") in edges
    assert ("k8s-secret:.:_/db#password", "sealed-in-file", "file:deploy.yaml") in edges

    _, off, on = canvas(document)

    assert {"env:.:LOG_LEVEL", "env:.:FEATURE_FLAG"}.isdisjoint(off)
    # A file a Secret shown is sealed in stays, though the only name set in it is hidden.
    assert "file:deploy.yaml" in off
    # A file that reads a key stays; one that only read or set what is hidden goes with it, and comes back.
    assert "file:app.py" in off
    for gone in ("file:config.py", "file:.env.example"):
        assert gone not in off
        assert gone in on
    assert off < on


def test_operation_labels_and_endpoints_column_format_db_cache_broker_rpc_and_http():
    node_bin = shutil.which("node")
    if node_bin is None:
        pytest.skip("node is not installed")
    helpers = piece("const TEMPLATE_EXT =", "const DERIVED =")
    label_fn = piece("function inside(", "function short(")
    in_col = piece("  const inColumn =", "  const known =")
    nodes = [
        {
            "id": "operation:mongodb:users.find",
            "kind": "operation",
            "attrs": {"provider": "mongodb", "call": "users.find"},
        },
        {
            "id": "operation:postgres:execute",
            "kind": "operation",
            "attrs": {"provider": "postgres", "call": "execute"},
        },
        {
            "id": "operation:redis:get",
            "kind": "operation",
            "attrs": {"provider": "redis", "call": "get"},
        },
        {
            "id": "operation:kafka:send",
            "kind": "operation",
            "attrs": {"provider": "kafka", "call": "send"},
        },
        {
            "id": "operation:http:POST($A_ENDPOINT)",
            "kind": "operation",
            "attrs": {"provider": "http", "call": "POST($A_ENDPOINT)"},
        },
        # Sparse attrs fallback: label() parses provider and call from node.id.
        {"id": "operation:grpc:UserService.GetUser", "kind": "operation", "attrs": {}},
        {"id": "provider:mongodb", "kind": "provider", "attrs": {"name": "mongodb"}},
    ]
    script = (
        "const repositories = [];\n"
        f"const allNodes = {json.dumps(nodes)}, allEdges = [];\n"
        f"{helpers}\n{label_fn}\n"
        "const order = (a, b) => a.id.localeCompare(b.id);\n"
        "const nodes = allNodes;\n"
        f"{in_col}\n"
        "console.log(JSON.stringify({\n"
        "  labels: Object.fromEntries(nodes.map((n) => [n.id, label(n)])),\n"
        "  columns: used.map(([t, m]) => [t, m.map((n) => n.id)]),\n"
        "}));\n"
    )
    out = json.loads(subprocess.check_output([node_bin, "-e", script], text=True))
    assert out["labels"]["operation:mongodb:users.find"] == "mongodb: users.find"
    assert out["labels"]["operation:postgres:execute"] == "postgres: execute"
    assert out["labels"]["operation:redis:get"] == "redis: get"
    assert out["labels"]["operation:kafka:send"] == "kafka: send"
    assert out["labels"]["operation:http:POST($A_ENDPOINT)"] == "http: POST($A_ENDPOINT)"
    assert out["labels"]["operation:grpc:UserService.GetUser"] == "grpc: UserService.GetUser"
    cols = dict(out["columns"])
    assert [t for t, _ in out["columns"]] == ["Sent to", "Endpoints"]
    assert cols["Sent to"] == ["provider:mongodb"]
    assert set(cols["Endpoints"]) == {n["id"] for n in nodes if n["kind"] == "operation"}


def test_reach_highlights_route_operation_provider_without_fanout_to_unrelated_routes():
    """Two unrelated routes sharing `operation:mongodb:users.find` must never fan out into each other."""
    doc = {
        "nodes": [
            {"id": "vault:[secret]app/mongo_a#uri", "kind": "vault", "attrs": {}},
            {"id": "vault:[secret]app/mongo_b#uri", "kind": "vault", "attrs": {}},
            {"id": "env:.:MONGO_A_URI", "kind": "env", "attrs": {"name": "MONGO_A_URI"}},
            {"id": "env:.:MONGO_B_URI", "kind": "env", "attrs": {"name": "MONGO_B_URI"}},
            {
                "id": "route:.:GET:/users",
                "kind": "route",
                "attrs": {"method": "GET", "path": "/users"},
            },
            {
                "id": "route:.:POST:/admin",
                "kind": "route",
                "attrs": {"method": "POST", "path": "/admin"},
            },
            {
                "id": "operation:mongodb:users.find",
                "kind": "operation",
                "attrs": {"provider": "mongodb", "call": "users.find"},
            },
            {
                "id": "operation:redis:get",
                "kind": "operation",
                "attrs": {"provider": "redis", "call": "get"},
            },
            {"id": "provider:mongodb", "kind": "provider", "attrs": {"name": "mongodb"}},
            {"id": "provider:redis", "kind": "provider", "attrs": {"name": "redis"}},
        ],
        "edges": [
            {
                "src": "env:.:MONGO_A_URI",
                "kind": "bound-to",
                "dst": "vault:[secret]app/mongo_a#uri",
                "attrs": {},
            },
            {
                "src": "env:.:MONGO_B_URI",
                "kind": "bound-to",
                "dst": "vault:[secret]app/mongo_b#uri",
                "attrs": {},
            },
            {
                "src": "env:.:MONGO_A_URI",
                "kind": "sent-to",
                "dst": "operation:mongodb:users.find",
                "attrs": {},
            },
            {
                "src": "env:.:MONGO_B_URI",
                "kind": "sent-to",
                "dst": "operation:mongodb:users.find",
                "attrs": {},
            },
            {
                "src": "env:.:MONGO_A_URI",
                "kind": "sent-to",
                "dst": "operation:redis:get",
                "attrs": {},
            },
            {
                "src": "route:.:GET:/users",
                "kind": "calls",
                "dst": "operation:mongodb:users.find",
                "attrs": {"key": "env:.:MONGO_A_URI"},
            },
            {
                "src": "route:.:POST:/admin",
                "kind": "calls",
                "dst": "operation:mongodb:users.find",
                "attrs": {"key": "env:.:MONGO_B_URI"},
            },
            {
                "src": "operation:mongodb:users.find",
                "kind": "on",
                "dst": "provider:mongodb",
                "attrs": {},
            },
            {"src": "operation:redis:get", "kind": "on", "dst": "provider:redis", "attrs": {}},
        ],
    }

    # 1. Clicking route A highlights route A -> operation -> provider + env A + vault A, NEVER route B, env B, or redis.
    r_nodes, r_links = lit(doc, "route:.:GET:/users")
    assert r_nodes == {
        "route:.:GET:/users",
        "operation:mongodb:users.find",
        "provider:mongodb",
        "env:.:MONGO_A_URI",
        "vault:[secret]app/mongo_a#uri",
    }
    assert ("route:.:GET:/users", "calls", "operation:mongodb:users.find") in r_links
    assert ("operation:mongodb:users.find", "on", "provider:mongodb") in r_links
    assert "route:.:POST:/admin" not in r_nodes
    assert "env:.:MONGO_B_URI" not in r_nodes
    assert "operation:redis:get" not in r_nodes

    # 2. Clicking vault A highlights route A and its targets, NEVER route B or env B.
    v_nodes, _ = lit(doc, "vault:[secret]app/mongo_a#uri")
    assert {
        "vault:[secret]app/mongo_a#uri",
        "env:.:MONGO_A_URI",
        "route:.:GET:/users",
        "operation:mongodb:users.find",
        "provider:mongodb",
    } <= v_nodes
    assert "route:.:POST:/admin" not in v_nodes
    assert "env:.:MONGO_B_URI" not in v_nodes

    # 3. Clicking the shared operation highlights its provider and direct callers, NEVER unrelated operations (redis).
    op_nodes, op_links = lit(doc, "operation:mongodb:users.find")
    assert "provider:mongodb" in op_nodes
    assert {"route:.:GET:/users", "route:.:POST:/admin"} <= op_nodes
    assert "operation:redis:get" not in op_nodes
    assert "provider:redis" not in op_nodes
    assert {dst for _, kind, dst in op_links if kind == "calls"} == {"operation:mongodb:users.find"}
