"""`--serves`: an endpoint one repository calls, joined to the route of another that serves it.

Nothing is inferred from a host's name. With the statement, an endpoint on the stated host
(under its base path) joins the one route of the stated repository whose method and path match,
and the key the call carries is compared with the keys the route reads.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import edges, write_tree

from keylineage import serving
from keylineage.cli import main
from keylineage.copies import load as load_copies
from keylineage.diff import diff
from keylineage.model import Edge, Facts, attrs, aws_secret, k8s_secret
from keylineage.readers.python import endpoint, env, route
from keylineage.scan import scan, to_json

CALLER = """
import os
import requests

def order(order_id):
    return requests.get(
        f"https://orders.acme.internal/v1/orders/{order_id}",
        headers={"X-API-Key": os.environ["ORDERS_KEY"]},
        timeout=10,
    ).json()
"""

SERVER = """
import os
from fastapi import Depends, FastAPI, Header, HTTPException

app = FastAPI()
KEY = os.environ["ORDERS_API_KEY"]

def require_key(x_api_key: str = Header()):
    if x_api_key != KEY:
        raise HTTPException(401)

@app.get("/orders/{order_id}", dependencies=[Depends(require_key)])
def order(order_id: str):
    return {"id": order_id}

@app.post("/orders", dependencies=[Depends(require_key)])
def create():
    return {}
"""

SERVES = ["orders.acme.internal/v1=orders"]


def estate(root: Path, caller_entry: str | None, server_entry: str) -> str:
    files = {
        "shop/.git/HEAD": "",
        "shop/app.py": CALLER,
        "orders/.git/HEAD": "",
        "orders/main.py": SERVER,
        "orders/deploy.yaml": f"ORDERS_API_KEY: '{{{{resolve:secretsmanager:{server_entry}}}}}'\n",
    }
    if caller_entry:
        files["shop/deploy.yaml"] = f"ORDERS_KEY: '{{{{resolve:secretsmanager:{caller_entry}}}}}'\n"
    return write_tree(root, files)


def found(document: dict) -> list[tuple[str, str]]:
    return sorted(
        (g["kind"], g["node"])
        for g in document["gaps"]
        if g["kind"] in ("key-mismatch", "key-not-traced", "served-unchecked")
    )


def test_a_call_is_joined_to_the_route_that_serves_it_and_one_key_agrees(tmp_path):
    document = scan(estate(tmp_path, "prod/orders", "prod/orders"), serves=SERVES)

    (served,) = edges(document, "served-by")
    assert (served["src"], served["dst"], served["attrs"]) == (
        "endpoint:GET:orders.acme.internal/v1/orders/{}",
        "route:orders:GET:/orders/{order_id}",
        {"stated": "serves"},
    )
    assert found(document) == []
    assert document["stated"]["serves"] == [
        {"host": "orders.acme.internal", "base": "/v1", "repository": "orders"}
    ]
    # Without the statement, nothing is joined: a host's name says nothing sure of the code behind it.
    assert edges(scan(estate(tmp_path, "prod/orders", "prod/orders")), "served-by") == []


def test_two_entries_are_a_mismatch_unless_a_statement_says_they_are_copies(tmp_path):
    root = estate(tmp_path / "t", "prod/orders-old", "prod/orders")
    document = scan(root, serves=SERVES)

    assert found(document) == [("key-mismatch", "endpoint:GET:orders.acme.internal/v1/orders/{}")]
    (gap,) = [g for g in document["gaps"] if g["kind"] == "key-mismatch"]
    assert gap["name"] == "env:shop:ORDERS_KEY" and "aws-sm:prod/orders-old" in gap["detail"]

    statement = tmp_path / "copies.toml"
    statement.write_text(
        '[copies]\norders = ["aws-sm:prod/orders-old", "aws-sm:prod/orders"]\n', encoding="utf-8"
    )
    assert found(scan(root, serves=SERVES, copies=load_copies(str(statement)))) == []


def test_a_key_bound_to_nothing_on_one_side_is_not_known(tmp_path):
    document = scan(estate(tmp_path, None, "prod/orders"), serves=SERVES)

    assert found(document) == [("key-not-traced", "endpoint:GET:orders.acme.internal/v1/orders/{}")]


def test_the_command_line_states_it_and_checks_it(tmp_path, capsys):
    root = estate(tmp_path / "t", "prod/orders-old", "prod/orders")
    assert main(["audit", root, "--serves", SERVES[0]]) == 0
    out = capsys.readouterr().out
    assert "Called with one key, and served by a route that reads another" in out

    graph = tmp_path / "graph.json"
    graph.write_text(to_json(scan(root)), encoding="utf-8")
    assert main(["audit", str(graph), "--serves", SERVES[0]]) == 1
    assert "keylineage: " in capsys.readouterr().err

    for bad in (
        "orders.acme.internal",
        "=orders",
        "Bad Host=orders",
        "orders.acme.internal=nowhere",
    ):
        assert main(["scan", root, "--serves", bad]) == 1, bad
        assert capsys.readouterr().err.startswith("keylineage: ")


# --- The rules, on facts made by hand --------------------------------------------------------


def facts_with(
    routes: list[tuple[str, str]], calls: list[tuple[str, str]], reads: bool = True
) -> Facts:
    facts = Facts()
    key = facts.node(env("shop", "KEY"))
    for method, path in routes:
        served = facts.node(route("api", method, path))
        if reads:
            facts.edge(Edge(served, facts.node(env("api", "KEY")), "reads"))
    for method, path in calls:
        facts.edge(Edge(key, facts.node(endpoint(method, "api.acme.internal", path)), "sent-to"))
    return facts


def joined(facts: Facts, stated: str = "api.acme.internal=api") -> list[tuple[str, str]]:
    serving.join(facts, [serving.parse(stated)])
    return sorted(
        (e.src.removeprefix("endpoint:"), e.dst.removeprefix("route:"))
        for e in facts.edges
        if e.kind == "served-by"
    )


@pytest.mark.parametrize(
    ("route_path", "call_path", "joins"),
    [
        ("/items/{id}", "/items/{}", True),
        ("/items/:id", "/items/7", True),
        ("/items/<int:id>", "/items/{}", True),
        ("/items/[id]", "/items/x", True),
        (
            "/items/new",
            "/items/{}",
            False,
        ),  # a computed part may hold anything: not one written segment
        ("/items/new", "/items/new", True),
        ("/items/new", "/items/old", False),
        ("/items/{id}", "/items/{}/more", False),
    ],
)
def test_a_path_is_matched_segment_by_segment(route_path, call_path, joins):
    assert bool(joined(facts_with([("GET", route_path)], [("GET", call_path)]))) == joins


def test_methods_a_base_another_host_and_two_routes_that_match():
    assert joined(facts_with([("*", "/a")], [("POST", "/a")])) == [
        ("POST:api.acme.internal/a", "api:*:/a")
    ]
    assert joined(facts_with([("GET", "/a")], [("*", "/a")])) == [
        ("*:api.acme.internal/a", "api:GET:/a")
    ]
    assert joined(facts_with([("GET", "/a")], [("POST", "/a")])) == []
    assert joined(facts_with([("GET", "/a")], [("GET", "/v2/a")]), "api.acme.internal/v2/=api") == [
        ("GET:api.acme.internal/v2/a", "api:GET:/a")
    ]
    assert joined(facts_with([("GET", "/a")], [("GET", "/v3/a")]), "api.acme.internal/v2=api") == []
    assert joined(facts_with([("GET", "/a")], [("GET", "/a")]), "other.example=api") == []
    assert joined(facts_with([("GET", "/a/{x}"), ("GET", "/a/{y}")], [("GET", "/a/{}")])) == []
    assert serving.join(Facts(), []) == []


def test_a_route_that_reads_no_key_is_not_known_and_one_that_is_called_with_none_says_nothing():
    unchecked = facts_with([("GET", "/a")], [("GET", "/a")], reads=False)
    assert [
        g["kind"] for g in serving.join(unchecked, [serving.parse("api.acme.internal=api")])
    ] == ["served-unchecked"]
    silent = Facts()
    silent.node(route("api", "GET", "/a"))
    silent.node(endpoint("GET", "api.acme.internal", "/a"))
    assert serving.join(silent, [serving.parse("api.acme.internal=api")]) == []


def test_the_same_name_in_the_same_repository_is_the_same_key():
    facts = Facts()
    served = facts.node(route("api", "GET", "/a"))
    key = facts.node(env("api", "KEY"))
    facts.edge(Edge(served, key, "reads"))
    target = facts.node(endpoint("GET", "api.acme.internal", "/a"))
    facts.edge(Edge(facts.node(route("api", "GET", "/b")), target, "calls", "", attrs(key=key)))
    assert serving.join(facts, [serving.parse("api.acme.internal=api")]) == []


def test_the_sample_s_two_services_meet_where_it_is_stated():
    sample = Path(__file__).parent.parent / "examples" / "sample"
    document = scan(str(sample), serves=["rag-api.internal.example=."])

    (served,) = edges(document, "served-by")
    assert (served["src"], served["dst"]) == (
        "endpoint:GET:rag-api.internal.example/cves/{}",
        "route:.:GET:/cves/{cve_id}",
    )
    caller = [e for e in edges(document, "calls") if e["dst"] == served["src"]]
    assert [(e["src"], e["attrs"]["key"]) for e in caller] == [
        ("route:.:GET:/v2/cves/:id", "env:.:SERVICE_API_KEY")
    ]
    assert found(document) == []  # the TypeScript call carries the key the Python route reads


def test_a_key_is_followed_through_a_kubernetes_secret_to_its_entry():
    facts = facts_with([("GET", "/a")], [("GET", "/a")])
    secret = facts.node(k8s_secret("deploy", "_", "shop", "key"))
    facts.edge(Edge(facts.node(env("shop", "KEY")), secret, "bound-to"))
    facts.edge(Edge(secret, facts.node(aws_secret("prod/shop")), "synced-from"))
    facts.edge(Edge(facts.node(env("api", "KEY")), facts.node(aws_secret("prod/api")), "bound-to"))

    (gap,) = serving.join(facts, [serving.parse("api.acme.internal=api")])
    assert gap["kind"] == "key-mismatch" and "aws-sm:prod/shop" in gap["detail"]


def test_the_key_a_route_s_call_carries_is_the_caller_s():
    facts = Facts()
    served = facts.node(route("api", "GET", "/a"))
    facts.edge(Edge(served, facts.node(env("api", "KEY")), "reads"))
    facts.edge(Edge(facts.node(env("api", "KEY")), facts.node(aws_secret("prod/api")), "bound-to"))
    theirs = facts.node(env("shop", "KEY"))
    facts.edge(Edge(theirs, facts.node(aws_secret("prod/shop")), "bound-to"))
    target = facts.node(endpoint("GET", "api.acme.internal", "/a"))
    # Only the route's call says which key it carries: no `sent-to` edge from the name.
    facts.edge(Edge(facts.node(route("shop", "GET", "/b")), target, "calls", "", attrs(key=theirs)))

    (gap,) = serving.join(facts, [serving.parse("api.acme.internal=api")])
    assert (gap["kind"], gap["name"]) == ("key-mismatch", "env:shop:KEY")


def test_a_call_joined_by_the_statement_is_a_change(tmp_path):
    root = estate(tmp_path, "prod/orders", "prod/orders")
    text = diff(scan(root), scan(root, serves=SERVES))

    assert "served-by" in text and "route:orders:GET:/orders/{order_id}" in text
