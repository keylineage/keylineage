"""What repositories share (item 42): the four lists the page keeps to the repositories a person ticks.

Done when the same store entry, the same credential under different entries, the same name bound
differently and calls between them are each found from what the files show, by the plan's
edge cases; `among` keeps them to the chosen repositories; and the page's own script keeps them
the same way.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from itertools import combinations
from pathlib import Path

import pytest
from test_who_uses import four

from keylineage.overlap import among, shared
from keylineage.ui import _TEMPLATE, data
from keylineage.whouses import every


def found(document: dict) -> dict:
    return shared(document, every(document))


# --- The four repositories of `who-uses`' own tests ----------------------------------------------


def test_an_entry_two_repositories_use_is_shared_with_what_in_each_uses_it(tmp_path):
    document = four(tmp_path)
    (entry,) = found(document)["entries"]
    assert entry["entry"] == "aws-sm:prod/shared/openai"
    # The deployment's repository and the code's both touch it (--deploys); "how" is each one's own nodes.
    assert entry["repositories"] == {
        "api": {
            "how": [
                "k8s-secret:api/deploy:prod/openai#key",
                "workload:api/deploy:Deployment/prod/api",
                "env:api:OPENAI_API_KEY",
            ],
            "more": 2,
            "stated": False,
        },
        "deploy-worker": {
            "how": [
                "k8s-secret:deploy-worker:prod/openai#key",
                "workload:deploy-worker:Deployment/prod/worker",
            ],
            "more": 0,
            "stated": False,
        },
        "worker": {
            "how": ["env:worker:OPENAI_API_KEY", "file:worker/worker.py"],
            "more": 0,
            "stated": False,
        },
    }
    assert entry["fields"] == []


def test_a_name_bound_differently_is_a_question_and_one_bound_alike_is_not(tmp_path):
    lists = found(four(tmp_path))
    assert lists["names"] == [
        {
            "name": "OPENAI_API_KEY",
            "repositories": {
                "api": ["aws-sm:prod/shared/openai"],
                "worker": ["aws-sm:prod/shared/openai"],
            },
        },
        {
            "name": "STRIPE_SECRET_KEY",
            "repositories": {"api": ["aws-sm:prod/shared/stripe"], "web": [], "worker": []},
        },
    ]
    chosen = among(lists, ["api", "worker"])
    # Bound alike, it is the shared entry already; bound differently, it is asked.
    assert [item["name"] for item in chosen["names"]] == ["STRIPE_SECRET_KEY"]
    assert among(lists, ["web", "worker"])["names"] == []  # bound in neither


def test_among_keeps_each_list_to_two_or_more_of_the_chosen(tmp_path):
    lists = found(four(tmp_path))
    assert among(lists, ["api", "web"])["entries"] == []
    (entry,) = among(lists, ["api", "worker", "web"])["entries"]
    assert sorted(entry["repositories"]) == ["api", "worker"]
    assert among(lists, ["api"]) == {"entries": [], "credentials": [], "names": [], "calls": []}
    assert among({}, ["api", "worker"]) == {
        "entries": [],
        "credentials": [],
        "names": [],
        "calls": [],
    }


# --- Small graphs, one edge case each ------------------------------------------------------------


def node(node_id: str, kind: str, **attrs: str) -> dict:
    return {"id": node_id, "kind": kind, "attrs": attrs}


def uses(*groups: tuple[str, list[str]], **more: object) -> dict:
    said = {
        "uses": [
            {"repository": repository, "rows": [{"node": one} for one in rows]}
            for repository, rows in groups
        ],
        "copies": [],
        "stated": [],
    }
    return said | more


GRAPH = {
    "repositories": ["a", "b", "c"],
    "nodes": [
        node("env:a:KEY", "env", repository="a", name="KEY"),
        node("env:b:KEY", "env", repository="b", name="KEY"),
        node("env:c:key", "env", repository="c", name="key"),
        node("env:a:PORT", "env", repository="a", name="PORT"),
        node("env:b:PORT", "env", repository="b", name="PORT"),
        node("env:a:FLAG", "env", repository="a", name="FLAG", non_secret="yes"),
        node("env:b:FLAG", "env", repository="b", name="FLAG", non_secret="yes"),
        node("file:a/x.py", "file", path="a/x.py"),
        node("file:b/y.py", "file", path="b/y.py"),
        node("file:z.py", "file", path="z.py"),
        node("workload:c/k8s:Deployment/_/w", "workload", unit="c/k8s"),
        node("workload:top:Deployment/_/t", "workload", unit=""),
        node("operation:openai:x", "operation"),
        node("env:KEY", "env", name="KEY"),  # in no repository: no repository's name
        node("env:c:ONLY", "env", repository="c", name="ONLY"),
    ],
    "edges": [],
    "gaps": [],
}


def test_what_is_in_no_repository_and_what_is_sent_on_count_for_none():
    who = {
        "vault:[s]x": uses(
            ("a", ["env:a:KEY", "operation:openai:x"]),
            ("", ["file:z.py"]),
            ("b", ["file:b/y.py"]),
        ),
        "vault:[s]alone": uses(("a", ["env:a:KEY"]), ("", ["file:z.py"])),
    }
    (entry,) = shared(GRAPH, who)["entries"]
    assert entry["entry"] == "vault:[s]x"
    assert entry["repositories"] == {
        "a": {"how": ["env:a:KEY"], "more": 0, "stated": False},
        "b": {"how": ["file:b/y.py"], "more": 0, "stated": False},
    }


def test_a_unit_in_a_repository_is_in_it_and_one_in_none_is_in_none():
    who = {
        "vault:[s]x": uses(
            ("a", ["file:a/x.py"]),
            ("c", ["workload:c/k8s:Deployment/_/w", "workload:top:Deployment/_/t"]),
        )
    }
    (entry,) = shared(GRAPH, who)["entries"]
    assert entry["repositories"]["c"]["how"] == ["workload:c/k8s:Deployment/_/w"]


def test_the_trees_top_as_a_repository_holds_what_no_inner_one_does():
    graph = GRAPH | {"repositories": [".", "a"]}
    who = {"vault:[s]x": uses((".", ["file:z.py"]), ("a", ["file:a/x.py"]))}
    (entry,) = shared(graph, who)["entries"]
    assert entry["repositories"]["."]["how"] == ["file:z.py"]


def test_what_a_person_stated_counts_and_is_marked_stated():
    who = {
        "vault:[s]x": uses(
            ("a", ["env:a:KEY"]),
            stated=[
                {"node": "env:b:KEY", "same": True},
                {"node": "env:c:key", "same": False},
                {"node": "env:a:KEY", "same": True},
                {"node": "env:nowhere:KEY", "same": True},
            ],
        )
    }
    (entry,) = shared(GRAPH, who)["entries"]
    assert entry["repositories"] == {
        "a": {"how": ["env:a:KEY"], "more": 0, "stated": False},
        "b": {"how": ["env:b:KEY"], "more": 0, "stated": True},
    }


def test_a_field_is_listed_under_its_secret_where_the_same_repositories_share_both():
    who = {
        "aws-sm:x": uses(("a", ["env:a:KEY"]), ("b", ["env:b:KEY"]), ("c", ["env:c:key"])),
        "aws-sm:x#password": uses(("a", ["env:a:KEY"]), ("b", ["env:b:KEY"])),
        "aws-sm:y": uses(("a", ["env:a:KEY"]), ("b", ["env:b:KEY"])),
        "aws-sm:y#token": uses(("b", ["env:b:KEY"]), ("c", ["env:c:key"])),
    }
    entries = {item["entry"]: item for item in shared(GRAPH, who)["entries"]}
    assert sorted(entries) == ["aws-sm:x", "aws-sm:y", "aws-sm:y#token"]
    assert entries["aws-sm:x"]["fields"] == ["aws-sm:x#password"]
    assert entries["aws-sm:y"]["fields"] == []


def test_a_reference_is_not_listed_beside_an_entry_it_points_at():
    graph = GRAPH | {
        "edges": [
            {"kind": "in-secret", "src": "aws-sm:db", "dst": "aws-sm:[1/r]db"},
            {"kind": "in-secret", "src": "aws-sm:other", "dst": "aws-sm:[1/r]unlisted"},
        ]
    }
    two = uses(("a", ["env:a:KEY"]), ("b", ["env:b:KEY"]))
    who = {"aws-sm:db": two, "aws-sm:[1/r]db": two, "aws-sm:other": two}
    assert [item["entry"] for item in shared(graph, who)["entries"]] == [
        "aws-sm:[1/r]db",
        "aws-sm:other",
    ]


def test_copies_of_one_credential_used_by_different_repositories():
    who = {
        "aws-sm:a-copy": uses(
            ("a", ["env:a:KEY"]), copies=[{"credential": "stripe", "entry": "vault:[s]b-copy"}]
        ),
        "vault:[s]b-copy": uses(
            ("b", ["env:b:KEY"]), copies=[{"credential": "stripe", "entry": "aws-sm:a-copy"}]
        ),
        "aws-sm:lonely": uses(
            ("a", ["env:a:KEY"]), copies=[{"credential": "unused", "entry": "vault:[s]nobody"}]
        ),
    }
    lists = shared(GRAPH, who)
    assert lists["credentials"] == [
        {
            "credential": "stripe",
            "entries": [
                {"entry": "aws-sm:a-copy", "repositories": ["a"]},
                {"entry": "vault:[s]b-copy", "repositories": ["b"]},
            ],
        }
    ]
    assert among(lists, ["a", "b"])["credentials"] == lists["credentials"]
    assert among(lists, ["a", "c"])["credentials"] == []


def test_copies_used_by_one_repository_alone_are_not_shared():
    who = {
        "aws-sm:one": uses(
            ("a", ["env:a:KEY"]), copies=[{"credential": "k", "entry": "aws-sm:two"}]
        ),
        "aws-sm:two": uses(
            ("a", ["file:a/x.py"]), copies=[{"credential": "k", "entry": "aws-sm:one"}]
        ),
    }
    assert shared(GRAPH, who)["credentials"] == []
    spread = {
        "credentials": [
            {
                "credential": "k",
                "entries": [
                    {"entry": "aws-sm:one", "repositories": ["a", "b"]},
                    {"entry": "aws-sm:two", "repositories": []},
                ],
            }
        ]
    }
    # Two repositories, but through one entry: that is the shared entry, not a copy across them.
    assert among(spread, ["a", "b"])["credentials"] == []
    one_place = [
        {"entry": "aws-sm:one", "repositories": ["a"]},
        {"entry": "aws-sm:two", "repositories": ["a"]},
    ]
    alone = {"credentials": [spread["credentials"][0] | {"entries": one_place}]}
    assert among(alone, ["a", "b"])["credentials"] == []  # two entries, one repository
    through_one = {
        "aws-sm:one": uses(
            ("a", ["env:a:KEY"]),
            ("b", ["env:b:KEY"]),
            copies=[{"credential": "k", "entry": "aws-sm:two"}],
        ),
        "aws-sm:two": uses(copies=[{"credential": "k", "entry": "aws-sm:one"}]),
    }
    assert shared(GRAPH, through_one)["credentials"] == []


def test_names_left_out_are_unbound_everywhere_non_secret_or_another_case():
    who = {
        "vault:[s]x": uses(
            ("a", ["env:a:KEY", "env:a:FLAG", "env:KEY"]),
            ("b", ["env:b:FLAG"]),
            ("c", ["env:c:ONLY"]),
        ),
    }
    names = {item["name"]: item for item in shared(GRAPH, who)["names"]}
    # PORT is bound nowhere, FLAG is non-secret, `key` is another name, ONLY is read in one repository.
    assert sorted(names) == ["KEY"]
    assert names["KEY"]["repositories"] == {"a": ["vault:[s]x"], "b": []}


def test_calls_between_repositories_with_a_mismatch_where_the_graph_found_one():
    graph = GRAPH | {
        "nodes": [
            *GRAPH["nodes"],
            node("route:b:GET:/x", "route", repository="b"),
            node("endpoint:GET:h/x", "endpoint"),
            node("route:a:GET:/y", "route", repository="a"),
            node("endpoint:GET:h/y", "endpoint"),
            node("endpoint:GET:h/z", "endpoint"),
        ],
        "edges": [
            {"kind": "calls", "src": "file:a/x.py", "dst": "endpoint:GET:h/x"},
            {"kind": "calls", "src": "file:z.py", "dst": "endpoint:GET:h/x"},
            {"kind": "served-by", "src": "endpoint:GET:h/x", "dst": "route:b:GET:/x"},
            {"kind": "calls", "src": "route:a:GET:/y", "dst": "endpoint:GET:h/y"},
            {"kind": "served-by", "src": "endpoint:GET:h/y", "dst": "route:a:GET:/y"},
            {"kind": "served-by", "src": "endpoint:GET:h/z", "dst": "route:nowhere"},
        ],
        "gaps": [
            {
                "kind": "key-mismatch",
                "node": "endpoint:GET:h/x",
                "detail": "called with A, reads B",
            },
            {"kind": "not-in-store", "node": "endpoint:GET:h/x", "detail": "no"},
            {"kind": "key-mismatch", "node": "endpoint:GET:h/y", "detail": "another call's"},
        ],
    }
    lists = shared(graph, {})
    # A route its own repository calls is no call between two of them.
    assert lists["calls"] == [
        {
            "endpoint": "endpoint:GET:h/x",
            "route": "route:b:GET:/x",
            "serves": "b",
            "callers": ["a"],
            "mismatch": ["called with A, reads B"],
        }
    ]
    assert among(lists, ["a", "b"])["calls"] == lists["calls"]
    assert among(lists, ["a", "c"])["calls"] == []
    assert among(lists, ["b", "c"])["calls"] == []


def test_more_than_three_uses_in_one_repository_are_counted():
    rows = ["env:a:KEY", "env:a:PORT", "file:a/x.py", "env:a:FLAG"]
    who = {"vault:[s]x": uses(("a", rows), ("b", ["env:b:KEY"]))}
    (entry,) = shared(GRAPH, who)["entries"]
    assert entry["repositories"]["a"] == {"how": rows[:3], "more": 1, "stated": False}


# --- The page ------------------------------------------------------------------------------------


def test_the_page_holds_what_is_shared_only_with_two_repositories_or_more(tmp_path):
    document = four(tmp_path)
    held = data(document)
    assert held["shared"] == found(document)
    assert "shared" not in data(document | {"repositories": ["."]})
    assert 'id="repositories" class="picker" hidden' in _TEMPLATE


def _script() -> str:
    """The page's own `sharedAmong`, as it is written in the template."""
    start = _TEMPLATE.index("function sharedAmong(")
    return _TEMPLATE[start : _TEMPLATE.index("\n}\n", start) + 2]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_pages_script_keeps_what_is_shared_as_among_does(tmp_path):
    lists = found(four(tmp_path))
    lists["credentials"] = [
        {
            "credential": "k",
            "entries": [
                {"entry": "aws-sm:one", "repositories": ["api", "web"]},
                {"entry": "aws-sm:two", "repositories": ["worker"]},
            ],
        }
    ]
    lists["calls"] = [
        {
            "endpoint": "e",
            "route": "r",
            "serves": "web",
            "callers": ["api", "worker"],
            "mismatch": [],
        }
    ]
    repositories = ["api", "deploy-worker", "web", "worker"]
    choices = [list(pick) for size in range(5) for pick in combinations(repositories, size)]
    program = (
        _script().encode().decode("unicode_escape")
        + "\nconst [lists, choices] = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
        + "\nprocess.stdout.write(JSON.stringify(choices.map((chosen) => sharedAmong(lists, chosen))));"
    )
    script = Path(tmp_path) / "among.js"
    script.write_text(program)
    run = subprocess.run(
        ["node", str(script)],
        input=json.dumps([lists, choices]),
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    assert json.loads(run.stdout) == [among(lists, chosen) for chosen in choices]
