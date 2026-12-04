"""Several repositories under one root: a `.git` entry marks each, and names never join across them."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from conftest import edges, node_ids, write_tree

from keylineage.scan import scan
from keylineage.walk import repository_of, unit_of, unit_roots, walk


def store(mount: str, kind: str = "ClusterSecretStore") -> str:
    return f"""
apiVersion: external-secrets.io/v1beta1
kind: {kind}
metadata:
  name: shared
spec:
  provider:
    vault:
      path: {mount}
"""


EXTERNAL_SECRET = """
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: app
spec:
  secretStoreRef:
    name: shared
    kind: ClusterSecretStore
  data:
    - secretKey: token
      remoteRef:
        key: ml/app
"""

POD = """
apiVersion: v1
kind: Pod
metadata:
  name: p
spec:
  imagePullSecrets:
    - name: app
"""


def repository(root: Path, name: str, files: dict[str, str]) -> None:
    write_tree(root / name, files)
    (root / name / ".git").mkdir()


def test_a_cluster_store_answers_only_inside_its_own_repository(tmp_path: Path):
    repository(tmp_path, "a", {"store.yaml": store("kv-a"), "es.yaml": EXTERNAL_SECRET})
    repository(tmp_path, "b", {"store.yaml": store("kv-b"), "es.yaml": EXTERNAL_SECRET})
    repository(tmp_path, "c", {"es.yaml": EXTERNAL_SECRET})
    document = scan(str(tmp_path))

    assert document["repositories"] == ["a", "b", "c"]
    assert sorted((e["src"], e["dst"]) for e in edges(document, "synced-from")) == [
        ("k8s-secret:a:_/app#token", "vault:[kv-a]ml/app"),
        ("k8s-secret:b:_/app#token", "vault:[kv-b]ml/app"),
        # c has no store of its own, and never borrows a neighbour's.
        ("k8s-secret:c:_/app#token", "external:c:ClusterSecretStore/shared:ml/app"),
    ]
    assert document["unresolved"] == []


def test_without_repository_markers_the_same_stores_are_one_ambiguous_name(tmp_path: Path):
    write_tree(
        tmp_path,
        {
            "a/store.yaml": store("kv-a"),
            "b/store.yaml": store("kv-b"),
            "b/es.yaml": EXTERNAL_SECRET,
        },
    )
    document = scan(str(tmp_path))

    assert document["repositories"] == []
    assert node_ids(document, "vault") == []
    assert [(u["reason"], u["candidates"]) for u in document["unresolved"]] == [
        ("more than one store has this name", ["a/store.yaml:7", "b/store.yaml:7"])
    ]


def test_a_unit_never_reaches_above_its_repository(tmp_path: Path):
    # A kustomization at the scan root would otherwise make one unit of everything below it.
    write_tree(tmp_path, {"kustomization.yaml": "resources: []\n", "es.yaml": EXTERNAL_SECRET})
    repository(
        tmp_path,
        "r",
        {"pod.yaml": POD, "chart/Chart.yaml": "name: c\n", "chart/templates/pod.yaml": POD},
    )
    document = scan(str(tmp_path))

    assert node_ids(document, "workload") == ["workload:r/chart:Pod/_/p", "workload:r:Pod/_/p"]
    assert [(g["kind"], g["node"]) for g in document["gaps"]] == [
        ("no-consumer-read", "k8s-secret:.:_/app#token"),
        ("no-source-read", "k8s-secret:r/chart:_/app"),
        ("no-source-read", "k8s-secret:r:_/app"),
    ]


def test_inside_one_repository_a_kustomization_above_still_makes_the_unit(tmp_path: Path):
    repository(
        tmp_path,
        "r",
        {
            "kustomization.yaml": "resources: []\n",
            "apps/pod.yaml": POD,
            "secrets/es.yaml": EXTERNAL_SECRET,
        },
    )
    document = scan(str(tmp_path))

    assert node_ids(document, "workload") == ["workload:r:Pod/_/p"]
    assert document["gaps"] == []


def test_what_is_inside_a_git_directory_is_never_read(tmp_path: Path):
    repository(tmp_path, "r", {"ok.yaml": "a: '{{secrets/inside/k}}'\n"})
    write_tree(
        tmp_path / "r" / ".git",
        {"config.yaml": "a: '{{secrets/gitdir/k}}'\n", "hooks/x.py": '"{{secrets/hook/k}}"\n'},
    )
    document = scan(str(tmp_path))

    assert node_ids(document, "databricks") == ["databricks:inside/k"]
    assert document["files"] == {"read": 1}


def test_a_git_file_or_link_marks_a_repository_as_a_directory_does(tmp_path: Path):
    write_tree(tmp_path, {"worktree/x.yaml": "", "linked/x.yaml": "", "plain/x.yaml": ""})
    (tmp_path / "worktree" / ".git").write_text(
        "gitdir: /elsewhere/.git/worktrees/w\n", encoding="utf-8"
    )
    os.symlink(tmp_path / "plain", tmp_path / "linked" / ".git")
    files, notes, repositories = walk(str(tmp_path))

    assert repositories == frozenset({"worktree", "linked"})
    assert files == ["linked/x.yaml", "plain/x.yaml", "worktree/x.yaml"]
    assert notes == []


def test_a_checkout_scanned_at_its_own_root_is_the_repository_dot(tmp_path: Path):
    write_tree(tmp_path, {"store.yaml": store("kv"), "deploy/es.yaml": EXTERNAL_SECRET})
    (tmp_path / ".git").mkdir()
    document = scan(str(tmp_path))

    assert document["repositories"] == ["."]
    assert node_ids(document, "vault") == ["vault:[kv]ml/app"]


def test_a_repository_inside_another_is_its_own(tmp_path: Path):
    repository(tmp_path, "outer", {"store.yaml": store("kv-outer"), "es.yaml": EXTERNAL_SECRET})
    repository(tmp_path, "outer/vendor/inner", {"es.yaml": EXTERNAL_SECRET})
    document = scan(str(tmp_path))

    assert document["repositories"] == ["outer", "outer/vendor/inner"]
    assert sorted(e["dst"] for e in edges(document, "synced-from")) == [
        "external:outer/vendor/inner:ClusterSecretStore/shared:ml/app",
        "vault:[kv-outer]ml/app",
    ]


def test_an_excluded_repository_is_not_listed(tmp_path: Path):
    repository(tmp_path, "keep", {"x.yaml": ""})
    repository(tmp_path, "drop", {"x.yaml": ""})

    assert scan(str(tmp_path), exclude=["drop"])["repositories"] == ["keep"]
    assert scan(str(tmp_path), exclude=["drop/**"])["repositories"] == ["keep"]


@pytest.mark.parametrize(
    ("rel", "repositories", "expected"),
    [
        ("a/b/c.yaml", {"a"}, "a"),
        ("a/b/c.yaml", {"a", "a/b"}, "a/b"),
        ("a/b/c.yaml", {"a/b/c.yaml"}, "."),
        ("a/b/c.yaml", {"b"}, "."),
        ("a/b/c.yaml", set(), "."),
        ("top.yaml", {"a"}, "."),
        ("top.yaml", {"."}, "."),
        ("ab/c.yaml", {"a"}, "."),
    ],
)
def test_the_repository_of_a_file_is_the_nearest_marked_directory_above_it(
    rel, repositories, expected
):
    assert repository_of(rel, frozenset(repositories)) == expected


@pytest.mark.parametrize(
    ("rel", "roots", "repository", "expected"),
    [
        ("r/a/b/x.yaml", {"r/a"}, "r", "r/a"),
        ("r/a/b/x.yaml", {"r"}, "r", "r"),
        ("r/a/b/x.yaml", {"."}, "r", "r/a/b"),
        ("r/a/b/x.yaml", {".", "r/a/b"}, "r", "r/a/b"),
        ("r/x.yaml", {"."}, "r", "r"),
        ("x.yaml", {"."}, ".", "."),
        ("a/x.yaml", set(), ".", "a"),
        ("a/x.yaml", {"."}, ".", "."),
    ],
)
def test_a_unit_root_counts_only_at_or_below_the_repository(rel, roots, repository, expected):
    assert unit_of(rel, frozenset(roots), repository) == expected


def test_unit_roots_are_the_directories_that_hold_a_marker_file():
    assert unit_roots(
        ["Chart.yaml", "a/kustomization.yml", "b/c/Kustomization", "d/values.yaml", "e/chart.yaml"]
    ) == frozenset({".", "a", "b/c"})


# --- Code in several repositories: one user's whole set, scanned as one tree ----------------------------------

SERVICE = """
import os
import requests
from fastapi import FastAPI
from openai import OpenAI

app = FastAPI()
llm = OpenAI(api_key=os.environ["{llm_key}"])


@app.post("/ask")
def ask():
    requests.get("https://api.example.com/v1/items", headers={{"Authorization": os.environ["API_KEY"]}})
    return llm.chat.completions.create(model="m", messages=[])
"""

BINDING = "API_KEY: <path:secret/data/{name}/api#key>\n"


def test_two_repositories_share_an_endpoint_and_keep_their_own_keys_and_routes(tmp_path: Path):
    # The layout `keylineage repos fetch` leaves: host / owner / name.
    one, two = "github.com/acme/orders", "git.corp.example.com/team/billing"
    repository(
        tmp_path,
        one,
        {
            "app/main.py": SERVICE.format(llm_key="OPENAI_ORDERS"),
            "deploy/values.yaml": BINDING.format(name="orders"),
        },
    )
    repository(tmp_path, two, {"app/main.py": SERVICE.format(llm_key="OPENAI_BILLING")})
    document = scan(str(tmp_path))

    assert document["repositories"] == [two, one]
    # What is called is one node however many repositories call it; who calls it, and with what, is each one's own.
    assert node_ids(document, "endpoint") == ["endpoint:GET:api.example.com/v1/items"]
    assert node_ids(document, "operation") == ["operation:openai:chat.completions.create"]
    assert node_ids(document, "route") == [f"route:{two}:POST:/ask", f"route:{one}:POST:/ask"]
    assert sorted((e["src"], e["dst"]) for e in edges(document, "sent-to")) == [
        (f"env:{two}:API_KEY", "endpoint:GET:api.example.com/v1/items"),
        (f"env:{two}:OPENAI_BILLING", "operation:openai:chat.completions.create"),
        (f"env:{one}:API_KEY", "endpoint:GET:api.example.com/v1/items"),
        (f"env:{one}:OPENAI_ORDERS", "operation:openai:chat.completions.create"),
    ]
    # The same operation is called from both; each route's call says which key it carried.
    assert sorted((e["src"], e["dst"], e["attrs"]["key"]) for e in edges(document, "calls")) == [
        (f"route:{two}:POST:/ask", "endpoint:GET:api.example.com/v1/items", f"env:{two}:API_KEY"),
        (
            f"route:{two}:POST:/ask",
            "operation:openai:chat.completions.create",
            f"env:{two}:OPENAI_BILLING",
        ),
        (f"route:{one}:POST:/ask", "endpoint:GET:api.example.com/v1/items", f"env:{one}:API_KEY"),
        (
            f"route:{one}:POST:/ask",
            "operation:openai:chat.completions.create",
            f"env:{one}:OPENAI_ORDERS",
        ),
    ]
    # A name is bound only by its own repository: the neighbour's API_KEY stays unbound.
    assert [(e["src"], e["dst"]) for e in edges(document, "bound-to")] == [
        (f"env:{one}:API_KEY", "avp:secret/data/orders/api#key")
    ]
    assert {g["node"] for g in document["gaps"] if g["kind"] == "no-binding-read"} == {
        f"env:{two}:API_KEY", f"env:{two}:OPENAI_BILLING", f"env:{one}:OPENAI_ORDERS",
    }  # fmt: skip
    # One `on` edge, with a place in each repository that calls the endpoint.
    (on,) = [e for e in edges(document, "on") if e["src"].startswith("endpoint:")]
    assert [v["file"] for v in on["evidence"]] == [f"{two}/app/main.py", f"{one}/app/main.py"]


def test_scanning_the_repositories_together_or_one_by_one_says_the_same_about_each(tmp_path: Path):
    repository(
        tmp_path,
        "a",
        {"main.py": SERVICE.format(llm_key="KEY_A"), "values.yaml": BINDING.format(name="a")},
    )
    repository(tmp_path, "b", {"main.py": SERVICE.format(llm_key="KEY_B")})
    together = scan(str(tmp_path))

    for name in ("a", "b"):
        alone = scan(str(tmp_path / name))
        own = sorted(
            (e["src"].replace(f":{name}:", ":.:"), e["dst"].replace(f":{name}:", ":.:"), e["kind"])
            for e in together["edges"]
            if f":{name}:" in e["src"]
        )
        assert own == sorted(
            (e["src"], e["dst"], e["kind"]) for e in alone["edges"] if ":.:" in e["src"]
        )
        assert len(own) >= 5
