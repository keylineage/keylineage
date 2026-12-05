"""`rotate plan kubernetes-sync --env`: environments a workspace declares, one plan each, in order.

The tree is a base and three overlays that take it in, as Kustomize lays one out. Each environment is
another cluster, and its plan finds only what its overlay deploys. The stand-in `kubectl`
(`fake_pinecone.py`) answers for every context from one cluster, so a later plan's refresh is made
possible again by hand between two applies.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest
from test_rotate_kubernetes import change, held, tools  # noqa: F401

from keylineage import rendered, workspace
from keylineage.cli import main
from keylineage.rotate import kubernetes, recipes
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import PlanError

STORE = """apiVersion: external-secrets.io/v1
kind: SecretStore
metadata: {name: vault}
spec:
  provider:
    vault: {server: "https://vault.example.com:8200", path: secret, version: v2}
"""
ES = """apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: NAME
spec:
  secretStoreRef: {name: vault}
  target: {name: pinecone-creds}
  data:
    - secretKey: api-key
      remoteRef: {key: KEY, property: api_key}
"""
READER = """apiVersion: apps/v1
kind: KIND
metadata:
  name: NAME
spec:
  template:
    spec:
      containers:
        - name: c
          envFrom:
            - secretRef: {name: pinecone-creds}
"""


def _es(name: str, key: str = "ml/pinecone") -> str:
    return ES.replace("NAME", name).replace("KEY", key)


def _reader(name: str, kind: str = "Deployment") -> str:
    return READER.replace("NAME", name).replace("KIND", kind)


TREE = {
    "base/store.yaml": STORE,
    "base/es.yaml": _es("pinecone"),
    "base/search.yaml": _reader("search"),
    "base/kustomization.yaml": "resources:\n  - store.yaml\n  - es.yaml\n  - search.yaml\n",
    "overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n",
    "overlays/stage/kustomization.yaml": "resources:\n  - ../../base\n",
    "overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n  - index.yaml\n",
    "overlays/prod/index.yaml": _reader("index", "StatefulSet"),
    # Deployed somewhere no environment says: never guessed into one.
    "legacy/store.yaml": STORE,
    "legacy/es.yaml": _es("legacy"),
}
ENVIRONMENTS = """
[environments.dev]
context = "kind-dev"
namespaces = ["ml"]
paths = ["overlays/dev/**"]

[environments.stage]
context = "stage-eu"
namespaces = ["ml"]
paths = ["overlays/stage/**"]

[environments.prod]
context = "prod"
namespaces = ["ml"]
paths = ["overlays/prod/**"]
"""
HEAD = 'keylineage = "workspace"\nversion = 1\nroot = "tree"\n'


def _tree(tmp_path: Path, files: dict[str, str] = TREE, environments: str = ENVIRONMENTS) -> tuple[Path, Path]:  # fmt: skip
    for name, text in files.items():
        (tmp_path / "tree" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "tree" / name).write_text(text)
    copies = tmp_path / "copies.toml"
    copies.write_text('[copies]\ncred = ["vault:[secret]ml/pinecone#api_key", "aws-sm:prod/pinecone"]\n')  # fmt: skip
    graph = tmp_path / "graph.json"
    assert (
        main(["scan", str(tmp_path / "tree"), "--copies", str(copies), "--json", str(graph)]) == 0
    )
    space = tmp_path / "keylineage.toml"
    space.write_text(HEAD + environments)
    return graph, space


def _plan(capfd, graph: Path, space: Path, *more: str) -> tuple[int, str, str]:
    capfd.readouterr()
    code = main(["rotate", "plan", "kubernetes-sync", "--credential", "cred", "--graph", str(graph), "--workspace", str(space), *more])  # fmt: skip
    out, err = capfd.readouterr()
    return code, out, err


# --- The workspace's environments --------------------------------------------------------------------


def test_a_workspace_declares_each_environment_with_its_context_namespaces_and_manifests(tmp_path):
    render = tmp_path / "renders" / "prod.yaml"
    (tmp_path / "space.toml").write_text(HEAD + ENVIRONMENTS + '\n[environments.canary]\ncontext = "prod"\nnamespaces = ["ml-canary", "ml-b"]\nrenders = ["renders/prod.yaml"]\n')  # fmt: skip
    found = workspace.load(str(tmp_path / "space.toml"))
    assert [(e.name, e.context, e.namespaces, e.paths) for e in found.environments] == [
        ("dev", "kind-dev", ("ml",), ("overlays/dev/**",)),
        ("stage", "stage-eu", ("ml",), ("overlays/stage/**",)),
        ("prod", "prod", ("ml",), ("overlays/prod/**",)),
        ("canary", "prod", ("ml-canary", "ml-b"), ()),
    ]
    # A render is from the workspace file's directory, as every other path of it is.
    assert found.environments[3].renders == (str(render),)
    assert workspace.load(str(tmp_path / "space.toml")).root == str(tmp_path / "tree")
    (tmp_path / "plain.toml").write_text(HEAD)
    assert workspace.load(str(tmp_path / "plain.toml")).environments == ()


@pytest.mark.parametrize(
    ("table", "said"),
    [
        ('environments = "prod"', "environments are at most 32 [environments.NAME] tables"),
        ("[environments.Prod]\n", "'Prod' is not an environment's name"),
        ("[environments.-prod]\n", "is not an environment's name"),
        ("[environments]\nprod = 1\n", "environment prod is an [environments.prod] table"),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["a/**"]\nserver = "x"\n',
            "server is not a key of an environment",
        ),
        (
            '[environments.prod]\nnamespaces = ["ml"]\npaths = ["a/**"]\n',
            "environment prod names one context of your kubeconfig, as context",
        ),
        (
            '[environments.prod]\ncontext = "-prod"\nnamespaces = ["ml"]\npaths = ["a/**"]\n',
            "names one context",
        ),
        (
            '[environments.prod]\ncontext = "prod --kubeconfig=x"\nnamespaces = ["ml"]\npaths = ["a/**"]\n',
            "names one context",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = []\npaths = ["a/**"]\n',
            "names its namespaces, and its manifests as paths or renders",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\n',
            "names its namespaces, and its manifests",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = "ml"\npaths = ["a/**"]\n',
            "environment prod's namespaces are Kubernetes namespaces, each once",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ML"]\npaths = ["a/**"]\n',
            "namespaces are Kubernetes namespaces",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml", "ml"]\npaths = ["a/**"]\n',
            "namespaces are Kubernetes namespaces, each once",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = [1]\n',
            "environment prod's paths are globs of the tree's files",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["a/\\u0007"]\n',
            "paths are globs",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["../a/**"]\n',
            "path '../a/**' is not a glob of the tree's files",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["/a/**"]\n',
            "is not a glob of the tree's files",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["a\\\\b"]\n',
            "is not a glob of the tree's files",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\nrenders = [""]\n',
            "renders are a chart's rendered files",
        ),
        # One namespace of one cluster is one environment: which plan an object is in would be a guess.
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml", "api"]\npaths = ["a/**"]\n[environments.prod2]\ncontext = "prod"\nnamespaces = ["api"]\npaths = ["b/**"]\n',
            "environments prod and prod2 both name context prod and namespace api",
        ),
    ],
)
def test_an_environment_table_keylineage_cannot_take_is_refused_with_why(tmp_path, table, said):
    (tmp_path / "space.toml").write_text(HEAD + table)
    with pytest.raises(ValueError, match=re.escape(said)):
        workspace.load(str(tmp_path / "space.toml"))


def test_two_environments_may_share_a_context_in_namespaces_of_their_own(tmp_path):
    (tmp_path / "space.toml").write_text(HEAD + '[environments.a]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["a/**"]\n[environments.b]\ncontext = "prod"\nnamespaces = ["api"]\npaths = ["b/**"]\n')  # fmt: skip
    assert [e.name for e in workspace.load(str(tmp_path / "space.toml")).environments] == ["a", "b"]
    many = "".join(f'[environments.e{n}]\ncontext = "c{n}"\nnamespaces = ["ml"]\npaths = ["a/**"]\n' for n in range(33))  # fmt: skip
    (tmp_path / "many.toml").write_text(HEAD + many)
    with pytest.raises(ValueError, match="at most 32"):
        workspace.load(str(tmp_path / "many.toml"))


# --- Which objects are an environment's ----------------------------------------------------------------


def test_an_object_is_an_environment_s_by_its_file_by_the_overlay_that_takes_it_in_or_by_its_render():
    prod = kubernetes.Scope("prod", ("overlays/prod/**",), frozenset({"0123456789ab"}))
    assert prod.takes("overlays/prod", ["base/es.yaml"])  # a base, in the overlay's unit
    assert prod.takes("base", ["overlays/prod/index.yaml"])  # its own file
    assert not prod.takes("overlays/dev", ["base/es.yaml"])
    assert not prod.takes("overlays/production", ["base/es.yaml"])
    # A chart's templates are the same files everywhere: its render tells which environment.
    assert prod.takes("charts/x", ["charts/x/templates/w.yaml#rendered:0123456789ab"])
    assert not prod.takes("overlays/prod", ["overlays/prod/w.yaml#rendered:ba9876543210"])
    assert kubernetes.Scope("root", ("*.yaml",)).takes(".", ["es.yaml"])


def test_each_environment_finds_only_what_its_overlay_deploys(tmp_path, capfd):
    graph, _ = _tree(tmp_path)
    document = json.loads(graph.read_text())
    scopes = {name: kubernetes.Scope(name, (f"overlays/{name}/**",)) for name in ("dev", "stage", "prod")}  # fmt: skip

    def found(name: str) -> tuple[list[str], list[str], list[str]]:
        return kubernetes.from_graph(document, "cred", "ml", scopes[name], [s for n, s in scopes.items() if n != name])  # fmt: skip

    legacy = "the ExternalSecret legacy (legacy/es.yaml:10, read in legacy) copies the credential, but no environment's paths take in its manifest, so no --env plan has it: add its path to the environment it is deployed to, or plan it with --context"  # fmt: skip
    assert found("dev") == (["pinecone"], ["Deployment/search"], [legacy])
    assert found("prod") == (["pinecone"], ["Deployment/search", "StatefulSet/index"], [legacy])
    # Without environments, every unit's objects are this plan's: as before.
    assert kubernetes.from_graph(document, "cred", "ml") == (["legacy", "pinecone"], ["Deployment/search", "StatefulSet/index"], [])  # fmt: skip


def test_a_workload_no_environment_takes_in_is_listed_with_where_it_is(tmp_path, capfd):
    graph, _ = _tree(tmp_path, TREE | {"extra/kustomization.yaml": "resources:\n  - ../base\n  - worker.yaml\n", "extra/worker.yaml": _reader("worker")})  # fmt: skip
    document = json.loads(graph.read_text())
    prod = kubernetes.Scope("prod", ("overlays/prod/**",))
    synced, restarted, not_handled = kubernetes.from_graph(document, "cred", "ml", prod, [kubernetes.Scope("dev", ("overlays/dev/**",)), kubernetes.Scope("stage", ("overlays/stage/**",))])  # fmt: skip
    assert (synced, restarted) == (["pinecone"], ["Deployment/search", "StatefulSet/index"])
    unmatched = [line.split(" copies")[0].split(" reads")[0] for line in not_handled]
    # The base, as the unlisted overlay takes it in, is listed too: its objects share the plan's names.
    assert unmatched == ["the ExternalSecret pinecone (base/es.yaml:10, read in extra)", "the ExternalSecret legacy (legacy/es.yaml:10, read in legacy)", "the Deployment search (base/search.yaml:11, read in extra)", "the Deployment worker (extra/worker.yaml:11, read in extra)"]  # fmt: skip


def test_a_shared_base_two_environments_name_is_in_both(tmp_path, capfd):
    graph, _ = _tree(tmp_path)
    document = json.loads(graph.read_text())
    both = [
        kubernetes.Scope("a", ("overlays/prod/**", "legacy/**")),
        kubernetes.Scope("b", ("legacy/**",)),
    ]
    assert kubernetes.from_graph(document, "cred", "ml", both[0], both[1:])[0] == [
        "legacy",
        "pinecone",
    ]
    assert kubernetes.from_graph(document, "cred", "ml", both[1], both[:1])[0] == ["legacy"]


# --- One plan each, in order ---------------------------------------------------------------------------


def test_env_writes_one_sealed_plan_per_environment_each_after_the_one_before(tmp_path, capfd):
    graph, space = _tree(tmp_path)
    out = tmp_path / "sync.json"
    code, printed, err = _plan(capfd, graph, space, "--env", "dev,stage,prod", "--out", str(out))
    assert code == 0, err
    plans = [json.loads((tmp_path / f"sync.{name}.json").read_text()) for name in ("dev", "stage", "prod")]  # fmt: skip
    assert not out.exists()
    inputs = [p["inputs"] for p in plans]
    assert [(i["env"], i["context"], i["namespace"]) for i in inputs] == [("dev", "kind-dev", "ml"), ("stage", "stage-eu", "ml"), ("prod", "prod", "ml")]  # fmt: skip
    assert "after" not in inputs[0]
    assert inputs[1]["after"] == plans[0]["hash"] and inputs[2]["after"] == plans[1]["hash"]
    assert inputs[2]["workloads"] == "Deployment/search, StatefulSet/index"
    assert inputs[0]["workloads"] == "Deployment/search"
    # Every command of a plan names its environment's context, and no other.
    for plan in plans:
        assert {c[1] for s in plan["steps"] for c in s["pipeline"] if c[1].startswith("--context=")} == {f"--context={plan['inputs']['context']}"}  # fmt: skip
    assert "Environment prod: context prod, namespace ml; plan 3 of 3.\n" in printed
    # Dev and stage still hold the old key in prod when they have run: retire after the last plan only.
    assert printed.count("Retire the old key only once the last plan of the chain (prod) has run to its end") == 2  # fmt: skip
    assert printed.count("Retire the old key only once this plan has run to its end") == 1
    assert f"It runs after the plan {plans[1]['hash']}: `rotate apply` refuses it until an apply log beside it shows that plan applied with every step ok." in printed  # fmt: skip
    assert [line.removeprefix("plan hash: ") for line in printed.splitlines() if line.startswith("plan hash: ")] == [p["hash"] for p in plans]  # fmt: skip


def test_an_environment_of_several_namespaces_gives_a_plan_each_and_namespace_narrows_it(tmp_path, capfd):  # fmt: skip
    graph, space = _tree(tmp_path, environments='[environments.prod]\ncontext = "prod"\nnamespaces = ["ml", "api"]\npaths = ["overlays/prod/**"]\n')  # fmt: skip
    code, _, err = _plan(capfd, graph, space, "--env", "prod", "--out", str(tmp_path / "sync"))
    # A manifest that states no namespace is in each plan's: here, both.
    assert code == 0, err
    ml, api = (json.loads((tmp_path / f"sync.prod.{n}.json").read_text()) for n in ("ml", "api"))
    assert (ml["inputs"]["namespace"], api["inputs"]["namespace"], api["inputs"]["after"]) == ("ml", "api", ml["hash"])  # fmt: skip
    code, _, err = _plan(capfd, graph, space, "--env", "prod", "--namespace", "api", "--out", str(tmp_path / "one.json"))  # fmt: skip
    assert code == 0, err
    one = json.loads((tmp_path / "one.prod.api.json").read_text())
    assert one["inputs"]["namespace"] == "api" and "after" not in one["inputs"]


@pytest.mark.parametrize(
    ("more", "said"),
    [
        (
            ["--env", "prod", "--context", "kind-dev"],
            "--context kind-dev is not environment prod's context, prod: give one of the two, or both the same",
        ),
        (
            ["--env", "qa"],
            "the workspace declares no environment 'qa'; it declares dev, stage, prod",
        ),
        (["--env", "dev,dev"], "--env names each environment once, in the order its plans run"),
        (["--env", "dev", "--namespace", "api"], "environment dev has no namespace api: it has ml"),
        (
            ["--env", "dev,prod", "--external-secret", "pinecone"],
            "named targets are one cluster's: with --external-secret or --workload, give one environment and one namespace",
        ),
    ],
)
def test_an_env_the_workspace_or_the_other_options_do_not_agree_with_is_refused(tmp_path, capfd, more, said):  # fmt: skip
    graph, space = _tree(tmp_path)
    code, _out, err = _plan(capfd, graph, space, *more, "--out", str(tmp_path / "sync.json"))
    assert code == 1 and said in err
    assert not list(tmp_path.glob("sync*.json"))


def test_env_and_workspace_come_together_and_a_context_that_agrees_is_taken(tmp_path, capfd):
    graph, space = _tree(tmp_path)
    code, _, err = _plan(capfd, graph, space, "--env", "prod", "--context", "prod")
    assert code == 0, err
    capfd.readouterr()
    assert main(["rotate", "plan", "kubernetes-sync", "--env", "prod", "--credential", "cred", "--graph", str(graph)]) == 1  # fmt: skip
    assert "--env names environments a workspace file declares: give --workspace FILE" in capfd.readouterr().err  # fmt: skip
    assert main(["rotate", "plan", "kubernetes-sync", "--context", "prod", "--namespace", "ml", "--external-secret", "x", "--workspace", str(space)]) == 1  # fmt: skip
    assert "--workspace is read for the environments it declares: give --env NAME" in capfd.readouterr().err  # fmt: skip


def test_a_chain_is_written_whole_or_not_at_all(tmp_path, capfd):
    # Prod has no ExternalSecret of the credential: no plan is written, the earlier ones neither.
    files = {k: v for k, v in TREE.items() if k != "overlays/prod/kustomization.yaml"} | {"overlays/prod/kustomization.yaml": "resources:\n  - index.yaml\n"}  # fmt: skip
    graph, space = _tree(tmp_path, files)
    code, _, err = _plan(capfd, graph, space, "--env", "dev,prod", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    assert code == 1 and "the graph shows no ExternalSecret in environment prod, namespace ml that copies cred: nothing for this plan to refresh; namespace ml is declared in environment prod: if the credential is not deployed there, remove it from the environment\n" in err  # fmt: skip
    assert not list(tmp_path.glob("sync*.json"))


def test_a_declared_namespace_with_nothing_in_it_is_named_as_why_the_chain_stops(tmp_path, capfd):
    # The base deploys to `ml` alone; stage also declares `ml2`, where nothing of the credential is.
    files = TREE | {"base/kustomization.yaml": "namespace: ml\n" + TREE["base/kustomization.yaml"]}
    stage = ENVIRONMENTS.replace('namespaces = ["ml"]\npaths = ["overlays/stage/**"]', 'namespaces = ["ml", "ml2"]\npaths = ["overlays/stage/**"]')  # fmt: skip
    graph, space = _tree(tmp_path, files, stage)
    code, _, err = _plan(capfd, graph, space, "--env", "dev,stage,prod", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    assert code == 1 and "namespace ml2 that copies cred: nothing for this plan to refresh; namespace ml2 is declared in environment stage: if the credential is not deployed there, remove it from the environment, or plan the others with --namespace\n" in err  # fmt: skip
    assert _plan(capfd, graph, space, "--env", "stage", "--namespace", "ml")[0] == 0


def test_a_plan_before_the_last_names_the_last_and_its_namespace_when_it_has_several(tmp_path, capfd):  # fmt: skip
    graph, space = _tree(tmp_path, TREE, ENVIRONMENTS.replace('namespaces = ["ml"]\npaths = ["overlays/prod/**"]', 'namespaces = ["ml", "ml3"]\npaths = ["overlays/prod/**"]'))  # fmt: skip
    code, printed, err = _plan(capfd, graph, space, "--env", "dev,prod")
    assert code == 0, err
    assert printed.count("Retire the old key only once the last plan of the chain (prod, namespace ml3) has run to its end") == 2  # fmt: skip


def test_an_overlay_s_namespace_is_the_one_its_environment_plans(tmp_path, capfd):
    files = TREE | {"overlays/prod/kustomization.yaml": "namespace: ml-prod\nresources:\n  - ../../base\n  - index.yaml\n"}  # fmt: skip
    graph, space = _tree(tmp_path, files, ENVIRONMENTS.replace('namespaces = ["ml"]\npaths = ["overlays/prod/**"]', 'namespaces = ["ml-prod"]\npaths = ["overlays/prod/**"]'))  # fmt: skip
    code, _, err = _plan(capfd, graph, space, "--env", "dev,prod", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    assert code == 0, err
    prod = json.loads((tmp_path / "sync.prod.json").read_text())["inputs"]
    assert (prod["namespace"], prod["external_secrets"], prod["workloads"]) == ("ml-prod", "pinecone", "Deployment/search, StatefulSet/index")  # fmt: skip
    assert not any(key.startswith("not_handled_") and "namespace" in value for key, value in prod.items())  # fmt: skip


def test_what_the_scan_could_not_read_is_listed_only_in_the_plans_of_its_environment(tmp_path, capfd):  # fmt: skip
    files = TREE | {"overlays/stage/kustomization.yaml": "resources:\n  - ../../base\n  - https://github.com/example/infra//base?ref=v1\n", "overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n  - index.yaml\npatches:\n  - path: patch.yaml\n"}  # fmt: skip
    graph, space = _tree(tmp_path, files)
    for env, mine, theirs in (("dev", [], ["remote", "patches"]), ("stage", ["remote"], ["patches"]), ("prod", ["patches"], ["remote"])):  # fmt: skip
        code, _, err = _plan(
            capfd, graph, space, "--env", env, "--out", str(tmp_path / "sync.json")
        )
        assert code == 0, err
        lines = " ".join(v for k, v in json.loads((tmp_path / f"sync.{env}.json").read_text())["inputs"].items() if k.startswith("not_handled_"))  # fmt: skip
        assert all(word in lines for word in mine) and not any(word in lines for word in theirs), (env, lines)  # fmt: skip


def test_a_render_is_its_environment_s_by_its_file(tmp_path, capfd, monkeypatch):
    chart = {"charts/api/Chart.yaml": "apiVersion: v2\nname: api\nversion: 1.0.0\n", "charts/api/templates/es.yaml": "{{ if .Values.on }}\n" + _es("pinecone") + "{{ end }}\n"}  # fmt: skip
    render = "---\n# Source: api/templates/es.yaml\n" + _es("pinecone") + "---\n# Source: api/templates/es.yaml\n" + STORE  # fmt: skip
    for name, text in chart.items():
        (tmp_path / "tree" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "tree" / name).write_text(text)
    (tmp_path / "prod.yaml").write_text(render)
    (tmp_path / "dev.yaml").write_text(render.replace("api_key", "api_key ") + "\n")
    copies = tmp_path / "copies.toml"
    copies.write_text(
        '[copies]\ncred = ["vault:[secret]ml/pinecone#api_key", "aws-sm:prod/pinecone"]\n'
    )
    graph = tmp_path / "graph.json"
    assert main(["scan", str(tmp_path / "tree"), "--copies", str(copies), "--rendered", f"charts/api={tmp_path / 'prod.yaml'}", "--json", str(graph)]) == 0  # fmt: skip
    space = tmp_path / "keylineage.toml"
    space.write_text(HEAD + '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\nrenders = ["prod.yaml"]\n[environments.dev]\ncontext = "dev"\nnamespaces = ["ml"]\nrenders = ["dev.yaml"]\n')  # fmt: skip
    code, _, err = _plan(capfd, graph, space, "--env", "prod", "--out", str(tmp_path / "sync.json"))
    assert code == 0, err
    assert json.loads((tmp_path / "sync.prod.json").read_text())["inputs"]["external_secrets"] == "pinecone"  # fmt: skip
    monkeypatch.setattr(rendered, "MAX_BYTES", 10)
    code, _, err = _plan(capfd, graph, space, "--env", "prod")
    assert code == 1 and "prod.yaml is larger than a render can be" in err
    monkeypatch.undo()
    code, _, err = _plan(capfd, graph, space, "--env", "dev")
    assert code == 1 and "the graph shows no ExternalSecret in environment dev" in err
    # One scan reads one render of a chart: each environment is found in a graph of its own, in one chain.
    dev_graph = tmp_path / "graph.dev.json"
    assert main(["scan", str(tmp_path / "tree"), "--copies", str(copies), "--rendered", f"charts/api={tmp_path / 'dev.yaml'}", "--json", str(dev_graph)]) == 0  # fmt: skip
    plan = ["rotate", "plan", "kubernetes-sync", "--credential", "cred", "--workspace", str(space), "--env", "dev,prod"]  # fmt: skip
    for graphs in ([f"--graph=dev={dev_graph}", f"--graph=prod={graph}"], [f"--graph=dev={dev_graph}", f"--graph={graph}"]):  # fmt: skip
        capfd.readouterr()
        assert main([*plan, *graphs, "--out", str(tmp_path / "chain.json")]) == 0, capfd.readouterr().err  # fmt: skip
        dev, prod = (
            json.loads((tmp_path / f"chain.{n}.json").read_text()) for n in ("dev", "prod")
        )
        assert (dev["inputs"]["external_secrets"], prod["inputs"]["after"]) == ("pinecone", dev["hash"])  # fmt: skip
    for graphs, said in (
        (
            [f"--graph=dev={dev_graph}", f"--graph=dev={graph}"],
            "--graph is given twice for environment dev: give it once",
        ),
        (
            [f"--graph={graph}", f"--graph={dev_graph}"],
            "--graph is given twice for every environment: give it once",
        ),
        (
            [f"--graph=dev={dev_graph}"],
            "--credential finds what each environment reads in a graph: give --graph FILE, or --graph prod=FILE",
        ),
    ):
        capfd.readouterr()
        assert main([*plan, *graphs]) == 1
        assert said in capfd.readouterr().err
    capfd.readouterr()
    assert main([*plan[:-1], "dev", f"--graph=prod={graph}", f"--graph=dev={dev_graph}"]) == 1
    assert f"--graph prod={graph} is for environment prod, which --env does not plan" in capfd.readouterr().err  # fmt: skip
    for recipe in (
        ["kubernetes-sync", "--context", "prod", "--namespace", "ml"],
        ["pinecone-api-key"],
    ):
        assert main(["rotate", "plan", *recipe, "--credential", "cred", "--graph", str(graph), "--graph", str(dev_graph)]) == 1  # fmt: skip
        assert "--graph is given once: only with --env, once for each environment as --graph ENV=FILE" in capfd.readouterr().err  # fmt: skip


# --- `rotate apply` runs a plan only after the one before it ---------------------------------------------


def _apply(capfd, plan: Path) -> tuple[int, str]:
    capfd.readouterr()
    code = main(["rotate", "apply", str(plan), "--approve", json.loads(plan.read_text())["hash"]])
    return code, capfd.readouterr().err


def _fresh(k8s: dict) -> None:
    # Another cluster, as the stand-in has one: the ExternalSecret has not seen this plan's annotation.
    k8s["external_secrets"]["pinecone"] |= {
        "annotations": {},
        "seen": {},
        "lag": 0,
        "synced": "1-0000",
    }
    k8s["contexts"] = ["kind-dev", "stage-eu", "prod"]


def test_a_later_plan_is_applied_only_once_the_one_before_it_was_every_step_ok(tools, tmp_path, capfd):  # noqa: F811  # fmt: skip
    graph, space = _tree(tmp_path)
    change(tools, _fresh)
    assert _plan(capfd, graph, space, "--env", "dev,stage", "--sync-timeout", "3", "--rollout-timeout", "3", "--out", str(tmp_path / "sync.json"))[0] == 0  # fmt: skip
    dev, stage = tmp_path / "sync.dev.json", tmp_path / "sync.stage.json"
    code, err = _apply(capfd, stage)
    dev_hash = json.loads(dev.read_text())["hash"]
    assert code == 1 and f"this plan runs after the plan {dev_hash}, and no apply log in {tmp_path} shows that plan applied with every step ok" in err  # fmt: skip
    assert not (tmp_path / "sync.stage.json.log").exists()
    # A check changes nothing, so it is not held back.
    capfd.readouterr()
    assert main(["rotate", "check", str(stage)]) == 0
    code, err = _apply(capfd, dev)
    assert code == 0, err
    change(tools, _fresh)
    code, err = _apply(capfd, stage)
    assert code == 0, err
    stage_hash = json.loads(stage.read_text())["hash"]
    assert rotate_run.applied(stage_hash, str(tmp_path))
    assert held(tools)["k8s"]["external_secrets"]["pinecone"]["annotations"]


def test_a_plan_before_that_failed_or_another_plan_s_log_does_not_let_a_later_one_run(tools, tmp_path, capfd):  # noqa: F811  # fmt: skip
    graph, space = _tree(tmp_path)
    change(tools, _fresh)
    change(tools, lambda k8s: k8s["workloads"]["deployment/search"].update(fails=True))
    assert _plan(capfd, graph, space, "--env", "dev,stage", "--sync-timeout", "3", "--rollout-timeout", "3", "--out", str(tmp_path / "sync.json"))[0] == 0  # fmt: skip
    dev, stage = tmp_path / "sync.dev.json", tmp_path / "sync.stage.json"
    assert _apply(capfd, dev)[0] == 1  # its rollout failed
    code, err = _apply(capfd, stage)
    assert code == 1 and "shows that plan applied with every step ok" in err
    # A log of another plan, every step ok, is not this one's.
    other = json.loads(dev.read_text()) | {"hash": "0" * 64}
    (tmp_path / "other.json.log").write_text("".join(json.dumps({"at": "t", "plan": other["hash"], "run": "apply", "step": s["id"], "status": "ok"}) + "\n" for s in other["steps"]))  # fmt: skip
    assert _apply(capfd, stage)[0] == 1


def test_what_an_apply_log_shows(tmp_path):
    plan = "a" * 64

    def line(**fields) -> str:
        return json.dumps({"at": "2026-12-05T00:00:00Z", "plan": plan, "run": "apply", "step": "s", "status": "ok"} | fields) + "\n"  # fmt: skip

    log = tmp_path / "p.json.log"
    log.write_text(line(run="check") + "not json\n" + "[1]\n" + line(plan="b" * 64))
    assert not rotate_run.applied(plan, str(tmp_path))
    log.write_text(line() + line(status="failed"))
    assert not rotate_run.applied(plan, str(tmp_path))
    # A later run, at another time, that ran every step ok.
    log.write_text(line() + line(status="failed") + line(at="2026-12-05T00:01:00Z"))
    assert rotate_run.applied(plan, str(tmp_path))
    # Only a plain file: a directory named as a log, or one too large, shows nothing.
    log.unlink()
    (tmp_path / "dir.log").mkdir()
    assert not rotate_run.applied(plan, str(tmp_path))
    (tmp_path / "big.log").write_text(line() + " " * rotate_run.MAX_LOG_BYTES)
    assert not rotate_run.applied(plan, str(tmp_path))
    (tmp_path / "ok.txt").write_text(line())
    assert not rotate_run.applied(plan, str(tmp_path))
    (tmp_path / "ok.log").write_text(line())
    assert rotate_run.applied(plan, str(tmp_path))
    # A log it cannot read shows nothing either.
    os.chmod(tmp_path / "ok.log", 0)
    try:
        assert not rotate_run.applied(plan, str(tmp_path))
    finally:
        os.chmod(tmp_path / "ok.log", 0o600)


# --- What a plan of an environment holds, and what every other plan keeps ----------------------------------


def test_env_and_after_are_inputs_of_a_plan_of_an_environment_only():
    options = {"context": "prod", "namespace": "ml", "external_secret": ["pinecone"], "force_sync": "keylineage-20261204T120000Z"}  # fmt: skip

    plain = recipes.build("kubernetes-sync", "sync", options)
    assert not {"env", "after"} & dict(plain.inputs).keys()
    assert recipes.build("kubernetes-sync", "sync", options | {"env": "", "after": ""}).hash == plain.hash  # fmt: skip
    env = recipes.build("kubernetes-sync", "sync", options | {"env": "prod", "after": "f" * 64})
    assert (dict(env.inputs)["env"], dict(env.inputs)["after"]) == ("prod", "f" * 64)
    for wrong, said in (({"env": "Prod"}, "Prod is not an environment's name"), ({"after": "f" * 64}, "only in a plan of an environment"), ({"env": "prod", "after": "f" * 63}, "a plan runs after another by its hash")):  # fmt: skip
        with pytest.raises(PlanError, match=re.escape(said)):
            recipes.build("kubernetes-sync", "sync", options | wrong)
