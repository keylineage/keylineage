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
import shutil
import time
from pathlib import Path

import pytest
from test_rotate_kubernetes import change, held, tools  # noqa: F401

from keylineage import cli, rendered, walk, workspace
from keylineage.cli import main
from keylineage.model import Note
from keylineage.rotate import kubernetes, recipes
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import PlanError
from keylineage.scan import scan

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
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["k8s/**\\ufe0f"]\n',
            "environment prod's paths: an entry holds a control, invisible or format character (U+FE0F): remove it",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["../a/**"]\n',
            "path '../a/**' is not a glob of the tree's files",
        ),
        (
            '[environments.edge]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["/a/**"]\n',
            "is not a glob of the tree's files: a path down from its top, as overlays/edge/**",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["a\\\\b"]\n',
            "is not a glob of the tree's files",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\nrenders = [""]\n',
            "renders are a chart's rendered files",
        ),
        # A glob of every file takes in every other environment's manifests.
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["**"]\n',
            "environment prod's path '**' takes in every file of the tree, every other environment's too: name the manifests deployed there, as overlays/prod/**",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["*/**"]\n',
            "takes in every file",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["*"]\n',
            "path '*' takes in every top-level file and folder of the tree, every other",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["*/*"]\n',
            "takes in every file and folder 1 down in the tree",
        ),
        # A render is a file down from the workspace file's directory.
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\nrenders = ["/etc/hosts"]\n',
            "environment prod's render '/etc/hosts' is not a file down from the workspace file's directory",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\nrenders = ["r/../../x.yaml"]\n',
            "is not a file down from",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\nrenders = ["r\\\\x.yaml"]\n',
            "is not a file down from",
        ),
        # Namespaces as a table: each namespace's own globs.
        (
            '[environments.prod]\ncontext = "prod"\n[environments.prod.namespaces]\nml = "overlays/**"\n',
            "environment prod's namespaces.ml are globs of the tree's files, each once",
        ),
        (
            '[environments.prod]\ncontext = "prod"\n[environments.prod.namespaces]\nML = []\n',
            "namespaces are Kubernetes namespaces",
        ),
        (
            '[environments.prod]\ncontext = "prod"\n[environments.prod.namespaces]\nml = ["../a/**"]\n',
            "path '../a/**' is not a glob",
        ),
        (
            '[environments.prod]\ncontext = "prod"\n[environments.prod.namespaces]\nml = ["**"]\n',
            "takes in every file",
        ),
        (
            '[environments.prod]\ncontext = "prod"\n[environments.prod.namespaces]\nml = []\n',
            "names its namespaces, and its manifests",
        ),
        (
            '[environments.prod]\ncontext = "prod"\nnamespaces = {}\npaths = ["a/**"]\n',
            "namespaces are Kubernetes namespaces",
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
    # The base states no namespace; one ExternalSecret of prod's overlay states `api`.
    api = STORE.replace("{name: vault}", "{name: vault, namespace: api}") + "---\n" + _es("pinecone-api").replace("  name: pinecone-api\n", "  name: pinecone-api\n  namespace: api\n")  # fmt: skip
    files = TREE | {"overlays/prod/api.yaml": api, "overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n  - index.yaml\n  - api.yaml\n"}  # fmt: skip
    listed = '[environments.prod]\ncontext = "prod"\nnamespaces = ["ml", "api"]\npaths = ["overlays/prod/**"]\n'
    graph, space = _tree(tmp_path, files, listed)
    # What states no namespace is in neither plan: which of the two it is deployed to is not known.
    # The environment holds it all the same: no plan is made, and what it holds is said.
    code, printed, err = _plan(
        capfd, graph, space, "--env", "prod", "--out", str(tmp_path / "sync")
    )
    assert code == 1 and not list(tmp_path.glob("sync*"))
    assert "keylineage: not handled in environment prod: the ExternalSecret pinecone (base/es.yaml:10, read in overlays/prod) copies the credential, but states no namespace, and environment prod has several: map its manifest under [environments.prod.namespaces], or state its namespace\n" in err  # fmt: skip
    assert err.endswith("keylineage: environment prod has namespaces ml, api, and objects of cred that state none (listed above): map their manifests under [environments.prod.namespaces], or state their namespace\n")  # fmt: skip
    # In a chain, the whole chain is refused: never a chain that leaves out an environment holding the old key.
    space.write_text(HEAD + ENVIRONMENTS.split("[environments.stage]")[0] + listed)
    code, printed, err = _plan(
        capfd, graph, space, "--env", "dev,prod", "--out", str(tmp_path / "sync")
    )
    assert code == 1 and not list(tmp_path.glob("sync*")) and "Environment" not in printed
    assert err.endswith("keylineage: environment prod has namespaces ml, api, and objects of cred that state none (listed above): map their manifests under [environments.prod.namespaces], or state their namespace\n")  # fmt: skip
    # Narrowed to the namespace that states its own, the plan is made.
    space.write_text(HEAD + listed)
    code, _, err = _plan(capfd, graph, space, "--env", "prod", "--namespace", "api", "--out", str(tmp_path / "sync"))  # fmt: skip
    assert code == 0, err
    only = json.loads((tmp_path / "sync.prod.api.json").read_text())["inputs"]
    assert only["external_secrets"] == "pinecone-api" and "after" not in only
    # Mapped, it is in its namespace's plan alone; the other plan does not list it.
    mapped = '[environments.prod]\ncontext = "prod"\n[environments.prod.namespaces]\nml = ["overlays/prod/**"]\napi = []\n'  # fmt: skip
    space.write_text(HEAD + mapped)
    code, _, err = _plan(capfd, graph, space, "--env", "prod", "--out", str(tmp_path / "map"))
    assert code == 0, err
    ml, api = (json.loads((tmp_path / f"map.prod.{n}.json").read_text()) for n in ("ml", "api"))
    assert (ml["inputs"]["namespace"], api["inputs"]["namespace"], api["inputs"]["after"]) == ("ml", "api", ml["hash"])  # fmt: skip
    assert (ml["inputs"]["external_secrets"], api["inputs"]["external_secrets"]) == ("pinecone", "pinecone-api")  # fmt: skip
    # Neither lists prod's own objects: the other namespace's are the other plan's.
    for plan in (ml, api):
        lines = [v for k, v in plan["inputs"].items() if k.startswith("not_handled_")]
        assert lines and not any("overlays/prod" in line or "pinecone-api" in line for line in lines), lines  # fmt: skip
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
    code, printed, err = _plan(capfd, graph, space, "--env", "dev,prod", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    assert code == 1 and printed == "" and not list(tmp_path.glob("sync*.json"))
    assert err.endswith("keylineage: environment prod gets no plan: the graph shows no ExternalSecret that copies cred in namespace ml (what it does not plan is listed above): check that its paths take in its manifests; or refresh it by hand and leave prod out with --env dev\n")  # fmt: skip
    # Alone, the same; and what it lists is said.
    code, _, err = _plan(capfd, graph, space, "--env", "prod")
    assert code == 1 and err.endswith("keylineage: environment prod gets no plan: the graph shows no ExternalSecret that copies cred in namespace ml (what it does not plan is listed above): check that its paths take in its manifests; or refresh it by hand\n")  # fmt: skip
    assert "keylineage: not handled in environment prod: " in err
    # The first environment of the chain to get none is named.
    files = files | {"overlays/stage/kustomization.yaml": "resources: []\n"}
    graph, space = _tree(tmp_path, files)
    code, _, err = _plan(capfd, graph, space, "--env", "stage,prod")
    assert code == 1 and "keylineage: environment stage gets no plan: " in err and "; or refresh it by hand and leave stage out with --env prod\n" in err  # fmt: skip
    # A link where a plan goes is refused before any plan is written: the file it names is left as it was.
    for old in tmp_path.glob("sync*.json"):
        old.unlink()
    victim = tmp_path / "victim.txt"
    victim.write_text("precious\n")
    os.symlink(victim, tmp_path / "sync.stage.json")
    graph, space = _tree(tmp_path)
    code, _, err = _plan(capfd, graph, space, "--env", "dev,stage", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    assert code == 1 and f"{tmp_path / 'sync.stage.json'} is there and is not a regular file: nothing is written" in err  # fmt: skip
    assert victim.read_text() == "precious\n" and not (tmp_path / "sync.dev.json").exists()
    assert not list(tmp_path.glob(".sync*"))


def test_a_declared_namespace_with_nothing_in_it_is_left_out_of_the_chain_with_a_line(tmp_path, capfd):  # fmt: skip
    # The base deploys to `ml` alone; stage also declares `ml2`, where nothing of the credential is.
    files = TREE | {"base/kustomization.yaml": "namespace: ml\n" + TREE["base/kustomization.yaml"]}
    stage = ENVIRONMENTS.replace('namespaces = ["ml"]\npaths = ["overlays/stage/**"]', 'namespaces = ["ml", "ml2"]\npaths = ["overlays/stage/**"]')  # fmt: skip
    graph, space = _tree(tmp_path, files, stage)
    code, printed, err = _plan(capfd, graph, space, "--env", "dev,stage,prod", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    assert code == 0, err
    assert printed.startswith("Environment stage, namespace ml2: the graph shows nothing there that copies cred, so no plan is made for it.\n")  # fmt: skip
    stage_ml, prod = (json.loads((tmp_path / n).read_text()) for n in ("sync.stage.ml.json", "sync.prod.json"))  # fmt: skip
    assert prod["inputs"]["after"] == stage_ml["hash"] and not (tmp_path / "sync.stage.ml2.json").exists()  # fmt: skip
    assert "Environment prod: context prod, namespace ml; plan 3 of 3.\n" in printed


def test_a_plan_before_the_last_names_the_last_and_its_namespace_when_it_has_several(tmp_path, capfd):  # fmt: skip
    files = TREE | {"base/kustomization.yaml": "namespace: ml\n" + TREE["base/kustomization.yaml"]}
    graph, space = _tree(tmp_path, files, ENVIRONMENTS.replace('namespaces = ["ml"]\npaths = ["overlays/prod/**"]', 'namespaces = ["ml3", "ml"]\npaths = ["overlays/prod/**"]'))  # fmt: skip
    code, printed, err = _plan(capfd, graph, space, "--env", "dev,prod")
    assert code == 0, err
    # Prod's `ml3` has nothing of the credential: the last plan made is prod's `ml`.
    assert printed.count("Retire the old key only once the last plan of the chain (prod, namespace ml) has run to its end") == 1  # fmt: skip
    assert printed.count("Retire the old key only once this plan has run to its end") == 1
    # A typo in its paths: neither namespace gets a plan, and the whole chain is refused, naming both.
    space.write_text(space.read_text().replace('paths = ["overlays/prod/**"]', 'paths = ["overlay/prod/**"]'))  # fmt: skip
    code, printed, err = _plan(capfd, graph, space, "--env", "dev,prod")
    assert code == 1 and printed == ""
    assert "keylineage: environment prod gets no plan: the graph shows no ExternalSecret that copies cred in namespaces ml3, ml (what it does not plan is listed above)" in err  # fmt: skip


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
    assert (
        code == 1 and "environment prod's renders: prod.yaml is larger than a render can be" in err
    )
    monkeypatch.undo()
    # A graph scanned with another render than the one an environment deploys is not that environment's.
    code, _, err = _plan(capfd, graph, space, "--env", "dev")
    assert code == 1 and f"environment dev deploys dev.yaml, which {graph} was not scanned with: scan with --rendered CHART=FILE for that render, and plan from that graph" in err  # fmt: skip
    code, _, err = _plan(capfd, graph, space, "--env", "prod,dev")
    assert code == 1 and "environment dev deploys dev.yaml" in err and not list(tmp_path.glob("sync.dev*"))  # fmt: skip
    # A render that cannot be read is named by its environment, whichever environments are planned.
    (tmp_path / "dev.yaml").rename(tmp_path / "gone.yaml")
    code, _, err = _plan(capfd, graph, space, "--env", "prod")
    assert code == 1 and "environment dev's renders: dev.yaml cannot be read (No such file or directory)" in err  # fmt: skip
    os.symlink(tmp_path / "gone.yaml", tmp_path / "dev.yaml")
    code, _, err = _plan(capfd, graph, space, "--env", "prod")
    assert code == 1 and "environment dev's renders: dev.yaml cannot be read (it is a link, which is not followed: name the file itself)" in err  # fmt: skip
    (tmp_path / "dev.yaml").unlink()
    (tmp_path / "gone.yaml").rename(tmp_path / "dev.yaml")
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


def test_what_an_apply_log_shows(tmp_path, monkeypatch):
    plan = "a" * 64
    (tmp_path / "p.json").write_text(
        json.dumps({"hash": plan, "steps": [{"id": "s"}, {"id": "t"}]})
    )

    def line(**fields) -> str:
        return json.dumps({"at": "2026-12-05T00:00:00Z", "plan": plan, "run": "apply", "step": "s", "status": "ok"} | fields) + "\n"  # fmt: skip

    def run(at: str = "2026-12-05T00:00:00Z", **fields) -> str:
        return line(at=at, **fields) + line(at=at, step="t", **fields)

    log = tmp_path / "p.json.log"
    log.write_text(run(run="check") + "not json\n" + "[1]\n" + run(plan="b" * 64))
    assert rotate_run.applied(plan, str(tmp_path)) == (False, [])
    log.write_text(run() + line(step="t", status="failed"))
    assert not rotate_run.applied(plan, str(tmp_path))[0]
    # A run cut short, with no line for a step, did not run it.
    log.write_text(line(at="2026-12-05T00:02:00Z"))
    assert not rotate_run.applied(plan, str(tmp_path))[0]
    # A later run, at another time, that ran every step ok.
    log.write_text(run() + line(step="t", status="failed") + run(at="2026-12-05T00:01:00Z"))
    assert rotate_run.applied(plan, str(tmp_path))[0]
    # Runs in one second are told apart by their id.
    log.write_text(run(run_id="1") + line(run_id="2", status="failed") + line(run_id="2", step="t"))
    assert rotate_run.applied(plan, str(tmp_path))[0]
    log.write_text(line(run_id="1") + line(run_id="2", step="t"))
    assert not rotate_run.applied(plan, str(tmp_path))[0]
    # Only the log beside the plan of that hash: not one beside no plan, another plan, or a link.
    log.write_text(run())
    for name in ("q.json.log", "p.log", "other.log"):
        (tmp_path / name).write_text(run())
    log.unlink()
    assert not rotate_run.applied(plan, str(tmp_path))[0]
    (tmp_path / "q.json").write_text(json.dumps({"hash": "b" * 64, "steps": [{"id": "s"}]}))
    assert not rotate_run.applied(plan, str(tmp_path))[0]
    os.symlink(tmp_path / "p.json", tmp_path / "r.json")
    (tmp_path / "r.json.log").write_text(run())
    assert not rotate_run.applied(plan, str(tmp_path))[0]
    (tmp_path / "r.json.log").unlink()
    os.symlink(tmp_path / "q.json.log", log)
    assert rotate_run.applied(plan, str(tmp_path)) == (False, ["p.json.log, which cannot be read"])
    log.unlink()
    log.mkdir()
    assert rotate_run.applied(plan, str(tmp_path)) == (False, ["p.json.log, which cannot be read"])
    log.rmdir()
    log.write_text(run() + " " * rotate_run.MAX_LOG_BYTES)
    assert rotate_run.applied(plan, str(tmp_path)) == (False, ["p.json.log, which is larger than 16 MiB"])  # fmt: skip
    log.write_text(run())
    assert rotate_run.applied(plan, str(tmp_path)) == (True, [])
    # A log it cannot read shows nothing either.
    os.chmod(log, 0)
    try:
        assert rotate_run.applied(plan, str(tmp_path)) == (False, ["p.json.log, which cannot be read"])  # fmt: skip
    finally:
        os.chmod(log, 0o600)
    # Only so many logs of the plan are read, and the refusal says the rest were not.
    (tmp_path / "o.json").write_text((tmp_path / "p.json").read_text())
    (tmp_path / "o.json.log").write_text(line())
    monkeypatch.setattr(rotate_run, "MAX_LOGS", 1)
    assert rotate_run.applied(plan, str(tmp_path)) == (False, ["its logs past the first 1"])
    # A plan beside a log that cannot be read as one is named: it may be the plan that ran.
    monkeypatch.setattr(rotate_run, "MAX_LOGS", 256)
    for steps in ([], "s"):
        (tmp_path / "o.json").write_text(json.dumps({"hash": plan, "steps": steps}))
        assert rotate_run.applied(plan, str(tmp_path)) == (True, ["o.json, which holds that plan's hash and no steps"])  # fmt: skip
    log.unlink()
    for text, why in (
        (json.dumps({"hash": plan, "steps": [{"id": "s"}], "pad": " " * rotate_run.MAX_PLAN_BYTES}), "o.json, which is larger than 1 MiB"),
        ("{not json", "o.json, which is not a plan"),
    ):  # fmt: skip
        (tmp_path / "o.json").write_text(text)
        assert rotate_run.applied(plan, str(tmp_path)) == (False, [why])
    # Another plan beside a log is passed over; when none is the plan, that is said. A linked plan is named.
    moved = f"no plan file with hash {plan} sits beside a log here (moved, renamed or remade?): keep each plan beside its log"  # fmt: skip
    (tmp_path / "o.json").write_text(json.dumps({"hash": "b" * 64, "steps": [{"id": "s"}]}))
    assert rotate_run.applied(plan, str(tmp_path)) == (False, [moved])
    for name in tmp_path.glob("*.log"):
        name.unlink()
    assert rotate_run.applied(plan, str(tmp_path)) == (False, [])
    (tmp_path / "o.log").write_text(line())
    assert rotate_run.applied(plan, str(tmp_path)) == (False, [moved])
    (tmp_path / "o.json.log").write_text(line())
    (tmp_path / "o.json").unlink()
    os.symlink(tmp_path / "p.json", tmp_path / "o.json")
    assert rotate_run.applied(plan, str(tmp_path)) == (False, ["o.json, which cannot be read"])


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


# --- Review of #18: placement, bounds, renames, the log, the other recipes --------------------------------


def test_a_namespace_table_gives_each_namespace_its_own_globs(tmp_path):
    (tmp_path / "space.toml").write_text(HEAD + '[environments.prod]\ncontext = "prod"\npaths = ["shared/**"]\n[environments.prod.namespaces]\nml = ["overlays/prod-ml/**"]\nweb = ["overlays/prod-web/**", "web/*.yaml"]\n')  # fmt: skip
    (prod,) = workspace.load(str(tmp_path / "space.toml")).environments
    assert (prod.namespaces, prod.paths) == (("ml", "web"), ("shared/**",))
    assert (prod.globs("ml"), prod.globs("web"), prod.globs("api")) == (("overlays/prod-ml/**",), ("overlays/prod-web/**", "web/*.yaml"), ())  # fmt: skip
    (tmp_path / "list.toml").write_text(HEAD + ENVIRONMENTS)
    assert workspace.load(str(tmp_path / "list.toml")).environments[0].globs("ml") == ()


def test_two_environments_whose_different_globs_take_in_one_overlay_are_refused(tmp_path, capfd):
    broad = ENVIRONMENTS.replace('paths = ["overlays/dev/**"]', 'paths = ["overlays/**"]')
    graph, space = _tree(tmp_path, TREE, broad)
    code, _, err = _plan(capfd, graph, space, "--env", "dev", "--out", str(tmp_path / "sync.json"))
    assert code == 1 and "environments dev and prod both take in the ExternalSecret pinecone (base/es.yaml:10, read in overlays/prod), by different globs (dev's 'overlays/**', prod's 'overlays/prod/**'): each object is deployed where one environment's paths say; narrow the broader glob, or name a folder both deploy by the same glob in each\n" in err  # fmt: skip
    assert not list(tmp_path.glob("sync*"))
    # Globs that match files, not folders, and a glob naming another's file, are refused alike.
    devonly = TREE | {"overlays/dev/devonly.yaml": _reader("dev-only"), "overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n  - devonly.yaml\n"}  # fmt: skip
    for prod in ('["**/*.yaml"]', '["overlays/prod/**", "overlays/dev/devonly.yaml"]'):
        graph, space = _tree(tmp_path, devonly, ENVIRONMENTS.replace('paths = ["overlays/prod/**"]', f"paths = {prod}"))  # fmt: skip
        code, _, err = _plan(capfd, graph, space, "--env", "prod")
        assert code == 1 and "both take in " in err and "by different globs" in err, err
    graph, space = _tree(tmp_path, devonly, ENVIRONMENTS.replace('paths = ["overlays/prod/**"]', 'paths = ["overlays/prod/**", "overlays/dev/devonly.yaml"]'))  # fmt: skip
    code, _, err = _plan(capfd, graph, space, "--env", "prod")
    assert "environments dev and prod both take in the Deployment dev-only (overlays/dev/devonly.yaml:11, read in overlays/dev)" in err  # fmt: skip


def test_a_plain_folder_two_environments_name_by_the_same_glob_is_in_both_plans(tmp_path, capfd):
    # `shared/` holds no kustomization: its manifests are applied to stage's cluster and prod's alike.
    files = TREE | {"shared/worker.yaml": _reader("worker")}
    envs = ENVIRONMENTS.replace('paths = ["overlays/stage/**"]', 'paths = ["overlays/stage/**", "shared/**"]').replace('paths = ["overlays/prod/**"]', 'paths = ["overlays/prod/**", "shared/**"]')  # fmt: skip
    graph, space = _tree(tmp_path, files, envs)
    code, _, err = _plan(capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    assert code == 0, err
    for env, other in (("stage", "prod"), ("prod", "stage")):
        inputs = json.loads((tmp_path / f"sync.{env}.json").read_text())["inputs"]
        assert "Deployment/worker" in inputs["workloads"]
        assert [v for k, v in sorted(inputs.items()) if k.startswith("shared_")] == [f"the Deployment worker (shared/worker.yaml:11) is in environment {other}'s plan too: their paths both take it in"]  # fmt: skip
    # Named by different globs, it is refused: one may be broader than meant.
    graph, space = _tree(tmp_path, files, envs.replace('"overlays/prod/**", "shared/**"', '"overlays/prod/**", "shared/*.yaml"'))  # fmt: skip
    code, _, err = _plan(capfd, graph, space, "--env", "stage,prod")
    assert code == 1 and "by different globs (stage's 'shared/**', prod's 'shared/*.yaml')" in err


def test_a_render_two_environments_declare_is_theirs_alike_whatever_their_paths():
    edge = {"src": "k8s-secret:charts/x:_/s#k", "dst": "vault:[secret]a#b", "kind": "synced-from", "attrs": {"external_secret": "e"}, "evidence": [{"file": "charts/x/templates/es.yaml#rendered:0123456789ab", "line": 3}]}  # fmt: skip
    document = {"nodes": [{"id": "k8s-secret:charts/x:_/s#k", "attrs": {"unit": "charts/x"}}], "edges": [edge]}  # fmt: skip
    scopes = [kubernetes.Scope("a", ("a/**",), frozenset({"0123456789ab"})), kubernetes.Scope("b", (), frozenset({"0123456789ab"}))]  # fmt: skip
    assert kubernetes.overlapping(document, scopes) == ""
    # Its file is a chart's template, which globs that differ may both match: the render decides.
    broad = [kubernetes.Scope("a", ("charts/**",), frozenset({"0123456789ab"})), kubernetes.Scope("b", ("charts/x/**",), frozenset({"0123456789ab"}))]  # fmt: skip
    assert kubernetes.overlapping(document, broad) == ""
    plain = edge | {"evidence": [{"file": "charts/x/templates/es.yaml", "line": 3}]}
    assert kubernetes.overlapping(document | {"edges": [plain]}, [kubernetes.Scope("a", ("charts/**",)), kubernetes.Scope("b", ("charts/x/**",))]).startswith("environments a and b both take in the ExternalSecret e")  # fmt: skip


def test_an_overlay_two_environments_declare_alike_is_in_both_plans_and_each_says_so(
    tmp_path, capfd
):
    twins = '[environments.eu]\ncontext = "prod-eu"\nnamespaces = ["ml"]\npaths = ["overlays/prod/**"]\n[environments.us]\ncontext = "prod-us"\nnamespaces = ["ml"]\npaths = ["overlays/prod/**"]\n'  # fmt: skip
    graph, space = _tree(tmp_path, TREE, twins)
    code, printed, err = _plan(capfd, graph, space, "--env", "eu,us")
    assert code == 0, err
    assert printed.count("the ExternalSecret pinecone (base/es.yaml:10) is in environment us's plan too: their paths both take it in\n") == 1  # fmt: skip
    assert printed.count("the StatefulSet index (overlays/prod/index.yaml:11) is in environment eu's plan too: their paths both take it in\n") == 1  # fmt: skip
    assert printed.count("What another environment's plan has too is listed above as shared: it is deployed to both clusters.") == 2  # fmt: skip


def test_what_another_environment_s_plan_has_too_is_sealed_with_the_plan_and_bounded(tmp_path, capfd, monkeypatch):  # fmt: skip
    twins = '[environments.eu]\ncontext = "prod-eu"\nnamespaces = ["ml"]\npaths = ["overlays/prod/**"]\n[environments.us]\ncontext = "prod-us"\nnamespaces = ["ml"]\npaths = ["overlays/prod/**"]\n'  # fmt: skip
    graph, space = _tree(tmp_path, TREE, twins)
    code, _, err = _plan(
        capfd, graph, space, "--env", "eu,us", "--out", str(tmp_path / "sync.json")
    )
    assert code == 0, err
    eu = json.loads((tmp_path / "sync.eu.json").read_text())["inputs"]
    assert [v for k, v in sorted(eu.items()) if k.startswith("shared_")] == [
        "the ExternalSecret pinecone (base/es.yaml:10) is in environment us's plan too: their paths both take it in",
        "the Deployment search (base/search.yaml:11) is in environment us's plan too: their paths both take it in",
        "the StatefulSet index (overlays/prod/index.yaml:11) is in environment us's plan too: their paths both take it in",
    ]
    # Sealed, they are said again when the plan is checked or applied.
    capfd.readouterr()
    assert main(["rotate", "check", str(tmp_path / "sync.eu.json")]) in (0, 1)
    err = capfd.readouterr().err
    assert "keylineage: shared: the StatefulSet index (overlays/prod/index.yaml:11) is in environment us's plan too: their paths both take it in\n" in err  # fmt: skip
    assert "keylineage: not handled: the ExternalSecret legacy (legacy/es.yaml:10, read in legacy) copies the credential" in err  # fmt: skip
    monkeypatch.setattr(kubernetes, "MAX_UNREAD", 1)
    code, _, err = _plan(capfd, graph, space, "--env", "eu,us", "--out", str(tmp_path / "cap.json"))
    assert code == 0, err
    eu = json.loads((tmp_path / "cap.eu.json").read_text())["inputs"]
    assert [v for k, v in sorted(eu.items()) if k.startswith("shared_")] == ["the ExternalSecret pinecone (base/es.yaml:10) is in environment us's plan too: their paths both take it in", "2 more objects in another environment's plan too"]  # fmt: skip
    # A plan no other environment shares with keeps its hash: it has no such input.
    alone = recipes.build("kubernetes-sync", "sync", {"context": "prod", "namespace": "ml", "external_secret": ["x"], "force_sync": "keylineage-20261204T120000Z", "shared": []})  # fmt: skip
    assert not any(k.startswith("shared") for k in dict(alone.inputs))


def test_a_plain_file_two_environments_take_in_by_different_globs_is_refused(tmp_path, capfd):
    files = {"deploy/store.yaml": STORE, "deploy/es.yaml": _es("pinecone"), "deploy/search.yaml": _reader("search"), "deploy/index.yaml": _reader("index")}  # fmt: skip
    envs = '[environments.dev]\ncontext = "dev"\nnamespaces = ["ml"]\npaths = ["deploy/*.yaml"]\n[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = ["deploy/es.yaml", "deploy/s*.yaml"]\n'  # fmt: skip
    graph, space = _tree(tmp_path, files, envs)
    code, _, err = _plan(capfd, graph, space, "--env", "dev")
    assert code == 1 and "environments dev and prod both take in the ExternalSecret pinecone (deploy/es.yaml:10, read in deploy), by different globs (dev's 'deploy/*.yaml', prod's 'deploy/es.yaml')" in err  # fmt: skip


def test_what_a_plan_lists_is_at_most_so_many_lines_and_a_count(tmp_path, capfd, monkeypatch):
    graph, _ = _tree(tmp_path, TREE | {"extra/kustomization.yaml": "resources:\n  - ../base\n  - worker.yaml\n", "extra/worker.yaml": _reader("worker")})  # fmt: skip
    document = json.loads(graph.read_text())
    monkeypatch.setattr(kubernetes, "MAX_UNREAD", 2)
    prod = kubernetes.Scope("prod", ("overlays/prod/**",))
    not_handled = kubernetes.from_graph(document, "cred", "ml", prod, [kubernetes.Scope("dev", ("overlays/dev/**",)), kubernetes.Scope("stage", ("overlays/stage/**",))])[2]  # fmt: skip
    assert len(not_handled) == 3 and not_handled[2] == "2 more lines not handled: see `keylineage scan`"  # fmt: skip
    # Without environments too, by what the graph lists.
    many = TREE | {f"more/es{n}.yaml": STORE.replace("{name: vault}", f"{{name: vault, namespace: o{n}}}") + "---\n" + _es(f"e{n}").replace(f"  name: e{n}\n", f"  name: e{n}\n  namespace: o{n}\n") for n in range(4)}  # fmt: skip
    graph, _ = _tree(tmp_path, many)
    lines = kubernetes.from_graph(json.loads(graph.read_text()), "cred", "ml")[2]
    assert lines[-1] == "2 more lines not handled: see `keylineage scan`" and len(lines) == 3


def test_a_name_a_kustomization_prefixes_or_suffixes_is_listed_not_planned(tmp_path, capfd):
    # Stage's overlay renames every object it takes in: what the plan would name is not in the cluster.
    plain = {k: v for k, v in TREE.items() if not k.startswith("legacy/")}
    files = plain | {"overlays/stage/kustomization.yaml": "namePrefix: stage-\nresources:\n  - ../../base\n"}  # fmt: skip
    graph, space = _tree(tmp_path, files)
    code, _, err = _plan(capfd, graph, space, "--env", "stage")
    assert code == 1 and err.endswith("keylineage: environment stage holds objects of cred keylineage does not plan in namespace ml (listed above): refresh them by hand\n")  # fmt: skip
    assert "keylineage: not handled in environment stage: Deployment search (base/search.yaml:11) reads the Secret pinecone-creds, made by the ExternalSecret pinecone (base/es.yaml:10), read in overlays/stage, whose namePrefix keylineage does not apply: its name in the cluster is not pinecone; name it with --external-secret\n" in err  # fmt: skip
    # Said once, where the plan would have taken it: not again among what the scan could not read.
    assert err.count("whose namePrefix keylineage does not apply") == 1
    # An overlay of the same base no environment declares makes a Secret of the same name, in a cluster
    # of its own: it never stands for stage's, whose ExternalSecret's line is still said.
    qa = files | {"overlays/qa/kustomization.yaml": "resources:\n  - ../../base\n"}
    graph_qa, space_qa = _tree(tmp_path / "qa", qa)
    code, _, err = _plan(capfd, graph_qa, space_qa, "--env", "stage")
    assert code == 1 and "keylineage: not handled in environment stage: Deployment search (base/search.yaml:11) reads the Secret pinecone-creds, made by the ExternalSecret pinecone (base/es.yaml:10), read in overlays/stage, whose namePrefix keylineage does not apply: its name in the cluster is not pinecone; name it with --external-secret\n" in err  # fmt: skip
    assert "name it with --workload" not in err
    assert "the ExternalSecret pinecone (base/es.yaml:10, read in overlays/qa) copies the credential, but no environment's paths take in its manifest" in err  # fmt: skip
    # A chain is refused whole: stage still holds the old key after dev's and prod's plans have run.
    code, _, err = _plan(capfd, graph, space, "--env", "dev,stage,prod", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    assert code == 1 and not list(tmp_path.glob("sync*"))
    assert err.endswith("keylineage: environment stage holds objects of cred keylineage does not plan in namespace ml (listed above): refresh them by hand and leave stage out with --env dev,prod\n")  # fmt: skip
    # Left out of --env on purpose, it is not asked of.
    assert _plan(capfd, graph, space, "--env", "dev,prod")[0] == 0
    # A workload renamed where its ExternalSecret is not: the refresh is planned, the restart listed.
    app = {"overlays/prod/app/kustomization.yaml": "nameSuffix: -v2\nresources:\n  - worker.yaml\n", "overlays/prod/app/worker.yaml": _reader("worker"), "overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n  - index.yaml\n  - app\n"}  # fmt: skip
    graph, space = _tree(tmp_path, plain | app)
    code, _, err = _plan(capfd, graph, space, "--env", "prod", "--out", str(tmp_path / "sync.json"))
    assert code == 0, err
    prod = json.loads((tmp_path / "sync.prod.json").read_text())["inputs"]
    assert (prod["external_secrets"], prod["workloads"]) == ("pinecone", "Deployment/search, StatefulSet/index")  # fmt: skip
    assert "Deployment worker (overlays/prod/app/worker.yaml:11) reads the Secret pinecone-creds, but was read in overlays/prod, whose nameSuffix keylineage does not apply: its name in the cluster is not worker; name it with --workload" in prod.values()  # fmt: skip


def test_an_object_in_a_namespace_its_environment_does_not_declare_says_how_to_plan_it(
    tmp_path, capfd
):
    batch = STORE.replace("{name: vault}", "{name: vault, namespace: batch}") + "---\n" + _es("batch").replace("  name: batch\n", "  name: batch\n  namespace: batch\n")  # fmt: skip
    files = TREE | {"overlays/prod/batch.yaml": batch, "overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n  - index.yaml\n  - batch.yaml\n"}  # fmt: skip
    graph, space = _tree(tmp_path, files)
    code, _, err = _plan(capfd, graph, space, "--env", "prod", "--out", str(tmp_path / "sync.json"))
    assert code == 0, err
    prod = json.loads((tmp_path / "sync.prod.json").read_text())["inputs"]
    assert "the Secret pinecone-creds, made by the ExternalSecret batch (overlays/prod/batch.yaml:18) in namespace batch: add batch to environment prod's namespaces, or plan it with --context; no workload in the graph reads it" in prod.values()  # fmt: skip


def test_what_the_scan_could_not_read_in_another_environment_s_files_is_counted(tmp_path, capfd):
    files = TREE | {"overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n  - index.yaml\npatches:\n  - path: patch.yaml\n"}  # fmt: skip
    graph, space = _tree(tmp_path, files)
    code, _, err = _plan(capfd, graph, space, "--env", "dev", "--out", str(tmp_path / "sync.json"))
    assert code == 0, err
    dev = json.loads((tmp_path / "sync.dev.json").read_text())["inputs"]
    assert "1 more unresolved entry elsewhere in the graph, in another environment's files or namespace, or reading other Secrets: see `keylineage scan`" in dev.values()  # fmt: skip


def test_options_of_kubernetes_sync_are_refused_on_every_other_recipe(capfd):
    for option, value in (("--env", "prod"), ("--workspace", "w.toml"), ("--context", "prod"), ("--namespace", "ml"), ("--external-secret", "x"), ("--workload", "Deployment/x"), ("--sync-timeout", "0"), ("--rollout-timeout", "600")):  # fmt: skip
        capfd.readouterr()
        assert main(["rotate", "plan", "pinecone-api-key", option, value]) == 1
        assert f"keylineage: {option} is kubernetes-sync's: pinecone-api-key takes no {option}\n" == capfd.readouterr().err  # fmt: skip


def test_a_later_plan_s_refusal_says_which_logs_were_not_read(tools, tmp_path, capfd, monkeypatch):  # noqa: F811  # fmt: skip
    graph, space = _tree(tmp_path)
    change(tools, _fresh)
    assert _plan(capfd, graph, space, "--env", "dev,stage", "--sync-timeout", "3", "--rollout-timeout", "3", "--out", str(tmp_path / "sync.json"))[0] == 0  # fmt: skip
    dev, stage = tmp_path / "sync.dev.json", tmp_path / "sync.stage.json"
    assert _apply(capfd, dev)[0] == 0
    monkeypatch.setattr(rotate_run, "MAX_LOG_BYTES", 10)
    code, err = _apply(capfd, stage)
    assert code == 1 and "shows that plan applied with every step ok (not read: sync.dev.json.log, which is larger than 0 MiB): apply it first" in err  # fmt: skip
    # A plan moved away from its log after it ran: the refusal says what to do, not just no.
    monkeypatch.setattr(rotate_run, "MAX_LOG_BYTES", 16 * 1024 * 1024)
    after = json.loads(dev.read_text())["hash"]
    dev.rename(tmp_path / "archived.txt")
    code, err = _apply(capfd, stage)
    assert code == 1 and err.endswith(f"every step ok: no plan file with hash {after} sits beside a log here (moved, renamed or remade?): keep each plan beside its log\n")  # fmt: skip


def test_a_chain_half_written_leaves_nothing_behind(tmp_path, capfd, monkeypatch):
    graph, space = _tree(tmp_path)
    opened = []

    def failing(path: str):
        opened.append(path)
        if len(opened) == 2:
            raise OSError("disk full")
        return open(path, "w", encoding="utf-8")

    monkeypatch.setattr(cli, "open_to_write", failing)
    code, _, err = _plan(capfd, graph, space, "--env", "dev,stage", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    assert code == 1 and "disk full" in err
    assert not list(tmp_path.glob("*sync*"))

    # A mid-write failure inside the real atomic open_to_write also cleans up earlier staged plans
    # without masking the original error with FileNotFoundError.
    monkeypatch.undo()
    calls = 0
    real_open = cli.open_to_write

    class FailingWrite:
        def __init__(self, inner):
            self._inner = inner

        def __enter__(self):
            self._handle = self._inner.__enter__()
            return self

        def write(self, text: str) -> int:
            raise OSError("no space left")

        def __exit__(self, exc_type, exc, tb):
            return self._inner.__exit__(exc_type, exc, tb)

    def fail_second_write(path: str):
        nonlocal calls
        calls += 1
        cm = real_open(path)
        return FailingWrite(cm) if calls == 2 else cm

    monkeypatch.setattr(cli, "open_to_write", fail_second_write)
    code, _, err = _plan(capfd, graph, space, "--env", "dev,stage", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    assert code == 1 and "no space left" in err
    assert not list(tmp_path.glob("*sync*"))
    assert not list(tmp_path.glob(".keylineage.*"))


def test_a_run_whose_log_cannot_be_opened_is_not_started(tools, tmp_path, capfd, monkeypatch):  # noqa: F811
    graph, space = _tree(tmp_path)
    change(tools, _fresh)
    assert _plan(capfd, graph, space, "--env", "dev", "--out", str(tmp_path / "sync.json"))[0] == 0
    dev = tmp_path / "sync.dev.json"
    victim = tmp_path / "victim.txt"
    victim.write_text("precious\n")
    os.symlink(victim, tmp_path / "sync.dev.json.log")
    code, err = _apply(capfd, dev)
    assert code == 1 and f"the log {tmp_path / 'sync.dev.json.log'} cannot be opened (it is a link, which is not followed): nothing was run" in err  # fmt: skip
    # Nothing was asked of the cluster: the ExternalSecret was not refreshed.
    assert not held(tools)["k8s"]["external_secrets"]["pinecone"]["annotations"]
    assert victim.read_text() == "precious\n" and not (tools / "log").exists()
    # A folder, or a FIFO, is said as plainly; a check is not started either.
    (tmp_path / "sync.dev.json.log").unlink()
    (tmp_path / "sync.dev.json.log").mkdir()
    code, err = _apply(capfd, dev)
    assert code == 1 and "cannot be opened (it is a folder): nothing was run" in err
    (tmp_path / "sync.dev.json.log").rmdir()
    os.mkfifo(tmp_path / "sync.dev.json.log")
    capfd.readouterr()
    assert main(["rotate", "check", str(dev)]) == 1
    assert "cannot be opened (it is a FIFO): nothing was run" in capfd.readouterr().err
    assert not (tools / "log").exists()
    # What is no OS error is said as it is.
    (tmp_path / "sync.dev.json.log").unlink()

    def refused(path: str) -> None:
        raise ValueError(f"{path} is not a regular file")

    monkeypatch.setattr(cli, "open_to_append", refused)
    code, err = _apply(capfd, dev)
    assert code == 1 and f"cannot be opened ({tmp_path / 'sync.dev.json.log'} is not a regular file): nothing was run" in err  # fmt: skip


def test_a_render_under_a_folder_linked_out_of_the_workspace_s_is_refused(tmp_path, capfd):
    graph, space = _tree(tmp_path)
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    (outside / "prod.yaml").write_text(STORE)
    os.symlink(outside, tmp_path / "out")
    space.write_text(HEAD + ENVIRONMENTS.replace('paths = ["overlays/prod/**"]', 'paths = ["overlays/prod/**"]\nrenders = ["out/prod.yaml"]'))  # fmt: skip
    code, _, err = _plan(capfd, graph, space, "--env", "dev")
    assert code == 1 and "environment prod's renders: out/prod.yaml is not down from the workspace file's directory: a linked folder leads out of it" in err  # fmt: skip


def test_a_graph_of_an_earlier_scan_is_refused_it_does_not_list_renamed_objects(tmp_path, capfd):
    graph, space = _tree(tmp_path)
    document = json.loads(graph.read_text())
    renames = (
        "list what a kustomization's namePrefix or nameSuffix renames, nor apply its namespace"
    )
    record = "record which folders hold a kustomization (the workspace declares 3 environments)"
    for schema in ("1.8", "1.7", "1.0", "1.x", "1"):
        graph.write_text(json.dumps(document | {"schema": schema}))
        for plain in (False, True):
            capfd.readouterr()
            more = ["--context", "prod", "--namespace", "ml"] if plain else ["--workspace", str(space), "--env", "dev"]  # fmt: skip
            code = main(["rotate", "plan", "kubernetes-sync", "--credential", "cred", "--graph", str(graph), *more])  # fmt: skip
            err = capfd.readouterr().err
            # With no two environments compared, the kustomizations are not asked: a graph of 1.8 does.
            lacks = [*([] if plain else [record]), *([] if schema == "1.8" else [renames])]
            if not lacks:
                assert code == 0, err
                continue
            assert code == 1 and err == f"keylineage: {graph} was scanned by an earlier keylineage (schema {schema}): it does not {', nor '.join(lacks)}: scan again\n"  # fmt: skip
    # One environment alone compares nothing either.
    one = space.read_text()
    one = one[: one.index("[environments.", one.index("[environments.") + 1)]
    single = tmp_path / "one.toml"
    single.write_text(one)
    graph.write_text(json.dumps({k: v for k, v in document.items() if k != "kustomizations"} | {"schema": "1.8"}))  # fmt: skip
    code, _, err = _plan(capfd, graph, single, "--env", "dev")
    assert code == 0, err
    graph.write_text(json.dumps(document | {"schema": "1.9"}))
    assert _plan(capfd, graph, space, "--env", "dev")[0] == 0
    # Another recipe still reads it: the graph's major version is what is checked.
    graph.write_text(json.dumps(document | {"schema": "1.7"}))
    assert cli._load_graph(str(graph))["schema"] == "1.7"


def test_what_the_scan_could_not_read_is_judged_by_the_units_its_file_is_read_in(tmp_path, capfd):
    templated = _es("{{ .Values.name }}").replace("name: {{ .Values.name }}", 'name: "{{ .Values.name }}"')  # fmt: skip
    files = TREE | {
        # Read only in dev's overlay: dev's to list, counted in prod's.
        "extra/kustomization.yaml": "resources:\n  - odd.yaml\n",
        "extra/odd.yaml": _reader("extra-worker") + "---\n" + templated,
        "overlays/dev/kustomization.yaml": "resources:\n  - ../../base\n  - ../../extra\n",
        # In no environment's files: listed in every plan.
        "legacy/odd.yaml": templated,
    }
    graph, space = _tree(tmp_path, files)
    code, _, err = _plan(capfd, graph, space, "--env", "dev,prod", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    assert code == 0, err
    inputs = [json.loads((tmp_path / f"sync.{env}.json").read_text())["inputs"] for env in ("dev", "prod")]  # fmt: skip
    dev, prod = ([v for k, v in sorted(i.items()) if k.startswith("not_handled")] for i in inputs)
    assert any(line.startswith("extra/odd.yaml:") for line in dev)
    assert not any(line.startswith("extra/odd.yaml:") for line in prod)
    assert any(line.startswith("legacy/odd.yaml:") for line in dev)
    assert any(line.startswith("legacy/odd.yaml:") for line in prod)
    assert any("in another environment's files or namespace" in line for line in prod)


def test_a_graph_file_whose_name_holds_an_equals_sign_is_every_environment_s(tmp_path, capfd):
    graph, space = _tree(tmp_path)
    named = tmp_path / "scan=1.json"
    named.write_text(graph.read_text())
    code, _, err = _plan(capfd, named, space, "--env", "dev")
    assert code == 0, err


def test_a_refused_chain_names_each_line_once_and_so_many_namespaces(tmp_path, capfd):
    # Prod's paths take in nothing, in each of 30 namespaces: its lines are said once, its namespaces counted.
    many = ", ".join(f'"n{n}"' for n in range(29))
    envs = ENVIRONMENTS.replace('namespaces = ["ml"]\npaths = ["overlays/prod/**"]', f'namespaces = ["ml", {many}]\npaths = ["overlay/prod/**"]')  # fmt: skip
    graph, space = _tree(tmp_path, TREE, envs)
    code, _, err = _plan(capfd, graph, space, "--env", "dev,prod")
    assert code == 1
    said = [line for line in err.splitlines() if line.startswith("keylineage: not handled in environment prod: ")]  # fmt: skip
    assert said and len(said) == len(set(said)) and len(said) <= kubernetes.MAX_UNREAD + 1
    assert (
        "in namespaces ml, n0, n1, n2, n3 and 25 more (what it does not plan is listed above)"
        in err
    )


STAGES = TREE | {
    "base/kustomization.yaml": "namespace: ml\n" + TREE["base/kustomization.yaml"],
    # Stage's second overlay deploys the base again, to ml2, renamed.
    "overlays/stage2/kustomization.yaml": "namespace: ml2\nnameSuffix: -b\nresources:\n  - ../../base\n",
}
STAGED = ENVIRONMENTS.replace('namespaces = ["ml"]\npaths = ["overlays/stage/**"]', 'namespaces = ["ml", "ml2"]\npaths = ["overlays/stage/**", "overlays/stage2/**"]')  # fmt: skip


def test_a_refusal_says_refreshing_by_hand_goes_with_leaving_out_and_what_may_be_planned(tmp_path, capfd):  # fmt: skip
    graph, space = _tree(tmp_path, STAGES, STAGED)
    code, printed, err = _plan(capfd, graph, space, "--env", "dev,stage,prod")
    assert code == 1 and printed == ""
    assert err.endswith("keylineage: environment stage holds objects of cred keylineage does not plan in namespace ml2 (listed above): refresh them by hand and leave stage out with --env dev,prod (its namespace ml can be planned with --env stage --namespace ml)\n")  # fmt: skip
    assert "whose nameSuffix keylineage does not apply" in err


def test_a_namespace_namespace_leaves_out_of_a_chain_is_said_when_it_holds_the_credential(tmp_path, capfd):  # fmt: skip
    graph, space = _tree(tmp_path, STAGES, STAGED)
    code, _, err = _plan(capfd, graph, space, "--env", "dev,stage,prod", "--namespace", "ml")
    assert code == 0, err
    assert "keylineage: environment stage, namespace ml2, is left out by --namespace ml, and holds objects of cred: plan it too before the old key is retired\n" in err  # fmt: skip
    assert "keylineage: not handled in environment stage: " in err and "whose nameSuffix keylineage does not apply" in err  # fmt: skip
    # A namespace that holds nothing of it is not said.
    space.write_text(space.read_text().replace('namespaces = ["ml", "ml2"]', 'namespaces = ["ml", "ml2", "ml9"]'))  # fmt: skip
    code, _, err = _plan(capfd, graph, space, "--env", "dev,stage,prod", "--namespace", "ml")
    assert code == 0 and "namespace ml2, is left out" in err and "ml9" not in err, err
    # Nor is the one it plans.
    assert "namespace ml, is left out" not in err


def test_environments_a_chain_leaves_out_are_named_in_each_of_its_plans(tmp_path, capfd):
    graph, space = _tree(tmp_path)
    code, printed, err = _plan(capfd, graph, space, "--env", "dev,prod", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    assert code == 0, err
    line = "environment stage, which the workspace declares, is not in this chain: refresh what holds the credential there before the old key is retired"  # fmt: skip
    for env in ("dev", "prod"):
        inputs = json.loads((tmp_path / f"sync.{env}.json").read_text())["inputs"]
        assert line in [v for k, v in inputs.items() if k.startswith("not_handled")]
    assert "Retire the old key only once the last plan of the chain (prod) has run to its end, and stage, not in this chain, is refreshed: " in printed  # fmt: skip
    assert "Retire the old key only once this plan has run to its end, and stage, not in this chain, is refreshed: " in printed  # fmt: skip
    # One environment alone is no chain.
    code, printed, _ = _plan(capfd, graph, space, "--env", "prod")
    assert code == 0 and "not in this chain" not in printed
    space.write_text(HEAD + ENVIRONMENTS + '\n[environments.qa]\ncontext = "qa"\nnamespaces = ["ml"]\npaths = ["qa/**"]\n')  # fmt: skip
    code, printed, _ = _plan(capfd, graph, space, "--env", "dev,prod")
    assert code == 0 and "environments stage, qa, which the workspace declares, are not in this chain" in printed  # fmt: skip
    assert "and stage, qa, not in this chain, are refreshed" in printed


def _es_of(name: str, secret: str) -> str:
    return _es(name).replace("target: {name: pinecone-creds}", f"target: {{name: {secret}}}")


COMMON = {
    "base/store.yaml": STORE,
    "base/es.yaml": _es("pinecone"),
    "base/search.yaml": _reader("search"),
    "base/kustomization.yaml": "resources:\n  - store.yaml\n  - es.yaml\n  - search.yaml\n",
    "overlays/stage/kustomization.yaml": "resources:\n  - ../../base\n  - common.yaml\n",
    "overlays/stage/common.yaml": _es_of("stage-common", "stage-common-creds"),
    "overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n  - common.yaml\n",
    "overlays/prod/common.yaml": _es_of("prod-common", "prod-common-creds"),
    "shared/store.yaml": STORE,
    "shared/es.yaml": _es_of("shared", "shared-creds"),
}


def _two(stage: str, prod: str) -> str:
    return f'[environments.stage]\ncontext = "stage-eu"\nnamespaces = ["ml"]\npaths = {stage}\n[environments.prod]\ncontext = "prod"\nnamespaces = ["ml"]\npaths = {prod}\n'  # fmt: skip


@pytest.mark.parametrize(
    ("stage", "prod", "refused", "remedy"),
    [
        # a: a plain folder both name by one glob is in both plans.
        ('["overlays/stage/**", "shared/**"]', '["overlays/prod/**", "shared/**"]', "", ""),
        # c: so are files both name.
        (
            '["overlays/stage/**", "shared/es.yaml"]',
            '["overlays/prod/**", "shared/es.yaml"]',
            "",
            "",
        ),
        # b: one glob that takes in each one's own file in each one's overlay.
        (
            '["overlays/stage/**", "**/common.yaml"]',
            '["overlays/prod/**", "**/common.yaml"]',
            "by the glob '**/common.yaml', which takes in the folders overlays/prod, overlays/stage",
            "if both deploy each, name each by a glob of its own in each (as overlays/prod/**); if not, narrow it in each to that environment's own folder",
        ),
        # e: one glob over every overlay takes in each one's own overlay too, though the paths are the same.
        (
            '["overlays/**"]',
            '["overlays/**"]',
            "by the glob 'overlays/**', which takes in the folders overlays/prod, overlays/stage",
            "if both deploy each, name each by a glob of its own in each (as overlays/prod/**); if not, narrow it in each to that environment's own folder",
        ),
        # A base both name, as each overlay deploys it.
        (
            '["overlays/stage/**", "base/**"]',
            '["overlays/prod/**", "base/**"]',
            "by the glob 'base/**', which takes in a base as the overlays overlays/prod, overlays/stage each deploy it",
            "narrow it in each to that environment's own overlay",
        ),
        # One glob both name that is one folder both deploy is enough, beside one too broad.
        (
            '["overlays/stage/**", "shared/**", "sh*/**"]',
            '["overlays/prod/**", "shared/**", "sh*/**"]',
            "",
            "",
        ),
        # One that names a file under the shared folder by a glob of its own too claims it as its own.
        (
            '["overlays/stage/**", "shared/**"]',
            '["overlays/prod/**", "shared/**", "shared/es.yaml"]',
            "by the glob 'shared/**', and prod's 'shared/es.yaml' too",
            "drop prod's 'shared/es.yaml', or name it in stage too",
        ),
        # Different globs, as before.
        (
            '["overlays/stage/**", "shared/es.yaml"]',
            '["overlays/prod/**", "shared/**"]',
            "by different globs (stage's 'shared/es.yaml', prod's 'shared/**')",
            "narrow the broader glob, or name a folder both deploy by the same glob in each",
        ),
    ],
)
def test_one_glob_two_environments_name_is_shared_only_when_it_is_one_folder_both_deploy(tmp_path, capfd, stage, prod, refused, remedy):  # fmt: skip
    graph, space = _tree(tmp_path, COMMON, _two(stage, prod))
    code, _, err = _plan(capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    if refused:
        assert code == 1 and f"{refused}: each object is deployed where one environment's paths say; {remedy}\n" in err, err  # fmt: skip
        return
    assert code == 0, err
    for env, other in (("stage", "prod"), ("prod", "stage")):
        inputs = json.loads((tmp_path / f"sync.{env}.json").read_text())["inputs"]
        assert "shared" in inputs["external_secrets"] and f"{other}-common" not in inputs["external_secrets"]  # fmt: skip
        assert f"the ExternalSecret shared (shared/es.yaml:10) is in environment {other}'s plan too: their paths both take it in" in inputs.values()  # fmt: skip


OWN = {f"overlays/{env}/es.yaml": STORE + "---\n" + _es_of(env, f"{env}-creds") for env in ("stage", "prod")}  # fmt: skip
KUSTOMIZED = OWN | {f"overlays/{env}/kustomization.yaml": "resources:\n  - es.yaml\n" for env in ("stage", "prod")}  # fmt: skip
EVERY = _two('["overlays/**"]', '["overlays/**"]')


def test_an_overlay_that_takes_in_no_base_is_told_by_the_scan_s_record_without_the_tree(
    tmp_path, capfd
):
    # Each overlay's files are its own: only its kustomization file tells it from a plain folder.
    graph, space = _tree(tmp_path, KUSTOMIZED, EVERY)
    assert json.loads(graph.read_text())["kustomizations"] == ["overlays/prod", "overlays/stage"]
    # The plan reads the graph, never the tree: gone, it is refused all the same.
    shutil.rmtree(tmp_path / "tree")
    code, _, err = _plan(
        capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json")
    )
    assert code == 1 and "which takes in the folders overlays/prod, overlays/stage" in err, err
    # Plain folders of one tree, which both deploy, are taken as named.
    graph, space = _tree(tmp_path / "plain", OWN, EVERY)
    assert json.loads(graph.read_text())["kustomizations"] == []
    code, _, err = _plan(
        capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json")
    )
    assert code == 0, err


def test_a_kustomization_inside_one_a_glob_takes_in_is_that_one_s(tmp_path, capfd):
    # One overlay with a component it takes in, both deployed by both: one unit.
    files = OWN | {"overlays/stage/kustomization.yaml": "resources:\n  - es.yaml\n  - part\n", "overlays/stage/part/kustomization.yaml": "resources:\n  - x.yaml\n", "overlays/stage/part/x.yaml": "a: 1\n"}  # fmt: skip
    one = _two('["overlays/stage/**"]', '["overlays/stage/**"]')
    graph, space = _tree(tmp_path, files, one)
    assert json.loads(graph.read_text())["kustomization_resources"] == {"overlays/stage": ["overlays/stage/part"]}  # fmt: skip
    code, _, err = _plan(
        capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json")
    )
    assert code == 0, err
    # One it does not take in may be deployed on its own: two.
    files["overlays/stage/kustomization.yaml"] = "resources:\n  - es.yaml\n"
    graph, space = _tree(tmp_path / "apart", files, one)
    code, _, err = _plan(
        capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json")
    )
    assert code == 1 and "which takes in the folders overlays/stage, overlays/stage/part:" in err, (
        err
    )


def test_a_base_is_its_overlay_s_and_a_kustomization_above_overlays_never_joins_them(
    tmp_path, capfd
):
    # One overlay and its base, deployed to two clusters: one unit.
    files = {"deploy/base/kustomization.yaml": "resources:\n  - es.yaml\n", "deploy/base/es.yaml": STORE + "---\n" + _es("pinecone"), "deploy/overlays/prod/kustomization.yaml": "resources:\n  - ../../base\n"}  # fmt: skip
    for at, (stage, prod) in enumerate((('["deploy/**"]', '["deploy/**"]'), ('["deploy/**"]', '["deploy/**", "extra/**"]'))):  # fmt: skip
        graph, space = _tree(tmp_path / f"one{at}", files, _two(stage, prod))
        code, _, err = _plan(
            capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json")
        )
        assert code == 0, err
    # A base at the top, each overlay below it taking it in: two units.
    files = {"k8s/kustomization.yaml": "resources:\n  - es.yaml\n", "k8s/es.yaml": STORE + "---\n" + _es("app"), "k8s/stage/kustomization.yaml": "resources:\n  - ..\n  - es.yaml\n", "k8s/stage/es.yaml": _es_of("stage-only", "stage-creds"), "k8s/prod/kustomization.yaml": "resources:\n  - ..\n  - es.yaml\n", "k8s/prod/es.yaml": _es_of("prod-only", "prod-creds")}  # fmt: skip
    for at, (stage, prod) in enumerate((('["k8s/**"]', '["k8s/**"]'), ('["k8s/**"]', '["k8s/**", "extra/**"]'))):  # fmt: skip
        graph, space = _tree(tmp_path / f"top{at}", files, _two(stage, prod))
        assert json.loads(graph.read_text())["kustomization_resources"] == {"k8s/prod": ["k8s"], "k8s/stage": ["k8s"]}  # fmt: skip
        code, _, err = _plan(
            capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json")
        )
        assert code == 1 and "which takes in the folders k8s/prod, k8s/stage:" in err, err


def _k(*entries: str) -> str:
    return "resources:\n" + "".join(f"  - {entry}\n" for entry in entries)


def _refused(capfd, tmp_path, name: str, files: dict[str, str], glob: str, prod: str = "") -> str:
    graph, space = _tree(tmp_path / name, files, _two(glob, prod or glob))
    code, _, err = _plan(capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    return err if code == 1 else ""


def _alone(capfd, at: Path, files: dict[str, str], env: str, paths: str) -> str:
    """The ExternalSecrets of the plan of a workspace that declares only `env`, by `paths`."""
    context = "stage-eu" if env == "stage" else "prod"
    graph, space = _tree(at, files, f'[environments.{env}]\ncontext = "{context}"\nnamespaces = ["ml"]\npaths = {paths}\n')  # fmt: skip
    code, _, err = _plan(capfd, graph, space, "--env", env, "--out", str(at / "s.json"))
    assert code == 0, err
    return json.loads((at / f"s.{env}.json").read_text())["inputs"]["external_secrets"]


def _both(capfd, at: Path, files: dict[str, str], stage: str, prod: str) -> tuple[str, str]:
    """The ExternalSecrets of stage's plan and prod's, of a workspace that declares both."""
    graph, space = _tree(at, files, _two(stage, prod))
    code, _, err = _plan(capfd, graph, space, "--env", "stage,prod", "--out", str(at / "s.json"))
    assert code == 0, err
    plans = [json.loads((at / f"s.{env}.json").read_text())["inputs"] for env in ("stage", "prod")]
    return plans[0]["external_secrets"], plans[1]["external_secrets"]


def test_an_overlay_or_a_kustomization_of_several_is_never_folded_into_what_takes_it_in(tmp_path, capfd):  # fmt: skip
    base = {"base/kustomization.yaml": "resources:\n  - es.yaml\n", "base/es.yaml": STORE + "---\n" + _es("app")}  # fmt: skip
    stage = {"overlays/stage/es.yaml": _es_of("stage-only", "stage-creds"), "overlays/prod/es.yaml": _es_of("prod-only", "prod-creds")}  # fmt: skip
    # Chained: prod builds on stage, which is deployed on its own too.
    chained = base | stage | {"overlays/stage/kustomization.yaml": _k("../../base", "es.yaml"), "overlays/prod/kustomization.yaml": _k("../stage", "es.yaml")}  # fmt: skip
    err = _refused(capfd, tmp_path, "x1", chained, '["overlays/**"]')
    # Its remedy is not a glob of each one's own, which is refused too: stage planned on its own.
    assert "which takes in the folders overlays/prod, overlays/stage: overlays/prod takes in overlays/stage, so overlays/stage's objects are read only in overlays/prod's unit: each object" in err, err  # fmt: skip
    assert "; plan the environment whose own overlay is overlays/stage on its own (a workspace that declares only it), with paths overlays/stage/** and base/**, and the other on its own too; retire the old key only once both plans have run\n" in err, err  # fmt: skip
    assert "by different globs" in _refused(capfd, tmp_path, "x1b", chained, '["overlays/stage/**"]', '["overlays/prod/**"]')  # fmt: skip
    # Followed, each plan holds what its environment deploys, and only that.
    assert _alone(capfd, tmp_path / "x1s", chained, "stage", '["overlays/stage/**", "base/**"]') == "app, stage-only"  # fmt: skip
    assert _alone(capfd, tmp_path / "x1p", chained, "prod", '["overlays/**"]') == "app, prod-only, stage-only"  # fmt: skip
    # A shared base reached by two paths in stage's chain is added to the remedy paths once.
    diamond = stage | {
        "base/b/kustomization.yaml": "resources:\n  - es.yaml\n",
        "base/b/es.yaml": STORE + "---\n" + _es("app"),
        "base/a/kustomization.yaml": _k("../b"),
        "overlays/stage/kustomization.yaml": _k("../../base/a", "../../base/b", "es.yaml"),
        "overlays/prod/kustomization.yaml": _k("../stage", "es.yaml"),
    }
    err = _refused(capfd, tmp_path, "x1d", diamond, '["overlays/**"]')
    assert "; plan the environment whose own overlay is overlays/stage on its own (a workspace that declares only it), with paths overlays/stage/** and base/a/** and base/b/**, and the other on its own too; retire the old key only once both plans have run\n" in err, err  # fmt: skip
    # The base both name, as one overlay deploys it: that one alone, as the base is stage's own.
    err = _refused(capfd, tmp_path, "x1c", chained, '["overlays/stage/**", "base/**"]', '["overlays/prod/**", "base/**"]')  # fmt: skip
    assert "which takes in a base as the overlay overlays/prod deploys it:" in err, err
    # An overlay neither declares, taking in prod's: it takes in an overlay, not a base.
    err = _refused(capfd, tmp_path, "x6", SIBLINGS | {"overlays/preview/kustomization.yaml": _k("../prod")}, '["overlays/prod/**"]')  # fmt: skip
    assert "which takes in the folders overlays/preview, overlays/prod: overlays/preview takes in overlays/prod, so" in err, err  # fmt: skip
    # An aggregator at the top, or nested in the glob's folder, that lists each overlay: its children count.
    overlays = base | stage | {f"overlays/{env}/kustomization.yaml": _k("../../base", "es.yaml") for env in ("stage", "prod")}  # fmt: skip
    top = overlays | {"kustomization.yaml": _k("overlays/stage", "overlays/prod")}
    err = _refused(capfd, tmp_path, "x2", top, '["overlays/**"]')
    assert "which takes in the folders the top of the tree, overlays/prod, overlays/stage: the top of the tree takes in several kustomizations, and each may be deployed on its own: each object" in err, err  # fmt: skip
    assert "; narrow it in each to that environment's own folder; otherwise plan each environment on its own\n" in err, err  # fmt: skip
    # Followed, each plan holds its own overlay's objects only (the base, read at the top, is said as not handled).
    assert _both(capfd, tmp_path / "x2own", top, '["overlays/stage/**"]', '["overlays/prod/**"]') == ("stage-only", "prod-only")  # fmt: skip
    deploy = {f"deploy/{name}": text for name, text in overlays.items()}
    nested = deploy | {"deploy/kustomization.yaml": _k("overlays/stage", "overlays/prod")}
    err = _refused(capfd, tmp_path, "x2n", nested, '["deploy/**"]')
    assert "deploy/overlays/prod, deploy/overlays/stage:" in err and "several" not in err, err
    # An aggregator in a folder of its own, beside the overlays: the remedy names it.
    aside = deploy | {"deploy/all/kustomization.yaml": _k("../overlays/stage", "../overlays/prod")}  # fmt: skip
    for at, glob in enumerate(('["deploy/overlays/**"]', '["deploy/**"]')):
        err = _refused(capfd, tmp_path, f"x2b{at}", aside, glob)
        assert "deploy/all takes in several kustomizations, and each may be deployed on its own: each object" in err, err  # fmt: skip
        assert "; if only deploy/all is deployed, name deploy/all/** in both; otherwise plan each environment on its own\n" in err, err  # fmt: skip
    assert not _refused(capfd, tmp_path, "x2ball", aside, '["deploy/all/**"]')
    # Each overlay named in both is refused again, as each is read in deploy/all's unit: so not offered.
    assert "deploy/all takes in several" in _refused(capfd, tmp_path, "x2beach", aside, '["deploy/overlays/stage/**", "deploy/overlays/prod/**"]')  # fmt: skip
    # An overlay of two bases: either may be deployed on its own, so both count.
    two = {"deploy/base/kustomization.yaml": "resources:\n  - es.yaml\n", "deploy/base/es.yaml": STORE + "---\n" + _es("app"), "deploy/common/kustomization.yaml": "resources:\n  - es.yaml\n", "deploy/common/es.yaml": _es_of("common", "common-creds"), "deploy/overlays/prod/kustomization.yaml": _k("../../base", "../../common")}  # fmt: skip
    err = _refused(capfd, tmp_path, "two", two, '["deploy/**"]')
    assert "which takes in the folders deploy/base, deploy/common, deploy/overlays/prod: deploy/overlays/prod takes in several kustomizations" in err, err  # fmt: skip
    assert "; if only deploy/overlays/prod is deployed, name deploy/overlays/prod/** in both; otherwise plan each environment on its own\n" in err  # fmt: skip
    assert "takes in several" in _refused(capfd, tmp_path, "twoeach", two, '["deploy/base/**", "deploy/common/**"]')  # fmt: skip
    assert not _refused(capfd, tmp_path, "twoprod", two, '["deploy/overlays/prod/**"]')
    # Two overlays of the two bases, each one environment's: its own folder is offered first, and planned.
    b2 = {name: text for name, text in two.items() if "overlays" not in name} | {f"deploy/overlays/{env}/{name}": text for env in ("stage", "prod") for name, text in (("kustomization.yaml", _k("../../base", "../../common", "es.yaml")), ("es.yaml", _es_of(f"{env}-only", f"{env}-creds")))}  # fmt: skip
    err = _refused(capfd, tmp_path, "b2", b2, '["deploy/**"]')
    assert "; narrow it in each to that environment's own folder (as deploy/overlays/prod/**); if only deploy/overlays/prod is deployed" in err, err  # fmt: skip
    assert _both(capfd, tmp_path / "b2own", b2, '["deploy/overlays/stage/**"]', '["deploy/overlays/prod/**"]') == ("common, app, stage-only", "common, app, prod-only")  # fmt: skip
    # A base the glob takes in, whose overlay it does not deploy: it counts (paths not alike, as
    # alike ones share plain folders beside one kustomization).
    apart = {"k/base/kustomization.yaml": "resources:\n  - x.yaml\n", "k/base/x.yaml": "a: 1\n", "o/prod/kustomization.yaml": _k("../../k/base"), "k/app/es.yaml": STORE + "---\n" + _es("app")}  # fmt: skip
    assert "which takes in the folders k/app, k/base:" in _refused(capfd, tmp_path, "apart", apart, '["k/**"]', '["k/**", "x/**"]')  # fmt: skip


# Each overlay over one base, with an ExternalSecret of its own writing the same Secret; then what is added beside them.
SIBLINGS = {"base/kustomization.yaml": _k("store.yaml"), "base/store.yaml": STORE} | {f"overlays/{env}/{name}": text for env in ("stage", "prod") for name, text in (("kustomization.yaml", _k("../../base", "es.yaml")), ("es.yaml", _es(f"pinecone-{env}")))}  # fmt: skip


@pytest.mark.parametrize(
    "added",
    [
        {"all/kustomization.yaml": _k("../overlays/stage", "../overlays/prod")},
        {"zz/kustomization.yaml": "components:\n  - ../overlays/stage\n  - ../overlays/prod\n"},
        {"overlays/prod/kustomization.yaml": _k("../stage", "es.yaml")},
        {"overlays/stage/x/kustomization.yaml": _k("../../prod")},
        {"overlays/kustomization.yaml": ""},
        {"overlays/Kustomization": ""},
    ],
)
def test_no_kustomization_beside_two_overlays_makes_them_one(tmp_path, capfd, monkeypatch, added):
    # An aggregator outside the glob, by resources or as components; one overlay taking in the other;
    # one nested in an overlay taking in its sibling; an empty one above them, in another spelling too.
    monkeypatch.setattr(walk, "identity", _folding)
    err = _refused(capfd, tmp_path, "t", SIBLINGS | added, '["overlays/**"]')
    assert "overlays/prod, overlays/stage" in err, err


def _folding(path: str) -> tuple[int, str]:
    # A filesystem that folds names, as NTFS does by its upcase table: each name one entry, in any case.
    return (0, os.path.basename(path).upper())


def _minding(path: str) -> tuple[int, str]:
    # A filesystem that minds case: each name its own entry.
    return (0, path)


def _overlay(env: str, *more: str) -> dict[str, str]:
    return {f"overlays/{env}/store.yaml": STORE, f"overlays/{env}/es.yaml": _es(f"pinecone-{env}"), f"overlays/{env}/reader.yaml": _reader(f"search-{env}"), f"overlays/{env}/kustomization.yaml": _k("store.yaml", "es.yaml", "reader.yaml", *more)}  # fmt: skip


@pytest.mark.parametrize(
    "added",
    [
        _overlay("stage", "../prod"),
        _overlay("stage", "../prod", "../prod/"),
        {"overlays/zz/kustomization.yaml": _k("../prod")},
        {"overlays/zz/kustomization.yaml": _k("../prod", "../prod")},
        {"overlays/zz/kustomization.yaml": _k("../prod/", "./../prod", "../../overlays/prod")},
    ],
)
def test_an_overlay_a_sibling_takes_in_is_never_its_base(tmp_path, capfd, added):
    # One line in one overlay taking in the other, or a new folder beside them that does: two units.
    files = _overlay("stage") | _overlay("prod") | added
    err = _refused(capfd, tmp_path, "t", files, '["overlays/**"]')
    assert "overlays/prod, overlays/stage" in err, err
    # Each environment's own overlay by its own glob: where stage takes prod in, by different globs.
    err = _refused(capfd, tmp_path, "own", files, '["overlays/stage/**"]', '["overlays/prod/**"]')
    assert ("by different globs" in err) is ("overlays/stage/kustomization.yaml" in added), err


def test_a_kustomization_file_kustomize_ignores_on_the_tree_s_filesystem_is_none(tmp_path, capfd, monkeypatch):  # fmt: skip
    # An aggregator spelled as kustomize finds it only where case is ignored: each overlay its own.
    files = SIBLINGS | {"all/KUSTOMIZATION.YAML": _k("../overlays/stage", "../overlays/prod")}
    for ignores in (False, True):
        monkeypatch.setattr(walk, "identity", _folding if ignores else _minding)
        err = _refused(capfd, tmp_path, str(ignores), files, '["overlays/stage/**"]', '["overlays/prod/**"]')  # fmt: skip
        assert bool(err) is ignores, err


def test_a_remedy_names_a_folder_s_own_files_beside_a_folder_inside_it(tmp_path, capfd):
    files = OWN | {f"shared/{name}es.yaml": _es_of(f"shared-{name[:-1] or 'top'}", "shared-creds") for name in ("", "apps/", "secrets/")}  # fmt: skip
    own = '["overlays/stage/**", "shared/**"]', '["overlays/prod/**", "shared/**"]'
    err = _refused(capfd, tmp_path, "one", files, *own)
    assert "which takes in the folders shared, shared/apps, shared/secrets:" in err, err
    assert "(as shared/*.yaml and shared/apps/**)" in err, err
    named = '"shared/*.yaml", "shared/apps/**", "shared/secrets/**"]'
    each = f'["overlays/stage/**", {named}', f'["overlays/prod/**", {named}'
    assert not _refused(capfd, tmp_path, "each", files, *each)

    # A unit whose own files are not `.yaml` files in its folder: they are named, as `shared/*.yaml` takes in none.
    kustomized = OWN | {"shared/kustomization.yml": _k("res/es.yml"), "shared/res/es.yml": _es_of("shared-top", "shared-creds"), "shared/apps/kustomization.yaml": _k("es.yaml"), "shared/apps/es.yaml": _es_of("shared-apps", "shared-creds")}  # fmt: skip
    err = _refused(capfd, tmp_path, "kust", kustomized, *own)
    assert "which takes in the folders shared, shared/apps:" in err and "(as shared/res/es.yml and shared/apps/**)" in err, err  # fmt: skip


def test_each_base_a_glob_both_name_folds_is_said_and_sealed_with_each_plan(tmp_path, capfd, monkeypatch):  # fmt: skip
    # An overlay one folder down taking in another is shaped as a base under its overlay: no path
    # tells them apart, so each fold is said over the plan and sealed with it, for the approver.
    files = {"envs/prod/kustomization.yaml": _k("store.yaml", "es.yaml"), "envs/prod/store.yaml": STORE, "envs/prod/es.yaml": _es("pinecone-prod"), "envs/stage/eu/kustomization.yaml": _k("es.yaml", "../../prod"), "envs/stage/eu/es.yaml": _es_of("pinecone-stage", "stage-creds"), "deploy/base/kustomization.yaml": _k("store.yaml", "es.yaml"), "deploy/base/store.yaml": STORE, "deploy/base/es.yaml": _es_of("app", "app-creds"), "deploy/overlays/prod/kustomization.yaml": _k("../../base")}  # fmt: skip
    graph, space = _tree(tmp_path, files, _two('["envs/**", "deploy/**"]', '["envs/**", "deploy/**"]'))  # fmt: skip
    code, printed, err = _plan(capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json"))  # fmt: skip
    assert code == 0, err
    lines = [
        "deploy/base is taken as a base of deploy/overlays/prod, deployed with it by environments prod and stage (the glob 'deploy/**'): if deploy/base is deployed on its own, name it by a glob of its own in each",
        "envs/prod is taken as a base of envs/stage/eu, deployed with it by environments prod and stage (the glob 'envs/**'): if envs/prod is deployed on its own, name it by a glob of its own in each",
    ]
    for env in ("stage", "prod"):
        inputs = json.loads((tmp_path / f"sync.{env}.json").read_text())["inputs"]
        assert sorted(v for k, v in inputs.items() if k.startswith("folded_")) == lines, inputs
    assert printed.count("What is taken as a base of the kustomization taking it in is listed above as folded: if it is deployed on its own too, name it by a glob of its own in each environment.") == 2  # fmt: skip
    # Sealed, they are said again when the plan is checked or applied.
    capfd.readouterr()
    assert main(["rotate", "check", str(tmp_path / "sync.prod.json")]) in (0, 1)
    assert f"keylineage: folded: {lines[1]}\n" in capfd.readouterr().err
    # At most MAX_UNREAD, then a count.
    monkeypatch.setattr(kubernetes, "MAX_UNREAD", 1)
    code, _, err = _plan(capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "cap.json"))  # fmt: skip
    inputs = json.loads((tmp_path / "cap.stage.json").read_text())["inputs"]
    assert [v for k, v in sorted(inputs.items()) if k.startswith("folded_")] == [lines[1], "1 more base taken so"], inputs  # fmt: skip
    # A glob only one environment names folds nothing either says, and a plan with no fold has no such input.
    graph, space = _tree(tmp_path / "own", files, _two('["envs/**"]', '["deploy/**"]'))
    code, _, err = _plan(capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "own.json"))  # fmt: skip
    assert code == 0, err
    assert not [k for k in json.loads((tmp_path / "own.stage.json").read_text())["inputs"] if k.startswith("folded")]  # fmt: skip


def test_plain_files_at_the_tree_s_top_are_a_folder_of_their_own_never_a_base(tmp_path, capfd):
    # Files at the top and a folder below, by one glob and paths that differ: the remedy's example is
    # the folder's own glob (the top has none but `**`), and the top is not a base an overlay deploys.
    files = {"store.yaml": STORE, "es.yaml": _es("top"), "k8s/app/es.yaml": _es_of("app", "app-creds")}  # fmt: skip
    err = _refused(capfd, tmp_path, "top", files, '["**/*.yaml"]', '["**/*.yaml", "x/**"]')
    assert "by the glob '**/*.yaml', which takes in the folders the top of the tree, k8s/app: each object" in err, err  # fmt: skip
    assert "(as k8s/app/**)" in err, err


def test_a_graph_of_schema_1_9_without_the_record_is_refused(tmp_path, capfd):
    graph, space = _tree(tmp_path, KUSTOMIZED, EVERY)
    document = json.loads(graph.read_text())
    for key, value in (("kustomizations", None), ("kustomization_resources", None), ("kustomizations", "overlays"), ("kustomizations", [1]), ("kustomization_resources", ["a"]), ("kustomization_resources", {"a": "b"}), ("kustomization_resources", {"a": [1]})):  # fmt: skip
        changed = {k: v for k, v in document.items() if k != key} if value is None else document | {key: value}  # fmt: skip
        graph.write_text(json.dumps(changed))
        code, _, err = _plan(capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json"))  # fmt: skip
        assert code == 1 and err == f"keylineage: {graph} does not record which folders hold a kustomization, and which kustomizations each takes in, as a graph of schema 1.10 does (the workspace declares 2 environments): scan again\n", (key, err)  # fmt: skip


def test_an_overlay_is_told_in_a_workspace_of_several_roots(tmp_path, capfd):
    for env in ("stage", "prod"):
        folder = tmp_path / "deploy" / "overlays" / env
        folder.mkdir(parents=True)
        (folder / "es.yaml").write_text(STORE + "---\n" + _es_of(env, f"{env}-creds"))
        (folder / "kustomization.yaml").write_text("resources:\n  - es.yaml\n")
    (tmp_path / "work" / "other").mkdir(parents=True)
    copies = tmp_path / "copies.toml"
    copies.write_text(
        '[copies]\ncred = ["vault:[secret]ml/pinecone#api_key", "aws-sm:prod/pinecone"]\n'
    )
    roots = '[[roots]]\npath = "work"\nas = ""\n\n[[roots]]\npath = "deploy"\nas = "github.com/acme/deploy"\n'  # fmt: skip
    globs = '["github.com/acme/deploy/overlays/**"]'
    space = tmp_path / "keylineage.toml"
    space.write_text('keylineage = "workspace"\nversion = 1\n' + roots + _two(globs, globs))
    graph = tmp_path / "graph.json"
    assert main(["scan", str(space), "--copies", str(copies), "--json", str(graph)]) == 0
    assert json.loads(graph.read_text())["kustomizations"] == ["github.com/acme/deploy/overlays/prod", "github.com/acme/deploy/overlays/stage"]  # fmt: skip
    code, _, err = _plan(
        capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json")
    )
    assert code == 1, err
    assert "which takes in the folders github.com/acme/deploy/overlays/prod, github.com/acme/deploy/overlays/stage" in err  # fmt: skip


def test_a_linked_overlay_is_recorded_by_its_name_in_the_tree_and_never_read_through(
    tmp_path, capfd, monkeypatch
):
    tree = tmp_path / "tree"
    files = {"overlays/stage/kustomization.yaml": "resources:\n  - es.yaml\n", "overlays/stage/es.yaml": OWN["overlays/stage/es.yaml"], "envs/prod/kustomization.yaml": "resources:\n  - es.yaml\n", "envs/prod/es.yaml": OWN["overlays/prod/es.yaml"], "envs/plain/x.yaml": "a: 1\n", "kz/kustomization.yaml": "resources: []\n"}  # fmt: skip
    for name, text in files.items():
        (tree / name).parent.mkdir(parents=True, exist_ok=True)
        (tree / name).write_text(text)
    outside = tmp_path / "outside" / "qa"
    outside.mkdir(parents=True)
    (outside / "kustomization.yaml").write_text("resources: []\n")
    (tmp_path / "outside" / "file.yaml").write_text("a: 1\n")
    (tree / "overlays" / "prod").symlink_to("../envs/prod")  # in the tree, an overlay
    (tree / "overlays" / "qa").symlink_to(outside)  # out of it: what it holds is not asked
    (tree / "overlays" / "plain").symlink_to("../envs/plain")  # in the tree, no kustomization
    (tree / "overlays" / "file.yaml").symlink_to(tmp_path / "outside" / "file.yaml")  # not a folder
    (tree / "overlays" / "gone").symlink_to("../nowhere")  # leads nowhere: not asked
    (tree / "linked").mkdir()
    (tree / "linked" / "kustomization.yaml").symlink_to(
        "../kz/kustomization.yaml"
    )  # a linked file counts
    graph, space = _tree(tmp_path, {}, _two('["overlays/**"]', '["overlays/**"]'))
    recorded = json.loads(graph.read_text())["kustomizations"]
    assert recorded == [
        "envs/prod",
        "kz",
        "linked",
        "overlays/gone",
        "overlays/prod",
        "overlays/qa",
        "overlays/stage",
    ]
    code, _, err = _plan(
        capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json")
    )
    assert code == 1 and "which takes in the folders overlays/gone, overlays/prod, overlays/qa, overlays/stage" in err, err  # fmt: skip
    # A root that is itself reached by a link: what is in it is in it.
    (tmp_path / "via").symlink_to(tree)
    notes = [Note(name, "symlink-not-followed") for name in ("overlays/plain", "overlays/prod")]
    assert walk.kustomizations([], notes, [walk.Root(str(tmp_path / "via"))]) == ["overlays/prod"]
    assert walk.kustomizations([], [Note("a/x", "symlink-not-followed")], [walk.Root(str(tree), "b")]) == []  # fmt: skip
    # A linked directory that cannot be listed does not count as holding a kustomization.
    (tree / "envs" / "locked").mkdir()
    (tree / "overlays" / "locked").symlink_to("../envs/locked")
    monkeypatch.setattr(walk.os, "listdir", lambda _path: (_ for _ in ()).throw(PermissionError))
    assert walk.kustomizations([], [Note("overlays/locked", "symlink-not-followed")], [walk.Root(str(tree))]) == []  # fmt: skip


def test_a_glob_both_name_over_plain_folders_is_shared_only_when_their_paths_are_the_same(tmp_path):
    files = {f"deploy/{name}/es.yaml": STORE + "---\n" + _es_of(name, f"{name}-creds") for name in ("stage", "prod")}  # fmt: skip
    graph, _ = _tree(tmp_path, files)
    document = json.loads(graph.read_text())
    same = [kubernetes.Scope("stage", ("deploy/**",)), kubernetes.Scope("prod", ("deploy/**",))]
    assert kubernetes.overlapping(document, same) == ""
    # A graph without the record counts its units all the same.
    assert kubernetes.overlapping({k: v for k, v in document.items() if k != "kustomizations"}, same) == ""  # fmt: skip
    other = [kubernetes.Scope("stage", ("deploy/**",)), kubernetes.Scope("prod", ("deploy/**", "extra/**"))]  # fmt: skip
    assert "by the glob 'deploy/**', which takes in the folders deploy/prod, deploy/stage" in kubernetes.overlapping(document, other)  # fmt: skip
    # Many are named, then counted.
    many = {f"shared/f{n}/es.yaml": STORE + "---\n" + _es_of(f"f{n}", f"f{n}-creds") for n in range(8)}  # fmt: skip
    graph, _ = _tree(tmp_path / "many", many)
    scopes = [
        kubernetes.Scope("stage", ("shared/**",)),
        kubernetes.Scope("prod", ("shared/**", "x/**")),
    ]
    assert "the folders shared/f0, shared/f1, shared/f2, shared/f3, shared/f4 and 3 more" in kubernetes.overlapping(json.loads(graph.read_text()), scopes)  # fmt: skip


@pytest.mark.parametrize(
    ("files", "paths"),
    [
        # A flat repo, its manifests at the top.
        (
            {"es.yaml": STORE + "---\n" + _es("pinecone"), "search.yaml": _reader("search")},
            '["*.yaml"]',
        ),
        (
            {"es.yaml": STORE + "---\n" + _es("pinecone"), "search.yaml": _reader("search")},
            '["**/*.yaml"]',
        ),
        # One plain folder.
        (
            {
                "k8s/app/es.yaml": STORE + "---\n" + _es("pinecone"),
                "k8s/app/search.yaml": _reader("search"),
            },
            '["*/app/*.yaml"]',
        ),
        (
            {
                "k8s/app/es.yaml": STORE + "---\n" + _es("pinecone"),
                "k8s/app/search.yaml": _reader("search"),
            },
            '["**/app/**"]',
        ),
        # One overlay deployed to two clusters.
        (TREE, '["**/prod/**"]'),
    ],
)
def test_two_environments_of_the_same_paths_deploy_one_set_of_manifests_whatever_the_glob(tmp_path, capfd, files, paths):  # fmt: skip
    graph, space = _tree(tmp_path, files, _two(paths, paths))
    code, _, err = _plan(
        capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json")
    )
    assert code == 0, err
    inputs = json.loads((tmp_path / "sync.prod.json").read_text())["inputs"]
    assert "pinecone" in inputs["external_secrets"]


def test_a_renamed_external_secret_is_never_hidden_by_another_of_its_secret_s_name(tmp_path, capfd):
    # Stage's overlay renames the base; a plain folder of stage's writes the same Secret name unrenamed.
    files = {k: v for k, v in TREE.items() if k.startswith("base/")} | {
        "overlays/stage/kustomization.yaml": "namePrefix: stage-\nresources:\n  - ../../base\n",
        "shared/store.yaml": STORE,
        "shared/es.yaml": _es("other"),
        "shared/dep.yaml": _reader("reader"),
    }
    envs = '[environments.stage]\ncontext = "stage-eu"\nnamespaces = ["ml"]\npaths = ["overlays/stage/**", "shared/**"]\n'  # fmt: skip
    graph, space = _tree(tmp_path, files, envs)
    code, _, err = _plan(
        capfd, graph, space, "--env", "stage", "--out", str(tmp_path / "sync.json")
    )
    assert code == 0, err
    inputs = json.loads((tmp_path / "sync.stage.json").read_text())["inputs"]
    assert (inputs["external_secrets"], inputs["workloads"]) == ("other", "Deployment/reader")
    lines = [v for k, v in inputs.items() if k.startswith("not_handled")]
    assert "Deployment search (base/search.yaml:11) reads the Secret pinecone-creds, made by the ExternalSecret pinecone (base/es.yaml:10), read in overlays/stage, whose namePrefix keylineage does not apply: its name in the cluster is not pinecone; name it with --external-secret" in lines  # fmt: skip


def test_the_overlap_check_judges_each_glob_once_and_is_read_in_bounded_time(monkeypatch):
    # 3,000 objects in shared/ both take in, and 3,000 overlays of a base: each object asks the same glob.
    count = 3_000
    nodes = [{"id": f"es:shared/{n}", "attrs": {"unit": "shared"}} for n in range(count)]
    nodes += [{"id": f"es:o{n}", "attrs": {"unit": f"overlays/o{n}"}} for n in range(count)]
    edges = [
        {
            "src": node["id"],
            "dst": "store",
            "kind": "synced-from",
            "evidence": [
                {"file": f"{node['attrs']['unit']}/es{n}.yaml" if n < count else "base/es.yaml"}
            ],
        }
        for n, node in enumerate(nodes)
    ]
    document = {"nodes": nodes, "edges": edges, "kustomizations": [f"overlays/o{n}" for n in range(count)]}  # fmt: skip
    scopes = [kubernetes.Scope("stage", ("shared/**", "overlays/o0/**")), kubernetes.Scope("prod", ("shared/**", "overlays/o1/**"))]  # fmt: skip
    asked = []
    judge = kubernetes._too_broad
    monkeypatch.setattr(kubernetes, "_too_broad", lambda glob, *rest: asked.append(glob) or judge(glob, *rest))  # fmt: skip
    # CPU time: the clock's waiting under load does not count.
    started = time.process_time()
    assert kubernetes.overlapping(document, scopes) == ""
    assert time.process_time() - started < 5
    assert asked == ["shared/**"]


def test_a_kustomization_no_object_was_read_in_counts_only_when_it_holds_no_unit():
    every = {"overlays/stage", "apps/a/x"}
    recorded = {"overlays", "overlays/stage", "overlays/stage/part", "apps", "other", "other/x"}
    assert kubernetes._unread_kustomizations(every, recorded) == {
        "overlays/stage/part",
        "other",
        "other/x",
    }


@pytest.mark.parametrize("outer", ["empty", "link", "Kustomization"])
def test_a_kustomization_above_two_overlays_never_makes_them_one(tmp_path, capfd, outer):
    # A kustomization file above them that takes neither in (an empty file, a link to nothing): each
    # overlay is read on its own, its own unit, and each plan would take the other's. One that takes
    # both in reads them in its own unit: one folder, deployed whole.
    files = dict(KUSTOMIZED)
    if outer == "empty":
        files["overlays/kustomization.yaml"] = ""
    elif outer == "Kustomization":
        files["overlays/Kustomization"] = ""
    else:
        (tmp_path / "tree" / "overlays").mkdir(parents=True)
        (tmp_path / "tree" / "overlays" / "kustomization.yaml").symlink_to("../nowhere.yaml")
    graph, space = _tree(tmp_path, files, EVERY)
    assert "overlays" in json.loads(graph.read_text())["kustomizations"]
    code, _, err = _plan(
        capfd, graph, space, "--env", "stage,prod", "--out", str(tmp_path / "sync.json")
    )
    assert code == 1 and "which takes in the folders overlays/prod, overlays/stage:" in err, err


def test_a_kustomization_file_s_name_in_another_case_counts_where_its_folder_finds_it(tmp_path, capfd, monkeypatch):  # fmt: skip
    files = OWN | {"overlays/stage/KUSTOMIZATION.YAML": "resources:\n  - es.yaml\n", "overlays/prod/Kustomization.yaml": "resources:\n  - es.yaml\n", "envs/qa/Kustomization.YML": "resources: []\n"}  # fmt: skip
    for found, recorded, code_wanted in ((True, ["envs/qa", "linked/qa", "lk", "overlays/prod", "overlays/stage"], 1), (False, [], 0)):  # fmt: skip
        asked: list[str] = []
        entry = _folding if found else _minding
        monkeypatch.setattr(walk, "identity", lambda place, entry=entry, asked=asked: asked.append(place) or entry(place))  # fmt: skip
        at = tmp_path / str(found)
        (at / "tree" / "linked").mkdir(parents=True)
        (at / "tree" / "linked" / "qa").symlink_to("../envs/qa")
        (at / "tree" / "lk").mkdir()
        (at / "tree" / "lk" / "KUSTOMIZATION.YAML").symlink_to("../envs/qa/Kustomization.YML")
        graph, space = _tree(at, files, EVERY)
        assert json.loads(graph.read_text())["kustomizations"] == recorded
        # Each asked of its own folder, on disk, by kustomize's own names.
        tree = os.path.realpath(at / "tree")
        mine = {(os.path.relpath(os.path.dirname(place), tree), os.path.basename(place)) for place in asked if os.path.realpath(os.path.dirname(place)).startswith(tree)}  # fmt: skip
        assert {("overlays/prod", "kustomization.yaml"), ("overlays/stage", "Kustomization"), ("envs/qa", "kustomization.yml")} <= mine, mine  # fmt: skip
        code, _, err = _plan(capfd, graph, space, "--env", "stage,prod", "--out", str(at / "sync.json"))  # fmt: skip
        # Where it does not, kustomize finds no kustomization: plain folders, deployed as they are.
        assert code == code_wanted, err
        if code:
            assert "which takes in the folders overlays/prod, overlays/stage:" in err, err
    # Kustomize's own names count without asking; outside a scan, only they count.
    monkeypatch.setattr(walk, "identity", lambda place: pytest.fail(f"asked {place}"))
    assert walk.kustomize_finds("/nowhere", "Kustomization") and walk.kustomize_finds("/nowhere", "kustomization.yml")  # fmt: skip
    assert not walk.is_kustomization("a/kustomization.YML")
    assert walk.is_kustomization("a/kustomization.YML", {"a/kustomization.YML"})
    assert walk.unit_roots(["a/KUSTOMIZATION.yaml", "b/Chart.yaml", "c/chart.yaml", "d/Kustomization"]) == {"b", "d"}  # fmt: skip
    # No rule of case: a name the folder's filesystem folds to one of kustomize's (NTFS's dotless i) counts.
    monkeypatch.setattr(walk, "identity", _folding)
    assert walk.kustomize_finds("/r", "kustom\u0131zation.yaml") and not walk.kustomize_finds("/r", "kustomizations.yaml")  # fmt: skip
    # Nor any name, where the folder gives nothing for kustomize's own.
    monkeypatch.setattr(walk, "identity", lambda place: None if place.endswith(tuple(walk.KUSTOMIZATION_FILES)) else (0, 0))  # fmt: skip
    assert not walk.kustomize_finds("/r", "KUSTOMIZATION.YAML")
    # A file of a root read under its `as` is asked where it is on disk; each folder once for kustomize's names.
    asked = []
    entries = {
        "/r/in/KUSTOMIZATION.YAML": (0, 1),
        "/r/in/kustomization.yaml": (0, 1),
        "/r/in/es.yaml": (0, 2),
    }
    monkeypatch.setattr(walk, "identity", lambda place: asked.append(place) or entries.get(place))
    where = {f"as/{name}": ("/r", name) for name in ("in/KUSTOMIZATION.YAML", "in/es.yaml", "out/KUSTOMIZATION.YAML")}  # fmt: skip
    found = walk.kustomization_files([*where, "b/Chart.yaml", "c/kustomization.yaml"], where)
    assert found == {"as/in/KUSTOMIZATION.YAML", "c/kustomization.yaml"}
    assert walk.unit_roots([*where, "b/Chart.yaml"], found) == {"as/in", "b"}
    assert sorted(asked) == sorted([*(f"/r/{folder}/{own}" for folder in ("in", "out") for own in walk.KUSTOMIZATION_FILES), "/r/in/KUSTOMIZATION.YAML", "/r/in/es.yaml"])  # fmt: skip


def test_a_folder_finds_a_kustomization_file_by_its_own_name_only_as_that_very_file(tmp_path, monkeypatch):  # fmt: skip
    folder = tmp_path / "f"
    folder.mkdir()
    (folder / "Kustomization.yaml").write_text("")
    # This filesystem's own answer: found in the other case where it ignores case.
    folds = (folder / "kustomization.yaml").exists()
    assert walk.kustomize_finds(str(folder), "Kustomization.yaml") is folds
    assert walk.identity(str(folder / "nothing")) is None
    assert walk.identity(str(folder / "Kustomization.yaml")) == (os.lstat(folder / "Kustomization.yaml").st_dev, os.lstat(folder / "Kustomization.yaml").st_ino)  # fmt: skip
    # Where case is minded, another file of kustomize's own name beside it is not this one.
    other = tmp_path / "other"
    other.write_text("")
    real = os.lstat
    monkeypatch.setattr(walk.os, "lstat", lambda place: real(other) if place.endswith("/kustomization.yaml") else real(place))  # fmt: skip
    assert not walk.kustomize_finds(str(folder), "Kustomization.yaml")
    monkeypatch.setattr(walk.os, "lstat", lambda place: real(folder / "Kustomization.yaml") if place.endswith("/kustomization.yml") else real(place))  # fmt: skip
    assert walk.kustomize_finds(str(folder), "Kustomization.yaml")
    monkeypatch.undo()
    # The scan asks it of its roots, given as one or several, by position or by name.
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "KUSTOMIZATION.YAML").write_text("resources: []\n")
    for found in (True, False):
        monkeypatch.setattr(walk, "identity", _folding if found else _minding)
        wanted = ["."] if found else []
        assert scan(str(tmp_path / "t"))["kustomizations"] == wanted
        assert scan(root=[walk.Root(str(tmp_path / "t"))])["kustomizations"] == wanted
        assert scan(root=[walk.Root(str(tmp_path / "t"), "as")])["kustomizations"] == (["as"] if found else [])  # fmt: skip
    # Where it is found, it is read as a kustomization (one with no extension too), and its folder is
    # one unit, of its files, the base's, and those below it it does not name.
    k = tmp_path / "k"
    for place, text in {"k/kustomization": _k("sub/es.yaml", "../base"), "k/sub/es.yaml": _es("app"), "k/other/es.yaml": _es("other"), "base/kustomization.yaml": _k("es.yaml"), "base/es.yaml": _es("app")}.items():  # fmt: skip
        (k / place).parent.mkdir(parents=True, exist_ok=True)
        (k / place).write_text(text)
    for found, recorded, takes, units in ((True, ["base", "k"], {"k": ["base"]}, ["k"]), (False, ["base"], {}, ["base", "k/other", "k/sub"])):  # fmt: skip
        monkeypatch.setattr(walk, "identity", _folding if found else _minding)
        graph = scan(str(k))
        assert (graph["kustomizations"], graph["kustomization_resources"]) == (recorded, takes)
        assert sorted({node["attrs"]["unit"] for node in graph["nodes"] if node.get("attrs", {}).get("unit")}) == units  # fmt: skip
    # A resource that names such a file, not its folder, is said to, as one naming kustomize's own name is.
    named = tmp_path / "named"
    for place, text in {"p/KUSTOMIZATION.YAML": _k(), "q/kustomization.yaml": _k("../p/KUSTOMIZATION.YAML")}.items():  # fmt: skip
        (named / place).parent.mkdir(parents=True, exist_ok=True)
        (named / place).write_text(text)
    for found in (True, False):
        monkeypatch.setattr(walk, "identity", _folding if found else _minding)
        why = {u["text"]: u["reason"] for u in scan(str(named))["unresolved"] if u["reader"] == "kustomize"}  # fmt: skip
        assert (why.get("../p/KUSTOMIZATION.YAML") == "kustomize resource names a kustomization file instead of its directory") is found, why  # fmt: skip


def test_the_units_one_glob_takes_in_are_counted_in_bounded_time():
    count = 8_000
    nodes = [{"id": f"es:{n}", "attrs": {"unit": f"apps/a{n}/x"}} for n in range(count)]
    edges = [{"src": f"es:{n}", "dst": "store", "kind": "synced-from", "evidence": [{"file": f"apps/a{n}/x/es.yaml"}]} for n in range(count)]  # fmt: skip
    recorded = [f"apps/a{n}" for n in range(count)] + [f"apps/a{n}/x/y" for n in range(count)] + [f"apps/k{n}" for n in range(count)]  # fmt: skip
    document = {"nodes": nodes, "edges": edges, "kustomizations": recorded}
    scopes = [
        kubernetes.Scope("stage", ("apps/**",)),
        kubernetes.Scope("prod", ("apps/**", "x/**")),
    ]
    # CPU time: the clock's waiting under load does not count.
    started = time.process_time()
    assert "and 23995 more" in kubernetes.overlapping(document, scopes)
    assert time.process_time() - started < 5


def test_a_unit_is_taken_in_by_its_folder_and_one_sound_glob_is_enough(tmp_path):
    graph, _ = _tree(tmp_path, COMMON)
    document = json.loads(graph.read_text())
    # `overlays/*` takes in no file, but each overlay's folder: two units, not a base.
    unrecorded = {k: v for k, v in document.items() if k != "kustomizations"}
    scopes = [kubernetes.Scope("stage", ("overlays/*",)), kubernetes.Scope("prod", ("overlays/*", "x/**"))]  # fmt: skip
    assert "by the glob 'overlays/*', which takes in the folders overlays/prod, overlays/stage:" in kubernetes.overlapping(unrecorded, scopes)  # fmt: skip
    # Beside `shared/**`, a glob both name that also takes in another kustomization changes nothing.
    recorded = document | {"kustomizations": [*document["kustomizations"], "sx"]}
    scopes = [kubernetes.Scope(env, (f"overlays/{env}/**", "shared/**", "s*/**")) for env in ("stage", "prod")]  # fmt: skip
    assert kubernetes.overlapping(recorded, scopes) == ""
    assert "by the glob 's*/**', which takes in the folders shared, sx" in kubernetes.overlapping(recorded, [kubernetes.Scope(env, (f"overlays/{env}/**", "s*/**")) for env in ("stage", "prod")])  # fmt: skip
