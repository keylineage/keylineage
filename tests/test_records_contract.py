"""A record that `load()` accepts never crashes the join (the second audit of 2026-11-29, contracts).

Each record in `records/` is one the test suite's probes wrote, of each kind. Every field of it is spoiled in turn:
deleted, or given a value of another type. The record is then either refused by `load()`, or scanned, audited,
summarised and drawn without an error, with a tree that names each entry it lists, so each join runs.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from keylineage import diagram, probes, report
from keylineage.audit import audit
from keylineage.cli import main
from keylineage.scan import scan, to_json

RECORDS = Path(__file__).parent / "records"
SPOILS = [
    ("deleted", None),
    ("null", None),
    ("empty", ""),
    ("text", "x y"),
    ("zero", 0),
    ("negative", -1),
    ("true", True),
    ("list", []),
    ("dict", {}),
    ("texts", ["x"]),
    ("numbers", {"x": 1}),
]


def paths(value: object, at: tuple = ()):
    yield at
    if isinstance(value, dict):
        for key, inner in value.items():
            yield from paths(inner, (*at, key))
    elif isinstance(value, list):
        for index, inner in enumerate(value[:3]):
            yield from paths(inner, (*at, index))


def spoiled(document: dict, at: tuple, how: str, value: object) -> dict:
    copy = json.loads(json.dumps(document))
    parent = copy
    for step in at[:-1]:
        parent = parent[step]
    if how == "deleted":
        del parent[at[-1]]
    else:
        parent[at[-1]] = value
    return copy


def references(document: dict) -> list[str]:
    """A reference to each entry the record lists, as a file would write it."""
    found: list[str] = []
    kind = document["kind"]
    if kind == "aws-secrets":
        for region in document["regions"]:
            found += [x for e in region["secrets"]["entries"] for x in (e["arn"], e["arn"][:-7])]
            found += [
                f"arn:aws:ssm:{region['region']}:123456789012:parameter/{e['name'].lstrip('/')}"
                for e in region["parameters"]["entries"]
            ]
    elif kind == "gcp-secrets":
        found += [
            f"projects/{document['project']}/secrets/{e['name']}"
            for r in document["locations"]
            for e in r["entries"]
        ] + [f"projects/{document['project']}/secrets/not-there"]
    elif kind == "azure-keyvault":
        found += [
            f"https://{v['vault']}.vault.azure.net/secrets/{e['name']}"
            for v in document["vaults"]
            for e in v["secrets"]["entries"] + v["deleted"]["entries"]
        ]
    elif kind == "vault-kv":
        found += [
            f"<path:{m['mount']}/data/{s['path']}#k>"
            if m["version"] == "2"
            else f"<path:{m['mount']}/{s['path']}#k>"
            for m in document["mounts"]
            for s in m["secrets"]
        ]
    elif kind == "databricks-secret-scopes":
        found += [
            "{{secrets/" + s["scope"] + "/" + (k["key"] if isinstance(k, dict) else k) + "}}"
            for s in document["scopes"]
            for k in s["keys"] or [{"key": "k"}]
        ]
    return found


@pytest.fixture(scope="module")
def tree(tmp_path_factory) -> str:
    root = tmp_path_factory.mktemp("tree") / "github.com" / "acme" / "api"
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    named: list[str] = []
    workflow: list[str] = []
    for path in sorted(RECORDS.glob("*.json")):
        document = json.loads(path.read_text())
        named += references(document)
        if document["kind"] == "github-actions-secrets":
            workflow += [e["name"] for r in document["repositories"] for e in r["secrets"]]
    (root / "refs.yaml").write_text("".join(f'r{i}: "{x}"\n' for i, x in enumerate(named)))
    (root / "entra.py").write_text(
        "import os\n"
        "from azure.identity import ClientSecretCredential\n"
        "cred = ClientSecretCredential(\n"
        '    "44444444-5555-6666-7777-888888888888",\n'
        '    "11111111-2222-3333-4444-555555555555",\n'
        '    os.environ["AZURE_CLIENT_SECRET"],\n'
        ")\n"
        'cred.get_token("https://graph.microsoft.com/.default")\n'
    )
    (root / ".github" / "workflows").mkdir(parents=True)
    steps = "".join(f"          E{i}: ${{{{ secrets.{n} }}}}\n" for i, n in enumerate(workflow))
    (root / ".github" / "workflows" / "ci.yml").write_text(
        "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n        env:\n"
        + steps
    )
    return str(root.parent.parent.parent)


def test_each_kind_has_a_record_and_its_references_meet_it(tree):
    assert {json.loads(p.read_text())["kind"] for p in RECORDS.glob("*.json")} == set(
        probes.LOADERS
    )
    graph = scan(tree, probes=[probes.load(str(p)) for p in sorted(RECORDS.glob("*.json"))])
    met = {
        e["dst"].split(":", 1)[0]
        for e in graph["edges"]
        if e["kind"] in ("in-secret", "in-scope", "reads", "read-at-runtime")
    }
    assert {"aws-sm", "vault", "gh-secret"} <= met


@pytest.mark.parametrize("name", sorted(p.name for p in RECORDS.glob("*.json")))
def test_a_record_load_accepts_never_crashes_the_join(name, tree, tmp_path):
    good = json.loads((RECORDS / name).read_text())
    crashed: list[str] = []
    for at in list(paths(good)):
        if not at or at[0] in ("$keylineage", "kind", "schema"):
            continue
        for how, value in SPOILS:
            path = tmp_path / name
            path.write_text(json.dumps(spoiled(good, at, how, value)))
            try:
                record = probes.load(str(path))
            except ValueError:
                continue
            try:
                graph = scan(tree, probes=[record])
                audit(graph), report.summary(graph), diagram.markdown(graph)
            except Exception as err:
                crashed.append(f"{'.'.join(map(str, at))} {how}: {type(err).__name__} {err}")
    assert crashed == []


def test_a_graph_the_loader_accepts_never_crashes_a_command_that_reads_one(tree, tmp_path, capsys):
    """The same for a saved graph, through each command that reads one: the first three of each list, spoiled each way
    a field can be of another type. (Every item, each way, 16,775 graphs, was run once on 2026-11-29: none crashed.)"""

    good = json.loads(
        to_json(scan(tree, probes=[probes.load(str(p)) for p in sorted(RECORDS.glob("*.json"))]))
    )
    base = tmp_path / "base.json"
    base.write_text(json.dumps(good))
    dead = next(g["node"] for g in good["gaps"] if g["kind"] == "no-reference-read")
    path = str(tmp_path / "g.json")
    reached = 0
    for at in list(paths(good)):
        if not at or at[0] in ("$keylineage", "schema"):
            continue
        for how, value in (SPOILS[0], SPOILS[1], SPOILS[3], SPOILS[7], SPOILS[8], SPOILS[10]):
            Path(path).write_text(json.dumps(spoiled(good, at, how, value)))
            for argv in (
                ["audit", path],
                ["explain", path, "aws"],
                ["diagram", path],
                ["diff", str(base), path],
                ["clean", "plan", path, "--entry", dead],
            ):
                reached += main(argv) == 0
    capsys.readouterr()
    assert reached > 1000  # most spoiled graphs are read, not refused
