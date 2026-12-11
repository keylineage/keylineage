"""What changed between two graphs."""

from __future__ import annotations

import json

from conftest import write_tree

from keylineage.cli import main
from keylineage.diff import diff
from keylineage.scan import scan, to_json

JOB = '{"env": {\n  "A_KEY": "{{secrets/s/a}}",\n  "B_KEY": "{{secrets/s/b}}"\n}}\n'


def test_a_new_finding_one_gone_and_the_facts_added_and_removed_are_each_said(tmp_path):
    old = scan(
        write_tree(
            tmp_path / "old",
            {
                "job.json": JOB,
                "app.py": "import os\nA = os.environ['A_KEY']\nB = os.environ['B_KEY']\nC = os.environ['C_KEY']\n",
            },
        )
    )
    new = scan(
        write_tree(
            tmp_path / "new",
            {
                "job.json": JOB.replace("B_KEY", "B_KEY_RENAMED"),
                "app.py": "import os\nA = os.environ['A_KEY']\nB = os.environ['B_KEY']\n",
            },
        )
    )
    text = diff(old, new)

    assert text.startswith("keylineage diff: ")
    # Broken first, then dead, then what is not known.
    found = text.split("New findings (2)\n")[1].split("\n\n")[0].splitlines()
    assert found == [
        "  dead      bound-not-named  databricks:s/b: bound as B_KEY_RENAMED; no code read in this repository names it",
        "  not known no-binding-read  env:.:B_KEY: code reads it; nothing read in this repository binds that name",
    ]
    assert "Findings gone (1)\n  not known no-binding-read  env:.:C_KEY\n" in text
    assert "  file:app.py  reads  env:.:C_KEY\n" in text.split("Removed")[1]
    assert diff(new, new).endswith("  nothing changed\n")


def test_a_kind_of_finding_no_group_has_is_said_as_other():
    old = {"edges": [], "gaps": []}
    gaps = [
        {"kind": "something-new", "node": "n", "detail": "d"},
        {"kind": "not-in-store", "node": "m", "detail": "e"},
        {"kind": "no-reference-read", "node": "a", "detail": "f"},
    ]
    new = {"edges": [{"kind": "not-a-fact", "src": "a", "dst": "b"}], "gaps": gaps}
    text = diff(old, new)
    # Broken before dead before the rest, whatever the alphabet says.
    assert text.splitlines()[4:7] == [
        "  broken    not-in-store  m: e",
        "  dead      no-reference-read  a: f",
        "  other     something-new  n: d",
    ]
    assert "Added" not in text


def test_the_diff_command_takes_two_saved_graphs_and_nothing_else(tmp_path, capsys):
    root = write_tree(tmp_path / "tree", {"job.json": JOB})
    graph = tmp_path / "graph.json"
    graph.write_text(to_json(scan(root)))
    assert main(["diff", str(graph), str(graph)]) == 0
    assert capsys.readouterr().out.endswith("  nothing changed\n")
    assert main(["diff", str(graph), root]) == 1
    assert capsys.readouterr().err.startswith("keylineage: ")
    graph.write_text(json.dumps({"$keylineage": "probe"}))
    assert main(["diff", str(graph), str(graph)]) == 1


def test_one_entry_bound_under_two_names_is_two_findings_and_each_is_said_when_it_goes():
    def bound(*names: str, repository: str = ".") -> dict:
        gaps = [
            {
                "kind": "bound-not-named",
                "node": "aws-sm:db",
                "name": name,
                "repository": repository,
                "detail": f"bound as {name}",
            }
            for name in names
        ]
        return {"edges": [], "gaps": gaps}

    text = diff(bound("DB_URL"), bound("DB_URL", "DB_URL_OLD"))
    assert "New findings (1)\n  dead      bound-not-named  aws-sm:db: bound as DB_URL_OLD\n" in text
    text = diff(bound("DB_URL", "DB_URL_OLD"), bound("DB_URL"))
    assert "Findings gone (1)\n  dead      bound-not-named  aws-sm:db as DB_URL_OLD\n" in text
    text = diff(bound("DB_URL", repository="api"), bound("DB_URL", repository="web"))
    assert "Findings gone (1)\n  dead      bound-not-named  aws-sm:db as DB_URL in api\n" in text


def test_graphs_of_two_schemas_are_said_to_be_so_since_one_thing_may_be_named_two_ways():
    old = {
        "schema": "1.1",
        "edges": [],
        "gaps": [{"kind": "no-reference-read", "node": "databricks:s/k", "detail": "d"}],
    }
    new = {
        "schema": "1.9",
        "edges": [],
        "gaps": [
            {
                "kind": "no-reference-read",
                "node": "databricks:[h.cloud.databricks.com]s/k",
                "detail": "d",
            }
        ],
    }
    assert (
        "\n  the graphs are of schema 1.1 and 1.9 (this build writes 1.10): some changes may be one thing named two ways."
        in diff(old, new)
    )
    assert "schema" not in diff(new, new) and diff(new, new).endswith("  nothing changed\n")


def test_a_workflow_that_starts_to_set_a_name_and_a_file_that_starts_to_set_one_are_each_said(
    tmp_path,
):
    code = {"app.py": "import os\nos.environ['TOKEN']\nos.environ['MODE']\n", ".git/HEAD": ""}
    workflow = "on: push\njobs:\n  a:\n    runs-on: x\n    env:\n      TOKEN: ${{ secrets.TOKEN }}\n    steps:\n      - run: ./go\n"
    old = scan(write_tree(tmp_path / "old", code))
    new = scan(
        write_tree(
            tmp_path / "new",
            {
                **code,
                ".github/workflows/ci.yml": workflow,
                "compose.yaml": "services:\n  a:\n    environment: [MODE]\n",
            },
        )
    )
    added = diff(old, new).split("Added")[1]
    assert "  file:.github/workflows/ci.yml  sets  gh-secret:.:TOKEN\n" in added
    assert "  env:.:MODE  set-in  file:compose.yaml\n" in added


def test_a_second_edge_of_one_kind_between_the_same_ends_under_another_name_is_a_fact():
    def graph(*names: str) -> dict:
        edges = [{"kind": "env", "src": "k8s:db", "dst": "app:api", "name": n} for n in names]
        return {"edges": edges, "gaps": []}

    text = diff(graph("DB_PASSWORD"), graph("DB_PASSWORD", "LEGACY_ADMIN_PASSWORD"))
    assert "1 facts added, 0 removed" in text
    assert "  k8s:db  env  app:api as LEGACY_ADMIN_PASSWORD\n" in text
    text = diff(graph("DB_PASSWORD", "LEGACY_ADMIN_PASSWORD"), graph("DB_PASSWORD"))
    assert "0 facts added, 1 removed" in text
