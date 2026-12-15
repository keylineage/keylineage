"""Item 33: in the groups that list names code reads, a likely key comes first, and every name is still listed."""

from __future__ import annotations

from conftest import write_tree
from test_ui import everything_in

from keylineage.audit import audit, findings
from keylineage.scan import scan
from keylineage.ui import page

KEY = "In use as a key ({}): sent where a credential goes, bound to a store entry, or named as its key by a vendor's own package"
SPELLED = "Spelled like a key ({}): placed here by its spelling alone, and nothing read shows what it holds"

APP = """\
import os
from openai import OpenAI

level = os.environ["LOG_LEVEL"]
path = os.environ["PATH"]
session = os.environ["SESSION_SECRET"]
client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
zone = os.environ["ZONE"]
"""


def section(document: dict, kind: str, repository: str = "") -> dict:
    return next(
        found
        for group in findings(document, repository)["groups"]
        for found in group["sections"]
        if found["kind"] == kind
    )


def test_what_is_in_use_as_a_key_comes_first_then_what_is_spelled_like_one_then_the_rest(tmp_path):
    document = scan(write_tree(tmp_path, {"app.py": APP}))

    assert (
        "  Read by code, and bound by nothing read (5)\n"
        f"    {KEY.format(1)}\n"
        "      env:.:OPENAI_API_KEY   default key name for openai   app.py:7\n"
        f"    {SPELLED.format(1)}\n"
        "      env:.:SESSION_SECRET   app.py:6\n"
        "    The rest (3)\n"
        "      env:.:LOG_LEVEL   app.py:4\n"
        "      env:.:PATH   app.py:5\n"
        "      env:.:ZONE   app.py:8\n"
    ) in audit(document)


def test_the_findings_hold_each_part_with_its_line_and_every_name_once_in_that_order(tmp_path):
    document = scan(write_tree(tmp_path, {"app.py": APP}))
    found = section(document, "no-binding-read")

    assert [(rank["rank"], rank["line"]) for rank in found["ranks"]] == [
        ("key", f"    {KEY.format(1)}"),
        ("spelled", f"    {SPELLED.format(1)}"),
        ("rest", "    The rest (3)"),
    ]
    assert [item["node"] for item in found["items"]] == [
        "env:.:OPENAI_API_KEY",
        "env:.:SESSION_SECRET",
        "env:.:LOG_LEVEL",
        "env:.:PATH",
        "env:.:ZONE",
    ]
    assert found["items"] == [item for rank in found["ranks"] for item in rank["items"]]
    assert found["line"] == "  Read by code, and bound by nothing read (5)"
    # What the page holds is what the text prints, line for line.
    lines = audit(document).splitlines()
    assert all(item["line"] in lines for item in found["items"])
    assert all(rank["line"] in lines for rank in found["ranks"])


def test_a_group_of_the_rest_alone_is_as_it_was(tmp_path):
    document = scan(
        write_tree(tmp_path, {"app.py": 'import os\nos.environ["PATH"]\nos.environ["ZONE"]\n'})
    )

    assert (
        "  Read by code, and bound by nothing read (2)\n"
        "    env:.:PATH   app.py:2\n"
        "    env:.:ZONE   app.py:3\n"
    ) in audit(document)
    assert "ranks" not in section(document, "no-binding-read")


def test_a_part_with_nothing_in_it_is_left_out(tmp_path):
    code = 'import os\nos.environ["SESSION_SECRET"]\nos.environ["PATH"]\n'
    document = scan(write_tree(tmp_path, {"app.py": code}))

    assert [rank["rank"] for rank in section(document, "no-binding-read")["ranks"]] == [
        "spelled",
        "rest",
    ]
    assert "In use as a key" not in audit(document)


def test_each_repository_is_put_in_order_by_what_is_its_own(tmp_path):
    root = write_tree(
        tmp_path,
        {
            "one/app.py": 'import os\nos.environ["API_TOKEN"]\nos.environ["PATH"]\n',
            "two/app.py": 'import os\nos.environ["PATH"]\n',
        },
    )
    for name in ("one", "two"):
        (tmp_path / name / ".git").mkdir()
    document = scan(root)

    assert [rank["rank"] for rank in section(document, "no-binding-read", "one")["ranks"]] == [
        "spelled",
        "rest",
    ]
    assert "ranks" not in section(document, "no-binding-read", "two")
    assert "      env:one:API_TOKEN   one/app.py:2\n" in audit(document)


PLACES = {
    "app.py": (
        "import os\n"
        + "".join(
            f'os.environ["{name}"]\n'
            for name in ("PAGE_SIZE", "REGION", "API_TOKEN", "BUILD", "RELEASE", "SHA", "MANY")
        )
    ),
    ".env.example": "API_TOKEN=\nREGION=\nMANY=1\n",
    "compose.yaml": (
        "services:\n  web:\n    image: web\n    environment:\n"
        "      - API_TOKEN\n      - PAGE_SIZE=20\n      - REGION=eu\n      - MANY=2\n"
    ),
    "Dockerfile": "FROM python:3.13\nARG BUILD\nENV PAGE_SIZE=10\nENV MANY=3\n",
    ".github/workflows/ci.yml": (
        "on: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    env:\n"
        "      SHA: ${{ github.sha }}\n      MANY: four\n    steps:\n"
        '      - run: echo "RELEASE=1" >> "$GITHUB_ENV"\n'
        "      - run: python app.py\n"
    ),
    "a.env": "MANY=5\n",
    "b.env": "MANY=6\n",
    "c.env": "MANY=7\n",
}


def test_the_audit_says_how_each_file_sets_a_name_and_lists_no_place_twice(tmp_path):
    document = scan(write_tree(tmp_path, PLACES))
    lines = {
        item["node"].rsplit(":", 1)[-1]: item["line"].strip()
        for item in section(document, "set-in-file")["items"]
    }

    assert lines == {
        # A name spelled like a key that no file gives a value: handed in, and left empty in the example.
        "API_TOKEN": "env:.:API_TOKEN   set: handed in by compose.yaml:5; empty in .env.example:1   app.py:4",
        "PAGE_SIZE": "env:.:PAGE_SIZE   set: a literal in Dockerfile:3, compose.yaml:6   app.py:2",
        "REGION": "env:.:REGION   set: a literal in compose.yaml:7; empty in .env.example:2   app.py:3",
        "BUILD": "env:.:BUILD   set: a build argument of Dockerfile:2   app.py:5",
        "RELEASE": "env:.:RELEASE   set: written for later steps by .github/workflows/ci.yml:9   app.py:6",
        "SHA": "env:.:SHA   set: computed in .github/workflows/ci.yml:6   app.py:7",
        # No more files than any other line names, and how many more there are.
        "MANY": "env:.:MANY   set: a literal in .env.example:3, .github/workflows/ci.yml:7, Dockerfile:4, a.env:1, b.env:1, +2 more   app.py:8",
    }
    assert [rank["rank"] for rank in section(document, "set-in-file")["ranks"]] == [
        "spelled",
        "rest",
    ]


def test_only_a_name_set_in_a_file_says_how_and_a_key_written_out_lists_each_place_once(tmp_path):
    # A literal given to a name spelled like a key is a key in a file: a broken reference, with its places as before.
    files = {"app.py": 'import os\nos.environ["API_TOKEN"]\n', "a.env": "API_TOKEN=abc123\n"}
    document = scan(write_tree(tmp_path, files))

    assert [item["line"] for item in section(document, "key-in-file")["items"]] == [
        "    env:.:API_TOKEN   a.env:1, app.py:2"
    ]


def graph(gaps: list[dict], edges: list[dict], names: dict[str, str]) -> dict:
    """A graph written out by hand: the audit reads a saved one the same."""
    return {
        "schema": "1.3",
        "repositories": ["."],
        "nodes": [
            {"id": node, "kind": "env", "attrs": {"repository": ".", "name": name}}
            for node, name in names.items()
        ]
        + [{"id": "k8s-secret:.:_/app#key", "kind": "k8s-secret", "attrs": {"unit": "."}}],
        "edges": edges,
        "gaps": gaps,
    }


def edge(src: str, dst: str, kind: str, file: str = "", line: int = 1, **attrs: str) -> dict:
    return {
        "src": src,
        "dst": dst,
        "kind": kind,
        "name": "",
        "attrs": attrs,
        "evidence": [{"file": file, "line": line, "reader": "", "text": ""}] if file else [],
    }


def test_a_name_a_store_binds_is_in_use_as_a_key_and_one_given_only_configuration_is_not_spelled(
    tmp_path,
):
    names = {"env:.:BOUND": "BOUND", "env:.:TOKEN_TTL": "TOKEN_TTL", "env:.:TOKEN": "TOKEN"}
    document = graph(
        [{"kind": "set-in-file", "node": node} for node in [*names, "env:.:GONE"]],
        [
            edge("env:.:BOUND", "k8s-secret:.:_/app#key", "bound-to", "pod.yaml", 3),
            # Every value a file gives it is a number: its spelling says key, what it holds does not.
            edge(
                "env:.:TOKEN_TTL", "file:a.env", "set-in", "a.env", 1, how="literal", shape="number"
            ),
            edge("env:.:TOKEN", "file:a.env", "set-in", "a.env", 2, how="literal", shape="number"),
            edge("env:.:TOKEN", "file:b.env", "set-in", "b.env", 2, how="literal", shape=""),
            edge("env:.:TOKEN", "file:c.env", "set-in", "c.env", 9, how="templated"),
        ],
        names,
    )

    assert [
        (rank["rank"], [item["line"] for item in rank["items"]])
        for rank in section(document, "set-in-file")["ranks"]
    ] == [
        ("key", ["      env:.:BOUND   pod.yaml:3"]),
        (
            "spelled",
            # A way of setting a name that this build has no word for is said in the graph's own.
            ["      env:.:TOKEN   set: a literal in a.env:2, b.env:2; templated in c.env:9"],
        ),
        ("rest", ["      env:.:TOKEN_TTL   set: a literal in a.env:1", "      env:.:GONE"]),
    ]


def test_only_the_groups_of_names_code_reads_are_put_in_order(tmp_path):
    names = {"env:.:API_KEY": "API_KEY"}
    document = graph(
        [{"kind": "multiple-bindings", "node": "env:.:API_KEY", "targets": ["a", "b"]}], [], names
    )

    found = section(document, "multiple-bindings")
    assert "ranks" not in found
    assert [item["line"] for item in found["items"]] == ["    env:.:API_KEY   targets: a, b"]


def test_the_page_shows_each_part_and_folds_the_rest(tmp_path):
    html = page(scan(write_tree(tmp_path, {"app.py": APP})))

    (held,) = [
        found
        for group in everything_in(html)["audits"][""]["groups"]
        for found in group["sections"]
        if found["kind"] == "no-binding-read"
    ]
    assert [(rank["rank"], rank["line"], len(rank["items"])) for rank in held["ranks"]] == [
        ("key", f"    {KEY.format(1)}", 1),
        ("spelled", f"    {SPELLED.format(1)}", 1),
        ("rest", "    The rest (3)", 3),
    ]
    assert 'if (rank.rank === "rest") {' in html
    assert 'const fold = make("details", { class: "rest" });' in html
    assert "if ((section.ranks || []).length) continue;" in html
    assert "details.rest > summary {" in html and "aside h4 {" in html
