"""The browser page: one file, the graph inside it as data, and nothing in it that data could turn into markup."""

from __future__ import annotations

import json
import os
import re
import shlex
from pathlib import Path

from conftest import write_tree

from keylineage.audit import audit, findings
from keylineage.cli import main
from keylineage.scan import scan, to_json
from keylineage.ui import _TEMPLATE, RECIPE_OPTIONS, embedded, page, rotations

SAMPLE = Path(__file__).parent.parent / "examples" / "sample"
TITLE = "Sample: where secrets are referenced and stored"
DATA = re.compile(r'<script id="graph" type="application/json">(.*?)</script>', re.DOTALL)


def everything_in(text: str) -> dict:
    (found,) = DATA.findall(text)
    return json.loads(found)


def data_of(text: str) -> dict:
    """The graph the page holds."""
    return everything_in(text)["graph"]


def test_the_sample_page_is_the_recorded_page():
    actual = page(scan(str(SAMPLE)), TITLE)
    golden = SAMPLE.parent / "sample.ui.html"
    if os.environ.get("KEYLINEAGE_UPDATE_GOLDEN"):
        golden.write_text(actual, encoding="utf-8")

    assert actual == golden.read_text(encoding="utf-8")


def test_the_page_holds_the_whole_graph_and_gives_it_back_unchanged():
    document = scan(str(SAMPLE))
    text = page(document)

    assert text.startswith('<!doctype html>\n<html lang="en">') and text.endswith("</html>\n")
    assert data_of(text) == document
    assert text.count("<script") == 2 and text.count("</script>") == 2
    assert "<title>Where secrets are referenced and stored</title>" in text
    assert page(document) == text


def test_nothing_in_the_graph_can_close_the_data_block_or_become_markup():
    hostile = '</script><script>alert(1)</script><!-- <img src=x onerror=alert(2)> &amp; \u2028 "quoted" \\'
    document = {
        "nodes": [{"id": hostile, "kind": "vault", "attrs": {"note": hostile}}],
        "edges": [
            {
                "src": hostile,
                "dst": hostile,
                "kind": hostile,
                "name": hostile,
                "evidence": [{"file": hostile, "line": 1, "text": hostile}],
            }
        ],
        "gaps": [{"kind": hostile, "node": hostile, "detail": hostile}],
        "unresolved": [{"file": hostile, "line": 2, "reason": hostile, "text": hostile}],
        "notes": [{"file": hostile, "kind": hostile}],
    }
    text = page(document, title=hostile)
    inside = DATA.findall(text)[0]

    # The data comes back exactly, and while it is in the page it holds no bracket or ampersand at all.
    assert data_of(text) == document
    assert not set("<>&") & set(inside)
    assert text.count("<script") == 2 and text.count("</script>") == 2
    # Outside the data the hostile text appears only in the title and heading, escaped as text.
    outside = text.replace(inside, "")
    assert "<script>alert" not in outside and "<img" not in outside and "<!-- <img" not in outside
    assert outside.count("&lt;/script&gt;&lt;script&gt;alert(1)") == 2
    assert "<title>&lt;/script&gt;&lt;script&gt;alert(1)" in text


def test_embedded_data_is_ascii_json_with_three_characters_escaped():
    assert (
        embedded({"a": "<b>&c</b>é\u2028"})
        == '{"a":"\\u003cb\\u003e\\u0026c\\u003c/b\\u003e\\u00e9\\u2028"}'
    )
    assert json.loads(embedded({"a": "<b>&c</b>é\u2028"})) == {"a": "<b>&c</b>é\u2028"}
    assert embedded({"b": 1, "a": 2}) == '{"a":2,"b":1}'


def test_a_long_title_with_control_characters_is_cut_and_cleaned():
    text = page({}, title="line\none\x1b[31m " + "x" * 400)

    title = re.search(r"<title>(.*?)</title>", text).group(1)
    assert "\n" not in title and "\x1b" not in title and len(title) == 200


def test_the_page_loads_nothing_from_anywhere():
    # The only address in the page is the name of the SVG vocabulary, which is never fetched.
    assert re.findall(r"https?://[^\s\"']+", _TEMPLATE) == ["http://www.w3.org/2000/svg"]
    for loader in (
        " src=",
        " href=",
        "@import",
        "url(",
        "fetch(",
        "XMLHttpRequest",
        "WebSocket",
        "import(",
        "<link",
        "<iframe",
        "<img",
    ):
        assert loader not in _TEMPLATE, loader


def test_the_script_puts_text_on_the_page_only_as_text():
    for risky in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        'setAttribute("on',
        "srcdoc",
    ):
        assert risky not in _TEMPLATE, risky
    assert "textContent" in _TEMPLATE and '"use strict";' in _TEMPLATE


def test_the_ui_command_writes_the_page_from_a_directory_or_a_saved_graph(tmp_path, capsys):
    out, graph = tmp_path / "page.html", tmp_path / "graph.json"

    assert (
        main(["ui", str(SAMPLE), "--out", str(out), "--title", TITLE, "--exclude", "argo/**"]) == 0
    )
    assert out.read_text(encoding="utf-8") == page(scan(str(SAMPLE), exclude=["argo/**"]), TITLE)

    assert main(["scan", str(SAMPLE), "--json", str(graph)]) == 0
    assert main(["ui", str(graph), "--out", str(out)]) == 0
    assert data_of(out.read_text(encoding="utf-8")) == json.loads(to_json(scan(str(SAMPLE))))
    assert capsys.readouterr().err == ""


def test_a_page_left_in_a_tree_is_not_read_by_the_next_scan(tmp_path):
    (tmp_path / "job.json").write_text('{"E_KEY": "{{secrets/s/k}}"}', encoding="utf-8")
    (tmp_path / "page.html").write_text(page(scan(str(tmp_path))), encoding="utf-8")

    assert scan(str(tmp_path))["files"] == {"read": 1}


def test_the_page_holds_the_audit_of_all_and_of_each_repository(tmp_path):
    root = write_tree(
        tmp_path,
        {
            "a/job.json": '{"A_KEY": "{{secrets/s/a}}"}',
            "b/job.json": '{"B_KEY": "{{secrets/s/b}}"}',
        },
    )
    for name in ("a", "b"):
        (tmp_path / name / ".git").mkdir()
    document = scan(root)
    held = everything_in(page(document))

    assert set(held["audits"]) == {"", "a", "b"}
    assert held["audits"][""] == findings(document) and held["audits"]["a"] == findings(
        document, "a"
    )
    # One repository: no audit of each, since there is only the one.
    assert set(everything_in(page(scan(str(SAMPLE))))["audits"]) == {""}


def test_the_text_audit_is_what_the_page_holds_printed(tmp_path):

    document = scan(str(SAMPLE))
    found = findings(document)
    lines = audit(document).splitlines()
    assert lines[0] == found["summary"]
    assert all(
        item["line"] in lines
        for group in found["groups"]
        for section in group["sections"]
        for item in section["items"]
    )
    assert all(
        item["line"] in lines and item["line"].strip().startswith(item["node"])
        for item in found["in_use"]
    )


def test_each_store_entry_a_recipe_can_write_gets_a_command_that_rotate_plan_accepts(
    tmp_path, capsys
):
    document = scan(str(SAMPLE))
    found = rotations(document)
    writable = {
        n["id"]
        for n in document["nodes"]
        if n["kind"] in ("aws-secretsmanager", "databricks")
        or (
            n["kind"] == "vault" and n["attrs"].get("field")
        )  # a Vault secret is written by its field
        or (
            n["kind"] == "azure-keyvault"
            and n["attrs"].get("object_type", "secret") == "secret"
            and n["attrs"].get("vault")  # a vault not written is no vault to write to
        )
    }
    assert set(found) == writable and found
    assert "azure-kv:langsmith-api-key" not in found

    # Filled in, every command is one `keylineage rotate plan` takes as it stands.
    filled = {
        "<IAM_USER>": "svc-user",
        "<ACCESS_KEY_ID>": "AKIAABCDEFGHIJKLMNOP",
        "<RESOURCE_GROUP>": "rg",
        "<STORAGE_ACCOUNT>": "acct",
        "<AI_ACCOUNT>": "acct",
        "<key1|key2>": "key1",
        "<APPLICATION_ID>": "00000000-0000-0000-0000-000000000001",
        "<SECRET_KEY_ID>": "00000000-0000-0000-0000-000000000002",
        "<TOKEN_ID>": "0123456789abcdef0123",
        "<PROJECT_ID>": "11111111-2222-3333-4444-555555555555",
        "<ORG_ID>": "-Org_00000000000001",
        "<API_KEY_ID>": "aaaaaaaa-0000-0000-0000-000000000001",
        "<KEY_NAME>": "PINECONE__PROD__PROJECT_EDITOR__V1",
    }
    for entry in found.values():
        assert sorted(entry["commands"]) == sorted(RECIPE_OPTIONS)
        for recipe, command in entry["commands"].items():
            for placeholder, value in filled.items():
                command = command.replace(placeholder, value)
            words = shlex.split(
                command
            )  # as the shell it is pasted into reads it: `[...]` is quoted
            assert words[:3] == ["keylineage", "rotate", "plan"] and "<" not in command, command
            out = tmp_path / "plan.json"
            assert main([*words[1:-1], str(out)]) == 0, command
            assert json.loads(out.read_text())["recipe"] == recipe
    capsys.readouterr()


def test_a_recipe_is_suggested_only_by_what_the_entry_is_sent_to(tmp_path):
    files = {
        "job.json": '{"env": {\n  "AZURE_OPENAI_KEY": "{{secrets/ml/azure}}",\n  "DATABRICKS_TOKEN": "{{secrets/ml/dbx}}",\n  "OTHER": "{{secrets/ml/other}}"\n}}\n',
        "app.py": "import os\nfrom openai import AzureOpenAI\nfrom databricks.sdk import WorkspaceClient\nAzureOpenAI(api_key=os.environ['AZURE_OPENAI_KEY'])\nWorkspaceClient(token=os.environ['DATABRICKS_TOKEN'])\nx = os.environ['OTHER']\n",
    }
    found = rotations(scan(write_tree(tmp_path, files)))

    assert {store: (entry["providers"], entry["suggested"]) for store, entry in found.items()} == {
        "databricks:ml/azure": (["azure-openai"], ["azure-ai-key"]),
        "databricks:ml/dbx": (["databricks"], ["databricks-token"]),
        "databricks:ml/other": ([], []),
    }
    assert found["databricks:ml/azure"]["commands"]["azure-ai-key"].startswith(
        "keylineage rotate plan azure-ai-key --store databricks:ml/azure --resource-group"
    )


def test_a_key_vault_key_or_certificate_gets_no_command():
    document = {
        "nodes": [
            {"id": "azure-kv:v/key:k", "kind": "azure-keyvault", "attrs": {"object_type": "key"}},
            {"id": "azure-kv:v/s", "kind": "azure-keyvault", "attrs": {}},
            {"id": "aws-sm:x#field", "kind": "aws-secretsmanager", "attrs": {}},
        ],
        "edges": [],
    }
    found = rotations(document)
    assert (
        sorted(found) == ["aws-sm:x#field", "azure-kv:v/s"]
        and found["aws-sm:x#field"]["store"] == "aws-sm:x"
    )


def test_a_key_vault_certificate_named_like_a_secret_still_gets_no_command():
    # Its kind is what it says it is, not what its id looks like: a hand-edited graph can name one either way.
    document = {
        "nodes": [
            {
                "id": "azure-kv:old-kv/cert",
                "kind": "azure-keyvault",
                "attrs": {"object_type": "certificate"},
            }
        ],
        "edges": [],
    }
    assert rotations(document) == {}


def test_the_page_can_copy_a_command_and_runs_none():
    assert "navigator.clipboard.writeText" in _TEMPLATE
    for runs in (
        "child_process",
        "XMLHttpRequest",
        "sendBeacon",
        "window.open",
        "location.href",
        "postMessage",
    ):
        assert runs not in _TEMPLATE, runs


def test_an_entry_code_reads_itself_and_sends_on_suggests_the_recipe_its_provider_points_to(
    tmp_path,
):
    code = "from databricks.sdk import WorkspaceClient\nWorkspaceClient(token=dbutils.secrets.get('ml', 'dbx'))\n"
    found = rotations(scan(write_tree(tmp_path, {"app.py": code})))
    assert (found["databricks:ml/dbx"]["providers"], found["databricks:ml/dbx"]["suggested"]) == (
        ["databricks"],
        ["databricks-token"],
    )


def test_a_tree_of_one_repository_has_one_audit(tmp_path):
    root = write_tree(tmp_path, {"one/job.json": '{"A_KEY": "{{secrets/s/a}}"}'})
    (tmp_path / "one" / ".git").mkdir()
    assert set(everything_in(page(scan(root)))["audits"]) == {""}
