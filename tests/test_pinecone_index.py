"""The Pinecone index a client opens (item 40, step 1): a node of its own, which the key is sent to.

Done when the host (else the name) given to `Index`/`index` in Python and JavaScript, written out
or bound once to a name, makes `pinecone-index:HOST` (or `pinecone-index:name:NAME`), the key
`sent-to` it and the index `on` Pinecone; and a host or name in another shape, or computed, is
unresolved and leaves the call an operation, as before.
"""

from __future__ import annotations

import pytest
from conftest import write_tree

from keylineage.cli import main
from keylineage.diagram import markdown
from keylineage.model import PINECONE_HOST, pinecone_index
from keylineage.scan import scan

HOST = "docs-example-4zo0ijk.svc.us-east1-aws.pinecone.io"


def read(tmp_path, files: dict[str, str]) -> dict:
    return scan(write_tree(tmp_path, files))


def sent(document: dict) -> list[tuple[str, str]]:
    return sorted((e["src"], e["dst"]) for e in document["edges"] if e["kind"] == "sent-to")


def unresolved(document: dict) -> list[str]:
    return sorted(f"{u['reason']} | {u['text']}" for u in document["unresolved"])


PY = """
import os
from pinecone import Pinecone

pc = Pinecone(api_key=os.environ["PINECONE_KEY"])
{}
"""


@pytest.mark.parametrize(
    ("call", "index"),
    [
        (f'pc.Index(host="{HOST}")', f"pinecone-index:{HOST}"),
        (f'pc.Index(host="https://{HOST}/")', f"pinecone-index:{HOST}"),
        (
            'pc.Index(host="a-b1c.svc.private.eu-west1-gcp.pinecone.io")',
            "pinecone-index:a-b1c.svc.private.eu-west1-gcp.pinecone.io",
        ),
        ('pc.Index("docs-example")', "pinecone-index:name:docs-example"),
        (f'pc.Index("docs-example", "{HOST}")', f"pinecone-index:{HOST}"),
        (f'pc.index(name="docs-example", host="{HOST}")', f"pinecone-index:{HOST}"),
        (f'pc.IndexAsyncio(host="{HOST}")', f"pinecone-index:{HOST}"),
        (f'HOST = "{HOST}"\nidx = pc.Index(host=HOST)', f"pinecone-index:{HOST}"),
    ],
)
def test_the_index_a_python_client_opens_is_what_its_key_is_sent_to(tmp_path, call, index):
    document = read(tmp_path, {"app.py": PY.format(call)})
    assert sent(document) == [("env:.:PINECONE_KEY", index)]
    on = [(e["src"], e["dst"]) for e in document["edges"] if e["kind"] == "on"]
    assert (index, "provider:pinecone") in on


@pytest.mark.parametrize(
    ("call", "said"),
    [
        ('pc.Index(host="example.com")', "Index(host)"),
        ('pc.Index(host="user@a-b1c.svc.x.pinecone.io")', "Index(host)"),
        ('pc.Index(host="https://user:PLANTEDpass0rd@weird.example.com")', "Index(host)"),
        ('pc.Index("Bad_Name")', "Index(name)"),
        ("pc.Index(host=compute())", "Index(...)"),
        ('h = "a"\nh = "b"\nidx = pc.Index(h)', "Index(...)"),
        ('pc.Index("docs", host=compute())', "Index(name)"),
    ],
)
def test_an_index_not_written_as_pinecone_names_one_is_unresolved_and_the_call_an_operation(
    tmp_path, call, said
):
    document = read(tmp_path, {"app.py": PY.format(call)})
    assert sent(document) == [("env:.:PINECONE_KEY", "operation:pinecone:Index")]
    assert unresolved(document) == [
        f"the Pinecone index it opens is not written as Pinecone names one | {said}"
    ]
    assert "PLANTED" not in str(document)  # no text of an argument is quoted


def test_a_client_made_with_no_key_sends_its_default_key_to_the_index(tmp_path):
    document = read(
        tmp_path,
        {"app.py": f'from pinecone import Pinecone\npc = Pinecone()\npc.Index(host="{HOST}")\n'},
    )
    assert sent(document) == [("env:.:PINECONE_API_KEY", f"pinecone-index:{HOST}")]


def test_other_calls_on_the_client_stay_operations(tmp_path):
    document = read(tmp_path, {"app.py": PY.format("pc.list_indexes()")})
    assert sent(document) == [("env:.:PINECONE_KEY", "operation:pinecone:list_indexes")]
    assert unresolved(document) == []


JS = """
import {{ Pinecone }} from "@pinecone-database/pinecone";
const pc = new Pinecone({{ apiKey: process.env.PINECONE_KEY }});
{}
"""


@pytest.mark.parametrize(
    ("call", "index"),
    [
        (f'pc.index("docs-example", "{HOST}");', f"pinecone-index:{HOST}"),
        ('pc.index("docs-example");', "pinecone-index:name:docs-example"),
        (f'pc.index({{ host: "{HOST}" }});', f"pinecone-index:{HOST}"),
        (f'const host = "{HOST}";\npc.index({{ name: "docs", host }});', f"pinecone-index:{HOST}"),
        (f'pc.Index("docs", "https://{HOST}");', f"pinecone-index:{HOST}"),
    ],
)
def test_the_index_a_javascript_client_opens_is_what_its_key_is_sent_to(tmp_path, call, index):
    document = read(tmp_path, {"app.ts": JS.format(call)})
    assert sent(document) == [("env:.:PINECONE_KEY", index)]


@pytest.mark.parametrize(
    ("call", "said"),
    [
        ('pc.index("docs", "example.com");', "index(host, name)"),
        ('pc.index("docs", "https://user:PLANTEDpass0rd@weird.example.com");', "index(host, name)"),
        ("pc.index(name());", "index(...)"),
        ("pc.index({ host: compute() });", "index(...)"),
        ("pc.index(...args);", "index(...)"),
    ],
)
def test_a_javascript_index_not_written_as_pinecone_names_one_is_unresolved(tmp_path, call, said):
    document = read(tmp_path, {"app.ts": JS.format(call)})
    assert sent(document) == [("env:.:PINECONE_KEY", "operation:pinecone:index")]
    assert [u for u in unresolved(document) if "Pinecone index" in u] == [
        f"the Pinecone index it opens is not written as Pinecone names one | {said}"
    ]
    assert "PLANTED" not in str(document)  # no text of an argument is quoted


def test_a_host_is_matched_whole_in_pinecones_shape():
    assert PINECONE_HOST.fullmatch(HOST)["host"] == HOST  # type: ignore[index]
    for other in (
        "pinecone.io",
        "docs.svc.us-east1-aws.pinecone.io",  # no suffix
        f"{HOST}?x=1",
        f"http://{HOST}",
        f"{HOST}.evil.com",
    ):
        assert PINECONE_HOST.fullmatch(other) is None, other
    assert pinecone_index(name="docs").id == "pinecone-index:name:docs"


def test_the_diagram_names_the_index(tmp_path):
    document = read(tmp_path, {"app.py": PY.format(f'pc.Index(host="{HOST}")')})
    assert f"pinecone index {HOST}" in markdown(document)


def test_other_javascript_calls_on_the_client_stay_operations(tmp_path):
    document = read(tmp_path, {"app.ts": JS.format("pc.listIndexes();")})
    assert sent(document) == [("env:.:PINECONE_KEY", "operation:pinecone:listIndexes")]
    assert unresolved(document) == []


def test_explain_lists_the_index_and_the_key_sent_to_it(tmp_path, capsys):
    root = write_tree(tmp_path, {"app.py": PY.format(f'pc.Index(host="{HOST}")')})
    assert main(["explain", root, "pinecone-index"]) == 0
    out = capsys.readouterr().out
    assert f"pinecone-index:{HOST}" in out and "env:.:PINECONE_KEY" in out
    # The scan's summary lists it among what keys are sent to.
    assert main(["scan", root]) == 0
    summary = capsys.readouterr().out.split("Endpoints and the keys sent to each", 1)[1]
    assert f"pinecone-index:{HOST}" in summary.split("\n\n", 1)[0]


def test_a_secret_sent_to_an_index_stays_a_secret_whatever_its_name_says(tmp_path):
    flow = (
        "on: push\njobs:\n  run:\n    runs-on: x\n    env:\n"
        "      PINECONE_KEY: ${{ secrets.PINECONE_KEY }}\n    steps:\n      - run: python app.py\n"
    )
    document = scan(
        write_tree(
            tmp_path,
            {"app.py": PY.format(f'pc.Index(host="{HOST}")'), ".github/workflows/run.yml": flow},
        ),
        non_secrets=["PINECONE_KEY"],
    )
    node = next(n for n in document["nodes"] if n["id"] == "gh-secret:.:PINECONE_KEY")
    assert node["attrs"].get("non_secret") != "yes"
