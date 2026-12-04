"""A key written out in a file, not taken from a store: a finding, by its place alone (decision o, 2026-11-29)."""

from __future__ import annotations

import json

from conftest import write_tree

from keylineage.audit import audit
from keylineage.scan import scan

PLANTED = "sk-PLANTED-0000"


def findings(files: dict[str, str], tmp_path) -> dict[str, tuple[str, str]]:
    document = scan(write_tree(tmp_path / "t", files))
    assert PLANTED not in json.dumps(document) + audit(document)
    return {
        g["node"]: (g["kind"], g["detail"])
        for g in document["gaps"]
        if g["kind"] in ("key-in-file", "set-in-file")
    }


def test_a_key_code_reads_and_a_file_writes_out_is_a_key_in_a_file(tmp_path):
    found = findings({
        "app.py": "import os\nos.environ['OPENAI_API_KEY']\nos.environ['LOG_LEVEL']\nos.environ['HANDED']\nos.environ['SENT']\nimport requests\nrequests.get('https://api.example.com/v1', headers={'Authorization': os.environ['SENT']})\n",
        ".env": f"OPENAI_API_KEY={PLANTED}\nLOG_LEVEL=debug\nSENT=abc\n",
        "compose.yaml": "services:\n  a:\n    environment:\n      HANDED_TOKEN: ${{HOST_TOKEN}}\n",
    }, tmp_path)  # fmt: skip
    assert found["env:.:OPENAI_API_KEY"] == (
        "key-in-file",
        "code reads it as a key; it is written out in .env, not taken from a store",
    )
    # A name code sends as a key is one, whatever it is called.
    assert found["env:.:SENT"][0] == "key-in-file"
    # A literal that is configuration, and a key handed in from the shell, are set in a file, and no more.
    assert found["env:.:LOG_LEVEL"][0] == "set-in-file"


def test_a_key_passed_as_a_literal_or_written_in_a_header_is_a_key_in_its_file(tmp_path):
    found = findings({
        "client.py": f"from openai import OpenAI\nclient = OpenAI(api_key='{PLANTED}')\nclient.chat.completions.create(model='x', messages=[])\n",
        "call.sh": f'curl -H "Authorization: Bearer {PLANTED}" https://api.example.com/v1/x\ncurl -H "Authorization: Bearer" https://api.example.com/v1/y\n',
    }, tmp_path)  # fmt: skip
    assert set(found) == {"file:client.py", "file:call.sh"}
    assert found["file:call.sh"] == (
        "key-in-file",
        "a key is written out in it, and sent to endpoint:GET:api.example.com/v1/x; it is taken from no store",
    )
    assert found["file:client.py"][0] == "key-in-file"


def test_a_workflow_s_secret_expression_in_a_header_is_no_key_written_out(tmp_path):
    workflow = 'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: curl -H "Authorization: Bearer ${{ secrets.API_TOKEN }}" https://api.example.com\n'
    assert findings({".github/workflows/ci.yml": workflow}, tmp_path) == {}


def test_the_audit_lists_a_key_in_a_file_among_what_is_broken(tmp_path):
    text = audit(
        scan(
            write_tree(
                tmp_path / "t",
                {"call.sh": f'curl -u "admin:{PLANTED}" https://api.example.com/v1/x\n'},
            )
        )
    )
    assert (
        "A key written out in a file, where whoever reads the file has it, not taken from a store (1)"
        in text
    )
    assert "    file:call.sh   call.sh:1" in text and PLANTED not in text
