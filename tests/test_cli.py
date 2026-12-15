"""The command line, run in process."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import write_tree

from keylineage import cli
from keylineage.cli import BROKEN_PIPE, main
from keylineage.model import SCHEMA
from keylineage.scan import scan, to_json

VAULT_RECORD = Path(__file__).parent.parent / "examples" / "sample.vault-probe.json"
FILES = {
    "chart/Chart.yaml": "name: api\n",
    "chart/templates/pod.yaml": """
    apiVersion: v1
    kind: Pod
    metadata:
      name: api
    spec:
      containers:
        - name: api
          env:
            - name: PINECONE_API_KEY
              valueFrom:
                secretKeyRef:
                  name: pinecone
                  key: api-key
    """,
    "chart/templates/es.yaml": """
    apiVersion: external-secrets.io/v1beta1
    kind: ExternalSecret
    metadata:
      name: pinecone
    spec:
      secretStoreRef:
        name: backend
      data:
        - secretKey: api-key
          remoteRef:
            key: pinecone-api-key
    """,
    "chart/templates/store.yaml": """
    apiVersion: external-secrets.io/v1beta1
    kind: SecretStore
    metadata:
      name: backend
    spec:
      provider:
        azurekv:
          vaultUrl: https://example-kv.vault.azure.net
    """,
}


def test_scan_prints_the_chain_from_workload_to_store(tmp_path: Path, capsys):
    root = write_tree(tmp_path, FILES)

    assert main(["scan", root]) == 0
    out = capsys.readouterr().out

    assert "4 files read" in out
    assert (
        "env PINECONE_API_KEY  ->  k8s-secret:chart:_/pinecone#api-key  ->  azure-kv:example-kv/pinecone-api-key"
        in out
    )
    assert "Gaps" not in out and "Unresolved" not in out


def test_scan_json_to_stdout_is_the_graph_and_nothing_else(tmp_path: Path, capsys):
    root = write_tree(tmp_path, FILES)

    assert main(["scan", root, "--json", "-"]) == 0
    out = capsys.readouterr().out

    assert out == to_json(scan(root))
    assert json.loads(out)["schema"] == SCHEMA


def test_explain_reads_a_directory_or_a_saved_graph(tmp_path: Path, capsys):
    root = write_tree(tmp_path / "repo", FILES)
    graph = tmp_path / "graph.json"

    assert main(["scan", root, "--json", str(graph)]) == 0
    capsys.readouterr()

    assert main(["explain", root, "pinecone#api-key"]) == 0
    from_directory = capsys.readouterr().out
    assert main(["explain", str(graph), "pinecone#api-key"]) == 0
    from_graph = capsys.readouterr().out

    assert from_directory == from_graph
    assert (
        "env PINECONE_API_KEY  <-  workload:chart:Pod/_/api   chart/templates/pod.yaml:12"
        in from_directory
    )


def test_explain_says_when_nothing_matches(tmp_path: Path, capsys):
    root = write_tree(tmp_path, FILES)

    assert main(["explain", root, "no-such-secret"]) == 1
    assert "no node id contains" in capsys.readouterr().err


def test_a_root_that_is_not_a_directory_is_an_error(tmp_path: Path, capsys):
    assert main(["scan", str(tmp_path / "missing")]) == 1
    assert "is not a directory" in capsys.readouterr().err


def test_a_graph_of_another_schema_is_refused(tmp_path: Path, capsys):
    graph = tmp_path / "graph.json"
    graph.write_text('{"$keylineage": "graph", "schema": "2.0", "nodes": []}', encoding="utf-8")

    assert main(["explain", str(graph), "x"]) == 1
    assert "schema" in capsys.readouterr().err


@pytest.mark.parametrize(
    "edit",
    [
        {"gaps": [{"kind": "k", "node": "n", "code": 5}]},
        {"gaps": [{"kind": "k", "node": "n", "visibility": []}]},
        {"nodes": [{"id": "n", "kind": "k", "evidence": [{"reader": []}]}]},
        {"notes": [{"kind": []}]},
        {"stated": {"same_key": 5}},
        {"stated": {"same_key": {"reads": ["x"]}}},
    ],
)
@pytest.mark.parametrize("command", [["audit"], ["who-uses"], ["ui"]])
def test_a_graph_with_wrong_typed_values_is_an_error_not_a_traceback(
    tmp_path: Path, capsys, edit: dict, command: list[str]
):
    document = {"$keylineage": "graph", "schema": SCHEMA, "nodes": [], **edit}
    graph = tmp_path / "graph.json"
    graph.write_text(json.dumps(document), encoding="utf-8")
    extra = {"who-uses": ["x"], "ui": ["--out", str(tmp_path / "page.html")]}.get(command[0], [])

    assert main([*command, str(graph), *extra]) == 1
    assert "not as keylineage writes" in capsys.readouterr().err


def test_closed_stdout_pipe_exits_quietly(tmp_path: Path) -> None:
    """`keylineage ... | head -0` ends with the SIGPIPE status and no error line or traceback."""
    root = write_tree(tmp_path / "repo", {"app.py": "import os\nKEY = os.environ['API_KEY']\n"})
    reader, writer = os.pipe()
    os.close(reader)  # nothing reads: the first write to stdout raises BrokenPipeError
    try:
        done = subprocess.run(
            [sys.executable, "-m", "keylineage", "audit", root],
            stdout=writer,
            stderr=subprocess.PIPE,
            check=False,
            timeout=120,
        )
    finally:
        os.close(writer)
    assert done.stderr == b""
    assert done.returncode == 141


class _ClosedPipe:
    """A standard output whose reader has gone: the first write raises, as a closed pipe does."""

    def write(self, text: str) -> int:
        raise BrokenPipeError

    def flush(self) -> None:
        raise BrokenPipeError

    def fileno(self) -> int:
        return 1


def test_a_closed_stdout_pipe_in_process_ends_with_the_sigpipe_status_and_points_stdout_at_null(
    tmp_path: Path, monkeypatch
) -> None:
    redirected: list[tuple[int, int]] = []
    monkeypatch.setattr(cli.os, "open", lambda path, flags: 99)
    monkeypatch.setattr(cli.os, "dup2", lambda source, target: redirected.append((source, target)))
    monkeypatch.setattr(cli.sys, "stdout", _ClosedPipe())
    root = write_tree(tmp_path / "repo", {"app.py": "import os\nKEY = os.environ['API_KEY']\n"})

    assert main(["audit", root]) == BROKEN_PIPE
    assert redirected == [(99, 1)]


def test_a_graph_is_never_written_over_a_probe_record_it_reads(tmp_path, capsys):
    root = write_tree(tmp_path / "repo", {"app.py": "import os\nKEY = os.environ['API_KEY']\n"})
    record = tmp_path / "probe.json"
    record.write_text(VAULT_RECORD.read_text(encoding="utf-8"))
    kept = record.read_bytes()
    link = tmp_path / "again.json"
    link.hardlink_to(record)

    for out in (record, link, tmp_path / "." / "probe.json"):
        assert main(["scan", root, "--probe", str(record), "--json", str(out)]) == 1
        assert "names the same file as an input" in capsys.readouterr().err
    assert record.read_bytes() == kept
