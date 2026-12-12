"""Guarantees checked across many inputs, some of them generated from a seed.

`KEYLINEAGE_FUZZ_CASES` sets how many generated cases each test runs (default 150; raise it to soak).
A failure prints its case number, which reproduces it.
"""

from __future__ import annotations

import json
import os
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import write_tree

import keylineage
from keylineage import model
from keylineage.audit import audit
from keylineage.lines import LineIndex
from keylineage.model import MAX_TEXT, bounded
from keylineage.readers.written import READERS
from keylineage.scan import scan, to_json

CASES = int(os.environ.get("KEYLINEAGE_FUZZ_CASES", "150"))
SAMPLE = Path(__file__).parent.parent / "examples" / "sample"
WRITTEN = {reader.id for reader in READERS}

_REMOTE = r"[A-Za-z0-9_./@:+=-]+"
ID_GRAMMAR = {
    "file": re.compile(r"file:.+"),
    "vault": re.compile(rf"vault:(?:\[[A-Za-z0-9_./-]*\])?{_REMOTE}(?:#{_REMOTE})?"),
    "aws-secretsmanager": re.compile(rf"aws-sm:{_REMOTE}(?:#{_REMOTE})?"),
    "aws-ssm": re.compile(rf"aws-ssm:{_REMOTE}"),
    "gcp-secretmanager": re.compile(
        r"gcp-sm:(?:(?:[a-z][a-z0-9-]{4,28}[a-z0-9]|[0-9]{1,20})?(?:@[a-z][a-z0-9-]{0,62})?/)?[A-Za-z0-9_-]{1,255}"
    ),
    "azure-keyvault": re.compile(
        r"azure-kv:(?:[a-z0-9-]{3,24}/)?(?:(?:certificate|key):)?[0-9A-Za-z-]{1,127}"
    ),
    "databricks": re.compile(r"databricks:[A-Za-z0-9_.@-]+/[A-Za-z0-9_.@-]+"),
    "databricks-scope": re.compile(r"databricks-scope:.+"),
    "vault-mount": re.compile(r"vault-mount:[A-Za-z0-9_./-]+"),
    "env": re.compile(r"env:.+:[A-Za-z_][A-Za-z0-9_]*"),
    "github-actions-secret": re.compile(
        r"(?:gh-secret:.+|gh-org-secret:[a-z0-9.-]+(?:/[A-Za-z0-9-]{1,39})?):[A-Z_][A-Z0-9_]{0,255}"
    ),
    "provider": re.compile(r"provider:[a-z0-9-]+"),
    "host": re.compile(r"host:[a-z0-9.-]+"),
    "endpoint": re.compile(r"endpoint:(?:[A-Z]+|\*):[a-z0-9.-]+/[A-Za-z0-9._~!$&'()*+,;=:@%/{}-]*"),
    "operation": re.compile(
        r"operation:[a-z0-9.-]+:(?:[A-Za-z_][A-Za-z0-9_.]*|\*)(?:\(\$[A-Za-z_][A-Za-z0-9_]*\))?"
    ),
    "pinecone-index": re.compile(r"pinecone-index:(?:name:)?[a-z0-9.-]+"),
    "entra-app": re.compile(r"entra-app:[A-Za-z0-9_.-]+"),
    "azure-scope": re.compile(r"azure-scope:[A-Za-z0-9._~!$&'()*+,;=:@%/{}-]+"),
    "azure-permission": re.compile(
        r"azure-permission:(?:rbac|app-role|api-access|keyvault-policy):.+"
    ),
    "route": re.compile(r"route:.+:(?:[A-Z]+|\*):/[A-Za-z0-9._~!$&'()*+,;=:@%/{}-]*"),
    "avp": re.compile(rf"avp:{_REMOTE}#[A-Za-z0-9_.@-]+"),
    "k8s-secret": re.compile(r"k8s-secret:.+:[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(?:#[A-Za-z0-9._-]+)?"),
    "external": re.compile(
        rf"external:.+:(?:SecretStore|ClusterSecretStore|buildkite-secrets|nomad-variables|teller|summon)/[A-Za-z0-9._-]+:{_REMOTE}(?:#{_REMOTE})?"
    ),
    "workload": re.compile(r"workload:.+:[A-Za-z]+/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+"),
    "nomad-task": re.compile(
        r"nomad-task:.+:(?:\[[A-Za-z0-9_.-]+\])?[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"
    ),
    "sops": re.compile(r"sops:.+:.+#.+"),
    "kms-key": re.compile(r"kms:(?:aws|gcp|age|pgp):.+"),
}


def check(document: dict, root: str) -> None:
    """Everything a graph must satisfy whatever was scanned."""
    json.loads(to_json(document))
    ids = {node["id"] for node in document["nodes"]}
    assert len(ids) == len(document["nodes"]), "a node id is repeated"
    for node in document["nodes"]:
        assert ID_GRAMMAR[node["kind"]].fullmatch(node["id"]), node

    texts: dict[str, tuple[str, LineIndex]] = {}

    def line_text(file: str, line: int) -> str:
        if file not in texts:
            text = (Path(root) / file).read_bytes().decode("utf-8-sig")
            texts[file] = (text, LineIndex(text))
        text = texts[file][0]
        assert 1 <= line <= text.count("\n") + 1, (file, line)
        return text.split("\n")[line - 1]

    for edge in document["edges"]:
        assert edge["src"] in ids and edge["dst"] in ids, edge
        # Two kinds of edge are worked out, not read: a key to its Secret, an entry to its scope.
        assert edge["kind"] in ("part-of", "in-scope", "in-secret") or edge["evidence"], edge
        for evidence in edge["evidence"]:
            assert (
                evidence["text"] == bounded(evidence["text"]) and len(evidence["text"]) <= MAX_TEXT
            )
            found = line_text(evidence["file"], evidence["line"])
            if evidence["reader"] in WRITTEN and len(evidence["text"]) < MAX_TEXT:
                # A written reference is quoted exactly as its line has it.
                assert evidence["text"] in bounded_line(found), evidence
    for item in document["unresolved"]:
        assert item["text"] == bounded(item["text"]) and len(item["text"]) <= MAX_TEXT
        found = line_text(item["file"], item["line"])
        if item["reader"] in WRITTEN and len(item["text"]) < MAX_TEXT:
            # Quoted as its line has it, but for what may be a value, which is put as "…" (`model.scrubbed`).
            assert quoted_in(item["text"], bounded_line(found)), item
    for note in document["notes"]:
        assert note["file"] == bounded(note["file"])
    assert document["nodes"] == sorted(document["nodes"], key=lambda n: n["id"])
    # Every gap has its line in the audit, and the audit is made of what the graph holds.
    text = audit(document)
    assert text.startswith("keylineage audit: ") and text.endswith("\n")
    for gap in document["gaps"]:
        assert f"    {bounded(gap['node'])}" in text, gap


def quoted_in(text: str, line: str) -> bool:
    """Whether text is quoted from the line, each "…" in it standing for some of the line's text."""
    return re.search(".*?".join(re.escape(part) for part in text.split("…")), line) is not None


def bounded_line(line: str) -> str:
    return model._NOT_SHOWN.sub(" ", line)


def test_the_sample_tree_satisfies_every_invariant():
    check(scan(str(SAMPLE)), str(SAMPLE))


def test_the_scan_loads_no_network_code_and_no_way_to_run_a_program():
    probe = (
        "import sys, keylineage.scan\n"
        "print(sorted(m for m in ('keylineage.remote', 'keylineage.cli', 'urllib.request', 'http.client', "
        "'socket', 'ssl', 'subprocess') if m in sys.modules))"
    )
    source = str(Path(keylineage.__file__).resolve().parent.parent)
    run = subprocess.run(
        [sys.executable, "-c", probe],
        env={**os.environ, "PYTHONPATH": source},
        capture_output=True,
        text=True,
        check=True,
    )

    assert run.stdout.strip() == "[]"


def test_both_readers_count_lines_by_newline_only(tmp_path: Path):
    # YAML itself also breaks lines at a lone carriage return and at U+2028; an editor and grep do not.
    text = (
        "apiVersion: v1\n"
        "kind: Secret\n"
        "metadata:\n"
        "  name: app\n"
        "  annotations:\n"
        '    note: "a line separator\u2028 and a carriage return\r inside one quoted value"\n'
        "stringData:\n"
        "  token: <path:secret/data/ml/app#token>\n"
    )
    (tmp_path / "secret.yaml").write_text(text, encoding="utf-8", newline="")
    document = scan(str(tmp_path))

    assert document["notes"] == []
    (edge,) = [e for e in document["edges"] if e["kind"] == "synced-from"]
    # Line 8 by newlines. YAML's own count, with its two extra breaks, would say 10.
    assert edge["evidence"][0]["line"] == 8
    # The line reader found the same placeholder on the same line, so it is listed once.
    assert [e for e in document["edges"] if e["kind"] == "mentions"] == []
    check(document, str(tmp_path))


def test_windows_line_endings_give_the_same_lines(tmp_path: Path):
    unix = "a: 1\nb: '{{secrets/s/k}}'\nc: '<path:x/y#z>'\n"
    (tmp_path / "u").mkdir()
    (tmp_path / "w").mkdir()
    (tmp_path / "u" / "f.yaml").write_text(unix, encoding="utf-8", newline="")
    (tmp_path / "w" / "f.yaml").write_text(unix.replace("\n", "\r\n"), encoding="utf-8", newline="")

    def lines(d):
        return [(e["dst"], e["evidence"][0]["line"]) for e in scan(str(tmp_path / d))["edges"]]

    assert lines("u") == lines("w") == [("avp:x/y#z", 3), ("databricks:s/k", 2)]


# --- Generated cases --------------------------------------------------------------------------

_NAME = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def word(rng: random.Random, extra: str = "", least: int = 1, most: int = 12) -> str:
    return (
        rng.choice(_NAME)
        + "".join(rng.choice(_NAME + extra) for _ in range(rng.randrange(least, most)))
        + rng.choice(_NAME)
    )


def a_reference(rng: random.Random) -> tuple[str, str]:
    """One written reference and the node id it must be read as."""
    kind = rng.randrange(9)
    if kind == 0:
        vault, name = word(rng, "-", 2, 10), word(rng, "-")
        return (
            f"@Microsoft.KeyVault(SecretUri=https://{vault}.vault.azure.net/secrets/{name}/)",
            f"azure-kv:{vault.lower()}/{name}",
        )
    if kind == 1:
        vault, name = word(rng, "-", 2, 10), word(rng, "-")
        return (
            f"@Microsoft.KeyVault(VaultName={vault};SecretName={name})",
            f"azure-kv:{vault.lower()}/{name}",
        )
    if kind == 2:
        vault, name = word(rng, "-", 2, 10), word(rng, "-")
        suffix = rng.choice(
            [
                "vault.azure.net",
                "vault.azure.cn",
                "vault.usgovcloudapi.net",
                "vault.microsoftazure.de",
            ]
        )
        return f"https://{vault}.{suffix}/secrets/{name}", f"azure-kv:{vault.lower()}/{name}"
    if kind == 3:
        name, key = word(rng, "/_+=.@-"), word(rng, "_.-")
        return f"{{{{resolve:secretsmanager:{name}:SecretString:{key}}}}}", f"aws-sm:{name}#{key}"
    if kind == 4:
        name = "/" + word(rng, "/_.-")
        return f"{{{{resolve:ssm-secure:{name}}}}}", f"aws-ssm:{name}"
    if kind == 5:
        region = rng.choice(["us-east-1", "eu-west-2", "ap-southeast-1", "us-gov-west-1"])
        account = "".join(rng.choice("0123456789") for _ in range(12))
        arn = f"arn:aws:secretsmanager:{region}:{account}:secret:{word(rng, '/_+=.@-')}"
        return arn, f"aws-sm:{arn}"
    if kind == 6:
        scope, key = word(rng, "_.@-"), word(rng, "_.@-")
        return f"{{{{secrets/{scope}/{key}}}}}", f"databricks:{scope}/{key}"
    if kind == 7:
        path, key = word(rng, "/_.-"), word(rng, "_.-")
        return f"<path:{path}#{key}>", f"avp:{path}#{key}"
    path = word(rng, "/_.-")
    return f'{{{{ with secret "{path}" }}}}', f"vault:{path}"


@pytest.mark.parametrize("case", range(CASES))
def test_a_written_reference_is_read_back_as_exactly_its_address(case: int, tmp_path: Path):
    rng = random.Random(case)
    pairs = [a_reference(rng) for _ in range(rng.randrange(1, 6))]
    wrapper = rng.choice(
        ["k{i}: '{ref}'", '"k{i}": "{ref}",', "  - {ref}", "{ref}", 'x = "{ref}"  # note']
    )
    lines = [wrapper.format(i=i, ref=ref) for i, (ref, _) in enumerate(pairs)]
    name = rng.choice(["a.yaml", "b.json", "c.tf", "d.bicep", "e.py", "f.toml", "g.tpl"])
    (tmp_path / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    document = scan(str(tmp_path))

    found = {(e["dst"], ev["line"]) for e in document["edges"] for ev in e["evidence"]}
    assert found == {(node_id, i + 1) for i, (_, node_id) in enumerate(pairs)}
    assert document["unresolved"] == []
    check(document, str(tmp_path))


SNIPPETS = [
    "{{", "}}", "${x}", "<path:", "#", ": ", "\n", "- ", "&a ", "*a", "<<: ", "'", '"', "\t", "\x00", "\x1b[31m",
    "{{secrets/", "@Microsoft.KeyVault(", "arn:aws:secretsmanager:", ".vault.azure.net/secrets/", "é", "\u202e",
    "\u2028", "\r", "[" * 40, "---\n", "kind: Secret\n", "apiVersion: v1\n", "{{resolve:secretsmanager:", "name: ",
    "vault.hashicorp.com/agent-inject-secret-", "{{ with secret ", "secretKeyRef:", "  ", "﻿", "%", "|", ">",
]  # fmt: skip


def mutate(rng: random.Random, text: str) -> str:
    for _ in range(rng.randrange(1, 5)):
        at = rng.randrange(len(text) + 1)
        span = min(len(text), at + rng.randrange(1, 30))
        choice = rng.randrange(6)
        if choice == 0:
            text = text[:at] + rng.choice(SNIPPETS) + text[at:]
        elif choice == 1:
            text = text[:at] + text[span:]
        elif choice == 2:
            text = text[:at] + text[at:span] * rng.randrange(2, 6) + text[span:]
        elif choice == 3:
            text = text[:at] + rng.choice(SNIPPETS) + text[span:]
        elif choice == 4:
            lines = text.split("\n")
            rng.shuffle(lines)
            text = "\n".join(lines)
        else:
            text = text[:at]
    return text


def sample_files() -> dict[str, str]:
    return {
        str(path.relative_to(SAMPLE)): path.read_text(encoding="utf-8")
        for path in sorted(SAMPLE.rglob("*"))
        if path.is_file()
    }


@pytest.mark.parametrize("case", range(CASES))
def test_a_damaged_tree_never_breaks_the_scan_or_its_guarantees(case: int, tmp_path: Path):
    rng = random.Random(10_000 + case)
    files = sample_files()
    for rel in rng.sample(sorted(files), k=rng.randrange(1, len(files) + 1)):
        files[rel] = mutate(rng, files[rel])
    for rel, content in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="")
    document = scan(str(tmp_path))

    check(document, str(tmp_path))
    assert to_json(document) == to_json(scan(str(tmp_path)))


def test_the_tree_helper_writes_what_it_is_given(tmp_path: Path):
    assert (
        Path(write_tree(tmp_path, {"a/b.txt": "\n  x\n  y\n"}), "a", "b.txt").read_text()
        == "x\ny\n"
    )
