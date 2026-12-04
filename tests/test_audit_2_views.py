"""The second audit of 2026-11-29, batch 6 (R3): runtime readers in the views and the diff, and a read a record shows is no repository's. Each test failed on main."""

from __future__ import annotations

from conftest import write_tree
from test_aws_reads import ARN, Clock, event, runner
from test_vault import (
    probed,
    state,  # noqa: F401  (the stand-in Vault)
)
from test_vault_audit import NOW, entry, write

from keylineage import aws_reads, diagram, diff, probes, ui, vault_audit
from keylineage.audit import findings
from keylineage.scan import scan, to_json
from keylineage.vault_probe import load as load_vault

TREE = {
    "github.com/org/a/.git/HEAD": "", "github.com/org/a/x.txt": "nothing\n",
    "github.com/org/b/.git/HEAD": "", "github.com/org/b/c.yaml": f"secret: {ARN}\n",
}  # fmt: skip


def read_at_runtime(tmp_path, events) -> dict:
    run, _ = runner({"us-east-1": (0, {"Events": events}, "")})
    path = tmp_path / "reads.json"
    path.write_text(
        to_json(aws_reads.probe_reads("default", ["us-east-1"], run, Clock().now, Clock().sleep))
    )
    return aws_reads.load(str(path))


def test_a_read_only_a_record_shows_names_no_repository(tmp_path):
    root = write_tree(tmp_path / "t", TREE)
    document = scan(root, probes=[read_at_runtime(tmp_path, [event("prod/db"), event(ARN)])])
    lines = {item["node"]: item["line"] for item in findings(document)["in_use"]}
    assert lines["aws-sm:prod/db"].endswith("aws-sm:prod/db   read at runtime, 1 place")
    assert "1 repository (github.com/org/b, read at runtime), 2 places" in lines[f"aws-sm:{ARN}"]
    # Asked about one repository, a read at runtime is none of its own, and is not counted there.
    assert "aws-sm:prod/db" not in {
        item["node"] for item in findings(document, "github.com/org/a")["in_use"]
    }
    lines = {
        item["node"]: item["line"] for item in findings(document, "github.com/org/b")["in_use"]
    }
    assert "aws-sm:prod/db" not in lines and lines[f"aws-sm:{ARN}"].endswith(
        "1 repository (github.com/org/b), 1 place"
    )


def test_a_runtime_reader_is_drawn_in_a_group_and_a_column_of_its_own(tmp_path):
    document = scan(
        write_tree(tmp_path / "t", {"x.txt": "nothing\n"}),
        probes=[
            read_at_runtime(
                tmp_path, [event("prod/db", who="arn:aws:iam::1:role/app", address="10.0.0.5")]
            )
        ],
    )
    chart = diagram.mermaid(document)
    assert 'subgraph runtime["Read at runtime (an audit log, CloudTrail)"]' in chart
    assert '"arn:aws:iam::1:role/app from 10.0.0.5"' in chart
    page = ui.page(document)
    assert (
        '["Read at runtime", ["runtime-reader"]]' in page
        and 'node.kind === "runtime-reader"' in page
    )


def test_a_diff_says_a_runtime_read_and_a_copy_were_added(tmp_path):
    root = write_tree(tmp_path / "t", {"x.txt": "nothing\n"})
    old = scan(root)
    new = scan(root, probes=[read_at_runtime(tmp_path, [event("prod/db")])])
    text = diff.diff(old, new)
    assert "read-at-runtime" in text and "aws-sm:prod/db" in text
    copies = {
        "file": "copies.toml",
        "copies": [("db", "aws-sm:prod/db", 2), ("db", "aws-sm:prod/db-copy", 3)],
    }
    assert "copy-of" in diff.diff(
        new, scan(root, probes=[read_at_runtime(tmp_path, [event("prod/db")])], copies=copies)
    )


def test_a_gap_whose_only_evidence_is_a_record_is_about_no_repository(tmp_path):

    record = probes.load(
        str(__import__("pathlib").Path(__file__).parent / "records" / "aws-secrets.json")
    )
    # `.` is a repository here, with another below it: a record's place would be taken for `.`'s.
    root = write_tree(
        tmp_path / "t",
        {
            ".git/HEAD": "",
            "x.txt": "nothing\n",
            "github.com/org/b/.git/HEAD": "",
            "github.com/org/b/c.yaml": "a: b\n",
        },
    )
    copies = {
        "file": "copies.toml",
        "copies": [("db", "aws-sm:going", 2), ("db", "vault:[secret]app/db", 3)],
    }
    document = scan(root, probes=[record], copies=copies)
    assert ("no-reference-read", "aws-sm:going") in {
        (g["kind"], g["node"]) for g in document["gaps"]
    }
    about_root = {
        item["node"] for group in findings(document, ".")["groups"] for item in group["items"]
    }
    assert "aws-sm:going" not in about_root


def test_a_vault_read_a_log_shows_names_no_repository(state, tmp_path):  # noqa: F811

    vault = tmp_path / "vault.json"
    vault.write_text(to_json(probed(metadata=True)))
    record = tmp_path / "va.json"
    record.write_text(
        to_json(vault_audit.read_log(write(tmp_path, entry("secret/data/app/old-db")), NOW))
    )
    document = scan(
        write_tree(tmp_path / "repo", {"a.txt": "nothing\n"}),
        probes=[load_vault(str(vault)), vault_audit.load(str(record))],
    )
    lines = {item["node"]: item["line"] for item in findings(document)["in_use"]}
    assert (
        "vault:[secret]app/old-db   read at runtime, 1 place   last written"
        in lines["vault:[secret]app/old-db"]
    )
