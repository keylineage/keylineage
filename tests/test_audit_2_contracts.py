"""The second audit of 2026-11-29, batch 7: the contract items. Each test failed on main."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from conftest import write_tree
from test_aws_reads import Clock, event, runner
from test_records_contract import references
from test_vault_audit import entry

from keylineage import aws_reads, probes, vault_audit
from keylineage.audit import findings
from keylineage.naming.check import collect_repo_words
from keylineage.rotate import stores
from keylineage.rotate.plan import PlanError
from keylineage.scan import scan, to_json

RECORDS = Path(__file__).parent / "records"


@pytest.mark.parametrize(("name", "text"), [
    ("Main.GO", 'package main\nimport "os"\nfunc main() { os.Getenv("K") }\n'),
    ("App.JAVA", 'class A { String k = System.getenv("K"); }\n'),
    ("lib.RS", 'fn main() { std::env::var("K"); }\n'),
    ("run.SH", 'echo "$K"\n'),
])  # fmt: skip
def test_a_file_no_reader_takes_is_not_counted_as_read(tmp_path, name, text):
    document = scan(write_tree(tmp_path / "t", {name: text}))
    assert document["files"]["read"] == 0 and not document["nodes"]
    lower = name.rsplit(".", 1)[0] + "." + name.rsplit(".", 1)[1].lower()
    again = scan(write_tree(tmp_path / "u", {lower: text}))
    assert again["files"]["read"] == 1 and "env:.:K" in {n["id"] for n in again["nodes"]}


def test_the_same_graph_whatever_the_order_the_probes_are_given_in(tmp_path):

    records = [probes.load(str(path)) for path in sorted(RECORDS.glob("*.json"))]
    root = write_tree(
        tmp_path / "t",
        {
            "r.yaml": "".join(
                f'r{i}: "{x}"\n' for i, x in enumerate([x for r in records for x in references(r)])
            )
        },
    )
    assert to_json(scan(root, probes=records)) == to_json(
        scan(root, probes=list(reversed(records)))
    )


def test_a_secret_s_readers_are_in_one_order_whatever_the_log_s(tmp_path):

    lines = [entry("secret/data/a", who="zed"), entry("secret/data/a", who="amy")]
    first, second = tmp_path / "a.log", tmp_path / "b.log"
    first.write_text("".join(lines))
    second.write_text("".join(reversed(lines)))
    now = datetime(2026, 11, 29, tzinfo=UTC)
    readers = [
        [r["name"] for r in vault_audit.read_log(str(log), now)["secrets"][0]["readers"]]
        for log in (first, second)
    ]
    assert readers == [["amy", "zed"], ["amy", "zed"]]


def test_cloudtrail_s_readers_are_in_one_order_whatever_the_events(tmp_path):

    orders = []
    for events in (
        [event("a", who="zed"), event("a", who="amy")],
        [event("a", who="amy"), event("a", who="zed")],
    ):
        run, _ = runner({"us-east-1": (0, {"Events": events}, "")})
        (secret,) = aws_reads.probe_reads(
            "default", ["us-east-1"], run, Clock().now, Clock().sleep
        )["secrets"]
        orders.append([r["name"] for r in secret["readers"]])
    assert orders == [["amy", "zed"], ["amy", "zed"]]


def test_two_spellings_of_one_key_vault_secret_are_one_store_to_write():

    with pytest.raises(PlanError, match="distinct stores"):
        stores.parse_all(["azure-kv:KV-prod/Api-Key", "azure-kv:kv-prod/api-key"])
    assert (
        len(stores.parse_all(["aws-sm:App/K", "aws-sm:app/k"])) == 2
    )  # Secrets Manager tells them apart


DEPLOY = {
    "github.com/org/app/.git/HEAD": "", "github.com/org/app/main.py": "import os\nos.environ['DB_PASSWORD']\n",
    "github.com/org/deploy/.git/HEAD": "",
    "github.com/org/deploy/app/pod.yaml": (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      env:\n        - name: DB_PASSWORD\n"
        "          valueFrom:\n            secretKeyRef:\n              name: db\n              key: pw\n"
    ),
    "github.com/org/deploy/app/es.yaml": (
        "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: es\nspec:\n  secretStoreRef:\n    name: aws\n    kind: ClusterSecretStore\n"
        "  target:\n    name: db\n  data:\n    - secretKey: pw\n      remoteRef:\n        key: prod/db\n---\napiVersion: external-secrets.io/v1beta1\n"
        "kind: ClusterSecretStore\nmetadata:\n  name: aws\nspec:\n  provider:\n    aws:\n      service: SecretsManager\n      region: us-east-1\n"
    ),
}  # fmt: skip


def test_an_entry_a_repository_s_code_reads_through_its_stated_deployment_is_in_use_by_it(tmp_path):
    document = scan(
        write_tree(tmp_path / "t", DEPLOY),
        deploys=[("github.com/org/deploy/app", "github.com/org/app")],
    )
    for repository in ("", "github.com/org/app", "github.com/org/deploy"):
        lines = {item["node"]: item["line"] for item in findings(document, repository)["in_use"]}
        assert lines["aws-sm:prod/db"].endswith(
            "2 repositories (github.com/org/app, github.com/org/deploy), 1 place"
        ), repository
    unstated = scan(write_tree(tmp_path / "u", DEPLOY))
    assert "aws-sm:prod/db" not in {
        item["node"] for item in findings(unstated, "github.com/org/app")["in_use"]
    }


def test_naming_s_words_are_taken_from_the_files_the_scan_reads_and_no_others(tmp_path):
    """`collect_repo_words` says it matches `scan.py`: a `.SH` file is no script the scan reads, so its words are not taken."""

    root = write_tree(tmp_path / "t", {"a.sh": "echo SCRIPT_WORD\n", "b.SH": "echo UPPER_WORD\n"})
    words = collect_repo_words(root)["."]
    assert "script_word" in words and "upper_word" not in words
