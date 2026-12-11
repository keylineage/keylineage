"""The second audit of 2026-11-29, batch 7: the probes' smaller items (L8). Each test failed on main."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest
from conftest import write_tree
from test_azure_probe import SUBSCRIPTION, Clock

from keylineage import github_probe, prcheck, probes
from keylineage.azure_probe import SECRETS_QUERY, probe_azure
from keylineage.cli import main
from keylineage.gcp_probe import MAX_LOCATIONS, probe_gcp
from keylineage.scan import scan, to_json

RECORDS = Path(__file__).parent / "records"

ESO_AWS = (
    "apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata:\n  name: aws\nspec:\n  provider:\n    aws:\n"
    "      service: SecretsManager\n      region: REGION\n---\n"
    "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: es\nspec:\n  secretStoreRef:\n    name: aws\n"
    "  target:\n    name: app\n  data:\n    - secretKey: k\n      remoteRef:\n        key: prod/api\n"
)


def test_a_secret_store_s_region_is_where_its_reference_meets_a_listed_secret(tmp_path):
    record = probes.load(str(RECORDS / "aws-secrets.json"))  # lists prod/api in us-east-1 alone
    joined = scan(
        write_tree(tmp_path / "a", {"es.yaml": ESO_AWS.replace("REGION", "us-east-1")}),
        probes=[record],
    )
    assert ("aws-sm:prod/api", "in-store") in {(e["src"], e["kind"]) for e in joined["edges"]}
    assert "aws-sm:prod/api" not in {
        g["node"] for g in joined["gaps"] if g["kind"] == "no-reference-read"
    }
    other = scan(
        write_tree(tmp_path / "b", {"es.yaml": ESO_AWS.replace("REGION", "eu-west-1")}),
        probes=[record],
    )
    gaps = {g["node"]: g for g in other["gaps"]}
    assert gaps["aws-sm:prod/api"]["kind"] in ("not-probed", "no-reference-read")
    said = [
        g
        for g in other["gaps"]
        if g["detail"].startswith("referenced through a store that asks eu-west-1")
    ]
    assert [g["detail"] for g in said] == [
        "referenced through a store that asks eu-west-1; eu-west-1 was not asked (one of its name is in us-east-1), and the store does not say its account"
    ]
    # The one in us-east-1 is not this store's: nothing read references it.
    assert any(
        g["kind"] == "no-reference-read" and g["node"] == "aws-sm:prod/api" for g in other["gaps"]
    )


def test_a_secret_key_vault_keeps_for_a_certificate_is_no_dead_candidate(tmp_path):

    def run(argv):
        if argv[1] == "account":
            return 0, json.dumps({"id": SUBSCRIPTION, "user": "u"}).encode(), ""
        if tuple(argv[1:3]) == ("keyvault", "list"):
            return 0, json.dumps([{"name": "prod-kv"}]).encode(), ""
        if "list-deleted" in argv:
            return 0, b"[]", ""
        assert "managed:managed" in SECRETS_QUERY and SECRETS_QUERY in argv
        return (
            0,
            json.dumps(
                [
                    {"name": "tls-cert", "enabled": True, "managed": True},
                    {"name": "forgotten", "enabled": True, "managed": None},
                ]
            ).encode(),
            "",
        )

    document = probe_azure(run, Clock().now, Clock().sleep, 0)
    assert [(e["name"], e["managed"]) for e in document["vaults"][0]["secrets"]["entries"]] == [
        ("forgotten", False),
        ("tls-cert", True),
    ]
    path = tmp_path / "azure.json"
    path.write_text(to_json(document))
    gaps = {
        (g["kind"], g["node"])
        for g in scan(
            write_tree(tmp_path / "t", {"a.txt": "x\n"}), probes=[probes.load(str(path))]
        )["gaps"]
    }
    assert ("no-reference-read", "azure-kv:prod-kv/forgotten") in gaps and (
        "no-reference-read",
        "azure-kv:prod-kv/tls-cert",
    ) not in gaps


def test_azure_saying_to_slow_down_in_lower_case_stops_the_rest():

    def run(argv):
        if argv[1] == "account":
            return 0, json.dumps({"id": SUBSCRIPTION, "user": "u"}).encode(), ""
        if tuple(argv[1:3]) == ("keyvault", "list"):
            return 0, json.dumps([{"name": "prod-kv"}, {"name": "next-kv"}]).encode(), ""
        return 1, b"", "error: too many requests, retry later"

    document = probe_azure(run, Clock().now, Clock().sleep, 0)
    assert "stopped: Azure said to slow down; the rest were not asked" in document["problems"]


def test_an_environments_reply_cut_at_the_bound_is_not_listed(monkeypatch):

    monkeypatch.setattr(github_probe, "MAX_OUTPUT_BYTES", 20)

    def run(argv):
        if argv[-2:] == ("--jq", ".login"):
            return 0, b"octocat\n", ""
        if "environments" in " ".join(argv):
            return (
                0,
                b"production\nstaging\nreview\n",
                "",
            )  # 26 bytes: past the bound, as run_tool cuts it
        return 0, b"[]", ""

    document = github_probe.probe_github(
        "github.com",
        ["org/app"],
        run,
        lambda: datetime(2026, 11, 29, tzinfo=UTC),
        lambda s: None,
        0,
        environ={},
    )
    (repository,) = document["repositories"]
    assert (repository["environments"]["outcome"], repository["environments"]["names"]) == (
        "not-listed",
        [],
    )
    assert (
        repository["environments"]["said"] == "the reply is larger than 20 bytes"
        and repository["environment_secrets"] == []
    )


def test_google_is_asked_about_at_most_its_bound_of_locations():

    asked: list = []
    with pytest.raises(ValueError, match=f"at most {MAX_LOCATIONS} locations"):
        probe_gcp(
            "p-123456",
            [f"region-{n}" for n in range(MAX_LOCATIONS + 1)],
            lambda argv: asked.append(argv) or (0, b"", ""),
            lambda: None,
            lambda s: None,
            0,
        )
    assert asked == []


WORKFLOW = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n        env:\n          K: ${{ secrets.NAMED }}\n"


def test_a_github_probe_of_a_repository_the_scan_does_not_hold_says_so_and_an_address_joins_it(
    tmp_path, capsys
):

    record = probes.load(str(RECORDS / "github-actions-secrets.json"))  # github.com/acme/api
    root = write_tree(tmp_path / "t", {".git/HEAD": "", ".github/workflows/ci.yml": WORKFLOW})
    alone = scan(root, probes=[record])
    assert {
        "file": "github-actions-secrets.json",
        "kind": "probe-not-joined",
        "detail": "asked about github.com/acme/api, which is no repository scanned: clone it as HOST/OWNER/NAME, or state --address DIR=github.com/acme/api",
    } in alone["notes"]
    assert not any(e["kind"] == "in-store" for e in alone["edges"])
    stated = scan(root, probes=[record], addresses=[(".", "github.com/acme/api")])
    assert any(
        e["kind"] == "in-store" and e["src"].startswith("gh-secret:.:") for e in stated["edges"]
    )
    assert not any(n["kind"] == "probe-not-joined" for n in stated["notes"]) and stated["stated"][
        "addresses"
    ] == [{"directory": ".", "address": "github.com/acme/api"}]
    # On the command line, and refused when it is not HOST/OWNER/NAME.
    path = tmp_path / "gh.json"
    path.write_text((RECORDS / "github-actions-secrets.json").read_text())
    assert (
        main(
            [
                "scan",
                root,
                "--probe",
                str(path),
                "--address",
                ".=github.com/acme/api",
                "--json",
                str(tmp_path / "g.json"),
            ]
        )
        == 0
    )
    for bad in (
        ".=acme/api",
        ".=github.com/acme/api/x",
        "../x=github.com/a/b",
        "=github.com/a/b",
        ".=github/a/b",
    ):
        assert main(["scan", root, "--address", bad]) == 1
    assert "--address takes DIR=HOST/OWNER/NAME" in capsys.readouterr().err


def test_an_owner_with_an_underscore_is_a_plain_owner(tmp_path):
    """An Enterprise Managed User login is `name_shortcode`."""
    assert github_probe.split("jdoe_acme/notes") == ("jdoe_acme", "notes")
    for bad in ("_jdoe/notes", "-jdoe/notes", "jd oe/notes"):
        with pytest.raises(ValueError, match="plain OWNER/NAME"):
            github_probe.split(bad)
    root = write_tree(tmp_path / "t", {".git/HEAD": ""})
    assert main(["scan", root, "--address", ".=github.com/jdoe_acme/notes"]) == 0

    def run(command):
        return (0, b"jdoe_acme\n", "") if "user" in command else (1, b"", "")

    document = github_probe.probe_github(
        "github.com",
        ["jdoe_acme/notes"],
        run,
        lambda: datetime(2026, 12, 1, tzinfo=UTC),
        lambda seconds: None,
        0,
    )
    assert document["as"] == "jdoe_acme" and not any(
        "who is logged in" in problem for problem in document["problems"]
    )


def test_pr_check_takes_the_address_for_both_trees(tmp_path):

    root = tmp_path / "repo"
    root.mkdir()

    def run(*argv):
        return subprocess.run(
            ["git", "-C", str(root), *argv], check=True, capture_output=True, text=True
        ).stdout.strip()

    run("init", "-q")
    (root / ".github/workflows").mkdir(parents=True)
    # The base names a secret nothing stores already: joined in both trees, it is not new.
    (root / ".github/workflows/ci.yml").write_text(WORKFLOW.replace("NAMED", "ALREADY_MISSING"))
    run("add", ".")
    run("-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-q", "-m", "base")
    base = run("rev-parse", "HEAD")
    (root / ".github/workflows/ci.yml").write_text(
        WORKFLOW.replace("NAMED", "ALREADY_MISSING") + "          J: ${{ secrets.NEVER_STORED }}\n"
    )
    record = probes.load(str(RECORDS / "github-actions-secrets.json"))
    # The organisation listed too, so a secret no level holds is missing, not only not visible.
    record = record | {"organisations": [{"owner": "acme", "outcome": "listed", "secrets": []}]}
    text, found = prcheck.check(
        str(root), base, probes=[record], addresses=[(".", "github.com/acme/api")]
    )
    assert found == 1 and "NEVER_STORED" in text and "ALREADY_MISSING" not in text
    assert (
        prcheck.check(str(root), base, probes=[record])[1] == 0
    )  # without it, nothing is known to be missing

    probe = tmp_path / "gh.json"
    probe.write_text(__import__("json").dumps(record | {"$keylineage": "probe"}))
    assert (
        main(
            [
                "pr-check",
                "--root",
                str(root),
                "--base",
                base,
                "--probe",
                str(probe),
                "--address",
                ".=github.com/acme/api",
                "--out",
                str(tmp_path / "c.md"),
            ]
        )
        == 1
    )  # 1: it found one
    assert "NEVER_STORED" in (tmp_path / "c.md").read_text()


def test_a_secret_store_s_listed_region_without_the_secret_says_so(tmp_path):
    record = probes.load(str(RECORDS / "aws-secrets.json"))
    manifest = ESO_AWS.replace("REGION", "us-east-1").replace("key: prod/api", "key: prod/missing")
    gaps = scan(write_tree(tmp_path / "t", {"es.yaml": manifest}), probes=[record])["gaps"]
    assert {
        "kind": "not-probed",
        "node": "aws-sm:prod/missing",
        "detail": "referenced through a store that asks us-east-1; us-east-1 was listed and has no such secret, and the store does not say its account",
    } in gaps
