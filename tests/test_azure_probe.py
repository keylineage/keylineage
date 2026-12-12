"""Azure Key Vault: the probe of what a subscription's vaults hold, its record joined into a scan, and the audit."""

from __future__ import annotations

import json
import os
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import fake_az_store
import pytest
from conftest import write_tree

from keylineage import probes
from keylineage.audit import audit
from keylineage.azure_probe import load, probe_azure, summary
from keylineage.cli import main
from keylineage.probe import run_tool
from keylineage.scan import scan, to_json

SUBSCRIPTION = "00000000-0000-0000-0000-000000000000"
SECRETS = [
    {
        "name": "api-key",
        "enabled": True,
        "created": "2025-01-01T00:00:00+00:00",
        "updated": "2026-10-01T00:00:00+00:00",
        "expires": None,
    },
    {"name": "off", "enabled": False, "created": None, "updated": None, "expires": None},
    {
        "name": "old",
        "enabled": True,
        "created": None,
        "updated": "2025-06-01T00:00:00+00:00",
        "expires": "2026-01-01T00:00:00+00:00",
    },
    {
        "name": "forgotten",
        "enabled": True,
        "created": None,
        "updated": "2022-02-02T00:00:00+00:00",
        "expires": None,
    },
    {"name": "has space"},
]
BICEP = """
param a string = '@Microsoft.KeyVault(VaultName=Prod-KV;SecretName=api-key)'
param b string = '@Microsoft.KeyVault(VaultName=prod-kv;SecretName=off)'
param c string = '@Microsoft.KeyVault(VaultName=prod-kv;SecretName=old)'
param d string = '@Microsoft.KeyVault(VaultName=prod-kv;SecretName=gone)'
param e string = '@Microsoft.KeyVault(VaultName=prod-kv;SecretName=never-made)'
param f string = '@Microsoft.KeyVault(VaultName=other-kv;SecretName=x)'
param g string = '@Microsoft.KeyVault(VaultName=locked-kv;SecretName=y)'
"""


@pytest.fixture
def az(tmp_path: Path, monkeypatch) -> Path:
    found = tmp_path / "az-state"
    found.mkdir()
    (found / "account.json").write_text(
        json.dumps({"id": SUBSCRIPTION, "user": "operator@example.com"})
    )
    (found / "vaults.json").write_text(
        json.dumps([{"name": "Prod-KV"}, {"name": "locked-kv"}, {"name": "x"}])
    )
    (found / "Prod-KV.secrets").write_text(json.dumps(SECRETS))
    (found / "Prod-KV.deleted").write_text(
        json.dumps(
            [
                {
                    "name": "gone",
                    "deleted": "2026-11-20T00:00:00+00:00",
                    "purge": "2027-02-18T00:00:00+00:00",
                },
                {"name": "-bad-"[:0]},
            ]
        )
    )
    programs = tmp_path / "bin"
    programs.mkdir()
    program = programs / "az"
    program.write_text(
        f'#!/bin/sh\nexec {sys.executable} {Path(__file__).parent / "fake_az_store.py"} "$@"\n'
    )
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_AZ_STORE", str(found))
    return found


class Clock:
    def __init__(self) -> None:
        self.at = datetime(2026, 11, 27, 15, 0, 0, tzinfo=UTC)
        self.slept: list[float] = []

    def now(self) -> datetime:
        self.at += timedelta(seconds=1)
        return self.at

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)


def asked(az: Path) -> list[list[str]]:
    return [json.loads(line) for line in (az / "log").read_text().splitlines()]


def test_the_probe_lists_each_vaults_secrets_and_deleted_ones_by_name_and_never_a_value(az):
    clock = Clock()
    document = probe_azure(run_tool, clock.now, clock.sleep, 0.5)

    assert (document["subscription"], document["as"], document["complete"]) == (
        SUBSCRIPTION,
        "operator@example.com",
        True,
    )
    assert [v["vault"] for v in document["vaults"]] == ["prod-kv", "locked-kv"]
    assert document["vaults_listing"]["names_not_plain"] == 1
    prod, locked = document["vaults"]
    assert [(e["name"], e["enabled"], e["updated"], e["expires"]) for e in prod["secrets"]["entries"]] == [
        ("api-key", True, "2026-10-01T00:00:00Z", ""), ("forgotten", True, "2022-02-02T00:00:00Z", ""), ("off", False, "", ""), ("old", True, "2025-06-01T00:00:00Z", "2026-01-01T00:00:00Z"),
    ]  # fmt: skip
    assert prod["secrets"]["names_not_plain"] == 1 and prod["deleted"]["names_not_plain"] == 1
    assert prod["deleted"]["entries"] == [
        {"name": "gone", "deleted": "2026-11-20T00:00:00Z", "purge": "2027-02-18T00:00:00Z"}
    ]
    assert (
        locked["secrets"]["outcome"] == "not-listed" and "(Forbidden)" in locked["secrets"]["said"]
    )
    # Named fields only, so tags and content type are never printed; one request at a time with the pause between.
    commands = asked(az)
    assert all("show" not in c[:3] or c[:2] == ["account", "show"] for c in commands)
    (listing,) = [c for c in commands if c[:3] == ["keyvault", "secret", "list"] and "Prod-KV" in c]
    assert (
        listing[listing.index("--query") + 1]
        == '[].{name:name,enabled:attributes.enabled,created:attributes.created,updated:attributes.updated,expires:attributes.expires,managed:managed,credential:tags."keylineage-credential"}'
    )
    assert clock.slept == [0.5] * 4
    assert "PLANTED" not in to_json(document)
    assert "  prod-kv: secrets listed, 4; deleted and recoverable listed, 1" in summary(document)


def test_the_probe_stops_at_throttling_and_at_its_bound(az):
    (az / "slow").write_text("Prod-KV\n")
    document = probe_azure(run_tool, Clock().now, Clock().sleep, 0)
    assert document["problems"] == ["stopped: Azure said to slow down; the rest were not asked"]
    assert [(v["secrets"]["outcome"], v["deleted"]["outcome"]) for v in document["vaults"]] == [
        ("not-listed", "not-asked"),
        ("not-asked", "not-asked"),
    ]

    (az / "slow").unlink()
    bounded = probe_azure(run_tool, Clock().now, Clock().sleep, 0, 1)
    assert bounded["problems"] == ["stopped at max-vaults (1); the rest were not asked"]
    assert bounded["vaults"][1]["secrets"] == {
        "outcome": "not-asked",
        "said": "over the bound of 1 vaults",
        "asked_at": "",
        "command": [],
        "exit_code": None,
        "entries": [],
        "names_not_plain": 0,
    }


def test_the_probe_needs_a_login_and_records_a_refused_vault_listing(az):
    (az / "vaults.json").unlink()
    document = probe_azure(run_tool, Clock().now, Clock().sleep, 0)
    assert document["vaults_listing"][
        "outcome"
    ] == "not-listed" and "  vaults not-listed: ERROR: (AuthorizationFailed)" in summary(document)

    (az / "account.json").unlink()
    document = probe_azure(run_tool, Clock().now, Clock().sleep, 0)
    assert document["problems"][0].endswith("run: az login")
    assert probe_azure(lambda argv: (127, b"", ""), Clock().now, Clock().sleep)["problems"] == [
        "az is not installed or cannot be run"
    ]
    with pytest.raises(ValueError):
        probe_azure(run_tool, Clock().now, Clock().sleep, -1)


@pytest.mark.parametrize("answer", [b"not json", b'{"a": 1}', b"x" * (17 * 1024 * 1024)])
def test_a_reply_that_is_not_a_list_is_not_listed(answer):
    def run(argv):
        return (
            (0, json.dumps({"id": SUBSCRIPTION, "user": "u"}).encode(), "")
            if argv[1] == "account"
            else (0, answer, "")
        )

    document = probe_azure(run, Clock().now, Clock().sleep, 0)
    assert (document["vaults_listing"]["outcome"], document["vaults_listing"]["said"]) == (
        "not-listed",
        "the tool's reply is not a list",
    )


def test_a_record_is_read_back_and_checked(az, tmp_path):
    path = tmp_path / "az.json"
    path.write_text(to_json(probe_azure(run_tool, Clock().now, Clock().sleep, 0)))
    assert (
        load(str(path))["file"] == "az.json" and probes.load(str(path))["kind"] == "azure-keyvault"
    )
    broken = json.loads(path.read_text())
    broken["vaults"][0]["secrets"]["entries"][0]["name"] = "has space"
    path.write_text(json.dumps(broken))
    with pytest.raises(ValueError, match="not as keylineage writes them"):
        load(str(path))
    for document, said in (
        ({"$keylineage": "probe", "kind": "vault-kv"}, "not a keylineage probe of Azure"),
        ({"$keylineage": "probe", "kind": "azure-keyvault", "schema": "2.0"}, "schema"),
    ):
        path.write_text(json.dumps(document))
        with pytest.raises(ValueError, match=said):
            load(str(path))


def test_each_reference_meets_its_secret_and_the_vault_says_what_files_cannot(az, tmp_path):
    path = tmp_path / "az.json"
    path.write_text(to_json(probe_azure(run_tool, Clock().now, Clock().sleep, 0)))
    document = scan(write_tree(tmp_path / "tree", {"main.bicep": BICEP}), probes=[load(str(path))])
    found = {g["node"]: g["kind"] for g in document["gaps"]}

    assert found == {
        "azure-kv:prod-kv/off": "not-usable",
        "azure-kv:prod-kv/old": "not-usable",
        "azure-kv:prod-kv/gone": "scheduled-deletion",
        "azure-kv:prod-kv/never-made": "not-in-store",
        "azure-kv:other-kv/x": "not-probed",
        "azure-kv:locked-kv/y": "not-visible",
        "azure-kv:prod-kv/forgotten": "no-reference-read",
    }
    # A vault whose secrets could not be listed stays in the graph: that it exists is what the probe found.
    assert sorted(n["id"] for n in document["nodes"] if n["kind"] == "azure-vault") == [
        "azure-vault:locked-kv",
        "azure-vault:prod-kv",
    ]
    text = audit(document)
    assert "Referenced, and the store holds it disabled or past its expiry (2)" in text
    assert "    azure-kv:prod-kv/forgotten   last written 2022-02-02T00:00:00Z   az.json:1" in text
    assert "probed: azure-keyvault subscription 00000000-0000-0000-0000-000000000000" in text
    assert fake_az_store.VALUE not in to_json(document) + text


def test_a_vault_that_could_not_be_listed_and_one_not_asked(az, tmp_path):
    (az / "vaults.json").unlink()
    path = tmp_path / "az.json"
    path.write_text(to_json(probe_azure(run_tool, Clock().now, Clock().sleep, 0)))
    document = scan(write_tree(tmp_path / "tree", {"main.bicep": BICEP}), probes=[load(str(path))])
    assert {g["detail"] for g in document["gaps"]} == {"referenced; the vaults could not be listed"}

    (az / "vaults.json").write_text(json.dumps([{"name": "Prod-KV"}, {"name": "locked-kv"}]))
    path.write_text(to_json(probe_azure(run_tool, Clock().now, Clock().sleep, 0, 1)))
    document = scan(write_tree(tmp_path / "tree", {"main.bicep": BICEP}), probes=[load(str(path))])
    assert {g["node"]: g["detail"] for g in document["gaps"]}[
        "azure-kv:locked-kv/y"
    ] == "referenced; the vault was not asked"


def test_the_probe_command_writes_its_record_and_the_audit_takes_it(az, tmp_path, capsys):
    out = tmp_path / "az.json"
    assert main(["probe", "azure-keyvault", "--pause", "0", "--out", str(out)]) == 0
    assert capsys.readouterr().out.startswith(
        f"subscription {SUBSCRIPTION} (azure-keyvault) as operator@example.com: vaults listed, 2"
    )
    root = write_tree(tmp_path / "tree", {"main.bicep": BICEP})
    assert main(["audit", root, "--probe", str(out)]) == 0
    assert "not-usable" not in capsys.readouterr().err


def test_a_reference_meets_its_secret_whatever_case_either_writes_the_name_in(az, tmp_path):
    # Key Vault does not tell secret names apart by case: API-Key and api-key are one secret, as are Gone and gone.
    path = tmp_path / "az.json"
    path.write_text(to_json(probe_azure(run_tool, Clock().now, Clock().sleep, 0)))
    bicep = """
param a string = '@Microsoft.KeyVault(VaultName=prod-kv;SecretName=API-Key)'
param d string = '@Microsoft.KeyVault(VaultName=prod-kv;SecretName=Gone)'
param e string = '@Microsoft.KeyVault(VaultName=prod-kv;SecretName=Forgotten)'
"""
    document = scan(write_tree(tmp_path / "tree", {"main.bicep": bicep}), probes=[load(str(path))])
    found = {g["node"]: g["kind"] for g in document["gaps"]}

    # Joined, so neither is called absent, and the listed secret is not a dead candidate; only off and old are unreferenced.
    assert found == {
        "azure-kv:prod-kv/Gone": "scheduled-deletion",
        "azure-kv:prod-kv/off": "no-reference-read",
        "azure-kv:prod-kv/old": "no-reference-read",
    }
    joined = {(e["src"], e["dst"]) for e in document["edges"] if e["kind"] == "in-secret"}
    assert joined == {
        ("azure-kv:prod-kv/API-Key", "azure-kv:prod-kv/api-key"),
        ("azure-kv:prod-kv/Forgotten", "azure-kv:prod-kv/forgotten"),
    }
    assert "azure-kv:prod-kv/api-key" in audit(document).split("In use")[1].split("\n\n")[0]


def test_a_record_that_writes_its_vault_in_capitals_still_meets_the_references_to_it(az, tmp_path):
    # keylineage writes a vault's name in small letters; a record written otherwise names the same vault, and a
    # referenced secret in it must not be taken for a dead candidate that `clean` would remove.
    record = probe_azure(run_tool, Clock().now, Clock().sleep, 0)
    for vault in record["vaults"]:
        vault["vault"] = vault["vault"].upper()
    path = tmp_path / "az.json"
    path.write_text(to_json(record))
    bicep = "param a string = '@Microsoft.KeyVault(VaultName=prod-kv;SecretName=api-key)'\n"
    document = scan(write_tree(tmp_path / "tree", {"main.bicep": bicep}), probes=[load(str(path))])
    found = {(g["node"], g["kind"]) for g in document["gaps"]}
    assert ("azure-kv:prod-kv/api-key", "no-reference-read") not in found and not any(
        kind == "not-probed" for _, kind in found
    )
    assert ("azure-kv:prod-kv/forgotten", "no-reference-read") in found
    assert "azure-vault:prod-kv" in {n["id"] for n in document["nodes"]}


@pytest.mark.parametrize(("said", "stopped"), [
    ("ERROR: (Forbidden) Caller is not authorized. x-ms-request-id: 7f429a1c-0000-4290-a429-000000000429", False),
    ("ERROR: Operation returned an invalid status code: 429", True),
    ("ERROR: (429) Too many requests", True),
])  # fmt: skip
def test_only_words_that_say_throttling_stop_the_probe_and_not_a_429_inside_an_id(said, stopped):
    def run(argv):
        if argv[1] == "account":
            return 0, json.dumps({"id": SUBSCRIPTION, "user": "u"}).encode(), ""
        if tuple(argv[1:3]) == ("keyvault", "list"):
            return 0, json.dumps([{"name": "prod-kv"}, {"name": "next-kv"}]).encode(), ""
        return 1, b"", said

    document = probe_azure(run, Clock().now, Clock().sleep, 0)
    assert (
        "stopped: Azure said to slow down; the rest were not asked" in document["problems"]
    ) is stopped
    assert document["vaults"][1]["secrets"]["outcome"] == ("not-asked" if stopped else "not-listed")


def test_a_subscription_id_that_is_not_a_guid_is_not_taken(az):
    # Thirty-six hex digits and dashes in any order is not a GUID, and the id goes on a cleanup's command line.
    (az / "account.json").write_text(json.dumps({"id": "-" * 36, "user": "operator@example.com"}))
    document = probe_azure(run_tool, Clock().now, Clock().sleep, 0)
    assert (
        document["problems"][0].startswith("could not tell which subscription is set")
        and document["subscription"] == ""
    )


def test_a_reference_is_not_called_absent_from_a_listing_that_set_a_name_aside(az, tmp_path):
    path = tmp_path / "az.json"
    record = json.loads(to_json(probe_azure(run_tool, Clock().now, Clock().sleep, 0)))
    record["vaults"][0]["secrets"]["names_not_plain"] = 1
    path.write_text(json.dumps(record))
    bicep = "param a string = '@Microsoft.KeyVault(VaultName=prod-kv;SecretName=-legacy-key)'\n"
    document = scan(write_tree(tmp_path / "tree", {"main.bicep": bicep}), probes=[load(str(path))])
    assert {g["node"]: g["kind"] for g in document["gaps"]}["azure-kv:prod-kv/-legacy-key"] == (
        "not-probed"
    )
