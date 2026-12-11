"""A Vault audit log: who read each KV secret, joined to the graph, so a secret read at runtime is never called dead."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from conftest import write_tree
from test_vault import probed, state  # noqa: F401  (the stand-in Vault and a probe of it)

from keylineage import probes, vault_audit
from keylineage.audit import audit
from keylineage.cli import main
from keylineage.link import vault_key_of
from keylineage.scan import scan, to_json
from keylineage.vault_probe import load as load_vault

NOW = datetime(2026, 11, 29, 20, 0, tzinfo=UTC)


def entry(
    path: str,
    *,
    kind: str = "response",
    operation: str = "read",
    mount: str = "secret/",
    mount_type: str = "kv",
    data: bool = True,
    who: str = "app-token",
    address: str = "10.0.0.5",
    time: str = "2026-11-29T19:29:24.014987Z",
    error: str = "",
) -> str:
    """One line as a file audit device writes it (the shape a dev server wrote, 2026-11-29)."""
    found: dict = {
        "time": time,
        "type": kind,
        "auth": {"display_name": who, "client_token": "hmac-sha256:aa"},
        "request": {
            "operation": operation,
            "path": path,
            "mount_point": mount,
            "mount_type": mount_type,
            "remote_address": address,
        },
    }
    if kind == "response":
        found["response"] = (
            {"data": {"data": {"api_key": "hmac-sha256:bb"}}, "mount_type": mount_type}
            if data
            else {}
        )
    if error:
        found["error"] = error
    return json.dumps(found) + "\n"


def write(tmp_path: Path, *lines: str) -> str:
    path = tmp_path / "audit.log"
    path.write_text("".join(lines))
    return str(path)


def test_each_kv_secret_read_is_counted_with_who_read_it_and_when(tmp_path):
    log = write(
        tmp_path,
        entry("secret/data/app/old-db", kind="request"),
        entry("secret/data/app/old-db"),
        entry("secret/data/app/old-db", time="2026-11-28T08:00:00Z"),
        entry(
            "secret/data/app/old-db",
            who="ci-token",
            address="10.0.0.9",
            time="2026-11-29T21:00:00Z",
        ),
        entry("legacy/batch", mount="legacy/"),
        # Not reads of a value: metadata, a list, a secret that is not there, a refusal, another kind of mount.
        entry("secret/metadata/app/db"),
        entry("secret/metadata/app/", operation="list"),
        entry("secret/data/app/gone", data=False),
        entry("secret/data/app/locked", error="permission denied"),
        entry("sys/internal/ui/mounts/secret", mount="sys/", mount_type="system"),
        entry("secret/data/app/db", operation="update"),
        entry("other/data/x", mount="secret/"),
        entry("secret/data/../up"),
        entry("bad mount/data/x", mount="bad mount/"),
        entry("secret/data/x", mount="secret"),
    )
    document = vault_audit.read_log(log, NOW)
    assert (
        document["kind"],
        document["log"],
        document["lines"],
        document["lines_not_read"],
        document["complete"],
    ) == ("vault-audit", "audit.log", 15, 0, True)
    # The record keeps each path under its mount as read; the join reads it by the mount's KV version.
    assert [(s["mount"], s["path"], s["reads"]) for s in document["secrets"]] == [
        ("legacy", "batch", 1),
        ("secret", "data/app/old-db", 3),
        ("secret", "metadata/app/db", 1),
    ]
    db = document["secrets"][1]
    assert (db["namespace"], db["first"], db["last"]) == (
        "",
        "2026-11-28T08:00:00Z",
        "2026-11-29T21:00:00Z",
    )
    assert db["readers"] == [
        {"name": "app-token", "address": "10.0.0.5", "reads": 2, "last": "2026-11-29T19:29:24Z"},
        {"name": "ci-token", "address": "10.0.0.9", "reads": 1, "last": "2026-11-29T21:00:00Z"},
    ]
    # The HMACs in the log stay there.
    assert "hmac-sha256" not in json.dumps(document)
    assert vault_audit.summary(document).startswith(
        "audit.log (vault-audit): 15 lines; 5 reads of 3 KV secrets\n  legacy/batch: 1 reads, last 2026-11-29T19:29:24Z\n  secret/data/app/old-db: 3 reads"
    )


def test_lines_that_are_not_entries_are_counted_and_said_and_a_bound_holds(tmp_path, monkeypatch):
    monkeypatch.setattr(vault_audit, "MAX_LINE_BYTES", 600)
    log = write(
        tmp_path,
        "not json\n",
        "[1, 2]\n",
        entry("secret/data/a", who="x" * 700),
        entry("secret/data/b", time="", who=""),
        "{" * 50 + "\n",
    )
    document = vault_audit.read_log(log, NOW)
    assert document["lines_not_read"] == 4 and document["complete"] is False
    assert document["problems"] == ["4 lines are not JSON entries, and were not read"]
    assert document["secrets"] == [
        {
            "namespace": "",
            "mount": "secret",
            "path": "data/b",
            "reads": 1,
            "first": "",
            "last": "",
            "readers": [{"name": "", "address": "10.0.0.5", "reads": 1, "last": ""}],
        }
    ]
    assert "last at a time not given" in vault_audit.summary(document)
    monkeypatch.setattr(vault_audit, "MAX_LOG_BYTES", len(entry("secret/data/a")) + 5)
    document = vault_audit.read_log(
        write(tmp_path, entry("secret/data/a"), entry("secret/data/b")), NOW
    )
    assert [s["path"] for s in document["secrets"]] == ["data/a"]
    assert document["problems"] == [
        f"the log is larger than {vault_audit.MAX_LOG_BYTES} bytes; only its first {vault_audit.MAX_LOG_BYTES} were read"
    ]


def test_the_readers_kept_for_a_secret_are_bounded_and_its_count_is_of_all(tmp_path, monkeypatch):
    monkeypatch.setattr(vault_audit, "MAX_READERS", 2)
    document = vault_audit.read_log(
        write(tmp_path, *(entry("secret/data/a", who=f"t{n}") for n in range(4))), NOW
    )
    (secret,) = document["secrets"]
    assert secret["reads"] == 4 and [r["name"] for r in secret["readers"]] == ["t0", "t1"]


def test_a_record_is_read_back_and_checked(tmp_path):
    path = tmp_path / "va.json"
    path.write_text(to_json(vault_audit.read_log(write(tmp_path, entry("secret/data/a")), NOW)))
    assert (
        vault_audit.load(str(path))["file"] == "va.json"
        and probes.load(str(path))["kind"] == "vault-audit"
    )
    good = json.loads(path.read_text())
    for spoil in (
        lambda d: d["secrets"][0].update(mount="bad mount"),
        lambda d: d["secrets"][0].update(path="data/../up"),
        lambda d: d["secrets"][0].update(namespace="bad ns"),
        lambda d: d["secrets"][0].update(reads=0),
        lambda d: d["secrets"][0].update(reads=True),
        lambda d: d["secrets"][0].update(readers={}),
        lambda d: d["secrets"][0]["readers"][0].update(reads="1"),
        lambda d: d.update(secrets={}),
    ):
        broken = json.loads(json.dumps(good))
        spoil(broken)
        path.write_text(json.dumps(broken))
        with pytest.raises(ValueError, match="not as keylineage writes them"):
            vault_audit.load(str(path))
    for document, said in (
        (
            {"$keylineage": "probe", "kind": "vault-kv"},
            "not a keylineage record of a Vault audit log",
        ),
        ({"$keylineage": "probe", "kind": "vault-audit", "schema": "2.0"}, "schema"),
    ):
        path.write_text(json.dumps(document))
        with pytest.raises(ValueError, match=said):
            vault_audit.load(str(path))


def test_a_secret_read_at_runtime_is_in_use_though_no_file_names_it(state, tmp_path):  # noqa: F811
    vault = tmp_path / "vault.json"
    vault.write_text(to_json(probed(metadata=True)))
    record = tmp_path / "va.json"
    record.write_text(
        to_json(
            vault_audit.read_log(
                write(
                    tmp_path,
                    entry("secret/data/app/old-db"),
                    entry("secret/data/app/old-db", who="ci"),
                ),
                NOW,
            )
        )
    )
    root = write_tree(tmp_path / "repo", {"a.txt": "nothing\n"})
    alone = scan(root, probes=[load_vault(str(vault))])
    assert ("no-reference-read", "vault:[secret]app/old-db") in [
        (g["kind"], g["node"]) for g in alone["gaps"]
    ]
    document = scan(root, probes=[load_vault(str(vault)), vault_audit.load(str(record))])
    assert ("no-reference-read", "vault:[secret]app/old-db") not in [
        (g["kind"], g["node"]) for g in document["gaps"]
    ]
    edges = [e for e in document["edges"] if e["kind"] == "read-at-runtime"]
    assert sorted((e["src"], e["dst"], e["attrs"]["reads"]) for e in edges) == [
        ("runtime-reader:vault:app-token@10.0.0.5", "vault:[secret]app/old-db", "1"),
        ("runtime-reader:vault:ci@10.0.0.5", "vault:[secret]app/old-db", "1"),
    ]
    assert edges[0]["evidence"] == [
        {"file": "va.json", "line": 1, "reader": "audit.vault", "text": "read 1 times by app-token"}
    ]
    text = audit(document)
    assert (
        "  probed: vault-audit log audit.log, " in text
        and "vault:[secret]app/old-db" in text.split("In use", 1)[1]
    )


def test_the_probe_command_reads_the_log_and_never_asks_vault(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("PATH", "/nonexistent")
    out = tmp_path / "va.json"
    assert (
        main(
            [
                "probe",
                "vault-audit",
                "--log",
                write(tmp_path, entry("secret/data/a"), "junk\n"),
                "--out",
                str(out),
            ]
        )
        == 3
    )
    assert capsys.readouterr().out.startswith(
        "audit.log (vault-audit): 2 lines; 1 reads of 1 KV secrets\n  problem: 1 lines are not JSON entries"
    )
    assert main(["probe", "vault-audit", "--out", str(out)]) == 1
    assert "give --log FILE" in capsys.readouterr().err


def test_a_path_is_read_by_its_mount_s_version_and_a_read_of_nothing_is_no_read(state, tmp_path):  # noqa: F811
    assert [vault_key_of(path, version) for path, version in (
        ("config-prod", "1"), ("data/billing", "1"), ("data/billing", "2"), ("metadata/x", "2"), ("config", "2"), ("x", "2"),
        ("data/x", ""), ("metadata/x", ""), ("config", ""), ("config-prod", ""), ("a/../b", "1"),
    )] == ["config-prod", "data/billing", "billing", None, None, None, "x", None, None, "config-prod", None]  # fmt: skip
    gone = entry("secret/data/app/old-db")
    gone = gone.replace(
        '"data": {"data": {"api_key": "hmac-sha256:bb"}}',
        '"data": {"data": null, "metadata": {"deletion_time": "2026-11-01T00:00:00Z"}}',
    )
    empty = entry("secret/data/app/x").replace(
        '"data": {"data": {"api_key": "hmac-sha256:bb"}}', '"data": {}'
    )
    document = vault_audit.read_log(write(tmp_path, gone, empty), NOW)
    assert document["secrets"] == []


def test_only_reads_in_the_probed_namespace_are_joined_and_one_gone_since_is_not_broken(
    state,  # noqa: F811
    tmp_path,
):
    vault = tmp_path / "vault.json"
    vault.write_text(to_json(probed(metadata=True)))
    lines = [entry("secret/data/app/old-db"), entry("secret/data/app/never-listed")]
    other = json.loads(entry("secret/data/app/db"))
    other["request"]["namespace"] = {"id": "x", "path": "team/"}
    record = tmp_path / "va.json"
    record.write_text(
        to_json(vault_audit.read_log(write(tmp_path, *lines, json.dumps(other) + "\n"), NOW))
    )
    document = scan(
        write_tree(tmp_path / "repo", {"a.txt": "nothing\n"}),
        probes=[load_vault(str(vault)), vault_audit.load(str(record))],
    )
    joined = {e["dst"] for e in document["edges"] if e["kind"] == "read-at-runtime"}
    assert joined == {"vault:[secret]app/old-db", "vault:[secret]app/never-listed"}
    found = {(g["kind"], g["node"]) for g in document["gaps"]}
    # Read once, and gone from the store since: no file names it, so nothing read is broken.
    assert not any(node == "vault:[secret]app/never-listed" for _, node in found)
    # The read in another namespace marks nothing of this one's in use.
    assert ("no-reference-read", "vault:[secret]app/db") in found


def test_a_namespace_that_is_not_plain_and_paths_past_the_bound_are_not_kept(tmp_path, monkeypatch):
    odd = json.loads(entry("secret/data/a"))
    odd["request"]["namespace"] = {"path": "bad name/"}
    monkeypatch.setattr(vault_audit, "MAX_SECRETS", 1)
    document = vault_audit.read_log(
        write(tmp_path, json.dumps(odd) + "\n", entry("secret/data/b"), entry("secret/data/c")), NOW
    )
    assert [s["path"] for s in document["secrets"]] == ["data/b"]
    assert document["problems"] == ["more than 1 paths were read; the rest are not kept"]


@pytest.mark.parametrize(
    ("argv", "flag"),
    [
        (["vault-audit", "--log", "a.log", "--region", "us-east-1"], "--region"),
        (["vault-audit", "--log", "a.log", "--profile", "prod"], "--profile"),
        (["vault-audit", "--log", "a.log", "--pause", "5"], "--pause"),
        (["gcp-secrets", "--region", "europe-west1"], "--region"),
        (["vault-kv", "--location", "l"], "--location"),
        (["aws-secrets", "--max-requests", "5"], "--max-requests"),
        (["github-actions-secrets", "--mount", "m"], "--mount"),
    ],
)
def test_an_option_of_another_kind_is_refused_before_anything_is_asked(tmp_path, capfd, argv, flag):
    out = tmp_path / "x.json"
    assert main(["probe", *argv, "--out", str(out)]) == 1
    assert f"{flag} is not an option of probe {argv[0]}" in capfd.readouterr().err
    assert not out.exists()


def test_region_and_all_regions_are_not_given_together(tmp_path, capfd):
    argv = ["probe", "aws-secrets", "--region", "us-east-1", "--all-regions"]
    assert main([*argv, "--out", str(tmp_path / "x.json")]) == 1
    assert "give one" in capfd.readouterr().err


def test_a_record_is_never_written_over_the_log_it_reads(tmp_path, capfd):
    log = tmp_path / "audit.log"
    log.write_text('{"type": "response"}\n')
    link = tmp_path / "again.log"
    link.hardlink_to(log)

    for out in (log, link, tmp_path / "." / "audit.log"):
        assert main(["probe", "vault-audit", "--log", str(log), "--out", str(out)]) == 1
        assert "names the same file as --log" in capfd.readouterr().err
        assert log.read_text() == '{"type": "response"}\n'
