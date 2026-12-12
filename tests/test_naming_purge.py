"""`naming purgeable`: which old store entries may be removed now their references have moved, and what holds the rest."""

from __future__ import annotations

import json

import pytest
from conftest import write_tree
from test_naming_entries import (
    LABEL,
    POLICY,
    POLICY_TOML,
    SCOPE_OLD,
    SCOPE_TWIN,
    TWIN,
    VAULT_OLD,
    VAULT_TWIN,
    copies_of,
    make_tree,
    plan_of,
)

from keylineage.cli import main
from keylineage.naming import purge
from keylineage.naming.apply import apply_plan
from keylineage.naming.entries import EntryPlanError, parse_entry
from keylineage.scan import scan


@pytest.fixture
def made(tmp_path):
    return make_tree(tmp_path)


def run(made, tmp_path, *more: str) -> list[str]:
    root, statement, _ = made
    policy = tmp_path / "naming.toml"
    policy.write_text(POLICY_TOML)
    return [
        "naming",
        "purgeable",
        root,
        "--policy",
        str(policy),
        "--copies",
        str(statement),
        "--probe",
        str(tmp_path / "dbx.json"),
        "--avp-backend",
        "vault",
        *more,
    ]


def test_an_old_entry_is_held_by_each_reference_until_they_move_then_eligible_and_nothing_is_deleted(
    made, tmp_path, capfd
):
    root, statement, probe = made
    assert main(run(made, tmp_path)) == 0
    held = capfd.readouterr().out
    assert held.startswith(
        "keylineage naming purgeable: 0 eligible, 2 held. Nothing was deleted.\n"
        + purge.NOT_SEEN
        + "\n"
    )
    assert (
        f"\nheld      {SCOPE_OLD}  (twin {SCOPE_TWIN})  [{LABEL}]\n  cluster.json:1  still names it\n  job.py:4  still names it\n"
        in held
    )
    assert "  eso.yaml:26  still names it\n" in held and "to remove it" not in held

    plan = plan_of(root, statement, probe)
    apply_plan(plan, approve=plan.digest(), root=root, probes=[probe], copies=copies_of(statement))
    out = tmp_path / "log.json"
    assert main([*run(made, tmp_path), "--out", str(out)]) == 0
    shown = capfd.readouterr().out
    assert shown.startswith("keylineage naming purgeable: 2 eligible, 0 held.")
    assert (
        "  to remove it (check it first): databricks secrets delete-secret ml-scope pinecone-api-key\n"
        in shown
    )
    assert (
        "  to remove it (check it first): printf '%s' '{\"api_key\": null}' | vault kv patch -mount=secret ml/pinecone -\n"
        in shown
    )
    assert (
        f"  note: {purge.DATABRICKS_LOG}\n" in shown
        and f"  note: {purge.VAULT_VERSIONS}\n" in shown
    )
    kept = json.loads(out.read_text())
    assert kept["$keylineage"] == "naming-purgeable" and (kept["eligible"], kept["held"]) == (2, 0)
    assert [(e["old"], e["twin"], e["status"]) for e in kept["entries"]] == [
        (SCOPE_OLD, SCOPE_TWIN, "eligible"),
        (VAULT_OLD, VAULT_TWIN, "eligible"),
    ]
    assert main([*run(made, tmp_path), "--format", "json", "--credential", LABEL]) == 0
    assert json.loads(capfd.readouterr().out) == kept
    # The store still holds both: the log only says what may go.
    assert "pinecone-api-key" in (tmp_path / "dbx.json").read_text()


def test_a_twin_that_cannot_be_relied_on_holds_its_old_entry_and_a_credential_named_must_have_copies(
    made, tmp_path, capfd
):
    (tmp_path / "dbx.json").write_text(
        json.dumps({**json.loads((tmp_path / "dbx.json").read_text()), "scopes": []})
    )
    assert main(run(made, tmp_path)) == 0
    shown = capfd.readouterr().out
    assert f"\nheld      {SCOPE_OLD}  [{LABEL}]\n  no probe listed its twin {SCOPE_TWIN}" in shown
    assert main([*run(made, tmp_path), "--credential", "nobody"]) != 0
    assert "no entry is a copy of nobody" in capfd.readouterr().err
    assert (
        main([*run(made, tmp_path)[:2], str(tmp_path / "missing"), *run(made, tmp_path)[3:]]) != 0
    )
    assert "is not a directory" in capfd.readouterr().err


def test_purgeable_without_policy_uses_default_policy(made, tmp_path, capfd):
    root, statement, _ = made
    assert (
        main(
            [
                "naming",
                "purgeable",
                root,
                "--copies",
                str(statement),
                "--probe",
                str(tmp_path / "dbx.json"),
                "--avp-backend",
                "vault",
                "--format",
                "json",
            ]
        )
        == 0
    )
    captured = capfd.readouterr()
    assert "using default naming policy:" in captured.err
    doc = json.loads(captured.out)
    assert doc["$keylineage"] == "naming-purgeable"
    assert doc["held"] == 2

    # Full `naming plan --entries` -> `naming apply` round-trip without --policy
    plan_file = tmp_path / "entries-default.json"
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--entries",
                "--credential",
                LABEL,
                "--copies",
                str(statement),
                "--probe",
                str(tmp_path / "dbx.json"),
                "--avp-backend",
                "vault",
                "--out",
                str(plan_file),
            ]
        )
        == 0
    )
    plan_cap = capfd.readouterr()
    assert "using default naming policy:" in plan_cap.err
    plan_hash = json.loads(plan_file.read_text(encoding="utf-8"))["plan_hash"]
    assert (
        main(
            [
                "naming",
                "apply",
                str(plan_file),
                "--approve",
                plan_hash,
                "--root",
                root,
                "--probe",
                str(tmp_path / "dbx.json"),
                "--copies",
                str(statement),
            ]
        )
        == 0
    )
    assert "verified" in capfd.readouterr().out


def test_a_runtime_read_of_the_secret_is_a_note_since_the_log_cannot_say_which_field(tmp_path):
    secret = {
        "id": "vault:[secret]ml/pinecone",
        "kind": "vault",
        "attrs": {"mount": "secret", "key": "ml/pinecone"},
    }
    other = {
        "id": "vault:[secret]ml/other",
        "kind": "vault",
        "attrs": {"mount": "secret", "key": "ml/other"},
    }
    field = {
        "id": VAULT_OLD,
        "kind": "vault",
        "attrs": {"mount": "secret", "key": "ml/pinecone", "field": "api_key"},
    }
    document = {
        "nodes": [secret, other, field],
        "edges": [
            {"kind": "copy-of", "src": c, "dst": f"credential:{LABEL}", "evidence": []}
            for c in (
                VAULT_OLD,
                VAULT_TWIN,
                "databricks:[ws.example]s/old-key",
                f"databricks:[ws.example]s/{TWIN}",
            )
        ]
        + [
            {
                "kind": "read-at-runtime",
                "src": "runtime:vault:app",
                "dst": "vault:[secret]ml/pinecone",
                "attrs": {"reads": "3", "last": "2026-12-01T00:00:00Z"},
                "evidence": [],
            },
            {
                "kind": "read-at-runtime",
                "src": "runtime:vault:ops",
                "dst": "vault:[secret]ml/pinecone",
                "attrs": {},
                "evidence": [],
            },
            {
                "kind": "read-at-runtime",
                "src": "runtime:vault:else",
                "dst": "vault:[secret]ml/other",
                "attrs": {},
                "evidence": [],
            },
            {
                "kind": "reads",
                "src": "file:x",
                "dst": "vault:[secret]ml/pinecone",
                "attrs": {},
                "evidence": [],
            },
        ],
    }
    document["nodes"].append(
        {
            "id": f"databricks:[ws.example]s/{TWIN}",
            "kind": "databricks",
            "attrs": {"workspace": "ws.example", "scope": "s", "key": TWIN},
        }
    )
    # A read the log shows of a field node is no read of the secret it records: only the secret's are noted.
    document["edges"].append(
        {
            "kind": "read-at-runtime",
            "src": "runtime:vault:field",
            "dst": VAULT_OLD,
            "attrs": {},
            "evidence": [],
        }
    )
    log = purge.purgeable(str(tmp_path), document, POLICY)
    vault = next(e for e in log["entries"] if e["old"] == VAULT_OLD)
    assert not any("runtime:vault:field" in note for note in vault["notes"])
    assert vault["status"] == "eligible" and vault["notes"][:2] == [
        "its secret is read at runtime by runtime:vault:app (3 times, last 2026-12-01T00:00:00Z); the audit log does not say which field: check that it reads the twin",
        "its secret is read at runtime by runtime:vault:ops (? times); the audit log does not say which field: check that it reads the twin",
    ]
    dbx = next(e for e in log["entries"] if e["old"] == "databricks:[ws.example]s/old-key")
    assert (
        dbx["purge"] == "databricks secrets delete-secret s old-key  # in the workspace ws.example"
    )
    assert purge.render(log).count("\neligible  ") == 2


def test_with_no_old_entry_the_log_says_so(tmp_path):
    document = {
        "nodes": [],
        "edges": [
            {"kind": "copy-of", "src": src, "dst": f"credential:{LABEL}"}
            for src in (f"databricks:s/{TWIN}", "databricks:other/old-key")
        ],
    }
    # An old entry with no twin stated is nothing for this log: there is nothing yet to move it to.
    log = purge.purgeable(str(tmp_path), document, POLICY)
    assert (log["eligible"], log["held"], log["entries"]) == (0, 0, [])
    assert purge.render(log).endswith(
        "\n\nNo old entry has a standardized twin stated as a copy of the same credential.\n"
    )
    with pytest.raises(purge.PurgeError):
        purge.purgeable(str(tmp_path), document, POLICY, ["other"])
    assert issubclass(EntryPlanError, ValueError) and parse_entry(SCOPE_OLD) is not None


def test_every_credential_is_logged_and_a_reference_that_cannot_move_holds_its_entry(made):
    root, statement, probe = made
    with open(f"{root}/job.py", "a") as handle:
        handle.write("use(resp)\n")
    document = scan(root, (), [probe], "vault", (), copies_of(statement))
    document["edges"] += [
        {"kind": "copy-of", "src": src, "dst": "credential:other"}
        for src in ("vault:[secret]other/key#old_name", f"vault:[secret]other/key#{TWIN}")
    ]
    log = purge.purgeable(root, document, POLICY)
    assert [(e["credential"], e["old"], e["status"]) for e in log["entries"]] == [
        ("other", "vault:[secret]other/key#old_name", "eligible"),
        (LABEL, SCOPE_OLD, "held"),
        (LABEL, VAULT_OLD, "held"),
    ]
    vault = log["entries"][2]
    assert {
        "file": "job.py",
        "line": 6,
        "why": "a field of it is read in another way, at line 10",
    } in vault["held_by"]


def test_a_file_not_read_in_full_holds_an_entry_it_may_refer_to(made, tmp_path, capfd):
    # After the move, a latin-1 job the scan cannot read may still read the old key: purgeable called
    # it eligible while audit listed the entry with `unread:` (keylineage#86, item 5).
    root, statement, probe = made
    plan = plan_of(root, statement, probe)
    apply_plan(plan, approve=plan.digest(), root=root, probes=[probe], copies=copies_of(statement))
    (tmp_path / "work" / "legacy_job.py").write_bytes(
        b'# caf\xe9\nk = dbutils.secrets.get(scope="ml-scope", key="pinecone-api-key")\n'
    )
    assert main(run(made, tmp_path)) == 0
    shown = capfd.readouterr().out
    assert f"\nheld      {SCOPE_OLD}  (twin {SCOPE_TWIN})  [{LABEL}]\n" in shown
    assert "  legacy_job.py  not read in full: it may refer to it\n" in shown
    assert "delete-secret" not in shown
    document = {
        "gaps": [
            {
                "kind": "kustomization-not-applied",
                "node": "n",
                "kustomization": "k/kustomization.yaml",
            },
            {"kind": "no-reference-read", "node": "n"},
            {"kind": "file-not-read", "node": "other", "files": ["x.py"]},
        ],
        "nodes": [
            {
                "id": "n",
                "kind": "databricks",
                "attrs": {"scope": "ml-scope", "key": "pinecone-api-key"},
            }
        ],
    }
    assert purge._not_read(document, parse_entry(SCOPE_OLD)) == [
        {
            "file": "k/kustomization.yaml",
            "line": 0,
            "why": "not applied in full: it may refer to it",
        }
    ]


def test_without_policy_purgeable_takes_the_twins_plan_entries_takes(tmp_path, capfd):
    # plan --entries derived the providers the scan proves; purgeable used the bare default, so an
    # Anthropic twin was no twin to it (keylineage#86, item 8).
    old, twin = (
        "vault:[secret]ml/claude#claude-key",
        "vault:[secret]ml/claude#ANTHROPIC__DEFAULT__API_KEY",
    )
    root = write_tree(
        tmp_path / "work",
        {
            "app.py": 'import os\nimport anthropic\n\nc = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])\n',
            "job.py": (
                "import hvac\n\nclient = hvac.Client()\n"
                'resp = client.secrets.kv.v2.read_secret_version(path="ml/claude", mount_point="secret")\n'
                'value = resp["data"]["data"]["claude-key"]\n'
            ),
        },
    )
    statement = tmp_path / "copies.toml"
    statement.write_text(f'[copies]\nclaude = ["{old}", "{twin}"]\n')
    assert main(["naming", "purgeable", root, "--copies", str(statement), "--format", "json"]) == 0
    entries = json.loads(capfd.readouterr().out)["entries"]
    assert [(e["old"], e["twin"], e["status"]) for e in entries] == [(old, twin, "held")]
