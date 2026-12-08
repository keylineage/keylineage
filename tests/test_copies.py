"""Copies of one credential: what a statement and a store's own tag say holds the same secret under another name."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import write_tree
from test_aws_probe import SECRETS as AWS_SECRETS
from test_aws_probe import Clock as AwsClock
from test_aws_probe import aws  # noqa: F401  (a fixture)
from test_azure_probe import SECRETS as AZ_SECRETS
from test_azure_probe import Clock as AzClock
from test_azure_probe import az  # noqa: F401  (a fixture)

from keylineage import clean, copies
from keylineage.audit import audit, findings
from keylineage.aws_probe import probe_aws
from keylineage.azure_probe import probe_azure
from keylineage.cli import main
from keylineage.diagram import mermaid
from keylineage.probe import run_tool
from keylineage.report import summary
from keylineage.rotate.plan import PlanError
from keylineage.scan import scan, to_json
from keylineage.ui import page as render
from keylineage.ui import rotations
from keylineage.vault_probe import _metadata

HOST = "dbc-1.cloud.databricks.com"
STATEMENT = f"""
# which entries hold the same credential
[copies]
openai-prod = [
  "aws-sm:app/openai",
  "azure-kv:kv-prod/openai-api-key",
  "databricks:[{HOST}]ml/OPENAI_API_KEY",
  'vault:[secret]app/openai',
]
stripe-live = ["aws-sm:app/stripe", "azure-kv:kv-prod/stripe"]
"""


def stated(tmp_path: Path, text: str = STATEMENT) -> dict:
    path = tmp_path / "copies.toml"
    path.write_text(text)
    return copies.load(str(path))


# --- Each store's tag, and only that one ------------------------------------------------------------------


def test_aws_keeps_the_credential_tag_when_it_is_a_plain_label(aws):  # noqa: F811
    tagged = {
        "prod/api": ["openai-prod"],
        "prod/by-arn": ["Not A Label"],
        "old/forgotten": ["a", "b"],
        "old/retrieved": "openai-prod",
    }
    (aws / "us-east-1.secrets").write_text(
        json.dumps([s | {"credential": tagged.get(s["name"])} for s in AWS_SECRETS])
    )
    document = probe_aws("default", [], run_tool, AwsClock().now, AwsClock().sleep, 0)
    assert {e["name"]: e["credential"] for e in document["regions"][0]["secrets"]["entries"]} == {
        "prod/api": "openai-prod", "prod/by-arn": "", "old/forgotten": "", "old/retrieved": "", "going": "",
    }  # fmt: skip


def test_azure_keeps_the_credential_tag_when_it_is_a_plain_label(az):  # noqa: F811
    tagged = {"api-key": "openai-prod", "old": "Bad Label", "off": 7}
    (az / "Prod-KV.secrets").write_text(
        json.dumps([s | {"credential": tagged.get(s.get("name"))} for s in AZ_SECRETS])
    )
    document = probe_azure(run_tool, AzClock().now, AzClock().sleep, 0)
    assert {e["name"]: e["credential"] for e in document["vaults"][0]["secrets"]["entries"]} == {
        "api-key": "openai-prod",
        "forgotten": "",
        "off": "",
        "old": "",
    }


@pytest.mark.parametrize(
    ("custom", "expected"),
    [
        ({"keylineage-credential": "openai-prod", "owner": "PLANTED free text"}, "openai-prod"),
        ({"keylineage-credential": "Not plain"}, ""),
        ({"other": "x"}, ""),
        ("not a map", ""),
        (None, ""),
    ],
)
def test_vault_keeps_only_the_credential_key_of_custom_metadata(custom, expected):
    found = _metadata(
        json.dumps(
            {"data": {"current_version": 1, "versions": {"1": {}}, "custom_metadata": custom}}
        ).encode()
    )
    assert (
        found is not None and found["credential"] == expected and "PLANTED" not in json.dumps(found)
    )


# --- A statement --------------------------------------------------------------------------------------------


def test_a_statement_gives_each_copy_with_the_line_it_is_written_on(tmp_path):
    found = stated(tmp_path)
    assert found["file"] == "copies.toml"
    assert found["copies"] == [
        ("openai-prod", "aws-sm:app/openai", 5),
        ("openai-prod", "azure-kv:kv-prod/openai-api-key", 6),
        ("openai-prod", f"databricks:[{HOST}]ml/OPENAI_API_KEY", 7),
        ("openai-prod", "vault:[secret]app/openai", 8),
        ("stripe-live", "aws-sm:app/stripe", 10),
        ("stripe-live", "azure-kv:kv-prod/stripe", 10),
    ]
    assert (
        stated(tmp_path, '[copies]\nx = ["aws-sm:a", "aws-sm:b"] # "aws-sm:a\n')["copies"][0][2]
        == 2
    )
    # An entry written in a way the line search does not find still has the file as its evidence.
    assert stated(tmp_path, '\n[copies]\nx = ["aws-sm\\u003aa", "aws-sm:b"]\n')["copies"][0][2] == 1


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("not = [toml", "is not TOML"),
        ("[other]\nx = 1\n", "has a \\[copies\\] table"),
        ("copies = 5\n", "has a \\[copies\\] table"),
        ("[copies]\n", "has a \\[copies\\] table"),
        ('[copies]\n"Open AI" = ["aws-sm:a", "aws-sm:b"]\n', "is not a plain label"),
        ('[copies]\nx = ["aws-sm:a"]\n', "two or more copies"),
        ('[copies]\nx = "aws-sm:a"\n', "two or more copies"),
        ('[copies]\nx = ["aws-sm:a", 5]\n', "is not a store entry"),
        ('[copies]\nx = ["aws-sm:a", "s3:b"]\n', "is not a store entry"),
        ('[copies]\nx = ["aws-sm:a", "nocolon"]\n', "is not a store entry"),
        (
            '[copies]\nx = ["aws-sm:a", "aws-sm:b\\nc"]\n',
            r"x: an entry holds a control, invisible or format character \(U\+000A\): remove it",
        ),
        (
            '[copies]\nx = ["aws-sm:a", "vault:[secret]ml/pine\\u00adcone#k"]\n',
            r"x: an entry holds a control, invisible or format character \(U\+00AD\): remove it",
        ),
        (f'[copies]\nx = ["aws-sm:a", "aws-sm:{"b" * 600}"]\n', "is not a store entry"),
        (
            '[copies]\nx = ["aws-sm:a", "aws-sm:b"]\ny = ["aws-sm:b", "aws-sm:c"]\n',
            "is stated as a copy of x and of y",
        ),
        ('[copies]\nx = ["aws-sm:a", "aws-sm:a"]\n', "is stated as a copy of x and of x"),
        (b"\xff\xfe".decode("latin-1"), "is not TOML"),
    ],
)
def test_a_statement_that_is_not_as_written_here_is_refused(tmp_path, text, message):
    path = tmp_path / "copies.toml"
    path.write_bytes(text.encode("latin-1") if text.startswith("\xff") else text.encode())
    with pytest.raises(ValueError, match=message):
        copies.load(str(path))


def test_a_statement_too_large_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(copies, "MAX_BYTES", 10)
    with pytest.raises(ValueError, match="larger than a statement of copies can be"):
        stated(tmp_path)


# --- Joined -----------------------------------------------------------------------------------------------


def aws_probe(*entries: tuple[str, str]) -> dict:
    listed = [
        {
            "name": name,
            "arn": f"arn:aws:secretsmanager:us-east-1:123456789012:secret:{name}-AbCdEf",
            "changed": "",
            "accessed": "",
            "deleted": "",
            "credential": tag,
        }
        for name, tag in entries
    ]
    region = {
        "region": "us-east-1",
        "secrets": {"outcome": "listed", "entries": listed},
        "parameters": {"outcome": "listed", "entries": []},
    }
    return {
        "kind": "aws-secrets",
        "file": "aws.json",
        "account": "123456789012",
        "complete": True,
        "regions": [region],
    }


def azure_probe(*entries: tuple[str, str]) -> dict:
    vault = {
        "vault": "kv-prod",
        "secrets": {
            "outcome": "listed",
            "entries": [
                {
                    "name": name,
                    "enabled": True,
                    "created": "",
                    "updated": "",
                    "expires": "",
                    "credential": tag,
                }
                for name, tag in entries
            ],
        },
        "deleted": {"outcome": "listed", "entries": []},
    }
    return {
        "kind": "azure-keyvault",
        "file": "azure.json",
        "subscription": "s",
        "complete": True,
        "vaults": [vault],
    }


def vault_probe(*entries: tuple[str, str]) -> dict:
    mount = {
        "mount": "secret",
        "version": "2",
        "folders": [{"path": "", "outcome": "listed"}, {"path": "app/", "outcome": "listed"}],
        "secrets": [{"path": path, "credential": tag} for path, tag in entries],
    }
    return {
        "kind": "vault-kv",
        "file": "vault.json",
        "server": "dev",
        "complete": True,
        "mounts": [
            mount,
            {
                "mount": "bad mount",
                "version": "2",
                "folders": [],
                "secrets": [{"path": "x", "credential": "openai-prod"}],
            },
        ],
    }


def databricks_probe() -> dict:
    return {
        "kind": "databricks-secret-scopes",
        "workspace": "dbc-1",
        "host": HOST,
        "file": "dbx.json",
        "complete": True,
        "scopes": [{"scope": "ml", "outcome": "readable", "keys": [{"key": "OPENAI_API_KEY"}]}],
    }


def test_a_tag_and_a_statement_each_make_an_entry_a_copy_and_disagreeing_is_broken(tmp_path):
    probes = [
        aws_probe(("app/openai", "openai-prod"), ("app/stripe", "openai-prod"), ("app/other", "")),
        azure_probe(("openai-api-key", "openai-prod"), ("tagged-only", "openai-prod")),
        vault_probe(("app/openai", "")),
        databricks_probe(),
    ]
    repo = write_tree(
        tmp_path / "repo",
        {
            "job.yaml": "a: '{{secrets/ml/OPENAI_API_KEY}}'\nb: '{{resolve:secretsmanager:app/stripe}}'\n"
        },
    )
    document = scan(repo, probes=probes, copies=stated(tmp_path))

    copy_of = {
        (e["src"], e["dst"]): sorted(
            (ev["file"], ev["line"], ev["reader"], ev["text"]) for ev in e["evidence"]
        )
        for e in document["edges"]
        if e["kind"] == "copy-of"
    }
    assert copy_of == {
        ("aws-sm:app/openai", "credential:openai-prod"): [
            ("aws.json", 1, "probe.aws-secrets", "tagged keylineage-credential=openai-prod"),
            ("copies.toml", 5, "copies.statement", "stated a copy of openai-prod"),
        ],
        ("aws-sm:app/stripe", "credential:openai-prod"): [
            ("aws.json", 1, "probe.aws-secrets", "tagged keylineage-credential=openai-prod")
        ],
        ("aws-sm:app/stripe", "credential:stripe-live"): [
            ("copies.toml", 10, "copies.statement", "stated a copy of stripe-live")
        ],
        ("azure-kv:kv-prod/openai-api-key", "credential:openai-prod"): [
            ("azure.json", 1, "probe.azure-keyvault", "tagged keylineage-credential=openai-prod"),
            ("copies.toml", 6, "copies.statement", "stated a copy of openai-prod"),
        ],
        ("azure-kv:kv-prod/tagged-only", "credential:openai-prod"): [
            ("azure.json", 1, "probe.azure-keyvault", "tagged keylineage-credential=openai-prod")
        ],
        ("azure-kv:kv-prod/stripe", "credential:stripe-live"): [
            ("copies.toml", 10, "copies.statement", "stated a copy of stripe-live")
        ],
        (f"databricks:[{HOST}]ml/OPENAI_API_KEY", "credential:openai-prod"): [
            ("copies.toml", 7, "copies.statement", "stated a copy of openai-prod")
        ],
        ("vault:[secret]app/openai", "credential:openai-prod"): [
            ("copies.toml", 8, "copies.statement", "stated a copy of openai-prod")
        ],
    }
    nodes = {n["id"]: n for n in document["nodes"]}
    assert nodes["credential:openai-prod"] == {
        "id": "credential:openai-prod",
        "kind": "credential",
        "attrs": {"label": "openai-prod"},
    }
    # An entry the statement names that no probe or file did is put on the map, as stated.
    assert nodes["azure-kv:kv-prod/stripe"] == {
        "id": "azure-kv:kv-prod/stripe",
        "kind": "azure-keyvault",
        "attrs": {"stated": "copy"},
    }
    assert document["stated"]["copies"] == "copies.toml"
    (disagree,) = [g for g in document["gaps"] if g["kind"] == "copies-disagree"]
    assert disagree == {
        "kind": "copies-disagree", "node": "aws-sm:app/stripe",
        "detail": "said to hold two credentials (a copy of openai-prod: tagged in its store (aws.json); a copy of stripe-live: stated (copies.toml)); a rotation of either would replace it, or miss it",
    }  # fmt: skip

    text = audit(document)
    assert (
        "  Stated as a copy of one credential, and tagged in its store as a copy of another (1)\n"
        in text
    )
    section = text[text.index("Copies of one credential (2)") :]
    assert section.splitlines() == [
        "Copies of one credential (2): stated, or tagged keylineage-credential in their store; a rotation replaces every copy",
        "  openai-prod: 6 copies (2 in use, 4 dead candidates)",
        # Where each copy is: the store, scope or mount its probe listed it in, which an AWS id does not say.
        "    aws-sm:app/openai   dead candidate   stated and tagged   in aws-store:123456789012/us-east-1",
        "    aws-sm:app/stripe   in use   tagged   in aws-store:123456789012/us-east-1",
        "    azure-kv:kv-prod/openai-api-key   dead candidate   stated and tagged   in azure-vault:kv-prod",
        "    azure-kv:kv-prod/tagged-only   dead candidate   tagged   in azure-vault:kv-prod",
        f"    databricks:[{HOST}]ml/OPENAI_API_KEY   in use   stated   in databricks-scope:[{HOST}]ml",
        "    vault:[secret]app/openai   dead candidate   stated   in vault-mount:secret",
        "  stripe-live: 2 copies (1 in use, 1 seen by no probe)",
        "    aws-sm:app/stripe   in use   stated   in aws-store:123456789012/us-east-1",
        "    azure-kv:kv-prod/stripe   seen by no probe   stated",
    ]


def test_a_copy_listed_and_referenced_by_nothing_and_not_dead_is_said_so(tmp_path):
    # A plain String parameter is listed and never called dead; a copy of it is "listed, not referenced".
    probe = aws_probe(("app/a", "pair"))
    probe["regions"][0]["parameters"]["entries"] = [
        {"name": "/app/b", "type": "String", "modified": ""}
    ]
    document = scan(
        write_tree(tmp_path / "r", {"a.yaml": "a: 1\n"}),
        probes=[probe],
        copies=stated(tmp_path, '[copies]\npair = ["aws-sm:app/a", "aws-ssm:/app/b"]\n'),
    )
    (pair,) = findings(document)["copies"]
    assert [(item["node"], item["state"]) for item in pair["items"]] == [
        ("aws-sm:app/a", "dead candidate"),
        ("aws-ssm:/app/b", "listed, not referenced"),
    ]
    assert pair["line"] == "  pair: 2 copies (1 dead candidate, 1 listed, not referenced)"


def test_one_repositorys_audit_shows_only_the_credentials_it_uses(tmp_path):
    files = {
        "one/.git/HEAD": "",
        "one/job.yaml": "a: '{{resolve:secretsmanager:app/a}}'\n",
        "two/.git/HEAD": "",
        "two/job.yaml": "b: 1\n",
    }
    document = scan(
        write_tree(tmp_path / "r", files), probes=[aws_probe(("app/a", "pair"), ("app/b", "pair"))]
    )
    assert [c["node"] for c in findings(document, "one")["copies"]] == ["credential:pair"]
    assert findings(document, "two")["copies"] == []


def test_the_commands_take_a_statement_and_an_audit_of_a_saved_graph_refuses_one(tmp_path, capfd):
    repo = write_tree(
        tmp_path / "repo", {"job.yaml": "a: '{{resolve:secretsmanager:app/openai}}'\n"}
    )
    (tmp_path / "copies.toml").write_text(STATEMENT)
    assert (
        main(
            [
                "scan",
                str(repo),
                "--copies",
                str(tmp_path / "copies.toml"),
                "--json",
                str(tmp_path / "g.json"),
            ]
        )
        == 0
    )
    assert "credential:openai-prod" in (tmp_path / "g.json").read_text()
    capfd.readouterr()
    assert main(["audit", str(repo), "--copies", str(tmp_path / "copies.toml")]) == 0
    assert "  openai-prod: 4 copies (1 in use, 3 seen by no probe)" in capfd.readouterr().out
    assert main(["audit", str(tmp_path / "g.json"), "--copies", str(tmp_path / "copies.toml")]) == 1
    assert "already made" in capfd.readouterr().err
    assert (
        main(
            [
                "clean",
                "plan",
                str(repo),
                "--copies",
                str(tmp_path / "copies.toml"),
                "--entry",
                "aws-sm:app/openai",
            ]
        )
        == 1
    )
    assert "not a dead candidate" in capfd.readouterr().err
    # As with the audit, a statement given with a saved graph would be ignored, so it is refused.
    assert (
        main(
            [
                "clean",
                "plan",
                str(tmp_path / "g.json"),
                "--copies",
                str(tmp_path / "copies.toml"),
                "--entry",
                "aws-sm:app/openai",
            ]
        )
        == 1
    )
    assert "already made" in capfd.readouterr().err


# --- Removing a copy ------------------------------------------------------------------------------------------

CLEAN_STATEMENT = f"""[copies]
openai-prod = ["aws-sm:app/openai", "databricks:[{HOST}]ml/OPENAI_API_KEY", "aws-sm:app/f#key"]
spare = ["aws-sm:app/spare", "azure-kv:kv-prod/spare", "vault:[secret]app/spare"]
"""
IN_USE = f"databricks:[{HOST}]ml/OPENAI_API_KEY (in use, in databricks-scope:[{HOST}]ml)"


def cleanable(tmp_path: Path) -> dict:
    """openai-prod: dead copies in AWS, and one in use in a scope. spare: two dead copies and one no probe saw. lone: a copy of nothing."""
    aws_record = aws_probe(
        ("app/openai", ""), ("app/f", ""), ("app/spare", ""), ("app/lone", "")
    ) | {"profile": "default"}
    code = "client = OpenAI(api_key=dbutils.secrets.get('ml', 'OPENAI_API_KEY'))\n"
    repo = write_tree(tmp_path / "repo", {"app.py": code})
    return scan(
        repo,
        probes=[aws_record, azure_probe(("spare", "")), databricks_probe()],
        copies=stated(tmp_path, CLEAN_STATEMENT),
    )


def test_a_dead_copy_of_a_credential_in_use_elsewhere_is_refused_naming_where_the_copy_in_use_is(
    tmp_path,
):
    document = cleanable(tmp_path)
    with pytest.raises(PlanError) as refused:
        clean.plan(document, ["aws-sm:app/openai"])
    assert str(refused.value) == (
        f"aws-sm:app/openai: a copy of openai-prod, of which another copy is in use: {IN_USE}. "
        "A copy nothing reads may be kept on purpose (a fallback, another region); to remove it all the same, name it with --remove-copy as well as --entry"
    )
    # A copy that is a field of the entry goes with it, and is weighed as the entry.
    with pytest.raises(
        PlanError, match=r"^aws-sm:app/f: a copy of openai-prod, of which another copy is in use: "
    ):
        clean.plan(document, ["aws-sm:app/f"])
    # Refused before its store's own refusals: a probe that did not record its profile is no reason to keep a copy.
    unprofiled = json.loads(to_json(document))
    for node in unprofiled["nodes"]:
        if node["kind"] == "aws-store":
            del node["attrs"]["profile"]
    with pytest.raises(PlanError, match="another copy is in use"):
        clean.plan(unprofiled, ["aws-sm:app/openai"])
    with pytest.raises(PlanError, match="did not record the profile"):
        clean.plan(unprofiled, ["aws-sm:app/openai"], remove_copies=["aws-sm:app/openai"])
    # Naming one copy lets that one go, and no other.
    with pytest.raises(PlanError, match=r"^aws-sm:app/f: "):
        clean.plan(
            document, ["aws-sm:app/openai", "aws-sm:app/f"], remove_copies=["aws-sm:app/openai"]
        )


def test_a_copy_named_for_it_is_removed_and_its_delete_and_inputs_say_so(tmp_path):
    document = cleanable(tmp_path)
    made, _ = clean.plan(
        document,
        ["aws-sm:app/openai", "aws-sm:app/spare"],
        remove_copies=["aws-sm:app/openai", "aws-sm:app/openai"],
    )
    deletes = [step.says for step in made.steps if step.effect == "delete"]
    assert deletes == [
        f"Delete app/openai in us-east-1, recoverable for 30 days with restore-secret; {clean.COPY_IN_USE}",
        "Delete app/spare in us-east-1, recoverable for 30 days with restore-secret",
    ]
    assert ("remove_copies", "aws-sm:app/openai") in made.inputs
    # Not given, it is not in the inputs: the hash of a plan without it is as before.
    plain, _ = clean.plan(document, ["aws-sm:app/spare"])
    assert [key for key, _ in plain.inputs] == ["entries"]
    with pytest.raises(
        PlanError, match=r"^--remove-copy names 'aws-sm:app/openai', which no --entry names"
    ):
        clean.plan(document, ["aws-sm:app/spare"], remove_copies=["aws-sm:app/openai"])


def test_beside_a_plan_each_copy_of_a_credential_it_removes_from_is_listed_with_where_it_is(
    tmp_path,
):
    document = cleanable(tmp_path)
    assert clean.copies(document, ["aws-sm:app/spare", "aws-sm:app/f"]) == [
        "openai-prod:",
        "  aws-sm:app/f#key (listed, not referenced, in aws-store:123456789012/us-east-1)   removed by this plan",
        "  aws-sm:app/openai (dead candidate, in aws-store:123456789012/us-east-1)",
        f"  {IN_USE}",
        "spare:",
        "  aws-sm:app/spare (dead candidate, in aws-store:123456789012/us-east-1)   removed by this plan",
        "  azure-kv:kv-prod/spare (dead candidate, in azure-vault:kv-prod)",
        # A copy no probe listed has no place to name, and its state says so.
        "  vault:[secret]app/spare (seen by no probe)",
    ]
    assert clean.copies(document, ["aws-sm:app/lone"]) == []


def test_clean_plan_refuses_a_copy_in_use_elsewhere_takes_remove_copy_and_lists_the_copies(
    tmp_path, capsys
):
    graph_file = tmp_path / "g.json"
    graph_file.write_text(to_json(cleanable(tmp_path)))
    assert main(["clean", "plan", str(graph_file), "--entry", "aws-sm:app/openai"]) == 1
    assert "name it with --remove-copy as well as --entry" in capsys.readouterr().err
    assert (
        main(
            [
                "clean",
                "plan",
                str(graph_file),
                "--entry",
                "aws-sm:app/openai",
                "--remove-copy",
                "aws-sm:app/openai",
            ]
        )
        == 0
    )
    printed = capsys.readouterr().out
    assert (
        f"; {clean.COPY_IN_USE}\n" in printed and "  remove_copies = aws-sm:app/openai\n" in printed
    )
    assert printed.endswith(
        "\nCopies of a credential this plan removes one of, and where each is (not part of the plan):\n"
        "  openai-prod:\n"
        "    aws-sm:app/f#key (listed, not referenced, in aws-store:123456789012/us-east-1)\n"
        "    aws-sm:app/openai (dead candidate, in aws-store:123456789012/us-east-1)   removed by this plan\n"
        f"    {IN_USE}\n"
    )
    assert main(["clean", "plan", str(graph_file), "--entry", "aws-sm:app/lone"]) == 0
    assert "Copies of a credential" not in capsys.readouterr().out


def test_the_audit_says_it_rests_on_the_statement_of_copies(tmp_path):
    document = scan(write_tree(tmp_path / "repo", {"job.yaml": "a: 1\n"}), copies=stated(tmp_path))
    assert "\n  stated: which entries hold copies of one credential, in copies.toml\n" in audit(
        document
    )
    assert "copies of one credential, in" not in audit(
        scan(write_tree(tmp_path / "repo", {"job.yaml": "a: 1\n"}))
    )


def test_a_stated_copy_of_a_field_is_listed_when_the_secret_it_is_a_field_of_is(tmp_path):
    statement = '[copies]\npair = ["vault:[secret]app/openai#api_key", "aws-sm:app/openai"]\n'
    document = scan(
        write_tree(tmp_path / "r", {"a.yaml": "a: 1\n"}),
        probes=[vault_probe(("app/openai", ""))],
        copies=stated(tmp_path, statement),
    )
    (pair,) = findings(document)["copies"]
    assert [(item["node"], item["state"]) for item in pair["items"]] == [
        ("aws-sm:app/openai", "seen by no probe"),
        ("vault:[secret]app/openai#api_key", "listed, not referenced"),
    ]


# --- Rotating every copy --------------------------------------------------------------------------------------


def test_a_field_of_a_copy_is_rotated_with_every_copy_of_its_entry(tmp_path):
    # The copy is the entry; a reference to one of its fields is rotated with the same copies (the review of 2026-11-29).
    statement = '[copies]\npair = ["aws-sm:app/openai", "azure-kv:kv-prod/openai-api-key"]\n'
    code = {"job.yaml": "a: '{{resolve:secretsmanager:app/openai:SecretString:key}}'\n"}
    document = scan(
        write_tree(tmp_path / "r", code),
        probes=[aws_probe(("app/openai", "")), azure_probe(("openai-api-key", ""))],
        copies=stated(tmp_path, statement),
    )
    document["edges"].append(
        {"src": "aws-sm:app/openai#key", "dst": "provider:azure-openai", "kind": "sent-to"}
    )
    found = rotations(document)
    assert found["aws-sm:app/openai#key"]["copies"] == ["azure-kv:kv-prod/openai-api-key"]
    assert (
        "--store aws-sm:app/openai --store azure-kv:kv-prod/openai-api-key "
        in found["aws-sm:app/openai#key"]["commands"]["azure-ai-key"]
    )


def test_the_page_rotates_every_copy_a_recipe_can_write_and_lists_the_rest_by_hand(tmp_path):
    second = {
        "kind": "databricks-secret-scopes",
        "workspace": "dbc-2",
        "host": "dbc-2.cloud.databricks.com",
        "profile": "two",
        "file": "dbx2.json",
        "complete": True,
        "scopes": [
            {
                "scope": "ml",
                "outcome": "readable",
                "keys": [{"key": "OPENAI_API_KEY"}, {"key": "SPARE"}],
            }
        ],
    }
    first = databricks_probe() | {"profile": "one"}
    statement = f"""[copies]
openai-prod = ["aws-sm:app/openai", "azure-kv:kv-prod/openai-api-key", "databricks:[{HOST}]ml/OPENAI_API_KEY", "databricks:[dbc-2.cloud.databricks.com]ml/OPENAI_API_KEY", "vault:[secret]app/openai"]
spare = ["databricks:[{HOST}]ml/OPENAI_API_KEY_COPY", "databricks:[dbc-2.cloud.databricks.com]ml/SPARE"]
"""
    first["scopes"][0]["keys"].append({"key": "OPENAI_API_KEY_COPY"})
    code = "import openai\nclient = openai.OpenAI(api_key=dbutils.secrets.get('ml', 'OPENAI_API_KEY'))\n"
    document = scan(
        write_tree(tmp_path / "r", {"app.py": code}),
        probes=[
            aws_probe(("app/openai", "")),
            azure_probe(("openai-api-key", "")),
            first,
            second,
            vault_probe(("app/openai", "")),
        ],
        copies=stated(tmp_path, statement),
    )
    document["edges"].append(
        {
            "src": "databricks:[dbc-2.cloud.databricks.com]ml/SPARE",
            "dst": "provider:databricks",
            "kind": "sent-to",
        }
    )
    found = rotations(document)

    aws_entry = found["aws-sm:app/openai"]
    assert aws_entry["copies"] == [
        "azure-kv:kv-prod/openai-api-key",
        f"databricks:[{HOST}]ml/OPENAI_API_KEY",
        "databricks:[dbc-2.cloud.databricks.com]ml/OPENAI_API_KEY",
        "vault:[secret]app/openai",
    ]
    # One Databricks workspace to a plan, and Vault written by no recipe: those are by hand.
    assert aws_entry["by_hand"] == [
        "databricks:[dbc-2.cloud.databricks.com]ml/OPENAI_API_KEY",
        "vault:[secret]app/openai",
    ]
    assert aws_entry["commands"]["openai-api-key"].startswith(
        f"keylineage rotate plan openai-api-key --store aws-sm:app/openai --store azure-kv:kv-prod/openai-api-key --store 'databricks:[{HOST}]ml/OPENAI_API_KEY' --databricks-profile one "
    )
    # What one copy is sent to says which credential all of them are.
    assert aws_entry["providers"] == ["openai"]
    # From a scope, the stores elsewhere still come first: a scope gives no value back.
    dbx = found[f"databricks:[{HOST}]ml/OPENAI_API_KEY"]
    assert dbx["commands"]["openai-api-key"].startswith(
        f"keylineage rotate plan openai-api-key --store aws-sm:app/openai --store azure-kv:kv-prod/openai-api-key --store 'databricks:[{HOST}]ml/OPENAI_API_KEY' --databricks-profile one "
    )
    # Copies only in scopes: one scope to a plan, the others by hand.
    spare = found["databricks:[dbc-2.cloud.databricks.com]ml/SPARE"]
    assert spare["commands"]["databricks-token"].startswith(
        "keylineage rotate plan databricks-token --store 'databricks:[dbc-2.cloud.databricks.com]ml/SPARE' --databricks-profile two "
    )
    assert spare["by_hand"] == [f"databricks:[{HOST}]ml/OPENAI_API_KEY_COPY"]
    assert "vault:[secret]app/openai" not in found
    # The page says so, and draws each credential in a column of its own.
    page = render(document)
    assert (
        '["Credentials", ["credential"]]' in page
        and "This is a copy of a credential also held in " in page
    )


# --- What a dead candidate is not (the review of 2026-11-29) -------------------------------------------------

AZURE_STORE = "apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata: {name: azure}\nspec:\n  provider:\n    azurekv: {vaultUrl: 'https://kv-prod.vault.azure.net'}\n"


def test_a_certificates_own_secret_is_used_by_a_reference_to_the_certificate(tmp_path):
    # A Key Vault certificate keeps its value in a secret of its own name, which the vault lists.
    es = "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata: {name: tls}\nspec:\n  secretStoreRef: {name: azure, kind: SecretStore}\n  data:\n    - secretKey: tls\n      remoteRef: {key: cert/my-tls}\n"
    document = scan(
        write_tree(tmp_path / "r", {"store.yaml": AZURE_STORE, "es.yaml": es}),
        probes=[azure_probe(("my-tls", ""), ("old", ""))],
    )
    dead = [g["node"] for g in document["gaps"] if g["kind"] == "no-reference-read"]
    assert dead == ["azure-kv:kv-prod/old"]
    assert ("azure-kv:kv-prod/certificate:my-tls", "azure-kv:kv-prod/my-tls") in [
        (e["src"], e["dst"]) for e in document["edges"] if e["kind"] == "in-secret"
    ]
    # A certificate the vault lists no secret of is not called absent: certificates are not listed.
    alone = scan(
        write_tree(tmp_path / "s", {"store.yaml": AZURE_STORE, "es.yaml": es}),
        probes=[azure_probe(("old", ""))],
    )
    assert not any("my-tls" in g["node"] for g in alone["gaps"])


def test_a_copy_another_repository_uses_is_in_use_elsewhere_in_one_repositorys_audit(tmp_path):
    files = {
        "one/.git/HEAD": "",
        "one/job.yaml": "a: '{{resolve:secretsmanager:app/a}}'\n",
        "two/.git/HEAD": "",
        "two/job.yaml": "b: '{{resolve:secretsmanager:app/b}}'\n",
    }
    document = scan(
        write_tree(tmp_path / "r", files),
        probes=[aws_probe(("app/a", "pair"), ("app/b", "pair"), ("app/c", "pair"))],
    )
    (pair,) = findings(document, "one")["copies"]
    # What nothing references is no repository's finding, so one repository's audit lists it as listed and no more.
    assert [(item["node"], item["state"]) for item in pair["items"]] == [
        ("aws-sm:app/a", "in use"),
        ("aws-sm:app/b", "in use elsewhere"),
        ("aws-sm:app/c", "listed, not referenced"),
    ]
    assert (
        pair["line"] == "  pair: 3 copies (1 in use, 1 in use elsewhere, 1 listed, not referenced)"
    )
    # Asked of the whole graph, both are in use.
    assert [item["state"] for item in findings(document)["copies"][0]["items"]] == [
        "in use",
        "in use",
        "dead candidate",
    ]


def test_the_summary_and_the_diagram_show_each_credential_and_its_copies(tmp_path):

    document = scan(
        write_tree(tmp_path / "r", {"a.yaml": "a: 1\n"}),
        probes=[aws_probe(("app/a", "pair"), ("app/b", "pair"))],
    )
    text = summary(document)
    assert (
        "\nCopies of one credential\n  credential:pair\n      copy      <-  aws-sm:app/a   aws.json:1\n      copy      <-  aws-sm:app/b   aws.json:1\n"
        in text
    )
    chart = mermaid(document)
    assert (
        'subgraph credentials["Copies of one credential"]' in chart
        and '["pair"]' in chart
        and chart.count('-->|"copy-of"|') == 2
    )
