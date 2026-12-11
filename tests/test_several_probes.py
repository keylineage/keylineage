"""More than one probe of a kind (item 37, step 2): AWS accounts and Vault servers, and which a directory reads.

Done when (decisions ao and ap) two probes of AWS or Vault name what each lists by the store's
own identifier, and one probe of a kind changes no id; a reference under no statement means
every probe of its kind, so nothing becomes dead or broken by there being two; and a statement
of which probe a directory reads makes a reference under it mean that probe alone, by the
longest directory above it, refusing what it cannot place.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import write_tree

from keylineage.audit import NOT_KNOWN
from keylineage.cli import main
from keylineage.link import link, probe_scope, vault_scope
from keylineage.model import Facts, aws_secret
from keylineage.scan import scan

SAMPLE = Path(__file__).parent.parent / "examples" / "sample"
VAULT = Path(__file__).parent.parent / "examples" / "sample.vault-probe.json"
READ = 'import boto3\nboto3.client("secretsmanager").get_secret_value(SecretId="{}")\n'
PROD, DEV = "111111111111", "222222222222"


def entry(name: str, account: str, region: str = "us-east-1", deleted: str = "") -> dict:
    return {
        "name": name,
        "arn": f"arn:aws:secretsmanager:{region}:{account}:secret:{name}-AbCdEf",
        "changed": "",
        "accessed": "",
        "deleted": deleted,
    }


def aws(account: str, *names: str, file: str = "", **said: str) -> dict:
    return {
        "kind": "aws-secrets",
        "account": account,
        "file": file or f"aws-{account}.json",
        "complete": True,
        "regions": [
            {
                "region": "us-east-1",
                "secrets": {
                    "outcome": "listed",
                    "entries": [entry(name, account, deleted=said.get(name, "")) for name in names],
                },
                "parameters": {"outcome": "listed", "entries": []},
            }
        ],
    }


def tree(tmp_path: Path, files: dict[str, str] | None = None) -> str:
    return write_tree(
        tmp_path / "repo",
        files
        or {
            "prod/app.py": READ.format("app/db"),
            "prod/eu/app.py": READ.format("app/db"),
            "dev/app.py": READ.format("app/db"),
        },
    )


def gaps(document: dict) -> dict[str, list[tuple[str, str]]]:
    found: dict[str, list[tuple[str, str]]] = {}
    for gap in document["gaps"]:
        found.setdefault(gap["node"], []).append((gap["kind"], gap["detail"]))
    return found


def joined(document: dict, node: str) -> list[str]:
    return sorted(
        e["dst"] for e in document["edges"] if e["src"] == node and e["kind"] == "in-secret"
    )


def test_one_probe_of_a_kind_changes_no_id(tmp_path):
    document = scan(tree(tmp_path), probes=[aws(PROD, "app/db")])
    assert "aws-sm:app/db" in {node["id"] for node in document["nodes"]}
    assert not any("[" in node["id"] for node in document["nodes"])


def test_two_accounts_name_what_each_lists_and_a_reference_under_no_statement_means_both(
    tmp_path,
):
    document = scan(tree(tmp_path), probes=[aws(PROD, "app/db", "old"), aws(DEV, "app/db")])
    prod, dev = f"aws-sm:[{PROD}/us-east-1]app/db", f"aws-sm:[{DEV}/us-east-1]app/db"
    assert joined(document, "aws-sm:app/db") == [prod, dev]
    found = gaps(document)
    assert "aws-sm:app/db" not in found and prod not in found and dev not in found
    assert found[f"aws-sm:[{PROD}/us-east-1]old"][0][0] == "no-reference-read"
    assert {node["id"]: node["attrs"].get("scope") for node in document["nodes"]}[prod] == (
        f"{PROD}/us-east-1"
    )


def test_a_credential_tag_lands_on_the_scoped_entry_with_two_accounts(tmp_path):
    probes = [aws(PROD, "prod/api"), aws(DEV, "prod/api")]
    for probe in probes:
        probe["regions"][0]["secrets"]["entries"][0]["credential"] = "openai-prod"
    document = scan(tree(tmp_path, {"app.py": "x = 1\n"}), probes=probes)

    ids = {node["id"] for node in document["nodes"]}
    copies = sorted(e["src"] for e in document["edges"] if e["kind"] == "copy-of")
    assert copies == [f"aws-sm:[{PROD}/us-east-1]prod/api", f"aws-sm:[{DEV}/us-east-1]prod/api"]
    assert set(copies) <= ids


def test_a_credential_tag_lands_on_the_scoped_entry_with_two_vault_servers(tmp_path):
    prod, dev = vault_probes(tmp_path)
    records = [json.loads(Path(path).read_text()) for path in (prod, dev)]
    for record in records:
        record["mounts"][0]["secrets"][0]["credential"] = "db-prod"
    document = scan(str(SAMPLE), probes=records)

    ids = {node["id"] for node in document["nodes"]}
    copies = [
        e["src"] for e in document["edges"] if e["kind"] == "copy-of" and "db-prod" in e["dst"]
    ]
    assert len(copies) == 2 and set(copies) <= ids


def test_a_reference_by_full_arn_names_its_account(tmp_path):
    arn = entry("old/forgotten", DEV)["arn"]
    files = {"app.py": READ.format(arn)}
    document = scan(tree(tmp_path, files), probes=[aws(PROD), aws(DEV, "old/forgotten")])

    assert not any(
        kind == "account-not-stated" for _, found in gaps(document).items() for kind, _ in found
    )
    assert joined(document, f"aws-sm:{arn}") == [f"aws-sm:[{DEV}/us-east-1]old/forgotten"]


def test_held_in_one_account_and_not_the_other_is_not_known_never_dead_or_broken(tmp_path):
    document = scan(tree(tmp_path), probes=[aws(PROD, "app/db"), aws(DEV)])
    ((kind, detail),) = gaps(document)["aws-sm:app/db"]
    assert kind == "account-not-stated" and kind in dict(NOT_KNOWN)
    assert detail.startswith(
        f"referenced; held in account {PROD}, not in the others (account {DEV}: "
    )
    assert detail.endswith("nothing says which account this reads")


def test_held_in_no_account_says_what_each_said(tmp_path):
    document = scan(tree(tmp_path), probes=[aws(PROD), aws(DEV)])
    ((kind, detail),) = gaps(document)["aws-sm:app/db"]
    # By name, an absent secret is never absent: the name does not say its region.
    assert kind == "not-probed"
    assert detail.startswith(f"referenced; in none of the accounts probed (account {PROD}: ")


def test_a_statement_makes_a_directory_mean_one_account_by_the_longest_directory_above_it(
    tmp_path,
):
    probes = [aws(PROD, "app/db"), aws(DEV, "app/db"), aws("333333333333")]
    stated = [("prod", 0), ("prod/eu", 2), ("dev", 1)]
    document = scan(tree(tmp_path), probes=probes, probe_for=stated)
    eu = [gap for gap in gaps(document)["aws-sm:app/db"]]
    # prod/eu reads the third account alone, which lacks it: its gap stands, named by where.
    assert eu == [
        (
            "not-probed",
            "referenced by name; none of the regions asked (us-east-1) holds it, and the name does "
            "not say which region or account it means (in account 333333333333)",
        )
    ]
    assert len(joined(document, "aws-sm:app/db")) == 2
    assert document["stated"]["probe_for"] == [
        {"directory": "dev", "probe": f"account {DEV}"},
        {"directory": "prod", "probe": f"account {PROD}"},
        {"directory": "prod/eu", "probe": "account 333333333333"},
    ]


def test_the_graph_is_the_same_whatever_order_the_probes_and_statements_are_given_in(tmp_path):
    root = tree(tmp_path)
    probes = [aws(PROD, "app/db"), aws(DEV), aws("333333333333", "app/db")]
    stated = [("prod", 0), ("prod/eu", 2), ("dev", 1)]
    first = scan(root, probes=probes, probe_for=stated)
    flipped = scan(root, probes=probes[::-1], probe_for=[(d, 2 - at) for d, at in reversed(stated)])
    assert first == flipped
    assert gaps(first)["aws-sm:app/db"][0][1].endswith(f"(in account {DEV})")


def test_an_entry_only_a_directory_stated_for_another_account_names_is_a_dead_candidate(tmp_path):
    files = {"prod/app.py": READ.format("app/db"), "dev/app.py": READ.format("app/other")}
    probes = [aws(PROD, "app/db", "app/other"), aws(DEV, "app/db", "app/other")]
    document = scan(tree(tmp_path, files), probes=probes, probe_for=[("prod", 0), ("dev", 1)])
    found = gaps(document)
    assert joined(document, "aws-sm:app/db") == [f"aws-sm:[{PROD}/us-east-1]app/db"]
    assert found[f"aws-sm:[{DEV}/us-east-1]app/db"][0][0] == "no-reference-read"
    assert found[f"aws-sm:[{PROD}/us-east-1]app/other"][0][0] == "no-reference-read"
    assert "aws-sm:app/db" not in found and "aws-sm:app/other" not in found


def test_a_deletion_one_account_says_of_a_secret_it_holds_stands_named_by_where(tmp_path):
    probes = [aws(PROD, "app/db", **{"app/db": "2026-11-01"}), aws(DEV, "app/db")]
    document = scan(tree(tmp_path), probes=probes)
    assert gaps(document)["aws-sm:app/db"] == [
        (
            "scheduled-deletion",
            f"referenced; the secret is scheduled for deletion since 2026-11-01 (in account {PROD})",
        )
    ]


def test_a_statement_of_one_probe_of_its_kind_changes_nothing_but_what_the_graph_says(tmp_path):
    root = tree(tmp_path)
    plain = scan(root, probes=[aws(PROD, "app/db")])
    stated = scan(root, probes=[aws(PROD, "app/db")], probe_for=[("prod", 0)])
    assert stated["stated"].pop("probe_for") == [{"directory": "prod", "probe": f"account {PROD}"}]
    assert stated == plain


@pytest.mark.parametrize(
    ("probes", "stated", "said"),
    [
        (
            [aws(PROD), aws(DEV)],
            [("prod", 0), ("prod/", 1)],
            "'prod' is stated for two probes of aws-secrets",
        ),
        ([aws(PROD), aws(DEV)], [("nowhere", 0)], "nothing was read under 'nowhere'"),
        ([aws(PROD), aws(DEV)], [("../x", 0)], "nothing was read under '../x'"),
        ([aws(PROD), aws(DEV)], [("/", 0)], "nothing was read under ''"),
        ([aws(PROD), aws(DEV)], [("prod/../dev", 0)], "nothing was read under 'prod/../dev'"),
        (
            [{"kind": "gcp-secrets", "project": "p", "secrets": []}],
            [("prod", 0)],
            "--probe-for states which of several AWS or Vault probes",
        ),
        ([aws(PROD), aws(PROD)], [], "of AWS one for each account (with all its regions)"),
        ([aws(PROD), aws("")], [], "records no account, so it cannot be told apart"),
    ],
)
def test_what_a_statement_or_two_probes_cannot_say_is_refused(tmp_path, probes, stated, said):
    with pytest.raises(ValueError) as raised:
        scan(tree(tmp_path), probes=probes, probe_for=stated)
    assert said in str(raised.value)


def test_one_directory_stated_twice_for_one_probe_is_taken_once(tmp_path):
    document = scan(
        tree(tmp_path), probes=[aws(PROD), aws(DEV)], probe_for=[("prod", 0), ("prod/", 0)]
    )
    assert document["stated"]["probe_for"] == [{"directory": "prod", "probe": f"account {PROD}"}]


@pytest.mark.parametrize(
    ("probe", "scope"),
    [
        (
            {"address": "https://vault.acme.com:8200", "namespace": "team-a/"},
            "vault.acme.com:8200/team-a",
        ),
        ({"address": "https://vault.acme.com/", "namespace": ""}, "vault.acme.com"),
        ({"address": "vault.acme.com"}, "vault.acme.com"),
        ({"address": "http://v", "namespace": None}, "v"),
        ({}, ""),
    ],
)
def test_a_vault_probe_is_named_by_its_server_and_namespace(probe, scope):
    assert vault_scope(probe) == scope
    assert probe_scope({"kind": "vault-kv", **probe}) == scope


# --- Vault, through the command line ----------------------------------------------------------


def vault_probes(tmp_path: Path) -> tuple[str, str]:
    """The sample's probe, and the same of another server that lacks one secret the chart reads."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    record = json.loads(VAULT.read_text())
    other = json.loads(VAULT.read_text()) | {"address": "https://vault-dev.example.com:8200"}
    other["mounts"][0]["secrets"] = [
        s for s in other["mounts"][0]["secrets"] if s["path"] != "ml/langsmith"
    ]
    (tmp_path / "prod.json").write_text(json.dumps(record))
    (tmp_path / "dev.json").write_text(json.dumps(other))
    return str(tmp_path / "prod.json"), str(tmp_path / "dev.json")


def run(capsys, *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def test_two_vault_servers_name_what_each_lists_and_a_statement_says_which_a_chart_reads(
    tmp_path, capsys
):
    prod, dev = vault_probes(tmp_path)
    code, out, err = run(
        capsys, "scan", str(SAMPLE), "--probe", prod, "--probe", dev, "--json", "-"
    )
    assert code == 0, err
    unstated = json.loads(out)
    ids = {node["id"] for node in unstated["nodes"]}
    assert "vault:[vault.example.com:8200][secret]ml/langsmith" in ids
    assert "vault-mount:[vault-dev.example.com:8200]secret" in ids
    assert "vault:[vault-dev.example.com:8200][secret]ml/langsmith" not in ids
    reference = "vault:[secret]ml/langsmith#api_key"
    ((kind, detail),) = [
        (g["kind"], g["detail"]) for g in unstated["gaps"] if g["node"] == reference
    ]
    assert kind == "server-not-stated" and "held in vault.example.com:8200" in detail

    code, out, err = run(
        capsys,
        "scan", str(SAMPLE), "--probe", prod, "--probe", dev, "--probe-for", f"chart={dev}",
        "--json", "-",
    )  # fmt: skip
    assert code == 0, err
    stated = json.loads(out)
    # The chart reads the server that lacks it: broken there, and the other's copy is read by nothing.
    assert [(g["kind"], g["detail"]) for g in stated["gaps"] if g["node"] == reference] == [
        (
            "not-in-store",
            "referenced; its folder was listed and has no such secret (in vault-dev.example.com:8200)",
        )
    ]
    prod_copy = "vault:[vault.example.com:8200][secret]ml/langsmith"
    assert [g["kind"] for g in stated["gaps"] if g["node"] == prod_copy] == ["no-reference-read"]
    assert stated["stated"]["probe_for"] == [
        {"directory": "chart", "probe": "vault-dev.example.com:8200"}
    ]


def test_a_workspace_states_which_probe_a_directory_reads_by_a_file_from_its_folder(
    tmp_path, capsys
):
    prod, dev = vault_probes(tmp_path / "probes")
    by_flags = run(
        capsys,
        "scan", str(SAMPLE), "--probe", prod, "--probe", dev, "--probe-for", f"chart={dev}",
        "--json", "-",
    )[1]  # fmt: skip
    (tmp_path / "keylineage.toml").write_text(
        f'keylineage = "workspace"\nversion = 1\nroot = "{SAMPLE}"\n'
        'probe = ["probes/prod.json", "probes/dev.json"]\nprobe_for = ["chart=probes/dev.json"]\n'
    )
    code, by_file, err = run(capsys, "scan", str(tmp_path / "keylineage.toml"), "--json", "-")
    assert code == 0 and by_file == by_flags, err


@pytest.mark.parametrize(
    ("given", "said"),
    [
        (["--probe-for", "chart"], "--probe-for takes DIR=FILE, not 'chart'"),
        (["--probe-for", "=x.json"], "--probe-for takes DIR=FILE"),
        (["--probe-for", "chart="], "--probe-for takes DIR=FILE"),
        (["--probe-for", "chart=other.json"], "other.json is not a probe given with --probe"),
    ],
)
def test_a_statement_the_command_line_cannot_place_is_refused(tmp_path, capsys, given, said):
    prod, dev = vault_probes(tmp_path)
    code, out, err = run(capsys, "scan", str(SAMPLE), "--probe", prod, "--probe", dev, *given)
    assert (code, out) == (1, "") and said in err


def test_a_saved_graph_takes_no_statement(tmp_path, capsys):
    prod, _ = vault_probes(tmp_path)
    code, _, err = run(
        capsys, "audit", str(Path(__file__).parent.parent / "examples" / "sample.graph.json"),
        "--probe-for", f"chart={prod}",
    )  # fmt: skip
    assert code == 1 and err


def test_a_statement_may_name_a_file_one_deployment_file_for_each_environment(tmp_path):
    files = {"deploy/prod.py": READ.format("app/db"), "deploy/dev.py": READ.format("app/db")}
    probes = [aws(PROD, "app/db"), aws(DEV)]
    stated = [("deploy/prod.py", 0), ("deploy/dev.py", 1), ("deploy", 0)]
    document = scan(tree(tmp_path, files), probes=probes, probe_for=stated)
    ((kind, detail),) = gaps(document)["aws-sm:app/db"]
    assert kind == "not-probed" and detail.endswith(f"(in account {DEV})")
    # A file's name is not a directory above another file that starts with it.
    with pytest.raises(ValueError, match="nothing was read under 'deploy/pro'"):
        scan(tree(tmp_path, files), probes=probes, probe_for=[("deploy/pro", 0)])


def parameters(account: str, *names: str) -> dict:
    record = aws(account)
    record["regions"][0]["parameters"]["entries"] = [
        {"name": name, "type": "SecureString", "modified": ""} for name in names
    ]
    return record


def test_a_parameter_listed_by_one_of_two_accounts_is_named_by_where(tmp_path):
    files = {
        "prod/app.py": 'import boto3\nboto3.client("ssm").get_parameter(Name="/app/db", WithDecryption=True)\n'
    }
    document = scan(
        tree(tmp_path, files), probes=[parameters(PROD, "/app/db"), parameters(DEV, "/app/db")]
    )
    assert joined(document, "aws-ssm:/app/db") == [
        f"aws-ssm:[{PROD}/us-east-1]/app/db",
        f"aws-ssm:[{DEV}/us-east-1]/app/db",
    ]


def test_a_statement_of_a_directory_is_not_one_of_another_that_starts_with_its_name(tmp_path):
    files = {"prod/app.py": READ.format("app/db"), "production/app.py": READ.format("app/db")}
    document = scan(
        tree(tmp_path, files), probes=[aws(PROD, "app/db"), aws(DEV)], probe_for=[("prod", 1)]
    )
    kinds = [kind for kind, _ in gaps(document)["aws-sm:app/db"]]
    assert kinds == [
        "not-probed"
    ]  # prod/ means DEV, which lacks it; production/ means both, and PROD holds it
    assert len(joined(document, "aws-sm:app/db")) == 1


def test_a_reference_read_both_under_a_statement_and_under_none_keeps_what_the_statement_says(
    tmp_path,
):
    # Sorted, the stated file comes first: what is read under no statement adds the others, and
    # takes nothing from it.
    files = {"a/app.py": READ.format("app/db"), "z/app.py": READ.format("app/db")}
    document = scan(tree(tmp_path, files), probes=[aws(PROD), aws(DEV)], probe_for=[("a", 0)])
    ((kind, detail),) = gaps(document)["aws-sm:app/db"]
    # The stated account's gap stands; the others' adds nothing beside it.
    assert kind == "not-probed" and detail.endswith(f"(in account {PROD})")


def test_a_statement_of_another_kind_states_nothing_of_these(tmp_path):
    vault = {
        "kind": "vault-kv",
        "address": "https://v",
        "file": "v.json",
        "mounts": [],
        "complete": True,
    }
    document = scan(
        tree(tmp_path), probes=[aws(PROD), aws(DEV, "app/db"), vault], probe_for=[("prod", 2)]
    )
    assert [kind for kind, _ in gaps(document)["aws-sm:app/db"]] == ["account-not-stated"]


def test_a_reference_no_file_names_means_every_probe_of_its_kind():
    facts = Facts()
    facts.node(aws_secret("app/db"))
    document = link(facts, 0, probes=[aws(PROD, "app/db"), aws(DEV)], probe_for=[])
    assert [g["kind"] for g in document["gaps"] if g["node"] == "aws-sm:app/db"] == [
        "account-not-stated"
    ]


def test_in_no_server_is_absent_only_when_each_says_so(tmp_path, capsys):
    prod, dev = vault_probes(tmp_path)
    for path in (prod, dev):
        record = json.loads(Path(path).read_text())
        record["mounts"][0]["secrets"] = [
            s for s in record["mounts"][0]["secrets"] if s["path"] != "ml/langsmith"
        ]
        if path == dev:  # this login could not list the folder there
            for folder in record["mounts"][0]["folders"]:
                if folder["path"] == "ml/":
                    folder["outcome"] = "not-listed"
        Path(path).write_text(json.dumps(record))
    reference = "vault:[secret]ml/langsmith#api_key"

    def said(*given: str) -> list[str]:
        code, out, err = run(capsys, "scan", str(SAMPLE), *given, "--json", "-")
        assert code == 0, err
        return [g["kind"] for g in json.loads(out)["gaps"] if g["node"] == reference]

    assert said("--probe", prod, "--probe", dev) == ["not-visible"]
    Path(dev).write_text(
        Path(prod).read_text().replace("vault.example.com", "vault-dev.example.com")
    )
    assert said("--probe", prod, "--probe", dev) == ["not-in-store"]
