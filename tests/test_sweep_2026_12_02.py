"""What the sweep of 2026-12-02 found where two features meet, each fixed here.

Done when: `copies verify` reads an AWS copy named by its account and region in that region, and
only where the profile reaches that account; `rotate plan --graph` reads a saved graph's evidence
whatever it holds, and knows a Key Vault entry whatever case it is typed in; the suggestions
`keylineage suggest --json` writes are not read as a source; a page made from a workspace with a
render is the page made from its saved graph; `--exclude` is refused with a graph already made;
the page's Rotate section names an AWS entry by its account, one account to a plan; and `keylineage
tools --for` knows `probe aws-secret-reads` and `pr-check`.

What the sweep found (#108-#112) is fixed here.
"""

from __future__ import annotations

import json
import os
import shlex
import time
from pathlib import Path

import pytest
from conftest import write_tree
from test_naming_policy import SAMPLE_TOML
from test_rendered import RENDER, WORKER, chart
from test_scoped_entries import kinds, probed, reads, scan_of
from test_several_probes import DEV, PROD, READ, aws, run, vault_probes
from test_verify import KEY, VALUE, no_history, tools  # noqa: F401  (a fixture)

from keylineage import verify
from keylineage.cli import main
from keylineage.rotate import guard
from keylineage.rotate.recipes import build
from keylineage.scan import scan, to_json
from keylineage.tools import NEEDS, report
from keylineage.ui import rotations

# --- copies verify: an AWS copy named by its account and region ------------------------------------------------

IN_PROD = f"aws-sm:[{PROD}/eu-west-1]prod/db"
IN_DEV = f"aws-sm:[{DEV}/us-east-1]prod/db"


def test_a_copy_named_by_its_account_is_read_by_its_name_in_its_own_region():
    options = verify.Options("ops", "us-west-2", {})
    secret = verify.how_to_read(IN_PROD, options)
    parameter = verify.how_to_read(f"aws-ssm:[{PROD}/eu-west-1]/prod/db", options)
    plain = verify.how_to_read("aws-sm:prod/db", options)
    assert isinstance(secret, verify.Read) and isinstance(parameter, verify.Read)
    assert isinstance(plain, verify.Read)
    # The name alone is asked for, in the region the entry is in: never the bracketed id, never --aws-region's.
    assert secret.command[3:5] == ("--secret-id", "prod/db")
    assert secret.command[-4:] == ("--profile", "ops", "--region", "eu-west-1")
    assert parameter.command[3:5] == ("--name", "/prod/db")
    assert parameter.command[-4:] == ("--profile", "ops", "--region", "eu-west-1")
    assert (secret.account, parameter.account, plain.account) == (PROD, PROD, "")
    assert plain.command[-4:] == ("--profile", "ops", "--region", "us-west-2")
    # With no region of its own to give, an entry that names none is left to the profile's.
    assert "--region" not in verify.how_to_read("aws-sm:prod/db", verify.Options()).command  # type: ignore[union-attr]


@pytest.mark.parametrize(
    ("entry", "why"),
    [
        (f"aws-ssm:[{PROD}/eu-west-1]-x", "not a parameter's plain name"),
        (f"aws-ssm:[{PROD}/eu-west-1]", "not a parameter's plain name"),
        ("aws-ssm:[1/eu-west-1]/a", "not a parameter's plain name"),
        (f"aws-sm:[{PROD}/EU]a", "not a secret's plain id"),
    ],
)
def test_a_place_that_is_not_an_account_and_a_region_is_not_read(entry, why):
    assert verify.how_to_read(entry, verify.Options()) == why


def test_a_copy_in_an_account_the_profile_does_not_reach_is_not_compared():
    asked: list[verify.Options] = []
    ran: list[str] = []

    def reaches(options: verify.Options) -> str:
        asked.append(options)
        return PROD

    def run(read: verify.Read, key: bytes) -> tuple[str, str]:
        ran.append(read.entry)
        return "a" * 64 + " " + "c" * 64, ""

    stated = [("db", IN_PROD, 1), ("db", IN_DEV, 2), ("db", "aws-sm:plain", 3)]
    text, code = verify.verify(stated, verify.Options("ops"), run, KEY, reaches, no_history)
    # The same name in the other account is another secret: it is never read, and the comparison is not whole.
    assert ran == [IN_PROD, "aws-sm:plain"] and code == 3
    assert len(asked) == 1  # the account is asked once, however many copies name one
    assert (
        f"{IN_DEV}: the aws profile reaches account {PROD}, and this copy is in {DEV}: "
        "compare it under a profile of that account (--aws-profile)"
    ) in text

    ran.clear()
    text, code = verify.verify(stated, verify.Options(), run, KEY, lambda options: "", no_history)
    assert ran == ["aws-sm:plain"] and code == 3
    assert (
        f"{IN_PROD}: which account the aws profile reaches could not be asked "
        f"(aws sts get-caller-identity), and this copy is in {PROD}"
    ) in text


def test_no_account_is_asked_where_no_copy_names_one():
    def reaches(options: verify.Options) -> str:
        raise AssertionError("asked")

    def run(read: verify.Read, key: bytes) -> tuple[str, str]:
        return "a" * 64 + " " + "c" * 64, ""

    stated = [("db", "aws-sm:a", 1), ("db", "gh-secret:app:DB", 2), ("db", "aws-ssm:/a", 3)]
    assert verify.verify(stated, verify.Options(), run, KEY, reaches, no_history)[1] == 3


def test_the_account_is_asked_of_the_tool_with_the_profile_and_is_twelve_digits(tools):  # noqa: F811
    (tools / "aws.sts.out").write_text(PROD + "\n")
    assert verify.account_reached(verify.Options("ops")) == PROD
    assert json.loads((tools / "aws.argv").read_text()) == [
        "sts", "get-caller-identity", "--query", "Account", "--output", "text", "--profile", "ops",
    ]  # fmt: skip
    assert verify.account_command(verify.Options())[-2:] == ("--output", "text")
    (tools / "aws.sts.out").write_text("not an account\n")
    assert verify.account_reached(verify.Options()) == ""
    (tools / "aws.sts.out").write_text(PROD + "\n")
    (tools / "aws.code").write_text("255")
    assert verify.account_reached(verify.Options()) == ""


def test_an_account_that_cannot_be_asked_is_no_account(tools, monkeypatch):  # noqa: F811
    found = os.environ["PATH"]
    monkeypatch.setenv("PATH", str(tools / "nowhere"))
    assert verify.account_reached(verify.Options()) == ""
    monkeypatch.setenv("PATH", found)
    # A tool that does not answer is waited for no longer than a copy's own tool is.
    (tools / "slow.out").write_text(PROD + "\n")
    monkeypatch.setattr(verify, "account_command", lambda options: ("slow",))
    monkeypatch.setattr(verify, "TIMEOUT_SECONDS", 0.3)
    began = time.monotonic()
    assert verify.account_reached(verify.Options()) == ""
    assert time.monotonic() - began < 4


def test_the_command_says_which_account_a_copy_is_read_in_and_reads_it_there(
    tools,  # noqa: F811
    tmp_path,
    capsys,
):
    statement = tmp_path / "copies.toml"
    statement.write_text(f'[copies]\ndb = ["{IN_PROD}", "{IN_DEV}", "azure-kv:kv-prod/db"]\n')
    argv = ["copies", "verify", "--copies", str(statement), "--aws-region", "us-west-2"]
    assert main(argv) == 0
    printed = capsys.readouterr().out
    assert (
        f"db  {IN_PROD}\n"
        "    aws secretsmanager get-secret-value --secret-id prod/db --query SecretString --output json --region eu-west-1  | digest (json-string)\n"
        f"    only where the profile reaches account {PROD}: aws sts get-caller-identity --query Account --output text\n"
    ) in printed
    assert not (tools / "aws.argv").exists()  # nothing was asked, not even the account

    (tools / "aws.sts.out").write_text(PROD + "\n")
    assert main([*argv, "--read-values"]) == 3
    printed = capsys.readouterr().out
    assert f"{IN_DEV}: the aws profile reaches account {PROD}" in printed
    assert VALUE not in printed
    # The last thing aws was asked is the copy in the account it reaches, in that copy's region.
    assert json.loads((tools / "aws.argv").read_text())[-2:] == ["--region", "eu-west-1"]


# --- rotate plan --graph: a saved graph is a file like any other -----------------------------------------------

RESOURCE = "resource aws_secretsmanager_secret_version.v"


def written(*evidence: dict, dst: str = "aws-sm:x") -> dict:
    return {
        "nodes": [],
        "gaps": [],
        "edges": [{"kind": "manages", "src": "file:a.tf", "dst": dst, "evidence": list(evidence)}],
    }


@pytest.mark.parametrize(
    ("evidence", "place"),
    [
        ({"file": "a.tf", "line": 3}, " (a.tf:3)"),
        ({"file": "a.tf"}, " (a.tf)"),
        ({"file": "a.tf", "line": "3"}, " (a.tf)"),
        ({"file": "a.tf", "line": 0}, " (a.tf)"),
        ({"line": 3}, ""),
        ({"file": 3, "line": 3}, ""),
        ({"file": "", "line": 3}, ""),
    ],
)
def test_a_writer_is_refused_whatever_its_evidence_says_of_where(evidence, place):
    document = written({"reader": guard.READER_RESOURCE, "text": RESOURCE, **evidence})
    (said,) = guard.refusals(document, ["aws-sm:x"])
    assert said.startswith(f"aws-sm:x is written by Terraform, {RESOURCE}{place}: the next")


@pytest.mark.parametrize("text", [None, 7, ["resource aws_ssm_parameter.p"], {"a": 1}])
def test_evidence_whose_text_is_not_text_names_no_writer(text):
    document = written({"reader": guard.READER_RESOURCE, "text": text, "file": "a.tf", "line": 1})
    assert guard.refusals(document, ["aws-sm:x"]) == []
    assert guard.refusals(written({"reader": guard.READER_RESOURCE}), ["aws-sm:x"]) == []


def test_a_graph_whose_evidence_names_no_place_makes_no_traceback(tmp_path, capsys):
    saved = tmp_path / "graph.json"
    document = json.loads(to_json(scan(write_tree(tmp_path / "tree", {"a.yaml": "a: 1\n"}))))
    document["edges"] = written({"reader": guard.READER_RESOURCE, "text": RESOURCE})["edges"]
    saved.write_text(json.dumps(document))
    argv = ["rotate", "plan", "aws-iam-key", "--user", "u", "--old-key", "AKIAIOSFODNN7EXAMPLE"]
    assert main([*argv, "--store", "x", "--graph", str(saved)]) == 1
    assert f"aws-sm:x is written by Terraform, {RESOURCE}: the next" in capsys.readouterr().err


def test_a_key_vault_entry_terraform_writes_is_refused_in_whatever_case_it_is_typed():
    document = written(
        {
            "reader": guard.READER_RESOURCE,
            "text": "resource azurerm_key_vault_secret.s",
            "file": "kv.tf",
            "line": 2,
        },
        dst="azure-kv:kv-prod/Db-Password",
    )
    document["edges"].append(
        {"kind": "copied-from", "src": "azure-kv:kv-prod/Db-Password", "dst": "aws-sm:source"}
    )
    for typed in ("azure-kv:kv-prod/Db-Password", "azure-kv:KV-Prod/db-password"):
        (said,) = guard.refusals(document, [typed])
        assert said.startswith(f"{typed} is written by Terraform, resource azurerm_key_vault")
        assert said.endswith("Rotate it at its source, aws-sm:source")
    # A store that tells names apart by case is told apart here.
    assert guard.refusals(written({"reader": guard.READER_RESOURCE, "text": RESOURCE}), ["aws-sm:X"]) == []  # fmt: skip
    assert guard._same("aws-sm:Prod/DB") == "aws-sm:Prod/DB"


# --- what keylineage writes is never read as a source -------------------------------------------------------------

ESTATE = {
    "app/main.py": 'import os\nKEY = os.environ["OPENAI_API_KEY"]\n',
    "deploy/job.yaml": "env:\n  - name: OPENAI_API_KEY\n    value: '{{resolve:secretsmanager:app/openai}}'\n",
}


def test_the_suggestions_saved_in_the_tree_are_not_read_as_a_source(tmp_path, capsys):
    root = write_tree(tmp_path, ESTATE)
    before = scan(root)
    assert main(["suggest", root, "--json", str(tmp_path / "suggestions.json")]) == 0
    capsys.readouterr()
    after = scan(root)
    assert after["files"] == before["files"]
    assert [(note["kind"], note["file"]) for note in after["notes"]] == [
        ("keylineage-output", "suggestions.json")
    ]
    assert (after["nodes"], after["edges"], after["gaps"]) == (
        before["nodes"],
        before["edges"],
        before["gaps"],
    )


# --- a page is the same page from a workspace and from its saved graph -----------------------------------------


def test_a_page_or_a_chart_names_no_file_of_the_run_that_made_it(tmp_path, capsys):
    chart(tmp_path / "tree", worker=WORKER)
    (tmp_path / "renders").mkdir()
    # A second object the render leaves unnamed: a place in the render that a chart lists under "Not resolved".
    unnamed = "---\n# Source: jobs/templates/worker.yaml\napiVersion: apps/v1\nkind: Deployment\nmetadata: {}\n"
    (tmp_path / "renders" / "prod.yaml").write_text(RENDER + unnamed)
    workspace = tmp_path / "keylineage.toml"
    workspace.write_text(
        'keylineage = "workspace"\nversion = 1\nroot = "tree"\nrendered = ["jobs=renders/prod.yaml"]\n'
    )
    saved = tmp_path / "graph.json"
    assert main(["scan", str(workspace), "--json", str(saved)]) == 0
    assert "#rendered:" in saved.read_text()
    for command in ("ui", "diagram"):
        made = {}
        for source in (workspace, saved):
            out = tmp_path / f"{command}-{source.suffix[1:]}.out"
            assert main([command, str(source), "--out", str(out)]) == 0
            made[source] = out.read_text()
        assert made[workspace] == made[saved], command
        assert "jobs/templates/worker.yaml#rendered:" in made[saved], command
        assert str(tmp_path) not in made[workspace] and "rendered from" not in made[workspace]
    capsys.readouterr()
    # What is printed for a person still names the render's line by the file given on this run.
    assert main(["who-uses", str(workspace), "ml/batch"]) == 0
    printed = capsys.readouterr().out
    assert f"{tmp_path / 'renders' / 'prod.yaml'}:" in printed and "(rendered from jobs/" in printed


# --- --exclude is a scan's: refused with a graph already made --------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["audit", "GRAPH"],
        ["who-uses", "GRAPH", "openai"],
        ["explain", "GRAPH", "openai"],
        ["diagram", "GRAPH"],
        ["ui", "GRAPH", "--out", "OUT"],
        ["clean", "plan", "GRAPH", "--entry", "aws-sm:app/openai"],
        ["naming", "check", "GRAPH", "--policy", "POLICY"],
    ],
)
def test_exclude_is_refused_with_a_saved_graph_and_taken_with_a_tree(tmp_path, capsys, argv):
    root = write_tree(tmp_path / "tree", ESTATE)
    saved = tmp_path / "graph.json"
    saved.write_text(to_json(scan(root)))
    policy = tmp_path / "policy.toml"
    policy.write_text(SAMPLE_TOML)
    names = {"GRAPH": str(saved), "OUT": str(tmp_path / "out.html"), "POLICY": str(policy)}
    given = [names.get(word, word) for word in argv]
    assert main([*given, "--exclude", "deploy/**"]) == 1
    said = "--exclude leaves files unread when a directory is read; this graph was already made"
    assert capsys.readouterr().err == f"keylineage: {said}\n"
    assert not (tmp_path / "out.html").exists()
    names["GRAPH"] = root
    assert main([*[names.get(word, word) for word in argv], "--exclude", "deploy/**"]) in (0, 1, 3)
    assert "already made" not in capsys.readouterr().err


# --- the page's Rotate section and an AWS entry named by its account -------------------------------------------


def stores_of(command: str) -> list[str]:
    words = shlex.split(command)
    return [words[at + 1] for at, word in enumerate(words) if word == "--store"]


def test_the_page_rotates_an_entry_named_by_its_account_one_account_to_a_plan(tmp_path):
    here, other, there = (
        f"aws-sm:[{PROD}/us-east-1]prod/db",
        f"aws-sm:[{PROD}/us-east-1]other",
        f"aws-sm:[{DEV}/us-east-1]prod/db",
    )
    copies = {
        "file": "copies.toml",
        "copies": [
            ("db", here, 2),
            ("db", there, 3),
            ("db", other, 4),
            ("db", "azure-kv:kv-prod/db", 5),
        ],
    }
    document = scan(
        write_tree(tmp_path, {"app.py": READ.format("prod/db")}),
        probes=[aws(PROD, "prod/db", "other"), aws(DEV, "prod/db")],
        copies=copies,
    )
    document["edges"].append({"src": here, "dst": "provider:azure-openai", "kind": "sent-to"})
    found = rotations(document)
    assert {here, other, there, "azure-kv:kv-prod/db"} <= set(found)
    assert found[here]["store"] == here
    assert stores_of(found[here]["commands"]["azure-ai-key"]) == [
        here,
        other,
        "azure-kv:kv-prod/db",
    ]
    assert found[here]["by_hand"] == [there]
    assert stores_of(found[there]["commands"]["azure-ai-key"]) == [there, "azure-kv:kv-prod/db"]
    assert found[there]["by_hand"] == [other, here]
    # From a copy that names no account, the plan takes the first account a copy names.
    assert stores_of(found["azure-kv:kv-prod/db"]["commands"]["azure-ai-key"]) == [
        "azure-kv:kv-prod/db",
        other,
        here,
    ]
    assert found["azure-kv:kv-prod/db"]["by_hand"] == [there]
    # Every command the page composes is one `rotate plan` takes: one AWS account to a plan.
    for entry in found.values():
        options = {"resource_group": "rg", "account": "acct", "in_use": "key1"}
        build("azure-ai-key", "introduce", {**options, "store": stores_of(entry["commands"]["azure-ai-key"])})  # fmt: skip


# --- keylineage tools --for -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("wanted", "tool"), [("probe aws-secret-reads", "aws"), ("pr-check", "git")]
)
def test_tools_knows_the_command_that_reads_cloudtrail_and_the_pull_request_s_check(wanted, tool):
    assert NEEDS[wanted] == (tool,)
    text, able = report(lambda argv: (127, b"", ""), wanted)
    assert able is False and text.startswith(f"keylineage tools: {wanted}: NOT ready\n  {tool} ")


# --- fixed from the sweep (#108, #109, #110, #111, #112) ------------------------------------------------------

BUILD = """
on: push
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/build-push-action@v6
        with:
          tags: ghcr.io/acme/api:latest
"""


def test_every_statement_suggest_prints_is_one_scan_takes(tmp_path, capsys):
    root = write_tree(
        tmp_path,
        {
            "api/.git/HEAD": "ref: refs/heads/main\n",
            "api/.github/workflows/build.yml": BUILD,
            "api/app.py": 'import os\nKEY = os.environ["API_KEY"]\n',
            "compose.yaml": "services:\n  api:\n    image: ghcr.io/acme/api:1\n    environment:\n      - API_KEY\n",
        },
    )
    assert main(["suggest", root]) == 0
    stated = [line.split() for line in capsys.readouterr().out.splitlines() if "  --" in line]
    assert stated  # the files do suggest a statement
    for flag, statement in stated:
        code = main(["scan", root, flag, statement])
        assert code == 0, (flag, statement, capsys.readouterr().err)


def test_the_page_offers_no_rotation_a_plan_given_the_graph_refuses(tmp_path):
    document = scan(
        write_tree(tmp_path, {"app.py": READ.format("prod/db")}),
        probes=[aws(PROD, "prod/db"), aws(DEV, "prod/db")],
    )
    for node in document["nodes"]:
        if node["kind"] == "aws-secretsmanager":
            document["edges"].append(
                {"src": node["id"], "dst": "provider:azure-openai", "kind": "sent-to"}
            )
    found = rotations(document)
    assert found  # the entries each account lists are rotated by their own ids
    refused = {
        entry: said
        for entry, offered in found.items()
        if (said := guard.refusals(document, stores_of(offered["commands"]["azure-ai-key"])))
    }
    assert refused == {}
    # A copy Terraform writes is listed by hand on its sibling's card, and gets no card of its own.
    tf = {
        "infra.tf": 'resource "aws_secretsmanager_secret_version" "v" {\n  secret_id = "prod/db"\n  secret_string = "x"\n}\n',
        "app.py": 'import os\nx = os.environ["K"]\n',
    }
    copies = {
        "file": "copies.toml",
        "copies": [("k", "aws-sm:prod/db", 1), ("k", "azure-kv:kv-prod/db", 2)],
    }
    doc = scan(write_tree(tmp_path / "tf", tf), copies=copies)
    offers = rotations(doc)
    assert set(offers) == {"azure-kv:kv-prod/db"} and offers["azure-kv:kv-prod/db"]["by_hand"] == [
        "aws-sm:prod/db"
    ]


@pytest.mark.parametrize("flag", ["--deploys", "--probe-for"])
def test_a_directory_written_with_a_dot_in_front_is_the_same_directory(tmp_path, capsys, flag):
    if flag == "--deploys":
        root = write_tree(
            tmp_path,
            {
                "api/.git/HEAD": "ref: refs/heads/main\n",
                "api/app.py": 'import os\nKEY = os.environ["API_KEY"]\n',
                "deploy/k8s/api.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n",
            },
        )
        given, plain, dotted = ["scan", root], "deploy/k8s=api", "./deploy/k8s=api"
    else:
        prod, dev = vault_probes(tmp_path)
        sample = str(Path(__file__).parent.parent / "examples" / "sample")
        given = ["scan", sample, "--probe", prod, "--probe", dev]
        plain, dotted = f"chart={dev}", f"./chart={dev}"
    code, expected, err = run(capsys, *given, flag, plain, "--json", "-")
    assert code == 0, err
    code, out, err = run(capsys, *given, flag, dotted, "--json", "-")
    assert (code, out) == (0, expected), err


def test_the_top_of_a_tree_with_no_git_is_a_repository_deploys_can_name(tmp_path, capsys):
    root = write_tree(
        tmp_path,
        {
            "app.py": 'import os\nKEY = os.environ["API_KEY"]\n',
            "deploy/api.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n",
        },
    )
    assert main(["scan", root, "--serves", "api.example.com/v1=."]) == 0  # the same name, taken
    capsys.readouterr()
    code, out, err = run(capsys, "scan", root, "--deploys", "deploy=.", "--json", "-")
    assert code == 0, err
    document = json.loads(out)
    assert document["stated"]["deploys"] == [{"directory": "deploy", "code": "."}]


def test_a_mixed_tree_where_suggest_names_dot_is_accepted_by_scan(tmp_path, capsys):
    root = write_tree(
        tmp_path,
        {
            ".github/workflows/build.yml": BUILD,
            "app.py": 'import os\nKEY = os.environ["API_KEY"]\n',
            "deploy/.git/HEAD": "ref: refs/heads/main\n",
            "deploy/pod.yaml": (
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n"
                "  containers:\n    - name: api\n      image: ghcr.io/acme/api:1\n"
                "      env: [{name: API_KEY, value: '{{resolve:secretsmanager:app/api}}'}]\n"
            ),
        },
    )
    assert main(["suggest", root]) == 0
    stated = [line.split() for line in capsys.readouterr().out.splitlines() if "  --" in line]
    assert ["--deploys", "deploy=."] in stated
    for flag, statement in stated:
        code, _, err = run(capsys, "scan", root, flag, statement, "--json", "-")
        assert code == 0, (flag, statement, err)


def test_a_read_in_an_account_the_one_probe_is_not_of_uses_nothing():
    # What two probes say of a read in an account neither is of: it places nothing, and each entry stays a dead candidate.
    two = scan_of(
        {"a.txt": "x\n"}, [probed(PROD, "prod/db"), probed(DEV, "prod/db"), reads("3" * 12)]
    )
    assert kinds(two, f"aws-sm:[{PROD}/us-east-1]prod/db") == ["no-reference-read"]
    assert (
        kinds(scan_of({"a.txt": "x\n"}, [probed(PROD, "prod/db"), reads(PROD)]), "aws-sm:prod/db")
        == []
    )
    one = scan_of({"a.txt": "x\n"}, [probed(PROD, "prod/db"), reads(DEV)])
    assert kinds(one, "aws-sm:prod/db") == ["no-reference-read"]
