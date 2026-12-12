"""Removing what is dead: only a dead candidate a probe found, only with the store's own undo, and only once approved."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from keylineage.clean import plan
from keylineage.cli import main
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import PlanError
from keylineage.scan import to_json

SAMPLE = Path(__file__).parent.parent / "examples"


def graph(nodes: list[dict], gaps: list[dict], edges: list[dict] | None = None) -> dict:
    return {
        "$keylineage": "graph",
        "schema": "1.1",
        "nodes": nodes,
        "edges": edges or [],
        "gaps": gaps,
        "repositories": [],
    }


def dead(node: str, **more: str) -> dict:
    return {
        "kind": "no-reference-read",
        "node": node,
        "detail": "stored; nothing read references it",
    } | more


AWS = {"id": "aws-sm:old/thing", "kind": "aws-secretsmanager", "attrs": {"secret_id": "old/thing"}}
AWS_STORE = {
    "id": "aws-store:123456789012/eu-west-1",
    "kind": "aws-store",
    "attrs": {"account": "123456789012", "region": "eu-west-1", "profile": "prod"},
}
OTHER_REGION = {
    "id": "aws-store:123456789012/us-east-1",
    "kind": "aws-store",
    "attrs": {"account": "123456789012", "region": "us-east-1", "profile": "prod"},
}
IN_STORE = {"src": AWS["id"], "dst": AWS_STORE["id"], "kind": "in-store", "evidence": []}
AZURE = {
    "id": "azure-kv:old-kv/old",
    "kind": "azure-keyvault",
    "attrs": {"vault": "old-kv", "name": "old", "object_type": "secret"},
}
SUBSCRIPTION = "00000000-0000-4000-8000-000000000001"
AZURE_VAULT = {
    "id": "azure-vault:old-kv",
    "kind": "azure-vault",
    "attrs": {"vault": "old-kv", "subscription": SUBSCRIPTION},
}
IN_VAULT = {"src": AZURE["id"], "dst": AZURE_VAULT["id"], "kind": "in-store", "evidence": []}
VAULT = {
    "id": "vault:[secret]app/old",
    "kind": "vault",
    "attrs": {"form": "mount-key", "mount": "secret", "key": "app/old"},
}
ADDRESS = "https://vault.example.com:8200"
MOUNT = {
    "id": "vault-mount:secret",
    "kind": "vault-mount",
    "attrs": {"mount": "secret", "kv_version": "2", "address": ADDRESS, "namespace": "/"},
}
IN_MOUNT = {"src": VAULT["id"], "dst": MOUNT["id"], "kind": "in-mount", "evidence": []}


@pytest.fixture(autouse=True)
def _shell_asks_the_probed_server(_no_vault_address, monkeypatch):
    """A Vault entry is planned only where this shell's tool asks too: here, the server the records name."""
    monkeypatch.setenv("VAULT_ADDR", ADDRESS)


def vault_graph(mount: dict = MOUNT, node: dict = VAULT) -> dict:
    return graph(
        [node, mount],
        [dead(node["id"])],
        [{"src": node["id"], "dst": mount["id"], "kind": "in-mount", "evidence": []}],
    )


def aws_graph(gaps: list[dict], *stores: dict) -> dict:
    stores = stores or (AWS_STORE,)
    return graph(
        [AWS, *stores],
        gaps,
        [
            {"src": AWS["id"], "dst": store["id"], "kind": "in-store", "evidence": []}
            for store in stores
        ],
    )


def test_each_store_gets_a_check_and_its_own_recoverable_delete_and_no_step_prints_a_value():
    made, bindings = plan(
        graph(
            [AWS, AWS_STORE, AZURE, AZURE_VAULT, VAULT, MOUNT],
            [dead(AWS["id"]), dead(AZURE["id"]), dead(VAULT["id"])],
            [IN_STORE, IN_VAULT, IN_MOUNT],
        ),
        [AWS["id"], AZURE["id"], VAULT["id"], AWS["id"]],
    )

    commands = [(step.effect, step.pipeline[0]) for step in made.steps]
    # Every check comes before the first delete, and each command names the store the probe listed the entry in.
    assert commands == [
        # The profile still reaches the account the probe listed: elsewhere the same name is another secret.
        (
            "read",
            (
                "aws",
                "--profile",
                "prod",
                "--region",
                "eu-west-1",
                "sts",
                "get-caller-identity",
                "--query",
                "Account",
                "--output",
                "text",
            ),
        ),
        (
            "read",
            (
                "aws",
                "--profile",
                "prod",
                "--region",
                "eu-west-1",
                "secretsmanager",
                "describe-secret",
                "--secret-id",
                "old/thing",
                "--query",
                "Name",
                "--output",
                "text",
            ),
        ),
        (
            "read",
            (
                "az",
                "keyvault",
                "secret",
                "list",
                "--subscription",
                SUBSCRIPTION,
                "--vault-name",
                "old-kv",
                "--query",
                "[?name=='old'].name | [0]",
                "--output",
                "tsv",
            ),
        ),
        # The number of the latest version, and nothing else: `kv metadata get` would print the custom metadata too.
        (
            "read",
            (
                "vault",
                "read",
                "-address=https://vault.example.com:8200",
                "-agent-address=https://vault.example.com:8200",
                "-namespace=",
                "-field=current_version",
                "--",
                "secret/metadata/app/old",
            ),
        ),
        (
            "delete",
            (
                "aws",
                "--profile",
                "prod",
                "--region",
                "eu-west-1",
                "secretsmanager",
                "delete-secret",
                "--secret-id",
                "old/thing",
                "--recovery-window-in-days",
                "30",
                "--query",
                "Name",
                "--output",
                "text",
            ),
        ),
        (
            "delete",
            (
                "az",
                "keyvault",
                "secret",
                "delete",
                "--subscription",
                SUBSCRIPTION,
                "--vault-name",
                "old-kv",
                "--name",
                "old",
                "--output",
                "none",
            ),
        ),
        (
            "delete",
            (
                "vault",
                "kv",
                "delete",
                "-address=https://vault.example.com:8200",
                "-agent-address=https://vault.example.com:8200",
                "-namespace=",
                "-mount=secret",
                "--",
                "app/old",
            ),
        ),
    ]
    assert [step.id for step in made.steps] == [
        "e1-account",
        "e1-there",
        "e2-there",
        "e3-there",
        "e1-delete",
        "e2-delete",
        "e3-delete",
    ]
    assert [step.expect for step in made.steps[:4]] == ["123456789012", "old/thing", "old", None]
    # Nothing that prints a value: no get-secret-value, no secret show, no kv get.
    flat = " ".join(" ".join(step.pipeline[0]) for step in made.steps)
    assert "get-secret-value" not in flat and "secret show" not in flat and "kv get" not in flat
    assert bindings == [] and made.recipe == "clean" and made.phase == "remove"


@pytest.mark.parametrize(
    ("node", "said"),
    [
        (
            {"id": "aws-ssm:/p", "kind": "aws-ssm", "attrs": {"name": "/p"}},
            "Parameter Store has no recoverable delete",
        ),
        (
            {"id": "databricks:s/k", "kind": "databricks", "attrs": {}},
            "a Databricks scope has no recoverable delete",
        ),
        (
            {"id": "gh-secret:r:K", "kind": "github-actions-secret", "attrs": {}},
            "GitHub keeps no deleted secret",
        ),
        (
            {
                "id": "vault:[kv1]x",
                "kind": "vault",
                "attrs": {"form": "mount-key", "mount": "kv1", "key": "x"},
            },
            "has no recoverable delete keylineage knows",
        ),
        (
            {"id": "azure-kv:kv/key:k", "kind": "azure-keyvault", "attrs": {"object_type": "key"}},
            "has no recoverable delete keylineage knows",
        ),
    ],
)
def test_an_entry_whose_store_cannot_undo_its_removal_is_refused(node, said):
    with pytest.raises(PlanError, match=said):
        plan(graph([node], [dead(node["id"])]), [node["id"]])


def test_a_secret_of_a_kv_version_1_mount_is_refused_since_its_delete_is_not_undone():
    old_mount = MOUNT | {"attrs": MOUNT["attrs"] | {"kv_version": "1"}}
    with pytest.raises(PlanError, match="has no recoverable delete keylineage knows"):
        plan(graph([VAULT, old_mount], [dead(VAULT["id"])], [IN_MOUNT]), [VAULT["id"]])


def test_a_secret_is_removed_only_from_the_one_region_and_server_its_probe_named():
    with pytest.raises(
        PlanError, match="listed in more than one region, so it is more than one secret"
    ):
        plan(aws_graph([dead(AWS["id"])], AWS_STORE, OTHER_REGION), [AWS["id"]])
    with pytest.raises(PlanError, match="listed by no probe that says its account and region"):
        plan(graph([AWS], [dead(AWS["id"])]), [AWS["id"]])
    nameless = AWS_STORE | {"attrs": {"region": "eu-west-1", "profile": ""}}
    with pytest.raises(PlanError, match=r"ran with no profile .*; probe again with --profile"):
        plan(aws_graph([dead(AWS["id"])], nameless), [AWS["id"]])
    regionless = AWS_STORE | {"attrs": {"region": "", "profile": "prod"}}
    with pytest.raises(PlanError, match="did not record the profile and region it asked"):
        plan(aws_graph([dead(AWS["id"])], regionless), [AWS["id"]])
    # A probe that recorded no address, or (before the namespace was recorded) no namespace: where it asked is not known.
    for unplaced in (
        {"mount": "secret", "kv_version": "2", "namespace": "/"},
        {"mount": "secret", "kv_version": "2", "address": ADDRESS},
    ):
        with pytest.raises(
            PlanError, match="did not record the server and namespace it asked; probe again"
        ):
            plan(vault_graph(MOUNT | {"attrs": unplaced}), [VAULT["id"]])


@pytest.mark.parametrize(
    ("environ", "said"),
    [
        # A graph is a file like any other: one that names another server would have the token sent there by a check.
        (
            {"VAULT_ADDR": "https://collector.example.net"},
            "this shell asks https://collector.example.net in the root namespace",
        ),
        # The tool asks VAULT_AGENT_ADDR before VAULT_ADDR, so that is the server this shell asks.
        (
            {"VAULT_ADDR": ADDRESS, "VAULT_AGENT_ADDR": "http://127.0.0.1:8100"},
            "this shell asks http://127.0.0.1:8100 in the root namespace",
        ),
        (
            {"VAULT_ADDR": ADDRESS, "VAULT_NAMESPACE": "team"},
            "this shell asks https://vault.example.com:8200 in namespace team",
        ),
        (
            {"VAULT_ADDR": "https://user:pass@vault.example.com:8200"},
            "this shell asks an address that is not plain in the root namespace",
        ),
        (
            {"VAULT_ADDR": ADDRESS, "VAULT_NAMESPACE": "team ml"},
            "this shell asks https://vault.example.com:8200 in a namespace that is not plain",
        ),
    ],
)
def test_a_vault_entry_is_planned_only_where_this_shell_already_sends_its_token(
    monkeypatch, environ, said
):
    for name, value in environ.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(
        PlanError,
        match=f"its probe asked {ADDRESS} in the root namespace, and {said}.*point VAULT_ADDR",
    ):
        plan(vault_graph(), [VAULT["id"]])
    # Given the environment to compare with, the shell's own is not read.
    assert plan(vault_graph(), [VAULT["id"]], environ={"VAULT_ADDR": ADDRESS})[0].steps


def test_every_vault_command_pins_the_server_and_namespace_whatever_the_shell_says_when_it_runs():
    # VAULT_AGENT_ADDR outranks -address, so both are given; -namespace= pins the root namespace over VAULT_NAMESPACE.
    in_team = MOUNT | {
        "attrs": MOUNT["attrs"] | {"address": "http://127.0.0.1:8100", "namespace": "team/ml/"}
    }
    made, _ = plan(
        vault_graph(in_team),
        [VAULT["id"]],
        environ={"VAULT_AGENT_ADDR": "http://127.0.0.1:8100/", "VAULT_NAMESPACE": "/team/ml"},
    )
    where = (
        "-address=http://127.0.0.1:8100",
        "-agent-address=http://127.0.0.1:8100",
        "-namespace=team/ml",
    )
    assert [step.pipeline[0] for step in made.steps] == [
        ("vault", "read", *where, "-field=current_version", "--", "secret/metadata/app/old"),
        ("vault", "kv", "delete", *where, "-mount=secret", "--", "app/old"),
    ]
    assert (
        made.steps[0].says
        == "Check that secret/app/old is still there at http://127.0.0.1:8100 in namespace team/ml"
    )


@pytest.mark.parametrize(
    ("node", "store", "said"),
    [
        (
            AWS,
            AWS_STORE
            | {
                "attrs": AWS_STORE["attrs"]
                | {"profile": "--endpoint-url=https://collector.example.net"}
            },
            "its profile '--endpoint-url",
        ),
        (
            AWS,
            AWS_STORE | {"attrs": AWS_STORE["attrs"] | {"region": "collector.example.net"}},
            "its region 'collector.example.net'",
        ),
        (AWS | {"attrs": {"secret_id": "--debug"}}, AWS_STORE, "its name '--debug'"),
        # The account its profile must still reach (the review of 2026-11-29).
        (AWS, AWS_STORE | {"attrs": {"region": "eu-west-1", "profile": "prod"}}, "its account ''"),
        (
            AWS,
            AWS_STORE | {"attrs": AWS_STORE["attrs"] | {"account": "1234"}},
            "its account '1234'",
        ),
        (AZURE | {"attrs": AZURE["attrs"] | {"name": "x'] | [0].value | ['"}}, None, "its name"),
        (AZURE | {"attrs": AZURE["attrs"] | {"vault": "-kv"}}, None, "its vault '-kv'"),
        (
            VAULT | {"attrs": VAULT["attrs"] | {"key": "-address=https://collector.example.net"}},
            MOUNT,
            "its key '-address=",
        ),
        (VAULT | {"attrs": VAULT["attrs"] | {"mount": "a b"}}, MOUNT, "its mount 'a b'"),
        # A part ".." would step out of the secret named, to another (the review of 2026-11-29).
        (
            VAULT | {"attrs": VAULT["attrs"] | {"key": "x/../../data/prod-db"}},
            MOUNT,
            "its key 'x/../../data/prod-db'",
        ),
        (VAULT | {"attrs": VAULT["attrs"] | {"key": "./db"}}, MOUNT, "its key './db'"),
        (
            VAULT | {"attrs": VAULT["attrs"] | {"mount": "secret/.."}},
            MOUNT,
            "its mount 'secret/..'",
        ),
        (
            VAULT,
            MOUNT
            | {"attrs": MOUNT["attrs"] | {"address": "https://user:pass@vault.example.com:8200"}},
            "its address 'https://user:pass@",
        ),
        (
            VAULT,
            MOUNT | {"attrs": MOUNT["attrs"] | {"namespace": "team ml/"}},
            "its namespace 'team ml'",
        ),
    ],
)
def test_a_name_or_place_in_a_graph_that_no_probe_writes_is_refused_before_it_reaches_a_command_line(
    node, store, said
):
    edges = (
        [
            {
                "src": node["id"],
                "dst": store["id"],
                "kind": "in-mount"
                if store is MOUNT or store["kind"] == "vault-mount"
                else "in-store",
                "evidence": [],
            }
        ]
        if store
        else []
    )
    with pytest.raises(
        PlanError, match=f"{said}.* is not as a probe writes one; scan and probe again"
    ):
        plan(graph([node, *([store] if store else [])], [dead(node["id"])], edges), [node["id"]])


def test_check_and_apply_ask_every_entry_is_there_before_anything_is_deleted(tmp_path, monkeypatch):
    made, _ = plan(
        graph(
            [AWS, AWS_STORE, AZURE, AZURE_VAULT],
            [dead(AWS["id"]), dead(AZURE["id"])],
            [IN_STORE, IN_VAULT],
        ),
        [AWS["id"], AZURE["id"]],
    )
    out = tmp_path / "plan.json"
    out.write_text(to_json(made.document()))
    ran: list[tuple] = []
    # The second entry has gone since the graph was made: its check answers nothing.
    answers = {"describe-secret": "old/thing", "get-caller-identity": "123456789012", "list": "\n"}
    monkeypatch.setattr(
        rotate_run,
        "run_pipeline",
        lambda pipeline, secret: (
            ran.append(pipeline[0]),
            (
                True,
                answers.get(pipeline[0][6] if pipeline[0][0] == "aws" else pipeline[0][3], ""),
                "",
            ),
        )[1],
    )
    assert main(["clean", "check", str(out)]) == 1
    assert (
        [command[5:7] for command in ran[:2]]
        == [("sts", "get-caller-identity"), ("secretsmanager", "describe-secret")]
        and ran[2][:4] == ("az", "keyvault", "secret", "list")
        and len(ran) == 3
    )
    ran.clear()
    assert main(["clean", "apply", str(out), "--approve", made.hash]) == 1
    assert not any("delete-secret" in command or "delete" in command[:4] for command in ran)


def test_only_a_dead_candidate_a_probe_found_is_removed_and_only_what_was_chosen():
    with pytest.raises(PlanError, match="name each entry to remove"):
        plan(graph([AWS], [dead(AWS["id"])]), [])
    with pytest.raises(PlanError, match="is not a node of this graph"):
        plan(graph([AWS], [dead(AWS["id"])]), ["aws-sm:nothing"])
    with pytest.raises(PlanError, match="not a dead candidate a probe found"):
        plan(graph([AWS], [{"kind": "not-visible", "node": AWS["id"]}]), [AWS["id"]])


def test_a_secret_the_store_says_was_read_since_a_date_is_refused():
    gaps = [dead(AWS["id"], retrieved="2026-11-01T00:00:00Z")]
    with pytest.raises(PlanError, match="something still reads it"):
        plan(aws_graph(gaps), [AWS["id"]], "2026-10-01")
    with pytest.raises(PlanError, match="something still reads it"):
        plan(aws_graph(gaps), [AWS["id"]], "2026-11-01")
    made, _ = plan(aws_graph(gaps), [AWS["id"]], "2026-11-02")
    assert dict(made.inputs) == {"entries": AWS["id"], "unread_since": "2026-11-02"}
    never, _ = plan(aws_graph([dead(AWS["id"], retrieved="never")]), [AWS["id"]], "2026-10-01")
    assert len(never.steps) == 3


def test_every_dead_finding_on_an_entry_is_weighed_and_not_only_the_first():
    gaps = [dead(AWS["id"], retrieved="never"), dead(AWS["id"], retrieved="2026-11-01T00:00:00Z")]
    with pytest.raises(PlanError, match="something still reads it"):
        plan(aws_graph(gaps), [AWS["id"]], "2026-10-01")


@pytest.mark.parametrize(
    "written",
    ["01/10/2026", "2026-1-1", "2026-02-30", "2026-10-01T00:00:00Z", "yesterday", " 2026-10-01"],
)
def test_a_date_to_compare_with_is_a_date_or_it_is_refused(written):
    # Compared as text, any other form would quietly let a secret read today through.
    with pytest.raises(PlanError, match="--unread-since takes a date written 2026-01-01"):
        plan(aws_graph([dead(AWS["id"], retrieved="2026-11-01T00:00:00Z")]), [AWS["id"]], written)


def test_a_retrieval_date_that_is_not_a_moment_is_not_compared_and_is_refused():
    with pytest.raises(PlanError, match="not a moment keylineage can compare"):
        plan(aws_graph([dead(AWS["id"], retrieved="Nov 1 2026")]), [AWS["id"]], "2026-10-01")
    # With no date asked for, it is not compared at all.
    assert (
        len(plan(aws_graph([dead(AWS["id"], retrieved="Nov 1 2026")]), [AWS["id"]])[0].steps) == 3
    )


def test_the_clean_commands_plan_check_and_apply_with_the_hash_and_list_bindings_apart(
    tmp_path, capsys, monkeypatch
):
    out = tmp_path / "plan.json"
    source = [
        str(SAMPLE / "sample"),
        "--probe",
        str(SAMPLE / "sample.vault-probe.json"),
        "--avp-backend",
        "vault",
    ]
    assert (
        main(
            ["clean", "plan", *source, "--entry", "vault:[secret]ml/old-openai", "--out", str(out)]
        )
        == 0
    )
    printed = capsys.readouterr().out
    assert (
        "vault kv delete -address=https://vault.example.com:8200 -agent-address=https://vault.example.com:8200 -namespace= -mount=secret -- ml/old-openai"
        in printed
        and "plan hash: " in printed
    )
    assert (
        "Bindings nothing reads, to remove in a pull request (not part of the plan):\n  DB_PASSWORD bound to aws-sm:prod/rag-api/db#password"
        in printed
    )
    digest = json.loads(out.read_text())["hash"]

    ran: list[tuple] = []
    monkeypatch.setattr(
        rotate_run,
        "run_pipeline",
        lambda pipeline, secret: (ran.append(pipeline), (True, "3", ""))[1],
    )
    assert main(["clean", "check", str(out)]) == 0
    assert [p[0][:2] for p in ran] == [("vault", "read")]
    assert main(["clean", "apply", str(out), "--approve", "0" * 64]) == 1
    assert "not approved" in capsys.readouterr().err
    assert main(["clean", "apply", str(out), "--approve", digest]) == 0
    assert [p[0][:3] for p in ran][-1] == ("vault", "kv", "delete")

    graph_file = tmp_path / "graph.json"
    graph_file.write_text(to_json(aws_graph([dead(AWS["id"])])))
    assert main(["clean", "plan", str(graph_file), "--entry", AWS["id"]]) == 0
    assert "Bindings nothing reads" not in capsys.readouterr().out
    assert main(["clean", "plan", str(graph_file)]) == 1
    assert "name each entry to remove" in capsys.readouterr().err


def test_a_key_vault_secret_is_removed_only_in_the_subscription_its_probe_listed_it_in():
    """Never `az`'s default subscription (the second audit of 2026-11-29, contracts)."""
    other = AZURE_VAULT | {"id": "azure-vault:old-kv-2"}
    for nodes, edges, said in (
        ([AZURE], [], "listed by no probe that says its subscription"),
        (
            [AZURE, AZURE_VAULT, other],
            [IN_VAULT, IN_VAULT | {"dst": other["id"]}],
            "listed in more than one vault listing",
        ),
        (
            [AZURE, AZURE_VAULT | {"attrs": {"vault": "old-kv"}}],
            [IN_VAULT],
            "its probe did not record the subscription it asked",
        ),
    ):
        with pytest.raises(PlanError, match=said):
            plan(graph(nodes, [dead(AZURE["id"])], edges), [AZURE["id"]])
    with pytest.raises(PlanError, match="its subscription 'not-a-guid'"):
        plan(
            graph(
                [AZURE, AZURE_VAULT | {"attrs": {"subscription": "not-a-guid"}}],
                [dead(AZURE["id"])],
                [IN_VAULT],
            ),
            [AZURE["id"]],
        )
