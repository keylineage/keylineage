"""Rolling one key kept in several stores: Pinecone's recipe, Vault as a store, and a plan made from a credential's copies.

The stand-ins (`fake_pinecone.py`) are real programs on the path, so the pipes between them are real.
The new key is a planted string: no test may find it in anything keylineage prints or writes.
"""

from __future__ import annotations

import itertools
import json
import os
import re
import stat
import sys
import tomllib
from pathlib import Path

import pytest
from fake_pinecone import NEW_VALUE, OLD, ORGANIZATION, PROJECT

from keylineage.cli import main
from keylineage.model import SCHEMA
from keylineage.naming.policy import load_policy_bytes, normalize_segment
from keylineage.rotate import fanout, guard, pinecone, recipes, stores
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import KEY_VALUE, PlanError, choose, from_document
from keylineage.tools import NEEDS
from keylineage.ui import rotations

HERE = {"VAULT_ADDR": "https://vault.example.com:8200"}
VAULT = "vault:[secret]ml/pinecone#api_key"
SCOPE = "databricks:ml-scope/pinecone-api-key"
LABEL = "pinecone-prod"
NAME = "PINECONE__PROD__PROJECT_EDITOR__V1"
DEFAULT = load_policy_bytes(b"[naming]\n")


# --- Vault, as a store a rotation writes ----------------------------------------------------------


def test_a_vault_secret_is_written_and_read_by_its_one_field():
    store = stores.parse(VAULT)
    assert store.secret == ("secret", "ml/pinecone", "api_key")
    # `--` ends the options: the path and `FIELD=-` (the one field, from standard input) are never taken for one.
    assert store.put() == (
        "vault",
        "kv",
        "patch",
        "-mount=secret",
        "--",
        "ml/pinecone",
        "api_key=-",
    )
    assert store.get() == ("vault", "kv", "get", "-mount=secret", "-field=api_key", "--", "ml/pinecone")  # fmt: skip
    nested = stores.parse("vault:[team/kv.v2]app/deep/key#token")
    assert nested.secret == ("team/kv.v2", "app/deep/key", "token")
    assert stores.parse("aws-sm:x").secret == ("", "", "")


@pytest.mark.parametrize(
    "spec",
    [
        "vault:[secret]ml/pinecone",  # no field: a plan writes one
        "vault:secret/data/ml/pinecone",  # a path, as a template writes one
        "vault:[secret]../x#f",
        "vault:[secret]x/..#f",
        "vault:[secret]x#@f",  # a field the tool would read as a file
        "vault:[secret]x#-f",  # or as an option
        "vault:[secret]x#f=g",
        "vault:[../x]y#f",
    ],
)
def test_a_vault_secret_not_named_by_its_field_plainly_is_refused(spec):
    with pytest.raises(PlanError, match="a Vault secret is written one field at a time"):
        stores.parse(spec)


def plan_for(*specs: str, phase: str = "introduce", environ: dict | None = None, **more):
    options = {
        "organization": ORGANIZATION,
        "project": PROJECT,
        "old_key": OLD,
        "store": list(specs),
        "name": NAME,
        **more,
    }
    return recipes.build("pinecone-api-key", phase, options, HERE if environ is None else environ)


def test_every_vault_command_asks_the_server_and_namespace_the_plan_was_made_for():
    plan = plan_for(
        VAULT, "vault:[kv]other/key#token", environ={**HERE, "VAULT_NAMESPACE": "team/"}
    )
    assert dict(plan.inputs)["vault_address"] == "https://vault.example.com:8200"
    assert dict(plan.inputs)["vault_namespace"] == "team"
    where = ("-address=https://vault.example.com:8200", "-agent-address=https://vault.example.com:8200", "-namespace=team")  # fmt: skip
    commands = [
        command
        for step in plan.steps
        for inner in (step, *step.undo)
        for command in inner.pipeline
        if command[0] == "vault"
    ]
    assert len(commands) == 5  # two checks, the write, and the copy's read and write
    for command in commands:
        at = next(i for i, word in enumerate(command) if word.startswith("-"))
        assert command[at : at + 3] == where, command
    # Before anything is made, each secret is read where only a KV version 2 one has anything: its version.
    assert [step.id for step in plan.steps[:2]] == ["vault-secret-there-1", "vault-secret-there-2"]
    assert plan.steps[0].pipeline == (("vault", "read", *where, "-field=current_version", "--", "secret/metadata/ml/pinecone"),)  # fmt: skip
    assert plan.steps[0].says == "Check that secret/ml/pinecone is a KV version 2 secret at https://vault.example.com:8200 in namespace team"  # fmt: skip
    assert plan.steps[0].matches == "[0-9]+"
    rotate_run.checkable(plan, {**HERE, "VAULT_NAMESPACE": "team"})
    # Under another server, the same plan's reads are not run unapproved.
    with pytest.raises(PlanError, match="on the Vault server and namespace this shell asks"):
        rotate_run.checkable(plan, {"VAULT_ADDR": "https://other.example.com"})
    root = plan_for(VAULT)
    assert root.steps[0].says.endswith("in the root namespace") and "-namespace=" in root.steps[0].pipeline[0]  # fmt: skip


def test_a_plan_with_no_vault_secret_names_no_vault_server_and_one_whose_shell_is_not_plain_is_refused():
    plan = plan_for("azure-kv:kv-prod/pinecone")
    assert "vault_address" not in dict(plan.inputs)
    assert not any(c[0] == "vault" for s in plan.steps for c in s.pipeline)
    retire = plan_for(VAULT, phase="retire", new_key="aaaaaaaa-0000-0000-0000-000000000002")
    assert "vault_address" not in dict(retire.inputs)  # retire writes no store
    for environ in ({"VAULT_ADDR": "file:///etc/passwd"}, {**HERE, "VAULT_NAMESPACE": "a b"}):
        with pytest.raises(PlanError, match="this shell's Vault address or namespace is not plain"):
            plan_for(VAULT, environ=environ)
    # A bare AWS name is the AWS recipe's: it is not taken for a Vault secret.
    aws = recipes.build(
        "aws-iam-key",
        "introduce",
        {"user": "ci", "old_key": "AKIAOLD1234567890123", "store": ["app/key", VAULT]},
        HERE,
    )
    assert aws.steps[0].id == "vault-secret-there-1"


# --- Pinecone's recipe ------------------------------------------------------------------------------


def test_introduce_makes_a_key_with_the_old_one_s_roles_in_its_project_and_stores_it():
    plan = plan_for(VAULT, SCOPE)
    ids = [step.id for step in plan.steps]
    assert ids == [
        "vault-secret-there-1",
        "who",
        "login-organization",
        "project-organization",
        "old-key-is-in-the-project",
        "old-key-roles",
        "old-key-generation",
        "not-already-made",
        "create-and-store",
        "new-key-id",
        "copy-to-store-2",
    ]
    steps = {step.id: step for step in plan.steps}
    name = dict(plan.inputs)["name"]
    assert name == NAME
    # The name's role is proven to be the old key's one role, and the new key is given that role.
    assert steps["old-key-roles"].select == ("", "", "", "roles") and steps["old-key-roles"].expect == "ProjectEditor"  # fmt: skip
    create = steps["create-and-store"]
    assert create.carries_secret and create.effect == "create"
    assert create.pipeline[0] == ("pc", "api-key", "create", "--id", PROJECT, "--name", name, "--roles", "ProjectEditor", "--json")  # fmt: skip
    assert create.pipeline[1] == KEY_VALUE and create.pipeline[-1][:3] == ("vault", "kv", "patch")
    assert "--store" not in create.pipeline[0]  # the tool keeps no copy of its own
    assert [undo.id for undo in create.undo] == ["find-the-new-key", "delete-the-new-key"]
    assert create.undo[1].pipeline == (("pc", "api-key", "delete", "--id", "<<orphan_key>>", "--json"),)  # fmt: skip
    # The copy is read from Vault, the first store, never from Databricks, which gives no value back.
    assert steps["copy-to-store-2"].pipeline[0][:3] == ("vault", "kv", "get")
    assert steps["copy-to-store-2"].pipeline[-1] == ("databricks", "secrets", "put-secret", "ml-scope", "pinecone-api-key")  # fmt: skip
    assert from_document(json.loads(json.dumps(plan.document()))) == plan
    # The first generation: the old key may be named anything but a generation of this name.
    first = steps["old-key-generation"]
    assert first.select == ("", "", "", "name") and first.expect is None
    assert first.matches == "(?!PINECONE__PROD__PROJECT_EDITOR__V[0-9]+$).*"
    # A later one: the old key is the generation before.
    third = {s.id: s for s in plan_for(VAULT, name="PINECONE__PROD__PROJECT_EDITOR__V3").steps}
    assert third["old-key-generation"].expect == "PINECONE__PROD__PROJECT_EDITOR__V2"
    assert third["old-key-generation"].says == "Check that the old key is generation 2 of PINECONE__PROD__PROJECT_EDITOR"  # fmt: skip
    viewer = {s.id: s for s in plan_for(VAULT, name="PINECONE__PROD__DATA_PLANE_VIEWER__V1").steps}
    assert viewer["old-key-roles"].expect == "DataPlaneViewer"
    assert viewer["create-and-store"].pipeline[0][-3:] == ("--roles", "DataPlaneViewer", "--json")


@pytest.mark.parametrize(
    ("name", "said"),
    [
        ("", "name must follow the naming policy's schema for pinecone, PROVIDER__INSTANCE__ROLE, then the key's generation, __V1, __V2, ...: '' does not"),
        ("PINECONE__PROD__PROJECT_EDITOR", "then the key's generation"),  # no generation
        ("PINECONE__PROD__PROJECT_EDITOR__V0", "then the key's generation"),
        ("PINECONE__PROD__PROJECT_EDITOR__V1234567", "then the key's generation"),
        ("PINECONE__PROD__PROJECT_EDITOR__v1", "then the key's generation"),
        ("OPENAI__PROD__PROJECT_EDITOR__V1", "then the key's generation"),  # another provider
        ("PINECONE__prod__PROJECT_EDITOR__V1", "then the key's generation"),  # not a segment as the policy writes one
        ("PINECONE____PROJECT_EDITOR__V1", "then the key's generation"),
        ("PINECONE__PROJECT_EDITOR__V1", "then the key's generation"),  # a segment short
        ("PINECONE__A__B__C__PROJECT_EDITOR__V1", "then the key's generation"),  # more than the schema holds
        ("PINECONE__PROD__OWNER__V1", "the name's role, OWNER, is not a role a Pinecone key holds: CONTROL_PLANE_EDITOR, CONTROL_PLANE_VIEWER, DATA_PLANE_EDITOR, DATA_PLANE_VIEWER, PROJECT_EDITOR, PROJECT_VIEWER"),
    ],
)  # fmt: skip
def test_a_name_not_of_the_policy_s_form_is_refused(name, said):
    with pytest.raises(PlanError, match=re.escape(said)):
        pinecone.named(name, DEFAULT)


def test_the_name_is_read_by_the_policy_given():
    own = load_policy_bytes(b'[naming]\n[naming.providers]\npinecone = "PC"\n[naming.schemas.pinecone]\nsegments = ["provider", "role", "project"]\noptional = ["tier"]\n')  # fmt: skip
    assert pinecone.named("PC__DATA_PLANE_VIEWER__SEARCH__V4", own) == ("PC__DATA_PLANE_VIEWER__SEARCH", 4, "DataPlaneViewer")  # fmt: skip
    assert pinecone.named("PC__PROJECT_VIEWER__SEARCH__GOLD__V1", own)[2] == "ProjectViewer"
    with pytest.raises(PlanError, match="PROVIDER__ROLE__PROJECT, then"):
        pinecone.named("PINECONE__PROJECT_VIEWER__SEARCH__V1", own)
    no_role = load_policy_bytes(b'[naming]\n[naming.schemas.pinecone]\nsegments = ["provider", "project"]\n')  # fmt: skip
    with pytest.raises(
        PlanError, match="the naming policy's schema for pinecone has no role segment"
    ):
        pinecone.named("PINECONE__X__V1", no_role)
    # The policy is what is wrong first: a name it could never take says so before it is read.
    with pytest.raises(PlanError, match="has no role segment"):
        pinecone.named("bad_name", no_role)
    single = load_policy_bytes(b'[naming]\nseparator = "_"\n')
    with pytest.raises(
        PlanError,
        match="a key's role and generation are read from its name, whose separator must be __",
    ):
        pinecone.named("PINECONE_X_PROJECT_EDITOR_V1", single)
    with pytest.raises(PlanError, match="introduce needs the naming policy"):
        pinecone.plan(PROJECT, OLD, stores=[VAULT], name=NAME, organization=ORGANIZATION)


def test_a_policy_file_is_read_for_the_name_and_one_that_cannot_be_is_refused(tmp_path, capfd):
    policy = tmp_path / "naming.toml"
    policy.write_text(
        '[naming]\n[naming.schemas.pinecone]\nsegments = ["provider", "project", "role"]\n'
    )
    base = ["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--store", VAULT, "--policy", str(policy)]  # fmt: skip
    assert main([*base, "--name", "PINECONE__SEARCH__PROJECT_EDITOR__V2"]) == 0
    assert "  name = PINECONE__SEARCH__PROJECT_EDITOR__V2\n" in capfd.readouterr().out
    assert main([*base, "--name", "PINECONE__SEARCH__V2"]) == 1
    assert "schema for pinecone, PROVIDER__PROJECT__ROLE, then" in capfd.readouterr().err
    policy.write_text("not toml [")
    assert main([*base, "--name", NAME]) == 1
    assert "naming policy" in capfd.readouterr().err


@pytest.mark.parametrize(
    ("options", "said"),
    [
        ({"phase": "rotate"}, "phase must be one of create, introduce, retire"),
        ({"project": "p"}, "project must be the id of the project"),
        ({"project": "--json-x"}, "project must be the id of the project"),
        ({"old_key": "pcsk_x_y"}, "old-key must be the id of the key being replaced"),
        ({"old_key": "a b c d e f g h"}, "old-key must be the id"),
        ({"phase": "retire"}, "retire needs new-key"),
        ({"phase": "retire", "new_key": OLD}, "retire needs new-key"),
        ({"store": []}, "give one or more distinct stores"),
    ],
)
def test_names_that_are_not_ids_never_reach_a_command_line(options, said):
    phase = options.pop("phase", "introduce")
    with pytest.raises(PlanError, match=said):
        pinecone.plan(
            options.get("project", PROJECT),
            options.get("old_key", OLD),
            phase,
            options.get("store", [VAULT]),
            options.get("new_key", ""),
            NAME,
            DEFAULT,
            options.get("organization", ORGANIZATION),
        )


def test_retire_checks_both_keys_are_in_the_project_and_deletes_the_old_one():
    plan = pinecone.plan(
        PROJECT,
        OLD,
        "retire",
        new_key="aaaaaaaa-0000-0000-0000-000000000002",
        organization=ORGANIZATION,
    )
    assert [step.id for step in plan.steps] == ["who", "login-organization", "project-organization", "old-key-is-in-the-project", "new-key-is-in-the-project", "delete-the-old-key"]  # fmt: skip
    assert plan.steps[-1].pipeline == (("pc", "api-key", "delete", "--id", OLD, "--json"),)
    rotate_run.checkable(plan)


def test_a_key_s_roles_are_taken_as_one_plain_list_and_nothing_else_is():
    described = json.dumps({"id": OLD, "roles": ["ProjectEditor", "DataPlaneViewer"]})
    assert choose(described, ("", "", "", "roles")) == "DataPlaneViewer,ProjectEditor"
    for roles in ([], ["Project Editor"], ["a,b"], [1], [["x"]]):
        with pytest.raises(PlanError, match="the output has no roles"):
            choose(json.dumps({"roles": roles}), ("", "", "", "roles"))
    # A list of keys is chosen from as it is, without a key to look under.
    listed = json.dumps([{"name": "a", "id": "1"}, {"name": "b", "id": "2"}])
    assert (
        choose(listed, ("", "name", "b", "id")) == "2"
        and choose(listed, ("", "name", "c", "id")) == ""
    )


def test_a_check_runs_pinecone_s_reads_and_nothing_that_makes_or_deletes_a_key():
    for command in (
        ("pc", "auth", "whoami", "--json"),
        ("pc", "api-key", "describe", "--id", OLD, "--json"),
        ("pc", "api-key", "list", "--id", PROJECT, "--json"),
    ):
        assert rotate_run._unwritten(command, ("", None)) == "", command
    for command, said in (
        (("pc", "api-key", "create", "--id", PROJECT, "--json"), "is not a read keylineage writes"),
        (("pc", "api-key", "delete", "--id", OLD, "--json"), "is not a read keylineage writes"),
        (
            ("pc", "target", "--json"),
            "is not a read keylineage writes",
        ),  # it prints the default key, masked
        (
            ("pc", "api-key", "list", "--id", PROJECT, "--reveal"),
            "is not an option keylineage gives",
        ),
        (("pc", "api-key", "list", "--id", "file:///x", "--json"), "is not a plain value"),
    ):
        assert said in rotate_run._unwritten(command, ("", None)), command


def test_the_value_filter_takes_the_key_s_own_value_and_nothing_else():
    assert KEY_VALUE[:2] == ("sed", "-n") and "^ *" in KEY_VALUE[2]


# --- A plan from a credential's copies --------------------------------------------------------------


def graph(*copies: str, extra_nodes: tuple[dict, ...] = (), label: str = LABEL) -> dict:
    nodes = [{"id": entry, "kind": "x", "attrs": {}} for entry in copies]
    return {
        "$keylineage": "graph",
        "schema": SCHEMA,
        "nodes": [*nodes, *extra_nodes],
        "edges": [{"src": e, "dst": f"credential:{label}", "kind": "copy-of"} for e in copies],
        "gaps": [],
    }


def test_the_stores_are_every_copy_the_ones_a_value_can_be_read_from_first():
    found = fanout.stores_of(graph(SCOPE, VAULT, "azure-kv:kv-prod/pinecone"), LABEL)
    assert found == (["azure-kv:kv-prod/pinecone", VAULT, SCOPE], [])
    with pytest.raises(PlanError, match="no copy of the credential 'other' is in the graph"):
        fanout.stores_of(graph(VAULT), "other")


def test_a_copy_no_recipe_writes_is_named_with_why_until_it_is_said_to_be_replaced_by_hand():
    copies = graph(
        VAULT,
        "gh-secret:app:PINECONE_API_KEY",
        "vault:[secret]ml/pinecone",
        "azure-kv:kv-prod/cert",
        "1password:ml/pinecone",
        extra_nodes=({"id": "azure-kv:kv-prod/cert", "kind": "azure-keyvault", "attrs": {"object_type": "certificate"}},),
    )  # fmt: skip
    with pytest.raises(PlanError) as refused:
        fanout.stores_of(copies, LABEL)
    assert str(refused.value) == (
        "no plan writes to every copy of pinecone-prod:\n"
        "  1password:ml/pinecone: a kind of store no recipe writes to\n"
        "  azure-kv:kv-prod/cert: a Key Vault certificate, which no recipe writes\n"
        "  gh-secret:app:PINECONE_API_KEY: a GitHub Actions secret of a repository not named HOST/OWNER/REPO: clone it as HOST/OWNER/NAME, or state --address DIR=HOST/OWNER/NAME, and scan again\n"
        "  vault:[secret]ml/pinecone: a Vault secret named without its field: a plan writes one field (vault:[MOUNT]KEY#FIELD), on a KV version 2 mount\n"
        "replace each another way and name it with --by-hand ENTRY, so that none is left with the old value"
    )
    by_hand = ["gh-secret:app:PINECONE_API_KEY", "vault:[secret]ml/pinecone", "azure-kv:kv-prod/cert", "1password:ml/pinecone"]  # fmt: skip
    assert fanout.stores_of(copies, LABEL, by_hand) == ([VAULT], by_hand)
    # A copy a plan could write may be replaced by hand too: it is left out of the plan, and listed as such.
    with pytest.raises(
        PlanError,
        match="no copy of pinecone-prod is one a plan writes to, other than those replaced by hand",
    ):
        fanout.stores_of(copies, LABEL, [*by_hand, VAULT])
    both = graph(VAULT, "aws-sm:ml/pinecone")
    assert fanout.stores_of(both, LABEL, [VAULT]) == (["aws-sm:ml/pinecone"], [VAULT])
    with pytest.raises(
        PlanError, match="--by-hand aws-sm:x: not a copy of pinecone-prod in the graph"
    ):
        fanout.stores_of(copies, LABEL, [*by_hand, "aws-sm:x"])
    with pytest.raises(PlanError, match="no copy of pinecone-prod is one a plan writes to"):
        fanout.stores_of(graph("gh-secret:app:X"), LABEL, ["gh-secret:app:X"])


def test_a_vault_secret_probed_on_another_server_is_not_written_from_this_shell():
    probed = graph(VAULT) | {
        "nodes": [
            {"id": VAULT, "kind": "vault", "attrs": {}},
            {"id": "vault-mount:secret", "kind": "vault-mount", "attrs": {"address": "https://other.example.com", "namespace": "/"}},
        ],
        "edges": [{"src": VAULT, "dst": "vault-mount:secret", "kind": "in-mount"}],
    }  # fmt: skip
    assert guard.refusals(probed, [VAULT], HERE) == [
        f"{VAULT}: its probe asked https://other.example.com, and this shell asks another: point VAULT_ADDR (or VAULT_AGENT_ADDR) and VAULT_NAMESPACE at the server probed"
    ]
    assert guard.refusals(probed, [VAULT], {"VAULT_ADDR": "https://other.example.com"}) == []
    assert guard.refusals(probed, ["azure-kv:kv-prod/x"], HERE) == []


# --- The whole change, through real pipes ------------------------------------------------------------


@pytest.fixture
def tools(tmp_path: Path, monkeypatch) -> Path:
    state = tmp_path / "stores"
    state.mkdir()
    programs = tmp_path / "bin"
    programs.mkdir()
    for name in ("pc", "vault", "databricks"):
        program = programs / name
        # Run by its own name (`runpy` would rename it), the stand-in tells the three tools apart.
        program.write_text(f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(Path(__file__).parent)!r})\nimport fake_pinecone\nsys.exit(fake_pinecone.main())\n")  # fmt: skip
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_STORES", str(state))
    monkeypatch.setenv("VAULT_ADDR", HERE["VAULT_ADDR"])
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    return state


def held(state: Path) -> dict:
    return json.loads((state / "state.json").read_text())


def test_an_old_key_in_another_project_stops_the_plan_before_a_key_is_made(tools, tmp_path, capfd):
    (tools / "state.json").write_text(json.dumps({"keys": [{"id": OLD, "name": "prod", "project_id": "qqqqqqqq-0000-0000-0000-000000000001", "roles": ["ProjectEditor"]}], "vault": {"secret/ml/pinecone": {"api_key": "old"}}, "kv1": [], "databricks": {}}))  # fmt: skip
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", NAME, "--store", VAULT, "--out", str(tmp_path / "p.json")]) == 0  # fmt: skip
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    assert "failed   old-key-is-in-the-project [read]" in capfd.readouterr().out
    assert len(held(tools)["keys"]) == 1


def test_a_credential_s_copies_get_the_new_key_and_nothing_keylineage_writes_holds_it(
    tools, tmp_path, capfd
):
    path = tmp_path / "graph.json"
    gh = "gh-secret:app:PINECONE_API_KEY"
    path.write_text(json.dumps(graph(SCOPE, VAULT, gh)))
    plan = tmp_path / "plan.json"
    base = ["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", NAME, "--graph", str(path)]  # fmt: skip
    assert main([*base, "--credential", LABEL, "--out", str(plan)]) == 1
    assert "no plan writes to every copy of pinecone-prod:\n  gh-secret:app:PINECONE_API_KEY:" in capfd.readouterr().err  # fmt: skip
    assert main([*base, "--credential", LABEL, "--by-hand", gh, "--out", str(plan)]) == 0
    printed = capfd.readouterr().out
    assert f"  stores = {VAULT}, {SCOPE}\n" in printed
    assert (
        f"Copies of pinecone-prod replaced by hand (not part of the plan):\n  {gh}\n"
        "Once it has run, check every copy holds the new value: keylineage copies verify --copies FILE --label pinecone-prod --read-values\n"
        "\nplan hash: "
    ) in printed
    approved = printed.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "check", str(plan)]) == 0
    assert "ok       old-key-roles [read]: ProjectEditor\n" in capfd.readouterr().out
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    out, err = capfd.readouterr()
    assert "ok       copy-to-store-2 [write]\n" in out
    stored = held(tools)
    assert stored["vault"]["secret/ml/pinecone"] == {
        "api_key": NEW_VALUE,
        "host": "h1",
    }  # its other field is kept
    assert stored["databricks"]["ml-scope/pinecone-api-key"] == NEW_VALUE
    assert [(key["name"], key["roles"]) for key in stored["keys"]] == [("prod", ["ProjectEditor"]), (NAME, ["ProjectEditor"])]  # fmt: skip
    for written in (plan, Path(f"{plan}.log")):
        assert NEW_VALUE not in written.read_text()
    assert NEW_VALUE not in printed + out + err
    # Run again, it stops before anything is made: a key of its name is there.
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    assert "failed   not-already-made [read]" in capfd.readouterr().out
    assert len(held(tools)["keys"]) == 2


def test_a_key_made_that_could_not_be_stored_is_deleted_again(tools, tmp_path, capfd):
    (tools / "fail").write_text("vault kv patch")
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", NAME, "--store", VAULT, "--out", str(tmp_path / "p.json")]) == 0  # fmt: skip
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "ok       create-and-store/undo/delete-the-new-key [delete]" in out
    assert [key["id"] for key in held(tools)["keys"]] == [OLD]


@pytest.mark.parametrize(
    ("old", "name", "failed"),
    [
        (
            {"roles": ["ProjectEditor", "DataPlaneViewer"]},
            NAME,
            "old-key-roles",
        ),  # which role names it is not said
        ({"roles": ["DataPlaneViewer"]}, NAME, "old-key-roles"),
        (
            {"name": "PINECONE__PROD__PROJECT_EDITOR__V1"},
            NAME,
            "old-key-generation",
        ),  # it would be a second V1
        (
            {"name": "PINECONE__PROD__PROJECT_EDITOR__V1"},
            "PINECONE__PROD__PROJECT_EDITOR__V3",
            "old-key-generation",
        ),
        ({"name": "prod"}, "PINECONE__PROD__PROJECT_EDITOR__V2", "old-key-generation"),
    ],
)
def test_a_name_the_old_key_does_not_bear_out_stops_the_plan_before_a_key_is_made(
    tools, tmp_path, capfd, old, name, failed
):
    key = {"id": OLD, "name": "prod", "project_id": PROJECT, "roles": ["ProjectEditor"]} | old
    (tools / "state.json").write_text(json.dumps({"keys": [key], "vault": {"secret/ml/pinecone": {"api_key": "old"}}, "kv1": [], "databricks": {}}))  # fmt: skip
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", name, "--store", VAULT, "--out", str(tmp_path / "p.json")]) == 0  # fmt: skip
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    assert f"failed   {failed} [read]" in capfd.readouterr().out
    assert len(held(tools)["keys"]) == 1


def test_the_next_generation_is_made_when_the_old_key_is_the_one_before(tools, tmp_path, capfd):
    key = {"id": OLD, "name": "PINECONE__PROD__PROJECT_EDITOR__V1", "project_id": PROJECT, "roles": ["ProjectEditor"]}  # fmt: skip
    (tools / "state.json").write_text(json.dumps({"keys": [key], "vault": {"secret/ml/pinecone": {"api_key": "old"}}, "kv1": [], "databricks": {}}))  # fmt: skip
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", "PINECONE__PROD__PROJECT_EDITOR__V2", "--store", VAULT, "--out", str(tmp_path / "p.json")]) == 0  # fmt: skip
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 0
    assert (
        "ok       old-key-generation [read]: PINECONE__PROD__PROJECT_EDITOR__V1\n"
        in capfd.readouterr().out
    )
    assert [k["name"] for k in held(tools)["keys"]] == ["PINECONE__PROD__PROJECT_EDITOR__V1", "PINECONE__PROD__PROJECT_EDITOR__V2"]  # fmt: skip


def test_a_kv_version_1_secret_stops_the_plan_before_a_key_is_made(tools, tmp_path, capfd):
    (tools / "state.json").write_text(json.dumps({"keys": [{"id": OLD, "name": "prod", "project_id": PROJECT, "roles": ["ProjectEditor"]}], "vault": {"secret/ml/pinecone": {"api_key": "old"}}, "kv1": ["secret"], "databricks": {}}))  # fmt: skip
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", NAME, "--store", VAULT, "--out", str(tmp_path / "p.json")]) == 0  # fmt: skip
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    assert "failed   vault-secret-there-1 [read]" in capfd.readouterr().out
    assert not any(json.loads(line)[:3] == ["pc", "api-key", "create"] for line in (tools / "log").read_text().splitlines())  # fmt: skip


def test_credential_takes_its_stores_from_a_graph_and_by_hand_names_its_copies(tmp_path, capfd):
    base = [
        "rotate",
        "plan",
        "pinecone-api-key",
        f"--organization={ORGANIZATION}",
        "--project",
        PROJECT,
        "--old-key",
        OLD,
    ]
    assert main([*base, "--credential", LABEL]) == 1
    assert "--credential takes the stores from a graph's copies of it: give --graph, and no --store" in capfd.readouterr().err  # fmt: skip
    path = tmp_path / "graph.json"
    path.write_text(json.dumps(graph(VAULT)))
    assert main([*base, "--credential", LABEL, "--graph", str(path), "--store", VAULT]) == 1
    assert "give --graph, and no --store" in capfd.readouterr().err
    assert main([*base, "--store", VAULT, "--by-hand", "gh-secret:a:B"]) == 1
    assert "--by-hand names a copy of the credential --credential names" in capfd.readouterr().err


def test_a_workspace_s_key_is_asked_by_the_profile_its_probe_used_unless_one_is_named(
    tmp_path, capfd
):
    host = "dbc-1.cloud.databricks.com"
    scope = f"databricks:[{host}]ml/pinecone"
    document = graph(VAULT, scope, extra_nodes=({"id": f"databricks-scope:[{host}]ml", "kind": "databricks-scope", "attrs": {"host": host, "profile": "ws-one"}},))  # fmt: skip
    path = tmp_path / "graph.json"
    path.write_text(json.dumps(document))
    base = ["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", NAME, "--graph", str(path), "--credential", LABEL]  # fmt: skip
    assert main(base) == 0
    printed = capfd.readouterr().out
    assert "  databricks_profile = ws-one\n" in printed and "--profile ws-one" in printed
    assert main([*base, "--databricks-profile", "mine"]) == 0
    assert "  databricks_profile = mine\n" in capfd.readouterr().out


# --- What else knows of it ----------------------------------------------------------------------------


def test_the_page_offers_pinecone_s_recipe_and_writes_a_vault_secret_by_its_field():
    document = graph(VAULT, SCOPE, "vault:[secret]ml/other") | {
        "nodes": [
            {"id": VAULT, "kind": "vault", "attrs": {"field": "api_key"}},
            {"id": SCOPE, "kind": "databricks", "attrs": {}},
            {"id": "vault:[secret]ml/other", "kind": "vault", "attrs": {}},
            {"id": "vault:[secret]ml/../x#f", "kind": "vault", "attrs": {"field": "f"}},
            {"id": "env:.:PINECONE_API_KEY", "kind": "env", "attrs": {}},
        ],
    }
    document["edges"] += [
        {"src": "env:.:PINECONE_API_KEY", "dst": SCOPE, "kind": "bound-to"},
        {"src": "env:.:PINECONE_API_KEY", "dst": "provider:pinecone", "kind": "sent-to"},
    ]
    found = rotations(document)
    assert set(found) == {
        VAULT,
        SCOPE,
    }  # a Vault secret named without its field is no store a plan writes
    assert found[SCOPE]["suggested"] == ["pinecone-api-key"]
    assert found[SCOPE]["by_hand"] == ["vault:[secret]ml/other"]
    assert found[SCOPE]["commands"]["pinecone-api-key"] == (
        "keylineage rotate plan pinecone-api-key --store 'vault:[secret]ml/pinecone#api_key' "
        "--store databricks:ml-scope/pinecone-api-key --organization=<ORG_ID> --project <PROJECT_ID> --old-key <API_KEY_ID> --name <KEY_NAME> --out plan.json"
    )


def test_tools_knows_the_recipe_runs_pc():
    assert NEEDS["rotate pinecone-api-key"] == ("pc",)


# --- The organisation and the project a key is made in ----------------------------------------------

PROJECT_POLICY = '[naming]\n[naming.schemas.pinecone]\nsegments = ["provider", "project", "role"]\n'


def _run(tmp_path, capfd, *more: str, name: str = NAME, policy: str = "") -> int:
    if policy:
        (tmp_path / "naming.toml").write_text(policy)
        more = (*more, "--policy", str(tmp_path / "naming.toml"))
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", name, "--store", VAULT, "--out", str(tmp_path / "p.json"), *more]) == 0  # fmt: skip
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    return main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved])


def test_the_organization_is_checked_where_the_login_acts_and_where_the_project_is():
    plan = plan_for(VAULT)
    steps = {step.id: step for step in plan.steps}
    assert dict(plan.inputs)["organization"] == ORGANIZATION
    assert steps["login-organization"].pipeline == (("pc", "auth", "whoami", "--json"),)
    assert steps["login-organization"].select == ("", "", "", "organization_id")
    assert steps["project-organization"].pipeline == (("pc", "project", "describe", "--id", PROJECT, "--json"),)  # fmt: skip
    assert steps["project-organization"].select == ("", "", "", "organization_id")
    for step in (steps["login-organization"], steps["project-organization"]):
        assert step.expect == ORGANIZATION
    # It starts with `-`, and so is compared with what the tool prints and never given to it.
    assert not any(ORGANIZATION in arg for step in plan.steps for c in step.pipeline for arg in c)
    retire = plan_for(phase="retire", new_key="aaaaaaaa-0000-0000-0000-000000000002")
    assert [s.expect for s in retire.steps[1:3]] == [ORGANIZATION, ORGANIZATION]
    rotate_run.checkable(plan, HERE)


@pytest.mark.parametrize(
    "organization", ["", "short", "has space in it", "-Org_0000000000000001;x", "x" * 65]
)
def test_an_organization_that_is_not_an_id_is_refused(organization):
    with pytest.raises(PlanError, match="organization must be the id of the organisation"):
        plan_for(VAULT, organization=organization)


def test_a_login_in_another_organization_stops_the_plan_before_a_key_is_made(
    tools, tmp_path, capfd
):
    (tools / "state.json").write_text(json.dumps({"keys": [{"id": OLD, "name": "prod", "project_id": PROJECT, "roles": ["ProjectEditor"]}], "vault": {"secret/ml/pinecone": {"api_key": "old"}}, "kv1": [], "databricks": {}, "login": "OtherOrg0000000000001"}))  # fmt: skip
    assert _run(tmp_path, capfd) == 1
    assert "failed   login-organization [read]" in capfd.readouterr().out
    assert len(held(tools)["keys"]) == 1


def test_a_project_another_name_names_stops_the_plan_before_a_key_is_made(tools, tmp_path, capfd):
    assert (
        _run(tmp_path, capfd, name="PINECONE__STAGING__PROJECT_EDITOR__V1", policy=PROJECT_POLICY)
        == 1
    )
    assert "failed   project-name [read]" in capfd.readouterr().out
    assert not (tools / "state.json").exists() or len(held(tools)["keys"]) == 1


def test_the_project_the_name_names_is_the_one_the_key_is_made_in(tools, tmp_path, capfd):
    assert _run(tmp_path, capfd, policy=PROJECT_POLICY) == 0
    out = capfd.readouterr().out
    assert f"ok       login-organization [read]: {ORGANIZATION}\n" in out
    assert "ok       project-name [read]: prod\n" in out
    assert [k["name"] for k in held(tools)["keys"]] == ["prod", NAME]


@pytest.mark.parametrize(
    ("segment", "names"),
    [
        ("DEFAULT", ["Default", "default", "DEFAULT", " default ", "-default-"]),
        (
            "SEMANTIC_SEARCH",
            [
                "semantic-search",
                "Semantic Search",
                "semanticSearch",
                "SemanticSearch",
                "SEMANTIC_SEARCH",
                "semantic__search",
                "semanticSEARCH",
            ],
        ),
        ("V2_PROD", ["v2-prod", "V2 Prod"]),
    ],
)
def test_a_project_is_matched_however_a_person_writes_its_name(segment, names):
    for name in names:
        assert re.fullmatch(pinecone.spelled(segment), name), name
    # A digit before a capital starts no word: `v2Prod` is V2PROD, another project.
    assert not re.fullmatch(pinecone.spelled("V2_PROD"), "v2Prod")


@pytest.mark.parametrize("segment", ["AB", "A_B", "AB_A", "A1_B", "B", "A_B_A"])
def test_every_name_a_project_is_matched_by_normalizes_to_its_segment(segment):
    # Every string of up to six of these characters: a match is never a name of another segment.
    pattern = re.compile(pinecone.spelled(segment))
    alphabet = "aAbB1-"
    found = 0
    for size in range(1, 7):
        for chars in itertools.product(alphabet, repeat=size):
            text = "".join(chars)
            if pattern.fullmatch(text):
                found += 1
                assert normalize_segment(text) == segment, text
    assert found
    assert not pattern.fullmatch("STAGING")


# --- Standardized twins: the new key under its policy name too (part 3b) ------------------------------

TWIN = "PINECONE__PROD__PROJECT_EDITOR"
ARN = "aws-sm:arn:aws:secretsmanager:us-east-1:123456789012:secret:ml/pinecone-AbCdEf"


def test_a_store_s_twin_is_the_same_secret_s_field_or_the_same_scope_s_key():
    assert stores.standardized(stores.parse(VAULT), TWIN).spec == f"vault:[secret]ml/pinecone#{TWIN}"  # fmt: skip
    assert stores.standardized(stores.parse(SCOPE), TWIN).spec == f"databricks:ml-scope/{TWIN}"
    hosted = stores.parse("databricks:[dbc-1.cloud.databricks.com]ml/key")
    assert stores.standardized(hosted, TWIN).spec == f"databricks:[dbc-1.cloud.databricks.com]ml/{TWIN}"  # fmt: skip
    nested = stores.parse("vault:[team/kv]a/b/c#token")
    assert stores.standardized(nested, TWIN).spec == f"vault:[team/kv]a/b/c#{TWIN}"
    # Every other store's twin is beside it too, as each store spells the name (tests/test_rotate_twins.py); a secret
    # named by its ARN has none, since the ARN of one not yet made is not known.
    assert stores.standardized(stores.parse("azure-kv:kv-prod/key"), TWIN).spec == "azure-kv:kv-prod/PINECONE--PROD--PROJECT-EDITOR"  # fmt: skip
    assert stores.standardized(stores.parse(ARN), TWIN) is None


def test_introduce_writes_each_twin_once_and_says_which_stores_have_none():
    plan = plan_for(
        VAULT,
        SCOPE,
        "databricks:ml-scope/other-key",  # the same scope: one twin for both
        ARN,
        link_names=True,
    )
    inputs = dict(plan.inputs)
    assert inputs["links"] == f"{VAULT} -> vault:[secret]ml/pinecone#{TWIN}, {SCOPE} -> databricks:ml-scope/{TWIN}"  # fmt: skip
    assert inputs["not_linked"] == ARN
    links = [step for step in plan.steps if step.id.startswith("link-")]
    assert [step.id for step in plan.steps[-2:]] == ["link-1", "link-2"]
    assert links[0].says == f"Write the new value under its standardized name, vault:[secret]ml/pinecone#{TWIN}, beside {VAULT}"  # fmt: skip
    assert links[1].pipeline[-1][:5] == ("databricks", "secrets", "put-secret", "ml-scope", TWIN)
    # Copied from the first store, which can be read back, and pinned to the plan's Vault server.
    assert links[1].pipeline[0][:3] == ("vault", "kv", "get") and "-address=https://vault.example.com:8200" in links[1].pipeline[0]  # fmt: skip
    assert all(step.carries_secret and step.effect == "write" for step in links)
    # Without the flag, nothing of it is in the plan.
    plain = plan_for(VAULT, SCOPE)
    assert "links" not in dict(plain.inputs)
    assert not any(step.id.startswith("link-") for step in plain.steps)
    # A store already under its name is its own twin, and is not written twice.
    named = plan_for(VAULT, f"vault:[secret]ml/pinecone#{TWIN}", link_names=True)
    assert dict(named.inputs)["links"] == "none"
    none = plan_for(ARN, link_names=True)
    assert dict(none.inputs)["links"] == "none"


def test_twins_are_refused_where_they_mean_nothing():
    with pytest.raises(PlanError, match="retire writes nothing"):
        plan_for(phase="retire", new_key="aaaaaaaa-0000-0000-0000-000000000002", link_names=True)
    with pytest.raises(PlanError, match="which only pinecone-api-key does"):
        recipes.build(
            "databricks-token",
            "introduce",
            {"old_key": "1" * 32, "store": ["databricks:ml/key"], "link_names": True},
        )
    # A scope cannot be read back: a twin is copied from the first store, so that must be another.
    with pytest.raises(PlanError, match="the key needs a copy in another store"):
        plan_for(SCOPE, link_names=True)
    long = "PINECONE__" + "A" * 60 + "__" + "B" * 60 + "__PROJECT_EDITOR"
    policy = load_policy_bytes(b'[naming]\n[naming.schemas.pinecone]\nsegments = ["provider", "project", "team", "role"]\n')  # fmt: skip
    # Longer than a policy's name may be, it names no key: so no twin either, which a Vault field or a Databricks key of
    # 128 characters at most could not hold.
    with pytest.raises(
        PlanError,
        match="a name of the naming policy is at most 128 characters before its generation",
    ):
        pinecone.plan(PROJECT, OLD, stores=[VAULT], name=f"{long}__V1", policy=policy, organization=ORGANIZATION, link=True)  # fmt: skip


def test_a_credential_s_copies_and_their_twins_all_get_the_new_key(tools, tmp_path, capfd):
    path = tmp_path / "graph.json"
    path.write_text(json.dumps(graph(SCOPE, VAULT)))
    plan = tmp_path / "plan.json"
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", NAME, "--graph", str(path), "--credential", LABEL, "--link-names", "--out", str(plan)]) == 0  # fmt: skip
    printed = capfd.readouterr().out
    # The credential's whole list, to take the place of the statement's own: never a second key of one label.
    assert (
        "Once it has run, state the twins as copies of the credential: in the statement of copies (--copies FILE), this list takes the place of its own:\n"
        "  [copies]\n"
        f"  {LABEL} = [\n"
        f'    "{VAULT}",\n'
        f'    "{SCOPE}",\n'
        f'    "vault:[secret]ml/pinecone#{TWIN}",\n'
        f'    "databricks:ml-scope/{TWIN}",\n'
        "  ]\n"
    ) in printed
    listed = printed.split("  [copies]\n")[1].split("\n\n")[0]
    statement = tomllib.loads(
        "[copies]\n" + "\n".join(line.strip() for line in listed.splitlines())
    )
    assert statement["copies"][LABEL] == [VAULT, SCOPE, f"vault:[secret]ml/pinecone#{TWIN}", f"databricks:ml-scope/{TWIN}"]  # fmt: skip
    approved = printed.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    out, err = capfd.readouterr()
    stored = held(tools)
    assert stored["vault"]["secret/ml/pinecone"] == {"api_key": NEW_VALUE, "host": "h1", TWIN: NEW_VALUE}  # fmt: skip
    assert stored["databricks"] == {"ml-scope/pinecone-api-key": NEW_VALUE, f"ml-scope/{TWIN}": NEW_VALUE}  # fmt: skip
    for written in (plan, Path(f"{plan}.log")):
        assert NEW_VALUE not in written.read_text()
    assert NEW_VALUE not in printed + out + err


def test_twins_given_by_store_name_a_label_to_fill_in(tmp_path, capfd):
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", NAME, "--store", VAULT, "--link-names"]) == 0  # fmt: skip
    assert (
        f'  LABEL = [\n    "{VAULT}",\n    "vault:[secret]ml/pinecone#{TWIN}",\n  ]\n'
        in capfd.readouterr().out
    )


def test_the_list_keeps_the_copies_replaced_by_hand(tmp_path, capfd):
    hand = "gh-secret:app:PINECONE_API_KEY"
    path = tmp_path / "graph.json"
    path.write_text(json.dumps(graph(VAULT, hand)))
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", NAME, "--graph", str(path), "--credential", LABEL, "--by-hand", hand, "--link-names"]) == 0  # fmt: skip
    # The list takes the place of the statement's own: a copy left out of it would no longer be a copy.
    assert f'  {LABEL} = [\n    "{VAULT}",\n    "{hand}",\n    "vault:[secret]ml/pinecone#{TWIN}",\n  ]\n' in capfd.readouterr().out  # fmt: skip


def test_a_twin_is_guarded_as_every_store_is(tmp_path, capfd):
    twin = f"databricks:ml-scope/{TWIN}"
    document = graph(VAULT, SCOPE)
    document["edges"].append({"kind": "manages", "src": "file:main.tf", "dst": twin, "evidence": [{"reader": "terraform.resource", "text": "resource databricks_secret.p", "file": "main.tf", "line": 3}]})  # fmt: skip
    path = tmp_path / "graph.json"
    path.write_text(json.dumps(document))
    base = ["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", NAME, "--graph", str(path), "--credential", LABEL]  # fmt: skip
    assert main(base) == 0  # without twins, nothing writes to it
    capfd.readouterr()
    assert main([*base, "--link-names"]) == 1
    assert (
        f"{twin} is written by Terraform, resource databricks_secret.p (main.tf:3)"
        in capfd.readouterr().err
    )


# --- A name's first key, which replaces none (`create`) -----------------------------------------------


def test_create_makes_a_first_key_and_stores_it_reading_no_old_key():
    plan = plan_for(VAULT, SCOPE, phase="create", old_key="")
    assert [step.id for step in plan.steps] == [
        "vault-secret-there-1",
        "who",
        "login-organization",
        "project-organization",
        "not-already-made",
        "create-and-store",
        "new-key-id",
        "copy-to-store-2",
    ]
    inputs = dict(plan.inputs)
    assert "old_key" not in inputs and inputs["name"] == NAME
    steps = {step.id: step for step in plan.steps}
    # The role is the name's: with no old key, nothing else could give it.
    assert steps["create-and-store"].pipeline[0][-3:] == ("--roles", "ProjectEditor", "--json")
    assert [undo.id for undo in steps["create-and-store"].undo] == ["find-the-new-key", "delete-the-new-key"]  # fmt: skip
    assert steps["create-and-store"].says == f"Make the key {NAME}, with the role ProjectEditor, and store it in the first store"  # fmt: skip
    assert from_document(json.loads(json.dumps(plan.document()))) == plan
    # Twins are written as introduce writes them.
    linked = plan_for(VAULT, SCOPE, phase="create", old_key="", link_names=True)
    assert [step.id for step in linked.steps][-2:] == ["link-1", "link-2"]
    rotate_run.checkable(plan, HERE)


@pytest.mark.parametrize(
    ("options", "said"),
    [
        ({"old_key": OLD}, "create makes a first key, which replaces none: give no old-key"),
        ({"name": "PINECONE__PROD__PROJECT_EDITOR__V2"}, "create makes a name's first key, PINECONE__PROD__PROJECT_EDITOR__V1: a later generation replaces the one before (introduce)"),
        ({"store": []}, "give one or more distinct stores"),
    ],
)  # fmt: skip
def test_create_is_refused_an_old_key_a_later_generation_and_no_store(options, said):
    with pytest.raises(PlanError, match=re.escape(said)):
        plan_for(*options.pop("store", [VAULT]), phase="create", **({"old_key": ""} | options))
    with pytest.raises(PlanError, match="create needs the naming policy"):
        pinecone.plan(PROJECT, "", "create", [VAULT], name=NAME, organization=ORGANIZATION)


def test_only_pinecone_s_recipe_creates_a_first_key():
    with pytest.raises(PlanError, match=r"phase must be one of introduce, retire$"):
        recipes.build("databricks-token", "create", {"store": ["databricks:ml/key"]})


def test_create_stores_the_first_key_and_its_twins_and_will_not_make_it_twice(
    tools, tmp_path, capfd
):
    (tools / "state.json").write_text(json.dumps({"keys": [], "vault": {"secret/ml/pinecone": {"host": "h1"}}, "kv1": [], "databricks": {}}))  # fmt: skip
    plan = tmp_path / "plan.json"
    assert main(["rotate", "plan", "pinecone-api-key", "--phase", "create", f"--organization={ORGANIZATION}", "--project", PROJECT, "--name", NAME, "--store", VAULT, "--store", SCOPE, "--link-names", "--out", str(plan)]) == 0  # fmt: skip
    printed = capfd.readouterr().out
    assert "pinecone-api-key: create\n" in printed and "old_key" not in printed
    approved = printed.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "check", str(plan)]) == 0
    assert "ok       not-already-made [read]\n" in capfd.readouterr().out
    assert held(tools)["keys"] == []  # a check makes nothing
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    out, err = capfd.readouterr()
    stored = held(tools)
    assert [(key["name"], key["roles"]) for key in stored["keys"]] == [(NAME, ["ProjectEditor"])]
    assert stored["vault"]["secret/ml/pinecone"] == {"host": "h1", "api_key": NEW_VALUE, TWIN: NEW_VALUE}  # fmt: skip
    assert stored["databricks"] == {"ml-scope/pinecone-api-key": NEW_VALUE, f"ml-scope/{TWIN}": NEW_VALUE}  # fmt: skip
    for written in (plan, Path(f"{plan}.log")):
        assert NEW_VALUE not in written.read_text()
    assert NEW_VALUE not in printed + out + err
    # Run again, it stops before anything is made: a key of its name is there.
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    assert "failed   not-already-made [read]" in capfd.readouterr().out
    assert len(held(tools)["keys"]) == 1
