"""A repository's GitHub Actions secret as a store a rotation writes: `gh-secret:HOST/OWNER/REPO:NAME`, written and never copied from.

The stand-in for `gh` (`fake_pinecone.py`) is a real program on the path, so the pipes are real; it
reads the value from standard input as gh does with no `--body`. The new key is a planted string,
and no test may find it in anything keylineage prints or writes, or on any command line.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest
from fake_pinecone import NEW_VALUE, OLD, ORGANIZATION, PROJECT

from keylineage.cli import main
from keylineage.model import SCHEMA
from keylineage.rotate import fanout, recipes, stores
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import PlanError, from_document

SECRET = "gh-secret:github.com/acme/search-api:PINECONE_API_KEY"
VAULT = "vault:[secret]ml/pinecone#api_key"
NAME = "PINECONE__PROD__PROJECT_EDITOR__V1"
HERE = {"VAULT_ADDR": "https://vault.example.com:8200"}


def plan_for(*specs: str, phase: str = "introduce", **more):
    options = {
        "organization": ORGANIZATION,
        "project": PROJECT,
        "old_key": OLD,
        "store": list(specs),
        "name": NAME,
        **more,
    }
    return recipes.build("pinecone-api-key", phase, options, HERE)


# --- The store's name and its commands ------------------------------------------------------------


def test_a_repository_s_secret_is_written_from_standard_input_and_never_read_back():
    store = stores.parse(SECRET)
    assert store.github == ("github.com", "acme", "search-api", "PINECONE_API_KEY")
    # No `--body`: gh reads the value from standard input when it cannot prompt.
    assert store.put() == (
        "gh", "secret", "set", "PINECONE_API_KEY", "--repo", "github.com/acme/search-api", "--app", "actions",
    )  # fmt: skip
    assert store.described() == (
        "gh", "api", "--hostname", "github.com", "--method", "GET",
        "repos/acme/search-api/actions/secrets/PINECONE_API_KEY", "--jq", ".name",
    )  # fmt: skip
    with pytest.raises(PlanError, match="GitHub never gives a secret's value back"):
        store.get()
    assert stores.parse("gh-secret:ghe.example.com/team/x.y_z:A1").github[0] == "ghe.example.com"
    assert stores.parse("aws-sm:x").github == ("", "", "", "")


@pytest.mark.parametrize(
    "spec",
    [
        "gh-secret:app:PINECONE_API_KEY",  # a scanned folder, not a repository GitHub knows
        "gh-secret:.:PINECONE_API_KEY",
        "gh-secret:acme/search-api:PINECONE_API_KEY",  # no host
        "gh-secret:localhost/acme/search-api:X",  # a host is a name with a dot
        "gh-secret:GitHub.com/acme/search-api:X",
        "gh-secret:github.com/acme/search-api/x:X",
        "gh-secret:github.com/-acme/search-api:X",  # an option to gh
        "gh-secret:github.com/acme/..:X",
        "gh-secret:github.com/acme/.:X",
        "gh-secret:github.com/acme/search-api:pinecone_api_key",  # as GitHub stores it: in capitals
        "gh-secret:github.com/acme/search-api:GITHUB_TOKEN",  # GitHub's own
        "gh-secret:github.com/acme/search-api:1KEY",
        "gh-secret:github.com/acme/search-api:A-B",
        "gh-secret:github.com/acme/search-api:",
        "gh-secret:github.com/acme/search-api:" + "A" * 256,
    ],
)
def test_a_secret_not_a_repository_s_named_plainly_is_refused(spec):
    with pytest.raises(PlanError, match="a GitHub Actions secret is a repository's"):
        stores.parse(spec)


# --- The plan ---------------------------------------------------------------------------------------


def test_a_plan_reads_that_each_repository_holds_its_secret_before_anything_is_made():
    other = "gh-secret:github.com/acme/web:PINECONE_API_KEY"
    plan = plan_for(VAULT, SECRET, other)
    # After the Vault secret's check: every store is checked before anything is made.
    assert [step.id for step in plan.steps[:3]] == [
        "vault-secret-there-1",
        "github-secret-there-1",
        "github-secret-there-2",
    ]
    first = plan.steps[1]
    assert first.pipeline == (stores.parse(SECRET).described(),)
    assert first.expect == "PINECONE_API_KEY"
    assert first.says == "Check that github.com/acme/search-api holds a secret PINECONE_API_KEY, and that this login may read its name"  # fmt: skip
    # A check runs it unapproved, and a plan read back from its file keeps `gh`.
    rotate_run.checkable(plan, HERE)
    assert from_document(json.loads(json.dumps(plan.document()))).hash == plan.hash
    # Retire writes no store, so it reads none.
    retire = plan_for(SECRET, phase="retire", new_key="aaaaaaaa-0000-0000-0000-000000000002")
    assert not any(step.id.startswith("github-secret-") for step in retire.steps)


def test_a_github_secret_is_never_the_store_others_are_copied_from():
    with pytest.raises(PlanError, match="GitHub never gives a secret's value back"):
        plan_for(SECRET, VAULT)


@pytest.mark.parametrize(
    "change",
    [
        lambda c: (*c[:5], "POST", *c[6:]),
        lambda c: (*c, "-f", "encrypted_value=x"),
        lambda c: (*c[:6], "repos/acme/search-api/actions/secrets", *c[7:]),
        lambda c: (*c[:6], "repos/acme/../x/actions/secrets/PINECONE_API_KEY", *c[7:]),
        lambda c: (*c[:6], "repos/acme/search-api/environments/prod/PINECONE_API_KEY", *c[7:]),
        lambda c: (*c[:6], "repos/acme/search-api/actions/secrets/github_token", *c[7:]),
        lambda c: (*c[:3], "-github.com", *c[4:]),
        lambda c: (*c[:8], "."),
        lambda c: ("gh", "secret", "list", "--repo", "github.com/acme/search-api"),
        lambda c: c[:8],
    ],
)
def test_a_check_runs_only_the_one_gh_read_a_plan_makes(change):
    command = stores.parse(SECRET).described()
    assert rotate_run._unwritten(command, ("", None)) == ""
    assert "a gh read is only of whether a repository holds one secret" in rotate_run._unwritten(
        change(command), ("", None)
    )


def graph(*copies: str, edges: tuple[dict, ...] = ()) -> dict:
    return {
        "$keylineage": "graph",
        "schema": SCHEMA,
        "nodes": [{"id": entry, "kind": "x", "attrs": {}} for entry in copies],
        "edges": [
            *({"src": e, "dst": "credential:pinecone-prod", "kind": "copy-of"} for e in copies),
            *edges,
        ],
        "gaps": [],
    }


def test_a_credential_s_repository_secret_is_written_after_the_stores_it_is_copied_from():
    found = fanout.stores_of(graph(SECRET, "databricks:ml/pinecone", VAULT), "pinecone-prod")
    assert found == ([VAULT, "databricks:ml/pinecone", SECRET], [])
    listed = {"src": SECRET, "dst": "gh-store:github.com/acme/search-api", "kind": "in-store"}
    at_repository = {**listed, "attrs": {"level": "repository"}}
    assert fanout.stores_of(graph(SECRET, VAULT, edges=(at_repository,)), "pinecone-prod")[0] == [
        VAULT,
        SECRET,
    ]


def test_a_secret_an_environment_or_an_organisation_holds_is_replaced_by_hand():
    in_environment = {
        "src": SECRET,
        "dst": "gh-store:github.com/acme/search-api",
        "kind": "in-store",
        "attrs": {"level": "environment production"},
    }
    organisation = "gh-org-secret:github.com/acme:PINECONE_API_KEY"
    with pytest.raises(PlanError) as refused:
        fanout.stores_of(
            graph(SECRET, VAULT, organisation, edges=(in_environment,)), "pinecone-prod"
        )
    assert str(refused.value).splitlines()[1:3] == [
        f"  {organisation}: an organisation's GitHub Actions secret: a write names the repositories it is given to, which a plan does not change",
        f"  {SECRET}: a GitHub Actions secret an environment holds too (environment production): a job there is given that one, which a plan does not write",
    ]


# --- Through real pipes -----------------------------------------------------------------------------


@pytest.fixture
def tools(tmp_path: Path, monkeypatch) -> Path:
    state = tmp_path / "stores"
    state.mkdir()
    programs = tmp_path / "bin"
    programs.mkdir()
    for name in ("pc", "vault", "gh"):
        program = programs / name
        program.write_text(f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(Path(__file__).parent)!r})\nimport fake_pinecone\nsys.exit(fake_pinecone.main())\n")  # fmt: skip
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_STORES", str(state))
    monkeypatch.setenv("VAULT_ADDR", HERE["VAULT_ADDR"])
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    return state


def start(state: Path, github: dict) -> None:
    (state / "state.json").write_text(json.dumps({
        "keys": [{"id": OLD, "name": "prod", "project_id": PROJECT, "roles": ["ProjectEditor"]}],
        "vault": {"secret/ml/pinecone": {"api_key": "old"}}, "kv1": [], "databricks": {},
        "github": github,
    }))  # fmt: skip


def held(state: Path) -> dict:
    return json.loads((state / "state.json").read_text())


def calls(state: Path) -> list[list[str]]:
    return [json.loads(line) for line in (state / "log").read_text().splitlines()]


def planned(tmp_path: Path, capfd, *specs: str) -> tuple[Path, str]:
    plan = tmp_path / "plan.json"
    given = [word for spec in specs for word in ("--store", spec)]
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", NAME, *given, "--out", str(plan)]) == 0  # fmt: skip
    return plan, capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")


def test_introduce_copies_the_new_key_into_a_repository_s_secret_and_nothing_else_holds_it(
    tools, tmp_path, capfd
):
    start(tools, {"github.com/acme/search-api": {"PINECONE_API_KEY": "old", "OTHER": "kept"}})
    plan, approved = planned(tmp_path, capfd, VAULT, SECRET)
    assert main(["rotate", "check", str(plan)]) == 0
    checked = capfd.readouterr().out
    assert "ok       github-secret-there-1 [read]: PINECONE_API_KEY\n" in checked
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    out, err = capfd.readouterr()
    assert "ok       copy-to-store-2 [write]\n" in out
    assert held(tools)["github"]["github.com/acme/search-api"] == {"PINECONE_API_KEY": NEW_VALUE, "OTHER": "kept"}  # fmt: skip
    written = [c for c in calls(tools) if c[:3] == ["gh", "secret", "set"]]
    assert written == [["gh", "secret", "set", "PINECONE_API_KEY", "--repo", "github.com/acme/search-api", "--app", "actions"]]  # fmt: skip
    # Nowhere but the stores: not on a command line, not in the plan, its log, or anything printed.
    assert NEW_VALUE not in (tools / "log").read_text()
    for path in (plan, Path(f"{plan}.log")):
        assert NEW_VALUE not in path.read_text()
    assert NEW_VALUE not in checked + out + err


def test_a_repository_s_secret_alone_is_written_from_the_tool_that_makes_the_key(
    tools, tmp_path, capfd
):
    start(tools, {"github.com/acme/search-api": {"PINECONE_API_KEY": "old"}})
    plan, approved = planned(tmp_path, capfd, SECRET)
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    capfd.readouterr()
    assert held(tools)["github"]["github.com/acme/search-api"]["PINECONE_API_KEY"] == NEW_VALUE


@pytest.mark.parametrize(
    "github",
    [
        {},  # no such repository, or one this login may not read the secrets of
        {"github.com/acme/search-api": {}},  # it holds no such secret: a write would make one
    ],
)
def test_a_secret_the_repository_does_not_hold_stops_the_plan_before_a_key_is_made(
    tools, tmp_path, capfd, github
):
    start(tools, github)
    plan, approved = planned(tmp_path, capfd, SECRET)
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    assert "failed   github-secret-there-1 [read]" in capfd.readouterr().out
    assert not any(c[:3] == ["pc", "api-key", "create"] for c in calls(tools))
    assert held(tools)["github"] == github


def test_a_key_made_that_could_not_be_written_to_a_repository_s_secret_is_deleted_again(
    tools, tmp_path, capfd
):
    start(tools, {"github.com/acme/search-api": {"PINECONE_API_KEY": "old"}})
    (tools / "fail").write_text("gh secret set")
    plan, approved = planned(tmp_path, capfd, SECRET)
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    assert "ok       create-and-store/undo/delete-the-new-key [delete]" in capfd.readouterr().out
    assert [key["id"] for key in held(tools)["keys"]] == [OLD]
    assert held(tools)["github"]["github.com/acme/search-api"]["PINECONE_API_KEY"] == "old"
