"""A repository's GitHub Actions secret as a store a rotation writes: `gh-secret:HOST/OWNER/REPO:NAME`, written and never copied from.

The stand-in for `gh` (`fake_pinecone.py`) is a real program on the path, so the pipes are real; it
reads the value from standard input as gh does with no `--body`. The new key is a planted string,
and no test may find it in anything keylineage prints or writes, or on any command line.
"""

from __future__ import annotations

import dataclasses
import json
import os
import stat
import sys
from pathlib import Path

import pytest
from fake_pinecone import NEW_VALUE, OLD, ORGANIZATION, PROJECT

from keylineage import settings, verify
from keylineage.cli import main
from keylineage.model import SCHEMA
from keylineage.rotate import fanout, guard, recipes, stores
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import PlanError, from_document

SECRET = "gh-secret:github.com/acme/search-api:PINECONE_API_KEY"
VAULT = "vault:[secret]ml/pinecone#api_key"
NAME = "PINECONE__PROD__PROJECT_EDITOR__V1"
# The variables gh takes a token from, as its own docs name them: the code's set is not the test's.
TOKENS = {"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"}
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


def listed(*hosts: str, text: str = "") -> Path:
    """Write keylineage's own settings, listing these GitHub hosts (the tests' `XDG_CONFIG_HOME`, `conftest.py`)."""
    found = settings.path()
    found.parent.mkdir(parents=True, exist_ok=True)
    found.write_text(text or f"[github]\nhosts = {json.dumps(list(hosts))}\n")
    return found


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
    listed("ghe.example.com")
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


# --- Which hosts gh may ask, and what it is given (the security review of #16) ----------------------


@pytest.mark.parametrize(
    "host",
    ["evil.example", "127.0.0.1", "169.254.169.254", "github.com.evil.example", "ghe.example.com"],
)
def test_a_host_only_a_plan_names_is_never_asked(host, tmp_path, capfd):
    listed("ghe.example.com", "other.example.com") if host != "ghe.example.com" else None
    spec = f"gh-secret:{host}/acme/search-api:PINECONE_API_KEY"
    if host in ("127.0.0.1", "169.254.169.254"):
        # Not a host gh --repo takes as one: no letters to it.
        with pytest.raises(PlanError):
            stores.parse(spec)
    else:
        with pytest.raises(
            PlanError,
            match=rf"{host} is not github.com, nor a host listed in keylineage's settings",
        ):
            stores.parse(spec)
    # A plan handed over, with its gh commands pointed there, is refused before any step runs, in a check too.
    made = plan_for(SECRET)
    moved = []
    for step in made.steps:
        pipeline = tuple(
            tuple(word.replace("github.com", host) for word in command) for command in step.pipeline
        )
        moved.append(dataclasses.replace(step, pipeline=pipeline))
    elsewhere = dataclasses.replace(made, steps=tuple(moved))
    assert (
        "is not github.com, nor a host listed in keylineage's settings"
        in rotate_run.github_refusal(elsewhere)
    )
    asked: list[tuple] = []
    for reads_only in (True, False):
        with pytest.raises(PlanError, match="its gh command asks"):
            rotate_run.execute(
                elsewhere, reads_only, run=lambda *a: asked.append(a) or (True, "", "")
            )
    assert asked == []


def test_a_listed_enterprise_host_is_written_and_github_com_needs_no_listing(tmp_path):
    assert settings.github_hosts() == {"github.com"}
    assert rotate_run.github_refusal(plan_for(SECRET)) == ""
    listed("ghe.example.com")
    assert settings.github_hosts() == {"github.com", "ghe.example.com"}
    ghes = plan_for("gh-secret:ghe.example.com/team/search:PINECONE_API_KEY")
    assert rotate_run.github_refusal(ghes) == ""
    # The plan names the host it asks.
    assert "ghe.example.com/team/search holds a secret PINECONE_API_KEY" in ghes.steps[0].says


@pytest.mark.parametrize(
    "text",
    [
        "[github]\nhosts = ['https://ghe.example.com']\n",
        "[github]\nhosts = ['ghe.example.com:8443']\n",
        "[github]\nhosts = 'ghe.example.com'\n",
        "[github]\nhost = ['ghe.example.com']\n",
        "[gitlab]\nhosts = []\n",
        "github = 1\n",
        "[github\n",
    ],
)
def test_settings_not_as_keylineage_reads_them_are_refused(text):
    listed(text=text)
    with pytest.raises(ValueError, match=str(settings.path())):
        settings.github_hosts()


def test_settings_that_cannot_be_read_are_refused(monkeypatch):
    listed().chmod(0)
    with pytest.raises(ValueError, match="could not be read"):
        settings.github_hosts()
    monkeypatch.delenv("XDG_CONFIG_HOME")
    monkeypatch.setenv("HOME", "/nowhere")
    assert settings.path() == Path("/nowhere/.config/keylineage/config.toml")
    assert settings.path({"XDG_CONFIG_HOME": "/x"}) == Path("/x/keylineage/config.toml")


def test_a_copy_at_a_host_the_settings_do_not_list_is_refused_until_listed_or_by_hand():
    ghes = "gh-secret:ghe.example.com/team/search:API_KEY"
    with pytest.raises(PlanError) as refused:
        fanout.stores_of(graph(ghes, VAULT), "pinecone-prod")
    assert str(refused.value).splitlines()[1] == (
        f"  {ghes}: ghe.example.com is not github.com, nor a host listed in keylineage's settings "
        f"([github] hosts in {settings.path()}): a GitHub Enterprise Server host is written to only once listed there"
    )
    assert fanout.stores_of(graph(ghes, VAULT), "pinecone-prod", [ghes]) == ([VAULT], [ghes])
    listed("ghe.example.com")
    assert fanout.stores_of(graph(ghes, VAULT), "pinecone-prod")[0] == [VAULT, ghes]


@pytest.mark.parametrize(
    ("command", "host"),
    [
        (("gh", "api", "--hostname", "a.example", "x"), "a.example"),
        (("gh", "secret", "set", "N", "--repo", "a.example/o/r"), "a.example"),
        (("gh", "api", "--hostname", "a.example", "--repo", "b.example/o/r"), ""),
        (("gh", "secret", "list"), ""),
    ],
)
def test_the_host_a_gh_command_asks(command, host):
    assert stores.github_host(command) == host


def test_github_tokens_are_given_to_gh_alone_and_the_enterprise_ones_only_for_a_listed_host(
    monkeypatch,
):
    for name in TOKENS | {"SSL_CERT_FILE", "SSL_CERT_DIR"}:
        monkeypatch.setenv(name, "planted")
    read = stores.parse(SECRET).described()
    given = rotate_run._environment(read)
    assert {"GH_TOKEN", "GITHUB_TOKEN"} <= set(given)
    assert not {
        "GH_ENTERPRISE_TOKEN",
        "GITHUB_ENTERPRISE_TOKEN",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    } & set(given)
    for other in (
        ("vault", "kv", "get"),
        ("pc", "api-key", "create"),
        ("aws", "sts"),
        ("curl", "--version"),
    ):
        assert not TOKENS & set(rotate_run._environment(other)), other
    ghes = ("gh", "api", "--hostname", "ghe.example.com", "x")
    assert "GH_ENTERPRISE_TOKEN" not in rotate_run._environment(ghes)
    listed("ghe.example.com")
    assert {"GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"} <= set(rotate_run._environment(ghes))
    assert "GH_ENTERPRISE_TOKEN" not in rotate_run._environment(read)
    # A tool that reads a copy back is never given one either.
    seen: list[dict] = []

    def popen(command, **given):
        seen.append(given["env"])
        raise OSError("not run")

    monkeypatch.setattr(verify.subprocess, "Popen", popen)
    verify.piped(
        verify.Read("vault:[s]k#x", ("vault", "kv", "get", "-field=x", "--", "k"), "raw"), b"k"
    )
    assert seen and not TOKENS & set(seen[0])
    asked: list[dict] = []

    def run(command, **given):
        asked.append(given["env"])
        raise OSError("not run")

    monkeypatch.setattr(verify.subprocess, "run", run)
    assert verify.account_reached(verify.Options()) == ""
    assert asked and not TOKENS & set(asked[0])


def test_through_real_pipes_only_gh_is_given_a_github_token(tools, tmp_path, capfd, monkeypatch):
    for name in TOKENS | {"SSL_CERT_FILE"}:
        monkeypatch.setenv(name, "planted")
    start(tools, {"github.com/acme/search-api": {"PINECONE_API_KEY": "old"}})
    plan, approved = planned(tmp_path, capfd, VAULT, SECRET)
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    given = [json.loads(line) for line in (tools / "given").read_text().splitlines()]
    assert {tuple(g) for g in given if g[0] == "gh"} == {("gh", "GH_TOKEN", "GITHUB_TOKEN")}
    assert not any(TOKENS & set(g) for g in given if g[0] != "gh"), given
    assert {g[0] for g in given} == {"gh", "pc", "vault"}


# --- An environment the graph has not listed --------------------------------------------------------


@pytest.mark.parametrize(
    ("attrs", "said"),
    [
        (None, "no probe listed its repository"),
        (
            {"environments": "not-listed"},
            "its repository's environments were not all listed (not-listed)",
        ),
        ({"environments": "names-not-plain"}, "(names-not-plain)"),
        ({}, "(None)"),
    ],
)
def test_a_secret_whose_environments_were_not_all_listed_is_named_over_the_plan(attrs, said):
    document = graph(SECRET, VAULT)
    if attrs is not None:
        document["nodes"].append(
            {"id": "gh-store:github.com/acme/search-api", "kind": "github-store", "attrs": attrs}
        )
    lines = guard.environments_unlisted(document, [VAULT, SECRET, SECRET])
    assert lines[0].startswith("Check that no environment holds the name")
    assert len(lines) == 2 and lines[1].startswith(f"  {SECRET}: ") and said in lines[1]


def test_a_secret_whose_environments_were_all_listed_is_not_named():
    document = graph(SECRET)
    document["nodes"].append(
        {
            "id": "gh-store:github.com/acme/search-api",
            "kind": "github-store",
            "attrs": {"environments": "listed"},
        }
    )
    assert guard.environments_unlisted(document, [SECRET, VAULT]) == []


def test_settings_that_cannot_be_read_stop_a_plan_and_list_no_host(monkeypatch):
    made = plan_for(SECRET)
    listed(text="[github\n")
    with pytest.raises(PlanError, match="not TOML"):
        stores.parse(SECRET)
    with pytest.raises(PlanError, match="not TOML"):
        rotate_run.execute(made, True)
    monkeypatch.setenv("GH_ENTERPRISE_TOKEN", "planted")
    given = rotate_run._environment(("gh", "api", "--hostname", "ghe.example.com", "x"))
    assert "GH_ENTERPRISE_TOKEN" not in given
