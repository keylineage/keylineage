"""LangSmith's recipe, and what it adds to `curl` as keylineage writes it: a header naming the organization, and a list in a body.

The stand-ins (`fake_pinecone.py`) are real programs on the path, so the pipes between them are real. The new
key is a planted string: no test may find it in anything keylineage prints or writes.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from fake_pinecone import (
    LANGSMITH_OLD,
    LANGSMITH_ORG,
    LANGSMITH_ORG_ROLE,
    LANGSMITH_ROLE,
    LANGSMITH_SHORT,
    LANGSMITH_VALUE,
    LANGSMITH_WORKSPACE,
    langsmith_key,
)

from keylineage.cli import main
from keylineage.rotate import http, langsmith, recipes
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import (
    JSON_KEY,
    JSON_VALUE,
    Plan,
    PlanError,
    Step,
    from_document,
)

HERE = {"VAULT_ADDR": "https://vault.example.com:8200"}
VAULT = "vault:[secret]ml/langsmith#api_key"
NAME = "LANGSMITH__PROD__TRACING__V1"
HOST = "https://api.smith.langchain.com"
KEYS = f"{HOST}/api/v1/orgs/current/service-keys"
SHAPE = (
    "curl",
    "--silent",
    "--show-error",
    "--fail",
    "--proto",
    "=https",
    "--max-time",
    "60",
    "--variable",
    "%LANGSMITH_ADMIN_KEY",
    "--expand-header",
    "X-API-Key: {{LANGSMITH_ADMIN_KEY}}",
    "--header",
    f"X-Organization-Id: {LANGSMITH_ORG}",
)
OPTIONS = {
    "organization": LANGSMITH_ORG,
    "old_key": LANGSMITH_OLD,
    "role_id": LANGSMITH_ROLE,
    "org_role_id": LANGSMITH_ORG_ROLE,
    "name": NAME,
}


def plan_for(*specs: str, phase: str = "introduce", **more):
    return recipes.build(
        "langsmith-api-key", phase, OPTIONS | {"store": list(specs or [VAULT])} | more, HERE
    )


def compact(found: object) -> str:
    return json.dumps(found, separators=(",", ":"))


# --- The plan ------------------------------------------------------------------------------------------


def test_introduce_proves_the_old_key_s_scope_and_roles_then_makes_one_with_the_same():
    plan = plan_for(VAULT, "aws-sm:app/langsmith")
    assert [step.id for step in plan.steps] == [
        "vault-secret-there-1",
        "organization",
        "old-key-is-in-the-organization",
        "old-key-generation",
        "old-key-scope",
        "old-key-role",
        "old-key-org-role",
        "not-already-made",
        "create-and-store",
        "new-key-id",
        "copy-to-store-2",
    ]
    steps = {step.id: step for step in plan.steps}
    create = steps["create-and-store"]
    assert create.carries_secret and create.effect == "create"
    # A key of the whole organization: no workspaces, and the old key's roles, named.
    body = {"description": NAME, "role_id": LANGSMITH_ROLE, "org_role_id": LANGSMITH_ORG_ROLE}
    assert create.pipeline[0] == (*SHAPE, "--request", "POST", "--json", compact(body), KEYS)
    assert create.pipeline[1] == JSON_KEY and create.pipeline[-1][:3] == ("vault", "kv", "patch")
    assert [undo.id for undo in create.undo] == ["find-the-new-key", "delete-the-new-key"]
    assert create.undo[0].select == ("", "description", NAME, "id")
    assert create.undo[1].pipeline == ((*SHAPE, "--request", "DELETE", f"{KEYS}/<<orphan_key>>"),)
    assert steps["organization"].pipeline == ((*SHAPE, "--request", "GET", f"{HOST}/api/v1/platform/orgs/current/info"),)  # fmt: skip
    assert steps["organization"].expect == LANGSMITH_ORG
    assert steps["old-key-scope"].select == ("", "id", LANGSMITH_OLD, "access_scope")
    assert steps["old-key-scope"].expect == "organization"
    assert steps["old-key-role"].expect == LANGSMITH_ROLE
    assert steps["old-key-org-role"].expect == LANGSMITH_ORG_ROLE
    assert steps["not-already-made"].select == ("", "description", NAME, "id")
    assert steps["not-already-made"].expect == ""
    assert steps["new-key-id"].capture == "new_key" and steps["new-key-id"].matches == langsmith.ID
    # The first generation: the old key may be described as anything but a generation of this name.
    assert steps["old-key-generation"].matches == "(?!LANGSMITH__PROD__TRACING__V[0-9]+$).*"
    third = {s.id: s for s in plan_for(name="LANGSMITH__PROD__TRACING__V3").steps}
    assert third["old-key-generation"].expect == "LANGSMITH__PROD__TRACING__V2"
    assert "LANGSMITH_ADMIN_KEY" not in json.dumps(dict(plan.inputs))
    assert dict(plan.inputs) == {
        "name": NAME,
        "old_key": LANGSMITH_OLD,
        "org_role": LANGSMITH_ORG_ROLE,
        "organization": LANGSMITH_ORG,
        "region": "us",
        "role": LANGSMITH_ROLE,
        "stores": f"{VAULT}, aws-sm:app/langsmith",
        "vault_address": "https://vault.example.com:8200",
        "vault_namespace": "",
    }
    assert from_document(json.loads(json.dumps(plan.document()))) == plan
    rotate_run.checkable(plan, HERE)


@pytest.mark.parametrize(("region", "host"), [("", "api.smith.langchain.com"), ("us", "api.smith.langchain.com"), ("eu", "eu.api.smith.langchain.com"), ("apac", "apac.api.smith.langchain.com"), ("aws-us", "aws.api.smith.langchain.com"), ("azure-us", "azure.api.smith.langchain.com")])  # fmt: skip
def test_each_region_is_its_own_host_and_a_plan_names_one(region, host):
    plan = plan_for(region=region)
    urls = {
        command[-1].split("/api/")[0]
        for step in plan.steps
        for command in (*step.pipeline, *(c for undo in step.undo for c in undo.pipeline))
        if command[0] == "curl"
    }
    assert urls == {f"https://{host}"}
    assert dict(plan.inputs)["region"] == (region or "us")
    rotate_run.checkable(plan, HERE)


def test_retire_checks_the_new_key_is_there_and_deletes_the_old_one():
    new = "0f0f0f0f-0000-4000-8000-000000000001"
    plan = plan_for(phase="retire", new_key=new)
    assert [step.id for step in plan.steps] == ["organization", "old-key-is-in-the-organization", "new-key-is-there", "delete-the-old-key"]  # fmt: skip
    assert plan.steps[2].select == ("", "id", new, "id") and plan.steps[2].expect == new
    assert plan.steps[-1].pipeline == ((*SHAPE, "--request", "DELETE", f"{KEYS}/{LANGSMITH_OLD}"),)
    assert dict(plan.inputs) == {"new_key": new, "old_key": LANGSMITH_OLD, "organization": LANGSMITH_ORG, "region": "us"}  # fmt: skip
    rotate_run.checkable(plan, HERE)


@pytest.mark.parametrize(
    ("options", "said"),
    [
        ({"phase": "remove"}, "phase must be one of introduce, retire"),
        ({"region": "mars"}, "region must be one of us, eu, apac, aws-us, azure-us"),
        ({"organization": "acme"}, "organization must be the id of the organization the key is in"),
        ({"organization": LANGSMITH_ORG.upper()}, "organization must be the id"),
        ({"organization": ""}, "organization must be the id"),
        ({"old_key": "lsv2_sk_abc"}, "old-key must be the id of the service key being replaced"),
        ({"role_id": ""}, "introduce needs role-id and org-role-id"),
        ({"org_role_id": "Organization Admin"}, "introduce needs role-id and org-role-id"),
        ({"name": "OPENAI__PROD__ADMIN__V1"}, "name must follow the naming policy's schema for langsmith"),
        ({"name": "LANGSMITH__PROD__TRACING"}, "then the key's generation"),
        ({"phase": "retire"}, "retire needs new-key"),
        ({"phase": "retire", "new_key": LANGSMITH_OLD}, "retire needs new-key"),
        ({"store": []}, "give one or more distinct stores"),
    ],
)  # fmt: skip
def test_what_is_not_an_id_a_region_or_a_name_of_the_policy_is_refused(options, said):
    phase = options.pop("phase", "introduce")
    store = options.pop("store", [VAULT])
    with pytest.raises(PlanError, match=re.escape(said)):
        recipes.build("langsmith-api-key", phase, OPTIONS | {"store": store} | options, HERE)
    with pytest.raises(PlanError, match="introduce needs the naming policy"):
        langsmith.plan(
            LANGSMITH_ORG,
            LANGSMITH_OLD,
            stores=[VAULT],
            name=NAME,
            role=LANGSMITH_ROLE,
            org_role=LANGSMITH_ORG_ROLE,
        )


# --- The value, out of LangSmith's answer --------------------------------------------------------------


def sed(command: tuple[str, ...], text: str) -> str:
    return subprocess.run(command, input=text, capture_output=True, text=True, check=True).stdout


@pytest.mark.parametrize("indent", [None, 2])
@pytest.mark.parametrize("first", ["key", "short_key"])
def test_the_filter_takes_the_key_and_never_its_short_key_indented_or_on_one_line(indent, first):
    made = langsmith_key("0f0f0f0f-0000-4000-8000-000000000001", NAME)
    made = {"key": LANGSMITH_VALUE, **made} if first == "key" else {**made, "key": LANGSMITH_VALUE}
    text = json.dumps(made, indent=indent) if indent else compact(made)
    # An answer on one line may end with no newline, and then so does the value: `tr -d` removes any that is there.
    assert sed(JSON_KEY, text).removesuffix("\n") == LANGSMITH_VALUE
    # A listing has a short key and no key: nothing is taken, and an empty value stops the pipe at `grep .`.
    assert sed(JSON_KEY, json.dumps([langsmith_key(LANGSMITH_OLD, "prod")], indent=indent)) == ""
    assert LANGSMITH_SHORT not in sed(JSON_KEY, text)
    # A description a person wrote, quotes and all, is escaped inside its string: it cannot pass for the field.
    tricky = langsmith_key(LANGSMITH_OLD, 'x", "key": "not-the-key')
    assert sed(JSON_KEY, json.dumps(tricky, indent=indent)) == ""
    # OpenAI's filter would take nothing of LangSmith's answer, and LangSmith's nothing of OpenAI's.
    assert sed(JSON_VALUE, text) == ""
    assert sed(JSON_KEY, compact({"id": "key_1", "value": "sk-x"})) == ""


# --- curl, as keylineage writes it for LangSmith ---------------------------------------------------------


def test_the_organization_header_is_sent_to_langsmith_alone_with_a_plain_id():
    get = http.request(
        "langsmith-us", "GET", "/api/v1/platform/orgs/current/info", scope=LANGSMITH_ORG
    )
    assert get == (*SHAPE, "--request", "GET", f"{HOST}/api/v1/platform/orgs/current/info")
    assert http.refusal(get) == "" and http.read_refusal(get) == ""
    for vendor, scope, said in [
        ("langsmith-us", "", "names X-Organization-Id, a UUID"),
        ("langsmith-us", "acme", "names X-Organization-Id, a UUID"),
        ("langsmith-us", LANGSMITH_ORG.upper(), "names X-Organization-Id, a UUID"),
        ("langsmith-us", f"{LANGSMITH_ORG}\r\nX-Other: 1", "names X-Organization-Id, a UUID"),
        ("langsmith-us", f"@{LANGSMITH_ORG}", "names X-Organization-Id, a UUID"),
        ("openai", LANGSMITH_ORG, "a request to api.openai.com names no organization"),
    ]:
        with pytest.raises(ValueError, match=re.escape(said)):
            http.request(vendor, "GET", "/api/v1/platform/orgs/current/info", scope=scope)


def test_a_body_is_plain_strings_and_no_workspaces_so_the_key_is_the_whole_organization_s():
    made = http.request("langsmith-eu", "POST", "/api/v1/orgs/current/service-keys", {"description": NAME}, scope=LANGSMITH_ORG)  # fmt: skip
    assert made[-2:] == (compact({"description": NAME}), "https://eu.api.smith.langchain.com/api/v1/orgs/current/service-keys")  # fmt: skip
    assert http.refusal(made) == ""
    # A list (`workspaces`) is not a plain string: read back, a body that holds one is refused (below).


GET = (*SHAPE, "--request", "GET", f"{HOST}/api/v1/platform/orgs/current/info")
POST = (*SHAPE, "--request", "POST")


@pytest.mark.parametrize(
    "command",
    [
        (*SHAPE[:-2], "--request", "GET", f"{HOST}/api/v1/platform/orgs/current/info"),  # no organization named
        (*SHAPE[:-1], "X-Tenant-Id: " + LANGSMITH_ORG, "--request", "GET", f"{HOST}/api/v1/platform/orgs/current/info"),  # another header
        (*SHAPE[:-1], f"X-Organization-Id: {LANGSMITH_ORG.upper()}", "--request", "GET", f"{HOST}/api/v1/platform/orgs/current/info"),
        (*SHAPE[:-1], f"X-Organization-Id: {LANGSMITH_ORG}x", "--request", "GET", f"{HOST}/api/v1/platform/orgs/current/info"),
        (*SHAPE[:-1], "@/etc/passwd", "--request", "GET", f"{HOST}/api/v1/platform/orgs/current/info"),  # headers from a file
        (*SHAPE, "--header", "X-Other: 1", "--request", "GET", f"{HOST}/api/v1/platform/orgs/current/info"),  # a second header
        (*SHAPE[:-2], "--expand-header", f"X-Organization-Id: {LANGSMITH_ORG}", "--request", "GET", f"{HOST}/api/v1/platform/orgs/current/info"),
        (*SHAPE[:-4], "--header", "X-API-Key: lsv2_sk_literal", *SHAPE[-2:], "--request", "GET", f"{HOST}/api/v1/platform/orgs/current/info"),
        (*SHAPE[:-6], "%OPENAI_ADMIN_KEY", *SHAPE[-5:], "--request", "GET", f"{HOST}/api/v1/platform/orgs/current/info"),  # another variable
        (*SHAPE, "--request", "GET", "https://smith.langchain.com/api/v1/platform/orgs/current/info"),  # the app, not its API
        (*SHAPE, "--request", "GET", "https://api.smith.langchain.com.evil.example.com/api/v1/platform/orgs/current/info"),
        (*SHAPE, "--request", "GET", "http://api.smith.langchain.com/api/v1/platform/orgs/current/info"),
        (*SHAPE, "--request", "GET", "--output", "/tmp/x", f"{HOST}/api/v1/platform/orgs/current/info"),  # writes a file
        (*POST, "--json", compact({"workspaces": [["a"]]}), f"{KEYS}"),  # a list in a list
        (*POST, "--json", compact({"workspaces": ["a", 1]}), f"{KEYS}"),
        (*POST, "--json", compact({"workspaces": []}), f"{KEYS}"),
        (*POST, "--json", compact({"description": NAME, "workspaces": [LANGSMITH_WORKSPACE]}), f"{KEYS}"),  # a list of plain ids, too
        (*POST, "--json", compact({"expires_at": None}), f"{KEYS}"),
        (*POST, "--json", compact({"read_only": False}), f"{KEYS}"),
        (*POST, "--json", compact({"a": {"b": "c"}}), f"{KEYS}"),
        (*POST, "--json", '{"description": "x"}', f"{KEYS}"),  # not as keylineage writes JSON
        (*SHAPE, "--request", "GET", "--json", compact({"workspaces": ["a"]}), f"{KEYS}"),
        (*SHAPE[:-2], "--request", "GET", "https://api.openai.com/v1/organization/projects/p"),  # only every other way round
    ],
)  # fmt: skip
def test_a_curl_command_of_any_other_shape_is_refused(command):
    assert http.refusal(command) != ""
    assert http.read_refusal(command) != ""


def test_an_openai_request_given_langsmith_s_header_is_refused():
    openai = http.request("openai", "GET", "/v1/organization/projects/proj_1")
    sneaked = (*openai[:-3], "--header", f"X-Organization-Id: {LANGSMITH_ORG}", *openai[-3:])
    assert http.refusal(sneaked) == "a request to api.openai.com names no organization"


def test_a_check_sends_only_a_get_to_a_path_the_recipe_reads():
    built = plan_for()
    post = built.steps[8].pipeline[0]
    delete = built.steps[8].undo[1].pipeline[0]
    assert http.refusal(post) == "" and http.refusal(delete) == ""
    assert (
        http.read_refusal(post) == "a POST changes what the vendor holds: a check sends only a GET"
    )
    assert http.read_refusal(delete).startswith("a DELETE changes what the vendor holds")
    other = http.request("langsmith-us", "GET", "/api/v1/orgs/current/members", scope=LANGSMITH_ORG)
    assert (
        http.read_refusal(other)
        == "/api/v1/orgs/current/members is not a path keylineage reads from api.smith.langchain.com"
    )
    doctored = Plan(
        built.recipe,
        built.phase,
        built.inputs,
        (built.steps[0], Step("organization", "Check", "read", (post,)), *built.steps[2:]),
    )
    with pytest.raises(PlanError, match="a check runs reads unapproved"):
        rotate_run.checkable(from_document(doctored.document()), HERE)


# --- The whole change, through real pipes ----------------------------------------------------------------


@pytest.fixture
def tools(tmp_path: Path, monkeypatch) -> Path:
    state = tmp_path / "stores"
    state.mkdir()
    programs = tmp_path / "bin"
    programs.mkdir()
    for name in ("curl", "vault", "databricks"):
        program = programs / name
        program.write_text(f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(Path(__file__).parent)!r})\nimport fake_pinecone\nsys.exit(fake_pinecone.main())\n")  # fmt: skip
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_STORES", str(state))
    monkeypatch.setenv("VAULT_ADDR", HERE["VAULT_ADDR"])
    monkeypatch.setenv("LANGSMITH_ADMIN_KEY", "admin-key-for-the-stand-in")
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    langsmith_state = {"host": "api.smith.langchain.com", "indent": False, "keys": [langsmith_key(LANGSMITH_OLD, "prod")]}  # fmt: skip
    (state / "state.json").write_text(json.dumps({"keys": [], "vault": {"secret/ml/langsmith": {"api_key": "old", "host": "h1"}}, "kv1": [], "databricks": {}, "langsmith": langsmith_state}))  # fmt: skip
    return state


def held(state: Path) -> dict:
    return json.loads((state / "state.json").read_text())


def change(state: Path, **langsmith_state) -> None:
    found = held(state)
    found["langsmith"] |= langsmith_state
    (state / "state.json").write_text(json.dumps(found))


def asked(state: Path) -> list[list[str]]:
    return [
        line
        for line in map(json.loads, (state / "log").read_text().splitlines())
        if line[0] == "curl"
    ]


BASE = ["rotate", "plan", "langsmith-api-key", f"--organization={LANGSMITH_ORG}", "--old-key", LANGSMITH_OLD, "--name", NAME]  # fmt: skip
ROLES = ["--role-id", LANGSMITH_ROLE, "--org-role-id", LANGSMITH_ORG_ROLE]


def planned(capfd, *args: str) -> str:
    assert main([*BASE, *args]) == 0
    return capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")


@pytest.mark.parametrize("indent", [False, True])
def test_introduce_stores_the_new_key_and_retire_deletes_the_old_one(
    tools, tmp_path, capfd, indent
):
    change(tools, indent=indent)
    plan = tmp_path / "plan.json"
    assert main([*BASE, *ROLES, "--store", VAULT, "--store", "databricks:ml/langsmith", "--out", str(plan)]) == 0  # fmt: skip
    printed = capfd.readouterr().out
    approved = printed.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "check", str(plan)]) == 0
    checked = capfd.readouterr().out
    assert "ok       old-key-generation [read]: prod\n" in checked
    assert "ok       old-key-scope [read]: organization\n" in checked
    # A check sends only GETs.
    assert {line[line.index("--request") + 1] for line in asked(tools)} == {"GET"}
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    out, err = capfd.readouterr()
    assert "ok       new-key-id [read]: 0f0f0f0f-0000-4000-8000-000000000001\n" in out
    assert "ok       copy-to-store-2 [write]\n" in out
    stored = held(tools)
    assert stored["vault"]["secret/ml/langsmith"] == {"api_key": LANGSMITH_VALUE, "host": "h1"}
    assert stored["databricks"] == {"ml/langsmith": LANGSMITH_VALUE}
    made = stored["langsmith"]["keys"][1]
    assert (made["description"], made["role_id"], made["org_role_id"], made["access_scope"]) == (NAME, LANGSMITH_ROLE, LANGSMITH_ORG_ROLE, "organization")  # fmt: skip
    for written in (plan, Path(f"{plan}.log")):
        text = written.read_text()
        assert LANGSMITH_VALUE not in text and "admin-key-for-the-stand-in" not in text
    assert LANGSMITH_VALUE not in printed + checked + out + err
    assert not any("admin-key-for-the-stand-in" in " ".join(line) for line in asked(tools))
    # Run again, it stops before anything is made: a key of its name is there.
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    assert "failed   not-already-made [read]" in capfd.readouterr().out
    assert len(held(tools)["langsmith"]["keys"]) == 2

    retire = tmp_path / "retire.json"
    new = "0f0f0f0f-0000-4000-8000-000000000001"
    assert main([*BASE, "--phase", "retire", "--new-key", new, "--out", str(retire)]) == 0
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(retire), "--approve", approved]) == 0
    assert f"ok       new-key-is-there [read]: {new}\n" in capfd.readouterr().out
    assert [key["id"] for key in held(tools)["langsmith"]["keys"]] == [new]


@pytest.mark.parametrize(
    ("options", "keys", "failed"),
    [
        # The old key is a workspace's: a key of the whole organization would be wider.
        ([], [langsmith_key(LANGSMITH_OLD, "prod", [LANGSMITH_WORKSPACE])], "old-key-scope"),
        ([], [langsmith_key(LANGSMITH_OLD, "prod") | {"role_id": "0b0b0b0b-0000-4000-8000-000000000002"}], "old-key-role"),
        ([], [langsmith_key(LANGSMITH_OLD, "prod") | {"org_role_id": None}], "old-key-org-role"),
        ([], [langsmith_key(LANGSMITH_OLD, "LANGSMITH__PROD__TRACING__V4")], "old-key-generation"),
        ([], [langsmith_key("0a0a0a0a-0000-4000-8000-000000000009", "prod")], "old-key-is-in-the-organization"),
        (["--region", "eu"], None, "organization"),  # the organization is in another region
        # The admin key is another organization's: LangSmith refuses a request that names this one.
        (["--organization=0e0e0e0e-0000-4000-8000-000000000002"], None, "organization"),
    ],
)  # fmt: skip
def test_an_old_key_not_as_named_stops_the_plan_before_a_key_is_made(
    tools, tmp_path, capfd, options, keys, failed
):
    if keys is not None:
        change(tools, keys=keys)
    before = held(tools)["langsmith"]["keys"]
    approved = planned(capfd, *ROLES, *options, "--store", VAULT, "--out", str(tmp_path / "p.json"))  # fmt: skip
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    assert f"failed   {failed} [read]" in capfd.readouterr().out
    assert held(tools)["langsmith"]["keys"] == before
    assert {line[line.index("--request") + 1] for line in asked(tools)} == {"GET"}


def test_a_key_made_that_could_not_be_stored_is_deleted_again(tools, tmp_path, capfd):
    (tools / "fail").write_text("vault kv patch")
    approved = planned(capfd, *ROLES, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "ok       create-and-store/undo/find-the-new-key [read]: 0f0f0f0f-0000-4000-8000-000000000001" in out  # fmt: skip
    assert "ok       create-and-store/undo/delete-the-new-key [delete]" in out
    assert [key["id"] for key in held(tools)["langsmith"]["keys"]] == [LANGSMITH_OLD]
    assert LANGSMITH_VALUE not in out + Path(f"{tmp_path / 'p.json'}.log").read_text()


def test_without_the_admin_key_nothing_is_sent_and_the_plan_stops_at_its_first_read(
    tools, tmp_path, capfd, monkeypatch
):
    monkeypatch.delenv("LANGSMITH_ADMIN_KEY")
    planned(capfd, *ROLES, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "check", str(tmp_path / "p.json")]) == 1
    assert "failed   organization [read]" in capfd.readouterr().out
    assert held(tools)["langsmith"]["keys"] == [langsmith_key(LANGSMITH_OLD, "prod")]


def test_two_keys_of_one_description_stop_the_plan_before_a_key_is_made(tools, tmp_path, capfd):
    # Descriptions are not unique in LangSmith: a key found by its description must be the only one.
    twins = [langsmith_key(f"0f0f0f0f-0000-4000-8000-00000000000{n}", NAME) for n in (1, 2)]
    change(tools, keys=[langsmith_key(LANGSMITH_OLD, "prod"), *twins])
    approved = planned(capfd, *ROLES, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    assert (
        "failed   not-already-made [read] (more than one item has that description)"
        in capfd.readouterr().out
    )
    assert len(held(tools)["langsmith"]["keys"]) == 3
    assert {line[line.index("--request") + 1] for line in asked(tools)} == {"GET"}


def test_a_refused_create_makes_nothing_and_stores_nothing(tools, tmp_path, capfd):
    # A 403: the admin key may not make keys, or the organization blocks keys from making keys. curl --fail exits 22.
    (tools / "fail").write_text("--request POST")
    approved = planned(capfd, *ROLES, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "failed   create-and-store [create]" in out
    # The undo looks for a key of the new name, finds none, and so deletes nothing.
    assert "failed   create-and-store/undo/find-the-new-key [read]" in out
    assert "delete-the-new-key" not in out
    assert held(tools)["langsmith"]["keys"] == [langsmith_key(LANGSMITH_OLD, "prod")]
    assert held(tools)["vault"]["secret/ml/langsmith"]["api_key"] == "old"
