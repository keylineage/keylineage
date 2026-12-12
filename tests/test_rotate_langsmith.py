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

from keylineage.cli import build_parser, main
from keylineage.rotate import http, langsmith, recipes
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import (
    JSON_KEY,
    JSON_VALUE,
    ONE_LINE,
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
    "--disable",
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
    "langsmith_role_id": LANGSMITH_ROLE,
    "langsmith_org_role_id": LANGSMITH_ORG_ROLE,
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
        "aws-secret-version-before-1",
        "organization",
        "keys-may-make-keys",
        "old-key-is-in-the-organization",
        "old-key-generation",
        "old-key-scope",
        "old-key-role",
        "old-key-org-role",
        "not-already-made",
        "create-and-store",
        "new-key-id",
        "copy-to-store-2",
        "aws-secret-version-after-1",
    ]
    steps = {step.id: step for step in plan.steps}
    create = steps["create-and-store"]
    assert create.carries_secret and create.effect == "create"
    # A key of the whole organization: no workspaces, and the old key's roles, named.
    body = {"description": NAME, "role_id": LANGSMITH_ROLE, "org_role_id": LANGSMITH_ORG_ROLE}
    assert create.pipeline[0] == (*SHAPE, "--request", "POST", "--json", compact(body), KEYS)
    assert create.pipeline[1:3] == (JSON_KEY, ONE_LINE)
    assert create.pipeline[-1][:3] == ("vault", "kv", "patch")
    assert [undo.id for undo in create.undo] == ["find-the-new-key", "delete-the-new-key"]
    # Found by the name only this plan gives a key: after a create that may have made nothing, it is still asked.
    assert create.undo[0].by_name and not create.undo[0].retry
    # A find by name is a field of schema 1.1: a build that reads only 1.0 refuses the plan rather than misread it.
    assert plan.document()["schema"] == "1.1"
    assert create.undo[0].select == ("", "description", NAME, "id")
    assert create.undo[1].pipeline == ((*SHAPE, "--request", "DELETE", f"{KEYS}/<<orphan_key>>"),)
    assert steps["organization"].pipeline == ((*SHAPE, "--request", "GET", f"{HOST}/api/v1/platform/orgs/current/info"),)  # fmt: skip
    assert steps["organization"].expect == LANGSMITH_ORG
    may = steps["keys-may-make-keys"]
    assert may.pipeline == steps["organization"].pipeline and may.expect == "true"
    assert may.select == ("", "", "", "api_key_creation_from_api_keys_enabled")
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
    plan = plan_for(langsmith_region=region)
    urls = {
        command[-1].split("/api/")[0]
        for step in plan.steps
        for command in (*step.pipeline, *(c for undo in step.undo for c in undo.pipeline))
        if command[0] == "curl"
    }
    assert urls == {f"https://{host}"}
    assert dict(plan.inputs)["region"] == (region or "us")
    rotate_run.checkable(plan, HERE)


def test_retire_checks_both_keys_are_alike_then_deletes_the_old_one():
    new = "0f0f0f0f-0000-4000-8000-000000000001"
    plan = plan_for(phase="retire", new_key=new)
    assert [step.id for step in plan.steps] == [
        "organization",
        "old-key-is-in-the-organization",
        "old-key-generation",
        "old-key-scope",
        "old-key-role",
        "old-key-org-role",
        "new-key-is-there",
        "new-key-name",
        "new-key-scope",
        "new-key-role",
        "new-key-org-role",
        "delete-the-old-key",
    ]
    steps = {step.id: step for step in plan.steps}
    assert steps["new-key-is-there"].select == ("", "id", new, "id")
    assert steps["new-key-is-there"].expect == new
    # The new key is the one introduce made: described by the plan's name, the generation after the old key.
    assert steps["new-key-name"].select == ("", "id", new, "description")
    assert steps["new-key-name"].expect == NAME
    assert steps["old-key-generation"].matches == "(?!LANGSMITH__PROD__TRACING__V[0-9]+$).*"
    third = {s.id: s for s in plan_for(phase="retire", new_key=new, name="LANGSMITH__PROD__TRACING__V3").steps}  # fmt: skip
    assert third["old-key-generation"].expect == "LANGSMITH__PROD__TRACING__V2"
    assert third["new-key-name"].expect == "LANGSMITH__PROD__TRACING__V3"
    # The new key is read from the listing as the old one is, and must have what the old one has.
    for which, key in (("old", LANGSMITH_OLD), ("new", new)):
        assert steps[f"{which}-key-scope"].select == ("", "id", key, "access_scope")
        assert steps[f"{which}-key-scope"].expect == "organization"
        assert steps[f"{which}-key-role"].select == ("", "id", key, "role_id")
        assert steps[f"{which}-key-role"].expect == LANGSMITH_ROLE
        assert steps[f"{which}-key-org-role"].select == ("", "id", key, "org_role_id")
        assert steps[f"{which}-key-org-role"].expect == LANGSMITH_ORG_ROLE
    assert plan.steps[-1].pipeline == ((*SHAPE, "--request", "DELETE", f"{KEYS}/{LANGSMITH_OLD}"),)
    assert plan.document()["schema"] == "1.0"  # no step finds by name or waits
    # Its text promises no time: how long LangSmith takes a deleted service key is not documented.
    assert "minute" not in plan.steps[-1].says
    assert "for service keys how long is not documented" in plan.steps[-1].says
    assert dict(plan.inputs) == {"name": NAME, "new_key": new, "old_key": LANGSMITH_OLD, "org_role": LANGSMITH_ORG_ROLE, "organization": LANGSMITH_ORG, "region": "us", "role": LANGSMITH_ROLE}  # fmt: skip
    rotate_run.checkable(plan, HERE)


def test_the_longest_name_the_policy_allows_builds_both_phases():
    # 128 characters before the generation, the policy's most, then the largest generation a name may have.
    base = f"LANGSMITH__{'I' * 57}__{'R' * 58}"
    assert len(base) == 128
    for number in (1, 999999):
        plan = plan_for(VAULT, "aws-sm:app/langsmith", name=f"{base}__V{number}")
        assert dict(plan.inputs)["name"] == f"{base}__V{number}"
        rotate_run.checkable(plan, HERE)
    plan_for(phase="retire", new_key="0f0f0f0f-0000-4000-8000-000000000001", name=f"{base}__V1")


@pytest.mark.parametrize(
    ("options", "said"),
    [
        ({"phase": "remove"}, "phase must be one of introduce, retire"),
        ({"langsmith_region": "mars"}, "langsmith-region must be one of us, eu, apac, aws-us, azure-us"),
        ({"organization": "acme"}, "organization must be the id of the organization the key is in"),
        ({"organization": LANGSMITH_ORG.upper()}, "organization must be the id"),
        ({"organization": ""}, "organization must be the id"),
        ({"old_key": "lsv2_sk_abc"}, "old-key must be the id of the service key being replaced"),
        ({"langsmith_role_id": ""}, "langsmith-role-id and langsmith-org-role-id must be the ids"),
        ({"langsmith_org_role_id": "Organization Admin"}, "langsmith-role-id and langsmith-org-role-id"),
        ({"langsmith_role_id": LANGSMITH_ROLE.upper()}, "(lower-case UUIDs)"),
        ({"phase": "retire", "new_key": "0f0f0f0f-0000-4000-8000-000000000001", "langsmith_role_id": ""}, "langsmith-role-id"),
        ({"name": "OPENAI__PROD__ADMIN__V1"}, "name must follow the naming policy's schema for langsmith"),
        ({"name": "LANGSMITH__PROD__TRACING"}, "then the key's generation"),
        ({"phase": "retire"}, "retire needs new-key"),
        ({"phase": "retire", "new_key": LANGSMITH_OLD}, "retire needs new-key"),
        # Retire finds the new key by its name too: without one, it has nothing to bind --new-key to.
        ({"phase": "retire", "new_key": "0f0f0f0f-0000-4000-8000-000000000001", "name": ""}, "name must follow the naming policy's schema for langsmith"),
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
    with pytest.raises(PlanError, match="retire needs the naming policy"):
        langsmith.plan(
            LANGSMITH_ORG,
            LANGSMITH_OLD,
            "retire",
            new_key="0f0f0f0f-0000-4000-8000-000000000001",
            name=NAME,
            role=LANGSMITH_ROLE,
            org_role=LANGSMITH_ORG_ROLE,
        )


# --- The value, out of LangSmith's answer --------------------------------------------------------------


def sed(command: tuple[str, ...], text: str) -> str:
    return subprocess.run(command, input=text, capture_output=True, text=True, check=True).stdout


def taken(text: str) -> tuple[int, str]:
    """What the create step's filters pass on of an answer: `JSON_KEY`, then `ONE_LINE`. Its exit code, and its output."""
    found = sed(JSON_KEY, text)
    one = subprocess.run(ONE_LINE, input=found, capture_output=True, text=True)
    return one.returncode, one.stdout


def as_text(found: object, indent: int | None) -> str:
    # An answer on one line may end with no newline, as curl passes on what the server sent.
    return json.dumps(found, indent=indent) if indent else compact(found)


@pytest.mark.parametrize("indent", [None, 2])
@pytest.mark.parametrize("first", ["key", "short_key"])
def test_the_filter_takes_the_key_and_never_its_short_key_indented_or_on_one_line(indent, first):
    made = langsmith_key("0f0f0f0f-0000-4000-8000-000000000001", NAME)
    made = {"key": LANGSMITH_VALUE, **made} if first == "key" else {**made, "key": LANGSMITH_VALUE}
    text = as_text(made, indent)
    assert taken(text) == (0, LANGSMITH_VALUE + "\n")
    assert LANGSMITH_SHORT not in sed(JSON_KEY, text)
    # A listing has a short key and no key: nothing is taken, and the step fails before a store.
    assert taken(as_text([langsmith_key(LANGSMITH_OLD, "prod")], indent)) == (1, "")
    # A description a person wrote, quotes and all, is escaped inside its string: it cannot pass for the field.
    tricky = langsmith_key(LANGSMITH_OLD, 'x", "key": "not-the-key')
    assert taken(as_text(tricky, indent)) == (1, "")
    # OpenAI's filter would take nothing of LangSmith's answer, and LangSmith's nothing of OpenAI's.
    assert sed(JSON_VALUE, text) == ""
    assert sed(JSON_KEY, compact({"id": "key_1", "value": "sk-x"})) == ""


@pytest.mark.parametrize("indent", [None, 2])
@pytest.mark.parametrize("nested", ["before", "after"])
def test_an_answer_with_a_second_key_field_gives_nothing_rather_than_one_of_them(indent, nested):
    # Neither the first match nor the last is sure to be the key: LangSmith writes `key` last, after any nested object.
    inner = {"workspace": {"key": "OTHER"}}
    made = (
        {**inner, "key": LANGSMITH_VALUE}
        if nested == "before"
        else {"key": LANGSMITH_VALUE, **inner}
    )
    assert taken(as_text(made, indent)) == (1, "")


@pytest.mark.parametrize(
    ("text", "result"),
    [
        ('{"key":"lsv2_sk_a\\"b"}', (1, "")),  # an escaped quote: no part of the value is taken
        (
            '{"key" : "lsv2_sk_spaced"}',
            (0, "lsv2_sk_spaced\n"),
        ),  # a space before the colon is still JSON
        ('{"key":{"id":"x"}}', (1, "")),  # an object, not a string
        ("", (1, "")),
    ],
)
def test_the_filter_takes_a_whole_plain_value_or_nothing(text, result):
    assert taken(text) == result


def test_one_line_passes_exactly_one_line_and_prints_nothing_otherwise():
    for text, result in [("a\n", (0, "a\n")), ("a", (0, "a\n")), ("", (1, "")), ("a\nb\n", (1, "")), ("\n\n", (1, ""))]:  # fmt: skip
        one = subprocess.run(ONE_LINE, input=text, capture_output=True, text=True)
        assert (one.returncode, one.stdout) == result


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
    create = next(step for step in built.steps if step.id == "create-and-store")
    post = create.pipeline[0]
    delete = create.undo[1].pipeline[0]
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
    # Since a POST makes a key, and is answered with it, such a plan is not read back at all; were it run, a check
    # would still send no POST.
    with pytest.raises(
        PlanError,
        match="step organization carries no secret, and runs curl POST",
    ):
        from_document(doctored.document())
    with pytest.raises(PlanError, match="a check runs reads unapproved"):
        rotate_run.checkable(doctored, HERE)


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
ROLES = ["--langsmith-role-id", LANGSMITH_ROLE, "--langsmith-org-role-id", LANGSMITH_ORG_ROLE]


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
    assert main([*BASE, *ROLES, "--phase", "retire", "--new-key", new, "--out", str(retire)]) == 0
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(retire), "--approve", approved]) == 0
    out = capfd.readouterr().out
    assert f"ok       new-key-is-there [read]: {new}\n" in out
    assert f"ok       new-key-role [read]: {LANGSMITH_ROLE}\n" in out
    assert [key["id"] for key in held(tools)["langsmith"]["keys"]] == [new]


@pytest.mark.parametrize(
    ("options", "keys", "failed"),
    [
        # The old key is a workspace's: a key of the whole organization would be wider.
        ([], [langsmith_key(LANGSMITH_OLD, "prod", [LANGSMITH_WORKSPACE])], "old-key-scope"),
        ([], [langsmith_key(LANGSMITH_OLD, "prod") | {"role_id": "0b0b0b0b-0000-4000-8000-000000000002"}], "old-key-role"),
        ([], [langsmith_key(LANGSMITH_OLD, "prod") | {"org_role_id": None}], "old-key-org-role"),
        # A key that lists no workspace role (one LangSmith made before roles, say) is not given one it did not have.
        ([], [langsmith_key(LANGSMITH_OLD, "prod") | {"role_id": None}], "old-key-role"),
        ([], [langsmith_key(LANGSMITH_OLD, "LANGSMITH__PROD__TRACING__V4")], "old-key-generation"),
        ([], [langsmith_key("0a0a0a0a-0000-4000-8000-000000000009", "prod")], "old-key-is-in-the-organization"),
        (["--langsmith-region", "eu"], None, "organization"),  # the organization is in another region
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


@pytest.mark.parametrize("unset", ["gone", "empty"])
def test_without_the_admin_key_nothing_is_run_and_the_message_names_langsmith_s_variable(
    tools, tmp_path, capfd, monkeypatch, unset
):
    if unset == "gone":
        monkeypatch.delenv("LANGSMITH_ADMIN_KEY")
    else:
        monkeypatch.setenv("LANGSMITH_ADMIN_KEY", "")
    # OpenAI's variable set changes nothing: each vendor's curl is given its own key only.
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "openai-admin-key-for-the-stand-in")
    approved = planned(capfd, *ROLES, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    for command in (["check"], ["apply", "--approve", approved]):
        assert main(["rotate", command[0], str(tmp_path / "p.json"), *command[1:]]) == 1
        err = capfd.readouterr().err
        assert "LANGSMITH_ADMIN_KEY is not set (or is empty), and the plan's curl sends it" in err
        assert 'run LANGSMITH_ADMIN_KEY="$LANGSMITH_ADMIN_KEY" keylineage' in err
    assert not (tools / "log").exists()  # no program was started: not a store's tool, not curl
    assert held(tools)["langsmith"]["keys"] == [langsmith_key(LANGSMITH_OLD, "prod")]


def test_each_vendor_s_curl_is_given_only_its_own_admin_key(monkeypatch):
    monkeypatch.setenv("LANGSMITH_ADMIN_KEY", "ls")
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "oa")
    langsmith_get = http.request(
        "langsmith-us", "GET", KEYS.removeprefix(HOST), scope=LANGSMITH_ORG
    )
    openai_get = http.request("openai", "GET", "/v1/organization/projects/proj_1")
    given = rotate_run._environment(langsmith_get)
    assert given["LANGSMITH_ADMIN_KEY"] == "ls" and "OPENAI_ADMIN_KEY" not in given
    given = rotate_run._environment(openai_get)
    assert given["OPENAI_ADMIN_KEY"] == "oa" and "LANGSMITH_ADMIN_KEY" not in given
    # No other program a plan runs is given either: sed, awk, a store's tool.
    for command in (JSON_KEY, ONE_LINE, ("vault", "kv", "get", "secret/x")):
        given = rotate_run._environment(command)
        assert "LANGSMITH_ADMIN_KEY" not in given and "OPENAI_ADMIN_KEY" not in given
    assert http.unshared({"LANGSMITH_ADMIN_KEY": "ls", "PATH": "/bin"}) == {"PATH": "/bin"}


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
    # A 403: the admin key may not make keys, the organization blocks keys from making keys, or a workspace role is
    # given a key outside an Enterprise plan. curl --fail exits 22.
    (tools / "fail").write_text("--request POST")
    approved = planned(capfd, *ROLES, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "failed   create-and-store [create]" in out
    # curl failed, so nothing is taken to be made; the find by the key's name looks once, finds none, and says so.
    # The status, the step and that there is nothing to undo; the words after that are run.py's to choose.
    assert "ok       create-and-store/undo/find-the-new-key [read] (nothing to undo" in out
    assert "delete-the-new-key" not in out
    assert held(tools)["langsmith"]["keys"] == [langsmith_key(LANGSMITH_OLD, "prod")]
    assert held(tools)["vault"]["secret/ml/langsmith"]["api_key"] == "old"


NEW = "0f0f0f0f-0000-4000-8000-000000000001"


@pytest.mark.parametrize(
    ("other", "failed"),
    [
        # Another key of the whole organization, with the same roles: only its description tells it apart.
        (
            langsmith_key(NEW, "SOME_OTHER_APP"),
            "new-key-name [read]: SOME_OTHER_APP (expected LANGSMITH__PROD__TRACING__V1)",
        ),
        # Named as the plan names the new key, but a workspace's: not like the old key.
        (
            langsmith_key(NEW, NAME, [LANGSMITH_WORKSPACE]),
            "new-key-scope [read]: workspace (expected organization)",
        ),
        (
            langsmith_key(NEW, NAME) | {"org_role_id": "0c0c0c0c-0000-4000-8000-000000000002"},
            "new-key-org-role [read]",
        ),
    ],
)
def test_retire_with_a_new_key_not_the_one_introduce_made_deletes_nothing(
    tools, tmp_path, capfd, other, failed
):
    # --new-key mistyped, naming another live key: retire stops before the old key is deleted.
    change(tools, keys=[langsmith_key(LANGSMITH_OLD, "prod"), other])
    approved = planned(capfd, *ROLES, "--phase", "retire", "--new-key", NEW, "--out", str(tmp_path / "r.json"))  # fmt: skip
    assert main(["rotate", "apply", str(tmp_path / "r.json"), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "ok       new-key-is-there [read]" in out
    assert f"failed   {failed}" in out
    assert [key["id"] for key in held(tools)["langsmith"]["keys"]] == [LANGSMITH_OLD, NEW]
    assert {line[line.index("--request") + 1] for line in asked(tools)} == {"GET"}


def test_retire_stops_when_the_old_key_is_not_the_generation_before(tools, tmp_path, capfd):
    # The plan names __V3, so the old key must be __V2; it is __V1, and nothing is deleted.
    change(tools, keys=[langsmith_key(LANGSMITH_OLD, NAME), langsmith_key(NEW, "LANGSMITH__PROD__TRACING__V3")])  # fmt: skip
    argv = [*BASE[:-1], "LANGSMITH__PROD__TRACING__V3", *ROLES, "--phase", "retire", "--new-key", NEW, "--out", str(tmp_path / "r.json")]  # fmt: skip
    assert main(argv) == 0
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(tmp_path / "r.json"), "--approve", approved]) == 1
    assert f"failed   old-key-generation [read]: {NAME} (expected LANGSMITH__PROD__TRACING__V2)" in capfd.readouterr().out  # fmt: skip
    assert len(held(tools)["langsmith"]["keys"]) == 2


def test_an_answer_with_a_second_key_field_stores_nothing_and_the_key_made_is_deleted(
    tools, tmp_path, capfd
):
    change(tools, nested=True)
    approved = planned(capfd, *ROLES, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "failed   create-and-store [create]" in out
    assert "ok       create-and-store/undo/delete-the-new-key [delete]" in out
    assert held(tools)["vault"]["secret/ml/langsmith"]["api_key"] == "old"
    assert [key["id"] for key in held(tools)["langsmith"]["keys"]] == [LANGSMITH_OLD]


def test_no_abbreviation_that_named_an_option_names_another_now(capfd):
    # `--org` for --organization (Pinecone's, written with `=`), `--re` for --resource-group: as before LangSmith's options.
    # (`--r` names --rollout-timeout too since kubernetes-sync, with or without them.)
    assert main(["rotate", "plan", "pinecone-api-key", "--project", "pppppppp-0000-0000-0000-000000000001", "--old-key", "aaaaaaaa-0000-0000-0000-000000000001", "--org=-Org_00000000000001", "--name", "PINECONE__PROD__PROJECT_EDITOR__V2", "--store", "aws-sm:app/pinecone"]) == 0  # fmt: skip
    assert "  organization = -Org_00000000000001\n" in capfd.readouterr().out
    assert main(["rotate", "plan", "azure-storage-key", "--re", "rg", "--account", "mlprodstore", "--in-use", "key1", "--store", "azure-kv:kv-prod/a"]) == 0  # fmt: skip
    capfd.readouterr()
    # LangSmith's options share a prefix no other option starts with.
    options = [o for a in plan_parser()._actions for o in a.option_strings if o.startswith("--")]
    langsmith_options = [o for o in options if o.startswith("--la")]
    assert langsmith_options == [
        "--langsmith-region",
        "--langsmith-role-id",
        "--langsmith-org-role-id",
    ]


def plan_parser():
    commands = next(
        a for a in build_parser()._actions if a.__class__.__name__ == "_SubParsersAction"
    )
    rotate = next(
        a
        for a in commands.choices["rotate"]._actions
        if a.__class__.__name__ == "_SubParsersAction"
    )
    return rotate.choices["plan"]


@pytest.mark.parametrize("setting", [False, None, "true"])
def test_an_organization_that_does_not_let_keys_make_keys_stops_introduce_before_a_key_is_made(
    tools, tmp_path, capfd, setting
):
    # Only a JSON true passes: false, a field left out (null here) or the string "true" stop the plan.
    change(tools, keys_make_keys=setting)
    approved = planned(capfd, *ROLES, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    assert "failed   keys-may-make-keys [read]" in capfd.readouterr().out
    assert held(tools)["langsmith"]["keys"] == [langsmith_key(LANGSMITH_OLD, "prod")]
    assert {line[line.index("--request") + 1] for line in asked(tools)} == {"GET"}


PASTED = (LANGSMITH_VALUE, "_".join(("lsv2", "pt", "Pasted0123456789abcdef0123", "0a1b2c3d4e")))


@pytest.mark.parametrize("pasted", PASTED)
@pytest.mark.parametrize(
    "option", ["name", "old_key", "organization", "new_key", "langsmith_role_id"]
)
def test_a_langsmith_key_given_by_mistake_is_refused_and_printed_nowhere(option, pasted):
    # A service key or a personal token pasted where a name or an id goes: refused, and not quoted back.
    phase = "retire" if option == "new_key" else "introduce"
    more = {"new_key": "0f0f0f0f-0000-4000-8000-000000000001"} if phase == "retire" else {}
    with pytest.raises(PlanError) as refused:
        recipes.build("langsmith-api-key", phase, OPTIONS | {"store": [VAULT]} | more | {option: pasted}, HERE)  # fmt: skip
    assert pasted not in str(refused.value)


@pytest.mark.parametrize("pasted", PASTED)
def test_a_langsmith_key_given_as_the_name_is_printed_nowhere(pasted, capfd):
    argv = ["rotate", "plan", "langsmith-api-key", f"--organization={LANGSMITH_ORG}", "--old-key", LANGSMITH_OLD, "--name", pasted]  # fmt: skip
    assert main([*argv, *ROLES, "--store", VAULT]) == 1
    out, err = capfd.readouterr()
    assert pasted not in out + err and "name must follow the naming policy" in err
