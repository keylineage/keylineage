"""Datadog's recipe, and what it adds to `curl` as keylineage writes it: two keys on every request, a body that wraps
its fields, a page size in the query, and a field inside the listing's objects.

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
from fake_pinecone import DATADOG_LISTING, DATADOG_OLD, DATADOG_VALUE, datadog_key

from keylineage.cli import build_parser, main
from keylineage.rotate import datadog, http, recipes
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import (
    JSON_KEY,
    ONE_LINE,
    Plan,
    PlanError,
    Step,
    choose,
    from_document,
)

HERE = {"VAULT_ADDR": "https://vault.example.com:8200"}
VAULT = "vault:[secret]ml/datadog#api_key"
NAME = "DATADOG__PROD__AGENT__V2"
HOST = "https://api.datadoghq.com"
KEYS = f"{HOST}/api/v2/api_keys"
LISTING = f"{HOST}{DATADOG_LISTING}"
NEW = "0f0f0f0f-0000-4000-8000-000000000001"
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
    "%DATADOG_ADMIN_API_KEY",
    "--expand-header",
    "DD-API-KEY: {{DATADOG_ADMIN_API_KEY}}",
    "--variable",
    "%DATADOG_ADMIN_APP_KEY",
    "--expand-header",
    "DD-APPLICATION-KEY: {{DATADOG_ADMIN_APP_KEY}}",
)
OPTIONS = {"old_key": DATADOG_OLD, "name": NAME, "dd_remote_config": "true"}


def plan_for(*specs: str, phase: str = "introduce", **more):
    return recipes.build(
        "datadog-api-key", phase, OPTIONS | {"store": list(specs or [VAULT])} | more, HERE
    )


def compact(found: object) -> str:
    return json.dumps(found, separators=(",", ":"))


def body(name: str = NAME, remote_config: bool = True) -> str:
    return compact(
        {
            "data": {
                "type": "api_keys",
                "attributes": {"name": name, "remote_config_read_enabled": remote_config},
            }
        }
    )


# --- The plan ------------------------------------------------------------------------------------------


def test_introduce_proves_the_old_key_then_makes_one_named_by_the_policy_serving_as_it_does():
    plan = plan_for(VAULT, "aws-sm:app/datadog")
    assert [step.id for step in plan.steps] == [
        "vault-secret-there-1",
        "keys-on-one-page",
        "old-key-is-in-the-organization",
        "old-key-generation",
        "old-key-remote-config",
        "not-already-made",
        "create-and-store",
        "new-key-id",
        "copy-to-store-2",
    ]
    steps = {step.id: step for step in plan.steps}
    create = steps["create-and-store"]
    assert create.carries_secret and create.effect == "create"
    assert create.pipeline[0] == (*SHAPE, "--request", "POST", "--json", body(), KEYS)
    assert create.pipeline[1:3] == (JSON_KEY, ONE_LINE)
    assert create.pipeline[-1][:3] == ("vault", "kv", "patch")
    assert [undo.id for undo in create.undo] == ["find-the-new-key", "delete-the-new-key"]
    # Found by the name only this plan gives a key, inside each listed key's attributes.
    assert create.undo[0].by_name and not create.undo[0].retry
    assert create.undo[0].select == ("data", "attributes.name", NAME, "id")
    assert plan.document()["schema"] == "1.1"
    assert create.undo[1].pipeline == ((*SHAPE, "--request", "DELETE", f"{KEYS}/<<orphan_key>>"),)
    # Every read is of the listing, a page of 100: never of one key, whose answer holds its value.
    reads = [s for s in plan.steps if s.effect == "read" and s.pipeline[0][0] == "curl"]
    assert {s.pipeline for s in reads} == {((*SHAPE, "--request", "GET", LISTING),)}
    page = steps["keys-on-one-page"]
    assert page.select == ("", "", "", "meta.page.total_filtered_count")
    assert page.matches == datadog.ONE_PAGE
    assert steps["old-key-is-in-the-organization"].select == ("data", "id", DATADOG_OLD, "id")
    assert steps["old-key-is-in-the-organization"].expect == DATADOG_OLD
    assert steps["old-key-generation"].select == ("data", "id", DATADOG_OLD, "attributes.name")
    assert steps["old-key-generation"].expect == "DATADOG__PROD__AGENT__V1"
    remote = steps["old-key-remote-config"]
    assert remote.select == ("data", "id", DATADOG_OLD, "attributes.remote_config_read_enabled")
    assert remote.expect == "true"
    assert steps["not-already-made"].select == ("data", "attributes.name", NAME, "id")
    assert steps["not-already-made"].expect == ""
    assert steps["new-key-id"].capture == "new_key" and steps["new-key-id"].matches == datadog.ID
    first = {s.id: s for s in plan_for(name="DATADOG__PROD__AGENT__V1").steps}
    assert first["old-key-generation"].matches == "(?!DATADOG__PROD__AGENT__V[0-9]+$).*"
    assert "DATADOG_ADMIN" not in json.dumps(dict(plan.inputs))
    assert dict(plan.inputs) == {
        "name": NAME,
        "old_key": DATADOG_OLD,
        "remote_config": "true",
        "site": "datadoghq.com",
        "stores": f"{VAULT}, aws-sm:app/datadog",
        "vault_address": "https://vault.example.com:8200",
        "vault_namespace": "",
    }
    assert from_document(json.loads(json.dumps(plan.document()))) == plan
    rotate_run.checkable(plan, HERE)


def test_a_key_that_does_not_serve_remote_configuration_is_made_so_too():
    plan = plan_for(dd_remote_config="false")
    steps = {step.id: step for step in plan.steps}
    assert steps["create-and-store"].pipeline[0][-2] == body(remote_config=False)
    assert steps["old-key-remote-config"].expect == "false"
    assert "does not serve Remote Configuration" in steps["old-key-remote-config"].says


@pytest.mark.parametrize(("site", "host"), [("", "api.datadoghq.com"), ("datadoghq.com", "api.datadoghq.com"), ("us3.datadoghq.com", "api.us3.datadoghq.com"), ("us5.datadoghq.com", "api.us5.datadoghq.com"), ("datadoghq.eu", "api.datadoghq.eu"), ("ap1.datadoghq.com", "api.ap1.datadoghq.com"), ("ap2.datadoghq.com", "api.ap2.datadoghq.com"), ("uk1.datadoghq.com", "api.uk1.datadoghq.com"), ("ddog-gov.com", "api.ddog-gov.com"), ("us2.ddog-gov.com", "api.us2.ddog-gov.com")])  # fmt: skip
def test_each_site_is_its_own_host_and_a_plan_names_one(site, host):
    plan = plan_for(dd_site=site)
    urls = {
        command[-1].split("/api/")[0]
        for step in plan.steps
        for command in (*step.pipeline, *(c for undo in step.undo for c in undo.pipeline))
        if command[0] == "curl"
    }
    assert urls == {f"https://{host}"}
    assert dict(plan.inputs)["site"] == (site or "datadoghq.com")
    rotate_run.checkable(plan, HERE)


def test_retire_checks_the_new_key_is_the_one_introduce_made_then_deletes_the_old_one():
    plan = plan_for(phase="retire", new_key=NEW)
    assert [step.id for step in plan.steps] == [
        "keys-on-one-page",
        "old-key-is-in-the-organization",
        "old-key-generation",
        "old-key-remote-config",
        "new-key-is-there",
        "new-key-name",
        "new-key-remote-config",
        "delete-the-old-key",
    ]
    steps = {step.id: step for step in plan.steps}
    assert steps["new-key-is-there"].select == ("data", "id", NEW, "id")
    assert steps["new-key-name"].select == ("data", "id", NEW, "attributes.name")
    assert steps["new-key-name"].expect == NAME
    for which, key in (("old", DATADOG_OLD), ("new", NEW)):
        assert steps[f"{which}-key-remote-config"].select == ("data", "id", key, "attributes.remote_config_read_enabled")  # fmt: skip
        assert steps[f"{which}-key-remote-config"].expect == "true"
    assert plan.steps[-1].pipeline == ((*SHAPE, "--request", "DELETE", f"{KEYS}/{DATADOG_OLD}"),)
    assert "in a few seconds. This cannot be undone" in plan.steps[-1].says
    assert plan.document()["schema"] == "1.0"  # no step finds by name or waits
    assert dict(plan.inputs) == {"name": NAME, "new_key": NEW, "old_key": DATADOG_OLD, "remote_config": "true", "site": "datadoghq.com"}  # fmt: skip
    rotate_run.checkable(plan, HERE)


def test_the_longest_name_the_policy_allows_builds_both_phases():
    base = f"DATADOG__{'I' * 59}__{'R' * 58}"
    assert len(base) == 128
    for number in (1, 999999):
        plan = plan_for(VAULT, "aws-sm:app/datadog", name=f"{base}__V{number}")
        assert dict(plan.inputs)["name"] == f"{base}__V{number}"
        rotate_run.checkable(plan, HERE)
    plan_for(phase="retire", new_key=NEW, name=f"{base}__V1")


@pytest.mark.parametrize(
    ("options", "said"),
    [
        ({"phase": "remove"}, "phase must be one of introduce, retire"),
        ({"dd_site": "app.datadoghq.com"}, "dd-site must be one of datadoghq.com, us3.datadoghq.com"),
        ({"dd_site": "datadoghq.com.evil.example.com"}, "dd-site must be one of"),
        ({"old_key": DATADOG_VALUE}, "old-key must be the id of the API key being replaced"),
        ({"old_key": DATADOG_OLD.upper()}, "(a lower-case UUID)"),
        ({"old_key": ""}, "old-key must be the id"),
        ({"dd_remote_config": ""}, "dd-remote-config must be true or false"),
        ({"dd_remote_config": "True"}, "dd-remote-config must be true or false"),
        ({"dd_remote_config": "yes"}, "dd-remote-config must be true or false"),
        ({"phase": "retire", "new_key": NEW, "dd_remote_config": ""}, "dd-remote-config"),
        ({"name": "LANGSMITH__PROD__TRACING__V1"}, "name must follow the naming policy's schema for datadog"),
        ({"name": "DATADOG__PROD__AGENT"}, "then the key's generation"),
        ({"phase": "retire"}, "retire needs new-key"),
        ({"phase": "retire", "new_key": DATADOG_OLD}, "retire needs new-key"),
        ({"phase": "retire", "new_key": NEW, "name": ""}, "name must follow the naming policy's schema for datadog"),
        ({"store": []}, "give one or more distinct stores"),
    ],
)  # fmt: skip
def test_what_is_not_an_id_a_site_a_flag_or_a_name_of_the_policy_is_refused(options, said):
    phase = options.pop("phase", "introduce")
    store = options.pop("store", [VAULT])
    with pytest.raises(PlanError, match=re.escape(said)):
        recipes.build("datadog-api-key", phase, OPTIONS | {"store": store} | options, HERE)


@pytest.mark.parametrize("phase", ["introduce", "retire"])
def test_either_phase_needs_the_naming_policy(phase):
    with pytest.raises(PlanError, match=f"{phase} needs the naming policy"):
        datadog.plan(DATADOG_OLD, phase, [VAULT], NEW, NAME, remote_config="true")


# --- The value, out of Datadog's answer -----------------------------------------------------------------


def taken(text: str) -> tuple[int, str]:
    """What the create step's filters pass on of an answer: `JSON_KEY`, then `ONE_LINE`. Its exit code, and its output."""
    found = subprocess.run(JSON_KEY, input=text, capture_output=True, text=True, check=True).stdout
    one = subprocess.run(ONE_LINE, input=found, capture_output=True, text=True)
    return one.returncode, one.stdout


def made(**more) -> dict:
    key = datadog_key(NEW, NAME)
    return {"data": {**key, "attributes": {**key["attributes"], "key": DATADOG_VALUE}, **more}}


@pytest.mark.parametrize("indent", [None, 2])
def test_the_filter_takes_the_key_from_inside_the_answer_s_attributes_and_never_its_last_four(
    indent,
):
    text = json.dumps(made(), indent=indent) if indent else compact(made())
    assert taken(text) == (0, DATADOG_VALUE + "\n")
    # A listing has `last4` and no key: nothing is taken, and the step fails before a store.
    assert taken(compact({"data": [datadog_key(DATADOG_OLD, "prod")]})) == (1, "")
    # `"type":"api_keys"` holds `key` only inside another word: it is not the field.
    assert '"type":"api_keys"' in compact(made())
    # A name a person wrote, quotes and all, is escaped inside its string: it cannot pass for the field.
    tricky = datadog_key(DATADOG_OLD, 'x", "key": "not-the-key')
    assert taken(compact({"data": tricky})) == (1, "")


def test_an_answer_with_a_second_key_field_gives_nothing_rather_than_one_of_them():
    second = {"relationships": {"created_by": {"data": {"key": "OTHER"}}}}
    assert taken(compact(made(**second))) == (1, "")


# --- curl, as keylineage writes it for Datadog ------------------------------------------------------------


def test_both_keys_are_sent_each_from_its_own_variable_and_only_to_datadog():
    get = http.request("datadog-eu1", "GET", "/api/v2/api_keys?page%5Bsize%5D=100")
    assert get == (*SHAPE, "--request", "GET", "https://api.datadoghq.eu/api/v2/api_keys?page%5Bsize%5D=100")  # fmt: skip
    assert http.refusal(get) == "" and http.read_refusal(get) == ""
    # One key vendors are written as they were: one variable, one header.
    openai = http.request("openai", "GET", "/v1/organization/projects/proj_1")
    assert openai.count("--variable") == 1 and "DD-API-KEY" not in " ".join(openai)
    assert {"DATADOG_ADMIN_API_KEY", "DATADOG_ADMIN_APP_KEY"} <= http.ADMIN_KEYS


def test_a_body_wrapped_in_objects_and_a_boolean_is_sent_to_datadog_alone():
    sent = json.loads(body())
    assert http.refusal(http.request("datadog-us1", "POST", "/api/v2/api_keys", sent)) == ""
    # Read back, a flat vendor's command with such a body is refused by its rebuild, with the reason.
    langsmith = http.request("langsmith-us", "POST", "/api/v1/orgs/current/service-keys", {"description": NAME}, scope="0e0e0e0e-0000-4000-8000-000000000001")  # fmt: skip
    wrapped = (*langsmith[:-2], compact({"data": {"description": NAME}}), langsmith[-1])
    assert http.refusal(wrapped) == "a POST, and only a POST, has a body of plain strings"
    for vendor in ("openai", "langsmith-us"):
        scope = "0e0e0e0e-0000-4000-8000-000000000001" if vendor.startswith("langsmith") else ""
        for flat in ({"data": {"name": NAME}}, {"name": NAME, "read_only": True}):
            with pytest.raises(ValueError, match="a POST, and only a POST, has a body of plain strings"):  # fmt: skip
                http.request(vendor, "POST", "/v1/x", flat, scope=scope)
    # Four objects deep is one too many, as is a list, a number or null, at any depth.
    for deep in (
        {"a": {"b": {"c": {"d": "e"}}}},
        {"data": {"attributes": {"scopes": ["api_keys_read"]}}},
        {"data": {"attributes": {"n": 1}}},
        {"data": {"attributes": {"n": None}}},
        {"data": {"attributes": {"name": "x y\nz"}}},
        {"data": {"bad key!": "x"}},
    ):
        with pytest.raises(
            ValueError, match="a POST, and only a POST, has a body of plain strings"
        ):
            http.request("datadog-us1", "POST", "/api/v2/api_keys", deep)


POST = (*SHAPE, "--request", "POST")


@pytest.mark.parametrize(
    "command",
    [
        (*SHAPE[:-4], "--request", "GET", LISTING),  # no application key
        (*SHAPE[:9], *SHAPE[13:], *SHAPE[9:13], "--request", "GET", LISTING),  # the keys the other way round
        (*SHAPE, "--header", "DD-API-KEY: 0123456789abcdef0123456789abcdef", "--request", "GET", LISTING),
        (*SHAPE[:-1], "DD-APPLICATION-KEY: literal", "--request", "GET", LISTING),
        (*SHAPE[:-3], "%LANGSMITH_ADMIN_KEY", *SHAPE[-2:], "--request", "GET", LISTING),  # another variable
        (*SHAPE, "--request", "GET", f"{HOST}/api/v2/api_keys?page[size]=100"),  # curl reads a bare [ as a pattern
        (*SHAPE, "--request", "GET", f"{HOST}/api/v2/api_keys?page%5Bsize%5D=100%26x"),
        (*SHAPE, "--request", "GET", f"{HOST}/api/v2/api_keys?page%2Fsize=100"),
        (*SHAPE, "--request", "GET", f"{HOST}/api/v2/api_keys?page%5B%5D=100"),
        (*SHAPE, "--request", "GET", "https://app.datadoghq.com/api/v2/api_keys?page%5Bsize%5D=100"),  # the app, not its API
        (*SHAPE, "--request", "GET", "https://api.datadoghq.com.evil.example.com/api/v2/api_keys"),
        (*SHAPE, "--request", "GET", "http://api.datadoghq.com/api/v2/api_keys"),
        (*POST, "--json", compact({"data": {"attributes": {"scopes": ["x"]}}}), KEYS),
        (*POST, "--json", compact({"data": {"attributes": {"enabled": None}}}), KEYS),
        (*POST, "--json", compact({"a": {"b": {"c": {"d": "e"}}}}), KEYS),
        (*POST, "--json", '{"data": {"type": "api_keys"}}', KEYS),  # not as keylineage writes JSON
        (*SHAPE, "--request", "GET", "--json", compact({"data": {}}), KEYS),
    ],
)  # fmt: skip
def test_a_curl_command_of_any_other_shape_is_refused(command):
    assert http.refusal(command) != ""
    assert http.read_refusal(command) != ""


def test_a_check_reads_only_the_listing_never_one_key_whose_answer_holds_its_value():
    built = plan_for()
    create = next(step for step in built.steps if step.id == "create-and-store")
    post, delete = create.pipeline[0], create.undo[1].pipeline[0]
    assert http.refusal(post) == "" and http.refusal(delete) == ""
    assert (
        http.read_refusal(post) == "a POST changes what the vendor holds: a check sends only a GET"
    )
    assert http.read_refusal(delete).startswith("a DELETE changes what the vendor holds")
    # Datadog's read of one key gives its value (`FullAPIKey`): it is a request keylineage writes, never a read.
    one = http.request("datadog-us1", "GET", f"/api/v2/api_keys/{DATADOG_OLD}")
    assert http.refusal(one) == ""
    assert http.read_refusal(one) == f"/api/v2/api_keys/{DATADOG_OLD} is not a path keylineage reads from api.datadoghq.com"  # fmt: skip
    for other in ("/api/v2/api_keys", "/api/v2/api_keys?page%5Bsize%5D=10", "/api/v2/application_keys"):  # fmt: skip
        assert "is not a path keylineage reads" in http.read_refusal(http.request("datadog-us1", "GET", other))  # fmt: skip
    doctored = Plan(
        built.recipe,
        built.phase,
        built.inputs,
        (built.steps[0], Step("keys-on-one-page", "Check", "read", (one,)), *built.steps[2:]),
    )
    with pytest.raises(PlanError, match="a check runs reads unapproved"):
        rotate_run.checkable(from_document(doctored.document()), HERE)


def test_a_field_inside_the_listing_s_objects_is_chosen_and_taken():
    listing = compact(
        {
            "data": [datadog_key(DATADOG_OLD, "prod"), datadog_key(NEW, NAME, False)],
            "meta": {"page": {"total_filtered_count": 2}},
        }
    )
    assert choose(listing, ("data", "attributes.name", NAME, "id")) == NEW
    assert choose(listing, ("data", "id", NEW, "attributes.name")) == NAME
    assert choose(listing, ("data", "id", NEW, "attributes.remote_config_read_enabled"), flag=True) == "false"  # fmt: skip
    assert choose(listing, ("", "", "", "meta.page.total_filtered_count")) == "2"
    assert choose(listing, ("data", "attributes.name", "NOBODY", "id")) == ""
    # A field missing at any depth is no value; an object or a list is no value either.
    with pytest.raises(PlanError, match=re.escape("the output has no attributes.nothing")):
        choose(listing, ("data", "id", NEW, "attributes.nothing"))
    with pytest.raises(PlanError, match="the output has no attributes"):
        choose(listing, ("data", "id", NEW, "attributes"))
    with pytest.raises(PlanError, match=re.escape("the output has no id.inner")):
        choose(listing, ("data", "id", NEW, "id.inner"))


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
    monkeypatch.setenv("DATADOG_ADMIN_API_KEY", "api-key-for-the-stand-in")
    monkeypatch.setenv("DATADOG_ADMIN_APP_KEY", "app-key-for-the-stand-in")
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    datadog_state = {"host": "api.datadoghq.com", "keys": [datadog_key(DATADOG_OLD, "DATADOG__PROD__AGENT__V1")]}  # fmt: skip
    (state / "state.json").write_text(json.dumps({"keys": [], "vault": {"secret/ml/datadog": {"api_key": "old", "site": "datadoghq.com"}}, "kv1": [], "databricks": {}, "datadog": datadog_state}))  # fmt: skip
    return state


def held(state: Path) -> dict:
    return json.loads((state / "state.json").read_text())


def change(state: Path, **datadog_state) -> None:
    found = held(state)
    found["datadog"] |= datadog_state
    (state / "state.json").write_text(json.dumps(found))


def asked(state: Path) -> list[list[str]]:
    return [
        line
        for line in map(json.loads, (state / "log").read_text().splitlines())
        if line[0] == "curl"
    ]


def methods(state: Path) -> set[str]:
    return {line[line.index("--request") + 1] for line in asked(state)}


BASE = ["rotate", "plan", "datadog-api-key", "--old-key", DATADOG_OLD, "--name", NAME, "--dd-remote-config", "true"]  # fmt: skip
SECRETS = ("api-key-for-the-stand-in", "app-key-for-the-stand-in", DATADOG_VALUE)


def planned(capfd, *args: str) -> str:
    assert main([*BASE, *args]) == 0
    return capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")


def test_introduce_stores_the_new_key_and_retire_deletes_the_old_one(tools, tmp_path, capfd):
    # Fifteen keys, the old one past the first ten: Datadog's page unless asked for more.
    others = [datadog_key(f"0b0b0b0b-0000-4000-8000-{n:012d}", f"OTHER_{n}") for n in range(14)]
    change(tools, keys=[*others, datadog_key(DATADOG_OLD, "DATADOG__PROD__AGENT__V1")])
    plan = tmp_path / "plan.json"
    assert main([*BASE, "--store", VAULT, "--store", "databricks:ml/datadog", "--out", str(plan)]) == 0  # fmt: skip
    printed = capfd.readouterr().out
    approved = printed.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "check", str(plan)]) == 0
    checked = capfd.readouterr().out
    assert "ok       keys-on-one-page [read]: 15\n" in checked
    assert "ok       old-key-generation [read]: DATADOG__PROD__AGENT__V1\n" in checked
    assert "ok       old-key-remote-config [read]: true\n" in checked
    assert methods(tools) == {"GET"}  # a check sends only GETs
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    out, err = capfd.readouterr()
    new = "0f0f0f0f-0000-4000-8000-000000000015"
    assert f"ok       new-key-id [read]: {new}\n" in out
    assert "ok       copy-to-store-2 [write]\n" in out
    stored = held(tools)
    assert stored["vault"]["secret/ml/datadog"] == {"api_key": DATADOG_VALUE, "site": "datadoghq.com"}  # fmt: skip
    assert stored["databricks"] == {"ml/datadog": DATADOG_VALUE}
    made = stored["datadog"]["keys"][-1]
    assert (made["id"], made["attributes"]["name"], made["attributes"]["remote_config_read_enabled"]) == (new, NAME, True)  # fmt: skip
    for written in (plan, Path(f"{plan}.log")):
        assert not any(secret in written.read_text() for secret in SECRETS)
    assert not any(secret in printed + checked + out + err for secret in SECRETS)
    assert not any(secret in " ".join(line) for line in asked(tools) for secret in SECRETS[:2])
    # Run again, it stops before anything is made: a key of its name is there.
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    assert "failed   not-already-made [read]" in capfd.readouterr().out
    assert len(held(tools)["datadog"]["keys"]) == 16

    retire = tmp_path / "retire.json"
    assert main([*BASE, "--phase", "retire", "--new-key", new, "--out", str(retire)]) == 0
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(retire), "--approve", approved]) == 0
    out = capfd.readouterr().out
    assert f"ok       new-key-is-there [read]: {new}\n" in out
    assert "ok       new-key-remote-config [read]: true\n" in out
    assert [key["id"] for key in held(tools)["datadog"]["keys"]] == [*(k["id"] for k in others), new]  # fmt: skip


def old(name: str = "DATADOG__PROD__AGENT__V1", remote_config: bool | None = True) -> dict:
    return datadog_key(DATADOG_OLD, name, remote_config)


@pytest.mark.parametrize(
    ("options", "state", "failed"),
    [
        ([], {"keys": [old(remote_config=False)]}, "old-key-remote-config [read]: false (expected true)"),
        # A listing without the field: no flag, so no value, and the plan stops.
        ([], {"keys": [old(remote_config=None)]}, "old-key-remote-config [read]"),
        ([], {"keys": [old("DATADOG__PROD__AGENT__V4")]}, "old-key-generation"),
        ([], {"keys": [datadog_key("0a0a0a0a-0000-4000-8000-000000000009", "DATADOG__PROD__AGENT__V1")]}, "old-key-is-in-the-organization"),
        # More keys than one page holds: a key on the next page could be missed.
        ([], {"total": 101}, "keys-on-one-page [read]: 101"),
        ([], {"total": None}, "keys-on-one-page [read]"),
        (["--dd-site", "datadoghq.eu"], None, "keys-on-one-page"),  # the organization is on another site
    ],
)  # fmt: skip
def test_an_old_key_not_as_named_stops_the_plan_before_a_key_is_made(
    tools, tmp_path, capfd, options, state, failed
):
    if state is not None:
        change(tools, **state)
    before = held(tools)["datadog"]["keys"]
    approved = planned(capfd, *options, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    assert f"failed   {failed}" in capfd.readouterr().out
    assert held(tools)["datadog"]["keys"] == before
    assert methods(tools) == {"GET"}


def test_a_key_made_that_could_not_be_stored_is_deleted_again(tools, tmp_path, capfd):
    (tools / "fail").write_text("vault kv patch")
    approved = planned(capfd, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "ok       create-and-store/undo/find-the-new-key [read]: 0f0f0f0f-0000-4000-8000-000000000001" in out  # fmt: skip
    assert "ok       create-and-store/undo/delete-the-new-key [delete]" in out
    assert [key["id"] for key in held(tools)["datadog"]["keys"]] == [DATADOG_OLD]
    assert DATADOG_VALUE not in out + Path(f"{tmp_path / 'p.json'}.log").read_text()


def test_an_answer_with_a_second_key_field_stores_nothing_and_the_key_made_is_deleted(
    tools, tmp_path, capfd
):
    change(tools, second_key=True)
    approved = planned(capfd, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "failed   create-and-store [create]" in out
    assert "ok       create-and-store/undo/delete-the-new-key [delete]" in out
    assert held(tools)["vault"]["secret/ml/datadog"]["api_key"] == "old"
    assert [key["id"] for key in held(tools)["datadog"]["keys"]] == [DATADOG_OLD]


@pytest.mark.parametrize("variable", ["DATADOG_ADMIN_API_KEY", "DATADOG_ADMIN_APP_KEY"])
@pytest.mark.parametrize("unset", ["gone", "empty"])
def test_without_either_admin_key_nothing_is_run_and_the_message_names_it(
    tools, tmp_path, capfd, monkeypatch, variable, unset
):
    if unset == "gone":
        monkeypatch.delenv(variable)
    else:
        monkeypatch.setenv(variable, "")
    monkeypatch.setenv("LANGSMITH_ADMIN_KEY", "langsmith-admin-key-for-the-stand-in")
    approved = planned(capfd, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    for command in (["check"], ["apply", "--approve", approved]):
        assert main(["rotate", command[0], str(tmp_path / "p.json"), *command[1:]]) == 1
        err = capfd.readouterr().err
        assert f"{variable} is not set (or is empty), and the plan's curl sends it" in err
    assert not (tools / "log").exists()  # no program was started: not a store's tool, not curl
    assert held(tools)["datadog"]["keys"] == [old()]


def test_each_of_datadog_s_keys_is_given_to_datadog_s_curl_alone(monkeypatch):
    monkeypatch.setenv("DATADOG_ADMIN_API_KEY", "api")
    monkeypatch.setenv("DATADOG_ADMIN_APP_KEY", "app")
    monkeypatch.setenv("LANGSMITH_ADMIN_KEY", "ls")
    given = rotate_run._environment(http.request("datadog-us1", "GET", DATADOG_LISTING))
    assert (given["DATADOG_ADMIN_API_KEY"], given["DATADOG_ADMIN_APP_KEY"]) == ("api", "app")
    assert "LANGSMITH_ADMIN_KEY" not in given
    langsmith = http.request("langsmith-us", "GET", "/api/v1/orgs/current/service-keys", scope="0e0e0e0e-0000-4000-8000-000000000001")  # fmt: skip
    for command in (langsmith, JSON_KEY, ONE_LINE, ("vault", "kv", "get", "secret/x")):
        given = rotate_run._environment(command)
        assert "DATADOG_ADMIN_API_KEY" not in given and "DATADOG_ADMIN_APP_KEY" not in given
    assert http.unshared({"DATADOG_ADMIN_API_KEY": "a", "DATADOG_ADMIN_APP_KEY": "b", "PATH": "/bin"}) == {"PATH": "/bin"}  # fmt: skip


def test_a_refused_create_makes_nothing_and_stores_nothing(tools, tmp_path, capfd):
    # A 403 (the application key may not write API keys) or a 400 (the organization holds its most keys): curl --fail.
    (tools / "fail").write_text("--request POST")
    approved = planned(capfd, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "failed   create-and-store [create]" in out
    assert "ok       create-and-store/undo/find-the-new-key [read] (nothing to undo" in out
    assert "delete-the-new-key" not in out
    assert held(tools)["datadog"]["keys"] == [old()]
    assert held(tools)["vault"]["secret/ml/datadog"]["api_key"] == "old"


@pytest.mark.parametrize(
    ("other", "failed"),
    [
        (datadog_key(NEW, "SOME_OTHER_APP"), f"new-key-name [read]: SOME_OTHER_APP (expected {NAME})"),
        # Named as the plan names the new key, but not serving Remote Configuration as the old key does.
        (datadog_key(NEW, NAME, False), "new-key-remote-config [read]: false (expected true)"),
    ],
)  # fmt: skip
def test_retire_with_a_new_key_not_the_one_introduce_made_deletes_nothing(
    tools, tmp_path, capfd, other, failed
):
    change(tools, keys=[old(), other])
    approved = planned(capfd, "--phase", "retire", "--new-key", NEW, "--out", str(tmp_path / "r.json"))  # fmt: skip
    assert main(["rotate", "apply", str(tmp_path / "r.json"), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "ok       new-key-is-there [read]" in out
    assert f"failed   {failed}" in out
    assert [key["id"] for key in held(tools)["datadog"]["keys"]] == [DATADOG_OLD, NEW]
    assert methods(tools) == {"GET"}


def test_retire_stops_when_the_old_key_is_not_the_generation_before(tools, tmp_path, capfd):
    # The plan names __V3, so the old key must be __V2; it is __V1, and nothing is deleted.
    change(tools, keys=[old(), datadog_key(NEW, "DATADOG__PROD__AGENT__V3")])
    argv = [*BASE[:-3], "DATADOG__PROD__AGENT__V3", *BASE[-2:], "--phase", "retire", "--new-key", NEW, "--out", str(tmp_path / "r.json")]  # fmt: skip
    assert main(argv) == 0
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(tmp_path / "r.json"), "--approve", approved]) == 1
    assert "failed   old-key-generation [read]: DATADOG__PROD__AGENT__V1 (expected DATADOG__PROD__AGENT__V2)" in capfd.readouterr().out  # fmt: skip
    assert len(held(tools)["datadog"]["keys"]) == 2


def test_datadog_s_options_leave_every_abbreviation_of_databricks_profile_but_one(capfd):
    commands = next(a for a in build_parser()._actions if a.__class__.__name__ == "_SubParsersAction")  # fmt: skip
    rotate = next(a for a in commands.choices["rotate"]._actions if a.__class__.__name__ == "_SubParsersAction")  # fmt: skip
    options = [o for a in rotate.choices["plan"]._actions for o in a.option_strings]
    assert [o for o in options if o.startswith("--dd")] == ["--dd-site", "--dd-remote-config"]
    assert [o for o in options if o.startswith("--da")] == ["--databricks-profile"]
    # `--da` still names --databricks-profile.
    argv = ["rotate", "plan", "databricks-token", "--old-key", "1" * 32, "--store", "databricks:ml/key", "--da", "prod"]  # fmt: skip
    assert main(argv) == 0
    capfd.readouterr()


PASTED = (
    DATADOG_VALUE,
    "0123456789abcdef0123456789abcdef01234567",
)  # an API key, an application key


@pytest.mark.parametrize("pasted", PASTED)
@pytest.mark.parametrize("option", ["name", "old_key", "new_key", "dd_remote_config", "dd_site"])
def test_a_datadog_key_given_by_mistake_is_refused_and_printed_nowhere(option, pasted):
    phase = "retire" if option == "new_key" else "introduce"
    more = {"new_key": NEW} if phase == "retire" else {}
    with pytest.raises(PlanError) as refused:
        recipes.build("datadog-api-key", phase, OPTIONS | {"store": [VAULT]} | more | {option: pasted}, HERE)  # fmt: skip
    assert pasted not in str(refused.value)


@pytest.mark.parametrize("pasted", PASTED)
def test_a_datadog_key_given_as_the_name_is_printed_nowhere(pasted, capfd):
    assert main([*BASE[:-3], pasted, *BASE[-2:], "--store", VAULT]) == 1
    out, err = capfd.readouterr()
    assert pasted not in out + err and "name must follow the naming policy" in err
