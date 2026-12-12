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
from dataclasses import replace
from pathlib import Path

import pytest
from fake_pinecone import (
    DATADOG_LISTING,
    DATADOG_OLD,
    DATADOG_VALUE,
    LANGSMITH_OLD,
    LANGSMITH_ORG,
    LANGSMITH_ORG_ROLE,
    LANGSMITH_ROLE,
    OLD,
    OPENAI_ACCOUNT,
    OPENAI_OLD,
    OPENAI_PROJECT,
    ORGANIZATION,
    PROJECT,
    datadog_key,
)

from keylineage.cli import build_parser, main
from keylineage.model import scrubbed
from keylineage.rotate import datadog, http, recipes
from keylineage.rotate import plan as plan_module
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
from keylineage.rotate.plan import render as render_plan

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
        "aws-secret-version-before-1",
        "keys-on-one-page",
        "no-second-page",
        "old-key-is-in-the-organization",
        "old-key-generation",
        "old-key-remote-config",
        "not-already-made",
        "create-and-store",
        "new-key-id",
        "copy-to-store-2",
        "aws-secret-version-after-1",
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
    # Every read is of the listing, a page of 100 by name, or its second page of 99: never of one key, whose answer
    # holds its value.
    reads = [s for s in plan.steps if s.effect == "read" and s.pipeline[0][0] == "curl"]
    second = f"{KEYS}?page%5Bnumber%5D=1&page%5Bsize%5D=99&sort=name"
    assert {s.pipeline for s in reads} == {((*SHAPE, "--request", "GET", LISTING),), ((*SHAPE, "--request", "GET", second),)}  # fmt: skip
    page = steps["keys-on-one-page"]
    assert page.select == ("", "", "", "meta.page.total_filtered_count")
    assert page.matches == datadog.ROOM_ON_PAGE == "[0-9]|[1-9][0-9]"
    assert page.says.endswith("fit on one page of the listing (100), with room for the new key")
    assert steps["no-second-page"].select == ("data", "type", "api_keys", "type")
    assert steps["no-second-page"].expect == ""
    assert steps["old-key-is-in-the-organization"].select == ("data", "id", DATADOG_OLD, "id")
    assert steps["old-key-is-in-the-organization"].expect == DATADOG_OLD
    assert steps["old-key-generation"].select == ("data", "id", DATADOG_OLD, "attributes.name")
    assert steps["old-key-generation"].matches == "DATADOG__PROD__AGENT__V(?:1)"
    remote = steps["old-key-remote-config"]
    assert remote.select == ("data", "id", DATADOG_OLD, "attributes.remote_config_read_enabled")
    assert remote.expect == "true"
    assert steps["not-already-made"].select == ("data", "attributes.name", NAME, "id")
    assert steps["not-already-made"].expect == ""
    assert steps["new-key-id"].capture == "new_key" and steps["new-key-id"].matches == datadog.ID
    # Asked again while Datadog's listing has yet to show the key it made; then told where the key is.
    assert steps["new-key-id"].waits == datadog.LISTED_WITHIN == 60
    assert steps["new-key-id"].fails == f"the key was made and is stored in {VAULT}; its id is the one named {NAME} in the listing (curl … GET https://api.datadoghq.com/api/v2/api_keys?page%5Bsize%5D=100&sort=name). No copy was made: copy it, then plan retire"  # fmt: skip
    held_name = "Datadog may hold a deleted key's name for 7 days: plan the next generation (--name DATADOG__PROD__AGENT__V3)"  # fmt: skip
    assert create.fails == f"if the create was refused for its name, or the undo deleted the key, {held_name}"  # fmt: skip
    assert steps["not-already-made"].fails == f"if this plan ran before and made its key, plan retire with --new-key and the id shown; if that key was deleted, {held_name}"  # fmt: skip
    assert steps["old-key-is-in-the-organization"].fails == "if the old key is no longer listed, it may already be deleted; or the admin keys reach another organization or site"  # fmt: skip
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
        "no-second-page",
        "old-key-is-in-the-organization",
        "old-key-generation",
        "new-key-is-there",
        "new-key-name",
        "new-key-remote-config",
        "delete-the-old-key",
    ]
    steps = {step.id: step for step in plan.steps}
    assert steps["new-key-is-there"].select == ("data", "id", NEW, "id")
    assert steps["new-key-name"].select == ("data", "id", NEW, "attributes.name")
    assert steps["new-key-name"].expect == NAME
    # Only the new key's Remote Configuration: the old key's, changed since introduce, would leave no input both pass.
    assert steps["new-key-remote-config"].select == ("data", "id", NEW, "attributes.remote_config_read_enabled")  # fmt: skip
    assert steps["new-key-remote-config"].expect == "true"
    # Retire makes nothing: a full page of 100, proved by a second page of 100 holding none.
    assert steps["keys-on-one-page"].matches == datadog.ONE_PAGE
    assert steps["no-second-page"].pipeline[0][-1] == f"{KEYS}?page%5Bnumber%5D=1&page%5Bsize%5D=100&sort=name"  # fmt: skip
    # Any earlier generation is the old key: V1 and V2 for a V3 whose V2 was deleted.
    later = {s.id: s for s in plan_for(phase="retire", new_key=NEW, name="DATADOG__PROD__AGENT__V3").steps}  # fmt: skip
    assert later["old-key-generation"].matches == "DATADOG__PROD__AGENT__V(?:[1-1]|2)"
    assert plan.steps[-1].pipeline == ((*SHAPE, "--request", "DELETE", f"{KEYS}/{DATADOG_OLD}"),)
    assert plan.steps[-1].says == f"Delete the API key {DATADOG_OLD}, never the one DATADOG_ADMIN_API_KEY holds: what uses it stops working in a few seconds. keylineage cannot undo this"  # fmt: skip
    assert (
        plan.steps[-1].fails
        == "if this answered 404, the old key is no longer there: it may already be deleted"
    )
    assert plan.document()["schema"] == "1.1"  # its steps say what a failure may mean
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


def _wrapped(attributes: dict) -> dict:
    return {"data": {"type": "api_keys", "attributes": attributes}}


@pytest.mark.parametrize(
    ("vendor", "method", "path", "body", "said"),
    [
        # A body's names are plain words, in a flat body and in a wrapped one's attributes.
        ("openai", "POST", "/v1/organization/projects/proj_1/api_keys", {"a\nb": "x"}, "has a body of plain strings"),
        ("openai", "POST", "/v1/organization/projects/proj_1/api_keys", {"$(id)": "x"}, "has a body of plain strings"),
        ("datadog-us1", "POST", "/api/v2/api_keys", _wrapped({"name": "x", "$(id)": "y"}), "has a body of plain strings"),
        # A wrapped body's attributes hold a string or a boolean: no number, no null.
        ("datadog-us1", "POST", "/api/v2/api_keys", _wrapped({"name": "x", "count": 1}), "has a body of plain strings"),
        ("datadog-us1", "POST", "/api/v2/api_keys", _wrapped({"name": "x", "category": None}), "has a body of plain strings"),
        # Nor a wrapping inside the wrapping.
        ("datadog-us1", "POST", "/api/v2/api_keys", _wrapped({"type": "api_keys", "attributes": {"name": "x"}}), "has a body of plain strings"),
        # A query name's only escapes are `%5B` and `%5D`, around a part of it.
        ("datadog-us1", "DELETE", "/api/v2/api_keys/abc?a%2Fb=1", None, "not a request keylineage writes"),
        ("datadog-us1", "POST", "/api/v2/api_keys?%2e%2e=1", _wrapped({"name": "x"}), "not a request keylineage writes"),
    ],
)  # fmt: skip
def test_request_alone_refuses_a_body_or_query_it_does_not_write_and_so_does_a_plan_s_check(
    vendor, method, path, body, said
):
    # The run of #22's deliberate bugs: `request` is the only check of these, at writing and (rebuilding) at a check.
    with pytest.raises(ValueError, match=re.escape(said)):
        http.request(vendor, method, path, body)
    plain = {"name": "x"}
    written = list(http.request(vendor, method, path.partition("?")[0], plain if vendor == "openai" else _wrapped(plain)) if body is not None else http.request(vendor, method, path.partition("?")[0]))  # fmt: skip
    assert http.refusal(tuple(written)) == ""
    if body is not None:
        written[written.index("--json") + 1] = json.dumps(body, separators=(",", ":"))
    written[-1] = f"https://{http.VENDORS[vendor].host}{path}"
    assert http.refusal(tuple(written)) != ""


def test_both_keys_are_sent_each_from_its_own_variable_and_only_to_datadog():
    get = http.request("datadog-eu1", "GET", "/api/v2/api_keys?page%5Bsize%5D=100&sort=name")
    assert get == (*SHAPE, "--request", "GET", "https://api.datadoghq.eu/api/v2/api_keys?page%5Bsize%5D=100&sort=name")  # fmt: skip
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
    wrapped = (*langsmith[:-2], compact({"data": {"type": "service_keys", "attributes": {"description": NAME}}}), langsmith[-1])  # fmt: skip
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
        # Datadog's one shape, and nothing beside it (the security review of #22): no flat body, no other object.
        {"name": NAME},
        {"data": {"type": "api_keys", "attributes": {"name": "OTHER"}}, "name": NAME},
        {
            "data": {"type": "api_keys", "attributes": {"name": "OTHER"}},
            "x": {"attributes": {"name": NAME}},
        },
        {"data": {"type": "api_keys", "attributes": {"name": NAME}, "x": "y"}},
        {"data": {"type": "api_keys", "attributes": {"name": {"inner": NAME}}}},
        {"data": {"type": True, "attributes": {"name": NAME}}},
        {"data": {"attributes": {"name": NAME}}},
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
    # Datadog's read of one key gives its value (`FullAPIKey`): never written, and refused read back, at apply as at check
    # (the security review of #22), and filled in from a value a run took too.
    why = f"a GET of /api/v2/api_keys/{DATADOG_OLD} answers with a key's value: keylineage never asks for one"
    with pytest.raises(ValueError, match=re.escape(why)):
        http.request("datadog-us1", "GET", f"/api/v2/api_keys/{DATADOG_OLD}")
    with pytest.raises(ValueError, match="answers with a key's value"):
        http.request("datadog-us1", "GET", "/api/v2/api_keys/<<new_key>>?x=1")
    one = (*SHAPE, "--request", "GET", f"{KEYS}/{DATADOG_OLD}")
    assert http.refusal(one) == why and http.read_refusal(one) == why
    # Any other GET is held to the paths the recipe reads, at apply as at check.
    for other in ("/api/v2/api_keys", "/api/v2/api_keys?page%5Bsize%5D=10", "/api/v2/api_keys?page%5Bsize%5D=100", "/api/v2/application_keys"):  # fmt: skip
        command = http.request("datadog-us1", "GET", other)
        assert http.refusal(command) == f"{other} is not a path keylineage reads from api.datadoghq.com"  # fmt: skip
        assert http.read_refusal(command) == http.refusal(command)
    steps = list(built.steps)
    steps[1] = replace(steps[1], pipeline=(one,))
    document = Plan(built.recipe, built.phase, built.inputs, tuple(steps)).document()
    with pytest.raises(PlanError, match="a step runs a program keylineage does not run"):
        from_document(document)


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
    # The plan names __V3, so the old key must be an earlier generation of its name; it is another name's, and nothing
    # is deleted.
    change(tools, keys=[datadog_key(DATADOG_OLD, "DATADOG__STAGE__AGENT__V2"), datadog_key(NEW, "DATADOG__PROD__AGENT__V3")])  # fmt: skip
    argv = [*BASE[:-3], "DATADOG__PROD__AGENT__V3", *BASE[-2:], "--phase", "retire", "--new-key", NEW, "--out", str(tmp_path / "r.json")]  # fmt: skip
    assert main(argv) == 0
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(tmp_path / "r.json"), "--approve", approved]) == 1
    assert "failed   old-key-generation [read]: DATADOG__STAGE__AGENT__V2 (the output is not of the expected form)" in capfd.readouterr().out  # fmt: skip
    assert len(held(tools)["datadog"]["keys"]) == 2


def test_datadog_s_options_leave_every_abbreviation_of_databricks_profile_but_one(capfd):
    commands = next(a for a in build_parser()._actions if a.__class__.__name__ == "_SubParsersAction")  # fmt: skip
    rotate = next(a for a in commands.choices["rotate"]._actions if a.__class__.__name__ == "_SubParsersAction")  # fmt: skip
    options = [o for a in rotate.choices["plan"]._actions for o in a.option_strings]
    assert [o for o in options if o.startswith("--dd")] == ["--dd-site", "--dd-remote-config", "--dd-category"]  # fmt: skip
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


# --- The reviews of #22: what a failure means, the page, generations, Remote Configuration, category ----------------


def test_a_store_that_fails_tells_that_the_name_may_be_held_once_the_key_is_deleted(tools, tmp_path, capfd):  # fmt: skip
    (tools / "fail").write_text("vault kv patch")
    approved = planned(capfd, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    out = capfd.readouterr().out
    told = "if the create was refused for its name, or the undo deleted the key, Datadog may hold a deleted key's name for 7 days: plan the next generation (--name DATADOG__PROD__AGENT__V3)"  # fmt: skip
    assert "failed   create-and-store [create] (" in out and f"; {told})\n" in out
    # Told after the undo is decided: the undo ran as before, and the delete was made.
    assert "ok       create-and-store/undo/delete-the-new-key [delete]" in out
    # The log bounds the step's own detail, as it always has, and logs what the plan tells whole after it.
    logged = [
        json.loads(line) for line in Path(f"{tmp_path / 'p.json'}.log").read_text().splitlines()
    ]
    assert next(e for e in logged if e["step"] == "create-and-store")["detail"].endswith(
        f"; {told}"
    )


def test_a_listing_behind_the_create_is_asked_again_for_the_new_key_s_id(tools, tmp_path, capfd, monkeypatch):  # fmt: skip
    monkeypatch.setattr(rotate_run, "WAIT_SECONDS", 0.0)
    change(tools, lag=3)
    approved = planned(capfd, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 0
    assert "ok       new-key-id [read]: 0f0f0f0f-0000-4000-8000-000000000001\n" in capfd.readouterr().out  # fmt: skip


def test_a_new_key_never_listed_is_told_as_made_and_stored_and_not_copied(tools, monkeypatch):
    change(tools, lag=1000)
    built = plan_for(VAULT, "databricks:ml/datadog")
    # Its wait shortened: what is told does not hang on how long it waited.
    steps = tuple(replace(s, waits=0) if s.id == "new-key-id" else s for s in built.steps)
    results = rotate_run.execute(Plan(built.recipe, built.phase, built.inputs, steps), reads_only=False)  # fmt: skip
    found = {result.id: result for result in results}
    assert found["create-and-store"].status == "ok"
    assert found["new-key-id"].status == "failed"
    assert found["new-key-id"].detail == "the output is not of the expected form"
    assert found["new-key-id"].told == f"the key was made and is stored in {VAULT}; its id is the one named {NAME} in the listing (curl … GET https://api.datadoghq.com/api/v2/api_keys?page%5Bsize%5D=100&sort=name). No copy was made: copy it, then plan retire"  # fmt: skip
    assert found["copy-to-store-2"].status == "not-run"
    assert held(tools)["vault"]["secret/ml/datadog"]["api_key"] == DATADOG_VALUE


def test_a_long_name_or_store_is_shortened_in_what_a_failure_tells():
    base = f"DATADOG__{'I' * 59}__{'R' * 58}"
    built = plan_for(f"aws-sm:{'a' * 180}", name=f"{base}__V2")
    steps = {step.id: step for step in built.steps}
    # The policy's longest name still fits in full where a step tells the next generation; a long store does not.
    assert steps["create-and-store"].fails.endswith(f"plan the next generation (--name {base}__V3)")
    assert (
        "stored in the first store; its id is the one named by --name" in steps["new-key-id"].fails
    )
    for step in built.steps:
        assert len(step.fails) <= 300


@pytest.mark.parametrize(
    ("phase", "count", "ok"),
    [
        ("introduce", 99, True),
        ("introduce", 100, False),
        ("retire", 100, True),
        ("retire", 101, False),
    ],
)
def test_introduce_leaves_room_on_the_page_for_the_key_it_makes(tools, tmp_path, capfd, phase, count, ok):  # fmt: skip
    # The logic review of #22, N1: with 100 keys, the key introduce makes would be the 101st, off every later page.
    others = [datadog_key(f"0b0b0b0b-0000-4000-8000-{n:012d}", f"OTHER_{n:03d}") for n in range(count - 2)]  # fmt: skip
    change(tools, keys=[*others, old(), datadog_key(NEW, NAME)] if phase == "retire" else [*others, old(), datadog_key("0c0c0c0c-0000-4000-8000-000000000001", "SPARE")])  # fmt: skip
    more = ["--phase", "retire", "--new-key", NEW] if phase == "retire" else ["--store", VAULT]
    approved = planned(capfd, *more, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "check", str(tmp_path / "p.json")]) == (0 if ok else 1)
    out = capfd.readouterr().out
    assert (f"ok       keys-on-one-page [read]: {count}\n" if ok else f"failed   keys-on-one-page [read]: {count} (the output is not of the expected form; {datadog.CROWDED})\n") in out  # fmt: skip
    assert approved


def test_a_count_too_low_is_caught_by_the_second_page(tools, tmp_path, capfd):
    # The count is described as an application key count: the page after is read too, and must be empty.
    others = [datadog_key(f"0b0b0b0b-0000-4000-8000-{n:012d}", f"A_{n:03d}") for n in range(120)]
    change(tools, keys=[*others, old()], total=60)
    planned(capfd, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "check", str(tmp_path / "p.json")]) == 1
    out = capfd.readouterr().out
    assert "ok       keys-on-one-page [read]: 60\n" in out
    assert (
        f"failed   no-second-page [read] (more than one item has that type; {datadog.CROWDED})\n"
        in out
    )


def test_a_burnt_generation_is_passed_over_and_the_next_follows_any_earlier_one(tools, tmp_path, capfd):  # fmt: skip
    # The logic review of #22, N2: V2 was made and deleted, and Datadog may hold its name: V3 follows V1.
    approved = planned(capfd, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    (tools / "fail").write_text("vault kv patch")
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    capfd.readouterr()
    (tools / "fail").unlink()
    argv = [*BASE[:-3], "DATADOG__PROD__AGENT__V3", *BASE[-2:], "--store", VAULT, "--out", str(tmp_path / "v3.json")]  # fmt: skip
    assert main(argv) == 0
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(tmp_path / "v3.json"), "--approve", approved]) == 0
    out = capfd.readouterr().out
    assert "ok       old-key-generation [read]: DATADOG__PROD__AGENT__V1\n" in out
    assert [key["attributes"]["name"] for key in held(tools)["datadog"]["keys"]] == ["DATADOG__PROD__AGENT__V1", "DATADOG__PROD__AGENT__V3"]  # fmt: skip


@pytest.mark.parametrize(
    ("name", "old_name", "ok"),
    [
        ("DATADOG__PROD__AGENT__V12", "DATADOG__PROD__AGENT__V11", True),
        ("DATADOG__PROD__AGENT__V12", "DATADOG__PROD__AGENT__V9", True),
        ("DATADOG__PROD__AGENT__V12", "DATADOG__PROD__AGENT__V12", False),
        ("DATADOG__PROD__AGENT__V12", "DATADOG__PROD__AGENT__V13", False),
        ("DATADOG__PROD__AGENT__V12", "DATADOG__PROD__AGENT__V0", False),
        ("DATADOG__PROD__AGENT__V12", "DATADOG__PROD__AGENT__V011", False),
        ("DATADOG__PROD__AGENT__V12", "DATADOG__PROD__AGENT__V1x", False),
        ("DATADOG__PROD__AGENT__V12", "DATADOG__PROD__AGENTS__V1", False),
        ("DATADOG__PROD__AGENT__V12", "XDATADOG__PROD__AGENT__V1", False),
    ],
)
def test_the_old_key_is_any_earlier_generation_and_no_other(name, old_name, ok):
    step = next(s for s in plan_for(name=name).steps if s.id == "old-key-generation")
    assert bool(re.fullmatch(step.matches, old_name)) is ok


def test_earlier_matches_exactly_the_generations_before():
    for number in (*range(2, 1200), 99999, 100000, 999999):
        pattern = re.compile(datadog.earlier(number))
        for k in {*range(0, 1300), number - 1, number, number + 1, 10 * number}:
            assert bool(pattern.fullmatch(str(k))) is (1 <= k < number), (number, k)
        assert not pattern.fullmatch(f"0{number - 1}")


def test_retire_passes_when_the_old_key_s_remote_configuration_changed_since_introduce(tools, tmp_path, capfd):  # fmt: skip
    # The logic review of #22, N3: only the new key is checked; the old one is deleted.
    change(tools, keys=[old(remote_config=False), datadog_key(NEW, NAME, True)])
    approved = planned(capfd, "--phase", "retire", "--new-key", NEW, "--out", str(tmp_path / "r.json"))  # fmt: skip
    assert main(["rotate", "apply", str(tmp_path / "r.json"), "--approve", approved]) == 0
    assert "old-key-remote-config" not in capfd.readouterr().out
    assert [key["id"] for key in held(tools)["datadog"]["keys"]] == [NEW]


def test_a_retire_delete_that_answers_404_says_the_old_key_is_no_longer_there(tools, tmp_path, capfd):  # fmt: skip
    change(tools, keys=[old(), datadog_key(NEW, NAME)], deleted_elsewhere=True)
    approved = planned(capfd, "--phase", "retire", "--new-key", NEW, "--out", str(tmp_path / "r.json"))  # fmt: skip
    assert main(["rotate", "apply", str(tmp_path / "r.json"), "--approve", approved]) == 1
    assert "failed   delete-the-old-key [delete] (curl: (22) The requested URL returned error: 404; if this answered 404, the old key is no longer there: it may already be deleted)" in capfd.readouterr().out  # fmt: skip


def test_an_old_key_gone_says_it_may_have_been_deleted_at_check_too(tools, tmp_path, capfd):
    change(tools, keys=[datadog_key(NEW, NAME)])
    planned(capfd, "--phase", "retire", "--new-key", NEW, "--out", str(tmp_path / "r.json"))
    assert main(["rotate", "check", str(tmp_path / "r.json")]) == 1
    assert f"failed   old-key-is-in-the-organization [read] (expected {DATADOG_OLD}; if the old key is no longer listed, it may already be deleted; or the admin keys reach another organization or site)" in capfd.readouterr().out  # fmt: skip


def test_a_category_given_is_proved_on_the_old_key_and_the_new_key_is_made_in_it(tools, tmp_path, capfd):  # fmt: skip
    change(tools, keys=[datadog_key(DATADOG_OLD, "DATADOG__PROD__AGENT__V1", True, "agent")])
    built = plan_for(dd_category="agent")
    steps = {step.id: step for step in built.steps}
    assert steps["old-key-category"].select == ("data", "id", DATADOG_OLD, "attributes.category")
    assert steps["old-key-category"].expect == "agent"
    assert json.loads(steps["create-and-store"].pipeline[0][-2])["data"]["attributes"]["category"] == "agent"  # fmt: skip
    assert dict(built.inputs)["category"] == "agent"
    retire = {s.id: s for s in plan_for(phase="retire", new_key=NEW, dd_category="agent").steps}
    assert retire["new-key-category"].select == ("data", "id", NEW, "attributes.category")
    assert "old-key-category" not in retire
    # Without it, nothing of a category is in the plan, and Datadog gives the key its default.
    assert "category" not in json.dumps(plan_for().document())
    approved = planned(capfd, "--dd-category", "agent", "--store", VAULT, "--out", str(tmp_path / "p.json"))  # fmt: skip
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 0
    capfd.readouterr()
    assert held(tools)["datadog"]["keys"][-1]["attributes"]["category"] == "agent"
    approved = planned(capfd, "--dd-category", "other", "--store", VAULT, "--out", str(tmp_path / "q.json"))  # fmt: skip
    assert main(["rotate", "check", str(tmp_path / "q.json")]) == 1
    assert "failed   old-key-category [read]: agent (expected other)" in capfd.readouterr().out


@pytest.mark.parametrize("category", ["a b", "-x", "x" * 65, "a‮b", 'a"b'])
def test_a_category_not_a_plain_word_is_refused(category):
    with pytest.raises(PlanError, match="dd-category must be the old key's category"):
        plan_for(dd_category=category)


@pytest.mark.parametrize("option", [["--dd-site", "datadoghq.eu"], ["--dd-remote-config", "true"], ["--dd-category", "x"]])  # fmt: skip
@pytest.mark.parametrize("recipe", ["pinecone-api-key", "openai-api-key", "kubernetes-sync"])
def test_datadog_s_options_are_refused_on_another_recipe(option, recipe, capfd):
    # The contract review of #22, D: as #19 refuses kubernetes-sync's options on another recipe.
    assert main(["rotate", "plan", recipe, "--old-key", "x", *option]) == 1
    assert f"keylineage: {option[0]} is datadog-api-key's: {recipe} takes no {option[0]}\n" == capfd.readouterr().err  # fmt: skip


# --- What only a Datadog plan may hold, refused in every other vendor's -------------------------------------------


def test_a_field_inside_an_item_is_picked_only_from_a_wrapped_api_s_listing():
    # The regression review of #22, R1: a dotted select on another tool's read would find nothing, and an undo by it
    # would leave a key live.
    for read in (("pc", "api-key", "list", "--json"), http.request("openai", "GET", "/v1/organization/projects/p")):  # fmt: skip
        for select in (("data", "attributes.name", NAME, "id"), ("data", "name", NAME, "owner.id")):
            with pytest.raises(PlanError, match="only a read from an API that wraps what it lists picks a field inside an item"):  # fmt: skip
                Step("look", "Look", "read", (read,), select=select)
    Step("look", "Look", "read", (http.request("datadog-eu1", "GET", datadog.LISTING),), select=("data", "attributes.name", NAME, "id"))  # fmt: skip


def test_a_bracketed_query_name_is_written_only_for_a_wrapped_api():
    # The regression review of #22, R2: a DELETE is never held to `reads`, so its query is held here.
    for vendor, path in (("openai", "/v1/organization/projects/p/api_keys/k?a%5Bb%5D=1"), ("langsmith-us", "/api/v1/orgs/current/service-keys?a%5Bb%5D=1")):  # fmt: skip
        scope = "0e0e0e0e-0000-4000-8000-000000000001" if vendor.startswith("langsmith") else ""
        with pytest.raises(ValueError, match="not a request keylineage writes"):
            http.request(vendor, "DELETE", path, scope=scope)
    assert http.request("datadog-us1", "DELETE", f"/api/v2/api_keys/{NEW}?a%5Bb%5D=1")


def test_a_second_key_header_is_sent_only_to_a_vendor_that_asks_for_two():
    openai = http.request("openai", "GET", "/v1/organization/projects/p")
    two = (*openai[:13], "--variable", "%DATADOG_ADMIN_APP_KEY", "--expand-header", "DD-APPLICATION-KEY: {{DATADOG_ADMIN_APP_KEY}}", *openai[13:])  # fmt: skip
    assert http.refusal(two) == "it is not a request to a vendor's API as keylineage writes one"
    assert [vendor for vendor in http.VENDORS.values() if vendor.also] == [v for v in http.VENDORS.values() if v.wrapped]  # fmt: skip


# Each HTTP recipe's ids, name and other options: OpenAI's ids carry their kind's prefix.
HTTP_RECIPES = {
    "openai-api-key": ("key_old0001", "key_new0001", "OPENAI__PROD__ADMIN__V2", {"project": "proj_0001", "service_account": "svc_acct_0001"}),
    "langsmith-api-key": ("0a0a0a0a-0000-4000-8000-000000000001", "0a0a0a0a-0000-4000-8000-000000000002", "LANGSMITH__PROD__TRACING__V2", {"organization": "0e0e0e0e-0000-4000-8000-000000000001", "langsmith_role_id": "0b0b0b0b-0000-4000-8000-000000000001", "langsmith_org_role_id": "0c0c0c0c-0000-4000-8000-000000000001"}),
    "datadog-api-key": (DATADOG_OLD, NEW, NAME, {"dd_remote_config": "true"}),
}  # fmt: skip


@pytest.mark.parametrize(
    ("recipe", "phase", "more"),
    [
        *(("openai-api-key", phase, {}) for phase in ("introduce", "retire")),
        *(
            ("langsmith-api-key", phase, {"langsmith_region": region})
            for phase in ("introduce", "retire")
            for region in ("us", "eu", "apac", "aws-us", "azure-us")
        ),
        *(
            ("datadog-api-key", phase, {"dd_site": site, "dd_category": category})
            for phase in ("introduce", "retire")
            for site in datadog.SITES
            for category in ("", "agent")
        ),
    ],
)
def test_every_get_an_http_recipe_writes_is_a_path_its_vendor_reads(recipe, phase, more):
    # The security review of #22, 1: every GET is held to the vendor's reads at apply too. No plan keylineage writes
    # holds one that is not, so none is refused and no hash changes.
    old_key, new_key, name, extra = HTTP_RECIPES[recipe]
    options = {
        "old_key": old_key,
        "new_key": new_key,
        "name": name,
        "store": [VAULT, "aws-sm:app/key"],
    }
    built = recipes.build(recipe, phase, options | extra | more, HERE)
    curls = [c for s in built.steps for c in (*s.pipeline, *(c for u in s.undo for c in u.pipeline)) if c[0] == "curl"]  # fmt: skip
    assert curls
    for command in curls:
        assert http.refusal(command) == ""
        if "GET" in command:
            assert http.read_refusal(command) == ""


# --- What a step tells when it fails (`Step.fails`) ----------------------------------------------------------------


def test_what_a_step_tells_on_failure_is_sealed_and_shown_in_the_plan():
    built = plan_for()
    create = next(step for step in built.steps if step.id == "create-and-store")
    document = built.document()
    assert (
        next(s for s in document["steps"] if s["id"] == "create-and-store")["fails"] == create.fails
    )
    assert "fails" not in next(s for s in document["steps"] if s["id"] == "old-key-generation")
    assert from_document(json.loads(json.dumps(document))) == built
    assert f"    if it fails: {create.fails}\n" in render_plan(built)
    # A plan with it is 1.1: a build before this refuses the field rather than drop what it tells.
    bare = Plan("r", "p", (), (Step("s", "Say", "read", (("tool",),), fails="told"),))
    assert bare.schema == "1.1" and bare.document()["steps"][0]["fails"] == "told"
    assert Plan("r", "p", (), (Step("s", "Say", "read", (("tool",),)),)).schema == "1.0"


@pytest.mark.parametrize("fails", ["two\nlines", "x" * 301, "a\x1bb", "a\x85b", "a\u202eb", "a\u200bb", "a\u2028b", "a\ufeffb", 3])  # fmt: skip
def test_what_a_step_tells_on_failure_is_one_plain_line_of_at_most_300_characters(fails):
    with pytest.raises(PlanError, match="step s: fails must be one line of plain text, at most 300 characters"):  # fmt: skip
        Step("s", "Say", "read", (("tool",),), fails=fails)
    assert Step("s", "Say", "read", (("tool",),), fails="x" * 300).fails == "x" * 300


def test_a_build_that_does_not_know_what_a_step_tells_refuses_the_plan(monkeypatch):
    # main before this knows the fields of FIELDS_1_1 but this one: its loader refuses a field it does not know.
    document = plan_for().document()
    monkeypatch.setattr(plan_module, "STEP_FIELDS", plan_module.STEP_FIELDS - {"fails"})
    with pytest.raises(PlanError, match="a step has an unknown field 'fails'"):
        from_document(document)


def test_an_undo_step_tells_nothing_of_its_own():
    inner = Step("u", "Undo", "delete", (("tool", "del"),), fails="told")
    with pytest.raises(PlanError, match="an undo step's failure is told by its step"):
        Step("s", "Make", "create", (("tool", "make"),), undo=(inner,))


@pytest.mark.parametrize("said", [rotate_run.NOTHING_MADE, rotate_run.MAYBE_MADE, rotate_run.NOTHING_RUN, rotate_run.MAYBE_STORED, "it may have made its key", "unchanged: it is still <<old>>"])  # fmt: skip
def test_what_a_step_tells_never_changes_what_is_undone(said):
    # Told once the undo is decided, and kept apart from the detail that decides it: words in the plan that read as an
    # unsure create still leave the key made deleted. (#25's review: whatever reads the detail after a failure must
    # come before what the plan tells.)
    undo = Step("delete-it", "Delete", "delete", (("tool", "del"),))
    # It carries its key, as a create does: what it says on failing is keylineage's own words, which are shown.
    make = Step("make", "Make", "create", (("tool", "make"), ("tool", "store")), carries_secret=True, undo=(undo,), fails=f"see: {said}")  # fmt: skip
    ran: list[str] = []

    def run(pipeline, carries_secret):
        ran.append(pipeline[0][1])
        return (pipeline[0][1] != "make", "", "a later program failed")

    results = rotate_run.execute(Plan("r", "p", (), (make,)), reads_only=False, run=run)
    assert ran == ["make", "del"]
    assert [(r.id, r.status) for r in results] == [
        ("make", "failed"),
        ("make/undo/delete-it", "ok"),
    ]
    assert results[0].detail == "a later program failed"
    assert results[0].told == f"see: {said}"
    assert rotate_run.render(Plan("r", "p", (), (make,)), results).startswith(
        f"failed   make [create] (a later program failed; see: {said})\n"
    )


def test_a_step_that_passes_tells_nothing():
    step = Step("look", "Look", "read", (("tool", "look"),), fails="told")
    results = rotate_run.execute(Plan("r", "p", (), (step,)), reads_only=False, run=lambda p, s: (True, "x", ""))  # fmt: skip
    assert results[0].detail == ""


# --- Which reads wait ------------------------------------------------------------------------------------------


def test_only_the_find_by_its_name_of_the_key_a_step_made_waits_beside_a_refresh_or_a_rollout():
    built = plan_for()
    steps = list(built.steps)
    at = next(n for n, s in enumerate(steps) if s.id == "new-key-id")
    refused = (
        "only a refresh or a rollout is waited for, or the find by its name of the key a step made"
    )
    # Before the create, the same find may not wait: it would wait on nothing keylineage did.
    early = [*steps[:at], *steps[at + 1 :]]
    early.insert(1, steps[at])
    with pytest.raises(PlanError, match=re.escape(refused)):
        Plan(built.recipe, built.phase, built.inputs, tuple(early))
    # Nor a find by another name, nor one that keeps nothing, nor any other read after the create.
    for edit in (
        {"select": ("data", "attributes.name", "SOMEONE_ELSES", "id")},
        {"capture": "", "matches": ""},
        {"select": ("data", "id", DATADOG_OLD, "attributes.name"), "matches": ".*"},
    ):
        changed = [*steps[:at], replace(steps[at], **edit), *steps[at + 1 :]]
        with pytest.raises(PlanError, match=re.escape(refused)):
            Plan(built.recipe, built.phase, built.inputs, tuple(changed))
    # Nor an undo's read.
    create = next(s for s in steps if s.id == "create-and-store")
    waiting = replace(create, undo=(replace(create.undo[0], waits=5), create.undo[1]))
    with pytest.raises(PlanError, match=re.escape(refused)):
        Plan(
            built.recipe,
            built.phase,
            built.inputs,
            tuple(waiting if s is create else s for s in steps),
        )


@pytest.mark.parametrize(
    ("recipe", "options", "waits"),
    [
        ("openai-api-key", {"project": OPENAI_PROJECT, "service_account": OPENAI_ACCOUNT, "old_key": OPENAI_OLD, "name": "OPENAI__PROD__ADMIN__V1"}, True),
        ("pinecone-api-key", {"organization": ORGANIZATION, "project": PROJECT, "old_key": OLD, "name": "PINECONE__PROD__PROJECT_EDITOR__V2"}, False),
        ("langsmith-api-key", {"organization": LANGSMITH_ORG, "old_key": LANGSMITH_OLD, "langsmith_role_id": LANGSMITH_ROLE, "langsmith_org_role_id": LANGSMITH_ORG_ROLE, "name": "LANGSMITH__PROD__TRACING__V2"}, False),
    ],
)  # fmt: skip
def test_only_a_find_from_an_api_whose_listing_lags_may_wait(recipe, options, waits):
    # The regression re-check of #22, N1, and openai-listing-lag: a find of the key a step made may wait only when it
    # reads an API whose listing may lag its create (`http.lags`: Datadog's and OpenAI's). Pinecone's `pc` and
    # LangSmith's listing say nothing of a lag.
    built = recipes.build(
        recipe, "introduce", {"store": ["vault:[secret]ml/x#api_key"], **options}, HERE
    )
    found = next(s for s in built.steps if s.id == "new-key-id")
    edited = tuple(replace(s, waits=60) if s is found else s for s in built.steps)
    if waits:
        assert Plan(built.recipe, built.phase, built.inputs, edited).steps
    else:
        with pytest.raises(PlanError, match=re.escape("only a refresh or a rollout is waited for")):
            Plan(built.recipe, built.phase, built.inputs, edited)


def test_only_datadog_s_and_openai_s_listings_lag():
    lagging = {name for name, vendor in http.VENDORS.items() if vendor.lags}
    assert lagging == {"openai", *(name for name in http.VENDORS if name.startswith("datadog-"))}
    assert http.lags(http.request("openai", "GET", "/v1/organization/projects/proj_1"))
    assert not http.lags(
        http.request(
            "langsmith-us", "GET", "/api/v1/orgs/current/service-keys", scope=LANGSMITH_ORG
        )
    )
    assert not http.lags(("pc", "api-key", "list", "--id", "x", "--json"))
    # A command whose URL is no vendor's: no vendor, so no lag.
    assert not http.lags(("curl", "https://example.com/v1/organization/projects/proj_1"))


# --- A value in what is logged ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        (
            '{"data":{"attributes":{"key":"' + DATADOG_VALUE + '","last4":"3210"}}}',
            '{"data":{"attributes":{"key":"…","last4":"3210"}}}',
        ),
        ('{"key": "abc"}', '{"key": "…"}'),
        ('{\\"key\\":\\"abc\\"}', '{\\"key\\":\\"…\\"}'),
        ('"key" : "abc"', '"key" : "…"'),
        # A field that only holds the word, and a key a YAML file names, are no value.
        ('{"keys":"x","monkey":"y","key_id":"z"}', '{"keys":"x","monkey":"y","key_id":"z"}'),
        # Nor is a name in another case: an AWS tag's `Key` (the regression re-check of #22, N3).
        ('{"Key":"team"}', '{"Key":"team"}'),
        ('[{"Key": "team", "Owner": "ml"}]', '[{"Key": "team", "Owner": "ml"}]'),
        ('"KEY" : "abc"', '"KEY" : "abc"'),
        ("key: secret/path", "key: secret/path"),
    ],
)
def test_a_json_key_field_s_value_is_never_logged(text, shown):
    # The security review of #22, 1: Datadog answers with a key's value in `"key"`.
    assert scrubbed(text) == shown


# --- Why a create made nothing (the contract re-check of #22, 1) -----------------------------------------------


@pytest.mark.parametrize("status", [409, 403])
def test_a_refused_create_says_the_status_its_api_answered(tools, tmp_path, capfd, status):
    # The name hint can be weighed: a 403 for a missing permission does not read as a name Datadog holds.
    change(tools, refuse_create=status)
    approved = planned(capfd, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert f"failed   create-and-store [create] (curl --disable failed (exit code 22) (api.datadoghq.com answered {status}): the first program failed" in out  # fmt: skip
    assert DATADOG_VALUE not in out


@pytest.mark.parametrize(
    ("said", "shown"),
    [
        (b"curl: (22) The requested URL returned error: 409\n", "api.datadoghq.com answered 409"),
        (b"curl: (6) Could not resolve host: api.datadoghq.com\n", "curl: (6) Could not resolve host: api.datadoghq.com"),
        # A failed connect or a timeout: its code and fixed words, never curl's host and port.
        (b"curl: (7) Failed to connect to api.datadoghq.com port 443 after 12 ms: Couldn't connect to server\n", "curl: (7) could not connect"),
        (b"curl: (7) Failed to connect to 10.0.0.1 port 443: Connection refused\n", "curl: (7) could not connect"),
        (b"curl: (7) Failed to connect to ::1 port 8443 after 0 ms: Couldn't connect to server\n", "curl: (7) could not connect"),
        (b"curl: (28) Operation timed out after 60001 milliseconds with 0 bytes received\n", "curl: (28) timed out"),
        (b"curl: (28) Operation timed out after 60001 milliseconds with 0 out of -1 bytes received\n", "curl: (28) timed out"),
        (b"curl: (28) Connection timed out after 10002 milliseconds\n", "curl: (28) timed out"),
        (b"curl: (28) Resolving timed out after 5000 milliseconds\n", "curl: (28) timed out"),
        (b"curl: (28) SSL connection timeout\n", "curl: (28) SSL connection timeout"),
        (b"curl: (28) Failed to connect to api.datadoghq.com port 443 after 75001 ms: Timeout was reached\n", "curl: (28) timed out"),
        # Anything else is not shown: two lines, a line with digits or other marks, or one that reads as the undo's.
        (b"curl: (22) The requested URL returned error: 409\ncurl: (22) again\n", ""),
        (b"curl: (7) Failed to connect to api.datadoghq.com port 443: <script>\n", ""),
        (b"curl: (7) Failed to connect to a/b port 443: refused\n", ""),
        (b"curl: (28) Operation timed out after 60001 milliseconds; sk-live\n", ""),
        (b"curl: (35) Recv failure 42\n", ""),
        (b"curl: (56) Recv failure: <script>\n", ""),
        (b"curl: (22) it may have made its value\n", ""),
        (f"curl: (22) {rotate_run.NOTHING_RUN}\n".encode(), ""),
        (b"", ""),
        (b"x" * 600, ""),
    ],
)  # fmt: skip
def test_only_curl_s_own_plain_error_line_is_shown(said, shown):
    command = http.request("datadog-us1", "POST", "/api/v2/api_keys", json.loads(body()))
    assert rotate_run._curl_said(command, said) == shown


def test_no_other_program_s_error_line_is_kept(tmp_path):
    # Only a curl that makes the value: any other first program's stderr goes nowhere, as before.
    noisy = (sys.executable, "-c", "import sys; sys.stderr.write('curl: (22) The requested URL returned error: 409\\n'); sys.exit(3)")  # fmt: skip
    ok, output, detail = rotate_run.run_pipeline((noisy, ("cat",)), True)
    assert (ok, output) == (False, "")
    assert "answered" not in detail and "409" not in detail


def _no_file(*args, **kwargs):
    raise OSError(28, "No space left on device")


def test_curl_s_error_file_is_made_only_for_curl_and_if_it_cannot_be_nothing_runs(monkeypatch):
    # The security check of #22's curl line, Info: the file is curl's alone, and a failure to make it is no crash.
    started: list = []
    monkeypatch.setattr(rotate_run.tempfile, "TemporaryFile", _no_file)
    monkeypatch.setattr(
        rotate_run.subprocess, "Popen", lambda command, **k: started.append(command) or 1 / 0
    )
    command = http.request("datadog-us1", "POST", "/api/v2/api_keys", json.loads(body()))
    said = rotate_run.run_pipeline((command, ("cat",)), True)
    # Said by the flag, which `_checked` turns into the words for a step with an undo.
    assert said == (
        False,
        "",
        "no file could be made for curl's error line (No space left on device)",
    )
    assert isinstance(said[2], rotate_run.NothingRan)
    assert started == []
    # Any other program needs no file, so it runs as before.
    monkeypatch.undo()
    monkeypatch.setattr(rotate_run.tempfile, "TemporaryFile", _no_file)
    assert rotate_run.run_pipeline((("true",), ("cat",)), True) == (True, "", "")


def test_a_create_whose_error_file_cannot_be_made_runs_nothing_and_undoes_nothing(
    tools, tmp_path, capfd, monkeypatch
):
    approved = planned(capfd, "--store", VAULT, "--out", str(tmp_path / "p.json"))
    theirs = datadog_key("0c0c0c0c-0000-4000-8000-000000000001", NAME)

    def made_elsewhere(*args, **kwargs):
        # Another run's key of the plan's name, made after this one checked: were this step's undo run, it would find
        # that key by its name and delete it.
        change(tools, keys=[*held(tools)["datadog"]["keys"], theirs])
        _no_file()

    monkeypatch.setattr(rotate_run.tempfile, "TemporaryFile", made_elsewhere)
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "failed   create-and-store [create] (no file could be made for curl's error line (No space left on device): nothing was run, so nothing is undone)\n" in out  # fmt: skip
    assert "POST" not in methods(tools) and "DELETE" not in methods(tools)
    assert DATADOG_VALUE not in out


@pytest.mark.parametrize(
    "text", ["a  b", "check the key" + " " * 150 + "ok       new-key-id [read]: 6666"]
)
def test_two_spaces_in_a_row_are_refused_in_what_a_step_says_or_tells(text):
    # The security re-check of #22, Info 2: spaces could push a fake result line onto a terminal's next row.
    with pytest.raises(PlanError, match="fails must be one line of plain text, at most 300 characters, with no two spaces in a row"):  # fmt: skip
        Step("s", "Say", "read", (("tool",),), fails=text)
    with pytest.raises(PlanError, match="says must be one short line"):
        Step("s", text[:100], "read", (("tool",),))
