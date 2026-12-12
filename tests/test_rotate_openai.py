"""OpenAI's recipe, and `curl` as keylineage writes it: one shape, to a vendor's own host, its admin key from the environment.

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
from fake_pinecone import OPENAI_ACCOUNT, OPENAI_OLD, OPENAI_PROJECT, OPENAI_VALUE

from keylineage import probe, verify
from keylineage.cli import main
from keylineage.naming.policy import load_policy_bytes
from keylineage.remote import api, fetch
from keylineage.rotate import http, openai, recipes
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import JSON_VALUE, Plan, PlanError, Step, from_document
from keylineage.rotate.stores import SSM_KEY

HERE = {"VAULT_ADDR": "https://vault.example.com:8200"}
VAULT = "vault:[secret]ml/openai#api_key"
NAME = "OPENAI__PROD__ADMIN__V1"
KEYS = f"https://api.openai.com/v1/organization/projects/{OPENAI_PROJECT}/api_keys"
AUTH = (
    "--variable",
    "%OPENAI_ADMIN_KEY",
    "--expand-header",
    "Authorization: Bearer {{OPENAI_ADMIN_KEY}}",
)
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
    *AUTH,
)


@pytest.fixture(autouse=True)
def _vault_here(monkeypatch):
    # The plans are made for this Vault server, and a plan runs only where the shell asks (`run.vault_refusal`).
    monkeypatch.setenv("VAULT_ADDR", HERE["VAULT_ADDR"])
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)


@pytest.fixture(autouse=True)
def _admin_key(monkeypatch):
    # A plan's curl sends the admin key: a run without one is refused before anything runs.
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "admin-key-for-the-stand-in")


def plan_for(*specs: str, phase: str = "introduce", **more):
    options = {
        "project": OPENAI_PROJECT,
        "service_account": OPENAI_ACCOUNT,
        "old_key": OPENAI_OLD,
        "store": list(specs or [VAULT]),
        "name": NAME,
        **more,
    }
    return recipes.build("openai-api-key", phase, options, HERE)


# --- The plan ------------------------------------------------------------------------------------------


def test_introduce_makes_a_key_for_the_service_account_and_stores_it_with_the_admin_key_on_no_command_line():
    plan = plan_for(VAULT, "aws-sm:app/openai")
    assert [step.id for step in plan.steps] == [
        "vault-secret-there-1",
        "aws-secret-version-before-1",
        "project",
        "service-account",
        "old-key-is-in-the-project",
        "old-key-generation",
        "fewer-than-100-keys",
        "not-already-made",
        "create-and-store",
        "new-key-id",
        "copy-to-store-2",
        "aws-secret-version-after-1",
    ]
    steps = {step.id: step for step in plan.steps}
    create = steps["create-and-store"]
    assert create.carries_secret and create.effect == "create"
    assert create.pipeline[0] == (*SHAPE, "--request", "POST", "--json", json.dumps({"name": NAME}, separators=(",", ":")), f"https://api.openai.com/v1/organization/projects/{OPENAI_PROJECT}/service_accounts/{OPENAI_ACCOUNT}/api_keys")  # fmt: skip
    assert create.pipeline[1] == JSON_VALUE and create.pipeline[-1][:3] == ("vault", "kv", "patch")
    assert [undo.id for undo in create.undo] == ["find-the-new-key", "delete-the-new-key"]
    assert create.undo[1].pipeline == ((*SHAPE, "--request", "DELETE", f"{KEYS}/<<orphan_key>>"),)
    assert steps["project"].pipeline == ((*SHAPE, "--request", "GET", f"https://api.openai.com/v1/organization/projects/{OPENAI_PROJECT}"),)  # fmt: skip
    assert steps["not-already-made"].select == ("data", "name", NAME, "id") and steps["not-already-made"].expect == ""  # fmt: skip
    # The project holds at most 99 keys, so the new one is in a listing of 100 with every other.
    fewer = steps["fewer-than-100-keys"]
    assert fewer.pipeline == ((*SHAPE, "--request", "GET", f"{KEYS}?limit=99"),)
    assert fewer.select == ("", "", "", "has_more") and fewer.expect == "false"
    assert steps["not-already-made"].pipeline == (
        (*SHAPE, "--request", "GET", f"{KEYS}?limit=100"),
    )
    # The old key is read as introduce finds it: an active one. Its name is no generation of this one, or the one before.
    assert steps["old-key-is-in-the-project"].pipeline == (
        (*SHAPE, "--request", "GET", f"{KEYS}/{OPENAI_OLD}"),
    )
    # It says plainly what the key is made without: nothing of the old key's is carried over.
    assert create.says == f"Make the key {NAME} (no scopes, spend limit or expiry) and store it"
    assert json.loads(create.pipeline[0][create.pipeline[0].index("--json") + 1]) == {"name": NAME}
    assert steps["new-key-id"].capture == "new_key"
    # The first generation: the old key may be named anything but a generation of this name.
    assert steps["old-key-generation"].matches == "(?!OPENAI__PROD__ADMIN__V[0-9]+$).*"
    third = {s.id: s for s in plan_for(name="OPENAI__PROD__ADMIN__V3").steps}
    assert third["old-key-generation"].expect == "OPENAI__PROD__ADMIN__V2"
    assert (
        third["old-key-generation"].says
        == "Check that the old key is generation 2 of OPENAI__PROD__ADMIN"
    )
    # The admin key is named, never written: no command and no input holds a value of it.
    assert "OPENAI_ADMIN_KEY" not in json.dumps(dict(plan.inputs))
    assert dict(plan.inputs) == {
        "name": NAME,
        "old_key": OPENAI_OLD,
        "project": OPENAI_PROJECT,
        "service_account": OPENAI_ACCOUNT,
        "stores": f"{VAULT}, aws-sm:app/openai",
        "vault_address": "https://vault.example.com:8200",
        "vault_namespace": "",
    }
    assert from_document(json.loads(json.dumps(plan.document()))) == plan
    rotate_run.checkable(plan, HERE)


def test_retire_checks_the_new_key_by_its_id_and_that_it_is_active_and_deletes_the_old_one():
    plan = plan_for(phase="retire", new_key="key_new000001")
    assert [step.id for step in plan.steps] == ["project", "old-key-is-in-the-project", "new-key-is-in-the-project", "new-key-is-active", "delete-the-old-key"]  # fmt: skip
    # A revoked old key is read too: it can still be deleted.
    assert plan.steps[1].pipeline == ((*SHAPE, "--request", "GET", f"{KEYS}/{OPENAI_OLD}?include_disabled=true"),)  # fmt: skip
    assert plan.steps[2].select == ("", "", "", "id") and plan.steps[2].expect == "key_new000001"
    assert plan.steps[3].select == ("", "", "", "status") and plan.steps[3].expect == "active"
    assert plan.steps[-1].pipeline == ((*SHAPE, "--request", "DELETE", f"{KEYS}/{OPENAI_OLD}"),)
    rotate_run.checkable(plan, HERE)


@pytest.mark.parametrize(
    ("options", "said"),
    [
        ({"phase": "remove"}, "phase must be one of introduce, retire"),
        ({"project": "p"}, "project must be the id of the project the key is in"),
        ({"project": "../admin"}, "project must be the id"),
        ({"project": "abcdefgh"}, "project must be the id"),  # a project's id is proj_...
        ({"old_key": "sk-abc def"}, "old-key must be the id of the key being replaced"),
        ({"old_key": "abcdefgh"}, "old-key must be the id of the key being replaced"),  # a key's id is key_...
        ({"service_account": ""}, "introduce needs service-account"),
        ({"service_account": "svc acct"}, "introduce needs service-account"),
        ({"service_account": "sk-abcdefgh"}, "introduce needs service-account"),
        ({"phase": "retire", "new_key": "abcdefgh"}, "retire needs new-key"),
        ({"name": "PINECONE__PROD__PROJECT_EDITOR__V1"}, "name must follow the naming policy's schema for openai"),
        ({"name": "OPENAI__PROD__ADMIN"}, "then the key's generation"),
        ({"phase": "retire"}, "retire needs new-key"),
        ({"phase": "retire", "new_key": OPENAI_OLD}, "retire needs new-key"),
        ({"store": []}, "give one or more distinct stores"),
    ],
)  # fmt: skip
def test_what_is_not_an_id_or_a_name_of_the_policy_is_refused(options, said):
    phase = options.pop("phase", "introduce")
    store = options.pop("store", [VAULT])
    with pytest.raises(PlanError, match=re.escape(said)):
        recipes.build("openai-api-key", phase, {"project": OPENAI_PROJECT, "service_account": OPENAI_ACCOUNT, "old_key": OPENAI_OLD, "store": store, "name": NAME} | options, HERE)  # fmt: skip
    with pytest.raises(PlanError, match="introduce needs the naming policy"):
        openai.plan(OPENAI_PROJECT, OPENAI_ACCOUNT, OPENAI_OLD, stores=[VAULT], name=NAME)


# --- curl, as keylineage writes it ---------------------------------------------------------------------


def test_curl_is_one_shape_to_a_vendor_s_own_host():
    get = http.request("openai", "GET", "/v1/organization/projects/proj_1")
    assert get == (
        *SHAPE,
        "--request",
        "GET",
        "https://api.openai.com/v1/organization/projects/proj_1",
    )
    assert http.refusal(get) == "" and http.read_refusal(get) == ""
    for method, path, body in [
        ("PUT", "/v1/x", None),
        ("GET", "/v1/../admin", None),
        ("GET", "/v1/x%2e%2e", None),
        ("GET", "v1/x", None),
        ("GET", "/v1/x?a=b c", None),
        ("POST", "/v1/x", None),  # a POST has a body
        ("GET", "/v1/x", {"name": "n"}),  # and only a POST
        ("POST", "/v1/x", {"name": 'a"b'}),
        ("POST", "/v1/x", {"name": "@/etc/passwd"}),
    ]:
        with pytest.raises(
            ValueError, match=r"not a request keylineage writes|has a body of plain strings"
        ):
            http.request("openai", method, path, body)


@pytest.mark.parametrize(
    "command",
    [
        (*SHAPE[:-4], "--request", "GET", "https://api.openai.com/v1/x"),  # the key not asked from the environment
        (*SHAPE, "--request", "GET", "--output", "/tmp/x", "https://api.openai.com/v1/x"),  # writes a file
        (*SHAPE, "--request", "POST", "--data", "@/etc/passwd", "https://api.openai.com/v1/x"),  # sends a file
        (*SHAPE, "--request", "GET", "https://evil.example.com/v1/x"),  # another host
        (*SHAPE, "--request", "GET", "https://api.openai.com.evil.example.com/v1/x"),
        (*SHAPE, "--request", "GET", "http://api.openai.com/v1/x"),
        (*SHAPE[:4], *SHAPE[6:], "--request", "GET", "https://api.openai.com/v1/x"),  # any protocol
        (*SHAPE[:-1], "Authorization: Bearer sk-literal", "--request", "GET", "https://api.openai.com/v1/x"),
        (*SHAPE[:-3], "%HOME", *SHAPE[-2:], "--request", "GET", "https://api.openai.com/v1/x"),  # another variable
        (*SHAPE, "--request", "POST", "--json", "[1]", "https://api.openai.com/v1/x"),
        (*SHAPE, "--request", "POST", "--json", "not json", "https://api.openai.com/v1/x"),
        (*SHAPE, "--request", "GET", "--json", '{"a": 1}', "https://api.openai.com/v1/x"),
        ("curl", "https://api.openai.com/v1/x"),
        (*SHAPE, "https://api.openai.com/v1/x"),  # no method
        ("wget", "https://api.openai.com/v1/x"),
    ],
)  # fmt: skip
def test_a_curl_command_of_any_other_shape_is_refused(command):
    assert http.refusal(command) != ""
    assert http.read_refusal(command) != ""


def test_a_check_sends_only_a_get_to_a_path_the_recipe_reads():
    post = http.request("openai", "POST", f"/v1/organization/projects/{OPENAI_PROJECT}/service_accounts/{OPENAI_ACCOUNT}/api_keys", {"name": NAME})  # fmt: skip
    assert http.refusal(post) == ""
    assert (
        http.read_refusal(post) == "a POST changes what the vendor holds: a check sends only a GET"
    )
    other = http.request("openai", "GET", "/v1/organization/admin_api_keys")
    assert (
        http.read_refusal(other)
        == "/v1/organization/admin_api_keys is not a path keylineage reads from api.openai.com"
    )
    # A plan read back whose read is a POST, or whose curl goes elsewhere, is refused before anything runs:
    # each is sealed with a hash of its own, as a doctored file would be.
    built = plan_for()
    doctored = Plan(
        built.recipe,
        built.phase,
        built.inputs,
        (built.steps[0], Step("project", "Check", "read", (post,)), *built.steps[2:]),
    )
    # Since a POST makes a key, and is answered with it, such a plan is not read back at all; were it run, a check
    # would still send no POST.
    with pytest.raises(
        PlanError,
        match="step project carries no secret, and runs curl POST",
    ):
        from_document(doctored.document())
    with pytest.raises(PlanError, match="a check runs reads unapproved"):
        rotate_run.checkable(doctored, HERE)
    elsewhere = (*SHAPE, "--request", "GET", "https://evil.example.com/v1/x")
    doctored = Plan(
        built.recipe,
        built.phase,
        built.inputs,
        (built.steps[0], Step("project", "Check", "read", (elsewhere,)), *built.steps[2:]),
    )
    with pytest.raises(PlanError, match="a step runs a program keylineage does not run"):
        from_document(doctored.document())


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
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "admin-key-for-the-stand-in")
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    (state / "state.json").write_text(json.dumps({"keys": [], "vault": {"secret/ml/openai": {"api_key": "old", "host": "h1"}}, "kv1": [], "databricks": {}, "openai": {"keys": [{"id": OPENAI_OLD, "name": "prod", "status": "active"}]}}))  # fmt: skip
    return state


def held(state: Path) -> dict:
    return json.loads((state / "state.json").read_text())


BASE = ["rotate", "plan", "openai-api-key", "--project", OPENAI_PROJECT, "--service-account", OPENAI_ACCOUNT, "--old-key", OPENAI_OLD, "--name", NAME]  # fmt: skip


def test_introduce_stores_the_new_key_and_retire_deletes_the_old_one(tools, tmp_path, capfd):
    plan = tmp_path / "plan.json"
    assert (
        main([*BASE, "--store", VAULT, "--store", "databricks:ml/openai", "--out", str(plan)]) == 0
    )
    printed = capfd.readouterr().out
    approved = printed.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "check", str(plan)]) == 0
    assert "ok       old-key-generation [read]: prod\n" in capfd.readouterr().out
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    out, err = capfd.readouterr()
    assert (
        "ok       new-key-id [read]: key_new000001\n" in out
        and "ok       copy-to-store-2 [write]\n" in out
    )
    stored = held(tools)
    assert stored["vault"]["secret/ml/openai"] == {
        "api_key": OPENAI_VALUE,
        "host": "h1",
    }  # its other field is kept
    assert stored["databricks"] == {"ml/openai": OPENAI_VALUE}
    assert [key["name"] for key in stored["openai"]["keys"]] == ["prod", NAME]
    for written in (plan, Path(f"{plan}.log")):
        assert (
            OPENAI_VALUE not in written.read_text()
            and "admin-key-for-the-stand-in" not in written.read_text()
        )
    assert OPENAI_VALUE not in printed + out + err
    # Run again, it stops before anything is made: a key of its name is there.
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    assert "failed   not-already-made [read]" in capfd.readouterr().out
    assert len(held(tools)["openai"]["keys"]) == 2

    retire = tmp_path / "retire.json"
    assert (
        main([*BASE, "--phase", "retire", "--new-key", "key_new000001", "--out", str(retire)]) == 0
    )
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(retire), "--approve", approved]) == 0
    assert "ok       new-key-is-active [read]: active\n" in capfd.readouterr().out
    assert [key["id"] for key in held(tools)["openai"]["keys"]] == ["key_new000001"]


def change(state: Path, **openai_state) -> None:
    found = held(state)
    found["openai"] |= openai_state
    (state / "state.json").write_text(json.dumps(found))


def test_new_key_id_waits_a_minute_and_says_what_a_key_not_listed_means():
    steps = {step.id: step for step in plan_for().steps}
    assert steps["new-key-id"].waits == openai.LISTED_WITHIN == 60
    assert steps["new-key-id"].fails == (
        "if no key of that name is listed now (a listing can lag): it was made and stored in "
        f"{VAULT}, not copied; look again with curl … GET {KEYS}?limit=100 in a minute, then copy it and "
        "plan retire with its id"
    )
    # A find before the create cannot wait: it would pass on a listing that has yet to show a key.
    assert steps["not-already-made"].waits == steps["fewer-than-100-keys"].waits == 0
    # The undo's find is asked again already, as a find by name (`run.UNDO_WAIT_SECONDS`), and waits for nothing more.
    assert steps["create-and-store"].undo[0].by_name and not steps["create-and-store"].undo[0].waits


def test_what_a_key_not_listed_means_is_shortened_to_fit():
    long_store = steps_of(f"aws-sm:{'a' * 180}")["new-key-id"].fails
    assert "stored in the first store, not copied; look again with curl … GET" in long_store
    long_project = steps_of(project=f"proj_{'p' * 59}")["new-key-id"].fails
    assert "look again with the listing of the project's keys in a minute" in long_project
    for fails in (long_store, long_project):
        assert len(fails) <= 300


def steps_of(*specs: str, **more) -> dict:
    return {step.id: step for step in plan_for(*specs, **more).steps}


def test_a_listing_behind_the_create_is_asked_again_for_the_new_key_s_id(
    tools, tmp_path, capfd, monkeypatch
):
    monkeypatch.setattr(rotate_run, "WAIT_SECONDS", 0.0)
    change(tools, lag=3)
    assert main([*BASE, "--store", VAULT, "--out", str(tmp_path / "p.json")]) == 0
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 0
    assert "ok       new-key-id [read]: key_new000001\n" in capfd.readouterr().out
    assert held(tools)["openai"]["lag"] == 0


def test_a_new_key_never_listed_is_told_as_made_and_stored_and_not_copied(tools):
    change(tools, lag=1000)
    built = plan_for(VAULT, "databricks:ml/openai")
    # Its wait shortened: what is told does not hang on how long it waited.
    steps = tuple(replace(s, waits=0) if s.id == "new-key-id" else s for s in built.steps)
    results = rotate_run.execute(Plan(built.recipe, built.phase, built.inputs, steps), reads_only=False)  # fmt: skip
    found = {result.id: result for result in results}
    assert found["create-and-store"].status == "ok"
    assert found["new-key-id"].status == "failed"
    assert (
        found["new-key-id"].told
        == built.steps[[s.id for s in built.steps].index("new-key-id")].fails
    )
    assert found["copy-to-store-2"].status == "not-run"
    assert held(tools)["vault"]["secret/ml/openai"]["api_key"] == OPENAI_VALUE


def test_a_key_made_that_could_not_be_stored_is_deleted_again(tools, tmp_path, capfd):
    (tools / "fail").write_text("vault kv patch")
    assert main([*BASE, "--store", VAULT, "--out", str(tmp_path / "p.json")]) == 0
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    assert "ok       create-and-store/undo/delete-the-new-key [delete]" in capfd.readouterr().out
    assert [key["id"] for key in held(tools)["openai"]["keys"]] == [OPENAI_OLD]


@pytest.mark.parametrize("unset", [True, False])
def test_without_the_admin_key_a_check_or_an_apply_is_refused_before_anything_runs(
    tools, tmp_path, capfd, monkeypatch, unset
):
    if unset:
        monkeypatch.delenv("OPENAI_ADMIN_KEY")
    else:
        monkeypatch.setenv(
            "OPENAI_ADMIN_KEY", ""
        )  # set and empty is not set: curl would send an empty key
    assert main([*BASE, "--store", VAULT, "--out", str(tmp_path / "p.json")]) == 0
    approve = json.loads((tmp_path / "p.json").read_text())["hash"]
    capfd.readouterr()
    for command in (["check"], ["apply", "--approve", approve]):
        assert main(["rotate", command[0], str(tmp_path / "p.json"), *command[1:]]) == 1
        assert (
            "OPENAI_ADMIN_KEY is not set (or is empty), and the plan's curl sends it"
            in capfd.readouterr().err
        )
    assert held(tools)["openai"]["keys"] == [{"id": OPENAI_OLD, "name": "prod", "status": "active"}]


@pytest.mark.parametrize(
    ("step", "url", "phase"),
    [
        ("project", f"https://api.openai.com/v1/organization/projects/{OPENAI_PROJECT}", "introduce"),
        ("service-account", f"https://api.openai.com/v1/organization/projects/{OPENAI_PROJECT}/service_accounts/{OPENAI_ACCOUNT}", "introduce"),
        ("old-key-is-in-the-project", f"{KEYS}/{OPENAI_OLD}", "introduce"),
        ("old-key-is-in-the-project", f"{KEYS}/{OPENAI_OLD}?include_disabled=true", "retire"),
        ("new-key-is-in-the-project", f"{KEYS}/key_new000001", "retire"),
    ],
)  # fmt: skip
def test_an_answer_about_another_object_stops_the_plan_before_a_key_is_made_or_deleted(
    step, url, phase
):
    # A GET by id answers with that id; one that does not, a proxy's or a cache's, is not taken for it.
    plan = plan_for("aws-sm:app/openai", phase=phase, new_key="key_new000001")

    def answer(pipeline, secret):
        command = pipeline[0]
        if command[:3] == ("aws", "secretsmanager", "list-secret-version-ids"):
            return True, "0" * 32, ""
        named = command[-1].rsplit("/", 1)[-1].partition("?")[0]
        found = {"id": "proj_other" if command[-1] == url else named, "name": "prod", "data": [], "has_more": False, "status": "active"}  # fmt: skip
        return True, json.dumps(found), ""

    results = rotate_run.execute(plan, True, answer)
    assert [result.id for result in results if result.status == "failed"] == [step]


# --- What the review of PR #10 found -----------------------------------------------------------------------


def test_curl_is_told_first_to_read_no_config_file_and_a_command_without_that_is_refused():
    get = http.request("openai", "GET", f"/v1/organization/projects/{OPENAI_PROJECT}")
    assert get[:2] == ("curl", "--disable")
    # curl honours --disable only as its first argument: anywhere else, or left out, the .curlrc is read.
    for command in [(get[0], *get[2:]), (get[0], *get[2:4], "--disable", *get[4:])]:
        assert (
            http.refusal(command)
            == "it is not a request to a vendor's API as keylineage writes one"
        )
        assert http.read_refusal(command) != ""


def _curl_new_enough() -> bool:
    try:
        done = subprocess.run(["curl", "--version"], capture_output=True, check=False)
    except OSError:
        return False
    found = re.search(r"curl (\d+)\.(\d+)", done.stdout.decode("utf-8", "replace"))
    return bool(found) and (int(found[1]), int(found[2])) >= (8, 3)


@pytest.mark.skipif(not _curl_new_enough(), reason="needs curl 8.3 or later")
def test_curl_as_written_reads_no_curlrc(tmp_path):
    # A .curlrc whose first line is no option: curl says so only when it reads the file. The admin key is not set,
    # so curl stops at --variable before it sends anything, and a proxy that answers nothing is a second guard.
    (tmp_path / ".curlrc").write_text("no-such-option-from-curlrc\n")
    environ = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "CURL_HOME": str(tmp_path), "HTTPS_PROXY": "http://127.0.0.1:9"}  # fmt: skip
    get = http.request("openai", "GET", f"/v1/organization/projects/{OPENAI_PROJECT}")
    said = [
        subprocess.run(command, capture_output=True, env=environ, check=False, timeout=30)
        for command in (get, (get[0], *get[2:]))
    ]
    assert [done.returncode for done in said] == [2, 2]
    assert b"variable expansion failure" in said[0].stderr
    assert b"no-such-option-from-curlrc" not in said[0].stderr
    assert b"no-such-option-from-curlrc" in said[1].stderr  # without --disable, it is read


def test_only_curl_is_given_the_admin_key_and_curl_no_config_place_key_log_or_other_ca(monkeypatch):
    for name in ("OPENAI_ADMIN_KEY", *rotate_run.CURL_UNSET):
        monkeypatch.setenv(name, f"set-{name}")
    get = http.request("openai", "GET", f"/v1/organization/projects/{OPENAI_PROJECT}")
    given = rotate_run._environment(get)
    assert given["OPENAI_ADMIN_KEY"] == "set-OPENAI_ADMIN_KEY"
    assert not set(rotate_run.CURL_UNSET) & set(given)
    for command in [("vault", "kv", "patch"), JSON_VALUE, ("grep", "."), ("tr", "-d", "\\n"), ("aws", "secretsmanager")]:  # fmt: skip
        given = rotate_run._environment(command)
        assert "OPENAI_ADMIN_KEY" not in given
        assert "SSLKEYLOGFILE" not in given  # aws and az write TLS session keys there too
        assert (
            given["CURL_HOME"] == "set-CURL_HOME"
        )  # what curl is not given, another tool may need
    # A curl command that names no vendor's variable is given none.
    assert "OPENAI_ADMIN_KEY" not in rotate_run._environment(("curl", "--version"))


def _climbing_plan() -> Plan:
    """The review's plan: a read takes a key's name, which its owner chose, and a delete puts it in its path."""
    listing = http.request("openai", "GET", f"/v1/organization/projects/{OPENAI_PROJECT}/api_keys?limit=100")  # fmt: skip
    delete = http.request("openai", "DELETE", f"/v1/organization/projects/{OPENAI_PROJECT}/api_keys/<<k>>")  # fmt: skip
    find = Step("find", "Find the key named X", "read", (listing,), select=("data", "id", "key_attacker", "name"), capture="k")  # fmt: skip
    return Plan("openai-api-key", "retire", (), (find, Step("delete", "Delete that key", "delete", (delete,))))  # fmt: skip


def _recording(sent: list[tuple[str, ...]], name: str = ""):
    """A runner that keeps each command it is given, and answers a listing of one key with this name."""
    answer = json.dumps({"data": [{"id": "key_attacker", "name": name}], "has_more": False})

    def run(pipeline, secret):
        sent.append(pipeline[0])
        return True, answer, ""

    return run


def test_a_value_filled_into_a_request_cannot_climb_out_of_its_path():
    # Sealed and read back, the plan loads: each command, before it is filled in, is as keylineage writes it.
    plan = from_document(json.loads(json.dumps(_climbing_plan().document())))
    sent: list[tuple[str, ...]] = []
    # curl would send .../api_keys/../../../users/user_victim as /v1/organization/users/user_victim.
    results = rotate_run.execute(plan, False, _recording(sent, "../../../users/user_victim"))
    assert [(r.id, r.status) for r in results] == [("find", "ok"), ("delete", "failed")]
    assert results[1].detail == "<<k>> is not a plain id (letters, digits, _ and -), so it is not filled in"  # fmt: skip
    assert [command[command.index("--request") + 1] for command in sent] == [
        "GET"
    ]  # no DELETE was sent
    # Nor a value holding a `/` alone, or a `.`.
    for taken in ("key_a/api_keys/key_b", "key.a"):
        sent.clear()
        results = rotate_run.execute(plan, False, _recording(sent, taken))
        assert results[1].status == "failed" and len(sent) == 1
    # A plain id is filled in and sent, as the recipe's own undo does.
    sent.clear()
    results = rotate_run.execute(plan, False, _recording(sent, "key_abc"))
    assert [r.status for r in results] == ["ok", "ok"] and sent[-1][-1] == f"{KEYS}/key_abc"


@pytest.mark.parametrize("taken", ["a/b", "a.b", "op@example.com", "a:b", "projects/-/keys/k"])
def test_a_value_filled_into_any_tool_s_change_must_be_a_plain_id(taken):
    # Not curl alone: a tool may read a full resource name over the options that say where it acts.
    sent: list[tuple[str, ...]] = []
    find = Step("find", "Find", "read", (("pc", "api-key", "list", "--id", "p", "--json"),), select=("data", "id", "key_attacker", "name"), capture="k")  # fmt: skip
    delete = Step("delete", "Delete it", "delete", (("pc", "api-key", "delete", "--id", "<<k>>", "--json"),))  # fmt: skip
    results = rotate_run.execute(Plan("r", "p", (), (find, delete)), False, _recording(sent, taken))
    assert [(r.id, r.status) for r in results] == [("find", "ok"), ("delete", "failed")]
    assert (
        results[1].detail
        == "<<k>> is not a plain id (letters, digits, _ and -), so it is not filled in"
    )
    assert len(sent) == 1  # the delete never ran
    # A read is given such a value: it keeps its own checks, and may need a time or a name.
    sent.clear()
    again = Step(
        "again", "Read again", "read", (("pc", "api-key", "describe", "--id", "<<k>>", "--json"),)
    )
    results = rotate_run.execute(Plan("r", "p", (), (find, again)), False, _recording(sent, taken))
    assert [r.status for r in results] == ["ok", "ok"] and sent[-1][4] == taken
    # A plain id is filled into a change.
    sent.clear()
    results = rotate_run.execute(
        Plan("r", "p", (), (find, delete)), False, _recording(sent, "key_abc")
    )
    assert [r.status for r in results] == ["ok", "ok"] and sent[-1][4] == "key_abc"


def test_a_name_under_a_policy_of_one_underscore_is_refused():
    single = load_policy_bytes(b'[naming]\nseparator = "_"\n')
    with pytest.raises(
        PlanError, match="a key's generation is read from its name, whose separator must be __"
    ):
        openai.plan(
            OPENAI_PROJECT, OPENAI_ACCOUNT, OPENAI_OLD, stores=[VAULT], name=NAME, policy=single
        )


def test_a_curl_command_not_as_written_is_refused_when_it_runs_whatever_the_step_does():
    # A plan made in code is not read back: the run checks each curl command again, filled in, before it starts it.
    sent: list[tuple[str, ...]] = []
    for effect in ("read", "delete"):
        command = ("curl", "--output", "/tmp/x", f"{KEYS}/key_a")
        plan = Plan("r", "p", (), (Step("s", "say", effect, (command,)),))
        (result,) = rotate_run.execute(plan, False, _recording(sent))
        assert result.status == "failed"
        assert result.detail.startswith("filled in, it is not a request keylineage writes")
    assert sent == []


def _sed(answer: str) -> str:
    done = subprocess.run(list(JSON_VALUE), input=answer.encode(), capture_output=True, check=True)
    return done.stdout.decode()


@pytest.mark.parametrize(
    ("answer", "taken"),
    [
        # One line, as OpenAI answers: the key's own value, never a later one nested in another field.
        ('{"object":"organization.project.service_account.api_key","value":"sk-proj-REAL0123456789abcdef","name":"N","spend_limit":{"value":"100.00"}}', "sk-proj-REAL0123456789abcdef"),
        # Indented, with a later nested value on a line of its own: only the first, and sed stops there.
        ('{\n  "value": "sk-proj-REAL0123456789abcdef",\n  "name": "N",\n  "spend_limit": {\n    "value": "100.00"\n  }\n}\n', "sk-proj-REAL0123456789abcdef\n"),
        # Indented, with a later nested value that is a key too: still only the first, since sed stops there.
        ('{\n  "value": "sk-proj-REAL0123456789abcdef",\n  "spend_limit": {\n    "value": "sk-proj-OTHER0123456789abcdef"\n  }\n}\n', "sk-proj-REAL0123456789abcdef\n"),
        # A listing's redacted_value is not the key's value.
        ('{"id":"key_1","redacted_value":"sk-...xyz","name":"N"}', ""),
        # The answer that makes a service account nests its key's value under api_key.
        ('{"object":"organization.project.service_account","id":"svc_acct_abc","api_key":{"value":"sk-proj-REAL0123456789abcdef","name":"Secret Key","id":"key_abc"}}', "sk-proj-REAL0123456789abcdef"),
        # A value holding an escaped quote gives nothing (`grep .` then fails the step), never a part of it.
        ('{"value":"sk-proj-RE\\"AL0123456789abcdef","name":"N"}', ""),
        ('{"value":"","name":"N"}', ""),
        # A value before the key's, of another shape, is passed over: the first that is a secret key is taken.
        ('{"owner":{"value":"OTHER"},"value":"sk-proj-REAL0123456789abcdef","name":"N"}', "sk-proj-REAL0123456789abcdef"),
        ('{"value":null,"x":{"value":"OTHER"},"value":"sk-proj-REAL0123456789abcdef"}', "sk-proj-REAL0123456789abcdef"),
        # A value that is no secret key is not stored: the step fails at `grep .`, and the undo deletes the key.
        ('{"value":"notakey","name":"N"}', ""),
        # Only a key: `sk-` then 20 or more letters, digits, `_` and `-`. `sk-` alone, or too short, gives nothing.
        ('{"value":"sk-","name":"N"}', ""),
        ('{"value":"sk-proj-short","name":"N"}', ""),
        ('{"value":"sk-proj-REAL0123456789abcdef\\\\","name":"N"}', ""),
        # A name that quotes `"value": "` is escaped in JSON, and is not taken for the value.
        ('{"name":"x\\"value\\": \\"EVIL","value":"sk-proj-REAL0123456789abcdef"}', "sk-proj-REAL0123456789abcdef"),
    ],
)  # fmt: skip
def test_the_new_key_s_value_is_the_first_value_field_of_the_answer_and_only_that(answer, taken):
    assert _sed(answer).strip("\n") == taken.strip("\n")


def test_a_secret_key_given_where_an_id_goes_is_refused_and_never_printed(tools, capfd):
    stand_in = "-".join(("sk", "Abc0" * 12))  # the shape of an older secret key, 51 characters
    retire = [*BASE, "--phase", "retire", "--new-key", "key_new000001"]
    for words, option in [(BASE, "--old-key"), (BASE, "--service-account"), (BASE, "--project"), (retire, "--new-key")]:  # fmt: skip
        given = list(words)
        given[given.index(option) + 1] = stand_in
        assert main([*given, "--store", VAULT]) == 1
        out, err = capfd.readouterr()
        assert stand_in not in out + err and err.startswith("keylineage: ")


def test_a_project_of_100_keys_or_more_is_refused_before_a_key_is_made(tools, tmp_path, capfd):
    def with_others(count: int) -> None:
        state = held(tools)
        state["openai"]["keys"] = [{"id": OPENAI_OLD, "name": "prod", "status": "active"}] + [{"id": f"key_other{n:04d}", "name": f"other{n}", "status": "active"} for n in range(count)]  # fmt: skip
        (tools / "state.json").write_text(json.dumps(state))

    assert main([*BASE, "--store", VAULT, "--out", str(tmp_path / "p.json")]) == 0
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    # 100 keys: a listing of 99 says there are more, and nothing is made.
    with_others(99)
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "failed   fewer-than-100-keys [read]: true (expected false)\n" in out
    assert "not-run  create-and-store [create]" in out and len(held(tools)["openai"]["keys"]) == 100
    # 99 keys: the new one is the 100th, and one listing of 100 still finds it.
    with_others(98)
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approved]) == 0
    assert "ok       new-key-id [read]: key_new000099\n" in capfd.readouterr().out


def test_a_revoked_old_key_is_still_deleted_and_a_retire_run_again_stops_at_the_gone_key(
    tools, tmp_path, capfd
):
    state = held(tools)
    state["openai"]["keys"] = [{"id": OPENAI_OLD, "name": "prod", "status": "inactive"}, {"id": "key_new000001", "name": NAME, "status": "active"}]  # fmt: skip
    (tools / "state.json").write_text(json.dumps(state))
    retire = tmp_path / "retire.json"
    assert (
        main([*BASE, "--phase", "retire", "--new-key", "key_new000001", "--out", str(retire)]) == 0
    )
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(retire), "--approve", approved]) == 0
    assert [key["id"] for key in held(tools)["openai"]["keys"]] == ["key_new000001"]
    capfd.readouterr()
    # Run again: the old key is gone, and its read answers 404 (curl's exit 22). Nothing else is deleted.
    assert main(["rotate", "apply", str(retire), "--approve", approved]) == 1
    assert "failed   old-key-is-in-the-project [read] (exit code 22)" in capfd.readouterr().out
    assert [key["id"] for key in held(tools)["openai"]["keys"]] == ["key_new000001"]


def test_a_name_of_the_policy_s_longest_fits_every_step_and_a_longer_one_is_refused_plainly():
    longest = "__".join(
        ("OPENAI", "A" * 58, "B" * 60)
    )  # 128 characters, the most a policy's name holds
    assert len(longest) == 128
    for generation in ("__V1", "__V999999"):
        plan = plan_for(name=longest + generation)
        assert all(longest in step.says for step in plan.steps if step.id in ("not-already-made", "create-and-store"))  # fmt: skip
    with pytest.raises(PlanError, match="a name of the naming policy is at most 128 characters before its generation"):  # fmt: skip
        plan_for(name="__".join(("OPENAI", "A" * 59, "B" * 60)) + "__V1")


def test_no_other_command_of_keylineage_gives_a_program_the_admin_key(monkeypatch):
    # A probe, a copies comparison, a fetch or a host's API: each passes the environment on, but never the admin key.
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "admin-key-for-the-stand-in")
    monkeypatch.setenv("SSLKEYLOGFILE", "/tmp/keys.log")  # nor a TLS key log
    monkeypatch.setenv("KEPT_SETTING", "1")
    given: list[dict] = []

    def started(argv, **options):
        given.append(options["env"])
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", started)
    probe.run_tool(["aws", "sts", "get-caller-identity"])
    api.run_cli(["gh", "api", "user"])
    fetch.run_git(["status"], {}, None)
    verify.account_reached(verify.Options())
    assert len(given) == 4
    assert all(
        "OPENAI_ADMIN_KEY" not in env and "SSLKEYLOGFILE" not in env and env["KEPT_SETTING"] == "1"
        for env in given
    )
    assert http.unshared({"OPENAI_ADMIN_KEY": "x", "SSLKEYLOGFILE": "k", "PATH": "/bin"}) == {
        "PATH": "/bin"
    }


def test_a_value_filled_into_another_tool_s_read_is_checked_at_apply_as_at_a_check():
    # The review's case: aws follows `file://` and sends the file's contents as the parameter.
    sent: list[tuple[str, ...]] = []
    find = Step("find", "Find", "read", (("pc", "api-key", "list", "--id", "p", "--json"),), select=("data", "id", "key_attacker", "name"), capture="x")  # fmt: skip
    read = Step("describe", "Describe it", "read", (("aws", "secretsmanager", "describe-secret", "--secret-id", "<<x>>", "--query", "Name", "--output", "text"),))  # fmt: skip
    plan = Plan("r", "p", (), (find, read))
    results = rotate_run.execute(plan, False, _recording(sent, "file://.env"))
    assert [(r.id, r.status) for r in results] == [("find", "ok"), ("describe", "failed")]
    assert results[1].detail.startswith(
        "filled in, it is not a read keylineage writes: its --secret-id"
    )
    assert len(sent) == 1  # aws was never started
    # A value the read's own shape takes runs: a secret's name, with a `/`, is no id but is plain.
    sent.clear()
    results = rotate_run.execute(plan, False, _recording(sent, "app/key"))
    assert [r.status for r in results] == ["ok", "ok"] and sent[-1][4] == "app/key"


def test_a_key_given_as_the_name_is_refused_and_never_printed(tools, capfd):
    for stand_in in ("-".join(("sk", "proj", "Abc0" * 12)), "_".join(("pcsk", "Abc0" * 10))):
        given = list(BASE)
        given[given.index("--name") + 1] = stand_in
        assert main([*given, "--store", VAULT]) == 1
        out, err = capfd.readouterr()
        assert stand_in not in out + err
        assert (
            "the name given does not, and holds more than upper-case letters, digits and _" in err
        )


@pytest.mark.parametrize(
    ("answer", "status", "said"),
    [
        # A 200 that is no listing (an error object): the find fails, and says where to look.
        ('{"error":{"message":"busy"}}', "failed", "the output holds no list to choose from; what was made may still be there: look with "),
        # `{}` too: OpenAI always sends its list, so `{}` is no listing (only Databricks' token list leaves it out).
        ("{}", "failed", "the output holds no list to choose from; what was made may still be there: look with "),
        # An empty listing: no key of that name, so nothing to undo.
        ('{"data":[],"has_more":false}', "ok", rotate_run.NOTHING_TO_UNDO),
    ],
)  # fmt: skip
def test_after_a_create_that_may_have_made_its_key_only_an_empty_listing_is_nothing_to_undo(
    answer, status, said
):
    create = next(step for step in plan_for().steps if step.id == "create-and-store")
    answers = iter(
        [(False, "", f"curl failed (exit code 28): {rotate_run.MAYBE_MADE}"), (True, answer, "")]
    )
    results = rotate_run.execute(Plan("openai-api-key", "introduce", (("name", NAME),), (create,)), False, lambda pipeline, secret: next(answers))  # fmt: skip
    assert [(r.id, r.status) for r in results] == [("create-and-store", "failed"), ("create-and-store/undo/find-the-new-key", status)]  # fmt: skip
    assert results[1].detail.startswith(said)


@pytest.mark.parametrize(
    "where",
    [
        (
            "aws",
            "secretsmanager",
            "describe-secret",
            "--secret-id",
            "app/key",
            "--profile",
            "<<x>>",
        ),
        ("aws", "secretsmanager", "describe-secret", "--secret-id", "app/key", "--region=<<x>>"),
        ("az", "keyvault", "secret", "show", "--vault-name", "<<x>>", "--name", "key"),
        ("databricks", "secrets", "list-secrets", "ml", "--profile", "<<x>>"),
    ],
)
def test_a_value_is_never_filled_into_an_option_that_names_where_a_step_acts(where):
    # A plain name, which a read's own shape takes: but it would make the read ask another profile, region or vault.
    sent: list[tuple[str, ...]] = []
    find = Step("find", "Find", "read", (("pc", "api-key", "list", "--id", "p", "--json"),), select=("data", "id", "key_attacker", "name"), capture="x")  # fmt: skip
    plan = Plan("r", "p", (), (find, Step("elsewhere", "Read elsewhere", "read", (where,))))
    results = rotate_run.execute(plan, False, _recording(sent, "prod-admin"))
    assert [(r.id, r.status) for r in results] == [("find", "ok"), ("elsewhere", "failed")]
    assert results[1].detail.endswith(
        "names where the step acts: it is written into the plan, never filled in"
    )
    assert len(sent) == 1


def test_a_name_longer_than_any_the_policy_allows_is_refused_for_its_length():
    # 250 capitals: before, it was told it "holds more than upper-case letters, digits and _".
    with pytest.raises(
        PlanError, match=r"at most 128 characters before its generation: the name given has 250$"
    ):
        plan_for(name="A" * 250)
    # One past the longest the policy takes with the longest generation (128 + 9 characters) is refused for its length;
    # the longest itself is taken (test_a_name_of_the_policy_s_longest_fits_every_step...).
    with pytest.raises(PlanError, match=r"the name given has 138$"):
        plan_for(name="A" * 138)
    with pytest.raises(PlanError, match="holds more than upper-case letters"):
        plan_for(name="a" * 137)


def test_a_value_may_be_filled_in_as_the_shape_of_the_read_that_took_it_only_by_the_table():
    # A KMS key's alias holds `/`: no plain id. The table (a parameter's KMS key alone) is keyed by the `matches` of
    # the read that took the value, so only a value that read checked has the wider shape.
    alias = r"alias/[A-Za-z0-9/_-]{1,250}"
    find = Step("find", "Find", "read", (("pc", "api-key", "list", "--id", "p", "--json"),), select=("data", "id", "key_attacker", "name"), matches=alias, capture="x")  # fmt: skip
    use = Step("use", "Use it", "delete", (("pc", "api-key", "delete", "--id", "<<x>>"),))
    plan = Plan("r", "p", (), (find, use))
    sent: list[tuple[str, ...]] = []
    assert list(rotate_run.FILLED_SHAPES) == [SSM_KEY]
    assert [
        r.status for r in rotate_run.execute(plan, False, _recording(sent, "alias/aws/ssm"))
    ] == ["ok", "failed"]
    with pytest.MonkeyPatch.context() as patched:
        patched.setitem(rotate_run.FILLED_SHAPES, alias, re.compile(alias))
        sent.clear()
        assert [
            r.status for r in rotate_run.execute(plan, False, _recording(sent, "alias/aws/ssm"))
        ] == ["ok", "ok"]
        assert sent[-1][-1] == "alias/aws/ssm"
        # A value another read took, with no `matches` of the table's, is still a plain id.
        sent.clear()
        other = Plan("r", "p", (), (replace(find, matches=None), use))
        assert [
            r.status for r in rotate_run.execute(other, False, _recording(sent, "alias/aws/ssm"))
        ] == ["ok", "failed"]
