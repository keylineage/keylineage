"""Google Cloud service account keys, through `gcloud`: a new key file made straight into a store, the old key disabled, then deleted.

The stand-ins (`fake_pinecone.py`) are real programs on the path, so the pipes between them are real. The key
file's private key is a planted string: no test may find it in anything keylineage prints or writes.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import stat
import sys
from pathlib import Path

import pytest
from fake_pinecone import GCP_ACCOUNT, GCP_OLD, GCP_PRIVATE, GCP_PROJECT, gcp_key_file, gcp_state

from keylineage.cli import main
from keylineage.rotate import gcp_iam, recipes
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import NOT_EMPTY, STRIP_NEWLINES, Plan, PlanError, Step, from_document

HERE = {"VAULT_ADDR": "https://vault.example.com:8200"}
VAULT = "vault:[secret]ml/gcp#key_file"
NEW = f"{3:040x}"  # the third key: the old one, another, then the one made
OLD_MADE = "2020-06-01T09:00:00Z"  # when the stand-in's old key was made
OTHER = "f" * 40
LIST = (
    "gcloud",
    "iam",
    "service-accounts",
    "keys",
    "list",
    f"--iam-account={GCP_ACCOUNT}",
    "--managed-by=user",
    f"--project={GCP_PROJECT}",
)


@pytest.fixture(autouse=True)
def _vault_here(monkeypatch):
    # The plans are made for this Vault server, and a plan runs only where the shell asks (`run.vault_refusal`).
    monkeypatch.setenv("VAULT_ADDR", HERE["VAULT_ADDR"])
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)


def plan_for(*specs: str, phase: str = "introduce", **more):
    options = {
        "service_account": GCP_ACCOUNT,
        "project": GCP_PROJECT,
        "old_key": GCP_OLD,
        "store": list(specs or [VAULT]),
        **more,
    }
    return recipes.build("gcp-service-account-key", phase, options, HERE)


# --- The plan ------------------------------------------------------------------------------------------

IDS = "--format=value(name.scope(keys))"
STATUS = "--format=value(disabled.yesno(yes=disabled,no=enabled))"


def test_introduce_reads_before_it_makes_the_key_and_pipes_the_key_file_into_the_first_store():
    plan = plan_for(VAULT, "aws-sm:app/gcp")
    assert [step.id for step in plan.steps] == [
        "vault-secret-there-1",
        "aws-secret-version-before-1",
        "who",
        "acting-as",
        "service-account",
        "old-key-made",
        "room-for-a-key",
        "not-already-made",
        "create-and-store",
        "new-key-id",
        "copy-to-store-2",
        "aws-secret-version-after-1",
    ]
    steps = {step.id: step for step in plan.steps}
    create = steps["create-and-store"]
    assert create.carries_secret and create.effect == "create"
    # `-`: gcloud writes the key file to standard output, and nothing else there.
    assert create.pipeline[0] == ("gcloud", "iam", "service-accounts", "keys", "create", "-", f"--iam-account={GCP_ACCOUNT}", "--key-file-type=json", f"--project={GCP_PROJECT}")  # fmt: skip
    assert create.pipeline[1:3] == (NOT_EMPTY, STRIP_NEWLINES)
    assert create.pipeline[-1][:3] == ("vault", "kv", "patch")
    assert [undo.id for undo in create.undo] == ["find-the-new-key", "delete-the-new-key"]
    find, delete = create.undo
    newer = ((*LIST, "--filter=validAfterTime><<old_made>>", IDS),)
    assert (
        find.pipeline == steps["new-key-id"].pipeline == steps["not-already-made"].pipeline == newer
    )
    assert steps["not-already-made"].expect == ""
    assert find.matches == gcp_iam.KEY_ID and find.capture == "orphan_key"
    assert delete.pipeline == (("gcloud", "iam", "service-accounts", "keys", "delete", "<<orphan_key>>", f"--iam-account={GCP_ACCOUNT}", f"--project={GCP_PROJECT}", "--quiet"),)  # fmt: skip
    # The old key's own time is the mark: a key dated in the future is not found.
    assert steps["old-key-made"].pipeline == ((*LIST, f"--filter=name~/keys/{GCP_OLD}$ AND validAfterTime<-PT0S", "--format=value(validAfterTime)"),)  # fmt: skip
    assert (
        steps["old-key-made"].capture == "old_made"
        and steps["old-key-made"].matches == gcp_iam.MADE
    )
    assert steps["acting-as"].pipeline == (("gcloud", "config", "get-value", "auth/impersonate_service_account"),)  # fmt: skip
    assert steps["service-account"].expect == GCP_PROJECT
    assert steps["new-key-id"].capture == "new_key"
    assert dict(plan.inputs) == {
        "old_key": GCP_OLD,
        "project": GCP_PROJECT,
        "service_account": GCP_ACCOUNT,
        "stores": f"{VAULT}, aws-sm:app/gcp",
        "vault_address": "https://vault.example.com:8200",
        "vault_namespace": "",
    }
    assert from_document(json.loads(json.dumps(plan.document()))) == plan
    rotate_run.checkable(plan, HERE)


@pytest.mark.parametrize(
    ("listed", "room"),
    [
        ([GCP_OLD], True),
        ([f"{n:040x}" for n in range(1, 10)], True),
        ([f"{n:040x}" for n in range(1, 11)], False),  # ten: no room for an eleventh
        ([], False),
        (["not-a-key-id"], False),
    ],
)
def test_the_room_for_a_key_is_nine_keys_at_most(listed, room):
    pattern = {step.id: step for step in plan_for().steps}["room-for-a-key"].matches
    assert (re.fullmatch(pattern, "\n".join(listed)) is not None) == room


def test_retire_disables_the_old_key_and_remove_deletes_it_once_disabled():
    retire = plan_for(phase="retire", new_key=NEW)
    assert [step.id for step in retire.steps] == ["who", "acting-as", "service-account", "old-key-made", "new-key-is-enabled", "old-key-is-enabled", "disable-the-old-key"]  # fmt: skip
    # The new key must be one made after the old one: any other enabled key of the account is not it.
    assert retire.steps[4].pipeline == ((*LIST, f"--filter=name~/keys/{NEW}$ AND validAfterTime><<old_made>>", STATUS),)  # fmt: skip
    assert retire.steps[5].pipeline == ((*LIST, f"--filter=name~/keys/{GCP_OLD}$", STATUS),)
    assert [step.expect for step in retire.steps[4:6]] == ["enabled", "enabled"]
    # Without `--project`, gcloud cannot take the key as a resource, and the command fails.
    assert retire.steps[-1].effect == "disable" and retire.steps[-1].pipeline == (("gcloud", "iam", "service-accounts", "keys", "disable", GCP_OLD, f"--iam-account={GCP_ACCOUNT}", f"--project={GCP_PROJECT}"),)  # fmt: skip
    remove = plan_for(phase="remove", new_key=NEW)
    assert [step.id for step in remove.steps] == ["who", "acting-as", "service-account", "old-key-made", "new-key-is-enabled", "old-key-is-disabled", "delete-the-old-key"]  # fmt: skip
    assert (
        remove.steps[4].pipeline == retire.steps[4].pipeline
        and remove.steps[5].expect == "disabled"
    )
    assert remove.steps[-1].pipeline == (("gcloud", "iam", "service-accounts", "keys", "delete", GCP_OLD, f"--iam-account={GCP_ACCOUNT}", f"--project={GCP_PROJECT}", "--quiet"),)  # fmt: skip
    for plan in (retire, remove):
        assert dict(plan.inputs)["new_key"] == NEW and "stores" not in dict(plan.inputs)
        rotate_run.checkable(plan, HERE)


@pytest.mark.parametrize(
    ("options", "said"),
    [
        ({"phase": "create"}, "phase must be one of introduce, retire, remove"),
        ({"service_account": ""}, "service-account must be the service account's email"),
        ({"service_account": f"-{GCP_ACCOUNT}"}, "service-account must be the service account's email"),
        ({"service_account": "--flags-file=x@ml-prod-1.iam.gserviceaccount.com"}, "service-account must be"),
        ({"service_account": "deploy@example.com"}, "service-account must be"),
        ({"service_account": "deploy@ml-prod-1.iam.gserviceaccount.com.evil"}, "service-account must be"),
        ({"service_account": "123456789-compute@developer.gserviceaccount.com"}, ""),
        ({"service_account": "ml-prod-1@appspot.gserviceaccount.com"}, ""),
        # The project is in the address of an account made in one: it must be the project named.
        ({"service_account": "deploy@ml-prod-2.iam.gserviceaccount.com"}, "service-account deploy@ml-prod-2.iam.gserviceaccount.com is in the project ml-prod-2, not ml-prod-1"),
        ({"project": "ML-PROD"}, "project must be the id of the project"),
        ({"project": "-ml-prod"}, "project must be the id of the project"),
        ({"project": "prod"}, "project must be the id of the project"),
        ({"old_key": "A" * 40}, "old-key must be the id of the key being replaced"),
        ({"old_key": "0" * 15}, "old-key must be the id"),
        ({"old_key": "0" * 65}, "old-key must be the id"),
        ({"old_key": "b4f1037aeef9ab37deee9"}, ""),  # 21 digits, as gcloud's help writes one
        ({"old_key": f"{GCP_OLD}$"}, "old-key must be the id"),
        ({"phase": "retire"}, "retire needs new-key"),
        ({"phase": "remove", "new_key": GCP_OLD}, "remove needs new-key"),
        ({"phase": "retire", "new_key": "x" * 40}, "retire needs new-key"),
        ({"store": []}, "give one or more distinct stores"),
    ],
)  # fmt: skip
def test_what_is_not_an_email_a_project_or_a_key_id_is_refused(options, said):
    phase = options.pop("phase", "introduce")
    store = options.pop("store", [VAULT])
    made = {"service_account": GCP_ACCOUNT, "project": GCP_PROJECT, "old_key": GCP_OLD, "store": store} | options  # fmt: skip
    if not said:
        recipes.build("gcp-service-account-key", phase, made, HERE)
        return
    with pytest.raises(PlanError, match=re.escape(said)):
        recipes.build("gcp-service-account-key", phase, made, HERE)


# --- What a check may run --------------------------------------------------------------------------------


def test_every_read_the_recipe_writes_is_one_a_check_runs_filled_in_or_not():
    for phase in gcp_iam.PHASES:
        plan = plan_for(phase=phase, new_key=NEW)
        for step in plan.steps:
            for inner in (step, *step.undo):
                if inner.effect == "read" and inner.pipeline[0][0] == "gcloud":
                    assert gcp_iam.read_refusal(inner.pipeline[0]) == ""
    for filled in (
        (*LIST, "--filter=validAfterTime>2026-12-04T12:00:00.5Z", IDS),
        (*LIST, f"--filter=name~/keys/{NEW}$ AND validAfterTime>2026-12-04T12:00:00Z", STATUS),
    ):
        assert rotate_run._unwritten(filled, ("", None)) == ""


@pytest.mark.parametrize(
    "command",
    [
        ("gcloud", "config", "get-value", "project"),
        ("gcloud", "auth", "print-access-token"),
        ("gcloud", "iam", "service-accounts", "keys", "create", "-", f"--iam-account={GCP_ACCOUNT}"),
        ("gcloud", "iam", "service-accounts", "keys", "get-public-key", GCP_OLD, f"--iam-account={GCP_ACCOUNT}"),
        ("gcloud", "iam", "service-accounts", "describe", GCP_ACCOUNT, f"--project={GCP_PROJECT}", "--format=json"),
        ("gcloud", "iam", "service-accounts", "describe", GCP_ACCOUNT, f"--project={GCP_PROJECT}"),
        ("gcloud", "iam", "service-accounts", "describe", "--flags-file=/tmp/x.yaml", f"--project={GCP_PROJECT}", "--format=value(projectId)"),
        ("gcloud", "iam", "service-accounts", "describe", GCP_ACCOUNT, "--configuration=other", "--format=value(projectId)"),
        (*LIST, "--format=json"),
        (*LIST, "--format=value(privateKeyData)"),
        (*LIST, "--format=value(name.scope(keys))", "--flags-file=/tmp/x.yaml"),
        (*LIST, "--format=value(name.scope(keys))", "--configuration=other"),
        (*LIST, "--format=value(name.scope(keys))", "--impersonate-service-account=admin@x.iam.gserviceaccount.com"),
        (*LIST, "--format=value(name.scope(keys))", "--log-http"),
        (*LIST, "--format=value(name.scope(keys))", "--format=json"),
        (*LIST, "--format=value(name.scope(keys))", "--filter=name:*"),
        (*LIST, "--format=value(name.scope(keys))", "--filter=validAfterTime>-P1Y"),
        (*LIST, "--format=value(name.scope(keys))", "--limit=100"),
        (*LIST, "--format=value(name.scope(keys))", "--limit=1"),
        (*LIST, "--format=value(name.scope(keys))", "--sort-by=~validAfterTime"),
        (*LIST, "--format=value(name.scope(keys))", f"--filter=name~/keys/{GCP_OLD}$ AND validAfterTime<-P1D"),
        (*LIST, "--format=value(name.scope(keys))", f"--filter=name~/keys/{GCP_OLD}$ OR name:*"),
        (*LIST, "--format=value(name.scope(keys))", f"--filter=name~/keys/{GCP_OLD}$ AND validAfterTime><<new_key>>"),
        ("gcloud", "config", "get-value", "auth/access_token_file"),
        ("gcloud", "config", "get-value", "auth/impersonate_service_account", "--verbosity=debug"),
        (*LIST[:-1], "--format=value(name.scope(keys))"),  # no project
        (*LIST[:6], "--managed-by=any", LIST[7], "--format=value(name.scope(keys))"),
        (*LIST[:5], "--iam-account=-x@ml-prod-1.iam.gserviceaccount.com", *LIST[6:], "--format=value(name.scope(keys))"),
        LIST,  # prints the default table: no `--format`
        # Each option once, though each value alone is one the recipe writes: gcloud takes the last.
        (*LIST, "--format=value(validAfterTime)", "--format=value(name.scope(keys))"),
        (*LIST, f"--filter=name~/keys/{GCP_OLD}$", f"--filter=name~/keys/{OTHER}$", "--format=value(name.scope(keys))"),
    ],
)  # fmt: skip
def test_a_gcloud_command_of_any_other_shape_is_not_run_by_a_check(command):
    assert rotate_run._unwritten(command, ("", None)) != ""


def test_a_plan_read_back_with_a_doctored_read_is_refused_before_anything_runs():
    built = plan_for()
    doctored = Plan(
        built.recipe,
        built.phase,
        built.inputs,
        (*built.steps[:3], Step("old-key", "Check", "read", ((*LIST, "--format=json"),)), *built.steps[4:]),
    )  # fmt: skip
    with pytest.raises(PlanError, match="a check runs reads unapproved"):
        rotate_run.checkable(from_document(doctored.document()), HERE)


def test_gcloud_never_logs_its_answers_and_no_tool_traces_its_traffic(monkeypatch):
    # With `core/log_http` set, gcloud writes each answer to its log files: the new key's too. The other tools' traces
    # are dropped, as `copies verify` drops them.
    for name, value in (("CLOUDSDK_CORE_LOG_HTTP", "true"), ("DATABRICKS_DEBUG_HEADERS", "true"), ("AZURE_CORE_ENABLE_HTTP_LOGGER", "1"), ("KEEP_ME", "1")):  # fmt: skip
        monkeypatch.setenv(name, value)
    environ = rotate_run._environment(("gcloud", "config", "get-value", "account"))
    assert environ["CLOUDSDK_CORE_LOG_HTTP"] == "false" and environ["KEEP_ME"] == "1"
    assert (
        "DATABRICKS_DEBUG_HEADERS" not in environ and "AZURE_CORE_ENABLE_HTTP_LOGGER" not in environ
    )


@pytest.mark.parametrize(
    ("create", "after"),
    [
        # Our create failed, and in the meantime one other key was made: it is never taken for ours.
        ((False, "", f"gcloud iam failed (exit code 1): {rotate_run.NOTHING_MADE}"), OTHER),
        # Ours was made but not stored, and another was made too: two keys, and neither is taken.
        ((False, "", "vault kv failed (exit code 2)"), f"{NEW}\n{OTHER}"),
    ],
)
def test_a_key_made_by_someone_else_meanwhile_is_never_deleted_by_the_undo(create, after):
    plan = plan_for()
    ran: list[tuple[str, ...]] = []
    made: list[bool] = []

    def answer(pipeline, secret):
        command = pipeline[0]
        ran.append(command)
        if secret:
            made.append(True)
            return create
        if command[0] == "vault":
            return True, "3", ""
        if "describe" in command:
            return True, GCP_PROJECT, ""
        if "--format=value(validAfterTime)" in command:
            return True, OLD_MADE, ""
        if f"--filter=validAfterTime>{OLD_MADE}" in command:
            return True, (after if made else ""), ""
        return True, GCP_OLD, ""  # who, acting as, the room for a key

    results = rotate_run.execute(plan, False, answer)
    statuses = {result.id: result.status for result in results}
    assert statuses["create-and-store"] == "failed"
    assert statuses.get("create-and-store/undo/find-the-new-key") in (None, "failed")
    assert "create-and-store/undo/delete-the-new-key" not in statuses
    assert not [command for command in ran if "delete" in command]


@pytest.mark.parametrize(
    ("create", "said"),
    [
        # Made but not stored: the undo's find is asked once, never again (asked again, it could find a key someone
        # made meanwhile), and its failure says the key may be there and how to look.
        ((False, "", "vault kv failed (exit code 2)"), "the output is not of the expected form; what was made may still be there"),
        # gcloud failed: taken to have made nothing, no undo, and the same command to look with.
        ((False, "", f"gcloud iam failed (exit code 1): {rotate_run.NOTHING_MADE}"), f"gcloud iam failed (exit code 1): {rotate_run.NOTHING_MADE}; nothing is undone"),
    ],
)  # fmt: skip
def test_a_find_by_time_is_asked_once_and_says_where_to_look(monkeypatch, create, said):
    monkeypatch.setattr(rotate_run, "UNDO_WAIT_SECONDS", 3600.0)
    monkeypatch.setattr(rotate_run, "UNDO_POLL_SECONDS", 0.0)
    plan = plan_for()
    assert not any(inner.by_name for step in plan.steps for inner in step.undo)
    asked: list[int] = []

    def answer(pipeline, secret):
        command = pipeline[0]
        if secret:
            return create
        if command[0] == "vault":
            return True, "3", ""
        if "describe" in command:
            return True, GCP_PROJECT, ""
        if "--format=value(validAfterTime)" in command:
            return True, OLD_MADE, ""
        if f"--filter=validAfterTime>{OLD_MADE}" in command:
            asked.append(1)
            return True, (OTHER if len(asked) > 2 else ""), ""
        return True, GCP_OLD, ""

    results = rotate_run.execute(plan, False, answer)
    look = shlex.join((*LIST, f"--filter=validAfterTime>{OLD_MADE}", IDS))
    failed = [result for result in results if result.status == "failed"][-1]
    assert failed.detail == f"{said}: look with {look}"
    assert len(asked) <= 2  # not already made, then the undo's one find at most
    assert not [result for result in results if result.id.endswith("delete-the-new-key")]


# --- The whole change, through real pipes ----------------------------------------------------------------


@pytest.fixture
def tools(tmp_path: Path, monkeypatch) -> Path:
    state = tmp_path / "stores"
    state.mkdir()
    programs = tmp_path / "bin"
    programs.mkdir()
    for name in ("gcloud", "vault", "databricks"):
        program = programs / name
        program.write_text(f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(Path(__file__).parent)!r})\nimport fake_pinecone\nsys.exit(fake_pinecone.main())\n")  # fmt: skip
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_STORES", str(state))
    monkeypatch.setenv("VAULT_ADDR", HERE["VAULT_ADDR"])
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    write(state, gcp_state(OTHER))
    return state


def write(state: Path, gcp: dict) -> None:
    (state / "state.json").write_text(json.dumps({"keys": [], "vault": {"secret/ml/gcp": {"key_file": "old", "host": "h1"}}, "kv1": [], "databricks": {}, "openai": {"keys": []}, "gcp": gcp}))  # fmt: skip


def held(state: Path) -> dict:
    return json.loads((state / "state.json").read_text())


def made(state: Path) -> list[str]:
    return [line for line in (state / "log").read_text().splitlines() if '"create"' in line]


BASE = ["rotate", "plan", "gcp-service-account-key", "--service-account", GCP_ACCOUNT, "--project", GCP_PROJECT, "--old-key", GCP_OLD]  # fmt: skip


def approve(capfd) -> str:
    return capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")


def test_introduce_stores_the_key_file_retire_disables_the_old_key_and_remove_deletes_it(tools, tmp_path, capfd):  # fmt: skip
    plan = tmp_path / "plan.json"
    assert main([*BASE, "--store", VAULT, "--store", "databricks:ml/gcp", "--out", str(plan)]) == 0
    printed = capfd.readouterr().out
    approved = printed.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "check", str(plan)]) == 0
    checked = capfd.readouterr().out
    assert f"ok       old-key-made [read]: {OLD_MADE}\n" in checked
    assert (
        "ok       acting-as [read]\n" in checked and "ok       not-already-made [read]\n" in checked
    )
    assert "not-run  create-and-store [create]" in checked and not made(tools)
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    out, err = capfd.readouterr()
    assert (
        f"ok       new-key-id [read]: {NEW}\n" in out
        and "ok       copy-to-store-2 [write]\n" in out
    )
    stored = held(tools)
    # Each store holds the key file: the same JSON, without the newlines between its lines, and its key's line
    # breaks kept, as the two characters `\n` they are in the file.
    assert stored["vault"]["secret/ml/gcp"] == {
        "key_file": gcp_key_file(NEW).replace("\n", ""),
        "host": "h1",
    }
    assert json.loads(stored["vault"]["secret/ml/gcp"]["key_file"]) == json.loads(gcp_key_file(NEW))
    assert json.loads(stored["databricks"]["ml/gcp"])["private_key"].count("\n") == 3
    assert [key["id"] for key in stored["gcp"]["keys"]] == [GCP_OLD, OTHER, NEW]
    for written in (plan, Path(f"{plan}.log")):
        assert GCP_PRIVATE not in written.read_text() and "PRIVATE KEY" not in written.read_text()
    shown = printed + checked + out + err
    assert GCP_PRIVATE not in shown and "PRIVATE KEY" not in shown

    # Run again, the plan stops before anything is made: the key its first run made is newer than the old one.
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    rerun = capfd.readouterr().out
    assert f"failed   not-already-made [read]: {NEW} (expected nothing)\n" in rerun
    assert "not-run  create-and-store [create]" in rerun and len(made(tools)) == 1
    assert [key["id"] for key in held(tools)["gcp"]["keys"]] == [GCP_OLD, OTHER, NEW]
    assert held(tools)["vault"] == stored["vault"]

    retire = tmp_path / "retire.json"
    assert main([*BASE, "--phase", "retire", "--new-key", NEW, "--out", str(retire)]) == 0
    assert main(["rotate", "apply", str(retire), "--approve", approve(capfd)]) == 0
    assert "ok       disable-the-old-key [disable]\n" in capfd.readouterr().out
    assert [key["disabled"] for key in held(tools)["gcp"]["keys"]] == [True, False, False]

    remove = tmp_path / "remove.json"
    assert main([*BASE, "--phase", "remove", "--new-key", NEW, "--out", str(remove)]) == 0
    assert main(["rotate", "apply", str(remove), "--approve", approve(capfd)]) == 0
    assert "ok       delete-the-old-key [delete]\n" in capfd.readouterr().out
    assert [key["id"] for key in held(tools)["gcp"]["keys"]] == [OTHER, NEW]


def with_new(*, disabled: bool = False, made_at: str = "2021-01-04T12:00:00Z") -> dict:
    """The stand-in's keys after an introduce: the old one, another made before it, and the new one."""
    gcp = gcp_state(OTHER)
    gcp["keys"][0]["disabled"] = disabled
    gcp["keys"].append({"id": NEW, "made": made_at, "disabled": False, "origin": "GOOGLE_PROVIDED"})
    return gcp


@pytest.mark.parametrize(
    ("phase", "gcp", "new_key", "said"),
    [
        ("remove", with_new(), NEW, "failed   old-key-is-disabled [read]: enabled (expected disabled)"),
        ("retire", with_new(disabled=True), NEW, "failed   old-key-is-enabled [read]: disabled (expected enabled)"),
        # Any enabled key of the account is not the new one: it must be made after the old one.
        ("retire", with_new(), OTHER, "failed   new-key-is-enabled [read] (expected enabled)"),
        ("remove", with_new(disabled=True), OTHER, "failed   new-key-is-enabled [read] (expected enabled)"),
    ],
)  # fmt: skip
def test_retire_and_remove_stop_before_they_change_a_key_that_is_not_as_they_need(tools, tmp_path, capfd, phase, gcp, new_key, said):  # fmt: skip
    write(tools, gcp)
    path = tmp_path / f"{phase}.json"
    assert main([*BASE, "--phase", phase, "--new-key", new_key, "--out", str(path)]) == 0
    assert main(["rotate", "apply", str(path), "--approve", approve(capfd)]) == 1
    assert said in capfd.readouterr().out
    assert held(tools)["gcp"] == gcp


def test_a_key_made_that_could_not_be_stored_is_deleted_again(tools, tmp_path, capfd):
    (tools / "fail").write_text("vault kv patch")
    assert main([*BASE, "--store", VAULT, "--out", str(tmp_path / "p.json")]) == 0
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approve(capfd)]) == 1
    out = capfd.readouterr().out
    assert f"ok       create-and-store/undo/find-the-new-key [read]: {NEW}\n" in out
    assert "ok       create-and-store/undo/delete-the-new-key [delete]" in out
    assert len(made(tools)) == 1
    assert [key["id"] for key in held(tools)["gcp"]["keys"]] == [GCP_OLD, OTHER]
    assert held(tools)["vault"]["secret/ml/gcp"]["key_file"] == "old"


def test_a_key_an_organisation_policy_forbids_is_not_made_and_the_undo_is_not_run(tools, tmp_path, capfd):  # fmt: skip
    # `iam.disableServiceAccountKeyCreation`, on by default in an organisation made on or after 3 May 2024.
    write(tools, gcp_state(OTHER) | {"forbidden": True})
    assert main([*BASE, "--store", VAULT, "--out", str(tmp_path / "p.json")]) == 0
    assert main(["rotate", "apply", str(tmp_path / "p.json"), "--approve", approve(capfd)]) == 1
    out = capfd.readouterr().out
    look = shlex.join((*LIST, f"--filter=validAfterTime>{OLD_MADE}", IDS))
    assert f"failed   create-and-store [create] (gcloud iam failed (exit code 1): {rotate_run.NOTHING_MADE}; nothing is undone: look with {look})\n" in out  # fmt: skip
    assert "create-and-store/undo/" not in out
    assert [key["id"] for key in held(tools)["gcp"]["keys"]] == [GCP_OLD, OTHER]
    assert held(tools)["vault"]["secret/ml/gcp"]["key_file"] == "old"


def test_ten_keys_stop_the_plan_before_anything_is_made(tools, tmp_path, capfd):
    write(tools, gcp_state(*(f"{n:040x}" for n in range(3, 12))))
    assert len(held(tools)["gcp"]["keys"]) == 10
    plan = tmp_path / "p.json"
    assert main([*BASE, "--store", VAULT, "--out", str(plan)]) == 0
    approved = approve(capfd)
    assert main(["rotate", "check", str(plan)]) == 1
    assert "failed   room-for-a-key [read]" in capfd.readouterr().out
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "failed   room-for-a-key [read]" in out and "not-run  create-and-store [create]" in out
    assert not made(tools) and len(held(tools)["gcp"]["keys"]) == 10


def uploaded(made_at: str) -> dict:
    """A key someone uploaded: its time is its certificate's, which the uploader chose."""
    return {"id": "e" * 40, "made": made_at, "disabled": False, "origin": "USER_PROVIDED"}


@pytest.mark.parametrize(
    ("gcp", "said"),
    [
        # The old key itself dated in the future: no key made now would be found as made after it.
        ({"keys": [{**gcp_state()["keys"][0], "made": "2999-01-01T00:00:00Z", "origin": "USER_PROVIDED"}], "now": "2021-01-04T12:00:00Z"}, "failed   old-key-made [read] (the output is not of the expected form)"),
        # A key uploaded after the old one, dated after it: introduce refuses while any key is newer than the old one.
        (gcp_state() | {"keys": [*gcp_state()["keys"], uploaded("2020-07-01T00:00:00Z")]}, f"failed   not-already-made [read]: {'e' * 40} (expected nothing)"),
        # Dated in the future, it is newer too.
        (gcp_state() | {"keys": [*gcp_state()["keys"], uploaded("2999-01-01T00:00:00Z")]}, f"failed   not-already-made [read]: {'e' * 40} (expected nothing)"),
    ],
)  # fmt: skip
def test_an_uploaded_or_future_dated_key_stops_introduce_before_anything_is_made(tools, tmp_path, capfd, gcp, said):  # fmt: skip
    write(tools, gcp)
    plan = tmp_path / "p.json"
    assert main([*BASE, "--store", VAULT, "--out", str(plan)]) == 0
    assert main(["rotate", "apply", str(plan), "--approve", approve(capfd)]) == 1
    assert said in capfd.readouterr().out
    assert not made(tools) and held(tools)["gcp"] == gcp


def test_an_uploaded_key_made_before_the_old_one_is_no_obstacle(tools, tmp_path, capfd):
    write(tools, gcp_state() | {"keys": [*gcp_state()["keys"], uploaded("2019-01-01T00:00:00Z")]})
    plan = tmp_path / "p.json"
    assert main([*BASE, "--store", VAULT, "--out", str(plan)]) == 0
    assert main(["rotate", "apply", str(plan), "--approve", approve(capfd)]) == 0
    assert f"ok       new-key-id [read]: {NEW}\n" in capfd.readouterr().out


def test_the_plan_shows_the_service_account_gcloud_acts_as(tools, tmp_path, capfd):
    write(tools, gcp_state(OTHER) | {"impersonate": "admin@ml-prod-1.iam.gserviceaccount.com"})
    plan = tmp_path / "p.json"
    assert main([*BASE, "--store", VAULT, "--out", str(plan)]) == 0
    capfd.readouterr()
    assert main(["rotate", "check", str(plan)]) == 0
    out = capfd.readouterr().out
    assert "ok       who [read]: op@example.com\n" in out
    assert "ok       acting-as [read]: admin@ml-prod-1.iam.gserviceaccount.com\n" in out


def test_a_default_service_account_of_another_project_stops_the_plan_at_its_first_read(tools, tmp_path, capfd):  # fmt: skip
    # A default account's address does not name its project, so the plan reads it.
    other = "123456789-compute@developer.gserviceaccount.com"
    assert main([*BASE[:3], "--service-account", other, *BASE[5:], "--store", VAULT, "--out", str(tmp_path / "p.json")]) == 0  # fmt: skip
    capfd.readouterr()
    assert main(["rotate", "check", str(tmp_path / "p.json")]) == 1
    assert "failed   service-account [read]" in capfd.readouterr().out


def test_a_plan_doctored_to_find_by_name_where_it_finds_by_time_is_refused():
    # Marked so, the find by time would be asked again, and asked after a create that may have made nothing.
    built = plan_for()
    document = built.document()
    create = next(step for step in document["steps"] if step.get("undo"))
    create["undo"][0]["by_name"] = True
    document["hash"] = Plan(
        built.recipe, built.phase, built.inputs, built.steps
    ).hash  # any hash: refused before it
    with pytest.raises(PlanError, match="finds by name only by the name this plan gives"):
        from_document(document)
