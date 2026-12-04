"""Each run of a plan is logged beside it, a JSON line a step: what ran and how it ended, and never a value."""

from __future__ import annotations

import json
from pathlib import Path

from test_clean import ADDRESS, SAMPLE

from keylineage.cli import main
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import Plan, Step


def test_a_check_and_an_apply_are_each_logged_beside_the_plan(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("VAULT_ADDR", ADDRESS)  # the server the sample's probe asked
    for name in ("VAULT_AGENT_ADDR", "VAULT_NAMESPACE"):
        monkeypatch.delenv(name, raising=False)
    out = tmp_path / "plan.json"
    source = [
        str(SAMPLE / "sample"),
        "--probe",
        str(SAMPLE / "sample.vault-probe.json"),
        "--avp-backend",
        "vault",
    ]
    assert (
        main(
            ["clean", "plan", *source, "--entry", "vault:[secret]ml/old-openai", "--out", str(out)]
        )
        == 0
    )
    digest = json.loads(out.read_text())["hash"]
    monkeypatch.setattr(rotate_run, "run_pipeline", lambda pipeline, secret: (True, "3", ""))
    assert main(["clean", "check", str(out)]) == 0
    assert capsys.readouterr().err == f"keylineage: logged to {out}.log\n"
    assert main(["clean", "apply", str(out), "--approve", digest]) == 0
    lines = [json.loads(line) for line in Path(f"{out}.log").read_text().splitlines()]
    # A check logs the steps it does not run as well, so the log says what it left.
    assert [(line["run"], line["status"]) for line in lines] == [
        ("check", "ok"),
        ("check", "not-run"),
        ("apply", "ok"),
        ("apply", "ok"),
    ]
    assert lines[0] | {"at": "T"} == {
        "at": "T",
        "plan": digest,
        "recipe": "clean",
        "run": "check",
        "step": lines[0]["step"],
        "effect": "read",
        "status": "ok",
        "output": "3",
        "detail": "",
    }
    assert all(line["plan"] == digest and line["at"].endswith("Z") for line in lines)


def test_a_value_too_large_for_a_pipe_is_logged_as_such_and_what_a_step_said_is_scrubbed():
    plan = Plan("aws-iam-key", "introduce", (), (Step("a", "says", "write", (("x",),)),))
    results = [
        rotate_run.StepResult(
            "a",
            "write",
            "failed",
            "",
            f"x {rotate_run.TOO_LARGE}, which nothing reads until it has ended",
        ),
        rotate_run.StepResult("b", "read", "failed", "token=abc123", "refused: password: hunter2"),
    ]
    first, second = (
        json.loads(line)
        for line in rotate_run.log_lines(plan, results, False, "2026-11-29T21:00:00Z").splitlines()
    )
    assert first["reason"] == "too-large-for-a-pipe" and "reason" not in second
    assert (second["output"], second["detail"]) == ("token=…", "refused: password: …")
    assert rotate_run.log_lines(plan, [], True, "t") == ""
