"""Compliance evidence exports (JSON, CSV, OpenTelemetry OTLP/JSON) for audit, rotation, and cleanup."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from keylineage import __version__, clean, evidence, scan
from keylineage.cli import main
from keylineage.model import MARKER_KEY, MARKER_PREFIX, SCHEMA
from keylineage.rotate import plan as rotate_plan
from keylineage.rotate import recipes as rotate_recipes
from keylineage.rotate import run as rotate_run


def _rotation_plan(
    *,
    recipe: str = "aws-iam-key",
    phase: str = "introduce",
    inputs: tuple[tuple[str, str], ...] = (
        ("stores", "aws-sm:prod/api-key"),
        ("user", "svc-api"),
    ),
    step_id: str = "check-account",
) -> rotate_plan.Plan:
    return rotate_plan.Plan(
        recipe=recipe,
        phase=phase,
        inputs=inputs,
        steps=(
            rotate_plan.Step(
                step_id,
                "Check AWS account",
                "read",
                (("aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"),),
                expect="123456789012",
            ),
        ),
    )


def _cleanup_plan(
    entries: str = "aws-sm:prod/dead-a, aws-sm:prod/dead-b",
    unread_since: str = "2026-01-01",
) -> rotate_plan.Plan:
    inputs: list[tuple[str, str]] = [("entries", entries)]
    if unread_since:
        inputs.append(("unread_since", unread_since))
    return rotate_plan.Plan(
        recipe=clean.RECIPE,
        phase="remove",
        inputs=tuple(inputs),
        steps=(
            rotate_plan.Step(
                "e1-there",
                "Check that prod/dead-a is still there in us-east-1",
                "read",
                (
                    (
                        "aws",
                        "--profile",
                        "prod",
                        "--region",
                        "us-east-1",
                        "secretsmanager",
                        "describe-secret",
                        "--secret-id",
                        "prod/dead-a",
                        "--query",
                        "Name",
                        "--output",
                        "text",
                    ),
                ),
                expect="prod/dead-a",
            ),
            rotate_plan.Step(
                "e1-delete",
                "Delete prod/dead-a in us-east-1, recoverable for 30 days with restore-secret",
                "delete",
                (
                    (
                        "aws",
                        "--profile",
                        "prod",
                        "--region",
                        "us-east-1",
                        "secretsmanager",
                        "delete-secret",
                        "--secret-id",
                        "prod/dead-a",
                        "--recovery-window-in-days",
                        "30",
                        "--query",
                        "Name",
                        "--output",
                        "text",
                    ),
                ),
            ),
        ),
    )


def _write_plan(path: Path, plan: rotate_plan.Plan) -> Path:
    path.write_text(scan.to_json(plan.document()), encoding="utf-8")
    return path


def _write_log(path: Path, lines: str) -> Path:
    log_path = Path(f"{path}.log")
    log_path.write_text(lines, encoding="utf-8")
    return log_path


def test_audit_json_csv_and_otel_exports_and_csv_injection_neutralization(tmp_path: Path, capsys):
    document = {
        MARKER_KEY: "graph",
        "schema": SCHEMA,
        "repositories": ["."],
        "files": {"read": 2},
        "nodes": [
            {"id": "aws-sm:prod/db", "kind": "aws-secretsmanager", "attrs": {}},
            {"id": "aws-sm:prod/dead", "kind": "aws-secretsmanager", "attrs": {}},
            {"id": "aws-store:123456789012/us-east-1", "kind": "aws-store", "attrs": {}},
            {"id": "env:.:=FORMULA_VAR", "kind": "env", "attrs": {"name": "=FORMULA_VAR"}},
        ],
        "edges": [
            {
                "src": "file:.:app.py",
                "dst": "aws-sm:prod/db",
                "kind": "mentions",
                "evidence": [{"file": "app.py", "line": 8, "reader": "written", "text": ""}],
            },
            {
                "src": "aws-sm:prod/db",
                "dst": "aws-store:123456789012/us-east-1",
                "kind": "in-store",
                "attrs": {
                    "updated_at": "2026-02-01T12:00:00Z",
                    "accessed_at": "2026-03-01T12:00:00Z",
                },
                "evidence": [{"file": "aws.json", "line": 0, "reader": "probe.aws-secrets"}],
            },
            {
                "src": "file:.:app.py",
                "dst": "env:.:=FORMULA_VAR",
                "kind": "reads",
                "evidence": [{"file": "+bad.py", "line": 3, "reader": "python", "text": ""}],
            },
        ],
        "gaps": [
            {
                "kind": "not-in-store",
                "node": "aws-sm:prod/missing",
                "state": "deleted",
                "detail": "password=mysecret123 missing",
            },
            {
                "kind": "no-reference-read",
                "node": "aws-sm:prod/dead",
                "written": "2025-11-01T00:00:00Z",
                "retrieved": "never",
                "detail": "stored and never referenced",
            },
            {
                "kind": "no-binding-read",
                "node": "env:.:=FORMULA_VAR",
                "detail": '=HYPERLINK("http://evil")',
            },
        ],
        "unresolved": [],
        "notes": [],
        "probes": [
            {
                "kind": "aws-secrets",
                "of": "123456789012",
                "finished_at": "2026-03-02T00:00:00Z",
                "complete": True,
            }
        ],
    }
    graph_path = tmp_path / "graph.json"
    graph_path.write_text(scan.to_json(document), encoding="utf-8")

    # Audit JSON via CLI stdout + --out
    assert main(["audit", str(graph_path), "--format", "json"]) == 0
    json_out = capsys.readouterr().out
    assert json_out.startswith(MARKER_PREFIX + '"audit"')
    parsed = json.loads(json_out)
    assert parsed["counts"]["in_use"] == 1
    assert parsed["counts"]["broken"] == 1
    assert parsed["counts"]["dead"] == 1
    assert "mysecret123" not in json_out
    assert parsed["in_use"][0]["node"] == "aws-sm:prod/db"
    assert parsed["in_use"][0]["written"] == "2026-02-01T12:00:00Z"
    assert parsed["in_use"][0]["retrieved"] == "2026-03-01T12:00:00Z"

    # Audit CSV via CLI --out + verify formula neutralization & scrubbing
    csv_file = tmp_path / "audit.csv"
    assert main(["audit", str(graph_path), "--format", "csv", "--out", str(csv_file)]) == 0
    assert capsys.readouterr().out == ""
    rows = list(csv.DictReader(io.StringIO(csv_file.read_text(encoding="utf-8"))))
    assert len(rows) == 3
    by_kind = {r["kind"]: r for r in rows}
    assert by_kind["not-in-store"]["severity"] == "error"
    assert by_kind["not-in-store"]["state"] == "deleted"
    assert "mysecret123" not in by_kind["not-in-store"]["detail"]
    assert by_kind["no-reference-read"]["file"] == ""
    assert by_kind["no-reference-read"]["line"] == ""
    assert by_kind["no-reference-read"]["retrieved"] == "never"
    assert by_kind["no-binding-read"]["file"].startswith("'+bad.py")
    assert by_kind["no-binding-read"]["detail"].startswith("'=HYPERLINK")

    # Audit OTel via CLI stdout
    assert main(["audit", str(graph_path), "--format", "otel"]) == 0
    otel_doc = json.loads(capsys.readouterr().out)
    res_log = otel_doc["resourceLogs"][0]
    res_attrs = {a["key"]: a["value"] for a in res_log["resource"]["attributes"]}
    assert res_attrs["service.name"] == {"stringValue": "keylineage"}
    assert res_attrs["service.version"] == {"stringValue": __version__}
    records = res_log["scopeLogs"][0]["logRecords"]
    assert len(records) == 3
    by_sev = {r["severityText"]: r for r in records}
    assert by_sev["ERROR"]["severityNumber"] == 17
    assert by_sev["WARN"]["severityNumber"] == 13
    assert by_sev["INFO"]["severityNumber"] == 9
    info_attrs = {a["key"]: a["value"] for a in by_sev["INFO"]["attributes"]}
    assert info_attrs["code.filepath"] == {"stringValue": "+bad.py"}
    assert info_attrs["code.lineno"] == {"intValue": "3"}

    # _csv_safe handles None cleanly and _iso_to_unix_nano handles bad and naive timestamps in UTC
    assert evidence._csv_safe(None) == ""
    assert evidence._iso_to_unix_nano("not-a-timestamp", "2026-03-01T00:00:00Z").isdigit()
    assert evidence._iso_to_unix_nano(
        "2026-03-01T00:00:00", "2026-03-01T00:00:00Z"
    ) == evidence._iso_to_unix_nano("2026-03-01T00:00:00Z", "2026-03-01T00:00:00Z")
    assert evidence._positive_int(True) == 0
    assert evidence._positive_int(5) == 5


def test_rotation_and_cleanup_evidence_single_file_and_directory(tmp_path: Path, capsys):
    plans_dir = tmp_path / "plans"
    plans_dir.mkdir()

    # 1. Rotation plan with check + failed apply + succeeded apply + mismatched hash + malformed line
    rot = _rotation_plan()
    rot_path = _write_plan(plans_dir / "rotate-iam.json", rot)
    rot_log = (
        rotate_run.log_lines(
            rot,
            [rotate_run.StepResult("check-account", "read", "ok", output="123456789012")],
            reads_only=True,
            at="2026-02-01T10:00:00Z",
            run_id="chk1",
        )
        + rotate_run.log_lines(
            rot,
            [rotate_run.StepResult("check-account", "read", "failed", detail="wrong account")],
            reads_only=False,
            at="2026-02-10T10:00:00Z",
            run_id="app-fail",
        )
        + rotate_run.log_lines(
            rot,
            [rotate_run.StepResult("check-account", "read", "ok", output="123456789012")],
            reads_only=False,
            at="2026-02-15T10:00:00Z",
            run_id="app-ok",
        )
        + json.dumps({"plan": "0" * 64, "run": "apply", "step": "check-account", "status": "ok"})
        + "\n"
        + "not-json-line\n"
    )
    _write_log(rot_path, rot_log)

    # 2. Rotation plan with no log (unapplied / planned) and fallback inputs (no stores)
    rot_unapplied = _rotation_plan(
        recipe="openai-api-key",
        phase="retire",
        inputs=(("old_key", "key_old_123"), ("project", "proj_1")),
        step_id="verify-key",
    )
    _write_plan(plans_dir / "rotate-openai.json", rot_unapplied)

    # 3. Cleanup plan with succeeded apply
    cln = _cleanup_plan()
    cln_path = _write_plan(plans_dir / "clean-dead.json", cln)
    cln_log = rotate_run.log_lines(
        cln,
        [
            rotate_run.StepResult("e1-there", "read", "ok", output="prod/dead-a"),
            rotate_run.StepResult("e1-delete", "delete", "ok", output="prod/dead-a"),
        ],
        reads_only=False,
        at="2026-03-05T15:30:00Z",
        run_id="clean-1",
    )
    _write_log(cln_path, cln_log)

    # 4. Cleanup plan with partial apply (one ok, one not-run) -> failed outcome
    cln_partial = _cleanup_plan(entries="aws-sm:prod/dead-c", unread_since="")
    cln_partial_path = _write_plan(plans_dir / "clean-partial.json", cln_partial)
    _write_log(
        cln_partial_path,
        rotate_run.log_lines(
            cln_partial,
            [
                rotate_run.StepResult("e1-there", "read", "ok", output="prod/dead-a"),
                rotate_run.StepResult("e1-delete", "delete", "not-run", detail="skipped"),
            ],
            reads_only=False,
            at="2026-03-06T15:30:00Z",
            run_id="clean-part",
        ),
    )

    # 5. Non-plan JSON and invalid JSON in directory are ignored silently
    (plans_dir / "notes.json").write_text('{"hello": "world"}\n', encoding="utf-8")
    (plans_dir / "broken.json").write_text("{not valid json", encoding="utf-8")

    # 6. Tampered plan (bad hash) is reported in skipped
    bad_doc = rot.document() | {"hash": "f" * 64}
    (plans_dir / "tampered.json").write_text(json.dumps(bad_doc), encoding="utf-8")

    # Rotate evidence JSON on directory (default excludes check runs)
    assert main(["rotate", "evidence", str(plans_dir)]) == 0
    rot_json_text = capsys.readouterr().out
    assert rot_json_text.startswith(MARKER_PREFIX + '"evidence"')
    rot_ev = json.loads(rot_json_text)
    assert rot_ev["category"] == "rotation"
    assert rot_ev["summary"] == {
        "plans": 2,
        "runs": 2,
        "succeeded": 1,
        "failed": 1,
        "unapplied_plans": 1,
        "targets_affected": 2,
    }
    assert any("tampered.json" in s for s in rot_ev["skipped"])
    outcomes = [(r["plan_file"], r["run_type"], r["outcome"]) for r in rot_ev["records"]]
    assert outcomes == [
        ("rotate-iam.json", "apply", "failed"),
        ("rotate-iam.json", "apply", "succeeded"),
        ("rotate-openai.json", "planned", "planned"),
    ]
    assert rot_ev["records"][2]["targets"] == ["old_key=key_old_123"]

    # Rotate evidence with --include-checks and date window (--since / --until)
    rot_csv_out = tmp_path / "rotations.csv"
    assert (
        main(
            [
                "rotate",
                "evidence",
                str(plans_dir),
                "--include-checks",
                "--since",
                "2026-02-05",
                "--until",
                "2026-02-12",
                "--format",
                "csv",
                "--out",
                str(rot_csv_out),
            ]
        )
        == 0
    )
    assert capsys.readouterr().out == ""
    rot_rows = list(csv.DictReader(io.StringIO(rot_csv_out.read_text(encoding="utf-8"))))
    assert [(r["run_type"], r["outcome"]) for r in rot_rows] == [
        ("apply", "failed"),
    ]
    assert "wrong account" in rot_rows[0]["detail"]
    assert rot_rows[0]["plan_verified"] == "true"

    # Also verify --include-checks captures the check run when inside window and summary.plans matches period
    ev_with_checks = evidence.collect_plan_evidence(
        str(plans_dir),
        category="rotation",
        since="2026-02-01",
        until="2026-02-02",
        include_checks=True,
    )
    assert ev_with_checks["summary"]["plans"] == 1
    assert [(r["run_type"], r["outcome"]) for r in ev_with_checks["records"]] == [
        ("check", "succeeded"),
    ]

    # Clean evidence on directory as OTel + CSV + JSON (including incomplete-run failure detail)
    assert main(["clean", "evidence", str(plans_dir), "--format", "otel"]) == 0
    cln_otel = json.loads(capsys.readouterr().out)
    cln_logs = cln_otel["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
    assert len(cln_logs) == 2
    assert {r["severityText"] for r in cln_logs} == {"INFO", "ERROR"}
    err_log = next(r for r in cln_logs if r["severityText"] == "ERROR")
    err_attrs = {a["key"]: a["value"] for a in err_log["attributes"]}
    assert "incomplete run" in err_attrs["keylineage.error.detail"]["stringValue"]

    cln_dir_ev = evidence.collect_plan_evidence(str(plans_dir), category="cleanup")
    cln_dir_rows = list(csv.DictReader(io.StringIO(evidence.evidence_csv(cln_dir_ev))))
    partial_row = next(r for r in cln_dir_rows if r["plan_file"] == "clean-partial.json")
    assert "incomplete run" in partial_row["detail"]

    # Clean evidence on single file as JSON & CSV
    assert main(["clean", "evidence", str(cln_path), "--format", "csv"]) == 0
    cln_rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert len(cln_rows) == 1
    assert cln_rows[0]["category"] == "cleanup"
    assert cln_rows[0]["recipe"] == "clean"
    assert cln_rows[0]["outcome"] == "succeeded"
    assert cln_rows[0]["unread_since"] == "2026-01-01"
    assert cln_rows[0]["targets"] == "aws-sm:prod/dead-a; aws-sm:prod/dead-b"

    # Saved evidence.json inside a repo is skipped by scan
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "evidence.json").write_text(rot_json_text, encoding="utf-8")
    assert scan.scan(str(repo))["files"]["read"] == 0


def test_evidence_validation_and_security_guards(tmp_path: Path, monkeypatch, capsys):
    rot = _rotation_plan()
    rot_path = _write_plan(tmp_path / "rot.json", rot)
    cln = _cleanup_plan()
    cln_path = _write_plan(tmp_path / "cln.json", cln)

    # Category mismatch on single file
    assert main(["rotate", "evidence", str(cln_path)]) == 1
    assert "not a rotation plan" in capsys.readouterr().err
    assert main(["clean", "evidence", str(rot_path)]) == 1
    assert "not a cleanup plan" in capsys.readouterr().err

    # Invalid category in Python API
    with pytest.raises(ValueError, match="evidence category must be"):
        evidence.collect_plan_evidence(str(rot_path), category="other")

    # Invalid dates
    with pytest.raises(ValueError, match="YYYY-MM-DD"):
        evidence.collect_plan_evidence(str(rot_path), category="rotation", since="2026/01/01")
    with pytest.raises(ValueError, match="valid calendar date"):
        evidence.collect_plan_evidence(str(rot_path), category="rotation", until="2026-02-30")
    with pytest.raises(ValueError, match="on or before"):
        evidence.collect_plan_evidence(
            str(rot_path), category="rotation", since="2026-04-01", until="2026-03-01"
        )

    # Strict single-file errors: missing, invalid JSON, non-plan JSON, tampered plan, oversized plan
    with pytest.raises(ValueError, match=r"missing\.json"):
        evidence.collect_plan_evidence(str(tmp_path / "missing.json"), category="rotation")
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        evidence.collect_plan_evidence(str(bad_json), category="rotation")
    not_plan = tmp_path / "not_plan.json"
    not_plan.write_text('{"a": 1}', encoding="utf-8")
    with pytest.raises(ValueError, match="not a keylineage plan"):
        evidence.collect_plan_evidence(str(not_plan), category="rotation")
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(rot.document() | {"hash": "a" * 64}), encoding="utf-8")
    with pytest.raises(ValueError, match=r"tampered\.json"):
        evidence.collect_plan_evidence(str(tampered), category="rotation")

    # Symlink plan and symlink log are refused without following
    sym_dir = tmp_path / "sym"
    sym_dir.mkdir()
    (sym_dir / "link.json").symlink_to(rot_path)
    real_in_sym = _write_plan(sym_dir / "real.json", rot)
    real_log = tmp_path / "outside.log"
    real_log.write_text("", encoding="utf-8")
    Path(f"{real_in_sym}.log").symlink_to(real_log)

    ev = evidence.collect_plan_evidence(str(sym_dir), category="rotation")
    assert any("link.json: could not be read" in s for s in ev["skipped"])
    assert any("real.json.log: log could not be read" in s for s in ev["skipped"])

    # Oversized plan & oversized log & MAX_LOGS cap
    monkeypatch.setattr(rotate_run, "MAX_PLAN_BYTES", 10)
    with pytest.raises(ValueError, match="larger than"):
        evidence.collect_plan_evidence(str(rot_path), category="rotation")
    big_dir = tmp_path / "big"
    big_dir.mkdir()
    _write_plan(big_dir / "a.json", rot)
    _write_plan(big_dir / "b.json", rot)
    monkeypatch.setattr(rotate_run, "MAX_LOGS", 1)
    ev_big = evidence.collect_plan_evidence(str(big_dir), category="rotation")
    assert any("larger than" in s for s in ev_big["skipped"])
    assert any("files past the first 1" in s for s in ev_big["skipped"])

    monkeypatch.setattr(rotate_run, "MAX_PLAN_BYTES", 1024 * 1024)
    monkeypatch.setattr(rotate_run, "MAX_LOG_BYTES", 5)
    _write_log(rot_path, "0123456789")
    ev_big_log = evidence.collect_plan_evidence(str(rot_path), category="rotation")
    assert any("log is larger than" in s for s in ev_big_log["skipped"])


def test_audit_otel_is_deterministic_without_a_timestamp(monkeypatch):
    monkeypatch.setattr(evidence, "_now_utc", lambda: pytest.fail("wall clock read"))
    document = {
        MARKER_KEY: "graph",
        "schema": SCHEMA,
        "repositories": ["."],
        "files": {"read": 1},
        "nodes": [{"id": "aws-sm:prod/dead", "kind": "aws-secretsmanager", "attrs": {}}],
        "edges": [],
        "gaps": [
            {
                "kind": "no-reference-read",
                "node": "aws-sm:prod/dead",
                "written": "2025-11-01T00:00:00Z",
                "retrieved": "never",
                "detail": "stored and never referenced",
            }
        ],
    }
    first = evidence.audit_otel(document)
    assert first == evidence.audit_otel(document)
    records = json.loads(first)["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
    assert records
    assert {r["timeUnixNano"] for r in records} == {"0"}
    stamped = evidence.audit_otel(document, generated_at="2026-03-01T00:00:00Z")
    assert "1772323200000000000" in stamped


def test_evidence_otel_handles_empty_targets_and_planned_record():
    rot = _rotation_plan(inputs=())
    ev_doc = {
        MARKER_KEY: "evidence",
        "schema": "1.0",
        "category": "rotation",
        "generated_at": "2026-03-01T00:00:00Z",
        "records": [
            {
                "category": "rotation",
                "plan_file": "p.json",
                "plan_hash": rot.hash,
                "plan_verified": False,
                "recipe": rot.recipe,
                "phase": rot.phase,
                "inputs": {},
                "targets": [],
                "run_type": "planned",
                "run_id": "",
                "executed_at": "",
                "outcome": "planned",
                "steps_total": 1,
                "steps_ok": 0,
                "steps_failed": 0,
                "steps_not_run": 1,
                "steps": [],
            }
        ],
        "skipped": [],
    }
    otel = json.loads(evidence.evidence_otel(ev_doc))
    rec = otel["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
    attrs = {a["key"]: a["value"] for a in rec["attributes"]}
    assert attrs["keylineage.plan.verified"] == {"boolValue": False}
    assert "keylineage.run.id" not in attrs
    assert "keylineage.targets" not in attrs
    csv_rows = list(csv.DictReader(io.StringIO(evidence.evidence_csv(ev_doc))))
    assert csv_rows[0]["plan_verified"] == "false"
    assert evidence._extract_targets(rot) == []


def test_evidence_indexes_undo_step_descriptions_and_ignores_non_string_log_fields(tmp_path: Path):
    plan_with_undo = rotate_recipes.build(
        "aws-iam-key",
        "introduce",
        {
            "user": "svc-api",
            "old_key": "AKIAIOSFODNN7EXAMPLE",
            "store": ["aws-sm:prod/k"],
            "id_field": "access_key_id",
            "secret_field": "secret_access_key",
        },
    )
    step_with_undo = next(step for step in plan_with_undo.steps if step.undo)
    undo_step = step_with_undo.undo[0]
    undo_id = f"{step_with_undo.id}/undo/{undo_step.id}"
    plan_path = _write_plan(tmp_path / "undo.json", plan_with_undo)
    log_entries = [
        {
            "at": "2026-03-10T00:00:00Z",
            "plan": plan_with_undo.hash,
            "run": "apply",
            "run_id": "r1",
            "step": step_with_undo.id,
            "effect": step_with_undo.effect,
            "status": "failed",
            "output": None,
            "detail": "store write failed",
        },
        {
            "at": "2026-03-10T00:00:00Z",
            "plan": plan_with_undo.hash,
            "run": "apply",
            "run_id": "r1",
            "step": undo_id,
            "effect": undo_step.effect,
            "status": "ok",
            "output": "AKIA1234567890123456",
            "detail": None,
        },
    ]
    _write_log(plan_path, "\n".join(json.dumps(e) for e in log_entries) + "\n")
    ev = evidence.collect_plan_evidence(str(plan_path), category="rotation")
    steps_by_id = {s["id"]: s for s in ev["records"][0]["steps"]}
    assert steps_by_id[step_with_undo.id]["output"] == ""
    assert steps_by_id[undo_id]["says"] == undo_step.says
    assert steps_by_id[undo_id]["detail"] == ""
