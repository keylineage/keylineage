"""Compliance evidence exports in JSON, CSV, and OpenTelemetry OTLP/JSON formats.

Supports two compliance workflows with zero secret custody:
- **Audit evidence** (`audit --format json|csv|otel`): structured findings, dead-secret cleanup
  candidates, broken references, in-use inventories, and probe provenance.
- **Rotation & dead-secret cleanup evidence** (`rotate evidence`, `clean evidence`): verifiable
  audit trails assembled from hash-sealed plan files (`PLAN.json`) and their execution logs
  (`PLAN.json.log`), filterable by date window (`--since`, `--until`) for SOC2 / ISO 27001 audits.

Every text field is bounded and scrubbed, CSV cells neutralize spreadsheet formula injection,
and every plan file and log is read without following symbolic links.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
from datetime import UTC, date, datetime
from typing import Any

import icontract

from . import __version__, clean, ignore
from .audit import structured
from .model import MARKER_KEY, MAX_TEXT, bounded, open_regular, scrubbed
from .rotate import plan as rotate_plan
from .rotate import run as rotate_run

EVIDENCE_SCHEMA = "1.0"
DAY_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

AUDIT_CSV_COLUMNS = (
    "group",
    "kind",
    "severity",
    "risk",
    "risk_score",
    "node",
    "node_kind",
    "name",
    "repository",
    "rank",
    "file",
    "line",
    "written",
    "retrieved",
    "state",
    "detail",
)

EVIDENCE_CSV_COLUMNS = (
    "category",
    "plan_file",
    "plan_hash",
    "plan_verified",
    "recipe",
    "phase",
    "run_type",
    "run_id",
    "executed_at",
    "outcome",
    "targets",
    "steps_total",
    "steps_ok",
    "steps_failed",
    "steps_not_run",
    "unread_since",
    "detail",
)

_OTEL_SEVERITY: dict[str, tuple[int, str]] = {
    "error": (17, "ERROR"),
    "failed": (17, "ERROR"),
    "warning": (13, "WARN"),
    "note": (9, "INFO"),
    "succeeded": (9, "INFO"),
    "planned": (9, "INFO"),
}


def _now_utc() -> str:
    """Return the current UTC timestamp in ISO-8601 `Z` format."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@icontract.ensure(
    lambda value, result: result == "" or (result == value and bool(DAY_PATTERN.fullmatch(result)))
)
def _validate_day(value: str, flag: str) -> str:
    """Validate an optional `YYYY-MM-DD` calendar date flag.

    raises: ValueError
    """
    if not value:
        return ""
    if not DAY_PATTERN.fullmatch(value):
        raise ValueError(f"{flag} takes a date written YYYY-MM-DD, not {bounded(value)!r}")
    try:
        date.fromisoformat(value)
    except ValueError:
        raise ValueError(f"{flag} takes a valid calendar date, not {bounded(value)!r}") from None
    return value


@icontract.ensure(
    lambda result: (
        len(result) <= MAX_TEXT + 1 and (not result or result[0] not in _FORMULA_PREFIXES)
    )
)
def _csv_safe(value: object) -> str:
    """Scrub, bound, and neutralize spreadsheet formula prefixes for a CSV cell."""
    text = scrubbed(bounded(str(value))) if value is not None else ""
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def _iso_to_unix_nano(timestamp: str, fallback: str) -> str:
    """Convert an ISO-8601 UTC timestamp to OTLP stringified Unix nanoseconds."""
    chosen = timestamp or fallback
    try:
        dt = datetime.fromisoformat(chosen.replace("Z", "+00:00"))
    except ValueError:
        dt = datetime.fromisoformat(fallback.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return str(int(dt.timestamp() * 1_000_000_000))


def _text(mapping: dict[str, Any], key: str) -> str:
    """Extract a string field from a JSON object, returning empty string for non-strings."""
    val = mapping.get(key)
    return val if isinstance(val, str) else ""


@icontract.ensure(
    lambda value, result: (
        result >= 0
        and (
            result == 0
            or (isinstance(value, int) and not isinstance(value, bool) and result == value)
        )
    )
)
def _positive_int(value: object) -> int:
    """Return `value` when it is a positive int (excluding bool), else `0`."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _failure_summary(rec: dict[str, Any]) -> str:
    """Concise failure detail across failed steps (or incomplete run notice) for CSV and OTel."""
    failed_details = "; ".join(
        f"{step['id']}: {step['detail'] or step['status']}"
        for step in rec.get("steps", [])
        if step.get("status") not in ("ok", "not-run")
    )
    if failed_details:
        return failed_details
    if rec.get("outcome") == "failed":
        return "incomplete run (not all plan steps completed)"
    return ""


def _otel_attr(key: str, value: object) -> dict[str, Any]:
    """Encode one OpenTelemetry OTLP/JSON KeyValue attribute."""
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    return {"key": key, "value": {"stringValue": scrubbed(bounded(str(value)))}}


def _otel_envelope(scope_name: str, log_records: list[dict[str, Any]]) -> str:
    """Wrap OTLP/JSON log records in a standard OpenTelemetry `LogsData` envelope."""
    payload = {
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [
                        _otel_attr("service.name", "keylineage"),
                        _otel_attr("service.version", __version__),
                        _otel_attr("telemetry.sdk.name", "keylineage"),
                    ]
                },
                "scopeLogs": [
                    {
                        "scope": {"name": scope_name, "version": __version__},
                        "logRecords": log_records,
                    }
                ],
            }
        ]
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def audit_json(
    document: dict[str, Any],
    repository: str = "",
    include_non_secrets: bool = False,
    *,
    ignore_file: ignore.IgnoreFile | None = None,
    as_of: date | None = None,
    min_risk: str = "",
    sort_by: str = "group",
) -> str:
    """Serialize a graph's audit findings as structured compliance JSON.

    Args:
        document: A graph document, as `scan` writes it.
        repository: Only the findings about this repository; empty for all.
        include_non_secrets: Whether non-secret configuration in secret stores is included in normal groups.
        ignore_file: Optional loaded `.keylineage-ignore.toml` suppression file.
        as_of: Optional reference date for checking suppression `expires` dates.
        min_risk: Optional minimum risk tier (`critical`, `high`, `medium`, `low`, `info`).
        sort_by: Ordering for findings (`"group"` or `"risk"`).

    Returns:
        Canonical indented JSON text with `$keylineage: "audit"`.
    """
    return (
        json.dumps(
            structured(
                document,
                repository,
                include_non_secrets,
                ignore_file=ignore_file,
                as_of=as_of,
                min_risk=min_risk,
                sort_by=sort_by,
            ),
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
        + "\n"
    )


def audit_csv(
    document: dict[str, Any],
    repository: str = "",
    include_non_secrets: bool = False,
    *,
    ignore_file: ignore.IgnoreFile | None = None,
    as_of: date | None = None,
    min_risk: str = "",
    sort_by: str = "group",
) -> str:
    """Serialize a graph's audit findings as a compliance-ready CSV table.

    Args:
        document: A graph document, as `scan` writes it.
        repository: Only the findings about this repository; empty for all.
        include_non_secrets: Whether non-secret configuration in secret stores is included in normal groups.
        ignore_file: Optional loaded `.keylineage-ignore.toml` suppression file.
        as_of: Optional reference date for checking suppression `expires` dates.
        min_risk: Optional minimum risk tier (`critical`, `high`, `medium`, `low`, `info`).
        sort_by: Ordering for findings (`"group"` or `"risk"`).

    Returns:
        UTF-8 CSV text with header row and formula-safe cells.
    """
    report = structured(
        document,
        repository,
        include_non_secrets,
        ignore_file=ignore_file,
        as_of=as_of,
        min_risk=min_risk,
        sort_by=sort_by,
    )
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=AUDIT_CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for item in report["findings"]:
        places = item.get("places") or []
        first = places[0] if places else {}
        line_val = _positive_int(first.get("line", 0))
        writer.writerow(
            {
                "group": _csv_safe(item.get("group", "")),
                "kind": _csv_safe(item.get("kind", "")),
                "severity": _csv_safe(item.get("severity", "")),
                "risk": _csv_safe(item.get("risk", "")),
                "risk_score": _csv_safe(item.get("risk_score", "")),
                "node": _csv_safe(item.get("node", "")),
                "node_kind": _csv_safe(item.get("node_kind", "")),
                "name": _csv_safe(item.get("name", "")),
                "repository": _csv_safe(item.get("repository", "")),
                "rank": _csv_safe(item.get("rank", "")),
                "file": _csv_safe(first.get("file", "")),
                "line": str(line_val) if line_val else "",
                "written": _csv_safe(item.get("written", "")),
                "retrieved": _csv_safe(item.get("retrieved", "")),
                "state": _csv_safe(item.get("state", "")),
                "detail": _csv_safe(item.get("detail", "")),
            }
        )
    return buffer.getvalue()


def audit_otel(
    document: dict[str, Any],
    repository: str = "",
    include_non_secrets: bool = False,
    generated_at: str = "",
    *,
    ignore_file: ignore.IgnoreFile | None = None,
    as_of: date | None = None,
    min_risk: str = "",
    sort_by: str = "group",
) -> str:
    """Serialize a graph's audit findings as an OpenTelemetry OTLP/JSON `LogsData` payload.

    Args:
        document: A graph document, as `scan` writes it.
        repository: Only the findings about this repository; empty for all.
        include_non_secrets: Whether non-secret configuration in secret stores is included in normal groups.
        generated_at: Optional ISO-8601 UTC timestamp. Without it the records carry time `0`, which
            OTLP reads as unset, so the same graph always produces the same bytes.
        ignore_file: Optional loaded `.keylineage-ignore.toml` suppression file.
        as_of: Optional reference date for checking suppression `expires` dates.
        min_risk: Optional minimum risk tier (`critical`, `high`, `medium`, `low`, `info`).
        sort_by: Ordering for findings (`"group"` or `"risk"`).

    Returns:
        OTLP/JSON formatted text with one log record per finding.
    """
    report = structured(
        document,
        repository,
        include_non_secrets,
        ignore_file=ignore_file,
        as_of=as_of,
        min_risk=min_risk,
        sort_by=sort_by,
    )
    time_nano = _iso_to_unix_nano(generated_at, generated_at) if generated_at else "0"
    log_records: list[dict[str, Any]] = []
    for item in report["findings"]:
        sev_num, sev_text = _OTEL_SEVERITY.get(str(item.get("severity", "note")), (9, "INFO"))
        places = item.get("places") or []
        first = places[0] if places else {}
        attrs = [
            _otel_attr("event.name", "keylineage.audit.finding"),
            _otel_attr("keylineage.finding.group", item.get("group", "")),
            _otel_attr("keylineage.finding.kind", item.get("kind", "")),
            _otel_attr("keylineage.node.id", item.get("node", "")),
        ]
        for field, attr_key in (
            ("node_kind", "keylineage.node.kind"),
            ("name", "keylineage.binding.name"),
            ("repository", "keylineage.repository"),
            ("rank", "keylineage.rank"),
            ("risk", "keylineage.risk"),
            ("written", "keylineage.secret.written"),
            ("retrieved", "keylineage.secret.retrieved"),
            ("state", "keylineage.secret.state"),
        ):
            if item.get(field):
                attrs.append(_otel_attr(attr_key, item[field]))
        attrs.append(_otel_attr("keylineage.risk.score", int(item["risk_score"])))
        if first.get("file"):
            attrs.append(_otel_attr("code.filepath", first["file"]))
        line_val = _positive_int(first.get("line", 0))
        if line_val:
            attrs.append(_otel_attr("code.lineno", line_val))
        body = scrubbed(
            bounded(f"{item.get('kind', '')} {item.get('node', '')}: {item.get('detail', '')}")
        )
        log_records.append(
            {
                "timeUnixNano": time_nano,
                "observedTimeUnixNano": time_nano,
                "severityNumber": sev_num,
                "severityText": sev_text,
                "body": {"stringValue": body},
                "attributes": attrs,
            }
        )
    return _otel_envelope("keylineage.audit", log_records)


def _extract_targets(plan: rotate_plan.Plan) -> list[str]:
    """Extract affected secret entries, stores, or credential identifiers from a plan's inputs."""
    inputs = dict(plan.inputs)
    if plan.recipe == clean.RECIPE:
        return [entry for entry in inputs.get("entries", "").split(", ") if entry]
    targets: list[str] = []
    for key in ("stores", "external_secrets", "workloads"):
        raw = inputs.get(key, "")
        if raw:
            targets.extend(part for part in raw.split(", ") if part)
    if targets:
        return targets
    for key in ("old_key", "new_key", "name", "user", "account", "app_id", "service_account"):
        if inputs.get(key):
            targets.append(f"{key}={inputs[key]}")
    return targets


def _read_plan_file(path: str, *, strict: bool) -> tuple[rotate_plan.Plan | None, str]:
    """Read and cryptographically verify one plan JSON file without following symlinks."""
    name = bounded(os.path.basename(path))
    try:
        with open_regular(path, follow=False) as handle:
            data = handle.read(rotate_run.MAX_PLAN_BYTES + 1)
    except (OSError, ValueError) as err:
        if strict:
            raise ValueError(f"{name}: {err}") from None
        return None, f"{name}: could not be read"
    if len(data) > rotate_run.MAX_PLAN_BYTES:
        msg = f"{name}: larger than {rotate_run.MAX_PLAN_BYTES // (1024 * 1024)} MiB"
        if strict:
            raise ValueError(msg)
        return None, msg
    try:
        raw = json.loads(data)
    except (ValueError, RecursionError):
        if strict:
            raise ValueError(f"{name}: not valid JSON") from None
        return None, ""
    if not isinstance(raw, dict) or raw.get(MARKER_KEY) != "rotation-plan":
        if strict:
            raise ValueError(f"{name}: not a keylineage plan")
        return None, ""
    try:
        plan = rotate_plan.from_document(raw)
    except rotate_plan.PlanError as err:
        if strict:
            raise ValueError(f"{name}: {err}") from None
        return None, f"{name}: failed plan verification ({bounded(str(err))})"
    return plan, ""


def _read_plan_log(
    log_path: str, plan_hash: str
) -> tuple[list[tuple[str, str, str, list[dict[str, Any]]]], str]:
    """Read and group runs for `plan_hash` from `log_path`, without following symlinks."""
    if not os.path.lexists(log_path):
        return [], ""
    name = bounded(os.path.basename(log_path))
    try:
        with open_regular(log_path, follow=False) as handle:
            data = handle.read(rotate_run.MAX_LOG_BYTES + 1)
    except (OSError, ValueError):
        return [], f"{name}: log could not be read"
    if len(data) > rotate_run.MAX_LOG_BYTES:
        return [], f"{name}: log is larger than {rotate_run.MAX_LOG_BYTES // (1024 * 1024)} MiB"

    grouped: dict[tuple[str, str], tuple[str, list[dict[str, Any]]]] = {}
    order: list[tuple[str, str]] = []
    for line in data.decode("utf-8", "replace").splitlines():
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if (
            not isinstance(entry, dict)
            or entry.get("plan") != plan_hash
            or entry.get("run") not in ("apply", "check")
        ):
            continue
        run_type = str(entry["run"])
        at = _text(entry, "at")
        run_id = _text(entry, "run_id") or at
        key = (run_type, run_id)
        if key not in grouped:
            grouped[key] = (at, [])
            order.append(key)
        grouped[key][1].append(entry)

    return [
        (run_type, run_id, grouped[(run_type, run_id)][0], grouped[(run_type, run_id)][1])
        for run_type, run_id in order
    ], ""


def collect_plan_evidence(
    source: str,
    *,
    category: str,
    since: str = "",
    until: str = "",
    include_checks: bool = False,
    generated_at: str = "",
) -> dict[str, Any]:
    """Assemble structured compliance evidence from rotation or cleanup plans and execution logs.

    Args:
        source: Path to a single plan JSON file or a directory containing plan JSON and `.log` files.
        category: Evidence scope, either `"rotation"` or `"cleanup"`.
        since: Optional inclusive start date (`YYYY-MM-DD`) filtering executed runs.
        until: Optional inclusive end date (`YYYY-MM-DD`) filtering executed runs.
        include_checks: Whether dry-run `check` executions are included alongside `apply` runs.
        generated_at: Optional ISO-8601 UTC timestamp; defaults to current UTC time.

    Returns:
        Structured compliance evidence document with summary counts, verified plan hashes,
        step-level outcomes, and any skipped files.
    """
    if category not in ("rotation", "cleanup"):
        raise ValueError(
            f"evidence category must be 'rotation' or 'cleanup', not {bounded(category)!r}"
        )
    since_day = _validate_day(since, "--since")
    until_day = _validate_day(until, "--until")
    if since_day and until_day and since_day > until_day:
        raise ValueError("--since must be on or before --until")

    skipped: list[str] = []
    plan_files: list[tuple[str, rotate_plan.Plan]] = []
    if os.path.isdir(source):
        candidates = sorted(name for name in os.listdir(source) if name.endswith(".json"))
        for name in candidates[: rotate_run.MAX_LOGS]:
            path = os.path.join(source, name)
            plan, err = _read_plan_file(path, strict=False)
            if err:
                skipped.append(err)
                continue
            if plan is None:
                continue
            is_clean = plan.recipe == clean.RECIPE
            if (category == "cleanup") != is_clean:
                continue
            plan_files.append((path, plan))
        if len(candidates) > rotate_run.MAX_LOGS:
            skipped.append(f"files past the first {rotate_run.MAX_LOGS} JSON files in directory")
    else:
        plan, _ = _read_plan_file(source, strict=True)
        assert plan is not None
        if category == "cleanup" and plan.recipe != clean.RECIPE:
            raise ValueError(
                "this is a rotation plan, not a cleanup plan: use `keylineage rotate evidence`"
            )
        if category == "rotation" and plan.recipe == clean.RECIPE:
            raise ValueError(
                "this is a cleanup plan, not a rotation plan: use `keylineage clean evidence`"
            )
        plan_files.append((source, plan))

    records: list[dict[str, Any]] = []
    affected_targets: set[str] = set()
    period_filtered = bool(since_day or until_day)

    for plan_path, plan in plan_files:
        plan_name = bounded(os.path.basename(plan_path))
        targets = _extract_targets(plan)
        step_meta = {
            (f"{step.id}/undo/{inner.id}" if inner is not step else step.id): inner
            for step in plan.steps
            for inner in (step, *step.undo)
        }
        expected_ids = {step.id for step in plan.steps}
        inputs_dict = {k: scrubbed(bounded(v)) for k, v in plan.inputs}

        runs, log_err = _read_plan_log(f"{plan_path}.log", plan.hash)
        if log_err:
            skipped.append(log_err)

        emitted_for_plan = False
        for run_type, run_id, executed_at, entries in runs:
            if run_type == "check" and not include_checks:
                continue
            day = executed_at[:10]
            if since_day and (not DAY_PATTERN.fullmatch(day) or day < since_day):
                continue
            if until_day and (not DAY_PATTERN.fullmatch(day) or day > until_day):
                continue

            step_rows: list[dict[str, Any]] = []
            ok_count = 0
            failed_count = 0
            not_run_count = 0
            logged_ids: set[str] = set()
            for entry in entries:
                sid = _text(entry, "step")
                logged_ids.add(sid)
                status = _text(entry, "status")
                if status == "ok":
                    ok_count += 1
                elif status == "not-run":
                    not_run_count += 1
                else:
                    failed_count += 1
                step_obj = step_meta.get(sid)
                step_rows.append(
                    {
                        "id": bounded(sid),
                        "says": step_obj.says if step_obj else "",
                        "effect": bounded(_text(entry, "effect")),
                        "status": bounded(status),
                        "output": scrubbed(bounded(_text(entry, "output"))),
                        "detail": scrubbed(bounded(_text(entry, "detail"))),
                    }
                )

            if run_type == "apply":
                succeeded = failed_count == 0 and not_run_count == 0 and expected_ids <= logged_ids
            else:
                succeeded = failed_count == 0 and expected_ids <= logged_ids

            outcome = "succeeded" if succeeded else "failed"
            records.append(
                {
                    "category": category,
                    "plan_file": plan_name,
                    "plan_hash": plan.hash,
                    "plan_verified": True,
                    "recipe": plan.recipe,
                    "phase": plan.phase,
                    "inputs": inputs_dict,
                    "targets": targets,
                    "run_type": run_type,
                    "run_id": bounded(run_id),
                    "executed_at": bounded(executed_at),
                    "outcome": outcome,
                    "steps_total": len(step_rows),
                    "steps_ok": ok_count,
                    "steps_failed": failed_count,
                    "steps_not_run": not_run_count,
                    "steps": step_rows,
                }
            )
            emitted_for_plan = True
            affected_targets.update(targets)

        if not emitted_for_plan and not period_filtered:
            records.append(
                {
                    "category": category,
                    "plan_file": plan_name,
                    "plan_hash": plan.hash,
                    "plan_verified": True,
                    "recipe": plan.recipe,
                    "phase": plan.phase,
                    "inputs": inputs_dict,
                    "targets": targets,
                    "run_type": "planned",
                    "run_id": "",
                    "executed_at": "",
                    "outcome": "planned",
                    "steps_total": len(plan.steps),
                    "steps_ok": 0,
                    "steps_failed": 0,
                    "steps_not_run": len(plan.steps),
                    "steps": [
                        {
                            "id": step.id,
                            "says": step.says,
                            "effect": step.effect,
                            "status": "not-run",
                            "output": "",
                            "detail": "",
                        }
                        for step in plan.steps
                    ],
                }
            )
            affected_targets.update(targets)

    stamp = generated_at or _now_utc()
    return {
        MARKER_KEY: "evidence",
        "schema": EVIDENCE_SCHEMA,
        "category": category,
        "tool": {"name": "keylineage", "version": __version__},
        "generated_at": stamp,
        "source": bounded(source),
        "period": {"since": since_day, "until": until_day},
        "summary": {
            "plans": len({(r["plan_file"], r["plan_hash"]) for r in records}),
            "runs": sum(1 for r in records if r["run_type"] != "planned"),
            "succeeded": sum(1 for r in records if r["outcome"] == "succeeded"),
            "failed": sum(1 for r in records if r["outcome"] == "failed"),
            "unapplied_plans": sum(1 for r in records if r["outcome"] == "planned"),
            "targets_affected": len(affected_targets),
        },
        "records": records,
        "skipped": skipped,
    }


def evidence_json(document: dict[str, Any]) -> str:
    """Serialize a compliance evidence document as canonical JSON.

    Args:
        document: Evidence dictionary returned by `collect_plan_evidence`.

    Returns:
        Canonical indented JSON text with `$keylineage: "evidence"`.
    """
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def evidence_csv(document: dict[str, Any]) -> str:
    """Serialize a compliance evidence document as a spreadsheet-safe CSV table.

    Args:
        document: Evidence dictionary returned by `collect_plan_evidence`.

    Returns:
        UTF-8 CSV text with one row per rotation or cleanup execution record.
    """
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=EVIDENCE_CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for rec in document.get("records", []):
        failed_details = _failure_summary(rec)
        writer.writerow(
            {
                "category": _csv_safe(rec.get("category", "")),
                "plan_file": _csv_safe(rec.get("plan_file", "")),
                "plan_hash": _csv_safe(rec.get("plan_hash", "")),
                "plan_verified": "true" if rec.get("plan_verified") else "false",
                "recipe": _csv_safe(rec.get("recipe", "")),
                "phase": _csv_safe(rec.get("phase", "")),
                "run_type": _csv_safe(rec.get("run_type", "")),
                "run_id": _csv_safe(rec.get("run_id", "")),
                "executed_at": _csv_safe(rec.get("executed_at", "")),
                "outcome": _csv_safe(rec.get("outcome", "")),
                "targets": _csv_safe("; ".join(rec.get("targets", []))),
                "steps_total": str(rec.get("steps_total", 0)),
                "steps_ok": str(rec.get("steps_ok", 0)),
                "steps_failed": str(rec.get("steps_failed", 0)),
                "steps_not_run": str(rec.get("steps_not_run", 0)),
                "unread_since": _csv_safe((rec.get("inputs") or {}).get("unread_since", "")),
                "detail": _csv_safe(failed_details),
            }
        )
    return buffer.getvalue()


def evidence_otel(document: dict[str, Any]) -> str:
    """Serialize a compliance evidence document as OpenTelemetry OTLP/JSON `LogsData`.

    Args:
        document: Evidence dictionary returned by `collect_plan_evidence`.

    Returns:
        OTLP/JSON formatted text with one log record per rotation or cleanup record.
    """
    fallback_ts = str(document.get("generated_at") or _now_utc())
    log_records: list[dict[str, Any]] = []
    for rec in document.get("records", []):
        outcome = str(rec.get("outcome", "planned"))
        sev_num, sev_text = _OTEL_SEVERITY.get(outcome, (9, "INFO"))
        time_nano = _iso_to_unix_nano(str(rec.get("executed_at", "")), fallback_ts)
        cat = str(rec.get("category", "rotation"))
        attrs = [
            _otel_attr("event.name", f"keylineage.{cat}.evidence"),
            _otel_attr("keylineage.category", cat),
            _otel_attr("keylineage.plan.file", rec.get("plan_file", "")),
            _otel_attr("keylineage.plan.hash", rec.get("plan_hash", "")),
            _otel_attr("keylineage.plan.verified", bool(rec.get("plan_verified"))),
            _otel_attr("keylineage.recipe", rec.get("recipe", "")),
            _otel_attr("keylineage.phase", rec.get("phase", "")),
            _otel_attr("keylineage.run.type", rec.get("run_type", "")),
            _otel_attr("keylineage.outcome", outcome),
            _otel_attr("keylineage.steps.total", int(rec.get("steps_total", 0))),
            _otel_attr("keylineage.steps.ok", int(rec.get("steps_ok", 0))),
            _otel_attr("keylineage.steps.failed", int(rec.get("steps_failed", 0))),
            _otel_attr("keylineage.steps.not_run", int(rec.get("steps_not_run", 0))),
        ]
        if rec.get("run_id"):
            attrs.append(_otel_attr("keylineage.run.id", rec["run_id"]))
        targets = rec.get("targets") or []
        if targets:
            attrs.append(_otel_attr("keylineage.targets", "; ".join(targets)))
        error_detail = _failure_summary(rec)
        if error_detail:
            attrs.append(_otel_attr("keylineage.error.detail", error_detail))
        body = scrubbed(
            bounded(
                f"{cat} {rec.get('recipe', '')}/{rec.get('phase', '')} "
                f"({rec.get('run_type', '')}): {outcome}"
            )
        )
        log_records.append(
            {
                "timeUnixNano": time_nano,
                "observedTimeUnixNano": time_nano,
                "severityNumber": sev_num,
                "severityText": sev_text,
                "body": {"stringValue": body},
                "attributes": attrs,
            }
        )
    return _otel_envelope(f"keylineage.{document.get('category', 'evidence')}", log_records)
