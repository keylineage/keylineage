"""Google Secret Manager: the written name of a secret, the probe of what a project holds, its record joined into a scan, and the audit."""

from __future__ import annotations

import json
import os
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import fake_gcloud_store
import pytest
from conftest import write_tree

from keylineage import copies, diagram, probes, report
from keylineage.audit import audit
from keylineage.clean import PlanError
from keylineage.clean import plan as clean_plan
from keylineage.cli import main
from keylineage.gcp_probe import load, probe_gcp, summary
from keylineage.probe import run_tool
from keylineage.scan import scan, to_json

PROJECT, NUMBER = "example-project", "123456789012"
SECRETS = [
    {"name": f"projects/{NUMBER}/secrets/api-key", "createTime": "2025-01-01T00:00:00.519683Z"},
    {"name": f"projects/{PROJECT}/secrets/db_password", "createTime": "2025-02-01T00:00:00Z"},
    {
        "name": f"projects/{NUMBER}/secrets/old",
        "createTime": "2024-01-01T00:00:00Z",
        "expireTime": "2026-01-01T00:00:00Z",
    },
    {"name": f"projects/{NUMBER}/secrets/forgotten", "createTime": "2022-02-02T00:00:00Z"},
    {
        "name": f"projects/{NUMBER}/secrets/later",
        "createTime": "2025-03-01T00:00:00Z",
        "expireTime": "2030-01-01T00:00:00Z",
    },
    # Not this listing's: another project, a regional name in a global listing, a name not plain, no name.
    {"name": "projects/other-proj/secrets/theirs"},
    {"name": f"projects/{NUMBER}/locations/us-east1/secrets/stray"},
    {"name": f"projects/{NUMBER}/secrets/has space"},
    {"createTime": "2025-01-01T00:00:00Z"},
    "projects/not-a-dict",
]
REGIONAL = [
    {
        "name": f"projects/{NUMBER}/locations/us-east1/secrets/regional",
        "createTime": "2025-04-01T00:00:00Z",
    }
]
CLOUDBUILD = f"""
availableSecrets:
  secretManager:
  - versionName: projects/{NUMBER}/secrets/api-key/versions/latest
    env: API_KEY
  - versionName: projects/$PROJECT_ID/secrets/db_password/versions/3
    env: DB_PASSWORD
  - versionName: projects/{PROJECT}/secrets/old/versions/1
    env: OLD
  - versionName: projects/{PROJECT}/secrets/later/versions/1
    env: LATER
  - versionName: projects/{PROJECT}/secrets/never-made/versions/latest
    env: NEVER
  - versionName: projects/$PROJECT_ID/secrets/elsewhere/versions/latest
    env: ELSEWHERE
  - versionName: projects/other-proj/secrets/x/versions/latest
    env: X
  - versionName: projects/{PROJECT}/locations/us-east1/secrets/regional/versions/latest
    env: R
  - versionName: projects/{PROJECT}/locations/europe-west4/secrets/far/versions/latest
    env: FAR
"""


@pytest.fixture
def gcloud(tmp_path: Path, monkeypatch) -> Path:
    found = tmp_path / "gcloud-state"
    found.mkdir()
    (found / "project").write_text(PROJECT)
    (found / "account").write_text("operator@example.com")
    (found / "describe.json").write_text(
        json.dumps({"projectId": PROJECT, "projectNumber": NUMBER})
    )
    (found / "secrets.json").write_text(json.dumps(SECRETS))
    (found / "secrets.us-east1.json").write_text(json.dumps(REGIONAL))
    programs = tmp_path / "bin"
    programs.mkdir()
    program = programs / "gcloud"
    program.write_text(
        f'#!/bin/sh\nexec {sys.executable} {Path(__file__).parent / "fake_gcloud_store.py"} "$@"\n'
    )
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_GCLOUD_STORE", str(found))
    return found


class Clock:
    def __init__(self) -> None:
        self.at = datetime(2026, 11, 29, 15, 0, 0, tzinfo=UTC)
        self.slept: list[float] = []

    def now(self) -> datetime:
        self.at += timedelta(seconds=1)
        return self.at

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)


def asked(gcloud: Path) -> list[list[str]]:
    return [json.loads(line) for line in (gcloud / "log").read_text().splitlines()]


def probed(tmp_path: Path, locations: tuple[str, ...] = ("us-east1",), project: str = "") -> str:
    path = tmp_path / "gcp.json"
    path.write_text(
        to_json(probe_gcp(project, list(locations), run_tool, Clock().now, Clock().sleep, 0))
    )
    return str(path)


# --- The written name ---------------------------------------------------------------------------


def edges_to(document: dict) -> dict[str, dict]:
    return {e["dst"]: e for e in document["edges"] if e["dst"].startswith("gcp-sm:")}


def test_a_written_name_is_one_secret_with_its_project_location_and_version(tmp_path):
    text = f"""
name = "projects/{PROJECT}/secrets/db-password/versions/latest"
url = "https://secretmanager.googleapis.com/v1/projects/{PROJECT}/secrets/tok/versions/7:access"
regional: projects/{NUMBER}/locations/us-east1/secrets/regional
DB_PASSWORD: projects/{PROJECT}/secrets/db2
build: projects/${{PROJECT_ID}}/secrets/built/versions/latest
number: projects/$PROJECT_NUMBER/secrets/by-number
"""
    document = scan(write_tree(tmp_path / "tree", {"deploy.yaml": text}))
    found = edges_to(document)
    assert sorted(found) == [
        "gcp-sm:123456789012@us-east1/regional",
        "gcp-sm:built",
        "gcp-sm:by-number",
        "gcp-sm:example-project/db-password",
        "gcp-sm:example-project/db2",
        "gcp-sm:example-project/tok",
    ]
    assert found["gcp-sm:example-project/db-password"]["attrs"] == {"version": "latest"}
    assert found["gcp-sm:example-project/tok"]["attrs"] == {"version": "7"}
    # The whole value of a name written like an environment variable binds it.
    assert found["gcp-sm:example-project/db2"]["name"] == "DB_PASSWORD"
    node = next(n for n in document["nodes"] if n["id"] == "gcp-sm:123456789012@us-east1/regional")
    assert node == {
        "id": node["id"],
        "kind": "gcp-secretmanager",
        "attrs": {"project": NUMBER, "location": "us-east1", "name": "regional"},
    }
    assert next(n for n in document["nodes"] if n["id"] == "gcp-sm:built")["attrs"] == {
        "name": "built"
    }
    assert document["unresolved"] == []


@pytest.mark.parametrize(
    "written",
    [
        'f"projects/{project_id}/secrets/{secret_id}/versions/latest"',
        '"projects/example-project/secrets/db-${ENV}"',
        '"projects/example-project/secrets/db/versions/${VERSION}"',
        '"projects/${var.project}/secrets/db"',
        '"projects/example-project/locations/${REGION}/secrets/db"',
        '"projects/example-project/secrets/db*"',
        '"projects/Bad_Project/secrets/db"',
    ],
)
def test_a_computed_name_is_a_reference_listed_as_unresolved(tmp_path, written):
    document = scan(write_tree(tmp_path / "tree", {"main.py": f"name = {written}\n"}))
    assert edges_to(document) == {}
    assert [(u["reader"], u["reason"]) for u in document["unresolved"]] == [
        ("gcp.secret-name", "computed, a pattern, or not in the written form")
    ]


# --- The probe ----------------------------------------------------------------------------------


def test_the_probe_lists_the_projects_secrets_by_name_and_never_a_value(gcloud):
    clock = Clock()
    document = probe_gcp("", ["us-east1", "us-east1"], run_tool, clock.now, clock.sleep, 0.5)
    assert document["complete"] is True and document["problems"] == []
    assert (document["kind"], document["project"], document["project_number"], document["as"]) == (
        "gcp-secrets",
        PROJECT,
        NUMBER,
        "operator@example.com",
    )
    globally, regionally = document["locations"]
    assert [e["name"] for e in globally["entries"]] == [
        "api-key",
        "db_password",
        "forgotten",
        "later",
        "old",
    ]
    assert globally["names_not_plain"] == 5
    assert globally["entries"][0] == {
        "name": "api-key",
        "created": "2025-01-01T00:00:00Z",
        "expires": "",
    }
    assert (
        next(e for e in globally["entries"] if e["name"] == "old")["expires"]
        == "2026-01-01T00:00:00Z"
    )
    assert (regionally["location"], [e["name"] for e in regionally["entries"]]) == (
        "us-east1",
        ["regional"],
    )
    # One request at a time, with a pause between each; a location given twice is asked once.
    assert clock.slept == [0.5] * 4
    assert asked(gcloud) == [
        ["config", "get-value", "project"],
        ["config", "get-value", "account"],
        ["projects", "describe", PROJECT, "--format=json(projectId,projectNumber)"],
        ["secrets", "list", f"--project={PROJECT}", "--format=json(name,createTime,expireTime)"],
        [
            "secrets",
            "list",
            f"--project={PROJECT}",
            "--location=us-east1",
            "--format=json(name,createTime,expireTime)",
        ],
    ]
    assert (
        globally["command"] == ["gcloud", *asked(gcloud)[3]]
        and globally["outcome"] == "listed"
        and globally["exit_code"] == 0
    )
    assert fake_gcloud_store.VALUE not in to_json(document)
    assert summary(document) == (
        f"project {PROJECT} ({NUMBER}) (gcp-secrets) as operator@example.com\n"
        "  global: secrets listed, 5\n"
        "  us-east1: secrets listed, 1\n"
    )


def test_a_project_given_is_the_one_asked_and_one_not_plain_is_refused(gcloud):
    (gcloud / "project").unlink()
    (gcloud / "describe.json").write_text(
        json.dumps({"projectId": "other-proj-2", "projectNumber": "5"})
    )
    document = probe_gcp("other-proj-2", [], run_tool, Clock().now, Clock().sleep, 0)
    assert document["project"] == "other-proj-2" and document["project_number"] == "5"
    assert [record["location"] for record in document["locations"]] == [""]
    for project, locations, pause, said in (
        ("Bad_Project", [], 0, "not a project id"),
        ("", ["../x"], 0, "not a location"),
        ("", [], 3601, "pause"),
    ):
        with pytest.raises(ValueError, match=said):
            probe_gcp(project, locations, run_tool, Clock().now, Clock().sleep, pause)


def test_the_probe_needs_the_tool_and_a_project(gcloud, monkeypatch):
    (gcloud / "project").unlink()
    document = probe_gcp("", [], run_tool, Clock().now, Clock().sleep, 0)
    assert document["complete"] is False and document["locations"] == []
    assert document["problems"] == [
        "could not tell which project is set ((unset)); run: gcloud config set project PROJECT, or give --project"
    ]
    # A project the tool prints must be one plain project id, on one line.
    for printed in ("first-project\nsecond-project", "Bad_Project"):
        (gcloud / "project").write_text(printed)
        assert probe_gcp("", [], run_tool, Clock().now, Clock().sleep, 0)["project"] == ""
    monkeypatch.setenv("PATH", "/nonexistent")
    document = probe_gcp("", [], run_tool, Clock().now, Clock().sleep, 0)
    assert document["problems"] == ["gcloud is not installed or cannot be run"]


def test_a_project_whose_number_is_not_learned_is_said_so(gcloud):
    (gcloud / "account").unlink()
    (gcloud / "describe.json").unlink()
    # Without `projects.get`, the number is learned from the listing's names, when they all give the same one.
    document = probe_gcp("", [], run_tool, Clock().now, Clock().sleep, 0)
    assert (
        document["as"] == ""
        and (document["project_number"], document["number_from"]) == (NUMBER, "the listing")
        and document["problems"] == []
    )
    assert [e["name"] for e in document["locations"][0]["entries"]] == [
        "api-key",
        "db_password",
        "forgotten",
        "later",
        "old",
    ]
    # Two numbers in one listing: neither is taken, and a secret listed by number is then not this project's as far as the probe can tell.
    (gcloud / "secrets.json").write_text(
        json.dumps([*SECRETS, {"name": "projects/999999999999/secrets/x"}])
    )
    document = probe_gcp("", [], run_tool, Clock().now, Clock().sleep, 0)
    assert document["project_number"] == ""
    assert document["problems"] == [
        "could not learn the project's number (ERROR: (gcloud.projects.describe) PERMISSION_DENIED); a secret listed by number is not joined"
    ]
    assert [e["name"] for e in document["locations"][0]["entries"]] == ["db_password"]
    (gcloud / "secrets.json").write_text(json.dumps(SECRETS))
    # A reply that does not give this project's number is not taken: the number is the listing's.
    for reply in (
        {"projectId": "another-one", "projectNumber": "1"},
        {"projectId": PROJECT, "projectNumber": "12a"},
        ["1"],
    ):
        (gcloud / "describe.json").write_text(json.dumps(reply))
        document = probe_gcp("", [], run_tool, Clock().now, Clock().sleep, 0)
        assert (document["project_number"], document["number_from"], document["problems"]) == (
            NUMBER,
            "the listing",
            [],
        )
    (gcloud / "describe.json").write_text(
        json.dumps({"projectId": PROJECT, "projectNumber": int(NUMBER)})
    )
    assert probe_gcp("", [], run_tool, Clock().now, Clock().sleep, 0)["project_number"] == NUMBER


def test_a_listing_refused_or_throttled_is_recorded_and_throttling_stops_the_rest(gcloud):
    (gcloud / "secrets.json").unlink()
    document = probe_gcp("", ["us-east1"], run_tool, Clock().now, Clock().sleep, 0)
    globally, regionally = document["locations"]
    assert globally["outcome"] == "not-listed" and globally["said"].startswith(
        "ERROR: (gcloud.secrets.list) PERMISSION_DENIED"
    )
    assert regionally["outcome"] == "listed" and document["complete"] is True

    (gcloud / "slow").write_text("global\n")
    document = probe_gcp("", ["us-east1", "europe-west4"], run_tool, Clock().now, Clock().sleep, 0)
    assert [record["outcome"] for record in document["locations"]] == [
        "not-listed",
        "not-asked",
        "not-asked",
    ]
    assert document["locations"][1]["said"] == "not asked: Google said to slow down"
    assert document["problems"] == ["stopped: Google said to slow down; the rest were not asked"]
    assert len(asked(gcloud)) == 5 + 3 + 1  # the first probe's five, then three and the one listing


@pytest.mark.parametrize("answer", ['{"name": "projects/x/secrets/y"}', "not json", "[" * 100_000])
def test_a_reply_that_is_not_a_list_is_not_listed(gcloud, answer):
    (gcloud / "secrets.json").write_text(answer)
    (record,) = probe_gcp("", [], run_tool, Clock().now, Clock().sleep, 0)["locations"]
    assert (record["outcome"], record["said"]) == ("not-listed", "the tool's reply is not a list")


def test_a_reply_too_large_is_not_read(gcloud, monkeypatch):
    monkeypatch.setattr("keylineage.gcp_probe.MAX_OUTPUT_BYTES", 10)
    (record,) = probe_gcp("", [], run_tool, Clock().now, Clock().sleep, 0)["locations"]
    assert record["outcome"] == "not-listed"


def test_an_error_with_nothing_said_gives_its_exit_code(gcloud):
    def run(command):
        return (0, PROJECT.encode(), "") if command[1] == "config" else (3, b"", "")

    document = probe_gcp("", [], run, Clock().now, Clock().sleep, 0)
    assert document["problems"][0].startswith("could not learn the project's number (exit code 3)")
    assert document["locations"][0]["said"] == "exit code 3"


def test_a_record_is_read_back_and_checked(gcloud, tmp_path):
    path = probed(tmp_path)
    assert load(path)["file"] == "gcp.json" and probes.load(path)["kind"] == "gcp-secrets"
    good = json.loads(Path(path).read_text())
    for spoil in (
        lambda d: d["locations"][0]["entries"][0].update(name="has space"),
        lambda d: d.update(project="Bad"),
        lambda d: d.update(project_number="12a"),
        lambda d: d.update(project_number=None),
        lambda d: d["locations"][1].update(location="../x"),
        lambda d: d["locations"][0].update(outcome="maybe"),
        lambda d: d["locations"][0].update(entries={}),
        lambda d: d.update(locations={}),
        lambda d: d["locations"].append("x"),
    ):
        broken = json.loads(json.dumps(good))
        spoil(broken)
        Path(path).write_text(json.dumps(broken))
        with pytest.raises(ValueError, match="not as keylineage writes them"):
            load(path)
    for document, said in (
        ({"$keylineage": "probe", "kind": "vault-kv"}, "not a keylineage probe of Google"),
        ({"$keylineage": "probe", "kind": "gcp-secrets", "schema": "2.0"}, "schema"),
    ):
        Path(path).write_text(json.dumps(document))
        with pytest.raises(ValueError, match=said):
            load(path)


# --- The join, and the audit --------------------------------------------------------------------


def test_each_reference_meets_its_secret_and_the_project_says_what_files_cannot(gcloud, tmp_path):
    document = scan(
        write_tree(tmp_path / "tree", {"cloudbuild.yaml": CLOUDBUILD}),
        probes=[load(probed(tmp_path))],
    )
    found = {
        g["node"]: (g["kind"], g["detail"])
        for g in document["gaps"]
        if g["node"].startswith("gcp-sm:")
    }
    assert found == {
        "gcp-sm:example-project/old": (
            "not-usable",
            "referenced; it expired 2026-01-01T00:00:00Z, before the probe asked, and Google deletes an expired secret",
        ),
        "gcp-sm:example-project/never-made": (
            "not-in-store",
            "referenced; the project was listed and has no such secret",
        ),
        "gcp-sm:elsewhere": (
            "not-probed",
            "referenced with no project written; example-project has no such secret, and the reference may mean another project",
        ),
        "gcp-sm:other-proj/x": (
            "not-probed",
            "referenced in project other-proj, which was not asked",
        ),
        "gcp-sm:example-project@europe-west4/far": (
            "not-probed",
            "referenced in location europe-west4, which was not asked",
        ),
        "gcp-sm:example-project/forgotten": (
            "no-reference-read",
            "stored; nothing read references it (Secret Manager keeps no date a secret was last read)",
        ),
    }
    # By number, by id, or with no project written: each meets the one listed secret.
    joined = {(e["src"], e["dst"]) for e in document["edges"] if e["kind"] == "in-secret"}
    assert joined == {
        ("gcp-sm:123456789012/api-key", "gcp-sm:example-project/api-key"),
        ("gcp-sm:db_password", "gcp-sm:example-project/db_password"),
    }
    stores = sorted(n["id"] for n in document["nodes"] if n["kind"] == "gcp-store")
    assert stores == ["gcp-store:example-project", "gcp-store:example-project@us-east1"]
    text = audit(document)
    assert (
        "    gcp-sm:example-project/forgotten   last written 2022-02-02T00:00:00Z   gcp.json:1"
        in text
    )
    assert "probed: gcp-secrets project example-project" in text
    assert fake_gcloud_store.VALUE not in to_json(document) + text


def test_a_project_that_could_not_be_listed_or_was_not_asked(gcloud, tmp_path):
    (gcloud / "secrets.json").unlink()
    document = scan(
        write_tree(tmp_path / "tree", {"cloudbuild.yaml": CLOUDBUILD}),
        probes=[load(probed(tmp_path))],
    )
    found = {g["node"]: g["detail"] for g in document["gaps"]}
    assert (
        found["gcp-sm:example-project/never-made"]
        == "referenced; this login could not list the project's secrets"
    )
    (gcloud / "slow").write_text("global\n")
    document = scan(
        write_tree(tmp_path / "tree", {"cloudbuild.yaml": CLOUDBUILD}),
        probes=[load(probed(tmp_path))],
    )
    found = {g["node"]: g["detail"] for g in document["gaps"]}
    assert (
        found["gcp-sm:example-project@us-east1/regional"]
        == "referenced; the project's secrets were not asked"
    )


def test_clean_plans_no_removal_of_a_google_secret(gcloud, tmp_path):
    document = json.loads(
        to_json(
            scan(
                write_tree(tmp_path / "tree", {"a.txt": "nothing\n"}),
                probes=[load(probed(tmp_path))],
            )
        )
    )
    with pytest.raises(
        PlanError, match="Secret Manager deletes a secret and its versions irreversibly"
    ):
        clean_plan(document, ["gcp-sm:example-project/forgotten"])


def test_the_probe_command_writes_its_record_and_the_audit_takes_it(gcloud, tmp_path, capsys):
    out = tmp_path / "gcp.json"
    assert (
        main(["probe", "gcp-secrets", "--pause", "0", "--location", "us-east1", "--out", str(out)])
        == 0
    )
    assert capsys.readouterr().out.startswith(
        f"project {PROJECT} ({NUMBER}) (gcp-secrets) as operator@example.com\n  global: secrets listed, 5\n"
    )
    (gcloud / "describe.json").unlink()
    # Without the describe, the number is learned from the listing, and the record is whole.
    assert (
        main(["probe", "gcp-secrets", "--pause", "0", "--project", PROJECT, "--out", str(out)]) == 0
    )
    (gcloud / "secrets.json").write_text(
        json.dumps([*SECRETS, {"name": "projects/999999999999/secrets/x"}])
    )
    assert (
        main(["probe", "gcp-secrets", "--pause", "0", "--project", PROJECT, "--out", str(out)]) == 3
    )
    root = write_tree(tmp_path / "tree", {"cloudbuild.yaml": CLOUDBUILD})
    assert main(["audit", root, "--probe", str(out)]) == 0


def test_the_diagram_and_the_summary_show_google_secrets_and_projects(gcloud, tmp_path):
    document = json.loads(
        to_json(
            scan(
                write_tree(tmp_path / "tree", {"cloudbuild.yaml": CLOUDBUILD}),
                probes=[load(probed(tmp_path))],
            )
        )
    )
    chart = diagram.mermaid(document)
    assert 'subgraph gcp["Google Secret Manager"]' in chart
    assert 'subgraph gcp_stores["Google projects"]' in chart
    entries = [n for n in document["nodes"] if n["kind"] == "gcp-secretmanager"]
    # Nine references and the three listed secrets no reference writes the same way.
    assert len(entries) == 12 and "12 store entries" in diagram.markdown(document)
    text = report.summary(document)
    assert (
        "  gcp-store:example-project\n" in text and "  gcp-sm:example-project/forgotten\n" in text
    )


def test_the_audit_says_google_was_not_probed_until_it_is_and_lists_what_is_in_use(
    gcloud, tmp_path
):
    root = write_tree(tmp_path / "tree", {"cloudbuild.yaml": CLOUDBUILD})
    text = audit(scan(root))
    assert "  not probed: gcp-secretmanager." in text
    text = audit(scan(root, probes=[load(probed(tmp_path))]))
    assert "not probed: gcp-secretmanager" not in text
    assert "gcp-sm:example-project/later" in text.split("In use", 1)[1]


def test_a_statement_may_call_a_google_secret_a_copy(gcloud, tmp_path):

    path = tmp_path / "copies.toml"
    path.write_text(
        '[copies]\nopenai-prod = ["gcp-sm:example-project/forgotten", "aws-sm:app/openai"]\n'
    )
    document = scan(
        write_tree(tmp_path / "tree", {"a.txt": "nothing\n"}),
        probes=[load(probed(tmp_path))],
        copies=copies.load(str(path)),
    )
    assert ("gcp-sm:example-project/forgotten", "credential:openai-prod") in {
        (e["src"], e["dst"]) for e in document["edges"] if e["kind"] == "copy-of"
    }


def test_a_project_with_no_secrets_stays_in_the_graph(gcloud, tmp_path):
    (gcloud / "secrets.json").write_text("[]")
    document = scan(
        write_tree(tmp_path / "tree", {"a.txt": "nothing\n"}), probes=[load(probed(tmp_path, ()))]
    )
    assert [n["id"] for n in document["nodes"] if n["kind"] == "gcp-store"] == [
        "gcp-store:example-project"
    ]


def test_google_saying_to_slow_down_after_a_long_warning_or_in_lower_case_stops_the_rest(gcloud):
    (gcloud / "slow").write_text("global\n")
    for said in (
        "WARNING: " + "x" * 400 + "\nERROR: (gcloud.secrets.list) RESOURCE_EXHAUSTED\n",
        "ERROR: quota exceeded for this project\n",
    ):
        (gcloud / "slow-said").write_text(said)
        document = probe_gcp("", ["us-east1"], run_tool, Clock().now, Clock().sleep, 0)
        assert [record["outcome"] for record in document["locations"]] == [
            "not-listed",
            "not-asked",
        ], said[:30]
