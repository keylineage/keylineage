"""Google Cloud Secret Manager as a store a rotation writes and copies from: `gcp-sm:PROJECT/NAME` and `gcp-sm:PROJECT@LOCATION/NAME`.

The stand-ins (`fake_pinecone.py`) are real programs on the path, so the pipes between them are real.
The new key is a planted string: no test may find it in anything keylineage prints or writes, or on
any command line.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from fake_pinecone import NEW_VALUE, OLD, ORGANIZATION, PROJECT

from keylineage import verify
from keylineage.cli import main
from keylineage.model import SCHEMA
from keylineage.rotate import argv, fanout, guard, recipes, stores
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import NOT_EMPTY, STRIP_NEWLINES, PlanError, from_document
from keylineage.ui import not_offered, rotations

GLOBAL = "gcp-sm:ml-prod-1/PINECONE__PROD__PROJECT_EDITOR"
REGIONAL = "gcp-sm:ml-prod-1@us-east1/pinecone-regional"
VAULT = "vault:[secret]ml/pinecone#api_key"
NAME = "PINECONE__PROD__PROJECT_EDITOR__V1"
HERE = {"VAULT_ADDR": "https://vault.example.com:8200"}


def plan_for(*specs: str, phase: str = "introduce", **more):
    options = {
        "organization": ORGANIZATION,
        "project": PROJECT,
        "old_key": OLD,
        "store": list(specs),
        "name": NAME,
        **more,
    }
    return recipes.build("pinecone-api-key", phase, options, HERE)


# --- The store's name and its commands ------------------------------------------------------------


def test_a_google_secret_is_written_from_stdin_and_copied_from_latest_version():
    store = stores.parse(GLOBAL)
    assert store.gcp == ("ml-prod-1", "", "PINECONE__PROD__PROJECT_EDITOR")
    assert store.put() == (
        "gcloud",
        "secrets",
        "versions",
        "add",
        "PINECONE__PROD__PROJECT_EDITOR",
        "--project=ml-prod-1",
        "--data-file=-",
    )
    assert store.get() == (
        "gcloud",
        "secrets",
        "versions",
        "access",
        "latest",
        "--secret=PINECONE__PROD__PROJECT_EDITOR",
        "--project=ml-prod-1",
    )
    regional = stores.parse(REGIONAL)
    assert regional.gcp == ("ml-prod-1", "us-east1", "pinecone-regional")
    assert regional.put() == (
        "gcloud",
        "secrets",
        "versions",
        "add",
        "pinecone-regional",
        "--project=ml-prod-1",
        "--location=us-east1",
        "--data-file=-",
    )
    assert regional.get() == (
        "gcloud",
        "secrets",
        "versions",
        "access",
        "latest",
        "--secret=pinecone-regional",
        "--project=ml-prod-1",
        "--location=us-east1",
    )
    assert stores.parse("aws-sm:x").gcp == ("", "", "")
    assert stores.standardized(store, "PINECONE__PROD__PROJECT_EDITOR") is None
    longest = stores.parse("gcp-sm:ml-prod-1/" + "a" * 255)
    assert len(longest.gcp[2]) == 255 and "…(272, #" in longest.shown


@pytest.mark.parametrize(
    "spec",
    [
        "gcp-sm:",
        "gcp-sm:pinecone-api-key",  # no project
        "gcp-sm:@us-east1/pinecone-api-key",  # location without project
        "gcp-sm:123456789012/pinecone-api-key",  # project number, not project id
        "gcp-sm:prod/x",  # project id shorter than 6 characters
        "gcp-sm:ML-PROD/x",  # upper-case project id
        "gcp-sm:-ml-prod/x",
        "gcp-sm:ml-prod-/x",
        "gcp-sm:projects/ml-prod-1/secrets/s",  # full resource path
        "gcp-sm:ml-prod-1/",  # empty secret name
        "gcp-sm:ml-prod-1/-bad",  # option to gcloud
        "gcp-sm:ml-prod-1@us-east1/-bad",
        "gcp-sm:ml-prod-1/a/b",
        "gcp-sm:ml-prod-1/a:b",
        "gcp-sm:ml-prod-1/a b",
        "gcp-sm:ml-prod-1/" + "a" * 256,
        "gcp-sm:ml-prod-1@/s",
        "gcp-sm:ml-prod-1@US-EAST1/s",
    ],
)
def test_a_google_secret_not_named_plainly_is_refused(spec):
    with pytest.raises(PlanError, match="a Google Secret Manager secret is gcp-sm:PROJECT/NAME"):
        stores.parse(spec)


def test_argv_accepts_expected_gcloud_commands_and_refuses_extra_flags():
    store = stores.parse(REGIONAL)
    assert argv.tool_refusal(store.get()) == ""
    assert "--flags-file=/tmp/x is not an option" in argv.tool_refusal(
        (*store.get(), "--flags-file=/tmp/x")
    )
    assert "is not a command keylineage gives gcloud" in argv.tool_refusal(store.put())
    assert argv.refusal((store.get(), store.put()), True) == ""


# --- The plan, fanout, and guards -----------------------------------------------------------------


def test_a_plan_round_trips_and_link_names_leaves_google_secrets_unlinked():
    plan = plan_for(GLOBAL, REGIONAL, VAULT, link_names=True)
    assert from_document(json.loads(json.dumps(plan.document()))) == plan
    rotate_run.checkable(plan, HERE)
    inputs = dict(plan.inputs)
    assert inputs["not_linked"] == f"{GLOBAL}, {REGIONAL}"
    assert inputs["links"] == f"{VAULT} -> vault:[secret]ml/pinecone#PINECONE__PROD__PROJECT_EDITOR"
    steps = {step.id: step for step in plan.steps}
    assert steps["create-and-store"].pipeline[-1] == stores.parse(GLOBAL).put()
    assert steps["copy-to-store-2"].pipeline == (
        stores.parse(GLOBAL).get(),
        NOT_EMPTY,
        STRIP_NEWLINES,
        stores.parse(REGIONAL).put(),
    )


def graph(*copies: str, edges: tuple[dict, ...] = (), nodes: tuple[dict, ...] = ()) -> dict:
    seen = {entry: {"id": entry, "kind": "gcp-secretmanager", "attrs": {}} for entry in copies}
    for node in nodes:
        seen[node["id"]] = node
    return {
        "$keylineage": "graph",
        "schema": SCHEMA,
        "nodes": list(seen.values()),
        "edges": [
            *({"src": e, "dst": "credential:pinecone-prod", "kind": "copy-of"} for e in copies),
            *edges,
        ],
        "gaps": [],
    }


def test_a_credential_s_google_secret_can_be_first_and_comes_before_ssm_databricks_and_github():
    found = fanout.stores_of(
        graph(
            "gh-secret:github.com/acme/api:PINECONE_API_KEY",
            "databricks:ml/pinecone",
            "aws-ssm:/ml/pinecone",
            GLOBAL,
        ),
        "pinecone-prod",
    )
    assert found == (
        [
            GLOBAL,
            "aws-ssm:/ml/pinecone",
            "databricks:ml/pinecone",
            "gh-secret:github.com/acme/api:PINECONE_API_KEY",
        ],
        [],
    )


@pytest.mark.parametrize(
    ("entry", "why"),
    [
        ("gcp-sm:own-key", "whose project is not stated"),
        ("gcp-sm:@us-east1/own-key", "whose project is not stated"),
        ("gcp-sm:123456789012/api-key", "named by its project's number"),
        ("gcp-sm:ml-prod-1/-bad", "not named plainly"),
    ],
)
def test_an_unplaced_or_numbered_google_secret_is_refused_with_why_until_named_by_hand(entry, why):
    with pytest.raises(PlanError, match=why):
        fanout.stores_of(graph(entry, VAULT), "pinecone-prod")
    assert fanout.stores_of(graph(entry, VAULT), "pinecone-prod", by_hand=[entry]) == (
        [VAULT],
        [entry],
    )


def test_guard_refuses_terraform_managed_google_secret_and_lists_pinned_version_readers(
    tmp_path, capfd
):
    document = {
        "$keylineage": "graph",
        "schema": SCHEMA,
        "nodes": [
            {"id": GLOBAL, "kind": "gcp-secretmanager", "attrs": {}},
            {"id": "gcp-sm:123456789012/by-number", "kind": "gcp-secretmanager", "attrs": {}},
            {"id": "gcp-sm:ml-prod-1/by-number", "kind": "gcp-secretmanager", "attrs": {}},
            {"id": "gcp-sm:ml-prod-1/created-only", "kind": "gcp-secretmanager", "attrs": {}},
        ],
        "edges": [
            {
                "src": "file:infra/main.tf",
                "dst": "gcp-sm:123456789012/by-number",
                "kind": "manages",
                "evidence": [
                    {
                        "file": "infra/main.tf",
                        "line": 10,
                        "reader": "terraform.resource",
                        "text": "resource google_secret_manager_secret_version.s",
                    }
                ],
            },
            {
                "src": "gcp-sm:123456789012/by-number",
                "dst": "gcp-sm:ml-prod-1/by-number",
                "kind": "in-secret",
            },
            {
                "src": "file:infra/main.tf",
                "dst": "gcp-sm:ml-prod-1/created-only",
                "kind": "manages",
                "evidence": [
                    {
                        "file": "infra/main.tf",
                        "line": 2,
                        "reader": "terraform.resource",
                        "text": "resource google_secret_manager_secret.s",
                    }
                ],
            },
            {
                "src": "file:cloudbuild.yaml",
                "dst": GLOBAL,
                "kind": "reads",
                "attrs": {"version": "latest"},
                "evidence": [
                    {"file": "cloudbuild.yaml", "line": 3, "reader": "written", "text": "x"}
                ],
            },
            {
                "src": "file:cloudbuild.yaml",
                "dst": GLOBAL,
                "kind": "reads",
                "attrs": {"version": "3"},
                "evidence": [
                    {"file": "cloudbuild.yaml", "line": 8, "reader": "written", "text": "x"}
                ],
            },
            {
                "src": "file:deploy.sh",
                "dst": "gcp-sm:123456789012/by-number",
                "kind": "reads",
                "attrs": {"version": "2"},
                "evidence": [{"file": "deploy.sh", "line": 4, "reader": "shell", "text": "x"}],
            },
        ],
        "gaps": [],
    }
    # A secret version written by Terraform (even via project number + in-secret alias) is refused.
    refused = guard.refusals(document, ["gcp-sm:ml-prod-1/by-number"])
    assert len(refused) == 1 and "written by Terraform" in refused[0]
    assert guard.Lookup(document).refusals("gcp-sm:ml-prod-1/by-number") == refused
    # A secret resource without a version resource only creates the container and is allowed.
    assert guard.refusals(document, ["gcp-sm:ml-prod-1/created-only"]) == []
    # `latest` moves on its own and is not listed; numbered versions are listed, including via alias.
    pinned = guard.pinned(document, [GLOBAL, "gcp-sm:ml-prod-1/by-number"])
    assert pinned == [
        "Read at one version, so kept on the old value until the reference is changed by hand (not part of the plan):",
        f"  file:cloudbuild.yaml (cloudbuild.yaml:8) reads {GLOBAL} at version 3",
        "  file:deploy.sh (deploy.sh:4) reads gcp-sm:ml-prod-1/by-number at version 2",
    ]
    graph_file = tmp_path / "graph.json"
    graph_file.write_text(json.dumps(document))
    assert (
        main(
            [
                "rotate",
                "plan",
                "pinecone-api-key",
                f"--organization={ORGANIZATION}",
                "--project",
                PROJECT,
                "--old-key",
                OLD,
                "--name",
                NAME,
                "--store",
                GLOBAL,
                "--graph",
                str(graph_file),
            ]
        )
        == 0
    )
    out = capfd.readouterr().out
    assert "reads gcp-sm:ml-prod-1/PINECONE__PROD__PROJECT_EDITOR at version 3" in out
    assert "latest" not in out


def test_ui_offers_rotation_for_google_secrets_and_excludes_terraform_managed():
    document = {
        "$keylineage": "graph",
        "schema": SCHEMA,
        "nodes": [
            {"id": GLOBAL, "kind": "gcp-secretmanager", "attrs": {}},
            {"id": REGIONAL, "kind": "gcp-secretmanager", "attrs": {}},
            {"id": "gcp-sm:no-proj", "kind": "gcp-secretmanager", "attrs": {}},
            {"id": "gcp-sm:ml-prod-1/tf-written", "kind": "gcp-secretmanager", "attrs": {}},
        ],
        "edges": [
            {
                "src": "file:main.tf",
                "dst": "gcp-sm:ml-prod-1/tf-written",
                "kind": "manages",
                "evidence": [
                    {
                        "file": "main.tf",
                        "line": 5,
                        "reader": "terraform.resource",
                        "text": "resource google_secret_manager_secret_version.v",
                    }
                ],
            }
        ],
        "gaps": [],
    }
    offered = rotations(document)
    assert sorted(offered) == [GLOBAL, REGIONAL]
    assert offered[GLOBAL]["store"] == GLOBAL
    assert offered[REGIONAL]["store"] == REGIONAL
    assert "gcp-sm:ml-prod-1/tf-written" in not_offered(document)


# --- Through real pipes ---------------------------------------------------------------------------


@pytest.fixture
def tools(tmp_path: Path, monkeypatch) -> Path:
    state = tmp_path / "stores"
    state.mkdir()
    programs = tmp_path / "bin"
    programs.mkdir()
    for name in ("pc", "vault", "databricks", "gcloud"):
        program = programs / name
        program.write_text(
            f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(Path(__file__).parent)!r})\nimport fake_pinecone\nsys.exit(fake_pinecone.main())\n"
        )
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_STORES", str(state))
    monkeypatch.setenv("VAULT_ADDR", HERE["VAULT_ADDR"])
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    return state


def start(state: Path, gcp_secrets: dict) -> None:
    (state / "state.json").write_text(
        json.dumps(
            {
                "keys": [
                    {"id": OLD, "name": "prod", "project_id": PROJECT, "roles": ["ProjectEditor"]}
                ],
                "vault": {"secret/ml/pinecone": {"api_key": "old"}},
                "kv1": [],
                "databricks": {},
                "gcp": {"keys": [], "now": "2021-01-04T12:00:00Z"},
                "gcp_secrets": gcp_secrets,
            }
        )
    )


def held(state: Path) -> dict:
    return json.loads((state / "state.json").read_text())


def test_google_secret_is_written_first_and_copied_to_regional_and_other_stores(
    tools, tmp_path, capfd
):
    start(
        tools,
        {
            "ml-prod-1/PINECONE__PROD__PROJECT_EDITOR": {"versions": ["old-v1"]},
            "ml-prod-1@us-east1/pinecone-regional": {"versions": ["old-reg"]},
        },
    )
    plan = tmp_path / "plan.json"
    assert (
        main(
            [
                "rotate",
                "plan",
                "pinecone-api-key",
                f"--organization={ORGANIZATION}",
                "--project",
                PROJECT,
                "--old-key",
                OLD,
                "--name",
                NAME,
                "--store",
                GLOBAL,
                "--store",
                REGIONAL,
                "--store",
                VAULT,
                "--store",
                "databricks:ml/pinecone",
                "--out",
                str(plan),
            ]
        )
        == 0
    )
    printed = capfd.readouterr().out
    approved = printed.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "check", str(plan)]) == 0
    checked = capfd.readouterr().out
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    out, err = capfd.readouterr()

    stored = held(tools)
    assert stored["gcp_secrets"]["ml-prod-1/PINECONE__PROD__PROJECT_EDITOR"]["versions"] == [
        "old-v1",
        NEW_VALUE,
    ]
    assert stored["gcp_secrets"]["ml-prod-1@us-east1/pinecone-regional"]["versions"] == [
        "old-reg",
        NEW_VALUE,
    ]
    assert stored["vault"]["secret/ml/pinecone"]["api_key"] == NEW_VALUE
    assert stored["databricks"]["ml/pinecone"] == NEW_VALUE

    for written in (plan, Path(f"{plan}.log")):
        assert NEW_VALUE not in written.read_text()
    assert NEW_VALUE not in printed + checked + out + err
    assert NEW_VALUE not in (tools / "log").read_text()


def test_vault_first_copies_into_google_secret(tools, tmp_path, capfd):
    start(
        tools,
        {
            "ml-prod-1/PINECONE__PROD__PROJECT_EDITOR": {"versions": ["old-v1"]},
        },
    )
    plan = tmp_path / "plan.json"
    assert (
        main(
            [
                "rotate",
                "plan",
                "pinecone-api-key",
                f"--organization={ORGANIZATION}",
                "--project",
                PROJECT,
                "--old-key",
                OLD,
                "--name",
                NAME,
                "--store",
                VAULT,
                "--store",
                GLOBAL,
                "--out",
                str(plan),
            ]
        )
        == 0
    )
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    capfd.readouterr()
    stored = held(tools)
    assert stored["vault"]["secret/ml/pinecone"]["api_key"] == NEW_VALUE
    assert stored["gcp_secrets"]["ml-prod-1/PINECONE__PROD__PROJECT_EDITOR"]["versions"] == [
        "old-v1",
        NEW_VALUE,
    ]


def test_missing_google_secret_as_first_store_fails_and_undo_deletes_the_new_key(
    tools, tmp_path, capfd
):
    start(tools, {})  # secret does not exist in GCP
    plan = tmp_path / "plan.json"
    assert (
        main(
            [
                "rotate",
                "plan",
                "pinecone-api-key",
                f"--organization={ORGANIZATION}",
                "--project",
                PROJECT,
                "--old-key",
                OLD,
                "--name",
                NAME,
                "--store",
                GLOBAL,
                "--out",
                str(plan),
            ]
        )
        == 0
    )
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "failed   create-and-store [create]" in out
    assert "ok       create-and-store/undo/delete-the-new-key [delete]" in out
    assert [key["id"] for key in held(tools)["keys"]] == [OLD]


def test_copies_verify_runs_gcloud_with_http_logging_disabled(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    seen_env = tmp_path / "env.txt"
    gcloud = bin_dir / "gcloud"
    gcloud.write_text(
        f"#!{sys.executable}\n"
        "import os, pathlib, sys\n"
        f"pathlib.Path({str(seen_env)!r}).write_text(os.environ.get('CLOUDSDK_CORE_LOG_HTTP', 'UNSET'))\n"
        "sys.stdout.write('secret-value')\n"
    )
    gcloud.chmod(gcloud.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setenv("CLOUDSDK_CORE_LOG_HTTP", "true")

    read = verify.how_to_read("gcp-sm:ml-prod-1/api-key", verify.Options())
    assert isinstance(read, verify.Read)
    digest, why = verify.run_pair(read, b"k" * 32)
    assert why == "" and digest
    assert seen_env.read_text() == "false"
    # Verify our environment helper works with subprocess too.
    assert subprocess.run([sys.executable, "-c", "pass"], check=False).returncode == 0
