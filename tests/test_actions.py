"""GitHub Actions: the secrets each workflow names, the probe of what GitHub stores, and the audit of the two."""

from __future__ import annotations

import json
import os
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import fake_gh
import pytest
from conftest import edges, write_tree

from keylineage import probes
from keylineage.audit import audit
from keylineage.clean import PlanError, plan
from keylineage.cli import main
from keylineage.github_probe import from_inventory, load, probe_github, split, summary
from keylineage.probe import run_tool
from keylineage.readers import actions as actions_reader
from keylineage.readers.actions import is_workflow
from keylineage.scan import scan, to_json

REPO = "github.com/acme/api"
RECEIVED_REASON = "a reusable workflow: the secret is whichever one its caller passes"

CI = """
name: ci
on: [push, pull_request]
env:
  WORKFLOW_KEY: ${{ secrets.workflow_key }}
jobs:
  test:
    runs-on: ubuntu-latest
    environment: production
    env:
      JOB_KEY: ${{ secrets.JOB_KEY }}
    steps:
      - uses: actions/checkout@v4
      - uses: docker/login-action@0123abcd
        with:
          username: ${{ secrets.DOCKER_USERNAME }}
          password: "${{ secrets['DOCKER_PASSWORD'] }}"
      - run: |
          echo start
          curl -H "Authorization: Bearer ${{ secrets.API_TOKEN }}" https://api.example.com
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
      # - run: echo ${{ secrets.IN_A_COMMENT }}
      - if: ${{ secrets.IN_AN_IF != '' }}
        run: echo no
"""


def tree(tmp_path: Path, files: dict[str, str]) -> str:
    """A work folder with one repository under HOST/OWNER/NAME, as `repos fetch` lays it out."""
    root = write_tree(tmp_path, {f"{REPO}/{rel}": text for rel, text in files.items()})
    (tmp_path / REPO / ".git").mkdir(exist_ok=True)
    return root


def reads(document: dict) -> list[tuple[str, int, dict]]:
    return sorted(
        (e["dst"].rsplit(":", 1)[-1], ev["line"], e["attrs"])
        for e in edges(document, "reads")
        if e["dst"].startswith("gh-secret:")
        for ev in e["evidence"]
    )


# --- Reading workflows ----------------------------------------------------------------------------


def test_each_secret_a_workflow_names_is_read_with_how_it_is_handed_on(tmp_path):
    document = scan(tree(tmp_path, {".github/workflows/ci.yml": CI}))

    assert reads(document) == [
        ("API_TOKEN", 19, {"environment": "production", "how": "run", "job": "test"}),
        (
            "DOCKER_PASSWORD",
            16,
            {"environment": "production", "how": "with password", "job": "test"},
        ),
        (
            "DOCKER_USERNAME",
            15,
            {"environment": "production", "how": "with username", "job": "test"},
        ),
        ("GITHUB_TOKEN", 21, {"environment": "production", "how": "env GH_TOKEN", "job": "test"}),
        ("JOB_KEY", 10, {"environment": "production", "how": "env JOB_KEY", "job": "test"}),
        ("WORKFLOW_KEY", 4, {"how": "env WORKFLOW_KEY"}),
    ]
    # An action given a secret as an input is where that secret is sent.
    assert sorted(
        (e["src"].rsplit(":", 1)[-1], e["dst"], e["attrs"]["through"], e["evidence"][0]["text"])
        for e in edges(document, "sent-to")
    ) == [
        (
            "DOCKER_PASSWORD",
            "action:docker/login-action",
            "with password",
            "docker/login-action with password",
        ),
        (
            "DOCKER_USERNAME",
            "action:docker/login-action",
            "with username",
            "docker/login-action with username",
        ),
    ]
    nodes = {n["id"]: n["attrs"] for n in document["nodes"] if n["kind"] == "github-actions-secret"}
    assert nodes[f"gh-secret:{REPO}:GITHUB_TOKEN"]["automatic"] == "yes"
    assert "automatic" not in nodes[f"gh-secret:{REPO}:API_TOKEN"]
    assert document["unresolved"] == []


def test_a_workflow_is_one_at_the_top_of_its_repository_and_no_other(tmp_path):
    assert is_workflow(f"{REPO}/.github/workflows/ci.yml", REPO) and is_workflow(
        ".github/workflows/a.YAML", "."
    )
    for rel in (
        f"{REPO}/vendor/.github/workflows/ci.yml",
        f"{REPO}/.github/workflows/nested/ci.yml",
        f"{REPO}/.github/ci.yml",
        f"{REPO}/.github/workflows/ci.json",
    ):
        assert not is_workflow(rel, REPO), rel

    document = scan(tree(tmp_path, {"vendor/lib/.github/workflows/ci.yml": CI}))
    assert reads(document) == []


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("${{ secrets[format('{0}_KEY', matrix.env)] }}", "a secret whose name is computed"),
        ("${{ toJSON(secrets) }}", "every secret is handed on at once"),
        ("${{ secrets.GITHUB_OTHER }}", "not a name a stored secret can have"),
        ("${{ secrets['has space'] }}", "not a name a stored secret can have"),
    ],
)
def test_a_reference_that_is_not_one_plain_name_is_unresolved(tmp_path, value, reason):
    workflow = f'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n        env:\n          X: "{value}"\n'
    document = scan(tree(tmp_path, {".github/workflows/a.yml": workflow}))

    assert reads(document) == []
    assert [(u["line"], u["reason"]) for u in document["unresolved"]] == [(8, reason)]


@pytest.mark.parametrize(
    ("on", "kept"),
    [
        ("[push]", True),
        ("{ push: {}, workflow_call: {} }", True),
        ("workflow_call", False),
        ("[workflow_call]", False),
        ("{ workflow_call: { secrets: { KEY: { required: true } } } }", False),
    ],
)
def test_what_a_reusable_workflow_names_is_its_callers_and_unresolved_unless_a_local_caller_inherits(
    tmp_path, on, kept
):
    called = f"on: {on}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo ${{{{ secrets.KEY }}}}\n"
    document = scan(tree(tmp_path, {".github/workflows/called.yml": called}))

    assert [name for name, _, _ in reads(document)] == (["KEY"] if kept else [])
    assert [u["reason"] for u in document["unresolved"]] == (
        [] if kept else ["a reusable workflow: the secret is whichever one its caller passes"]
    )


def test_a_local_caller_with_secrets_inherit_makes_the_received_names_this_repositorys(tmp_path):
    called = "on: workflow_call\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: docker/login-action@v3\n        with:\n          password: ${{ secrets.KEY }}\n"
    caller = "on: push\njobs:\n  call:\n    uses: ./.github/workflows/called.yml\n    secrets: inherit\n  passed:\n    uses: ./.github/workflows/other.yml\n    secrets:\n      INNER: ${{ secrets.OUTER }}\n"
    document = scan(
        tree(
            tmp_path,
            {".github/workflows/called.yml": called, ".github/workflows/caller.yml": caller},
        )
    )

    assert [(name, attrs["how"]) for name, _, attrs in reads(document)] == [
        ("KEY", "with password"),
        ("OUTER", "passed as INNER"),
    ]
    assert [e["dst"] for e in edges(document, "sent-to")] == ["action:docker/login-action"]
    assert "received" not in to_json(document) and document["unresolved"] == []

    # A workflow of another repository, or one passing by name, makes nothing inherited.
    elsewhere = caller.replace(
        "./.github/workflows/called.yml", "acme/shared/.github/workflows/called.yml@main"
    )
    document = scan(
        tree(
            tmp_path,
            {".github/workflows/called.yml": called, ".github/workflows/caller.yml": elsewhere},
        )
    )
    assert [name for name, _, _ in reads(document)] == ["OUTER"] and edges(
        document, "sent-to"
    ) == []
    # Handing every secret to a workflow that is not read is said, as `toJSON(secrets)` is.
    assert [(u["line"], u["reason"], u["text"]) for u in document["unresolved"]] == [
        (8, RECEIVED_REASON, "secrets.KEY (with password)"),
        (
            5,
            "every secret is handed to a workflow of another repository",
            "secrets: inherit to acme/shared/.github/workflows/called.yml@main",
        ),
    ]


def test_the_line_of_a_reference_is_where_it_is_written_in_any_style_of_value(tmp_path):
    workflow = (
        "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n"
        "      - run: >\n          first\n          ${{ secrets.FOLDED }}\n"
        '      - run: "one ${{ secrets.QUOTED }} two ${{ secrets.QUOTED }}"\n'
        "      - run: 'a ''quoted'' ${{ secrets.ESCAPED }}'\n"
        "      - run: |\n          ${{ secrets.FIRST }}\n          ${{ secrets.SECOND }}\n"
        "      - run: |\n          ${{ secrets.TWICE }}\n          ${{ secrets.TWICE }}\n"
    )
    document = scan(tree(tmp_path, {".github/workflows/a.yml": workflow}))

    assert [(name, line) for name, line, _ in reads(document)] == [
        ("ESCAPED", 10),
        ("FIRST", 12),
        ("FOLDED", 8),
        ("QUOTED", 9),
        ("SECOND", 13),
        ("TWICE", 15),
        ("TWICE", 16),
    ]


def test_a_workflow_that_does_not_parse_is_noted_and_one_without_secrets_names_none(tmp_path):
    document = scan(
        tree(
            tmp_path,
            {
                ".github/workflows/bad.yml": "on: push\njobs: [\n  secrets\n",
                ".github/workflows/none.yml": "on: push\n",
            },
        )
    )

    assert [(n["file"].rsplit("/", 1)[-1], n["kind"]) for n in document["notes"]] == [
        ("bad.yml", "yaml-error")
    ]
    assert reads(document) == []


# --- A workflow's env, and the scripts its steps run ----------------------------------------------


def bound(document: dict) -> list[tuple[str, str]]:
    return sorted(
        (e["src"].rsplit(":", 1)[-1], e["dst"].rsplit(":", 1)[-1])
        for e in edges(document, "bound-to")
    )


def env_reads(document: dict) -> list[tuple[str, int]]:
    return sorted(
        (e["dst"].rsplit(":", 1)[-1], ev["line"])
        for e in edges(document, "reads")
        if e["dst"].startswith("env:")
        for ev in e["evidence"]
    )


def set_in(document: dict) -> list[tuple[str, str, int]]:
    return sorted(
        (e["src"].rsplit(":", 1)[-1], e["attrs"]["how"], ev["line"])
        for e in edges(document, "set-in")
        for ev in e["evidence"]
    )


WORKFLOW_ENV = """\
on: push
env:
  AT_WORKFLOW: ${{ secrets.WORKFLOW_SECRET }}
  LITERAL_ENV: plain
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      AT_JOB: ${{ secrets['JOB_SECRET'] }}
      MIXED: "prefix-${{ secrets.MIXED_SECRET }}"
      COMPUTED: ${{ vars.SOMETHING }}
      EMPTY_ENV: ""
      ${{ matrix.name }}: x
    container:
      image: x
      env:
        IN_CONTAINER: ${{ secrets.CONTAINER_SECRET }}
    services:
      db:
        image: postgres
        env:
          IN_SERVICE: ${{ secrets.SERVICE_SECRET }}
    steps:
      - env:
          AT_STEP: ${{   secrets.STEP_SECRET   }}
          WITH_GITHUB_PREFIX: ${{ secrets.GITHUB_NOT_ALLOWED }}
        run: true
      - uses: some/action@v1
        with:
          token: ${{ secrets.INPUT_SECRET }}
"""
CODE = "import os\n" + "".join(
    f"os.environ['{name}']\n"
    for name in (
        "AT_WORKFLOW",
        "AT_JOB",
        "AT_STEP",
        "IN_CONTAINER",
        "IN_SERVICE",
        "MIXED",
        "COMPUTED",
        "LITERAL_ENV",
        "EMPTY_ENV",
        "token",
    )
)


def test_a_value_under_env_that_is_one_whole_secret_binds_the_variable_to_it(tmp_path):
    document = scan(tree(tmp_path, {".github/workflows/ci.yml": WORKFLOW_ENV, "app.py": CODE}))

    assert bound(document) == [
        ("AT_JOB", "JOB_SECRET"),
        ("AT_STEP", "STEP_SECRET"),
        ("AT_WORKFLOW", "WORKFLOW_SECRET"),
        ("IN_CONTAINER", "CONTAINER_SECRET"),
    ]
    sets = sorted(
        (e["name"], e["dst"].rsplit(":", 1)[-1], e["attrs"].get("job", ""))
        for e in edges(document, "sets")
    )
    assert sets == [
        ("AT_JOB", "JOB_SECRET", "build"),
        ("AT_STEP", "STEP_SECRET", "build"),
        ("AT_WORKFLOW", "WORKFLOW_SECRET", ""),
        ("IN_CONTAINER", "CONTAINER_SECRET", "build"),
    ]
    assert [
        ev["text"]
        for e in edges(document, "sets")
        for ev in e["evidence"]
        if e["name"] == "AT_STEP"
    ] == ["AT_STEP: secrets.STEP_SECRET"]
    # Any other value under those env: is a place; a service container's env sets nothing for the code.
    assert set_in(document) == [
        ("COMPUTED", "computed", 11),
        ("EMPTY_ENV", "empty", 12),
        ("LITERAL_ENV", "literal", 4),
        ("MIXED", "computed", 10),
    ]
    kinds = {g["node"].rsplit(":", 1)[-1]: g["kind"] for g in document["gaps"]}
    assert kinds["IN_SERVICE"] == "no-binding-read" and kinds["token"] == "no-binding-read"


def test_a_secret_a_workflow_sets_for_its_steps_and_no_code_reads_is_in_no_gap(tmp_path):
    workflow = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - env:\n          GH_TOKEN: ${{ secrets.RELEASE_TOKEN }}\n        run: gh release create\n"
    for files in ({}, {"app.py": "print(1)\n"}):
        document = scan(tree(tmp_path, {".github/workflows/release.yml": workflow, **files}))
        assert document["gaps"] == [] and [e["name"] for e in edges(document, "sets")] == [
            "GH_TOKEN"
        ]
        assert not [n for n in document["notes"] if n["kind"] == "bindings-not-compared"]


def test_what_a_reusable_workflow_sets_is_its_callers_unless_a_local_caller_inherits(tmp_path):
    called = "on: workflow_call\njobs:\n  a:\n    runs-on: x\n    env:\n      TOKEN: ${{ secrets.KEY }}\n    steps:\n      - run: ./go.sh\n"
    caller = (
        "on: push\njobs:\n  call:\n    uses: ./.github/workflows/called.yml\n    secrets: inherit\n"
    )
    code = {"app.py": "import os\nos.environ['TOKEN']\n"}
    alone = scan(tree(tmp_path, {".github/workflows/called.yml": called, **code}))
    assert edges(alone, "sets") == [] and bound(alone) == []
    inherited = scan(
        tree(
            tmp_path,
            {
                ".github/workflows/called.yml": called,
                ".github/workflows/caller.yml": caller,
                **code,
            },
        )
    )
    assert bound(inherited) == [("TOKEN", "KEY")] and [
        e["attrs"] for e in edges(inherited, "sets")
    ] == [{"job": "a"}]


RUNS = """\
on: push
jobs:
  linux:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "${{ secrets.BLANKED }}" $IN_LITERAL_BLOCK
          curl -H "Authorization: Bearer $SENT" https://api.example.com/v1/x
      - run: echo $ONE_LINE
      - run: >
          echo $FOLDED
          $FOLDED_TOO
      - run: "echo $QUOTED"
      - shell: bash
        run: echo $STATED_BASH
      - shell: sh -e {0}
        run: echo $STATED_SH
      - shell: pwsh
        run: echo $IN_PWSH
      - shell: python
        run: print($IN_PYTHON)
      - run: ${{ matrix.command }}
  windows:
    runs-on: [self-hosted, Windows]
    steps:
      - run: echo $ON_WINDOWS
  computed:
    runs-on: ${{ matrix.os }}
    steps:
      - run: echo $ON_A_COMPUTED_RUNNER
  defaults:
    runs-on: windows-latest
    defaults:
      run:
        shell: bash
    steps:
      - run: echo $JOB_DEFAULT
  group:
    runs-on:
      group: big
      labels: [linux]
    steps:
      - run: echo $IN_A_GROUP
"""


def test_a_steps_run_is_read_as_a_script_when_bash_or_sh_runs_it(tmp_path):
    document = scan(tree(tmp_path, {".github/workflows/ci.yml": RUNS}))

    assert env_reads(document) == [
        ("FOLDED", 10), ("FOLDED_TOO", 10), ("IN_A_GROUP", 43), ("IN_LITERAL_BLOCK", 7), ("JOB_DEFAULT", 37),
        ("ONE_LINE", 9), ("QUOTED", 13), ("SENT", 8), ("STATED_BASH", 15), ("STATED_SH", 17),
    ]  # fmt: skip
    assert [
        (e["src"].rsplit(":", 1)[-1], e["dst"])
        for e in edges(document, "sent-to")
        if e["dst"].startswith("endpoint:")
    ] == [("SENT", "endpoint:GET:api.example.com/v1/x")]
    notes = sorted(n["detail"] for n in document["notes"] if n["kind"] == "run-not-read")
    assert notes == [
        "a step runs in pwsh, which is not read",
        "a step runs in python, which is not read",
        "a step's shell is not known",
    ]
    assert "BLANKED" in [name for name, _, _ in reads(document)]


def test_an_expression_in_a_run_is_blanked_before_the_script_is_parsed(tmp_path):
    workflow = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo ${{ env.FAKE }} $REAL\n"
    document = scan(tree(tmp_path, {".github/workflows/ci.yml": workflow}))
    assert env_reads(document) == [("REAL", 6)] and document["notes"] == []


def test_a_folded_run_puts_what_it_reads_on_its_first_line(tmp_path):
    workflow = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: >\n          echo $FIRST\n\n          echo $SECOND\n"
    assert env_reads(scan(tree(tmp_path, {".github/workflows/ci.yml": workflow}))) == [
        ("FIRST", 6),
        ("SECOND", 6),
    ]


def test_a_name_only_a_step_or_an_action_names_is_compared_with_what_binds_it(tmp_path):
    deployment = """\
        apiVersion: apps/v1
        kind: Deployment
        metadata: {name: app}
        spec:
          template:
            spec:
              containers:
                - name: app
                  env:
                    - name: NAMED_IN_A_STEP
                      valueFrom: {secretKeyRef: {name: s, key: a}}
        """
    workflow = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: deploy --pass NAMED_IN_A_STEP\n"
    action = "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: deploy --pass NAMED_IN_A_STEP\n"
    for files in ({".github/workflows/ci.yml": workflow}, {"action.yml": action}):
        document = scan(
            tree(
                tmp_path / str(len(files[next(iter(files))])),
                {"deploy/app.yaml": deployment, **files},
            )
        )
        assert [(g["kind"], g["name"]) for g in document["gaps"] if "name" in g] == [
            ("bound-not-read", "NAMED_IN_A_STEP")
        ]


def test_a_workflow_wide_default_shell_is_the_one_a_step_runs_in(tmp_path):
    workflow = "on: push\ndefaults:\n  run:\n    shell: bash\njobs:\n  a:\n    runs-on: windows-latest\n    steps:\n      - run: echo $X\n"
    assert env_reads(scan(tree(tmp_path, {".github/workflows/ci.yml": workflow}))) == [("X", 9)]


def test_a_name_a_step_writes_to_github_env_is_set_for_the_steps_after_it(tmp_path):
    workflow = 'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo "VERSION=1.2" >> "$GITHUB_ENV"\n      - run: ./package.sh\n'
    document = scan(
        tree(tmp_path, {".github/workflows/ci.yml": workflow, "package.sh": 'echo "$VERSION"\n'})
    )
    assert set_in(document) == [("VERSION", "for-later-steps", 6)]


COMPOSITE = """\
name: scan
inputs:
  config: {required: false}
runs:
  using: composite
  steps:
    - shell: bash
      env:
        CONFIG: ${{ inputs.config }}
        MODE: fixed
        EMPTY: ""
        "not a name": x
        LIST: [a]
      run: ${{ github.action_path }}/run.sh
    - shell: pwsh
      run: echo $IN_PWSH
    - run: echo $NO_SHELL
    - uses: actions/checkout@v4
    - shell: bash
      run: |
        echo "$IN_THE_ACTION"
"""


def test_a_composite_action_sets_what_its_steps_env_names_and_its_scripts_are_read(tmp_path):
    files = {
        "action.yml": COMPOSITE,
        "run.sh": 'echo "$CONFIG" "$MODE" "$EMPTY"\n',
        "nested/action.yaml": "runs:\n  using: node20\n  main: index.js\n",
    }
    document = scan(tree(tmp_path, files))
    assert set_in(document) == [
        ("CONFIG", "computed", 9),
        ("EMPTY", "empty", 11),
        ("MODE", "literal", 10),
    ]
    assert ("IN_THE_ACTION", 21) in env_reads(document) and "IN_PWSH" not in str(
        env_reads(document)
    )
    notes = sorted(n["detail"] for n in document["notes"] if n["kind"] == "run-not-read")
    assert notes == ["a step runs in pwsh, which is not read", "a step's shell is not known"]


@pytest.mark.parametrize(
    "text",
    [
        "",
        "runs: [a]\n",
        "runs:\n  using: composite\n  steps: {}\n",
        "name: x\n",
        "runs:\n  using: node20\n  steps:\n    - shell: bash\n      env: {X: '1'}\n      run: echo $X\n",
    ],
)
def test_an_action_that_is_not_composite_sets_nothing(tmp_path, text):
    document = scan(tree(tmp_path, {"action.yml": text, "app.py": "import os\nos.environ['X']\n"}))
    assert edges(document, "set-in") == [] and [n["kind"] for n in document["notes"]] == []


def test_an_action_that_does_not_parse_is_noted(tmp_path):
    document = scan(tree(tmp_path, {"action.yml": "runs:\n  using: composite\n  steps: [\n"}))
    assert [(n["file"].rsplit("/", 1)[-1], n["kind"]) for n in document["notes"]] == [
        ("action.yml", "yaml-error")
    ]


# --- The probe ------------------------------------------------------------------------------------


@pytest.fixture
def gh(tmp_path: Path, monkeypatch) -> Path:
    """A GitHub to ask: the files the stand-in `gh` answers from, and that program first on PATH."""
    found = tmp_path / "gh-state"
    found.mkdir()
    (found / "who").write_text("octo-operator")
    (found / "secrets.json").write_text(
        json.dumps(
            {
                "acme/api": [
                    {"name": "JOB_KEY", "updatedAt": "2026-10-01T00:00:00Z"},
                    {"name": "old_key", "updatedAt": "2021-03-04T05:06:07Z"},
                ],
                "acme/web": [],
            }
        )
    )
    (found / "envs.json").write_text(
        json.dumps(
            {
                "acme/api": {
                    "production": [{"name": "API_TOKEN", "updatedAt": "2026-09-01T00:00:00Z"}]
                }
            }
        )
    )
    programs = tmp_path / "bin"
    programs.mkdir()
    program = programs / "gh"
    program.write_text(
        f'#!/bin/sh\nexec {sys.executable} {Path(__file__).parent / "fake_gh.py"} "$@"\n'
    )
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_GH", str(found))
    return found


class Clock:
    def __init__(self) -> None:
        self.at = datetime(2026, 11, 27, 15, 0, 0, tzinfo=UTC)
        self.slept: list[float] = []

    def now(self) -> datetime:
        self.at += timedelta(seconds=1)
        return self.at

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)


def asked(gh: Path) -> list[list[str]]:
    return [json.loads(line) for line in (gh / "log").read_text().splitlines()]


def test_the_probe_lists_names_and_times_at_each_level_and_records_a_refusal_as_said(gh):
    clock = Clock()
    document = probe_github(
        "github.com", ["acme/api", "acme/web", "acme/api"], run_tool, clock.now, clock.sleep, 0.5
    )

    assert document["as"] == "octo-operator" and document["complete"] is True
    api, web = document["repositories"]
    assert (api["repository"], api["outcome"], api["secrets"]) == (
        "acme/api",
        "listed",
        [
            {"name": "JOB_KEY", "updated_at": "2026-10-01T00:00:00Z"},
            {"name": "OLD_KEY", "updated_at": "2021-03-04T05:06:07Z"},
        ],
    )
    assert api["environments"]["names"] == ["production"]
    assert api["environment_secrets"][0]["secrets"] == [
        {"name": "API_TOKEN", "updated_at": "2026-09-01T00:00:00Z"}
    ]
    assert (web["outcome"], web["secrets"], web["environments"]["names"]) == ("listed", [], [])
    (organisation,) = document["organisations"]
    assert (organisation["owner"], organisation["outcome"]) == ("acme", "not-listed")
    assert organisation["said"].startswith(
        "failed to get secrets: HTTP 403: You must be an org admin"
    )
    # One request at a time, with the pause between, and only listings were asked.
    assert clock.slept == [0.5] * (document["requests"] - 1)
    assert {tuple(argv[:2]) for argv in asked(gh)} == {("api", "--hostname"), ("secret", "list")}
    # Actions secrets, said so: gh's default app is not relied on.
    assert api["command"] == [
        "gh",
        "secret",
        "list",
        "--repo",
        "github.com/acme/api",
        "--app",
        "actions",
        "--json",
        "name,updatedAt",
    ]
    assert organisation["command"][-4:] == [
        "--app",
        "actions",
        "--json",
        "name,updatedAt,visibility",
    ]
    assert "PLANTED" not in to_json(document)
    assert "organisation acme: not-listed, 0 secrets: failed to get secrets: HTTP 403" in summary(
        document
    )


def test_the_probe_stops_at_a_rate_limit_and_at_its_bound_and_says_what_was_not_asked(gh):
    (gh / "slow").write_text("acme/api\n")
    document = probe_github(
        "github.com", ["acme/api", "acme/web"], run_tool, Clock().now, Clock().sleep
    )
    assert document["complete"] is False and document["problems"] == [
        "stopped: the host said to slow down; the rest were not asked"
    ]
    assert [entry["outcome"] for entry in document["repositories"]] == ["not-listed", "not-asked"]

    (gh / "slow").unlink()
    bounded = probe_github(
        "github.com", ["acme/api", "acme/web"], run_tool, Clock().now, Clock().sleep, 0, 2
    )
    assert (
        bounded["problems"] == ["stopped at max-requests (2); the rest were not asked"]
        and bounded["requests"] == 2
    )
    assert [entry["outcome"] for entry in bounded["repositories"]] == ["listed", "not-asked"]


def test_the_probe_needs_a_login_and_says_so(gh):
    (gh / "who").unlink()
    document = probe_github("github.com", ["acme/api"], run_tool, Clock().now, Clock().sleep)
    assert document["complete"] is False and document["problems"][0].endswith(
        "run: gh auth login --hostname github.com"
    )

    missing = probe_github(
        "github.com", ["acme/api"], lambda argv: (127, b"", "not found"), Clock().now, Clock().sleep
    )
    assert missing["problems"] == ["gh is not installed or cannot be run"]


@pytest.mark.parametrize(
    "bad",
    [
        "acme",
        "acme/",
        "-x/api",
        "acme/../x",
        "acme/..",
        "acme/.",
        "acme/api.git",
        "a/b/c",
        "acme/a b",
    ],
)
def test_only_a_plain_owner_and_name_reaches_a_command_line(gh, bad):
    with pytest.raises(ValueError, match="plain OWNER/NAME"):
        probe_github("github.com", [bad], run_tool, Clock().now, Clock().sleep)
    with pytest.raises(ValueError):
        split(bad)


def test_an_organisation_is_not_asked_when_gh_host_names_another_host(gh, monkeypatch):
    # `gh secret list --org` asks the host GH_HOST names: what answered would not be github.com (the review of 2026-11-29).
    document = probe_github(
        "github.com",
        ["acme/api"],
        run_tool,
        Clock().now,
        Clock().sleep,
        environ={"GH_HOST": "git.corp.example.com"},
    )
    assert (document["organisations"][0]["outcome"], document["organisations"][0]["said"]) == (
        "not-asked",
        "GH_HOST names another host, which gh would ask instead",
    )
    # By default, the shell it runs in.
    monkeypatch.setenv("GH_HOST", "git.corp.example.com")
    assert (
        probe_github("github.com", ["acme/api"], run_tool, Clock().now, Clock().sleep)[
            "organisations"
        ][0]["outcome"]
        == "not-asked"
    )
    for same in ({"GH_HOST": "GitHub.com"}, {"GH_HOST": ""}, {}):
        assert (
            probe_github(
                "github.com", ["acme/api"], run_tool, Clock().now, Clock().sleep, environ=same
            )["organisations"][0]["outcome"]
            != "not-asked"
        )


def test_an_organisation_is_asked_of_github_com_only_and_a_host_must_be_plain(gh):
    document = probe_github(
        "git.corp.example.com", ["acme/api"], run_tool, Clock().now, Clock().sleep
    )
    assert document["organisations"][0]["said"] == "organisations are asked of github.com only"
    for host in ("", "localhost", "bad host", "-x.com"):
        with pytest.raises(ValueError):
            probe_github(host, ["acme/api"], run_tool, Clock().now, Clock().sleep)


def test_a_record_is_read_back_and_checked_and_the_inventory_gives_the_repositories(gh, tmp_path):
    document = probe_github("github.com", ["acme/api"], run_tool, Clock().now, Clock().sleep)
    path = tmp_path / "gh.json"
    path.write_text(to_json(document))
    assert (
        load(str(path))["file"] == "gh.json"
        and probes.load(str(path))["kind"] == "github-actions-secrets"
    )

    broken = json.loads(path.read_text())
    broken["repositories"][0]["secrets"][0]["name"] = "has space"
    path.write_text(json.dumps(broken))
    with pytest.raises(ValueError, match="not as keylineage writes them"):
        load(str(path))

    inventory = tmp_path / "inventory.json"
    inventory.write_text(
        json.dumps(
            {
                "$keylineage": "inventory",
                "repositories": [
                    {"host": "github.com", "path": "acme/api"},
                    {"host": "gitlab.com", "path": "acme/x"},
                    {"host": "github.com", "path": "a/b/c"},
                ],
            }
        )
    )
    assert from_inventory(str(inventory), "GitHub.com") == ["acme/api"]


# --- Joined to the workflows, and audited ---------------------------------------------------------


def joined(tmp_path: Path, organisation: list | None) -> dict:
    gh = tmp_path / "gh-state"
    if organisation is not None:
        (gh / "orgs.json").write_text(json.dumps({"acme": organisation}))
    document = probe_github("github.com", ["acme/api"], run_tool, Clock().now, Clock().sleep)
    path = tmp_path / "gh.json"
    path.write_text(to_json(document))
    return scan(tree(tmp_path / "work", {".github/workflows/ci.yml": CI}), probes=[load(str(path))])


def test_a_named_secret_the_repository_does_not_store_is_not_visible_while_the_organisation_cannot_be_listed(
    gh, tmp_path
):
    document = joined(tmp_path, None)
    gaps = {
        (g["kind"], g["node"].rsplit(":", 1)[-1])
        for g in document["gaps"]
        if g["node"].startswith("gh-secret:")
    }

    # Stored at repository level (JOB_KEY), at the environment the job names (API_TOKEN), and GitHub's own token: not gaps.
    assert gaps == {
        ("not-visible", "DOCKER_PASSWORD"),
        ("not-visible", "DOCKER_USERNAME"),
        ("not-visible", "WORKFLOW_KEY"),
        ("no-reference-read", "OLD_KEY"),
    }
    text = audit(document)
    assert "    gh-secret:github.com/acme/api:OLD_KEY   last written 2021-03-04T05:06:07Z" in text
    in_use = text.split("In use")[1]
    assert "GITHUB_TOKEN" not in in_use and "OLD_KEY" not in in_use


def test_with_the_organisation_listed_a_secret_stored_nowhere_is_a_broken_reference(gh, tmp_path):
    document = joined(
        tmp_path,
        [
            {"name": "DOCKER_PASSWORD", "updatedAt": "2026-01-01T00:00:00Z", "visibility": "all"},
            {"name": "SHARED_ONLY", "updatedAt": "2026-01-01T00:00:00Z", "visibility": "selected"},
        ],
    )
    gaps = {
        (g["kind"], g["node"].rsplit(":", 1)[-1])
        for g in document["gaps"]
        if g["node"].startswith("gh-secret:")
    }

    # An organisation's secret no workflow read names is not called dead: other repositories may use it.
    assert gaps == {
        ("not-in-store", "DOCKER_USERNAME"),
        ("not-in-store", "WORKFLOW_KEY"),
        ("no-reference-read", "OLD_KEY"),
    }
    # DOCKER_USERNAME looks like non-secret config, and a reference to what no store holds is broken whatever it would
    # hold: it stays among the broken references, and is not called config "stored in" GitHub Actions Secrets.
    assert "Broken references (2)" in audit(document)
    assert "Config in secrets" not in audit(document)
    assert "Broken references (2)" in audit(document, include_non_secrets=True)


def joined_to(tmp_path: Path, workflows: dict[str, str]) -> dict:
    """The tree's workflows, joined to a probe of acme/api: JOB_KEY and OLD_KEY stored, and API_TOKEN for production."""
    document = probe_github("github.com", ["acme/api"], run_tool, Clock().now, Clock().sleep)
    tmp_path.mkdir(exist_ok=True)
    path = tmp_path / "gh.json"
    path.write_text(to_json(document))
    return scan(tree(tmp_path / "work", workflows), probes=[load(str(path))])


def stored(document: dict) -> dict[str, str]:
    """Each secret the repository stores, by name, with the kind of gap it is in."""
    return {
        g["node"].rsplit(":", 1)[-1]: g["kind"]
        for g in document["gaps"]
        if g["node"].startswith("gh-secret:") and g["node"].rsplit(":", 1)[-1] != "NAMED"
    }


def job(value: str, environment: str = "") -> str:
    """A workflow with one job, which names `environment` (none when empty), and one step whose env holds `value`."""
    named = f"    environment: {environment}\n" if environment else ""
    return f'on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n{named}    steps:\n      - run: echo\n        env:\n          X: "{value}"\n'


DEAD = "no-reference-read"
UNNAMED = "name-not-written"


@pytest.mark.parametrize(
    ("workflow", "expected"),
    [
        # A read that names its secret leaves the rest dead.
        (job("${{ secrets.NAMED }}"), {"JOB_KEY": DEAD, "OLD_KEY": DEAD, "API_TOKEN": DEAD}),
        # One that may read any is given the repository's secrets, and not an environment's its job does not name.
        (
            job("${{ toJSON(secrets) }}"),
            {"JOB_KEY": UNNAMED, "OLD_KEY": UNNAMED, "API_TOKEN": DEAD},
        ),
        (
            job("${{ secrets[matrix.key] }}", "staging"),
            {"JOB_KEY": UNNAMED, "OLD_KEY": UNNAMED, "API_TOKEN": DEAD},
        ),
        # The environment its job names, as GitHub compares names: in any case.
        (
            job("${{ secrets[matrix.key] }}", "Production"),
            {"JOB_KEY": UNNAMED, "OLD_KEY": UNNAMED, "API_TOKEN": UNNAMED},
        ),
        (
            job("${{ toJSON(secrets) }}", "{ name: production }"),
            {"JOB_KEY": UNNAMED, "OLD_KEY": UNNAMED, "API_TOKEN": UNNAMED},
        ),
        # Any environment, where the job's is computed, and for the workflow's env, evaluated for each job.
        (
            job("${{ toJSON(secrets) }}", "${{ inputs.where }}"),
            {"JOB_KEY": UNNAMED, "OLD_KEY": UNNAMED, "API_TOKEN": UNNAMED},
        ),
        (
            "on: push\nenv:\n  ALL: ${{ toJSON(secrets) }}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n",
            {"JOB_KEY": UNNAMED, "OLD_KEY": UNNAMED, "API_TOKEN": UNNAMED},
        ),
        # A workflow of another repository given every secret may run a job in any environment.
        (
            "on: push\njobs:\n  call:\n    uses: acme/shared/.github/workflows/x.yml@v1\n    secrets: inherit\n",
            {"JOB_KEY": UNNAMED, "OLD_KEY": UNNAMED, "API_TOKEN": UNNAMED},
        ),
        # `secrets: inherit` with no workflow called runs nothing, and reads nothing.
        (
            "on: push\njobs:\n  call:\n    runs-on: x\n    secrets: inherit\n    steps:\n      - run: echo\n",
            {"JOB_KEY": DEAD, "OLD_KEY": DEAD, "API_TOKEN": DEAD},
        ),
    ],
)
def test_a_stored_secret_a_workflow_read_may_read_without_naming_it_is_not_called_dead(
    gh, tmp_path, workflow, expected
):
    # `toJSON(secrets)`, `secrets[matrix.key]` and `secrets: inherit` to another repository once left every one dead.
    document = joined_to(tmp_path, {".github/workflows/ci.yml": workflow})

    assert stored(document) == expected


def test_a_reusable_workflow_that_may_read_any_secret_reads_this_repositorys_only_where_a_local_caller_inherits(
    gh, tmp_path
):
    called = "on: workflow_call\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n        env:\n          ALL: ${{ toJSON(secrets) }}\n"
    alone = joined_to(tmp_path / "alone", {".github/workflows/called.yml": called})
    assert stored(alone) == {"JOB_KEY": DEAD, "OLD_KEY": DEAD, "API_TOKEN": DEAD}

    caller = (
        "on: push\njobs:\n  call:\n    uses: ./.github/workflows/called.yml\n    secrets: inherit\n"
    )
    document = joined_to(
        tmp_path / "called",
        {".github/workflows/called.yml": called, ".github/workflows/caller.yml": caller},
    )
    assert stored(document) == {"JOB_KEY": UNNAMED, "OLD_KEY": UNNAMED, "API_TOKEN": DEAD}


def test_a_secret_not_called_dead_says_which_reads_may_read_it_and_clean_plan_refuses_it(
    gh, tmp_path
):
    workflows = {
        f".github/workflows/{name}.yml": job("${{ toJSON(secrets) }}") for name in "abcd"
    } | {".github/workflows/e.yml": job("${{ secrets[matrix.key] }}", "production")}
    document = joined_to(tmp_path, workflows)

    (old,) = [g for g in document["gaps"] if g["node"] == f"gh-secret:{REPO}:OLD_KEY"]
    assert old == {
        "kind": "name-not-written",
        "node": f"gh-secret:{REPO}:OLD_KEY",
        "detail": f"stored at repository; a workflow read that does not write the secret's name may read it: {REPO}/.github/workflows/a.yml:8 (+4 more)",
        "written": "2021-03-04T05:06:07Z",
    }
    (token,) = [g for g in document["gaps"] if g["node"] == f"gh-secret:{REPO}:API_TOKEN"]
    assert token["detail"].endswith(f"may read it: {REPO}/.github/workflows/e.yml:9")
    text = audit(document)
    assert "0 dead candidates" in text.splitlines()[0]
    assert (
        "  Stored, and possibly read by a workflow read that does not write the secret's name (3)\n"
        in text
    )
    with pytest.raises(PlanError, match="not a dead candidate a probe found"):
        plan(document, [f"gh-secret:{REPO}:OLD_KEY"])


def test_the_probe_command_writes_its_record_and_the_audit_takes_it(gh, tmp_path, capsys):
    out = tmp_path / "gh.json"
    assert (
        main(
            [
                "probe",
                "github-actions-secrets",
                "--repository",
                "acme/api",
                "--pause",
                "0",
                "--out",
                str(out),
            ]
        )
        == 0
    )
    assert capsys.readouterr().out.startswith(
        "github.com (github-actions-secrets) as octo-operator: 1 repositories"
    )
    root = tree(tmp_path / "work", {".github/workflows/ci.yml": CI})
    assert main(["audit", root, "--probe", str(out)]) == 0
    assert "probed: github-actions-secrets github.com as octo-operator" in capsys.readouterr().out


def test_nothing_a_planted_value_could_reach_is_in_any_output(gh, tmp_path):
    document = joined(tmp_path, [])
    assert fake_gh.VALUE not in to_json(document) + audit(document)


# --- The edges of what is read and asked ---------------------------------------------------------


def test_what_a_value_stands_in_is_said_even_where_it_is_no_step_and_nothing_too_deep_is_walked(
    tmp_path,
):
    deep = (
        "on: push\nx:"
        + "".join(f"\n{'  ' * (depth + 1)}k{depth}:" for depth in range(70))
        + " ${{ secrets.TOO_DEEP }}\n"
    )
    files = {
        ".github/workflows/name.yml": "name: ${{ secrets.IN_NAME }}\non: push\n? [a, b]\n: ${{ secrets.COMPLEX_KEY }}\n",
        ".github/workflows/scalar.yml": "${{ secrets.WHOLE_FILE }}\n",
        ".github/workflows/deep.yml": deep,
    }
    document = scan(tree(tmp_path, files))

    assert [(name, attrs["how"]) for name, _, attrs in reads(document)] == [
        ("IN_NAME", "in name"),
        ("WHOLE_FILE", "in the workflow"),
    ]


def test_a_workflow_with_no_trigger_written_is_not_a_reusable_one(tmp_path):
    document = scan(
        tree(
            tmp_path,
            {
                ".github/workflows/a.yml": "jobs:\n  a:\n    steps:\n      - run: ${{ secrets.KEY }}\n"
            },
        )
    )
    assert [name for name, _, _ in reads(document)] == ["KEY"] and document["unresolved"] == []


@pytest.mark.parametrize(
    ("answer", "outcome", "said"),
    [
        (b"not json", "not-listed", "the tool's reply is not a list"),
        (b"{}", "not-listed", "the tool's reply is not a list"),
        (b"x" * (17 * 1024 * 1024), "not-listed", "the tool's reply is not a list"),
    ],
)
def test_a_listing_that_is_not_a_list_is_not_listed(answer, outcome, said):
    def run(argv):
        if argv[1] == "api":
            return (0, b"octo\n", "") if argv[4] == "user" else (1, b"", "HTTP 404: Not Found")
        return 0, answer, ""

    document = probe_github("github.com", ["acme/api"], run, Clock().now, Clock().sleep, 0)
    entry = document["repositories"][0]
    assert (entry["outcome"], entry["said"]) == (outcome, said)
    assert (entry["environments"]["outcome"], entry["environments"]["said"]) == (
        "not-listed",
        "HTTP 404: Not Found",
    )
    assert (
        "    not-listed secrets: the tool's reply is not a list\n    not-listed environments: HTTP 404: Not Found\n"
        in summary(document)
    )


def test_a_listed_name_github_would_not_allow_is_counted_and_set_aside(gh):
    (gh / "secrets.json").write_text(
        json.dumps(
            {
                "acme/api": [
                    {"name": "OK", "updatedAt": "nonsense"},
                    {"name": "not ok"},
                    "x",
                    {"name": 3},
                ]
            }
        )
    )
    (gh / "orgs.json").write_text(
        json.dumps(
            {
                "acme": [
                    {"name": "SHARED", "updatedAt": "2026-01-01T00:00:00Z", "visibility": "strange"}
                ]
            }
        )
    )
    document = probe_github("github.com", ["acme/api"], run_tool, Clock().now, Clock().sleep, 0)

    entry = document["repositories"][0]
    assert (entry["secrets"], entry["names_not_plain"]) == ([{"name": "OK", "updated_at": ""}], 3)
    assert document["organisations"][0]["secrets"] == [
        {"name": "SHARED", "updated_at": "2026-01-01T00:00:00Z", "visibility": ""}
    ]


@pytest.mark.parametrize(
    ("pause", "bound", "repositories"),
    [(-1, 10, ["a/b"]), (3601, 10, ["a/b"]), (0, 0, ["a/b"]), (0, 10, [])],
)
def test_the_probe_refuses_a_bound_it_cannot_keep_and_an_empty_list(pause, bound, repositories):
    with pytest.raises(ValueError):
        probe_github("github.com", repositories, run_tool, Clock().now, Clock().sleep, pause, bound)


def test_what_is_not_a_record_or_an_inventory_keylineage_wrote_is_refused(tmp_path):
    path = tmp_path / "x.json"
    for document, said in (
        ({"$keylineage": "probe", "kind": "vault-kv"}, "not a keylineage probe of GitHub"),
        ({"$keylineage": "probe", "kind": "github-actions-secrets", "schema": "2.0"}, "schema"),
    ):
        path.write_text(json.dumps(document))
        with pytest.raises(ValueError, match=said):
            load(str(path))
    path.write_text(json.dumps({"$keylineage": "graph"}))
    with pytest.raises(ValueError, match="not an inventory"):
        from_inventory(str(path), "github.com")


def test_a_probe_is_joined_only_to_the_repositories_it_asked_about(gh, tmp_path):
    document = probe_github("github.com", ["acme/web"], run_tool, Clock().now, Clock().sleep, 0)
    path = tmp_path / "gh.json"
    path.write_text(to_json(document))
    graph = scan(
        tree(tmp_path / "work", {".github/workflows/ci.yml": CI}), probes=[load(str(path))]
    )
    assert [g for g in graph["gaps"] if g["node"].startswith("gh-secret:")] == []


def test_a_place_that_was_not_asked_leaves_a_reference_not_probed(gh, tmp_path):
    document = probe_github(
        "git.corp.example.com", ["acme/api"], run_tool, Clock().now, Clock().sleep, 0
    )
    path = tmp_path / "gh.json"
    path.write_text(to_json(document))
    root = write_tree(
        tmp_path / "work", {"git.corp.example.com/acme/api/.github/workflows/ci.yml": CI}
    )
    (tmp_path / "work" / "git.corp.example.com/acme/api/.git").mkdir()
    graph = scan(root, probes=[load(str(path))])
    assert {(g["kind"], g["node"].rsplit(":", 1)[-1]) for g in graph["gaps"] if g["node"].startswith("gh-secret:") and g["kind"] != "no-reference-read"} == {
        ("not-probed", "DOCKER_PASSWORD"), ("not-probed", "DOCKER_USERNAME"), ("not-probed", "WORKFLOW_KEY"),
    }  # fmt: skip


def test_an_environment_name_that_is_not_plain_never_reaches_a_command_line(gh):
    (gh / "envs.json").write_text(
        json.dumps({"acme/api": {"production": [], "bad name": [], "--x": []}})
    )
    document = probe_github("github.com", ["acme/api"], run_tool, Clock().now, Clock().sleep, 0)

    environments = document["repositories"][0]["environments"]
    assert (environments["names"], environments["names_not_plain"]) == (["production"], 2)
    assert not any("bad name" in argv or "--x" in argv for argv in asked(gh))


def test_a_repository_with_nothing_stored_keeps_its_store_in_the_graph(gh, tmp_path):
    (gh / "secrets.json").write_text(json.dumps({"acme/api": []}))
    (gh / "envs.json").write_text("{}")
    document = probe_github("github.com", ["acme/api"], run_tool, Clock().now, Clock().sleep, 0)
    path = tmp_path / "gh.json"
    path.write_text(to_json(document))
    graph = scan(tree(tmp_path / "work", {"README.md": "x\n"}), probes=[load(str(path))])
    assert [
        (n["id"], n["attrs"]["outcome"]) for n in graph["nodes"] if n["kind"] == "github-store"
    ] == [(f"gh-store:{REPO}", "listed")]


def test_a_probe_of_one_host_is_not_joined_to_a_clone_of_another(gh, tmp_path):
    document = probe_github("github.com", ["acme/api"], run_tool, Clock().now, Clock().sleep, 0)
    path = tmp_path / "gh.json"
    path.write_text(to_json(document))
    root = write_tree(tmp_path / "work", {"gitlab.com/acme/api/.github/workflows/ci.yml": CI})
    (tmp_path / "work" / "gitlab.com/acme/api/.git").mkdir()
    graph = scan(root, probes=[load(str(path))])
    assert [g for g in graph["gaps"] if g["node"].startswith("gh-secret:")] == [] and not any(
        n["kind"] == "github-store" for n in graph["nodes"]
    )


def test_aliases_of_aliases_are_followed_only_to_a_bound_and_the_workflow_says_so(
    tmp_path, monkeypatch
):
    # Each level repeats the one below it four times: 4**8 values from a few hundred bytes (the review of 2026-11-29).

    levels = ["a0: &a0 [x, x, x, x]"] + [
        f"a{n}: &a{n} [*a{n - 1}, *a{n - 1}, *a{n - 1}, *a{n - 1}]" for n in range(1, 9)
    ]
    bomb = (
        "on: push\n"
        + "\n".join(levels)
        + "\njobs:\n  build:\n    runs-on: ubuntu-latest\n    env: {TOKEN: '${{ secrets.TOKEN }}'}\n    steps: [{run: echo}]\n"
    )
    document = scan(write_tree(tmp_path, {".github/workflows/bomb.yml": bomb}))
    assert {
        "file": ".github/workflows/bomb.yml",
        "kind": "workflow-partly-read",
        "detail": f"its aliases repeat it past {actions_reader.MAX_VISITS} values; the rest was not read",
    } in document["notes"]
    # Reading stops at the bound: the job written after the aliases is not reached.
    assert not any(n["id"].endswith(":TOKEN") for n in document["nodes"])
    # A workflow that fits is read whole, and says nothing.
    small = scan(
        write_tree(
            tmp_path / "s",
            {
                ".github/workflows/ok.yml": "on: push\ncommon: &c {A: 1}\njobs:\n  a: {runs-on: x, env: *c, steps: [{run: echo}]}\n  b: {runs-on: x, env: *c, steps: [{run: echo}]}\n"
            },
        )
    )
    assert not any(n["kind"] == "workflow-partly-read" for n in small["notes"])
    # That workflow is 19 nodes: a bound of 19 reads it whole, and one of 18 does not.
    for bound, partly in ((19, False), (18, True)):
        monkeypatch.setattr(actions_reader, "MAX_VISITS", bound)
        found = scan(
            write_tree(
                tmp_path / str(bound),
                {
                    ".github/workflows/ok.yml": "on: push\ncommon: &c {A: 1}\njobs:\n  a: {runs-on: x, env: *c, steps: [{run: echo}]}\n  b: {runs-on: x, env: *c, steps: [{run: echo}]}\n"
                },
            )
        )
        assert any(n["kind"] == "workflow-partly-read" for n in found["notes"]) is partly


def test_a_string_in_an_expression_that_says_secrets_is_no_reference(tmp_path):
    # The review of 2026-11-29: `format('no secrets found')` hands on nothing.
    run = "echo \"${{ format('no secrets found, {0}', secrets.REAL) }} ${{ secrets['QUOTED'] }} ${{ 'it''s secrets' }}\""
    workflow = (
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n      ALL: ${{ toJSON(secrets) }}\n    steps:\n      - run: "
        + json.dumps(run)
        + "\n"
    )
    document = scan(write_tree(tmp_path, {".github/workflows/ci.yml": workflow}))
    assert {
        e["dst"].rsplit(":", 1)[-1] for e in document["edges"] if e["dst"].startswith("gh-secret:")
    } == {"REAL", "QUOTED"}
    assert [(u["line"], u["reason"]) for u in document["unresolved"]] == [
        (6, "every secret is handed on at once")
    ]
