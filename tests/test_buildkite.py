"""Buildkite's pipeline files and repository hooks (decision n, 2026-11-29)."""

from __future__ import annotations

from conftest import write_tree

from keylineage.readers import buildkite
from keylineage.scan import scan

PIPELINE = """\
env:
  MODE: prod
  FROM_UPLOAD: $UPLOADER_VALUE
  LEFT_TO_STEP: $$LATER
secrets:
  - API_ACCESS_TOKEN
steps:
  - label: test
    command: ./test.sh
    secrets:
      MY_APP_TOKEN: APP_TOKEN
    env:
      EMPTY: ""
  - group: deploy
    steps:
      - command: ./deploy.sh
        secrets:
          - DEPLOY_KEY
        plugins:
          - seek-oss/aws-sm#v2.4.1:
              env:
                DB_PASSWORD: prod/db
                DB_USER:
                  secret-id: prod/db-login
                  json-key: .Username
                DEEP:
                  secret-id: prod/x
                  json-key: .a.b
                BY_ARN: arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf
          - docker#v5.0.0:
              image: x
          - other/secrets#v1.0.0:
              env:
                NOT_AWS_SM: prod/other
"""


def edges(document: dict, kind: str) -> list[tuple[str, str, str]]:
    return sorted(
        (e["src"], e.get("name", ""), e["dst"]) for e in document["edges"] if e["kind"] == kind
    )


def test_a_pipeline_s_secrets_and_the_aws_sm_plugin_bind_their_variables(tmp_path):
    document = scan(write_tree(tmp_path / "t", {".buildkite/pipeline.yml": PIPELINE}))
    assert edges(document, "sets") == [
        (
            "file:.buildkite/pipeline.yml",
            "API_ACCESS_TOKEN",
            "external:.:buildkite-secrets/buildkite:API_ACCESS_TOKEN",
        ),
        (
            "file:.buildkite/pipeline.yml",
            "BY_ARN",
            "aws-sm:arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf",
        ),
        ("file:.buildkite/pipeline.yml", "DB_PASSWORD", "aws-sm:prod/db"),
        ("file:.buildkite/pipeline.yml", "DB_USER", "aws-sm:prod/db-login#Username"),
        (
            "file:.buildkite/pipeline.yml",
            "DEPLOY_KEY",
            "external:.:buildkite-secrets/buildkite:DEPLOY_KEY",
        ),
        (
            "file:.buildkite/pipeline.yml",
            "MY_APP_TOKEN",
            "external:.:buildkite-secrets/buildkite:APP_TOKEN",
        ),
    ]
    assert {u["reason"] for u in document["unresolved"]} == {
        "the json-key is a jq path, not one field"
    }
    # Each entry bound is read by the pipeline too: referenced, so a probe of its store never calls it dead.
    assert {dst for _, _, dst in edges(document, "reads")} == {
        dst for _, _, dst in edges(document, "sets")
    }


def test_a_pipeline_s_env_is_a_place_and_nothing_of_its_value_is_kept(tmp_path):
    files = {
        ".buildkite/pipeline.yml": PIPELINE,
        "app.py": "import os\nfor name in ('MODE', 'FROM_UPLOAD', 'LEFT_TO_STEP', 'EMPTY'):\n    pass\nos.environ['MODE']; os.environ['FROM_UPLOAD']; os.environ['LEFT_TO_STEP']; os.environ['EMPTY']\n",
    }
    document = scan(write_tree(tmp_path / "t", files))
    places = {e["src"]: e["attrs"]["how"] for e in document["edges"] if e["kind"] == "set-in"}
    assert places == {
        "env:.:MODE": "literal",
        "env:.:FROM_UPLOAD": "handed-in",
        "env:.:LEFT_TO_STEP": "literal",
        "env:.:EMPTY": "empty",
    }
    assert "prod" not in str([e["evidence"] for e in document["edges"] if e["kind"] == "set-in"])


def test_a_name_code_reads_meets_the_secret_the_plugin_binds_it_to(tmp_path):
    files = {
        ".buildkite/pipeline.yml": PIPELINE,
        "app.py": "import os\nos.environ['DB_PASSWORD']\n",
    }
    document = scan(write_tree(tmp_path / "t", files))
    assert ("env:.:DB_PASSWORD", "", "aws-sm:prod/db") in edges(document, "bound-to")


def test_repository_hooks_are_read_as_scripts_and_other_files_there_are_not(tmp_path):
    files = {
        ".buildkite/hooks/pre-command": 'echo "${DOCKER_PASSWORD}" | docker login -u "${DOCKER_USERNAME}" --password-stdin\n',
        ".buildkite/hooks/notes": "echo $NOT_A_HOOK\n",
        "other/hooks/pre-command": "echo $NOT_BUILDKITES\n",
        "github.com/org/app/.git/HEAD": "",
        "github.com/org/app/.buildkite/hooks/post-command": 'curl -H "Authorization: Bearer $GHCR_PASSWORD" https://ghcr.io/v2/x\n',
    }
    document = scan(write_tree(tmp_path / "t", files))
    reads = {
        e["dst"] for e in document["edges"] if e["kind"] == "reads" and e["dst"].startswith("env:")
    }
    assert reads == {
        "env:.:DOCKER_PASSWORD",
        "env:.:DOCKER_USERNAME",
        "env:github.com/org/app:GHCR_PASSWORD",
    }
    assert (
        document["files"]["read"] == 2
    )  # the two hooks: `notes`, and a `hooks/` folder no `.buildkite/` holds, are not read
    assert ("env:github.com/org/app:GHCR_PASSWORD", "", "endpoint:GET:ghcr.io/v2/x") in edges(
        document, "sent-to"
    )


def test_what_is_not_as_buildkite_takes_it_is_unresolved_and_a_broken_pipeline_is_noted(tmp_path):
    bad = """\
secrets:
  NOT: a-mapping-at-the-top
steps:
  - command: x
    secrets:
      - buildkite_reserved
      - "has space"
    plugins:
      - aws-sm:
          env:
            "1BAD": prod/db
            OK: "has space"
      - just-a-string
  - command: y
    secrets: 3
"""
    document = scan(
        write_tree(
            tmp_path / "t",
            {
                ".buildkite/pipeline.yml": bad,
                ".buildkite/broken.yml": "steps: [\n",
                "pipeline.yml": "secrets:\n  - NOT_BUILDKITES\n",
            },
        )
    )
    reasons = sorted(u["reason"] for u in document["unresolved"])
    assert reasons == sorted([
        "secrets is neither a list of keys nor, on a step, a mapping of a variable to a key",
        "not a variable and a secret's key as Buildkite takes them",
        "not a variable and a secret's key as Buildkite takes them",
        "not a variable and a secret id the plugin takes",
        "not a variable and a secret id the plugin takes",
        "secrets is neither a list of keys nor, on a step, a mapping of a variable to a key",
    ])  # fmt: skip
    assert edges(document, "sets") == [] and any(
        n["file"] == ".buildkite/broken.yml" for n in document["notes"]
    )


def test_a_pipeline_that_is_a_list_of_steps_is_read(tmp_path):
    document = scan(
        write_tree(
            tmp_path / "t", {".buildkite/pipeline.yml": "- command: x\n  secrets:\n    - TOKEN\n"}
        )
    )
    assert [name for _, name, _ in edges(document, "sets")] == ["TOKEN"]


def test_an_env_that_is_no_variable_s_is_passed_over_and_groups_are_followed_to_a_bound(tmp_path):

    text = "env:\n  1BAD: x\n  LISTED: [a]\n  GOOD: x\nsteps:\n" + "".join(
        "  " * level + "  - group: g\n" + "  " * level + "    steps:\n"
        for level in range(buildkite.MAX_DEPTH + 2)
    )
    text += (
        "  " * (buildkite.MAX_DEPTH + 2)
        + "  - command: x\n"
        + "  " * (buildkite.MAX_DEPTH + 2)
        + "    secrets: [TOO_DEEP]\n"
    )
    files = {
        ".buildkite/pipeline.yml": text,
        "a.py": "import os\nos.environ['GOOD']; os.environ['LISTED']\n",
    }
    document = scan(write_tree(tmp_path / "t", files))
    assert {e["src"] for e in document["edges"] if e["kind"] == "set-in"} == {
        "env:.:GOOD"
    } and edges(document, "sets") == []
    shallow = text.replace("  " * (buildkite.MAX_DEPTH + 2) + "  - command", "  - command").replace(
        "  " * (buildkite.MAX_DEPTH + 2) + "    secrets", "    secrets"
    )
    assert [
        name
        for _, name, _ in edges(
            scan(write_tree(tmp_path / "u", {".buildkite/pipeline.yml": shallow})), "sets"
        )
    ] == ["TOO_DEEP"]


def test_a_hook_below_the_repository_s_top_is_not_its_and_a_hook_s_words_name_a_binding(tmp_path):
    files = {
        "vendor/lib/.buildkite/hooks/pre-command": "echo $VENDORED\n",
        ".buildkite/hooks/post-checkout": "# DB_URL is set by the agent\necho done\n",
        "pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      env:\n        - name: DB_URL\n          valueFrom:\n            secretKeyRef:\n              name: db\n              key: url\n",
        "app.py": "import os\nos.environ['OTHER']\n",  # code to compare the binding with
    }
    document = scan(write_tree(tmp_path / "t", files))
    assert "env:.:VENDORED" not in {n["id"] for n in document["nodes"]}
    # The hook names DB_URL, as a word: the binding is named by the repository's scripts, not "bound, not named".
    assert not any(g["kind"] == "bound-not-named" for g in document["gaps"])


def test_plugins_written_as_a_mapping_are_read_like_the_list_form(tmp_path):
    pipeline = """\
steps:
  - label: test
    command: make test
    plugins:
      seek-oss/aws-sm#v2.3.1:
        env:
          API_KEY: prod/api-key
      docker#v5.0.0:
        image: x
"""
    document = scan(write_tree(tmp_path / "t", {".buildkite/pipeline.yml": pipeline}))
    assert edges(document, "sets") == [
        ("file:.buildkite/pipeline.yml", "API_KEY", "aws-sm:prod/api-key")
    ]
