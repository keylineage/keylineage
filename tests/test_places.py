"""Compose files, Dockerfiles and .env files: where a name is set and how, never its value, and how that joins a read."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import edges, write_tree

from keylineage.audit import audit
from keylineage.lines import LineIndex
from keylineage.model import Facts, literal_shape
from keylineage.readers import places as reader
from keylineage.scan import scan
from keylineage.walk import is_compose, is_dockerfile, is_dotenv, routed


def found(facts: Facts) -> list[tuple[str, str, int]]:
    return sorted((place.name, place.how, place.evidence.line) for place in facts.places)


def compose(text: str) -> Facts:
    facts = Facts()
    reader.read_compose("compose.yaml", text, ".", facts, LineIndex(text))
    return facts


def dockerfile(text: str) -> Facts:
    facts = Facts()
    reader.read_dockerfile("Dockerfile", text, ".", facts)
    return facts


def dotenv(text: str) -> Facts:
    facts = Facts()
    reader.read_dotenv(".env", text, ".", facts)
    return facts


@pytest.mark.parametrize(
    ("rel", "kind"),
    [
        ("compose.yaml", "compose"), ("svc/compose.yml", "compose"), ("docker-compose.yml", "compose"), ("docker-compose.yaml", "compose"),
        ("a/docker-compose-redis.yaml", "compose"), ("compose.override.yml", "compose"), ("composer.yml", ""), ("my-compose.yml", ""),
        ("Dockerfile", "dockerfile"), ("Dockerfile.dev", "dockerfile"), ("Containerfile", "dockerfile"), ("web.Dockerfile", "dockerfile"),
        ("api.dockerfile", "dockerfile"), ("Dockerfile.dev.dockerignore", ""), ("Dockerfiles", ""),
        (".env", "dotenv"), (".env.production", "dotenv"), ("app.env", "dotenv"), ("conf/.env.local", "dotenv"), (".envrc", ""), ("env", ""),
    ],
)  # fmt: skip
def test_each_kind_of_file_is_known_by_its_name(rel, kind):
    assert (is_compose(rel), is_dockerfile(rel), is_dotenv(rel)) == (
        kind == "compose",
        kind == "dockerfile",
        kind == "dotenv",
    )
    assert routed(rel) == bool(kind) or rel.endswith((".yml", ".yaml")) or rel == ".envrc"


def test_compose_sets_each_services_environment_in_either_form():
    text = """\
services:
  web:
    environment:
      LITERAL: hunter2
      HANDED:
      NULL_VALUE: null
      FROM_HOST: ${HOST_VALUE:-x}
      UNBRACED: $HOST_VALUE
      DOLLARS: $$NOT_INTERPOLATED
      EMPTY: ""
      NUMBER: 5
      ? [not, a, name]
      : x
      "not a name": x
  worker:
    environment:
      - LISTED=abc
      - BARE
      - LISTED_EMPTY=
      - REF=${OTHER}
      - [nested]
  plain: just-a-string
  none: {}
"""
    facts = compose(text)
    assert found(facts) == [
        ("BARE", "handed-in", 18), ("DOLLARS", "literal", 9), ("EMPTY", "empty", 10), ("FROM_HOST", "handed-in", 7),
        ("HANDED", "handed-in", 5), ("LISTED", "literal", 17), ("LISTED_EMPTY", "empty", 19), ("LITERAL", "literal", 4),
        ("NULL_VALUE", "handed-in", 6), ("NUMBER", "literal", 11), ("REF", "handed-in", 20), ("UNBRACED", "handed-in", 8),
    ]  # fmt: skip
    assert "hunter2" not in str(facts.places) and "abc" not in str(facts.places)
    assert {place.evidence.text for place in facts.places} >= {
        "LITERAL=<literal>",
        "HANDED=<handed-in>",
    }
    assert all(place.evidence.reader == reader.READER_COMPOSE for place in facts.places)


@pytest.mark.parametrize("text", ["", "services: [a]\n", "version: '3'\n", "- a\n"])
def test_a_compose_file_without_services_sets_nothing(text):
    assert found(compose(text)) == []


def test_a_compose_file_that_does_not_parse_is_noted_and_read_up_to_the_error():
    facts = compose("services:\n  web:\n    environment:\n      A: 1\n  bad: [\n")
    assert [(n.file, n.kind) for n in facts.notes] == [("compose.yaml", "yaml-error")]


def test_a_dockerfile_sets_env_arg_and_build_secrets_and_joins_continued_lines():
    text = """\
# escape=\\
FROM python:3 AS build
ARG BUILD_TOKEN=x OTHER_ARG
env APP_MODE=prod \\
    # a comment inside the instruction
    APP_KEY=$BUILD_TOKEN EMPTY_ONE=
ENV OLD_STYLE some value here
ENV OLD_HANDED ${X}
ENV OLD_EMPTY
RUN --mount=type=secret,id=npm,env=NPM_TOKEN --mount=type=cache,target=/c npm ci
RUN --mount=type=secret,id=only_a_file --mount=type=bind,env=NOT_A_SECRET npm ci
RUN echo $NOT_A_PLACE
LABEL A=b
ENV "not a name"=x
ENV UNCLOSED="x
ENV LAST=1 \\
"""
    facts = dockerfile(text)
    assert found(facts) == [
        ("APP_KEY", "handed-in", 4), ("APP_MODE", "literal", 4), ("BUILD_TOKEN", "build-arg", 3), ("EMPTY_ONE", "empty", 4),
        ("LAST", "literal", 16), ("NPM_TOKEN", "build-secret", 10), ("OLD_EMPTY", "empty", 9), ("OLD_HANDED", "handed-in", 8),
        ("OLD_STYLE", "literal", 7), ("OTHER_ARG", "build-arg", 3),
    ]  # fmt: skip
    assert [(n.kind, n.detail) for n in facts.notes] == [
        ("dockerfile-not-read", "line 15: a quote is not closed")
    ]
    assert all(place.evidence.reader == reader.READER_DOCKERFILE for place in facts.places)


def test_a_dockerfile_escape_directive_changes_what_continues_a_line():
    text = "# syntax=docker/dockerfile:1\n# escape=`\nFROM x\nENV A=1 `\n    B=2\nRUN echo \\\nENV C=c\n"
    assert found(dockerfile(text)) == [
        ("A", "literal", 4),
        ("B", "literal", 4),
        ("C", "literal", 7),
    ]
    late = "FROM x\n# escape=`\nENV A=1 `\nENV B=2\n"
    assert found(dockerfile(late)) == [("A", "literal", 3), ("B", "literal", 4)]
    assert (
        found(dockerfile("# only a comment\n# and another")) == [] and found(dockerfile("")) == []
    )
    assert found(dockerfile("FROM x\nENV AT_THE_END=1 \\")) == [("AT_THE_END", "literal", 2)]


def test_a_dotenv_file_sets_each_name_and_passes_over_a_value_that_runs_on():
    text = """\
# a comment
export EXPORTED=supersecret
PLAIN=value # a comment after it
COLON: value
EMPTY=
EMPTY_QUOTED=""
EMPTY_SINGLE=''
REF=${OTHER}
NOT_REF='${OTHER}'
DOUBLE="a $OTHER b"
COMMENT_ONLY= # nothing
MULTI='first line
INSIDE=not a name
last line'
DOUBLE_MULTI="first
ALSO_INSIDE=x
"
JUST_A_NAME
AFTER=1
  INDENTED=1
"""
    facts = dotenv(text)
    assert found(facts) == [
        ("AFTER", "literal", 19), ("COLON", "literal", 4), ("COMMENT_ONLY", "empty", 11), ("DOUBLE", "handed-in", 10),
        ("DOUBLE_MULTI", "literal", 15), ("EMPTY", "empty", 5), ("EMPTY_QUOTED", "empty", 6), ("EMPTY_SINGLE", "empty", 7),
        ("EXPORTED", "literal", 2), ("INDENTED", "literal", 20), ("MULTI", "literal", 12), ("NOT_REF", "literal", 9),
        ("PLAIN", "literal", 3), ("REF", "handed-in", 8),
    ]  # fmt: skip
    assert "supersecret" not in str(facts.places) and all(
        place.evidence.reader == reader.READER_DOTENV for place in facts.places
    )


# --- Joined to what code reads --------------------------------------------------------------------


def test_a_place_joins_a_name_code_reads_that_nothing_binds_and_no_other(tmp_path: Path):
    files = {
        "app.py": "import os\nos.environ['SET_IN_COMPOSE']\nos.environ['SET_NOWHERE']\nos.environ['BOUND_TOO']\n",
        "compose.yaml": "services:\n  app:\n    environment:\n      SET_IN_COMPOSE: x\n      BOUND_TOO: y\n      NODE_OPTIONS: --max-old-space-size=4096\n",
        ".env": "SET_IN_COMPOSE=other\n",
        "config.yaml": "BOUND_TOO: arn:aws:secretsmanager:us-east-1:123456789012:secret:db-AbCdEf\n",
    }
    document = scan(write_tree(tmp_path, files))
    gaps = {(g["kind"], g["node"]): g["detail"] for g in document["gaps"]}
    assert gaps == {
        (
            "set-in-file",
            "env:.:SET_IN_COMPOSE",
        ): "code reads it; nothing read in this repository binds it to a store, and it is set in .env (literal), compose.yaml (literal)",
        (
            "no-binding-read",
            "env:.:SET_NOWHERE",
        ): "code reads it; nothing read in this repository binds that name",
    }
    assert sorted((e["src"], e["dst"], e["attrs"]["how"]) for e in edges(document, "set-in")) == [
        ("env:.:SET_IN_COMPOSE", "file:.env", "literal"),
        ("env:.:SET_IN_COMPOSE", "file:compose.yaml", "literal"),
    ]
    assert [(e["src"], e["dst"].split(":", 1)[0]) for e in edges(document, "bound-to")] == [
        ("env:.:BOUND_TOO", "aws-sm")
    ]
    assert not any(
        "NODE_OPTIONS" in json.dumps(item) for item in document["nodes"] + document["gaps"]
    )
    assert "x" not in {ev["text"] for e in edges(document, "set-in") for ev in e["evidence"]}


def test_a_place_joins_only_the_code_it_is_for(tmp_path: Path):
    files = {
        "api/.git": "",
        "api/app.py": "import os\nos.environ['TOKEN']\n",
        "web/.git": "",
        "web/compose.yaml": "services:\n  web:\n    environment:\n      TOKEN: x\n",
        "deploy/compose.yaml": "services:\n  api:\n    environment:\n      TOKEN:\n",
    }
    root = write_tree(tmp_path, files)
    assert [g["kind"] for g in scan(root)["gaps"]] == ["no-binding-read"]
    stated = scan(root, deploys=[("deploy", "api")])
    assert [(e["dst"], e["attrs"]) for e in edges(stated, "set-in")] == [
        ("file:deploy/compose.yaml", {"how": "handed-in"})
    ]


def test_a_settings_class_that_reads_in_any_case_joins_a_place_in_any_case(tmp_path: Path):
    files = {
        "settings.py": "from pydantic_settings import BaseSettings\nclass Settings(BaseSettings):\n    api_token: str\n",
        "Dockerfile": "FROM x\nENV api_Token=abc\n",
    }
    document = scan(write_tree(tmp_path, files))
    # Joined in any case; and since the name says it holds a key and the Dockerfile writes one out, it is a key in a file.
    assert [(g["kind"], g["node"]) for g in document["gaps"]] == [
        ("key-in-file", "env:.:API_TOKEN")
    ]
    assert [e["evidence"][0]["text"] for e in edges(document, "set-in")] == ["api_Token=<literal>"]


def test_a_read_every_script_gives_a_default_of_its_own_says_so(tmp_path: Path):
    files = {
        "a.sh": 'X=${OPTIONAL:-1}\necho "$REQUIRED"\n',
        "b.sh": 'echo "${OPTIONAL:-2}" "${REQUIRED:-3}"\n',
    }
    details = {g["node"]: g["detail"] for g in scan(write_tree(tmp_path, files))["gaps"]}
    assert details == {
        "env:.:OPTIONAL": "a script reads it with a default of its own; nothing read in this repository binds that name",
        "env:.:REQUIRED": "code reads it; nothing read in this repository binds that name",
    }


def test_the_audit_lists_a_name_set_in_a_file_as_not_known(tmp_path: Path):
    files = {
        "app.py": "import os\nos.environ['FROM_COMPOSE']\n",
        "compose.yaml": "services:\n  app:\n    environment: [FROM_COMPOSE]\n",
    }
    text = audit(scan(write_tree(tmp_path, files)))
    assert (
        "Read by code, and set in a file that names no store (1)" in text
        and "env:.:FROM_COMPOSE" in text
    )


# --- What the review of 2026-11-29 found ------------------------------------------------------------------


def test_a_dockerfile_keyword_ends_at_a_tab_a_mount_may_be_quoted_and_an_empty_older_value_is_empty():
    text = 'FROM x\nENV\tTAB_KEY=val\nRUN --mount="type=secret,id=s,env=QUOTED_KEY" true\nRUN --mount=\'type=secret,env=SINGLE_KEY\' true\nENV EMPTY_QUOTED ""\nENV LEGACY_IN ${X}\nENV\n'
    assert found(dockerfile(text)) == [
        ("EMPTY_QUOTED", "empty", 5), ("LEGACY_IN", "handed-in", 6), ("QUOTED_KEY", "build-secret", 3), ("SINGLE_KEY", "build-secret", 4), ("TAB_KEY", "literal", 2),
    ]  # fmt: skip


def test_a_quoted_dotenv_value_is_what_its_quotes_hold_and_not_the_comment_after_them():
    text = 'DOT_EMPTY="" # was ${OLD_VAR}\nDOT_IN="${X}" # plain\nDOT_PLAIN="abc" # ${C}\nDOT_ESCAPED="a\\"${b}"\n'
    assert found(dotenv(text)) == [
        ("DOT_EMPTY", "empty", 1),
        ("DOT_ESCAPED", "handed-in", 4),
        ("DOT_IN", "handed-in", 2),
        ("DOT_PLAIN", "literal", 3),
    ]


@pytest.mark.parametrize(
    ("value", "how"),
    [
        ("$$${REAL_VAR}", "handed-in"),
        ("$$NOT", "literal"),
        ("$$$$NOT", "literal"),
        ("a$$b$C", "handed-in"),
        ("$$", "literal"),
    ],
)
def test_compose_reads_dollar_dollar_as_a_dollar_before_looking_for_what_it_takes_in(value, how):
    assert found(compose(f'services:\n  a:\n    environment:\n      NAME: "{value}"\n')) == [
        ("NAME", how, 4)
    ]


def shapes(facts: Facts) -> dict[str, str]:
    return {place.name: place.shape for place in facts.places}


def test_a_literal_s_shape_is_kept_as_a_word_and_never_its_value():
    assert [literal_shape(v) for v in ("20", "-1.5", "TRUE", "off", "ops@example.com", "30s", "250ms", "sk-live-abc", "https://x", "", "a@b")] == [
        "number", "number", "boolean", "boolean", "email", "duration", "duration", "", "", "", ""
    ]  # fmt: skip
    assert shapes(
        compose(
            "services:\n  a:\n    environment:\n      SIZE: 20\n      KEY: sk-live-abc\n      ON: 'yes'\n      PASSED:\n"
        )
    ) == {"SIZE": "number", "KEY": "", "ON": "boolean", "PASSED": ""}
    assert shapes(
        compose(
            "services:\n  a:\n    environment:\n      - FROM=ops@example.com\n      - KEY=sk-live-abc\n      - HANDED\n"
        )
    ) == {"FROM": "email", "KEY": "", "HANDED": ""}
    assert shapes(
        dockerfile("FROM x\nENV TIMEOUT=30s KEY=abc\nENV OLD 20\nENV OLDER sk live\n")
    ) == {"TIMEOUT": "duration", "KEY": "", "OLD": "number", "OLDER": ""}
    assert shapes(
        dotenv(
            "A='20'\nB=\"true\" # a comment\nC=ops@example.com # who sends\nD=sk-live\nE=$OTHER\n"
        )
    ) == {"A": "number", "B": "boolean", "C": "email", "D": "", "E": ""}
    # Only the word: the evidence says how the name is set, as before, and nothing of the value.
    assert all(
        "20" not in place.evidence.text and "example.com" not in place.evidence.text
        for place in dotenv("A=20\nC=ops@example.com\n").places
    )
