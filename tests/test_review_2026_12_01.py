"""Review of 2026-12-01: contract violations found by reading the code and fuzzing its commands.

Each test states a contract that the code or its own documentation makes, and fails on `main`. They
are strict xfails, so a fix turns each one into a failure that asks for its marker to be removed.
To see each failure's trace, run `pytest tests/test_review_2026_12_01.py --runxfail`.

Found by: reading each raw `open()` and write site against the I/O contract; probing the scrubber on
values that a reader or a plan quotes; and a mutation fuzzer over every command that reads a JSON or
TOML document (about 3,300 command runs, no uncaught exception, so no crash test is listed here).
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from conftest import write_tree
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from keylineage.cli import main
from keylineage.model import scrubbed

# --- zero custody: what may be a value is scrubbed where a line is quoted --------------------------


@pytest.mark.xfail(
    strict=True,
    reason="scrubbed() replaces only the first word of an unquoted value; the words after a space are kept",
)
@pytest.mark.parametrize(
    ("text", "tail"),
    [
        ("password: correct horse battery", "horse"),
        ("DB_PASSWORD=hunter two", "two"),
        ("secret: my secret phrase", "phrase"),
        ("api_key = ab cd ef", "cd"),
    ],
)
def test_an_unquoted_value_with_spaces_is_scrubbed_whole(text, tail):
    assert tail not in scrubbed(text)


@pytest.mark.xfail(
    strict=True,
    reason="a backslash-escaped quote ends the quoted value early: "
    '\'password="ab\\"cd"\' -> \'password="…"cd"\'',
)
@pytest.mark.parametrize("text", ['password="ab\\"cd"', '{"password": "ab\\"cd"}'])
def test_an_escaped_quote_inside_a_quoted_value_does_not_end_the_scrub(text):
    assert "cd" not in scrubbed(text)


@pytest.mark.xfail(
    strict=True,
    reason="a name that says it holds a credential but no key word (PAT) is not scrubbed: "
    "'GH_PAT=SENTpat123' is returned unchanged",
)
def test_a_credential_named_without_a_key_word_is_scrubbed():
    assert "SENTpat123" not in scrubbed("GH_PAT=SENTpat123")


WORD = st.from_regex(r"SENT[a-z]{3,8}", fullmatch=True)


@pytest.mark.xfail(
    strict=True,
    reason="only the first word of an unquoted secret value is scrubbed; the rest of the value "
    "is kept (Hypothesis finds it at once)",
)
@settings(max_examples=100, deadline=None)
@given(
    name=st.sampled_from(["password", "api_key", "client_secret", "auth_token"]),
    sep=st.sampled_from(["=", ": "]),
    head=WORD,
    tail=st.lists(WORD, min_size=1, max_size=3),
)
def test_every_word_of_an_unquoted_secret_value_is_scrubbed(name, sep, head, tail):
    assume(head not in tail)  # a word that is also the head would be found in the redaction itself
    out = scrubbed(f"{name}{sep}{head} {' '.join(tail)}")
    for word in tail:
        assert word not in out


NAMING_POLICY = textwrap.dedent(
    """\
    [naming]
    separator = "__"
    [naming.schemas.pinecone]
    segments = ["provider", "project", "role"]
    [naming.keys."VECTOR_STORE_PC"]
    provider = "pinecone"
    project = "semantic_search"
    role = "ProjectEditor"
    """
)
MANIFEST = (
    "apiVersion: v1\nkind: Pod\nmetadata:\n  name: search-api\nspec:\n  containers:\n"
    "  - name: api\n    image: example/api\n    env: [{name: VECTOR_STORE_PC, value: %s}]\n"
)
APP = 'import os\nfrom pinecone import Pinecone\nclient = Pinecone(api_key=os.environ["VECTOR_STORE_PC"])\n'


@pytest.mark.xfail(
    strict=True,
    reason="a literal that shares a line with a name being renamed is copied into the plan and "
    "the terminal: the plan's manual-review line is scrubbed, and `value:` is not a key word, "
    "so the literal stays. README: 'no secret value ... in naming plans'",
)
@pytest.mark.parametrize("literal", ['"pc-LITERAL-7f3a"', "pc-LITERAL-7f3a", "pc LITERAL two"])
def test_a_literal_on_a_renamed_line_is_not_written_into_the_naming_plan(
    tmp_path: Path, capsys, literal: str
):
    root = write_tree(tmp_path / "t", {"deploy/job.yaml": MANIFEST % literal, "app/app.py": APP})
    policy = tmp_path / "policy.toml"
    policy.write_text(NAMING_POLICY, encoding="utf-8")
    plan = tmp_path / "plan.json"

    assert main(["naming", "plan", root, "--policy", str(policy), "--out", str(plan)]) == 0
    shown = capsys.readouterr().out
    assert "LITERAL" not in plan.read_text(encoding="utf-8")
    assert "LITERAL" not in shown


# --- file I/O: a link or a FIFO planted where keylineage writes or waits -------------------------------


@pytest.fixture
def stub_path(tmp_path: Path, monkeypatch) -> Path:
    """A PATH whose vendor tools all exit 99: a run that reaches one is refused, and nothing real runs."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("aws", "az", "vault", "gh", "glab", "git", "databricks", "gcloud"):
        tool = bin_dir / name
        # Asked whether it keeps a history, aws says it has no such setting, as with none set: a run gets as far as its steps.
        asked = 'if [ "$1" = configure ]; then exit 1; fi\n' if name == "aws" else ""
        tool.write_text(f"#!/bin/sh\n{asked}exit 99\n", encoding="utf-8")
        tool.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir))
    return bin_dir


def _rotate_plan(tmp_path: Path) -> Path:
    plan = tmp_path / "rotate.json"
    code = main(
        [
            "rotate",
            "plan",
            "aws-iam-key",
            "--store",
            "aws-sm:prod/app",
            "--user",
            "svc",
            "--old-key",
            "AKIAABCDEFGHIJKLMNOP",
            "--out",
            str(plan),
        ]
    )
    assert code == 0
    return plan


@pytest.mark.xfail(
    strict=True,
    reason="rotate's run log is opened with open(path, 'a'), which follows a link: a symlink at "
    "<plan>.log appends the run's lines to the file it names (the code's own rule, open_to_write, "
    "refuses a link)",
)
def test_a_run_log_planted_as_a_link_is_refused_not_written_through(tmp_path, stub_path):
    plan = _rotate_plan(tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("precious\n", encoding="utf-8")
    os.symlink(victim, f"{plan}.log")

    main(["rotate", "check", str(plan)])

    assert victim.read_text(encoding="utf-8") == "precious\n"


@pytest.mark.xfail(
    strict=True,
    reason="a FIFO at <plan>.log makes `rotate check` block in open() for as long as no one reads "
    "it: keylineage never finishes (open_to_write refuses a FIFO at once, with O_NONBLOCK)",
)
def test_a_run_log_that_is_a_fifo_is_refused_rather_than_waited_for(tmp_path, stub_path):
    plan = _rotate_plan(tmp_path)
    os.mkfifo(f"{plan}.log")
    script = (
        "import sys\nfrom keylineage.cli import main\n"
        f"sys.exit(main(['rotate', 'check', {str(plan)!r}]))\n"
    )
    child = subprocess.Popen(
        [sys.executable, "-c", script],
        env={**os.environ, "PATH": str(stub_path)},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        child.wait(timeout=15)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()
        pytest.fail("keylineage waited 15 seconds in open() on a FIFO at the run log's path")


@pytest.mark.xfail(
    strict=True,
    reason="repos fetch writes its inventory with open(path, 'w'), which follows a link: a symlink at "
    "WORK/keylineage-inventory.json overwrites the file it names",
)
def test_an_inventory_planted_as_a_link_is_refused_not_overwritten(tmp_path, stub_path):
    work = tmp_path / "work"
    work.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("precious\n", encoding="utf-8")
    os.symlink(outside, work / "keylineage-inventory.json")
    sources = tmp_path / "sources.toml"
    sources.write_text('[[source]]\nkind = "github"\nhost = "github.com"\n', encoding="utf-8")

    main(["repos", "fetch", str(sources), "--into", str(work)])

    assert outside.read_text(encoding="utf-8") == "precious\n"
