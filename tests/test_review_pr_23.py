"""Review of PR #23: what its fixes broke or left open, now fixed."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import write_tree
from test_review_2026_12_01 import _rotate_plan, stub_path  # noqa: F401  (a fixture)
from test_scoped_entries import kinds, probed, reads, scan_of
from test_several_probes import DEV, PROD, READ, aws

from keylineage import model
from keylineage.cli import main
from keylineage.model import scrubbed
from keylineage.naming import apply, check
from keylineage.readers.terraform import READER_RESOURCE
from keylineage.rotate import guard
from keylineage.rotate import run as rotate_run
from keylineage.scan import scan
from keylineage.ui import data, rotations

# --- the scrubber: what may be a value is hidden --------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        # A quoted value that ends in a backslash: single quotes take one literally, and a line may be cut short.
        ("password='SENTvalue\\'", "password='…'"),
        ('password="SENTvalue\\"', 'password="…"'),
        ('{"password": "SENTvalue\\"}', '{"password": "…"}'),
        ('default="my SENTvalue\\"', 'default="…"'),
        # Read as an escape, the backslash makes the value run into the next pair: that one is hidden too.
        ("password='a\\' token='SENTvalue'", "password='…'"),
        ("default='a\\' default='SENTvalue'", "default='…'"),
        # Padding at the end of a word is no `name=`.
        ("password: abc SENTvalue==", "password: …"),
        ("password: abc SENTvalue= ", "password: … "),
        ('run "password: abc SENTvalue=="', 'run "password: …"'),
        # A personal access token's name, joined or in camel case.
        ("githubPat: SENTvalue", "githubPat: …"),
        ("GITHUBPAT=SENTvalue", "GITHUBPAT=…"),
        ("adoPAT=SENTvalue", "adoPAT=…"),
        ("deployPat: SENTvalue", "deployPat: …"),
        ("ciPAT=SENTvalue", "ciPAT=…"),
        # A literal under `value` is hidden, and so is one a reference falls back to.
        ("value: SENTvalue", "value: …"),
        ("value: ${X:-SENTvalue}", "value: …}"),
        # A key's own name hides what it is given, a reference too; and what is joined to a default's quote is part of it.
        ("password: $(SENTvalue)", "password: …)"),
        ('default=""SENTvalue', 'default="…"'),
    ],
)
def test_a_value_is_hidden(text, shown):
    out = scrubbed(text)
    assert "SENTvalue" not in out
    assert out.startswith(shown)


@pytest.mark.parametrize(
    "text",
    [
        "      value: $(VECTOR_STORE_PC)",
        '      value: "${VECTOR_STORE_PC}"',
        "env: [{name: A, value: ${{ secrets.VECTOR_STORE_PC }}}]",
        "compat=1 GITHUB_PATH=/usr/bin githubPath: src",
    ],
)
def test_a_reference_or_a_name_that_holds_no_value_is_shown(text):
    assert scrubbed(text) == text


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        (
            "const apiKey: string = process.env.VECTOR_STORE_PC!;",
            "const apiKey: … = process.env.VECTOR_STORE_PC!;",
        ),
        (
            "api_token: str | None = os.environ.get(NAME)",
            "api_token: … | None = os.environ.get(NAME)",
        ),
        ("OPENAI_API_KEY: ${{ secrets.OPENAI }}", "OPENAI_API_KEY: … secrets.OPENAI }}"),
        ("if token == expected:", "if token =… expected:"),
    ],
)
def test_the_words_hidden_after_a_name_stop_where_code_goes_on(text, shown):
    assert scrubbed(text) == shown


def test_a_long_line_of_pairs_is_scrubbed_in_good_time():
    # The time spent, not the clock's: the clock's waiting under load does not count.
    started = time.process_time()
    for text in ("password='a " * 400, "token=a " * 400, "password: " + "a " * 4000):
        scrubbed(text)
    assert time.process_time() - started < 10


# --- naming plan: the edit to be approved is shown ------------------------------------------------------

POLICY = """\
[naming]
separator = "__"
[naming.schemas.pinecone]
segments = ["provider", "project", "role"]
[naming.keys."VECTOR_STORE_PC"]
provider = "pinecone"
project = "semantic_search"
role = "ProjectEditor"
"""
APP = (
    'import {{ Pinecone }} from "@pinecone-database/pinecone";\n'
    "const apiKey{0} = process.env.VECTOR_STORE_PC!;\n"
    "export const client = new Pinecone({{ apiKey }});\n"
)


def _planned(tmp_path: Path, capsys, typed: str) -> str:
    """What `naming plan` shows of the app, its key's variable annotated with `typed`."""
    root = write_tree(tmp_path / "t", {"app/app.ts": APP.format(typed)})
    policy = tmp_path / "policy.toml"
    policy.write_text(POLICY, encoding="utf-8")
    argv = ["naming", "plan", root, "--policy", str(policy), "--mode", "atomic"]

    assert main([*argv, "--out", str(tmp_path / "plan.json")]) == 0
    return capsys.readouterr().out


@pytest.mark.parametrize("typed", [": string", ""])
def test_a_line_renamed_after_a_key_s_name_is_in_the_diff(tmp_path: Path, capsys, typed: str):
    shown = _planned(tmp_path, capsys, typed)
    assert "\n-const apiKey" in shown and "\n+const apiKey" in shown
    if typed:  # what the line reads is not hidden with the type
        assert "+const apiKey: … = process.env.PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR!;" in shown


# --- CloudTrail: a read of a secret by its ARN is a read of that account's secret, whoever made it -------

IN_PROD = f"arn:aws:secretsmanager:us-east-1:{PROD}:secret:prod/db-AbCdEf"
ELSEWHERE = "3" * 12


def _listed(account: str) -> dict:
    record = probed(account, "prod/db")
    record["regions"][0]["secrets"]["entries"][0]["arn"] = IN_PROD.replace(PROD, account)
    return record


@pytest.mark.parametrize("reader", [DEV, ELSEWHERE, ""])
def test_an_arn_read_from_another_account_uses_the_probed_secret(reader):
    one = scan_of({"a.txt": "x\n"}, [_listed(PROD), reads(reader, IN_PROD)])
    assert kinds(one, "aws-sm:prod/db") == []
    assert [e["kind"] for e in one["edges"]].count("read-at-runtime") == 1
    two = scan_of({"a.txt": "x\n"}, [_listed(PROD), _listed(DEV), reads(reader, IN_PROD)])
    assert kinds(two, f"aws-sm:[{PROD}/us-east-1]prod/db") == []
    assert kinds(two, f"aws-sm:[{DEV}/us-east-1]prod/db") == ["no-reference-read"]


def test_an_arn_read_of_an_account_not_probed_uses_nothing_and_is_said():
    arn = IN_PROD.replace(PROD, ELSEWHERE)
    for probes in ([_listed(PROD)], [_listed(PROD), _listed(DEV)]):
        document = scan_of({"app.py": READ.format("other")}, [*probes, reads(PROD, arn)])
        assert "not-probed" in kinds(document, f"aws-sm:{arn}")
        assert all("no-reference-read" in kinds(document, n) for n in _entries(document))


def _entries(document: dict) -> list[str]:
    return [
        node["id"]
        for node in document["nodes"]
        if node["kind"] == "aws-secretsmanager"
        and (node["id"].endswith("]prod/db") or node["id"] == "aws-sm:prod/db")
    ]


# --- rotate: a log that cannot be written stops a run before it changes anything -------------------------


@pytest.mark.parametrize("planted", ["link", "fifo", "directory"])
@pytest.mark.parametrize("command", ["check", "apply"])
def test_no_step_runs_when_the_run_log_cannot_be_written(
    tmp_path,
    capsys,
    monkeypatch,
    stub_path,  # noqa: F811
    command,
    planted,
):
    plan = _rotate_plan(tmp_path)
    digest = json.loads(plan.read_text(encoding="utf-8"))["hash"]
    ran: list[object] = []
    monkeypatch.setattr(rotate_run, "execute", lambda *a: ran.append(a))
    if planted == "link":
        os.symlink(tmp_path / "victim.txt", f"{plan}.log")
    elif planted == "fifo":
        os.mkfifo(f"{plan}.log")
    else:
        os.mkdir(f"{plan}.log")
    argv = ["rotate", command, str(plan)]
    assert main([*argv, "--approve", digest] if command == "apply" else argv) == 1
    assert ran == []
    assert not (tmp_path / "victim.txt").exists()


def test_two_writers_of_a_log_each_add_their_lines(tmp_path):
    log = str(tmp_path / "plan.json.log")
    with model.open_to_append(log) as first, model.open_to_append(log) as second:
        first.write("one\n")
        first.flush()
        second.write("two\n")
    assert Path(log).read_text(encoding="utf-8") == "one\ntwo\n"


# --- --deploys .=REPO, in a tree of several repositories ------------------------------------------------


@pytest.mark.parametrize(
    ("stated", "together"),
    [
        ([(".", "api")], [{"api", "infra", "web"}]),
        # A repository with a statement of its own is not the whole tree's to say, as `serves` reads it.
        ([(".", "api"), ("infra", "web")], [{"api", "infra", "web"}]),
        ([(".", "api"), ("infra", "infra"), ("web", "web")], [{"api"}, {"infra"}, {"web"}]),
    ],
)
def test_the_top_of_the_tree_connects_the_repositories_it_deploys_for(stated, together):
    document = {
        "repositories": ["api", "infra", "web"],
        "stated": {"deploys": [{"directory": d, "code": c} for d, c in stated]},
    }
    closures = check._closures(document)
    assert sorted({tuple(sorted(found)) for found in closures.values()}) == sorted(
        tuple(sorted(one)) for one in together
    )


def test_a_repository_the_top_of_the_tree_deploys_from_is_applied_first():
    plan = SimpleNamespace(
        files=[SimpleNamespace(repository=name) for name in ("api", "infra", "web")],
        deploys=((".", "api"),),
    )
    assert apply._ordered_repos(plan) == ["infra", "web", "api"]


# --- the page says what the graph has against a rotation, and asks it quickly ----------------------------


def test_the_page_says_why_it_offers_no_rotation(tmp_path):
    files = {
        "infra.tf": 'resource "aws_secretsmanager_secret_version" "v" {\n  secret_id = "prod/db"\n  secret_string = "x"\n}\n',
        "app.py": 'import os\nx = os.environ["K"]\n',
    }
    copies = {
        "file": "copies.toml",
        "copies": [("k", "aws-sm:prod/db", 1), ("k", "azure-kv:kv-prod/db", 2)],
    }
    document = scan(write_tree(tmp_path, files), copies=copies)
    held = data(document)
    why = held["not_offered"]["aws-sm:prod/db"]
    assert why == guard.refusals(document, ["aws-sm:prod/db"]) and "Terraform" in why[0]
    card = held["rotations"]["azure-kv:kv-prod/db"]
    assert card["by_hand"] == ["aws-sm:prod/db"] and card["refused"] == {"aws-sm:prod/db": why}
    assert "azure-kv:kv-prod/db" not in held["not_offered"]


@pytest.mark.parametrize(
    "probes",
    [
        [aws(PROD, "prod/db", "other"), aws(DEV, "prod/db")],
        [aws(PROD, "prod/db")],
    ],
)
def test_a_graph_asked_of_one_store_at_a_time_says_what_it_says_of_all(tmp_path, probes):
    files = {
        "infra.tf": 'resource "aws_secretsmanager_secret_version" "v" {\n  secret_id = "other"\n  secret_string = "x"\n}\n',
        "app.py": READ.format("prod/db"),
    }
    document = scan(write_tree(tmp_path, files), probes=probes)
    graph = guard.Lookup(document)
    stores = [node["id"] for node in document["nodes"]] + ["aws-sm:prod/db", "aws-sm:nothing"]
    for store in stores:
        assert graph.refusals(store) == guard.refusals(document, [store], check_shell=False), store
    assert any(graph.refusals(store) for store in stores)


def test_one_store_asked_of_a_graph_is_told_where_its_value_is_copied_from():
    written = {"reader": READER_RESOURCE, "text": "resource aws_secretsmanager_secret_version.v"}
    document = {
        "nodes": [{"id": "aws-sm:copy"}],
        "edges": [
            {"kind": "manages", "src": "tf", "dst": "aws-sm:copy", "evidence": [written]},
            {"kind": "copied-from", "src": "aws-sm:copy", "dst": "aws-sm:source"},
        ],
    }
    said = guard.Lookup(document).refusals("aws-sm:copy")
    assert said == guard.refusals(document, ["aws-sm:copy"]) and "aws-sm:source" in said[0]


def test_the_page_s_rotations_take_time_in_proportion_to_the_graph():
    nodes = [{"id": f"aws-sm:app/{i}", "kind": "aws-secretsmanager"} for i in range(4000)]
    edges = [
        {"src": f"file:{i}", "dst": f"aws-sm:app/{i % 4000}", "kind": "reads", "evidence": []}
        for i in range(20000)
    ]
    # The time spent, not the clock's: the clock's waiting under load does not count.
    started = time.process_time()
    assert len(rotations({"nodes": nodes, "edges": edges, "gaps": []})) == 4000
    assert time.process_time() - started < 2


# --- previously left open, now fixed ---------------------------------------------------------------------


def test_an_untyped_line_s_new_name_is_in_the_diff(tmp_path: Path, capsys):
    shown = _planned(tmp_path, capsys, "")
    assert "+const apiKey = process.env.PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR!;" in shown


def test_an_untyped_line_s_new_name_is_in_the_introduce_diff(tmp_path: Path, capsys):
    root = write_tree(tmp_path / "t", {"app/app.ts": APP.format("")})
    policy = tmp_path / "policy.toml"
    policy.write_text(POLICY, encoding="utf-8")
    argv = ["naming", "plan", root, "--policy", str(policy), "--mode", "introduce"]
    assert main([*argv, "--out", str(tmp_path / "plan.json")]) == 0
    shown = capsys.readouterr().out
    assert (
        "+const apiKey = (process.env.PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR || process.env.VECTOR_STORE_PC)!;"
        in shown
    )


@pytest.mark.parametrize(
    "line",
    [
        "const apiKey = process.env.VECTOR_STORE_PC;",
        "const apiKey = process.env.VECTOR_STORE_PC!;",
        'const apiKey = process.env["VECTOR_STORE_PC"];',
        "const apiKey = import.meta.env.VECTOR_STORE_PC;",
        "const apiKey = Bun.env.VECTOR_STORE_PC;",
        'const apiKey = Deno.env.get("VECTOR_STORE_PC");',
        "const apiKey = process.env.VECTOR_STORE_PC.trim();",
        "const apiKey = String(process.env.VECTOR_STORE_PC);",
        'api_key = os.environ["VECTOR_STORE_PC"]',
        'api_key = os.getenv("VECTOR_STORE_PC")',
        'let api_key = std::env::var("VECTOR_STORE_PC");',
        'apiKey = os.Getenv("VECTOR_STORE_PC")',
        'apiKey = System.getenv("VECTOR_STORE_PC");',
    ],
)
def test_environment_reads_assigned_to_a_key_name_stay_visible(line: str):
    assert scrubbed(line) == line


@pytest.mark.parametrize(
    ("line", "shown"),
    [
        (
            "api_token: str | int | None = os.environ.get(NAME)",
            "api_token: … | int | None = os.environ.get(NAME)",
        ),
        (
            'const apiKey = process.env.VECTOR_STORE_PC!; password="SENTvalue"',
            'const apiKey = process.env.VECTOR_STORE_PC!; password="…"',
        ),
    ],
)
def test_chained_unions_and_trailing_pairs_preserve_scrubber_boundaries(line: str, shown: str):
    assert scrubbed(line) == shown


@pytest.mark.parametrize("sign", ["+", "|", "?"])
def test_a_passphrase_with_a_sign_standing_alone_is_hidden_whole(sign: str):
    assert "SENTvalue" not in scrubbed(f"password: correct horse {sign} SENTvalue")


@pytest.mark.parametrize(
    "line",
    [
        "password: process.env.X SENTvalue",
        "password: os.getenv(SENTvalue)",
        "password: os.environ[ SENTvalue",
        "password: String(process.env.X SENTvalue",
        "password: correct horse | SENTvalue foo=1",
        "password: correct horse + process.env.X SENTvalue",
        "password: correct horse ? process.env.X SENTvalue",
    ],
)
def test_adversarial_words_after_an_env_read_or_sign_remain_hidden(line: str):
    assert "SENTvalue" not in scrubbed(line)


def test_long_passphrase_with_repeated_signs_is_scrubbed_in_good_time():
    started = time.monotonic()
    for sign in ("+", "|", "?"):
        out = scrubbed("password: " + f"a {sign} " * 4000 + "SENTvalue")
        assert "SENTvalue" not in out
    assert time.monotonic() - started < 10
