"""The progress line: drawn only on a terminal, moving while work is slow, and gone before anything else is printed."""

from __future__ import annotations

import io
import os
import sys
import threading

import pytest
from conftest import write_tree
from test_naming_apply_cli import APP_PY, K8S_MANIFEST, POLICY_TOML
from test_prcheck import change  # noqa: F401  (a repository with a base commit and a change on it)
from test_remote_cli import setup  # noqa: F401  (the stand-in hosts and git)

from keylineage import probe as probe_module
from keylineage import progress as progress_module
from keylineage import verify
from keylineage.cli import main
from keylineage.progress import ERASE, QUIET, Progress
from keylineage.rotate import run as rotate_run
from keylineage.scan import scan, to_json

FILES = {
    "app.py": "import os\nos.environ['API_KEY']\n",
    "infra/main.tf": 'resource "aws_secretsmanager_secret" "a" {\n  name = "app/a"\n}\n',
    "notes.txt": "not a file any reader takes\n",
}


class Terminal(io.StringIO):
    """A stream that says it is a terminal, keeps what is written, and says when it was written to."""

    def __init__(self) -> None:
        super().__init__()
        self.wrote = threading.Event()

    def isatty(self) -> bool:
        return True

    def write(self, text: str) -> int:
        written = super().write(text)
        self.wrote.set()
        return written


@pytest.fixture(autouse=True)
def _a_terminal_that_draws(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TERM", "xterm")


@pytest.fixture
def stages(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, int, int | None]]:
    """Each stage a command went through, once it ended: its label, how many were done, and of how many."""
    ended: list[tuple[str, int, int | None]] = []
    real_stage, real_close = Progress.stage, Progress.close

    def note(self: Progress) -> None:
        if self._label:
            ended.append((self._label, self._done, self._total))
            self._label = ""

    def stage(self: Progress, label: str, total: int | None = None, unit: str = "") -> None:
        note(self)
        real_stage(self, label, total, unit)

    def close(self: Progress) -> None:
        note(self)
        real_close(self)

    monkeypatch.setattr(Progress, "stage", stage)
    monkeypatch.setattr(Progress, "close", close)
    # pytest puts its own standard error back between setup and the test: that one is taken for a terminal.
    monkeypatch.setattr(progress_module, "_on_a_terminal", lambda stream: True)
    return ended


def test_nothing_is_written_where_standard_error_is_no_terminal(monkeypatch):
    piped = io.StringIO()
    with Progress(piped) as shown:
        for _ in shown.track("reading files", [1, 2]):
            pass
        assert shown._ticker is None
    assert piped.getvalue() == ""

    monkeypatch.setenv("TERM", "dumb")  # a terminal that cannot erase a line
    dumb = Terminal()
    with Progress(dumb) as shown:
        shown.stage("reading files")
    assert dumb.getvalue() == ""

    closed = io.StringIO()
    closed.close()
    with Progress(closed) as shown:
        shown.stage("reading files")


def test_a_stage_is_drawn_at_once_with_its_bar_and_the_line_is_erased_at_the_end():
    terminal = Terminal()
    with Progress(terminal, clock=lambda: 0.0) as shown:
        shown.stage("reading files", 4)
        assert terminal.getvalue().startswith(
            f"{ERASE}keylineage: reading files [{'-' * 24}] 0/4  0:00"
        )
        shown.advance()
        shown.advance()
        shown.advance()
        assert shown.line() == f"keylineage: reading files [{'#' * 18}{'-' * 6}] 3/4  0:00"
    assert terminal.getvalue().endswith(ERASE)

    # A stage after the end draws nothing: what is printed next is left alone.
    left = terminal.getvalue()
    shown.stage("late")
    assert terminal.getvalue() == left


def test_the_line_is_erased_when_the_work_fails():
    terminal = Terminal()
    with pytest.raises(KeyboardInterrupt), Progress(terminal) as shown:
        shown.stage("asking")
        raise KeyboardInterrupt
    assert terminal.getvalue().endswith(ERASE)
    assert not any(thread.name == "keylineage-progress" for thread in threading.enumerate())


def test_the_clock_and_the_spinner_move_while_nothing_is_done(monkeypatch):
    monkeypatch.setattr(progress_module, "REDRAW_SECONDS", 0.001)
    now = [100.0]
    terminal = Terminal()
    with Progress(terminal, clock=lambda: now[0]) as shown:
        shown.stage("linking what was read")
        now[0] += 75
        for _ in range(500):  # until the timer draws the later time
            terminal.wrote.clear()
            assert terminal.wrote.wait(5), "the timer stopped drawing"
            if "1:15" in terminal.getvalue():
                break
        assert "1:15" in terminal.getvalue()
        assert shown._turn > 0


def test_a_count_with_no_total_says_its_unit_and_counts_only_calls_that_return():
    def answer(value: int, *, double: bool = False) -> int:
        if value < 0:
            raise OSError("no answer")
        return value * 2 if double else value

    with Progress(Terminal(), clock=lambda: 0.0) as shown:
        shown.stage("asking vault-kv", unit="tool calls")
        run = shown.counted(answer)
        assert run(3, double=True) == 6
        with pytest.raises(OSError):
            run(-1)
        assert shown.line() == "keylineage: asking vault-kv | 1 tool calls  0:00"


def test_a_pass_is_named_and_what_a_step_is_called_cannot_move_the_cursor():
    with Progress(Terminal(), clock=lambda: 0.0) as shown:
        with shown.within("base"):
            steps = shown.track("running steps", ["read\x1b[2J\r"], lambda step: step)
            next(steps)
            assert (
                shown.line() == f"keylineage: base: running steps [{'-' * 24}] 0/1  0:00  read?[2J?"
            )
        shown.stage("comparing")
        assert shown.line().startswith("keylineage: comparing ")


def test_a_line_is_cut_short_of_the_terminal_s_width_so_that_it_never_wraps(monkeypatch):
    class Narrow(Terminal):
        def fileno(self) -> int:
            return 7

    monkeypatch.setattr(os, "get_terminal_size", lambda number: os.terminal_size((20, 5)))
    terminal = Narrow()
    with Progress(terminal) as shown:
        shown.stage("reading files", 100000)
        first = terminal.getvalue().split(ERASE)[1]
    assert first == "keylineage: reading"

    # One that cannot say its width, or says none, is taken for 80 columns.
    monkeypatch.setattr(os, "get_terminal_size", lambda number: os.terminal_size((0, 0)))
    with Progress(Narrow()) as shown:
        assert shown._columns() == 80


def test_a_terminal_that_goes_away_stops_the_line_and_not_the_work():
    class Gone(Terminal):
        def write(self, text: str) -> int:
            raise OSError("gone")

    with Progress(Gone()) as shown:
        assert list(shown.track("reading files", [1, 2], str)) == [1, 2]


def test_the_quiet_one_shows_nothing_and_the_graph_is_the_same_with_a_line_or_without(tmp_path):
    root = write_tree(tmp_path, FILES)
    terminal = Terminal()
    with Progress(terminal) as shown:
        watched = scan(root, progress=shown)
    assert to_json(watched) == to_json(scan(root)) == to_json(scan(root, progress=QUIET))
    assert "reading files" in terminal.getvalue()
    assert "notes.txt" not in terminal.getvalue()


def test_a_scan_counts_each_file_a_reader_takes_and_each_terraform_module(tmp_path, stages):
    root = write_tree(tmp_path, FILES)
    with Progress(sys.stderr) as shown:
        scan(root, progress=shown)
    assert stages[1:] == [
        ("reading files", 2, 2),
        ("reading Terraform modules", 1, 1),
        ("linking what was read", 0, None),
    ]
    assert stages[0][0] == "listing files"


def test_what_a_command_prints_and_writes_is_the_same_with_a_terminal(
    tmp_path, capsys, monkeypatch
):
    root = write_tree(tmp_path / "tree", FILES)
    graph = tmp_path / "graph.json"
    assert main(["scan", root, "--json", str(graph)]) == 0
    printed, written = capsys.readouterr(), graph.read_bytes()
    assert printed.err == ""

    terminal = Terminal()
    monkeypatch.setattr(sys, "stderr", terminal)
    assert main(["scan", root, "--json", str(graph)]) == 0
    assert capsys.readouterr().out == printed.out
    assert graph.read_bytes() == written
    assert terminal.getvalue().endswith(ERASE)

    assert main(["scan", root, "--json", "-"]) == 0
    assert capsys.readouterr().out.encode() == written


@pytest.mark.parametrize(
    ("argv", "said"),
    [
        (["scan", "ROOT"], "writing the results"),
        (["audit", "ROOT"], "making the audit"),
        (["audit", "GRAPH"], "making the audit"),
        (["diagram", "ROOT"], "drawing the chart"),
        (["ui", "ROOT", "--out", "OUT"], "making the page"),
        (["explain", "ROOT", "API_KEY"], "finding it in the graph"),
        (["diff", "GRAPH", "GRAPH"], "comparing the graphs"),
        (["clean", "bindings", "ROOT"], "writing the patch"),
        (["naming", "check", "ROOT", "--policy", "POLICY"], "checking names"),
        (["naming", "check", "GRAPH", "--policy", "POLICY"], "checking names"),
    ],
)
def test_each_command_that_reads_a_tree_or_a_graph_says_what_it_is_doing(
    tmp_path, capsys, stages, argv, said
):
    root = write_tree(tmp_path / "tree", FILES)
    (tmp_path / "graph.json").write_text(to_json(scan(root)), encoding="utf-8")
    (tmp_path / "naming.toml").write_text(POLICY_TOML, encoding="utf-8")
    places = {
        "ROOT": root,
        "GRAPH": str(tmp_path / "graph.json"),
        "OUT": str(tmp_path / "page.html"),
        "POLICY": str(tmp_path / "naming.toml"),
    }
    assert main([places.get(word, word) for word in argv]) == 0
    assert said in [label for label, _, _ in stages]
    # The line is erased last: after it comes nothing, or a message of its own.
    after = capsys.readouterr().err.rsplit(ERASE, 1)[1]
    assert after == "" or (after.startswith("keylineage: ") and after.endswith("\n"))


@pytest.mark.parametrize(
    ("argv", "said"),
    [
        (["who-uses", "ROOT", "no-such-entry"], "finding who uses it"),
        (["clean", "plan", "ROOT", "--entry", "no-such-entry"], "making the plan"),
    ],
)
def test_an_error_s_message_comes_after_the_line_is_erased(tmp_path, capsys, stages, argv, said):
    root = write_tree(tmp_path, FILES)
    assert main([root if word == "ROOT" else word for word in argv]) == 1
    assert said in [label for label, _, _ in stages]
    after = capsys.readouterr().err.rsplit(ERASE, 1)[1]
    assert after.startswith("keylineage: ") and "no-such-entry" in after


def test_explain_s_complaint_comes_after_the_line_is_erased(tmp_path, capsys, stages):
    root = write_tree(tmp_path, FILES)
    assert main(["explain", root, "nowhere"]) == 1
    assert capsys.readouterr().err.endswith(f"{ERASE}keylineage: no node id contains 'nowhere'\n")


def test_a_pull_request_check_says_which_tree_it_is_reading(change, stages):  # noqa: F811
    root, base = change
    assert main(["pr-check", "--root", str(root), "--base", base]) == 1
    labels = [label for label, _, _ in stages]
    assert labels[0] == "checking out the base"
    assert "base: reading files" in labels and "change: reading files" in labels
    assert labels[-1] == "comparing the two"


def test_a_naming_plan_and_its_apply_count_their_work(tmp_path, capsys, stages):
    root = write_tree(tmp_path / "repo", {"k8s.yaml": K8S_MANIFEST, "app.py": APP_PY})
    (tmp_path / "naming.toml").write_text(POLICY_TOML, encoding="utf-8")
    plan = tmp_path / "plan.json"
    assert (
        main(
            ["naming", "plan", root, "--policy", str(tmp_path / "naming.toml"), "--out", str(plan)]
        )
        == 0
    )
    assert ("finding where each name is written", 1, 1) in stages
    stages.clear()
    digest = capsys.readouterr().out.split("--approve ")[1].split()[0]
    assert main(["naming", "apply", str(plan), "--approve", digest, "--root", root]) == 0
    labels = [label for label, _, _ in stages]
    assert "before the rename: reading files" in labels
    assert "after the rename: reading files" in labels
    assert labels[-1] == "writing the files"


def test_fetching_counts_the_requests_and_then_each_repository(setup, tmp_path, stages):  # noqa: F811
    config = setup[0]
    assert main(["repos", "fetch", config, "--into", str(tmp_path / "work")]) == 0
    (listing, requests, no_total), fetching = stages
    assert (listing, no_total) == ("listing repositories", None) and requests > 0
    assert fetching == ("fetching repositories", 2, 2)


def test_a_probe_and_the_tools_check_count_their_calls(tmp_path, monkeypatch, stages):
    monkeypatch.setattr(probe_module, "run_tool", lambda argv: (127, b"", "not installed"))
    main(["probe", "databricks-secret-scopes", "--out", str(tmp_path / "p.json"), "--pause", "0"])
    assert main(["tools"]) == 0
    (asking, calls, _), (checking, checks, _) = stages
    assert asking == "asking databricks-secret-scopes" and calls >= 1
    assert checking == "asking each tool" and checks >= 1


def test_a_probe_that_reads_a_log_says_so(tmp_path, stages):
    log = tmp_path / "audit.log"
    log.write_text("", encoding="utf-8")
    main(["probe", "vault-audit", "--log", str(log), "--out", str(tmp_path / "p.json")])
    assert stages[0][0] == "reading the log"


def test_comparing_copies_counts_only_the_copies_a_tool_reads(tmp_path, monkeypatch, stages):
    statement = tmp_path / "copies.toml"
    statement.write_text(
        '[copies]\nopenai = ["aws-sm:app/openai", "azure-kv:kv-prod/openai", "gh-secret:app:OPENAI"]\n'
    )
    monkeypatch.setattr(verify, "run_pair", lambda read, key: ("", "no answer"))
    monkeypatch.setattr(verify, "history_kept", lambda options: "")
    assert main(["copies", "verify", "--copies", str(statement), "--read-values"]) == 3
    assert stages == [("comparing copies", 2, 2)]


def test_a_check_of_a_plan_counts_its_steps_and_names_the_one_running(
    tmp_path, capsys, monkeypatch, stages
):
    plan = tmp_path / "plan.json"
    argv = [
        "rotate",
        "plan",
        "aws-iam-key",
        "--user",
        "svc-rag",
        "--old-key",
        "AKIAEXAMPLEOLDKEY001",
    ]
    assert main([*argv, "--store", "aws-sm:rag/aws", "--out", str(plan)]) == 0
    monkeypatch.setattr(
        rotate_run,
        "run_pipeline",
        lambda pipeline, secret: (
            False,
            "",
            "exit code 1" if "cli_history" in pipeline[0] else "no",
        ),
    )
    main(["rotate", "check", str(plan)])
    ((label, done, total),) = stages
    assert label == "running steps" and done == total and total > 1
