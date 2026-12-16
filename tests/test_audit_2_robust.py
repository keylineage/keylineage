"""The second audit of 2026-11-29, batch 5: crashes, runaway reads and smaller hardening (S5, S7, L6's Dockerfile). Each test failed on main."""

from __future__ import annotations

import json
import os
import threading

import pytest
from conftest import write_tree
from test_places import dockerfile, found
from test_vault_audit import entry

from keylineage import copies, model, vault_audit
from keylineage.cli import main
from keylineage.diagram import markdown, prose, span
from keylineage.model import bounded, read_json
from keylineage.readers import terraform
from keylineage.scan import scan
from keylineage.vault_probe import ADDRESS, NAMESPACE
from keylineage.verify import Options, how_to_read
from keylineage.walk import read_text

NOW = __import__("datetime").datetime(2026, 11, 29, tzinfo=__import__("datetime").UTC)


def test_a_file_that_starts_as_keylineage_s_own_and_nests_too_deeply_is_read_as_any_other(tmp_path):
    root = write_tree(
        tmp_path / "t",
        {
            "x.json": '{\n  "$keylineage": ' + "[" * 100_000 + "]" * 100_000 + "}\n",
            "a.py": "import os\nos.environ['A']\n",
        },
    )
    assert "env:.:A" in {n["id"] for n in scan(root)["nodes"]}


@pytest.mark.parametrize("marker", ["[]", '{"a": 1}', "[[1]]", "1", "null", '"other"'])
def test_a_file_whose_marker_is_no_kind_keylineage_writes_is_read_as_any_other(tmp_path, marker):
    # Python 3.14 parses the deep nesting above where 3.13 stopped: a list as the marker then crashed the scan.
    root = write_tree(
        tmp_path / "t",
        {
            "x.json": '{\n  "$keylineage": ' + marker + "\n}\n",
            "a.py": "import os\nos.environ['A']\n",
        },
    )
    assert "env:.:A" in {n["id"] for n in scan(root)["nodes"]}


def test_a_lone_continuation_at_the_end_of_a_dockerfile_is_no_instruction():
    facts = dockerfile("FROM x\nRUN --mount=type=secret,id=k,env=TOKEN ./go\n\\\n")
    assert found(facts) == [("TOKEN", "build-secret", 2)]


@pytest.mark.parametrize(
    "mark", ["\x85", "\x9b", "\u2028", "\u2029", "\u202e", "\u2066", "\u200f", "\u061c"]
)
def test_controls_line_separators_and_reordering_marks_are_not_shown(mark):
    assert bounded(f"a{mark}b") == "a b"
    assert bounded("café ✓ 名前") == "café ✓ 名前"


def test_a_terraform_value_that_doubles_is_not_followed_past_the_longest_name(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(terraform, "MAX_RESOLVED", 100)
    steps = ['  a0 = "xxxxxxxx"'] + [
        f'  a{i} = "${{local.a{i - 1}}}${{local.a{i - 1}}}"' for i in range(1, 5)
    ]
    main_tf = (
        "locals {\n"
        + "\n".join(steps)
        + '\n}\ndata "aws_secretsmanager_secret_version" "long" { secret_id = local.a4 }\ndata "aws_secretsmanager_secret_version" "ok" { secret_id = local.a3 }\n'
    )
    ids = {
        n["id"]
        for n in scan(write_tree(tmp_path / "t", {"main.tf": main_tf}))["nodes"]
        if n["id"].startswith("aws-sm:")
    }
    assert ids == {"aws-sm:" + "x" * 64}  # 128 is past the bound, and is not followed


def fifo(tmp_path, name: str) -> str:
    path = str(tmp_path / name)
    os.mkfifo(path)
    return path


def no_block(work) -> object:
    """Run `work` on a thread, failing when it does not end: opening a FIFO with nothing on its other end blocks."""
    found: list = []
    thread = threading.Thread(target=lambda: found.append(_outcome(work)), daemon=True)
    thread.start()
    thread.join(5)
    assert found, "it blocked"
    return found[0]


def _outcome(work):
    try:
        return work()
    except (ValueError, OSError) as err:
        return err


def test_a_fifo_given_as_a_record_a_statement_or_a_log_is_refused_and_never_blocks(tmp_path):
    for read in (
        lambda p: read_json(p, 1000, "probe"),
        copies.load,
        lambda p: vault_audit.read_log(p, NOW),
    ):
        said = no_block(lambda r=read: r(fifo(tmp_path, f"f{id(r)}")))
        assert isinstance(said, ValueError) and "not a regular file" in str(said)


def test_a_scanned_file_swapped_for_a_link_after_it_is_looked_at_is_not_followed(
    tmp_path, monkeypatch
):
    (tmp_path / "secret.txt").write_text("held elsewhere\n")
    os.symlink(tmp_path / "secret.txt", tmp_path / "a.txt")
    real = os.lstat
    monkeypatch.setattr(
        os,
        "lstat",
        lambda path: real(tmp_path / "secret.txt") if str(path).endswith("a.txt") else real(path),
    )
    found = read_text(str(tmp_path), "a.txt")
    assert not isinstance(found, str)


def test_an_output_written_through_a_planted_link_is_refused(tmp_path, capsys):
    target = tmp_path / "elsewhere.txt"
    target.write_text("kept\n")
    root = write_tree(tmp_path / "t", {"a.py": "x = 1\n"})
    os.symlink(target, tmp_path / "out.json")
    assert main(["scan", root, "--json", str(tmp_path / "out.json")]) == 1
    assert target.read_text() == "kept\n" and "keylineage:" in capsys.readouterr().err


def test_an_output_is_written_whole_over_a_longer_one(tmp_path):
    out = tmp_path / "out.json"
    out.write_text("x" * 100_000)
    root = write_tree(tmp_path / "t", {"a.py": "x = 1\n"})
    main(["scan", root, "--json", str(out)])
    assert json.loads(out.read_text())["$keylineage"]


def test_a_vault_key_is_given_after_the_end_of_options_and_no_part_starts_with_a_dash():
    read = how_to_read("vault:[kv]a/b", Options("", "", {}))
    assert read.command[-2:] == ("--", "a/b")  # type: ignore[union-attr]
    assert isinstance(how_to_read("vault:[kv]-x/b", Options("", "", {})), str)
    assert isinstance(how_to_read("vault:[kv]a/b", Options("", "", {})), type(read))


def test_a_log_line_longer_than_any_entry_is_skipped_in_blocks(tmp_path, monkeypatch):
    monkeypatch.setattr(vault_audit, "MAX_LINE_BYTES", 600)
    log = tmp_path / "audit.log"
    # The last line is long, and its last block is a whole entry: it is still no entry.
    log.write_text(
        "x" * 5000
        + "\n"
        + entry("secret/data/a")
        + "y" * 601
        + "\n"
        + "z" * 601
        + entry("secret/data/b")
        + "w" * 1500
    )
    reads: list[int] = []
    real = vault_audit.open_regular

    def opened(path):
        handle = real(path)
        original = handle.readline
        handle.readline = lambda size=-1: (reads.append(size), original(size))[1]  # type: ignore[method-assign]
        return handle

    monkeypatch.setattr(vault_audit, "open_regular", opened)
    document = vault_audit.read_log(str(log), NOW)
    assert (document["lines"], document["lines_not_read"]) == (5, 4) and [
        s["path"] for s in document["secrets"]
    ] == ["data/a"]
    assert reads and all(0 < size <= 601 for size in reads)


def test_a_scanned_file_swapped_for_a_fifo_after_it_is_looked_at_is_not_read(tmp_path, monkeypatch):
    (tmp_path / "plain.txt").write_text("x\n")
    path = fifo(tmp_path, "a.txt")
    real = os.lstat
    monkeypatch.setattr(
        os, "lstat", lambda p: real(tmp_path / "plain.txt") if str(p) == path else real(p)
    )
    found = no_block(lambda: read_text(str(tmp_path), "a.txt"))
    assert getattr(found, "kind", "") == "not-a-regular-file"


def test_an_output_may_go_to_a_device_and_a_fifo_with_no_reader_is_refused_at_once(
    tmp_path, capsys
):
    root = write_tree(tmp_path / "t", {"a.py": "x = 1\n"})
    assert main(["scan", root, "--json", os.devnull]) == 0
    path = fifo(tmp_path, "out.json")
    assert no_block(lambda: main(["scan", root, "--json", path])) == 1
    # A FIFO that is being read is written, not cut: a pipe cannot be.
    reader = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        assert no_block(lambda: main(["scan", root, "--json", path])) == 0
        assert b'"$keylineage"' in os.read(reader, 65536)
    finally:
        os.close(reader)


def test_names_and_details_outside_the_chart_are_no_markdown(tmp_path):
    document = {
        "files": {"read": 1}, "nodes": [], "edges": [], "notes": [],
        "gaps": [{"kind": "no-binding-read", "node": "env:.:![x](https://attacker.example/t)", "detail": "<img src=x> **bold** [a](b) `c` &amp;"}],
        "unresolved": [{"file": "![x](https:/attacker.example/t).py", "line": 2, "reason": "computed"}],
    }  # fmt: skip
    page = markdown(document).split("```", 2)[2]
    assert (
        "- `env:.:![x](https://attacker.example/t)`: \\<img src=x\\> \\*\\*bold\\*\\* \\[a\\]\\(b\\) \\`c\\` \\&amp; "
        not in page
    )
    assert (
        "- `env:.:![x](https://attacker.example/t)`: \\<img src=x\\> \\*\\*bold\\*\\* \\[a\\]\\(b\\) \\`c\\` \\&amp;\n"
        in page
    )
    assert "- `![x](https:/attacker.example/t).py:2`: computed\n" in page
    assert (
        span("a`b") == "`a'b`"
        and span("") == ""
        and prose("x; y.") == "x; y."
        and "#35;" not in page
    )


@pytest.mark.parametrize("entry", ["aws-sm:", "vault: ", "aws-sm:" + "a" * 201])
def test_a_statement_s_entry_names_an_address_and_may_be_as_long_as_the_bound(tmp_path, entry):
    statement = tmp_path / "copies.toml"
    statement.write_text(f'[copies]\nopenai = ["{entry}", "aws-sm:b"]\n')
    if len(entry) > 200:
        assert (
            copies.load(str(statement))["copies"][0][1] == entry
        )  # past MAX_TEXT, within MAX_ENTRY
    else:
        with pytest.raises(ValueError, match="is not a store entry"):
            copies.load(str(statement))


def test_a_statement_s_entry_past_the_bound_or_with_a_control_is_refused(tmp_path):
    for item, why in (("aws-sm:" + "a" * copies.MAX_ENTRY, "is not a store entry"), ("aws-sm:a\\u202eb", r"holds a control, invisible or format character \(U\+202E\)")):  # fmt: skip
        statement = tmp_path / "copies.toml"
        statement.write_text(f'[copies]\nopenai = ["{item}", "aws-sm:b"]\n')
        with pytest.raises(ValueError, match=why):
            copies.load(str(statement))


def test_copies_verify_exits_2_for_an_error(tmp_path, capsys):
    assert main(["copies", "verify", "--copies", str(tmp_path / "none.toml"), "--read-values"]) == 2
    assert "keylineage:" in capsys.readouterr().err


def test_only_a_regular_file_is_staged_and_replaced_atomically(tmp_path, monkeypatch):
    """Devices (`/dev/null`) are written directly; regular files are staged and moved into place."""

    replaced: list[tuple[str, str]] = []
    real_replace = os.replace
    monkeypatch.setattr(
        os,
        "replace",
        lambda src, dst: (replaced.append((str(src), str(dst))), real_replace(src, dst))[1],
    )
    with model.open_to_write(os.devnull) as handle:
        handle.write("x")
    assert replaced == []

    target = tmp_path / "out.txt"
    with model.open_to_write(str(target)) as handle:
        handle.write("first\n")
        assert not target.exists()  # staged beside target until clean close
    assert len(replaced) == 1 and target.read_text() == "first\n"

    # Existing permissions are preserved on overwrite, and a failed write keeps the previous file intact.
    target.chmod(0o600)
    with pytest.raises(UnicodeEncodeError), model.open_to_write(str(target)) as handle:
        handle.write("partial\n")
        handle.write("\udce9")
    assert target.read_text() == "first\n"
    assert (target.stat().st_mode & 0o777) == 0o600
    assert list(tmp_path.iterdir()) == [target]  # no leftover staged temp file

    with model.open_to_write(str(target)) as handle:
        handle.write("second\n")
    assert target.read_text() == "second\n"
    assert (target.stat().st_mode & 0o777) == 0o600

    with pytest.raises(FileNotFoundError), model.open_to_write(""):
        pass


def test_a_log_is_added_to_only_when_it_is_a_regular_file_and_not_a_link(tmp_path):
    log = tmp_path / "plan.json.log"
    for _ in range(2):
        with model.open_to_append(str(log)) as handle:
            handle.write("line\n")
    assert log.read_text() == "line\nline\n"
    with pytest.raises(ValueError, match="null is not a regular file"):
        model.open_to_append(os.devnull)
    os.symlink(log, tmp_path / "link.log")
    with pytest.raises(OSError):
        model.open_to_append(str(tmp_path / "link.log"))
    assert log.read_text() == "line\nline\n"


@pytest.mark.parametrize("namespace", ["..", "team/..", "./team", "a/./b"])
def test_a_vault_namespace_or_address_has_no_dot_parts(namespace):

    assert not NAMESPACE.fullmatch(namespace) and not ADDRESS.fullmatch(
        f"https://vault.example.com/{namespace}"
    )
    assert NAMESPACE.fullmatch("team/.hidden/a..b") and ADDRESS.fullmatch(
        "https://vault.example.com:8200/v1.x"
    )
