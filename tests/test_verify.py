"""Whether the copies of one credential hold the same value: keyed digests made where the value is piped, and compared."""

from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from keylineage import verify
from keylineage.cli import main

VALUE = "PLANTED-VALUE-7f3a"
KEY = bytes(range(32))


def no_history(options: verify.Options) -> str:
    """The aws profile keeps no history of the tool's answers."""
    return ""


@pytest.fixture
def tools(tmp_path: Path, monkeypatch) -> Path:
    """Stand-in store tools, each printing the value as its real one does: `TOOL.out` is what it prints, `TOOL.code` its exit code."""
    programs = tmp_path / "bin"
    programs.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    for name in ("aws", "az", "databricks", "vault", "gcloud", "slow"):
        program = programs / name
        program.write_text(
            f"#!{sys.executable}\nimport json, os, sys, time\n"
            f"state = {str(state)!r}\n"
            "name = os.path.basename(sys.argv[0])\n"
            "open(os.path.join(state, name + '.argv'), 'w').write(json.dumps(sys.argv[1:]))\n"
            "open(os.path.join(state, name + '.env'), 'w').write(json.dumps(sorted(os.environ)))\n"
            "if name == 'slow':\n    time.sleep(5)\n"
            "out = os.path.join(state, name + '.' + (sys.argv[1] if len(sys.argv) > 1 else '') + '.out')\n"
            "out = out if os.path.exists(out) else os.path.join(state, name + '.out')\n"
            "sys.stdout.buffer.write(open(out, 'rb').read() if os.path.exists(out) else b'')\n"
            "err = os.path.join(state, name + '.err')\n"
            "sys.stderr.write(open(err).read() if os.path.exists(err) else '')\n"
            "code = os.path.join(state, name + '.code')\n"
            "sys.exit(int(open(code).read()) if os.path.exists(code) else 0)\n"
        )
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    (state / "aws.out").write_text(VALUE + "\n")
    # `configure get`: no setting is set, as the real tool says when it prints nothing.
    (state / "aws.configure.out").write_text("")
    (state / "aws.secretsmanager.out").write_text(json.dumps(VALUE) + "\n")
    (state / "az.out").write_text(VALUE + "\r\n")
    (state / "databricks.out").write_text(
        json.dumps({"key": "k", "value": base64.b64encode(VALUE.encode()).decode()})
    )
    (state / "vault.out").write_text(
        json.dumps({"data": {"data": {"api_key": VALUE}, "metadata": {"version": 3}}})
    )
    (state / "gcloud.out").write_text(VALUE)
    return state


def digest(entry: str, options: verify.Options | None = None) -> tuple[str, str]:
    read = verify.how_to_read(entry, options or verify.Options())
    assert isinstance(read, verify.Read), read
    return verify.run_pair(read, KEY)


def test_each_store_s_copy_of_one_value_has_one_digest_however_its_tool_prints_it(tools):
    found = {
        entry: digest(
            entry, verify.Options(databricks_profiles={"dbc-1.cloud.databricks.com": "ws"})
        )
        for entry in (
            "aws-sm:app/openai",
            "aws-ssm:/app/openai",
            "azure-kv:kv-prod/openai",
            "databricks:[dbc-1.cloud.databricks.com]ml/OPENAI",
            "databricks:ml/OPENAI",
            "vault:[secret]app/openai",
            "vault:[secret]app/openai#api_key",
            "gcp-sm:example-project/openai",
            "gcp-sm:openai",
        )
    }
    assert {why for _, why in found.values()} == {""}
    assert len({value for value, _ in found.values()}) == 1
    (only,) = {value for value, _ in found.values()}
    assert verify.DIGEST.fullmatch(only) and VALUE not in only
    # A Vault KV version 1 secret, whose fields are not under data.data, is the same value too.
    (tools / "vault.out").write_text(json.dumps({"data": {"api_key": VALUE}}))
    assert digest("vault:[secret]app/openai")[0] == only
    # Under another key, the same value has another digest: a digest says nothing of the value without its key.
    read = verify.how_to_read("aws-sm:app/openai", verify.Options())
    assert verify.run_pair(read, bytes(32))[0] != only  # type: ignore[arg-type]


def test_the_key_is_given_to_the_digest_alone_and_on_no_command_line(tools, monkeypatch):
    started: list[tuple[list[str], dict[str, str]]] = []
    real = subprocess.Popen

    def watched(argv, **options):
        started.append((list(argv), dict(options.get("env") or {})))
        return real(argv, **options)

    monkeypatch.setattr(verify.subprocess, "Popen", watched)
    monkeypatch.setenv("KEYLINEAGE_HMAC_KEY", "inherited")
    assert digest("aws-sm:app/openai")[1] == ""
    (tool_argv, tool_env), (hasher_argv, hasher_env) = started
    assert all(KEY.hex() not in word for word in tool_argv + hasher_argv)
    assert "KEYLINEAGE_HMAC_KEY" not in tool_env and hasher_env["KEYLINEAGE_HMAC_KEY"] == KEY.hex()
    assert "KEYLINEAGE_HMAC_KEY" not in json.loads((tools / "aws.env").read_text())
    assert hasher_argv[:3] == [sys.executable, "-I", "-c"]


@pytest.mark.parametrize(
    ("entry", "options", "why"),
    [
        ("gh-secret:app:OPENAI", verify.Options(), "GitHub never gives a secret's value back"),
        ("aws-ssm:-x", verify.Options(), "not a parameter's plain name"),
        ("aws-ssm:has space", verify.Options(), "not a parameter's plain name"),
        ("aws-sm:file:///etc/passwd", verify.Options(), "not a secret's plain id"),
        ("azure-kv:kv/bad name", verify.Options(), "not a vault and a secret named plainly"),
        ("databricks:bad scope/k", verify.Options(), "not a scope and a key named plainly"),
        (
            "databricks:[dbc-1.cloud.databricks.com]ml/K",
            verify.Options(),
            "name the profile that asks dbc-1.cloud.databricks.com: --databricks-profile HOST=PROFILE",
        ),
        (
            "vault:secret/app",
            verify.Options(),
            "not a mount and a key named plainly (vault:[MOUNT]KEY or vault:[MOUNT]KEY#FIELD)",
        ),
        (
            "vault:[secret]../up",
            verify.Options(),
            "not a mount and a key named plainly (vault:[MOUNT]KEY or vault:[MOUNT]KEY#FIELD)",
        ),
        (
            "vault:[secret]a/..",
            verify.Options(),
            "not a mount and a key named plainly (vault:[MOUNT]KEY or vault:[MOUNT]KEY#FIELD)",
        ),
        (
            "vault:[secret]-a",
            verify.Options(),
            "not a mount and a key named plainly (vault:[MOUNT]KEY or vault:[MOUNT]KEY#FIELD)",
        ),
        (
            "gcp-sm:Bad_Project/s",
            verify.Options(),
            "not a project and a secret named plainly (gcp-sm:PROJECT/NAME; a regional secret is not compared)",
        ),
        (
            "gcp-sm:p@us-east1/s",
            verify.Options(),
            "not a project and a secret named plainly (gcp-sm:PROJECT/NAME; a regional secret is not compared)",
        ),
        ("external:x", verify.Options(), "a store keylineage does not read values from"),
    ],
)
def test_an_entry_that_cannot_be_read_plainly_is_not_compared_and_says_why(entry, options, why):
    assert verify.how_to_read(entry, options) == why


def test_each_command_names_the_copy_and_where_to_ask_and_nothing_else():
    options = verify.Options("prod", "eu-west-1", {"dbc-1.cloud.databricks.com": "ws"})
    commands = {
        entry: verify.how_to_read(entry, options).command
        for entry in (
            "aws-sm:app/k",
            "aws-ssm:/app/k",
            "databricks:[dbc-1.cloud.databricks.com]ml/K",
            "vault:[kv]a/b#f",
            "gcp-sm:p-123456/s",
        )
    }  # type: ignore[union-attr]
    assert commands == {
        "aws-sm:app/k": (
            "aws",
            "secretsmanager",
            "get-secret-value",
            "--secret-id",
            "app/k",
            "--query",
            "SecretString",
            "--output",
            "json",
            "--profile",
            "prod",
            "--region",
            "eu-west-1",
        ),
        "aws-ssm:/app/k": (
            "aws",
            "ssm",
            "get-parameter",
            "--name",
            "/app/k",
            "--with-decryption",
            "--query",
            "Parameter.Value",
            "--output",
            "text",
            "--profile",
            "prod",
            "--region",
            "eu-west-1",
        ),
        "databricks:[dbc-1.cloud.databricks.com]ml/K": (
            "databricks",
            "secrets",
            "get-secret",
            "ml",
            "K",
            "--output",
            "json",
            "--profile",
            "ws",
        ),
        "vault:[kv]a/b#f": ("vault", "kv", "get", "-mount=kv", "-format=json", "--", "a/b"),
        "gcp-sm:p-123456/s": (
            "gcloud",
            "secrets",
            "versions",
            "access",
            "latest",
            "--secret=s",
            "--project=p-123456",
        ),
    }


@pytest.mark.parametrize(
    ("tool", "out", "entry", "why"),
    [
        (
            "vault",
            json.dumps({"data": {"data": {"a": "1", "b": "2"}, "metadata": {}}}),
            "vault:[secret]app/x",
            "a Vault secret of several fields: name the field (vault:[MOUNT]KEY#FIELD)",
        ),
        (
            "vault",
            json.dumps({"data": {"data": {"a": 1}, "metadata": {}}}),
            "vault:[secret]app/x",
            "the tool's reply is not as expected",
        ),
        (
            "vault",
            json.dumps({"data": {"data": {"a": "1"}, "metadata": {}}}),
            "vault:[secret]app/x#missing",
            "the tool's reply is not as expected",
        ),
        ("vault", "not json", "vault:[secret]app/x", "the tool's reply is not as expected"),
        # KV v2's latest version deleted (`data: null` beside its metadata), and a secret of no fields: neither has several.
        (
            "vault",
            json.dumps(
                {"data": {"data": None, "metadata": {"deletion_time": "2026-11-01T00:00:00Z"}}}
            ),
            "vault:[secret]app/x",
            "the latest version is deleted or destroyed: not compared",
        ),
        (
            "vault",
            json.dumps({"data": {"data": {}, "metadata": {}}}),
            "vault:[secret]app/x",
            "the value is empty",
        ),
        ("vault", json.dumps({"data": {}}), "vault:[secret]app/x", "the value is empty"),
        (
            "databricks",
            json.dumps({"value": "not base64!"}),
            "databricks:ml/K",
            "the tool's reply is not as expected",
        ),
        ("aws.secretsmanager", '""\n', "aws-sm:app/k", "the value is empty"),
        # A binary secret's SecretString is null: never the text `None`, which two different binary secrets would share.
        (
            "aws.secretsmanager",
            "null\n",
            "aws-sm:app/k",
            "a binary secret (SecretBinary): not compared",
        ),
        ("aws", "\n", "aws-ssm:/app/k", "the value is empty"),
        ("gcloud", "", "gcp-sm:s", "the value is empty"),
    ],
)
def test_a_reply_that_holds_no_one_value_is_not_compared(tools, tool, out, entry, why):
    (tools / f"{tool}.out").write_text(out)
    assert digest(entry) == ("", why)


def test_a_value_larger_than_one_holds_is_not_compared_even_when_its_tool_fails_on_the_broken_pipe(
    tools, monkeypatch
):
    monkeypatch.setattr(verify, "HASHER", verify.HASHER.replace(str(verify.MAX_VALUE_BYTES), "8"))
    assert digest("gcp-sm:s") == ("", verify.HASHER_SAYS[3])
    (tools / "gcloud.code").write_text("141")  # what a tool's shell says when its pipe broke
    assert digest("gcp-sm:s") == ("", verify.HASHER_SAYS[3])


def test_a_tool_that_fails_or_cannot_run_or_does_not_answer_is_said_so(tools, monkeypatch):
    (tools / "aws.code").write_text("255")
    (tools / "aws.err").write_text(
        "An error occurred (AccessDeniedException)\n  token=abc123 was refused\n"
    )
    # The first line only, scrubbed: what follows it, a trace or a value, is never shown.
    assert digest("aws-sm:app/k") == ("", "aws failed (An error occurred (AccessDeniedException))")
    (tools / "aws.err").write_text("\n  refused: token=abc123\n")
    assert digest("aws-sm:app/k") == ("", "aws failed (refused: token=…)")
    (tools / "aws.err").write_text("")
    assert digest("aws-sm:app/k") == ("", "aws failed (exit code 255)")
    read = verify.Read("x", ("no-such-tool-here",), "raw")
    assert verify.run_pair(read, KEY)[1].startswith("no-such-tool-here could not be run: ")
    monkeypatch.setattr(verify, "TIMEOUT_SECONDS", 0.5)
    assert verify.run_pair(verify.Read("x", ("slow",), "raw"), KEY) == (
        "",
        "no answer in 0.5 seconds",
    )
    monkeypatch.setattr(verify, "TIMEOUT_SECONDS", 60)
    monkeypatch.setattr(verify, "HASHER", "import sys; sys.stdin.buffer.read(); sys.exit(1)")
    assert digest("gcp-sm:s") == ("", "the digest could not be made")


def run_with(digests: dict[str, str]):
    def run(read: verify.Read, key: bytes) -> tuple[str, str]:
        found = digests[read.entry]
        return (found, "") if verify.DIGEST.fullmatch(found) else ("", found)

    return run


def test_copies_are_said_the_same_or_grouped_by_the_value_each_holds():
    same, other = "a" * 64 + " " + "c" * 64, "b" * 64 + " " + "d" * 64
    stated = [
        ("one", "aws-sm:a", 1),
        ("one", "azure-kv:kv-1/a", 2),
        ("two", "aws-sm:b", 3),
        ("two", "azure-kv:kv-1/b", 4),
        ("two", "gcp-sm:b", 5),
    ]
    text, code = verify.verify(
        stated,
        verify.Options(),
        run_with(
            {
                "aws-sm:a": same,
                "azure-kv:kv-1/a": same,
                "aws-sm:b": same,
                "azure-kv:kv-1/b": other,
                "gcp-sm:b": other,
            }
        ),
        KEY,
        kept=no_history,
    )
    assert (text, code) == (
        "one: 2 copies hold the same value\ntwo: the copies hold 2 different values\n  value 1: azure-kv:kv-1/b, gcp-sm:b\n  value 2: aws-sm:b\n",
        1,
    )
    text, code = verify.verify(
        [*stated[:2], ("three", "aws-sm:c", 6), ("three", "gh-secret:r:C", 7)],
        verify.Options(),
        run_with(
            {"aws-sm:a": same, "azure-kv:kv-1/a": "aws failed (exit code 1)", "aws-sm:c": same}
        ),
        kept=no_history,
    )
    assert (text, code) == (
        "one: fewer than two copies could be compared\n  not compared: azure-kv:kv-1/a: aws failed (exit code 1)\n"
        "three: fewer than two copies could be compared\n  not compared: gh-secret:r:C: GitHub never gives a secret's value back\n",
        3,
    )
    text, code = verify.verify(
        [*stated[:2], ("one", "gh-secret:r:A", 8)],
        verify.Options(),
        run_with({"aws-sm:a": same, "azure-kv:kv-1/a": same}),
        kept=no_history,
    )
    assert (text, code) == (
        "one: 2 copies hold the same value; 1 not compared\n  not compared: gh-secret:r:A: GitHub never gives a secret's value back\n",
        3,
    )


def test_the_command_prints_what_it_would_run_and_reads_only_when_asked(tools, tmp_path, capsys):
    statement = tmp_path / "copies.toml"
    statement.write_text(
        '[copies]\nopenai = ["aws-sm:app/openai", "azure-kv:kv-prod/openai", "gh-secret:app:OPENAI"]\nother = ["aws-sm:x", "gcp-sm:x"]\n'
    )
    assert main(["copies", "verify", "--copies", str(statement), "--label", "openai"]) == 0
    printed = capsys.readouterr().out
    assert printed.startswith(
        "openai  aws-sm:app/openai\n    aws secretsmanager get-secret-value --secret-id app/openai --query SecretString --output json  | digest (json-string)\n"
    )
    assert (
        "  gh-secret:app:OPENAI\n    not compared: GitHub never gives a secret's value back\n"
        in printed
        and "other" not in printed
    )
    assert printed.endswith(
        "Nothing was read. Give --read-values to compare: each value goes from its store's tool to a digest, and not through keylineage.\n"
    )
    assert not (tools / "aws.argv").exists()
    assert (
        main(["copies", "verify", "--copies", str(statement), "--label", "openai", "--read-values"])
        == 3
    )
    out, err = capsys.readouterr()
    assert (
        out.startswith("openai: 2 copies hold the same value; 1 not compared\n")
        and VALUE not in out + err
    )
    assert "Secrets Manager's last-retrieved date becomes today" in err
    vault = tmp_path / "vault.toml"
    vault.write_text('[copies]\nv = ["vault:[secret]a#api_key", "vault:[secret]b"]\n')
    assert main(["copies", "verify", "--copies", str(vault)]) == 0
    assert "  | digest (vault, field api_key)\n" in capsys.readouterr().out
    workspace = tmp_path / "workspace.toml"
    workspace.write_text(
        '[copies]\nd = ["databricks:[dbc-1.cloud.databricks.com]ml/K", "databricks:etl/k"]\n'
    )
    assert (
        main(
            [
                "copies",
                "verify",
                "--copies",
                str(workspace),
                "--databricks-profile",
                "dbc-1.cloud.databricks.com=ws@example.com",
            ]
        )
        == 0
    )
    assert (
        "databricks secrets get-secret ml K --output json --profile ws@example.com  | digest (databricks)"
        in capsys.readouterr().out
    )


@pytest.mark.parametrize(
    ("argv", "said"),
    [
        (["--aws-profile", "a b"], "--aws-profile must be a plain name"),
        (["--aws-region=--x"], "--aws-region must be a plain name"),
        (["--databricks-profile", "no-equals"], "--databricks-profile is HOST=PROFILE"),
        (["--databricks-profile", "BAD HOST=p"], "--databricks-profile is HOST=PROFILE"),
        (["--databricks-profile", "h.example=bad profile"], "--databricks-profile is HOST=PROFILE"),
        (["--label", "nope"], "'nope' is not a credential the statement names"),
    ],
)
def test_options_that_are_not_plain_are_refused_before_anything_runs(tmp_path, capsys, argv, said):
    statement = tmp_path / "copies.toml"
    statement.write_text('[copies]\nopenai = ["aws-sm:a", "aws-sm:b"]\n')
    # 2, an error: never 1, which says the copies differ.
    assert main(["copies", "verify", "--copies", str(statement), *[f"{a}" for a in argv]]) == 2
    assert said in capsys.readouterr().err


def test_each_run_makes_a_key_of_its_own():
    keys: list[bytes] = []

    def run(read: verify.Read, key: bytes) -> tuple[str, str]:
        keys.append(key)
        return "a" * 64 + " " + "a" * 64, ""

    stated = [("one", "aws-sm:a", 1), ("one", "aws-sm:b", 2)]
    verify.verify(stated, verify.Options(), run, kept=no_history)
    verify.verify(stated, verify.Options(), run, kept=no_history)
    assert len(keys) == 4 and keys[0] == keys[1] and keys[2] == keys[3] and keys[0] != keys[2]
    assert len(keys[0]) == 32 and keys[0] != bytes(32)


def test_what_is_not_a_digest_is_not_taken_for_one(tools, monkeypatch):
    monkeypatch.setattr(
        verify, "HASHER", "import sys; sys.stdin.buffer.read(); print('not-a-digest')"
    )
    assert digest("gcp-sm:s") == ("", "the digest could not be made")


def test_copies_that_differ_only_in_white_space_at_their_ends_are_said_so(tools):
    (tools / "aws.secretsmanager.out").write_text(json.dumps(VALUE + "\n"))  # stored with a newline
    found = [digest(entry) for entry in ("aws-sm:app/openai", "azure-kv:kv-prod/openai")]
    assert (
        found[0][0].split()[0] != found[1][0].split()[0]
        and found[0][0].split()[1] == found[1][0].split()[1]
    )
    stated = [("openai", "aws-sm:app/openai", 1), ("openai", "azure-kv:kv-prod/openai", 2)]
    text, code = verify.verify(stated, verify.Options(), key=KEY)
    assert code == 1 and text.endswith(
        "  they differ only in white space at their ends: a newline stored with the value, most often, which a consumer then sends\n"
    )
    (tools / "aws.secretsmanager.out").write_text(json.dumps("other"))
    text, _ = verify.verify(stated, verify.Options(), key=KEY)
    assert "white space" not in text


def test_a_tool_s_trace_settings_are_not_given_it(tools, monkeypatch):
    for name in (
        "DATABRICKS_DEBUG_HEADERS",
        "AZURE_CORE_ENABLE_HTTP_LOGGER",
        "CLOUDSDK_CORE_LOG_HTTP",
        "AWS_TRACE",
        "OPENAI_ADMIN_KEY",  # a vendor's admin key, which only `rotate`'s curl is given
        "SSLKEYLOGFILE",  # aws and az would write the TLS session keys of the read that carries the value
    ):
        monkeypatch.setenv(name, "1")
    monkeypatch.setenv("KEPT_SETTING", "1")
    assert digest("aws-sm:app/openai")[1] == ""
    given = json.loads((tools / "aws.env").read_text())
    assert "KEPT_SETTING" in given and not any(
        name in given
        for name in (
            "DATABRICKS_DEBUG_HEADERS",
            "AZURE_CORE_ENABLE_HTTP_LOGGER",
            "CLOUDSDK_CORE_LOG_HTTP",
            "AWS_TRACE",
            "OPENAI_ADMIN_KEY",
            "SSLKEYLOGFILE",
        )
    )


def test_google_s_bytes_are_taken_as_they_are_and_databricks_is_asked_as_its_profile_says(
    tools, monkeypatch
):
    # gcloud prints a payload with no newline of its own: one that ends in a newline is not the same value without it.
    (tools / "gcloud.out").write_text(VALUE + "\n")
    assert digest("gcp-sm:s")[0].split()[0] != digest("aws-sm:app/openai")[0].split()[0]
    (tools / "gcloud.out").write_text(VALUE)
    assert digest("gcp-sm:s")[0] == digest("aws-sm:app/openai")[0]
    # A profile named: the shell's DATABRICKS_HOST and DATABRICKS_TOKEN would be taken over it, and are not given.
    for name in ("DATABRICKS_HOST", "DATABRICKS_TOKEN", "DATABRICKS_CONFIG_FILE"):
        monkeypatch.setenv(name, "x")
    assert (
        digest(
            "databricks:[dbc-1.cloud.databricks.com]ml/K",
            verify.Options(databricks_profiles={"dbc-1.cloud.databricks.com": "ws"}),
        )[1]
        == ""
    )
    given = json.loads((tools / "databricks.env").read_text())
    assert (
        "DATABRICKS_CONFIG_FILE" in given
        and "DATABRICKS_HOST" not in given
        and "DATABRICKS_TOKEN" not in given
    )
    assert digest("databricks:ml/K")[1] == "" and "DATABRICKS_HOST" in json.loads(
        (tools / "databricks.env").read_text()
    )


@pytest.mark.parametrize(
    ("entry", "mount"), [("vault:[team/kv]app/db", "team/kv"), ("vault:[kv.v2]app/db", "kv.v2")]
)
def test_a_nested_or_dotted_vault_mount_is_read_as_the_probe_lists_it(entry, mount):
    read = verify.how_to_read(entry, verify.Options("", "", {}))
    assert read.command[3:] == (f"-mount={mount}", "-format=json", "--", "app/db")  # type: ignore[union-attr]
    assert isinstance(
        verify.how_to_read("vault:[team/../kv]app/db", verify.Options("", "", {})), str
    )


def test_an_aws_copy_is_read_from_aws_s_own_endpoint(tools, monkeypatch):
    for name in ("AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SSM", "AWS_CA_BUNDLE"):
        monkeypatch.setenv(name, "https://127.0.0.1:9")
    assert digest("aws-ssm:/app/openai")[0]
    given = json.loads((tools / "aws.env").read_text())
    assert "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS" in given
    assert not {"AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SSM", "AWS_CA_BUNDLE"} & set(given)
    # Another store's tool is given its environment as it is.
    assert digest("azure-kv:kv-prod/openai")[0]
    assert "AWS_CA_BUNDLE" in json.loads((tools / "az.env").read_text())
