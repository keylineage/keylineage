"""Which vendor tools are installed and logged in, asked so that no secret is ever printed."""

from __future__ import annotations

import json

import pytest

from keylineage import probe as probe_module
from keylineage.cli import main
from keylineage.rotate import datadog, http, langsmith
from keylineage.tools import NEEDS, TOOLS, check, report

TOKEN = "gho_PLANTEDTOKEN0123456789"


def machine(installed: dict[str, str], logged_in: dict[str, bytes]):
    """A stand-in for running tools: what each prints for its version, and for who it is logged in as."""
    asked: list[tuple[str, ...]] = []

    def run(argv):
        asked.append(tuple(argv))
        name = argv[0]
        if name not in installed:
            return 127, b"", "not found"
        tool = next(tool for tool in TOOLS if tool.name == name)
        if tuple(argv) == tool.version:
            return 0, installed[name].encode(), ""
        if name in logged_in:
            return 0, logged_in[name], ""
        return 1, b"", f"{name}: not logged in\n  run the login command\n"

    return run, asked


def test_each_tool_is_installed_or_not_and_logged_in_or_not_and_no_token_is_asked_for():
    run, asked = machine(
        {
            "git": "git version 2.50.1",
            "gh": "gh version 2.105.0 (2026-01-01)",
            "aws": "aws-cli/2.42.1 Python/3.15",
            "vault": "Vault v2.2.2",
            "databricks": "Databricks CLI v1.28.0",
            "az": "2.93.0",
        },
        {
            "gh": b"octo\n",
            "aws": b"arn:aws:iam::123456789012:user/op\n",
            "databricks": json.dumps({"userName": "op@example.com", "token": TOKEN}).encode(),
            "az": b"",
        },
    )
    text, able = report(run)

    assert text.splitlines()[0] == "keylineage tools: 4 of 11 ready"
    assert "  git        2.50.1     ready\n" in text
    assert "  gh         2.105.0    logged in as octo\n" in text
    assert "  aws        2.42.1     logged in as arn:aws:iam::123456789012:user/op\n" in text
    assert "  databricks 1.28.0     logged in as op@example.com\n" in text
    assert (
        "  vault      2.2.2      not logged in: vault: not logged in run the login command\n"
        in text
    )
    assert "  az         2.93.0     not logged in: not logged in (exit code 0)\n" in text
    assert "  glab       not installed: brew install glab\n" in text
    assert (
        "  gcloud     not installed: brew install --cask google-cloud-sdk\n             for: probe gcp-secrets, rotate gcp-service-account-key\n"
        in text
    )
    assert TOKEN not in text and able is False  # not every tool is ready
    # No command that could print a token: no `auth status`, no `--show-token`, and Vault's lookup asked for one field only.
    for argv in asked:
        assert "status" not in argv and "--show-token" not in argv
        assert "lookup-self" not in " ".join(argv) or "-field=display_name" in argv


def test_a_tap_to_trust_is_said_before_an_install_that_needs_it():
    run, _ = machine({}, {})
    text, _ = report(run)
    assert (
        "  vault      not installed: brew tap hashicorp/tap && brew install hashicorp/tap/vault (trusts the Homebrew tap hashicorp/tap)\n"
        in text
    )
    assert "(trusts the Homebrew tap databricks/tap)" in text


@pytest.mark.parametrize(("wanted", "installed", "logged_in", "able"), [
    ("probe vault-kv", {"vault": "Vault v2.2.2"}, {"vault": b"op"}, True),
    ("probe vault-kv", {"vault": "Vault v2.2.2"}, {}, False),
    ("probe vault-kv", {}, {}, False),
    ("repos list", {"gh": "gh version 2.1"}, {"gh": b"octo"}, True),
    ("repos fetch", {"git": "git version 2.50.1", "glab": "glab 1.2"}, {"glab": json.dumps({"username": "me"}).encode()}, True),
    ("repos list", {"gh": "gh version 2.1"}, {}, False),
    # Without git nothing can be cloned, whichever host's tool is logged in.
    ("repos fetch", {"glab": "glab 1.2"}, {"glab": json.dumps({"username": "me"}).encode()}, False),
    ("repos fetch", {"git": "git version 2.50.1"}, {}, False),
    # A kubernetes-sync plan names its own context: none selected does not stop it.
    ("rotate kubernetes-sync", {"kubectl": "Client Version: v1.34.1"}, {}, True),
    ("rotate kubernetes-sync", {}, {}, False),
])  # fmt: skip
def test_one_command_is_ready_when_what_it_needs_is(wanted, installed, logged_in, able):
    run, _ = machine(installed, logged_in)
    text, found = report(run, wanted)
    assert found is able and text.startswith(
        f"keylineage tools: {wanted}: " + ("ready" if able else "NOT ready")
    )
    assert len(
        [line for line in text.splitlines() if line.startswith("  ") and "for:" not in line]
    ) == len(NEEDS[wanted])


def test_a_version_that_cannot_be_asked_and_json_that_is_not_json():
    def run(argv):
        if argv[0] == "databricks" and "--version" in argv:
            return 0, b"Databricks CLI v1.28.0", ""
        if argv[0] == "databricks":
            return 0, b"not json", ""
        return 3, b"", ""

    assert check(next(t for t in TOOLS if t.name == "git"), run) == {
        "tool": "git",
        "installed": False,
        "version": "",
        "logged_in": True,
        "as": "",
        "said": "the version could not be asked (exit code 3)",
        "too_old": False,
    }
    assert check(next(t for t in TOOLS if t.name == "databricks"), run)["logged_in"] is False
    assert (
        check(next(t for t in TOOLS if t.name == "git"), lambda argv: (0, b"no version here", ""))[
            "version"
        ]
        == ""
    )


def test_the_tools_command_exits_one_only_when_a_command_it_was_asked_about_cannot_run(
    monkeypatch, capsys
):
    run, _ = machine({"vault": "Vault v2.2.2"}, {})
    monkeypatch.setattr(probe_module, "run_tool", run)
    assert main(["tools"]) == 0
    assert main(["tools", "--for", "probe vault-kv"]) == 1
    assert "NOT ready" in capsys.readouterr().out
    assert main(["tools", "--for", "nothing"]) == 1
    assert "is not a command that asks through a tool" in capsys.readouterr().err


def test_a_version_line_of_control_whitespace_is_no_version_and_no_crash():
    tool = next(t for t in TOOLS if t.name == "git")
    assert check(tool, lambda argv: (0, b"\x1c\n", ""))["version"] == ""


@pytest.mark.parametrize(("version", "ready"), [("curl 8.7.1 (x86_64-apple-darwin25.0)", True), ("curl 8.3.0 (x86_64-pc-linux-gnu)", True), ("curl 7.81.0 (x86_64-pc-linux-gnu)", False), ("curl 8.2 (x)", False)])  # fmt: skip
def test_a_tool_older_than_keylineage_can_use_is_not_ready_and_says_so(version, ready):
    # curl reads a vendor's admin key from the environment only from 8.3 (`--variable`): an older one fails at its first request.
    run, _ = machine({"curl": version}, {})
    text, able = report(run, "rotate openai-api-key", {"OPENAI_ADMIN_KEY": "set"})
    assert able is ready
    if not ready:
        shown = version.split()[1]
        # Homebrew's curl is keg-only: the hint puts it on PATH.
        assert (
            f'  curl       {shown:10} too old: 8.3 or later is needed: brew install curl && export PATH="$(brew --prefix curl)/bin:$PATH"\n'
            in text
        )


def test_a_version_that_cannot_be_read_is_not_ready_where_a_minimum_is_needed():
    run, _ = machine({"curl": "curl (a build that says no number)"}, {})
    text, able = report(run, "rotate openai-api-key", {"OPENAI_ADMIN_KEY": "set"})
    assert not able
    assert (
        "  curl       ?          its version could not be read: 8.3 or later is needed: brew install curl"
        in text
    )


def test_the_admin_key_curl_sends_must_be_set_and_its_value_is_never_shown(monkeypatch):
    run, _ = machine({"curl": "curl 8.7.1 (x)"}, {})
    text, able = report(run, "rotate openai-api-key", {})
    assert not able and text.splitlines()[0] == "keylineage tools: rotate openai-api-key: NOT ready"
    assert (
        '  OPENAI_ADMIN_KEY not set: read -rs OPENAI_ADMIN_KEY, then run OPENAI_ADMIN_KEY="$OPENAI_ADMIN_KEY" keylineage ...\n'
        in text
    )
    # Set and empty is not set: curl would send an empty key.
    assert not report(run, "rotate openai-api-key", {"OPENAI_ADMIN_KEY": ""})[1]
    monkeypatch.setenv("OPENAI_ADMIN_KEY", TOKEN)
    text, able = report(run, "rotate openai-api-key")
    assert able and "  OPENAI_ADMIN_KEY set\n" in text and TOKEN not in text
    # Only a command that needs it is told of it.
    assert "OPENAI_ADMIN_KEY" not in report(run)[0]


def test_langsmith_s_admin_key_is_asked_for_by_its_own_name(monkeypatch):
    run, _ = machine({"curl": "curl 8.7.1 (x)"}, {})
    # OpenAI's key set is not LangSmith's: each recipe asks for its own.
    text, able = report(run, "rotate langsmith-api-key", {"OPENAI_ADMIN_KEY": "set"})
    assert not able
    assert (
        '  LANGSMITH_ADMIN_KEY not set: read -rs LANGSMITH_ADMIN_KEY, then run LANGSMITH_ADMIN_KEY="$LANGSMITH_ADMIN_KEY" keylineage ...\n'
        in text
    )
    assert not report(run, "rotate langsmith-api-key", {"LANGSMITH_ADMIN_KEY": ""})[1]
    text, able = report(run, "rotate langsmith-api-key", {"LANGSMITH_ADMIN_KEY": TOKEN})
    assert able and "  LANGSMITH_ADMIN_KEY set\n" in text and TOKEN not in text
    # Every region's vendor reads the one variable the recipe asks for.
    assert {http.VENDORS[v].variable for v in langsmith.REGIONS.values()} == {"LANGSMITH_ADMIN_KEY"}


def test_datadog_s_two_keys_are_each_asked_for_by_name(monkeypatch):
    run, _ = machine({"curl": "curl 8.7.1 (x)"}, {})
    both = {"DATADOG_ADMIN_API_KEY": TOKEN, "DATADOG_ADMIN_APP_KEY": TOKEN}
    text, able = report(run, "rotate datadog-api-key", both)
    assert (
        able and "  DATADOG_ADMIN_API_KEY set\n" in text and "  DATADOG_ADMIN_APP_KEY set\n" in text
    )
    assert TOKEN not in text
    # Either one missing or empty is not ready, and the message names the one.
    for missing in both:
        text, able = report(run, "rotate datadog-api-key", both | {missing: ""})
        assert not able
        assert (
            f'  {missing} not set: read -rs {missing}, then run {missing}="${missing}" keylineage ...\n'
            in text
        )
    # Every site's vendor reads the same two variables.
    assert {http.VENDORS[v].keys for v in datadog.SITES.values()} == {
        (
            ("DATADOG_ADMIN_API_KEY", "DD-API-KEY: {{DATADOG_ADMIN_API_KEY}}"),
            ("DATADOG_ADMIN_APP_KEY", "DD-APPLICATION-KEY: {{DATADOG_ADMIN_APP_KEY}}"),
        )
    }
