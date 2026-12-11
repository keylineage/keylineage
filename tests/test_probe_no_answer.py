"""A request a tool never answered (it timed out) is a problem of the probe, never a refusal by the login."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from keylineage.aws_probe import probe_aws
from keylineage.azure_probe import probe_azure
from keylineage.gcp_probe import probe_gcp
from keylineage.github_probe import probe_github
from keylineage.probe import probe_scopes
from keylineage.vault_probe import probe_vault

TIMEOUT = (124, b"", "no answer in time")
SUBSCRIPTION = "00000000-0000-0000-0000-000000000001"


class Moment:
    def __init__(self) -> None:
        self.at = datetime(2026, 11, 27, 12, 0, 0, tzinfo=UTC)

    def now(self) -> datetime:
        self.at += timedelta(seconds=1)
        return self.at

    def sleep(self, seconds: float) -> None:
        self.at += timedelta(seconds=seconds)


def runner(*known: tuple[str, tuple[int, bytes, str]]):
    """Answers a command holding a known word as given; every other command times out."""

    def run(argv):
        for word, answer in known:
            if word in argv:
                return answer
        return TIMEOUT

    return run


def _aws():
    run = runner(("sts", (0, b'"arn:aws:iam::123456789012:user/x"', "")))
    return probe_aws("default", ["us-east-1"], run, Moment().now, Moment().sleep, 0)


def _azure():
    run = runner(("account", (0, json.dumps({"id": SUBSCRIPTION, "user": "u"}).encode(), "")))
    return probe_azure(run, Moment().now, Moment().sleep, 0)


def _gcp():
    run = runner(
        ("project", (0, b"example-project\n", "")), ("account", (0, b"me@example.com\n", ""))
    )
    return probe_gcp("example-project", "", run, Moment().now, Moment().sleep, 0)


def _github():
    run = runner(("user", (0, b"octo\n", "")))
    return probe_github("github.com", ["acme/api"], run, Moment().now, Moment().sleep, 0)


def _vault():
    run = runner(("auth/token/lookup-self", (0, b"operator", "")))
    return probe_vault("default", run, Moment().now, Moment().sleep, ["secret"], 0)


def _databricks():
    profiles = {
        "profiles": [
            {
                "name": "ops",
                "host": "https://example-ws.cloud.databricks.com",
                "workspace_id": "1",
                "default": True,
            }
        ]
    }
    run = runner(
        ("profiles", (0, json.dumps(profiles).encode(), "")),
        ("current-user", (0, b'{"userName": "me@example.com"}', "")),
        ("list-scopes", (0, b'{"scopes": [{"name": "app"}]}', "")),
    )
    return probe_scopes("w", run, Moment().now, Moment().sleep, 0)


def _outcomes(document: dict) -> list[str]:
    found: list[str] = []

    def walk(item: object) -> None:
        if isinstance(item, dict):
            found.extend(
                str(item["outcome"]) for key in ("outcome",) if key in item and "exit_code" in item
            )
            for value in item.values():
                walk(value)
        elif isinstance(item, list):
            for value in item:
                walk(value)

    walk(document)
    return found


@pytest.mark.parametrize(
    "make", [_aws, _azure, _gcp, _github, _vault, _databricks], ids=lambda f: f.__name__[1:]
)
def test_a_listing_that_timed_out_is_a_problem_and_not_a_refusal(make):
    document = make()

    assert document["complete"] is False
    assert any("no answer in time" in problem for problem in document["problems"])
    assert document["problems"] == list(dict.fromkeys(document["problems"]))
    outcomes = _outcomes(document)
    assert "not-listed" not in outcomes and "not-readable" not in outcomes


def _azure_two():
    vaults = json.dumps([{"name": "prod-kv"}]).encode()
    run = runner(
        ("account", (0, json.dumps({"id": SUBSCRIPTION, "user": "u"}).encode(), "")),
        ("--resource-type", (0, vaults, "")),
    )
    return probe_azure(run, Moment().now, Moment().sleep, 0)


def _gcp_two():
    run = runner(
        ("project", (0, b"example-project\n", "")), ("account", (0, b"me@example.com\n", ""))
    )
    return probe_gcp("example-project", ["us-east1"], run, Moment().now, Moment().sleep, 0)


def _vault_two():
    run = runner(("auth/token/lookup-self", (0, b"operator", "")))
    return probe_vault("default", run, Moment().now, Moment().sleep, ["secret", "kv"], 0)


def _databricks_two():
    profiles = {
        "profiles": [
            {
                "name": "ops",
                "host": "https://example-ws.cloud.databricks.com",
                "workspace_id": "1",
                "default": True,
            }
        ]
    }
    run = runner(
        ("profiles", (0, json.dumps(profiles).encode(), "")),
        ("current-user", (0, b'{"userName": "me@example.com"}', "")),
        ("list-scopes", (0, b'{"scopes": [{"name": "app"}, {"name": "ops"}]}', "")),
    )
    return probe_scopes("w", run, Moment().now, Moment().sleep, 0)


@pytest.mark.parametrize(
    "make", [_azure_two, _gcp_two, _vault_two, _databricks_two], ids=lambda f: f.__name__[1:]
)
def test_two_requests_that_timed_out_give_one_problem(make):
    document = make()

    assert document["complete"] is False
    assert len([p for p in document["problems"] if "gave no answer in time" in p]) == 1
    assert len([o for o in _outcomes(document) if o == "not-asked"]) >= 2
