"""CloudTrail's secret reads: who read each Secrets Manager secret, joined to the graph, so a secret read at runtime is never called dead."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from conftest import write_tree

from keylineage import aws_probe, aws_reads, probes
from keylineage import probe as probe_module
from keylineage.audit import audit
from keylineage.cli import main
from keylineage.scan import scan, to_json

ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf"


def event(
    secret_id: object,
    *,
    who: str = "arn:aws:iam::123456789012:role/app",
    address: str = "10.0.0.5",
    time: str = "2026-11-29T20:00:00Z",
    error: str = "",
) -> dict:
    """One event as `lookup-events` gives it (the shape this account's own events had, 2026-11-29)."""
    detail: dict = {
        "eventTime": time,
        "eventName": "GetSecretValue",
        "requestParameters": {"secretId": secret_id},
        "responseElements": None,
        "userIdentity": {"type": "AssumedRole", "arn": who},
        "sourceIPAddress": address,
    }
    if error:
        detail["errorCode"] = error
    return {"EventId": "e", "EventName": "GetSecretValue", "CloudTrailEvent": json.dumps(detail)}


class Clock:
    def __init__(self) -> None:
        self.at = datetime(2026, 11, 29, 21, 0, tzinfo=UTC)
        self.slept: list[float] = []

    def now(self) -> datetime:
        self.at += timedelta(seconds=1)
        return self.at

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)


def runner(
    replies: dict[str, tuple[int, object, str]],
    who: tuple[int, object] = (0, "arn:aws:iam::123456789012:user/ci"),
):
    """A stand-in `aws`: CloudTrail's replies by region, kept in `asked`; and who the profile reaches, apart."""
    asked: list[tuple[str, ...]] = []

    def run(command):
        # The settings that would send the tool elsewhere (`http.AWS_PLACE_SETTINGS`): none is set.
        if "configure" in command:
            return 1, b"", ""
        if "sts" in command:
            code, said = who
            return code, (said if isinstance(said, bytes) else json.dumps(said).encode()), ""
        asked.append(tuple(command))
        region = command[command.index("--region") + 1] if "--region" in command else ""
        code, out, error = replies.get(region, (0, {"Events": []}, ""))
        return code, (out if isinstance(out, bytes) else json.dumps(out).encode()), error

    return run, asked


def test_each_secret_read_is_counted_with_who_read_it_from_where_and_when():
    run, asked = runner({"us-east-1": (0, {"Events": [
        event("prod/db"), event("prod/db", time="2026-11-28T08:00:00Z"), event("prod/db", who="arn:aws:iam::123456789012:user/ci", address="10.0.0.9", time="2026-11-29T20:30:00Z"),
        event(ARN), event("prod/gone", error="ResourceNotFoundException"), event("has space"), event(None), {"CloudTrailEvent": "not json"}, {"no": "event"}, "x",
        {"CloudTrailEvent": json.dumps({"requestParameters": {"secretId": "no-time"}})},
    ]}, "")})  # fmt: skip
    clock = Clock()
    document = aws_reads.probe_reads(
        "default",
        ["us-east-1", "eu-west-1", "us-east-1"],
        run,
        clock.now,
        clock.sleep,
        30,
        500,
        0.5,
    )
    assert [s["secret_id"] for s in document["secrets"]] == [ARN, "no-time", "prod/db"]
    db = document["secrets"][2]
    assert (db["reads"], db["first"], db["last"]) == (
        3,
        "2026-11-28T08:00:00Z",
        "2026-11-29T20:30:00Z",
    )
    assert db["readers"] == [
        {
            "name": "arn:aws:iam::123456789012:role/app",
            "address": "10.0.0.5",
            "reads": 2,
            "last": "2026-11-29T20:00:00Z",
        },
        {
            "name": "arn:aws:iam::123456789012:user/ci",
            "address": "10.0.0.9",
            "reads": 1,
            "last": "2026-11-29T20:30:00Z",
        },
    ]
    assert (
        document["secrets"][1]["readers"] == [{"name": "", "address": "", "reads": 1, "last": ""}]
        and document["secrets"][1]["first"] == ""
    )
    # A region given twice is asked once, with a pause between regions; the start is `days` back from now.
    assert [command[command.index("--region") + 1] for command in asked] == [
        "us-east-1",
        "eu-west-1",
    ] and clock.slept == [0.5]
    assert asked[0] == (
        "aws",
        "cloudtrail",
        "lookup-events",
        "--profile",
        "default",
        "--region",
        "us-east-1",
        "--lookup-attributes",
        "AttributeKey=EventName,AttributeValue=GetSecretValue",
        "--start-time",
        "2026-10-30T21:00:01Z",
        "--no-paginate",
        "--max-results",
        "50",
        "--output",
        "json",
    )
    (east, _) = document["regions"]
    assert (east["outcome"], east["events"], east["events_not_read"]) == ("listed", 11, 5)
    assert (
        document["problems"] == ["us-east-1: 5 events name no secret plainly, and were not read"]
        and document["complete"] is False
    )
    assert aws_reads.summary(document).startswith(
        "profile default (aws-secret-reads), the last 30 days: 5 reads of 3 secrets\n  problem: us-east-1: 5 events"
    )


def test_a_region_refused_throttled_or_cut_short_is_recorded_and_throttling_stops_the_rest():
    run, _ = runner(
        {
            "us-east-1": (254, {}, "An error occurred (AccessDeniedException)"),
            "eu-west-1": (0, b"not json", ""),
        }
    )
    document = aws_reads.probe_reads(
        "default", ["us-east-1", "eu-west-1"], run, Clock().now, Clock().sleep
    )
    assert [(r["outcome"], r["said"]) for r in document["regions"]] == [
        ("not-listed", "An error occurred (AccessDeniedException)"),
        ("not-listed", "the tool's reply is not a list of events"),
    ]
    assert document["complete"] is False and document["problems"] == []
    run, asked = runner(
        {"us-east-1": (254, {}, "An error occurred (ThrottlingException): Rate exceeded")}
    )
    document = aws_reads.probe_reads(
        "default", ["us-east-1", "eu-west-1"], run, Clock().now, Clock().sleep
    )
    assert [r["outcome"] for r in document["regions"]] == ["not-listed", "not-asked"] and len(
        asked
    ) == 1
    assert document["regions"][1]["said"] == "not asked: AWS said to slow down"
    run, _ = runner({"us-east-1": (0, {"Events": [event("a")], "NextToken": "t"}, "")})
    document = aws_reads.probe_reads(
        "default", ["us-east-1"], run, Clock().now, Clock().sleep, max_events=1
    )
    assert document["problems"] == ["us-east-1: more than 1 events; the rest were not read"]
    run, _ = runner({"us-east-1": (1, {}, "")})
    assert (
        aws_reads.probe_reads("default", ["us-east-1"], run, Clock().now, Clock().sleep)["regions"][
            0
        ]["said"]
        == "exit code 1"
    )


def test_the_default_max_events_can_be_read_inside_the_tool_timeout():
    # 50 events a page, about two pages a second.
    assert aws_reads.DEFAULT_MAX_EVENTS / 50 / 2 < aws_reads.TOOL_TIMEOUT_SECONDS / 2


def test_a_region_whose_read_timed_out_says_why_and_the_probe_is_incomplete():
    run, _ = runner({"us-east-1": (124, {}, "no answer in time")})
    document = aws_reads.probe_reads("default", ["us-east-1"], run, Clock().now, Clock().sleep)
    record = document["regions"][0]
    assert record["outcome"] == "not-listed" and not document["complete"]
    assert "no answer in time" in record["said"] and "60 seconds" in record["said"]


def test_pages_are_fetched_with_next_token_and_later_timeout_keeps_earlier_events():
    pages = iter(
        [
            (0, {"Events": [event("prod/a"), event("prod/b")], "NextToken": "tok-1"}, ""),
            (0, {"Events": [], "NextToken": "tok-2"}, ""),  # sparse page with no matching events
            (124, b"", "no answer in time"),
        ]
    )
    asked: list[tuple[str, ...]] = []

    def run(command):
        if "sts" in command:
            return 0, b'"arn:aws:iam::123456789012:user/ci"', ""
        asked.append(tuple(command))
        code, out, err = next(pages)
        return code, (out if isinstance(out, bytes) else json.dumps(out).encode()), err

    clock = Clock()
    document = aws_reads.probe_reads(
        "default", ["us-east-1"], run, clock.now, clock.sleep, max_events=60, pause_seconds=0.25
    )
    assert [s["secret_id"] for s in document["secrets"]] == ["prod/a", "prod/b"]
    record = document["regions"][0]
    assert record["outcome"] == "listed" and record["events"] == 2
    assert "no answer in time" in record["said"] and "60 seconds" in record["said"]
    assert document["complete"] is False
    assert document["problems"] == [
        "us-east-1: stopped after 2 events (no answer in time (page timed out after 60 seconds)); the rest were not read"
    ]
    assert len(asked) == 3 and clock.slept == [0.25, 0.25]
    assert "--next-token=tok-1" in asked[1] and "--next-token=tok-2" in asked[2]
    assert "--max-results" in asked[0] and asked[0][asked[0].index("--max-results") + 1] == "50"


def test_later_page_errors_bad_tokens_and_exact_or_overflow_max_events():
    # Bad JSON on page 2 keeps page 1 events.
    seq = iter(
        [
            (0, {"Events": [event("prod/a")], "NextToken": "t1"}, ""),
            (0, b"not json", ""),
        ]
    )

    def run_seq(command):
        if "sts" in command:
            return 0, b'""', ""
        code, out, err = next(seq)
        return code, (out if isinstance(out, bytes) else json.dumps(out).encode()), err

    doc = aws_reads.probe_reads("default", ["us-east-1"], run_seq, Clock().now, Clock().sleep)
    assert [s["secret_id"] for s in doc["secrets"]] == ["prod/a"]
    assert doc["regions"][0]["outcome"] == "listed" and not doc["complete"]
    assert "not a list of events" in doc["problems"][0]

    # Exact fit (len == max_events, no NextToken) is complete; overflow truncates and records problem.
    run_exact, _ = runner({"us-east-1": (0, {"Events": [event("prod/a"), event("prod/b")]}, "")})
    exact = aws_reads.probe_reads(
        "default", ["us-east-1"], run_exact, Clock().now, Clock().sleep, max_events=2
    )
    assert exact["complete"] is True and exact["regions"][0]["events"] == 2

    overflow = aws_reads.probe_reads(
        "default", ["us-east-1"], run_exact, Clock().now, Clock().sleep, max_events=1
    )
    assert overflow["complete"] is False and overflow["regions"][0]["events"] == 1
    assert overflow["problems"] == ["us-east-1: more than 1 events; the rest were not read"]

    # Unusable or repeated NextToken stops cleanly and keeps earlier events.
    for bad_token in (123, "bad\ntoken", "t1"):
        token_seq = iter(
            [
                (0, {"Events": [event("prod/a")], "NextToken": "t1"}, ""),
                (0, {"Events": [event("prod/b")], "NextToken": bad_token}, ""),
            ]
        )

        def run_tok(command, it=token_seq):
            if "sts" in command:
                return 0, b'""', ""
            code, out, err = next(it)
            return code, json.dumps(out).encode(), err

        bad_doc = aws_reads.probe_reads(
            "default", ["us-east-1"], run_tok, Clock().now, Clock().sleep
        )
        assert [s["secret_id"] for s in bad_doc["secrets"]] == ["prod/a", "prod/b"]
        assert bad_doc["complete"] is False and "unusable NextToken" in bad_doc["problems"][0]


def test_a_reply_too_large_is_not_read(monkeypatch):
    monkeypatch.setattr(aws_reads, "MAX_OUTPUT_BYTES", 10)
    run, _ = runner({"us-east-1": (0, {"Events": [event("a")]}, "")})
    assert (
        aws_reads.probe_reads("default", ["us-east-1"], run, Clock().now, Clock().sleep)["regions"][
            0
        ]["outcome"]
        == "not-listed"
    )


@pytest.mark.parametrize(
    ("profile", "regions", "days", "said"),
    [
        ("a b", ["us-east-1"], 1, "profile"),
        ("default", [], 1, "regions"),
        ("default", ["nowhere"], 1, "regions"),
        ("default", ["us-east-1"], 91, "days"),
    ],
)
def test_what_is_asked_is_checked_before_anything_runs(profile, regions, days, said):
    run, asked = runner({})
    with pytest.raises(ValueError, match=said):
        aws_reads.probe_reads(profile, regions, run, Clock().now, Clock().sleep, days)
    assert asked == []


def test_the_readers_kept_are_bounded_and_the_count_is_of_all(monkeypatch):
    monkeypatch.setattr(aws_reads, "MAX_READERS", 1)
    run, _ = runner(
        {"us-east-1": (0, {"Events": [event("a", who="r1"), event("a", who="r2")]}, "")}
    )
    (secret,) = aws_reads.probe_reads("default", ["us-east-1"], run, Clock().now, Clock().sleep)[
        "secrets"
    ]
    assert secret["reads"] == 2 and [r["name"] for r in secret["readers"]] == ["r1"]


def test_a_record_is_read_back_and_checked(tmp_path):
    run, _ = runner({"us-east-1": (0, {"Events": [event("prod/db")]}, "")})
    path = tmp_path / "reads.json"
    path.write_text(
        to_json(aws_reads.probe_reads("default", ["us-east-1"], run, Clock().now, Clock().sleep))
    )
    assert (
        aws_reads.load(str(path))["file"] == "reads.json"
        and probes.load(str(path))["kind"] == "aws-secret-reads"
    )
    good = json.loads(path.read_text())
    for spoil in (
        lambda d: d["secrets"][0].update(region="nowhere"),
        lambda d: d["secrets"][0].update(secret_id="has space"),
        lambda d: d["secrets"][0].update(reads=0),
        lambda d: d["secrets"][0].update(reads=True),
        lambda d: d["secrets"][0]["readers"][0].update(reads="1"),
        lambda d: d.update(secrets={}),
    ):
        broken = json.loads(json.dumps(good))
        spoil(broken)
        path.write_text(json.dumps(broken))
        with pytest.raises(ValueError, match="not as keylineage writes them"):
            aws_reads.load(str(path))
    for document, said in (
        ({"$keylineage": "probe", "kind": "vault-kv"}, "not a keylineage record of CloudTrail"),
        ({"$keylineage": "probe", "kind": "aws-secret-reads", "schema": "2.0"}, "schema"),
    ):
        path.write_text(json.dumps(document))
        with pytest.raises(ValueError, match=said):
            aws_reads.load(str(path))


def test_a_secret_read_at_runtime_is_in_use_by_name_or_by_arn(tmp_path):
    run, _ = runner(
        {
            "us-east-1": (
                0,
                {"Events": [event("prod/db"), event(ARN, who="arn:aws:iam::123456789012:user/ci")]},
                "",
            )
        }
    )
    path = tmp_path / "reads.json"
    path.write_text(
        to_json(aws_reads.probe_reads("default", ["us-east-1"], run, Clock().now, Clock().sleep))
    )
    document = scan(
        write_tree(tmp_path / "repo", {"a.txt": "nothing\n"}), probes=[aws_reads.load(str(path))]
    )
    edges = sorted(
        (e["src"], e["dst"], e["attrs"]["region"])
        for e in document["edges"]
        if e["kind"] == "read-at-runtime"
    )
    assert edges == [
        (
            "runtime-reader:aws:arn:aws:iam::123456789012:role/app@10.0.0.5",
            "aws-sm:prod/db",
            "us-east-1",
        ),
        (
            "runtime-reader:aws:arn:aws:iam::123456789012:user/ci@10.0.0.5",
            f"aws-sm:{ARN}",
            "us-east-1",
        ),
    ]
    text = audit(document)
    assert (
        "  probed: aws-secret-reads profile default, 90 days, " in text
        and "aws-sm:prod/db" in text.split("In use", 1)[1]
    )


def test_every_enabled_region_is_listed_for_the_probes():
    def run(command):
        return 0, json.dumps(["us-west-2", "us-east-1", "nowhere", 3]).encode(), ""

    assert aws_probe.enabled_regions("default", run) == ["us-east-1", "us-west-2"]
    with pytest.raises(ValueError, match="could not list the account's regions \\(denied\\)"):
        aws_probe.enabled_regions("default", lambda command: (254, b"", "denied"))
    with pytest.raises(ValueError, match="none were given back"):
        aws_probe.enabled_regions("default", lambda command: (0, b"[]", ""))
    with pytest.raises(ValueError, match="plain profile name"):
        aws_probe.enabled_regions("-x", run)


def test_the_probe_commands_take_every_enabled_region(tmp_path, monkeypatch, capsys):
    asked: list[tuple[str, ...]] = []

    def run(command):
        asked.append(tuple(command))
        if "describe-regions" in command:
            return 0, b'["eu-west-1", "us-east-1"]', ""
        if "get-caller-identity" in command:
            return 0, b'"arn:aws:iam::123456789012:user/me"', ""
        if "configure" in command:
            return 1, b"", ""
        return 0, b'{"Events": []}' if "cloudtrail" in command else b"[]", ""

    monkeypatch.setattr(probe_module, "run_tool", run)
    out = tmp_path / "reads.json"
    assert (
        main(
            [
                "probe",
                "aws-secret-reads",
                "--all-regions",
                "--days",
                "7",
                "--pause",
                "0",
                "--out",
                str(out),
            ]
        )
        == 0
    )
    assert [
        command[command.index("--region") + 1] for command in asked if "cloudtrail" in command
    ] == ["eu-west-1", "us-east-1"]
    assert main(["probe", "aws-secret-reads", "--out", str(out)]) == 1
    assert "give --region, or --all-regions" in capsys.readouterr().err
    asked.clear()
    assert (
        main(
            [
                "probe",
                "aws-secrets",
                "--all-regions",
                "--pause",
                "0",
                "--out",
                str(tmp_path / "aws.json"),
            ]
        )
        == 0
    )
    assert {
        command[command.index("--region") + 1] for command in asked if "--region" in command
    } == {"eu-west-1", "us-east-1"}


def test_the_aws_profile_is_the_flag_then_the_shell_s_then_none_and_the_record_says_which(
    tmp_path, monkeypatch
):
    asked: list[tuple[str, ...]] = []

    def run(command):
        asked.append(tuple(command))
        if "get-caller-identity" in command:
            return 0, b'"arn:aws:iam::123456789012:user/me"', ""
        if "configure" in command:
            return 1, b"", ""
        return 0, b'{"Events": []}' if "cloudtrail" in command else b"[]", ""

    monkeypatch.setattr(probe_module, "run_tool", run)
    out = tmp_path / "r.json"
    for env, argv, profile, chosen in (
        (None, [], "", "environment"),
        ("ops", [], "ops", "AWS_PROFILE"),
        ("ops", ["--profile", "prod"], "prod", "--profile"),
    ):
        if env is None:
            monkeypatch.delenv("AWS_PROFILE", raising=False)
        else:
            monkeypatch.setenv("AWS_PROFILE", env)
        for kind in ("aws-secret-reads", "aws-secrets"):
            asked.clear()
            assert (
                main(
                    [
                        "probe",
                        kind,
                        "--region",
                        "us-east-1",
                        "--pause",
                        "0",
                        *argv,
                        "--out",
                        str(out),
                    ]
                )
                == 0
            )
            document = json.loads(out.read_text())
            assert (document["profile"], document["profile_from"]) == (profile, chosen)
            # With no profile chosen, none is passed: an explicit one makes the aws tool ignore
            # credentials held in the environment.
            assert asked
            for command in asked:
                if profile:
                    assert command[command.index("--profile") + 1] == profile
                else:
                    assert "--profile" not in command


@pytest.mark.parametrize(
    ("who", "account"),
    [
        ((0, "arn:aws:iam::123456789012:user/ci"), "123456789012"),
        ((0, "arn:aws:sts::210987654321:assumed-role/r/s"), "210987654321"),
        ((255, "Unable to locate credentials"), None),
        # What a failed call printed is not believed.
        ((1, "arn:aws:iam::123456789012:user/ci"), None),
        ((0, b"not json"), None),
        ((0, ["a list"]), None),
        ((0, "not an arn"), None),
    ],
)
def test_the_record_says_the_account_the_profile_reaches_where_it_can_be_told(who, account):
    run, asked = runner({}, who)
    document = aws_reads.probe_reads("default", ["us-east-1"], run, Clock().now, Clock().sleep)
    assert document.get("account") == account
    assert len(asked) == 1  # the reads are asked either way
