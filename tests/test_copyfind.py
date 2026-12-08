"""Finding the copies nobody stated: which entries are read, what the far end says of each value, and what is made of it."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from test_verify import KEY, VALUE, no_history
from test_verify import tools as tools

from keylineage import copies, copyfind, verify
from keylineage.cli import main
from keylineage.copyfind import Candidate, Held

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = json.loads((ROOT / "examples" / "sample.graph.json").read_text())
# Made here, so that no file holds what a scanner of secrets takes for a vendor's key.
PINECONE = "_".join(("pcsk", "4tQx9", "A1b2C3d4E5f6G7h8J9k0"))
LONG = VALUE + "-and-more-9c2e"  # long enough for its last four characters to be shown, when asked
OPTIONS = verify.Options()


def node(node_id: str, kind: str, **attrs: str) -> dict:
    return {"id": node_id, "kind": kind, "attrs": attrs}


def edge(src: str, dst: str, kind: str) -> dict:
    return {"src": src, "dst": dst, "kind": kind}


# --- what an entry is sent to --------------------------------------------------------------------


def test_an_entry_is_sent_to_what_it_a_field_of_it_or_a_name_bound_to_it_reaches():
    document = {
        "edges": [
            edge("env:.:KEY_A", "vault:[secret]app/a#token", "bound-to"),
            edge("env:.:KEY_A", "operation:pinecone:Index", "sent-to"),
            edge("operation:pinecone:Index", "provider:pinecone", "on"),
            edge("vault:[secret]app/b#key", "vault:[secret]app/b", "in-secret"),
            edge("vault:[secret]app/b#key", "provider:openai", "sent-to"),
            edge("databricks:ml/c", "provider:twilio", "sent-to"),
            edge("env:.:OTHER", "host:example.com", "sent-to"),
            edge("host:example.com", "file:x", "on"),
        ]
    }
    sent = copies.Sent(document)
    assert sent.providers({"vault:[secret]app/a"}) == [
        "pinecone"
    ]  # through the name bound to its field
    assert sent.names({"vault:[secret]app/a"}) == {"env:.:KEY_A"}
    assert sent.providers({"vault:[secret]app/b"}) == ["openai"]  # through a field in it
    assert sent.providers({"databricks:ml/c"}) == ["twilio"]  # itself
    assert sent.providers({"vault:[secret]app/a", "databricks:ml/c"}) == ["pinecone", "twilio"]
    assert sent.providers({"env:.:OTHER"}) == []  # sent to what is on no provider
    assert copies.Sent({}).providers({"x"}) == [] and copies.Sent({}).names({"x"}) == set()


# --- which entries are read ----------------------------------------------------------------------


def test_the_candidates_are_what_is_sent_to_the_provider_or_named_for_it_each_with_why():
    found = copyfind.candidates(SAMPLE, "pinecone")
    assert [(one.entry, one.why) for one in found] == [
        (
            "azure-kv:example-kv/pinecone-api-key",
            ("sent to pinecone", "its name says pinecone", "env:.:PINECONE_API_KEY is bound to it"),
        ),
        (
            "databricks:ml-scope/pinecone-api-key",
            ("sent to pinecone", "its name says pinecone", "env:.:PINECONE_API_KEY is bound to it"),
        ),
        # A Vault secret is one candidate, read once: the graph names it by a field, `#api_key`,
        # synced through a Kubernetes Secret to `env:.:PINECONE_API_KEY` and sent to pinecone.
        (
            "vault:[secret]ml/pinecone",
            ("sent to pinecone", "its name says pinecone", "env:.:PINECONE_API_KEY is bound to it"),
        ),
    ]


def test_a_provider_is_told_in_a_name_whatever_separates_its_words():
    document = {
        "nodes": [
            node("databricks:ml/k1", "databricks"),
            node("aws-sm:app/azureOpenAI", "aws-secretsmanager"),
            node("databricks:ml/k2", "databricks"),
            node("env:.:AZURE_OPENAI_KEY", "env"),
        ],
        "edges": [edge("env:.:AZURE_OPENAI_KEY", "databricks:ml/k1", "bound-to")],
    }
    found = copyfind.candidates(document, "azure-openai")
    assert [(one.entry, one.why) for one in found] == [
        ("aws-sm:app/azureOpenAI", ("its name says azure-openai",)),
        ("databricks:ml/k1", ("env:.:AZURE_OPENAI_KEY is bound to it",)),
    ]


def test_an_entry_named_is_a_candidate_whatever_the_graph_says_and_every_entry_only_when_asked():
    named = copyfind.candidates(
        SAMPLE, named=["vault:[secret]ml/nist#token", "databricks:other/key"]
    )
    assert [(one.entry, one.why) for one in named] == [
        ("databricks:other/key", ("named", "not in the graph")),
        ("vault:[secret]ml/nist", ("named",)),
    ]
    every = copyfind.candidates(SAMPLE, every=True)
    assert {one.why for one in every} == {("every entry was asked for",)}
    # Each node that is a store entry, a secret's fields as the one secret; and nothing that is not one.
    assert len(every) == 15 and not any("#" in one.entry for one in every)
    assert {one.entry.split(":")[0] for one in every} == {
        "aws-sm",
        "aws-ssm",
        "azure-kv",
        "databricks",
        "gh-secret",
        "vault",
    }
    both = copyfind.candidates(SAMPLE, "twilio", every=True)
    assert ("sent to twilio", "its name says twilio", "env:.:RAG_TWILIO_TOKEN is bound to it") in {
        one.why for one in both
    }


@pytest.mark.parametrize(
    ("kwargs", "said"),
    [
        ({}, "say what to look for"),
        ({"provider": "Pine cone"}, "--provider is a provider's plain name"),
        ({"named": ["pinecone"]}, "'pinecone' is not a store entry"),
        ({"named": ["vault: "]}, "is not a store entry"),
        ({"named": ["env:.:X"]}, "is not a store entry"),
    ],
)
def test_what_to_look_for_is_said_plainly_or_refused(kwargs, said):
    with pytest.raises(ValueError, match=said):
        copyfind.candidates(SAMPLE, **kwargs)


def probed(address: str, namespace: str) -> dict:
    return {
        "nodes": [
            node("vault:[secret]app/pinecone", "vault"),
            node("vault-mount:secret", "vault-mount", address=address, namespace=namespace),
            node("vault:[kv]other/pinecone", "vault"),
            node("vault-mount:kv", "vault-mount"),
        ],
        "edges": [
            edge("vault:[secret]app/pinecone", "vault-mount:secret", "in-mount"),
            edge("vault:[kv]other/pinecone", "vault-mount:kv", "in-mount"),
        ],
    }


def test_a_vault_secret_is_read_only_from_the_server_its_probe_asked(monkeypatch):
    monkeypatch.setenv("VAULT_ADDR", "https://vault.example.com:8200")
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.setenv("VAULT_NAMESPACE", "team")
    here = copyfind.candidates(probed("https://vault.example.com:8200", "team/"), "pinecone")
    assert [one.elsewhere for one in here] == ["", ""]
    read = copyfind.how_to_read(here[1], OPTIONS)
    assert isinstance(read, verify.Read) and read.mode == "vault-each"
    assert read.command == ("vault", "kv", "get", "-mount=secret", "-format=json", "--", "app/pinecone")  # fmt: skip
    # The same path on another server, or in another namespace, is another secret.
    for address, namespace, said in (
        ("https://other.example.com:8200", "team/", "its probe asked https://other.example.com:8200 in namespace team, and this shell asks another"),
        ("https://vault.example.com:8200", "/", "its probe asked https://vault.example.com:8200, and this shell asks another"),
    ):  # fmt: skip
        found = copyfind.candidates(probed(address, namespace), "pinecone")
        # A mount whose probe recorded no server says nothing against reading it.
        assert [bool(one.elsewhere) for one in found] == [False, True]
        why = copyfind.how_to_read(found[1], OPTIONS)
        assert isinstance(why, str) and why.startswith(said)
        assert "point VAULT_ADDR" in why
        assert f"not compared: {why}" in copyfind.plan(found, OPTIONS)


def test_a_workspace_is_asked_by_the_profile_its_probe_used():
    document = {
        "nodes": [
            node("databricks-scope:[dbc-1.cloud.databricks.com]ml", "databricks-scope", host="dbc-1.cloud.databricks.com", profile="ws-one"),
            node("databricks-scope:[dbc-2.cloud.databricks.com]ml", "databricks-scope", host="dbc-2.cloud.databricks.com", profile="--not plain"),
            node("databricks-scope:etl", "databricks-scope", profile="ambient"),
        ]
    }  # fmt: skip
    assert copyfind.profiles(document) == {"dbc-1.cloud.databricks.com": "ws-one"}
    assert copyfind.profiles({}) == {}


# --- what the far end says of a value ------------------------------------------------------------


def read(entry: str) -> verify.Read:
    how = copyfind.how_to_read(Candidate(entry, ("named",)), OPTIONS)
    assert isinstance(how, verify.Read)
    return how


def test_the_far_end_gives_each_value_s_digests_and_its_vendor_and_no_part_unless_asked(tools):
    (tools / "databricks.out").write_text(
        json.dumps({"key": "k", "value": base64.b64encode(PINECONE.encode()).decode()})
    )
    (tools / "vault.out").write_text(
        json.dumps(
            {
                "data": {
                    "data": {
                        "api_key": PINECONE,
                        "host": LONG,
                        "note": "short",
                        "port": 8200,
                        "empty": "",
                        "not a name": PINECONE,
                    },
                    "metadata": {"version": 2},
                }
            }
        )
    )
    held, why = copyfind.run_each(read("databricks:ml/pinecone"), KEY, False)
    assert why == "" and [(one.entry, one.shape, one.part) for one in held] == [
        ("databricks:ml/pinecone", "pinecone", "")
    ]
    fields, why = copyfind.run_each(read("vault:[secret]app/pinecone"), KEY, False)
    # Every field that is text, by its name: a number, an empty one and one whose name is not plain are passed over.
    assert why == "" and [(one.entry, one.shape, one.part) for one in fields] == [
        ("vault:[secret]app/pinecone#api_key", "pinecone", ""),
        ("vault:[secret]app/pinecone#host", "", ""),
        ("vault:[secret]app/pinecone#note", "", ""),
    ]
    assert fields[0].exact == held[0].exact and fields[1].exact != held[0].exact
    assert len({one.exact for one in fields}) == 3
    # Asked for, a part: the label a vendor puts in its key, the last four of another long enough, and none of a short one.
    shown, _ = copyfind.run_each(read("vault:[secret]app/pinecone"), KEY, True)
    assert [(one.shape, one.part) for one in shown] == [
        ("pinecone", "pcsk_4tQx9"),
        ("", LONG[-4:]),
        ("", ""),
    ]
    assert [one.exact for one in shown] == [one.exact for one in fields]


@pytest.mark.parametrize(
    ("value", "shape", "part"),
    [
        ("_".join(("pckey", "label7", "abcdefgh12345678")), "pinecone", "pckey_label7"),
        (
            "_".join(("pcsk", "label7", "short")),
            "",
            "",
        ),  # not long enough to be a key of that shape
        ("x" * 19, "", ""),
        ("x" * 16 + "wxyz", "", "wxyz"),
        ("x" * 20 + "w yz", "", ""),  # its end is not plain: none of it is shown
        ("clé-" + "x" * 30, "", ""),  # not ASCII: no shape is looked for
    ],
)
def test_a_part_is_shown_only_of_a_value_long_and_plain_enough(tools, value, shape, part):
    (tools / "az.out").write_bytes(value.encode() + b"\n")
    held, why = copyfind.run_each(read("azure-kv:kv-prod/key"), KEY, True)
    assert why == "" and [(one.shape, one.part) for one in held] == [(shape, part)]


def test_a_secret_with_no_text_or_a_tool_that_fails_is_not_compared_and_says_why(tools):
    (tools / "vault.out").write_text(json.dumps({"data": {"data": {"port": 1}, "metadata": {}}}))
    assert copyfind.run_each(read("vault:[secret]a"), KEY, False) == (
        [],
        "the tool's reply is not as expected",
    )
    (tools / "vault.out").write_text(json.dumps({"data": {"data": {}, "metadata": {}}}))
    assert copyfind.run_each(read("vault:[secret]a"), KEY, False) == ([], "the value is empty")
    (tools / "vault.out").write_text(json.dumps({"data": {"only": VALUE}}))  # KV version 1
    held, _ = copyfind.run_each(read("vault:[secret]a"), KEY, False)
    assert [one.entry for one in held] == ["vault:[secret]a#only"]
    (tools / "vault.code").write_text("2")
    (tools / "vault.err").write_text("permission denied\n")
    assert copyfind.run_each(read("vault:[secret]a"), KEY, False) == (
        [],
        "vault failed (permission denied)",
    )


@pytest.mark.parametrize(
    ("printed", "code", "entry", "show"),
    [
        ("", 0, "azure-kv:kv-prod/key", False),  # nothing said
        ("not a digest", 0, "azure-kv:kv-prod/key", False),
        (f"{'a' * 64} {'b' * 64}", 0, "azure-kv:kv-prod/key", False),  # no shape said
        (
            f"field {'a' * 64} {'b' * 64} -",
            0,
            "azure-kv:kv-prod/key",
            False,
        ),  # a field, of what has none
        (
            f"{'a' * 64} {'b' * 64} -",
            0,
            "vault:[secret]a",
            False,
        ),  # no field, of a secret read whole
        (
            f"{'a' * 64} {'b' * 64} - wxyz",
            0,
            "azure-kv:kv-prod/key",
            False,
        ),  # a part nobody asked for
        (
            f"{'a' * 64} {'b' * 64} -",
            0,
            "azure-kv:kv-prod/key",
            True,
        ),  # no part, when one was asked for
        (
            f"{'a' * 64} {'b' * 64} - {VALUE}!",
            0,
            "azure-kv:kv-prod/key",
            True,
        ),  # more than a part is
        (
            f"{'a' * 64} {'b' * 64} -",
            9,
            "azure-kv:kv-prod/key",
            False,
        ),  # the far end failed, whatever it said
    ],
)
def test_what_the_far_end_says_is_taken_only_as_it_is_written_to_say_it(
    monkeypatch, printed, code, entry, show
):
    monkeypatch.setattr(verify, "piped", lambda *_: (printed, code, ""))
    assert copyfind.run_each(read(entry), KEY, show) == ([], copyfind.NOT_MADE)


def test_the_far_end_is_asked_for_a_part_only_when_one_is_to_be_shown(monkeypatch):
    asked = []

    def piped(how, key, *more):
        asked.append(more)
        return f"{'a' * 64} {'b' * 64} -" + (" -" if "part" in more else ""), 0, ""

    monkeypatch.setattr(verify, "piped", piped)
    assert copyfind.run_each(read("azure-kv:kv-prod/key"), KEY, False)[1] == ""
    assert copyfind.run_each(read("azure-kv:kv-prod/key"), KEY, True)[1] == ""
    assert asked == [("shape",), ("shape", "part")]


# --- what is made of it ---------------------------------------------------------------------------


def holding(held: dict[str, list[tuple[str, str, str, str, str]] | str]):
    """A runner that says of each entry what `held` gives for it: (field, exact, trimmed, shape, part), or why not."""

    def run(how: verify.Read, key: bytes, show: bool) -> tuple[list[Held], str]:
        found = held[how.entry]
        if isinstance(found, str):
            return [], found
        return [
            Held(how.entry + (f"#{field}" if field else ""), exact, trimmed, shape, part if show else "")
            for field, exact, trimmed, shape, part in found
        ], ""  # fmt: skip

    return run


def each(*entries: str) -> list[Candidate]:
    return [Candidate(entry, ("named",)) for entry in entries]


def test_entries_of_one_value_are_one_credential_and_are_written_as_a_statement_to_keep(tmp_path):
    run = holding(
        {
            "databricks:ml/pinecone-api-key": [("", "d1", "t1", "pinecone", "pcsk_4tQx9")],
            "databricks:etl/vector-key": [("", "d1", "t1", "pinecone", "pcsk_4tQx9")],
            "vault:[secret]app/pinecone": [
                ("api_key", "d1", "t1", "pinecone", "pcsk_4tQx9"),
                ("host", "d2", "t2", "", "o.io"),
            ],
            "azure-kv:kv-prod/other": [("", "d3", "t3", "", "")],
            "gh-secret:app:PINECONE": "GitHub never gives a secret's value back",
        }
    )
    found = each(
        "azure-kv:kv-prod/other",
        "databricks:etl/vector-key",
        "databricks:ml/pinecone-api-key",
        "gh-secret:app:PINECONE",
        "vault:[secret]app/pinecone",
    )
    text, code = copyfind.find(found, OPTIONS, {}, "pinecone", False, run, KEY)
    assert code == 3  # one could not be compared
    assert text == (
        "One value, held by 3 entries (a Pinecone key by its shape):\n"
        "  databricks:etl/vector-key\n"
        "  databricks:ml/pinecone-api-key\n"
        "  vault:[secret]app/pinecone#api_key\n"
        "Held by one candidate alone (2):\n"
        "  azure-kv:kv-prod/other\n"
        "  vault:[secret]app/pinecone#host\n"
        "Not compared: gh-secret:app:PINECONE: GitHub never gives a secret's value back\n"
        "\n"
        "To state what was found, in a statement of copies (--copies FILE):\n"
        "\n"
        "[copies]\n"
        "pinecone-1 = [\n"
        '  "databricks:etl/vector-key",\n'
        '  "databricks:ml/pinecone-api-key",\n'
        '  "vault:[secret]app/pinecone#api_key",\n'
        "]\n"
    )
    # What it writes is a statement `--copies` takes as it is.
    statement = tmp_path / "copies.toml"
    statement.write_text(text[text.index("[copies]") :])
    assert [(label, entry) for label, entry, _ in copies.load(str(statement))["copies"]] == [
        ("pinecone-1", "databricks:etl/vector-key"),
        ("pinecone-1", "databricks:ml/pinecone-api-key"),
        ("pinecone-1", "vault:[secret]app/pinecone#api_key"),
    ]
    # With a part asked for, it is said beside the value it is of, and nowhere else.
    shown, _ = copyfind.find(found, OPTIONS, {}, "pinecone", True, run, KEY)
    assert shown.startswith(
        "One value, held by 3 entries (a Pinecone key by its shape, pcsk_4tQx9…):\n"
    )
    assert "  vault:[secret]app/pinecone#host (ends …o.io)\n" in shown
    assert shown.count("pcsk_4tQx9") == 1 and "  azure-kv:kv-prod/other\n" in shown


def test_what_is_stated_already_is_said_and_only_what_is_new_is_written():
    run = holding(
        {
            "aws-sm:a": [("", "d1", "t1", "", "")],
            "aws-sm:b": [("", "d1", "t1", "", "")],
            "aws-sm:c": [("", "d2", "t2", "", "")],
            "vault:[secret]c": [("key", "d2", "t2", "", "")],
            "aws-sm:d": [("", "d3", "t3", "", "")],
            "aws-sm:e": [("", "d3", "t3", "", "")],
            "aws-sm:f": [("", "d4", "t4", "", "")],
            "aws-sm:g": [("", "d4", "t4", "", "")],
            "aws-sm:h": [("", "d5", "t5", "pinecone", "")],
            "aws-sm:i": [("", "d5", "t5", "pinecone", "")],
            "aws-sm:j": [("", "d6", "t6", "", "")],
            "aws-sm:k": [("", "d6", "t6", "", "")],
        }
    )
    stated = {
        "aws-sm:a": "openai-prod",
        "aws-sm:b": "openai-prod",  # all stated: nothing to write
        "vault:[secret]c": "stripe-live",  # stated as the secret, found as its field; aws-sm:c is new
        "aws-sm:d": "one",
        "aws-sm:e": "two",  # one value under two labels
        "aws-sm:z": "credential-1",  # a label taken, by an entry not compared
    }
    text, code = copyfind.find(
        each(*(f"aws-sm:{letter}" for letter in "abcdefghijk"), "vault:[secret]c"),
        OPTIONS,
        stated,
        run=run,
        key=KEY,
        kept=no_history,
    )
    assert code == 0
    assert (
        "One value, held by 2 entries:\n"
        "  aws-sm:a  (stated: openai-prod)\n"
        "  aws-sm:b  (stated: openai-prod)\n"
        "  all stated already, as openai-prod\n"
    ) in text
    assert (
        "  aws-sm:d  (stated: one)\n  aws-sm:e  (stated: two)\n"
        "  stated as copies of one and of two: they hold one value, so one of the two is said wrongly\n"
    ) in text
    assert "  vault:[secret]c#key  (stated: stripe-live)\n" in text
    # Written: the group one entry of which is new, under the label the other has; and those with none, under labels not taken.
    assert text.endswith(
        "[copies]\n"
        'stripe-live = [\n  "aws-sm:c",\n  "vault:[secret]c#key",\n]\n'
        'credential-2 = [\n  "aws-sm:f",\n  "aws-sm:g",\n]\n'
        'pinecone-1 = [\n  "aws-sm:h",\n  "aws-sm:i",\n]\n'
        'credential-3 = [\n  "aws-sm:j",\n  "aws-sm:k",\n]\n'
    )
    assert "openai-prod = [" not in text and "one = [" not in text


def test_values_that_differ_only_at_their_ends_are_said_so_and_nothing_found_is_said_too():
    run = holding(
        {
            "aws-sm:a": [("", "d1", "t1", "", "")],
            "aws-sm:b": [("", "d2", "t1", "", "")],  # the same, with a newline stored
            "aws-sm:c": [("", "d3", "t3", "", "")],
            "aws-sm:d": [("", "d1", "t1", "", "")],
        }
    )
    text, code = copyfind.find(
        each("aws-sm:b", "aws-sm:d", "aws-sm:a", "aws-sm:c"),
        OPTIONS,
        {},
        run=run,
        key=KEY,
        kept=no_history,
    )
    assert code == 0
    assert text == (
        "One value, held by 2 entries:\n  aws-sm:a\n  aws-sm:d\n"
        "One value but for white space at its ends (a newline stored with it, most often, which a consumer then sends):\n"
        "  written one way: aws-sm:a, aws-sm:d\n"
        "  written one way: aws-sm:b\n"
        "Held by one candidate alone (2):\n  aws-sm:b\n  aws-sm:c\n"
        "\n"
        "To state what was found, in a statement of copies (--copies FILE):\n"
        "\n"
        '[copies]\ncredential-1 = [\n  "aws-sm:a",\n  "aws-sm:d",\n]\n'
    )
    nothing, code = copyfind.find(
        each("aws-sm:a"),
        OPTIONS,
        {},
        run=holding({"aws-sm:a": "aws failed (no)"}),
        key=KEY,
        kept=no_history,
    )
    assert code == 3
    assert nothing == "Not compared: aws-sm:a: aws failed (no)\nNo two candidates hold one value.\n"


def test_a_candidate_named_by_its_account_is_read_only_where_the_profile_reaches_it():
    there = "aws-sm:[123456789012/us-east-1]app/key"
    asked = []

    def reaches(options: verify.Options) -> str:
        asked.append(options)
        return "999999999999"

    run = holding({there: [("", "d1", "t1", "", "")], "aws-sm:plain": [("", "d1", "t1", "", "")]})
    text, code = copyfind.find(
        each(there, there, "aws-sm:plain"),
        OPTIONS,
        {},
        run=run,
        key=KEY,
        reaches=reaches,
        kept=no_history,
    )
    assert code == 3 and len(asked) == 1  # asked once, whatever the number of candidates
    assert text.count(f"Not compared: {there}: the aws profile reaches account 999999999999") == 2
    text, code = copyfind.find(
        each(there, "aws-sm:plain"),
        OPTIONS,
        {},
        run=run,
        key=KEY,
        reaches=lambda _: "123456789012",
        kept=no_history,
    )
    assert code == 0 and text.startswith("One value, held by 2 entries:\n")
    assert "only where the profile reaches account 123456789012: aws sts get-caller-identity" in (
        copyfind.plan(each(there), OPTIONS)
    )
    assert copyfind.plan([], OPTIONS) == ""


def test_each_run_makes_a_key_of_its_own():
    keys = []

    def run(how: verify.Read, key: bytes, show: bool) -> tuple[list[Held], str]:
        keys.append(key)
        return [Held(how.entry, "d", "t")], ""

    copyfind.find(each("aws-sm:a", "aws-sm:b"), OPTIONS, {}, run=run, kept=no_history)
    copyfind.find(each("aws-sm:a"), OPTIONS, {}, run=run, kept=no_history)
    assert keys[0] == keys[1] != keys[2] and len(keys[0]) == 32


def test_copies_stated_in_a_graph_are_known_by_entry():
    document = {
        "edges": [
            edge("aws-sm:a", "credential:openai-prod", "copy-of"),
            edge("env:.:A", "aws-sm:a", "bound-to"),
        ]
    }
    assert copyfind.stated_copies(document) == {"aws-sm:a": "openai-prod"}
    assert copyfind.stated_copies({}) == {}


# --- the command ----------------------------------------------------------------------------------


def test_the_command_reads_nothing_unless_asked_and_then_shows_no_part_of_a_value(
    tools,
    tmp_path,
    capsys,
    monkeypatch,
):
    monkeypatch.delenv("VAULT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    graph = str(ROOT / "examples" / "sample.graph.json")
    assert main(["copies", "find", graph, "--provider", "pinecone"]) == 0
    out, err = capsys.readouterr()
    assert out.startswith(
        "azure-kv:example-kv/pinecone-api-key  (sent to pinecone; its name says pinecone; env:.:PINECONE_API_KEY is bound to it)\n"
        "    az keyvault secret show --vault-name example-kv --name pinecone-api-key --query value --output tsv  | digest (raw)\n"
    )
    assert (
        "    vault kv get -mount=secret -format=json -- ml/pinecone  | digest (every field)\n"
        in out
    )
    assert out.endswith("Nothing was read. Give --read-values to compare: each value goes from its store's tool to a digest, and not through keylineage.\n")  # fmt: skip
    assert not list(tools.glob("*.argv")) and "reading each copy" not in err

    for name, printed in (
        ("az", PINECONE + "\r\n"),
        ("databricks", json.dumps({"value": base64.b64encode(PINECONE.encode()).decode()})),
        ("vault", json.dumps({"data": {"data": {"api_key": PINECONE, "region": LONG}, "metadata": {}}})),
    ):  # fmt: skip
        (tools / f"{name}.out").write_text(printed)
    assert main(["copies", "find", graph, "--provider", "pinecone", "--read-values"]) == 0
    out, err = capsys.readouterr()
    assert out.startswith(
        "One value, held by 3 entries (a Pinecone key by its shape):\n"
        "  azure-kv:example-kv/pinecone-api-key\n"
        "  databricks:ml-scope/pinecone-api-key\n"
        "  vault:[secret]ml/pinecone#api_key\n"
        "Held by one candidate alone (1):\n"
        "  vault:[secret]ml/pinecone#region\n"
    )
    assert 'pinecone-1 = [\n  "azure-kv:example-kv/pinecone-api-key",\n' in out
    assert "Secrets Manager's last-retrieved date becomes today" in err and "--show-part" not in err
    # No part of either value is in anything printed: not the key, its label, or the end of the other.
    for part in (PINECONE, "4tQx9", PINECONE[-4:], LONG, LONG[-4:]):
        assert part not in out + err

    assert main(["copies", "find", graph, "--provider", "pinecone", "--read-values", "--show-part"]) == 0  # fmt: skip
    out, err = capsys.readouterr()
    assert out.startswith(
        "One value, held by 3 entries (a Pinecone key by its shape, pcsk_4tQx9…):\n"
    )
    assert f"  vault:[secret]ml/pinecone#region (ends …{LONG[-4:]})\n" in out
    assert "--show-part: a part of each value is printed below, for you alone; it is written to no file.\n" in err  # fmt: skip
    assert PINECONE not in out + err and LONG not in out + err

    # A part is of a value read: asked for with nothing read, it is refused, and an error is never 3.
    assert main(["copies", "find", graph, "--provider", "pinecone", "--show-part"]) == 2
    assert "--show-part shows a part of each value read: give --read-values with it" in capsys.readouterr().err  # fmt: skip
    assert main(["copies", "find", graph]) == 2
    assert "say what to look for" in capsys.readouterr().err
    assert main(["copies", "find", graph, "--provider", "stripe"]) == 0
    assert capsys.readouterr().out.startswith("No store entry in the graph is a candidate")
    (tools / "az.code").write_text("1")
    assert main(["copies", "find", graph, "--provider", "pinecone", "--read-values"]) == 3
    assert "Not compared: azure-kv:example-kv/pinecone-api-key: az failed (exit code 1)\n" in capsys.readouterr().out  # fmt: skip


def test_the_command_reads_a_tree_or_a_workspace_and_asks_a_workspace_by_its_probe_s_profile(
    tmp_path, capsys
):
    assert main(["copies", "find", str(ROOT / "examples" / "sample"), "--provider", "twilio"]) == 0
    assert capsys.readouterr().out.startswith("databricks:ml-scope/twilio-token  (sent to twilio;")
    workspace = tmp_path / "keylineage.toml"
    workspace.write_text(
        f'keylineage = "workspace"\nversion = 1\nroot = "{ROOT / "examples" / "sample"}"\n'
    )
    assert main(["copies", "find", str(workspace), "--entry", "databricks:[dbc-1.cloud.databricks.com]ml/k"]) == 0  # fmt: skip
    assert "name the profile that asks dbc-1.cloud.databricks.com" in capsys.readouterr().out
    graph = tmp_path / "graph.json"
    document = json.loads((ROOT / "examples" / "sample.graph.json").read_text())
    scope = next(n for n in document["nodes"] if n["kind"] == "databricks")
    document["nodes"].append(
        {
            "id": "databricks-scope:[dbc-1.cloud.databricks.com]ml",
            "kind": "databricks-scope",
            "label": "ml",
            "attrs": {"host": "dbc-1.cloud.databricks.com", "profile": "ws-one", "scope": "ml"},
        }
        | {
            key: value
            for key, value in scope.items()
            if key not in ("id", "kind", "label", "attrs")
        }
    )
    graph.write_text(json.dumps(document))
    asked = ["copies", "find", str(graph), "--entry", "databricks:[dbc-1.cloud.databricks.com]ml/k"]
    assert main(asked) == 0
    assert "databricks secrets get-secret ml k --output json --profile ws-one  | digest" in capsys.readouterr().out  # fmt: skip
    # A profile given here is taken over the one the graph records.
    assert main([*asked, "--databricks-profile", "dbc-1.cloud.databricks.com=mine"]) == 0
    assert "--output json --profile mine  | digest" in capsys.readouterr().out
