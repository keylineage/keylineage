"""Hypothesis properties for the scanner: references, damaged trees, arbitrary file text.

These restate the seeded checks in `test_invariants.py` as Hypothesis strategies, so a failure
shrinks to a small input. `KEYLINEAGE_SCAN_EXAMPLES` sets how many examples each property runs
(default 200). Each scan takes a few milliseconds, so a soak of 5000 is a minute or two.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from test_invariants import SAMPLE, check, sample_files

from keylineage.scan import scan, to_json

EXAMPLES = int(os.environ.get("KEYLINEAGE_SCAN_EXAMPLES", "200"))
NAME = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
SCAN_SETTINGS = settings(
    max_examples=EXAMPLES,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)


def word(extra: str = "", least: int = 1, most: int = 12) -> st.SearchStrategy[str]:
    """Mirror of `test_invariants.word`: alphanumeric at both ends, `extra` allowed inside."""
    return st.tuples(
        st.sampled_from(NAME),
        st.text(alphabet=NAME + extra, min_size=least, max_size=most - 1),
        st.sampled_from(NAME),
    ).map("".join)


def azure_vault_and_name() -> st.SearchStrategy[tuple[str, str]]:
    return st.tuples(word("-", 2, 10), word("-"))


def a_reference() -> st.SearchStrategy[tuple[str, str]]:
    """One written reference and the node id it must be read as."""
    kinds = [
        azure_vault_and_name().map(
            lambda vn: (
                f"@Microsoft.KeyVault(SecretUri=https://{vn[0]}.vault.azure.net/secrets/{vn[1]}/)",
                f"azure-kv:{vn[0].lower()}/{vn[1]}",
            )
        ),
        azure_vault_and_name().map(
            lambda vn: (
                f"@Microsoft.KeyVault(VaultName={vn[0]};SecretName={vn[1]})",
                f"azure-kv:{vn[0].lower()}/{vn[1]}",
            )
        ),
        st.tuples(
            azure_vault_and_name(),
            st.sampled_from(
                [
                    "vault.azure.net",
                    "vault.azure.cn",
                    "vault.usgovcloudapi.net",
                    "vault.microsoftazure.de",
                ]
            ),
        ).map(
            lambda vns: (
                f"https://{vns[0][0]}.{vns[1]}/secrets/{vns[0][1]}",
                f"azure-kv:{vns[0][0].lower()}/{vns[0][1]}",
            )
        ),
        st.tuples(word("/_+=.@-"), word("_.-")).map(
            lambda nk: (
                f"{{{{resolve:secretsmanager:{nk[0]}:SecretString:{nk[1]}}}}}",
                f"aws-sm:{nk[0]}#{nk[1]}",
            )
        ),
        st.tuples(word("/_.-")).map(
            lambda n: (f"{{{{resolve:ssm-secure:/{n[0]}}}}}", f"aws-ssm:/{n[0]}")
        ),
        st.tuples(
            st.sampled_from(["us-east-1", "eu-west-2", "ap-southeast-1", "us-gov-west-1"]),
            st.text(alphabet="0123456789", min_size=12, max_size=12),
            word("/_+=.@-"),
        ).map(
            lambda r: (
                f"arn:aws:secretsmanager:{r[0]}:{r[1]}:secret:{r[2]}",
                f"aws-sm:arn:aws:secretsmanager:{r[0]}:{r[1]}:secret:{r[2]}",
            )
        ),
        st.tuples(word("_.@-"), word("_.@-")).map(
            lambda sk: (f"{{{{secrets/{sk[0]}/{sk[1]}}}}}", f"databricks:{sk[0]}/{sk[1]}")
        ),
        st.tuples(word("/_.-"), word("_.-")).map(
            lambda pk: (f"<path:{pk[0]}#{pk[1]}>", f"avp:{pk[0]}#{pk[1]}")
        ),
        word("/_.-").map(lambda p: (f'{{{{ with secret "{p}" }}}}', f"vault:{p}")),
    ]
    return st.one_of(kinds)


WRAPPERS = ["k{i}: '{ref}'", '"k{i}": "{ref}",', "  - {ref}", "{ref}", 'x = "{ref}"  # note']
FILE_NAMES = [
    "a.yaml",
    "b.json",
    "c.tf",
    "d.bicep",
    "e.py",
    "f.toml",
    "g.tpl",
    "h.go",
    "i.rs",
    "j.java",
]


@SCAN_SETTINGS
@given(
    pairs=st.lists(a_reference(), min_size=1, max_size=5),
    wrapper=st.sampled_from(WRAPPERS),
    name=st.sampled_from(FILE_NAMES),
)
def test_a_written_reference_is_read_back_as_exactly_its_address(pairs, wrapper, name):
    lines = [wrapper.format(i=i, ref=ref) for i, (ref, _) in enumerate(pairs)]
    with tempfile.TemporaryDirectory() as root:
        (Path(root) / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
        document = scan(root)

        found = {(e["dst"], ev["line"]) for e in document["edges"] for ev in e["evidence"]}
        assert found == {(node_id, i + 1) for i, (_, node_id) in enumerate(pairs)}
        assert document["unresolved"] == []
        check(document, root)


SNIPPETS = [
    "{{", "}}", "${x}", "<path:", "#", ": ", "\n", "- ", "&a ", "*a", "<<: ", "'", '"', "\t", "\x00",
    "\x1b[31m", "{{secrets/", "@Microsoft.KeyVault(", "arn:aws:secretsmanager:", ".vault.azure.net/secrets/",
    "é", "\u202e", "\u2028", "\r", "[" * 40, "---\n", "kind: Secret\n", "apiVersion: v1\n",
    "{{resolve:secretsmanager:", "name: ", "vault.hashicorp.com/agent-inject-secret-", "{{ with secret ",
    "secretKeyRef:", "  ", "\ufeff", "%", "|", ">",
]  # fmt: skip


@st.composite
def damage(draw, text: str) -> str:
    """Apply a few of the edits `test_invariants.mutate` makes, each at a drawn place."""
    for _ in range(draw(st.integers(min_value=1, max_value=4))):
        at = draw(st.integers(min_value=0, max_value=len(text)))
        span = min(len(text), at + draw(st.integers(min_value=1, max_value=29)))
        choice = draw(st.integers(min_value=0, max_value=5))
        if choice == 0:
            text = text[:at] + draw(st.sampled_from(SNIPPETS)) + text[at:]
        elif choice == 1:
            text = text[:at] + text[span:]
        elif choice == 2:
            text = (
                text[:at]
                + text[at:span] * draw(st.integers(min_value=2, max_value=5))
                + text[span:]
            )
        elif choice == 3:
            text = text[:at] + draw(st.sampled_from(SNIPPETS)) + text[span:]
        elif choice == 4:
            lines = text.split("\n")
            text = "\n".join(draw(st.permutations(lines)))
        else:
            text = text[:at]
    return text


@SCAN_SETTINGS
@given(data=st.data())
def test_a_damaged_sample_tree_never_breaks_the_scan_or_its_guarantees(data):
    files = sample_files()
    chosen = data.draw(st.lists(st.sampled_from(sorted(files)), min_size=1, unique=True))
    for rel in chosen:
        files[rel] = data.draw(damage(files[rel]))
    with tempfile.TemporaryDirectory() as root:
        for rel, content in files.items():
            path = Path(root) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8", newline="")
        document = scan(root)

        check(document, root)
        assert to_json(document) == to_json(scan(root))


@SCAN_SETTINGS
@given(text=st.text(max_size=3000), name=st.sampled_from(FILE_NAMES))
def test_any_text_in_any_file_type_satisfies_the_graph_guarantees(text, name):
    with tempfile.TemporaryDirectory() as root:
        (Path(root) / name).write_text(text, encoding="utf-8", newline="")
        check(scan(root), root)


@SCAN_SETTINGS
@given(
    text=st.text(
        alphabet=st.characters(
            blacklist_characters="\r\n\u2028\u2029", blacklist_categories=("Cs",)
        ),
        max_size=500,
    )
)
def test_carriage_return_line_endings_do_not_change_the_reported_lines(text):
    # Line numbers count "\n" only, so a CRLF file reports the same lines as its LF twin.
    body = f"{text}\nb: '{{{{secrets/s/k}}}}'\nc: '<path:x/y#z>'\n"
    with tempfile.TemporaryDirectory() as root:
        (Path(root, "u").mkdir())
        (Path(root, "w").mkdir())
        Path(root, "u", "f.yaml").write_text(body, encoding="utf-8", newline="")
        Path(root, "w", "f.yaml").write_text(
            body.replace("\n", "\r\n"), encoding="utf-8", newline=""
        )

        def lines(sub: str):
            return sorted(
                (e["dst"], ev["line"])
                for e in scan(str(Path(root, sub)))["edges"]
                for ev in e["evidence"]
            )

        assert lines("u") == lines("w")


def test_the_sample_directory_is_present():
    # Guards the other properties: if the sample moves, they would silently test nothing.
    assert SAMPLE.is_dir() and sample_files()
