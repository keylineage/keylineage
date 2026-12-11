"""A patch removing the bindings nothing names: each removal exactly the binding, checked by parsing, and the file left alone otherwise."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from conftest import write_tree

from keylineage import unbind
from keylineage.cli import main
from keylineage.scan import scan

DEPLOY = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  template:
    spec:
      containers:
        - name: app
          env:
            - name: KEPT
              valueFrom:
                secretKeyRef: {name: app, key: kept}
            - name: UNUSED
              valueFrom:
                secretKeyRef:
                  name: app
                  key: unused

            - {name: FLOW, valueFrom: {secretKeyRef: {name: app, key: flow}}}
        - name: sidecar
          env:
            - name: ALONE
              valueFrom: {secretKeyRef: {name: app, key: alone}}
          image: x
"""
TREE = {
    "app.py": "import os\nos.environ['KEPT']\n",
    "k/deploy.yaml": DEPLOY,
    "cfg/settings.yaml": 'DB_PASSWORD: "{{resolve:secretsmanager:prod/db}}"\n',
    "cfg/two.yaml": 'OTHER: 1\nSTRIPE: "{{resolve:secretsmanager:prod/stripe}}"\n',
}


def test_each_binding_nothing_names_is_removed_exactly_and_the_patch_applies(tmp_path):
    root = write_tree(tmp_path / "t", TREE)
    text, refused = unbind.patch(root, scan(root))
    assert refused == []
    assert text.splitlines()[:9] == [
        "keylineage clean bindings: each binding below is bound to a name the code it is bound for never names.",
        "Code in a language keylineage does not read, a name put together in a way it did not see, or an image",
        "built elsewhere, may still read one: read each removal before applying it.",
        "",
        "  cfg/settings.yaml:1  DB_PASSWORD  (aws-sm:prod/db)",
        "  cfg/two.yaml:2  STRIPE  (aws-sm:prod/stripe)",
        "  k/deploy.yaml:14  UNUSED  (k8s-secret:k:_/app#unused)",
        "  k/deploy.yaml:20  FLOW  (k8s-secret:k:_/app#flow)",
        "  k/deploy.yaml:22  ALONE  (k8s-secret:k:_/app#alone)",
    ]
    subprocess.run(["git", "init", "-q", root], check=True)
    (Path(root) / "change.patch").write_text(text)
    subprocess.run(["git", "-C", root, "apply", "change.patch"], check=True, capture_output=True)
    after = (Path(root) / "k/deploy.yaml").read_text()
    assert (
        "UNUSED" not in after and "FLOW" not in after and "ALONE" not in after and "KEPT" in after
    )
    # The sidecar's env held ALONE only: its `env:` went with it, and its image stayed.
    assert "        - name: sidecar\n          image: x\n" in after
    # The blank line after UNUSED belongs to no item, and stays.
    assert "key: kept}\n\n        - name: sidecar" in after
    assert (Path(root) / "cfg/settings.yaml").read_text() == "" and (
        Path(root) / "cfg/two.yaml"
    ).read_text() == "OTHER: 1\n"
    # Applied, the tree has nothing left to remove.
    assert unbind.patch(root, scan(root)) == ("", [])


def test_only_the_names_asked_are_removed(tmp_path):
    root = write_tree(tmp_path / "t", TREE)
    text, _ = unbind.patch(root, scan(root), ["UNUSED"])
    assert (
        "  k/deploy.yaml:14  UNUSED" in text
        and "FLOW  (" not in text
        and "-            - name: UNUSED\n" in text
    )


def document(*bindings: tuple[str, str, int, str]) -> dict:
    """A graph with one dead binding at each (file, name, line, kind)."""
    return {
        # X is dead too, but its only edge is a read, which binds nothing: it is never patched.
        "gaps": [{"kind": "bound-not-named", "node": f"n:{name}", "name": name} for _, name, _, _ in bindings] + [{"kind": "no-binding-read", "node": "env:x"}, {"kind": "bound-not-named", "node": "n:X", "name": "X"}],
        "edges": [{"src": "w", "dst": f"n:{name}", "kind": kind, "name": name, "evidence": [{"file": file, "line": line, "reader": "r", "text": ""}, "not a place", {"file": None}]} for file, name, line, kind in bindings]
        + [{"src": "w", "dst": "n:X", "kind": "reads", "name": "X", "evidence": [{"file": "a.yaml", "line": 1}]}],
    }  # fmt: skip


@pytest.mark.parametrize(
    ("files", "binding", "why"),
    [
        ({"a.json": '{"K": "x"}\n'}, ("a.json", "K", 1, "mentions"), "only YAML files are patched"),
        ({"a.yaml": "K: x\n"}, ("a.yaml", "K", 9, "mentions"), "the place is not in the file"),
        ({"a.yaml": "top:\n  K: x\n"}, ("a.yaml", "K", 2, "env"), "not a list item of its own"),
        (
            {"a.yaml": "x: {K: v}\n"},
            ("a.yaml", "K", 1, "mentions"),
            "the name is not the line's own key",
        ),
        (
            {"a.yaml": "K:\n  nested: x\n"},
            ("a.yaml", "K", 1, "mentions"),
            "the value goes on past its line",
        ),
        (
            {"a.yaml": "K: x\n: : bad\n"},
            ("a.yaml", "K", 1, "mentions"),
            "the file does not parse the same way without it",
        ),
        (
            {"a.yaml": "- &a {name: K, v: 1}\n- *a\n"},
            ("a.yaml", "K", 1, "env"),
            "the file does not parse the same way without it",
        ),
        (
            {"a.yaml": "items:\n  - name: OTHER\n    env: here\n"},
            ("a.yaml", "K", 3, "env"),
            "removing its lines would change more than the binding",
        ),
        (
            {"a.yaml": "a: 1\nK: x\n"},
            ("a.yaml", "K", 1, "mentions"),
            "the name is not the line's own key",
        ),
        (
            {"a.yaml": "a:\n  - K\n"},
            ("a.yaml", "K", 2, "env"),
            "removing its lines would change more than the binding",
        ),
        (
            {"a.yaml": "env:\n  - name: OTHER\n  - name: L\n"},
            ("a.yaml", "K", 2, "env"),
            "removing its lines would change more than the binding",
        ),
        (
            {"a.yaml": "c:\n  env:\n    - name: OTHER\n  image: x\n"},
            ("a.yaml", "K", 3, "env"),
            "removing its lines would change more than the binding",
        ),
        (
            {"a.yaml": "a:\n  items:\n    - name: OTHER\n      v: 1\n  b: 2\n"},
            ("a.yaml", "K", 4, "env"),
            "removing its lines would change more than the binding",
        ),
    ],
)
def test_a_binding_that_cannot_be_removed_exactly_is_not_patched_and_says_why(
    tmp_path, files, binding, why
):
    root = write_tree(tmp_path / "t", files)
    text, refused = unbind.patch(root, document(binding))
    assert text == "" and refused == [
        f"{binding[0]}:{binding[2]} {binding[1]} (n:{binding[1]}): not patched: {why}"
    ]


def test_two_removals_that_overlap_make_one_and_a_file_too_large_is_left(tmp_path, monkeypatch):
    root = write_tree(
        tmp_path / "t",
        {
            "a.yaml": "env:\n  - name: K\n    valueFrom:\n      secretKeyRef: {name: s, key: k}\n  - name: L\n"
        },
    )
    text, refused = unbind.patch(
        root, document(("a.yaml", "K", 2, "env"), ("a.yaml", "K", 4, "env"))
    )
    assert text.count("-  - name: K\n") == 1 and refused == [
        "a.yaml:2 K (n:K): not patched: it overlaps another removal in the file"
    ]
    monkeypatch.setattr(unbind, "MAX_FILE_BYTES", 4)
    assert unbind.patch(root, document(("a.yaml", "K", 2, "env")))[1] == [
        "a.yaml:2 K (n:K): not patched: the file is too large"
    ]


def test_removals_that_together_empty_a_key_are_refused(tmp_path):
    deploy = (
        "kind: Deployment\nspec:\n  containers:\n    - name: app\n      env:\n"
        "        - name: A_DEAD\n          value: a\n        - name: B_DEAD\n          value: b\n"
        "      image: x\n"
    )
    root = write_tree(tmp_path / "t", {"d.yaml": deploy})
    text, refused = unbind.patch(
        root, document(("d.yaml", "A_DEAD", 6, "env"), ("d.yaml", "B_DEAD", 8, "env"))
    )
    assert text == "" and refused == [
        "d.yaml:6 A_DEAD (n:A_DEAD): not patched: together the removals in the file leave a key empty",
        "d.yaml:8 B_DEAD (n:B_DEAD): not patched: together the removals in the file leave a key empty",
    ]


def test_the_command_writes_the_patch_and_says_what_it_left(tmp_path, capsys):
    root = write_tree(
        tmp_path / "t",
        {**TREE, "cfg/x.json": '{\n  "STRIPE2": "{{resolve:secretsmanager:prod/s2}}"\n}\n'},
    )
    out = tmp_path / "unbind.patch"
    assert main(["clean", "bindings", root, "--out", str(out)]) == 0
    assert out.read_text().startswith("keylineage clean bindings:")
    assert (
        "keylineage: cfg/x.json:2 STRIPE2 (aws-sm:prod/s2): not patched: only YAML files are patched\n"
        in capsys.readouterr().err
    )
    assert main(["clean", "bindings", root, "--name", "NOTHING"]) == 0
    printed = capsys.readouterr()
    assert (
        printed.out == ""
        and "keylineage: no binding to remove that a patch can remove exactly\n" in printed.err
    )
    assert main(["clean", "bindings", str(tmp_path / "graph.json")]) == 1
    assert "a tree is scanned, not a saved graph" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("text", "line", "removed"),
    [
        # A comment inside the item, between its dash and its place.
        (
            "env:\n  - name: K\n    # the key\n    valueFrom: {secretKeyRef: {name: s, key: k}}\n  - name: L\n",
            4,
            "-  - name: K\n-    # the key\n-    valueFrom: {secretKeyRef: {name: s, key: k}}\n",
        ),
        # A comment after the item, about the next one, stays with the next one.
        ("env:\n  - name: K\n    # about L\n  - name: L\n", 2, "-  - name: K\n     # about L\n"),
        # An indentless list (`- name:` at the column of `env:`), the first item dead and another after it: only the item goes.
        (
            "c:\n  env:\n  - name: K\n    value: x\n  - name: L\n    value: y\n",
            3,
            "-  - name: K\n-    value: x\n",
        ),
        # Blank lines after the only item, then the next key: the item and its `env:` go, the key stays.
        ("c:\n  env:\n    - name: K\n\n  image: x\n", 3, "-  env:\n-    - name: K\n"),
    ],
)
def test_an_item_is_found_past_comments_and_blank_lines(tmp_path, text, line, removed):
    root = write_tree(tmp_path / "t", {"a.yaml": text})
    patch, refused = unbind.patch(root, document(("a.yaml", "K", line, "env")))
    assert refused == [] and removed in patch


def test_the_only_item_of_an_indentless_list_goes_with_its_key(tmp_path):
    root = write_tree(tmp_path / "t", {"a.yaml": "c:\n  env:\n  - name: K\n  image: x\n"})
    patch, refused = unbind.patch(root, document(("a.yaml", "K", 3, "env")))
    assert refused == [] and "-  env:\n-  - name: K\n" in patch


@pytest.mark.parametrize(
    ("text", "line", "why"),
    [
        ("env:\n  - name: K\n  other: 1\n", 3, "not a list item of its own"),
        ("- name: K\n", 1, "removing its lines would change more than the binding"),
    ],
)
def test_an_item_that_is_not_one_or_a_removal_that_changes_the_document_is_refused(
    tmp_path, text, line, why
):
    root = write_tree(tmp_path / "t", {"a.yaml": text})
    kind = "env" if text.lstrip().startswith(("env", "-")) else "mentions"
    name = "K" if kind == "env" else "a"
    assert unbind.patch(root, document(("a.yaml", name, line, kind)))[1] == [
        f"a.yaml:{line} {name} (n:{name}): not patched: {why}"
    ]


def test_a_name_the_code_holds_in_another_form_is_not_known_and_never_removed(tmp_path):
    # `bound-not-read`: the code holds the name, but in no form read as a read. Removing its binding could break it.
    root = write_tree(
        tmp_path / "t", {**TREE, "app.py": "import os\nos.environ['KEPT']\nNAMES = ['UNUSED']\n"}
    )
    document = scan(root)
    assert ("bound-not-read", "UNUSED") in [(g["kind"], g.get("name")) for g in document["gaps"]]
    text, _ = unbind.patch(root, document)
    assert "UNUSED" not in text and "FLOW" in text


def test_a_file_with_no_final_newline_gives_a_patch_git_apply_accepts(tmp_path):
    tree = {
        "app.py": "import os\nos.environ['KEPT']\n",
        "cfg/a.yaml": 'OTHER: 1\nDB_ALPHA: "{{resolve:secretsmanager:prod/a}}"',
        "cfg/b.yaml": 'DB_BETA: "{{resolve:secretsmanager:prod/b}}"\nKEPT: 1',
        "cfg/c.yaml": 'DB_GAMMA: "{{resolve:secretsmanager:prod/c}}"',
    }
    root = write_tree(tmp_path / "t", tree)
    text, refused = unbind.patch(root, scan(root))
    assert refused == []
    assert text.count("\\ No newline at end of file\n") == 3
    subprocess.run(["git", "init", "-q", root], check=True)
    (Path(root) / "change.patch").write_text(text)
    subprocess.run(
        ["git", "-C", root, "apply", "--check", "change.patch"], check=True, capture_output=True
    )
    subprocess.run(["git", "-C", root, "apply", "change.patch"], check=True, capture_output=True)
    assert (Path(root) / "cfg/a.yaml").read_text() == "OTHER: 1\n"
    assert (Path(root) / "cfg/b.yaml").read_text() == "KEPT: 1"
    assert (Path(root) / "cfg/c.yaml").read_text() == ""
