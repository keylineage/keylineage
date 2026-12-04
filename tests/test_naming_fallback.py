"""Tests for `keylineage.naming.fallback`: fallback reads, their collapse, default reads given the key, and renamed globals."""

from __future__ import annotations

import ast
import json
from dataclasses import replace

import pytest
from conftest import write_tree

import keylineage.naming.fallback as fallback
import keylineage.naming.spans as spans_module
from keylineage.cli import main
from keylineage.naming.apply import apply_plan
from keylineage.naming.check import evaluate
from keylineage.naming.plan import (
    NamingPlanError,
    build_plan,
    plan_from_document,
    render_plan,
)
from keylineage.naming.policy import load_policy_bytes
from keylineage.naming.spans import _parse_ts, apply_spans, collect_file_spans
from keylineage.scan import scan

OLD = "PINECONE_API_KEY"
NEW = "PINECONE__DEFAULT__PROJECT_EDITOR"
POLICY_TOML = """\
[naming]
separator = "__"
[naming.schemas.pinecone]
segments = ["provider", "project", "role"]
[naming.keys."PINECONE_API_KEY"]
provider = "pinecone"
project = "default"
role = "ProjectEditor"
"""
K8S = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: search
spec:
  template:
    spec:
      containers:
      - name: api
        env:
        - name: PINECONE_API_KEY
          valueFrom:
            secretKeyRef:
              name: search-secrets
              key: pinecone
"""
CLIENTS = '''\
"""Pinecone clients."""
from __future__ import annotations

import os

from pinecone import Pinecone

__all__ = ["PINECONE_API_KEY", "pc"]

PINECONE_API_KEY = os.environ["PINECONE_API_KEY"]
pc = Pinecone()


def other():
    return Pinecone(api_key=PINECONE_API_KEY)
'''
QUERY = """\
from app.search.clients import PINECONE_API_KEY
from . import clients


def ask():
    return PINECONE_API_KEY, clients.PINECONE_API_KEY
"""


def _policy():
    return load_policy_bytes(POLICY_TOML.encode("utf-8"))


def _patched(text: str, spans) -> str:
    return apply_spans(text.encode("utf-8"), spans).decode("utf-8")


def _py(text: str, mode: str = "introduce"):
    spans, blockers = collect_file_spans("app.py", text, ".", OLD, NEW, mode)
    return _patched(text, spans), blockers, spans


def _collapse(text: str):
    edits, covered, stray = fallback.python_collapses(
        ast.parse(text), text.encode("utf-8"), OLD, NEW
    )
    spans = [
        type(
            "S",
            (),
            {
                "start_byte": e.start,
                "end_byte": e.end,
                "old_text": e.old_text,
                "new_text": e.new_text,
                "rel": "x",
                "line": e.line,
            },
        )()
        for e in edits
    ]
    return _patched(text, spans), covered, stray


def test_python_reads_fall_back_to_the_old_name_and_collapse_back_to_their_own_form():
    text = (
        "import os\n"
        "from os import environ, getenv\n"
        "from pydantic import Field\n"
        f'a = os.environ["{OLD}"]\n'
        f"b = os.getenv('{OLD}', 'none')\n"
        f'c = environ.get("{OLD}")\n'
        f'd = getenv(key="{OLD}")\n'
        f"e = os.getenv(\n    '{OLD}'\n)\n"
        f'os.environ["{OLD}"] = "set"\n'
        f'del os.environ["{OLD}"]\n'
        f'f: str = Field(alias="{OLD}")\n'
    )
    patched, blockers, spans = _py(text)
    assert blockers == []
    assert f'a = (os.environ.get("{NEW}") or os.environ["{OLD}"])' in patched
    assert f"b = (os.getenv('{NEW}') or os.getenv('{OLD}', 'none'))" in patched
    assert f'c = (environ.get("{NEW}") or environ.get("{OLD}"))' in patched
    assert f'd = (getenv("{NEW}") or getenv(key="{OLD}"))' in patched
    assert f"e = (os.getenv('{NEW}') or os.getenv(\n    '{OLD}'\n))" in patched
    # A write, a delete and a pydantic alias switch directly.
    assert f'os.environ["{NEW}"] = "set"' in patched and f'del os.environ["{NEW}"]' in patched
    assert f'Field(alias="{NEW}")' in patched
    assert sorted({s.kind for s in spans}) == ["fallback", "replace"]
    assert {s.line for s in spans if s.kind == "fallback"} == {4, 5, 6, 7, 8}

    # A read already inside a fallback is left as it is: planning again finds nothing more to do.
    again, _, more = _py(patched)
    assert again == patched.replace(f'"{OLD}"] = "set"', f'"{NEW}"] = "set"')
    assert all(s.kind == "replace" for s in more)

    # Retire takes each fallback out, leaving the form the code had, with the new name.
    collapsed, covered, stray = _collapse(patched)
    assert collapsed == _py(text, "atomic")[0]
    assert covered == {4, 5, 6, 7, 8} and stray == set()


def test_pop_blocks_and_an_odd_literal_is_left_to_the_line_check():
    _, blockers, _ = _py(f'import os\nos.environ.pop("{OLD}")\n')
    assert blockers == [
        f"app.py:2: os.environ.pop removes {OLD}: a fallback would change what it removes (rename it with --mode atomic)"
    ]
    for odd in (
        f'os.getenv("""{OLD}""")',
        'os.getenv(\n"PINECONE_"\n"API_KEY")',
        "os.getenv(name)",
    ):
        _, blockers, spans = _py(f"import os\nx = {odd}\n")
        assert spans == [] and blockers == []


def test_a_read_the_parser_misplaces_blocks(monkeypatch):
    text = f'import os\nx = os.getenv("{OLD}")\n'
    tree = ast.parse(text)
    call = tree.body[1].value  # type: ignore[attr-defined]
    call.col_offset += 1
    edits, blockers = fallback.python_fallbacks("app.py", tree, text.encode(), OLD, NEW)
    assert edits == [] and "the parser places this read" in blockers[0]
    call.col_offset += 1  # now at `.getenv(...)`, which is not an expression at all
    edits, blockers = fallback.python_fallbacks("app.py", tree, text.encode(), OLD, NEW)
    assert edits == [] and "the parser places this read" in blockers[0]
    # and a fallback it misplaces is not collapsed: the read it holds stays live
    folded = f'import os\nx = (os.getenv("{NEW}") or os.getenv("{OLD}"))\n'
    tree = ast.parse(folded)
    tree.body[1].value.col_offset += 1  # type: ignore[attr-defined]
    edits, covered, stray = fallback.python_collapses(tree, folded.encode(), OLD, NEW)
    assert edits == [] and covered == set() and stray == {2}


@pytest.mark.parametrize(
    ("written", "collapsed"),
    [
        # The fallback's own brackets go.
        (f'print((os.getenv("{NEW}") or os.getenv("{OLD}")))', f'print(os.getenv("{NEW}"))'),
        # A call's own brackets stay, with or without a space before them.
        (f'print(os.getenv("{NEW}") or os.getenv("{OLD}"))', f'print(os.getenv("{NEW}"))'),
        (f'print (os.getenv("{NEW}") or os.getenv("{OLD}"))', f'print (os.getenv("{NEW}"))'),
        # Brackets after a word stay: they keep it apart from what follows.
        (f'x = not(os.getenv("{NEW}") or os.getenv("{OLD}"))', f'x = not(os.getenv("{NEW}"))'),
        # No brackets at all.
        (f'x = os.getenv("{NEW}") or os.getenv("{OLD}")', f'x = os.getenv("{NEW}")'),
        # A closing bracket that is not the fallback's.
        (f'x = [(os.getenv("{NEW}") or os.getenv("{OLD}"))]', f'x = [os.getenv("{NEW}")]'),
        (f'x = (os.getenv("{NEW}") or os.getenv("{OLD}"), 1)', f'x = (os.getenv("{NEW}"), 1)'),
        (f'x = f(1, (os.getenv("{NEW}") or os.getenv("{OLD}")))', f'x = f(1, os.getenv("{NEW}"))'),
    ],
)
def test_collapse_keeps_brackets_that_are_not_the_fallbacks_own(written, collapsed):
    patched, covered, stray = _collapse(f"import os\n{written}\n")
    assert patched == f"import os\n{collapsed}\n" and covered == {2} and stray == set()


def test_collapse_leaves_other_reads_of_the_old_name_live():
    text = (
        f'import os\nx = (os.getenv("{NEW}") or os.getenv("{OLD}"))\ny = os.getenv("{OLD}")\nz = os.environ.pop("{OLD}")\n'
        f'a = os.getenv("OTHER") or os.getenv("{OLD}")\nb = os.getenv("{NEW}") or os.environ.pop("{OLD}")\n'
    )
    _, covered, stray = _collapse(text)
    assert covered == {2} and stray == {3, 4, 5, 6}


JS = f"""\
const a = process.env.{OLD};
const b = import.meta.env["{OLD}"];
const c = Bun.env.{OLD};
const d = Deno.env.get('{OLD}');
const {{ {OLD} }} = process.env;
const {{ {OLD}: e }} = Bun.env;
process.env.{OLD} = "set";
delete process.env.{OLD};
process.env.{OLD}++;
const f = process.env[`{OLD}`];
const g = process.env[x];
const {{ other }} = process.env;
const [h] = process.env;
const {{ i }} = config;
const j = cfg["{OLD}"];
k = process.env.{OLD};
const l = fetch("{OLD}");
"""


def _js(text: str, mode: str = "introduce", rel: str = "web.ts"):
    spans, blockers = collect_file_spans(rel, text, ".", OLD, NEW, mode)
    return _patched(text, spans), blockers


def _js_collapse(text: str, rel: str = "web.ts"):
    raw = text.encode("utf-8")
    edits, covered, stray = fallback.js_collapses(_parse_ts("ts", raw), raw, OLD, NEW)
    spans = [
        type(
            "S",
            (),
            {
                "start_byte": e.start,
                "end_byte": e.end,
                "old_text": e.old_text,
                "new_text": e.new_text,
                "rel": rel,
                "line": e.line,
            },
        )()
        for e in edits
    ]
    return _patched(text, spans), covered, stray


def test_javascript_reads_fall_back_and_collapse():
    patched, blockers = _js(JS)
    assert blockers == []
    assert f"const a = (process.env.{NEW} || process.env.{OLD});" in patched
    assert f'const b = (import.meta.env["{NEW}"] || import.meta.env["{OLD}"]);' in patched
    assert f"const c = (Bun.env.{NEW} || Bun.env.{OLD});" in patched
    assert f"const d = (Deno.env.get('{NEW}') || Deno.env.get('{OLD}'));" in patched
    assert f"const {{ {NEW}: {OLD} = process.env.{OLD} }} = process.env;" in patched
    assert f"const {{ {NEW}: e = Bun.env.{OLD} }} = Bun.env;" in patched
    assert f'process.env.{NEW} = "set";' in patched
    assert f"delete process.env.{NEW};" in patched and f"process.env.{NEW}++;" in patched
    assert f"const f = (process.env[`{NEW}`] || process.env[`{OLD}`]);" in patched
    assert f"k = (process.env.{NEW} || process.env.{OLD});" in patched

    again, _ = _js(patched)
    assert again == patched

    collapsed, covered, stray = _js_collapse(patched)
    assert collapsed == _js(JS, "atomic")[0]
    assert covered == {1, 2, 3, 4, 5, 6, 10, 16} and stray == set()


def test_javascript_fallback_edges():
    _, blockers = _js(f"const {{ {OLD}: e = 'x' }} = process.env;\n")
    assert blockers == [
        f"web.ts:1: a destructured read of {OLD} with a default of its own: rename it by hand"
    ]
    # A condition's own brackets, and brackets after a word, stay; `??` is a fallback too.
    text = (
        f"if (process.env.{NEW} || process.env.{OLD}) {{}}\n"
        f"const t = typeof(process.env.{NEW} || process.env.{OLD});\n"
        f"const n = process.env.{NEW} ?? process.env.{OLD};\n"
        f"const s = process.env.{OLD};\n"
        f"const {{ {OLD} }} = process.env;\n"
        f"const {{ {OLD}: k }} = process.env;\n"
        f"const w = process.env.{NEW} || process.env.OTHER;\n"
        f"const p = process.env.{NEW} + process.env.{OLD};\n"
    )
    collapsed, covered, stray = _js_collapse(text)
    assert collapsed.splitlines()[:3] == [
        f"if (process.env.{NEW}) {{}}",
        f"const t = typeof(process.env.{NEW});",
        f"const n = process.env.{NEW};",
    ]
    assert covered == {1, 2, 3} and stray == {4, 5, 6, 8}


def test_a_client_that_read_the_key_by_default_is_given_it():
    def give(
        text: str,
        mode: str = "introduce",
        renamed: bool = False,
        line: int = 0,
        short: str = "Pinecone",
    ):
        at = line or next(n + 1 for n, row in enumerate(text.splitlines()) if f"{short}(" in row)
        edits, blockers = fallback.pass_key("app.py", text, at, short, OLD, NEW, mode, renamed)
        spans = [
            type(
                "S",
                (),
                {
                    "start_byte": e.start,
                    "end_byte": e.end,
                    "old_text": e.old_text,
                    "new_text": e.new_text,
                    "rel": "app.py",
                    "line": e.line,
                },
            )()
            for e in edits
        ]
        return (_patched(text, spans) if not blockers else ""), blockers, [e.kind for e in edits]

    # No global: the fallback read itself, with `import os` after the docstring and __future__ imports.
    text = '"""Doc."""\nfrom __future__ import annotations\n\nfrom pinecone import Pinecone\n\npc = Pinecone()\n'
    patched, blockers, kinds = give(text)
    assert patched == (
        '"""Doc."""\nfrom __future__ import annotations\n\nimport os\nfrom pinecone import Pinecone\n\n'
        f'pc = Pinecone(api_key=(os.getenv("{NEW}") or os.getenv("{OLD}")))\n'
    )
    assert sorted(kinds) == ["fallback", "import"]
    # Atomic reads the new name only; arguments already given are kept, trailing comma and all.
    text = 'import os\nfrom pinecone import Pinecone\npc = Pinecone(\n    host="h",\n)\n'
    patched, _, kinds = give(text, "atomic")
    assert f'host="h", api_key=os.getenv("{NEW}"),\n)' in patched and kinds == ["insert"]
    # A decorated first statement: the import goes above its decorators.
    text = "@decorate\ndef make():\n    return Pinecone()\n"
    patched, _, _ = give(text)
    assert patched.startswith("import os\n@decorate\n")
    # A module-level name that holds the key, in reach of the call.
    text = f'import os\nfrom pinecone import Pinecone\nKEY = os.getenv("{OLD}")\npc = Pinecone()\n'
    assert "pc = Pinecone(api_key=KEY)" in give(text)[0]
    assert f"pc = Pinecone(api_key={NEW})" in give(text, renamed=True)[0]
    assert give(text)[2] == ["argument"]
    # Defined after the call at module level: out of reach. Inside a function, in reach.
    text = f'import os\nfrom pinecone import Pinecone\npc = Pinecone()\nKEY = os.getenv("{OLD}")\n'
    assert give(text)[2] == ["fallback"]
    text = f'import os\nfrom pinecone import Pinecone\ndef f():\n    return Pinecone()\nKEY = os.getenv("{OLD}")\n'
    assert "return Pinecone(api_key=KEY)" in give(text)[0]
    # A name that is also a local somewhere is not used.
    text = f'import os\nfrom pinecone import Pinecone\nKEY = os.getenv("{OLD}")\ndef f(KEY):\n    return Pinecone()\n'
    assert give(text)[2] == ["fallback"]

    blocked = [
        (
            "import os\nfrom pinecone import Pinecone\npc = Pinecone(); qc = Pinecone()\n",
            "not one call to Pinecone()",
        ),
        ("from x import os\npc = Pinecone()\n", "os cannot be imported here"),
        ('"""Doc."""; pc = Pinecone()\n', "os cannot be imported here"),
        (f'import os\npc = Pinecone(api_key=os.getenv("{OLD}"))\n', "cannot be read"),
        ("pc = Pinecone(\n", "could not be parsed"),
    ]
    for text, why in blocked:
        assert why in give(text)[1][0]
    _, blockers = fallback.pass_key(
        "app.py", "c = Anthropic()\n", 1, "Anthropic", "ANTHROPIC_API_KEY", NEW, "introduce", False
    )
    assert blockers == [
        "app.py:1: Anthropic() reads ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN by its own default: which one is the key is not known, so pass it by hand"
    ]


def _tree(tmp_path, files, name="repo"):
    root = write_tree(tmp_path / name, files)
    (tmp_path / name / ".git").mkdir(exist_ok=True)
    return root


def test_introduce_then_retire_with_both_flags(tmp_path):
    files = {
        "k8s.yaml": K8S,
        "app/__init__.py": "",
        "app/search/__init__.py": "",
        "app/search/clients.py": CLIENTS,
        "app/search/query.py": QUERY,
        "app/search/loose.py": 'from app.search import clients\nx = getattr(clients, "PINECONE_API_KEY")\n',
        "app/web.js": f"const key = process.env.{OLD};\n",
    }
    root = _tree(tmp_path, files)
    policy = _policy()

    blocked = build_plan(root, policy, POLICY_TOML)
    assert blocked.renames == ()
    assert "--rewrite-default-reads would pass the key explicitly" in blocked.skipped[0]["detail"]

    plan = build_plan(root, policy, POLICY_TOML, rewrite_default_reads=True, rename_globals=True)
    (rename,) = plan.renames
    assert (rename.fallbacks, rename.through_names) == (2, 1)
    # The old binding stays through the overlap; the getattr is for a person to change.
    assert [hit.file for hit in rename.manual_review] == ["app/search/loose.py", "k8s.yaml"]
    text = render_plan(root, plan)
    assert "(introduce, scope=all, rewrite-default-reads, rename-globals)" in text
    assert (
        "2 read(s) falling back to the old name, 1 client(s) given the key through a module-level name"
        in text
    )
    assert plan_from_document(json.loads(json.dumps(plan.to_document()))) == plan

    assert apply_plan(plan, root=root, approve=plan.digest()).verified
    clients = (tmp_path / "repo/app/search/clients.py").read_text()
    assert f'{NEW} = (os.environ.get("{NEW}") or os.environ["{OLD}"])' in clients
    assert (
        f"pc = Pinecone(api_key={NEW})" in clients and f"return Pinecone(api_key={NEW})" in clients
    )
    assert f'__all__ = ["{NEW}", "pc"]' in clients
    query = (tmp_path / "repo/app/search/query.py").read_text()
    assert query == QUERY.replace(OLD, NEW)
    assert (
        tmp_path / "repo/app/web.js"
    ).read_text() == f"const key = (process.env.{NEW} || process.env.{OLD});\n"

    retire = build_plan(root, policy, POLICY_TOML, mode="retire")
    assert [f.rel for f in retire.files] == ["app/search/clients.py", "app/web.js", "k8s.yaml"]
    assert apply_plan(retire, root=root, approve=retire.digest()).verified
    assert (tmp_path / "repo/app/search/clients.py").read_text() == CLIENTS.replace(
        OLD, NEW
    ).replace("pc = Pinecone()", f"pc = Pinecone(api_key={NEW})")
    assert (tmp_path / "repo/app/web.js").read_text() == f"const key = process.env.{NEW};\n"
    assert OLD not in (tmp_path / "repo/k8s.yaml").read_text()


def test_atomic_with_both_flags_and_through_names_in_verification(tmp_path):
    root = _tree(
        tmp_path,
        {
            "k8s.yaml": K8S,
            "app.py": f'import os\nfrom pinecone import Pinecone\nKEY = os.getenv("{OLD}")\npc = Pinecone()\n',
        },
    )
    plan = build_plan(
        root, _policy(), POLICY_TOML, mode="atomic", rewrite_default_reads=True, rename_globals=True
    )
    assert plan.renames[0].through_names == 1 and plan.renames[0].fallbacks == 0
    wrong = replace(plan, renames=(replace(plan.renames[0], through_names=0),))
    with pytest.raises(NamingPlanError, match="graph edges changed"):
        apply_plan(wrong, root=root, approve=wrong.digest())
    assert apply_plan(plan, root=root, approve=plan.digest()).verified
    assert (
        (tmp_path / "repo/app.py").read_text()
        == f'import os\nfrom pinecone import Pinecone\n{NEW} = os.getenv("{NEW}")\npc = Pinecone(api_key={NEW})\n'
    )


def test_introduce_verification_counts_the_fallbacks(tmp_path):
    root = _tree(
        tmp_path,
        {
            "k8s.yaml": K8S,
            "app.py": f'import os\nKEY = os.getenv("{OLD}")\nB = os.environ["{OLD}"]\n',
        },
    )
    plan = build_plan(root, _policy(), POLICY_TOML)
    assert plan.renames[0].fallbacks == 2
    for fewer in (0, 1):
        wrong = replace(plan, renames=(replace(plan.renames[0], fallbacks=fewer),))
        with pytest.raises(NamingPlanError, match="did not switch cleanly"):
            apply_plan(wrong, root=root, approve=wrong.digest())


def test_flags_are_refused_where_they_change_nothing_and_kept_in_the_plan(tmp_path):
    root = _tree(tmp_path, {"k8s.yaml": K8S, "app.py": f'import os\nKEY = os.getenv("{OLD}")\n'})
    for mode, scope in (("retire", "all"), ("introduce", "config")):
        with pytest.raises(NamingPlanError, match="change code as a rename starts"):
            build_plan(root, _policy(), POLICY_TOML, mode=mode, scope=scope, rename_globals=True)
    plan = build_plan(root, _policy(), POLICY_TOML, rename_globals=True)
    document = plan.to_document()
    assert document["schema"] == "2.1" and document["rename_globals"] is True
    for field, value in (("rename_globals", "yes"), ("rewrite_default_reads", None)):
        with pytest.raises(NamingPlanError, match="must be true or false"):
            plan_from_document(document | {field: value})
    bad = json.loads(json.dumps(document))
    bad["renames"][0]["fallbacks"] = -1
    with pytest.raises(NamingPlanError, match="rename entry is malformed"):
        plan_from_document(bad)
    bad["renames"][0]["fallbacks"] = True
    with pytest.raises(NamingPlanError, match="rename entry is malformed"):
        plan_from_document(bad)


def test_retire_blocks_on_live_reads_and_on_scope_config(tmp_path):
    fallback = f'import os\nKEY = (os.getenv("{NEW}") or os.getenv("{OLD}"))\n'
    bound = (
        K8S
        + f"        - name: {NEW}\n          valueFrom:\n            secretKeyRef:\n              name: search-secrets\n              key: pinecone\n"
    )
    root = _tree(
        tmp_path,
        {
            "k8s.yaml": bound,
            "app.py": fallback,
            "main.go": f'package main\nimport "os"\nvar k = os.Getenv("{OLD}")\n',
            "broken.py": f'import os\nx = os.getenv("{OLD}")\n',
        },
        "live",
    )
    (tmp_path / "live" / "broken.py").write_text(f'import os\nx = os.getenv("{OLD}")\n')
    plan = build_plan(root, _policy(), POLICY_TOML, mode="retire")
    detail = plan.skipped[0]["detail"]
    assert "still read by code at broken.py:2, main.go:3" in detail
    root = _tree(tmp_path, {"k8s.yaml": bound, "app.py": fallback}, "config")
    plan = build_plan(root, _policy(), POLICY_TOML, mode="retire", scope="config")
    assert (
        "code still falls back to it at app.py:2; retire with --scope all"
        in plan.skipped[0]["detail"]
    )
    assert build_plan(root, _policy(), POLICY_TOML, mode="retire").files[0].rel == "app.py"


def test_a_read_in_a_file_that_does_not_parse_stays_live(tmp_path, monkeypatch):
    bound = (
        K8S
        + f"        - name: {NEW}\n          valueFrom:\n            secretKeyRef:\n              name: search-secrets\n              key: pinecone\n"
    )
    root = _tree(
        tmp_path,
        {
            "k8s.yaml": bound,
            "app.py": f'import os\nKEY = (os.getenv("{NEW}") or os.getenv("{OLD}"))\n',
        },
    )
    real = spans_module.read_text
    monkeypatch.setattr(
        spans_module,
        "read_text",
        lambda root, rel: "def (:\n" if rel == "app.py" else real(root, rel),
    )
    plan = build_plan(root, _policy(), POLICY_TOML, mode="retire")
    assert "still read by code at app.py:2" in plan.skipped[0]["detail"]


def test_a_config_only_introduce_is_not_held_by_what_code_does(tmp_path):
    code = f'import os\nos.environ.pop("{OLD}")\n'
    js = f"const {{ {OLD}: k = 'x' }} = process.env;\n"
    root = _tree(tmp_path, {"k8s.yaml": K8S, "app.py": code, "web.js": js})
    assert build_plan(root, _policy(), POLICY_TOML).renames == ()
    plan = build_plan(root, _policy(), POLICY_TOML, scope="config")
    assert [f.rel for f in plan.files] == ["k8s.yaml"]


def test_introduce_marks_what_it_switched_directly(tmp_path):
    root = _tree(
        tmp_path,
        {"k8s.yaml": K8S, "main.go": f'package main\nimport "os"\nvar k = os.Getenv("{OLD}")\n'},
    )
    plan = build_plan(root, _policy(), POLICY_TOML)
    assert (
        "Switched directly, with no fallback to the old name (1): set the new name wherever these run before applying\n  main.go:3"
        in render_plan(root, plan)
    )


def test_a_javascript_default_read_stays_blocked_with_the_flag(tmp_path):
    root = _tree(
        tmp_path,
        {
            "k8s.yaml": K8S,
            "web.js": "import { Pinecone } from '@pinecone-database/pinecone';\nconst pc = new Pinecone();\n",
        },
    )
    plan = build_plan(root, _policy(), POLICY_TOML, rewrite_default_reads=True)
    assert "SDK implicit default read" in plan.skipped[0]["detail"]


def test_cli_passes_both_flags(tmp_path, capsys):
    root = _tree(
        tmp_path,
        {
            "k8s.yaml": K8S,
            "app.py": f'import os\nfrom pinecone import Pinecone\nKEY = os.getenv("{OLD}")\npc = Pinecone()\n',
        },
    )
    policy = tmp_path / "naming.toml"
    policy.write_text(POLICY_TOML)
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy),
                "--rewrite-default-reads",
                "--rename-globals",
            ]
        )
        == 0
    )
    assert "rewrite-default-reads, rename-globals" in capsys.readouterr().out


GLOBAL = f'import os\nKEY = os.getenv("{OLD}")\n'


def _globals(tmp_path, files, name="g", defining=("pkg/mod.py",)):
    root = _tree(tmp_path, files, name)
    rels = sorted(rel for rel in files)
    edits, blockers, review = fallback.rename_globals(
        root, rels, frozenset({"."}), list(defining), OLD, NEW
    )
    patched = {}
    for rel in rels:
        mine = [
            type(
                "S",
                (),
                {
                    "start_byte": e.start,
                    "end_byte": e.end,
                    "old_text": e.old_text,
                    "new_text": e.new_text,
                    "rel": rel,
                    "line": e.line,
                },
            )()
            for r, e in edits
            if r == rel
        ]
        if mine:
            patched[rel] = _patched(files[rel], mine)
    return patched, blockers, review


def test_globals_are_renamed_through_every_import_form(tmp_path):
    files = {
        "src/pkg/__init__.py": "",
        "src/pkg/mod.py": GLOBAL + "KEY: str\ndef f():\n    return KEY\nclass C:\n    k = KEY\n",
        "src/pkg/a.py": "from pkg.mod import KEY\nprint(KEY)\n",
        "src/pkg/b.py": "from pkg.mod import KEY as K\nKEY = 1\nprint(K, KEY)\n",
        "src/pkg/c.py": "import pkg.mod\nprint(pkg.mod.KEY)\n",
        "src/pkg/d.py": "import pkg.mod as m\nprint(m.KEY, m.other, z.KEY)\n",
        "src/pkg/e.py": "from pkg import mod\nprint(mod.KEY)\n",
        "src/pkg/f.py": "from .mod import KEY\nfrom . import mod as M\nprint(KEY, M.KEY)\n",
        "src/pkg/g.py": "from pkg.mod import other\nimport json\nprint(json.KEY)\n",
        "src/pkg/h.py": "def (:\n    KEY\n",
        "src/pkg/i.py": "from ..... import KEY\n",
    }
    patched, blockers, review = _globals(tmp_path, files, defining=("src/pkg/mod.py",))
    assert blockers == [
        f"src/pkg/mod.py:3: {OLD.replace(OLD, 'KEY')} is bound here as well: rename it by hand"
    ]
    del files["src/pkg/mod.py"]
    files["src/pkg/mod.py"] = GLOBAL + "def f():\n    return KEY\nclass C:\n    k = KEY\n"
    # An importer that holds no key of its own may be among the files that read it: it is read once.
    patched, blockers, review = _globals(
        tmp_path, files, "g2", defining=("src/pkg/mod.py", "src/pkg/a.py")
    )
    assert blockers == []
    assert (
        patched["src/pkg/mod.py"]
        == GLOBAL.replace("KEY =", f"{NEW} =")
        + f"def f():\n    return {NEW}\nclass C:\n    k = {NEW}\n"
    )
    assert patched["src/pkg/a.py"] == f"from pkg.mod import {NEW}\nprint({NEW})\n"
    assert patched["src/pkg/b.py"] == f"from pkg.mod import {NEW} as K\nKEY = 1\nprint(K, KEY)\n"
    assert patched["src/pkg/c.py"] == f"import pkg.mod\nprint(pkg.mod.{NEW})\n"
    assert patched["src/pkg/d.py"] == f"import pkg.mod as m\nprint(m.{NEW}, m.other, z.KEY)\n"
    assert patched["src/pkg/e.py"] == f"from pkg import mod\nprint(mod.{NEW})\n"
    assert (
        patched["src/pkg/f.py"]
        == f"from .mod import {NEW}\nfrom . import mod as M\nprint({NEW}, M.{NEW})\n"
    )
    assert "src/pkg/g.py" not in patched
    # Every file that imports the module is searched by hand for the name in strings: g.py too.
    assert review == [("KEY", (*(f"src/pkg/{f}.py" for f in "abcdefg"), "src/pkg/mod.py"))]


def test_a_package_init_and_all(tmp_path):
    files = {
        "pkg/__init__.py": (
            f'import os\nTOKEN: str = os.getenv("{OLD}")\nSECOND = os.environ["{OLD}"]\n'
            '__all__ = ("TOKEN", "x")\n__all__ += ["""TOKEN"""]\n__all__ = list(__all__)\nx: int = 1\n'
        ),
        "pkg/use.py": "from . import TOKEN\nfrom pkg import TOKEN as T\n",
        "other.py": "from pkg import TOKEN\n",
    }
    _, blockers, _ = _globals(tmp_path, files, defining=("pkg/__init__.py",))
    # Two globals cannot both take the key's one new name.
    assert blockers == [
        "pkg/__init__.py: TOKEN, SECOND all hold the key and cannot all take its one new name: rename them by hand"
    ]
    files["pkg/__init__.py"] = files["pkg/__init__.py"].replace(
        f'SECOND = os.environ["{OLD}"]\n', ""
    )
    patched, blockers, _ = _globals(tmp_path, files, "g2", defining=("pkg/__init__.py",))
    assert blockers == []
    assert f'__all__ = ("{NEW}", "x")' in patched["pkg/__init__.py"]
    assert patched["pkg/use.py"] == f"from . import {NEW}\nfrom pkg import {NEW} as T\n"
    assert patched["other.py"] == f"from pkg import {NEW}\n"


@pytest.mark.parametrize(
    ("files", "why"),
    [
        (
            {"pkg/mod.py": GLOBAL + "def f(KEY):\n    return KEY\n"},
            "pkg/mod.py:3: KEY is bound here as well",
        ),
        (
            {"pkg/mod.py": GLOBAL + "def f():\n    global KEY\n"},
            "pkg/mod.py:4: KEY is bound here as well",
        ),
        (
            {"pkg/mod.py": GLOBAL + "def f():\n    KEY = 1\n    return KEY\n"},
            "pkg/mod.py:4: KEY is bound here as well",
        ),
        (
            {"pkg/mod.py": GLOBAL + "def g():\n    def f():\n        return KEY\n    KEY = 1\n"},
            "KEY is a local name in g",
        ),
        (
            {"pkg/mod.py": GLOBAL + f"{NEW} = 1\n"},
            f"pkg/mod.py: {NEW} is already a name in this file",
        ),
        (
            {"pkg/mod.py": GLOBAL, "pkg/use.py": "from pkg.mod import *\n"},
            "imports * from the module that defines KEY",
        ),
        (
            {"pkg/mod.py": GLOBAL, "pkg/use.py": f"from pkg.mod import KEY\n{NEW} = 2\n"},
            f"pkg/use.py: {NEW} is already a name in this file",
        ),
        (
            {"pkg/mod.py": GLOBAL, "pkg/use.py": "from pkg.mod import KEY\nKEY = 2\n"},
            "pkg/use.py:2: KEY is bound here as well",
        ),
        (
            {"pkg/mod.py": GLOBAL, "a/mod.py": "", "pkg/use.py": "from mod import KEY\n"},
            "imports KEY from a module that names more than one file",
        ),
        (
            {"pkg/mod.py": GLOBAL, "a/mod.py": "", "pkg/use.py": "import mod\nmod.KEY\n"},
            "uses KEY from a module in another repository, or more than one",
        ),
        (
            {
                "pkg/mod.py": GLOBAL,
                "a/mod.py": "",
                "pkg/use.py": "from . import mod\nfrom x import mod as y\nmod.KEY\n",
            },
            None,
        ),
    ],
)
def test_globals_block_where_the_rename_is_not_safe(tmp_path, files, why):
    _, blockers, _ = _globals(tmp_path, files)
    if why is None:
        assert blockers == []
    else:
        assert any(why in b for b in blockers), blockers


def test_globals_in_another_repository_block(tmp_path):
    files = {
        "svc/pkg/mod.py": GLOBAL,
        "web/pkg/use.py": "from pkg.mod import KEY\n",
        "web/x.py": "import pkg.mod\npkg.mod.KEY\n",
        "web/y.py": "from pkg import mod\nmod.KEY\n",
    }
    root = write_tree(tmp_path / "multi", files)
    for repo in ("svc", "web"):
        (tmp_path / "multi" / repo / ".git").mkdir()
    _, blockers, _ = fallback.rename_globals(
        root, sorted(files), frozenset({"svc", "web"}), ["svc/pkg/mod.py"], OLD, NEW
    )
    assert blockers == [
        "web/pkg/use.py:1: imports KEY from a module that is in another repository: rename it by hand",
        "web/x.py:1: uses KEY from a module in another repository, or more than one: rename it by hand",
        "web/y.py:1: uses KEY from a module in another repository, or more than one: rename it by hand",
    ]
    # A repository with its own module of that name imports its own.
    files["web/pkg/mod.py"] = ""
    root = write_tree(tmp_path / "multi", files)
    _, blockers, _ = fallback.rename_globals(
        root, sorted(files), frozenset({"svc", "web"}), ["svc/pkg/mod.py"], OLD, NEW
    )
    assert blockers == []


def test_globals_skip_names_already_new_and_odd_targets(tmp_path):
    files = {
        "pkg/mod.py": f'import os\n{NEW} = os.getenv("{OLD}")\n',
        "pkg/x.txt": "",
        "pkg/broken.py": "def (:\n",
    }
    patched, blockers, review = _globals(tmp_path, files, defining=("pkg/mod.py", "pkg/broken.py"))
    assert patched == {} and blockers == [] and review == []
    root = _tree(tmp_path, {"pkg/mod.py": GLOBAL}, "odd")
    _, blockers, _ = fallback.rename_globals(
        root, ["pkg/mod.py"], frozenset({"."}), ["pkg/mod.py"], OLD, "NOT-A-NAME"
    )
    assert blockers == ["pkg/mod.py:2: NOT-A-NAME cannot be a Python name"]


def test_globals_whose_positions_the_parser_misplaces_block(tmp_path, monkeypatch):
    real = fallback._module

    def shifted(rel, text):
        module = real(rel, text)
        for node in ast.walk(module.tree):
            if (
                isinstance(node, (ast.Name, ast.alias))
                and getattr(node, "id", getattr(node, "name", "")) == "KEY"
            ):
                node.col_offset += 1
            if isinstance(node, ast.Attribute) and node.attr == "KEY":
                node.end_col_offset += 1
        return module

    monkeypatch.setattr(fallback, "_module", shifted)
    files = {
        "pkg/mod.py": GLOBAL + "print(KEY)\n",
        "pkg/a.py": "from pkg.mod import KEY\n",
        "pkg/b.py": "import pkg.mod\npkg.mod.KEY\n",
    }
    _, blockers, _ = _globals(tmp_path, files)
    assert blockers == [
        "pkg/a.py:1: the parser places KEY elsewhere: rename it by hand",
        "pkg/b.py:2: the parser places pkg.mod.KEY elsewhere: rename it by hand",
        "pkg/mod.py:2: the parser places KEY elsewhere: rename it by hand",
        "pkg/mod.py:3: the parser places KEY elsewhere: rename it by hand",
    ]


def test_scopes_that_cannot_be_read_block(monkeypatch):
    module = fallback._module("m.py", GLOBAL)

    def refuse(*_):
        raise SyntaxError("no")

    monkeypatch.setattr(fallback.symtable, "symtable", refuse)
    assert fallback._one_name(module, "KEY", module.tree.body[1].targets[0]) == [
        "m.py: the file's scopes cannot be read"
    ]  # type: ignore[attr-defined]


def test_module_names_and_relative_imports():
    assert fallback._module_names("svc/src/pkg/mod.py", "svc") == {"src.pkg.mod", "pkg.mod", "mod"}
    assert fallback._module_names("pkg/__init__.py", ".") == {"pkg"}
    assert fallback._module_names("my-app/mod.py", ".") == {"mod"}
    assert fallback._relative("pkg/a.py", 1, "mod") == {"pkg/mod.py", "pkg/mod/__init__.py"}
    assert fallback._relative("a.py", 1, None) == {"__init__.py"}
    assert fallback._relative("pkg/sub/a.py", 2, "mod") == {"pkg/mod.py", "pkg/mod/__init__.py"}
    assert fallback._relative("a.py", 3, "x") == set()


# Found in review: the cases below each changed what the plan does.


def test_globals_follow_a_name_a_package_passes_on(tmp_path):
    files = {
        "pkg/__init__.py": "from pkg.mod import KEY\n__all__ = ['KEY']\n",
        "pkg/mod.py": GLOBAL,
        "pkg/alias.py": "from pkg.mod import KEY as K\n",
        "use.py": "from pkg import KEY\nprint(KEY)\n",
        "far.py": "import pkg\nprint(pkg.KEY)\n",
        "aliased.py": "from pkg.alias import KEY\n",
    }
    patched, blockers, review = _globals(tmp_path, files)
    assert blockers == []
    assert patched["pkg/__init__.py"] == f"from pkg.mod import {NEW}\n__all__ = ['{NEW}']\n"
    assert patched["use.py"] == f"from pkg import {NEW}\nprint({NEW})\n"
    assert patched["far.py"] == f"import pkg\nprint(pkg.{NEW})\n"
    # An alias keeps its own name, so it passes on nothing of this one.
    assert patched["pkg/alias.py"] == f"from pkg.mod import {NEW} as K\n"
    assert "aliased.py" not in patched
    assert review == [
        (
            "KEY",
            ("far.py", "pkg/__init__.py", "pkg/alias.py", "pkg/mod.py", "use.py"),
        )
    ]


@pytest.mark.parametrize(
    ("text", "blocked"),
    [
        (f"foo()\nprocess.env.{OLD}.split(',')\n", True),
        (f"foo() // a comment\nprocess.env.{OLD}.split(',')\n", True),
        (f"foo();\nprocess.env.{OLD}.split(',')\n", False),
        (f"if (x) {{\nprocess.env.{OLD}.split(',')\n}}\n", False),
        (f"process.env.{OLD}.split(',')\n", False),
        (f"foo()\nconst k = process.env.{OLD}\n", False),
        (f"foo()\nx = process.env.{OLD}\n", False),
    ],
)
def test_a_javascript_fallback_never_opens_a_statement_that_runs_on(text, blocked):
    patched, blockers = _js(text, rel="web.js")
    if blocked:
        assert patched == text
        assert blockers == [
            "web.js:2: a fallback here would start the statement with a bracket, joining it to the line before: end that line with ; first"
        ]
    else:
        assert blockers == []
        assert f"(process.env.{NEW} || process.env.{OLD})" in patched


def test_a_site_already_explained_is_not_explained_twice(tmp_path):
    root = _tree(tmp_path, {"k8s.yaml": K8S, "web.js": f"foo()\nprocess.env.{OLD}.split(',')\n"})
    plan = build_plan(root, _policy(), POLICY_TOML)
    assert plan.skipped[0]["detail"] == (
        "web.js:2: a fallback here would start the statement with a bracket, joining it to the line before: end that line with ; first"
    )


@pytest.mark.parametrize(
    ("first", "collapses"),
    [
        (f'os.environ.get("{NEW}")', True),
        (f'os.getenv("{NEW}")', True),
        (f'os.getenv("{NEW}", "x")', False),
        (f'os.getenv("{NEW}", default="x")', False),
        (f'os.environ["{NEW}"]', False),
    ],
)
def test_only_the_fallback_this_tool_writes_collapses(first, collapses):
    text = f'import os\nk = ({first} or os.getenv("{OLD}"))\n'
    patched, _, stray = _collapse(text)
    if collapses:
        assert patched == f'import os\nk = os.getenv("{NEW}")\n'
        assert stray == set()
    else:
        assert patched == text
        assert stray == {2}


ANTHROPIC_TOML = """\
[naming]
separator = "__"
[naming.schemas.anthropic]
segments = ["provider", "project"]
[naming.keys."ANTHROPIC_API_KEY"]
provider = "anthropic"
project = "default"
"""


def test_the_hint_is_given_only_for_a_client_the_flag_can_give_the_key(tmp_path):
    assert fallback.passable("Pinecone", OLD)
    assert not fallback.passable("Pinecone", "OTHER")
    assert not fallback.passable("Anthropic", "ANTHROPIC_API_KEY")
    assert not fallback.passable("Nothing", OLD)
    root = _tree(
        tmp_path,
        {
            "k8s.yaml": K8S.replace(OLD, "ANTHROPIC_API_KEY"),
            "app.py": "from anthropic import Anthropic\nc = Anthropic()\n",
        },
    )
    policy = load_policy_bytes(ANTHROPIC_TOML.encode("utf-8"))
    plain = build_plan(root, policy, ANTHROPIC_TOML)
    assert "SDK implicit default read" in plain.skipped[0]["detail"]
    assert "--rewrite-default-reads" not in plain.skipped[0]["detail"]
    flagged = build_plan(root, policy, ANTHROPIC_TOML, rewrite_default_reads=True)
    assert "which one is the key is not known" in flagged.skipped[0]["detail"]


def test_two_code_repositories_one_deployment_feeds_stay_blocked(tmp_path):
    files = {
        "deploy/k8s.yaml": K8S,
        "a/app.py": f'import os\nk = os.environ["{OLD}"]\n',
        "b/app.py": f'import os\nk = os.environ["{OLD}"]\n',
    }
    root = write_tree(tmp_path / "t", files)
    for repo in ("deploy", "a", "b"):
        (tmp_path / "t" / repo / ".git").mkdir()
    for mode in ("atomic", "introduce"):
        plan = build_plan(
            root, _policy(), POLICY_TOML, mode=mode, deploys=[("deploy", "a"), ("deploy", "b")]
        )
        # Renaming one and not the other would change the binding the other still reads.
        assert plan.renames == ()
        assert [s["status"] for s in plan.skipped] == ["collision", "collision"]


def test_the_check_says_a_rename_is_under_way(tmp_path):
    root = _tree(tmp_path, {"k8s.yaml": K8S, "app.py": f'import os\nk = os.environ["{OLD}"]\n'})
    plan = build_plan(root, _policy(), POLICY_TOML)
    apply_plan(plan, root=root, approve=plan.digest())

    def detail(root):
        items = evaluate(scan(root), _policy())["items"]
        return next(i["detail"] for i in items if i["name"] == OLD)

    assert detail(root) == (
        f"rename under way: code reads {NEW} first, falling back; retire {OLD} once nothing sets it"
    )
    # A read of the old name with no fallback is a collision as before.
    (tmp_path / "repo" / "late.py").write_text(f'import os\nj = os.environ["{OLD}"]\n')
    assert detail(root).startswith(f"target {NEW} already exists")


# Found by the mutation run: each was right, and no test said so.


def test_a_client_used_in_another_file_blocks_and_changes_only_where_it_is_made(tmp_path):
    root = _tree(
        tmp_path,
        {
            "k8s.yaml": K8S,
            "a.py": "from pinecone import Pinecone\npc = Pinecone()\n",
            "b.py": "from a import pc\nidx = pc.Index(host='x.svc.pinecone.io')\n",
        },
    )
    plain = build_plan(root, _policy(), POLICY_TOML)
    assert [s["detail"] for s in plain.skipped] == [
        f"a.py:2: SDK implicit default read (Pinecone() reads {OLD}); an introduce with --rewrite-default-reads would pass the key explicitly"
    ]
    flagged = build_plan(root, _policy(), POLICY_TOML, rewrite_default_reads=True)
    assert flagged.skipped == ()
    assert [f.rel for f in flagged.files] == ["a.py", "k8s.yaml"]


def test_a_renamed_global_is_searched_for_in_strings(tmp_path):
    root = _tree(
        tmp_path,
        {
            "k8s.yaml": K8S,
            "pkg/__init__.py": "",
            "pkg/mod.py": GLOBAL,
            "loose.py": 'from pkg import mod\nx = getattr(mod, "KEY")\n',
        },
    )
    plan = build_plan(root, _policy(), POLICY_TOML, rename_globals=True)
    assert ("loose.py", 2) in {(h.file, h.line) for h in plan.renames[0].manual_review}


def test_an_old_read_beside_a_fallback_on_one_line_holds_retire(tmp_path):
    bound = K8S + (
        f"        - name: {NEW}\n          valueFrom:\n            secretKeyRef:\n"
        "              name: search-secrets\n              key: pinecone\n"
    )
    line = f'k = (os.getenv("{NEW}") or os.getenv("{OLD}")); j = os.getenv("{OLD}")\n'
    root = _tree(tmp_path, {"k8s.yaml": bound, "app.py": "import os\n" + line})
    plan = build_plan(root, _policy(), POLICY_TOML, mode="retire")
    assert plan.renames == ()
    assert plan.skipped[0]["detail"] == f"cannot retire {OLD}: still read by code at app.py:2"
