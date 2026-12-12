"""Tests for `keylineage.naming.spans` and `keylineage.naming.plan`: exact AST/structured spans, refusals, and plan integrity."""

from __future__ import annotations

import copy
import json

import pytest
from conftest import write_tree

import keylineage.naming.plan as plan_mod
import keylineage.naming.spans as spans_mod
from keylineage.naming.entries import _Text
from keylineage.naming.plan import (
    NamingPlanError,
    build_plan,
    load_plan,
    plan_from_document,
    plan_to_json,
    render_diff,
    render_plan,
)
from keylineage.naming.policy import DEFAULT_POLICY_TOML, default_policy, load_policy_bytes
from keylineage.naming.spans import (
    EditSpan,
    apply_spans,
    collect_file_spans,
    collect_key_plan_edits,
)

PINECONE_POLICY = """\
[naming]
separator = "__"
[naming.schemas.pinecone]
segments = ["provider", "project", "role"]
[naming.keys."VECTOR_STORE_PC"]
provider = "pinecone"
project = "semantic_search"
role = "ProjectEditor"
"""


def _apply_str(text: str, spans: list[EditSpan]) -> str:
    return apply_spans(text.encode("utf-8"), spans).decode("utf-8")


def test_python_js_ts_rust_go_java_shell_direct_ast_spans_never_touch_unrelated_identifiers():
    # Python: os.environ, os.getenv, environ.get, getenv(key=...), Field(alias=...) — never touches local var or prefixed BaseSettings
    py = (
        "import os\n"
        "from os import environ, getenv\n"
        "from pydantic import Field\n"
        "from pydantic_settings import BaseSettings, SettingsConfigDict\n"
        'VECTOR_STORE_PC = "unrelated local var"\n'
        'a = os.environ["VECTOR_STORE_PC"]\n'
        "b = os.getenv('VECTOR_STORE_PC')\n"
        'c = environ.get("VECTOR_STORE_PC")\n'
        'd = getenv(key="VECTOR_STORE_PC")\n'
        "class S(BaseSettings):\n"
        '    pc: str = Field(alias="VECTOR_STORE_PC")\n'
        "class Prefixed(BaseSettings):\n"
        '    model_config = SettingsConfigDict(env_prefix="APP_")\n'
        '    pc: str = Field(validation_alias="VECTOR_STORE_PC")\n'
        "class PrefixedKw(BaseSettings, env_prefix='APP_'):\n"
        "    pc: str = Field(alias='VECTOR_STORE_PC')\n"
        "class PrefixedV1(BaseSettings):\n"
        "    class Config:\n"
        "        env_prefix = 'APP_'\n"
        "    pc: str = Field(alias='VECTOR_STORE_PC')\n"
    )
    spans, blockers = collect_file_spans(
        "app.py", py, ".", "VECTOR_STORE_PC", "PINECONE__SEARCH__EDITOR", "atomic"
    )
    assert blockers == []
    patched = _apply_str(py, spans)
    assert 'VECTOR_STORE_PC = "unrelated local var"' in patched
    assert 'os.environ["PINECONE__SEARCH__EDITOR"]' in patched
    assert "os.getenv('PINECONE__SEARCH__EDITOR')" in patched
    assert 'environ.get("PINECONE__SEARCH__EDITOR")' in patched
    assert 'getenv(key="PINECONE__SEARCH__EDITOR")' in patched
    assert 'pc: str = Field(alias="PINECONE__SEARCH__EDITOR")' in patched
    # Prefixed BaseSettings untouched (so evidence-coverage check will refuse it!)
    assert 'Field(validation_alias="VECTOR_STORE_PC")' in patched

    # Python syntax error returns empty spans
    assert collect_file_spans(
        "bad.py", "def broken(:\n", ".", "VECTOR_STORE_PC", "NEW", "atomic"
    ) == ([], [])

    # JS/TS/TSX: process.env.X, process.env["X"], import.meta.env.X, Deno.env.get("X"), shorthand & pair destructuring
    js = (
        'const VECTOR_STORE_PC = "keep";\n'
        "const a = process.env.VECTOR_STORE_PC;\n"
        'const b = process.env["VECTOR_STORE_PC"];\n'
        "const c = import.meta.env.VECTOR_STORE_PC;\n"
        'const d = Deno.env.get("VECTOR_STORE_PC");\n'
        "const { VECTOR_STORE_PC: myKey } = process.env;\n"
        "const { VECTOR_STORE_PC } = Bun.env;\n"
    )
    for ext in ("a.js", "a.ts", "a.tsx"):
        s_js, b_js = collect_file_spans(ext, js, ".", "VECTOR_STORE_PC", "NEW_KEY", "atomic")
        assert b_js == []
        p_js = _apply_str(js, s_js)
        assert 'const VECTOR_STORE_PC = "keep";' in p_js
        assert "process.env.NEW_KEY" in p_js
        assert 'process.env["NEW_KEY"]' in p_js
        assert "import.meta.env.NEW_KEY" in p_js
        assert 'Deno.env.get("NEW_KEY")' in p_js
        assert "{ NEW_KEY: myKey } = process.env" in p_js
        assert "{ NEW_KEY: VECTOR_STORE_PC } = Bun.env" in p_js

    # Rust
    rs = (
        "fn main() {\n"
        '    let _a = std::env::var("VECTOR_STORE_PC");\n'
        '    let _b = env::var_os("VECTOR_STORE_PC");\n'
        '    let _c = env!("VECTOR_STORE_PC");\n'
        '    let _d = option_env!("VECTOR_STORE_PC");\n'
        '    let _keep = "VECTOR_STORE_PC";\n'
        "}\n"
    )
    s_rs, _ = collect_file_spans("main.rs", rs, ".", "VECTOR_STORE_PC", "NEW_KEY", "atomic")
    p_rs = _apply_str(rs, s_rs)
    assert p_rs.count('"NEW_KEY"') == 4 and 'let _keep = "VECTOR_STORE_PC";' in p_rs

    # Go
    go_code = 'package main\nimport "os"\nfunc f() { _ = os.Getenv("VECTOR_STORE_PC"); _, _ = os.LookupEnv("VECTOR_STORE_PC"); _ = "VECTOR_STORE_PC" }\n'
    s_go, _ = collect_file_spans("main.go", go_code, ".", "VECTOR_STORE_PC", "NEW_KEY", "atomic")
    p_go = _apply_str(go_code, s_go)
    assert (
        'os.Getenv("NEW_KEY")' in p_go
        and 'os.LookupEnv("NEW_KEY")' in p_go
        and '_ = "VECTOR_STORE_PC"' in p_go
    )

    # Java
    java_code = (
        "class C {\n"
        '  @Value("${VECTOR_STORE_PC:fallback}") String k;\n'
        '  void f(Env env) { System.getenv("VECTOR_STORE_PC"); env.getProperty("VECTOR_STORE_PC"); }\n'
        "}\n"
    )
    s_jv, _ = collect_file_spans("C.java", java_code, ".", "VECTOR_STORE_PC", "NEW_KEY", "atomic")
    p_jv = _apply_str(java_code, s_jv)
    assert (
        '@Value("${NEW_KEY:fallback}")' in p_jv
        and 'System.getenv("NEW_KEY")' in p_jv
        and 'env.getProperty("NEW_KEY")' in p_jv
    )

    # Shell (rewrites $OLD, ${OLD:-x}, export OLD=...; refuses indirect ${!OLD})
    sh = 'export VECTOR_STORE_PC=1\necho "$VECTOR_STORE_PC" "${VECTOR_STORE_PC:-x}" "${!VECTOR_STORE_PC}"\n'
    s_sh, _ = collect_file_spans("run.sh", sh, ".", "VECTOR_STORE_PC", "NEW_KEY", "atomic")
    p_sh = _apply_str(sh, s_sh)
    assert (
        "export NEW_KEY=1" in p_sh
        and '"$NEW_KEY"' in p_sh
        and '"${NEW_KEY:-x}"' in p_sh
        and '"${!VECTOR_STORE_PC}"' in p_sh
    )


def test_structured_config_spans_for_yaml_actions_compose_dotenv_dockerfile_mcp_and_spring():
    # K8s Deployment YAML: introduce (dual-bind), atomic, retire
    k8s = (
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n      - name: app\n        env:\n"
        "        - name: 'VECTOR_STORE_PC'\n          valueFrom:\n            secretKeyRef:\n              name: s\n              key: k\n"
        "        args:\n        - $(VECTOR_STORE_PC)\n"
    )
    s_intro, b_intro = collect_file_spans(
        "k8s.yaml", k8s, ".", "VECTOR_STORE_PC", "NEW_KEY", "introduce"
    )
    assert b_intro == []
    p_intro = _apply_str(k8s, s_intro)
    assert (
        "- name: 'VECTOR_STORE_PC'" in p_intro
        and "- name: 'NEW_KEY'" in p_intro
        and "$(NEW_KEY)" in p_intro
    )

    s_atom, _ = collect_file_spans("k8s.yaml", k8s, ".", "VECTOR_STORE_PC", "NEW_KEY", "atomic")
    p_atom = _apply_str(k8s, s_atom)
    assert "- name: 'NEW_KEY'" in p_atom and "- name: 'VECTOR_STORE_PC'" not in p_atom

    s_ret, _ = collect_file_spans("k8s.yaml", p_intro, ".", "VECTOR_STORE_PC", "NEW_KEY", "retire")
    p_ret = _apply_str(p_intro, s_ret)
    assert "- name: 'NEW_KEY'" in p_ret and "- name: 'VECTOR_STORE_PC'" not in p_ret

    # Bad YAML returns blocker
    assert collect_file_spans("bad.yaml", "a: [\n", ".", "VECTOR_STORE_PC", "NEW_KEY", "atomic")[1]

    # GitHub Actions workflow YAML
    wf = "name: ci\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    env:\n      VECTOR_STORE_PC: ${{ secrets.PC }}\n    steps:\n      - run: echo $VECTOR_STORE_PC ${{ env.VECTOR_STORE_PC }}\n"
    s_wf, _ = collect_file_spans(
        ".github/workflows/ci.yml", wf, ".", "VECTOR_STORE_PC", "NEW_KEY", "introduce"
    )
    p_wf = _apply_str(wf, s_wf)
    assert (
        "VECTOR_STORE_PC: ${{ secrets.PC }}" in p_wf
        and "NEW_KEY: ${{ secrets.PC }}" in p_wf
        and "echo $NEW_KEY ${{ env.NEW_KEY }}" in p_wf
    )

    # Docker Compose sequence + mapping
    comp = "services:\n  web:\n    environment:\n      - VECTOR_STORE_PC=${VECTOR_STORE_PC}\n"
    s_ca, _ = collect_file_spans(
        "docker-compose.yml", comp, ".", "VECTOR_STORE_PC", "NEW_KEY", "atomic"
    )
    assert "- NEW_KEY=${VECTOR_STORE_PC}" in _apply_str(comp, s_ca)
    s_ci, _ = collect_file_spans(
        "docker-compose.yml", comp, ".", "VECTOR_STORE_PC", "NEW_KEY", "introduce"
    )
    p_ci = _apply_str(comp, s_ci)
    assert "- VECTOR_STORE_PC=" in p_ci and "- NEW_KEY=" in p_ci
    s_cr, _ = collect_file_spans(
        "docker-compose.yml", p_ci, ".", "VECTOR_STORE_PC", "NEW_KEY", "retire"
    )
    assert "- VECTOR_STORE_PC=" not in _apply_str(p_ci, s_cr)

    # .env.example (safe) vs .env with literal secret (REFUSED!)
    env_example = "export VECTOR_STORE_PC=\n"
    s_ea, b_ea = collect_file_spans(
        ".env.example", env_example, ".", "VECTOR_STORE_PC", "NEW_KEY", "atomic"
    )
    assert b_ea == [] and _apply_str(env_example, s_ea) == "export NEW_KEY=\n"
    s_ei, _ = collect_file_spans(
        ".env.example", env_example, ".", "VECTOR_STORE_PC", "NEW_KEY", "introduce"
    )
    p_ei = _apply_str(env_example, s_ei)
    assert p_ei == "export VECTOR_STORE_PC=\nexport NEW_KEY=\n"
    s_er, _ = collect_file_spans(".env.example", p_ei, ".", "VECTOR_STORE_PC", "NEW_KEY", "retire")
    assert _apply_str(p_ei, s_er) == "export NEW_KEY=\n"

    _, b_secret = collect_file_spans(
        ".env", "VECTOR_STORE_PC=sk-live-secret-999\n", ".", "VECTOR_STORE_PC", "NEW_KEY", "atomic"
    )
    assert b_secret and "literal value" in b_secret[0]

    # Dockerfile ENV/ARG/--mount
    df = "FROM python:3.12\nARG VECTOR_STORE_PC\nRUN --mount=type=secret,id=s,env=VECTOR_STORE_PC echo ok\n"
    s_da, b_da = collect_file_spans("Dockerfile", df, ".", "VECTOR_STORE_PC", "NEW_KEY", "atomic")
    assert (
        b_da == []
        and "ARG NEW_KEY" in _apply_str(df, s_da)
        and "env=NEW_KEY" in _apply_str(df, s_da)
    )
    _s_di, b_di = collect_file_spans(
        "Dockerfile", df, ".", "VECTOR_STORE_PC", "NEW_KEY", "introduce"
    )
    assert any("--mount" in b for b in b_di)
    df_no_mount = "FROM python:3.12\nENV VECTOR_STORE_PC=\n"
    s_di2, b_di2 = collect_file_spans(
        "Dockerfile", df_no_mount, ".", "VECTOR_STORE_PC", "NEW_KEY", "introduce"
    )
    assert b_di2 == [] and "ENV NEW_KEY=" in _apply_str(df_no_mount, s_di2)
    s_dr, _ = collect_file_spans(
        "Dockerfile", _apply_str(df_no_mount, s_di2), ".", "VECTOR_STORE_PC", "NEW_KEY", "retire"
    )
    assert "ENV VECTOR_STORE_PC=" not in _apply_str(_apply_str(df_no_mount, s_di2), s_dr)

    # JSON / MCP
    mcp_json = '{\n  "mcpServers": {\n    "pc": {\n      "env": {\n        "VECTOR_STORE_PC": "${VECTOR_STORE_PC}"\n      }\n    }\n  }\n}\n'
    s_ma, b_ma = collect_file_spans(
        ".mcp.json", mcp_json, ".", "VECTOR_STORE_PC", "NEW_KEY", "atomic"
    )
    assert b_ma == [] and '"NEW_KEY": "${NEW_KEY}"' in _apply_str(mcp_json, s_ma)
    s_mi, b_mi = collect_file_spans(
        ".mcp.json", mcp_json, ".", "VECTOR_STORE_PC", "NEW_KEY", "introduce"
    )
    p_mi = _apply_str(mcp_json, s_mi)
    assert b_mi == [] and json.loads(p_mi)["mcpServers"]["pc"]["env"] == {
        "VECTOR_STORE_PC": "${VECTOR_STORE_PC}",
        "NEW_KEY": "${NEW_KEY}",
    }
    s_mr, _ = collect_file_spans(".mcp.json", p_mi, ".", "VECTOR_STORE_PC", "NEW_KEY", "retire")
    p_mr = _apply_str(p_mi, s_mr)
    assert json.loads(p_mr)["mcpServers"]["pc"]["env"] == {"NEW_KEY": "${NEW_KEY}"}

    _, b_mlit = collect_file_spans(
        ".mcp.json",
        '{"env": {\n  "VECTOR_STORE_PC": "sk-literal"\n}}\n',
        ".",
        "VECTOR_STORE_PC",
        "NEW_KEY",
        "atomic",
    )
    assert b_mlit and "literal value" in b_mlit[0]
    assert collect_file_spans("bad.json", "{bad", ".", "VECTOR_STORE_PC", "NEW_KEY", "atomic")[1]

    # Spring .properties
    props = "pinecone.key=${VECTOR_STORE_PC:dev}\n"
    s_sp, _ = collect_file_spans(
        "application.properties", props, ".", "VECTOR_STORE_PC", "NEW_KEY", "atomic"
    )
    assert _apply_str(props, s_sp) == "pinecone.key=${NEW_KEY:dev}\n"
    assert collect_file_spans(
        "application.properties", props, ".", "VECTOR_STORE_PC", "NEW_KEY", "retire"
    ) == ([], [])


def test_apply_spans_validates_bounds_overlaps_and_text_mismatch():
    raw = b"hello world"
    with pytest.raises(ValueError, match="out of bounds"):
        apply_spans(raw, [EditSpan("a.py", -1, 2, "he", "hi", 1, "code", "replace")])
    with pytest.raises(ValueError, match="overlapping"):
        apply_spans(
            raw,
            [
                EditSpan("a.py", 0, 5, "hello", "x", 1, "code", "replace"),
                EditSpan("a.py", 3, 7, "lo w", "y", 1, "code", "replace"),
            ],
        )
    with pytest.raises(ValueError, match="changed"):
        apply_spans(raw, [EditSpan("a.py", 0, 5, "WRONG", "x", 1, "code", "replace")])


def test_framework_coupled_sites_and_unresolved_reads_refuse_cleanly(tmp_path):
    policy = load_policy_bytes(
        b'[naming]\n[naming.keys."OPENAI_API_KEY"]\ninstance = "prod"\nrole = "chat"\n'
        b'[naming.keys."VECTOR_STORE_PC"]\nprovider = "pinecone"\ninstance = "prod"\nrole = "editor"\n'
    )
    # 1. SDK implicit default: OpenAI() without explicit api_key
    d1 = tmp_path / "sdk"
    write_tree(d1, {"app.py": "from openai import OpenAI\nOpenAI()\n"})
    p1 = build_plan(str(d1), policy, "", mode="atomic")
    assert p1.renames == () and any(
        s["status"] == "blocked" and "SDK implicit default" in s["detail"] for s in p1.skipped
    )

    # 2. K8s envFrom (directly wired into graph edge)

    d2 = tmp_path / "envfrom"
    write_tree(
        d2,
        {
            "k8s.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: w\nspec:\n  template:\n    spec:\n      containers:\n      - name: c\n        envFrom:\n        - secretRef:\n            name: s\n"
        },
    )
    envfrom_doc = {
        "repositories": ["."],
        "nodes": [
            {
                "id": "env:.:OPENAI_API_KEY",
                "kind": "env",
                "attrs": {"repository": ".", "name": "OPENAI_API_KEY"},
            }
        ],
        "edges": [
            {
                "src": "env:.:OPENAI_API_KEY",
                "dst": "k8s-secret:s",
                "kind": "bound-to",
                "evidence": [
                    {
                        "file": "k8s.yaml",
                        "line": 9,
                        "reader": "k8s.env-from-secret",
                        "text": "envFrom",
                    }
                ],
            }
        ],
        "unresolved": [
            {"file": "k8s.yaml", "line": 1, "reader": "other.reader", "reason": "ignored"}
        ],
        "notes": [{"file": "k8s.yaml", "kind": "keylineage-output"}],
    }
    _, ef_blockers, _ = collect_key_plan_edits(
        str(d2),
        envfrom_doc,
        "env:.:OPENAI_API_KEY",
        ".",
        "OPENAI_API_KEY",
        "NEW_KEY",
        "atomic",
        "all",
        frozenset({"."}),
    )
    assert any("envFrom" in b for b in ef_blockers)

    # Unreadable touched file refuses cleanly
    missing_doc = {
        "repositories": ["."],
        "nodes": [
            {
                "id": "env:.:OPENAI_API_KEY",
                "kind": "env",
                "attrs": {"repository": ".", "name": "OPENAI_API_KEY"},
            }
        ],
        "edges": [
            {
                "src": "file:gone.py",
                "dst": "env:.:OPENAI_API_KEY",
                "kind": "reads",
                "evidence": [
                    {
                        "file": "gone.py",
                        "line": 1,
                        "reader": "python.env-read",
                        "text": "os.getenv",
                    },
                    {"file": "probe.json", "line": 1, "reader": "probe.aws", "text": "p"},
                ],
            }
        ],
    }
    _, m_blockers, _ = collect_key_plan_edits(
        str(d2),
        missing_doc,
        "env:.:OPENAI_API_KEY",
        ".",
        "OPENAI_API_KEY",
        "NEW_KEY",
        "atomic",
        "all",
        frozenset({"."}),
    )
    assert any("could not be read" in b for b in m_blockers)

    # 3. Unresolved computed env read blocking!
    d3 = tmp_path / "unres"
    write_tree(
        d3,
        {
            "app.py": "import os\nk = 'A'\nx = os.environ[k]\nfrom openai import OpenAI\nOpenAI(api_key=os.environ['OPENAI_API_KEY'])\n"
        },
    )
    p3 = build_plan(str(d3), policy, "", mode="atomic")
    assert p3.renames == () and any(
        s["status"] == "blocked" and "unresolved computed env read" in s["detail"]
        for s in p3.skipped
    )

    # 3. Pydantic BaseSettings field without explicit alias
    d4 = tmp_path / "pydantic"
    write_tree(
        d4,
        {
            "app.py": "from pydantic_settings import BaseSettings\nclass S(BaseSettings):\n    vector_store_pc: str\n",
        },
    )
    p4 = build_plan(str(d4), policy, "", mode="atomic")
    assert p4.renames == () and any(
        s["status"] == "blocked" and "framework-coupled" in s["detail"] for s in p4.skipped
    )

    # 4. Spring relaxed property binding
    d5 = tmp_path / "spring"
    write_tree(d5, {"application.yml": "app:\n  key: ${vector.store.pc}\n"})
    p5 = build_plan(str(d5), policy, "", mode="atomic")
    assert p5.renames == () and any(
        s["status"] == "blocked" and "Spring relaxed" in s["detail"] for s in p5.skipped
    )

    # 5. Incomplete parse note in repo blocks rename
    d6 = tmp_path / "broken_parse"
    write_tree(
        d6,
        {
            "app.py": "import os\nfrom openai import OpenAI\nOpenAI(api_key=os.environ['OPENAI_API_KEY'])\n",
            "broken.py": "def nope(:\n",
        },
    )
    p6 = build_plan(str(d6), policy, "", mode="atomic")
    assert p6.renames == () and any(
        s["status"] == "blocked" and "incomplete parse" in s["detail"] for s in p6.skipped
    )


def test_plan_roundtrip_hash_tampering_manual_review_and_error_validation(tmp_path):
    root = write_tree(
        tmp_path / "repo",
        {
            "app.py": "# Uses VECTOR_STORE_PC for search\nimport os\nx = os.environ['VECTOR_STORE_PC']\n",
            "README.md": "Set VECTOR_STORE_PC before starting.\n",
        },
    )
    policy = load_policy_bytes(PINECONE_POLICY.encode("utf-8"))
    plan = build_plan(root, policy, PINECONE_POLICY, mode="atomic")
    assert len(plan.renames) == 1
    assert plan.renames[0].new_name == "PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR"
    # Comments and README are listed for manual review, NOT edited!
    hit_files = {h.file for h in plan.renames[0].manual_review}
    assert hit_files == {"README.md", "app.py"}

    # Deterministic JSON round-trip
    saved = tmp_path / "plan.json"
    saved.write_text(plan_to_json(plan), encoding="utf-8")
    loaded = load_plan(str(saved))
    assert loaded == plan
    assert loaded.digest() == plan.digest()

    rendered = render_plan(root, plan, str(saved))
    assert "Manual review" in rendered and "README.md" in rendered and plan.digest() in rendered
    assert "PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR" in render_diff(root, plan)

    # Tampered hash or fields are rejected
    raw_doc = plan.to_document()
    tampered = copy.deepcopy(raw_doc)
    tampered["mode"] = "introduce"
    with pytest.raises(NamingPlanError, match="hash does not match"):
        plan_from_document(tampered)

    with pytest.raises(NamingPlanError, match="not a keylineage naming plan"):
        plan_from_document({})
    for mut, pattern in (
        ({"schema": "9.9"}, "unsupported"),
        ({"extra": 1}, "unknown field"),
        ({"mode": "bad"}, "invalid mode"),
        ({"root": "/a/checkout"}, "unknown field"),
        ({"plan_hash": 123}, "must be strings"),
        ({"policy_sha256": "0" * 64}, "policy_sha256"),
        ({"exclude": [1]}, "exclude"),
        ({"deploys": [1]}, "deploys"),
        ({"renames": "no"}, "renames must be a list"),
        ({"renames": [1]}, "rename entry must be"),
        ({"renames": [{"repository": 1}]}, "rename entry is malformed"),
        ({"files": "no"}, "files must be a list"),
        ({"files": [{"repository": 1}]}, "file entry is malformed"),
        (
            {
                "files": [
                    {
                        "repository": ".",
                        "rel": "../escape.py",
                        "base_sha256": "a",
                        "patched_sha256": "b",
                        "spans": [],
                    }
                ]
            },
            "safe relative",
        ),
        (
            {
                "files": [
                    {
                        "repository": ".",
                        "rel": "a.py",
                        "base_sha256": "a",
                        "patched_sha256": "b",
                        "spans": "no",
                    }
                ]
            },
            "spans must be a list",
        ),
        (
            {
                "files": [
                    {
                        "repository": ".",
                        "rel": "a.py",
                        "base_sha256": "a",
                        "patched_sha256": "b",
                        "spans": [{}],
                    }
                ]
            },
            "span is malformed",
        ),
        (
            {
                "files": [
                    {
                        "repository": ".",
                        "rel": "a.py",
                        "base_sha256": "a",
                        "patched_sha256": "b",
                        "spans": [
                            {
                                "rel": "other.py",
                                "start_byte": 0,
                                "end_byte": 1,
                                "old_text": "a",
                                "new_text": "b",
                                "line": 1,
                                "role": "code",
                                "kind": "replace",
                            }
                        ],
                    }
                ]
            },
            "invalid rel",
        ),
        ({"skipped": [1]}, "skipped entries"),
    ):
        bad = copy.deepcopy(raw_doc)
        bad.update(mut)
        with pytest.raises(NamingPlanError, match=pattern):
            plan_from_document(bad)

    with pytest.raises(NamingPlanError):
        load_plan(str(tmp_path / "missing.json"))

    # Invalid mode/scope/unknown --name
    with pytest.raises(NamingPlanError, match="mode"):
        build_plan(root, policy, PINECONE_POLICY, mode="bad")
    with pytest.raises(NamingPlanError, match="scope"):
        build_plan(root, policy, PINECONE_POLICY, scope="bad")
    with pytest.raises(NamingPlanError, match="retire mode"):
        build_plan(root, policy, PINECONE_POLICY, mode="retire", scope="code")
    with pytest.raises(NamingPlanError, match="unknown environment variable"):
        build_plan(root, policy, PINECONE_POLICY, names=["DOES_NOT_EXIST"])


def test_spans_edge_cases_yaml_json_ast_and_plan_branches(tmp_path, monkeypatch):
    # Python edge cases: non-matching env calls, empty args, non-string literal, multiline literal, non-alias Field kwarg, non-prefix Config
    py_edge = (
        "import os\n"
        "from pydantic import Field\n"
        "from pydantic_settings import BaseSettings\n"
        "x = os.getenv()\n"
        "y = os.getenv('OTHER')\n"
        'z = os.getenv("""VECTOR_STORE_PC""")\n'
        "w = os.environ[123]\n"
        "class Clean(BaseSettings):\n"
        "    class Config:\n"
        "        extra = 'ignore'\n"
        "    k: str = Field(default='x', alias='OTHER')\n"
    )
    assert collect_file_spans("edge.py", py_edge, ".", "VECTOR_STORE_PC", "NEW", "atomic") == (
        [],
        [],
    )

    # JS/TS edge cases: non-matching subscript, non-matching Deno.env.get, empty args, non-matching pair/shorthand
    js_edge = (
        'const a = process.env["OTHER"];\n'
        "const b = process.env[key];\n"
        "const c = Deno.env.get();\n"
        'const d = Deno.env.get("OTHER");\n'
        "const { OTHER, ALSO: x } = process.env;\n"
        "other();\n"
    )
    assert collect_file_spans("edge.js", js_edge, ".", "VECTOR_STORE_PC", "NEW", "atomic") == (
        [],
        [],
    )

    # Rust/Go/Java/Shell non-matching calls/macros/annotations/exports
    assert collect_file_spans(
        "edge.rs",
        'fn f() { other(); std::env::var("OTHER"); env!("OTHER"); env!(123); println!("x"); }\n',
        ".",
        "VECTOR_STORE_PC",
        "NEW",
        "atomic",
    ) == ([], [])
    assert collect_file_spans(
        "edge.go",
        'package p\nfunc f() { other(); os.Getenv("OTHER") }\n',
        ".",
        "VECTOR_STORE_PC",
        "NEW",
        "atomic",
    ) == ([], [])
    assert collect_file_spans(
        "edge.java",
        'class C { @Other("x") @Value("plain") void f() { foo(); System.getenv("OTHER"); } }\n',
        ".",
        "VECTOR_STORE_PC",
        "NEW",
        "atomic",
    ) == ([], [])
    assert collect_file_spans(
        "edge.sh",
        'export OTHER\nexport OTHER=1\necho "$OTHER" "${OTHER}"\n',
        ".",
        "VECTOR_STORE_PC",
        "NEW",
        "atomic",
    ) == ([], [])

    # YAML edge cases: flow-style list item (not standalone block), sole child drop-parent, folded scalar, mapping with multiline + trailing comment, no trailing newline, broken YAML after edit

    assert spans_mod._yaml_parsed("a: [\n") is None

    flow_yaml = 'env: [{name: VECTOR_STORE_PC, value: "$(OTHER)"}]\n'
    s_fa, b_fa = collect_file_spans("flow.yaml", flow_yaml, ".", "VECTOR_STORE_PC", "NEW", "atomic")
    assert b_fa == [] and "NEW" in _apply_str(flow_yaml, s_fa)
    _, b_fi = collect_file_spans("flow.yaml", flow_yaml, ".", "VECTOR_STORE_PC", "NEW", "introduce")
    assert any("standalone block" in b for b in b_fi)

    sole_yaml = 'env:\n  - name: VECTOR_STORE_PC\n    value: "$(OTHER)"\n  # trailing comment\nargs:\n  - ok\n'
    s_sr, b_sr = collect_file_spans("sole.yaml", sole_yaml, ".", "VECTOR_STORE_PC", "NEW", "retire")
    assert (
        b_sr == []
        and "env:" not in _apply_str(sole_yaml, s_sr)
        and "args:" in _apply_str(sole_yaml, s_sr)
    )

    sole_eof = 'env:\n  - name: VECTOR_STORE_PC\n    value: "$(OTHER)"\n'
    s_se, _ = collect_file_spans("sole_eof.yaml", sole_eof, ".", "VECTOR_STORE_PC", "NEW", "retire")
    assert "env:" not in _apply_str(sole_eof, s_se)

    # Hardcoded literal values in K8s YAML, Compose, and Dockerfile MUST be refused (zero secret custody!)
    _, b_lit_k8s = collect_file_spans(
        "lit.yaml",
        "env:\n  - name: VECTOR_STORE_PC\n    value: sk-live-secret-123\n",
        ".",
        "VECTOR_STORE_PC",
        "NEW",
        "introduce",
    )
    assert any("literal value" in b for b in b_lit_k8s)
    _, b_lit_comp = collect_file_spans(
        "docker-compose.yml",
        "services:\n  web:\n    environment:\n      - VECTOR_STORE_PC=sk-live-secret\n",
        ".",
        "VECTOR_STORE_PC",
        "NEW",
        "introduce",
    )
    assert any("literal value" in b for b in b_lit_comp)
    _, b_lit_df = collect_file_spans(
        "Dockerfile",
        "FROM python:3.12\nENV VECTOR_STORE_PC=sk-live-secret\n",
        ".",
        "VECTOR_STORE_PC",
        "NEW",
        "introduce",
    )
    assert any("literal value" in b for b in b_lit_df)

    # Multi-byte UTF-8 before comma in JSON retire MUST compute exact UTF-8 byte offset!
    json_utf8 = '{\n  "env": {\n    "NOTE_CAFÉ": "${NOTE_CAFÉ}",\n    "VECTOR_STORE_PC": "${VECTOR_STORE_PC}"\n  }\n}\n'
    s_jutf8, b_jutf8 = collect_file_spans(
        ".mcp.json", json_utf8, ".", "VECTOR_STORE_PC", "NEW", "retire"
    )
    assert b_jutf8 == [] and json.loads(_apply_str(json_utf8, s_jutf8)) == {
        "env": {"NOTE_CAFÉ": "${NOTE_CAFÉ}"}
    }

    folded_yaml = "env:\n  - scalar_item\n  - name: >-\n      VECTOR_STORE_PC\n    value: x\n"
    assert collect_file_spans(
        "folded.yaml", folded_yaml, ".", "VECTOR_STORE_PC", "NEW", "atomic"
    ) == ([], [])

    multiline_map = "env:\n  VECTOR_STORE_PC:\n    ref: a\n\n  # comment\n  OTHER: b\n"
    s_mi, b_mi = collect_file_spans(
        "map.yaml", multiline_map, ".", "VECTOR_STORE_PC", "NEW", "introduce"
    )
    assert b_mi == [] and "NEW:" in _apply_str(multiline_map, s_mi)
    s_mr, b_mr = collect_file_spans(
        "map.yaml", _apply_str(multiline_map, s_mi), ".", "VECTOR_STORE_PC", "NEW", "retire"
    )
    assert b_mr == [] and "VECTOR_STORE_PC:" not in _apply_str(
        _apply_str(multiline_map, s_mi), s_mr
    )

    # Compose non-matching scalar, folded scalar, & non-trailing newline
    comp_edge = "services:\n  web:\n    environment:\n      - OTHER=1\n      - >-\n          VECTOR_STORE_PC\n      - VECTOR_STORE_PC"
    s_ce, _ = collect_file_spans(
        "docker-compose.yml", comp_edge, ".", "VECTOR_STORE_PC", "NEW", "introduce"
    )
    assert "\n      - NEW" in _apply_str(comp_edge, s_ce)

    # JSON retire last property removes preceding comma; sole property retires cleanly without touching opening brace; introduce with trailing comma
    json_sole = '{\n  "env": {\n    "VECTOR_STORE_PC": "${VECTOR_STORE_PC}"\n  }\n}\n'
    s_jsole, _ = collect_file_spans(".mcp.json", json_sole, ".", "VECTOR_STORE_PC", "NEW", "retire")
    assert json.loads(_apply_str(json_sole, s_jsole)) == {"env": {}}
    json_two = '{\n  "env": {\n    "KEEP": "${KEEP}",\n    "VECTOR_STORE_PC": "${VECTOR_STORE_PC}"\n  }\n}\n'
    s_jr, _ = collect_file_spans(".mcp.json", json_two, ".", "VECTOR_STORE_PC", "NEW", "retire")
    assert json.loads(_apply_str(json_two, s_jr)) == {"env": {"KEEP": "${KEEP}"}}
    json_comma = '{\n  "env": {\n    "VECTOR_STORE_PC": "${VECTOR_STORE_PC}",\n    "KEEP": "${KEEP}"\n  }\n}\n'
    s_ji, _ = collect_file_spans(
        ".mcp.json", json_comma, ".", "VECTOR_STORE_PC", "NEW", "introduce"
    )
    assert json.loads(_apply_str(json_comma, s_ji))["env"]["NEW"] == "${NEW}"

    # Unhandled extension returns empty spans
    assert collect_file_spans(
        "notes.txt", "VECTOR_STORE_PC", ".", "VECTOR_STORE_PC", "NEW", "atomic"
    ) == ([], [])

    # YAML syntax broken after retire/introduce (defensive gate)
    monkeypatch.setattr(spans_mod, "_yaml_parsed", lambda _t: None)
    _, b_bad_ret = collect_file_spans(
        "sole.yaml", sole_yaml, ".", "VECTOR_STORE_PC", "NEW", "retire"
    )
    _, b_bad_int = collect_file_spans(
        "sole.yaml", sole_yaml, ".", "VECTOR_STORE_PC", "NEW", "introduce"
    )
    assert any("broke YAML" in b for b in b_bad_ret) and any("broke YAML" in b for b in b_bad_int)
    monkeypatch.undo()

    # Plan branches: --name filtering, compliant --name skipped, needs-metadata skipped, scope with no editable sites, render_plan with empty renames & skipped, manual hits outside closure / binary
    root = write_tree(
        tmp_path / "p_edge",
        {
            "a/app.py": 'import os\nx = os.environ["VECTOR_STORE_PC"]\ny = os.environ["PINECONE__A__B"]\nz = os.environ["UNKNOWN_KEY"]\nw = os.environ["UNKNOWN_ONE"]\n',
            "a/logo.png": "VECTOR_STORE_PC",
            "b/app.py": "import os\nx = os.environ['VECTOR_STORE_PC']\n",
        },
    )
    (tmp_path / "p_edge" / "a" / ".git").mkdir()
    (tmp_path / "p_edge" / "b" / ".git").mkdir()
    pol = load_policy_bytes(PINECONE_POLICY.encode("utf-8"))
    # Requesting specific names: one compliant, one missing-provider, and scope=config on code-only repo (no editable config sites!)
    p_filt = build_plan(
        root,
        pol,
        PINECONE_POLICY,
        names=["a:VECTOR_STORE_PC", "a:PINECONE__A__B", "a:UNKNOWN_KEY"],
        mode="introduce",
        scope="config",
    )
    statuses = {s["name"]: s["status"] for s in p_filt.skipped}
    assert statuses == {
        "VECTOR_STORE_PC": "skipped",
        "PINECONE__A__B": "compliant",
        "UNKNOWN_KEY": "not-proven",
    }
    # A name nothing shows holds a secret is not checked, and a plan for it says why
    with pytest.raises(
        NamingPlanError, match="'a:UNKNOWN_ONE' is not checked: nothing shows it holds a secret"
    ):
        build_plan(
            root, pol, PINECONE_POLICY, names=["a:UNKNOWN_ONE"], mode="introduce", scope="config"
        )
    rendered_empty = render_plan(root, p_filt)
    assert "Skipped / blocked (3):" in rendered_empty and "To apply:" not in rendered_empty

    # Overlapping combined edits raise NamingPlanError

    monkeypatch.setattr(
        plan_mod, "apply_spans", lambda raw, spans: (_ for _ in ()).throw(ValueError("overlap"))
    )
    with pytest.raises(NamingPlanError, match="cannot combine edits"):
        build_plan(root, pol, PINECONE_POLICY, names=["a:VECTOR_STORE_PC"], mode="atomic")
    monkeypatch.undo()

    # A line that reads the same once scrubbed is still shown as changed, and says so.
    p_code = build_plan(root, pol, PINECONE_POLICY, names=["a:VECTOR_STORE_PC"], mode="atomic")
    monkeypatch.setattr(plan_mod, "scrubbed", lambda _line: "SAME")
    assert f"\n-SAME\n+SAME{plan_mod.CHANGED_UNSHOWN}\n" in render_diff(root, p_code)


def test_only_a_key_of_an_env_map_is_renamed_as_a_variable():
    # A Secret's data key, a step's `with:` input and a called workflow's `secrets:` share the name but
    # are not the variable: renaming them breaks what refers to them by that key (keylineage#86, item 1).
    secret = (
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: api-secrets\n"
        "stringData:\n  OPENAI_API_KEY: <path:kv/data/api#openai>\n"
    )
    for mode in ("atomic", "introduce", "retire"):
        assert collect_file_spans("k8s.yaml", secret, ".", "OPENAI_API_KEY", "NEW", mode) == (
            [],
            [],
        )
    workflow = (
        "on: push\njobs:\n  call:\n    uses: ./.github/workflows/reuse.yml\n    secrets:\n"
        "      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}\n  b:\n    runs-on: x\n    steps:\n"
        "      - uses: some/action@v1\n        with:\n          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}\n"
        "      - run: python app.py\n        env:\n          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}\n"
        "    environment: {OPENAI_API_KEY: x}\n"
    )
    rel = ".github/workflows/ci.yml"
    spans, blockers = collect_file_spans(rel, workflow, ".", "OPENAI_API_KEY", "NEW", "atomic")
    assert blockers == [] and [s.line for s in spans] == [15]
    spans, _ = collect_file_spans(rel, workflow, ".", "OPENAI_API_KEY", "NEW", "retire")
    assert [s.line for s in spans] == [15]
    # Compose keeps its `environment:` map.
    compose = "services:\n  api:\n    environment:\n      OPENAI_API_KEY: ${OPENAI_API_KEY}\n"
    spans, _ = collect_file_spans("compose.yaml", compose, ".", "OPENAI_API_KEY", "NEW", "atomic")
    assert [s.line for s in spans] == [4]


def test_a_key_of_a_flow_mapping_is_not_a_block_to_copy_or_remove():
    # `env: {A: x, B: y}` is one line: copying it gave the job two `env:` keys (keylineage#86, item 4).
    text = 'env: {OPENAI_API_KEY: "${{ secrets.OPENAI_API_KEY }}", NODE_ENV: test}\n'
    rel = ".github/workflows/ci.yml"
    for mode in ("introduce", "retire"):
        spans, blockers = collect_file_spans(rel, text, ".", "OPENAI_API_KEY", "NEW", mode)
        assert spans == [] and blockers == [
            f"{rel}:1: YAML item is not a standalone block for {mode}"
        ]
    spans, blockers = collect_file_spans(rel, text, ".", "OPENAI_API_KEY", "NEW", "atomic")
    assert blockers == [] and _apply_str(text, spans).startswith("env: {NEW: ")


OPENAI_APP = 'import os\nfrom openai import OpenAI\n\nclient = OpenAI(api_key=os.environ["OPENAI_API_KEY"])\n'
OPENAI_K8S = (
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n"
    "      containers:\n      - name: api\n        env:\n        - name: OPENAI_API_KEY\n"
    "          valueFrom:\n            secretKeyRef:\n              name: api-secrets\n              key: openai\n"
)


def _derived_plan(root: str, **kwargs):
    return build_plan(root, default_policy(), DEFAULT_POLICY_TOML, derive_default=True, **kwargs)


def test_a_file_not_read_in_full_that_may_name_the_key_blocks_it(tmp_path):
    # A latin-1 worker.py that reads the old name was left reading it (keylineage#86, item 2).
    root = write_tree(tmp_path / "t", {"app.py": OPENAI_APP, "k8s.yaml": OPENAI_K8S})
    (tmp_path / "t" / "worker.py").write_bytes(
        b'import os\n# caf\xe9\nk = os.environ["OPENAI_API_KEY"]\n'
    )
    (tmp_path / "t" / "notes.py").write_bytes(b"# caf\xe9, nothing named\n")
    (tmp_path / "t" / ".github" / "workflows").mkdir(parents=True)
    broken = tmp_path / "t" / ".github" / "workflows" / "ci.yml"
    broken.write_text("on: push\nenv: [\n  OPENAI_API_KEY\n")
    for mode in ("atomic", "introduce"):
        plan = _derived_plan(root, mode=mode)
        assert plan.files == () and [s["detail"] for s in plan.skipped] == [
            ".github/workflows/ci.yml: not read in full (yaml-error) and may name OPENAI_API_KEY; "
            "worker.py: not read in full (not-utf8) and may name OPENAI_API_KEY"
        ]
    # One that cannot name it does not block; one that cannot be read to tell does.
    (tmp_path / "t" / "worker.py").write_bytes("OPENAI_API_KEY".encode("utf-16-le"))
    assert spans_mod._may_name(root, "worker.py", "OPENAI_API_KEY")
    assert spans_mod._may_name(root, "gone.py", "OPENAI_API_KEY")
    (tmp_path / "t" / "worker.py").unlink()
    broken.unlink()
    # One in another repository is that repository's: it does not block this one's key.
    (tmp_path / "t" / "other" / ".git").mkdir(parents=True)
    (tmp_path / "t" / "other" / "legacy.py").write_bytes(
        b'# caf\xe9\nos.environ["OPENAI_API_KEY"]\n'
    )
    assert len(_derived_plan(root, mode="atomic").files) == 2


def test_a_shell_variable_of_a_function_that_shadows_the_name_blocks_it():
    # `local OPENAI_API_KEY="$1"` stayed while its uses moved to the exported key (keylineage#86, item 3).
    script = (
        "#!/bin/bash\n"
        'export OPENAI_API_KEY="$(vault kv get -field=key secret/openai)"\n'
        "helper() {\n"
        '  local OPENAI_API_KEY="$1"\n'
        '  curl -H "Authorization: Bearer $OPENAI_API_KEY" https://api.openai.com/v1/models\n'
        "}\n"
    )
    spans, blockers = collect_file_spans("run.sh", script, ".", "OPENAI_API_KEY", "NEW", "atomic")
    assert blockers == ["run.sh:4: shell `local` declares its own OPENAI_API_KEY; update manually"]
    for line in (
        "declare OPENAI_API_KEY",
        "typeset -r OPENAI_API_KEY=x",
        "readonly OPENAI_API_KEY",
    ):
        _, blockers = collect_file_spans(
            "run.sh", f'{line}\necho "$OPENAI_API_KEY"\n', ".", "OPENAI_API_KEY", "NEW", "atomic"
        )
        assert len(blockers) == 1 and blockers[0].startswith("run.sh:1: shell `")
    # Another name declared, and an export, are no shadow.
    text = 'f() { local OTHER C=1; }\nexport OPENAI_API_KEY=x\necho "$OPENAI_API_KEY"\n'
    spans, blockers = collect_file_spans("run.sh", text, ".", "OPENAI_API_KEY", "NEW", "atomic")
    assert blockers == [] and len(spans) == 2
    workflow = (
        "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: |\n"
        '          local OPENAI_API_KEY=x\n          echo "$OPENAI_API_KEY"\n'
    )
    rel = ".github/workflows/ci.yml"
    _, blockers = collect_file_spans(rel, workflow, ".", "OPENAI_API_KEY", "NEW", "atomic")
    assert blockers == [f"{rel}:7: shell `local` declares its own OPENAI_API_KEY; update manually"]


def test_lines_are_counted_by_line_feed_alone_as_the_offsets_are():
    # str.splitlines also breaks on a form feed, U+2028 and U+0085 (keylineage#86, item 13).
    assert spans_mod.text_lines("a\fb\u2028c\x85d\r\ne\n") == ["a\fb\u2028c\x85d\r\n", "e\n"]
    assert spans_mod.text_lines("a\nb") == ["a\n", "b"] and spans_mod.text_lines("") == []
    k8s = OPENAI_K8S.replace(
        "  name: api\n", '  name: api\n  annotations:\n    note: "a\u2028b"\n', 1
    )
    spans, blockers = collect_file_spans("k8s.yaml", k8s, ".", "OPENAI_API_KEY", "NEW", "introduce")
    assert blockers == [] and _apply_str(k8s, spans) == k8s.replace(
        "              key: openai\n",
        "              key: openai\n        - name: NEW\n          valueFrom:\n            secretKeyRef:\n"
        "              name: api-secrets\n              key: openai\n",
    )
    spans, _ = collect_file_spans("k8s.yaml", k8s, ".", "OPENAI_API_KEY", "NEW", "retire")
    assert "OPENAI_API_KEY" not in _apply_str(k8s, spans) and "a\u2028b" in _apply_str(k8s, spans)


def test_a_form_feed_line_does_not_throw_the_review_or_the_entries_off(tmp_path):
    root = write_tree(tmp_path / "t", {"doc.py": 'import os\n\f\nprint("uses OPENAI_API_KEY")\n'})
    hits = spans_mod.find_manual_review_hits(
        root, ["doc.py"], frozenset({"."}), frozenset({"."}), "OPENAI_API_KEY", []
    )
    assert [(h.file, h.line) for h in hits] == [("doc.py", 3)]
    text = _Text(b'\f\nk = dbutils.secrets.get(scope="s", key="old")\n')
    assert text.line(2).startswith("k = ") and text.offset(2, 4) == 6
