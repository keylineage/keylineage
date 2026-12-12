"""End-to-end tests for `keylineage.naming.apply`, two-phase `introduce` -> `retire`, `--pr`, CLI, and UI filters."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace

import pytest
from conftest import write_tree

import keylineage.naming.apply as apply_mod
from keylineage.cli import main
from keylineage.naming.apply import apply_plan, run_pr_cli
from keylineage.naming.check import DERIVED_POLICY_HEADER, evaluate
from keylineage.naming.plan import (
    NamingPlanError,
    build_plan,
    load_plan,
    plan_from_document,
    plan_to_json,
)
from keylineage.naming.policy import DEFAULT_POLICY_TOML, default_policy, load_policy_bytes
from keylineage.naming.spans import EditSpan
from keylineage.scan import scan
from keylineage.ui import data as ui_data
from keylineage.ui import page as ui_page

POLICY_TOML = """\
[naming]
separator = "__"
[naming.schemas.pinecone]
segments = ["provider", "project", "role"]
[naming.schemas.databricks]
segments = ["provider", "workspace", "project", "role"]
[naming.keys."VECTOR_STORE_PC"]
provider = "pinecone"
project = "semantic_search"
role = "ProjectEditor"
"""

K8S_MANIFEST = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: search-api
spec:
  template:
    spec:
      containers:
      - name: api
        env:
        - name: VECTOR_STORE_PC
          valueFrom:
            secretKeyRef:
              name: search-secrets
              key: pc-key
"""

APP_PY = """\
import os
from pinecone import Pinecone

client = Pinecone(api_key=os.environ["VECTOR_STORE_PC"])
"""


def test_two_phase_introduce_then_retire_end_to_end_with_graph_isomorphism_and_idempotency(
    tmp_path,
):
    root = write_tree(tmp_path / "repo", {"k8s.yaml": K8S_MANIFEST, "app.py": APP_PY})
    policy = load_policy_bytes(POLICY_TOML.encode("utf-8"))

    # Cannot retire before introduce (live code reads + missing new binding)
    pre_retire = build_plan(root, policy, POLICY_TOML, mode="retire")
    assert pre_retire.renames == () and any(
        "cannot retire" in s["detail"] for s in pre_retire.skipped
    )

    # Cannot retire while OLD is still read by code EVEN WHEN NEW is already bound and read!
    dual_read_root = write_tree(
        tmp_path / "dual_read",
        {
            "k8s.yaml": (
                K8S_MANIFEST
                + "        - name: PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR\n"
                + "          valueFrom:\n"
                + "            secretKeyRef:\n"
                + "              name: search-secrets\n"
                + "              key: pc-key\n"
            ),
            "app.py": APP_PY
            + 'c2 = Pinecone(api_key=os.environ["PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR"])\n',
        },
    )
    still_read_retire = build_plan(dual_read_root, policy, POLICY_TOML, mode="retire")
    assert still_read_retire.renames == () and any(
        "still read by code" in s["detail"] for s in still_read_retire.skipped
    )

    # Phase 1: introduce (dual-binds NEW alongside OLD in k8s.yaml AND makes app.py read NEW, falling back to OLD)
    intro_plan = build_plan(root, policy, POLICY_TOML, mode="introduce", scope="all")
    assert len(intro_plan.renames) == 1
    assert intro_plan.renames[0].new_name == "PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR"

    # Wrong approval hash refuses
    with pytest.raises(NamingPlanError, match="approval hash"):
        apply_plan(intro_plan, root=root, approve="0" * 64)

    res1 = apply_plan(intro_plan, root=root, approve=intro_plan.digest())
    assert res1.verified and set(res1.files_written) == {"app.py", "k8s.yaml"}

    # Verify dual-bind in k8s.yaml and the fallback in app.py
    k8s_after_intro = (tmp_path / "repo" / "k8s.yaml").read_text(encoding="utf-8")
    app_after_intro = (tmp_path / "repo" / "app.py").read_text(encoding="utf-8")
    assert "name: VECTOR_STORE_PC" in k8s_after_intro
    assert "name: PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR" in k8s_after_intro
    assert (
        'Pinecone(api_key=(os.environ.get("PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR")'
        ' or os.environ["VECTOR_STORE_PC"]))' in app_after_intro
    )
    assert intro_plan.renames[0].fallbacks == 1

    # Phase 2: retire (removes legacy VECTOR_STORE_PC binding and the fallback; leaves PINECONE__... untouched)
    retire_plan = build_plan(root, policy, POLICY_TOML, mode="retire")
    assert len(retire_plan.renames) == 1
    res2 = apply_plan(retire_plan, root=root, approve=retire_plan.digest())
    assert res2.verified and set(res2.files_written) == {"app.py", "k8s.yaml"}

    k8s_final = (tmp_path / "repo" / "k8s.yaml").read_text(encoding="utf-8")
    assert "VECTOR_STORE_PC" not in k8s_final
    assert "name: PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR" in k8s_final
    app_final = (tmp_path / "repo" / "app.py").read_text(encoding="utf-8")
    assert app_final == APP_PY.replace(
        "VECTOR_STORE_PC", "PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR"
    )

    # Idempotency check: future naming check reports 100% compliant and zero renames!
    final_check = evaluate(scan(root), policy)
    assert final_check["counts"]["compliant"] == 1 and final_check["counts"]["non_compliant"] == 0


def test_split_scope_config_then_code_and_atomic_mode(tmp_path):
    policy = load_policy_bytes(POLICY_TOML.encode("utf-8"))

    # Decoupled scope=config then scope=code
    r1 = write_tree(tmp_path / "split", {"k8s.yaml": K8S_MANIFEST, "app.py": APP_PY})
    p_cfg = build_plan(r1, policy, POLICY_TOML, mode="introduce", scope="config")
    assert [f.rel for f in p_cfg.files] == ["k8s.yaml"]
    apply_plan(p_cfg, root=r1, approve=p_cfg.digest())

    p_code = build_plan(r1, policy, POLICY_TOML, mode="introduce", scope="code")
    assert [f.rel for f in p_code.files] == ["app.py"]
    apply_plan(p_code, root=r1, approve=p_code.digest())
    assert "PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR" in (tmp_path / "split" / "app.py").read_text(
        encoding="utf-8"
    )

    # Atomic mode in a single PR
    r2 = write_tree(tmp_path / "atomic", {"k8s.yaml": K8S_MANIFEST, "app.py": APP_PY})
    p_atom = build_plan(r2, policy, POLICY_TOML, mode="atomic")
    res = apply_plan(p_atom, root=r2, approve=p_atom.digest())
    assert res.verified and set(res.files_written) == {"app.py", "k8s.yaml"}
    assert "VECTOR_STORE_PC" not in (tmp_path / "atomic" / "k8s.yaml").read_text(encoding="utf-8")
    assert "PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR" in (
        tmp_path / "atomic" / "app.py"
    ).read_text(encoding="utf-8")


def test_a_plan_names_no_place_and_applies_to_another_checkout_of_the_tree(tmp_path):
    files = {"k8s.yaml": K8S_MANIFEST, "app.py": APP_PY}
    policy = load_policy_bytes(POLICY_TOML.encode("utf-8"))
    mine = write_tree(tmp_path / "mine", files)
    theirs = write_tree(tmp_path / "elsewhere" / "theirs", files)
    plan = build_plan(mine, policy, POLICY_TOML, mode="atomic")
    # One reviewer's plan is byte for byte the plan another checkout gives, hash and all.
    assert plan_to_json(plan) == plan_to_json(
        build_plan(theirs, policy, POLICY_TOML, mode="atomic")
    )
    assert str(tmp_path) not in plan_to_json(plan)

    res = apply_plan(plan, root=theirs, approve=plan.digest())
    assert res.verified and set(res.files_written) == {"app.py", "k8s.yaml"}
    assert "VECTOR_STORE_PC" not in (tmp_path / "elsewhere" / "theirs" / "k8s.yaml").read_text(
        encoding="utf-8"
    )
    assert (tmp_path / "mine" / "k8s.yaml").read_text(encoding="utf-8") == K8S_MANIFEST


def test_apply_gates_refuse_drift_symlinks_empty_plan_and_bad_base(tmp_path):
    root = write_tree(tmp_path / "repo", {"k8s.yaml": K8S_MANIFEST, "app.py": APP_PY})
    policy = load_policy_bytes(POLICY_TOML.encode("utf-8"))
    plan = build_plan(root, policy, POLICY_TOML, mode="atomic")

    # Empty plan
    empty = replace(plan, files=(), renames=())
    with pytest.raises(NamingPlanError, match="no file edits"):
        apply_plan(empty, root=root, approve=empty.digest())

    # Bad base branch for --pr
    with pytest.raises(NamingPlanError, match="plain branch name"):
        apply_plan(plan, root=root, approve=plan.digest(), create_pr=True, base="--evil")

    # File drift on disk (base SHA-256 mismatch)
    (tmp_path / "repo" / "app.py").write_text(APP_PY + "\n# drift\n", encoding="utf-8")
    with pytest.raises(NamingPlanError, match="base SHA-256 mismatch"):
        apply_plan(plan, root=root, approve=plan.digest())
    (tmp_path / "repo" / "app.py").write_text(APP_PY, encoding="utf-8")

    # Patched SHA-256 mismatch
    bad_pf = replace(plan.files[0], patched_sha256="f" * 64)
    bad_plan = replace(plan, files=(bad_pf, *plan.files[1:]))
    with pytest.raises(NamingPlanError, match="patched SHA-256 mismatch"):
        apply_plan(bad_plan, root=root, approve=bad_plan.digest())

    # Symlink refusal
    target = tmp_path / "outside.py"
    target.write_text(APP_PY, encoding="utf-8")
    (tmp_path / "repo" / "app.py").unlink()
    (tmp_path / "repo" / "app.py").symlink_to(target)
    with pytest.raises(NamingPlanError, match="symbolic link"):
        apply_plan(plan, root=root, approve=plan.digest())

    # Missing file
    (tmp_path / "repo" / "app.py").unlink()
    with pytest.raises(NamingPlanError, match="cannot read file"):
        apply_plan(plan, root=root, approve=plan.digest())


def test_apply_pr_hardening_and_multi_repo_deploys_cross_linking(tmp_path):
    root = write_tree(
        tmp_path / "work",
        {
            "deploy/k8s.yaml": K8S_MANIFEST,
            "app/app.py": APP_PY,
        },
    )
    (tmp_path / "work" / "deploy" / ".git").mkdir()
    (tmp_path / "work" / "app" / ".git").mkdir()
    policy = load_policy_bytes(POLICY_TOML.encode("utf-8"))
    plan = build_plan(root, policy, POLICY_TOML, mode="introduce", deploys=[("deploy", "app")])

    git_calls: list[list[str]] = []
    cli_calls: list[list[str]] = []

    def fake_git(argv, env, cwd):
        git_calls.append(list(argv))
        if "status" in argv:
            return 0, "", ""
        if "show-ref" in argv:
            return 1, "", ""  # branch does not exist
        if "remote.origin.url" in argv:
            return (
                0,
                (
                    "https://gitlab.example.com/org/deploy.git\n"
                    if any(part.endswith("/deploy") for part in argv)
                    else "https://github.com/org/app.git\n"
                ),
                "",
            )
        return 0, "", ""

    def fake_cli(argv, cwd):
        cli_calls.append(list(argv))
        if argv[0] == "glab":
            return 0, "https://gitlab.example.com/org/deploy/-/merge_requests/1\n", ""
        return 0, "https://github.com/org/app/pull/2\n", ""

    res = apply_plan(
        plan,
        root=root,
        approve=plan.digest(),
        create_pr=True,
        draft=True,
        git=fake_git,
        cli=fake_cli,
    )
    assert len(res.pull_requests) == 2
    # Config/deploy repo PR created FIRST (glab), code repo PR SECOND (gh) and cross-links the deploy PR URL!
    assert res.pull_requests[0].repository == "deploy" and res.pull_requests[0].tool == "glab"
    assert res.pull_requests[1].repository == "app" and res.pull_requests[1].tool == "gh"
    gh_body = cli_calls[1][cli_calls[1].index("--body") + 1]
    assert "https://gitlab.example.com/org/deploy/-/merge_requests/1" in gh_body
    assert "--draft" in cli_calls[0] and "--draft" in cli_calls[1]


def test_apply_pr_refuses_dirty_tree_existing_branch_non_dir_git_and_tool_failures(tmp_path):
    root = write_tree(tmp_path / "r", {"k8s.yaml": K8S_MANIFEST, "app.py": APP_PY})
    policy = load_policy_bytes(POLICY_TOML.encode("utf-8"))
    plan = build_plan(root, policy, POLICY_TOML, mode="atomic")

    # Missing .git
    with pytest.raises(NamingPlanError, match="not a real directory"):
        apply_plan(
            plan, root=root, approve=plan.digest(), create_pr=True, git=lambda a, e, c: (0, "", "")
        )

    (tmp_path / "r" / ".git").mkdir()

    # Dirty tree
    with pytest.raises(NamingPlanError, match="not clean"):
        apply_plan(
            plan,
            root=root,
            approve=plan.digest(),
            create_pr=True,
            git=lambda a, e, c: (0, " M app.py\n", "") if "status" in a else (0, "", ""),
        )

    # git status failure
    with pytest.raises(NamingPlanError, match="git status failed"):
        apply_plan(
            plan,
            root=root,
            approve=plan.digest(),
            create_pr=True,
            git=lambda a, e, c: (1, "", "boom") if "status" in a else (0, "", ""),
        )

    # Branch already exists
    with pytest.raises(NamingPlanError, match="already exists"):
        apply_plan(
            plan,
            root=root,
            approve=plan.digest(),
            create_pr=True,
            git=lambda a, e, c: (0, "", ""),
        )

    # Missing origin URL
    with pytest.raises(NamingPlanError, match=r"remote\.origin\.url"):
        apply_plan(
            plan,
            root=root,
            approve=plan.digest(),
            create_pr=True,
            git=lambda a, e, c: (
                (0, "", "")
                if "status" in a
                else (1, "", "")
                if "show-ref" in a
                else (1, "", "no origin")
            ),
        )

    # git commit/push failure
    def fail_push(a, e, c):
        if "status" in a:
            return 0, "", ""
        if "show-ref" in a:
            return 1, "", ""
        if "remote.origin.url" in a:
            return 0, "https://github.com/org/r.git\n", ""
        if "push" in a:
            return 1, "", "auth denied"
        return 0, "", ""

    with pytest.raises(NamingPlanError, match="git push failed"):
        apply_plan(plan, root=root, approve=plan.digest(), create_pr=True, git=fail_push)

    # Restore original files and test gh CLI failure
    write_tree(tmp_path / "r2", {"k8s.yaml": K8S_MANIFEST, "app.py": APP_PY})
    (tmp_path / "r2" / ".git").mkdir()
    plan2 = build_plan(str(tmp_path / "r2"), policy, POLICY_TOML, mode="atomic")
    with pytest.raises(NamingPlanError, match="gh failed"):
        apply_plan(
            plan2,
            root=str(tmp_path / "r2"),
            approve=plan2.digest(),
            create_pr=True,
            git=lambda a, e, c: (
                (1, "", "")
                if "show-ref" in a
                else (0, "https://github.com/org/r2.git\n", "")
                if "remote.origin.url" in a
                else (0, "", "")
            ),
            cli=lambda a, c: (1, "", "not logged in"),
        )

    # Missing binary handled gracefully by run_pr_cli
    code, _, err = run_pr_cli(["definitely-not-a-real-binary-xyz"], str(tmp_path))
    assert code == 127 and err


def test_cli_naming_check_plan_apply_and_ui_policy_filters(tmp_path, capsys, monkeypatch):
    root = write_tree(
        tmp_path / "proj",
        {
            "k8s.yaml": K8S_MANIFEST,
            "app.py": APP_PY + 'x = os.environ["DATABRICKS__A__ETL__ADMIN"]\n',
        },
    )
    policy_path = tmp_path / "naming.toml"
    policy_path.write_text(POLICY_TOML, encoding="utf-8")

    # 1. naming check (text & json, directory & saved graph)
    assert main(["naming", "check", root, "--policy", str(policy_path)]) == 0
    out = capsys.readouterr().out
    assert "1 compliant, 1 non-compliant" in out
    assert "VECTOR_STORE_PC -> PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR" in out

    graph_path = tmp_path / "graph.json"
    assert main(["scan", root, "--json", str(graph_path)]) == 0
    capsys.readouterr()
    assert (
        main(["naming", "check", str(graph_path), "--policy", str(policy_path), "--format", "json"])
        == 0
    )
    checked = json.loads(capsys.readouterr().out)
    assert checked["counts"] == {
        "total": 2,
        "compliant": 1,
        "non_compliant": 1,
        "by_status": {"compliant": 1, "rename": 1},
    }

    # Saved graph + --probe refuses cleanly
    assert (
        main(
            [
                "naming",
                "check",
                str(graph_path),
                "--policy",
                str(policy_path),
                "--probe",
                str(graph_path),
            ]
        )
        == 1
    )
    assert capsys.readouterr().err

    # 2. UI with --policy embeds naming filters & copyable commands
    page_out = tmp_path / "ui.html"
    assert main(["ui", root, "--out", str(page_out), "--policy", str(policy_path)]) == 0
    html_text = page_out.read_text(encoding="utf-8")
    assert 'id="naming"' in html_text
    assert "Compliant naming" in html_text and "Non-compliant naming" in html_text
    doc = scan(root)
    payload = ui_data(doc, load_policy_bytes(POLICY_TOML.encode("utf-8")), str(policy_path))
    assert payload["naming"]["by_repo"][""]["counts"]["compliant"] == 1
    assert payload["naming"]["by_repo"][""]["counts"]["non_compliant"] == 1
    pc_node = payload["naming"]["by_node"]["env:.:VECTOR_STORE_PC"]
    assert pc_node["command"].startswith("keylineage naming plan <DIR> --policy")
    dbx_node = payload["naming"]["by_node"]["env:.:DATABRICKS__A__ETL__ADMIN"]
    assert dbx_node["compliant"] is True and dbx_node["command"] == ""
    # XSS escaping check on hostile policy path in UI
    hostile_page = ui_page(
        doc,
        policy=load_policy_bytes(POLICY_TOML.encode("utf-8")),
        policy_path="</script><script>alert(1)</script>",
    )
    assert hostile_page.count("<script") == 2 and "</script><script>alert" not in hostile_page

    # 3. naming plan (stdout-only preview AND --out) & naming apply via CLI
    assert main(["naming", "plan", root, "--policy", str(policy_path), "--mode", "atomic"]) == 0
    assert "plan hash:" in capsys.readouterr().out
    plan_file = tmp_path / "rename-plan.json"
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--mode",
                "atomic",
                "--out",
                str(plan_file),
            ]
        )
        == 0
    )
    plan_out = capsys.readouterr().out
    saved_plan = load_plan(str(plan_file))
    assert saved_plan.digest() in plan_out

    assert "--root=" in plan_out
    monkeypatch.chdir(root)  # `--root` is the current directory unless it is given
    assert main(["naming", "apply", str(plan_file), "--approve", saved_plan.digest()]) == 0
    apply_out = capsys.readouterr().out
    assert "updated 2 file(s)" in apply_out

    # Non-directory root to naming plan fails cleanly
    assert main(["naming", "plan", str(plan_file), "--policy", str(policy_path)]) == 1
    assert "not a directory" in capsys.readouterr().err

    # Multi-repo UI naming_view covers per-repo breakdown
    multi = write_tree(
        tmp_path / "multi",
        {
            "a/app.py": APP_PY,
            "b/app.py": 'import os\nx = os.environ["DATABRICKS__A__ETL__ADMIN"]\n',
        },
    )
    (tmp_path / "multi" / "a" / ".git").mkdir()
    (tmp_path / "multi" / "b" / ".git").mkdir()
    multi_payload = ui_data(
        scan(multi), load_policy_bytes(POLICY_TOML.encode("utf-8")), str(policy_path)
    )
    assert set(multi_payload["naming"]["by_repo"]) == {"", "a", "b"}
    assert multi_payload["naming"]["by_repo"]["a"]["counts"]["non_compliant"] == 1
    assert multi_payload["naming"]["by_repo"]["b"]["counts"]["compliant"] == 1


def test_apply_verification_gates_and_pr_cli_helpers(tmp_path, monkeypatch):

    # run_pr_cli delegates cleanly to remote.api.run_cli with cwd
    code, out, _ = run_pr_cli(["/bin/echo", "ok"], str(tmp_path))
    assert code == 0 and out.strip() == "ok"

    # _env_summary with repository attr and on_provider indirection
    doc = {
        "repositories": ["app"],
        "nodes": [
            {"id": "env:app:K", "kind": "env", "attrs": {"repository": "app", "name": "K"}},
            {"id": "file:app/x.yaml", "kind": "file", "attrs": {"repository": "app"}},
            {"id": "op:1", "kind": "operation", "attrs": {}},
        ],
        "edges": [
            {"src": "file:app/x.yaml", "dst": "aws-sm:s", "kind": "mentions", "name": "K"},
            {"src": "env:app:K", "dst": "op:1", "kind": "sent-to"},
            {"src": "env:app:K", "dst": "host:api.example.com", "kind": "sent-to"},
            {"src": "op:1", "dst": "provider:pinecone", "kind": "on"},
        ],
    }
    summ = apply_mod._env_summary(doc, "app", "K")
    assert (
        summ.present
        and summ.bound_targets == frozenset({"aws-sm:s"})
        and summ.providers == frozenset({"pinecone"})
    )

    # Test every single _verify_in_memory failure gate deterministically!
    root = write_tree(tmp_path / "v", {"k8s.yaml": K8S_MANIFEST, "app.py": APP_PY})
    policy = load_policy_bytes(POLICY_TOML.encode("utf-8"))
    atom_plan = build_plan(root, policy, POLICY_TOML, mode="atomic")
    intro_plan = build_plan(root, policy, POLICY_TOML, mode="introduce")
    base_doc = scan(root)

    def _run_verify(plan, after_override):
        calls = [0]

        def fake_scan(*a, **kw):
            calls[0] += 1
            return base_doc if calls[0] == 1 else after_override

        monkeypatch.setattr(apply_mod, "scan", fake_scan)
        try:
            apply_mod._verify_in_memory(root, plan, {}, (), None)
        finally:
            monkeypatch.undo()

    # Gate 1: new parse error
    _bad_parse = {**base_doc, "notes": [{"file": "app.py", "kind": "python-not-parsed"}]}
    with pytest.raises(NamingPlanError, match="parse error"):
        _run_verify(atom_plan, _bad_parse)

    # Gate 2a: atomic old still present / new missing
    with pytest.raises(NamingPlanError, match="did not replace cleanly"):
        _run_verify(atom_plan, base_doc)

    # Gate 2b: atomic edges changed
    _edge_diff = {
        "repositories": ["."],
        "nodes": [
            {
                "id": "env:.:PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR",
                "kind": "env",
                "attrs": {"repository": ".", "name": "PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR"},
            }
        ],
        "edges": [],
        "gaps": [],
        "notes": [],
    }
    with pytest.raises(NamingPlanError, match="graph edges changed"):
        _run_verify(atom_plan, _edge_diff)

    # Gate 2c: introduce new missing
    with pytest.raises(NamingPlanError, match="was not created"):
        _run_verify(intro_plan, base_doc)

    # Gate 2d: introduce dual-bind mismatch
    _bad_dual = {
        "repositories": ["."],
        "nodes": [
            {
                "id": "env:.:PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR",
                "kind": "env",
                "attrs": {"repository": ".", "name": "PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR"},
            }
        ],
        "edges": [],
        "gaps": [],
        "notes": [],
    }
    with pytest.raises(NamingPlanError, match="dual-bind targets"):
        _run_verify(intro_plan, _bad_dual)

    # Gate 2e: introduce code reads did not switch
    k8s_dst = next(e["dst"] for e in base_doc["edges"] if e["kind"] == "bound-to")
    _bad_switch = {
        "repositories": ["."],
        "nodes": [
            {
                "id": "env:.:VECTOR_STORE_PC",
                "kind": "env",
                "attrs": {"repository": ".", "name": "VECTOR_STORE_PC"},
            },
            {
                "id": "env:.:PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR",
                "kind": "env",
                "attrs": {"repository": ".", "name": "PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR"},
            },
        ],
        "edges": [
            {"src": "env:.:VECTOR_STORE_PC", "dst": k8s_dst, "kind": "bound-to"},
            {
                "src": "env:.:PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR",
                "dst": k8s_dst,
                "kind": "bound-to",
            },
        ],
        "gaps": [],
        "notes": [],
    }
    with pytest.raises(NamingPlanError, match="code reads did not switch"):
        _run_verify(intro_plan, _bad_switch)

    # Gate 2f: retire left old present
    retire_plan = replace(atom_plan, mode="retire")
    with pytest.raises(NamingPlanError, match="retiring"):
        _run_verify(retire_plan, base_doc)

    # Gate 3: new broken reference & new unexpected dead binding
    _good_atom_after = {
        "repositories": ["."],
        "nodes": [
            {
                "id": "env:.:PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR",
                "kind": "env",
                "attrs": {"repository": ".", "name": "PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR"},
            }
        ],
        "edges": [
            {
                "src": "file:app.py",
                "dst": "env:.:PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR",
                "kind": "reads",
                "evidence": [{"file": "app.py", "line": 4}],
            },
            {
                "src": "env:.:PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR",
                "dst": k8s_dst,
                "kind": "bound-to",
            },
            {
                "src": "env:.:PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR",
                "dst": "provider:pinecone",
                "kind": "sent-to",
            },
        ],
        "gaps": [{"kind": "no-binding-read", "node": "env:.:OTHER", "name": "OTHER"}],
        "notes": [],
    }
    with pytest.raises(NamingPlanError, match="broken reference"):
        _run_verify(atom_plan, _good_atom_after)

    _bad_dead_after = {
        **_good_atom_after,
        "gaps": [{"kind": "bound-not-named", "node": k8s_dst, "name": "UNEXPECTED"}],
    }
    with pytest.raises(NamingPlanError, match="dead binding"):
        _run_verify(atom_plan, _bad_dead_after)

    # Gate 4: post-edit non-compliant (idempotency failure)
    _bad_idem_plan = replace(
        atom_plan, renames=(replace(atom_plan.renames[0], new_name="NOT_COMPLIANT"),)
    )
    _bad_idem_after = {
        "repositories": ["."],
        "nodes": [
            {
                "id": "env:.:NOT_COMPLIANT",
                "kind": "env",
                "attrs": {"repository": ".", "name": "NOT_COMPLIANT"},
            }
        ],
        "edges": [
            {
                "src": "file:app.py",
                "dst": "env:.:NOT_COMPLIANT",
                "kind": "reads",
                "evidence": [{"file": "app.py", "line": 4}],
            },
            {"src": "env:.:NOT_COMPLIANT", "dst": k8s_dst, "kind": "bound-to"},
            {"src": "env:.:NOT_COMPLIANT", "dst": "provider:pinecone", "kind": "sent-to"},
        ],
        "gaps": [],
        "notes": [],
    }
    with pytest.raises(NamingPlanError, match="not compliant after apply"):
        _run_verify(_bad_idem_plan, _bad_idem_after)

    # Calling apply_plan directly MUST run _verify_in_memory and leave disk untouched if verification fails!

    orig_app = (tmp_path / "v" / "app.py").read_bytes()
    broken_span = EditSpan("app.py", 0, 6, "import", "def broken(:", 1, "code", "replace")
    broken_patched = b"def broken(:" + orig_app[6:]
    bad_pf = replace(
        atom_plan.files[0],
        rel="app.py",
        base_sha256=hashlib.sha256(orig_app).hexdigest(),
        patched_sha256=hashlib.sha256(broken_patched).hexdigest(),
        spans=(broken_span,),
    )
    bad_apply_plan = replace(atom_plan, files=(bad_pf,))
    with pytest.raises(NamingPlanError, match=r"verification failed: .*parse error"):
        apply_plan(bad_apply_plan, root=root, approve=bad_apply_plan.digest())
    assert (tmp_path / "v" / "app.py").read_bytes() == orig_app

    # Multi-repo --deploys full lifecycle: introduce --scope config -> introduce --scope code -> retire!
    mr = write_tree(tmp_path / "mr_life", {"deploy/k8s.yaml": K8S_MANIFEST, "app/app.py": APP_PY})
    (tmp_path / "mr_life" / "deploy" / ".git").mkdir()
    (tmp_path / "mr_life" / "app" / ".git").mkdir()
    p_mr_cfg = build_plan(
        mr, policy, POLICY_TOML, mode="introduce", scope="config", deploys=[("deploy", "app")]
    )
    assert [f.rel for f in p_mr_cfg.files] == ["deploy/k8s.yaml"]
    assert apply_plan(p_mr_cfg, root=mr, approve=p_mr_cfg.digest()).verified

    p_mr_code = build_plan(
        mr, policy, POLICY_TOML, mode="introduce", scope="code", deploys=[("deploy", "app")]
    )
    assert [f.rel for f in p_mr_code.files] == ["app/app.py"]
    assert apply_plan(p_mr_code, root=mr, approve=p_mr_code.digest()).verified

    p_mr_ret = build_plan(mr, policy, POLICY_TOML, mode="retire", deploys=[("deploy", "app")])
    assert [f.rel for f in p_mr_ret.files] == ["app/app.py", "deploy/k8s.yaml"]
    assert len(p_mr_ret.renames) == 1
    assert apply_plan(p_mr_ret, root=mr, approve=p_mr_ret.digest()).verified
    assert "VECTOR_STORE_PC" not in (tmp_path / "mr_life" / "deploy" / "k8s.yaml").read_text(
        encoding="utf-8"
    )

    # CRLF naming.toml round-trips cleanly through CLI naming plan -> load_plan!
    crlf_policy = tmp_path / "crlf-naming.toml"
    crlf_policy.write_bytes(POLICY_TOML.replace("\n", "\r\n").encode("utf-8"))
    crlf_plan_path = tmp_path / "crlf-plan.json"
    r_crlf = write_tree(tmp_path / "crlf_repo", {"k8s.yaml": K8S_MANIFEST, "app.py": APP_PY})
    assert (
        main(
            [
                "naming",
                "plan",
                r_crlf,
                "--policy",
                str(crlf_policy),
                "--mode",
                "atomic",
                "--out",
                str(crlf_plan_path),
            ]
        )
        == 0
    )
    assert load_plan(str(crlf_plan_path)).mode == "atomic"

    # Hostname-only GitLab detection (github.com/org/gitlab-migrator -> gh; git@gitlab.example.com:org/r.git -> glab)
    assert not apply_mod._is_gitlab_url("https://github.com/org/gitlab-migrator.git")
    assert apply_mod._is_gitlab_url("git@gitlab.example.com:org/repo.git")
    assert not apply_mod._is_gitlab_url("git@github.com:org/gitlab-tool.git")

    # Non-draft PR via gh & glab + CLI --pr output line
    r_pr = write_tree(tmp_path / "pr_cli", {"k8s.yaml": K8S_MANIFEST, "app.py": APP_PY})
    (tmp_path / "pr_cli" / ".git").mkdir()
    p_pr = build_plan(r_pr, policy, POLICY_TOML, mode="atomic")
    res_pr = apply_plan(
        p_pr,
        root=r_pr,
        approve=p_pr.digest(),
        create_pr=True,
        draft=False,
        git=lambda a, e, c: (
            (1, "", "")
            if "show-ref" in a
            else (0, "https://github.com/org/r.git\n", "")
            if "remote.origin.url" in a
            else (0, "", "")
        ),
        cli=lambda a, c: (0, "https://github.com/org/r/pull/9\n", ""),
    )
    assert res_pr.pull_requests[0].url == "https://github.com/org/r/pull/9"

    r_gl = write_tree(tmp_path / "pr_glab", {"k8s.yaml": K8S_MANIFEST, "app.py": APP_PY})
    (tmp_path / "pr_glab" / ".git").mkdir()
    p_gl = build_plan(r_gl, policy, POLICY_TOML, mode="atomic")
    res_gl = apply_plan(
        p_gl,
        root=r_gl,
        approve=p_gl.digest(),
        create_pr=True,
        draft=False,
        git=lambda a, e, c: (
            (1, "", "")
            if "show-ref" in a
            else (0, "https://gitlab.example.com/org/r.git\n", "")
            if "remote.origin.url" in a
            else (0, "", "")
        ),
        cli=lambda a, c: (0, "https://gitlab.example.com/org/r/-/merge_requests/9\n", ""),
    )
    assert res_gl.pull_requests[0].tool == "glab"

    # CLI apply --pr prints PR URL line (using monkeypatched apply_plan)
    plan_json = tmp_path / "pr_plan.json"
    plan_json.write_text(plan_to_json(p_pr), encoding="utf-8")
    monkeypatch.setattr("keylineage.naming.apply_plan", lambda *a, **kw: res_pr)
    assert main(["naming", "apply", str(plan_json), "--approve", p_pr.digest(), "--pr"]) == 0
    monkeypatch.undo()


def test_naming_cli_defaults_to_default_policy_when_omitted(tmp_path, capsys):
    root = write_tree(
        tmp_path / "default_proj",
        {
            "k8s.yaml": K8S_MANIFEST,
            "app.py": APP_PY + 'ok = os.environ["OPENAI__PROD__SEARCH"]\n',
        },
    )

    # naming plan without --policy derives missing segments from the repo scan and applies end-to-end
    plan_file = tmp_path / "default-plan.json"
    assert main(["naming", "plan", root, "--out", str(plan_file)]) == 0
    captured = capsys.readouterr()
    assert (
        "using default naming policy: PROVIDER__INSTANCE__ROLE (optional __SUB_CATEGORY)"
        in captured.err
    )
    assert "plan hash:" in captured.out
    assert "VECTOR_STORE_PC -> PINECONE__DEFAULT__VECTOR_STORE_PC" in captured.out
    saved = load_plan(str(plan_file))
    assert saved.policy_toml.startswith(DERIVED_POLICY_HEADER)
    assert len(saved.renames) == 1
    assert saved.renames[0].new_name == "PINECONE__DEFAULT__VECTOR_STORE_PC"

    # naming check without --policy uses default policy (text and JSON stdout stays valid)
    assert main(["naming", "check", root]) == 0
    captured = capsys.readouterr()
    assert "using default naming policy:" in captured.err
    assert "1 compliant, 1 non-compliant" in captured.out

    assert main(["naming", "check", root, "--format", "json"]) == 0
    captured = capsys.readouterr()
    assert "using default naming policy:" in captured.err
    checked = json.loads(captured.out)
    assert checked["policy_sha256"] == default_policy().policy_sha256
    assert checked["counts"]["compliant"] == 1

    # Saved graph with naming check without --policy uses default policy
    graph_path = tmp_path / "default-graph.json"
    assert main(["scan", root, "--json", str(graph_path)]) == 0
    capsys.readouterr()
    assert main(["naming", "check", str(graph_path)]) == 0
    captured = capsys.readouterr()
    assert "using default naming policy:" in captured.err
    assert "1 compliant, 1 non-compliant" in captured.out

    # Incompatible flags on a saved graph fail before printing the default-policy notice
    assert main(["naming", "check", str(graph_path), "--probe", str(graph_path)]) == 1
    bad_err = capsys.readouterr().err
    assert "using default naming policy:" not in bad_err and bad_err

    # Explicit empty or missing --policy path still fails cleanly (no silent fallback)
    assert main(["naming", "plan", root, "--policy", ""]) == 1
    assert "cannot read naming policy" in capsys.readouterr().err
    assert main(["naming", "plan", root, "--policy", str(tmp_path / "missing.toml")]) == 1
    assert "cannot read naming policy" in capsys.readouterr().err

    # Apply Phase 1 (introduce) and Phase 2 (retire) without ever writing a naming.toml
    assert (
        main(["naming", "apply", str(plan_file), "--approve", saved.digest(), "--root", root]) == 0
    )
    assert "updated 2 file(s)" in capsys.readouterr().out
    retire_file = tmp_path / "default-retire.json"
    assert main(["naming", "plan", root, "--mode", "retire", "--out", str(retire_file)]) == 0
    capsys.readouterr()
    retire_plan = load_plan(str(retire_file))
    assert len(retire_plan.renames) == 1
    assert retire_plan.renames[0].new_name == "PINECONE__DEFAULT__VECTOR_STORE_PC"
    assert (
        main(
            ["naming", "apply", str(retire_file), "--approve", retire_plan.digest(), "--root", root]
        )
        == 0
    )
    assert "updated 2 file(s)" in capsys.readouterr().out

    # After both phases, `naming check` without --policy reports 100% compliance
    assert main(["naming", "check", root]) == 0
    assert "2 compliant, 0 non-compliant" in capsys.readouterr().out

    # PR body omits --policy naming.toml for both bare default and derived default plans
    for toml_text in (DEFAULT_POLICY_TOML, saved.policy_toml):
        default_plan = replace(
            saved,
            policy_toml=toml_text,
            policy_sha256=load_policy_bytes(toml_text.encode("utf-8")).policy_sha256,
        )
        body = apply_mod._pr_body(default_plan, ".", default_plan.files, [])
        assert "keylineage naming plan <DIR> --mode retire --out retire-plan.json" in body
        assert "--policy naming.toml" not in body


OPENAI_APP = 'import os\nfrom openai import OpenAI\n\nclient = OpenAI(api_key=os.environ["OPENAI_API_KEY"])\n'


def test_a_read_with_no_binding_is_the_same_finding_under_its_new_name(tmp_path):
    # With app.py alone, every plan failed apply: the read's no-binding-read gap was compared by
    # node id, so under the new name it was a new broken reference (keylineage#86, item 10).
    for mode in ("atomic", "introduce"):
        root = write_tree(tmp_path / mode, {"app.py": OPENAI_APP})
        plan = build_plan(
            root, default_policy(), DEFAULT_POLICY_TOML, mode=mode, derive_default=True
        )
        assert [r.new_name for r in plan.renames] == ["OPENAI__DEFAULT__API_KEY"]
        result = apply_plan(plan, approve=plan.digest(), root=root)
        assert result.verified and result.files_written == ("app.py",)


def test_introduce_blocks_a_shell_export_it_cannot_give_a_second_name(tmp_path):
    # Introduce replaced `export OPENAI_API_KEY=` and apply then refused, dual-bind targets not matching.
    script = (
        'export OPENAI_API_KEY="$(vault kv get -field=key secret/openai)"\necho "$OPENAI_API_KEY"\n'
    )
    root = write_tree(
        tmp_path / "t",
        {
            "run.sh": script,
            "app.py": OPENAI_APP,
        },
    )
    plan = build_plan(
        root, default_policy(), DEFAULT_POLICY_TOML, mode="introduce", derive_default=True
    )
    assert plan.files == () and plan.skipped[0]["detail"] == (
        "run.sh:1: shell export of OPENAI_API_KEY cannot be given a second name by introduce; "
        "use --mode atomic or add the export by hand"
    )
    plan = build_plan(
        root, default_policy(), DEFAULT_POLICY_TOML, mode="atomic", derive_default=True
    )
    assert apply_plan(plan, approve=plan.digest(), root=root).verified
    assert (tmp_path / "t" / "run.sh").read_text().startswith("export OPENAI__DEFAULT__API_KEY=")


def test_a_write_that_fails_changes_no_file_so_the_same_plan_applies_after(tmp_path, monkeypatch):
    # With deploy/ not writable, app.py was rewritten and the plan then refused as changed on disk (item 11).
    root = write_tree(
        tmp_path / "t",
        {
            "app.py": OPENAI_APP,
            "deploy/k8s.yaml": K8S_MANIFEST.replace("VECTOR_STORE_PC", "OPENAI_API_KEY"),
        },
    )
    plan = build_plan(
        root, default_policy(), DEFAULT_POLICY_TOML, mode="atomic", derive_default=True
    )
    before = {p: (tmp_path / "t" / p).read_bytes() for p in ("app.py", "deploy/k8s.yaml")}
    real_replace, real_chmod, real_stage = (
        apply_mod.os.replace,
        apply_mod.os.chmod,
        apply_mod._stage,
    )

    def unchanged() -> bool:
        leftovers = [p.name for p in (tmp_path / "t").rglob(".keylineage-naming-*")]
        return not leftovers and all(
            (tmp_path / "t" / p).read_bytes() == raw for p, raw in before.items()
        )

    def failing_chmod(path, mode):
        if "deploy" in str(path):
            raise PermissionError(13, "Permission denied")
        real_chmod(path, mode)

    monkeypatch.setattr(apply_mod.os, "chmod", failing_chmod)
    with pytest.raises(
        NamingPlanError,
        match=r"deploy/k8s\.yaml: cannot write file: Permission denied; no file was changed",
    ):
        apply_plan(plan, approve=plan.digest(), root=root)
    assert unchanged()
    monkeypatch.setattr(apply_mod.os, "chmod", real_chmod)

    def failing_replace(src, dst):
        if str(dst).endswith("k8s.yaml"):
            raise PermissionError(13, "Permission denied")
        real_replace(src, dst)

    monkeypatch.setattr(apply_mod.os, "replace", failing_replace)
    with pytest.raises(
        NamingPlanError,
        match=r"deploy/k8s\.yaml: cannot write file: Permission denied; no file was changed",
    ):
        apply_plan(plan, approve=plan.digest(), root=root)
    assert unchanged()

    # Should app.py not take its old text back either, it is named.
    calls = []

    def stage_once(full, content, mode):
        calls.append(full)
        if len(calls) > 2:
            raise PermissionError(13, "Permission denied")
        return real_stage(full, content, mode)

    monkeypatch.setattr(apply_mod, "_stage", stage_once)
    with pytest.raises(NamingPlanError, match=r"; still changed: app\.py$"):
        apply_plan(plan, approve=plan.digest(), root=root)
    monkeypatch.undo()
    (tmp_path / "t" / "app.py").write_bytes(before["app.py"])
    assert unchanged()
    assert apply_plan(plan, approve=plan.digest(), root=root).files_written == (
        "app.py",
        "deploy/k8s.yaml",
    )


def test_edits_to_a_file_with_a_byte_order_mark_land_where_they_were_found(tmp_path):
    # Offsets were taken on the text without the BOM and applied to the bytes with it (item 12).
    k8s = K8S_MANIFEST.replace("VECTOR_STORE_PC", "OPENAI_API_KEY")
    for mode in ("atomic", "introduce"):
        root = write_tree(tmp_path / mode, {"app.py": OPENAI_APP, "k8s.yaml": k8s})
        for rel in ("app.py", "k8s.yaml"):
            path = tmp_path / mode / rel
            path.write_bytes(b"\xef\xbb\xbf" + path.read_bytes())
        plan = build_plan(
            root, default_policy(), DEFAULT_POLICY_TOML, mode=mode, derive_default=True
        )
        assert apply_plan(plan, approve=plan.digest(), root=root).verified
        app = (tmp_path / mode / "app.py").read_bytes()
        assert app.startswith(b"\xef\xbb\xbfimport os\n") and b"OPENAI__DEFAULT__API_KEY" in app
        manifest = (tmp_path / mode / "k8s.yaml").read_text(encoding="utf-8-sig")
        assert (
            "        - name: OPENAI__DEFAULT__API_KEY\n" in manifest and "key: pc-key\n" in manifest
        )


def test_a_plan_with_a_span_field_of_the_wrong_type_or_an_approval_outside_ascii_is_one_line(
    tmp_path, capsys
):
    # Each gave a TypeError traceback from `naming apply` (keylineage#86, item 14).
    root = write_tree(tmp_path / "t", {"app.py": OPENAI_APP})
    plan = build_plan(
        root, default_policy(), DEFAULT_POLICY_TOML, mode="atomic", derive_default=True
    )
    for field in ("start_byte", "end_byte", "line", "old_text", "kind"):
        for bad in (None, [], {}, True, -1, "5"):
            if field in ("old_text", "kind") and isinstance(bad, str):
                continue
            doc = json.loads(plan_to_json(plan))
            doc["files"][0]["spans"][0][field] = bad
            with pytest.raises(NamingPlanError, match=r"^naming plan span is malformed$"):
                plan_from_document(doc)
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(plan_to_json(plan))
    assert main(["naming", "apply", str(plan_file), "--approve", "é" * 64, "--root", root]) == 1
    assert (
        capsys.readouterr().err
        == f"keylineage: approval hash does not match plan hash {plan.digest()}\n"
    )
