"""`naming plan --end-state`: dry run of every key renamed, its standardized twin, and the projected graph."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import write_tree
from test_databricks import Tool, probed

from keylineage import clean
from keylineage.cli import main
from keylineage.naming import end_state
from keylineage.naming.apply import apply_plan
from keylineage.naming.plan import build_plan
from keylineage.naming.policy import load_policy_bytes
from keylineage.rotate import guard
from keylineage.scan import scan, to_json

POLICY_TOML = """\
[naming]
[naming.schemas.pinecone]
segments = ["provider", "project", "role"]
[naming.projects]
"." = "default"
"app" = "default"
"deploy" = "default"
[naming.keys.VECTOR_STORE_PC]
role = "project_editor"
[naming.keys.PINECONE_API_KEY]
role = "project_editor"
"""

SIMPLE_APP_PY = """\
import os
from pinecone import Pinecone

client = Pinecone(api_key=os.environ["VECTOR_STORE_PC"])
"""

SIMPLE_ESO = """\
apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata:
  name: vault
spec:
  provider:
    vault:
      server: https://vault.example.com
      path: secret
      version: v2
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: pinecone
spec:
  secretStoreRef:
    name: vault
    kind: SecretStore
  target:
    name: pinecone
  data:
    - secretKey: pc_key
      remoteRef:
        key: ml/pinecone
        property: api_key
"""

SIMPLE_K8S = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          env:
            - name: VECTOR_STORE_PC
              valueFrom:
                secretKeyRef:
                  name: pinecone
                  key: pc_key
"""

README_MD = "Configure `VECTOR_STORE_PC` before starting.\n"

VAULT_PROBE = {
    "$keylineage": "probe",
    "kind": "vault-kv",
    "schema": "1.0",
    "server": "prod",
    "address": "https://vault.example.com:8200",
    "namespace": "",
    "as": "reader",
    "complete": True,
    "started_at": "2026-12-01T00:00:00Z",
    "finished_at": "2026-12-01T00:00:01Z",
    "requests": 1,
    "problems": [],
    "mounts": [
        {
            "mount": "secret",
            "version": "2",
            "names_not_plain": 0,
            "folders": [
                {"path": "", "outcome": "listed", "asked_at": "2026-12-01T00:00:00Z"},
                {"path": "ml/", "outcome": "listed", "asked_at": "2026-12-01T00:00:00Z"},
            ],
            "secrets": [
                {
                    "path": "ml/pinecone",
                    "created_at": "2026-12-01T00:00:00Z",
                    "updated_at": "2026-12-01T00:00:00Z",
                    "current_version": 1,
                    "versions": 1,
                    "state": "",
                }
            ],
        }
    ],
}


def _write_policy(tmp_path: Path, toml: str = POLICY_TOML) -> Path:
    path = tmp_path / "naming.toml"
    path.write_text(toml, encoding="utf-8")
    return path


def test_end_state_projects_key_rename_vault_twin_purgeable_diff_and_steps(
    tmp_path: Path, capfd
) -> None:
    root = write_tree(
        tmp_path / "work",
        {
            "app.py": SIMPLE_APP_PY,
            "eso.yaml": SIMPLE_ESO,
            "deploy.yaml": SIMPLE_K8S,
            "README.md": README_MD,
        },
    )
    (tmp_path / "work" / ".git").mkdir()
    policy_path = _write_policy(tmp_path)
    before_path = tmp_path / "before.json"
    before_path.write_text(to_json(scan(root)), encoding="utf-8")
    graph_out = tmp_path / "projected.json"

    before_bytes = {
        rel: (Path(root) / rel).read_bytes()
        for rel in ("app.py", "eso.yaml", "deploy.yaml", "README.md")
    }

    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--end-state",
                "--graph-out",
                str(graph_out),
            ]
        )
        == 0
    )
    text_out = capfd.readouterr().out

    # Nothing on disk was modified and no plan hash is emitted.
    for rel, raw in before_bytes.items():
        assert (Path(root) / rel).read_bytes() == raw
    assert "plan hash" not in text_out
    assert "1 of 1 keys would follow the policy" in text_out
    assert "VECTOR_STORE_PC -> PINECONE__DEFAULT__PROJECT_EDITOR" in text_out
    assert (
        "vault:[secret]ml/pinecone#api_key -> vault:[secret]ml/pinecone#PINECONE__DEFAULT__PROJECT_EDITOR  [projected]"
        in text_out
    )
    assert "Manual review (1 non-AST occurrence(s), not edited):" in text_out
    assert "README.md:1 (VECTOR_STORE_PC)" in text_out
    assert "eligible  vault:[secret]ml/pinecone#api_key" in text_out
    assert "Projected graph diff:" in text_out
    assert "Steps to get there" in text_out
    assert "--mode introduce" in text_out and "--mode retire" in text_out
    assert "--entries --credential" in text_out
    assert "naming purgeable" in text_out

    # JSON output is deterministic and matches text summary.
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    json_out_1 = capfd.readouterr().out
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    json_out_2 = capfd.readouterr().out
    assert json_out_1 == json_out_2
    doc = json.loads(json_out_1)
    assert doc["$keylineage"] == "naming-end-state"
    assert "plan_hash" not in doc
    assert doc["summary"]["compliant_end"] == 1
    assert doc["summary"]["total_keys"] == 1
    assert doc["summary"]["store_entries_moved"] == 1
    assert doc["summary"]["projected_twins"] == 1

    # Projected graph works with ui, diff, and naming check, and is refused by clean plan and rotate plan --graph.
    projected = json.loads(graph_out.read_text(encoding="utf-8"))
    assert projected["$keylineage"] == "graph"
    assert projected["projected"] is True

    ui_html = tmp_path / "projected.html"
    assert main(["ui", str(graph_out), "--out", str(ui_html)]) == 0
    assert ui_html.is_file()

    assert main(["diff", str(before_path), str(graph_out)]) == 0
    diff_shown = capfd.readouterr().out
    assert "the new graph is a projection (naming plan --end-state)" in diff_shown

    assert main(["diff", str(graph_out), str(before_path)]) == 0
    assert "the old graph is a projection" in capfd.readouterr().out

    assert main(["diff", str(graph_out), str(graph_out)]) == 0
    assert "both graphs are projections" in capfd.readouterr().out

    assert main(["naming", "check", str(graph_out), "--policy", str(policy_path)]) == 0
    assert "1 compliant, 0 non-compliant" in capfd.readouterr().out

    assert main(["clean", "plan", str(graph_out), "--entry", "vault:[secret]ml/pinecone"]) != 0
    assert "projection" in capfd.readouterr().err
    with pytest.raises(ValueError, match="projection"):
        clean.plan(projected, ["vault:[secret]ml/pinecone"])

    assert (
        main(
            [
                "rotate",
                "plan",
                "openai-api-key",
                "--graph",
                str(graph_out),
                "--store",
                "aws-sm:prod/openai",
            ]
        )
        != 0
    )
    assert "projection" in capfd.readouterr().err
    assert (
        main(
            [
                "rotate",
                "plan",
                "kubernetes-sync",
                "--credential",
                "pc",
                "--graph",
                str(graph_out),
            ]
        )
        != 0
    )
    assert "projection" in capfd.readouterr().err
    assert main(["copies", "find", str(graph_out)]) != 0
    assert "projection" in capfd.readouterr().err
    assert main(["classify", str(graph_out)]) != 0
    assert "projection" in capfd.readouterr().err
    assert any("projection" in r for r in guard.refusals(projected, ["aws-sm:prod/openai"]))
    assert any("projection" in r for r in guard.Lookup(projected).refusals("aws-sm:prod/openai"))

    # Invalid projected field type is rejected by _load_graph.
    bad_graph = tmp_path / "bad-projected.json"
    bad_graph.write_text(json.dumps({**projected, "projected": "yes"}), encoding="utf-8")
    assert main(["diff", str(before_path), str(bad_graph)]) != 0
    assert "projected field must be true or false" in capfd.readouterr().err


def test_end_state_mixed_statuses_compliant_not_changed_and_blocked(tmp_path: Path, capfd) -> None:
    policy_toml = """\
[naming]
[naming.schemas.pinecone]
segments = ["provider", "project", "role"]
[naming.projects]
"." = "default"
[naming.keys.PINECONE_API_KEY]
role = "project_editor"
[naming.keys.COLLIDE_KEY]
provider = "openai"
instance = "default"
role = "admin"
"""
    root = write_tree(
        tmp_path / "work",
        {
            "app.py": """\
import os
from openai import OpenAI
from pinecone import Pinecone

c1 = Pinecone(api_key=os.environ["PINECONE_API_KEY"])
c2 = OpenAI(api_key=os.environ["OPENAI__DEFAULT__ADMIN"])
c3 = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
c5 = os.environ["UNKNOWN_SERVICE_TOKEN"]
c6 = os.environ["COLLIDE_KEY"]
""",
            "env.sh": "export COLLIDE_KEY=\n",
        },
    )
    (tmp_path / "work" / ".git").mkdir()
    policy_path = _write_policy(tmp_path, policy_toml)

    assert main(["naming", "plan", root, "--policy", str(policy_path), "--end-state"]) == 0
    out = capfd.readouterr().out
    assert "2 of 5 keys would follow the policy" in out
    assert "1 already compliant, 1 would rename, 3 would not change" in out
    assert "OPENAI__DEFAULT__ADMIN  (already compliant)" in out
    assert "PINECONE_API_KEY -> PINECONE__DEFAULT__PROJECT_EDITOR" in out
    assert "Would not change (3):" in out
    assert "OPENAI_API_KEY  [needs-metadata]" in out
    assert "UNKNOWN_SERVICE_TOKEN  [not-proven]" in out
    assert "COLLIDE_KEY  [collision]" in out

    # Blocked key via SDK implicit default read (`Pinecone()`), unblocked with `--rewrite-default-reads`.
    root_default = write_tree(
        tmp_path / "default_read",
        {"app.py": "from pinecone import Pinecone\nc = Pinecone()\n"},
    )
    (tmp_path / "default_read" / ".git").mkdir()
    p_def = _write_policy(
        tmp_path,
        '[naming]\n[naming.schemas.pinecone]\nsegments = ["provider", "project", "role"]\n'
        '[naming.projects]\n"." = "default"\n'
        '[naming.keys.PINECONE_API_KEY]\nrole = "project_editor"\n',
    )
    assert main(["naming", "plan", root_default, "--policy", str(p_def), "--end-state"]) == 0
    assert "[blocked]" in capfd.readouterr().out

    assert (
        main(
            [
                "naming",
                "plan",
                root_default,
                "--policy",
                str(p_def),
                "--end-state",
                "--rewrite-default-reads",
                "--rename-globals",
            ]
        )
        == 0
    )
    rewritten_out = capfd.readouterr().out
    assert "1 of 1 keys would follow the policy" in rewritten_out
    assert "--rewrite-default-reads" in rewritten_out
    assert "--rename-globals" in rewritten_out


def test_end_state_databricks_twins_with_and_without_probe_and_copies(
    tmp_path: Path, capfd
) -> None:
    job_json = json.dumps(
        {
            "name": "job",
            "new_cluster": {
                "spark_env_vars": {"PINECONE_API_KEY": "{{secrets/ml-scope/pinecone-api-key}}"}
            },
        },
        indent=2,
    )
    root = write_tree(
        tmp_path / "work",
        {
            "job.py": """\
import os
from pinecone import Pinecone

client = Pinecone(api_key=os.environ["PINECONE_API_KEY"])
""",
            "databricks/job.json": job_json + "\n",
        },
    )
    (tmp_path / "work" / ".git").mkdir()
    policy_path = _write_policy(tmp_path)

    # 0. Without any probe, hostless Databricks entry projects cleanly.
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_no_probe = json.loads(capfd.readouterr().out)
    assert len(doc_no_probe["entries"]) == 1
    assert doc_no_probe["entries"][0]["old"] == "databricks:ml-scope/pinecone-api-key"
    assert (
        doc_no_probe["entries"][0]["twin"]
        == "databricks:ml-scope/PINECONE__DEFAULT__PROJECT_EDITOR"
    )
    assert doc_no_probe["entries"][0]["twin_status"] == "projected"

    # 1. Probe lists old key only -> twin is projected, projected graph keeps old as no-reference-read.
    probe_old = probed(Tool(secrets={"ml-scope": [{"key": "pinecone-api-key"}]}), pause_seconds=0)
    probe_path = tmp_path / "dbx.json"
    probe_path.write_text(json.dumps(probe_old), encoding="utf-8")
    graph_out = tmp_path / "proj1.json"

    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--probe",
                str(probe_path),
                "--end-state",
                "--format",
                "json",
                "--graph-out",
                str(graph_out),
            ]
        )
        == 0
    )
    doc = json.loads(capfd.readouterr().out)
    assert len(doc["entries"]) == 1
    assert doc["entries"][0]["twin_status"] == "projected"
    assert doc["entries"][0]["twin"].endswith("/PINECONE__DEFAULT__PROJECT_EDITOR")
    assert doc["purgeable"][0]["status"] == "eligible"
    assert (
        "databricks secrets delete-secret ml-scope pinecone-api-key" in doc["purgeable"][0]["purge"]
    )

    proj = json.loads(graph_out.read_text(encoding="utf-8"))
    gap_pairs = {(g["kind"], g["node"]) for g in proj["gaps"]}
    # Old entry stays in store as unreferenced; twin is NOT reported as not-in-store.
    assert any(k == "no-reference-read" and n.endswith("/pinecone-api-key") for k, n in gap_pairs)
    assert not any(k == "not-in-store" for k, _ in gap_pairs)

    # 2. Multi-workspace Databricks probes (two distinct hosts) keep both entries separate.
    probe_ws2 = probed(Tool(secrets={"ml-scope": [{"key": "pinecone-api-key"}]}), pause_seconds=0)
    probe_ws2["host"] = "second.cloud.databricks.com"
    probe_ws2["workspace"] = "second-ws"
    probe_ws2_path = tmp_path / "dbx2.json"
    probe_ws2_path.write_text(json.dumps(probe_ws2), encoding="utf-8")
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--probe",
                str(probe_path),
                "--probe",
                str(probe_ws2_path),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_two_ws = json.loads(capfd.readouterr().out)
    assert len(doc_two_ws["entries"]) == 2

    # 3. Probe already lists twin + Vault stated in --copies -> Databricks twin is `exists`, Vault twin is `stated`.
    twin_name = "PINECONE__DEFAULT__PROJECT_EDITOR"
    probe_both = probed(
        Tool(secrets={"ml-scope": [{"key": "pinecone-api-key"}, {"key": twin_name}]}),
        pause_seconds=0,
    )
    probe_path.write_text(json.dumps(probe_both), encoding="utf-8")
    vault_probe_path = tmp_path / "vault.json"
    vault_probe_path.write_text(json.dumps(VAULT_PROBE), encoding="utf-8")
    copies_path = tmp_path / "copies.toml"
    copies_path.write_text(
        f'[copies]\npinecone-prod = ["aws-sm:prod/pc", "databricks:ml-scope/pinecone-api-key", "databricks:ml-scope/{twin_name}", "vault:[secret]ml/pinecone#api_key", "vault:[secret]ml/pinecone#{twin_name}"]\n',
        encoding="utf-8",
    )
    (Path(root) / "eso.yaml").write_text(SIMPLE_ESO, encoding="utf-8")
    (Path(root) / "deploy.yaml").write_text(
        SIMPLE_K8S.replace("VECTOR_STORE_PC", "PINECONE_API_KEY"), encoding="utf-8"
    )

    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--probe",
                str(probe_path),
                "--probe",
                str(vault_probe_path),
                "--copies",
                str(copies_path),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc2 = json.loads(capfd.readouterr().out)
    statuses = {e["old"]: e["twin_status"] for e in doc2["entries"]}
    assert any(
        old.startswith("databricks:[")
        and old.endswith("]ml-scope/pinecone-api-key")
        and st == "exists"
        for old, st in statuses.items()
    )
    assert statuses["vault:[secret]ml/pinecone#api_key"] == "stated"
    # No "Create the projected twin entries" step when all twins already exist/are stated.
    assert all(step["command"] for step in doc2["steps"])
    assert "--credential pinecone-prod" in doc2["steps"][0]["command"]


def test_end_state_in_progress_retire_and_multi_repo_deploys(tmp_path: Path, capfd) -> None:
    # Multi-repo deploy: app + deploy, with an already-introduced variable -> retire step only.
    root = write_tree(
        tmp_path / "mr",
        {
            "app/app.py": SIMPLE_APP_PY,
            "deploy/k8s.yaml": SIMPLE_K8S,
        },
    )
    (tmp_path / "mr" / "app" / ".git").mkdir()
    (tmp_path / "mr" / "deploy" / ".git").mkdir()
    policy = load_policy_bytes(POLICY_TOML.encode("utf-8"))
    policy_path = _write_policy(tmp_path)

    # End-state before starting mentions config-first and code-second introduce steps + retire.
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--deploys",
                "deploy=app",
                "--exclude",
                "*.tmp",
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    before_doc = json.loads(capfd.readouterr().out)
    cmds = [s["command"] for s in before_doc["steps"]]
    assert any("--scope config" in c and "--deploys deploy=app" in c for c in cmds)
    assert any("--scope code" in c and "--exclude '*.tmp'" in c for c in cmds)
    assert any("--mode retire" in c for c in cmds)

    # Apply introduce on both repos, then check --end-state detects `retire` in-progress rename.
    intro = build_plan(root, policy, POLICY_TOML, mode="introduce", deploys=[("deploy", "app")])
    apply_plan(intro, approve=intro.digest(), root=root)

    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--deploys",
                "deploy=app",
                "--end-state",
            ]
        )
        == 0
    )
    in_prog_text = capfd.readouterr().out
    assert "retire in-progress rename" in in_prog_text
    assert "--mode introduce" not in in_prog_text
    assert "--mode retire" in in_prog_text


def test_end_state_name_filter_validation_and_edge_cases(tmp_path: Path, capfd) -> None:
    root = write_tree(
        tmp_path / "work",
        {
            "app.py": """\
import os
from openai import OpenAI
from pinecone import Pinecone

a = Pinecone(api_key=os.environ["VECTOR_STORE_PC"])
b = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
c = os.environ["PLAIN_CONFIG"]
""",
            "eso.yaml": SIMPLE_ESO
            + """\
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: df
spec:
  secretStoreRef:
    name: vault
    kind: SecretStore
  dataFrom:
    - extract:
        key: ml/pinecone
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: openai-es
spec:
  secretStoreRef:
    name: vault
    kind: SecretStore
  target:
    name: openai-secret
  data:
    - secretKey: oa_key
      remoteRef:
        key: ml/openai
        property: api_key
""",
            "deploy.yaml": SIMPLE_K8S
            + """\
            - name: OPENAI_API_KEY
              valueFrom:
                secretKeyRef:
                  name: openai-secret
                  key: oa_key
""",
            "avp-only.yaml": (
                "apiVersion: v1\nkind: Secret\nmetadata:\n  name: avp\nstringData:\n"
                "  OTHER: <path:secret/data/ml/other#api_key>\n"
                "  ALREADY: <path:secret/data/ml/other#PINECONE__DEFAULT__PROJECT_EDITOR>\n"
            ),
            "unlinked-eso.yaml": (
                "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: u\n"
                "spec:\n  secretStoreRef:\n    name: vault\n    kind: SecretStore\n"
                "  data:\n    - secretKey: x\n      remoteRef:\n        key: ml/unlinked\n        property: api_key\n"
            ),
            "agent.ctmpl": '{{ with secret "secret/data/ml/tmpl" }}\nKEY={{ .Data.data.api_key }}\n{{ end }}\n',
        },
    )
    (tmp_path / "work" / ".git").mkdir()
    policy_path = _write_policy(tmp_path)

    # `--name` narrows to VECTOR_STORE_PC and its linked Vault field only.
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--avp-backend",
                "vault",
                "--name",
                "VECTOR_STORE_PC",
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    filtered = json.loads(capfd.readouterr().out)
    assert filtered["summary"]["total_keys"] == 1
    assert filtered["keys"][0]["before"] == "VECTOR_STORE_PC"
    # `ml/pinecone#api_key` is blocked from moving by `dataFrom` manual hit, and held in purgeable.
    assert filtered["entries"] == []
    assert len(filtered["entries_not_moved"]) == 1
    assert filtered["entries_not_moved"][0]["status"] == "blocked"
    assert filtered["purgeable"][0]["status"] == "held"
    assert filtered["summary"]["manual_review"] >= 1

    # Render text with held purgeable + blocked store entry.
    rendered = end_state.render_end_state(end_state.EndState(filtered, {"projected": True}))
    assert "Store entries not moved" in rendered
    assert "held      vault:[secret]ml/pinecone#api_key" in rendered

    # Unfiltered shows unlinked ESO (no env/twin) and AVP/template (no Vault probe).
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--avp-backend",
                "vault",
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    full = json.loads(capfd.readouterr().out)
    not_moved = {e["old"]: e["detail"] for e in full["entries_not_moved"]}
    assert "Vault mount is not known" in not_moved["avp:secret/data/ml/other#api_key"]
    assert "Vault mount is not known" in not_moved["vault:secret/data/ml/tmpl#api_key"]
    assert "no environment name or stated twin" in not_moved["vault:[secret]ml/unlinked#api_key"]
    assert "needs-metadata" in not_moved["vault:[secret]ml/openai#api_key"]

    # Unknown, not-checked `--name`, and non-directory root errors.
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--end-state",
                "--name",
                "PLAIN_CONFIG",
            ]
        )
        != 0
    )
    assert "is not checked" in capfd.readouterr().err

    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--end-state",
                "--name",
                "NO_SUCH_VAR",
            ]
        )
        != 0
    )
    assert "unknown environment variable" in capfd.readouterr().err

    assert (
        main(
            [
                "naming",
                "plan",
                str(tmp_path / "missing"),
                "--policy",
                str(policy_path),
                "--end-state",
            ]
        )
        != 0
    )
    assert "is not a directory" in capfd.readouterr().err

    # CLI flag incompatibility checks.
    for bad_flags in (
        ["--end-state", "--mode", "introduce"],
        ["--end-state", "--scope", "all"],
        ["--end-state", "--out", str(tmp_path / "p.json")],
        ["--end-state", "--entries", "--credential", "x"],
        ["--graph-out", str(tmp_path / "g.json")],
        ["--format", "json"],
    ):
        assert main(["naming", "plan", root, "--policy", str(policy_path), *bad_flags]) != 0
        assert capfd.readouterr().err


def test_end_state_vault_probe_avp_copies_conflicts_and_empty_tree(tmp_path: Path, capfd) -> None:
    root = write_tree(
        tmp_path / "work",
        {
            "app.py": SIMPLE_APP_PY,
            "deploy.yaml": SIMPLE_K8S,
            "avp.yaml": (
                "apiVersion: v1\nkind: Secret\nmetadata:\n  name: pinecone\nstringData:\n"
                "  pc_key: <path:secret/data/ml/pinecone#api_key>\n"
            ),
        },
    )
    (tmp_path / "work" / ".git").mkdir()
    policy_path = _write_policy(tmp_path)
    probe_path = tmp_path / "vault.json"
    probe_path.write_text(json.dumps(VAULT_PROBE), encoding="utf-8")

    # With Vault probe, `avp` path resolves through `in-secret` to `vault:[secret]ml/pinecone#api_key`!
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--probe",
                str(probe_path),
                "--avp-backend",
                "vault",
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc = json.loads(capfd.readouterr().out)
    assert len(doc["entries"]) == 1
    assert doc["entries"][0]["old"] == "vault:[secret]ml/pinecone#api_key"
    assert (
        doc["entries"][0]["twin"] == "vault:[secret]ml/pinecone#PINECONE__DEFAULT__PROJECT_EDITOR"
    )

    # Same Vault secret + ESO AND AVP both referencing it -> AVP matches existing candidate cleanly.
    (Path(root) / "eso.yaml").write_text(SIMPLE_ESO, encoding="utf-8")
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--avp-backend",
                "vault",
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_both = json.loads(capfd.readouterr().out)
    assert len(doc_both["entries"]) == 1
    assert doc_both["entries"][0]["references"] == 2

    # Conflict checks in --copies: several standardized twins in same secret, or twin differs from policy target.
    copies_multi = tmp_path / "copies-multi.toml"
    copies_multi.write_text(
        '[copies]\npinecone = ["vault:[secret]ml/pinecone#api_key", "vault:[secret]ml/pinecone#PINECONE__DEFAULT__ADMIN", "vault:[secret]ml/pinecone#PINECONE__DEFAULT__PROJECT_EDITOR"]\n',
        encoding="utf-8",
    )
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--probe",
                str(probe_path),
                "--avp-backend",
                "vault",
                "--copies",
                str(copies_multi),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_multi = json.loads(capfd.readouterr().out)
    assert (
        "several entries of the same secret/scope have standardized names"
        in doc_multi["entries_not_moved"][0]["detail"]
    )

    copies_diff = tmp_path / "copies-diff.toml"
    copies_diff.write_text(
        '[copies]\npinecone = ["vault:[secret]ml/pinecone#api_key", "vault:[secret]ml/pinecone#PINECONE__DEFAULT__ADMIN"]\n',
        encoding="utf-8",
    )
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--probe",
                str(probe_path),
                "--avp-backend",
                "vault",
                "--copies",
                str(copies_diff),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_diff = json.loads(capfd.readouterr().out)
    assert "differs from policy target" in doc_diff["entries_not_moved"][0]["detail"]

    # Two credentials stating different twins when one entry has two `copy-of` edges -> several twins stated.
    copies_agree = tmp_path / "copies-agree.toml"
    copies_agree.write_text(
        '[copies]\nc1 = ["vault:[secret]ml/pinecone#api_key", "vault:[secret]ml/pinecone#PINECONE__DEFAULT__PROJECT_EDITOR"]\n',
        encoding="utf-8",
    )
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--policy",
                str(policy_path),
                "--avp-backend",
                "vault",
                "--copies",
                str(copies_agree),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_agree = json.loads(capfd.readouterr().out)
    assert len(doc_agree["entries"]) == 1

    # Two env vars bound to the same store entry resolving to different targets -> blocked.
    root_multi_env = write_tree(
        tmp_path / "multi_env",
        {
            "app.py": (
                "import os\nfrom pinecone import Pinecone\n"
                'a = Pinecone(api_key=os.environ["PC_ONE"])\n'
                'b = Pinecone(api_key=os.environ["PC_TWO"])\n'
                'c = os.environ["PINECONE__DEFAULT__EXISTING"]\n'
            ),
            "eso.yaml": SIMPLE_ESO,
            "deploy.yaml": (
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          env:\n"
                "            - name: PC_ONE\n              valueFrom:\n                secretKeyRef:\n                  name: pinecone\n                  key: pc_key\n"
                "            - name: PC_TWO\n              valueFrom:\n                secretKeyRef:\n                  name: pinecone\n                  key: pc_key\n"
            ),
        },
    )
    (tmp_path / "multi_env" / ".git").mkdir()
    p_multi_env = tmp_path / "multi-env-naming.toml"
    p_multi_env.write_text(
        '[naming]\n[naming.schemas.pinecone]\nsegments = ["provider", "project", "role"]\n'
        '[naming.projects]\n"." = "default"\n'
        '[naming.keys.PC_ONE]\nrole = "reader"\n'
        '[naming.keys.PC_TWO]\nrole = "writer"\n',
        encoding="utf-8",
    )
    assert (
        main(
            [
                "naming",
                "plan",
                root_multi_env,
                "--policy",
                str(p_multi_env),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_me = json.loads(capfd.readouterr().out)
    assert (
        "linked environment variables resolve to different names"
        in doc_me["entries_not_moved"][0]["detail"]
    )

    # `--name PC_ONE` still detects that `PC_TWO` on the same store entry resolves to a different name,
    # while skipping compliant/rename/needs-metadata items outside `--name`.
    assert (
        main(
            [
                "naming",
                "plan",
                root_multi_env,
                "--policy",
                str(p_multi_env),
                "--name",
                "PC_ONE",
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_me_one = json.loads(capfd.readouterr().out)
    assert (
        "linked environment variables resolve to different names"
        in doc_me_one["entries_not_moved"][0]["detail"]
    )

    # When `PC_TWO` is marked non-secret, `info is None` for `PC_TWO` and `PC_ONE` moves the store entry cleanly.
    p_non_sec = tmp_path / "non-sec-naming.toml"
    p_non_sec.write_text(
        '[naming]\nnon_secrets = ["PC_TWO"]\n'
        '[naming.schemas.pinecone]\nsegments = ["provider", "project", "role"]\n'
        '[naming.projects]\n"." = "default"\n'
        '[naming.keys.PC_ONE]\nrole = "reader"\n',
        encoding="utf-8",
    )
    assert (
        main(
            [
                "naming",
                "plan",
                root_multi_env,
                "--policy",
                str(p_non_sec),
                "--name",
                "PC_ONE",
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_non_sec = json.loads(capfd.readouterr().out)
    assert len(doc_non_sec["entries"]) == 1
    assert doc_non_sec["entries"][0]["twin"].endswith("#PINECONE__DEFAULT__READER")

    # Entry in --copies with stated twin and 0 file references (`spans == []`) emits purgeable only (no `--entries`).
    root_empty = write_tree(tmp_path / "empty", {"README.md": "hello\n"})
    (tmp_path / "empty" / ".git").mkdir()
    copies_unreferenced = tmp_path / "copies-unref.toml"
    copies_unreferenced.write_text(
        '[copies]\npc = ["vault:[secret]ml/unref#api_key", "vault:[secret]ml/unref#PINECONE__DEFAULT__PROJECT_EDITOR"]\n',
        encoding="utf-8",
    )
    assert (
        main(
            [
                "naming",
                "plan",
                root_empty,
                "--policy",
                str(policy_path),
                "--copies",
                str(copies_unreferenced),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_unref = json.loads(capfd.readouterr().out)
    assert doc_unref["entries"][0]["references"] == 0
    assert [s["command"].split()[:3] for s in doc_unref["steps"]] == [
        ["keylineage", "naming", "purgeable"]
    ]
    assert (
        main(
            [
                "naming",
                "plan",
                root_empty,
                "--policy",
                str(policy_path),
                "--copies",
                str(copies_unreferenced),
                "--end-state",
            ]
        )
        == 0
    )
    assert "Store entries -> twins" in capfd.readouterr().out

    assert main(["naming", "plan", root_empty, "--policy", str(policy_path), "--end-state"]) == 0
    assert "0 of 0 keys would follow the policy" in capfd.readouterr().out

    # `--copies` stating only the old entry (twin projected, not yet stated), plus unmounted AVP + Vault probe,
    # plus hvac read without `mount_point`.
    root_old_only = write_tree(
        tmp_path / "old_only",
        {
            "app.py": SIMPLE_APP_PY
            + '\nimport hvac\nc = hvac.Client()\nv = c.secrets.kv.v2.read_secret_version(path="ml/other")["data"]["data"]["api_key"]\n',
            "eso.yaml": SIMPLE_ESO,
            "deploy.yaml": SIMPLE_K8S,
            "unmounted-avp.yaml": (
                "apiVersion: v1\nkind: Secret\nmetadata:\n  name: uavp\nstringData:\n"
                "  k: <path:secret/data/ml/pinecone#legacy_key>\n"
            ),
        },
    )
    (tmp_path / "old_only" / ".git").mkdir()
    copies_old_only = tmp_path / "copies-old-only.toml"
    copies_old_only.write_text(
        '[copies]\npc = ["aws-sm:prod/pc", "vault:[secret]ml/pinecone#api_key"]\n',
        encoding="utf-8",
    )
    assert (
        main(
            [
                "naming",
                "plan",
                root_old_only,
                "--policy",
                str(policy_path),
                "--probe",
                str(probe_path),
                "--avp-backend",
                "vault",
                "--copies",
                str(copies_old_only),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_old_only = json.loads(capfd.readouterr().out)
    assert doc_old_only["entries"][0]["twin_status"] == "projected"
    assert doc_old_only["entries"][0]["credential"] == "pc"


def test_end_state_multi_field_vault_multi_server_multi_cred_and_empty_spans(
    tmp_path: Path, capfd, monkeypatch
) -> None:
    # 1. Multi-field Vault secret: two fields in the same Vault secret bound to two different env vars
    #    must not cross-contaminate each other via `in-secret` to the parent Vault secret.
    multi_eso = """\
apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata:
  name: vault-backend
spec:
  provider:
    vault:
      server: https://vault.example.com
      path: secret
      version: v2
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: shared-secret
spec:
  secretStoreRef:
    name: vault-backend
    kind: SecretStore
  target:
    name: shared-k8s-secret
  data:
    - secretKey: PC_KEY
      remoteRef:
        key: ml/pinecone
        property: pc_field
    - secretKey: OAI_KEY
      remoteRef:
        key: ml/pinecone
        property: oai_field
"""
    multi_k8s = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: multi
spec:
  template:
    spec:
      containers:
        - name: app
          env:
            - name: VECTOR_STORE_PC
              valueFrom:
                secretKeyRef:
                  name: shared-k8s-secret
                  key: PC_KEY
            - name: LLM_OAI_KEY
              valueFrom:
                secretKeyRef:
                  name: shared-k8s-secret
                  key: OAI_KEY
"""
    multi_app = """\
import os
from openai import OpenAI
from pinecone import Pinecone

pc = Pinecone(api_key=os.environ["VECTOR_STORE_PC"])
oai = OpenAI(api_key=os.environ["LLM_OAI_KEY"])
"""
    root_mf = write_tree(
        tmp_path / "mf",
        {
            "app.py": multi_app,
            "eso.yaml": multi_eso,
            "deploy.yaml": multi_k8s,
        },
    )
    (tmp_path / "mf" / ".git").mkdir()
    policy_path = _write_policy(tmp_path)
    policy_mf = tmp_path / "policy-mf.toml"
    policy_mf.write_text(
        POLICY_TOML
        + '\n[naming.schemas.openai]\nsegments = ["provider", "project", "role"]\n'
        + '[naming.keys.LLM_OAI_KEY]\nrole = "project_editor"\n',
        encoding="utf-8",
    )
    vault_probe_1 = tmp_path / "vault1.json"
    vault_probe_1.write_text(json.dumps(VAULT_PROBE), encoding="utf-8")

    # Also test two Vault servers probing the same mount/key: both servers stay distinct, and stating a twin
    # on server `prod` leaves server `eu`'s twin as `projected` rather than `stated`.
    vault_probe_2_doc = {
        **VAULT_PROBE,
        "server": "eu",
        "address": "https://vault-eu.example.com:8200",
    }
    vault_probe_2 = tmp_path / "vault2.json"
    vault_probe_2.write_text(json.dumps(vault_probe_2_doc), encoding="utf-8")
    copies_vault_servers = tmp_path / "copies-vault-servers.toml"
    copies_vault_servers.write_text(
        "[copies]\n"
        'team-pc = ["vault:[prod][secret]ml/pinecone#pc_field", '
        '"vault:[prod][secret]ml/pinecone#PINECONE__DEFAULT__PROJECT_EDITOR", '
        '"vault:[eu][secret]ml/pinecone#pc_field"]\n',
        encoding="utf-8",
    )
    assert (
        main(
            [
                "naming",
                "plan",
                root_mf,
                "--policy",
                str(policy_mf),
                "--probe",
                str(vault_probe_1),
                "--probe",
                str(vault_probe_2),
                "--copies",
                str(copies_vault_servers),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_mf = json.loads(capfd.readouterr().out)
    assert doc_mf["entries_not_moved"] == []
    by_old = {e["old"]: e for e in doc_mf["entries"]}
    assert by_old["vault:[prod][secret]ml/pinecone#pc_field"]["twin_status"] == "stated"
    assert by_old["vault:[eu][secret]ml/pinecone#pc_field"]["twin_status"] == "projected"
    assert (
        by_old["vault:[secret]ml/pinecone#oai_field"]["twin"]
        == "vault:[secret]ml/pinecone#OPENAI__DEFAULT__PROJECT_EDITOR"
    )
    assert by_old["vault:[secret]ml/pinecone#oai_field"]["twin_status"] == "projected"
    assert any("--out entries-team-pc-plan.json" in step["command"] for step in doc_mf["steps"])

    # 2. Multi-workspace Databricks with host-qualified `--copies` twins (one per workspace)
    #    must not falsely collide, and hostless code references merge into host-qualified entries.
    job_json = json.dumps(
        {
            "name": "job",
            "new_cluster": {
                "spark_env_vars": {"PINECONE_API_KEY": "{{secrets/ml-scope/pinecone-api-key}}"}
            },
        },
        indent=2,
    )
    root_mw = write_tree(
        tmp_path / "mw",
        {
            "job.py": 'import os\nfrom pinecone import Pinecone\nclient = Pinecone(api_key=os.environ["PINECONE_API_KEY"])\n',
            "databricks/job.json": job_json + "\n",
        },
    )
    (tmp_path / "mw" / ".git").mkdir()
    twin_name = "PINECONE__DEFAULT__PROJECT_EDITOR"
    probe_ws1 = probed(
        Tool(secrets={"ml-scope": [{"key": "pinecone-api-key"}, {"key": twin_name}]}),
        pause_seconds=0,
    )
    probe_ws2 = probed(
        Tool(secrets={"ml-scope": [{"key": "pinecone-api-key"}]}),
        pause_seconds=0,
    )
    probe_ws2["host"] = "second.cloud.databricks.com"
    probe_ws2["workspace"] = "second-ws"
    ws1_host = probe_ws1["host"]
    ws1_path = tmp_path / "ws1.json"
    ws2_path = tmp_path / "ws2.json"
    ws1_path.write_text(json.dumps(probe_ws1), encoding="utf-8")
    ws2_path.write_text(json.dumps(probe_ws2), encoding="utf-8")
    copies_mw = tmp_path / "copies-mw.toml"
    copies_mw.write_text(
        "[copies]\n"
        f'pc = ["databricks:[{ws1_host}]ml-scope/pinecone-api-key", '
        f'"databricks:[{ws1_host}]ml-scope/{twin_name}", '
        '"databricks:[second.cloud.databricks.com]ml-scope/pinecone-api-key", '
        f'"databricks:[second.cloud.databricks.com]ml-scope/{twin_name}"]\n',
        encoding="utf-8",
    )
    assert (
        main(
            [
                "naming",
                "plan",
                root_mw,
                "--policy",
                str(policy_path),
                "--probe",
                str(ws1_path),
                "--probe",
                str(ws2_path),
                "--copies",
                str(copies_mw),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_mw = json.loads(capfd.readouterr().out)
    assert doc_mw["entries_not_moved"] == []
    mw_statuses = {e["old"]: e["twin_status"] for e in doc_mw["entries"]}
    assert mw_statuses[f"databricks:[{ws1_host}]ml-scope/pinecone-api-key"] == "exists"
    assert (
        mw_statuses["databricks:[second.cloud.databricks.com]ml-scope/pinecone-api-key"]
        == "projected"
    )

    # Also exercise host-qualified `--copies` with a hostless reference (no Databricks probe).
    assert (
        main(
            [
                "naming",
                "plan",
                root_mw,
                "--policy",
                str(policy_path),
                "--copies",
                str(copies_mw),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_mw_no_probe = json.loads(capfd.readouterr().out)
    assert len(doc_mw_no_probe["entries"]) == 2

    # 3. Entry belonging to multiple credentials (host-qualified + hostless in `--copies`)
    #    is deterministically reported as `not-projected`.
    copies_multi_cred = tmp_path / "copies-multi-cred.toml"
    copies_multi_cred.write_text(
        "[copies]\n"
        f'cred-b = ["databricks:[{ws1_host}]ml-scope/pinecone-api-key", "aws-sm:prod/b"]\n'
        'cred-a = ["databricks:ml-scope/pinecone-api-key", "aws-sm:prod/a"]\n',
        encoding="utf-8",
    )
    assert (
        main(
            [
                "naming",
                "plan",
                root_mw,
                "--policy",
                str(policy_path),
                "--probe",
                str(ws1_path),
                "--copies",
                str(copies_multi_cred),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    doc_mc = json.loads(capfd.readouterr().out)
    assert len(doc_mc["entries_not_moved"]) == 1
    assert doc_mc["entries_not_moved"][0]["credential"] == "cred-a,cred-b"
    assert "several credentials" in doc_mc["entries_not_moved"][0]["detail"]

    # 4. `collect_key_plan_edits` returning no spans and no blockers records `skipped` instead of crashing.
    policy = load_policy_bytes(policy_path.read_bytes())
    monkeypatch.setattr(end_state, "collect_key_plan_edits", lambda *a, **kw: ([], [], []))
    res_empty_spans = end_state.build_end_state(root_mw, policy, policy.raw_toml)
    assert res_empty_spans.document["not_changed"][0]["status"] == "skipped"
    assert "no editable" in res_empty_spans.document["not_changed"][0]["detail"]


def test_end_state_without_policy_uses_default_policy_and_omits_policy_flag_in_steps(
    tmp_path, capfd
):
    root = write_tree(
        tmp_path / "repo",
        {
            "job.py": 'key = dbutils.secrets.get("ml-scope", "pinecone-api-key")\n',
            "app.py": 'import os\nk = os.environ["PINECONE__PROD__PROJECT_EDITOR"]\n',
        },
    )
    copies_path = tmp_path / "copies.toml"
    copies_path.write_text(
        "[copies]\npinecone-prod = [\n"
        '  "databricks:ml-scope/pinecone-api-key",\n'
        '  "databricks:ml-scope/PINECONE__PROD__PROJECT_EDITOR",\n'
        "]\n",
        encoding="utf-8",
    )
    probe_doc = probed(
        Tool(
            secrets={
                "ml-scope": [
                    {"key": "pinecone-api-key"},
                    {"key": "PINECONE__PROD__PROJECT_EDITOR"},
                ]
            }
        ),
        pause_seconds=0,
    )
    probe_path = tmp_path / "dbx.json"
    probe_path.write_text(json.dumps(probe_doc), encoding="utf-8")

    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--copies",
                str(copies_path),
                "--probe",
                str(probe_path),
                "--end-state",
                "--format",
                "json",
            ]
        )
        == 0
    )
    captured = capfd.readouterr()
    assert (
        "using default naming policy: PROVIDER__INSTANCE__ROLE (optional __SUB_CATEGORY)"
        in captured.err
    )
    doc = json.loads(captured.out)
    assert doc["summary"]["already_compliant"] == 1
    assert doc["summary"]["store_entries_moved"] == 1
    commands = [step["command"] for step in doc["steps"] if step["command"]]
    assert commands and all("--policy" not in cmd for cmd in commands)

    # Text mode without --policy also succeeds and omits --policy from rendered steps
    assert (
        main(
            [
                "naming",
                "plan",
                root,
                "--copies",
                str(copies_path),
                "--probe",
                str(probe_path),
                "--end-state",
            ]
        )
        == 0
    )
    captured_text = capfd.readouterr()
    assert "using default naming policy:" in captured_text.err
    assert "Steps to get there" in captured_text.out
    assert "--policy" not in captured_text.out

    # End-state without --policy derives missing segments from the repo's scan and projects renames + twins
    app_root = write_tree(
        tmp_path / "derived_app",
        {
            "app.py": (
                "import os\n"
                "from openai import OpenAI\n"
                'client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])\n'
            ),
            "deploy.yaml": SIMPLE_K8S.replace("VECTOR_STORE_PC", "OPENAI_API_KEY"),
        },
    )
    assert main(["naming", "plan", app_root, "--end-state", "--format", "json"]) == 0
    derived_cap = capfd.readouterr()
    assert "using default naming policy:" in derived_cap.err
    derived_doc = json.loads(derived_cap.out)
    assert derived_doc["summary"]["would_rename"] == 1
    assert derived_doc["keys"][0]["before"] == "OPENAI_API_KEY"
    assert derived_doc["keys"][0]["after"] == "OPENAI__DEFAULT__API_KEY"
    assert derived_doc["diff"]["facts_added"] > 0
    derived_cmds = [step["command"] for step in derived_doc["steps"] if step["command"]]
    assert derived_cmds and all("--policy" not in cmd for cmd in derived_cmds)
