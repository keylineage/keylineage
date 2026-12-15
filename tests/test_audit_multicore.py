"""Multicore scanning and auditing: equivalence, determinism, merge completeness, CLI flags, and fallback."""

from __future__ import annotations

import concurrent.futures
import dataclasses
import hashlib
import io
import json
import os
import stat
from collections.abc import Callable
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import Any

import pytest
from conftest import write_tree

from keylineage import progress as progress_module
from keylineage import rendered
from keylineage import scan as scan_module
from keylineage.audit import audit
from keylineage.cli import main
from keylineage.model import (
    ClientMade,
    ClientUse,
    DeadRead,
    Edge,
    Evidence,
    Facts,
    GenericSdkCall,
    HeaderHelperMade,
    HeaderHelperUse,
    HttpKeyRef,
    IrBinding,
    MethodCall,
    Node,
    Note,
    Place,
    RemoteRef,
    SessionMade,
    SessionUse,
    SinkCall,
    StoreDef,
    SummonVar,
    TemplateLink,
    TerraformRun,
    Unresolved,
    WorkflowEnv,
    WorkflowUsage,
)
from keylineage.progress import Progress
from keylineage.scan import (
    DEFAULT_MAX_JOBS,
    MAX_JOBS,
    PARALLEL_MIN_FILES,
    PARALLEL_MIN_K8S,
    _file_weight,
    _merge_facts,
    _partition_chunks,
    _read_files_chunk,
    _read_k8s_chunk,
    scan,
    to_json,
    validate_jobs,
)
from keylineage.walk import MAX_FILE_BYTES, Root

ESTATE_PROBE = {
    "$keylineage": "probe",
    "schema": "1.0",
    "kind": "vault-kv",
    "server": "prod",
    "as": "operator",
    "finished_at": "2026-12-01T00:00:00Z",
    "complete": True,
    "mounts": [
        {
            "mount": "secret",
            "version": "2",
            "folders": [
                {"path": "", "outcome": "listed"},
                {"path": "orders/", "outcome": "listed"},
            ],
            "secrets": [
                {"path": "orders/api", "updated_at": "2026-10-01T00:00:00Z"},
                {"path": "orders/dead", "updated_at": ""},
                {"path": "orders/orphan", "updated_at": "2022-01-01T00:00:00Z"},
            ],
        }
    ],
}


def _estate_files() -> dict[str, str]:
    """Multi-repo mixed-language estate with >= PARALLEL_MIN_FILES routed files and K8s/Kustomize/Helm."""
    files: dict[str, str] = {
        # --- api repo: code, cross-file clients, deadcode, CI, config, Terraform ---
        "api/.git/HEAD": "ref: refs/heads/main\n",
        "api/clients.py": """
            import os
            import openai

            client = openai.OpenAI(api_key=os.environ["OPENAI_API_KEY"])
        """,
        "api/app.py": """
            import os
            from clients import client

            API_KEY = os.environ["API_KEY"]
            EXPANDED = "$(API_KEY)"
            UNUSED_LOCAL = os.environ["DEAD_PYTHON_LOCAL"]

            def call():
                return client.chat.completions.create(model="gpt-4o", messages=[])
        """,
        "api/settings.py": """
            from pydantic_settings import BaseSettings

            class AppSettings(BaseSettings):
                db_secret: str
                unused_secret: str

            def dump(cfg: AppSettings):
                return cfg.model_dump()
        """,
        "api/dead_const.py": """
            import os

            DEAD_CONST_SECRET = os.environ["DEAD_CONST_KEY"]
        """,
        "api/tsconfig.json": """
            {
              "compilerOptions": {
                "baseUrl": ".",
                "paths": {
                  "@lib/*": ["lib/*"]
                }
              }
            }
        """,
        "api/lib/client.ts": """
            import OpenAI from "openai";
            export const openaiClient = new OpenAI({ apiKey: process.env.JS_OPENAI_KEY });
        """,
        "api/lib/reexport.ts": """
            export { openaiClient as sharedClient } from "./client";
        """,
        "api/index.ts": """
            import { sharedClient } from "@lib/reexport";
            const stripe = process.env.STRIPE_SECRET;
            export async function run() {
              console.log(stripe);
              return sharedClient.chat.completions.create({ model: "gpt-4o", messages: [] });
            }
        """,
        "api/worker.js": """
            const key = process.env.WORKER_TOKEN;
            module.exports = () => key;
        """,
        "api/main.go": """
            package main
            import "os"
            func main() { _ = os.Getenv("GO_API_KEY") }
        """,
        "api/Cargo.toml": """
            [package]
            name = "api-crate"
            version = "0.1.0"
        """,
        "api/src/lib.rs": """
            pub fn read_secret(name: &str) -> String {
                std::env::var(name).unwrap_or_default()
            }
        """,
        "api/src/main.rs": """
            fn main() {
                let _ = api_crate::read_secret("RUST_WRAPPER_KEY");
                let _ = std::env::var("RUST_DIRECT_KEY");
            }
        """,
        "api/Main.java": """
            class Main {
                String k = System.getenv("JAVA_API_KEY");
            }
        """,
        "api/application.yml": """
            spring:
              datasource:
                password: ${SPRING_DB_PASSWORD}
        """,
        "api/constants.h": """
            #define CPP_SECRET_ENV "CPP_CROSSFILE_KEY"
        """,
        "api/main.cpp": """
            #include <cstdlib>
            #include "constants.h"
            int main() {
                const char* v = std::getenv(CPP_SECRET_ENV);
                return v != nullptr;
            }
        """,
        "api/deploy.sh": """
            #!/usr/bin/env bash
            echo "$SHELL_API_TOKEN"
        """,
        "api/.buildkite/pipeline.yml": """
            steps:
              - label: "build"
                env:
                  BK_TOKEN: "${BK_SECRET}"
                command: "./deploy.sh"
        """,
        "api/.buildkite/hooks/environment": """
            #!/usr/bin/env bash
            export HOOK_KEY="$BUILDKITE_HOOK_TOKEN"
        """,
        "api/.github/workflows/ci.yml": """
            name: ci
            on: push
            jobs:
              build:
                runs-on: ubuntu-latest
                env:
                  USED_SECRET: ${{ secrets.CI_USED_SECRET }}
                  UNUSED_SECRET: ${{ secrets.CI_UNUSED_SECRET }}
                steps:
                  - run: echo "$USED_SECRET"
                  - working-directory: infra
                    env:
                      GITHUB_OWNER: acme-org
                    run: terraform apply -auto-approve
              reusable:
                uses: ./.github/workflows/sub.yml
                secrets: inherit
        """,
        "api/.github/workflows/sub.yml": """
            name: sub
            on: workflow_call
            jobs:
              call:
                runs-on: ubuntu-latest
                steps:
                  - run: echo "${{ secrets.SUB_SECRET }}"
        """,
        "api/.github/actions/helper/action.yml": """
            name: helper
            runs:
              using: composite
              steps:
                - shell: bash
                  run: echo "$ACTION_TOKEN"
        """,
        "api/docker-compose.yml": """
            services:
              app:
                image: app:latest
                environment:
                  COMPOSE_LITERAL: "8080"
                  COMPOSE_PASSED: "${COMPOSE_SECRET}"
        """,
        "api/Dockerfile": """
            FROM python:3.13
            ARG BUILD_TOKEN
            ENV DOCKER_MODE=prod
        """,
        "api/.env": """
            DOTENV_API_KEY=placeholder
        """,
        "api/ecs-task-def.json": """
            {
              "family": "api-task",
              "containerDefinitions": [
                {
                  "name": "api",
                  "secrets": [
                    {
                      "name": "ECS_DB_PASSWORD",
                      "valueFrom": "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf"
                    }
                  ]
                }
              ]
            }
        """,
        "api/appsettings.json": """
            {
              "ConnectionStrings": {
                "Default": "Server=db.example.com;Password=${APPSETTINGS_DB_PASSWORD}"
              }
            }
        """,
        "api/.mcp.json": """
            {
              "mcpServers": {
                "docs": {
                  "command": "npx",
                  "env": {
                    "MCP_API_KEY": "${MCP_TOKEN}"
                  }
                }
              }
            }
        """,
        "api/infra/main.tf": """
            resource "aws_secretsmanager_secret" "api" {
              name = "prod/api-secret"
            }
        """,
        "api/infra/terraform.tfvars": """
            region = "us-east-1"
        """,
        # --- deploy repo: K8s, Kustomize base + overlay, Helm chart ---
        "deploy/.git/HEAD": "ref: refs/heads/main\n",
        "deploy/base/kustomization.yaml": """
            apiVersion: kustomize.config.k8s.io/v1beta1
            kind: Kustomization
            resources:
              - store.yaml
              - external-secret.yaml
              - pod.yaml
        """,
        "deploy/base/store.yaml": """
            apiVersion: external-secrets.io/v1beta1
            kind: SecretStore
            metadata:
              name: vault
            spec:
              provider:
                vault:
                  server: "https://vault.example.com"
                  path: secret
                  version: v2
        """,
        "deploy/base/external-secret.yaml": """
            apiVersion: external-secrets.io/v1beta1
            kind: ExternalSecret
            metadata:
              name: app
            spec:
              secretStoreRef:
                name: vault
                kind: SecretStore
              data:
                - secretKey: api
                  remoteRef:
                    key: orders/api
                    property: key
                - secretKey: dead
                  remoteRef:
                    key: orders/dead
        """,
        "deploy/base/pod.yaml": """
            apiVersion: v1
            kind: Pod
            metadata:
              name: api
            spec:
              containers:
                - name: api
                  env:
                    - name: API_KEY
                      valueFrom:
                        secretKeyRef:
                          name: app
                          key: api
                    - name: DEAD_KEY
                      valueFrom:
                        secretKeyRef:
                          name: app
                          key: dead
        """,
        "deploy/overlays/prod/kustomization.yaml": """
            apiVersion: kustomize.config.k8s.io/v1beta1
            kind: Kustomization
            namespace: prod-ns
            namePrefix: prod-
            resources:
              - ../../base
        """,
        "deploy/charts/web/Chart.yaml": """
            apiVersion: v2
            name: web
            version: 0.1.0
        """,
        "deploy/charts/web/templates/deployment.yaml": """
            apiVersion: apps/v1
            kind: Deployment
            metadata:
              name: {{ .Release.Name }}-web
        """,
    }
    # Add additional small routed files so routed count cleanly exceeds PARALLEL_MIN_FILES.
    for idx in range(6):
        files[f"api/extra/mod_{idx:02d}.py"] = (
            f"import os\nEXTRA_{idx:02d} = os.environ['EXTRA_KEY_{idx:02d}']\n"
        )
        files[f"deploy/manifests/svc_{idx:02d}.yaml"] = (
            "apiVersion: v1\n"
            "kind: Pod\n"
            "metadata:\n"
            f"  name: svc-{idx:02d}\n"
            "spec:\n"
            "  containers:\n"
            f"    - name: svc-{idx:02d}\n"
            "      env:\n"
            f"        - name: EXTRA_KEY_{idx:02d}\n"
            "          valueFrom:\n"
            "            secretKeyRef:\n"
            "              name: app\n"
            "              key: api\n"
        )
    return files


def _make_render(chart: str, template_rel: str, pod_name: str, env_name: str) -> rendered.Render:
    text = (
        "---\n"
        f"# Source: web/{template_rel}\n"
        "apiVersion: v1\n"
        "kind: Pod\n"
        "metadata:\n"
        f"  name: {pod_name}\n"
        "spec:\n"
        "  containers:\n"
        "    - name: web\n"
        "      env:\n"
        f"        - name: {env_name}\n"
        "          valueFrom:\n"
        "            secretKeyRef:\n"
        "              name: web-secret\n"
        "              key: token\n"
    )
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return rendered.Render(chart=chart, path="render.yaml", text=text, sha256=digest)


class _SpyPool:
    """Wrapper around an Executor recording creation, submissions, and shutdown calls."""

    def __init__(self, inner: concurrent.futures.Executor, max_workers: int) -> None:
        self.inner = inner
        self.max_workers = max_workers
        self.submit_calls: list[str] = []
        self.shutdown_calls: list[tuple[bool, bool]] = []

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Any:
        self.submit_calls.append(getattr(fn, "__name__", repr(fn)))
        return self.inner.submit(fn, *args, **kwargs)

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        self.shutdown_calls.append((wait, cancel_futures))
        self.inner.shutdown(wait=wait, cancel_futures=cancel_futures)


def _record_progress_stages(
    monkeypatch: pytest.MonkeyPatch,
) -> list[tuple[str, int, int | None]]:
    """Record `(label, done, total)` for each Progress stage ended."""
    ended: list[tuple[str, int, int | None]] = []
    real_stage, real_close = Progress.stage, Progress.close

    def note(self: Progress) -> None:
        if self._label:
            ended.append((self._label, self._done, self._total))
            self._label = ""

    def stage(self: Progress, label: str, total: int | None = None, unit: str = "") -> None:
        note(self)
        real_stage(self, label, total, unit)

    def close(self: Progress) -> None:
        note(self)
        real_close(self)

    monkeypatch.setattr(Progress, "stage", stage)
    monkeypatch.setattr(Progress, "close", close)
    monkeypatch.setattr(progress_module, "_on_a_terminal", lambda stream: True)
    monkeypatch.setenv("TERM", "xterm")
    return ended


# --- 1. Sequential vs parallel equivalence ---------------------------------------------------


def test_multicore_matches_sequential_byte_for_byte_on_mixed_estate(tmp_path: Path) -> None:
    files = _estate_files()
    assert len(files) >= PARALLEL_MIN_FILES
    root = write_tree(tmp_path / "estate", files)
    render = _make_render("deploy/charts/web", "templates/deployment.yaml", "web-prod", "API_KEY")

    common_kwargs: dict[str, Any] = {
        "probes": [ESTATE_PROBE],
        "avp_backend": "vault",
        "deploys": [("deploy", "api")],
        "serves": ["api.example.com=api"],
        "renders": [render],
    }

    seq_graph = scan(root, jobs=1, **common_kwargs)
    seq_json = to_json(seq_graph)
    seq_audit = audit(seq_graph)

    for jobs in (2, 4, None):
        par_graph = scan(root, jobs=jobs, **common_kwargs)
        assert to_json(par_graph) == seq_json, f"graph JSON mismatch for jobs={jobs!r}"
        assert audit(par_graph) == seq_audit, f"audit text mismatch for jobs={jobs!r}"


def test_multicore_matches_sequential_for_multiple_roots(tmp_path: Path) -> None:
    root_a = write_tree(
        tmp_path / "alpha",
        {f"mod_{i}.py": f"import os\nVAL_{i} = os.environ['ALPHA_KEY_{i}']\n" for i in range(6)},
    )
    root_b = write_tree(
        tmp_path / "beta",
        {
            f"svc_{i}.yaml": (
                "apiVersion: v1\nkind: Pod\nmetadata:\n"
                f"  name: p-{i}\n"
                "spec:\n  containers:\n    - name: c\n      env:\n"
                f"        - name: BETA_KEY_{i}\n"
                "          valueFrom:\n            secretKeyRef:\n              name: s\n              key: k\n"
            )
            for i in range(6)
        },
    )
    roots = [Root(root_a, name="alpha"), Root(root_b, name="beta")]
    seq = scan(roots, jobs=1)
    par = scan(roots, jobs=2)
    assert to_json(par) == to_json(seq)
    assert audit(par) == audit(seq)


# --- 2. Determinism --------------------------------------------------------------------------


def test_parallel_scan_is_deterministic_across_runs_and_creation_order(tmp_path: Path) -> None:
    files = _estate_files()
    forward_root = write_tree(tmp_path / "forward", files)
    reversed_root = write_tree(tmp_path / "reversed", dict(reversed(list(files.items()))))

    run_1 = scan(forward_root, jobs=4, deploys=[("deploy", "api")])
    run_2 = scan(forward_root, jobs=4, deploys=[("deploy", "api")])
    run_rev = scan(reversed_root, jobs=4, deploys=[("deploy", "api")])
    run_seq = scan(forward_root, jobs=1, deploys=[("deploy", "api")])

    expected_json = to_json(run_seq)
    expected_audit = audit(run_seq)
    for graph in (run_1, run_2, run_rev):
        assert to_json(graph) == expected_json
        assert audit(graph) == expected_audit


# --- 3. Facts merge completeness -------------------------------------------------------------


def test_merge_facts_covers_every_facts_field_and_preserves_semantics() -> None:
    ev1 = Evidence("a.py", 1, "python", "os.environ['A']")
    ev2 = Evidence("b.py", 2, "python", "os.environ['B']")
    edge_shared = Edge("file:a", "env:A", "reads")
    edge_only_src = Edge("file:b", "env:B", "reads")

    target = Facts(
        nodes={
            "env:SHARED": Node("env:SHARED", "env", (("winner", "first"),)),
            "env:T": Node("env:T", "env"),
        },
        edges={edge_shared: {ev1}},
        unresolved={Unresolved("a.py", 1, "python", "reason-t", "txt-t")},
        notes={Note("a.py", "note-t", "detail-t")},
        stores=[StoreDef("r", "u", "ns", "SecretStore", "s1", "vault", (), ev1)],
        remote_refs=[RemoteRef("r", "u", "ns", "SecretStore", "s1", "t1", "k1", "", "", ev1)],
        words={"repo1": {"alpha"}},
        file_words={("repo1", "a.py"): {"alpha"}},
        config_words={"repo1": {"cfg_a"}},
        expansions={"a.py": {"EXP_A"}},
        inherits={("repo1", ".github/workflows/a.yml")},
        unnamed_secret_reads={("repo1", "", ".github/workflows/a.yml", 3, False)},
        places={Place("repo1", "A", "literal", ev1, "number")},
        workflow_envs=[WorkflowEnv("repo1", "wf1.yml", 1, "V1", "gh:1", "workflow")],
        workflow_usage={"wf1.yml": WorkflowUsage(env_refs={("workflow", "V1")})},
        dead_reads=[DeadRead("repo1", "a.py", 1, "A", "local", "x", "unused")],
        dynamic_settings_repos={"repo1"},
        crates={"crate_a": "crate_a"},
        rust_wrappers={("repo1", "crate_a", "m", "f1")},
        rust_calls=[("repo1", "crate_a", "f1", "A", ev1)],
        cpp_constants={"repo1": {"CONST_SHARED": {"v1"}, "CONST_T": {"t"}}},
        cpp_reads=[("repo1", "CONST_T", "a.cpp", 1, "getenv")],
        kustomize_uncertain={"u1": ("k1.yaml", ("r1",), False)},
        kustomize_namespaces={("u1", "a.yaml"): "ns1"},
        kustomize_renamed={("u1", "a.yaml"): "pre-"},
        kustomize_takes={"folder1": {"base1"}},
        clients_made=[ClientMade("repo1", "a.py", "c1", "openai")],
        client_uses=[ClientUse("repo1", "a.py", 1, "python", "clients", "c1", ("call",))],
        sessions_made=[SessionMade("repo1", "a.py", "s1", "httpx.Client()", "")],
        session_uses=[SessionUse("repo1", "a.py", 1, "python", "sessions", "s1", ("get",))],
        header_helpers_made=[HeaderHelperMade("repo1", "a.py", "h1")],
        header_helper_uses=[
            HeaderHelperUse(
                "repo1", "a.py", 1, "python", "helpers", "h1", "", "headers", "GET", "api", "/v1"
            )
        ],
        handed_on={("repo1", "a.py"): {"x": [("./m", "x")]}},
        ir_bindings=[IrBinding("repo1", "a.py", "python", "K1", "source")],
        ir_sink_calls=[SinkCall("repo1", "a.py", 1, "python", "pymongo.MongoClient", "a.py:1:0")],
        ir_method_calls=[MethodCall("repo1", "a.py", 2, "python", "", "a.py:1:0", ("find",))],
        ir_http_refs=[
            HttpKeyRef("repo1", "a.py", 3, "python", "urllib", "GET", "api.example.com", "/v1")
        ],
        generic_sdk_calls=[
            GenericSdkCall(
                "repo1", "a.py", 4, "python", "gitlab", "gitlab", "Gitlab(token", "env:T", "A"
            )
        ],
        module_paths={"dir1": ("dir1", (("@/*", ("src/*",)),))},
        terraform_runs=[TerraformRun("infra1", "org1", "explicit", "wf1.yml", 1)],
        k8s_configmaps={
            ("u1", "ns1", "cm-shared"): {"K_SHARED": {("repo1", "literal", "domain", ev1)}},
        },
        k8s_configmap_refs=[("repo1", "u1", "ns1", "cm1", "key", "k1", "ENV1", ev1)],
        k8s_secret_uncertain=[("u1", "ns1", "s1", "a.yml")],
        template_links=[
            TemplateLink(
                "vault-agent", "a.hcl", 1, "repo1", "a.ctmpl", "/out/a", "", "", "", "", "line"
            )
        ],
        summon_providers={"repo1": {"vault"}},
        summon_vars=[SummonVar("repo1", "secrets.yml", 1, "V1", "secret/data/a#k", "", "")],
        local_env_loaders={"repo1": {ev1}},
        suppressed_defaults={("repo1", "OPENAI_API_KEY")},
    )

    source = Facts(
        nodes={
            "env:SHARED": Node("env:SHARED", "env", (("winner", "second"),)),
            "env:S": Node("env:S", "env"),
        },
        edges={edge_shared: {ev2}, edge_only_src: {ev2}},
        unresolved={Unresolved("b.py", 2, "python", "reason-s", "txt-s")},
        notes={Note("b.py", "note-s", "detail-s")},
        stores=[StoreDef("r", "u", "ns", "SecretStore", "s2", "vault", (), ev2)],
        remote_refs=[RemoteRef("r", "u", "ns", "SecretStore", "s2", "t2", "k2", "", "", ev2)],
        words={"repo1": {"beta"}, "repo2": {"gamma"}},
        file_words={("repo1", "b.py"): {"beta"}},
        config_words={"repo1": {"cfg_b"}, "repo2": {"cfg_c"}},
        expansions={"b.py": {"EXP_B"}},
        inherits={("repo2", ".github/workflows/b.yml")},
        unnamed_secret_reads={("repo2", "*", ".github/workflows/b.yml", 4, False)},
        places={Place("repo1", "B", "empty", ev2)},
        workflow_envs=[WorkflowEnv("repo1", "wf2.yml", 2, "V2", "gh:2", "workflow")],
        workflow_usage={"wf2.yml": WorkflowUsage(env_refs={("workflow", "V2")})},
        dead_reads=[DeadRead("repo1", "b.py", 2, "B", "local", "y", "unused")],
        dynamic_settings_repos={"repo2"},
        crates={"crate_b": "crate_b"},
        rust_wrappers={("repo1", "crate_b", "m", "f2")},
        rust_calls=[("repo1", "crate_b", "f2", "B", ev2)],
        cpp_constants={
            "repo1": {"CONST_SHARED": {"v2"}, "CONST_S": {"s"}},
            "repo2": {"C2": {None}},
        },
        cpp_reads=[("repo1", "CONST_S", "b.cpp", 2, "getenv")],
        kustomize_uncertain={"u2": ("k2.yaml", ("r2",), True)},
        kustomize_namespaces={("u2", "b.yaml"): "ns2"},
        kustomize_renamed={("u2", "b.yaml"): "-suf"},
        kustomize_takes={"folder1": {"base2"}, "folder2": {"base3"}},
        clients_made=[ClientMade("repo1", "b.py", "c2", "openai")],
        client_uses=[ClientUse("repo1", "b.py", 2, "python", "clients", "c2", ("call",))],
        sessions_made=[SessionMade("repo1", "b.py", "s2", "httpx.Client()", "")],
        session_uses=[SessionUse("repo1", "b.py", 2, "python", "sessions", "s2", ("get",))],
        header_helpers_made=[HeaderHelperMade("repo1", "b.py", "h2")],
        header_helper_uses=[
            HeaderHelperUse(
                "repo1", "b.py", 2, "python", "helpers", "h2", "", "headers", "POST", "api", "/v2"
            )
        ],
        handed_on={("repo1", "b.py"): {"y": [("./n", "y")]}},
        ir_bindings=[IrBinding("repo1", "b.py", "python", "K2", "source")],
        ir_sink_calls=[SinkCall("repo1", "b.py", 1, "python", "pymongo.MongoClient", "b.py:1:0")],
        ir_method_calls=[MethodCall("repo1", "b.py", 2, "python", "", "b.py:1:0", ("find",))],
        ir_http_refs=[
            HttpKeyRef("repo1", "b.py", 3, "python", "urllib", "POST", "api.example.com", "/v2")
        ],
        generic_sdk_calls=[
            GenericSdkCall(
                "repo1", "b.py", 4, "python", "jira", "jira", "JIRA(token_auth", "env:S", "B"
            )
        ],
        module_paths={"dir2": (None, ())},
        terraform_runs=[TerraformRun("infra2", "org2", "explicit", "wf2.yml", 2)],
        k8s_configmaps={
            ("u1", "ns1", "cm-shared"): {
                "K_SHARED": {("repo1", "literal", "origin", ev2)},
                "K_SRC": {("repo1", "literal", "region", ev2)},
            },
            ("u2", "ns2", "cm2"): {"K2": {("repo2", "empty", "", ev2)}},
        },
        k8s_configmap_refs=[("repo2", "u2", "ns2", "cm2", "from", "", "PRE_", ev2)],
        k8s_secret_uncertain=[("u2", "ns2", "s2", "b.yml")],
        template_links=[
            TemplateLink("nomad", "b.nomad", 2, "repo2", "b.tmpl", "/out/b", "", "", "", "", "line")
        ],
        summon_providers={"repo1": {"conjur"}, "repo2": {"aws-secrets"}},
        summon_vars=[SummonVar("repo2", "summon.yml", 2, "V2", "prod/b#k", "file", "prod")],
        local_env_loaders={"repo1": {ev2}, "repo2": {ev2}},
        suppressed_defaults={("repo2", "DATABRICKS_PASSWORD")},
    )

    # Every field of Facts must be populated in BOTH target and source so new fields cannot slip by.
    for fld in dataclasses.fields(Facts):
        assert getattr(target, fld.name), f"test setup left target.{fld.name} empty"
        assert getattr(source, fld.name), f"test setup left source.{fld.name} empty"

    _merge_facts(target, source)

    # First-writer wins for nodes
    assert target.nodes["env:SHARED"].attrs == (("winner", "first"),)
    assert set(target.nodes) == {"env:SHARED", "env:T", "env:S"}

    # Evidence sets union on shared edges
    assert target.edges[edge_shared] == {ev1, ev2}
    assert target.edges[edge_only_src] == {ev2}

    # Nested dict/set merges
    assert target.words == {"repo1": {"alpha", "beta"}, "repo2": {"gamma"}}
    assert target.config_words == {"repo1": {"cfg_a", "cfg_b"}, "repo2": {"cfg_c"}}
    assert target.cpp_constants == {
        "repo1": {"CONST_SHARED": {"v1", "v2"}, "CONST_T": {"t"}, "CONST_S": {"s"}},
        "repo2": {"C2": {None}},
    }
    assert target.kustomize_takes == {"folder1": {"base1", "base2"}, "folder2": {"base3"}}
    assert target.local_env_loaders == {"repo1": {ev1, ev2}, "repo2": {ev2}}
    assert target.suppressed_defaults == {
        ("repo1", "OPENAI_API_KEY"),
        ("repo2", "DATABRICKS_PASSWORD"),
    }
    assert target.k8s_configmaps == {
        ("u1", "ns1", "cm-shared"): {
            "K_SHARED": {
                ("repo1", "literal", "domain", ev1),
                ("repo1", "literal", "origin", ev2),
            },
            "K_SRC": {("repo1", "literal", "region", ev2)},
        },
        ("u2", "ns2", "cm2"): {"K2": {("repo2", "empty", "", ev2)}},
    }

    # List fields preserve target-before-source order
    assert [s.name for s in target.stores] == ["s1", "s2"]
    assert [r.target for r in target.remote_refs] == ["t1", "t2"]
    assert [w.var_name for w in target.workflow_envs] == ["V1", "V2"]
    assert [d.symbol for d in target.dead_reads] == ["x", "y"]
    assert [c[2] for c in target.rust_calls] == ["f1", "f2"]
    assert [c[1] for c in target.cpp_reads] == ["CONST_T", "CONST_S"]
    assert [c.name for c in target.clients_made] == ["c1", "c2"]
    assert [c.name for c in target.client_uses] == ["c1", "c2"]
    assert [s.name for s in target.sessions_made] == ["s1", "s2"]
    assert [s.name for s in target.session_uses] == ["s1", "s2"]
    assert [h.name for h in target.header_helpers_made] == ["h1", "h2"]
    assert [h.name for h in target.header_helper_uses] == ["h1", "h2"]
    assert [b.symbol for b in target.ir_bindings] == ["K1", "K2"]
    assert [s.sink_id for s in target.ir_sink_calls] == ["a.py:1:0", "b.py:1:0"]
    assert [m.receiver_symbol for m in target.ir_method_calls] == ["a.py:1:0", "b.py:1:0"]
    assert [r.path for r in target.ir_http_refs] == ["/v1", "/v2"]
    assert [g.package for g in target.generic_sdk_calls] == ["gitlab", "jira"]
    assert [r.directory for r in target.terraform_runs] == ["infra1", "infra2"]
    assert [r[3] for r in target.k8s_configmap_refs] == ["cm1", "cm2"]
    assert target.k8s_secret_uncertain == [
        ("u1", "ns1", "s1", "a.yml"),
        ("u2", "ns2", "s2", "b.yml"),
    ]
    assert [t.source for t in target.template_links] == ["a.ctmpl", "b.tmpl"]
    assert target.summon_providers == {"repo1": {"vault", "conjur"}, "repo2": {"aws-secrets"}}
    assert [s.env_name for s in target.summon_vars] == ["V1", "V2"]

    # Every field of Facts must contain entries from BOTH target and source after merge
    for fld in dataclasses.fields(Facts):
        val = getattr(target, fld.name)
        assert len(val) >= 2, f"_merge_facts did not merge field {fld.name!r}: {val!r}"


# --- 4. Edge cases & validation --------------------------------------------------------------


@pytest.mark.parametrize("bad_jobs", [0, -1, -100, True, False, MAX_JOBS + 1, "2", 1.5])
def test_validate_jobs_rejects_invalid_values(bad_jobs: Any) -> None:
    with pytest.raises(ValueError, match=f"--jobs must be a whole number from 1 to {MAX_JOBS}"):
        validate_jobs(bad_jobs)


@pytest.mark.parametrize("good_jobs", [None, 1, 2, DEFAULT_MAX_JOBS, MAX_JOBS])
def test_validate_jobs_accepts_valid_values(good_jobs: int | None) -> None:
    assert validate_jobs(good_jobs) == good_jobs


def test_edge_cases_empty_single_and_jobs_exceeding_file_count(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    seq_empty = to_json(scan(str(empty), jobs=1))
    assert to_json(scan(str(empty), jobs=2)) == seq_empty
    assert to_json(scan(str(empty), jobs=None)) == seq_empty

    single = write_tree(tmp_path / "single", {"app.py": "import os\nos.environ['ONE']\n"})
    seq_single = to_json(scan(single, jobs=1))
    assert to_json(scan(single, jobs=2)) == seq_single
    assert to_json(scan(single, jobs=None)) == seq_single

    small = write_tree(
        tmp_path / "small",
        {f"f{i}.py": f"import os\nos.environ['K_{i}']\n" for i in range(3)},
    )
    assert to_json(scan(small, jobs=16)) == to_json(scan(small, jobs=1))


def test_parallel_handles_special_files_identically_to_sequential(tmp_path: Path) -> None:
    root = tmp_path / "special"
    root.mkdir()
    (root / "good_a.py").write_text("import os\nos.environ['KEY_A']\n", encoding="utf-8")
    (root / "good_b.py").write_text("import os\nos.environ['KEY_B']\n", encoding="utf-8")
    # Non-UTF-8 binary file with a routed extension
    (root / "binary.py").write_bytes(b"\xff\xfe\x00\x80not utf8")
    # Symlink (must not be followed)
    target_outside = tmp_path / "outside.py"
    target_outside.write_text("import os\nos.environ['SECRET_OUTSIDE']\n", encoding="utf-8")
    os.symlink(target_outside, root / "link.py")
    # Broken symlink
    os.symlink(tmp_path / "missing.py", root / "broken.py")
    # Oversized file (> MAX_FILE_BYTES)
    (root / "huge.py").write_bytes(b"#" * (MAX_FILE_BYTES + 16))
    # Keylineage output document (must be skipped with keylineage-output note)
    (root / "previous.json").write_text(
        json.dumps({"$keylineage": "graph", "schema": "1.9"}, indent=2) + "\n",
        encoding="utf-8",
    )
    # Unreadable file (when not running as root)
    unreadable = root / "unreadable.py"
    unreadable.write_text("import os\nos.environ['NOPE']\n", encoding="utf-8")
    unreadable.chmod(0)
    try:
        seq = scan(str(root), jobs=1)
        par = scan(str(root), jobs=4)
        assert to_json(par) == to_json(seq)
        assert audit(par) == audit(seq)
        note_kinds = {n["kind"] for n in par["notes"]}
        assert "too-large" in note_kinds
        assert "not-utf8" in note_kinds
        assert "keylineage-output" in note_kinds
    finally:
        unreadable.chmod(stat.S_IRUSR | stat.S_IWUSR)


def test_file_weight_handles_missing_empty_and_large_files(tmp_path: Path) -> None:
    assert _file_weight(("missing.py", str(tmp_path), "")) == 1

    empty = tmp_path / "empty.py"
    empty.write_bytes(b"")
    assert _file_weight(("empty.py", str(tmp_path), "")) == 1

    normal = tmp_path / "normal.py"
    normal.write_bytes(b"x" * 1234)
    assert _file_weight(("normal.py", str(tmp_path), "")) == 1234

    oversized = tmp_path / "oversized.py"
    oversized.write_bytes(b"x" * (MAX_FILE_BYTES + 50))
    assert _file_weight(("oversized.py", str(tmp_path), "")) == MAX_FILE_BYTES


def test_partition_chunks_preserves_order_and_balances_skew() -> None:
    items = list(range(20))
    weights = [MAX_FILE_BYTES] + [10] * 19
    chunks = _partition_chunks(items, weights, workers=4)
    assert len(chunks) >= 2
    assert all(chunk for chunk, _ in chunks)
    flattened = [item for chunk, _ in chunks for item in chunk]
    assert flattened == items
    # The huge file gets isolated rather than dragging many siblings with it
    assert chunks[0][0] == [0]


def test_direct_chunk_helpers_in_process(tmp_path: Path) -> None:
    root = write_tree(
        tmp_path / "direct",
        {
            "a.py": "import os\nos.environ['DIRECT_A']\n",
            "pod.yaml": (
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n"
                "    - name: c\n      env:\n        - name: DIRECT_A\n"
                "          valueFrom:\n            secretKeyRef:\n              name: s\n              key: k\n"
            ),
            "out.json": '{\n  "$keylineage": "graph"\n}\n',
        },
    )
    items = [
        ("a.py", root, ""),
        ("pod.yaml", root, ""),
        ("out.json", root, ""),
    ]
    chunk_facts, files_read, hcl, yaml_raw, kustomize_raw = _read_files_chunk(
        items, frozenset(), frozenset()
    )
    assert files_read == 2
    assert hcl == []
    assert [rel for rel, _, _ in yaml_raw] == ["pod.yaml"]
    assert kustomize_raw == []
    assert any(n.kind == "keylineage-output" for n in chunk_facts.notes)

    rel, text, repo = yaml_raw[0]
    k8s_facts = _read_k8s_chunk([(rel, text, repo, ((".", "", ""),), True)])
    assert k8s_facts.nodes
    assert any(edge.name == "DIRECT_A" for edge in k8s_facts.edges)


# --- 5. CLI -j / --jobs & saved graph behavior -----------------------------------------------


@pytest.mark.parametrize(
    "command_args",
    [
        ["scan", "{root}", "--json", "-"],
        ["audit", "{root}"],
        ["who-uses", "{root}", "prod/api-secret"],
        ["explain", "{root}", "env:api:API_KEY"],
        ["diagram", "{root}"],
        ["ui", "{root}", "--out", "{ui_out}"],
    ],
)
def test_cli_jobs_flags_match_single_process(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], command_args: list[str]
) -> None:
    root = write_tree(
        tmp_path / "cli_tree",
        {
            "api/.git/HEAD": "ref: refs/heads/main\n",
            "api/a.py": "import os\nA = os.environ['API_KEY']\n",
            "api/b.py": "import os\nB = os.environ['OTHER_KEY']\n",
            "api/infra/main.tf": 'resource "aws_secretsmanager_secret" "api" {\n  name = "prod/api-secret"\n}\n',
            "api/pod.yaml": (
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n"
                "    - name: api\n      env:\n        - name: API_KEY\n"
                "          valueFrom:\n            secretKeyRef:\n              name: s\n              key: k\n"
            ),
        },
    )
    out_1 = tmp_path / "ui_1.html"
    out_2 = tmp_path / "ui_2.html"
    out_3 = tmp_path / "ui_3.html"

    argv_1 = [arg.format(root=root, ui_out=str(out_1)) for arg in command_args]
    argv_2 = [arg.format(root=root, ui_out=str(out_2)) for arg in command_args]
    argv_3 = [arg.format(root=root, ui_out=str(out_3)) for arg in command_args]

    assert main([*argv_1, "-j", "1"]) == 0
    expected_out = capsys.readouterr().out

    assert main([*argv_2, "-j", "2"]) == 0
    assert capsys.readouterr().out == expected_out

    assert main([*argv_3, "--jobs", "2"]) == 0
    assert capsys.readouterr().out == expected_out

    if out_1.exists():
        assert out_2.read_text(encoding="utf-8") == out_1.read_text(encoding="utf-8")
        assert out_3.read_text(encoding="utf-8") == out_1.read_text(encoding="utf-8")


def test_cli_saved_graph_accepts_valid_jobs_and_rejects_invalid(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = write_tree(tmp_path / "repo", {"a.py": "import os\nos.environ['SAVED_KEY']\n"})
    graph_path = tmp_path / "graph.json"
    graph_path.write_text(to_json(scan(root, jobs=1)), encoding="utf-8")

    assert main(["audit", str(graph_path), "--jobs", "2"]) == 0
    out_with_jobs = capsys.readouterr().out
    assert main(["audit", str(graph_path)]) == 0
    assert out_with_jobs == capsys.readouterr().out

    assert main(["audit", str(graph_path), "--jobs", "0"]) == 1
    assert "--jobs must be a whole number" in capsys.readouterr().err

    assert main(["scan", root, "-j", str(MAX_JOBS + 1)]) == 1
    assert "--jobs must be a whole number" in capsys.readouterr().err


# --- 6. Non-flaky parallelism verification ---------------------------------------------------


def test_pool_instantiation_bounds_reuse_and_skip_thresholds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    created: list[_SpyPool] = []
    real_create = scan_module._create_pool

    def spy_create(max_workers: int) -> _SpyPool:
        pool = _SpyPool(real_create(max_workers), max_workers)
        created.append(pool)
        return pool

    monkeypatch.setattr(scan_module, "_create_pool", spy_create)

    # Small tree (< PARALLEL_MIN_FILES) with >= 2 routed files and >= 2 k8s manifests
    small = write_tree(
        tmp_path / "small",
        {
            "a.py": "import os\nos.environ['A']\n",
            "b.py": "import os\nos.environ['B']\n",
            "p1.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p1\nspec:\n  containers: []\n",
            "p2.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p2\nspec:\n  containers: []\n",
        },
    )

    # 1) jobs=1 never instantiates a pool
    scan(small, jobs=1)
    assert created == []

    # 2) auto mode (jobs=None) below PARALLEL_MIN_FILES never instantiates a pool
    monkeypatch.setattr(os, "cpu_count", lambda: 8)
    scan(small, jobs=None)
    assert created == []

    # 3) explicit jobs=2 on 1 routed file never instantiates a pool
    one_file = write_tree(tmp_path / "one", {"a.py": "import os\nos.environ['A']\n"})
    scan(one_file, jobs=2)
    assert created == []

    # 4) explicit jobs=2 on small tree creates ONE real ProcessPoolExecutor, reuses it for Stage B + Stage C, and shuts down
    scan(small, jobs=2)
    assert len(created) == 1
    assert created[0].max_workers == 2
    assert "_read_files_chunk" in created[0].submit_calls
    assert "_read_k8s_chunk" in created[0].submit_calls
    assert created[0].shutdown_calls == [(True, True)]

    # 5) auto mode (jobs=None) on >= PARALLEL_MIN_FILES creates pool bounded by cpu_count (4)
    created.clear()
    monkeypatch.setattr(os, "cpu_count", lambda: 4)
    large = write_tree(
        tmp_path / "large",
        {
            f"f_{i:02d}.py": f"import os\nos.environ['K_{i:02d}']\n"
            for i in range(PARALLEL_MIN_FILES)
        },
    )
    scan(large, jobs=None)
    assert len(created) == 1
    assert 1 < created[0].max_workers <= 4
    assert created[0].shutdown_calls == [(True, True)]


def test_stage_c_auto_parallel_triggers_when_renders_reach_threshold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    created: list[_SpyPool] = []
    real_create = scan_module._create_pool

    def spy_create(max_workers: int) -> _SpyPool:
        pool = _SpyPool(real_create(max_workers), max_workers)
        created.append(pool)
        return pool

    monkeypatch.setattr(scan_module, "_create_pool", spy_create)
    monkeypatch.setattr(os, "cpu_count", lambda: 4)

    # Only 2 routed files (< PARALLEL_MIN_FILES), so Stage B is sequential,
    # but PARALLEL_MIN_K8S rendered documents trigger Stage C auto-parallel!
    root = write_tree(
        tmp_path / "helm_only",
        {
            "chart/Chart.yaml": "apiVersion: v2\nname: web\nversion: 0.1.0\n",
            "chart/templates/pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Release.Name }}\n",
        },
    )
    docs = []
    for i in range(PARALLEL_MIN_K8S):
        docs.append(
            "---\n"
            "# Source: web/templates/pod.yaml\n"
            "apiVersion: v1\n"
            "kind: Pod\n"
            "metadata:\n"
            f"  name: p-{i:02d}\n"
            "spec:\n"
            "  containers:\n"
            "    - name: web\n"
            "      env:\n"
            f"        - name: K_{i:02d}\n"
            "          valueFrom:\n"
            "            secretKeyRef:\n"
            "              name: s\n"
            "              key: k\n"
        )
    text = "".join(docs)
    render = rendered.Render(
        chart="chart",
        path="render.yaml",
        text=text,
        sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
    )

    seq = scan(root, renders=[render], jobs=1)
    assert created == []

    auto = scan(root, renders=[render], jobs=None)
    assert to_json(auto) == to_json(seq)
    assert len(created) == 1
    assert "_read_k8s_chunk" in created[0].submit_calls
    assert "_read_files_chunk" not in created[0].submit_calls
    assert created[0].shutdown_calls == [(True, True)]


# --- 7. Error handling, pool lifecycle & fallback --------------------------------------------


@pytest.mark.parametrize("exc_cls", [PermissionError, OSError])
def test_pool_creation_os_error_falls_back_cleanly_to_sequential(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc_cls: type[OSError]
) -> None:
    root = write_tree(
        tmp_path / "fallback",
        {
            "a.py": "import os\nos.environ['A']\n",
            "b.py": "import os\nos.environ['B']\n",
            "p1.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p1\nspec:\n  containers: []\n",
            "p2.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p2\nspec:\n  containers: []\n",
        },
    )
    expected = to_json(scan(root, jobs=1))

    attempts = 0

    def blocked_create(max_workers: int) -> concurrent.futures.Executor:
        nonlocal attempts
        attempts += 1
        raise exc_cls("semaphores blocked")

    monkeypatch.setattr(scan_module, "_create_pool", blocked_create)
    actual = to_json(scan(root, jobs=2))
    assert actual == expected
    # Stage C sees pool_unavailable=True and does not retry spawning
    assert attempts == 1


def test_initial_submit_os_error_cancels_shuts_down_and_falls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write_tree(
        tmp_path / "submit_fail",
        {f"f_{i}.py": f"import os\nos.environ['K_{i}']\n" for i in range(6)},
    )
    expected = to_json(scan(root, jobs=1))

    class _FailSecondSubmit:
        def __init__(self) -> None:
            self.calls = 0
            self.cancelled = False
            self.shutdown_calls: list[tuple[bool, bool]] = []

        def submit(self, fn: Any, /, *args: Any, **kwargs: Any) -> Any:
            self.calls += 1
            if self.calls == 2:
                raise PermissionError("cannot spawn worker")
            fut: concurrent.futures.Future[Any] = concurrent.futures.Future()
            orig_cancel = fut.cancel

            def track_cancel() -> bool:
                self.cancelled = True
                return orig_cancel()

            fut.cancel = track_cancel  # type: ignore[method-assign]
            return fut

        def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
            self.shutdown_calls.append((wait, cancel_futures))

    fake = _FailSecondSubmit()
    monkeypatch.setattr(scan_module, "_create_pool", lambda max_workers: fake)
    assert to_json(scan(root, jobs=2)) == expected
    assert fake.cancelled is True
    assert fake.shutdown_calls == [(True, True)]


def test_stage_c_submit_os_error_falls_back_and_still_shuts_down_stage_b_pool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write_tree(
        tmp_path / "stage_c_fallback",
        {
            "a.py": "import os\nos.environ['A']\n",
            "b.py": "import os\nos.environ['B']\n",
            "p1.yaml": (
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p1\nspec:\n  containers:\n"
                "    - name: c\n      env:\n        - name: A\n"
                "          valueFrom:\n            secretKeyRef:\n              name: s\n              key: k\n"
            ),
            "p2.yaml": (
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p2\nspec:\n  containers:\n"
                "    - name: c\n      env:\n        - name: B\n"
                "          valueFrom:\n            secretKeyRef:\n              name: s\n              key: k\n"
            ),
        },
    )
    expected = to_json(scan(root, jobs=1))

    class _FailOnK8sSubmit:
        def __init__(self) -> None:
            self.inner = concurrent.futures.ThreadPoolExecutor(max_workers=2)
            self.shutdown_calls: list[tuple[bool, bool]] = []

        def submit(self, fn: Any, /, *args: Any, **kwargs: Any) -> Any:
            if fn is _read_k8s_chunk:
                raise OSError("stage C submit blocked")
            return self.inner.submit(fn, *args, **kwargs)

        def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
            self.shutdown_calls.append((wait, cancel_futures))
            self.inner.shutdown(wait=wait, cancel_futures=cancel_futures)

    fake = _FailOnK8sSubmit()
    monkeypatch.setattr(scan_module, "_create_pool", lambda max_workers: fake)
    assert to_json(scan(root, jobs=2)) == expected
    assert fake.shutdown_calls == [(True, True)]


@pytest.mark.parametrize("worker_exc", [RuntimeError("worker boom"), OSError("worker disk io")])
def test_worker_exception_propagates_without_silent_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, worker_exc: Exception
) -> None:
    root = write_tree(
        tmp_path / "worker_err",
        {f"f_{i}.py": f"import os\nos.environ['K_{i}']\n" for i in range(6)},
    )
    spy_pools: list[_SpyPool] = []

    def thread_pool(max_workers: int) -> _SpyPool:
        pool = _SpyPool(concurrent.futures.ThreadPoolExecutor(max_workers=max_workers), max_workers)
        spy_pools.append(pool)
        return pool

    def failing_chunk(*args: Any, **kwargs: Any) -> Any:
        raise worker_exc

    monkeypatch.setattr(scan_module, "_create_pool", thread_pool)
    monkeypatch.setattr(scan_module, "_read_files_chunk", failing_chunk)

    with pytest.raises(type(worker_exc), match=str(worker_exc)):
        scan(root, jobs=2)

    assert len(spy_pools) == 1
    assert spy_pools[0].shutdown_calls == [(True, True)]


def test_a_worker_process_that_dies_is_one_line_on_the_command_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = write_tree(
        tmp_path / "worker_died",
        {f"f_{i}.py": f"import os\nos.environ['K_{i}']\n" for i in range(6)},
    )

    def dead_chunk(*args: Any, **kwargs: Any) -> Any:
        raise BrokenProcessPool("terminated abruptly")

    monkeypatch.setattr(
        scan_module,
        "_create_pool",
        lambda max_workers: concurrent.futures.ThreadPoolExecutor(max_workers=max_workers),
    )
    monkeypatch.setattr(scan_module, "_read_files_chunk", dead_chunk)

    assert main(["scan", root, "-j", "2"]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("keylineage: a worker process ended abruptly")
    assert "Traceback" not in captured.err
    assert captured.err.count("\n") == 1


def test_exception_between_stage_b_and_stage_c_still_shuts_down_pool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write_tree(
        tmp_path / "interstage",
        {
            "a.py": "import os\nos.environ['A']\n",
            "b.py": "import os\nos.environ['B']\n",
        },
    )
    spy_pools: list[_SpyPool] = []
    real_create = scan_module._create_pool

    def spy_create(max_workers: int) -> _SpyPool:
        pool = _SpyPool(real_create(max_workers), max_workers)
        spy_pools.append(pool)
        return pool

    monkeypatch.setattr(scan_module, "_create_pool", spy_create)

    bad_render = rendered.Render(chart="no/such/chart", path="bad.yaml", text="", sha256="0" * 64)
    with pytest.raises(ValueError, match=r"no Chart\.yaml"):
        scan(root, renders=[bad_render], jobs=2)

    assert len(spy_pools) == 1
    assert spy_pools[0].shutdown_calls == [(True, True)]


# --- 8. Progress stage counts ----------------------------------------------------------------


def test_parallel_progress_reports_exact_reading_files_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write_tree(
        tmp_path / "prog",
        {
            **{f"m_{i}.py": f"import os\nos.environ['K_{i}']\n" for i in range(10)},
            "ignored.txt": "not routed\n",
        },
    )

    seq_stages = _record_progress_stages(monkeypatch)
    with Progress(io.StringIO()) as prog:
        scan(root, progress=prog, jobs=1)

    par_stages = _record_progress_stages(monkeypatch)
    with Progress(io.StringIO()) as prog:
        scan(root, progress=prog, jobs=2)

    assert ("reading files", 10, 10) in seq_stages
    assert par_stages == seq_stages
