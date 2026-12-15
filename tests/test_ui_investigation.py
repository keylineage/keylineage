"""Investigation & action UI features: path-focused search, blast-radius simulation, diff overlays, and per-node copyable CLI commands."""

from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess

import pytest
from conftest import write_tree

from keylineage.cli import main
from keylineage.diff import overlay as diff_overlay
from keylineage.model import MARKER_KEY, SCHEMA
from keylineage.scan import to_json
from keylineage.ui import clean_plans, page

_GRAPH_JSON_RE = re.compile(r'<script id="graph" type="application/json">(.*?)</script>', re.DOTALL)
_MAIN_SCRIPT_RE = re.compile(r"<script>\n(.*?)\n</script>", re.DOTALL)


_DOM_HARNESS = r"""
"use strict";
class ClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFromAttr(val) {
    this._set = new Set(String(val || "").split(/\s+/).filter(Boolean));
  }
  _syncToAttr() {
    this._el.attributes.class = [...this._set].join(" ");
  }
  add(...names) { for (const n of names) if (n) this._set.add(n); this._syncToAttr(); }
  remove(...names) { for (const n of names) this._set.delete(n); this._syncToAttr(); }
  toggle(name, force) {
    const on = force === undefined ? !this._set.has(name) : Boolean(force);
    if (on) this._set.add(name); else this._set.delete(name);
    this._syncToAttr();
    return on;
  }
  contains(name) { return this._set.has(name); }
  toArray() { return [...this._set]; }
}

class TextNode {
  constructor(text) { this.nodeType = 3; this._text = String(text); }
  get textContent() { return this._text; }
  set textContent(v) { this._text = String(v); }
}

class Element {
  constructor(tag, id) {
    this.nodeType = 1;
    this.tagName = String(tag).toUpperCase();
    this.attributes = {};
    this.children = [];
    this.parentNode = null;
    this.listeners = {};
    this.classList = new ClassList(this);
    this.hidden = false;
    this.checked = false;
    this.disabled = false;
    this.open = false;
    this.value = "";
    this.clientWidth = 1200;
    this._text = "";
    if (id) this.setAttribute("id", id);
  }
  get id() { return this.attributes.id || ""; }
  set id(v) { this.setAttribute("id", v); }
  get options() { return this.children.filter((c) => c.tagName === "OPTION"); }
  get textContent() {
    if (this.children.length) return this.children.map((c) => c.textContent).join("");
    return this._text;
  }
  set textContent(v) {
    this.children = [];
    this._text = String(v);
  }
  setAttribute(k, v) {
    this.attributes[k] = String(v);
    if (k === "class") this.classList._syncFromAttr(v);
    if (k === "value") this.value = String(v);
    if (k === "hidden") this.hidden = true;
  }
  getAttribute(k) { return this.attributes[k]; }
  append(...items) {
    for (const item of items) {
      if (typeof item === "string") {
        this.children.push(new TextNode(item));
      } else if (item) {
        item.parentNode = this;
        this.children.push(item);
      }
    }
  }
  replaceChildren(...items) {
    this.children = [];
    this._text = "";
    this.append(...items);
  }
  addEventListener(type, fn) {
    if (!this.listeners[type]) this.listeners[type] = [];
    this.listeners[type].push(fn);
  }
  dispatch(type, event) {
    for (const fn of this.listeners[type] || []) fn(event || { target: this, preventDefault() {} });
  }
  querySelectorAll(sel) {
    const wantTag = sel.toUpperCase();
    const out = [];
    const walk = (el) => {
      for (const child of el.children) {
        if (child.nodeType === 1) {
          if (child.tagName === wantTag) out.push(child);
          walk(child);
        }
      }
    };
    walk(this);
    return out;
  }
  contains(target) {
    let cur = target;
    while (cur) { if (cur === this) return true; cur = cur.parentNode; }
    return false;
  }
  scrollIntoView() {}
}

const ELEMENTS = {};
function reg(tag, id, hidden = false) {
  const el = new Element(tag, id);
  el.hidden = hidden;
  ELEMENTS[id] = el;
  return el;
}

reg("span", "counts");
reg("label", "config-in-secrets-wrap", true);
reg("input", "show-config-in-secrets");
reg("span", "config-in-secrets-label");
reg("label", "non-secret-wrap", true);
reg("input", "show-non-secrets");
reg("span", "non-secret-label");
reg("select", "diff-mode", true);
reg("details", "repositories", true);
reg("summary", "chosen");
reg("button", "compare-all");
reg("button", "clear-repos");
reg("fieldset", "repository-list");
reg("select", "naming", true);
reg("details", "path-filter");
reg("summary", "path-summary");
reg("input", "path-from");
reg("input", "path-to");
reg("button", "path-apply");
reg("button", "path-clear");
reg("input", "search");
reg("div", "canvas");
reg("aside", "side");
const graphEl = reg("script", "graph");
graphEl.textContent = __GRAPH_JSON__;

const copiedTexts = [];
Object.defineProperty(globalThis, "navigator", {
  value: {
    clipboard: {
      writeText(text) {
        copiedTexts.push(text);
        return Promise.resolve();
      },
    },
  },
  configurable: true,
});

const docListeners = {};
globalThis.document = {
  getElementById(id) { return ELEMENTS[id] || null; },
  createElement(tag) { return new Element(tag); },
  createElementNS(_ns, tag) { return new Element(tag); },
  createTextNode(text) { return new TextNode(text); },
  addEventListener(type, fn) {
    if (!docListeners[type]) docListeners[type] = [];
    docListeners[type].push(fn);
  },
};

function findButtons(root, textMatch) {
  return root.querySelectorAll("button").filter((b) => b.textContent.includes(textMatch));
}
function findCommands(root) {
  return root.querySelectorAll("pre").map((p) => p.textContent);
}
function canvasState() {
  const nodes = {};
  for (const [id, shape] of nodeShapes.entries()) nodes[id] = shape.classList.toArray();
  const edges = edgeShapes.map(([e, shape]) => ({
    src: e.src, kind: e.kind, dst: e.dst, cls: shape.classList.toArray(),
  }));
  return {
    nodes,
    edges,
    svgClasses: svg ? svg.classList.toArray() : [],
    counts: ELEMENTS.counts.textContent,
    canvasText: ELEMENTS.canvas.textContent,
    sideText: ELEMENTS.side.textContent,
    pathSummary: ELEMENTS["path-summary"].textContent,
  };
}
"""


def _run_ui(html_text: str, scenario_js: str) -> dict:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    (graph_json,) = _GRAPH_JSON_RE.findall(html_text)
    (main_script,) = _MAIN_SCRIPT_RE.findall(html_text)
    harness = _DOM_HARNESS.replace("__GRAPH_JSON__", json.dumps(graph_json))
    program = f"{harness}\n{main_script}\n{scenario_js}\n"
    done = subprocess.run([node, "-"], input=program, capture_output=True, text=True)
    assert done.returncode == 0, f"node failed ({done.returncode}):\n{done.stderr}"
    return json.loads(done.stdout)


def _investigation_graph() -> dict:
    """Multi-repo graph exercising path search, leaf boundaries, blast radius (delete vs rotate copies), and clean plans."""
    return {
        MARKER_KEY: "graph",
        "schema": SCHEMA,
        "files": {"read": 6},
        "repositories": ["service-a", "service-b"],
        "nodes": [
            {
                "id": "file:service-a/app.py",
                "kind": "file",
                "attrs": {"path": "service-a/app.py", "repository": "service-a"},
            },
            {
                "id": "file:service-a/other.py",
                "kind": "file",
                "attrs": {"path": "service-a/other.py", "repository": "service-a"},
            },
            {
                "id": "file:service-b/worker.py",
                "kind": "file",
                "attrs": {"path": "service-b/worker.py", "repository": "service-b"},
            },
            {
                "id": "route:service-a:POST:/pay",
                "kind": "route",
                "attrs": {"method": "POST", "path": "/pay", "repository": "service-a"},
            },
            {
                "id": "workload:service-a:Deployment/api",
                "kind": "workload",
                "attrs": {"workload_kind": "Deployment", "name": "api", "unit": "service-a"},
            },
            {
                "id": "env:service-a:OPENAI_API_KEY",
                "kind": "env",
                "attrs": {"name": "OPENAI_API_KEY", "repository": "service-a"},
            },
            {
                "id": "env:service-a:CACHE_KEY",
                "kind": "env",
                "attrs": {"name": "CACHE_KEY", "repository": "service-a"},
            },
            {
                "id": "env:service-b:OPENAI_API_KEY",
                "kind": "env",
                "attrs": {"name": "OPENAI_API_KEY", "repository": "service-b"},
            },
            {
                "id": "k8s-secret:service-a:_/api-sec#openai",
                "kind": "k8s-secret",
                "attrs": {"name": "api-sec", "key": "openai", "unit": "service-a"},
            },
            {
                "id": "aws-sm:prod/openai",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "prod/openai"},
            },
            {
                "id": "aws-sm:staging/cache",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "staging/cache"},
            },
            {
                "id": "aws-sm:prod/dead-secret",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "prod/dead-secret"},
            },
            {
                "id": "aws-store:prod:us-east-1",
                "kind": "aws-store",
                "attrs": {"profile": "prod", "region": "us-east-1", "account": "123456789012"},
            },
            {
                "id": "vault:[secret]prod/openai#api_key",
                "kind": "vault",
                "attrs": {
                    "mount": "secret",
                    "key": "prod/openai",
                    "field": "api_key",
                    "form": "mount-key",
                },
            },
            {
                "id": "credential:openai-prod",
                "kind": "credential",
                "attrs": {"label": "openai-prod"},
            },
            {
                "id": "operation:openai:chat.completions.create",
                "kind": "operation",
                "attrs": {"provider": "openai", "call": "chat.completions.create"},
            },
            {"id": "provider:openai", "kind": "provider", "attrs": {"name": "openai"}},
        ],
        "edges": [
            {
                "src": "file:service-a/app.py",
                "dst": "env:service-a:OPENAI_API_KEY",
                "kind": "reads",
                "attrs": {},
                "evidence": [{"file": "service-a/app.py", "line": 4}],
            },
            {
                "src": "file:service-a/app.py",
                "dst": "env:service-a:CACHE_KEY",
                "kind": "reads",
                "attrs": {},
                "evidence": [{"file": "service-a/app.py", "line": 5}],
            },
            {
                "src": "file:service-a/other.py",
                "dst": "env:service-a:CACHE_KEY",
                "kind": "reads",
                "attrs": {},
                "evidence": [{"file": "service-a/other.py", "line": 2}],
            },
            {
                "src": "route:service-a:POST:/pay",
                "dst": "operation:openai:chat.completions.create",
                "kind": "calls",
                "attrs": {"key": "env:service-a:OPENAI_API_KEY"},
                "evidence": [{"file": "service-a/app.py", "line": 10}],
            },
            {
                "src": "env:service-a:OPENAI_API_KEY",
                "dst": "operation:openai:chat.completions.create",
                "kind": "sent-to",
                "attrs": {},
                "evidence": [{"file": "service-a/app.py", "line": 10}],
            },
            {
                "src": "operation:openai:chat.completions.create",
                "dst": "provider:openai",
                "kind": "on",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "env:service-a:OPENAI_API_KEY",
                "dst": "k8s-secret:service-a:_/api-sec#openai",
                "kind": "bound-to",
                "attrs": {},
                "evidence": [{"file": "service-a/deploy.yaml", "line": 12}],
            },
            {
                "src": "workload:service-a:Deployment/api",
                "dst": "k8s-secret:service-a:_/api-sec#openai",
                "kind": "env",
                "attrs": {},
                "evidence": [{"file": "service-a/deploy.yaml", "line": 12}],
            },
            {
                "src": "k8s-secret:service-a:_/api-sec#openai",
                "dst": "aws-sm:prod/openai",
                "kind": "synced-from",
                "attrs": {},
                "evidence": [{"file": "service-a/deploy.yaml", "line": 5}],
            },
            {
                "src": "env:service-a:CACHE_KEY",
                "dst": "aws-sm:staging/cache",
                "kind": "bound-to",
                "attrs": {},
                "evidence": [{"file": "service-a/deploy.yaml", "line": 18}],
            },
            {
                "src": "file:service-b/worker.py",
                "dst": "env:service-b:OPENAI_API_KEY",
                "kind": "reads",
                "attrs": {},
                "evidence": [{"file": "service-b/worker.py", "line": 3}],
            },
            {
                "src": "env:service-b:OPENAI_API_KEY",
                "dst": "vault:[secret]prod/openai#api_key",
                "kind": "bound-to",
                "attrs": {},
                "evidence": [{"file": "service-b/deploy.yaml", "line": 8}],
            },
            {
                "src": "aws-sm:prod/openai",
                "dst": "credential:openai-prod",
                "kind": "copy-of",
                "attrs": {},
                "evidence": [{"file": "copies.toml", "line": 2}],
            },
            {
                "src": "vault:[secret]prod/openai#api_key",
                "dst": "credential:openai-prod",
                "kind": "copy-of",
                "attrs": {},
                "evidence": [{"file": "copies.toml", "line": 3}],
            },
            {
                "src": "aws-sm:prod/dead-secret",
                "dst": "aws-store:prod:us-east-1",
                "kind": "in-store",
                "attrs": {},
                "evidence": [
                    {"file": "aws-secrets.json", "line": 0, "reader": "probe.aws-secrets"}
                ],
            },
        ],
        "gaps": [
            {
                "kind": "no-reference-read",
                "node": "aws-sm:prod/dead-secret",
                "detail": "stored in AWS Secrets Manager, referenced by nothing read",
            },
        ],
        "unresolved": [],
        "notes": [],
        "probes": [],
        "stated": {"deploys": []},
    }


def test_path_focused_search_isolates_subgraph_between_service_and_glob():
    html = page(_investigation_graph())
    result = _run_ui(
        html,
        r"""
        const initialCount = nodeShapes.size;
        // Filter via Path filter inputs: service-a -> aws-sm:prod/*
        ELEMENTS["path-from"].value = "service-a";
        ELEMENTS["path-to"].value = "aws-sm:prod/*";
        ELEMENTS["path-apply"].dispatch("click");
        const focused = canvasState();

        // Clear via button, then test inline `A -> B` syntax in the main search bar.
        ELEMENTS["path-clear"].dispatch("click");
        const cleared = canvasState();

        ELEMENTS.search.value = "service-a -> aws-sm:prod/*";
        ELEMENTS.search.dispatch("input");
        const inlineFocused = canvasState();

        // Leaf-boundary check: service-a/other.py only reads CACHE_KEY (staging/cache);
        // it must NEVER bridge through service-a/app.py to reach aws-sm:prod/openai.
        ELEMENTS.search.value = "other.py -> aws-sm:prod/*";
        ELEMENTS.search.dispatch("input");
        const disconnected = canvasState();

        console.log(JSON.stringify({ initialCount, focused, cleared, inlineFocused, disconnected }));
        """,
    )
    focused_ids = set(result["focused"]["nodes"])
    assert focused_ids == {
        "file:service-a/app.py",
        "route:service-a:POST:/pay",
        "operation:openai:chat.completions.create",
        "workload:service-a:Deployment/api",
        "env:service-a:OPENAI_API_KEY",
        "k8s-secret:service-a:_/api-sec#openai",
        "aws-sm:prod/openai",
    }
    # Staging secret, dead secret, service-b, and unrelated other.py are all excluded!
    assert "aws-sm:staging/cache" not in focused_ids
    assert "aws-sm:prod/dead-secret" not in focused_ids
    assert "file:service-a/other.py" not in focused_ids
    assert "file:service-b/worker.py" not in focused_ids
    assert "path-to" in result["focused"]["nodes"]["aws-sm:prod/openai"]
    assert "path-from" in result["focused"]["nodes"]["file:service-a/app.py"]

    # Clearing restores full graph
    assert len(result["cleared"]["nodes"]) == result["initialCount"]

    # Inline `service-a -> aws-sm:prod/*` matches dedicated path filter identically
    assert set(result["inlineFocused"]["nodes"]) == focused_ids

    # Shared file `service-a/app.py` must NOT bridge `other.py` to `aws-sm:prod/*`
    assert result["disconnected"]["nodes"] == {}
    assert "No path found between" in result["disconnected"]["canvasText"]


def test_blast_radius_simulation_distinguishes_delete_vs_rotate_copies_and_safe_dead_entries():
    html = page(_investigation_graph())
    result = _run_ui(
        html,
        r"""
        // Pick aws-sm:prod/openai and simulate DELETE
        pick("aws-sm:prod/openai");
        findButtons(ELEMENTS.side, "Simulate delete")[0].dispatch("click");
        const delState = canvasState();

        // Switch to simulate ROTATE on the same node
        findButtons(ELEMENTS.side, "Simulate rotate")[0].dispatch("click");
        const rotState = canvasState();

        // Exit simulation cleanly
        findButtons(ELEMENTS.side, "Exit simulation")[0].dispatch("click");
        const exitedState = canvasState();

        // Simulate DELETE on dead secret with zero consumers
        pick("aws-sm:prod/dead-secret");
        findButtons(ELEMENTS.side, "Simulate delete")[0].dispatch("click");
        const deadState = canvasState();

        console.log(JSON.stringify({ delState, rotState, exitedState, deadState }));
        """,
    )
    # DELETE on aws-sm:prod/openai: hits direct consumers, does NOT hit sibling copy in service-b
    del_nodes = result["delState"]["nodes"]
    assert "blasting" in result["delState"]["svgClasses"]
    assert "blast-target" in del_nodes["aws-sm:prod/openai"]
    for direct_hit in (
        "k8s-secret:service-a:_/api-sec#openai",
        "workload:service-a:Deployment/api",
        "env:service-a:OPENAI_API_KEY",
        "file:service-a/app.py",
        "route:service-a:POST:/pay",
        "operation:openai:chat.completions.create",
        "provider:openai",
    ):
        assert "blast-hit" in del_nodes[direct_hit], direct_hit
    # With the pick focused, what a delete leaves untouched is not drawn at all.
    assert "blast-copy" not in del_nodes.get("vault:[secret]prod/openai#api_key", [])
    assert "blast-copy" not in del_nodes.get("file:service-b/worker.py", [])
    assert "Other copies of this credential" in result["delState"]["sideText"]

    # ROTATE on aws-sm:prod/openai: ALSO marks sibling copy and service-b consumers as blast-copy!
    rot_nodes = result["rotState"]["nodes"]
    assert "blasting" in result["rotState"]["svgClasses"]
    assert "blast-target" in rot_nodes["aws-sm:prod/openai"]
    assert "blast-hit" in rot_nodes["file:service-a/app.py"]
    for copy_hit in (
        "vault:[secret]prod/openai#api_key",
        "env:service-b:OPENAI_API_KEY",
        "file:service-b/worker.py",
    ):
        assert "blast-copy" in rot_nodes[copy_hit], copy_hit
    assert "Sibling copies also invalidated on rotate" in result["rotState"]["sideText"]

    # Exiting simulation removes blasting mode
    assert "blasting" not in result["exitedState"]["svgClasses"]
    assert "picking" in result["exitedState"]["svgClasses"]

    # Dead secret reports 0 active consumers
    assert "No active consumers found" in result["deadState"]["sideText"]


def test_diff_overlay_cli_and_ui_modes_and_escaping(tmp_path):
    base_dir = tmp_path / "base"
    head_dir = tmp_path / "head"
    write_tree(
        base_dir,
        {
            "app.py": (
                "import os\n"
                "from openai import OpenAI\n"
                "OpenAI(api_key=os.environ['OLD_KEY'])\n"
                "OpenAI(api_key=os.environ['KEEP_KEY'])\n"
            ),
            "job.json": '{"OLD_KEY": "{{secrets/s/old}}", "KEEP_KEY": "{{secrets/s/keep}}"}\n',
        },
    )
    write_tree(
        head_dir,
        {
            "app.py": (
                "import os\n"
                "from openai import OpenAI\n"
                "OpenAI(api_key=os.environ['NEW_KEY'])\n"
                "OpenAI(api_key=os.environ['KEEP_KEY'])\n"
            ),
            "job.json": '{"KEEP_KEY": "{{secrets/s/keep}}"}\n',
        },
    )
    base_json = tmp_path / "base.json"
    head_json = tmp_path / "head.json"
    out_a = tmp_path / "diff_a.html"
    out_b = tmp_path / "diff_b.html"
    assert main(["scan", str(base_dir), "--json", str(base_json)]) == 0
    assert main(["scan", str(head_dir), "--json", str(head_json)]) == 0

    # Both `ui --diff base.json head.json --out ...` and `ui head.json --diff base.json --out ...` work identically.
    assert main(["ui", "--diff", str(base_json), str(head_json), "--out", str(out_a)]) == 0
    assert main(["ui", str(head_json), "--diff", str(base_json), "--out", str(out_b)]) == 0
    html = out_a.read_text(encoding="utf-8")
    assert html == out_b.read_text(encoding="utf-8")

    # Verify structured overlay data
    ov = diff_overlay(json.loads(base_json.read_text()), json.loads(head_json.read_text()))
    assert "env:.:NEW_KEY" in ov["added_nodes"]
    assert any(n["id"] == "env:.:OLD_KEY" for n in ov["removed_nodes"])
    assert any(
        f["kind"] == "no-binding-read" and f["node"] == "env:.:NEW_KEY"
        for f in ov["opened_findings"]
    )

    # Run embedded UI script in Node across all diff filter modes
    res = _run_ui(
        html,
        r"""
        const allState = canvasState();
        ELEMENTS["diff-mode"].value = "changes";
        ELEMENTS["diff-mode"].dispatch("change");
        const changesState = canvasState();

        ELEMENTS["diff-mode"].value = "added";
        ELEMENTS["diff-mode"].dispatch("change");
        const addedState = canvasState();

        ELEMENTS["diff-mode"].value = "removed";
        ELEMENTS["diff-mode"].dispatch("change");
        const removedState = canvasState();

        ELEMENTS["diff-mode"].value = "off";
        ELEMENTS["diff-mode"].dispatch("change");
        const offState = canvasState();

        // Clicking a removed ghost node auto-restores diff overlay and displays removed badge
        pick("env:.:OLD_KEY");
        const pickedRemoved = canvasState();

        console.log(JSON.stringify({ allState, changesState, addedState, removedState, offState, pickedRemoved }));
        """,
    )
    assert "diff-added" in res["allState"]["nodes"]["env:.:NEW_KEY"]
    assert "diff-removed" in res["allState"]["nodes"]["env:.:OLD_KEY"]
    assert "Diff overlay" in res["allState"]["sideText"]
    assert "New findings" in res["allState"]["sideText"]

    # `changes` drops unchanged KEEP_KEY + its store
    assert "env:.:NEW_KEY" in res["changesState"]["nodes"]
    assert "env:.:OLD_KEY" in res["changesState"]["nodes"]
    assert "databricks:s/keep" not in res["changesState"]["nodes"]

    # `added` excludes removed nodes; `removed` includes removed nodes
    assert "env:.:NEW_KEY" in res["addedState"]["nodes"]
    assert "env:.:OLD_KEY" not in res["addedState"]["nodes"]
    assert "env:.:OLD_KEY" in res["removedState"]["nodes"]
    assert "env:.:NEW_KEY" not in res["removedState"]["nodes"]

    # `off` hides removed ghost nodes
    assert "env:.:OLD_KEY" not in res["offState"]["nodes"]
    assert "env:.:NEW_KEY" in res["offState"]["nodes"]

    # Clicking removed ghost node shows removed status
    assert "removed from base" in res["pickedRemoved"]["sideText"]


def test_diff_overlay_escapes_hostile_removed_nodes():
    hostile = "</script><script>alert(1)</script>&<img>"
    base = {
        "nodes": [{"id": hostile, "kind": "vault", "attrs": {}}],
        "edges": [],
        "gaps": [{"kind": "no-reference-read", "node": hostile, "detail": hostile}],
    }
    head = {"nodes": [], "edges": [], "gaps": []}
    html = page(head, base=base)
    assert html.count("<script") == 2 and html.count("</script>") == 2
    (inside,) = _GRAPH_JSON_RE.findall(html)
    assert not set("<>&") & set(inside)
    assert json.loads(inside)["diff"]["removed_nodes"][0]["id"] == hostile


def test_one_click_copyable_explain_clean_and_rotate_commands(tmp_path, capsys):
    doc = _investigation_graph()
    # Add an unused binding gap and a non-recoverable dead store entry to test every clean plan branch.
    doc["nodes"].append(
        {"id": "aws-ssm:/prod/dead-ssm", "kind": "aws-ssm", "attrs": {"name": "/prod/dead-ssm"}}
    )
    doc["gaps"].extend(
        [
            {
                "kind": "no-reference-read",
                "node": "aws-ssm:/prod/dead-ssm",
                "detail": "stored in SSM, referenced by nothing read",
            },
            {
                "kind": "bound-not-named",
                "node": "aws-sm:prod/openai",
                "name": "LEGACY_KEY",
                "repository": "service-a",
                "detail": "bound in deploy.yaml",
            },
        ]
    )

    plans = clean_plans(doc)
    assert plans["aws-sm:prod/dead-secret"]["status"] == "ready"
    clean_cmd = plans["aws-sm:prod/dead-secret"]["command"]
    assert (
        clean_cmd
        == "keylineage clean plan <SOURCE> --entry aws-sm:prod/dead-secret --out clean-plan.json"
    )
    assert plans["aws-ssm:/prod/dead-ssm"]["status"] == "no-undo"
    assert plans["aws-sm:prod/openai"]["bindings"] == [
        {
            "name": "LEGACY_KEY",
            "command": "keylineage clean bindings <DIR> --name LEGACY_KEY --out clean-bindings.patch",
        }
    ]

    # Verify the generated `clean plan` command is accepted directly by `keylineage clean plan`!
    graph_file = tmp_path / "graph.json"
    plan_out = tmp_path / "clean-plan.json"
    graph_file.write_text(to_json(doc), encoding="utf-8")
    words = shlex.split(
        clean_cmd.replace("<SOURCE>", str(graph_file)).replace("clean-plan.json", str(plan_out))
    )
    assert words[:3] == ["keylineage", "clean", "plan"]
    assert main(words[1:]) == 0
    assert json.loads(plan_out.read_text(encoding="utf-8"))["recipe"] == "clean"
    capsys.readouterr()

    # Run embedded UI in Node and verify one-click copyable commands across node types + shell quoting
    html = page(doc)
    res = _run_ui(
        html,
        r"""
        pick("aws-sm:prod/dead-secret");
        const deadCmds = findCommands(ELEMENTS.side);
        // Click first Copy button (Explain) and verify clipboard receives the exact command
        const copyBtns = findButtons(ELEMENTS.side, "Copy");
        copyBtns[0].dispatch("click");

        pick("vault:[secret]prod/openai#api_key");
        const vaultCmds = findCommands(ELEMENTS.side);

        pick("aws-sm:prod/openai");
        const openaiCmds = findCommands(ELEMENTS.side);

        pick("file:service-a/app.py");
        const fileCmds = findCommands(ELEMENTS.side);

        console.log(JSON.stringify({ deadCmds, vaultCmds, openaiCmds, fileCmds, copiedTexts }));
        """,
    )
    assert "keylineage explain <SOURCE> aws-sm:prod/dead-secret" in res["deadCmds"]
    assert "keylineage who-uses <SOURCE> aws-sm:prod/dead-secret" in res["deadCmds"]
    assert (
        "keylineage clean plan <SOURCE> --entry aws-sm:prod/dead-secret --out clean-plan.json"
        in res["deadCmds"]
    )
    assert res["copiedTexts"] == ["keylineage explain <SOURCE> aws-sm:prod/dead-secret"]

    # Brackets and `#` in Vault node id MUST be POSIX shell-quoted!
    assert "keylineage explain <SOURCE> 'vault:[secret]prod/openai#api_key'" in res["vaultCmds"]
    assert "keylineage who-uses <SOURCE> 'vault:[secret]prod/openai#api_key'" in res["vaultCmds"]

    # Store entry with unused binding + rotation gets explain, who-uses, clean bindings, and rotate plan!
    assert "keylineage explain <SOURCE> aws-sm:prod/openai" in res["openaiCmds"]
    assert (
        "keylineage clean bindings <DIR> --name LEGACY_KEY --out clean-bindings.patch"
        in res["openaiCmds"]
    )
    assert any(cmd.startswith("keylineage rotate plan openai-api-key") for cmd in res["openaiCmds"])

    # Non-store nodes (like files) still get one-click explain command!
    assert res["fileCmds"] == ["keylineage explain <SOURCE> file:service-a/app.py"]


def test_clean_plans_includes_remove_copy_and_accept_unread_flags_when_needed(tmp_path, capsys):
    doc = _investigation_graph()
    # Add a probed `in-store` edge on the active copy (`aws-sm:prod/openai`) so audit marks it `in use`,
    # plus a dead backup copy of the same credential and a dead secret blocked by an unread file.
    doc["nodes"].extend(
        [
            {
                "id": "aws-sm:prod/openai-backup",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "prod/openai-backup"},
            },
            {
                "id": "aws-sm:prod/unread-blocked",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "prod/unread-blocked"},
            },
        ]
    )
    probe_ev = [{"file": "aws-secrets.json", "line": 0, "reader": "probe.aws-secrets"}]
    doc["edges"].extend(
        [
            {
                "src": "aws-sm:prod/openai",
                "dst": "aws-store:prod:us-east-1",
                "kind": "in-store",
                "attrs": {},
                "evidence": probe_ev,
            },
            {
                "src": "aws-sm:prod/openai-backup",
                "dst": "aws-store:prod:us-east-1",
                "kind": "in-store",
                "attrs": {},
                "evidence": probe_ev,
            },
            {
                "src": "aws-sm:prod/openai-backup",
                "dst": "credential:openai-prod",
                "kind": "copy-of",
                "attrs": {},
                "evidence": [{"file": "copies.toml", "line": 4}],
            },
            {
                "src": "aws-sm:prod/unread-blocked",
                "dst": "aws-store:prod:us-east-1",
                "kind": "in-store",
                "attrs": {},
                "evidence": probe_ev,
            },
        ]
    )
    doc["gaps"].extend(
        [
            {
                "kind": "no-reference-read",
                "node": "aws-sm:prod/openai-backup",
                "detail": "unused copy",
            },
            {
                "kind": "file-not-read",
                "node": "aws-sm:prod/unread-blocked",
                "was": "no-reference-read",
                "files": ["chart/values.yaml"],
                "detail": "unread files",
            },
        ]
    )
    plans = clean_plans(doc)
    assert plans["aws-sm:prod/openai-backup"]["status"] == "ready"
    backup_cmd = plans["aws-sm:prod/openai-backup"]["command"]
    assert "--remove-copy aws-sm:prod/openai-backup" in backup_cmd
    assert plans["aws-sm:prod/unread-blocked"]["status"] == "ready"
    unread_cmd = plans["aws-sm:prod/unread-blocked"]["command"]
    assert "--accept-unread aws-sm:prod/unread-blocked" in unread_cmd

    # Both commands execute cleanly through `keylineage clean plan`!
    graph_file = tmp_path / "graph.json"
    graph_file.write_text(to_json(doc), encoding="utf-8")
    for idx, cmd in enumerate((backup_cmd, unread_cmd)):
        out = tmp_path / f"plan-{idx}.json"
        words = shlex.split(
            cmd.replace("<SOURCE>", str(graph_file)).replace("clean-plan.json", str(out))
        )
        assert main(words[1:]) == 0, cmd
        assert json.loads(out.read_text(encoding="utf-8"))["recipe"] == "clean"
    capsys.readouterr()


def test_path_from_here_and_to_here_buttons_and_single_sided_subgraph():
    html = page(_investigation_graph())
    res = _run_ui(
        html,
        r"""
        // Single-sided path filter: isolate everything connected to aws-sm:staging/*
        ELEMENTS["path-from"].value = "aws-sm:staging/*";
        ELEMENTS["path-to"].value = "";
        ELEMENTS["path-apply"].dispatch("click");
        const aroundStaging = canvasState();

        // Clear, then pick a node and use "Path from here" and "Path to here" buttons
        ELEMENTS["path-clear"].dispatch("click");
        pick("file:service-a/app.py");
        findButtons(ELEMENTS.side, "Path from here")[0].dispatch("click");
        pick("aws-sm:prod/openai");
        findButtons(ELEMENTS.side, "Path to here")[0].dispatch("click");
        const chained = canvasState();

        console.log(JSON.stringify({ aroundStaging, chained }));
        """,
    )
    assert set(res["aroundStaging"]["nodes"]) == {
        "aws-sm:staging/cache",
        "env:service-a:CACHE_KEY",
        "file:service-a/app.py",
        "file:service-a/other.py",
    }
    assert set(res["chained"]["nodes"]) == {
        "file:service-a/app.py",
        "env:service-a:OPENAI_API_KEY",
        "k8s-secret:service-a:_/api-sec#openai",
        "aws-sm:prod/openai",
    }


def test_path_search_does_not_bounce_through_shared_sinks_and_supports_store_to_provider():
    doc = _investigation_graph()
    # Add a second key in service-a bound to staging that ALSO sends to the same OpenAI operation & provider.
    doc["nodes"].extend(
        [
            {
                "id": "env:service-a:STAGING_OPENAI_KEY",
                "kind": "env",
                "attrs": {"name": "STAGING_OPENAI_KEY", "repository": "service-a"},
            },
            {
                "id": "aws-sm:staging/openai",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "staging/openai"},
            },
        ]
    )
    doc["edges"].extend(
        [
            {
                "src": "env:service-a:STAGING_OPENAI_KEY",
                "dst": "aws-sm:staging/openai",
                "kind": "bound-to",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "env:service-a:STAGING_OPENAI_KEY",
                "dst": "operation:openai:chat.completions.create",
                "kind": "sent-to",
                "attrs": {},
                "evidence": [],
            },
        ]
    )
    html = page(doc)
    res = _run_ui(
        html,
        r"""
        // 1. service-a -> aws-sm:prod/* must NOT pull in STAGING_OPENAI_KEY via shared operation/provider!
        ELEMENTS.search.value = "service-a -> aws-sm:prod/*";
        ELEMENTS.search.dispatch("input");
        const prodSubgraph = canvasState();

        // 2. Picking a hidden node while inline `A -> B` search is active must auto-clear the search filter.
        pick("aws-sm:staging/openai");
        const afterPickHidden = {
          searchValue: ELEMENTS.search.value,
          hasStaging: nodeShapes.has("aws-sm:staging/openai"),
          picked: selectedId,
        };

        // 3. aws-sm:prod/* -> provider:openai MUST reach provider:openai through operation without pulling in staging!
        ELEMENTS["path-from"].value = "aws-sm:prod/*";
        ELEMENTS["path-to"].value = "provider:openai";
        ELEMENTS["path-apply"].dispatch("click");
        const toProvider = canvasState();

        console.log(JSON.stringify({ prodSubgraph, afterPickHidden, toProvider }));
        """,
    )
    assert "env:service-a:STAGING_OPENAI_KEY" not in res["prodSubgraph"]["nodes"]
    assert "aws-sm:staging/openai" not in res["prodSubgraph"]["nodes"]
    assert "aws-sm:prod/openai" in res["prodSubgraph"]["nodes"]

    assert res["afterPickHidden"] == {
        "searchValue": "",
        "hasStaging": True,
        "picked": "aws-sm:staging/openai",
    }

    provider_nodes = set(res["toProvider"]["nodes"])
    assert {
        "aws-sm:prod/openai",
        "k8s-secret:service-a:_/api-sec#openai",
        "env:service-a:OPENAI_API_KEY",
        "operation:openai:chat.completions.create",
        "provider:openai",
    } <= provider_nodes
    assert "env:service-a:STAGING_OPENAI_KEY" not in provider_nodes
    assert "aws-sm:staging/openai" not in provider_nodes


def test_parent_secret_blast_radius_and_clean_plan_parity_edge_cases():
    doc = _investigation_graph()
    probe_ev = [{"file": "aws-secrets.json", "line": 0, "reader": "probe.aws-secrets"}]
    vault_ev = [{"file": "vault-kv.json", "line": 0, "reader": "probe.vault-kv"}]
    doc["nodes"].extend(
        [
            {
                "id": "vault:[secret]prod/openai",
                "kind": "vault",
                "attrs": {"mount": "secret", "key": "prod/openai", "form": "mount-key"},
            },
            {
                "id": "vault:[secret]prod/backup",
                "kind": "vault",
                "attrs": {"mount": "secret", "key": "prod/backup", "form": "mount-key"},
            },
            {
                "id": "vault:[secret]-dash",
                "kind": "vault",
                "attrs": {"mount": "secret", "key": "-dash", "form": "mount-key"},
            },
            {
                "id": "vault-mount:secret",
                "kind": "vault-mount",
                "attrs": {
                    "mount": "secret",
                    "kv_version": "2",
                    "address": "https://vault.example.com:8200",
                    "namespace": "/",
                },
            },
        ]
    )
    doc["edges"].extend(
        [
            # Parent <-> child Vault secret where copy-of lives on the child field
            {
                "src": "vault:[secret]prod/openai#api_key",
                "dst": "vault:[secret]prod/openai",
                "kind": "in-secret",
                "attrs": {},
                "evidence": [],
            },
            # Active AWS copy marked probed so audit treats it as `in use`
            {
                "src": "aws-sm:prod/openai",
                "dst": "aws-store:prod:us-east-1",
                "kind": "in-store",
                "attrs": {},
                "evidence": probe_ev,
            },
            # Duplicate in-store edge on dead secret must still count as 1 store (parity with clean._held_in)
            {
                "src": "aws-sm:prod/dead-secret",
                "dst": "aws-store:prod:us-east-1",
                "kind": "in-store",
                "attrs": {},
                "evidence": probe_ev,
            },
            # Dead parent Vault secret whose child `#api_key` is a copy of the in-use credential
            {
                "src": "vault:[secret]prod/backup",
                "dst": "vault-mount:secret",
                "kind": "in-mount",
                "attrs": {},
                "evidence": vault_ev,
            },
            {
                "src": "vault:[secret]prod/backup#api_key",
                "dst": "credential:openai-prod",
                "kind": "copy-of",
                "attrs": {},
                "evidence": [{"file": "copies.toml", "line": 6}],
            },
            # Leading-dash Vault key must be rejected by _clean_supported (parity with clean._plain)
            {
                "src": "vault:[secret]-dash",
                "dst": "vault-mount:secret",
                "kind": "in-mount",
                "attrs": {},
                "evidence": vault_ev,
            },
        ]
    )
    doc["gaps"].extend(
        [
            {
                "kind": "no-reference-read",
                "node": "vault:[secret]prod/backup",
                "detail": "unused vault backup",
            },
            {
                "kind": "no-reference-read",
                "node": "vault:[secret]-dash",
                "detail": "unused dash key",
            },
        ]
    )

    plans = clean_plans(doc)
    assert plans["aws-sm:prod/dead-secret"]["status"] == "ready"
    assert plans["vault:[secret]prod/backup"]["status"] == "ready"
    assert (
        "--remove-copy 'vault:[secret]prod/backup'" in plans["vault:[secret]prod/backup"]["command"]
    )
    assert plans["vault:[secret]-dash"]["status"] == "no-undo"

    # Rotating parent `vault:[secret]prod/openai` must detect sibling copy `aws-sm:prod/openai` via child `#api_key`
    # AND changing repository filter must clear stale blasting classes cleanly.
    html = page(doc)
    res = _run_ui(
        html,
        r"""
        pick("vault:[secret]prod/openai");
        findButtons(ELEMENTS.side, "Simulate rotate")[0].dispatch("click");
        const parentRotate = canvasState();

        // Filter to service-a -> overview() must clear stale blasting state
        choose(["service-a"]);
        const afterRepoSwitch = canvasState();

        // Now start blast while filtered, click "Show full graph" -> blast must stay active on full graph!
        pick("aws-sm:prod/openai");
        findButtons(ELEMENTS.side, "Simulate rotate")[0].dispatch("click");
        findButtons(ELEMENTS.side, "Show full graph")[0].dispatch("click");
        const afterReveal = canvasState();

        console.log(JSON.stringify({ parentRotate, afterRepoSwitch, afterReveal }));
        """,
    )
    assert "blast-copy" in res["parentRotate"]["nodes"]["aws-sm:prod/openai"]
    assert "blast-hit" in res["parentRotate"]["nodes"]["vault:[secret]prod/openai#api_key"]
    assert "blasting" not in res["afterRepoSwitch"]["svgClasses"]
    assert "blasting" in res["afterReveal"]["svgClasses"]
    assert "blast-copy" in res["afterReveal"]["nodes"]["file:service-b/worker.py"]


def test_diff_overlay_edge_mode_isolation_removed_repo_and_unchanged_banner():
    base = {
        MARKER_KEY: "graph",
        "schema": SCHEMA,
        "files": {"read": 2},
        "repositories": ["repo-keep", "repo-gone"],
        "nodes": [
            {
                "id": "file:repo-keep/a.py",
                "kind": "file",
                "attrs": {"path": "repo-keep/a.py", "repository": "repo-keep"},
            },
            {
                "id": "env:repo-keep:API_KEY",
                "kind": "env",
                "attrs": {"name": "API_KEY", "repository": "repo-keep"},
            },
            {
                "id": "aws-sm:old-secret",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "old-secret"},
            },
            {
                "id": "file:repo-gone/b.py",
                "kind": "file",
                "attrs": {"path": "repo-gone/b.py", "repository": "repo-gone"},
            },
        ],
        "edges": [
            {
                "src": "file:repo-keep/a.py",
                "dst": "env:repo-keep:API_KEY",
                "kind": "reads",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "env:repo-keep:API_KEY",
                "dst": "aws-sm:old-secret",
                "kind": "bound-to",
                "attrs": {},
                "evidence": [],
            },
        ],
        "gaps": [],
    }
    head = {
        MARKER_KEY: "graph",
        "schema": SCHEMA,
        "files": {"read": 1},
        "repositories": ["repo-keep"],
        "nodes": [
            {
                "id": "file:repo-keep/a.py",
                "kind": "file",
                "attrs": {"path": "repo-keep/a.py", "repository": "repo-keep"},
            },
            {
                "id": "env:repo-keep:API_KEY",
                "kind": "env",
                "attrs": {"name": "API_KEY", "repository": "repo-keep"},
            },
            {
                "id": "aws-sm:new-secret",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "new-secret"},
            },
        ],
        "edges": [
            {
                "src": "file:repo-keep/a.py",
                "dst": "env:repo-keep:API_KEY",
                "kind": "reads",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "env:repo-keep:API_KEY",
                "dst": "aws-sm:new-secret",
                "kind": "bound-to",
                "attrs": {},
                "evidence": [],
            },
        ],
        "gaps": [],
    }
    ov = diff_overlay(base, head)
    assert ov["base_repositories"] == ["repo-gone", "repo-keep"]

    html = page(head, base=base)
    res = _run_ui(
        html,
        r"""
        ELEMENTS["diff-mode"].value = "added";
        ELEMENTS["diff-mode"].dispatch("change");
        const addedEdges = canvasState().edges;

        ELEMENTS["diff-mode"].value = "removed";
        ELEMENTS["diff-mode"].dispatch("change");
        const removedEdges = canvasState().edges;

        // Removed repository is recognized in `repositories`
        const hasGoneRepo = repositories.includes("repo-gone");
        console.log(JSON.stringify({ addedEdges, removedEdges, hasGoneRepo }));
        """,
    )
    assert res["hasGoneRepo"] is True
    assert all("diff-removed" not in e["cls"] for e in res["addedEdges"])
    assert all("diff-added" not in e["cls"] for e in res["removedEdges"])

    # Identical graphs display explicit no-change banner
    same_html = page(head, base=head)
    same_res = _run_ui(same_html, "console.log(JSON.stringify(canvasState()));")
    assert "Nothing changed between base and head." in same_res["sideText"]


def test_clean_plans_full_branch_coverage_across_stores_gaps_and_projected():
    # 1. Projected end-state graph returns empty clean plans (parity with clean.plan).
    assert (
        clean_plans({MARKER_KEY: "graph", "projected": True, "nodes": [], "edges": [], "gaps": []})
        == {}
    )

    # 2. Exercise every branch of `_clean_supported` and `clean_plans`:
    # - AWS SM: bad secret_id, 0 stores, 2 stores, valid 1 store
    # - Azure KV: valid secret, bad vault/name, 0 stores, non-secret object_type (certificate)
    # - Vault: KV v1 mount (rejected), non-mount-key form (rejected)
    # - Dead-code blocked entry (`read-not-used` with both `bound-to` and non-`bound-to` edges)
    # - Gap referencing a missing node id, and `bound-not-named` with missing name
    doc = {
        MARKER_KEY: "graph",
        "schema": SCHEMA,
        "files": {"read": 1},
        "repositories": ["."],
        "nodes": [
            {"id": "aws-sm:-bad", "kind": "aws-secretsmanager", "attrs": {"secret_id": "-bad"}},
            {
                "id": "aws-sm:no-store",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "no-store"},
            },
            {
                "id": "aws-sm:two-stores",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "two-stores"},
            },
            {
                "id": "aws-store:s1",
                "kind": "aws-store",
                "attrs": {"profile": "p1", "region": "us-east-1", "account": "123456789012"},
            },
            {
                "id": "aws-store:s2",
                "kind": "aws-store",
                "attrs": {"profile": "p2", "region": "us-west-2", "account": "123456789012"},
            },
            {
                "id": "azure-kv:myvault/good-sec",
                "kind": "azure-keyvault",
                "attrs": {"vault": "myvault", "name": "good-sec", "object_type": "secret"},
            },
            {
                "id": "azure-kv:myvault/-bad",
                "kind": "azure-keyvault",
                "attrs": {"vault": "myvault", "name": "-bad", "object_type": "secret"},
            },
            {
                "id": "azure-kv:myvault/no-sub",
                "kind": "azure-keyvault",
                "attrs": {"vault": "myvault", "name": "no-sub", "object_type": "secret"},
            },
            {
                "id": "azure-kv:myvault/cert",
                "kind": "azure-keyvault",
                "attrs": {"vault": "myvault", "name": "cert", "object_type": "certificate"},
            },
            {
                "id": "azure-vault:myvault",
                "kind": "azure-vault",
                "attrs": {"subscription": "00000000-0000-0000-0000-000000000001"},
            },
            {
                "id": "vault:[v1]app/k",
                "kind": "vault",
                "attrs": {"mount": "v1", "key": "app/k", "form": "mount-key"},
            },
            {
                "id": "vault-mount:v1",
                "kind": "vault-mount",
                "attrs": {
                    "mount": "v1",
                    "kv_version": "1",
                    "address": "https://vault.example.com:8200",
                    "namespace": "/",
                },
            },
            {"id": "vault:raw/path", "kind": "vault", "attrs": {"form": "raw"}},
            {"id": "env:.:DEAD_REF", "kind": "env", "attrs": {"name": "DEAD_REF"}},
            {
                "id": "aws-sm:blocked-by-dead-code",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "blocked-by-dead-code"},
            },
            {"id": "provider:openai", "kind": "provider", "attrs": {"name": "openai"}},
        ],
        "edges": [
            {
                "src": "aws-sm:two-stores",
                "dst": "aws-store:s1",
                "kind": "in-store",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "aws-sm:two-stores",
                "dst": "aws-store:s2",
                "kind": "in-store",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "azure-kv:myvault/good-sec",
                "dst": "azure-vault:myvault",
                "kind": "in-store",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "vault:[v1]app/k",
                "dst": "vault-mount:v1",
                "kind": "in-mount",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "env:.:DEAD_REF",
                "dst": "aws-sm:blocked-by-dead-code",
                "kind": "bound-to",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "env:.:DEAD_REF",
                "dst": "provider:openai",
                "kind": "sent-to",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "aws-sm:blocked-by-dead-code",
                "dst": "aws-store:s1",
                "kind": "in-store",
                "attrs": {},
                "evidence": [],
            },
        ],
        "gaps": [
            {"kind": "no-reference-read", "node": "aws-sm:-bad", "detail": "d"},
            {"kind": "no-reference-read", "node": "aws-sm:no-store", "detail": "d"},
            {"kind": "no-reference-read", "node": "aws-sm:two-stores", "detail": "d"},
            {"kind": "no-reference-read", "node": "azure-kv:myvault/good-sec", "detail": "d"},
            {"kind": "no-reference-read", "node": "azure-kv:myvault/-bad", "detail": "d"},
            {"kind": "no-reference-read", "node": "azure-kv:myvault/no-sub", "detail": "d"},
            {"kind": "no-reference-read", "node": "azure-kv:myvault/cert", "detail": "d"},
            {"kind": "no-reference-read", "node": "vault:[v1]app/k", "detail": "d"},
            {"kind": "no-reference-read", "node": "vault:raw/path", "detail": "d"},
            {"kind": "no-reference-read", "node": "aws-sm:blocked-by-dead-code", "detail": "d"},
            {"kind": "no-reference-read", "node": "aws-sm:missing-node", "detail": "d"},
            {"kind": "read-not-used", "node": "env:.:DEAD_REF", "detail": "dead code"},
            {
                "kind": "bound-not-named",
                "node": "aws-sm:no-store",
                "name": "",
                "detail": "empty name",
            },
        ],
    }

    plans = clean_plans(doc)
    assert plans["azure-kv:myvault/good-sec"]["status"] == "ready"
    assert plans["azure-kv:myvault/good-sec"]["command"] == (
        "keylineage clean plan <SOURCE> --entry azure-kv:myvault/good-sec --out clean-plan.json"
    )
    assert plans["aws-sm:blocked-by-dead-code"]["status"] == "blocked"
    assert "aws-sm:missing-node" not in plans
    for rejected in (
        "aws-sm:-bad",
        "aws-sm:no-store",
        "aws-sm:two-stores",
        "azure-kv:myvault/-bad",
        "azure-kv:myvault/no-sub",
        "azure-kv:myvault/cert",
        "vault:[v1]app/k",
        "vault:raw/path",
    ):
        assert plans[rejected]["status"] == "no-undo", rejected
    assert "bindings" not in plans["aws-sm:no-store"]


def test_diff_overlay_schema_mismatch_and_empty_finding_node():
    old = {
        MARKER_KEY: "graph",
        "schema": "1.2",
        "files": {"read": 1},
        "nodes": [{"id": "env:.:A", "kind": "env", "attrs": {"name": "A"}}],
        "edges": [],
        "gaps": [
            {"kind": "no-binding-read", "node": "env:.:A", "detail": "resolved"},
            {"kind": "no-binding-read", "node": "", "detail": "nodeless"},
        ],
    }
    new = {
        MARKER_KEY: "graph",
        "schema": "1.9",
        "files": {"read": 2},
        "nodes": [{"id": "env:.:A", "kind": "env", "attrs": {"name": "A"}}],
        "edges": [],
        "gaps": [],
    }
    ov = diff_overlay(old, new)
    assert (
        "Base graph schema 1.2 differs from head graph schema 1.9"
        in ov["summary"]["schema_mismatch"]
    )
    assert len(ov["closed_findings"]) == 2
    assert "" not in ov["changed_nodes"]
    assert "env:.:A" in ov["changed_nodes"]

    # Exercise diff banner buttons, schema mismatch, resolved findings, changed-in-diff tag,
    # removed-node command caveat, and empty-diff-filter state in the embedded browser script.
    html = page(new, base=old)
    res = _run_ui(
        html,
        r"""
        const initialSide = ELEMENTS.side.textContent;
        // Click "Removed" button inside the Diff overlay banner -> 0 removed nodes -> empty diff filter message
        findButtons(ELEMENTS.side, "Removed")[0].dispatch("click");
        const emptyRemovedText = ELEMENTS.canvas.textContent;
        // Click "All" button, then pick `env:.:A` (changed in diff with resolved finding)
        findButtons(ELEMENTS.side, "All")[0].dispatch("click");
        pick("env:.:A");
        const pickedChangedSide = ELEMENTS.side.textContent;
        console.log(JSON.stringify({ initialSide, emptyRemovedText, pickedChangedSide }));
        """,
    )
    assert "Base graph schema 1.2 differs" in res["initialSide"]
    assert "Resolved findings (2)" in res["initialSide"]
    assert "No nodes match the active diff filter." in res["emptyRemovedText"]
    assert "changed in diff" in res["pickedChangedSide"]
    assert "Diff findings" in res["pickedChangedSide"]


def test_ui_js_edge_branches_blast_credential_nomad_shell_quote_and_escape():
    doc = _investigation_graph()
    doc["nodes"].extend(
        [
            {
                "id": "nomad-task:.:job/grp/t",
                "kind": "nomad-task",
                "attrs": {"job": "job", "group": "grp", "task": "t"},
            },
            {"id": "runtime-reader:svc", "kind": "runtime-reader", "attrs": {"name": "svc"}},
            {
                "id": "endpoint:POST /internal",
                "kind": "endpoint",
                "attrs": {"method": "POST", "host": "internal", "path": "/internal"},
            },
            {
                "id": "route:service-b:POST:/internal",
                "kind": "route",
                "attrs": {"method": "POST", "path": "/internal", "repository": "service-b"},
            },
            {
                "id": "aws-sm:prod/blocked-ref",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "prod/blocked-ref"},
            },
            {
                "id": "env:service-a:DEAD_ENV",
                "kind": "env",
                "attrs": {"name": "DEAD_ENV", "repository": "service-a"},
            },
            {
                "id": "env:service-b:UNVERIFIED_OPENAI",
                "kind": "env",
                "attrs": {"name": "UNVERIFIED_OPENAI", "repository": "service-b"},
            },
        ]
    )
    doc["edges"].extend(
        [
            {
                "src": "nomad-task:.:job/grp/t",
                "dst": "env:service-a:OPENAI_API_KEY",
                "kind": "reads",
                "attrs": {"binding": "one-of-several", "where": "nomad.hcl"},
                "evidence": [],
            },
            {
                "src": "runtime-reader:svc",
                "dst": "aws-sm:prod/openai",
                "kind": "read-at-runtime",
                "attrs": {},
                "evidence": [],
            },
            # Cross-service served-by bridge between service-a and service-b
            {
                "src": "file:service-a/app.py",
                "dst": "endpoint:POST /internal",
                "kind": "calls",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "endpoint:POST /internal",
                "dst": "route:service-b:POST:/internal",
                "kind": "served-by",
                "attrs": {},
                "evidence": [],
            },
            # Blocked clean plan node
            {
                "src": "env:service-a:DEAD_ENV",
                "dst": "aws-sm:prod/blocked-ref",
                "kind": "bound-to",
                "attrs": {},
                "evidence": [],
            },
        ]
    )
    doc["gaps"].extend(
        [
            {"kind": "no-reference-read", "node": "aws-sm:prod/blocked-ref", "detail": "unused"},
            {"kind": "read-not-used", "node": "env:service-a:DEAD_ENV", "detail": "dead code"},
        ]
    )

    html = page(doc)
    res = _run_ui(
        html,
        r"""
        // 1. shellQuote edge cases (empty string, single quote, spaces, safe)
        const quotes = {
          empty: shellQuote(""),
          single: shellQuote("a'b"),
          space: shellQuote("a b"),
          safe: shellQuote("aws-sm:prod/openai"),
        };

        // 2. matchesPattern `?` glob + single-sided `to` only + zero-match single-sided + Enter key
        const qMatch = matchesPattern(byId.get("aws-sm:prod/openai"), "aws-sm:prod/opena?");
        ELEMENTS["path-from"].value = "";
        ELEMENTS["path-to"].value = "aws-sm:staging/*";
        ELEMENTS["path-to"].dispatch("keydown", { key: "Enter", preventDefault() {} });
        const toOnlyNodes = [...nodeShapes.keys()];

        ELEMENTS["path-from"].value = "does-not-exist-xyz";
        ELEMENTS["path-to"].value = "";
        ELEMENTS["path-apply"].dispatch("click");
        const noMatchText = ELEMENTS.canvas.textContent;
        findButtons(ELEMENTS.canvas, "Clear path filter")[0].dispatch("click");

        // 3. Cross-service path via served-by endpoint + container endpoint + 0-hop self match
        ELEMENTS["path-from"].value = "file:service-a/app.py";
        ELEMENTS["path-to"].value = "route:service-b:POST:/internal";
        ELEMENTS["path-apply"].dispatch("click");
        const crossService = [...nodeShapes.keys()];

        ELEMENTS["path-from"].value = "aws-sm:prod/dead-secret";
        ELEMENTS["path-to"].value = "aws-store:*";
        ELEMENTS["path-apply"].dispatch("click");
        const toContainer = [...nodeShapes.keys()];

        ELEMENTS["path-from"].value = "aws-sm:prod/openai";
        ELEMENTS["path-to"].value = "aws-sm:prod/openai";
        ELEMENTS["path-apply"].dispatch("click");
        const selfMatch = [...nodeShapes.keys()];
        ELEMENTS["path-clear"].dispatch("click");

        // 4. Blast radius on credential node, file node, nomad-task node, plus toggle-off & Escape key
        pick("credential:openai-prod");
        findButtons(ELEMENTS.side, "Simulate rotate")[0].dispatch("click");
        const credBlast = canvasState();
        // Clicking Simulate rotate again toggles blast OFF
        findButtons(ELEMENTS.side, "Simulate rotate")[0].dispatch("click");
        const toggledOff = svg.classList.contains("blasting");

        pick("aws-sm:prod/openai");
        findButtons(ELEMENTS.side, "Simulate delete")[0].dispatch("click");
        const openaiDeleteSide = ELEMENTS.side.textContent;
        // Escape key exits blast & clears selection
        for (const fn of docListeners.keydown || []) fn({ key: "Escape" });
        const afterEsc = { selectedId, blasting: svg.classList.contains("blasting") };

        pick("file:service-a/app.py");
        findButtons(ELEMENTS.side, "Simulate delete")[0].dispatch("click");
        const fileBlastNodes = Object.keys(canvasState().nodes).filter((id) => canvasState().nodes[id].includes("blast-hit"));

        // 5. Blocked clean plan renders unavailable message + clipboard fallback when clipboard is null
        pick("aws-sm:prod/blocked-ref");
        const blockedSide = ELEMENTS.side.textContent;
        Object.defineProperty(globalThis, "navigator", { value: {}, configurable: true });
        const copyBtn = findButtons(ELEMENTS.side, "Copy")[0];
        copyBtn.dispatch("click");
        const fallbackLabel = copyBtn.textContent;

        console.log(JSON.stringify({
          quotes, qMatch, toOnlyNodes, noMatchText, crossService, toContainer, selfMatch,
          credBlastNodes: credBlast.nodes, toggledOff, openaiDeleteSide, afterEsc, fileBlastNodes,
          blockedSide, fallbackLabel,
        }));
        """,
    )
    assert res["quotes"] == {
        "empty": "''",
        "single": "'a'\\''b'",
        "space": "'a b'",
        "safe": "aws-sm:prod/openai",
    }
    assert res["qMatch"] is True
    assert "aws-sm:staging/cache" in res["toOnlyNodes"]
    assert 'No nodes matched "does-not-exist-xyz".' in res["noMatchText"]
    assert set(res["crossService"]) == {
        "file:service-a/app.py",
        "endpoint:POST /internal",
        "route:service-b:POST:/internal",
    }
    assert set(res["toContainer"]) == {"aws-sm:prod/dead-secret", "aws-store:prod:us-east-1"}
    assert res["selfMatch"] == ["aws-sm:prod/openai"]
    assert "blast-hit" in res["credBlastNodes"]["aws-sm:prod/openai"]
    assert "blast-hit" in res["credBlastNodes"]["vault:[secret]prod/openai#api_key"]
    assert res["toggledOff"] is False
    assert "Runtime readers (1)" in res["openaiDeleteSide"]
    assert "Workloads & tasks (2)" in res["openaiDeleteSide"]
    assert "has fallback binding: nomad.hcl" in res["openaiDeleteSide"]
    assert res["afterEsc"] == {"selectedId": "", "blasting": False}
    assert "endpoint:POST /internal" in res["fileBlastNodes"]
    assert "Clean plan unavailable:" in res["blockedSide"]
    assert res["fallbackLabel"] == "Select it and copy"


def test_simulate_delete_and_rotate_cover_sinks_containers_and_parent_fields():
    """Simulating delete/rotate on a provider, store container, or secret field propagates real consumers."""
    doc = _investigation_graph()
    # Add a whole-secret mount on a K8s Secret whose child key is simulated,
    # and an AWS SM secret with an unused field alongside a used sibling field.
    doc["nodes"].extend(
        [
            {
                "id": "k8s-secret:service-a:_/whole-sec",
                "kind": "k8s-secret",
                "attrs": {"name": "whole-sec", "unit": "service-a"},
            },
            {
                "id": "k8s-secret:service-a:_/whole-sec#TOKEN",
                "kind": "k8s-secret",
                "attrs": {"name": "whole-sec", "key": "TOKEN", "unit": "service-a"},
            },
            {
                "id": "workload:service-a:Deployment/mounter",
                "kind": "workload",
                "attrs": {"workload_kind": "Deployment", "name": "mounter", "unit": "service-a"},
            },
            {
                "id": "aws-sm:prod/db",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "prod/db"},
            },
            {
                "id": "aws-sm:prod/db#password",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "prod/db", "field": "password"},
            },
            {
                "id": "aws-sm:prod/db#unused_field",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "prod/db", "field": "unused_field"},
            },
            {
                "id": "env:service-a:DB_PASS",
                "kind": "env",
                "attrs": {"name": "DB_PASS", "repository": "service-a"},
            },
        ]
    )
    doc["edges"].extend(
        [
            {
                "src": "aws-sm:prod/openai",
                "dst": "aws-store:prod:us-east-1",
                "kind": "in-store",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "k8s-secret:service-a:_/whole-sec#TOKEN",
                "dst": "k8s-secret:service-a:_/whole-sec",
                "kind": "part-of",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "workload:service-a:Deployment/mounter",
                "dst": "k8s-secret:service-a:_/whole-sec",
                "kind": "env-from",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "aws-sm:prod/db#password",
                "dst": "aws-sm:prod/db",
                "kind": "in-secret",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "aws-sm:prod/db#unused_field",
                "dst": "aws-sm:prod/db",
                "kind": "in-secret",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "env:service-a:DB_PASS",
                "dst": "aws-sm:prod/db#password",
                "kind": "bound-to",
                "attrs": {},
                "evidence": [],
            },
        ]
    )
    res = _run_ui(
        page(doc),
        r"""
        const cardClasses = () => {
          const divs = ELEMENTS.side.querySelectorAll("div");
          const card = divs.find((d) => d.classList.contains("blast-card"));
          return card ? card.classList.toArray() : [];
        };

        // 1. Provider sink: Simulate delete must hit operation, env key, route, and file — NEVER safe!
        pick("provider:openai");
        findButtons(ELEMENTS.side, "Simulate delete")[0].dispatch("click");
        const provDel = { state: canvasState(), card: cardClasses() };

        // 2. Store container: Simulate delete on aws-store must hit secrets inside and their consumers!
        pick("aws-store:prod:us-east-1");
        findButtons(ELEMENTS.side, "Simulate delete")[0].dispatch("click");
        const storeDel = { state: canvasState(), card: cardClasses() };

        // 3. K8s Secret child key whose whole parent is mounted via env-from
        pick("k8s-secret:service-a:_/whole-sec#TOKEN");
        findButtons(ELEMENTS.side, "Simulate delete")[0].dispatch("click");
        const k8sChildDel = { state: canvasState(), card: cardClasses() };

        // 4. AWS SM unused field: Simulate rotate writes whole secret, hitting sibling field #password & DB_PASS!
        pick("aws-sm:prod/db#unused_field");
        findButtons(ELEMENTS.side, "Simulate rotate")[0].dispatch("click");
        const fieldRot = { state: canvasState(), card: cardClasses() };

        // 5. Non-rotatable node (file): Simulate rotate button is hidden, Simulate delete is NOT safe.
        pick("file:service-a/other.py");
        const fileRotBtns = findButtons(ELEMENTS.side, "Simulate rotate").length;
        findButtons(ELEMENTS.side, "Simulate delete")[0].dispatch("click");
        const fileDel = { sideText: ELEMENTS.side.textContent, card: cardClasses() };

        console.log(JSON.stringify({ provDel, storeDel, k8sChildDel, fieldRot, fileRotBtns, fileDel }));
        """,
    )
    assert "safe" not in res["provDel"]["card"]
    for nid in (
        "operation:openai:chat.completions.create",
        "env:service-a:OPENAI_API_KEY",
        "file:service-a/app.py",
        "route:service-a:POST:/pay",
    ):
        assert "blast-hit" in res["provDel"]["state"]["nodes"][nid], nid

    assert "safe" not in res["storeDel"]["card"]
    assert "blast-hit" in res["storeDel"]["state"]["nodes"]["aws-sm:prod/openai"]
    assert "blast-hit" in res["storeDel"]["state"]["nodes"]["file:service-a/app.py"]

    assert "safe" not in res["k8sChildDel"]["card"]
    assert (
        "blast-hit" in res["k8sChildDel"]["state"]["nodes"]["workload:service-a:Deployment/mounter"]
    )

    assert "safe" not in res["fieldRot"]["card"]
    assert "blast-hit" in res["fieldRot"]["state"]["nodes"]["aws-sm:prod/db#password"]
    assert "blast-hit" in res["fieldRot"]["state"]["nodes"]["env:service-a:DB_PASS"]

    assert res["fileRotBtns"] == 0
    assert "safe" not in res["fileDel"]["card"]
    assert "caution" in res["fileDel"]["card"]


def test_simulate_delete_and_rotate_refuse_safe_green_when_blockers_or_blind_spots_exist():
    """Simulate delete and rotate never flash safe/green when risks, blind spots, or rotation apply."""
    doc = _investigation_graph()
    # Add:
    # - dead AWS secret WITH accessed_at runtime retrieval
    # - dead Databricks secret (no-undo, no runtime logs)
    # - dead AWS secret with sibling copy in use
    # - dead AWS secret with file-not-read gap
    # - Terraform-managed secret (refused by rotate guard) + pinned version read
    doc["nodes"].extend(
        [
            {
                "id": "aws-sm:prod/accessed-dead",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "prod/accessed-dead"},
            },
            {
                "id": "databricks:team/dead-dbx",
                "kind": "databricks",
                "attrs": {"scope": "team", "key": "dead-dbx"},
            },
            {
                "id": "databricks-scope:ws/team",
                "kind": "databricks-scope",
                "attrs": {"workspace": "ws", "scope": "team", "outcome": "readable"},
            },
            {
                "id": "aws-sm:prod/copy-dead",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "prod/copy-dead"},
            },
            {
                "id": "aws-sm:prod/unread-dead",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "prod/unread-dead"},
            },
            {
                "id": "aws-ssm:/prod/tf-managed",
                "kind": "aws-ssm",
                "attrs": {"name": "/prod/tf-managed"},
            },
            {
                "id": "file:service-a/main.tf",
                "kind": "file",
                "attrs": {"path": "service-a/main.tf", "repository": "service-a"},
            },
        ]
    )
    doc["edges"].extend(
        [
            {
                "src": "aws-sm:prod/accessed-dead",
                "dst": "aws-store:prod:us-east-1",
                "kind": "in-store",
                "attrs": {"accessed_at": "2026-12-10T00:00:00Z"},
                "evidence": [],
            },
            {
                "src": "databricks:team/dead-dbx",
                "dst": "databricks-scope:ws/team",
                "kind": "in-scope",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "aws-sm:prod/copy-dead",
                "dst": "aws-store:prod:us-east-1",
                "kind": "in-store",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "aws-sm:prod/copy-dead",
                "dst": "credential:openai-prod",
                "kind": "copy-of",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "aws-sm:prod/unread-dead",
                "dst": "aws-store:prod:us-east-1",
                "kind": "in-store",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "file:service-a/main.tf",
                "dst": "aws-ssm:/prod/tf-managed",
                "kind": "manages",
                "attrs": {},
                "evidence": [
                    {
                        "file": "service-a/main.tf",
                        "line": 5,
                        "reader": "terraform.resource",
                        "text": "resource aws_ssm_parameter.key",
                    }
                ],
            },
            {
                "src": "env:service-a:CACHE_KEY",
                "dst": "aws-ssm:/prod/tf-managed",
                "kind": "bound-to",
                "attrs": {"version": "3"},
                "evidence": [],
            },
        ]
    )
    doc["gaps"].extend(
        [
            {"kind": "no-reference-read", "node": "aws-sm:prod/accessed-dead", "detail": "unused"},
            {"kind": "no-reference-read", "node": "databricks:team/dead-dbx", "detail": "unused"},
            {"kind": "no-reference-read", "node": "aws-sm:prod/copy-dead", "detail": "unused"},
            {
                "kind": "file-not-read",
                "was": "no-reference-read",
                "node": "aws-sm:prod/unread-dead",
                "detail": "a file was not read",
            },
        ]
    )
    doc["unresolved"] = [
        {"file": "service-a/app.py", "line": 99, "text": "os.environ[k]", "reason": "dynamic key"}
    ]
    res = _run_ui(
        page(doc),
        r"""
        const sim = (id, btnText) => {
          pick(id);
          findButtons(ELEMENTS.side, btnText)[0].dispatch("click");
          const card = ELEMENTS.side.querySelectorAll("div").find((d) => d.classList.contains("blast-card"));
          return { card: card ? card.classList.toArray() : [], text: card ? card.textContent : "" };
        };
        const out = {
          deadDelWithUnresolved: sim("aws-sm:prod/dead-secret", "Simulate delete"),
          deadRot: sim("aws-sm:prod/dead-secret", "Simulate rotate"),
          accessedDel: sim("aws-sm:prod/accessed-dead", "Simulate delete"),
          dbxDel: sim("databricks:team/dead-dbx", "Simulate delete"),
          copyDel: sim("aws-sm:prod/copy-dead", "Simulate delete"),
          unreadDel: sim("aws-sm:prod/unread-dead", "Simulate delete"),
          tfRot: sim("aws-ssm:/prod/tf-managed", "Simulate rotate"),
        };
        console.log(JSON.stringify(out));
        """,
    )
    # Even the dead AWS secret is NOT marked green/safe when unresolved dynamic refs exist in the graph!
    assert "safe" not in res["deadDelWithUnresolved"]["card"]
    assert "caution" in res["deadDelWithUnresolved"]["card"]
    assert "unresolved dynamic reference" in res["deadDelWithUnresolved"]["text"]

    # Simulate rotate is NEVER safe/green and never says "before deleting"
    assert "safe" not in res["deadRot"]["card"]
    assert "caution" in res["deadRot"]["card"]
    assert "before deleting" not in res["deadRot"]["text"]
    assert "rotating may still affect unscanned consumers" in res["deadRot"]["text"]

    # Runtime retrieval recorded on in-store edge blocks safe delete
    assert "safe" not in res["accessedDel"]["card"]
    assert "2026-12-10T00:00:00Z" in res["accessedDel"]["text"]

    # Irreversible store (Databricks) + no runtime logs blocks safe delete
    assert "safe" not in res["dbxDel"]["card"]
    assert "no recoverable delete" in res["dbxDel"]["text"]
    assert "No runtime audit logs" in res["dbxDel"]["text"]

    # Sibling copy in use blocks safe delete
    assert "safe" not in res["copyDel"]["card"]
    assert "Another copy of this credential exists" in res["copyDel"]["text"]

    # file-not-read gap blocks safe delete
    assert "safe" not in res["unreadDel"]["card"]
    assert "file-not-read" in res["unreadDel"]["text"]

    # Terraform-managed + pinned version shows blockers on rotate
    assert "safe" not in res["tfRot"]["card"]
    assert "terraform apply" in res["tfRot"]["text"]
    assert "specific version" in res["tfRot"]["text"]


def test_blast_radius_scopes_runtime_logs_expands_container_fields_and_survives_prototype_keys():
    """Runtime logs apply only to their store kind, containers expand #fields, and prototype-key IDs never crash."""
    doc = _investigation_graph()
    doc["nodes"].extend(
        [
            {
                "id": "runtime-reader:vault-app",
                "kind": "runtime-reader",
                "attrs": {"name": "vault-app"},
            },
            {
                "id": "databricks:team/dead-dbx",
                "kind": "databricks",
                "attrs": {"scope": "team", "key": "dead-dbx"},
            },
            {
                "id": "databricks-scope:ws/team",
                "kind": "databricks-scope",
                "attrs": {"workspace": "ws", "scope": "team", "outcome": "readable"},
            },
            # Secret inside aws-store whose `#token` field has no explicit `in-secret` edge
            {
                "id": "aws-sm:prod/nested",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "prod/nested"},
            },
            {
                "id": "aws-sm:prod/nested#token",
                "kind": "aws-secretsmanager",
                "attrs": {"secret_id": "prod/nested", "field": "token"},
            },
            {
                "id": "env:service-a:NESTED_TOKEN",
                "kind": "env",
                "attrs": {"name": "NESTED_TOKEN", "repository": "service-a"},
            },
            # Hostile prototype-property node IDs & XSS-like gap text
            {
                "id": "toString",
                "kind": "vault",
                "attrs": {},
            },
            {
                "id": "constructor",
                "kind": "vault",
                "attrs": {},
            },
        ]
    )
    doc["edges"].extend(
        [
            {
                "src": "runtime-reader:vault-app",
                "dst": "vault:[secret]prod/openai#api_key",
                "kind": "read-at-runtime",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "databricks:team/dead-dbx",
                "dst": "databricks-scope:ws/team",
                "kind": "in-scope",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "aws-sm:prod/nested",
                "dst": "aws-store:prod:us-east-1",
                "kind": "in-store",
                "attrs": {},
                "evidence": [],
            },
            {
                "src": "env:service-a:NESTED_TOKEN",
                "dst": "aws-sm:prod/nested#token",
                "kind": "bound-to",
                "attrs": {},
                "evidence": [],
            },
        ]
    )
    doc["gaps"].extend(
        [
            {"kind": "no-reference-read", "node": "databricks:team/dead-dbx", "detail": "unused"},
            {
                "kind": "file-not-read",
                "node": "toString",
                "detail": "<img src=x onerror=alert(1)>",
            },
        ]
    )
    res = _run_ui(
        page(doc),
        r"""
        const sim = (id, btnText) => {
          pick(id);
          findButtons(ELEMENTS.side, btnText)[0].dispatch("click");
          const card = ELEMENTS.side.querySelectorAll("div").find((d) => d.classList.contains("blast-card"));
          return {
            card: card ? card.classList.toArray() : [],
            text: card ? card.textContent : "",
            nodes: canvasState().nodes,
          };
        };
        const out = {
          dbxDel: sim("databricks:team/dead-dbx", "Simulate delete"),
          storeDel: sim("aws-store:prod:us-east-1", "Simulate delete"),
          protoDel: sim("toString", "Simulate delete"),
          protoRot: sim("constructor", "Simulate rotate"),
        };
        console.log(JSON.stringify(out));
        """,
    )
    # Vault runtime-reader must NOT satisfy runtime-log coverage for a Databricks entry.
    assert "safe" not in res["dbxDel"]["card"]
    assert "No runtime audit logs or CloudTrail reads for this store" in res["dbxDel"]["text"]

    # Deleting aws-store expands `#token` child of `aws-sm:prod/nested` even without an `in-secret` edge.
    assert "blast-hit" in res["storeDel"]["nodes"]["aws-sm:prod/nested#token"]
    assert "blast-hit" in res["storeDel"]["nodes"]["env:service-a:NESTED_TOKEN"]

    # Prototype-property node IDs never throw and preserve gap detail as plain text.
    assert "safe" not in res["protoDel"]["card"]
    assert "<img src=x onerror=alert(1)>" in res["protoDel"]["text"]
    assert "safe" not in res["protoRot"]["card"]
    assert "No automated rotation recipe" in res["protoRot"]["text"]
