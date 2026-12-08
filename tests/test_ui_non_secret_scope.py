"""Dynamic repository scoping and Config-in-secrets distinction for the UI non-secrets toggle."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from conftest import write_tree

from keylineage.audit import _NOT_HELD, _STORE_NON_SECRET_KINDS
from keylineage.scan import scan
from keylineage.ui import _TEMPLATE, page

_GRAPH_JSON_RE = re.compile(r'<script id="graph" type="application/json">(.*?)</script>', re.DOTALL)
_MAIN_SCRIPT_RE = re.compile(r"<script>\n(.*?)\n</script>", re.DOTALL)


# Minimal DOM stub for running the page's full browser script directly in Node.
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
reg("details", "repositories", true);
reg("summary", "chosen");
reg("button", "compare-all");
reg("button", "clear-repos");
reg("fieldset", "repository-list");
reg("select", "naming", true);
reg("input", "search");
reg("div", "canvas");
reg("aside", "side");
const graphEl = reg("script", "graph");
graphEl.textContent = __GRAPH_JSON__;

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

function snapshot() {
  const canvasNodes = {};
  for (const [id, shape] of nodeShapes.entries()) {
    canvasNodes[id] = shape.classList.toArray();
  }
  const tags = [];
  const collectTags = (el) => {
    for (const child of el.children) {
      if (child.nodeType === 1) {
        if (child.classList.contains("tag")) {
          tags.push({ cls: child.classList.toArray(), text: child.textContent });
        }
        collectTags(child);
      }
    }
  };
  collectTags(ELEMENTS.side);
  return {
    chosen: [...chosen],
    current,
    onlyShared,
    showNonSecrets,
    showConfigInSecrets,
    nonSecretHidden: ELEMENTS["non-secret-wrap"].hidden,
    nonSecretLabel: ELEMENTS["non-secret-label"].textContent,
    nonSecretChecked: ELEMENTS["show-non-secrets"].checked,
    configHidden: ELEMENTS["config-in-secrets-wrap"].hidden,
    configLabel: ELEMENTS["config-in-secrets-label"].textContent,
    configChecked: ELEMENTS["show-config-in-secrets"].checked,
    configDisabled: ELEMENTS["show-config-in-secrets"].disabled,
    canvasNodes,
    sideText: ELEMENTS.side.textContent,
    tags,
  };
}
"""


def _run_page_script(html_text: str, scenario_js: str, override_data: dict | None = None) -> dict:
    """Execute the full embedded UI script from `html_text` inside Node with `scenario_js`."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    (graph_json,) = _GRAPH_JSON_RE.findall(html_text)
    (main_script,) = _MAIN_SCRIPT_RE.findall(html_text)
    payload_str = json.dumps(override_data) if override_data is not None else graph_json
    harness = _DOM_HARNESS.replace("__GRAPH_JSON__", json.dumps(payload_str))
    program = f"{harness}\n{main_script}\n{scenario_js}\n"
    done = subprocess.run([node, "-"], input=program, capture_output=True, text=True)
    assert done.returncode == 0, f"node failed ({done.returncode}):\n{done.stderr}"
    return json.loads(done.stdout)


def _three_repo_document(tmp_path: Path) -> dict:
    """Workspace with:
    - `repo-both`: real secrets + store-backed config in secrets (GH Actions + K8s + AWS SM) + plain env reads + orphaned setter
    - `repo-plain`: real secret + plain unbound env reads only (0 config in secrets)
    - `repo-clean`: real secret only (0 non-secrets)
    """
    workflow = """name: ci
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      DOCKER_USERNAME: ${{ secrets.DOCKER_USERNAME }}
      API_TOKEN: ${{ secrets.API_TOKEN }}
    steps:
      - run: echo "$DOCKER_USERNAME $API_TOKEN"
"""
    deploy = """apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata:
  name: aws
spec:
  provider:
    aws:
      service: SecretsManager
      region: us-east-1
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: app
spec:
  secretStoreRef:
    name: aws
    kind: SecretStore
  target:
    name: app-secrets
  data:
    - secretKey: OKTA_DOMAIN
      remoteRef:
        key: prod/app
        property: OKTA_DOMAIN
    - secretKey: DB_PASSWORD
      remoteRef:
        key: prod/app
        property: DB_PASSWORD
---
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
            - name: OKTA_DOMAIN
              valueFrom:
                secretKeyRef:
                  name: app-secrets
                  key: OKTA_DOMAIN
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: app-secrets
                  key: DB_PASSWORD
"""
    root = write_tree(
        tmp_path,
        {
            "repo-both/.git/HEAD": "ref: refs/heads/main\n",
            "repo-both/.github/workflows/ci.yml": workflow,
            "repo-both/deploy.yaml": deploy,
            "repo-both/Dockerfile": "FROM python:3.12\nENV LOG_LEVEL=info\n",
            "repo-both/app.py": (
                "import os\n"
                "def run():\n"
                '    return os.environ["OKTA_DOMAIN"] + os.environ["DB_PASSWORD"]'
                ' + os.environ["LOG_LEVEL"] + os.environ["FEATURE_FLAG"]\n'
            ),
            "repo-plain/.git/HEAD": "ref: refs/heads/main\n",
            "repo-plain/app.py": (
                "import os\n"
                "def run():\n"
                '    return os.environ["SERVICE_API_KEY"]'
                ' + os.environ["APP_PORT"] + os.environ["SMOKE_TIMEOUT"]\n'
            ),
            "repo-clean/.git/HEAD": "ref: refs/heads/main\n",
            "repo-clean/app.py": (
                'import os\ndef run():\n    return os.environ["STRIPE_API_KEY"]\n'
            ),
        },
    )
    return scan(root)


def test_store_non_secret_kinds_parity_with_audit():
    start = _TEMPLATE.index("const STORE_NON_SECRET_KINDS = new Set([")
    end = _TEMPLATE.index("]);", start)
    kinds = set(re.findall(r'"([^"]+)"', _TEMPLATE[start:end]))
    assert kinds == set(_STORE_NON_SECRET_KINDS)

    nh_start = _TEMPLATE.index("const NOT_HELD_GAPS = new Set([")
    nh_end = _TEMPLATE.index("]);", nh_start)
    not_held = set(re.findall(r'"([^"]+)"', _TEMPLATE[nh_start:nh_end]))
    assert not_held == set(_NOT_HELD)


def test_dynamic_scoping_across_all_repos_single_repo_and_zero_non_secret_repo(tmp_path: Path):
    html_text = page(_three_repo_document(tmp_path))
    scenario = """
const out = {};
out.all = snapshot();
choose(["repo-both"]);
out.both = snapshot();
choose(["repo-plain"]);
out.plain = snapshot();
choose(["repo-clean"]);
out.clean = snapshot();
choose([]);
out.backToAll = snapshot();
console.log(JSON.stringify(out));
"""
    res = _run_page_script(html_text, scenario)

    # All repositories: 7 non-secrets in repo-both + 2 in repo-plain = 9 total; 3 store-backed config entries
    assert res["all"]["nonSecretHidden"] is False
    assert res["all"]["nonSecretLabel"] == "Show non-secrets (9)"
    assert res["all"]["configHidden"] is False
    assert res["all"]["configLabel"] == "Show config in secrets (3)"
    # Real secrets visible, non-secrets and orphaned Dockerfile hidden by default
    assert "env:repo-both:DB_PASSWORD" in res["all"]["canvasNodes"]
    assert "env:repo-plain:SERVICE_API_KEY" in res["all"]["canvasNodes"]
    assert "env:repo-clean:STRIPE_API_KEY" in res["all"]["canvasNodes"]
    for hidden in (
        "gh-secret:repo-both:DOCKER_USERNAME",
        "k8s-secret:repo-both:_/app-secrets#OKTA_DOMAIN",
        "aws-sm:prod/app#OKTA_DOMAIN",
        "env:repo-both:OKTA_DOMAIN",
        "env:repo-both:LOG_LEVEL",
        "env:repo-both:FEATURE_FLAG",
        "file:repo-both/Dockerfile",
        "env:repo-plain:APP_PORT",
        "env:repo-plain:SMOKE_TIMEOUT",
    ):
        assert hidden not in res["all"]["canvasNodes"]

    # repo-both: 7 non-secrets, 3 config in secrets
    assert res["both"]["nonSecretHidden"] is False
    assert res["both"]["nonSecretLabel"] == "Show non-secrets (7)"
    assert res["both"]["configHidden"] is False
    assert res["both"]["configLabel"] == "Show config in secrets (3)"

    # repo-plain: 2 plain non-secrets, 0 config in secrets (secondary toggle hidden!)
    assert res["plain"]["nonSecretHidden"] is False
    assert res["plain"]["nonSecretLabel"] == "Show non-secrets (2)"
    assert res["plain"]["configHidden"] is True
    assert res["plain"]["configLabel"] == "Show config in secrets (0)"

    # repo-clean: 0 non-secrets (both toggles hidden!)
    assert res["clean"]["nonSecretHidden"] is True
    assert res["clean"]["nonSecretLabel"] == "Show non-secrets (0)"
    assert res["clean"]["configHidden"] is True
    assert res["clean"]["configLabel"] == "Show config in secrets (0)"
    assert "env:repo-clean:STRIPE_API_KEY" in res["clean"]["canvasNodes"]

    # Back to all repositories: full counts restored
    assert res["backToAll"]["nonSecretHidden"] is False
    assert res["backToAll"]["nonSecretLabel"] == "Show non-secrets (9)"
    assert res["backToAll"]["configHidden"] is False
    assert res["backToAll"]["configLabel"] == "Show config in secrets (3)"


def test_toggle_stays_visible_when_checked_and_persists_across_zero_non_secret_repo(tmp_path: Path):
    html_text = page(_three_repo_document(tmp_path))
    scenario = """
const out = {};
choose(["repo-both"]);
ELEMENTS["show-non-secrets"].checked = true;
ELEMENTS["show-non-secrets"].dispatch("change");
out.bothChecked = snapshot();

choose(["repo-clean"]);
out.cleanWhileChecked = snapshot();

choose(["repo-plain"]);
out.plainWhileChecked = snapshot();

choose(["repo-both"]);
out.backToBoth = snapshot();

ELEMENTS["show-non-secrets"].checked = false;
ELEMENTS["show-non-secrets"].dispatch("change");
out.bothUnchecked = snapshot();
console.log(JSON.stringify(out));
"""
    res = _run_page_script(html_text, scenario)

    # Checked on repo-both: toggle MUST remain visible with the same scoped count (7)
    both = res["bothChecked"]
    assert both["nonSecretHidden"] is False
    assert both["nonSecretChecked"] is True
    assert both["nonSecretLabel"] == "Show non-secrets (7)"
    # Config in secrets toggle shows superset inclusion (disabled + checked)
    assert both["configHidden"] is False
    assert both["configDisabled"] is True
    assert both["configChecked"] is True
    assert both["configLabel"] == "Show config in secrets (3)"
    # Canvas distinguishes store-backed config-in-secret vs plain non-secret classes, and reveals orphaned setter
    assert "config-in-secret" in both["canvasNodes"]["gh-secret:repo-both:DOCKER_USERNAME"]
    assert "config-in-secret" in both["canvasNodes"]["aws-sm:prod/app#OKTA_DOMAIN"]
    assert "non-secret" in both["canvasNodes"]["env:repo-both:LOG_LEVEL"]
    assert "non-secret" in both["canvasNodes"]["env:repo-both:OKTA_DOMAIN"]
    assert "file:repo-both/Dockerfile" in both["canvasNodes"]

    # repo-clean (0 non-secrets): both toggles hide cleanly while preserving showNonSecrets=true
    clean = res["cleanWhileChecked"]
    assert clean["nonSecretHidden"] is True
    assert clean["configHidden"] is True
    assert clean["showNonSecrets"] is True
    assert "env:repo-clean:STRIPE_API_KEY" in clean["canvasNodes"]

    # Switching to repo-plain restores visible checked toggle and reveals its 2 plain non-secrets
    plain = res["plainWhileChecked"]
    assert plain["nonSecretHidden"] is False
    assert plain["nonSecretChecked"] is True
    assert plain["nonSecretLabel"] == "Show non-secrets (2)"
    assert plain["configHidden"] is True
    assert "env:repo-plain:APP_PORT" in plain["canvasNodes"]
    assert "env:repo-plain:SMOKE_TIMEOUT" in plain["canvasNodes"]

    # Back to repo-both: still checked
    assert res["backToBoth"]["nonSecretHidden"] is False
    assert res["backToBoth"]["nonSecretChecked"] is True
    assert res["backToBoth"]["configDisabled"] is True

    # Unchecking Show non-secrets re-enables Show config in secrets (still unchecked) and hides non-secrets
    unchecked = res["bothUnchecked"]
    assert unchecked["nonSecretChecked"] is False
    assert unchecked["configDisabled"] is False
    assert unchecked["configChecked"] is False
    assert "gh-secret:repo-both:DOCKER_USERNAME" not in unchecked["canvasNodes"]
    assert "env:repo-both:LOG_LEVEL" not in unchecked["canvasNodes"]
    assert "file:repo-both/Dockerfile" not in unchecked["canvasNodes"]


def test_show_config_in_secrets_isolates_store_config_from_plain_env_reads(tmp_path: Path):
    html_text = page(_three_repo_document(tmp_path))
    scenario = """
const out = {};
choose(["repo-both"]);
ELEMENTS["show-config-in-secrets"].checked = true;
ELEMENTS["show-config-in-secrets"].dispatch("change");
out.configOnly = snapshot();

// Checking Show non-secrets on top, then unchecking, restores config-only state cleanly
ELEMENTS["show-non-secrets"].checked = true;
ELEMENTS["show-non-secrets"].dispatch("change");
out.bothOn = snapshot();

ELEMENTS["show-non-secrets"].checked = false;
ELEMENTS["show-non-secrets"].dispatch("change");
out.backToConfigOnly = snapshot();

// Switching to repo-plain (0 config-in-secrets) keeps plain env reads hidden while preserving showConfigInSecrets
choose(["repo-plain"]);
out.plain = snapshot();

choose(["repo-both"]);
out.restored = snapshot();
console.log(JSON.stringify(out));
"""
    res = _run_page_script(html_text, scenario)

    cfg = res["configOnly"]
    assert cfg["configChecked"] is True
    assert cfg["configDisabled"] is False
    assert cfg["nonSecretChecked"] is False
    # Misplaced store entries + their directly bound non-secret envs ARE shown
    for shown_id in (
        "gh-secret:repo-both:DOCKER_USERNAME",
        "k8s-secret:repo-both:_/app-secrets#OKTA_DOMAIN",
        "aws-sm:prod/app#OKTA_DOMAIN",
        "env:repo-both:DOCKER_USERNAME",
        "env:repo-both:OKTA_DOMAIN",
    ):
        assert shown_id in cfg["canvasNodes"]
    # Plain unbound env reads and orphaned setter remain HIDDEN!
    for hidden_id in (
        "env:repo-both:LOG_LEVEL",
        "env:repo-both:FEATURE_FLAG",
        "file:repo-both/Dockerfile",
    ):
        assert hidden_id not in cfg["canvasNodes"]

    # Superset on -> all 7 non-secrets + Dockerfile shown
    assert "env:repo-both:LOG_LEVEL" in res["bothOn"]["canvasNodes"]
    assert "file:repo-both/Dockerfile" in res["bothOn"]["canvasNodes"]
    assert res["bothOn"]["configDisabled"] is True

    # Superset off -> returns to config-only (showConfigInSecrets preserved!)
    back = res["backToConfigOnly"]
    assert back["configDisabled"] is False
    assert back["configChecked"] is True
    assert "gh-secret:repo-both:DOCKER_USERNAME" in back["canvasNodes"]
    assert "env:repo-both:LOG_LEVEL" not in back["canvasNodes"]

    # repo-plain has 0 config-in-secrets -> toggle hidden, plain envs stay hidden, state persisted
    assert res["plain"]["configHidden"] is True
    assert res["plain"]["showConfigInSecrets"] is True
    assert "env:repo-plain:APP_PORT" not in res["plain"]["canvasNodes"]

    # Back to repo-both -> config-only view automatically restored
    assert res["restored"]["configHidden"] is False
    assert res["restored"]["configChecked"] is True
    assert "gh-secret:repo-both:DOCKER_USERNAME" in res["restored"]["canvasNodes"]
    assert "env:repo-both:LOG_LEVEL" not in res["restored"]["canvasNodes"]


def test_multi_repo_comparison_and_only_shared_scoping(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "repo-a/.git/HEAD": "ref: refs/heads/main\n",
            "repo-a/job.json": '{"API_KEY": "{{secrets/shared/api_key}}"}',
            "repo-a/.github/workflows/ci.yml": (
                "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
                "    env:\n      DOCKER_USERNAME: ${{ secrets.DOCKER_USERNAME }}\n"
                "    steps:\n      - run: echo $DOCKER_USERNAME\n"
            ),
            "repo-a/app.py": 'import os\nx = os.environ["LOG_LEVEL"]\n',
            "repo-b/.git/HEAD": "ref: refs/heads/main\n",
            "repo-b/job.json": '{"API_KEY": "{{secrets/shared/api_key}}"}',
            "repo-c/.git/HEAD": "ref: refs/heads/main\n",
            "repo-c/app.py": 'import os\nx = os.environ["APP_PORT"] + os.environ["STRIPE_API_KEY"]\n',
        },
    )
    html_text = page(scan(root))
    scenario = """
const out = {};
out.all = snapshot();
choose(["repo-a", "repo-b"]);
out.ab = snapshot();
onlyShared = true;
draw();
out.abSharedOnly = snapshot();
onlyShared = false;
draw();
out.abAgain = snapshot();
choose(["repo-b", "repo-c"]);
out.bc = snapshot();
console.log(JSON.stringify(out));
"""
    res = _run_page_script(html_text, scenario)

    # All: repo-a (gh-secret + bound env + LOG_LEVEL = 3) + repo-c (APP_PORT = 1) = 4
    assert res["all"]["nonSecretLabel"] == "Show non-secrets (4)"
    assert res["all"]["configLabel"] == "Show config in secrets (1)"

    # Subset [repo-a, repo-b]: excludes repo-c's APP_PORT -> 3 non-secrets, 1 config in secrets
    assert res["ab"]["nonSecretLabel"] == "Show non-secrets (3)"
    assert res["ab"]["configLabel"] == "Show config in secrets (1)"

    # Only what they share: only real secret databricks:shared/api_key is shared -> 0 non-secrets!
    assert res["abSharedOnly"]["nonSecretHidden"] is True
    assert res["abSharedOnly"]["configHidden"] is True
    assert "databricks:shared/api_key" in res["abSharedOnly"]["canvasNodes"]

    # Unchecking onlyShared restores [repo-a, repo-b] counts
    assert res["abAgain"]["nonSecretHidden"] is False
    assert res["abAgain"]["nonSecretLabel"] == "Show non-secrets (3)"
    assert res["abAgain"]["configHidden"] is False
    assert res["abAgain"]["configLabel"] == "Show config in secrets (1)"

    # Subset [repo-b, repo-c]: only repo-c's APP_PORT (0 config in secrets)
    assert res["bc"]["nonSecretHidden"] is False
    assert res["bc"]["nonSecretLabel"] == "Show non-secrets (1)"
    assert res["bc"]["configHidden"] is True


def test_pick_config_in_secrets_preserves_repo_scope_and_renders_badges(tmp_path: Path):
    html_text = page(_three_repo_document(tmp_path))
    scenario = """
const out = {};
choose(["repo-both"]);
pick("gh-secret:repo-both:DOCKER_USERNAME");
out.pickedStore = snapshot();

pick("env:repo-both:OKTA_DOMAIN");
out.pickedBoundEnv = snapshot();

pick("env:repo-both:LOG_LEVEL");
out.pickedPlainEnv = snapshot();

pick("env:repo-clean:STRIPE_API_KEY");
out.pickedOtherRepo = snapshot();
console.log(JSON.stringify(out));
"""
    res = _run_page_script(html_text, scenario)

    # Clicking Config in secrets finding turns on ONLY showConfigInSecrets and keeps repo-both scope
    store = res["pickedStore"]
    assert store["chosen"] == ["repo-both"]
    assert store["showConfigInSecrets"] is True
    assert store["showNonSecrets"] is False
    assert "gh-secret:repo-both:DOCKER_USERNAME" in store["canvasNodes"]
    assert "env:repo-both:LOG_LEVEL" not in store["canvasNodes"]
    assert any(t["text"] == "config in secrets" for t in store["tags"])
    assert "Stored in a secret store, looks like non-secret configuration." in store["sideText"]

    # Clicking bound non-secret env shows bound-to-store badge text and still keeps plain envs hidden
    bound = res["pickedBoundEnv"]
    assert bound["chosen"] == ["repo-both"]
    assert bound["showNonSecrets"] is False
    assert any(t["text"] == "non-secret config" and "muted" in t["cls"] for t in bound["tags"])
    assert (
        "Environment name bound to non-secret config stored in a secret store." in bound["sideText"]
    )

    # Clicking plain unbound env turns on showNonSecrets while still preserving repo-both scope
    plain = res["pickedPlainEnv"]
    assert plain["chosen"] == ["repo-both"]
    assert plain["showNonSecrets"] is True
    assert "env:repo-both:LOG_LEVEL" in plain["canvasNodes"]
    assert any(t["text"] == "non-secret config" and "muted" in t["cls"] for t in plain["tags"])
    assert "Plain non-secret configuration, hidden from the default view." in plain["sideText"]

    # Picking a node in another repo clears repo filter so it can be selected cleanly
    other = res["pickedOtherRepo"]
    assert other["chosen"] == []
    assert "env:repo-clean:STRIPE_API_KEY" in other["canvasNodes"]


def test_backward_compatibility_with_legacy_graph_json_and_dangling_non_secret_ids():
    base_html = page({"nodes": [], "edges": []})

    # 1. Legacy payload lacking DATA.non_secrets, attrs.non_secret, config_in_secrets, and repositories
    legacy_empty = {
        "graph": {
            "nodes": [{"id": "env:.:API_KEY", "kind": "env", "attrs": {"name": "API_KEY"}}],
            "edges": [],
        },
        "audits": {"": {"summary": "", "rests_on": [], "groups": [], "in_use": []}},
    }
    res1 = _run_page_script(base_html, "console.log(JSON.stringify(snapshot()));", legacy_empty)
    assert res1["nonSecretHidden"] is True
    assert res1["configHidden"] is True
    assert "env:.:API_KEY" in res1["canvasNodes"]

    # 2. Older payload with attrs.non_secret="yes" on store entry, lacking DATA.non_secrets
    legacy_attrs_only = {
        "graph": {
            "repositories": ["a", "b"],
            "nodes": [
                {
                    "id": "gh-secret:a:DOCKER_USERNAME",
                    "kind": "github-actions-secret",
                    "attrs": {"repository": "a", "name": "DOCKER_USERNAME", "non_secret": "yes"},
                },
                {
                    "id": "env:b:API_KEY",
                    "kind": "env",
                    "attrs": {"repository": "b", "name": "API_KEY"},
                },
            ],
            "edges": [],
        },
        "audits": {"": {"summary": "", "rests_on": [], "groups": [], "in_use": []}},
    }
    res2 = _run_page_script(
        base_html,
        'const o = {all: snapshot()}; choose(["a"]); o.a = snapshot(); choose(["b"]); o.b = snapshot(); console.log(JSON.stringify(o));',
        legacy_attrs_only,
    )
    assert res2["all"]["nonSecretLabel"] == "Show non-secrets (1)"
    assert res2["all"]["configLabel"] == "Show config in secrets (1)"
    assert res2["a"]["nonSecretLabel"] == "Show non-secrets (1)"
    assert res2["a"]["configLabel"] == "Show config in secrets (1)"
    assert res2["b"]["nonSecretHidden"] is True
    assert res2["b"]["configHidden"] is True

    # 3. Payload with dangling ID in DATA.non_secrets not present in graph.nodes
    dangling = {
        "graph": {
            "nodes": [{"id": "env:.:LOG_LEVEL", "kind": "env", "attrs": {"name": "LOG_LEVEL"}}],
            "edges": [],
        },
        "non_secrets": ["env:.:LOG_LEVEL", "env:.:DOES_NOT_EXIST"],
        "audits": {"": {"summary": "", "rests_on": [], "groups": [], "in_use": []}},
    }
    res3 = _run_page_script(base_html, "console.log(JSON.stringify(snapshot()));", dangling)
    assert res3["nonSecretLabel"] == "Show non-secrets (1)"
    assert res3["configHidden"] is True


def test_gone_with_non_secrets_and_not_held_gaps_align_with_config_in_secrets(tmp_path: Path):
    """A reader touching only config-in-secrets reappears with Show config in secrets,
    while a reader touching only plain env config stays in goneWithNonSecrets until Show non-secrets
    (or pick). Store entries with `not-in-store` gaps are excluded from Show config in secrets."""
    root = write_tree(
        tmp_path,
        {
            ".github/workflows/config-only.yml": (
                "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
                "    env:\n      DOCKER_USERNAME: ${{ secrets.DOCKER_USERNAME }}\n"
                "    steps:\n      - run: echo $DOCKER_USERNAME\n"
            ),
            "config.py": 'import os\nLEVEL = os.environ["LOG_LEVEL"]\n',
            "app.py": 'import os\nKEY = os.environ["STRIPE_API_KEY"]\n',
        },
    )
    document = scan(root)
    # Add a not-in-store gap on a separate synthetic store entry to verify _NOT_HELD parity
    document["nodes"].append(
        {
            "id": "gh-secret:.:MISSING_REGION",
            "kind": "github-actions-secret",
            "attrs": {"repository": ".", "name": "MISSING_REGION", "non_secret": "yes"},
        }
    )
    document["gaps"].append(
        {"kind": "not-in-store", "node": "gh-secret:.:MISSING_REGION", "detail": "not in store"}
    )
    html_text = page(document)
    scenario = """
const out = {};
out.initial = snapshot();
ELEMENTS["show-config-in-secrets"].checked = true;
ELEMENTS["show-config-in-secrets"].dispatch("change");
out.configOnly = snapshot();
pick("file:config.py");
out.pickedPlainReader = snapshot();
console.log(JSON.stringify(out));
"""
    res = _run_page_script(html_text, scenario)

    # MISSING_REGION is excluded from Show config in secrets because of its not-in-store gap
    assert res["initial"]["configLabel"] == "Show config in secrets (1)"
    assert "file:.github/workflows/config-only.yml" not in res["initial"]["canvasNodes"]
    assert "file:config.py" not in res["initial"]["canvasNodes"]
    assert "file:app.py" in res["initial"]["canvasNodes"]

    # Show config in secrets brings back config-only.yml alongside DOCKER_USERNAME, keeping config.py hidden
    assert "gh-secret:.:DOCKER_USERNAME" in res["configOnly"]["canvasNodes"]
    assert "file:.github/workflows/config-only.yml" in res["configOnly"]["canvasNodes"]
    assert "file:config.py" not in res["configOnly"]["canvasNodes"]
    assert "env:.:LOG_LEVEL" not in res["configOnly"]["canvasNodes"]

    # Picking a file hidden via goneWithNonSecrets reveals it by enabling showNonSecrets
    assert res["pickedPlainReader"]["showNonSecrets"] is True
    assert "file:config.py" in res["pickedPlainReader"]["canvasNodes"]


def test_xss_safety_with_hostile_non_secret_ids_and_repo_names():
    hostile = '</script><img src=x onerror="alert(1)">'
    document = {
        "repositories": [hostile, "clean"],
        "nodes": [
            {
                "id": f"gh-secret:{hostile}:DOCKER_USERNAME",
                "kind": "github-actions-secret",
                "attrs": {
                    "repository": hostile,
                    "name": "DOCKER_USERNAME",
                    "non_secret": "yes",
                },
            },
            {
                "id": f"env:{hostile}:LOG_LEVEL",
                "kind": "env",
                "attrs": {"repository": hostile, "name": "LOG_LEVEL", "non_secret": "yes"},
            },
            {
                "id": "env:clean:API_KEY",
                "kind": "env",
                "attrs": {"repository": "clean", "name": "API_KEY"},
            },
        ],
        "edges": [],
    }
    html_text = page(document)
    assert html_text.count("<script") == 2 and html_text.count("</script>") == 2
    assert "<img src=x" not in html_text

    scenario = f"""
const out = {{}};
choose([{json.dumps(hostile)}]);
out.hostile = snapshot();
pick({json.dumps(f"gh-secret:{hostile}:DOCKER_USERNAME")});
out.picked = snapshot();
choose(["clean"]);
out.clean = snapshot();
console.log(JSON.stringify(out));
"""
    res = _run_page_script(html_text, scenario)
    assert res["hostile"]["nonSecretLabel"] == "Show non-secrets (2)"
    assert res["hostile"]["configLabel"] == "Show config in secrets (1)"
    assert any(t["text"] == "config in secrets" for t in res["picked"]["tags"])
    assert res["clean"]["nonSecretHidden"] is True
    assert res["clean"]["configHidden"] is True
