"""The graph as one page to open in a browser: the audit first, then columns of nodes and the links between them.

The page is a single file with the graph inside it. It loads nothing from anywhere, so it works
from disk and says nothing to any server. Text from the graph reaches the page only as text:
the data sits in a JSON block with every angle bracket and ampersand escaped, and the script
puts it on the page with `textContent`, never as markup.

What the page adds to the graph is worked out here, in Python, and put beside it in the data:

- **The audit**, as `keylineage audit` gives it, for all repositories and for each one, so the first
  thing the page shows is what nothing uses, what is broken, what is not known and what is in use.
- **What repositories share** (`overlap.shared`), for the page to keep to the ones a person ticks:
  the same store entry, the same credential under different entries, the same name bound
  differently, and calls between them.
- **Rotation & cleanup commands.** For each writable store entry, the `keylineage rotate plan`
  command; for each dead candidate or unused binding, the `keylineage clean plan` or
  `keylineage clean bindings` command; and for every node, one-click copyable `keylineage explain`
  and (for store entries) `keylineage who-uses` commands, with what the graph cannot know left as
  `<PLACEHOLDERS>`. The page shows them to copy. It runs nothing: a plan is made, read and
  approved in the terminal.
- **Investigation overlays.** Path-pickView subgraph search (`From` -> `To` with glob wildcards),
  per-node delete/rotate blast-radius simulation, and optional diff overlays
  (`keylineage ui --diff base.json head.json`) highlighting added/removed nodes, edges, and
  opened/closed findings.
"""

from __future__ import annotations

import html
import json
import re
import shlex
from collections.abc import Iterable
from typing import Any

from . import aws_probe, azure_probe, vault_probe
from . import clean as clean_module
from .audit import _Index, findings
from .copies import Sent
from .diff import overlay as diff_overlay
from .model import bounded, ends_as_key, may_embed_key, says_key
from .naming.check import evaluate as naming_evaluate
from .naming.check import secret_proof
from .naming.policy import Policy
from .overlap import shared as overlap_shared
from .probe import PROFILE as _DBX_PROFILE
from .providers import vendor_key, vendor_not_key, vendor_product_key
from .rotate import guard
from .rotate import stores as store_module
from .rotate.plan import PlanError
from .whouses import every as who_uses_every

# store node kind -> how `keylineage rotate plan --store` names such an entry
STORE_KINDS = {
    "aws-secretsmanager": "aws-sm",
    "aws-ssm": "aws-ssm",
    "azure-keyvault": "azure-kv",
    "databricks": "databricks",
    "gcp-secretmanager": "gcp-sm",
    "github-actions-secret": "gh-secret",
    "vault": "vault",
}
_STORE_SPEC = re.compile(
    r"aws-sm:[A-Za-z0-9/_+=.@:][A-Za-z0-9/_+=.@:-]{0,2047}"
    # one of several AWS probes listed it: named by its account and region, as `rotate plan --store` takes it
    r"|aws-sm:\[[0-9]{12}/[a-z]{2}(?:-[a-z]{1,12}){1,3}-[0-9]\][A-Za-z0-9/_+=.@-]{1,512}"
    r"|aws-ssm:(?:\[[0-9]{12}/[a-z]{2}(?:-[a-z]{1,12}){1,3}-[0-9]\])?[A-Za-z0-9_./-]{1,1011}"
    r"|azure-kv:[A-Za-z0-9][A-Za-z0-9-]{0,23}/[0-9A-Za-z][0-9A-Za-z-]{0,126}"
    r"|databricks:(?:\[[a-z0-9.-]{1,253}\])?[A-Za-z0-9_.@][A-Za-z0-9_.@-]{0,127}/[A-Za-z0-9_.@][A-Za-z0-9_.@-]{0,127}"
    r"|gcp-sm:[a-z][a-z0-9-]{4,28}[a-z0-9](?:@[a-z][a-z0-9-]{0,62})?/[A-Za-z0-9_][A-Za-z0-9_-]{0,254}"
    r"|gh-secret:[A-Za-z0-9.-]{1,253}/[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}:[A-Za-z_][A-Za-z0-9_]{0,99}"
    # a field of a Vault secret: a plan writes one field, so one named without its field is replaced by hand
    r"|vault:\[[A-Za-z0-9_.][A-Za-z0-9_./-]{0,200}\][A-Za-z0-9_.@/-]{1,512}#[A-Za-z0-9_.][A-Za-z0-9_.-]{0,127}"
)
_AWS_ACCOUNT = re.compile(r"aws-(?:sm|ssm):\[([0-9]{12})/")
_PLACEHOLDERS = re.compile(r"__TITLE__|__DATA__")
# recipe -> the options it needs that a graph does not hold, with what to put there
RECIPE_OPTIONS = {
    "aws-iam-key": ("--user <IAM_USER>", "--old-key <ACCESS_KEY_ID>"),
    "azure-storage-key": (
        "--resource-group <RESOURCE_GROUP>",
        "--account <STORAGE_ACCOUNT>",
        "--in-use <key1|key2>",
    ),
    "azure-ai-key": (
        "--resource-group <RESOURCE_GROUP>",
        "--account <AI_ACCOUNT>",
        "--in-use <key1|key2>",
    ),
    "azure-app-secret": ("--app-id <APPLICATION_ID>", "--old-key <SECRET_KEY_ID>"),
    "databricks-token": ("--old-key <TOKEN_ID>",),
    "datadog-api-key": (
        "--old-key <API_KEY_ID>",
        "--name <KEY_NAME>",
        "--dd-remote-config <true|false>",
    ),
    "gcp-service-account-key": (
        "--project <PROJECT_ID>",
        "--service-account <SERVICE_ACCOUNT_EMAIL>",
        "--old-key <KEY_ID>",
    ),
    "langsmith-api-key": (
        "--organization <ORG_ID>",
        "--old-key <API_KEY_ID>",
        "--name <KEY_NAME>",
        "--langsmith-role-id <ROLE_ID>",
        "--langsmith-org-role-id <ORG_ROLE_ID>",
    ),
    "openai-api-key": (
        "--project <PROJECT_ID>",
        "--service-account <SERVICE_ACCOUNT_ID>",
        "--old-key <API_KEY_ID>",
        "--name <KEY_NAME>",
    ),
    "pinecone-api-key": (
        "--organization=<ORG_ID>",
        "--project <PROJECT_ID>",
        "--old-key <API_KEY_ID>",
        "--name <KEY_NAME>",
    ),
}
# what an entry is sent to -> the recipe that makes that kind of credential
BY_PROVIDER = {
    "aws": "aws-iam-key",
    "azure-entra": "azure-app-secret",
    "azure-openai": "azure-ai-key",
    "azure-storage": "azure-storage-key",
    "databricks": "databricks-token",
    "datadog": "datadog-api-key",
    "gcp": "gcp-service-account-key",
    "langsmith": "langsmith-api-key",
    "openai": "openai-api-key",
    "pinecone": "pinecone-api-key",
}


_IN_WORKSPACE = re.compile(r"databricks:\[([^\]]+)\]")


_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'none'; img-src 'none'; base-uri 'none'; form-action 'none'">
<meta name="generator" content="keylineage">
<title>__TITLE__</title>
<style>
:root {
  --bg: #fbfaf7; --panel: #ffffff; --ink: #1d1c1a; --muted: #6b6860; --line: #dedbd3;
  --edge: #b9b5aa; --accent: #1f5fbf; --accent-soft: #e4edfb; --warn: #b4540a; --warn-soft: #fdf0e1;
  --bad: #b3261e; --bad-soft: #fbe9e7; --ok: #2e7d32; --ok-soft: #e8f5e9; --node: #ffffff; --derived: #c9c5ba;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #171716; --panel: #1f1f1d; --ink: #ecebe6; --muted: #a09d94; --line: #36352f;
    --edge: #5c5a52; --accent: #7fb0ff; --accent-soft: #1d2c44; --warn: #f0a155; --warn-soft: #3a2a17;
    --bad: #ff8a80; --bad-soft: #3d1d1a; --ok: #81c784; --ok-soft: #1b3320; --node: #262623; --derived: #4a4841;
  }
}
* { box-sizing: border-box; }
html, body { height: 100%; margin: 0; }
body { background: var(--bg); color: var(--ink); font: 14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; display: flex; flex-direction: column; }
header { display: flex; gap: 14px; align-items: center; flex-wrap: wrap; padding: 12px 20px 10px; border-bottom: 1px solid var(--line); }
h1 { font-size: 17px; margin: 0; font-weight: 650; }
#counts { color: var(--muted); }
.controls { margin-left: auto; display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.toggle { display: inline-flex; align-items: center; gap: 5px; font-size: 13px; color: var(--muted); cursor: pointer; }
.toggle[hidden] { display: none; }
.toggle:has(input:disabled) { opacity: .65; cursor: default; }
select { max-width: 260px; }
select, input[type=search] { padding: 6px 10px; border: 1px solid var(--line); border-radius: 6px; background: var(--panel); color: var(--ink); font: inherit; }
input[type=search] { min-width: 220px; }
.action-row { display: flex; flex-wrap: wrap; gap: 6px; margin: 10px 0 4px; }
button.action-btn { font: 12px system-ui, sans-serif; padding: 4px 9px; border: 1px solid var(--line); border-radius: 6px; background: var(--bg); color: var(--ink); cursor: pointer; }
button.action-btn:hover, button.action-btn:focus-visible { border-color: var(--accent); color: var(--accent); }
button.action-btn.active { background: var(--accent-soft); border-color: var(--accent); color: var(--accent); font-weight: 600; }
button.action-btn.danger.active { background: var(--bad-soft); border-color: var(--bad); color: var(--bad); font-weight: 600; }
button.action-btn.warn.active { background: var(--warn-soft); border-color: var(--warn); color: var(--warn); font-weight: 600; }
button.action-btn.primary { background: var(--accent); border-color: var(--accent); color: #ffffff; }
button.action-btn.primary:hover { opacity: .92; color: #ffffff; }
.path-fields { display: flex; flex-direction: column; gap: 6px; min-width: 300px; }
.path-fields label { display: flex; flex-direction: column; gap: 3px; font-size: 12px; color: var(--muted); white-space: normal; }
.path-fields input[type=search] { min-width: 0; width: 100%; }
.path-active > summary { border-color: var(--accent); background: var(--accent-soft); color: var(--accent); font-weight: 600; }
.cmd-box { margin: 8px 0; }
.cmd-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 2px; }
.cmd-label { font-size: 12px; font-weight: 600; color: var(--muted); }
.blast-card { border-radius: 8px; padding: 10px 12px; margin: 10px 0; border: 1px solid var(--bad); background: var(--bad-soft); }
.blast-card.rotate, .blast-card.caution { border-color: var(--warn); background: var(--warn-soft); }
.blast-card.safe { border-color: var(--ok); background: var(--ok-soft); }
.blast-stats { display: flex; flex-wrap: wrap; gap: 6px; margin: 6px 0; }
.stat-pill { font-size: 11.5px; padding: 2px 7px; border-radius: 9px; background: var(--panel); border: 1px solid var(--line); color: var(--ink); font-weight: 600; }
.diff-banner { border-radius: 8px; padding: 8px 10px; margin: 0 0 12px; border: 1px solid var(--accent); background: var(--accent-soft); }
main { flex: 1; display: flex; min-height: 0; }
#canvas { flex: 1; overflow: auto; padding: 8px 12px 24px; }
aside { width: 440px; max-width: 48vw; border-left: 1px solid var(--line); background: var(--panel); overflow: auto; padding: 16px 18px 28px; }
aside h2 { font-size: 13px; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); margin: 20px 0 6px; font-weight: 600; }
aside h2:first-child { margin-top: 0; }
aside h3 { font-size: 13px; margin: 12px 0 4px; font-weight: 600; }
aside h4 { font-size: 12.5px; margin: 8px 0 2px; font-weight: 600; color: var(--muted); }
details.rest > summary { cursor: pointer; font-size: 12.5px; margin: 8px 0 2px; font-weight: 600; color: var(--muted); }
#picked { font: 13px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; font-weight: 600; }
.kind { color: var(--muted); margin: 2px 0 0; }
.summary { font-weight: 600; margin: 0 0 6px; }
.rests { color: var(--muted); font-size: 12.5px; margin: 0; }
ul { list-style: none; margin: 0; padding: 0; }
li { padding: 5px 0; border-bottom: 1px solid var(--line); overflow-wrap: anywhere; }
li:last-child { border-bottom: 0; }
li.deeper { padding-left: 14px; }
.mono { font: 12.5px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; }
.where { color: var(--muted); font-size: 12.5px; }
button.link { all: unset; cursor: pointer; color: var(--accent); font: 12.5px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; }
button.link:hover, button.link:focus-visible { text-decoration: underline; }
button.copy { font: 12px system-ui, sans-serif; padding: 2px 8px; border: 1px solid var(--line); border-radius: 5px; background: var(--bg); color: var(--ink); cursor: pointer; }
.tag { display: inline-block; font-size: 11.5px; padding: 0 6px; border-radius: 9px; background: var(--warn-soft); color: var(--warn); margin-right: 6px; }
.tag.ok { background: var(--ok-soft); color: var(--ok); }
.tag.bad { background: var(--bad-soft); color: var(--bad); }
.tag.muted { background: var(--bg); color: var(--muted); border: 1px solid var(--line); }
.group { border-radius: 8px; padding: 8px 10px; margin: 8px 0; border: 1px solid var(--line); }
.group > summary { cursor: pointer; font-weight: 650; }
.group.dead > summary { color: var(--warn); }
.group.broken > summary { color: var(--bad); }
.group.use > summary { color: var(--ok); }
.caveat { color: var(--muted); font-size: 12px; margin: 0 0 4px; }
pre.command { white-space: pre-wrap; overflow-wrap: anywhere; background: var(--bg); border: 1px solid var(--line); border-radius: 6px; padding: 8px; margin: 4px 0; font: 12px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; }
.empty { color: var(--muted); }
details.more > summary { cursor: pointer; color: var(--muted); font-size: 13px; text-transform: uppercase; letter-spacing: .05em; margin-top: 18px; }
svg { display: block; }
.column-title { font-size: 12px; fill: var(--muted); text-transform: uppercase; letter-spacing: .05em; font-weight: 600; }
.node rect { fill: var(--node); stroke: var(--line); stroke-width: 1; }
.node text { fill: var(--ink); font: 12px ui-monospace, SFMono-Regular, Menlo, monospace; pointer-events: none; }
.repository-title { font-size: 11.5px; fill: var(--muted); font-weight: 600; }
.node { cursor: pointer; }
.node:focus-visible rect { stroke: var(--accent); stroke-width: 2; }
.node.non-secret rect { stroke-dasharray: 2 2; }
.node.config-in-secret rect { stroke: var(--warn); stroke-dasharray: 4 2; fill: var(--warn-soft); }
.node.naming-ok rect { stroke: var(--ok); fill: var(--ok-soft); }
.node.naming-bad rect { stroke: var(--bad); fill: var(--bad-soft); }
.node.gap rect { stroke: var(--warn); fill: var(--warn-soft); }
.node.on rect { stroke: var(--accent); stroke-width: 2; fill: var(--accent-soft); }
.node.shared rect { stroke: var(--accent); stroke-width: 2.5; stroke-dasharray: 5 2; }
.node.path-from rect { stroke: var(--accent); stroke-width: 2.2; fill: var(--accent-soft); }
.node.path-to rect { stroke: var(--ok); stroke-width: 2.2; fill: var(--ok-soft); }
.node.diff-added rect { stroke: var(--ok); stroke-width: 2; fill: var(--ok-soft); }
.node.diff-removed rect { stroke: var(--bad); stroke-width: 1.8; stroke-dasharray: 4 3; fill: var(--bad-soft); }
.node.diff-removed { opacity: .82; }
.node.diff-changed rect { stroke: var(--accent); stroke-width: 1.8; }
.node.blast-target rect { stroke: var(--bad); stroke-width: 2.8; fill: var(--bad-soft); }
.node.blast-hit rect { stroke: var(--bad); stroke-width: 2; fill: var(--bad-soft); }
.node.blast-copy rect { stroke: var(--warn); stroke-width: 2; fill: var(--warn-soft); }
.node.blast-maybe rect { stroke: var(--warn); stroke-width: 1.6; stroke-dasharray: 4 2; fill: var(--warn-soft); }
details.picker { position: relative; }
details.picker > summary { list-style: none; cursor: pointer; padding: 6px 10px; border: 1px solid var(--line); border-radius: 6px; background: var(--panel); max-width: 320px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
details.picker .choices { position: absolute; right: 0; z-index: 5; margin-top: 4px; padding: 8px; border: 1px solid var(--line); border-radius: 6px; background: var(--panel); min-width: 260px; max-height: 60vh; overflow: auto; }
details.picker fieldset { border: 0; margin: 6px 0 0; padding: 0; }
details.picker legend { font-size: 12px; color: var(--muted); }
details.picker label { display: block; padding: 2px 0; white-space: nowrap; }
.edge { fill: none; stroke: var(--edge); stroke-width: 1.2; }
.edge.derived { stroke: var(--derived); stroke-dasharray: 3 3; }
.edge.on { stroke: var(--accent); stroke-width: 2; }
.edge.diff-added { stroke: var(--ok); stroke-width: 2; }
.edge.diff-removed { stroke: var(--bad); stroke-width: 1.8; stroke-dasharray: 5 3; }
.edge.blast-edge { stroke: var(--bad); stroke-width: 2.2; }
.edge.blast-copy-edge { stroke: var(--warn); stroke-width: 2; stroke-dasharray: 5 2; }
svg.picking .node:not(.on), svg.picking .edge:not(.on) { opacity: .22; }
svg.blasting .node:not(.blast-target):not(.blast-hit):not(.blast-copy):not(.blast-maybe), svg.blasting .edge:not(.blast-edge):not(.blast-copy-edge) { opacity: .16; }
svg.searching .node:not(.hit) { opacity: .22; }
</style>
</head>
<body>
<header>
  <h1>__TITLE__</h1>
  <span id="counts"></span>
  <div class="controls">
    <label class="toggle" id="config-in-secrets-wrap" hidden><input id="show-config-in-secrets" type="checkbox"><span id="config-in-secrets-label"></span></label>
    <label class="toggle" id="non-secret-wrap" hidden><input id="show-non-secrets" type="checkbox"><span id="non-secret-label"></span></label>
    <label class="toggle" id="unlinked-wrap" hidden><input id="show-unlinked" type="checkbox"><span id="unlinked-label"></span></label>
    <label class="toggle" title="A pick lays out only what it leads to and what leads to it"><input id="focus-pick" type="checkbox" checked><span>Focus the pick</span></label>
    <select id="diff-mode" aria-label="Diff overlay" hidden></select>
    <details id="repositories" class="picker" hidden><summary id="chosen"></summary><div class="choices"><button id="compare-all" class="link" type="button">Compare all</button> &middot; <button id="clear-repos" class="link" type="button">Clear</button><fieldset id="repository-list"><legend>Tick one to see it alone, or more to see what they share</legend></fieldset></div></details>
    <select id="naming" aria-label="Key naming" hidden></select>
    <details id="path-filter" class="picker"><summary id="path-summary">Path filter</summary><div class="choices path-fields"><label>From<input id="path-from" type="search" placeholder="e.g. service-a or file:*"></label><label>To<input id="path-to" type="search" placeholder="e.g. aws-sm:prod/*"></label><span class="caveat">Isolates the subgraph between From and To (supports * and ? globs, repo names, labels, or node ids).</span><div class="action-row"><button id="path-apply" class="action-btn primary" type="button">Show subgraph</button><button id="path-clear" class="action-btn" type="button">Clear</button></div></div></details>
    <input id="search" type="search" placeholder="Find a name or A -> B" aria-label="Find a name or A -> B">
  </div>
</header>
<main>
  <div id="canvas"></div>
  <aside id="side" aria-live="polite"></aside>
</main>
<script id="graph" type="application/json">__DATA__</script>
<script>
"use strict";
const DATA = JSON.parse(document.getElementById("graph").textContent);
const graph = DATA.graph || {}, audits = DATA.audits || {}, rotations = DATA.rotations || {}, notOffered = DATA.not_offered || {}, cleanPlans = DATA.clean || {}, naming = DATA.naming || null, who = DATA.who || {};
const SHARED = DATA.shared || null, DIFF = DATA.diff || null;
const graphNodes = graph.nodes || [], graphEdges = graph.edges || [];
const allNodes = DIFF ? [...graphNodes, ...(DIFF.removed_nodes || [])] : graphNodes;
const allEdges = DIFF ? [...graphEdges, ...(DIFF.removed_edges || [])] : graphEdges;
const gaps = graph.gaps || [];
const unresolved = graph.unresolved || [], notes = graph.notes || [];
const diffAddedNodes = new Set(DIFF ? DIFF.added_nodes || [] : []);
const diffRemovedNodes = new Set(DIFF ? (DIFF.removed_nodes || []).map((n) => n.id) : []);
const diffChangedNodes = new Set(DIFF ? DIFF.changed_nodes || [] : []);
const edgeKey = (edge) => edge.kind + "\\u0000" + edge.src + "\\u0000" + edge.dst;
const diffAddedEdgeKeys = new Set(DIFF ? (DIFF.added_edges || []).map((e) => e[0] + "\\u0000" + e[1] + "\\u0000" + e[2]) : []);
const diffRemovedEdgeKeys = new Set(DIFF ? (DIFF.removed_edges || []).map((e) => edgeKey(e)) : []);
const repositories = [...new Set([...(graph.repositories || []), ...((DIFF && DIFF.base_repositories) || [])])].sort((a, b) => b.length - a.length);
const TEMPLATE_EXT = /\\.(?:template|tmpl|tpl|ctmpl|gotmpl|gtpl|j2|jinja|jinja2|hbs|erb)$/i;
function isTemplatedConfig(node) {
  return node.kind === "file" && TEMPLATE_EXT.test((node.attrs || {}).path || node.id || "");
}
const COLUMNS = [
  ["Templated config", []],
  ["Stores", ["vault", "aws-secretsmanager", "aws-ssm", "azure-keyvault", "databricks", "databricks-scope", "vault-mount", "avp", "external", "github-actions-secret", "github-store", "aws-store", "azure-vault", "gcp-secretmanager", "gcp-store", "sops", "kms-key"]],
  ["Kubernetes Secrets", ["k8s-secret"]],
  ["Environment names", ["env"]],
  ["Reads or sets a name", ["workload", "nomad-task", "file", "route"]],
  ["Read at runtime", ["runtime-reader"]],
  ["The developer's shell", ["shell-env"]],
  ["Credentials", ["credential"]],
  ["Sent to", ["provider", "host", "action", "mcp-server", "entra-app", "azure-permission"]],
  ["Endpoints", ["endpoint", "operation", "pinecone-index", "azure-scope"]],
];
// Files a name is set in that read, name and call nothing: they stand among the readers, and are not one.
const doers = new Set(allEdges.filter((edge) => edge.kind !== "set-in").map((edge) => edge.src));
const setters = new Set(allEdges.filter((edge) => edge.kind === "set-in" && !doers.has(edge.dst)).map((edge) => edge.dst));
// What reads or sets a name: with the non-secrets hidden, one left with no link to anything shown is hidden with them.
const readers = new Set(allNodes.filter((node) => ["workload", "nomad-task", "file", "route"].includes(node.kind)).map((node) => node.id));
const DERIVED = new Set(["part-of", "in-scope", "in-mount", "in-secret", "in-store"]);
const HELD = new Set(COLUMNS.filter(([title]) => title === "Stores" || title === "Kubernetes Secrets").flatMap(([, kinds]) => kinds));
const GAP = 48, ROW = 30, TOP = 44, BOX = 22, LEFT = 12;
const SVG = "http://www.w3.org/2000/svg";

function make(name, attributes, text) {
  const element = name === "svg" || ["g", "rect", "text", "path", "title"].includes(name)
    ? document.createElementNS(SVG, name) : document.createElement(name);
  for (const key in attributes || {}) element.setAttribute(key, attributes[key]);
  if (text !== undefined) element.textContent = text;
  return element;
}

// The repository a node belongs to: what it says, or the repository its path or unit lies in. Shared things belong to none.
function inside(path) {
  for (const name of repositories) if (name !== "." && (path === name || path.startsWith(name + "/"))) return name;
  return repositories.includes(".") ? "." : "";
}
function repositoryOf(node) {
  const a = node.attrs || {};
  if (a.repository) return a.repository;
  if (node.kind === "file") return inside(a.path || "");
  if (a.unit !== undefined && ["workload", "k8s-secret", "external"].includes(node.kind)) return inside(a.unit || ".");
  return "";
}
function within(path, repository) {
  return repository && repository !== "." && path.startsWith(repository + "/") ? path.slice(repository.length + 1) : path;
}
function last(repository) { return repository.split("/").pop(); }

function label(node) {
  const a = node.attrs || {}, own = repositoryOf(node);
  const unit = (where) => { const short = within(where || ".", own); return short && short !== "." && short !== where.split("/").pop() + "/" ? " (" + short + ")" : ""; };
  if (node.kind === "workload") return (a.workload_kind || "") + " " + (a.name || "") + unit(a.unit);
  if (node.kind === "nomad-task") return "Nomad task " + [a.job, a.group, a.task].filter(Boolean).join("/");
  if (node.kind === "sops") return (a.key || node.id) + " (" + within(a.file || "", own) + ")";
  if (node.kind === "file") return (setters.has(node.id) ? "set in " : "") + within(a.path || node.id, own);
  if (node.kind === "env" || node.kind === "shell-env" || node.kind === "github-actions-secret") return a.name || node.id;
  if (node.kind === "github-store") return (a.organisation ? "Organisation " + a.organisation + ": " : "") + "Actions secrets" + (a.outcome && a.outcome !== "listed" ? " (" + a.outcome + ")" : "");
  if (node.kind === "action") return a.name || node.id;
  if (node.kind === "mcp-server") return "MCP server " + (a.name || node.id);
  if (node.kind === "route") return (a.method || "") + " " + (a.path || "");
  if (node.kind === "endpoint") return (a.method || "") + " " + (a.host || "") + (a.path || "");
  if (node.kind === "operation") {
    const raw = node.id.startsWith("operation:") ? node.id.slice(10) : node.id;
    const sep = raw.indexOf(":");
    const prov = a.provider || (sep === -1 ? "" : raw.slice(0, sep));
    const call = a.call || (sep === -1 ? raw : raw.slice(sep + 1));
    return prov && call ? prov + ": " + call : prov || call || node.id;
  }
  if (node.kind === "pinecone-index") return "pinecone index " + (a.host || a.name || "");
  if (node.kind === "entra-app") return a.display_name || a.app_id || node.id;
  if (node.kind === "azure-scope") return a.scope || node.id;
  if (node.kind === "azure-permission") return (a.auth_kind ? a.auth_kind + ": " : "") + (a.permission || "") + (a.resource ? " on " + a.resource : "");
  if (node.kind === "k8s-secret") return (a.name || "") + (a.key ? " \\u00b7 " + a.key : "") + unit(a.unit);
  if (node.kind === "databricks-scope") return (a.workspace ? a.workspace + " \\u00b7 " : "") + (a.scope || "") + (a.outcome === "readable" ? "" : " (" + (a.outcome || "not asked") + ")");
  if (node.kind === "credential") return a.label || node.id;
  if (node.kind === "runtime-reader") return (a.name || "someone") + (a.address ? " from " + a.address : "");
  if (node.kind === "vault-mount") return (a.mount || "") + (a.outcome === "listed" ? "" : " (" + (a.outcome || "not asked") + ")");
  const colon = node.id.indexOf(":");
  return colon === -1 ? node.id : node.id.slice(colon + 1);
}

function short(text, limit) {
  return text.length > limit ? text.slice(0, limit - 1) + "\\u2026" : text;
}

// A box's label cut to fit. A unit in brackets at its end goes first: the box's tooltip and the panel still give it.
// Then its end is kept, where a path's file or a Secret's key tells one box from the next, as far back as a `/` or a
// ` \\u00b7 ` leaves six letters of its start; failing that, the cut is made in the middle.
function fit(text, limit) {
  if (text.length <= limit) return text;
  const bare = text.replace(/ \\([^()]*\\)$/, "");
  if (bare.length <= limit) return bare;
  let tail = "";
  for (const match of bare.matchAll(/\\/| \\u00b7 /g)) {
    if (match.index > 0 && match.index < bare.length - 1 && bare.length - match.index <= limit - 7) { tail = bare.slice(match.index); break; }
  }
  if (tail) return bare.slice(0, limit - 1 - tail.length) + "\\u2026" + tail;
  const head = Math.ceil((limit - 1) * 0.4);
  return bare.slice(0, head) + "\\u2026" + bare.slice(bare.length - (limit - 1 - head));
}

// What links to anything by more than its container: a part linked keeps the scope, mount or Secret it is in.
function linkedIds(edges) {
  const linked = new Set(), up = [];
  for (const edge of edges) {
    if (edge.src === edge.dst) continue;
    if (DERIVED.has(edge.kind)) up.push(edge);
    else { linked.add(edge.src); linked.add(edge.dst); }
  }
  for (let grew = true; grew;) {
    grew = false;
    for (const edge of up) if (linked.has(edge.src) && !linked.has(edge.dst)) { linked.add(edge.dst); grew = true; }
  }
  return linked;
}

function diffShows(id) {
  return Boolean(DIFF) && diffMode !== "off" && (diffAddedNodes.has(id) || diffRemovedNodes.has(id) || diffChangedNodes.has(id));
}

// A link that passes a column passes it in a row of its own, kept free of boxes: one row a column for all the links
// that leave one node, so they run as one line until they part.
const viaId = (left, at) => "\\u0000via\\u0000" + left + "\\u0000" + at;

// The row each node stands at, from the top of its column. Columns start in name order; then, sweeping left to right
// and back, each node is moved toward the mean row of what it links to in other columns, so a link runs as level as
// it can and links cross less. A column keeps a row between boxes, and what links nowhere is packed below the rest.
// With several repositories shown each keeps together under its heading, in the order they had, and is packed.
// Each column of `used` is left in its new order.
function arrange(used, edges, headed) {
  const row = new Map(), column = new Map(), near = new Map(), columns = used.map(([, members]) => [...members]);
  columns.forEach((members, at) => members.forEach((node) => column.set(node.id, at)));
  const link = (one, other) => {
    for (const [a, b] of [[one, other], [other, one]]) {
      if (!near.has(a)) near.set(a, new Set());
      near.get(a).add(b);
    }
  };
  for (const edge of edges) {
    if (!column.has(edge.src) || !column.has(edge.dst) || column.get(edge.src) === column.get(edge.dst)) continue;
    const [left, right] = column.get(edge.src) < column.get(edge.dst) ? [edge.src, edge.dst] : [edge.dst, edge.src];
    let previous = left;
    for (let at = column.get(left) + 1; at < column.get(right); at += 1) {
      const id = viaId(left, at);
      if (!column.has(id)) { column.set(id, at); columns[at].push({ id, via: left }); }
      link(previous, id);
      previous = id;
    }
    link(previous, right);
  }
  columns.forEach((members) => members.forEach((node, index) => row.set(node.id, index)));
  const group = (node) => headed ? repositoryOf(node.via ? byId.get(node.via) : node) || "\\uffff" : "";
  const place = (members, want) => {
    if (headed) {
      let at = 0, previous = null;
      for (const node of members) {
        if (group(node) !== previous) { at += 0.8; previous = group(node); }
        row.set(node.id, at);
        at += 1;
      }
      return;
    }
    // Least squares under the rule of one row apart, by pooling neighbours that would stand too close (isotonic regression).
    const linkedOnes = members.filter((node) => near.has(node.id)), pools = [];
    linkedOnes.forEach((node, index) => {
      pools.push({ sum: want.get(node.id) - index, count: 1 });
      while (pools.length > 1 && pools[pools.length - 2].sum / pools[pools.length - 2].count >= pools[pools.length - 1].sum / pools[pools.length - 1].count) {
        const top = pools.pop();
        pools[pools.length - 1].sum += top.sum;
        pools[pools.length - 1].count += top.count;
      }
    });
    let index = 0;
    for (const pool of pools) {
      const at = Math.max(0, pool.sum / pool.count);
      for (let one = 0; one < pool.count; one += 1, index += 1) row.set(linkedOnes[index].id, at + index);
    }
    let at = linkedOnes.length ? row.get(linkedOnes[linkedOnes.length - 1].id) + 1 : 0;
    for (const node of members) if (!near.has(node.id)) row.set(node.id, at++);
  };
  for (let pass = 0; pass < 8; pass += 1) {
    const order = used.map((_, at) => at);
    if (pass % 2) order.reverse();
    for (const at of order) {
      const members = columns[at], want = new Map(), was = new Map(members.map((node, index) => [node.id, index]));
      for (const node of members) {
        const others = [...(near.get(node.id) || [])];
        want.set(node.id, others.length ? others.reduce((sum, other) => sum + row.get(other), 0) / others.length : row.get(node.id));
      }
      members.sort((a, b) => group(a).localeCompare(group(b)) || (near.has(a.id) ? 0 : 1) - (near.has(b.id) ? 0 : 1)
        || (near.has(a.id) ? want.get(a.id) - want.get(b.id) : 0) || was.get(a.id) - was.get(b.id));
      place(members, want);
    }
  }
  used.forEach((entry, at) => { entry[1] = columns[at].filter((node) => !node.via); });
  return row;
}

const byId = new Map(allNodes.map((node) => [node.id, node]));
const gapsOf = new Map();
for (const gap of gaps) {
  if (!gapsOf.has(gap.node)) gapsOf.set(gap.node, []);
  gapsOf.get(gap.node).push(gap);
}

// What two or more of the chosen repositories share, from what the page holds (`overlap.among`, which a test runs this against).
function sharedAmong(found, chosen) {
  const picked = new Set(chosen), keepTo = (by) => Object.fromEntries(Object.entries(by).filter(([repository]) => picked.has(repository)));
  const entries = [], credentials = [], names = [], calls = [];
  for (const item of found.entries || []) {
    const mine = keepTo(item.repositories);
    if (Object.keys(mine).length >= 2) entries.push(Object.assign({}, item, { repositories: mine }));
  }
  for (const item of found.credentials || []) {
    const used = item.entries.map((one) => ({ entry: one.entry, repositories: one.repositories.filter((repository) => picked.has(repository)) })).filter((one) => one.repositories.length);
    const spread = new Set(used.flatMap((one) => one.repositories));
    if (used.length >= 2 && spread.size >= 2) credentials.push(Object.assign({}, item, { entries: used }));
  }
  for (const item of found.names || []) {
    const mine = keepTo(item.repositories), sets = Object.values(mine).map((held) => JSON.stringify(held));
    if (Object.keys(mine).length >= 2 && new Set(sets).size > 1) names.push(Object.assign({}, item, { repositories: mine }));
  }
  for (const item of found.calls || []) {
    const callers = item.callers.filter((repository) => picked.has(repository));
    if (picked.has(item.serves) && callers.length) calls.push(Object.assign({}, item, { callers }));
  }
  return { entries, credentials, names, calls };
}

// One repository, several, or all: their own nodes, and the shared ones they lead to or come from.
function shown(chosen) {
  if (!chosen.length) return new Set(allNodes.map((node) => node.id));
  const picked = new Set(chosen);
  const keep = new Set(allNodes.filter((node) => picked.has(repositoryOf(node))).map((node) => node.id));
  const queue = [...keep];
  const near = new Map();
  for (const edge of allEdges) {
    if (!near.has(edge.src)) near.set(edge.src, []);
    if (!near.has(edge.dst)) near.set(edge.dst, []);
    near.get(edge.src).push(edge.dst);
    near.get(edge.dst).push(edge.src);
  }
  while (queue.length) {
    for (const other of near.get(queue.pop()) || []) {
      const node = byId.get(other);
      if (node && !keep.has(other) && repositoryOf(node) === "") { keep.add(other); queue.push(other); }
    }
  }
  return keep;
}

const canvas = document.getElementById("canvas"), side = document.getElementById("side");
const picker = document.getElementById("repositories"), chosenSummary = document.getElementById("chosen"), repositoryList = document.getElementById("repository-list"), namingFilter = document.getElementById("naming");
const diffSelect = document.getElementById("diff-mode");
const pathFilterEl = document.getElementById("path-filter"), pathSummaryEl = document.getElementById("path-summary"), pathFromEl = document.getElementById("path-from"), pathToEl = document.getElementById("path-to");
const pathApplyEl = document.getElementById("path-apply"), pathClearEl = document.getElementById("path-clear");
const nonSecretWrap = document.getElementById("non-secret-wrap"), showNonSecretsBox = document.getElementById("show-non-secrets"), nonSecretLabel = document.getElementById("non-secret-label");
const unlinkedWrap = document.getElementById("unlinked-wrap"), showUnlinkedBox = document.getElementById("show-unlinked"), unlinkedLabel = document.getElementById("unlinked-label");
const focusPickBox = document.getElementById("focus-pick");
let showUnlinked = false, focusPick = true, pickView = null, viewIds = new Set();
const configInSecretsWrap = document.getElementById("config-in-secrets-wrap"), showConfigInSecretsBox = document.getElementById("show-config-in-secrets"), configInSecretsLabel = document.getElementById("config-in-secrets-label");
let svg, nodeShapes = new Map(), edgeShapes = [], outOf = new Map(), into = new Map(), carrying = new Map(), current = "", namingMode = "", showNonSecrets = false, showConfigInSecrets = false, goneWithNonSecrets = new Set();
let diffMode = DIFF ? "all" : "off";
let pathFrom = "", pathTo = "", searchPathFrom = "", searchPathTo = "", lastPathResult = null;
let selectedId = "", blastState = null;
// The repositories ticked: none is all of them, one is that one alone (`current`), more is a comparison.
let chosen = [], onlyShared = false;
const comparing = () => chosen.length >= 2;
const ownName = (repository) => repository === "." ? "the tree's top (.)" : last(repository);

function populateDiffFilter() {
  if (!DIFF || !diffSelect) return;
  const s = DIFF.summary || {};
  diffSelect.replaceChildren(
    make("option", { value: "all" }, "Diff overlay: all (+" + (s.nodes_added || 0) + "/-" + (s.nodes_removed || 0) + ")"),
    make("option", { value: "changes" }, "Only changes (" + diffChangedNodes.size + ")"),
    make("option", { value: "added" }, "Added only (+" + (s.nodes_added || 0) + ")"),
    make("option", { value: "removed" }, "Removed only (-" + (s.nodes_removed || 0) + ")"),
    make("option", { value: "off" }, "Hide diff overlay")
  );
  diffSelect.value = diffMode;
  diffSelect.hidden = false;
}
if (DIFF && diffSelect) {
  populateDiffFilter();
  diffSelect.addEventListener("change", () => { diffMode = diffSelect.value; draw(); if (selectedId) pick(selectedId, Boolean(blastState)); else overview(); });
}

function updatePathSummary() {
  if (!pathFilterEl || !pathSummaryEl) return;
  const from = pathFrom || searchPathFrom, to = pathTo || searchPathTo;
  const active = Boolean(from || to);
  pathFilterEl.classList.toggle("path-active", active);
  if (from && to) pathSummaryEl.textContent = "Path: " + short(from, 16) + " -> " + short(to, 16);
  else if (from) pathSummaryEl.textContent = "Subgraph: " + short(from, 22);
  else if (to) pathSummaryEl.textContent = "Subgraph: " + short(to, 22);
  else pathSummaryEl.textContent = "Path filter";
}
function setPathFilter(from, to, closePicker) {
  pathFrom = (from || "").trim();
  pathTo = (to || "").trim();
  if (pathFromEl) pathFromEl.value = pathFrom;
  if (pathToEl) pathToEl.value = pathTo;
  if (closePicker && pathFilterEl) pathFilterEl.open = false;
  updatePathSummary();
  draw();
}
function clearPathFilter(redraw) {
  searchPathFrom = ""; searchPathTo = "";
  const sEl = document.getElementById("search");
  if (sEl && /->/.test(sEl.value)) sEl.value = "";
  pathFrom = ""; pathTo = "";
  if (pathFromEl) pathFromEl.value = "";
  if (pathToEl) pathToEl.value = "";
  if (pathFilterEl) pathFilterEl.open = false;
  updatePathSummary();
  if (redraw !== false) draw();
}
if (pathApplyEl) {
  pathApplyEl.addEventListener("click", () => setPathFilter(pathFromEl ? pathFromEl.value : "", pathToEl ? pathToEl.value : "", true));
}
if (pathClearEl) {
  pathClearEl.addEventListener("click", () => clearPathFilter(true));
}
for (const input of [pathFromEl, pathToEl]) {
  if (input) input.addEventListener("keydown", (event) => {
    if (event.key === "Enter") { event.preventDefault(); setPathFilter(pathFromEl ? pathFromEl.value : "", pathToEl ? pathToEl.value : "", true); }
  });
}

const STORE_NON_SECRET_KINDS = new Set([
  "vault", "aws-secretsmanager", "aws-ssm", "azure-keyvault", "databricks",
  "avp", "external", "github-actions-secret", "gcp-secretmanager", "k8s-secret", "sops",
]);
const nonSecretIds = new Set([
  ...allNodes.filter((n) => (n.attrs || {}).non_secret === "yes").map((n) => n.id),
  ...(DATA.non_secrets || []),
]);
const NOT_HELD_GAPS = new Set(["not-in-store", "scope-not-listed"]);
const notHeldIds = new Set(gaps.filter((g) => NOT_HELD_GAPS.has(g.kind)).map((g) => g.node));
const configInSecretStoreIds = new Set(
  allNodes.filter((n) => STORE_NON_SECRET_KINDS.has(n.kind) && (n.attrs || {}).non_secret === "yes" && !notHeldIds.has(n.id)).map((n) => n.id)
);
const configInSecretVisibleIds = new Set(configInSecretStoreIds);
for (const edge of allEdges) {
  if (edge.kind === "bound-to" && configInSecretStoreIds.has(edge.dst) && nonSecretIds.has(edge.src)) {
    configInSecretVisibleIds.add(edge.src);
  }
}
function configInSecretFor(baseKeep) {
  const stores = new Set();
  for (const id of configInSecretStoreIds) if (baseKeep.has(id)) stores.add(id);
  const visible = new Set(stores);
  if (stores.size) {
    for (const edge of allEdges) {
      if (edge.kind === "bound-to" && stores.has(edge.dst) && baseKeep.has(edge.src) && nonSecretIds.has(edge.src)) {
        visible.add(edge.src);
      }
    }
  }
  return { stores, visible };
}
function updateNonSecretControls(baseKeep) {
  let scopedNonSecrets = 0;
  for (const id of nonSecretIds) if (baseKeep.has(id)) scopedNonSecrets += 1;
  const scopedConfig = configInSecretFor(baseKeep);
  nonSecretWrap.hidden = scopedNonSecrets === 0;
  nonSecretLabel.textContent = "Show non-secrets (" + scopedNonSecrets + ")";
  showNonSecretsBox.checked = showNonSecrets;
  configInSecretsWrap.hidden = scopedConfig.stores.size === 0;
  configInSecretsLabel.textContent = "Show config in secrets (" + scopedConfig.stores.size + ")";
  showConfigInSecretsBox.checked = showNonSecrets || showConfigInSecrets;
  showConfigInSecretsBox.disabled = showNonSecrets;
  return scopedConfig;
}
showNonSecretsBox.addEventListener("change", () => { showNonSecrets = showNonSecretsBox.checked; draw(); overview(); });
showConfigInSecretsBox.addEventListener("change", () => { showConfigInSecrets = showConfigInSecretsBox.checked; draw(); overview(); });
if (showUnlinkedBox) showUnlinkedBox.addEventListener("change", () => { showUnlinked = showUnlinkedBox.checked; draw(); if (selectedId) pick(selectedId, Boolean(blastState)); });
if (focusPickBox) focusPickBox.addEventListener("change", () => { focusPick = focusPickBox.checked; draw(); if (selectedId) pick(selectedId, Boolean(blastState)); });

const NAMING_LABELS = {
  rename: "Ready to rename",
  "wrong-provider": "Wrong provider",
  collision: "Collision",
  blocked: "Blocked",
  "needs-metadata": "Needs metadata",
  "ambiguous-provider": "Ambiguous provider",
  "missing-provider": "Missing provider",
  "not-proven": "Name only, not proven",
};

function matchesNaming(item, mode) {
  if (!mode || !item) return true;
  if (mode === "compliant") return Boolean(item.compliant);
  if (mode === "non-compliant") return !item.compliant;
  return item.status === mode;
}

// The naming counts and keys of what is chosen: all, one repository, or several together.
function namingScope() {
  const byRepo = naming.by_repo || {}, empty = { counts: { total: 0, compliant: 0, non_compliant: 0, by_status: {} }, nodes: [] };
  if (!comparing()) return byRepo[current] || byRepo[""] || empty;
  const counts = { total: 0, compliant: 0, non_compliant: 0, by_status: {} }, nodes = [];
  for (const repository of chosen) {
    const one = byRepo[repository];
    if (!one) continue;
    nodes.push(...(one.nodes || []));
    for (const key of ["total", "compliant", "non_compliant"]) counts[key] += (one.counts || {})[key] || 0;
    for (const [key, value] of Object.entries((one.counts || {}).by_status || {})) counts.by_status[key] = (counts.by_status[key] || 0) + value;
  }
  return { counts, nodes };
}

function populateNamingFilter() {
  if (!naming) return;
  const scoped = namingScope();
  const c = scoped.counts || { total: 0, compliant: 0, non_compliant: 0, by_status: {} };
  const prev = namingMode;
  namingFilter.replaceChildren();
  namingFilter.append(
    make("option", { value: "" }, "Key naming: all (" + (c.total || 0) + ")"),
    make("option", { value: "compliant" }, "Compliant naming (" + (c.compliant || 0) + ")"),
    make("option", { value: "non-compliant" }, "Non-compliant naming (" + (c.non_compliant || 0) + ")")
  );
  const byStatus = c.by_status || {};
  for (const key of Object.keys(NAMING_LABELS)) {
    if (byStatus[key]) namingFilter.append(make("option", { value: key }, NAMING_LABELS[key] + " (" + byStatus[key] + ")"));
  }
  const hasPrev = [...namingFilter.options].some((o) => o.value === prev);
  namingMode = hasPrev ? prev : "";
  namingFilter.value = namingMode;
  namingFilter.hidden = false;
}

if (naming) {
  populateNamingFilter();
  namingFilter.addEventListener("change", () => { namingMode = namingFilter.value; draw(); overview(); });
}

const ordered = repositories.slice().sort();
function choose(names) {
  chosen = ordered.filter((name) => names.includes(name));
  current = chosen.length === 1 ? chosen[0] : "";
  if (!comparing()) onlyShared = false;
  for (const box of repositoryList.querySelectorAll("input")) box.checked = chosen.includes(ordered[Number(box.value)]);
  chosenSummary.textContent = !chosen.length ? "All " + ordered.length + " repositories"
    : chosen.length <= 2 ? "Repositories: " + chosen.map(ownName).join(", ") : chosen.length + " of " + ordered.length + " repositories";
  populateNamingFilter(); draw(); overview();
}
if (repositories.length > 1) {
  picker.hidden = false;
  ordered.forEach((name, at) => {
    // The value is the repository's place in the list: its name is text, and is only ever shown as text.
    const box = make("input", { type: "checkbox", value: String(at) }), row = make("label");
    box.addEventListener("change", () => choose(ordered.filter((_, place) => repositoryList.querySelectorAll("input")[place].checked)));
    row.append(box, document.createTextNode(" " + ownName(name) + (name === "." || last(name) === name ? "" : "  \\u2014  " + name)));
    repositoryList.append(row);
  });
  document.getElementById("compare-all").addEventListener("click", () => choose(ordered));
  document.getElementById("clear-repos").addEventListener("click", () => choose([]));
  chosenSummary.textContent = "All " + ordered.length + " repositories";
}

function filteredByNaming(baseKeep) {
  if (!naming || !namingMode) return baseKeep;
  const byNode = naming.by_node || {};
  const seeds = [];
  for (const id of baseKeep) {
    const item = byNode[id];
    if (item && matchesNaming(item, namingMode)) seeds.push(id);
  }
  const kept = new Set(seeds);
  const outAll = new Map(), inAll = new Map();
  for (const edge of allEdges) {
    if (!baseKeep.has(edge.src) || !baseKeep.has(edge.dst)) continue;
    if (!outAll.has(edge.src)) outAll.set(edge.src, []);
    if (!inAll.has(edge.dst)) inAll.set(edge.dst, []);
    outAll.get(edge.src).push(edge.dst);
    inAll.get(edge.dst).push(edge.src);
  }
  for (const seed of seeds) {
    for (const adj of [outAll, inAll]) {
      const seen = new Set([seed]), q = [seed];
      while (q.length) {
        for (const nxt of adj.get(q.pop()) || []) {
          if (!seen.has(nxt)) { seen.add(nxt); kept.add(nxt); q.push(nxt); }
        }
      }
    }
  }
  return kept;
}

// What the chosen repositories share now, and the entries (with their fields) to mark on the canvas.
function sharedNow() {
  if (!comparing() || !SHARED) return { entries: [], credentials: [], names: [], calls: [] };
  return sharedAmong(SHARED, chosen);
}
function sharedIds(found) {
  const ids = new Set();
  for (const item of found.entries) { ids.add(item.entry); for (const field of item.fields || []) ids.add(field); }
  return ids;
}
// With "only what they share": each shared entry, and what in the chosen repositories leads to it, as `who-uses` names it.
function onlyWhatTheyShare(baseKeep, found) {
  const keep = sharedIds(found);
  for (const item of found.entries) {
    for (const group of (who[item.entry] || {}).uses || []) if (chosen.includes(group.repository)) for (const row of group.rows || []) keep.add(row.node);
    for (const how of Object.values(item.repositories)) for (const id of how.how || []) keep.add(id);
  }
  return new Set([...keep].filter((id) => baseKeep.has(id)));
}

function shellQuote(text) {
  const s = String(text || "");
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(s)) return s;
  return "'" + s.replace(/'/g, "'\\\\''") + "'";
}

function matchesPattern(node, rawPattern) {
  const p = (rawPattern || "").trim().toLowerCase();
  if (!p || !node) return false;
  const own = repositoryOf(node);
  const candidates = [node.id, label(node), own, own ? last(own) : ""].filter(Boolean).map((s) => String(s).toLowerCase());
  if (p.includes("*") || p.includes("?")) {
    const escaped = p.replace(/[.^$+()[\\]{}|\\\\]/g, "\\\\$&").replace(/\\*/g, ".*").replace(/\\?/g, ".");
    const re = new RegExp("^" + escaped + "$");
    return candidates.some((c) => re.test(c));
  }
  return candidates.some((c) => c.includes(p));
}

function edgeHiddenByDiff(edge) {
  if (!DIFF) return false;
  const k = edgeKey(edge);
  if (diffMode === "off" || diffMode === "added") return diffRemovedEdgeKeys.has(k);
  if (diffMode === "removed") return diffAddedEdgeKeys.has(k);
  return false;
}

function pathSubgraph(baseKeep, fromPattern, toPattern) {
  const fromHits = new Set(), toHits = new Set();
  for (const id of baseKeep) {
    const node = byId.get(id);
    if (!node) continue;
    if (fromPattern && matchesPattern(node, fromPattern)) fromHits.add(id);
    if (toPattern && matchesPattern(node, toPattern)) toHits.add(id);
  }
  const activeEdges = allEdges.filter((edge) => baseKeep.has(edge.src) && baseKeep.has(edge.dst) && !edgeHiddenByDiff(edge));
  // Single-sided pattern: isolate everything connected to matching seeds via reach semantics.
  if (!fromPattern || !toPattern) {
    const seeds = fromPattern ? fromHits : toHits;
    const kept = new Set(seeds);
    if (!seeds.size) return { keep: kept, fromHits, toHits, mode: "around" };
    const outTmp = new Map(), inTmp = new Map(), carryTmp = new Map();
    for (const edge of activeEdges) {
      if (!outTmp.has(edge.src)) outTmp.set(edge.src, []);
      if (!inTmp.has(edge.dst)) inTmp.set(edge.dst, []);
      outTmp.get(edge.src).push(edge);
      inTmp.get(edge.dst).push(edge);
      const key = edge.kind === "calls" && (edge.attrs || {}).key;
      if (key && baseKeep.has(key)) {
        if (!carryTmp.has(key)) carryTmp.set(key, []);
        carryTmp.get(key).push(edge);
      }
    }
    const prevOut = outOf, prevIn = into, prevCarry = carrying;
    outOf = outTmp; into = inTmp; carrying = carryTmp;
    for (const seed of seeds) {
      const [a] = reach(seed, outOf, "dst"), [b] = reach(seed, into, "src");
      for (const n of a) kept.add(n);
      for (const n of b) kept.add(n);
    }
    outOf = prevOut; into = prevIn; carrying = prevCarry;
    return { keep: kept, fromHits, toHits, mode: "around" };
  }
  // Two-sided pattern: exact union of all simple paths between fromHits and toHits using
  // Tarjan's biconnected components with leaf and sink boundary splitting (no fan-out through
  // shared files/routes/workloads or shared providers/operations).
  const kept = new Set();
  for (const id of fromHits) if (toHits.has(id)) kept.add(id);
  if (!fromHits.size || !toHits.size) return { keep: kept, fromHits, toHits, mode: "between" };
  const SUPER_S = "\\u0000S", SUPER_T = "\\u0000T";
  const adj = new Map([[SUPER_S, []], [SUPER_T, []]]);
  const realOf = new Map();
  const seenEdge = new Set();
  const addAdj = (a, b) => {
    if (a === b) return;
    const k = a < b ? a + "\\u0001" + b : b + "\\u0001" + a;
    if (seenEdge.has(k)) return;
    seenEdge.add(k);
    if (!adj.has(a)) adj.set(a, []);
    if (!adj.has(b)) adj.set(b, []);
    adj.get(a).push(b);
    adj.get(b).push(a);
  };
  // Put SUPER_T first in SUPER_S's neighbors so (SUPER_S, SUPER_T) is always the first tree edge.
  addAdj(SUPER_S, SUPER_T);
  const isEndpoint = (id) => fromHits.has(id) || toHits.has(id);
  const servedEndpoints = new Set(activeEdges.filter((e) => e.kind === "served-by").map((e) => e.src));
  const onTargetsOf = new Map();
  for (const edge of activeEdges) {
    if (edge.kind === "on") {
      if (!onTargetsOf.has(edge.src)) onTargetsOf.set(edge.src, []);
      onTargetsOf.get(edge.src).push(edge.dst);
    }
  }
  const isBoundary = (id) => {
    const k = (byId.get(id) || {}).kind;
    return LEAF_KINDS.has(k) || (SINK_KINDS.has(k) && !servedEndpoints.has(id));
  };
  const links = [];
  for (const edge of activeEdges) {
    if (CONTAINER_EDGES.has(edge.kind) && !isEndpoint(edge.src) && !isEndpoint(edge.dst)) continue;
    links.push([edge.src, edge.dst, edge.kind]);
    const key = edge.kind === "calls" && (edge.attrs || {}).key;
    if (key && baseKeep.has(key)) links.push([edge.src, key, "call-key"]);
  }
  for (const id of baseKeep) {
    if (isBoundary(id)) continue;
    realOf.set(id, id);
    if (fromHits.has(id)) addAdj(SUPER_S, id);
    if (toHits.has(id)) addAdj(SUPER_T, id);
  }
  for (const [u, v, kind] of links) {
    // Intermediate operation/endpoint -> `on` -> provider/host when the provider/host itself is an endpoint:
    // split per caller so callers reach the endpoint provider without bouncing into each other.
    if ((kind === "sent-to" || kind === "calls") && isBoundary(v) && !isEndpoint(v)) {
      const targets = (onTargetsOf.get(v) || []).filter((t) => isEndpoint(t));
      if (targets.length && (!isBoundary(u) || isEndpoint(u))) {
        const vu = isBoundary(u) ? "\\u0002" + u + "\\u0003" + v : u;
        if (isBoundary(u)) {
          realOf.set(vu, u);
          if (fromHits.has(u)) addAdj(SUPER_S, vu);
          if (toHits.has(u)) addAdj(SUPER_T, vu);
        }
        for (const t of targets) {
          const vOp = "\\u0004" + v + "\\u0003" + u + "\\u0003" + t;
          const vProv = "\\u0002" + t + "\\u0003" + v + "\\u0003" + u;
          realOf.set(vOp, v);
          realOf.set(vProv, t);
          if (fromHits.has(t)) addAdj(SUPER_S, vProv);
          if (toHits.has(t)) addAdj(SUPER_T, vProv);
          addAdj(vu, vOp);
          addAdj(vOp, vProv);
        }
      }
      continue;
    }
    const uBound = isBoundary(u), vBound = isBoundary(v);
    if ((uBound && !isEndpoint(u)) || (vBound && !isEndpoint(v))) continue;
    const vu = uBound ? "\\u0002" + u + "\\u0003" + v : u;
    const vv = vBound ? "\\u0002" + v + "\\u0003" + u : v;
    if (uBound) {
      realOf.set(vu, u);
      if (fromHits.has(u)) addAdj(SUPER_S, vu);
      if (toHits.has(u)) addAdj(SUPER_T, vu);
    }
    if (vBound) {
      realOf.set(vv, v);
      if (fromHits.has(v)) addAdj(SUPER_S, vv);
      if (toHits.has(v)) addAdj(SUPER_T, vv);
    }
    addAdj(vu, vv);
  }
  // Iterative Tarjan's biconnected components from SUPER_S.
  const disc = new Map(), low = new Map();
  let timer = 0;
  const edgeStack = [];
  const callStack = [{ u: SUPER_S, parent: null, idx: 0 }];
  disc.set(SUPER_S, 0); low.set(SUPER_S, 0); timer = 1;
  while (callStack.length) {
    const frame = callStack[callStack.length - 1];
    const neighbors = adj.get(frame.u) || [];
    if (frame.idx < neighbors.length) {
      const v = neighbors[frame.idx++];
      if (v === frame.parent) continue;
      if (!disc.has(v)) {
        disc.set(v, timer); low.set(v, timer); timer += 1;
        edgeStack.push([frame.u, v]);
        callStack.push({ u: v, parent: frame.u, idx: 0 });
      } else if (disc.get(v) < disc.get(frame.u)) {
        edgeStack.push([frame.u, v]);
        if (disc.get(v) < low.get(frame.u)) low.set(frame.u, disc.get(v));
      }
    } else {
      callStack.pop();
      if (frame.parent !== null) {
        const p = frame.parent, u = frame.u;
        if (low.get(u) < low.get(p)) low.set(p, low.get(u));
        if (low.get(u) >= disc.get(p)) {
          const comp = [];
          let hasClosing = false;
          while (edgeStack.length) {
            const pair = edgeStack.pop();
            comp.push(pair);
            if ((pair[0] === SUPER_S && pair[1] === SUPER_T) || (pair[0] === SUPER_T && pair[1] === SUPER_S)) hasClosing = true;
            if (pair[0] === p && pair[1] === u) break;
          }
          if (hasClosing && comp.length > 1) {
            for (const [a, b] of comp) {
              if (realOf.has(a)) kept.add(realOf.get(a));
              if (realOf.has(b)) kept.add(realOf.get(b));
            }
          }
        }
      }
    }
  }
  // Keep endpoints of `calls` edges when a route and its carried key are both kept via the virtual call link.
  for (const edge of activeEdges) {
    const key = edge.kind === "calls" && (edge.attrs || {}).key;
    if (key && kept.has(edge.src) && kept.has(key)) kept.add(edge.dst);
  }
  return { keep: kept, fromHits, toHits, mode: "between" };
}

function narrowKeep(keep) {
  if (DIFF) {
    if (diffMode === "off") {
      for (const id of diffRemovedNodes) keep.delete(id);
    } else if (diffMode === "changes") {
      for (const id of [...keep]) if (!diffChangedNodes.has(id)) keep.delete(id);
    } else if (diffMode === "added") {
      const addedScope = new Set(diffAddedNodes);
      for (const e of DIFF.added_edges || []) { addedScope.add(e[1]); addedScope.add(e[2]); }
      for (const id of [...keep]) if (!addedScope.has(id) || diffRemovedNodes.has(id)) keep.delete(id);
    } else if (diffMode === "removed") {
      const remScope = new Set(diffRemovedNodes);
      for (const e of DIFF.removed_edges || []) { remScope.add(e.src); remScope.add(e.dst); }
      for (const id of [...keep]) if (!remScope.has(id)) keep.delete(id);
    }
  }
  const effFrom = pathFrom || searchPathFrom, effTo = pathTo || searchPathTo;
  if (effFrom || effTo) {
    lastPathResult = pathSubgraph(keep, effFrom, effTo);
    for (const id of [...keep]) if (!lastPathResult.keep.has(id)) keep.delete(id);
  } else {
    lastPathResult = null;
  }
}

function ownProp(obj, key) {
  return obj && Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
}

function edgeInSet(edge, set) {
  return edge.raw ? edge.raw.some((raw) => set.has(raw)) : set.has(edge);
}

// Route `sent-to` links visually through the code (`route` via `calls`, or `file` via evidence)
// that actually sends the key, so keys flow Key -> Code -> Endpoint instead of jumping across the code column.
function routeDisplayEdges(shownEdges, shownIds) {
  const isCodeNode = (id) => {
    const node = byId.get(id);
    return Boolean(node && readers.has(id) && !isTemplatedConfig(node));
  };
  const fileByPath = new Map();
  for (const id of shownIds) {
    const node = byId.get(id);
    if (!node || node.kind !== "file" || isTemplatedConfig(node)) continue;
    const p = typeof (node.attrs || {}).path === "string" && node.attrs.path
      ? node.attrs.path : (id.startsWith("file:") ? id.slice(5) : "");
    if (p) fileByPath.set(p, id);
  }
  const codeKeyPairs = new Map(); // codeId -> Set(keyId)
  const addPair = (codeId, keyId) => {
    let set = codeKeyPairs.get(codeId);
    if (!set) { set = new Set(); codeKeyPairs.set(codeId, set); }
    set.add(keyId);
  };
  const hasPair = (codeId, keyId) => Boolean(codeKeyPairs.has(codeId) && codeKeyPairs.get(codeId).has(keyId));
  for (const edge of shownEdges) {
    if ((edge.kind === "reads" || edge.kind === "sets" || edge.kind === "mentions") && isCodeNode(edge.src)) {
      addPair(edge.src, edge.dst);
    } else if (edge.kind === "set-in" && isCodeNode(edge.dst)) {
      addPair(edge.dst, edge.src);
    }
  }
  // Map key -> (dst -> { all: bool, files: Set(file), sites: Map(file, Set(line)) }) for connected `calls` edges.
  const callsByKeyDst = new Map();
  for (const edge of shownEdges) {
    if (edge.kind !== "calls") continue;
    const key = typeof (edge.attrs || {}).key === "string" ? edge.attrs.key : "";
    if (!key || !hasPair(edge.src, key)) continue;
    let byDst = callsByKeyDst.get(key);
    if (!byDst) { byDst = new Map(); callsByKeyDst.set(key, byDst); }
    let cov = byDst.get(edge.dst);
    if (!cov) { cov = { all: false, files: new Set(), sites: new Map() }; byDst.set(edge.dst, cov); }
    const evs = Array.isArray(edge.evidence) ? edge.evidence : [];
    if (!evs.length) { cov.all = true; continue; }
    for (const ev of evs) {
      if (!ev || typeof ev.file !== "string" || !ev.file) continue;
      if (typeof ev.line === "number" && ev.line > 0) {
        let lines = cov.sites.get(ev.file);
        if (!lines) { lines = new Set(); cov.sites.set(ev.file, lines); }
        lines.add(ev.line);
      } else {
        cov.files.add(ev.file);
      }
    }
  }
  const isCoveredByCall = (cov, file, line) => {
    if (!cov) return false;
    if (cov.all) return true;
    if (!file) return false;
    if (cov.files.has(file)) return true;
    const lines = cov.sites.get(file);
    if (!lines) return false;
    return typeof line === "number" && line > 0 ? lines.has(line) : lines.size > 0;
  };
  const out = [];
  const routedMap = new Map(); // codeId -> Map(dst -> routed edge)
  const addRouted = (codeId, edge) => {
    let byDst = routedMap.get(codeId);
    if (!byDst) { byDst = new Map(); routedMap.set(codeId, byDst); }
    let entry = byDst.get(edge.dst);
    if (!entry) {
      entry = { src: codeId, dst: edge.dst, kind: "sent-to", name: edge.name || "", routed: true, raw: [] };
      byDst.set(edge.dst, entry);
      out.push(entry);
    }
    if (!entry.raw.includes(edge)) entry.raw.push(edge);
  };
  for (const edge of shownEdges) {
    if (edge.kind !== "sent-to" || isCodeNode(edge.src)) {
      out.push(edge);
      continue;
    }
    const evs = Array.isArray(edge.evidence) ? edge.evidence : [];
    const madeFile = typeof (edge.attrs || {}).made_in === "string" ? edge.attrs.made_in : "";
    const madeId = madeFile ? (fileByPath.get(madeFile) || "") : "";
    const madeOk = Boolean(madeId && hasPair(madeId, edge.src));
    const cov = callsByKeyDst.has(edge.src) ? callsByKeyDst.get(edge.src).get(edge.dst) : null;
    if (!evs.length) {
      if (cov && cov.all) continue;
      if (madeOk) { addRouted(madeId, edge); continue; }
      out.push(edge);
      continue;
    }
    let uncovered = false;
    for (const ev of evs) {
      const f = ev && typeof ev.file === "string" ? ev.file : "";
      const line = ev && typeof ev.line === "number" ? ev.line : 0;
      if (isCoveredByCall(cov, f, line)) continue;
      const fid = f ? (fileByPath.get(f) || "") : "";
      if (fid && hasPair(fid, edge.src)) {
        addRouted(fid, edge);
      } else if (madeOk) {
        addRouted(madeId, edge);
      } else {
        uncovered = true;
      }
    }
    if (uncovered) out.push(edge);
  }
  return out;
}

function draw() {
  const found = sharedNow(), marked = sharedIds(found);
  let baseKeep = shown(chosen);
  if (onlyShared) baseKeep = onlyWhatTheyShare(baseKeep, found);
  if (DIFF && diffMode === "off") for (const id of diffRemovedNodes) baseKeep.delete(id);
  const scopedConfig = updateNonSecretControls(baseKeep);
  goneWithNonSecrets = new Set();
  if (!showNonSecrets && nonSecretIds.size) {
    const keepConfig = typeof showConfigInSecrets !== "undefined" && showConfigInSecrets ? scopedConfig.visible : null;
    const hidden = new Set([...nonSecretIds].filter((id) => baseKeep.has(id) && (!keepConfig || !keepConfig.has(id))));
    for (const id of hidden) baseKeep.delete(id);
    // A link of any kind to what is still shown keeps a file, a route or a workload: a file a Secret is sealed in stays, though every name set in it is hidden.
    const linked = new Set(), bare = new Set();
    for (const edge of allEdges) {
      if (baseKeep.has(edge.src) && baseKeep.has(edge.dst)) { linked.add(edge.src); linked.add(edge.dst); }
      else if (hidden.has(edge.dst) && readers.has(edge.src)) bare.add(edge.src);
      else if (hidden.has(edge.src) && readers.has(edge.dst)) bare.add(edge.dst);
    }
    goneWithNonSecrets = new Set([...bare].filter((id) => !linked.has(id)));
    for (const id of goneWithNonSecrets) baseKeep.delete(id);
  }
  const keep = filteredByNaming(baseKeep);
  narrowKeep(keep);
  const inView = allNodes.filter((node) => keep.has(node.id));
  const edges = allEdges.filter((edge) => keep.has(edge.src) && keep.has(edge.dst) && !edgeHiddenByDiff(edge));
  outOf = new Map(); into = new Map(); carrying = new Map();
  for (const edge of edges) {
    const key = edge.kind === "calls" && (edge.attrs || {}).key;
    if (key && keep.has(key)) {
      if (!carrying.has(key)) carrying.set(key, []);
      carrying.get(key).push(edge);
    }
    if (!outOf.has(edge.src)) outOf.set(edge.src, []);
    if (!into.has(edge.dst)) into.set(edge.dst, []);
    outOf.get(edge.src).push(edge);
    into.get(edge.dst).push(edge);
  }
  document.getElementById("counts").textContent =
    ((graph.files || {}).read || 0) + " files read \\u00b7 " + inView.length + " nodes \\u00b7 " + edges.length + " links \\u00b7 " +
    gaps.length + " gaps \\u00b7 " + unresolved.length + " unresolved" +
    (lastPathResult ? " \\u00b7 path filter active" : "") +
    (DIFF && diffMode !== "off" ? " \\u00b7 diff +" + ((DIFF.summary || {}).nodes_added || 0) + "/-" + ((DIFF.summary || {}).nodes_removed || 0) : "");
  viewIds = keep;
  // A store entry or Kubernetes Secret that stands alone is left out unless asked for: one no name is bound to and
  // nothing reads, and a scope, mount or Secret none of whose parts is. The picked node, a gap, a change the diff shows
  // and what a path filter asked for stay.
  const linked = linkedIds(edges);
  const alone = new Set(lastPathResult ? [] : inView.filter((node) => HELD.has(node.kind) && !linked.has(node.id) && node.id !== selectedId
    && !gapsOf.has(node.id) && !diffShows(node.id)).map((node) => node.id));
  if (unlinkedWrap) {
    unlinkedWrap.hidden = alone.size === 0;
    unlinkedLabel.textContent = "Show unlinked (" + alone.size + ")";
    showUnlinkedBox.checked = showUnlinked;
  }
  // With focus on, a pick lays out only what it leads to and what leads to it; the rest of the graph waits for the pick to end.
  pickView = null;
  if (focusPick && selectedId && keep.has(selectedId)) {
    const [after, afterEdges] = reach(selectedId, outOf, "dst"), [before, beforeEdges] = reach(selectedId, into, "src");
    pickView = { nodes: new Set([selectedId, ...after, ...before]), edges: new Set([...afterEdges, ...beforeEdges]) };
    if (blastState && blastState.id === selectedId) {
      const blast = blastRadius(selectedId, blastState.mode);
      for (const id of [...blast.direct, ...blast.copyImpact, ...blast.maybeImpact]) if (keep.has(id)) pickView.nodes.add(id);
      for (const edge of [...blast.directEdges, ...blast.copyEdges]) pickView.edges.add(edge);
    }
  }
  const nodes = pickView ? inView.filter((node) => pickView.nodes.has(node.id))
    : showUnlinked ? inView : inView.filter((node) => !alone.has(node.id));
  const shownIds = new Set(nodes.map((node) => node.id));
  const shownEdges = edges.filter((edge) => shownIds.has(edge.src) && shownIds.has(edge.dst) && (!pickView || pickView.edges.has(edge)));
  const displayEdges = routeDisplayEdges(shownEdges, shownIds);
  // One column per group that has nodes; within a column, a repository's nodes stay together.
  const order = (a, b) => ((repositoryOf(a) || "\\uffff") + "\\u0000" + label(a)).localeCompare((repositoryOf(b) || "\\uffff") + "\\u0000" + label(b));
  const inColumn = (node, title, kinds) => {
    if (title === "Templated config") return isTemplatedConfig(node);
    if (node.kind === "file" && isTemplatedConfig(node)) return false;
    return kinds.includes(node.kind);
  };
  const used = COLUMNS.map(([title, kinds]) => [title, nodes.filter((node) => inColumn(node, title, kinds)).sort(order)]).filter(([, members]) => members.length);
  const known = new Set(COLUMNS.flatMap(([, kinds]) => kinds));
  const other = nodes.filter((node) => !known.has(node.kind)).sort(order);
  if (other.length) used.push(["Other", other]);
  // Columns share the width there is, within limits; past that the canvas scrolls. A label that does not fit is cut,
  // and its full id is in the tooltip and in the panel.
  const room = canvas.clientWidth - 2 * LEFT - 24;
  const WIDTH = Math.max(150, Math.min(300, Math.floor((room - (used.length - 1) * GAP) / Math.max(1, used.length))));
  const LETTERS = Math.max(12, Math.floor((WIDTH - 16) / 7.3));
  // With every repository shown, each column names the repository above its own boxes, and shared things come last.
  const headed = !current && repositories.length > 1;  // all, or several: each headed by its repository
  const rows = arrange(used, displayEdges, headed), position = new Map(), headings = [];
  let tallest = 0;
  used.forEach(([, members], column) => {
    let previous = null;
    for (const node of members) {
      const row = rows.get(node.id), own = repositoryOf(node);
      if (headed && own !== previous) {
        headings.push([column, row - 0.8, own ? last(own) : "shared"]);
        previous = own;
      }
      position.set(node.id, { x: LEFT + column * (WIDTH + GAP), y: TOP + row * ROW, column });
    }
  });
  for (const row of rows.values()) tallest = Math.max(tallest, row + 1);
  svg = make("svg", {
    width: LEFT * 2 + Math.max(1, used.length) * (WIDTH + GAP) - GAP, height: TOP + Math.max(1, tallest) * ROW + 10, role: "img",
    "aria-label": "Graph of what reads which secret and where it is stored",
  });
  const edgeLayer = make("g"), nodeLayer = make("g");
  svg.append(edgeLayer, nodeLayer);
  used.forEach(([title], column) => svg.append(make("text", { class: "column-title", x: LEFT + column * (WIDTH + GAP), y: 20 }, title)));
  for (const [column, row, name] of headings) svg.append(make("text", { class: "repository-title", x: LEFT + column * (WIDTH + GAP) + 2, y: TOP + row * ROW + 14 }, short(name, LETTERS)));
  edgeShapes = [];
  for (const edge of displayEdges) {
    const from = position.get(edge.src), to = position.get(edge.dst);
    const y1 = from.y + BOX / 2, y2 = to.y + BOX / 2;
    let d;
    if (from.column === to.column) {
      const x = from.x + WIDTH, bulge = 26 + Math.min(40, Math.abs(y2 - y1) / 6);
      d = "M" + x + " " + y1 + " C" + (x + bulge) + " " + y1 + "," + (x + bulge) + " " + y2 + "," + x + " " + y2;
    } else {
      // From the left end to the right, through the free row of each column between: curves across the gaps, straight through a column.
      const forward = from.column < to.column, left = forward ? from : to, right = forward ? to : from;
      const points = [[left.x + WIDTH, forward ? y1 : y2]];
      for (let at = left.column + 1; at < right.column; at += 1) {
        const x = LEFT + at * (WIDTH + GAP), y = TOP + rows.get(viaId(forward ? edge.src : edge.dst, at)) * ROW + BOX / 2;
        points.push([x, y], [x + WIDTH, y]);
      }
      points.push([right.x, forward ? y2 : y1]);
      d = "M" + points[0][0] + " " + points[0][1];
      for (let at = 1; at < points.length; at += 1) {
        const [px, py] = points[at - 1], [x, y] = points[at], middle = (px + x) / 2;
        d += at % 2 ? " C" + middle + " " + py + "," + middle + " " + y + "," + x + " " + y : " L" + x + " " + y;
      }
    }
    const rawEdges = edge.raw || [edge];
    const diffEdgeClass = DIFF && diffMode !== "off"
      ? (rawEdges.every((raw) => diffAddedEdgeKeys.has(edgeKey(raw))) ? " diff-added"
        : rawEdges.every((raw) => diffRemovedEdgeKeys.has(edgeKey(raw))) ? " diff-removed" : "") : "";
    const shape = make("path", { class: "edge" + (DERIVED.has(edge.kind) ? " derived" : "") + diffEdgeClass, d });
    const tipBase = edge.raw
      ? "sent-to (" + [...new Set(edge.raw.map((raw) => byId.has(raw.src) ? label(byId.get(raw.src)) : raw.src))].join(", ") + ")"
      : edge.kind + (edge.name ? " " + edge.name : "");
    shape.append(make("title", {}, tipBase + (diffEdgeClass === " diff-added" ? " [added]" : diffEdgeClass === " diff-removed" ? " [removed]" : "")));
    edgeLayer.append(shape);
    edgeShapes.push([edge, shape]);
  }
  nodeShapes = new Map();
  const namingNodes = naming ? naming.by_node || {} : {};
  for (const node of nodes) {
    const at = position.get(node.id);
    const nInfo = namingNodes[node.id];
    const namingClass = nInfo ? (nInfo.compliant ? " naming-ok" : " naming-bad") : "";
    const nonSecretClass = configInSecretStoreIds.has(node.id) ? " config-in-secret" : nonSecretIds.has(node.id) ? " non-secret" : "";
    const diffNodeClass = DIFF && diffMode !== "off"
      ? (diffAddedNodes.has(node.id) ? " diff-added" : diffRemovedNodes.has(node.id) ? " diff-removed" : diffChangedNodes.has(node.id) ? " diff-changed" : "") : "";
    const pathClass = lastPathResult
      ? ((lastPathResult.fromHits.has(node.id) ? " path-from" : "") + (lastPathResult.toHits.has(node.id) ? " path-to" : "")) : "";
    const prefix = DIFF && diffMode !== "off" ? (diffAddedNodes.has(node.id) ? "+ " : diffRemovedNodes.has(node.id) ? "- " : "") : "";
    const group = make("g", { class: "node" + nonSecretClass + namingClass + (gapsOf.has(node.id) ? " gap" : "") + (marked.has(node.id) ? " shared" : "") + diffNodeClass + pathClass, tabindex: 0, role: "button", transform: "translate(" + at.x + "," + at.y + ")" });
    group.append(make("rect", { width: WIDTH, height: BOX, rx: 6 }), make("text", { x: 8, y: 15 }, fit(prefix + label(node), LETTERS)), make("title", {}, node.id));
    group.addEventListener("click", () => pick(node.id));
    group.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); pick(node.id); } });
    nodeLayer.append(group);
    nodeShapes.set(node.id, group);
  }
  canvas.replaceChildren(svg);
  if (!inView.length) {
    if (lastPathResult) {
      const box = make("div", { class: "empty" });
      const effFrom = pathFrom || searchPathFrom, effTo = pathTo || searchPathTo;
      const msg = lastPathResult.mode === "between"
        ? "No path found between \\"" + effFrom + "\\" (" + lastPathResult.fromHits.size + " matches) and \\"" + effTo + "\\" (" + lastPathResult.toHits.size + " matches)."
        : "No nodes matched \\"" + (effFrom || effTo) + "\\".";
      const resetBtn = make("button", { class: "action-btn", type: "button" }, "Clear path filter");
      resetBtn.addEventListener("click", () => clearPathFilter(true));
      box.append(make("p", {}, msg), resetBtn);
      canvas.replaceChildren(box);
    } else if (onlyShared) {
      canvas.replaceChildren(make("p", { class: "empty" }, "The repositories chosen share nothing the files show."));
    } else if (DIFF && diffMode !== "all" && diffMode !== "off") {
      canvas.replaceChildren(make("p", { class: "empty" }, "No nodes match the active diff filter."));
    }
  }
  else if (!nodes.length) canvas.replaceChildren(make("p", { class: "empty" }, "Nothing shown links to anything: tick \\u201cShow unlinked\\u201d to see it."));
  if (blastState && nodeShapes.has(blastState.id)) applyBlastHighlights(blastState.id, blastState.mode);
  search();
}

// Everything a node leads to, and everything that leads to it. A call says which key it carries, and
// that key's link to where it is sent goes from the key, not from the route that calls: so the walk
// takes it along. From a route, a key is sent only where the route's own calls carry it: the key that
// guards a route is read by it, and sent elsewhere by others. Files, routes and workloads are leaf
// boundaries when reached from another node so one secret never fans out into unrelated secrets in
// the same file or route. Container edges (in-scope, in-mount, in-store) and dead-end parent edges
// (part-of, in-secret with no outgoing link) are not followed forward.
const LEAF_KINDS = new Set(["file", "route", "workload"]);
const CONTAINER_EDGES = new Set(["in-scope", "in-mount", "in-store"]);
const PARENT_EDGES = new Set(["part-of", "in-secret"]);
const SINK_KINDS = new Set(["endpoint", "operation", "pinecone-index", "provider", "host", "action", "mcp-server", "entra-app", "azure-scope", "azure-permission"]);
function reach(start, table, end) {
  const seen = new Set([start]), found = new Set(), queue = [start];
  const forward = end === "dst";
  const startKind = (byId.get(start) || {}).kind;
  const fromRoute = forward && startKind === "route";
  const fromFile = forward && startKind === "file";
  const filePathOf = (id) => {
    const node = byId.get(id);
    if (!node || node.kind !== "file") return "";
    return typeof (node.attrs || {}).path === "string" && node.attrs.path
      ? node.attrs.path : (id.startsWith("file:") ? id.slice(5) : "");
  };
  const startFilePath = fromFile ? filePathOf(start) : "";
  const fromSink = !forward && SINK_KINDS.has(startKind);
  const edgeFiles = (edge) => {
    const files = new Set();
    for (const ev of Array.isArray(edge.evidence) ? edge.evidence : []) {
      if (ev && typeof ev.file === "string" && ev.file) files.add(ev.file);
    }
    if (typeof (edge.attrs || {}).made_in === "string" && edge.attrs.made_in) files.add(edge.attrs.made_in);
    return files;
  };
  const visit = (id) => {
    if (seen.has(id)) return;
    seen.add(id);
    if (!LEAF_KINDS.has((byId.get(id) || {}).kind)) queue.push(id);
  };
  const sends = (key, to) => (outOf.get(key) || []).filter((edge) => edge.kind === "sent-to" && edge.dst === to);
  const onTargets = (dst) => {
    for (const on of outOf.get(dst) || []) {
      if (on.kind !== "on") continue;
      found.add(on);
      seen.add(on.dst);
    }
  };
  // Forward from a secret/name reached during a backward walk: where it is sent (`sent-to`) and its provider/host (`on`).
  const destinations = (key) => {
    for (const edge of outOf.get(key) || []) {
      if (edge.kind !== "sent-to") continue;
      found.add(edge);
      seen.add(edge.dst);
      onTargets(edge.dst);
    }
  };
  // Backward to a key: the routes that call with it, and where, without walking to what else calls there.
  const callers = (key) => {
    for (const call of carrying.get(key) || []) {
      for (const edge of [call, ...sends(key, call.dst)]) found.add(edge);
      seen.add(call.dst);
      onTargets(call.dst);
      visit(call.src);
    }
  };
  const hasRealOut = (id) => (outOf.get(id) || []).some((edge) => !CONTAINER_EDGES.has(edge.kind) && !PARENT_EDGES.has(edge.kind));
  // When walking backward from a sink, gather all sending files per key across the sink closure first
  // so clicking one operation does not drag in unrelated files that only read the same env name for other calls.
  const sentFilesByKey = new Map();
  if (fromSink) {
    const sinkSeen = new Set([start]), sinkQ = [start];
    while (sinkQ.length) {
      for (const edge of table.get(sinkQ.pop()) || []) {
        if ((edge.kind === "on" || edge.kind === "allows") && !sinkSeen.has(edge.src)) {
          sinkSeen.add(edge.src);
          sinkQ.push(edge.src);
        } else if (edge.kind === "sent-to") {
          const files = edgeFiles(edge);
          if (!files.size) sentFilesByKey.set(edge.src, null);
          else if (sentFilesByKey.get(edge.src) !== null) {
            if (!sentFilesByKey.has(edge.src)) sentFilesByKey.set(edge.src, new Set());
            const kept = sentFilesByKey.get(edge.src);
            for (const f of files) kept.add(f);
          }
        }
      }
    }
  }
  const keyFileFilter = (key) => {
    if (!fromSink || !sentFilesByKey.has(key)) return null;
    const allowed = sentFilesByKey.get(key);
    if (!allowed) return null;
    const matched = (table.get(key) || []).some((e) => (e.kind === "reads" || e.kind === "sets" || e.kind === "mentions") && allowed.has(filePathOf(e.src)));
    return matched ? allowed : null;
  };
  if (!forward && !fromSink) callers(start);
  while (queue.length) {
    const cur = queue.pop();
    const allowedFiles = keyFileFilter(cur);
    for (const edge of table.get(cur) || []) {
      if (fromRoute && edge.kind === "sent-to") continue;
      if (fromFile && edge.kind === "sent-to") {
        const files = edgeFiles(edge);
        if (files.size && !files.has(startFilePath)) continue;
      }
      if (allowedFiles && (edge.kind === "reads" || edge.kind === "sets" || edge.kind === "mentions") && (byId.get(edge.src) || {}).kind === "file") {
        if (!allowedFiles.has(filePathOf(edge.src))) continue;
      }
      if (forward && CONTAINER_EDGES.has(edge.kind)) continue;
      if (forward && PARENT_EDGES.has(edge.kind) && !hasRealOut(edge.dst)) continue;
      found.add(edge);
      visit(edge[end]);
      const key = edge.kind === "calls" && (edge.attrs || {}).key;
      if (forward && key && byId.has(key)) {
        for (const sent of sends(key, edge.dst)) found.add(sent);
        visit(key);
      }
      if (!forward && !fromSink && edge.kind !== "sent-to" && edge.kind !== "on") {
        callers(edge.src);
        destinations(edge.src);
      }
    }
  }
  return [seen, found];
}

function heading(text, into) { (into || side).append(make("h2", {}, text)); }

function places(edge) {
  const found = (edge.evidence || []).map((e) => e.file + ":" + e.line);
  return found.length > 4 ? found.slice(0, 4).join(", ") + ", +" + (found.length - 4) + " more" : found.join(", ");
}

function linkTo(id, text) {
  if (!byId.has(id)) return make("span", { class: "mono" }, text || id);
  const button = make("button", { class: "link", type: "button", title: id }, text || id);
  button.addEventListener("click", () => pick(id));
  return button;
}

function listEdges(title, found, end) {
  if (!found.length) return;
  heading(title);
  const list = make("ul");
  for (const edge of found) {
    const item = make("li");
    item.append(make("span", { class: "where" }, edge.kind + (edge.name ? " " + edge.name : "") + " "), linkTo(edge[end]));
    const told = edge.attrs || {};
    if (told.key) item.append(make("span", { class: "where" }, " with "), linkTo(told.key));
    if (told.how && told.how !== "handler") item.append(make("span", { class: "where" }, " (" + told.how + ")"));
    if (told.binding === "one-of-several") item.append(make("span", { class: "where" }, told.where ? " [one of several: " + told.where + "]" : " [one of several]"));
    const where = places(edge);
    if (where) item.append(make("div", { class: "where" }, where));
    list.append(item);
  }
  side.append(list);
}

// A line of the audit, with the node it is about made a link: the line as `keylineage audit` prints it, after its id.
function finding(item) {
  const entry = make("li");
  const text = (item.line || "").trim(), id = item.node || "";
  const rest = text.startsWith(id) ? text.slice(id.length).trim() : text;
  const node = byId.get(id), own = node ? repositoryOf(node) : "";
  entry.append(linkTo(id, node ? label(node) + (own && own !== "." && !current ? "  (" + last(own) + ")" : "") : id));
  if (rest) entry.append(make("div", { class: "where" }, rest.replace(/ {3}/g, " \\u00b7 ")));
  return entry;
}

const CLASSES = { "Dead candidates": "dead", "Broken references": "broken", "Not known": "unknown" };

// A list of the panel, folded past 30, each item a line built by `row`.
function sharedList(title, items, row, caveat) {
  const box = make("details", { class: "group use" });
  box.open = items.length <= 30;
  box.append(make("summary", {}, title + " (" + items.length + ")"));
  if (caveat) box.append(make("p", { class: "caveat" }, caveat));
  const list = make("ul");
  for (const item of items) list.append(row(item));
  box.append(list);
  side.append(box);
}
function byRepository(repositories, show) {
  const lines = make("div");
  for (const [repository, held] of Object.entries(repositories)) {
    const line = make("div", { class: "where" }, ownName(repository) + ": ");
    show(line, held);
    lines.append(line);
  }
  return lines;
}

function compare() {
  side.replaceChildren();
  heading("What " + (chosen.length <= 3 ? chosen.map(ownName).join(", ") : chosen.length + " repositories") + " share");
  for (const repository of chosen) {
    const line = make("p", { class: "summary" });
    const alone = make("button", { class: "link", type: "button" }, ownName(repository));
    alone.addEventListener("click", () => choose([repository]));
    line.append(alone, document.createTextNode(": " + ((audits[repository] || {}).summary || "").replace(/^keylineage audit: /, "")));
    side.append(line);
  }
  const toggle = make("label", { class: "toggle" }), box = make("input", { type: "checkbox" });
  box.checked = onlyShared;
  box.addEventListener("change", () => { onlyShared = box.checked; draw(); });
  toggle.append(box, document.createTextNode(" Only what they share"));
  side.append(toggle);
  if (!SHARED) {
    side.append(make("p", { class: "empty" }, "This page holds no who-uses data, so what the repositories share cannot be told: make it again with this version of keylineage."));
    return;
  }
  const found = sharedNow();
  if (found.entries.length) sharedList("The same store entry", found.entries, (item) => {
    const entry = make("li");
    entry.append(linkTo(item.entry, byId.has(item.entry) ? label(byId.get(item.entry)) : item.entry));
    if ((item.fields || []).length) entry.append(make("div", { class: "where" }, "fields: " + item.fields.map((id) => id.split("#").pop()).join(", ")));
    entry.append(byRepository(item.repositories, (line, held) => {
      held.how.forEach((id, at) => { if (at) line.append(document.createTextNode(", ")); line.append(linkTo(id, byId.has(id) ? label(byId.get(id)) : id)); });
      if (held.more) line.append(document.createTextNode(" and " + held.more + " more"));
      if (held.stated) line.append(document.createTextNode(" (stated by a person, not shown by the files)"));
    }));
    return entry;
  }, "Each repository uses it, as who-uses follows it: through Secrets, workloads and --deploys.");
  if (found.credentials.length) sharedList("The same credential, under different entries", found.credentials, (item) => {
    const entry = make("li");
    entry.append(make("span", { class: "mono" }, item.credential));
    for (const one of item.entries) {
      const line = make("div", { class: "where" });
      line.append(linkTo(one.entry, byId.has(one.entry) ? label(byId.get(one.entry)) : one.entry), document.createTextNode(": " + one.repositories.map(ownName).join(", ")));
      entry.append(line);
    }
    return entry;
  }, "A statement of copies says these entries hold one credential: a rotation replaces each.");
  if (found.names.length) sharedList("The same name, bound differently", found.names, (item) => {
    const entry = make("li");
    entry.append(make("span", { class: "mono" }, item.name));
    entry.append(byRepository(item.repositories, (line, held) => {
      if (!held.length) line.append(document.createTextNode("bound to no entry traced"));
      held.forEach((id, at) => { if (at) line.append(document.createTextNode(", ")); line.append(linkTo(id, byId.has(id) ? label(byId.get(id)) : id)); });
    }));
    return entry;
  }, "A question, not a finding: the same name may hold different keys, or one key kept in two places.");
  if (found.calls.length) sharedList("Calls between them", found.calls, (item) => {
    const entry = make("li");
    entry.append(document.createTextNode(item.callers.map(ownName).join(", ") + " calls "), linkTo(item.route, byId.has(item.route) ? label(byId.get(item.route)) : item.route), document.createTextNode(" of " + ownName(item.serves)));
    for (const detail of item.mismatch) {
      const line = make("p");
      line.append(make("span", { class: "tag" }, "key-mismatch"), document.createTextNode(detail));
      entry.append(line);
    }
    return entry;
  });
  if (!found.entries.length && !found.credentials.length && !found.names.length && !found.calls.length) {
    side.append(make("p", { class: "empty" }, "They share nothing the files show. A key shared through a store keylineage did not read, or by copying a value by hand, does not show here; nothing joins across repositories by a name alone."));
  }
}

function renderDiffOverview() {
  if (!DIFF) return;
  const s = DIFF.summary || {};
  const banner = make("div", { class: "diff-banner" });
  banner.append(make("h2", {}, "Diff overlay"));
  banner.append(make("p", { class: "summary" },
    "+" + (s.facts_added || 0) + " facts, -" + (s.facts_removed || 0) + " facts \\u00b7 " +
    "+" + (s.findings_opened || 0) + " new findings, -" + (s.findings_closed || 0) + " resolved"));
  banner.append(make("p", { class: "rests" },
    "Nodes: +" + (s.nodes_added || 0) + " added, -" + (s.nodes_removed || 0) + " removed \\u00b7 Files read: " + (s.files_old || 0) + " -> " + (s.files_new || 0)));
  if (s.schema_mismatch) banner.append(make("p", { class: "caveat" }, s.schema_mismatch));
  if (!(s.facts_added || s.facts_removed || s.nodes_added || s.nodes_removed || s.findings_opened || s.findings_closed)) {
    banner.append(make("p", { class: "caveat" }, "Nothing changed between base and head."));
  }
  const row = make("div", { class: "action-row" });
  for (const [val, text] of [["all", "All"], ["changes", "Only changes"], ["added", "Added"], ["removed", "Removed"]]) {
    const btn = make("button", { class: "action-btn" + (diffMode === val ? " active" : ""), type: "button" }, text);
    btn.addEventListener("click", () => {
      diffMode = val;
      if (diffSelect) diffSelect.value = val;
      draw();
      overview();
    });
    row.append(btn);
  }
  banner.append(row);
  side.append(banner);
  const diffFindingRow = (item) => {
    const li = make("li");
    li.append(make("span", { class: "tag " + (item.group === "broken" ? "bad" : item.group === "dead" ? "" : "muted") }, item.kind), linkTo(item.node, byId.has(item.node) ? label(byId.get(item.node)) : item.node));
    if (item.detail) li.append(make("div", { class: "where" }, item.detail));
    return li;
  };
  if ((DIFF.opened_findings || []).length) {
    const box = make("details", { class: "group broken" });
    box.open = DIFF.opened_findings.length <= 30;
    box.append(make("summary", {}, "New findings (" + DIFF.opened_findings.length + ")"));
    const list = make("ul");
    for (const item of DIFF.opened_findings) list.append(diffFindingRow(item));
    box.append(list);
    side.append(box);
  }
  if ((DIFF.closed_findings || []).length) {
    const box = make("details", { class: "group use" });
    box.open = DIFF.closed_findings.length <= 30;
    box.append(make("summary", {}, "Resolved findings (" + DIFF.closed_findings.length + ")"));
    const list = make("ul");
    for (const item of DIFF.closed_findings) list.append(diffFindingRow(item));
    box.append(list);
    side.append(box);
  }
  if ((DIFF.added_nodes || []).length) {
    const box = make("details", { class: "group use" });
    box.open = DIFF.added_nodes.length <= 20;
    box.append(make("summary", {}, "Added nodes (" + DIFF.added_nodes.length + ")"));
    const list = make("ul");
    for (const id of DIFF.added_nodes) {
      const li = make("li");
      li.append(make("span", { class: "tag ok" }, "+"), linkTo(id, byId.has(id) ? label(byId.get(id)) : id));
      list.append(li);
    }
    box.append(list);
    side.append(box);
  }
  if ((DIFF.removed_nodes || []).length) {
    const box = make("details", { class: "group broken" });
    box.open = DIFF.removed_nodes.length <= 20;
    box.append(make("summary", {}, "Removed nodes (" + DIFF.removed_nodes.length + ")"));
    const list = make("ul");
    for (const node of DIFF.removed_nodes) {
      const li = make("li");
      li.append(make("span", { class: "tag bad" }, "-"), linkTo(node.id, label(node)));
      list.append(li);
    }
    box.append(list);
    side.append(box);
  }
}

function overview() {
  selectedId = "";
  blastState = null;
  if (pickView) draw();
  clearBlastClasses();
  for (const shape of nodeShapes.values()) shape.classList.remove("on");
  for (const [, shape] of edgeShapes) shape.classList.remove("on");
  if (svg) svg.classList.remove("picking");
  if (comparing()) return compare();
  side.replaceChildren();
  renderDiffOverview();
  const found = audits[current] || audits[""] || { summary: "", rests_on: [], groups: [], in_use: [] };
  heading(current ? "Audit of " + last(current) : "Audit");
  side.append(make("p", { class: "summary" }, (found.summary || "").replace(/^keylineage audit: /, "")));
  for (const line of found.rests_on || []) side.append(make("p", { class: "rests" }, line.trim()));
  for (const group of found.groups || []) {
    const box = make("details", { class: "group " + (CLASSES[group.title] || "") });
    box.open = group.total <= 30;
    box.append(make("summary", {}, group.title + " (" + group.total + ")"));
    for (const section of group.sections || []) {
      const [title, ...caveat] = (section.line || "").trim().split(": ");
      box.append(make("h3", {}, title));
      if (caveat.length) box.append(make("p", { class: "caveat" }, caveat.join(": ")));
      // A group put in order shows each part of it under its own line, and folds the rest: every name is still there.
      for (const rank of section.ranks || []) {
        const [name, ...why] = (rank.line || "").trim().split(": ");
        const list = make("ul");
        for (const item of rank.items || []) list.append(finding(item));
        if (rank.rank === "rest") {
          const fold = make("details", { class: "rest" });
          fold.append(make("summary", {}, name), list);
          box.append(fold);
          continue;
        }
        box.append(make("h4", {}, name));
        if (why.length) box.append(make("p", { class: "caveat" }, why.join(": ")));
        box.append(list);
      }
      if ((section.ranks || []).length) continue;
      const list = make("ul");
      for (const item of section.items || []) list.append(finding(item));
      box.append(list);
    }
    side.append(box);
  }
  if ((found.in_use || []).length) {
    const box = make("details", { class: "group use" });
    box.append(make("summary", {}, "In use (" + found.in_use.length + ")"));
    const list = make("ul");
    for (const item of found.in_use) list.append(finding(item));
    box.append(list);
    side.append(box);
  }
  if (naming) {
    const scoped = namingScope();
    const byNode = naming.by_node || {};
    const items = (scoped.nodes || []).map((id) => byNode[id]).filter((item) => item && matchesNaming(item, namingMode));
    const c = scoped.counts || { total: 0, compliant: 0, non_compliant: 0 };
    const box = make("details", { class: "group " + (c.non_compliant ? "broken" : "use") });
    box.open = Boolean(namingMode) || c.non_compliant > 0;
    box.append(make("summary", {}, "Key naming: " + (c.compliant || 0) + " compliant, " + (c.non_compliant || 0) + " non-compliant"));
    if (items.length) {
      const list = make("ul");
      for (const item of items) {
        const entry = make("li");
        const tagClass = item.compliant ? "tag ok" : "tag bad";
        entry.append(make("span", { class: tagClass }, item.status), linkTo(item.node, item.name + (item.repository && item.repository !== "." && !current ? "  (" + last(item.repository) + ")" : "")));
        const arrow = item.target && item.target !== item.name ? " -> " + item.target + " \\u00b7 " : "";
        entry.append(make("div", { class: "where" }, arrow + (item.detail || "")));
        list.append(entry);
      }
      box.append(list);
    } else {
      box.append(make("p", { class: "empty" }, "No keys match the active naming filter."));
    }
    side.append(box);
  }
  if ((found.config_in_secrets || []).length) {
    const box = make("details", { class: "group" });
    box.append(make("summary", {}, "Config in secrets (" + found.config_in_secrets.length + ")"));
    box.append(make("p", { class: "caveat" }, "Stored in secret stores, looks like non-secret configuration; consider moving to plain config or Actions vars.*"));
    const list = make("ul");
    for (const item of found.config_in_secrets) list.append(finding(item));
    box.append(list);
    side.append(box);
  }
  if (!(found.groups || []).length && !(found.in_use || []).length && !(found.config_in_secrets || []).length && !naming) side.append(make("p", { class: "empty" }, "Nothing to report."));
  side.append(make("p", { class: "empty" }, "Click any box to see what it reads, what fills it, and where each fact was read."));
  const more = make("details", { class: "more" });
  more.append(make("summary", {}, "Unresolved (" + unresolved.length + ")" + (notes.length ? " and not read (" + notes.length + ")" : "")));
  const unresolvedList = make("ul");
  for (const entry of unresolved) {
    const item = make("li");
    item.append(make("div", { class: "mono" }, entry.text || ""), make("div", { class: "where" }, entry.file + ":" + entry.line + " \\u00b7 " + (entry.reason || "")));
    unresolvedList.append(item);
  }
  for (const note of notes) unresolvedList.append(make("li", { class: "where" }, note.file + " \\u00b7 " + note.kind));
  more.append(unresolvedList);
  side.append(more);
}

function copyable(text, title) {
  const box = make("div", { class: "cmd-box" });
  const head = make("div", { class: "cmd-head" });
  const button = make("button", { class: "copy", type: "button" }, "Copy");
  button.addEventListener("click", () => {
    const done = () => { button.textContent = "Copied"; setTimeout(() => { button.textContent = "Copy"; }, 1500); };
    if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, () => { button.textContent = "Select it and copy"; });
    else button.textContent = "Select it and copy";
  });
  head.append(make("span", { class: "cmd-label" }, title || "Command"), button);
  box.append(head, make("pre", { class: "command" }, text));
  return box;
}

const QUERYABLE_STORE_KINDS = new Set([
  "vault", "aws-secretsmanager", "aws-ssm", "azure-keyvault", "databricks",
  "gcp-secretmanager", "github-actions-secret", "avp", "external", "sops", "kms-key",
]);

function commandsSection(id) {
  const node = byId.get(id);
  if (!node) return;
  heading("CLI commands");
  if (diffRemovedNodes.has(id)) {
    side.append(make("p", { class: "caveat" }, "Removed in head: run these commands against the base graph."));
  }
  const quoted = shellQuote(id);
  side.append(copyable("keylineage explain <SOURCE> " + quoted, "Explain"));
  if (Object.prototype.hasOwnProperty.call(who, id) || (QUERYABLE_STORE_KINDS.has(node.kind) && (node.attrs || {}).automatic !== "yes")) {
    side.append(copyable("keylineage who-uses <SOURCE> " + quoted, "Who uses"));
  }
  const cleanInfo = ownProp(cleanPlans, id);
  if (cleanInfo) {
    if (cleanInfo.status === "ready" && cleanInfo.command) {
      side.append(copyable(cleanInfo.command, "Clean plan (recoverable delete)"));
      if (cleanInfo.note) side.append(make("p", { class: "caveat" }, "Note: " + cleanInfo.note + "."));
    } else if (cleanInfo.reason) {
      side.append(make("p", { class: "where" }, "Clean plan unavailable: " + cleanInfo.reason));
    }
    for (const b of cleanInfo.bindings || []) {
      side.append(copyable(b.command, "Clean unused binding (" + b.name + ")"));
    }
  }
}

let _fullGraphCache = null;
function fullGraphIndex() {
  if (_fullGraphCache) return _fullGraphCache;
  const out = new Map(), inc = new Map(), carry = new Map(), credCopies = new Map(), nodeCreds = new Map();
  const fieldsByBase = new Map(), runtimeKinds = new Set();
  for (const n of graphNodes) {
    const hash = typeof n.id === "string" ? n.id.indexOf("#") : -1;
    if (hash > 0) {
      const base = n.id.slice(0, hash);
      const baseNode = byId.get(base);
      if (!baseNode || baseNode.kind === n.kind) {
        if (!fieldsByBase.has(base)) fieldsByBase.set(base, []);
        fieldsByBase.get(base).push(n.id);
      }
    }
  }
  for (const edge of graphEdges) {
    if (!out.has(edge.src)) out.set(edge.src, []);
    if (!inc.has(edge.dst)) inc.set(edge.dst, []);
    out.get(edge.src).push(edge);
    inc.get(edge.dst).push(edge);
    if ((byId.get(edge.src) || {}).kind === "runtime-reader") {
      const dstKind = (byId.get(edge.dst) || {}).kind;
      if (dstKind) runtimeKinds.add(dstKind);
    }
    const key = edge.kind === "calls" && (edge.attrs || {}).key;
    if (key) {
      if (!carry.has(key)) carry.set(key, []);
      carry.get(key).push(edge);
    }
    if (edge.kind === "copy-of") {
      if (!credCopies.has(edge.dst)) credCopies.set(edge.dst, new Set());
      if (!nodeCreds.has(edge.src)) nodeCreds.set(edge.src, new Set());
      credCopies.get(edge.dst).add(edge.src);
      nodeCreds.get(edge.src).add(edge.dst);
    }
  }
  _fullGraphCache = { out, inc, carry, credCopies, nodeCreds, fieldsByBase, runtimeKinds };
  return _fullGraphCache;
}

const BLAST_SKIP_IN = new Set(["sent-to", "on", "calls", "in-scope", "in-mount", "in-store", "copy-of"]);
const CONTAINER_KINDS = new Set(["aws-store", "azure-vault", "vault-mount", "databricks-scope", "gcp-store", "github-store"]);
const NON_UNREAD_NOTES = new Set(["keylineage-output", "bindings-not-compared", "probe-not-joined"]);
const DEAD_GAP_KINDS = new Set(["no-reference-read", "no-consumer-read"]);
const BLOCKER_GAP_KINDS = new Set([
  "file-not-read", "organisation-not-named", "mount-not-written", "vault-not-written",
  "name-not-written", "version-not-known", "backend-not-stated", "workspace-not-stated",
  "account-not-stated", "server-not-stated", "not-probed", "not-visible",
  "kustomization-not-applied", "read-not-used", "workflow-env-unused",
  "multiple-bindings", "copies-disagree",
]);
const ROTATABLE_KINDS = new Set([
  "vault", "aws-secretsmanager", "aws-ssm", "azure-keyvault", "databricks", "databricks-scope",
  "vault-mount", "avp", "external", "github-actions-secret", "github-store", "aws-store",
  "azure-vault", "gcp-secretmanager", "gcp-store", "sops", "kms-key", "k8s-secret", "env",
  "shell-env", "credential", "provider", "host", "endpoint", "operation", "pinecone-index",
  "action", "mcp-server", "entra-app", "azure-scope", "azure-permission",
]);

function blastRadius(id, mode) {
  const idx = fullGraphIndex();
  const startNode = byId.get(id) || {};
  const startKind = startNode.kind || "";
  const direct = new Set([id]), directEdges = new Set();
  const copyImpact = new Set(), copyEdges = new Set();
  const maybeImpact = new Set(), fallbackNotes = new Map();
  const baseId = id.split("#")[0];
  // A field named `ENTRY#key` is a field of the entry even where no probe joined them.
  const fieldsOf = (entry) => idx.fieldsByBase.get(entry) || [];
  const ownAndChildren = new Set([id, baseId]);
  for (const edge of idx.inc.get(id) || []) {
    if (edge.kind === "in-secret" || (CONTAINER_KINDS.has(startKind) && CONTAINER_EDGES.has(edge.kind))) {
      ownAndChildren.add(edge.src);
      for (const field of fieldsOf(edge.src)) ownAndChildren.add(field);
    }
  }
  for (const field of fieldsOf(id)) ownAndChildren.add(field);
  const creds = new Set();
  for (const candidate of ownAndChildren) {
    for (const c of idx.nodeCreds.get(candidate) || []) creds.add(c);
  }
  const siblingCopies = new Set();
  for (const cred of creds) {
    for (const copyId of idx.credCopies.get(cred) || []) {
      if (!ownAndChildren.has(copyId)) siblingCopies.add(copyId);
    }
  }
  const filePathOf = (nid) => {
    const n = byId.get(nid);
    if (!n || n.kind !== "file") return "";
    return typeof (n.attrs || {}).path === "string" && n.attrs.path
      ? n.attrs.path : (nid.startsWith("file:") ? nid.slice(5) : "");
  };
  const edgeFiles = (edge) => {
    const files = new Set();
    for (const ev of Array.isArray(edge.evidence) ? edge.evidence : []) {
      if (ev && typeof ev.file === "string" && ev.file) files.add(ev.file);
    }
    if (typeof (edge.attrs || {}).made_in === "string" && edge.attrs.made_in) files.add(edge.attrs.made_in);
    return files;
  };
  const mergeWho = (targetId, hitNodes) => {
    const w = ownProp(who, targetId);
    if (!w) return;
    for (const group of w.uses || []) {
      for (const row of group.rows || []) if (byId.has(row.node)) hitNodes.add(row.node);
    }
    for (const item of w.stated || []) {
      if (item.same) {
        if (byId.has(item.node)) hitNodes.add(item.node);
        for (const row of item.rows || []) if (byId.has(row.node)) hitNodes.add(row.node);
      }
    }
    for (const item of w.possibly || []) {
      if (byId.has(item.node)) maybeImpact.add(item.node);
    }
  };
  const propagateFrom = (seeds, hitNodes, hitEdges, keyFileAllow) => {
    const queue = [];
    const enqueue = (nid) => {
      if (hitNodes.has(nid)) return;
      hitNodes.add(nid);
      if (!LEAF_KINDS.has((byId.get(nid) || {}).kind)) queue.push(nid);
    };
    for (const s of seeds) { hitNodes.add(s); queue.push(s); }
    // Credential node: rotating/deleting breaks every store holding a copy.
    for (const s of seeds) {
      if ((byId.get(s) || {}).kind === "credential") {
        for (const edge of idx.inc.get(s) || []) {
          if (edge.kind === "copy-of") {
            hitEdges.add(edge);
            if (!hitNodes.has(edge.src)) { hitNodes.add(edge.src); queue.push(edge.src); }
          }
        }
      }
    }
    const wholeParentsSeen = new Set(), expandedFields = new Set(), whoCandidates = new Set(seeds);
    while (queue.length) {
      const cur = queue.pop();
      const curKind = (byId.get(cur) || {}).kind;
      whoCandidates.add(cur);
      if (!expandedFields.has(cur)) {
        expandedFields.add(cur);
        for (const field of fieldsOf(cur)) enqueue(field);
      }
      const allowContainerIn = CONTAINER_KINDS.has(curKind);
      let allowedFiles = null;
      if (keyFileAllow && keyFileAllow.has(cur)) {
        const cand = keyFileAllow.get(cur);
        if (cand && (idx.inc.get(cur) || []).some((e) => (e.kind === "reads" || e.kind === "sets" || e.kind === "mentions") && cand.has(filePathOf(e.src)))) {
          allowedFiles = cand;
        }
      }
      for (const edge of idx.inc.get(cur) || []) {
        if (BLAST_SKIP_IN.has(edge.kind) && !(allowContainerIn && CONTAINER_EDGES.has(edge.kind))) continue;
        if (allowedFiles && (edge.kind === "reads" || edge.kind === "sets" || edge.kind === "mentions") && (byId.get(edge.src) || {}).kind === "file") {
          if (!allowedFiles.has(filePathOf(edge.src))) continue;
        }
        hitEdges.add(edge);
        const src = edge.src;
        if ((edge.attrs || {}).binding === "one-of-several") {
          fallbackNotes.set(src, (edge.attrs || {}).where || "one of several bindings");
        }
        enqueue(src);
      }
      // A field/key (`part-of`, `in-secret`) is also consumed by anything that reads or mounts its whole parent secret.
      for (const edge of idx.out.get(cur) || []) {
        if (!PARENT_EDGES.has(edge.kind)) continue;
        const parent = edge.dst;
        if (wholeParentsSeen.has(parent)) continue;
        wholeParentsSeen.add(parent);
        let parentUsed = false;
        for (const pEdge of idx.inc.get(parent) || []) {
          if (BLAST_SKIP_IN.has(pEdge.kind) || PARENT_EDGES.has(pEdge.kind)) continue;
          parentUsed = true;
          hitEdges.add(edge);
          hitNodes.add(parent);
          hitEdges.add(pEdge);
          if ((pEdge.attrs || {}).binding === "one-of-several") {
            fallbackNotes.set(pEdge.src, (pEdge.attrs || {}).where || "one of several bindings");
          }
          enqueue(pEdge.src);
        }
        if (parentUsed) whoCandidates.add(parent);
      }
      // If deleting a file/workload/route/nomad-task itself, also inspect direct outgoing sets/serves/calls/manages.
      if (cur === id && (LEAF_KINDS.has(curKind) || curKind === "nomad-task")) {
        for (const edge of idx.out.get(cur) || []) {
          if (edge.kind === "sets" || edge.kind === "calls" || edge.kind === "served-by" || edge.kind === "manages") {
            hitEdges.add(edge);
            if (!hitNodes.has(edge.dst)) {
              hitNodes.add(edge.dst);
              if (edge.kind === "sets" || edge.kind === "manages") queue.push(edge.dst);
            }
          }
        }
      }
    }
    // Add external destinations (`sent-to` -> `on`) and routes carrying any impacted key (`calls`).
    if (!SINK_KINDS.has(startKind)) {
      for (const nodeId of [...hitNodes]) {
        if (nodeId !== id && LEAF_KINDS.has((byId.get(nodeId) || {}).kind)) continue;
        for (const edge of idx.out.get(nodeId) || []) {
          if (edge.kind !== "sent-to") continue;
          hitEdges.add(edge);
          hitNodes.add(edge.dst);
          for (const on of idx.out.get(edge.dst) || []) {
            if (on.kind === "on") { hitEdges.add(on); hitNodes.add(on.dst); }
          }
        }
        for (const call of idx.carry.get(nodeId) || []) {
          hitEdges.add(call);
          hitNodes.add(call.src);
          hitNodes.add(call.dst);
          for (const on of idx.out.get(call.dst) || []) {
            if (on.kind === "on") { hitEdges.add(on); hitNodes.add(on.dst); }
          }
        }
      }
    }
    // Merge `who-uses` data after edge traversal so fallbackNotes and edge highlights are never skipped.
    for (const candidate of whoCandidates) mergeWho(candidate, hitNodes);
  };
  if (SINK_KINDS.has(startKind)) {
    // Sink node (provider/host/operation/endpoint/...): walk backward through `on`/`allows`, then `calls`/`sent-to`, then consumers.
    const sinkSeen = new Set([id]), sinkQ = [id];
    while (sinkQ.length) {
      const cur = sinkQ.pop();
      for (const edge of idx.inc.get(cur) || []) {
        if ((edge.kind === "on" || edge.kind === "allows") && !sinkSeen.has(edge.src)) {
          sinkSeen.add(edge.src);
          direct.add(edge.src);
          directEdges.add(edge);
          sinkQ.push(edge.src);
        }
      }
    }
    const callerSeeds = new Set(), keyFileAllow = new Map();
    for (const sinkId of sinkSeen) {
      for (const edge of idx.inc.get(sinkId) || []) {
        if (edge.kind === "calls") {
          directEdges.add(edge);
          direct.add(edge.src);
          callerSeeds.add(edge.src);
          const key = (edge.attrs || {}).key;
          if (key && byId.has(key)) { direct.add(key); callerSeeds.add(key); }
        } else if (edge.kind === "sent-to") {
          directEdges.add(edge);
          direct.add(edge.src);
          callerSeeds.add(edge.src);
          const files = edgeFiles(edge);
          if (!files.size) keyFileAllow.set(edge.src, null);
          else if (keyFileAllow.get(edge.src) !== null) {
            if (!keyFileAllow.has(edge.src)) keyFileAllow.set(edge.src, new Set());
            const kept = keyFileAllow.get(edge.src);
            for (const f of files) kept.add(f);
          }
        }
      }
    }
    if (callerSeeds.size) propagateFrom([...callerSeeds], direct, directEdges, keyFileAllow);
  } else {
    const initialSeeds = [id];
    // Rotating a `#field` of a non-Vault, non-K8s secret writes the whole entry, so its parent and sibling fields rotate too.
    if (mode === "rotate" && baseId !== id && byId.has(baseId) && startKind !== "vault" && startKind !== "k8s-secret") {
      initialSeeds.push(baseId);
    }
    propagateFrom(initialSeeds, direct, directEdges, null);
  }
  if (mode === "rotate" && siblingCopies.size) {
    propagateFrom([...siblingCopies], copyImpact, copyEdges, null);
    for (const n of direct) copyImpact.delete(n);
    for (const e of directEdges) copyEdges.delete(e);
  }
  for (const n of direct) maybeImpact.delete(n);
  for (const n of copyImpact) maybeImpact.delete(n);

  const affected = new Set([...direct, ...copyImpact]);
  affected.delete(id);
  const repos = new Set(), workloads = [], routes = [], files = [], bindings = [], sinks = [], runtime = [];
  for (const nid of [...affected].sort()) {
    const n = byId.get(nid);
    if (!n) continue;
    const own = repositoryOf(n);
    if (own) repos.add(own);
    if (n.kind === "workload" || n.kind === "nomad-task") workloads.push(nid);
    else if (n.kind === "route") routes.push(nid);
    else if (n.kind === "file") files.push(nid);
    else if (n.kind === "runtime-reader") runtime.push(nid);
    else if (SINK_KINDS.has(n.kind)) sinks.push(nid);
    else bindings.push(nid);
  }

  // Collect conservative blockers & blind-spot cautions so simulations never falsely mark an unverified change safe.
  const blockers = [], cautions = [];
  const addUnique = (arr, text) => { if (text && !arr.includes(text)) arr.push(text); };
  const checkedIds = [...ownAndChildren].filter((nid) => byId.has(nid));
  const unusedRefIds = new Set();
  for (const cid of checkedIds) {
    const w = ownProp(who, cid);
    for (const row of (w && w.unused) || []) unusedRefIds.add(row.node);
  }
  const unusedRefs = [...unusedRefIds].sort();
  let accessedAt = "";
  let hasProbeStore = false;
  for (const cid of checkedIds) {
    for (const edge of idx.out.get(cid) || []) {
      if (CONTAINER_EDGES.has(edge.kind)) {
        hasProbeStore = true;
        const when = typeof (edge.attrs || {}).accessed_at === "string" ? edge.attrs.accessed_at : "";
        if (when && when > accessedAt) accessedAt = when;
      }
    }
  }
  const pinnedVersions = [];
  for (const cid of checkedIds) {
    for (const edge of idx.inc.get(cid) || []) {
      const ver = typeof (edge.attrs || {}).version === "string" ? edge.attrs.version : "";
      if (!ver || (cid.startsWith("gcp-sm:") && ver === "latest")) continue;
      pinnedVersions.push(edge.src + " (version " + ver + ")");
    }
  }
  let hasDeadGap = false;
  for (const cid of checkedIds) {
    for (const gap of gapsOf.get(cid) || []) {
      if (DEAD_GAP_KINDS.has(gap.kind)) { hasDeadGap = true; continue; }
      const msg = gap.kind + (gap.detail ? ": " + String(gap.detail) : "");
      if (BLOCKER_GAP_KINDS.has(gap.kind)) addUnique(blockers, msg);
      else addUnique(cautions, msg);
    }
  }
  if (maybeImpact.size) {
    addUnique(blockers, maybeImpact.size + " unverified possible consumer" + (maybeImpact.size === 1 ? "" : "s") + " may hold the same key.");
  }
  if (unusedRefs.length) {
    addUnique(blockers, unusedRefs.length + " unused reference" + (unusedRefs.length === 1 ? " still points" : "s still point") + " here — remove " + (unusedRefs.length === 1 ? "it" : "them") + " and re-scan before " + (mode === "rotate" ? "rotating." : "deleting."));
  }
  if (accessedAt) {
    addUnique(blockers, "Store recorded runtime retrieval on " + accessedAt + " — something outside the scanned repositories may still read it.");
  }
  const cleanInfo = ownProp(cleanPlans, id);
  const rotateRefusals = ownProp(notOffered, id);
  const rotInfo = ownProp(rotations, id);
  if (mode === "delete") {
    if (siblingCopies.size) {
      addUnique(blockers, "Another copy of this credential exists (may be kept as a fallback or in another region). Verify before deleting.");
    }
    if (cleanInfo && cleanInfo.status === "blocked" && cleanInfo.reason) addUnique(blockers, cleanInfo.reason);
    else if (cleanInfo && cleanInfo.status === "no-undo" && cleanInfo.reason) addUnique(cautions, cleanInfo.reason);
    if (HELD.has(startKind) && !hasDeadGap && !hasProbeStore) {
      addUnique(cautions, "This entry was not confirmed by a store probe; unscanned repositories or services may still read it.");
    }
    if (!HELD.has(startKind) && startKind !== "credential") {
      addUnique(cautions, "Deleting a " + (startKind || "graph") + " node is not verified by a store probe; external callers, scripts, or dynamic code may still depend on it.");
    }
  } else {
    for (const why of Array.isArray(rotateRefusals) ? rotateRefusals : []) addUnique(blockers, why);
    if (rotInfo) {
      for (const [copy, reasons] of Object.entries(rotInfo.refused || {})) {
        addUnique(blockers, "Rotation leaves out " + copy + ": " + reasons.join(". ") + ".");
      }
      if ((rotInfo.by_hand || []).length) {
        addUnique(cautions, "Copies not written by an automated plan must be replaced by hand: " + rotInfo.by_hand.join(", ") + ".");
      }
    } else if (!(Array.isArray(rotateRefusals) && rotateRefusals.length)) {
      addUnique(cautions, "No automated rotation recipe covers this node; coordinate rotation at the credential source and verify every consumer.");
    }
    if (pinnedVersions.length) {
      addUnique(blockers, pinnedVersions.length + " reference" + (pinnedVersions.length === 1 ? " pins" : "s pin") + " a specific version and will keep reading the old value after rotation until updated by hand.");
    }
    if (siblingCopies.size) {
      addUnique(cautions, "Rotating invalidates the credential across " + siblingCopies.size + " sibling " + (siblingCopies.size === 1 ? "copy" : "copies") + " — every copy must be updated together.");
    }
  }
  const unreadNotes = notes.filter((n) => n && !NON_UNREAD_NOTES.has(n.kind));
  if (unreadNotes.length) {
    addUnique(cautions, unreadNotes.length + " file" + (unreadNotes.length === 1 ? "" : "s") + " in this scan could not be read in full and may still reference this.");
  }
  if (unresolved.length) {
    addUnique(cautions, unresolved.length + " unresolved dynamic reference" + (unresolved.length === 1 ? " exists" : "s exist") + " in the scanned repositories and could point here.");
  }
  const hasRuntimeSignal = idx.runtimeKinds.has(startKind)
    || (startKind === "aws-secretsmanager" && hasProbeStore && !accessedAt);
  if (!hasRuntimeSignal) {
    addUnique(cautions, "No runtime audit logs or CloudTrail reads for this store are in this graph — unscanned repositories, external services, or manual jobs may still use this.");
  }
  const isCleanSafe = mode === "delete"
    && affected.size === 0
    && blockers.length === 0
    && cautions.length === 0
    && maybeImpact.size === 0
    && siblingCopies.size === 0
    && unusedRefs.length === 0
    && Boolean(cleanInfo && cleanInfo.status === "ready");

  return {
    id, mode, direct, directEdges, copyImpact, copyEdges, siblingCopies, maybeImpact, fallbackNotes,
    affected, repos: [...repos].sort(), workloads, routes, files, bindings, sinks, runtime,
    unusedRefs, blockers, cautions, isCleanSafe,
  };
}

function clearBlastClasses() {
  if (svg) svg.classList.remove("blasting");
  for (const shape of nodeShapes.values()) shape.classList.remove("blast-target", "blast-hit", "blast-copy", "blast-maybe");
  for (const [, shape] of edgeShapes) shape.classList.remove("blast-edge", "blast-copy-edge");
}

function applyBlastHighlights(id, mode) {
  const result = blastRadius(id, mode);
  clearBlastClasses();
  if (svg) {
    svg.classList.remove("picking");
    svg.classList.add("blasting");
  }
  for (const [nid, shape] of nodeShapes) {
    shape.classList.toggle("blast-target", nid === id);
    shape.classList.toggle("blast-hit", nid !== id && result.direct.has(nid));
    shape.classList.toggle("blast-copy", result.copyImpact.has(nid));
    shape.classList.toggle("blast-maybe", result.maybeImpact.has(nid));
  }
  for (const [edge, shape] of edgeShapes) {
    const directHit = edgeInSet(edge, result.directEdges)
      && (!edge.raw || (result.direct.has(edge.src) && result.direct.has(edge.dst)));
    const copyHit = !directHit && edgeInSet(edge, result.copyEdges)
      && (!edge.raw || ((result.copyImpact.has(edge.src) || result.direct.has(edge.src)) && (result.copyImpact.has(edge.dst) || result.direct.has(edge.dst))));
    shape.classList.toggle("blast-edge", directHit);
    shape.classList.toggle("blast-copy-edge", copyHit);
  }
  return result;
}

function renderBlastPanel(id, mode, result) {
  const totalImpact = result.affected.size;
  const cardState = totalImpact === 0 ? (result.isCleanSafe ? " safe" : " caution") : (mode === "rotate" ? " rotate" : "");
  const card = make("div", { class: "blast-card" + cardState });
  const verb = mode === "rotate" ? "Rotating" : "Deleting";
  card.append(make("h3", {}, "Blast radius: " + verb + " this node"));
  if (totalImpact === 0) {
    const suffix = result.isCleanSafe ? "."
      : mode === "rotate" ? " — rotating may still affect unscanned consumers." : " — verify before deleting.";
    card.append(make("p", { class: "summary" }, "No active consumers found in the scanned graph" + suffix));
    if (result.isCleanSafe) {
      card.append(make("p", { class: "caveat" }, "Only the scanned repositories were checked; confirm runtime activity before deleting."));
    }
  } else {
    card.append(make("p", { class: "summary" }, totalImpact + " impacted node" + (totalImpact === 1 ? "" : "s") +
      (result.repos.length ? " across " + result.repos.length + " repositor" + (result.repos.length === 1 ? "y" : "ies") : "") + "."));
  }
  const stats = make("div", { class: "blast-stats" });
  const addPill = (count, labelText) => { if (count) stats.append(make("span", { class: "stat-pill" }, count + " " + labelText)); };
  addPill(result.repos.length, result.repos.length === 1 ? "repo" : "repos");
  addPill(result.workloads.length, result.workloads.length === 1 ? "workload" : "workloads");
  addPill(result.routes.length, result.routes.length === 1 ? "route" : "routes");
  addPill(result.files.length, result.files.length === 1 ? "file" : "files");
  addPill(result.sinks.length, result.sinks.length === 1 ? "destination" : "destinations");
  addPill(result.runtime.length, "runtime");
  if (mode === "rotate" && result.copyImpact.size) addPill(result.copyImpact.size, "via sibling copies");
  if (result.blockers.length) addPill(result.blockers.length, result.blockers.length === 1 ? "blocker" : "blockers");
  if (result.cautions.length) addPill(result.cautions.length, result.cautions.length === 1 ? "caution" : "cautions");
  if (stats.children.length) card.append(stats);

  if (result.blockers.length || result.cautions.length) {
    const warnBox = make("details", { class: "rest" });
    warnBox.open = result.blockers.length > 0 || totalImpact === 0;
    warnBox.append(make("summary", {}, "Warnings & blind spots (" + (result.blockers.length + result.cautions.length) + ")"));
    const list = make("ul");
    for (const msg of result.blockers) {
      const li = make("li");
      li.append(make("span", { class: "tag bad" }, "blocker"), document.createTextNode(msg));
      list.append(li);
    }
    for (const msg of result.cautions) {
      const li = make("li");
      li.append(make("span", { class: "tag" }, "caution"), document.createTextNode(msg));
      list.append(li);
    }
    warnBox.append(list);
    card.append(warnBox);
  }

  let hiddenImpact = 0;
  for (const nid of result.affected) if (!nodeShapes.has(nid)) hiddenImpact += 1;
  if (hiddenImpact > 0) {
    const note = make("p", { class: "caveat" }, hiddenImpact + " impacted node" + (hiddenImpact === 1 ? " is" : "s are") + " outside the current canvas filter. ");
    const reveal = make("button", { class: "link", type: "button" }, "Show full graph");
    reveal.addEventListener("click", () => {
      const keepId = id, keepMode = mode;
      onlyShared = false;
      clearPathFilter(false);
      namingMode = "";
      populateNamingFilter();
      showNonSecrets = true;
      if (showNonSecretsBox) showNonSecretsBox.checked = true;
      choose([]);
      blastState = { id: keepId, mode: keepMode };
      pick(keepId, true);
    });
    note.append(reveal);
    card.append(note);
  }

  const addSection = (title, ids, badge) => {
    if (!ids.length) return;
    const box = make("details", { class: "rest" });
    box.open = ids.length <= 12;
    box.append(make("summary", {}, title + " (" + ids.length + ")"));
    const list = make("ul");
    for (const nid of ids) {
      const li = make("li");
      if (badge) li.append(make("span", { class: "tag " + badge[0] }, badge[1]));
      else if (result.copyImpact.has(nid)) li.append(make("span", { class: "tag" }, "sibling copy"));
      li.append(linkTo(nid, byId.has(nid) ? label(byId.get(nid)) : nid));
      if (result.fallbackNotes.has(nid)) li.append(make("div", { class: "where" }, "has fallback binding: " + result.fallbackNotes.get(nid)));
      list.append(li);
    }
    box.append(list);
    card.append(box);
  };

  if (result.repos.length) {
    card.append(make("p", { class: "where" }, "Repositories: " + result.repos.map(ownName).join(", ")));
  }
  addSection("Workloads & tasks", result.workloads);
  addSection("Routes", result.routes);
  addSection("Files", result.files);
  addSection("External destinations", result.sinks);
  addSection("Runtime readers", result.runtime);
  addSection("Bindings & secrets", result.bindings);
  if (result.unusedRefs.length) {
    addSection("Unused references still pointing here", result.unusedRefs, ["", "remove first"]);
  }
  if (result.siblingCopies.size) {
    if (mode === "rotate") {
      addSection("Sibling copies also invalidated on rotate", [...result.siblingCopies].sort(), ["", "must rotate together"]);
    } else {
      addSection("Other copies of this credential (unaffected by deleting this entry)", [...result.siblingCopies].sort(), ["ok", "kept"]);
    }
  }
  if (result.maybeImpact.size) {
    addSection("May also be affected (unverified)", [...result.maybeImpact].sort(), ["muted", "possible"]);
  }
  const exitBtn = make("button", { class: "action-btn", type: "button" }, "Exit simulation");
  exitBtn.addEventListener("click", () => { blastState = null; pick(id); });
  const exitRow = make("div", { class: "action-row" });
  exitRow.append(exitBtn);
  card.append(exitRow);
  side.append(card);
}

function renderNodeDiff(id) {
  if (!DIFF) return;
  if (diffAddedNodes.has(id)) {
    const p = make("p");
    p.append(make("span", { class: "tag ok" }, "added in head"), document.createTextNode("Not present in the base graph."));
    side.append(p);
  } else if (diffRemovedNodes.has(id)) {
    const p = make("p");
    p.append(make("span", { class: "tag bad" }, "removed from base"), document.createTextNode("Present in base, absent in head."));
    side.append(p);
  } else if (diffChangedNodes.has(id)) {
    const p = make("p");
    p.append(make("span", { class: "tag" }, "changed in diff"), document.createTextNode("Links or findings on this node changed between base and head."));
    side.append(p);
  }
  const opened = (DIFF.opened_findings || []).filter((f) => f.node === id);
  const closed = (DIFF.closed_findings || []).filter((f) => f.node === id);
  if (opened.length || closed.length) {
    heading("Diff findings");
    const list = make("ul");
    for (const f of opened) {
      const li = make("li");
      li.append(make("span", { class: "tag bad" }, "+ " + f.kind), document.createTextNode(f.detail || ""));
      list.append(li);
    }
    for (const f of closed) {
      const li = make("li");
      li.append(make("span", { class: "tag ok" }, "- " + f.kind), document.createTextNode(f.detail || ""));
      list.append(li);
    }
    side.append(list);
  }
}

function rotation(id) {
  const found = ownProp(rotations, id), against = ownProp(notOffered, id);
  if (!found && !against) return;
  heading("Rotate");
  if (!found) {
    side.append(make("p", { class: "where" }, "No rotation is offered here. " + against.join(". ") + "."));
    return;
  }
  const commands = found.commands || {};
  const recipes = (found.suggested || []).filter((recipe) => Object.prototype.hasOwnProperty.call(commands, recipe));
  const available = Object.keys(commands);
  const catalogProviders = found.catalog_providers || [];
  if (!recipes.length && !available.length) {
    const why = found.providers.length
      ? "It is sent to " + found.providers.join(", ") + ". No rotation recipe is available for this credential type."
      : "Which credential this is, the files do not say, so no rotation recipe is offered.";
    side.append(make("p", { class: "where" }, why));
    return;
  }
  const told = found.providers.length
    ? "It is sent to " + found.providers.join(", ") + ". "
    : catalogProviders.length
      ? "Bound under a default key name for " + catalogProviders.join(", ") + " (not proven by a call site). "
      : "Which credential this is, the files do not say. ";
  side.append(make("p", { class: "where" }, told + "Fill in what is in <ANGLE BRACKETS>, run it in a terminal, read the plan, then approve its hash with `keylineage rotate apply`. This page runs nothing."));
  if (found.copies.length) {
    const written = found.copies.filter((copy) => !found.by_hand.includes(copy));
    const plain = found.by_hand.filter((copy) => !(found.refused || {})[copy]);
    side.append(make("p", { class: "where" }, "This is a copy of a credential also held in " + found.copies.join(", ") + ". " +
      (written.length ? "The plan writes " + written.join(", ") + " as well. " : "") +
      (plain.length ? "Replace " + plain.join(", ") + " by hand, or with a plan of its own: no recipe writes there with this one." : "")));
    for (const copy of Object.keys(found.refused || {})) side.append(make("p", { class: "where" }, "The plan leaves out " + copy + ". " + found.refused[copy].join(". ") + "."));
  }
  if (recipes.length) {
    for (const recipe of recipes) {
      side.append(make("h3", {}, recipe));
      side.append(copyable(commands[recipe], "Rotate plan (" + recipe + ")"));
    }
    return;
  }
  // Unknown credential type: let the user pick a recipe from a drop-down instead of dumping all of them.
  const picker = make("select", { "aria-label": "Rotation recipe" });
  picker.append(make("option", { value: "" }, "Choose a recipe\u2026"));
  for (const recipe of available) picker.append(make("option", { value: recipe }, recipe));
  const slot = make("div");
  picker.addEventListener("change", () => {
    slot.replaceChildren();
    if (picker.value && Object.prototype.hasOwnProperty.call(commands, picker.value)) {
      slot.append(copyable(commands[picker.value], "Rotate plan (" + picker.value + ")"));
    }
  });
  side.append(picker, slot);
}

// Who uses a store entry, as `keylineage who-uses` says it: its consumers by repository, its copies', and, apart, what may hold the same key.
function whoRows(rows, list) {
  for (const row of rows || []) {
    const item = make("li", row.depth ? { class: "deeper" } : {});
    item.append(make("span", { class: "where" }, row.what + " "), linkTo(row.node));
    if (row.note) item.append(make("span", { class: "where" }, row.note));
    if (row.places) item.append(make("div", { class: "where" }, row.places));
    list.append(item);
  }
}
function whoGroups(groups) {
  for (const group of groups || []) {
    side.append(make("h3", {}, group.repository || "in no repository"));
    const list = make("ul");
    whoRows(group.rows, list);
    side.append(list);
  }
}
function whoUses(id) {
  const found = ownProp(who, id);
  if (!found) return;
  heading("Who uses it");
  if (!(found.uses || []).length) side.append(make("p", { class: "empty" }, "Nothing that was read."));
  whoGroups(found.uses);
  if ((found.unused || []).length) {
    side.append(make("h3", {}, "References nothing read uses (" + found.unused.length + ")"));
    const list = make("ul");
    whoRows(found.unused, list);
    side.append(list);
  }
  for (const copy of found.copies || []) {
    heading("Copy of " + copy.credential);
    side.append(linkTo(copy.entry));
    whoGroups(copy.uses);
  }
  for (const [same, title] of [[true, "Stated to hold this key"], [false, "Stated to hold another key"]]) {
    const said = (found.stated || []).filter((item) => item.same === same);
    if (!said.length) continue;
    heading(title + " (" + said.length + ")");
    side.append(make("p", { class: "caveat" }, "What a person said, not what the files show."));
    const list = make("ul");
    for (const item of said) {
      const entry = make("li");
      entry.append(linkTo(item.node), make("div", { class: "where" }, item.file + ":" + item.line + (item.known ? "" : " \u00b7 no such read is in this graph")));
      list.append(entry);
      whoRows(item.rows, list);
    }
    side.append(list);
  }
  if ((found.possibly || []).length) {
    heading("Possibly also (" + found.possibly.length + ")");
    side.append(make("p", { class: "caveat" }, "May hold the same key; not joined to this entry, and counted nowhere."));
    const list = make("ul");
    for (const item of found.possibly) {
      const entry = make("li");
      entry.append(linkTo(item.node), make("div", { class: "where" }, item.why));
      list.append(entry);
      whoRows(item.rows, list);
    }
    side.append(list);
  }
}

function namingDetail(id) {
  if (!naming) return;
  const item = ownProp(naming.by_node, id);
  if (!item) return;
  heading("Key naming");
  const statusLine = make("p");
  statusLine.append(make("span", { class: item.compliant ? "tag ok" : "tag bad" }, item.status), document.createTextNode(item.detail || ""));
  side.append(statusLine);
  if (item.target && item.target !== item.name) {
    side.append(make("p", { class: "mono" }, item.name + " -> " + item.target));
  }
  const segs = Object.entries(item.segments || {});
  if (segs.length) {
    const list = make("ul");
    for (const [k, v] of segs) list.append(make("li", { class: "mono" }, k + " = " + v));
    side.append(list);
  }
  if (item.command) {
    side.append(make("p", { class: "where" }, "Run this in a terminal, review the diff and hash, then approve with `keylineage naming apply`. This page runs nothing."));
    side.append(copyable(item.command, "Naming plan"));
  }
}

function pick(id, keepBlast) {
  const node = byId.get(id);
  if (!node) return;
  selectedId = id;
  if (!keepBlast) blastState = null;
  if (focusPick || !nodeShapes.has(id)) {
    draw();
    canvas.scrollTop = 0;
    canvas.scrollLeft = 0;
  }
  if (!nodeShapes.has(id)) {
    if (!showNonSecrets) {
      if (configInSecretVisibleIds.has(id)) {
        if (!showConfigInSecrets) { showConfigInSecrets = true; showConfigInSecretsBox.checked = true; draw(); }
      } else if (nonSecretIds.has(id) || goneWithNonSecrets.has(id)) {
        showNonSecrets = true; showNonSecretsBox.checked = true; draw();
      }
    }
    if (!nodeShapes.has(id) && (pathFrom || pathTo || searchPathFrom || searchPathTo)) {
      clearPathFilter(true);
    }
    if (!nodeShapes.has(id) && DIFF && diffMode !== "all") {
      diffMode = "all";
      if (diffSelect) diffSelect.value = "all";
      draw();
    }
    if (!nodeShapes.has(id) && naming && namingMode) { namingMode = ""; populateNamingFilter(); draw(); }
    if (!nodeShapes.has(id) && (chosen.length || onlyShared)) { onlyShared = false; choose([]); }
    if (!nodeShapes.has(id) && (nonSecretIds.has(id) || goneWithNonSecrets.has(id)) && !showNonSecrets) { showNonSecrets = true; showNonSecretsBox.checked = true; draw(); }
  }
  let blastResult = null;
  if (blastState && blastState.id === id) {
    blastResult = applyBlastHighlights(id, blastState.mode);
  } else {
    clearBlastClasses();
    const [after, afterEdges] = reach(id, outOf, "dst"), [before, beforeEdges] = reach(id, into, "src");
    for (const [nodeId, shape] of nodeShapes) shape.classList.toggle("on", after.has(nodeId) || before.has(nodeId));
    for (const [edge, shape] of edgeShapes) {
      const lit = (edgeInSet(edge, afterEdges) || edgeInSet(edge, beforeEdges))
        && (!edge.raw || ((after.has(edge.src) || before.has(edge.src)) && (after.has(edge.dst) || before.has(edge.dst))));
      shape.classList.toggle("on", lit);
    }
    if (svg) svg.classList.add("picking");
  }
  side.replaceChildren();
  const back = make("button", { class: "link", type: "button" }, "\\u2190 the audit");
  back.addEventListener("click", clear);
  side.append(back, make("h2", {}, "Selected"), make("div", { id: "picked" }, id), make("p", { class: "kind" }, node.kind + (repositoryOf(node) ? " \\u00b7 " + repositoryOf(node) : "")));

  const actions = make("div", { class: "action-row" });
  if (!diffRemovedNodes.has(id)) {
    const delBtn = make("button", { class: "action-btn danger" + (blastState && blastState.mode === "delete" ? " active" : ""), type: "button" }, "Simulate delete");
    delBtn.addEventListener("click", () => {
      blastState = blastState && blastState.id === id && blastState.mode === "delete" ? null : { id, mode: "delete" };
      pick(id, Boolean(blastState));
    });
    actions.append(delBtn);
    if (ROTATABLE_KINDS.has(node.kind)) {
      const rotBtn = make("button", { class: "action-btn warn" + (blastState && blastState.mode === "rotate" ? " active" : ""), type: "button" }, "Simulate rotate");
      rotBtn.addEventListener("click", () => {
        blastState = blastState && blastState.id === id && blastState.mode === "rotate" ? null : { id, mode: "rotate" };
        pick(id, Boolean(blastState));
      });
      actions.append(rotBtn);
    }
  }
  const fromBtn = make("button", { class: "action-btn", type: "button" }, "Path from here");
  fromBtn.addEventListener("click", () => {
    setPathFilter(id, pathTo, false);
    if (pathFilterEl) pathFilterEl.open = true;
  });
  const toBtn = make("button", { class: "action-btn", type: "button" }, "Path to here");
  toBtn.addEventListener("click", () => {
    setPathFilter(pathFrom, id, false);
    if (pathFilterEl) pathFilterEl.open = true;
  });
  actions.append(fromBtn, toBtn);
  side.append(actions);

  if (blastResult) renderBlastPanel(id, blastState.mode, blastResult);
  renderNodeDiff(id);
  if (configInSecretStoreIds.has(id)) {
    const line = make("p");
    line.append(make("span", { class: "tag" }, "config in secrets"), document.createTextNode("Stored in a secret store, looks like non-secret configuration."));
    side.append(line);
  } else if (nonSecretIds.has(id)) {
    const line = make("p");
    line.append(make("span", { class: "tag muted" }, "non-secret config"), document.createTextNode(configInSecretVisibleIds.has(id) ? "Environment name bound to non-secret config stored in a secret store." : "Plain non-secret configuration, hidden from the default view."));
    side.append(line);
  }
  for (const gap of gapsOf.get(id) || []) {
    const line = make("p");
    line.append(make("span", { class: "tag" }, gap.kind));
    if (gap.vendor_default) {
      line.append(make("span", { class: "tag" }, "default key name for " + gap.vendor_default));
    }
    line.append(document.createTextNode(gap.detail || ""));
    side.append(line);
    if (Array.isArray(gap.local_signals) && gap.local_signals.length) {
      side.append(make("div", { class: "where" }, "Likely local: " + gap.local_signals.join(", ")));
    }
  }
  commandsSection(id);
  namingDetail(id);
  whoUses(id);
  rotation(id);
  listEdges("Points to", outOf.get(id) || [], "dst");
  listEdges("Pointed to by", into.get(id) || [], "src");
  const attributes = Object.entries(node.attrs || {});
  if (attributes.length) {
    heading("Recorded");
    const list = make("ul");
    for (const [key, value] of attributes) list.append(make("li", { class: "mono" }, key + " = " + value));
    side.append(list);
  }
  const pickedShape = nodeShapes.get(id);
  if (pickedShape && pickedShape.scrollIntoView) pickedShape.scrollIntoView({ block: "nearest", inline: "nearest" });
}

function clear() {
  selectedId = "";
  blastState = null;
  clearBlastClasses();
  for (const shape of nodeShapes.values()) shape.classList.remove("on");
  for (const [, shape] of edgeShapes) shape.classList.remove("on");
  if (svg) svg.classList.remove("picking");
  overview();
}

function search() {
  const raw = document.getElementById("search").value.trim();
  const arrow = raw.split(/<->|->/);
  if (arrow.length === 2 && arrow[0].trim() && arrow[1].trim()) {
    const nextFrom = arrow[0].trim(), nextTo = arrow[1].trim();
    if (nextFrom !== searchPathFrom || nextTo !== searchPathTo) {
      searchPathFrom = nextFrom;
      searchPathTo = nextTo;
      updatePathSummary();
      draw();
      return;
    }
    if (svg) svg.classList.remove("searching");
    for (const shape of nodeShapes.values()) shape.classList.remove("hit");
    return;
  }
  if (searchPathFrom || searchPathTo) {
    searchPathFrom = "";
    searchPathTo = "";
    updatePathSummary();
    draw();
    return;
  }
  const wanted = raw.toLowerCase();
  if (svg) svg.classList.toggle("searching", wanted !== "");
  for (const [id, shape] of nodeShapes) shape.classList.toggle("hit", wanted !== "" && matchesPattern(byId.get(id), wanted));
}
document.getElementById("search").addEventListener("input", search);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    picker.open = false;
    if (pathFilterEl) pathFilterEl.open = false;
    clear();
  }
});
// Popovers close when anything else is clicked.
document.addEventListener("click", (event) => {
  if (picker.open && !picker.contains(event.target)) picker.open = false;
  if (pathFilterEl && pathFilterEl.open && !pathFilterEl.contains(event.target)) pathFilterEl.open = false;
});
draw();
overview();
</script>
</body>
</html>
"""


def _writes(
    node: dict[str, Any], profiles: dict[str, str]
) -> tuple[str, tuple[str, ...], str] | None:
    """How `rotate plan` names a store entry a recipe can write to, the options it needs, and its Databricks workspace; None for any other."""
    kind, attrs = node.get("kind"), node.get("attrs") or {}
    if (
        kind not in STORE_KINDS
        or (kind == "azure-keyvault" and attrs.get("object_type", "secret") != "secret")
        or (kind == "github-actions-secret" and attrs.get("automatic") == "yes")
    ):
        return None
    named = _IN_WORKSPACE.match(str(node.get("id", ""))) if kind == "databricks" else None
    if named is not None:
        # A key in a named workspace, listed or stated: always named with its host, so the plan checks the workspace it
        # writes to, and asked by the profile a probe of that workspace used. With none known (a probe through
        # DATABRICKS_HOST), `rotate plan` says to name one rather than write to whichever workspace the shell points at.
        profile = profiles.get(named[1], "")
        found = (str(node["id"]), ("--databricks-profile", profile) if profile else (), named[1])
    else:
        # A Vault secret is written one field at a time, so its field stays in its name; any other's is rotated with it.
        node_id = str(node.get("id", ""))
        found = (node_id if kind == "vault" else node_id.split("#", 1)[0], (), "")
    if kind in ("vault", "aws-ssm", "github-actions-secret"):
        try:
            store_module.parse(found[0])
        except PlanError:
            return None
    return found if _STORE_SPEC.fullmatch(found[0]) else None


def _profiles(nodes: Iterable[dict[str, Any]]) -> dict[str, str]:
    """By workspace host, the profile its probe asked with."""
    return {
        str(a["host"]): str(a["profile"])
        for n in nodes
        if n.get("kind") == "databricks-scope"
        and (a := n.get("attrs") or {}).get("host")
        and _DBX_PROFILE.fullmatch(str(a.get("profile") or ""))
    }


def not_offered(document: dict[str, Any]) -> dict[str, list[str]]:
    """Why each store entry a recipe could write is offered no rotation: what the graph says against it.

    Args:
        document: A graph document.

    Returns:
        The reasons, by entry id, for each entry `rotations` leaves out on the graph's word.
    """
    graph = guard.Lookup(document)
    found: dict[str, list[str]] = {}
    for node in document.get("nodes", []):
        mine = _writes(node, {})
        if mine is not None and (why := graph.refusals(mine[0])):
            found[str(node["id"])] = why
    return found


def rotations(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Compute rotation recipe options and commands for each writable store entry.

    Fields (`#key`) rotate with their parent entry, and credential copies (`copies.py`)
    are grouped into a single multi-store plan with non-writable copies listed under `by_hand`.

    Args:
        document: A graph document.

    Returns:
        The rotation options and commands for each writable store entry, by entry id.
    """
    edges = document.get("edges", [])
    sent = Sent(document)
    holders: dict[str, set[str]] = {}  # by credential, its copies
    held: dict[str, set[str]] = {}  # by entry, the credentials it is a copy of
    for edge in edges:
        if edge.get("kind") == "copy-of":
            holders.setdefault(str(edge.get("dst", "")), set()).add(str(edge.get("src", "")))
            held.setdefault(str(edge.get("src", "")), set()).add(str(edge.get("dst", "")))
    found: dict[str, dict[str, Any]] = {}
    by_id = {str(node.get("id", "")): node for node in document.get("nodes", [])}
    profiles = _profiles(by_id.values())
    graph = guard.Lookup(document)
    for node in document.get("nodes", []):
        mine = _writes(node, profiles)
        if mine is None or graph.refusals(mine[0]):
            continue
        node_id = str(node["id"])
        # A field (`#key`) is rotated with its entry, so the copies of the entry are its copies too.
        base = node_id.split("#", 1)[0]
        credentials = held.get(node_id, set()) | held.get(base, set())
        siblings = sorted(
            {other for credential in credentials for other in holders.get(credential, ())}
            - {node_id, base}
        )
        writable = [(node_id, mine)]
        by_hand = []
        refused: dict[
            str, list[str]
        ] = {}  # of the copies left out, what the graph says against each
        for other in siblings:
            theirs = _writes(by_id.get(other, {"id": other}), profiles)
            if theirs is None:
                by_hand.append(other)
            elif why := graph.refusals(theirs[0]):
                by_hand.append(other)
                refused[other] = why
            else:
                writable.append((other, theirs))
        elsewhere = [
            (entry, w)
            for entry, w in writable
            if not w[0].startswith(("databricks:", "gh-secret:"))
        ]
        # A plan writes to one AWS account (`recipes.build`): the entry's own, else the first a copy names. A copy
        # named by another account is replaced by hand, or by a plan of its own.
        accounts = [_AWS_ACCOUNT.match(w[0]) for _, w in elsewhere]
        account = next((placed[1] for placed in accounts if placed), "")
        apart = [
            entry
            for (entry, _), placed in zip(elsewhere, accounts, strict=True)
            if placed and placed[1] != account
        ]
        by_hand += apart
        elsewhere = [(entry, w) for entry, w in elsewhere if entry not in apart]
        # Write-only stores (`gh-secret:` and `databricks:`) cannot be copied from, so they follow readable stores;
        # without a readable store, only the first write-only store can be written in one plan.
        gh_only = [(entry, w) for entry, w in writable if w[0].startswith("gh-secret:")]
        scopes = [(entry, w) for entry, w in writable if w[0].startswith("databricks:")]
        workspace = scopes[0][1][2] if scopes else ""
        if elsewhere:
            kept_gh = gh_only
            kept = [(entry, w) for entry, w in scopes if w[2] == workspace]
        elif gh_only and writable[0][1][0].startswith("gh-secret:"):
            kept_gh = gh_only[:1]
            kept = []
        else:
            kept_gh = []
            kept = [(entry, w) for entry, w in scopes if w[2] == workspace][:1]
        by_hand += [entry for entry, _ in gh_only if (entry, _) not in kept_gh]
        by_hand += [entry for entry, _ in scopes if (entry, _) not in kept]
        ordered = list(dict.fromkeys(w[0] for _, w in (*elsewhere, *kept_gh, *kept)))
        extra = kept[0][1][1] if kept else ()
        # Each copy, a field of it, or a reference joined to it, sent to a provider itself or through the environment name it
        # is bound to: the provider says which credential it is.
        providers = sent.providers({node_id, *siblings})
        catalog_providers: list[str] = []
        if not providers:
            inferred: set[str] = set()
            for env_id in sent.names({node_id, *siblings}):
                env_name = str(((by_id.get(env_id) or {}).get("attrs") or {}).get("name", ""))
                product = vendor_product_key(env_name)
                if product is not None:
                    inferred.add(product.provider)
            catalog_providers = sorted(inferred)
        suggested = sorted(
            {BY_PROVIDER[provider] for provider in providers if provider in BY_PROVIDER}
        )
        # Known provider with a matching recipe -> only those recipe(s).
        # Known provider with no recipe (e.g. anthropic, twilio) -> no commands.
        # Unknown credential type (no proven provider) -> all recipes for the UI drop-down picker,
        # even when catalog_providers offers a non-binding hint.
        offered = suggested if suggested else ([] if providers else sorted(RECIPE_OPTIONS))
        # Quoted for the shell it is pasted into: `[HOST]` is a pattern to zsh, which then runs nothing.
        stores = " ".join(f"--store {shlex.quote(store)}" for store in ordered)
        entry_payload: dict[str, object] = {
            "store": mine[0],
            "copies": siblings,
            "by_hand": sorted(by_hand),
            "refused": refused,
            "providers": providers,
            "suggested": suggested,
            "commands": {
                recipe: " ".join(
                    [
                        "keylineage rotate plan",
                        recipe,
                        stores,
                        *extra,
                        *RECIPE_OPTIONS[recipe],
                        "--out plan.json",
                    ]
                )
                for recipe in offered
                if recipe in RECIPE_OPTIONS
            },
        }
        if catalog_providers:
            entry_payload["catalog_providers"] = catalog_providers
        found[node_id] = entry_payload
    return found


def naming_view(
    document: dict[str, Any], policy: Policy, policy_path: str = "naming.toml"
) -> dict[str, Any]:
    """Naming compliance data for the page: all repositories, each repository, and per-node lookup with copyable commands.

    Args:
        document: A graph document.
        policy: The parsed naming policy.
        policy_path: The policy's file name, shown in the commands.

    Returns:
        The naming compliance data for the page.
    """
    repositories = sorted(str(name) for name in document.get("repositories", []))
    all_report = naming_evaluate(document, policy)
    quoted_policy = shlex.quote(policy_path or "naming.toml")
    by_node: dict[str, dict[str, Any]] = {}
    for item in all_report["items"]:
        enriched = dict(item)
        if item["status"] in ("rename", "wrong-provider") and item["target"]:
            enriched["command"] = (
                f"keylineage naming plan <DIR> --policy {quoted_policy} --name {shlex.quote(item['name'])} --out rename-plan.json"
            )
        else:
            enriched["command"] = ""
        by_node[item["node"]] = enriched
    by_repo = {
        "": {
            "counts": all_report["counts"],
            "nodes": [item["node"] for item in all_report["items"]],
        }
    }
    if len(repositories) > 1:
        for repo in repositories:
            repo_items = [item for item in all_report["items"] if item["repository"] == repo]
            by_status: dict[str, int] = {}
            for item in repo_items:
                by_status[item["status"]] = by_status.get(item["status"], 0) + 1
            compliant = by_status.get("compliant", 0)
            by_repo[repo] = {
                "counts": {
                    "total": len(repo_items),
                    "compliant": compliant,
                    "non_compliant": len(repo_items) - compliant,
                    "by_status": dict(sorted(by_status.items())),
                },
                "nodes": [item["node"] for item in repo_items],
            }
    return {"policy_sha256": policy.policy_sha256, "by_repo": by_repo, "by_node": by_node}


def _non_secrets(document: dict[str, Any], policy: Policy | None = None) -> list[str]:
    """Node ids hidden on the canvas by default: non-secret config in stores and plain non-secret env reads.

    A name is never hidden for its spelling alone when it may hold a key: one bound to a store entry
    or sent as a credential, one a vendor's package reads as a key, one the policy lists
    (`[naming.keys]`), one that ends as a key (`DB_PASSWORD`), or one whose value often carries a key
    inside it (`DATABASE_URL`, `SENTRY_DSN`, `SLACK_WEBHOOK_URL`). Of those, only a name written
    nowhere but as plain configuration (`BASE_URL=https://acme.example.com`) is hidden, and never one
    that ends as a key.
    """
    proof, configuration = secret_proof(document)
    hidden: set[str] = set()
    for node in document.get("nodes", []):
        node_id = str(node.get("id", ""))
        node_attrs = node.get("attrs") or {}
        if node_attrs.get("non_secret") == "yes":
            hidden.add(node_id)
            continue
        if node.get("kind") != "env":
            continue
        name = str(node_attrs.get("name", ""))
        listed = policy is not None and policy.key_rule(str(node_attrs.get("repository", "")), name)
        if node_id in proof or vendor_key(name) or listed:
            continue
        if (
            vendor_not_key(name)
            or (node_id in configuration and not ends_as_key(name))
            or not (says_key(name) or may_embed_key(name))
        ):
            hidden.add(node_id)
    return sorted(hidden)


def _clean_supported(index: _Index, node: dict[str, Any]) -> bool:
    """Whether `clean.plan` can build a recoverable delete for `node` from the graph's probe metadata."""
    kind, attrs = node.get("kind", ""), node.get("attrs") or {}

    def held_in(edge_kind: str) -> list[dict[str, Any]]:
        targets = sorted(
            {
                str(e.get("dst", ""))
                for e in index.out.get(node["id"], [])
                if e.get("kind") == edge_kind
            }
        )
        return [index.nodes.get(target, {}).get("attrs") or {} for target in targets]

    def plain(value: str, pattern: re.Pattern[str]) -> bool:
        return bool(value and pattern.fullmatch(value) and not value.startswith("-"))

    if kind == "aws-secretsmanager":
        name = str(attrs.get("secret_id", ""))
        if not plain(name, aws_probe.SECRET_NAME):
            return False
        stores = held_in("in-store")
        if len(stores) != 1:
            return False
        profile = str(stores[0].get("profile", ""))
        region = str(stores[0].get("region", ""))
        account = str(stores[0].get("account", ""))
        return (
            plain(profile, aws_probe.PROFILE)
            and plain(region, aws_probe.REGION)
            and plain(account, clean_module.ACCOUNT)
        )
    if kind == "azure-keyvault" and attrs.get("object_type", "secret") == "secret":
        vault_name, secret_name = str(attrs.get("vault", "")), str(attrs.get("name", ""))
        if not plain(vault_name, azure_probe.VAULT) or not plain(secret_name, azure_probe.SECRET):
            return False
        stores = held_in("in-store")
        if len(stores) != 1:
            return False
        sub = str(stores[0].get("subscription", ""))
        return plain(sub, azure_probe.SUBSCRIPTION)
    if kind == "vault" and attrs.get("form") == "mount-key":
        mounts = held_in("in-mount")
        if [str(m.get("kv_version", "")) for m in mounts] != ["2"]:
            return False
        mount = str(attrs.get("mount", ""))
        key = str(attrs.get("key", ""))
        address = str(mounts[0].get("address", ""))
        namespace = str(mounts[0].get("namespace", "")).removesuffix("/")
        return (
            plain(mount, vault_probe.MOUNT)
            and plain(key, vault_probe.SECRET_PATH)
            and plain(address, vault_probe.ADDRESS)
            and (not namespace or plain(namespace, vault_probe.NAMESPACE))
        )
    return False


def clean_plans(
    document: dict[str, Any], audit_report: dict[str, Any] | None = None
) -> dict[str, dict[str, Any]]:
    """Compute copyable `clean plan` and `clean bindings` commands per node.

    Args:
        document: A graph document.
        audit_report: Optional precomputed `findings(document)` result.

    Returns:
        Mapping from node id to cleanup status, copyable command(s), and rationale.
    """
    if document.get("projected"):
        return {}
    index = _Index(document)
    report = audit_report if audit_report is not None else findings(document)
    dead: set[str] = set()
    unread_blocked: set[str] = set()
    dead_code_refs: set[str] = set()
    unused_bindings: dict[str, set[str]] = {}
    for gap in document.get("gaps", []):
        gkind = gap.get("kind")
        gnode = str(gap.get("node", ""))
        if gkind == "no-reference-read":
            dead.add(gnode)
        elif gkind == "file-not-read" and gap.get("was") == "no-reference-read":
            unread_blocked.add(gnode)
        elif gkind in ("read-not-used", "workflow-env-unused"):
            dead_code_refs.add(gnode)
            for edge in index.out.get(gnode, []):
                if edge.get("kind") == "bound-to":
                    dead_code_refs.add(str(edge.get("dst", "")))
        elif gkind == "bound-not-named":
            bname = str(gap.get("name", ""))
            if gnode and bname:
                unused_bindings.setdefault(gnode, set()).add(bname)

    def _has_copy_in_use(entry: str) -> bool:
        def _mine(item_node: str) -> bool:
            return item_node == entry or item_node.startswith(entry + "#")

        for credential in report.get("copies", []):
            items = credential.get("items", [])
            if any(_mine(str(item["node"])) for item in items) and any(
                item.get("state") == "in use" and not _mine(str(item["node"])) for item in items
            ):
                return True
        return False

    found: dict[str, dict[str, Any]] = {}
    for entry in sorted(dead | unread_blocked):
        node = index.nodes.get(entry)
        if node is None:
            continue
        if entry in dead_code_refs:
            found[entry] = {
                "status": "blocked",
                "reason": "Still referenced by dead code or an unused workflow binding; remove that code or binding first and re-scan.",
            }
            continue
        kind = str(node.get("kind", ""))
        if kind in clean_module.NO_UNDO:
            found[entry] = {
                "status": "no-undo",
                "reason": f"{clean_module.NO_UNDO[kind]}; remove it by hand if it is to go.",
            }
            continue
        if _clean_supported(index, node):
            parts = ["keylineage clean plan", "<SOURCE>", "--entry", shlex.quote(entry)]
            notes_list: list[str] = []
            if entry in unread_blocked:
                parts.extend(["--accept-unread", shlex.quote(entry)])
                notes_list.append(
                    "includes --accept-unread because some files could not be read in full"
                )
            if _has_copy_in_use(entry):
                parts.extend(["--remove-copy", shlex.quote(entry)])
                notes_list.append(
                    "includes --remove-copy because another copy of this credential is in use"
                )
            if kind == "vault":
                notes_list.append(
                    "point VAULT_ADDR and VAULT_NAMESPACE at the probed Vault server first"
                )
            parts.append("--out clean-plan.json")
            found[entry] = {
                "status": "ready",
                "command": " ".join(parts),
                "note": "; ".join(notes_list),
            }
        else:
            found[entry] = {
                "status": "no-undo",
                "reason": "No recoverable delete plan is available from this graph; probe its store or remove it by hand.",
            }

    for node_id, names in sorted(unused_bindings.items()):
        entry_info = found.setdefault(node_id, {})
        entry_info["bindings"] = [
            {
                "name": name,
                "command": f"keylineage clean bindings <DIR> --name {shlex.quote(name)} --out clean-bindings.patch",
            }
            for name in sorted(names)
        ]
    return found


def data(
    document: dict[str, Any],
    policy: Policy | None = None,
    policy_path: str = "naming.toml",
    base: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """What the page holds: the graph, the audit of all of it and of each repository, the rotation and clean commands, optional naming compliance, and optional diff overlay.

    Args:
        document: A graph document.
        policy: The parsed naming policy, or None to leave naming compliance out.
        policy_path: The policy's file name, shown in the commands.
        base: Optional earlier (base) graph document for diff overlay mode.

    Returns:
        The page's data: the graph, the audit, rotation and clean commands, naming compliance when a policy is given, and diff overlay when a base graph is given.
    """
    repositories = sorted(str(name) for name in document.get("repositories", []))
    root_audit = findings(document)
    audits = {"": root_audit}
    if len(repositories) > 1:
        audits |= {name: findings(document, name) for name in repositories}
    who = who_uses_every(document)
    payload: dict[str, object] = {
        "graph": document,
        "audits": audits,
        "rotations": rotations(document),
        "not_offered": not_offered(document),
        "clean": clean_plans(document, root_audit),
        "who": who,
        "non_secrets": _non_secrets(document, policy),
    }
    if len(repositories) > 1:
        payload["shared"] = overlap_shared(document, who)
    if policy is not None:
        payload["naming"] = naming_view(document, policy, policy_path)
    if base is not None:
        payload["diff"] = diff_overlay(base, document)
    return payload


def embedded(document: dict[str, Any]) -> str:
    """The data as JSON that is safe inside a script element: no `<`, `>` or `&` survives as itself.

    Args:
        document: A graph document.

    Returns:
        The data as JSON text, safe inside a script element.
    """
    text = json.dumps(document, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def page(
    document: dict[str, Any],
    title: str = "Where secrets are referenced and stored",
    policy: Policy | None = None,
    policy_path: str = "naming.toml",
    base: dict[str, Any] | None = None,
) -> str:
    """Render a standalone interactive HTML report embedding the graph document.

    Args:
        document: Linked secrets graph JSON document.
        title: HTML page title (escaped and bounded).
        policy: Optional parsed naming policy for the naming-compliance tab.
        policy_path: Display path shown for the naming policy file.
        base: Optional earlier (base) graph document for diff overlay mode.

    Returns:
        Self-contained HTML string with safely escaped embedded JSON data.
    """
    values = {
        "__TITLE__": html.escape(bounded(title)),
        "__DATA__": embedded(data(document, policy, policy_path, base=base)),
    }
    return _PLACEHOLDERS.sub(lambda match: values[match[0]], _TEMPLATE)
