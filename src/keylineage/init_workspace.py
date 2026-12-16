"""Auto-discover a repository or multi-repo workspace and generate a `keylineage.toml` file.

Read-only by default: inspects only files inside `root` without following symlinks, opens no
network connections, and executes no external programs unless `--render-helm` is explicitly
requested. Every generated `keylineage.toml` uses deterministic relative POSIX paths and conforms
strictly to `workspace.load`.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import tomllib
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from . import github_probe, ignore, probes, rendered, suggest
from .model import MARKER_KEY, bounded, open_regular, open_to_write, unshown
from .probe import Runner, run_tool
from .readers.k8s import child, compose, scalar
from .rotate import kubernetes
from .walk import (
    Root,
    is_kustomization,
    is_yaml,
    kustomization_files,
    read_text,
    walk_roots,
)

DEFAULT_WORKSPACE = "keylineage.toml"
DEFAULT_RENDERS_DIR = ".keylineage/renders"
_GIT_CONFIG_MAX = 64 * 1024
_CHART_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_OVERLAY_PATH = re.compile(rf"(?:^|.+/)?(?:overlays|envs|environments)/({kubernetes.ENVIRONMENT})$")
_SSH_REMOTE = re.compile(
    r"^(?:ssh://)?(?:[^@\s/]+@)?(?P<host>[A-Za-z0-9.-]+)(?::[0-9]{1,5})?[:/](?P<owner>[A-Za-z0-9._-]+)/(?P<repo>[A-Za-z0-9._-]+?)(?:\.git)?/?$"
)
_HTTP_REMOTE = re.compile(
    r"^https?://(?:[^@\s/]+@)?(?P<host>[A-Za-z0-9.-]+)(?::[0-9]{1,5})?/(?P<owner>[A-Za-z0-9._-]+)/(?P<repo>[A-Za-z0-9._-]+?)(?:\.git)?/?$"
)
_AUTO_TFVARS = frozenset({"terraform.tfvars", "terraform.tfvars.json"})
_PROBE_COMMANDS: tuple[tuple[str, str], ...] = (
    ("aws-secretsmanager", "keylineage probe aws-secrets --out probes/aws.json"),
    ("aws-ssm", "keylineage probe aws-secrets --out probes/aws.json"),
    ("azure-keyvault", "keylineage probe azure-keyvault --out probes/azure-kv.json"),
    ("entra-app", "keylineage probe azure-entra --out probes/azure-entra.json"),
    ("gcp-secretmanager", "keylineage probe gcp-secrets --out probes/gcp.json"),
    ("vault", "keylineage probe vault-kv --out probes/vault.json"),
    ("databricks", "keylineage probe databricks-secret-scopes --out probes/databricks.json"),
    (
        "github-actions-secret",
        "keylineage probe github-actions-secrets --repository OWNER/REPO --out probes/github.json",
    ),
)


@dataclass(frozen=True)
class Discovery:
    """Everything discovered in `root` for building a `keylineage.toml` workspace."""

    root_rel: str
    repositories: tuple[str, ...] = ()
    addresses: tuple[tuple[str, str], ...] = ()
    deploys: tuple[tuple[str, str], ...] = ()
    serves: tuple[tuple[str, str], ...] = ()
    rendered: tuple[tuple[str, str], ...] = ()
    unrendered_charts: tuple[tuple[str, str], ...] = ()
    render_warnings: tuple[str, ...] = ()
    var_files: tuple[tuple[str, str], ...] = ()
    multi_var_files: tuple[tuple[str, tuple[str, ...]], ...] = ()
    kustomize_overlays: tuple[tuple[str, str], ...] = ()
    probes: tuple[str, ...] = ()
    copies: str = ""
    same_key: str = ""
    ignore: str = ""
    exclude: tuple[str, ...] = ()
    recommended_probes: tuple[str, ...] = ()


def _toml_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _rel_posix(target_abs: str, base_dir: str) -> str:
    rel = os.path.relpath(target_abs, base_dir)
    return rel.replace(os.sep, "/")


def _safe_value(value: str) -> bool:
    return bool(value) and not unshown(value)


def _parse_git_remote(url: str) -> str:
    """Parse a Git remote URL into `host/owner/repo`, or empty string when unrecognized."""
    cleaned = url.strip()
    match = _HTTP_REMOTE.fullmatch(cleaned) or _SSH_REMOTE.fullmatch(cleaned)
    if match is None:
        return ""
    host = match["host"].lower()
    owner = match["owner"]
    repo = match["repo"]
    if (
        "." not in host
        or not github_probe.HOST.fullmatch(host)
        or not github_probe.OWNER.fullmatch(owner)
        or not github_probe.REPOSITORY.fullmatch(repo)
    ):
        return ""
    return f"{host}/{owner}/{repo}"


def _origin_url_from_git_config(repo_abs: str) -> str:
    """Read `[remote "origin"] url` from `<repo_abs>/.git/config` without following symlinks."""
    config_path = os.path.join(repo_abs, ".git", "config")
    try:
        with open_regular(config_path, follow=False) as handle:
            data = handle.read(_GIT_CONFIG_MAX + 1)
    except (OSError, ValueError):
        return ""
    if len(data) > _GIT_CONFIG_MAX:
        return ""
    text = data.decode("utf-8", "replace")
    in_origin = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_origin = line == '[remote "origin"]'
            continue
        if in_origin and "=" in line:
            key, _, val = line.partition("=")
            if key.strip().lower() == "url":
                return val.strip()
    return ""


def _is_canonical_address(path: str) -> bool:
    parts = path.split("/")
    return (
        len(parts) == 3
        and "." in parts[0]
        and github_probe.HOST.fullmatch(parts[0]) is not None
        and github_probe.OWNER.fullmatch(parts[1]) is not None
        and github_probe.REPOSITORY.fullmatch(parts[2]) is not None
    )


def _discover_addresses(root_abs: str, repositories: frozenset[str]) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for repo in sorted(repositories):
        if repo != "." and _is_canonical_address(repo):
            continue
        repo_abs = root_abs if repo == "." else os.path.join(root_abs, *repo.split("/"))
        address = _parse_git_remote(_origin_url_from_git_config(repo_abs))
        if address and _safe_value(repo) and _safe_value(address):
            found.append((repo, address))
    return found


def _discover_charts(
    files: Sequence[str], where: Mapping[str, tuple[str, str]]
) -> list[tuple[str, str]]:
    charts: list[tuple[str, str]] = []
    for rel in files:
        if posixpath.basename(rel) != "Chart.yaml":
            continue
        chart_dir = posixpath.dirname(rel) or "."
        if chart_dir == ".":
            continue
        base, inner = where[rel]
        text = read_text(base, rel, inner)
        if not isinstance(text, str):
            continue
        docs, _ = compose(text)
        name = next((scalar(child(doc, "name")) for doc in docs if scalar(child(doc, "name"))), "")
        if _CHART_NAME.fullmatch(name):
            charts.append((chart_dir, name))
    return sorted(charts)


def _discover_existing_renders(
    out_dir: str,
    files: Sequence[str],
    where: Mapping[str, tuple[str, str]],
    charts: Sequence[tuple[str, str]],
) -> dict[str, str]:
    if not charts:
        return {}
    by_name: dict[str, list[str]] = {}
    for chart_dir, chart_name in charts:
        by_name.setdefault(chart_name, []).append(chart_dir)
    unique_names = {name: dirs[0] for name, dirs in by_name.items() if len(dirs) == 1}
    if not unique_names:
        return {}
    chart_prefixes = tuple(f"{chart_dir}/templates/" for chart_dir, _ in charts)
    found: dict[str, str] = {}
    for rel in files:
        if not is_yaml(rel) or posixpath.basename(rel) == "Chart.yaml":
            continue
        if any(rel.startswith(prefix) for prefix in chart_prefixes):
            continue
        base, inner = where[rel]
        text = read_text(base, rel, inner)
        if not isinstance(text, str):
            continue
        match = rendered._SOURCE.search(text)
        if match is None:
            continue
        head, _, _ = match["path"].partition("/")
        matched_dir = unique_names.get(head)
        if matched_dir is not None and matched_dir not in found:
            abs_file = os.path.join(base, *inner.split("/"))
            found[matched_dir] = _rel_posix(abs_file, out_dir)
    return found


def _render_slug(chart_dir: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", chart_dir).strip("-")
    return slug or "chart"


def _render_helm_charts(
    root_abs: str,
    out_dir: str,
    charts: Sequence[tuple[str, str]],
    renders_dir: str,
    runner: Runner,
) -> tuple[dict[str, str], list[str]]:
    """Run `helm template` safely for each unrendered chart and write valid renders."""
    written: dict[str, str] = {}
    warnings: list[str] = []
    renders_abs = (
        renders_dir
        if os.path.isabs(renders_dir)
        else os.path.normpath(os.path.join(out_dir, renders_dir))
    )
    used_slugs: set[str] = set()
    for chart_dir, chart_name in charts:
        chart_abs = os.path.abspath(os.path.join(root_abs, *chart_dir.split("/")))
        code, output, stderr = runner(["helm", "template", chart_name, chart_abs])
        if code != 0:
            detail = bounded(stderr.strip()) or f"exit code {code}"
            warnings.append(f"helm template failed for {chart_dir}: {detail}")
            continue
        if len(output) > rendered.MAX_BYTES:
            warnings.append(f"helm template output for {chart_dir} exceeds size limit")
            continue
        try:
            text = output.decode("utf-8")
        except UnicodeDecodeError:
            warnings.append(f"helm template output for {chart_dir} is not valid UTF-8")
            continue
        if rendered._SOURCE.search(text) is None:
            warnings.append(
                f"helm template output for {chart_dir} contained no '# Source:' manifests"
            )
            continue
        slug = _render_slug(chart_dir)
        suffix = 2
        candidate = slug
        while candidate in used_slugs:
            candidate = f"{slug}-{suffix}"
            suffix += 1
        used_slugs.add(candidate)
        os.makedirs(renders_abs, exist_ok=True)
        out_path = os.path.join(renders_abs, f"{candidate}.yaml")
        with open_to_write(out_path) as handle:
            handle.write(text)
        written[chart_dir] = _rel_posix(out_path, out_dir)
    return written, warnings


def _is_auto_tfvars(name: str) -> bool:
    lower = name.lower()
    return lower in _AUTO_TFVARS or lower.endswith((".auto.tfvars", ".auto.tfvars.json"))


def _discover_var_files(
    root_abs: str,
    out_dir: str,
    files: Sequence[str],
) -> tuple[list[tuple[str, str]], list[tuple[str, tuple[str, ...]]]]:
    tf_dirs = {
        posixpath.dirname(rel) or "." for rel in files if rel.lower().endswith((".tf", ".tofu"))
    }
    if not tf_dirs:
        return [], []
    by_dir: dict[str, list[str]] = {}
    for rel in files:
        name = posixpath.basename(rel)
        if not name.lower().endswith((".tfvars", ".tfvars.json")) or _is_auto_tfvars(name):
            continue
        folder = posixpath.dirname(rel) or "."
        target_dir = folder if folder in tf_dirs else ""
        if not target_dir and folder != ".":
            parent = posixpath.dirname(folder) or "."
            if parent in tf_dirs:
                target_dir = parent
        if target_dir:
            abs_file = os.path.join(root_abs, *rel.split("/"))
            by_dir.setdefault(target_dir, []).append(_rel_posix(abs_file, out_dir))
    single: list[tuple[str, str]] = []
    multiple: list[tuple[str, tuple[str, ...]]] = []
    for tf_dir in sorted(by_dir):
        items = sorted(set(by_dir[tf_dir]))
        if len(items) == 1:
            single.append((tf_dir, items[0]))
        else:
            multiple.append((tf_dir, tuple(items)))
    return single, multiple


def _discover_kustomize_overlays(
    files: Sequence[str], kustomized: Collection[str]
) -> list[tuple[str, str]]:
    by_env: dict[str, list[str]] = {}
    for rel in files:
        if not is_kustomization(rel, kustomized):
            continue
        folder = posixpath.dirname(rel) or "."
        match = _OVERLAY_PATH.fullmatch(folder)
        if match is not None:
            env = match.group(1)
            by_env.setdefault(env, []).append(f"{folder}/**")
    return sorted(
        (env, sorted(set(paths))[0]) for env, paths in by_env.items() if len(set(paths)) == 1
    )


def _discover_keylineage_files(
    out_dir: str,
    files: Sequence[str],
    where: Mapping[str, tuple[str, str]],
) -> tuple[list[str], str, str, str]:
    found_probes: list[str] = []
    found_copies = ""
    found_same_key = ""
    found_ignore = ""
    for rel in files:
        lower = rel.lower()
        base, inner = where[rel]
        abs_file = os.path.join(base, *inner.split("/"))
        if lower.endswith(".json"):
            text = read_text(base, rel, inner)
            if not isinstance(text, str) or f'"{MARKER_KEY}"' not in text:
                continue
            try:
                doc = json.loads(text)
            except ValueError:
                continue
            if (
                isinstance(doc, dict)
                and doc.get(MARKER_KEY) == "probe"
                and doc.get("kind") in probes.LOADERS
            ):
                found_probes.append(_rel_posix(abs_file, out_dir))
        elif lower.endswith(".toml"):
            text = read_text(base, rel, inner)
            if not isinstance(text, str):
                continue
            try:
                parsed = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                continue
            rel_out = _rel_posix(abs_file, out_dir)
            if parsed.get("keylineage") == ignore.MARKER and not found_ignore:
                found_ignore = rel_out
            elif isinstance(parsed.get("copies"), dict) and parsed["copies"] and not found_copies:
                found_copies = rel_out
            elif (
                (isinstance(parsed.get("same"), dict) or isinstance(parsed.get("other"), dict))
                and (parsed.get("same") or parsed.get("other"))
                and not found_same_key
            ):
                found_same_key = rel_out
    return sorted(found_probes), found_copies, found_same_key, found_ignore


def recommend_probes(document: dict[str, Any]) -> tuple[str, ...]:
    """Return copyable `keylineage probe` commands for unprobed stores referenced in `document`.

    Args:
        document: A graph document produced by `scan`.

    Returns:
        Sorted deduplicated tuple of recommended `keylineage probe` commands.
    """
    node_kinds = {str(n.get("kind", "")) for n in document.get("nodes", [])}
    probed_kinds = {str(p.get("kind", "")) for p in document.get("probes", [])}
    covered: set[str] = set()
    if "aws-secrets" in probed_kinds:
        covered |= {"aws-secretsmanager", "aws-ssm"}
    if "azure-keyvault" in probed_kinds:
        covered.add("azure-keyvault")
    if "azure-entra" in probed_kinds:
        covered.add("entra-app")
    if "gcp-secrets" in probed_kinds:
        covered.add("gcp-secretmanager")
    if "vault-kv" in probed_kinds:
        covered.add("vault")
    if "databricks-secret-scopes" in probed_kinds:
        covered.add("databricks")
    if "github-actions-secrets" in probed_kinds:
        covered.add("github-actions-secret")
    commands: list[str] = []
    seen: set[str] = set()
    for store_kind, cmd in _PROBE_COMMANDS:
        if store_kind in node_kinds and store_kind not in covered and cmd not in seen:
            seen.add(cmd)
            commands.append(cmd)
    return tuple(commands)


def discover(
    root: str,
    *,
    out_dir: str = "",
    exclude: Sequence[str] = (),
    include_suggestions: bool = True,
    render_helm: bool = False,
    renders_dir: str = DEFAULT_RENDERS_DIR,
    runner: Runner = run_tool,
    recommended_probes: Sequence[str] = (),
) -> Discovery:
    """Inspect `root` and return all auto-discovered workspace inputs.

    Args:
        root: Directory to inspect.
        out_dir: Directory where `keylineage.toml` will live (defaults to `root`).
        exclude: Optional path globs to omit while walking `root`.
        include_suggestions: Whether to run `suggest.suggest` for inferred `deploys`/`serves`.
        render_helm: When True, invoke `helm template` locally for unrendered charts.
        renders_dir: Directory where `--render-helm` writes rendered YAML files.
        runner: Subprocess runner used when `render_helm=True`.
        recommended_probes: Optional probe commands to attach to the discovery result.

    Returns:
        `Discovery` describing everything found in `root`.
    """
    if not os.path.isdir(root):
        raise ValueError(f"{bounded(root)} is not a directory")
    root_abs = os.path.abspath(root)
    base_dir = os.path.abspath(out_dir) if out_dir else root_abs
    files, _, repositories, where = walk_roots([Root(root_abs)], exclude)
    kustomized = kustomization_files(files, where)

    addresses = _discover_addresses(root_abs, repositories)
    charts = _discover_charts(files, where)
    existing_renders = _discover_existing_renders(base_dir, files, where, charts)
    remaining_charts = [(d, n) for d, n in charts if d not in existing_renders]
    render_warnings: list[str] = []
    if render_helm and remaining_charts:
        generated, render_warnings = _render_helm_charts(
            root_abs, base_dir, remaining_charts, renders_dir, runner
        )
        existing_renders.update(generated)
        remaining_charts = [(d, n) for d, n in charts if d not in existing_renders]

    var_files, multi_var_files = _discover_var_files(root_abs, base_dir, files)
    overlays = _discover_kustomize_overlays(files, kustomized)
    found_probes, found_copies, found_same_key, found_ignore = _discover_keylineage_files(
        base_dir, files, where
    )

    deploys: list[tuple[str, str]] = []
    serves: list[tuple[str, str]] = []
    if include_suggestions:
        suggested = suggest.suggest(root_abs, exclude)
        for item in suggested["deploys"]:
            stmt = str(item["statement"])
            why = str(item["because"][0]) if item["because"] else ""
            if _safe_value(stmt):
                deploys.append((stmt, why))
        for item in suggested["serves"]:
            stmt = str(item["statement"])
            why = str(item["because"][0]) if item["because"] else ""
            if _safe_value(stmt):
                serves.append((stmt, why))

    return Discovery(
        root_rel=_rel_posix(root_abs, base_dir),
        repositories=tuple(sorted(repositories)) or (".",),
        addresses=tuple(addresses),
        deploys=tuple(deploys),
        serves=tuple(serves),
        rendered=tuple(sorted(existing_renders.items())),
        unrendered_charts=tuple(remaining_charts),
        render_warnings=tuple(render_warnings),
        var_files=tuple(var_files),
        multi_var_files=tuple(multi_var_files),
        kustomize_overlays=tuple(overlays),
        probes=tuple(found_probes),
        copies=found_copies,
        same_key=found_same_key,
        ignore=found_ignore,
        exclude=tuple(exclude),
        recommended_probes=tuple(recommended_probes),
    )


def render_toml(discovery: Discovery) -> str:
    """Render `discovery` as a deterministic `keylineage.toml` workspace file.

    Args:
        discovery: Auto-discovered workspace metadata from `discover()`.

    Returns:
        Valid TOML text accepted by `workspace.load`.
    """
    lines = [
        "# Generated by `keylineage init`. Review inferred statements and uncomment optional sections.",
        'keylineage = "workspace"',
        "version = 1",
        f"root = {_toml_str(discovery.root_rel)}",
    ]

    if discovery.exclude:
        lines.append("exclude = [")
        for glob in discovery.exclude:
            lines.append(f"  {_toml_str(glob)},")
        lines.append("]")

    if discovery.addresses:
        lines.append("address = [")
        for directory, addr in discovery.addresses:
            lines.append(f"  {_toml_str(f'{directory}={addr}')},")
        lines.append("]")

    if discovery.probes:
        lines.append("probe = [")
        for path in discovery.probes:
            lines.append(f"  {_toml_str(path)},")
        lines.append("]")

    if discovery.rendered:
        lines.append("rendered = [")
        for chart_dir, render_path in discovery.rendered:
            lines.append(f"  {_toml_str(f'{chart_dir}={render_path}')},")
        lines.append("]")

    if discovery.var_files:
        lines.append("var_file = [")
        for tf_dir, var_path in discovery.var_files:
            lines.append(f"  {_toml_str(f'{tf_dir}={var_path}')},")
        lines.append("]")

    if discovery.deploys:
        lines.append("deploys = [")
        for stmt, why in discovery.deploys:
            note = f"  # inferred: {bounded(why)}" if why else ""
            lines.append(f"  {_toml_str(stmt)},{note}")
        lines.append("]")

    if discovery.serves:
        lines.append("serves = [")
        for stmt, why in discovery.serves:
            note = f"  # inferred: {bounded(why)}" if why else ""
            lines.append(f"  {_toml_str(stmt)},{note}")
        lines.append("]")

    if discovery.copies:
        lines.append(f"copies = {_toml_str(discovery.copies)}")
    if discovery.same_key:
        lines.append(f"same_key = {_toml_str(discovery.same_key)}")
    if discovery.ignore:
        lines.append(f"ignore = {_toml_str(discovery.ignore)}")

    if discovery.unrendered_charts:
        lines.append("")
        lines.append("# Unrendered Helm charts (re-run with --render-helm, or render manually):")
        for chart_dir, chart_name in discovery.unrendered_charts:
            slug = _render_slug(chart_dir)
            lines.append(
                f"# helm template {chart_name} {chart_dir} > {DEFAULT_RENDERS_DIR}/{slug}.yaml"
            )
            lines.append(
                f"# rendered = [{_toml_str(f'{chart_dir}={DEFAULT_RENDERS_DIR}/{slug}.yaml')}]"
            )

    if discovery.multi_var_files:
        lines.append("")
        lines.append("# Multiple Terraform .tfvars files found; pick one per root module:")
        for tf_dir, files in discovery.multi_var_files:
            for file in files:
                lines.append(f"# var_file = [{_toml_str(f'{tf_dir}={file}')}]")

    if discovery.kustomize_overlays:
        lines.append("")
        lines.append(
            "# Kustomize overlays discovered (uncomment and set context/namespaces for `rotate plan kubernetes-sync --env`):"
        )
        for env_name, path_glob in discovery.kustomize_overlays:
            lines.append(f"# [environments.{env_name}]")
            lines.append('# context = "YOUR_KUBECONFIG_CONTEXT"')
            lines.append('# namespaces = ["default"]')
            lines.append(f"# paths = [{_toml_str(path_glob)}]")

    return "\n".join(lines) + "\n"


def render_summary(
    discovery: Discovery,
    *,
    workspace_path: str = "",
    baseline_path: str = "",
    baseline_count: int = 0,
    dry_run: bool = False,
) -> str:
    """Format a concise human-readable summary of what `keylineage init` discovered.

    Args:
        discovery: Auto-discovered workspace metadata.
        workspace_path: Path where `keylineage.toml` was written (or would be written).
        baseline_path: Path where `.keylineage-ignore.toml` was written, if `--baseline` was used.
        baseline_count: Number of findings baselined, when `baseline_path` is set.
        dry_run: True when nothing was written to disk.

    Returns:
        Summary lines ending with a newline.
    """
    action = "dry-run (nothing written)" if dry_run else f"wrote {workspace_path}"
    lines = [f"keylineage init: {action}"]
    lines.append(
        f"  repositories: {len(discovery.repositories)} ({', '.join(discovery.repositories)})"
    )
    if discovery.addresses:
        lines.append(f"  git origin addresses: {len(discovery.addresses)}")
    if discovery.rendered:
        lines.append(f"  Helm renders wired: {len(discovery.rendered)}")
    if discovery.unrendered_charts:
        lines.append(
            f"  unrendered Helm charts: {len(discovery.unrendered_charts)} "
            "(pass --render-helm to render locally)"
        )
    if discovery.var_files:
        lines.append(f"  Terraform var files wired: {len(discovery.var_files)}")
    if discovery.multi_var_files:
        lines.append(
            f"  Terraform modules with multiple .tfvars: {len(discovery.multi_var_files)} "
            "(commented in workspace file)"
        )
    if discovery.kustomize_overlays:
        lines.append(
            f"  Kustomize overlays noted: {len(discovery.kustomize_overlays)} "
            "(commented in workspace file)"
        )
    if discovery.probes:
        lines.append(f"  existing probes wired: {len(discovery.probes)}")
    if discovery.deploys or discovery.serves:
        lines.append(
            f"  inferred statements: {len(discovery.deploys)} deploys, {len(discovery.serves)} serves "
            "(review in workspace file)"
        )
    if baseline_path:
        lines.append(f"  baseline: wrote {baseline_path} ({baseline_count} findings baselined)")
    for warning in discovery.render_warnings:
        lines.append(f"  warning: {warning}")
    if discovery.recommended_probes:
        lines.append("  recommended probes (not run):")
        for cmd in discovery.recommended_probes:
            lines.append(f"    {cmd}")
    if workspace_path and not dry_run:
        lines.append(f"  next: keylineage audit {workspace_path} --by-risk")
    return "\n".join(lines) + "\n"
