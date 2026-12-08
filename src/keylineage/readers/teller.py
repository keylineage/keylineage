"""Teller configuration reader (`.teller.yml`, `.teller.yaml`).

Reads declarative mappings from `providers:` (HashiCorp Vault, AWS Secrets Manager, AWS SSM
Parameter Store, Google Secret Manager, Azure Key Vault, `dotenv`, and external providers) to
environment variable names across Teller's three mapping forms:

- **`env:`** (selective mapping): YAML key is the target environment variable name, mapped to
  `path` and optional `field`.
- **`maps:`** (path mapping list): each item maps `path` with optional `keys:` where left is the
  remote source key and right is `==` (same name) or the target environment variable name.
- **`env_sync:`** (bulk sync): maps `path` with optional `keys:` and `remap:` (`SOURCE: TARGET`);
  when all keys at `path` are fetched dynamically without an explicit `keys:` filter, records both
  the whole-secret reference and an `Unresolved` note that variable names are resolved at runtime.
"""

from __future__ import annotations

import re

import yaml

from ..lines import LineIndex
from ..model import (
    Attrs,
    Edge,
    Evidence,
    Facts,
    Node,
    Note,
    Place,
    Unresolved,
    attrs,
    aws_parameter,
    aws_secret,
    azure_secret,
    bounded,
    external,
    file_node,
    gcp_secret,
    scrubbed,
    vault_path,
)
from .k8s import child, compose, entries, items, scalar
from .python import _ENV_NAME
from .written import (
    _SM_ARN_WHOLE,
    _VAULT_PATH,
    AWS_ID,
    GCP_LOCATION,
    GCP_NAME,
    GCP_PROJECT,
    GCP_SECRET,
    GCP_UNWRITTEN,
    KV_NAME,
    KV_URI,
    KV_VAULT,
    KV_VAULT_URL,
    SSM_NAME,
)

READER = "teller.config"
READER_PLACE = "teller.dotenv"

_VAULT_KINDS = frozenset({"hashicorp_vault", "hashicorp", "vault"})
_AWS_SM_KINDS = frozenset({"aws_secretsmanager"})
_AWS_SSM_KINDS = frozenset({"aws_ssm", "ssm"})
_GCP_KINDS = frozenset({"google_secretmanager", "gcp_secretmanager"})
_AZURE_KINDS = frozenset({"azure_keyvault"})

_VAULT_PATH_RE = re.compile(rf"(?:{_VAULT_PATH})")
_FIELD_RE = re.compile(r"[A-Za-z0-9_.@-]{1,200}")
_REGION_RE = re.compile(r"[a-z0-9-]{1,32}")
_SERVER_RE = re.compile(r"[A-Za-z0-9_.:/-]{1,200}")
_NAMESPACE_RE = re.compile(
    r"(?!\.\.?(?:/|\Z))[A-Za-z0-9_.-]{1,64}(?:/(?!\.\.?(?:/|\Z))[A-Za-z0-9_.-]{1,64}){0,7}"
)
_PROVIDER_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_REMOTE_RE = re.compile(r"[A-Za-z0-9_./@:+=-]{1,512}")
_TERA_VAR = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")
_DYNAMIC_MARK = re.compile(r"\{\{|\}\}|\$(?:\{|[A-Za-z_])")
_GCP_PROJECT_PREFIX = re.compile(
    r"projects/(?P<project>[a-z][a-z0-9-]{4,28}[a-z0-9]|[0-9]{1,20}"
    r"|\$PROJECT_ID|\$\{PROJECT_ID\}|\$PROJECT_NUMBER|\$\{PROJECT_NUMBER\})"
    r"(?:/locations/(?P<location>[a-z][a-z0-9-]{0,62}))?/?$"
)


def _collect_opts(doc: yaml.Node) -> dict[str, str]:
    found: dict[str, str] = {}
    proj = child(doc, "project")
    if isinstance(proj, yaml.ScalarNode) and proj.value and not _DYNAMIC_MARK.search(proj.value):
        found["project"] = proj.value
    for key, _, val_node in entries(child(doc, "opts")):
        if (
            isinstance(val_node, yaml.ScalarNode)
            and val_node.value
            and not _DYNAMIC_MARK.search(val_node.value)
        ):
            found[key] = val_node.value
    return found


def _interpolate(raw: str, opts: dict[str, str]) -> str | None:
    if not raw:
        return None
    replaced = _TERA_VAR.sub(lambda m: opts.get(m[1], m[0]), raw.strip())
    if not replaced or _DYNAMIC_MARK.search(replaced):
        return None
    return replaced


def _store_node_for_item(
    repository: str,
    kind: str,
    path: str,
    field: str,
    provider_attrs: dict[str, str],
) -> tuple[Node, Attrs, str]:
    """Return `(node, edge_attrs, unknown_provider_warning_or_empty)` or raise `_BadRef` via string."""
    if field and not _FIELD_RE.fullmatch(field):
        return file_node(""), (), "the secret field name is not plain"
    if kind in _VAULT_KINDS:
        cleaned = path.strip("/")
        if not cleaned or not _VAULT_PATH_RE.fullmatch(cleaned):
            return file_node(""), (), "the Vault path is not plain"
        server = provider_attrs.get("address", "")
        space = provider_attrs.get("namespace", "").strip("/")
        edge_meta = attrs(
            namespace=space if _NAMESPACE_RE.fullmatch(space) else "",
            server=server if _SERVER_RE.fullmatch(server) else "",
        )
        return vault_path(cleaned, field), edge_meta, ""
    if kind in _AWS_SM_KINDS:
        cleaned = path.strip("/") if not path.startswith("arn:") else path
        if not (
            _SM_ARN_WHOLE.fullmatch(cleaned)
            or (AWS_ID.fullmatch(cleaned) and not cleaned.startswith("arn:"))
        ):
            return file_node(""), (), "not an AWS Secrets Manager secret name or ARN"
        region = provider_attrs.get("region", "")
        edge_meta = attrs(region=region if _REGION_RE.fullmatch(region) else "")
        return aws_secret(cleaned, field), edge_meta, ""
    if kind in _AWS_SSM_KINDS:
        if path.startswith("arn:") or not SSM_NAME.fullmatch(path):
            return file_node(""), (), "not a plain AWS SSM parameter name"
        region = provider_attrs.get("region", "")
        edge_meta = attrs(
            property=field,
            region=region if _REGION_RE.fullmatch(region) else "",
        )
        return aws_parameter(path), edge_meta, ""
    if kind in _GCP_KINDS:
        norm_gcp = path.strip("/")
        if norm_gcp.startswith("projects/-/"):
            norm_gcp = "projects/$PROJECT_ID/" + norm_gcp[len("projects/-/") :]
        full = GCP_NAME.fullmatch(norm_gcp)
        if full is not None:
            proj = "" if full["project"] in GCP_UNWRITTEN else full["project"]
            return (
                gcp_secret(proj, full["name"], full["location"] or ""),
                attrs(property=field, version=full["version"] or ""),
                "",
            )
        raw_proj = provider_attrs.get("project", "")
        raw_loc = provider_attrs.get("location", "")
        prov_proj = raw_proj if GCP_PROJECT.fullmatch(raw_proj) else ""
        prov_loc = raw_loc if GCP_LOCATION.fullmatch(raw_loc) else ""
        sec_name = path.strip("/")
        if GCP_SECRET.fullmatch(sec_name):
            return gcp_secret(prov_proj, sec_name, prov_loc), attrs(property=field), ""
        return file_node(""), (), "not a Google Secret Manager secret path"
    if kind in _AZURE_KINDS:
        uri = KV_URI.fullmatch(path.rstrip("/"))
        if uri is not None:
            return (
                azure_secret(uri["vault"], uri["name"]),
                attrs(property=field, version=uri["version"] or ""),
                "",
            )
        raw_vault = provider_attrs.get("vault", "")
        url_vault = KV_VAULT_URL.fullmatch(raw_vault)
        prov_vault = url_vault["vault"] if url_vault is not None else raw_vault
        if "/" in path.strip("/") and not path.startswith("http"):
            v_part, _, n_part = path.strip("/").partition("/")
            if KV_VAULT.fullmatch(v_part) and KV_NAME.fullmatch(n_part):
                return azure_secret(v_part, n_part), attrs(property=field), ""
        sec_name = path.strip("/")
        if (not prov_vault or KV_VAULT.fullmatch(prov_vault)) and KV_NAME.fullmatch(sec_name):
            return azure_secret(prov_vault, sec_name), attrs(property=field), ""
        return file_node(""), (), "the remote key is not an Azure Key Vault secret URL or name"

    cleaned_key = path.strip("/")
    if (
        not _PROVIDER_ID_RE.fullmatch(kind)
        or not cleaned_key
        or not _REMOTE_RE.fullmatch(cleaned_key)
    ):
        return file_node(""), (), "provider or remote path is not plain"
    return (
        external(repository, "teller", kind, cleaned_key, field),
        (),
        f"Teller provider {kind} is not read yet",
    )


def _mapped_item_path_and_field(kind: str, base_path: str, source_key: str) -> tuple[str, str]:
    """Combine a `maps`/`env_sync` base path and remote `source_key` according to provider semantics."""
    if kind in _AWS_SSM_KINDS:
        prefix = base_path.rstrip("/")
        return (f"{prefix}/{source_key}" if prefix else source_key), ""
    if kind in _GCP_KINDS:
        if GCP_NAME.fullmatch(base_path.strip("/")) is not None:
            return base_path, source_key
        proj_match = _GCP_PROJECT_PREFIX.fullmatch(base_path.strip())
        if proj_match is not None:
            loc = f"/locations/{proj_match['location']}" if proj_match["location"] else ""
            return f"projects/{proj_match['project']}{loc}/secrets/{source_key}", ""
        return f"{base_path.rstrip('/')}/{source_key}", ""
    if kind in _AZURE_KINDS:
        url_match = KV_VAULT_URL.fullmatch(base_path.strip())
        if url_match is not None:
            return f"{url_match['vault']}/{source_key}", ""
        if KV_URI.fullmatch(base_path.rstrip("/")) is not None:
            return base_path, source_key
        if KV_VAULT.fullmatch(base_path.strip("/")):
            return f"{base_path.strip('/')}/{source_key}", ""
        return f"{base_path.rstrip('/')}/{source_key}", ""
    return base_path, source_key


def _whole_sync_node(
    repository: str, kind: str, base_path: str, provider_attrs: dict[str, str]
) -> tuple[Node, Attrs] | None:
    """When `env_sync` or `maps` omits `keys:`, return the whole-secret store node if `base_path` names one."""
    if kind in (_VAULT_KINDS | _AWS_SM_KINDS | _GCP_KINDS):
        node, meta, err = _store_node_for_item(repository, kind, base_path, "", provider_attrs)
        if not err:
            return node, meta
    if kind in _AZURE_KINDS:
        uri = KV_URI.fullmatch(base_path.rstrip("/"))
        if uri is not None:
            return azure_secret(uri["vault"], uri["name"]), attrs(version=uri["version"] or "")
    return None


def _provider_attrs(provider_node: yaml.Node, opts: dict[str, str]) -> dict[str, str]:
    result: dict[str, str] = {}
    if "region" in opts:
        result["region"] = opts["region"]
    prov_opts = child(provider_node, "opts")
    for key in ("address", "namespace", "region", "project", "location", "vault"):
        raw = scalar(child(prov_opts, key)) or scalar(child(provider_node, key))
        if raw:
            resolved = _interpolate(raw, opts)
            if resolved is not None:
                result[key] = resolved
    return result


def _bind_key(
    rel: str,
    line: int,
    repository: str,
    source_file: Node,
    kind: str,
    env_var: str,
    item_path: str | None,
    field: str | None,
    provider_attrs: dict[str, str],
    facts: Facts,
) -> None:
    if not _ENV_NAME.fullmatch(env_var):
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                READER,
                "target environment variable name is computed or invalid",
                bounded(f"teller: {scrubbed(env_var)}"),
            )
        )
        if kind != "dotenv" and item_path is not None and field is not None:
            node, edge_meta, err = _store_node_for_item(
                repository, kind, item_path, field, provider_attrs
            )
            if node.id != "file:":
                facts.node(source_file)
                facts.edge(
                    Edge(source_file.id, facts.node(node), "mentions", "", edge_meta),
                    Evidence(rel, line, READER, bounded(f"<- {item_path}")),
                )
        return
    if kind == "dotenv":
        facts.places.add(
            Place(
                repository,
                env_var,
                "handed-in",
                Evidence(rel, line, READER_PLACE, bounded(f"{env_var}=<dotenv>")),
                "",
            )
        )
        return
    if item_path is None or field is None:
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                READER,
                "the secret path or field is computed or missing",
                bounded(f"{env_var}: {kind}"),
            )
        )
        return
    node, edge_meta, err = _store_node_for_item(repository, kind, item_path, field, provider_attrs)
    if err and node.id == "file:":
        facts.unresolved.add(
            Unresolved(rel, line, READER, err, bounded(f"{env_var}: {scrubbed(item_path)}"))
        )
        return
    if err:
        facts.unresolved.add(Unresolved(rel, line, READER, err, bounded(f"{env_var}: {kind}")))
    facts.node(source_file)
    shown_ref = f"{item_path}#{field}" if field else item_path
    facts.edge(
        Edge(source_file.id, facts.node(node), "mentions", env_var, edge_meta),
        Evidence(rel, line, READER, bounded(f"{env_var} <- {shown_ref}")),
    )


def _read_mapping_section(
    rel: str,
    repository: str,
    source_file: Node,
    kind: str,
    section: yaml.Node,
    provider_path_raw: str,
    provider_attrs: dict[str, str],
    opts: dict[str, str],
    index: LineIndex,
    facts: Facts,
    is_bulk_sync: bool,
) -> None:
    line = index.line_of(section.start_mark.index)
    raw_path = scalar(child(section, "path")) or provider_path_raw
    base_path = _interpolate(raw_path, opts)
    keys_node = child(section, "keys")
    remap_node = child(section, "remap")

    if base_path is None and kind != "dotenv":
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                READER,
                "the provider mapping path is computed or missing",
                bounded(f"{kind}: {scrubbed(raw_path or 'path')}"),
            )
        )
        return

    explicit_pairs: list[tuple[yaml.Node, str, str]] = []
    for src_key, key_node, target_node in entries(keys_node):
        target_val = scalar(target_node).strip()
        target_env = src_key if target_val == "==" else target_val
        explicit_pairs.append((key_node, src_key, target_env))
    for src_key, key_node, target_node in entries(remap_node):
        explicit_pairs.append((key_node, src_key, scalar(target_node).strip()))

    for key_node, src_key, target_env in explicit_pairs:
        k_line = index.line_of(key_node.start_mark.index)
        resolved_src = _interpolate(src_key, opts)
        if kind == "dotenv":
            _bind_key(
                rel,
                k_line,
                repository,
                source_file,
                kind,
                target_env,
                "",
                "",
                provider_attrs,
                facts,
            )
            continue
        assert base_path is not None
        if resolved_src is None:
            _bind_key(
                rel,
                k_line,
                repository,
                source_file,
                kind,
                target_env,
                None,
                None,
                provider_attrs,
                facts,
            )
            continue
        item_path, field = _mapped_item_path_and_field(kind, base_path, resolved_src)
        _bind_key(
            rel,
            k_line,
            repository,
            source_file,
            kind,
            target_env,
            item_path,
            field,
            provider_attrs,
            facts,
        )

    if keys_node is None and (is_bulk_sync or not explicit_pairs):
        if kind == "dotenv":
            facts.unresolved.add(
                Unresolved(
                    rel,
                    line,
                    READER,
                    "dotenv sync loads variable names dynamically from another file",
                    bounded(f"dotenv: {scrubbed(raw_path or '.env')}"),
                )
            )
            return
        assert base_path is not None
        whole = _whole_sync_node(repository, kind, base_path, provider_attrs)
        if whole is not None:
            whole_node, whole_meta = whole
            facts.node(source_file)
            facts.edge(
                Edge(source_file.id, facts.node(whole_node), "mentions", "", whole_meta),
                Evidence(rel, line, READER, bounded(f"sync <- {base_path}")),
            )
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                READER,
                "bulk sync fetches all keys at this path at runtime; individual variable names are not written here",
                bounded(f"{kind}: {base_path}"),
            )
        )


def read(
    rel: str, text: str, repository: str, facts: Facts, index: LineIndex | None = None
) -> None:
    """Parse a `.teller.yml` / `.teller.yaml` file and record secret bindings into `facts`.

    Args:
        rel: Repository-relative POSIX file path.
        text: Raw YAML text.
        repository: Repository identifier.
        facts: Shared `Facts` accumulator.
        index: Precomputed `LineIndex` for `text`, or `None` to build one.
    """
    index = index or LineIndex(text)
    documents, problem = compose(text)
    if problem:
        facts.notes.add(Note(rel, problem, "Teller file not read past the error"))
    source_file = file_node(rel)

    for doc in documents:
        providers_node = child(doc, "providers")
        if not isinstance(providers_node, yaml.MappingNode):
            continue
        opts = _collect_opts(doc)
        for alias, alias_node, prov_node in entries(providers_node):
            if not isinstance(prov_node, yaml.MappingNode):
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        index.line_of(alias_node.start_mark.index),
                        READER,
                        "provider entry is not a mapping",
                        bounded(f"providers.{alias}"),
                    )
                )
                continue
            raw_kind = scalar(child(prov_node, "kind")) or alias
            resolved_kind = _interpolate(raw_kind, opts)
            if resolved_kind is None:
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        index.line_of(alias_node.start_mark.index),
                        READER,
                        "provider kind is computed",
                        bounded(f"providers.{alias}"),
                    )
                )
                continue
            kind = resolved_kind.lower()
            prov_attrs = _provider_attrs(prov_node, opts)
            prov_path_raw = scalar(child(prov_node, "path"))

            env_map = child(prov_node, "env")
            if isinstance(env_map, yaml.MappingNode):
                for env_var, key_node, spec_node in entries(env_map):
                    e_line = index.line_of(key_node.start_mark.index)
                    if isinstance(spec_node, yaml.ScalarNode):
                        raw_p = spec_node.value or prov_path_raw
                        raw_f = ""
                    elif isinstance(spec_node, yaml.MappingNode):
                        raw_p = scalar(child(spec_node, "path")) or prov_path_raw
                        raw_f = scalar(child(spec_node, "field"))
                    else:
                        _bind_key(
                            rel,
                            e_line,
                            repository,
                            source_file,
                            kind,
                            env_var,
                            None,
                            None,
                            prov_attrs,
                            facts,
                        )
                        continue
                    item_path = _interpolate(raw_p, opts)
                    field = "" if not raw_f else _interpolate(raw_f, opts)
                    if item_path and "#" in item_path and field == "":
                        item_path, _, field = item_path.partition("#")
                    _bind_key(
                        rel,
                        e_line,
                        repository,
                        source_file,
                        kind,
                        env_var,
                        item_path,
                        field,
                        prov_attrs,
                        facts,
                    )

            env_sync_node = child(prov_node, "env_sync")
            sync_items = (
                [env_sync_node]
                if isinstance(env_sync_node, yaml.MappingNode)
                else items(env_sync_node)
            )
            for sync_item in sync_items:
                if isinstance(sync_item, yaml.MappingNode):
                    _read_mapping_section(
                        rel,
                        repository,
                        source_file,
                        kind,
                        sync_item,
                        prov_path_raw,
                        prov_attrs,
                        opts,
                        index,
                        facts,
                        is_bulk_sync=True,
                    )
                else:
                    facts.unresolved.add(
                        Unresolved(
                            rel,
                            index.line_of(sync_item.start_mark.index),
                            READER,
                            "env_sync entry is not a mapping",
                            bounded(f"{kind}: env_sync"),
                        )
                    )

            for map_item in items(child(prov_node, "maps")):
                if isinstance(map_item, yaml.MappingNode):
                    _read_mapping_section(
                        rel,
                        repository,
                        source_file,
                        kind,
                        map_item,
                        prov_path_raw,
                        prov_attrs,
                        opts,
                        index,
                        facts,
                        is_bulk_sync=False,
                    )
                else:
                    facts.unresolved.add(
                        Unresolved(
                            rel,
                            index.line_of(map_item.start_mark.index),
                            READER,
                            "maps entry is not a mapping",
                            bounded(f"{kind}: maps"),
                        )
                    )
